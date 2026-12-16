#![cfg(feature = "as2")]
//! `Profile::bdew_as2()`: the RzÜ 1.11 AS2 preset end to end — the wire it
//! sends, the configurations `build()` refuses, and the algorithms it refuses
//! inbound.

#[path = "common/as2_peers.rs"]
mod as2_peers;

use as2_peers::{EDI, field, handler};
use asx::as2::{As2, Message};
use asx::testkit::keys::CountingKeys;
use asx::testkit::loopback::Loopback;
use asx::testkit::pki::{KeyAlg, TestCa, TestParty};
use asx::{LocalParty, MemoryDedup, Partner, Payload, Profile};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const A_ID: &str = "9900000000001";
const B_ID: &str = "9900000000002";
const A_URL: &str = "https://a.example/as2";
const B_URL: &str = "https://b.example/as2";
const PAYLOAD: &[u8] = b"UNA:+.? 'UNB+UNOC:3+9900000000001:500+9900000000002:500'";

/// DER OIDs, tag and length included.
const OID_AUTH_ENVELOPED: &[u8] = &[
    0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
];
const OID_AES128_GCM: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x06,
];
const OID_RSAES_OAEP: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07,
];
const OID_RSASSA_PSS: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
];
const OID_SHA256_WITH_RSA: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The DER inside an S/MIME body: raw DER as it is, base64 after the headers
/// otherwise.
fn der_of(body: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    if body.first() == Some(&0x30) {
        return body.to_vec();
    }
    let text = String::from_utf8_lossy(body);
    let encoded = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .map_or(text.as_ref(), |(_, b)| b);
    let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .expect("base64 CMS")
}

/// A RzÜ PKI: an RSA-PSS root, so every certificate it issues is
/// RSASSA-PSS-signed (Kap. 5.2).
fn rzue_ca() -> TestCa {
    TestCa::new("asx-test RzÜ root", KeyAlg::RsaPss3072)
}

fn builder(ca: &TestCa, local: LocalParty, partner: Partner, http: &Loopback) -> asx::Builder<As2> {
    As2::builder(Profile::bdew_as2())
        .local(local)
        .trust_anchor(ca.anchor())
        .partner(partner)
        .http_client(http.clone())
}

fn local(party: &TestParty) -> LocalParty {
    LocalParty::new(&party.id)
        .signer(party.signing.key_pair())
        .decrypter(party.encryption.key_pair())
}

struct Pair {
    a: TestParty,
    sender: As2,
    to_b: Partner,
    loopback: Loopback,
    delivered: as2_peers::Delivered,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    b_keys: CountingKeys,
}

/// `a` sends to `b`, both under `bdew_as2()`; `b`'s key counts operations.
fn pair() -> Pair {
    let ca = rzue_ca();
    let (a, b) = (ca.bdew_as2_party(A_ID), ca.bdew_as2_party(B_ID));
    let loopback = Loopback::new();
    let to_b = b.partner(B_URL);
    let sender = builder(&ca, local(&a), to_b.clone(), &loopback)
        .build()
        .expect("sender builds");
    let b_keys = CountingKeys::new(&b.signing);
    let receiver = builder(
        &ca,
        LocalParty::new(B_ID)
            .signer(b_keys.clone())
            .decrypter(b_keys.clone()),
        a.partner(A_URL),
        &loopback,
    )
    .build()
    .expect("receiver builds");
    let delivered: as2_peers::Delivered = Arc::default();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    loopback.mount(
        B_URL,
        receiver.inbound(
            MemoryDedup::default(),
            handler(calls.clone(), Arc::default(), delivered.clone()),
        ),
    );
    Pair {
        a,
        sender,
        to_b,
        loopback,
        delivered,
        calls,
        b_keys,
    }
}

#[tokio::test]
async fn the_preset_sends_pss_and_aes_gcm_under_oaep_and_gets_a_pss_signed_mdn() {
    let p = pair();
    let mdn_body: Arc<std::sync::Mutex<Vec<u8>>> = Arc::default();
    {
        let mdn_body = mdn_body.clone();
        p.loopback
            .intercept(move |resp| *mdn_body.lock().unwrap() = resp.body().to_vec());
    }
    let mdn = p
        .sender
        .send(Message::to(&p.to_b, Payload::new(PAYLOAD.to_vec(), EDI)).message_id("r1@test"))
        .await
        .expect("verified MDN");
    assert!(mdn.is_nrr());
    assert_eq!(p.delivered.lock().unwrap()[0].2, PAYLOAD);
    assert_eq!(p.b_keys.decrypts(), 1, "one key transport");

    // The wire: AuthEnvelopedData, AES-128-GCM, RSAES-OAEP.
    let request = p.loopback.last_request().expect("a request");
    let content_type = request.headers()["content-type"].to_str().unwrap();
    assert!(
        content_type.contains("smime-type=authEnveloped-data"),
        "{content_type}"
    );
    let header = |name: &str| request.headers()[name].to_str().unwrap().to_string();
    assert_eq!(header("disposition-notification-to"), A_ID);
    assert_eq!(
        header("disposition-notification-options"),
        "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256"
    );
    assert!(request.headers().get("receipt-delivery-option").is_none());
    let der = der_of(request.body());
    for (name, oid) in [
        ("AuthEnvelopedData", OID_AUTH_ENVELOPED),
        ("AES-128-GCM", OID_AES128_GCM),
        ("RSAES-OAEP", OID_RSAES_OAEP),
    ] {
        assert!(contains(&der, oid), "{name}");
    }
    // The MDN is RSASSA-PSS-signed, never PKCS#1 v1.5.
    let mdn_body = mdn_body.lock().unwrap().clone();
    let text = String::from_utf8_lossy(&mdn_body);
    let signature = text
        .split_once("pkcs7-signature; name=")
        .and_then(|(_, part)| part.split("\n------").next())
        .unwrap_or_else(|| panic!("a signature part: {text}"));
    let signature = der_of(signature.as_bytes());
    assert!(contains(&signature, OID_RSASSA_PSS));
    assert!(!contains(&signature, OID_SHA256_WITH_RSA));
}

#[tokio::test]
async fn an_asynchronous_mdn_is_refused() {
    let p = pair();
    let err = p
        .sender
        .send_async_mdn(
            Message::to(&p.to_b, Payload::new(PAYLOAD.to_vec(), EDI)),
            "https://a.example/mdn",
        )
        .await
        .expect_err("refused");
    assert_eq!(err.kind(), asx::ErrorKind::Config);
    assert!(err.to_string().contains("Kap. 7.5"), "{err}");
    assert_eq!(p.loopback.requests(), 0);
}

#[tokio::test]
async fn every_send_seals_with_a_fresh_key_and_nonce() {
    let p = pair();
    let mut bodies = Vec::new();
    for id in ["n1@test", "n2@test"] {
        p.sender
            .send(Message::to(&p.to_b, Payload::new(PAYLOAD.to_vec(), EDI)).message_id(id))
            .await
            .expect("verified");
        bodies.push(p.loopback.last_request().unwrap().body().clone());
    }
    assert_ne!(bodies[0], bodies[1]);
}

#[tokio::test]
async fn the_legacy_set_is_insufficient_message_security_without_a_key_operation() {
    // `a` sends under `as2()`: PKCS#1 v1.5 signature, AES-256-CBC under
    // PKCS#1 v1.5 key transport.
    let p = pair();
    let ca_anchor = p.a.anchor();
    let legacy = As2::builder(Profile::as2())
        .local(local(&p.a))
        .trust_anchor(ca_anchor)
        .partner(p.to_b.clone())
        .http_client(p.loopback.clone())
        .build()
        .expect("as2() accepts the RzÜ certificates");
    let mdn_body: Arc<std::sync::Mutex<Vec<u8>>> = Arc::default();
    {
        let mdn_body = mdn_body.clone();
        p.loopback
            .intercept(move |resp| *mdn_body.lock().unwrap() = resp.body().to_vec());
    }
    let sent = legacy
        .send(Message::to(&p.to_b, Payload::new(PAYLOAD.to_vec(), EDI)).message_id("l1@test"))
        .await;
    assert!(sent.is_err(), "a negative MDN");
    let body = mdn_body.lock().unwrap().clone();
    let disposition = field(&body, "Disposition").expect("an MDN");
    assert!(
        disposition.ends_with("processed/error: insufficient-message-security"),
        "{disposition}"
    );
    assert_eq!(p.b_keys.decrypts(), 0, "refused before any key operation");
    assert_eq!(p.calls.load(Ordering::SeqCst), 0);
}

/// Each `build()` refusal of the preset, with the RzÜ section it cites.
#[test]
fn build_refuses_what_the_rzue_forbids() {
    let ca = rzue_ca();
    let (a, b) = (ca.bdew_as2_party(A_ID), ca.bdew_as2_party(B_ID));
    let http = Loopback::new();
    let refusal = |local: LocalParty, partner: Partner| {
        builder(&ca, local, partner, &http)
            .build()
            .expect_err("refused")
            .to_string()
    };
    let ok = builder(&ca, local(&a), b.partner(B_URL), &http).build();
    assert!(ok.is_ok(), "{:?}", ok.err());

    // A PKCS#1 v1.5-signed certificate (Kap. 5.2).
    let pkcs1_ca = TestCa::new("pkcs1 root", KeyAlg::Rsa3072);
    let pkcs1 = pkcs1_ca.bdew_as2_party(A_ID);
    let err = As2::builder(Profile::bdew_as2())
        .local(local(&pkcs1))
        .trust_anchor(pkcs1_ca.anchor())
        .partner(b.partner(B_URL))
        .http_client(http.clone())
        .build()
        .expect_err("refused")
        .to_string();
    assert!(
        err.contains("RSASSA-PSS") && err.contains("Kap. 5.2"),
        "{err}"
    );
    let err = refusal(local(&a), pkcs1_ca.bdew_as2_party(B_ID).partner(B_URL));
    assert!(
        err.contains("RSASSA-PSS") && err.contains("Kap. 5.2"),
        "{err}"
    );

    // RSA below 3072 (Kap. 5.3).
    let small = ca.issue(A_ID, KeyAlg::Rsa2048);
    let err = refusal(
        LocalParty::new(A_ID)
            .signer(small.key_pair())
            .decrypter(small.key_pair()),
        b.partner(B_URL),
    );
    assert!(
        err.contains("RSA 2048") && err.contains("Kap. 5.3"),
        "{err}"
    );

    // The AS2-ID is the 13-digit MP-ID (Kap. 7.1.1).
    let named = ca.bdew_as2_party("PARTY-A");
    let err = refusal(local(&named), b.partner(B_URL));
    assert!(err.contains("MP-ID") && err.contains("Kap. 7.1.1"), "{err}");
    let err = refusal(local(&a), ca.bdew_as2_party("PARTY-B").partner(B_URL));
    assert!(err.contains("MP-ID") && err.contains("Kap. 7.1.1"), "{err}");

    // https on port 443 (Kap. 7.4).
    let err = refusal(local(&a), b.partner("https://b.example:8443/as2"));
    assert!(
        err.contains("port 443") && err.contains("Kap. 7.4"),
        "{err}"
    );
    let err = refusal(local(&a), b.partner("http://b.example/as2"));
    assert!(
        err.contains("not https") && err.contains("Kap. 7.4"),
        "{err}"
    );

    // One certificate for signing and decryption (Kap. 5.2).
    let other = ca.issue(A_ID, KeyAlg::Rsa3072);
    let err = refusal(
        LocalParty::new(A_ID)
            .signer(a.signing.key_pair())
            .decrypter(other.key_pair()),
        b.partner(B_URL),
    );
    assert!(
        err.contains("Kombizertifikat") && err.contains("Kap. 5.2"),
        "{err}"
    );
    let err = refusal(
        local(&a),
        Partner::new(B_ID)
            .endpoint(B_URL)
            .signing_cert(b.signing.certificate())
            .encryption_cert(ca.issue(B_ID, KeyAlg::Rsa3072).certificate()),
    );
    assert!(
        err.contains("Kombizertifikat") && err.contains("Kap. 5.2"),
        "{err}"
    );

    // A rollover: old and new key both decrypt, the signer is one of them.
    let rollover = LocalParty::new(A_ID)
        .signer(a.signing.key_pair())
        .decrypter(other.key_pair())
        .decrypter(a.encryption.key_pair());
    assert!(
        builder(&ca, rollover, b.partner(B_URL), &http)
            .build()
            .is_ok()
    );
}

/// A partner may sign with ECDSA (received, Kap. 5.3), but is encrypted to
/// with RSA only.
#[test]
fn a_partner_may_sign_with_ecdsa_but_is_encrypted_to_with_rsa() {
    let ca = rzue_ca();
    let (a, b) = (ca.bdew_as2_party(A_ID), ca.bdew_as2_party(B_ID));
    let http = Loopback::new();
    let ec = ca.issue(B_ID, KeyAlg::EcBrainpoolP256r1);
    let partner = Partner::new(B_ID)
        .endpoint(B_URL)
        .signing_cert(ec.certificate())
        .signing_cert(b.signing.certificate())
        .encryption_cert(b.encryption.certificate());
    assert!(builder(&ca, local(&a), partner, &http).build().is_ok());
    let err = builder(
        &ca,
        local(&a),
        Partner::new(B_ID)
            .endpoint(B_URL)
            .signing_cert(ec.certificate())
            .encryption_cert(ec.certificate()),
        &http,
    )
    .build()
    .expect_err("refused")
    .to_string();
    assert!(
        err.contains("encryption_cert") && err.contains("Kap. 5.3"),
        "{err}"
    );
}
