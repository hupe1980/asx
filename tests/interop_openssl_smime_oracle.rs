#![cfg(feature = "as2")]
//! AS2 S/MIME oracle: validate asx's AS2 wire output with the `openssl smime`
//! CLI — the most widely deployed S/MIME implementation — and asx's AS2
//! receive path with messages **produced by** that CLI.
//!
//! Every in-crate AS2 test verifies asx output with asx's own verifier, which
//! proves self-consistency, not interoperability. This oracle covers both
//! directions of the trust question without any container:
//!
//! - **asx → openssl**: a signed (and a signed+encrypted) AS2 message is
//!   verified/decrypted by `openssl smime`, and the recovered entity must
//!   round-trip the payload byte-for-byte.
//! - **openssl → asx**: `openssl smime -sign`/`-encrypt` produce inbound
//!   messages that an `As2::inbound` must verify, decrypt and deliver. openssl output
//!   differs from asx output in ways that matter — a MIME preamble line
//!   before the first boundary and the legacy
//!   `application/x-pkcs7-signature` protocol parameter — so this direction
//!   exercises tolerance the round-trip tests cannot.
//!
//! Requires an `openssl` binary. `#[ignore]`d to keep `cargo test` hermetic:
//!
//! ```text
//! cargo test --all-features --test interop_openssl_smime_oracle -- --ignored --nocapture
//! ```

use std::path::{Path, PathBuf};
use std::process::Command;

/// A self-signed RSA-2048 certificate and key from the test PKI.
fn self_signed_rsa(subject_cn: &str) -> (Vec<u8>, Vec<u8>) {
    let pair =
        asx::testkit::pki::TestKey::self_signed(subject_cn, asx::testkit::pki::KeyAlg::Rsa2048);
    (pair.cert_pem, pair.key_pem)
}

const PAYLOAD: &[u8] = b"ISA*00*          *00*          *ZZ*ORACLE~";
const CONTENT_TYPE: &str = "application/edi-x12";

struct Identity {
    cert_pem: String,
    key_pem: Vec<u8>,
    dir: PathBuf,
}

fn identity(test: &str) -> Identity {
    let (cert, key) = self_signed_rsa("asx-smime-oracle");
    let cert_pem = String::from_utf8(cert).expect("utf8 cert");
    let dir = std::env::temp_dir().join(format!("asx-smime-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("cert.pem"), &cert_pem).expect("cert");
    std::fs::write(dir.join("key.pem"), &key).expect("key");
    Identity {
        cert_pem,
        key_pem: key,
        dir,
    }
}

/// `payload` as an AS2 message as asx emits it: signed by `id`, and encrypted to `id` when
/// `encrypt` (the client's packaging, through `asx::__fuzz::as2_raw_message`).
/// Returns `(Content-Type, body)`.
fn send(id: &Identity, payload: &[u8], encrypt: bool) -> (String, Vec<u8>) {
    asx::__fuzz::as2_raw_message(
        payload,
        CONTENT_TYPE,
        Some((id.cert_pem.as_bytes(), id.key_pem.as_slice())),
        encrypt.then_some(id.cert_pem.as_bytes()),
    )
    .expect("as2 send")
}

/// Write an HTTP message as a standalone MIME file for the openssl CLI: the
/// HTTP headers are the entity's headers (RFC 4130 §5.2.1), the HTTP body is
/// its body, whatever the body looks like. Headers repeated inside the body
/// stay in it, and openssl refuses them.
fn write_eml(dir: &Path, name: &str, content_type: &str, body: &[u8]) -> PathBuf {
    let path = dir.join(name);
    let mut eml = format!("MIME-Version: 1.0\r\nContent-Type: {content_type}\r\n\r\n").into_bytes();
    eml.extend_from_slice(body);
    std::fs::write(&path, eml).expect("write eml");
    path
}

/// Decrypt an encrypted HTTP message with `openssl <tool> -decrypt`. The body
/// is CMS DER; the CLI reads that only without the headers (`-inform DER`),
/// so the Content-Type is checked here.
fn openssl_decrypts(
    dir: &Path,
    tool: &str,
    (content_type, body): (&str, &[u8]),
    (cert, key): (&str, &str),
) -> Vec<u8> {
    assert!(
        content_type.starts_with("application/pkcs7-mime; smime-type="),
        "{content_type}"
    );
    std::fs::write(dir.join("sent.der"), body).expect("write");
    openssl(
        dir,
        &[
            tool, "-decrypt", "-inform", "DER", "-in", "sent.der", "-recip", cert, "-inkey", key,
        ],
    )
}

/// The payload of a verified entity: its body without the transfer encoding.
fn payload_of(entity: &[u8]) -> Vec<u8> {
    let (_, body) = split_eml(entity);
    let headers = String::from_utf8_lossy(&entity[..entity.len() - body.len()]).into_owned();
    if headers.contains("Content-Transfer-Encoding: base64") {
        decode_base64(&body)
    } else {
        body
    }
}

fn decode_base64(text: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let compact: Vec<u8> = text
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .expect("base64")
}

/// The two forms a partner sends a CMS body in: the base64 text openssl
/// writes, and the DER itself.
fn both_encodings(
    content_type: &str,
    base64_body: Vec<u8>,
) -> [(&'static str, String, Vec<u8>); 2] {
    let der = decode_base64(&base64_body);
    [
        ("base64", content_type.to_string(), base64_body),
        ("DER", content_type.to_string(), der),
    ]
}

/// Payloads whose octets an S/MIME reader could change: CRLF and LF line
/// ends, a trailing CR, and binary.
const PAYLOADS: [&[u8]; 5] = [
    PAYLOAD,
    b"UNB+UNOC:3'\r\nUNH+1'\r\n",
    b"<a>\n <b/>\n</a>\n",
    b"ends in CR\r",
    b"\x00\xff\r\n--\n",
];

fn openssl(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run openssl (is an openssl binary installed?)");
    assert!(
        out.status.success(),
        "openssl {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Split a MIME file openssl wrote into (Content-Type header value, body bytes).
fn split_eml(raw: &[u8]) -> (String, Vec<u8>) {
    let text = String::from_utf8_lossy(raw);
    // Line endings are not uniform: openssl writes LF while embedded entities
    // may use CRLF. Take whichever header/body separator comes first.
    let crlf = text.find("\r\n\r\n").map(|i| (i, 4));
    let lf = text.find("\n\n").map(|i| (i, 2));
    let (idx, sep) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => panic!("MIME header/body separator"),
    };
    let headers = &text[..idx];
    let mut content_type = String::new();
    let mut in_ct = false;
    for line in headers.lines() {
        if line.to_ascii_lowercase().starts_with("content-type:") {
            content_type = line["content-type:".len()..].trim().to_string();
            in_ct = true;
        } else if in_ct && (line.starts_with(' ') || line.starts_with('\t')) {
            content_type.push(' ');
            content_type.push_str(line.trim());
        } else {
            in_ct = false;
        }
    }
    assert!(!content_type.is_empty(), "Content-Type header present");
    (content_type, raw[idx + sep..].to_vec())
}

// ── asx → openssl ───────────────────────────────────────────────────────────

/// `openssl smime -verify` of the MIME file `eml`. `-purpose any`: the oracle
/// question is signature and entity correctness, not certificate policy.
fn openssl_verifies(dir: &Path, tool: &str, eml: &str, ca: &str) -> Vec<u8> {
    openssl(
        dir,
        &[
            tool, "-verify", "-in", eml, "-CAfile", ca, "-purpose", "any",
        ],
    )
}

#[test]
#[ignore = "requires an openssl binary; run with --ignored"]
fn openssl_verifies_asx_signed_message_and_recovers_the_payload() {
    let id = identity("out-signed");
    for payload in PAYLOADS {
        let (content_type, body) = send(&id, payload, false);
        write_eml(&id.dir, "asx-signed.eml", &content_type, &body);
        // The verified octets are the RFC 4130 signed entity: the payload's
        // own MIME headers plus the payload, exactly as MIC'd.
        let entity = openssl_verifies(&id.dir, "smime", "asx-signed.eml", "cert.pem");
        assert!(split_eml(&entity).0.contains(CONTENT_TYPE));
        assert_eq!(payload_of(&entity), payload);
    }
    let _ = std::fs::remove_dir_all(&id.dir);
}

#[test]
#[ignore = "requires an openssl binary; run with --ignored"]
fn openssl_decrypts_and_verifies_asx_encrypted_signed_message() {
    let id = identity("out-enc");
    for payload in PAYLOADS {
        let (content_type, body) = send(&id, payload, true);
        let signed = openssl_decrypts(
            &id.dir,
            "smime",
            (&content_type, &body),
            ("cert.pem", "key.pem"),
        );
        // The decrypted content is the signed entity; verify it too.
        std::fs::write(id.dir.join("decrypted.eml"), &signed).expect("write");
        let entity = openssl_verifies(&id.dir, "smime", "decrypted.eml", "cert.pem");
        assert_eq!(payload_of(&entity), payload);
    }
    let _ = std::fs::remove_dir_all(&id.dir);
}

// ── openssl → asx `Inbound` → openssl ───────────────────────────────────────

#[path = "common/as2_peers.rs"]
mod as2_peers;

/// An openssl-driven partner `OPENSSL` sending to the `Inbound` of
/// `as2_peers::B_ID`. Both are issued by one test CA; openssl gets the
/// partner's key and certificate, the receiver's certificate and the CA as
/// files.
struct OracleInbound {
    dir: PathBuf,
    loopback: asx::testkit::loopback::Loopback,
    delivered: as2_peers::Delivered,
}

const ORACLE_ID: &str = "OPENSSL";

fn oracle_inbound(test: &str) -> OracleInbound {
    use std::sync::Arc;
    let ca = asx::testkit::pki::TestCa::new("asx-oracle root", asx::testkit::pki::KeyAlg::Rsa2048);
    let (partner, receiver) = (ca.as2_party(ORACLE_ID), ca.as2_party(as2_peers::B_ID));
    let dir = std::env::temp_dir().join(format!("asx-smime-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("cert.pem"), &partner.signing.cert_pem).expect("cert");
    std::fs::write(dir.join("key.pem"), &partner.signing.key_pem).expect("key");
    std::fs::write(dir.join("receiver.pem"), &receiver.encryption.cert_pem).expect("receiver");
    std::fs::write(dir.join("ca.pem"), ca.cert_pem()).expect("ca");
    let loopback = asx::testkit::loopback::Loopback::new();
    let client = asx::as2::As2::builder(asx::Profile::as2())
        .local(receiver.local())
        .trust_anchor(ca.anchor())
        .partner(partner.partner("https://oracle.example/as2"))
        .http_client(loopback.clone())
        .build()
        .expect("receiver builds");
    let delivered: as2_peers::Delivered = Arc::default();
    let handler = as2_peers::handler(Arc::default(), Arc::default(), delivered.clone());
    loopback.mount(
        as2_peers::B_URL,
        client.inbound(asx::MemoryDedup::default(), handler),
    );
    OracleInbound {
        dir,
        loopback,
        delivered,
    }
}

impl OracleInbound {
    /// The RFC 4130 entity, signed by openssl as the partner.
    fn signed(&self, payload: &[u8]) -> (Vec<u8>, String, Vec<u8>) {
        let mut entity = format!("Content-Type: {CONTENT_TYPE}\r\n\r\n").into_bytes();
        entity.extend_from_slice(payload);
        std::fs::write(self.dir.join("entity.bin"), &entity).expect("entity");
        let signed = openssl(
            &self.dir,
            &[
                "smime",
                "-sign",
                "-binary",
                "-in",
                "entity.bin",
                "-signer",
                "cert.pem",
                "-inkey",
                "key.pem",
            ],
        );
        let (content_type, body) = split_eml(&signed);
        (entity, content_type, body)
    }

    /// Signed, then encrypted to the receiver (AS2 sign-then-encrypt).
    fn signed_and_encrypted(&self, payload: &[u8]) -> (Vec<u8>, String, Vec<u8>) {
        let (entity, signed_ct, signed_body) = self.signed(payload);
        write_eml(&self.dir, "signed-full.eml", &signed_ct, &signed_body);
        let encrypted = openssl(
            &self.dir,
            &[
                "smime",
                "-encrypt",
                "-binary",
                "-aes256",
                "-in",
                "signed-full.eml",
                "receiver.pem",
            ],
        );
        let (content_type, body) = split_eml(&encrypted);
        (entity, content_type, body)
    }

    async fn post(
        &self,
        message_id: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> http::Response<bytes::Bytes> {
        let request = http::Request::post(as2_peers::B_URL)
            .header("AS2-Version", "1.2")
            .header("AS2-From", ORACLE_ID)
            .header("AS2-To", as2_peers::B_ID)
            .header("Message-ID", format!("<{message_id}>"))
            .header("Content-Type", content_type)
            .header("Disposition-Notification-To", ORACLE_ID)
            .header(
                "Disposition-Notification-Options",
                "signed-receipt-protocol=optional, pkcs7-signature; signed-receipt-micalg=optional, sha-256",
            )
            .body(bytes::Bytes::from(body))
            .unwrap();
        self.loopback.exchange(request).await.expect("mounted")
    }

    /// openssl verifies the MDN's signature against the CA and returns the
    /// signed report.
    fn openssl_verifies_mdn(&self, mdn: &http::Response<bytes::Bytes>) -> String {
        let content_type = mdn.headers()["content-type"].to_str().unwrap().to_string();
        write_eml(&self.dir, "mdn.eml", &content_type, mdn.body());
        let report = openssl(
            &self.dir,
            &[
                "smime", "-verify", "-in", "mdn.eml", "-CAfile", "ca.pem", "-purpose", "any",
            ],
        );
        String::from_utf8_lossy(&report).into_owned()
    }
}

fn report_field(report: &str, name: &str) -> Option<String> {
    report.lines().find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

#[tokio::test]
#[ignore = "requires an openssl binary; run with --ignored"]
async fn inbound_accepts_openssl_signed_and_encrypted_and_openssl_verifies_the_mdn_and_mic() {
    use base64::Engine as _;
    use sha2::Digest as _;
    let oracle = oracle_inbound("inbound-0-16");
    let mut n = 0;
    for payload in PAYLOADS {
        let (entity, content_type, body) = oracle.signed_and_encrypted(payload);
        for (encoding, content_type, body) in both_encodings(&content_type, body) {
            let id = format!("oracle-1-{n}@test");
            let resp = oracle.post(&id, &content_type, body).await;
            assert_eq!(resp.status(), http::StatusCode::OK);
            let report = oracle.openssl_verifies_mdn(&resp);
            let disposition = report_field(&report, "Disposition").expect("Disposition");
            assert!(
                disposition.ends_with("; processed"),
                "{encoding} {payload:?}: {disposition}"
            );
            assert_eq!(
                report_field(&report, "Original-Message-ID"),
                Some(format!("<{id}>"))
            );
            // The MIC is over the entity openssl signed, octet for octet.
            let expected =
                base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(&entity));
            assert_eq!(
                report_field(&report, "Received-Content-MIC"),
                Some(format!("{expected}, sha-256"))
            );
            let delivered = oracle.delivered.lock().unwrap();
            assert_eq!(delivered[n].2, payload);
            assert_eq!(delivered[n].1, ORACLE_ID);
            n += 1;
        }
    }
    let _ = std::fs::remove_dir_all(&oracle.dir);
}

#[tokio::test]
#[ignore = "requires an openssl binary; run with --ignored"]
async fn inbound_refuses_an_openssl_signed_but_unencrypted_message() {
    let oracle = oracle_inbound("inbound-0-16-unenc");
    let (_, content_type, body) = oracle.signed(PAYLOAD);
    let resp = oracle.post("oracle-2@test", &content_type, body).await;
    let report = oracle.openssl_verifies_mdn(&resp);
    let disposition = report_field(&report, "Disposition").expect("Disposition");
    assert!(
        disposition.ends_with("processed/error: insufficient-message-security"),
        "{disposition}"
    );
    assert!(oracle.delivered.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&oracle.dir);
}

// ── External keys ───────────────────────────────────────────────────────────

/// openssl decrypts and verifies what `As2::send` produced with an external
/// ECDSA signer (the CMS `SignedData` assembled around one `Signer::sign`),
/// and the receiving `Inbound` accepted it.
#[tokio::test]
#[ignore = "requires an openssl binary; run with --ignored"]
async fn openssl_verifies_a_client_message_signed_by_an_external_ec_signer() {
    use asx::testkit::keys::CountingKeys;
    use asx::testkit::pki::{KeyAlg, TestCa};
    let ca = TestCa::new("asx-oracle ext root", KeyAlg::Rsa2048);
    let (a, b) = (ca.as2_party(as2_peers::A_ID), ca.as2_party(as2_peers::B_ID));
    let ec = ca.issue("asx-oracle ec signer", KeyAlg::EcP256);
    let signer = CountingKeys::new(&ec);
    let loopback = asx::testkit::loopback::Loopback::new();
    let to_b = b.partner(as2_peers::B_URL);
    let sender = asx::as2::As2::builder(asx::Profile::as2())
        .local(
            asx::LocalParty::new(as2_peers::A_ID)
                .signer(signer.clone())
                .decrypter(CountingKeys::new(&a.encryption)),
        )
        .trust_anchor(ca.anchor())
        .partner(to_b.clone())
        .http_client(loopback.clone())
        .build()
        .expect("sender builds");
    let receiver = asx::as2::As2::builder(asx::Profile::as2())
        .local(b.local())
        .trust_anchor(ca.anchor())
        .partner(
            asx::Partner::new(as2_peers::A_ID)
                .endpoint(as2_peers::A_URL)
                .signing_cert(ec.certificate())
                .encryption_cert(a.encryption.certificate()),
        )
        .http_client(loopback.clone())
        .build()
        .expect("receiver builds");
    let delivered: as2_peers::Delivered = std::sync::Arc::default();
    loopback.mount(
        as2_peers::B_URL,
        receiver.inbound(
            asx::MemoryDedup::default(),
            as2_peers::handler(Default::default(), Default::default(), delivered.clone()),
        ),
    );
    sender
        .send(asx::as2::Message::to(
            &to_b,
            asx::Payload::new(PAYLOAD.to_vec(), CONTENT_TYPE),
        ))
        .await
        .expect("delivered with an external EC signer");
    assert_eq!(signer.signs(), 1, "one signature per message");
    assert_eq!(delivered.lock().unwrap()[0].2, PAYLOAD);

    let dir = std::env::temp_dir().join(format!("asx-smime-ext-ec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("b.pem"), &b.encryption.cert_pem).expect("cert");
    std::fs::write(dir.join("b.key"), &b.encryption.key_pem).expect("key");
    std::fs::write(dir.join("ca.pem"), ca.cert_pem()).expect("ca");
    let request = loopback.last_request().expect("the message was posted");
    let content_type = request.headers()["content-type"]
        .to_str()
        .unwrap()
        .to_string();
    let signed = openssl_decrypts(
        &dir,
        "smime",
        (&content_type, request.body()),
        ("b.pem", "b.key"),
    );
    std::fs::write(dir.join("signed.eml"), &signed).expect("write");
    let entity = openssl_verifies(&dir, "smime", "signed.eml", "ca.pem");
    assert_eq!(payload_of(&entity), PAYLOAD);
    let _ = std::fs::remove_dir_all(&dir);
}

/// openssl `cms -encrypt -keyid` (an SKI `RecipientIdentifier`) with
/// AES-128-CBC: the `Inbound` selects the decrypter by SKI and opens it.
#[tokio::test]
#[ignore = "requires an openssl binary; run with --ignored"]
async fn inbound_opens_an_openssl_cms_aes128_message_addressed_by_ski() {
    let oracle = oracle_inbound("inbound-ski-aes128");
    let (_, signed_ct, signed_body) = oracle.signed(PAYLOAD);
    write_eml(&oracle.dir, "signed-full.eml", &signed_ct, &signed_body);
    let encrypted = openssl(
        &oracle.dir,
        &[
            "cms",
            "-encrypt",
            "-binary",
            "-keyid",
            "-aes128",
            "-in",
            "signed-full.eml",
            "receiver.pem",
        ],
    );
    let (content_type, body) = split_eml(&encrypted);
    for (i, (encoding, content_type, body)) in
        both_encodings(&content_type, body).into_iter().enumerate()
    {
        let resp = oracle
            .post(&format!("oracle-ski-{i}@test"), &content_type, body)
            .await;
        let report = oracle.openssl_verifies_mdn(&resp);
        let disposition = report_field(&report, "Disposition").expect("Disposition");
        assert!(
            disposition.ends_with("; processed"),
            "{encoding}: {disposition}"
        );
        assert_eq!(oracle.delivered.lock().unwrap()[i].2, PAYLOAD);
    }
    let _ = std::fs::remove_dir_all(&oracle.dir);
}

// ── Profile::bdew_as2() (RzÜ 1.11 Kap. 5.3) ────────────────────────────────

const BDEW_PARTNER: &str = "9900000000009";
const BDEW_RECEIVER: &str = "9900000000002";
const BDEW_URL: &str = "https://b.example/as2";

/// An openssl-driven partner sending to a `bdew_as2()` receiver whose
/// decrypters are its RSA 3072 Kombizertifikat and a brainpoolP256r1 key.
/// The partner signs with RSA 3072 or brainpoolP256r1.
struct BdewOracle {
    dir: PathBuf,
    loopback: asx::testkit::loopback::Loopback,
    delivered: as2_peers::Delivered,
    sender: asx::as2::As2,
    to_receiver: asx::Partner,
}

fn bdew_oracle(test: &str) -> BdewOracle {
    use asx::testkit::pki::{KeyAlg, TestCa};
    use std::sync::Arc;
    let ca = TestCa::new("asx-oracle RzÜ root", KeyAlg::RsaPss3072);
    let partner = ca.bdew_as2_party(BDEW_PARTNER);
    let receiver = ca.bdew_as2_party(BDEW_RECEIVER);
    let partner_ec = ca.issue(BDEW_PARTNER, KeyAlg::EcBrainpoolP256r1);
    let receiver_ec = ca.issue(BDEW_RECEIVER, KeyAlg::EcBrainpoolP256r1);
    let dir = std::env::temp_dir().join(format!("asx-smime-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    for (name, bytes) in [
        ("cert.pem", &partner.signing.cert_pem),
        ("key.pem", &partner.signing.key_pem),
        ("ec-cert.pem", &partner_ec.cert_pem),
        ("ec-key.pem", &partner_ec.key_pem),
        ("receiver.pem", &receiver.signing.cert_pem),
        ("receiver-key.pem", &receiver.signing.key_pem),
        ("receiver-ec.pem", &receiver_ec.cert_pem),
    ] {
        std::fs::write(dir.join(name), bytes).expect("pem");
    }
    std::fs::write(dir.join("ca.pem"), ca.cert_pem()).expect("ca");
    let loopback = asx::testkit::loopback::Loopback::new();
    let to_partner = asx::Partner::new(BDEW_PARTNER)
        .endpoint("https://oracle.example/as2")
        .signing_cert(partner.signing.certificate())
        .signing_cert(partner_ec.certificate())
        .encryption_cert(partner.signing.certificate());
    let receiving = asx::as2::As2::builder(asx::Profile::bdew_as2())
        .local(
            asx::LocalParty::new(BDEW_RECEIVER)
                .signer(receiver.signing.key_pair())
                .decrypter(receiver.signing.key_pair())
                .decrypter(receiver_ec.key_pair()),
        )
        .trust_anchor(ca.anchor())
        .partner(to_partner)
        .http_client(loopback.clone())
        .build()
        .expect("receiver builds");
    let delivered: as2_peers::Delivered = Arc::default();
    let handler = as2_peers::handler(Arc::default(), Arc::default(), delivered.clone());
    loopback.mount(
        BDEW_URL,
        receiving.inbound(asx::MemoryDedup::default(), handler),
    );
    // asx as the partner, for the asx → openssl direction.
    let to_receiver = receiver.partner(BDEW_URL);
    let sender = asx::as2::As2::builder(asx::Profile::bdew_as2())
        .local(
            asx::LocalParty::new(BDEW_PARTNER)
                .signer(partner.signing.key_pair())
                .decrypter(partner.signing.key_pair()),
        )
        .trust_anchor(ca.anchor())
        .partner(to_receiver.clone())
        .http_client(loopback.clone())
        .build()
        .expect("sender builds");
    BdewOracle {
        dir,
        loopback,
        delivered,
        sender,
        to_receiver,
    }
}

impl BdewOracle {
    /// The entity, signed by openssl with `sign` (`openssl cms -sign`
    /// arguments) and sealed in AES-128-GCM `AuthEnvelopedData` with
    /// `encrypt` (recipient arguments).
    fn sealed(&self, sign: &[&str], encrypt: &[&str]) -> (String, Vec<u8>) {
        let entity = format!(
            "Content-Type: application/edifact\r\n\r\n{}",
            String::from_utf8_lossy(PAYLOAD)
        );
        std::fs::write(self.dir.join("entity.bin"), entity.as_bytes()).expect("entity");
        let mut args = vec!["cms", "-sign", "-binary", "-in", "entity.bin"];
        args.extend_from_slice(sign);
        let signed = openssl(&self.dir, &args);
        let (signed_ct, signed_body) = split_eml(&signed);
        write_eml(&self.dir, "signed-full.eml", &signed_ct, &signed_body);
        let mut args = vec![
            "cms",
            "-encrypt",
            "-binary",
            "-aes-128-gcm",
            "-in",
            "signed-full.eml",
        ];
        args.extend_from_slice(encrypt);
        let sealed = openssl(&self.dir, &args);
        split_eml(&sealed)
    }

    async fn post(&self, message_id: &str, (content_type, body): (String, Vec<u8>)) -> String {
        let request = http::Request::post(BDEW_URL)
            .header("AS2-Version", "1.2")
            .header("AS2-From", BDEW_PARTNER)
            .header("AS2-To", BDEW_RECEIVER)
            .header("Message-ID", format!("<{message_id}>"))
            .header("Content-Type", content_type)
            .header("Disposition-Notification-To", BDEW_PARTNER)
            .header(
                "Disposition-Notification-Options",
                "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256",
            )
            .body(bytes::Bytes::from(body))
            .unwrap();
        let resp = self.loopback.exchange(request).await.expect("mounted");
        // openssl verifies the RSASSA-PSS MDN (CMS: PKCS7_verify knows no PSS).
        let content_type = resp.headers()["content-type"].to_str().unwrap().to_string();
        write_eml(&self.dir, "mdn.eml", &content_type, resp.body());
        let report = openssl(
            &self.dir,
            &[
                "cms", "-verify", "-in", "mdn.eml", "-CAfile", "ca.pem", "-purpose", "any",
            ],
        );
        report_field(&String::from_utf8_lossy(&report), "Disposition").expect("Disposition")
    }
}

const RSA_PSS_256: &[&str] = &[
    "-signer",
    "cert.pem",
    "-inkey",
    "key.pem",
    "-md",
    "sha256",
    "-keyopt",
    "rsa_padding_mode:pss",
];
const OAEP_256: &[&str] = &[
    "-recip",
    "receiver.pem",
    "-keyopt",
    "rsa_padding_mode:oaep",
    "-keyopt",
    "rsa_oaep_md:sha256",
    "-keyopt",
    "rsa_mgf1_md:sha256",
];

#[tokio::test]
#[ignore = "requires an openssl binary; run with --ignored"]
async fn bdew_as2_accepts_every_rzue_algorithm_openssl_produces() {
    let oracle = bdew_oracle("bdew-accepts");
    let cases: [(&str, &[&str], &[&str]); 3] = [
        ("PSS-256, OAEP-256", RSA_PSS_256, OAEP_256),
        (
            "PSS-512, OAEP-512",
            &[
                "-signer",
                "cert.pem",
                "-inkey",
                "key.pem",
                "-md",
                "sha512",
                "-keyopt",
                "rsa_padding_mode:pss",
                "-keyopt",
                "rsa_mgf1_md:sha512",
            ],
            &[
                "-recip",
                "receiver.pem",
                "-keyopt",
                "rsa_padding_mode:oaep",
                "-keyopt",
                "rsa_oaep_md:sha512",
                "-keyopt",
                "rsa_mgf1_md:sha512",
            ],
        ),
        (
            "ECDSA, ECDH brainpoolP256r1",
            &[
                "-signer",
                "ec-cert.pem",
                "-inkey",
                "ec-key.pem",
                "-md",
                "sha256",
            ],
            &["-recip", "receiver-ec.pem", "-keyopt", "ecdh_kdf_md:sha256"],
        ),
    ];
    let mut n = 0;
    for (label, sign, encrypt) in cases {
        let (content_type, body) = oracle.sealed(sign, encrypt);
        for (encoding, content_type, body) in both_encodings(&content_type, body) {
            let disposition = oracle
                .post(&format!("bdew-{n}@test"), (content_type, body))
                .await;
            assert!(
                disposition.ends_with("; processed"),
                "{label} {encoding}: {disposition}"
            );
            assert_eq!(oracle.delivered.lock().unwrap()[n].2, PAYLOAD, "{label}");
            n += 1;
        }
    }
    let _ = std::fs::remove_dir_all(&oracle.dir);
}

#[tokio::test]
#[ignore = "requires an openssl binary; run with --ignored"]
async fn bdew_as2_refuses_a_pkcs1_signature_and_a_pkcs1_key_transport() {
    let oracle = bdew_oracle("bdew-refuses");
    let pkcs1_sign: &[&str] = &["-signer", "cert.pem", "-inkey", "key.pem", "-md", "sha256"];
    let pkcs1_transport: &[&str] = &["-recip", "receiver.pem"];
    for (i, (label, sign, encrypt)) in [
        ("PKCS#1 v1.5 signature", pkcs1_sign, OAEP_256),
        ("PKCS#1 v1.5 key transport", RSA_PSS_256, pkcs1_transport),
    ]
    .into_iter()
    .enumerate()
    {
        let disposition = oracle
            .post(
                &format!("bdew-refused-{i}@test"),
                oracle.sealed(sign, encrypt),
            )
            .await;
        assert!(
            disposition.ends_with("processed/error: insufficient-message-security"),
            "{label}: {disposition}"
        );
    }
    assert!(oracle.delivered.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&oracle.dir);
}

#[tokio::test]
#[ignore = "requires an openssl binary; run with --ignored"]
async fn openssl_opens_and_verifies_what_bdew_as2_sends() {
    let oracle = bdew_oracle("bdew-sends");
    // The receiver is asx too; capture the request it gets.
    oracle
        .sender
        .send(
            asx::as2::Message::to(
                &oracle.to_receiver,
                asx::Payload::new(PAYLOAD.to_vec(), "application/edifact"),
            )
            .message_id("bdew-out@test"),
        )
        .await
        .expect("verified MDN");
    let request = oracle.loopback.last_request().expect("a request");
    let content_type = request.headers()["content-type"]
        .to_str()
        .unwrap()
        .to_string();
    let signed = openssl_decrypts(
        &oracle.dir,
        "cms",
        (&content_type, request.body()),
        ("receiver.pem", "receiver-key.pem"),
    );
    std::fs::write(oracle.dir.join("signed.eml"), &signed).expect("signed");
    let entity = openssl_verifies(&oracle.dir, "cms", "signed.eml", "ca.pem");
    assert_eq!(payload_of(&entity), PAYLOAD);
    let printed = openssl(
        &oracle.dir,
        &[
            "cms", "-cmsout", "-print", "-inform", "DER", "-in", "sent.der",
        ],
    );
    let printed = String::from_utf8_lossy(&printed);
    assert!(
        printed.contains("id-smime-ct-authEnvelopedData"),
        "{printed}"
    );
    assert!(printed.contains("aes-128-gcm"), "{printed}");
    assert!(printed.contains("rsaesOaep"), "{printed}");
    let _ = std::fs::remove_dir_all(&oracle.dir);
}
