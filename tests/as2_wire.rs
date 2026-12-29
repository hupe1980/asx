#![cfg(feature = "as2")]
//! The AS2 wire on exact octets, in both directions: what a conformant
//! partner sends that is not what asx sends, and what asx sends to it.

#[path = "common/as2_peers.rs"]
mod as2_peers;

use as2_peers::{
    A_ID, B_ID, B_URL, EDI, Pair, field, http_parts, pair, replace_with, sign_entity, sign_mdn,
    unsigned_mdn,
};
use asx::as2::PendingMdn;
use asx::testkit::trace::TraceCapture;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::x509::X509;
use sha2::Digest as _;

const PROCESSED: &str = "automatic-action/MDN-sent-automatically; processed";
const ENVELOPED: &str = "application/pkcs7-mime; smime-type=enveloped-data";
const COMPRESSED: &str = "application/pkcs7-mime; smime-type=compressed-data; name=smime.p7z";

/// Payloads whose octets an S/MIME reader could change.
const PAYLOADS: [&[u8]; 6] = [
    b"UNB+UNOC:3'\r\nUNH+1'\r\n",
    b"<a>\n <b/>\n</a>\n",
    b"ends in CR\r",
    b"\r\n\r\n",
    b"mixed\r\nline\nends\r",
    b"\x00\xff\r\n--\n",
];

fn cert(pair: &asx::testkit::pki::TestKey) -> X509 {
    X509::from_pem(&pair.cert_pem).expect("cert")
}

/// `entity` encrypted to `b`: the DER `EnvelopedData`.
fn encrypt(p: &Pair, entity: &[u8]) -> Vec<u8> {
    let mut to = openssl::stack::Stack::new().unwrap();
    to.push(cert(&p.b.encryption)).unwrap();
    let cipher = openssl::symm::Cipher::aes_256_cbc();
    Pkcs7::encrypt(&to, entity, cipher, Pkcs7Flags::BINARY)
        .and_then(|cms| cms.to_der())
        .expect("encrypt")
}

/// POST `body` to `b` as partner `a`; the MDN's disposition and MIC.
async fn post(p: &Pair, content_type: &str, body: Vec<u8>) -> (String, Option<String>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static IDS: AtomicUsize = AtomicUsize::new(0);
    let id = IDS.fetch_add(1, Ordering::SeqCst);
    let request = http::Request::post(B_URL)
        .header("AS2-Version", "1.1")
        .header("AS2-From", A_ID)
        .header("AS2-To", B_ID)
        .header("Message-ID", format!("<wire-{id}@test>"))
        .header("Content-Type", content_type)
        .header("Disposition-Notification-To", A_ID)
        .body(Bytes::from(body))
        .unwrap();
    let resp = p.loopback.exchange(request).await.expect("mounted");
    let disposition = field(resp.body(), "Disposition").expect("an MDN");
    let disposition = disposition.split_once("; ").expect("an action").1;
    (
        disposition.to_string(),
        field(resp.body(), "Received-Content-MIC"),
    )
}

fn mic(entity: &[u8]) -> Option<String> {
    Some(format!(
        "{}, sha-256",
        STANDARD.encode(sha2::Sha256::digest(entity))
    ))
}

/// RFC 4130 §2.1, §5.2.1: the HTTP headers are the MIME entity's headers, so
/// the HTTP body starts with its content: CMS octets, not another header
/// block. The same holds for the MDN in the response.
#[tokio::test]
async fn an_http_body_is_the_content_of_the_entity_its_headers_describe() {
    let p = pair();
    p.loopback.intercept(|resp| {
        let content_type = resp.headers()["content-type"].to_str().unwrap();
        let boundary = content_type.split("boundary=").nth(1).unwrap();
        let open = format!("--{}\r\n", boundary.trim_matches('"'));
        assert!(resp.body().starts_with(open.as_bytes()), "{content_type}");
        assert!(content_type.contains("protocol=\"application/pkcs7-signature\""));
        let text = String::from_utf8_lossy(resp.body());
        assert!(text.contains("\r\nContent-Type: application/pkcs7-signature;"));
    });
    p.sender.send(p.message(b"ISA*00*~")).await.expect("sent");
    let request = p.loopback.last_request().unwrap();
    let content_type = request.headers()["content-type"].to_str().unwrap();
    assert!(content_type.starts_with(ENVELOPED), "{content_type}");
    // RFC 4130 §5.2.1: no transfer encoding over HTTP.
    assert!(request.headers().get("content-transfer-encoding").is_none());
    openssl::cms::CmsContentInfo::from_der(request.body()).expect("the body is CMS DER");
}

/// A CMS body is accepted as DER, as base64 with and without the header that
/// says so, and with the entity's headers repeated in the body.
#[tokio::test]
async fn an_encrypted_body_is_accepted_in_every_encoding() {
    let p = pair();
    let entity = b"Content-Type: application/edi-x12\r\n\r\nISA*00*~";
    let der = encrypt(&p, &sign_entity(&p.a.signing, entity));
    let base64 = STANDARD.encode(&der).into_bytes();
    let folded = base64.chunks(64).collect::<Vec<_>>().join(&b"\r\n"[..]);
    let mut repeated = format!("MIME-Version: 1.0\nContent-Type: {ENVELOPED}\n\n").into_bytes();
    repeated.extend_from_slice(&folded);
    for (name, body) in [
        ("DER", der),
        ("base64", base64),
        ("folded base64", folded),
        ("repeated headers", repeated),
    ] {
        // Without `smime-type`, which partners omit, the CMS type decides.
        for content_type in [ENVELOPED, "application/x-pkcs7-mime; name=smime.p7m"] {
            let answer = post(&p, content_type, body.clone()).await;
            assert_eq!(answer, ("processed".into(), mic(entity)), "{name}");
        }
    }
}

#[tokio::test]
async fn every_payload_round_trips_octet_for_octet() {
    let p = pair();
    for (i, payload) in PAYLOADS.into_iter().enumerate() {
        p.sender
            .send(p.message(payload))
            .await
            .unwrap_or_else(|err| panic!("{payload:?}: {err}"));
        assert_eq!(p.delivered.lock().unwrap()[i].2, payload);
    }
}

/// RFC 4130 §7.3.1: signature and MIC cover the octets sent. A partner may
/// sign LF content under CRLF delimiter lines, or the reverse.
#[tokio::test]
async fn a_partners_signed_octets_are_never_canonicalized() {
    let p = pair();
    for (i, payload) in PAYLOADS.into_iter().enumerate() {
        let mut entity =
            b"Content-Type: application/xml\r\nContent-Transfer-Encoding: binary\r\n\r\n".to_vec();
        entity.extend_from_slice(payload);
        // OpenSSL frames with LF; a byte-exact signer frames with CRLF.
        let lf = sign_entity(&p.a.signing, &entity);
        let (content_type, body) = http_parts(&lf);
        let at = body
            .windows(entity.len())
            .position(|w| w == entity)
            .expect("the entity");
        let crlf = |text: &[u8]| {
            String::from_utf8(text.to_vec())
                .unwrap()
                .replace('\n', "\r\n")
        };
        let mut framed = format!("Content-Type: {content_type}\r\n\r\n").into_bytes();
        framed.extend_from_slice(crlf(&body[..at]).as_bytes());
        framed.extend_from_slice(&entity);
        framed.extend_from_slice(crlf(&body[at + entity.len()..]).as_bytes());
        for (n, signed) in [lf, framed].into_iter().enumerate() {
            let answer = post(&p, ENVELOPED, encrypt(&p, &signed)).await;
            assert_eq!(answer, ("processed".into(), mic(&entity)), "{payload:?}");
            assert_eq!(p.delivered.lock().unwrap()[2 * i + n].2, payload);
        }
    }
}

/// `application/pkcs7-mime; smime-type=signed-data`: the content is inside
/// the CMS structure.
#[tokio::test]
async fn an_opaque_signature_is_accepted_in_der_and_base64() {
    let p = pair();
    let entity = b"Content-Type: application/xml\r\n\r\n<a>\n</a>";
    let key = openssl::pkey::PKey::private_key_from_pem(&p.a.signing.key_pem).unwrap();
    let der = Pkcs7::sign(
        &cert(&p.a.signing),
        &key,
        &openssl::stack::Stack::new().unwrap(),
        entity,
        Pkcs7Flags::BINARY,
    )
    .and_then(|cms| cms.to_der())
    .expect("sign");
    for (encoding, body) in [
        ("binary", der.clone()),
        ("base64", STANDARD.encode(&der).into_bytes()),
    ] {
        let mut signed = format!(
            "Content-Type: application/pkcs7-mime; smime-type=signed-data\r\n\
             Content-Transfer-Encoding: {encoding}\r\n\r\n"
        )
        .into_bytes();
        signed.extend_from_slice(&body);
        let answer = post(&p, ENVELOPED, encrypt(&p, &signed)).await;
        assert_eq!(answer, ("processed".into(), mic(entity)), "{encoding}");
    }
    assert_eq!(p.delivered.lock().unwrap()[0].2, b"<a>\n</a>");
}

/// A `CompressedData` entity of `content`.
fn compress(content: &[u8]) -> Vec<u8> {
    let cms = asx::__fuzz::compress_cms_zlib(content, 6).expect("compress");
    let mut entity =
        format!("Content-Type: {COMPRESSED}\r\nContent-Transfer-Encoding: base64\r\n\r\n")
            .into_bytes();
    entity.extend_from_slice(STANDARD.encode(cms).as_bytes());
    entity
}

/// RFC 5402 §3: a receiver MUST support compression before and after signing;
/// a sender MUST NOT do both. §4.1: the MIC covers the signed data.
#[tokio::test]
async fn compression_is_read_before_or_after_signing_but_not_both() {
    let p = pair();
    let document = b"Content-Type: application/edi-x12\r\n\r\nISA*00*~";
    let sign = |entity: &[u8]| sign_entity(&p.a.signing, entity);

    let after = compress(&sign(document));
    let answer = post(&p, ENVELOPED, encrypt(&p, &after)).await;
    assert_eq!(answer, ("processed".into(), mic(document)));

    let before = compress(document);
    let answer = post(&p, ENVELOPED, encrypt(&p, &sign(&before))).await;
    assert_eq!(answer, ("processed".into(), mic(&before)));
    for delivered in p.delivered.lock().unwrap().iter() {
        assert_eq!(
            (delivered.2.as_slice(), delivered.3.as_str()),
            (&b"ISA*00*~"[..], EDI)
        );
    }

    // RFC 5402 §5: `decompression-failed`, once the signature has verified;
    // before that a CBC envelope has the one answer.
    for (bad, expected) in [
        (compress(&sign(&before)), "decompression-failed"),
        (
            format!("Content-Type: {COMPRESSED}\r\n\r\nMAA=").into_bytes(),
            "decryption-failed",
        ),
        (compress(document), "decryption-failed"),
    ] {
        let (disposition, mic) = post(&p, ENVELOPED, encrypt(&p, &bad)).await;
        assert_eq!(disposition, format!("processed/error: {expected}"));
        assert_eq!(mic, None);
    }
    assert_eq!(p.delivered.lock().unwrap().len(), 2);
}

/// Send, with the genuine MDN replaced by `shape(message id, MIC)`, signed.
async fn answered_with(
    shape: impl Fn(&str, &str) -> Vec<u8> + Send + Sync + 'static,
) -> Result<asx::Verified<asx::Receipt>, asx::Error> {
    let p = pair();
    let signer = p.b.signing.clone();
    p.loopback.intercept(move |resp| {
        let get = |name| field(resp.body(), name).expect("a genuine MDN");
        let mdn = shape(&get("Original-Message-ID"), &get("Received-Content-MIC"));
        replace_with(resp, sign_entity(&signer, &mdn));
    });
    p.sender.send(p.message(b"ISA*00*~")).await
}

/// Older implementations write `sha256` for `sha-256` (RFC 5751 §3.4.3.2).
#[tokio::test]
async fn an_mdn_may_spell_the_mic_algorithm_without_a_hyphen() {
    answered_with(|id, mic| {
        let mic = mic.replace("sha-256", "sha256");
        unsigned_mdn(id, PROCESSED, Some(&mic))
    })
    .await
    .expect("the same algorithm");
    answered_with(|id, mic| {
        let mic = mic.replace("sha-256", "sha512");
        unsigned_mdn(id, PROCESSED, Some(&mic))
    })
    .await
    .expect_err("another algorithm");
}

/// RFC 3798 §3.1 lets `Error`, `Failure` and `Warning` repeat.
#[tokio::test]
async fn an_mdn_may_repeat_its_text_fields() {
    let with = |extra: &'static str| {
        answered_with(move |id, mic| {
            let mdn = unsigned_mdn(id, PROCESSED, Some(mic));
            let mdn = String::from_utf8(mdn).unwrap();
            mdn.replacen("Disposition:", &format!("{extra}Disposition:"), 1)
                .into_bytes()
        })
    };
    with("Warning: one\r\nWarning: two\r\nError: a\r\nError: b\r\n")
        .await
        .expect("repeatable fields");
    let err = with("Disposition: automatic-action/MDN-sent-automatically; failed\r\n")
        .await
        .expect_err("two verdicts");
    assert_eq!(err.kind(), asx::ErrorKind::Indeterminate);
}

/// `lookup_key` reads the MDN as `verify_async_mdn` does: folded fields,
/// encoded parts, and only the machine-readable part.
#[test]
fn lookup_key_reads_the_notification_part() {
    let key = |entity: &[u8]| {
        let (content_type, body) = http_parts(entity);
        let request = http::Request::post("https://a.example/mdn")
            .header("Content-Type", content_type)
            .body(Bytes::from(body))
            .unwrap();
        PendingMdn::lookup_key(&request)
    };
    let id = "a-long-id@example.org";
    let mdn = String::from_utf8(unsigned_mdn(&format!("<{id}>"), PROCESSED, None)).unwrap();
    let field = format!("Original-Message-ID: <{id}>");
    let signer = asx::testkit::pki::TestKey::self_signed("mdn", asx::testkit::pki::KeyAlg::Rsa2048);
    let folded = mdn.replace(&field, &format!("Original-Message-ID:\r\n <{id}>"));
    let (head, notification) = mdn.split_once("disposition-notification\r\n\r\n").unwrap();
    let (notification, tail) = notification.split_once("\r\n--").unwrap();
    let encoded = format!(
        "{head}disposition-notification\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--{tail}",
        STANDARD.encode(notification)
    );
    for good in [&mdn, &folded, &encoded] {
        assert_eq!(key(good.as_bytes()).as_deref(), Some(id), "{good}");
        let signed = sign_entity(&signer, good.as_bytes());
        assert_eq!(key(&signed).as_deref(), Some(id), "signed {good}");
    }
    // The text part names another message: it is not the MDN's word.
    let quoted = mdn.replace("A test MDN.", "Original-Message-ID: <other@example.org>");
    assert_eq!(key(quoted.as_bytes()).as_deref(), Some(id));
    let twice = mdn.replace(&field, &format!("{field}\r\nOriginal-Message-ID: <b@c>"));
    let empty = mdn.replace(&field, "Original-Message-ID: <>");
    for bad in [&twice, &empty] {
        assert_eq!(key(bad.as_bytes()), None, "{bad}");
    }
    assert_eq!(key(b"Content-Type: text/plain\r\n\r\nhello"), None);
}

/// The fields of the `asx.send` spans `run` closes.
async fn send_spans<T>(run: impl Future<Output = T>) -> (T, Vec<(String, Option<String>)>) {
    let capture = TraceCapture::new();
    let result = {
        let _guard = capture.set_default();
        run.await
    };
    let spans = capture.spans_named("asx.send");
    let get = |span: &asx::testkit::trace::CapturedSpan, name: &str| span.fields.get(name).cloned();
    let fields = spans
        .iter()
        .map(|s| (get(s, "outcome").unwrap_or_default(), get(s, "error.kind")))
        .collect();
    (result, fields)
}

/// `asx.send` names what the caller gets: a leg awaiting its asynchronous
/// MDN is `sent`, and `error.kind` is the kind of the returned error.
#[tokio::test]
async fn a_send_span_reports_the_outcome_the_caller_gets() {
    let p = pair();
    let url = "https://a.example/mdn";
    let (sent, spans) = send_spans(p.sender.send_async_mdn(p.message(b"x"), url)).await;
    sent.expect("sent");
    assert_eq!(spans, [("sent".to_string(), None)]);
    let (_, spans) = send_spans(p.sender.send(p.message(b"x"))).await;
    assert_eq!(spans, [("delivered".to_string(), None)]);

    let kind = |outcome: &str| [(outcome.to_string(), Some(outcome.to_string()))];
    let signer = p.b.signing.clone();
    p.loopback.intercept(move |resp| {
        let id = field(resp.body(), "Original-Message-ID").unwrap();
        let failed = "automatic-action/MDN-sent-automatically; failed/failure: no";
        replace_with(resp, sign_mdn(&signer, &id, failed, None));
    });
    let (result, spans) = send_spans(p.sender.send(p.message(b"x"))).await;
    assert_eq!(result.unwrap_err().kind(), asx::ErrorKind::PartnerError);
    assert_eq!(spans, kind("partner_error"));

    p.loopback.clear_intercept();
    p.loopback.intercept(|resp| *resp.body_mut() = Bytes::new());
    let (result, spans) = send_spans(p.sender.send(p.message(b"x"))).await;
    assert_eq!(result.unwrap_err().kind(), asx::ErrorKind::Indeterminate);
    assert_eq!(spans, kind("indeterminate"));

    // Nobody answers there: `Transport`, for both ways to send.
    let nowhere =
        p.ca.as2_party("NOWHERE")
            .partner("https://nowhere.example/as2");
    let message = || asx::as2::Message::to(&nowhere, asx::Payload::new(b"x".to_vec(), EDI));
    let (result, spans) = send_spans(p.sender.send(message())).await;
    let expected = result.unwrap_err().kind();
    let (result, async_spans) = send_spans(p.sender.send_async_mdn(message(), url)).await;
    assert_eq!(result.unwrap_err().kind(), expected);
    assert_eq!(spans, async_spans);
    let name = match expected {
        asx::ErrorKind::Transport => "transport",
        _ => "indeterminate",
    };
    assert_eq!(spans, kind(name));
}

/// A key that refuses every operation.
#[derive(Debug)]
struct RefusingKey(asx::Certificate);

impl asx::Decrypter for RefusingKey {
    fn certificate(&self) -> &asx::Certificate {
        &self.0
    }

    fn decrypt<'a>(
        &'a self,
        _: asx::KeyOp<'a>,
    ) -> asx::BoxFuture<'a, Result<zeroize::Zeroizing<Vec<u8>>, asx::DecryptError>> {
        Box::pin(async { Err(asx::DecryptError::Failed("a padding error".into())) })
    }
}

/// A key that refuses its input looks to the partner like any undecryptable message;
/// the operator is told the cause.
#[tokio::test]
async fn a_failing_decrypter_is_warned_about_and_not_disclosed() {
    let p = pair();
    let receiver = asx::as2::As2::builder(asx::Profile::as2())
        .local(
            asx::LocalParty::new(B_ID)
                .signer(p.b.signing.key_pair())
                .decrypter(RefusingKey(p.b.encryption.certificate())),
        )
        .trust_anchor(p.ca.anchor())
        .partner(p.a.partner(as2_peers::A_URL))
        .http_client(p.loopback.clone())
        .build()
        .expect("receiver builds");
    let accept = |_: asx::Verified<asx::as2::Received>| async { Ok::<(), asx::Reject>(()) };
    p.loopback
        .mount(B_URL, receiver.inbound(asx::MemoryDedup::default(), accept));
    let entity = b"Content-Type: application/edi-x12\r\n\r\nISA*00*~";
    let body = encrypt(&p, &sign_entity(&p.a.signing, entity));
    let capture = TraceCapture::new();
    let (disposition, _) = {
        let _guard = capture.set_default();
        post(&p, ENVELOPED, body).await
    };
    assert_eq!(disposition, "processed/error: decryption-failed");
    let events = capture.events();
    let warned: Vec<_> = events
        .iter()
        .filter(|e| e.message() == "the decrypter failed")
        .collect();
    assert_eq!(warned.len(), 1);
    assert!(!warned[0].fields["error"].is_empty());
}

/// Partners' ids differ in octets a file name cannot carry; the key does not
/// merge them, and it is the one the dedup store claimed.
#[tokio::test]
async fn the_dedup_key_names_one_message_and_is_what_the_store_claimed() {
    use std::sync::{Arc, Mutex};
    let p = pair();
    let keys: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = keys.clone();
    p.loopback.mount(
        B_URL,
        p.receiver.inbound(
            as2_peers::SharedDedup(p.dedup.clone()),
            move |m: asx::Verified<asx::as2::Received>| {
                seen.lock().unwrap().push(m.dedup_key().to_string());
                async { Ok::<(), asx::Reject>(()) }
            },
        ),
    );
    for id in ["a.b@x", "a_b@x"] {
        p.sender.send(p.message(b"x").message_id(id)).await.unwrap();
    }
    let keys = keys.lock().unwrap().clone();
    assert_ne!(keys[0], keys[1]);
    for key in &keys {
        assert!(key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()));
        use asx::DedupStore as _;
        assert_eq!(p.dedup.claim(key).await.unwrap(), asx::Claim::Duplicate);
    }
}

/// The partner's connection closes while the handler runs. The delivery is
/// finished and settled, so the retry is a duplicate.
#[tokio::test(start_paused = true)]
async fn a_closed_connection_does_not_lose_or_repeat_a_delivery() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    let p = pair();
    let done = Arc::new(AtomicUsize::new(0));
    let count = done.clone();
    p.loopback.mount(
        B_URL,
        p.receiver.inbound(
            as2_peers::SharedDedup(p.dedup.clone()),
            move |_: asx::Verified<asx::as2::Received>| {
                let count = count.clone();
                async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    count.fetch_add(1, Ordering::SeqCst);
                    Ok::<(), asx::Reject>(())
                }
            },
        ),
    );
    let message = p.message(b"x");
    let closed = tokio::time::timeout(Duration::from_secs(1), p.sender.send(message.clone())).await;
    assert!(closed.is_err(), "the connection closed first");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(done.load(Ordering::SeqCst), 1);
    p.sender.send(message).await.expect("a duplicate");
    assert_eq!(done.load(Ordering::SeqCst), 1, "delivered once");
}
