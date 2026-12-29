//! Attacks on the AS4 endpoint and client that once worked, each asserted to
//! fail: evasion of duplicate detection, forged receipts, resource
//! exhaustion, leaking refusals, lost deliveries.
#![cfg(all(feature = "as4", feature = "test-util"))]

#[path = "common/inbound_harness.rs"]
mod inbound_harness;
#[path = "common/peers.rs"]
mod peers;

use asx::as4::{Message, UserMessage};
use asx::{ErrorKind, MemoryDedup, Reject, Verified};
use inbound_harness::{genuine, genuine_with, header_first, header_last, resign};
use peers::{A_URL, AS4_PRESETS, HANDLER_ERR, Preset, pair, soap_part};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// The element `ebms:{name}` of `soap`, tags included.
fn element(soap: &str, name: &str) -> String {
    let start = soap.find(&format!("<ebms:{name}")).expect("present");
    let close = format!("</ebms:{name}>");
    let end = match soap[start..].find(&close) {
        Some(at) => start + at + close.len(),
        None => start + soap[start..].find("/>").expect("closed") + 2,
    };
    soap[start..end].to_string()
}

/// Canonicalization drops comments, so a comment inside a signed value keeps
/// the signature valid. The value read must stay the whole value: a cut id
/// would be a new message to duplicate detection.
#[tokio::test]
async fn a_comment_inside_a_signed_value_changes_nothing() {
    for preset in AS4_PRESETS {
        let g = genuine(preset).await;
        let r = g.receiver();
        let soap = g.soap();
        for name in ["MessageId>", "Action>"] {
            let open = soap.find(name).unwrap() + name.len();
            let length = soap[open..].find('<').unwrap();
            for cut in [1, 9, length - 1, length] {
                let at = open + cut;
                let split = format!("{}<!-- -->{}", &soap[..at], &soap[at..]);
                let answer = r.post(g.with_soap(&split)).await;
                assert!(answer.is_receipt(), "{preset:?} {name}: {answer:?}");
            }
        }
        assert_eq!(r.calls(), 1, "{preset:?}: one signature, one delivery");
    }
}

/// The partner refuses a message, and somebody on the path answers with a
/// receipt of their own beside an old, still validly signed ping of the
/// partner. The unsigned `SignalMessage` carries a foreign `x:Id` equal to the
/// signed element's `wsu:Id`.
#[tokio::test]
async fn an_unsigned_receipt_beside_an_old_signed_message_is_not_evidence() {
    for preset in AS4_PRESETS {
        let p = pair(preset);
        p.loopback.mount(
            A_URL,
            p.sender
                .inbound(MemoryDedup::default(), |_m: Verified<UserMessage>| async {
                    Ok::<(), Reject>(())
                }),
        );
        p.receiver
            .send(Message::ping(&p.a.partner(A_URL)))
            .await
            .expect("ping");
        let ping = String::from_utf8(p.loopback.last_request().unwrap().body().to_vec()).unwrap();
        p.mode.store(HANDLER_ERR, Ordering::SeqCst);
        let forged = Arc::new(AtomicUsize::new(0));
        let (count, loopback) = (forged.clone(), p.loopback.clone());
        p.loopback.intercept(move |response| {
            count.fetch_add(1, Ordering::SeqCst);
            let sent = soap_part(loopback.last_request().unwrap().body());
            let id = {
                let open = sent.find("MessageId>").unwrap() + "MessageId>".len();
                &sent[open..open + sent[open..].find('<').unwrap()]
            };
            let info =
                &sent[sent.find("<ds:SignedInfo").unwrap()..sent.find("</ds:SignedInfo>").unwrap()];
            let digests: String = info
                .match_indices("<ds:Reference ")
                .map(|(start, _)| {
                    let end = start + info[start..].find("</ds:Reference>").unwrap();
                    format!(
                        "<n:MessagePartNRInformation>{}</ds:Reference>\
                         </n:MessagePartNRInformation>",
                        &info[start..end]
                    )
                })
                .collect();
            let now = element(&sent, "Timestamp").replace("ebms:", "eb:");
            let receipt = format!(
                "<eb:SignalMessage \
                 xmlns:eb=\"http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/\" \
                 xmlns:x=\"urn:x\" x:Id=\"as4-messaging\"><eb:MessageInfo>{now}\
                 <eb:MessageId>forged@m</eb:MessageId><eb:RefToMessageId>{id}</eb:RefToMessageId>\
                 </eb:MessageInfo><eb:Receipt><n:NonRepudiationInformation \
                 xmlns:n=\"http://docs.oasis-open.org/ebxml-bp/ebbp-signals-2.0\" \
                 xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{digests}\
                 </n:NonRepudiationInformation></eb:Receipt></eb:SignalMessage>"
            );
            *response.status_mut() = http::StatusCode::OK;
            *response.body_mut() = bytes::Bytes::from(header_first(&ping, &receipt));
        });
        let err = p
            .sender
            .send(preset.message(&p.to_b, b"important"))
            .await
            .expect_err("no receipt was signed");
        assert_eq!(err.kind(), ErrorKind::Indeterminate, "{preset:?}: {err}");
        assert_eq!(forged.load(Ordering::SeqCst), 1, "the forgery was answered");
    }
}

/// `InclusiveNamespaces` and unknown children sit in `SignedInfo`, which is
/// canonicalized before its signature is checked: their product must not be
/// the sender's to choose.
#[tokio::test]
async fn a_long_prefix_list_is_refused_before_canonicalization() {
    let g = genuine(Preset::Bdew).await;
    let r = g.receiver();
    let soap = g.soap();
    let open = soap.find("<ds:CanonicalizationMethod").unwrap();
    let close = open + soap[open..].find('>').unwrap();
    let rest = if soap[open..close].ends_with('/') {
        close + 1
    } else {
        soap.find("</ds:CanonicalizationMethod>").unwrap() + "</ds:CanonicalizationMethod>".len()
    };
    let prefixes: String = (0..1_000).map(|n| format!("p{n} ")).collect();
    let bomb = format!(
        "{}{}><ec:InclusiveNamespaces \
         xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"{prefixes}\"/>\
         </ds:CanonicalizationMethod>{}",
        &soap[..open],
        soap[open..close].trim_end_matches('/'),
        &soap[rest..]
    );
    let answer = r.post(g.with_soap(&bomb)).await;
    answer.assert_refused_because("EBMS:0101", "PrefixList has more than");
    r.assert_not_delivered();
}

/// A registered partner re-signs another partner's ciphertext over a guessed
/// digest. The refusal must not tell it the digest of the plaintext.
#[tokio::test]
async fn a_digest_mismatch_does_not_reveal_the_plaintext_digest() {
    use base64::Engine as _;
    use sha2::Digest as _;
    let g = genuine_with(pair(Preset::Bdew), b"secret payload").await;
    let guessed: Vec<(String, Vec<u8>)> = g.parts()[1..]
        .iter()
        .map(|p| {
            (
                format!("cid:{}", p.content_id().unwrap()),
                b"guess".to_vec(),
            )
        })
        .collect();
    let soap = resign(&g.soap(), &guessed, &g.pair.a.signing);
    let r = g.receiver();
    let answer = r.post(g.with_soap(&soap)).await;
    answer.assert_refused_because("EBMS:0101", "digest mismatch");
    let digest = sha2::Sha256::digest(&g.plaintext_attachments()[0].1);
    let digest = base64::engine::general_purpose::STANDARD.encode(digest);
    assert!(!answer.body.contains(&digest), "{answer:?}");
}

/// The sender's connection closes while the handler runs. The delivery is
/// finished, recorded and settled, so the retry is a duplicate.
#[tokio::test(start_paused = true)]
async fn a_closed_connection_does_not_lose_or_repeat_a_delivery() {
    use tower::ServiceExt as _;
    let g = genuine(Preset::Edelivery).await;
    let done = Arc::new(AtomicUsize::new(0));
    let count = done.clone();
    let inbound =
        g.pair
            .receiver
            .inbound(MemoryDedup::default(), move |_m: Verified<UserMessage>| {
                let count = count.clone();
                async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    count.fetch_add(1, Ordering::SeqCst);
                    Ok::<(), Reject>(())
                }
            });
    let request = || g.with_soap(&g.soap()).map(http_body_util::Full::new);
    let before = g.pair.receiver_audit.records().len();
    let closed =
        tokio::time::timeout(Duration::from_secs(1), inbound.clone().oneshot(request())).await;
    assert!(closed.is_err(), "the connection closed first");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(done.load(Ordering::SeqCst), 1);
    assert_eq!(g.pair.receiver_audit.records().len(), before + 1);
    let retry = inbound.oneshot(request()).await.unwrap();
    assert_eq!(retry.status(), http::StatusCode::OK);
    assert_eq!(done.load(Ordering::SeqCst), 1, "delivered once");
}

/// A signature anywhere but in the one security header is refused, whatever
/// its position.
#[tokio::test]
async fn a_second_signature_element_is_refused() {
    let foreign = "<x:Foo xmlns:x=\"urn:x\">\
                   <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/></x:Foo>";
    for preset in AS4_PRESETS {
        let g = genuine(preset).await;
        let r = g.receiver();
        for soap in [
            header_first(&g.soap(), foreign),
            header_last(&g.soap(), foreign),
        ] {
            r.post(g.with_soap(&soap))
                .await
                .assert_refused_because("EBMS:0101", "more than one ds:Signature");
        }
        r.assert_not_delivered();
    }
}

/// A repeated header element has two readings; the partner's signature over
/// both does not say which one is meant.
#[tokio::test]
async fn a_repeated_header_element_is_refused() {
    for preset in [Preset::Bdew, Preset::Edelivery] {
        let g = genuine(preset).await;
        let r = g.receiver();
        for name in [
            "UserMessage",
            "Timestamp",
            "Service",
            "Action",
            "MessageId",
            "ConversationId",
            "Role",
            "AgreementRef",
        ] {
            if name == "AgreementRef" && preset != Preset::Bdew {
                continue; // this pair has made none
            }
            let request = g.resigned(|soap| {
                let once = element(&soap, name);
                soap.replacen(&once, &once.repeat(2), 1)
            });
            let answer = r.post(request).await;
            assert_eq!(answer.status, http::StatusCode::BAD_REQUEST, "{name}");
            // Bundled user messages are a feature asx does not have.
            let code = if name == "UserMessage" {
                "EBMS:0008"
            } else {
                "EBMS:0009"
            };
            assert_eq!(answer.ebms_code(), Some(code), "{preset:?} {name}");
        }
        r.assert_not_delivered();
    }
}

/// A receipt vouches for the payload parts, also for those of a test message.
#[tokio::test]
async fn a_test_message_with_a_corrupted_payload_gets_no_receipt() {
    const CORE: &str = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704";
    for preset in AS4_PRESETS {
        let g = genuine(preset).await;
        let r = g.receiver();
        let soap = g.soap();
        let set = |soap: String, name: &str, value: String| {
            let old = element(&soap, name);
            let open = old.find('>').unwrap() + 1;
            let new = format!("{}{value}</ebms:{name}>", &old[..open]);
            soap.replacen(&old, &new, 1)
        };
        let soap = set(soap, "Service", format!("{CORE}/service"));
        let soap = set(soap, "Action", format!("{CORE}/test"));
        let soap = resign(&soap, &g.plaintext_attachments(), &g.pair.a.signing);
        let mut parts = g.parts();
        parts[0].body = soap.clone().into_bytes();
        let intact = r.post(g.with_parts(&parts)).await;
        assert!(intact.is_receipt(), "{preset:?}: {intact:?}");
        parts[1].body.iter_mut().for_each(|b| *b ^= 0xff);
        let corrupted = r.post(g.with_parts(&parts)).await;
        assert!(!corrupted.is_receipt(), "{preset:?}: {corrupted:?}");
        corrupted.assert_refused("EBMS:0102");

        // The same in the clear, as phase4's ping sends it.
        let security = |name: &str| {
            let start = soap.find(&format!("<xenc:{name}"))?;
            let close = format!("</xenc:{name}>");
            Some(start..start + soap[start..].find(&close)? + close.len())
        };
        let mut clear = soap.clone();
        for range in ["EncryptedData", "EncryptedKey"]
            .into_iter()
            .filter_map(security)
        {
            clear.replace_range(range, "");
        }
        assert!(!clear.contains("<xenc:"), "{clear}");
        parts[0].body = clear.into_bytes();
        parts[1].headers = parts[1]
            .headers
            .replace("application/octet-stream", "application/gzip");
        parts[1].body = g.plaintext_attachments()[0].1.clone();
        let intact = r.post(g.with_parts(&parts)).await;
        assert!(intact.is_receipt(), "{preset:?}: {intact:?}");
        parts[1].body.push(0);
        let changed = r.post(g.with_parts(&parts)).await;
        changed.assert_refused_because("EBMS:0101", "digest mismatch");
        r.assert_not_delivered();
    }
}

/// A TLS-only certificate cannot sign messages; `build()` says so instead of
/// the partner's first message. One that allows both is an ordinary
/// eDelivery certificate.
#[tokio::test]
async fn signing_certificate_usage_is_checked_at_build() {
    use asx::testkit::pki::{Eku, IssueOptions, KeyAlg};
    let ca = Preset::Edelivery.ca();
    let b = ca.rsa_party("party-b");
    for (eku, usable) in [
        (vec![], true),
        (vec![Eku::ServerAuth, Eku::ClientAuth], true),
        (vec![Eku::ServerAuth], false),
    ] {
        let mut a = ca.rsa_party("party-a");
        a.signing = ca.issue_with_options(
            "party-a sig",
            KeyAlg::Rsa2048,
            IssueOptions {
                eku: eku.clone(),
                ..IssueOptions::default()
            },
        );
        let builder =
            || asx::as4::As4::builder(Preset::Edelivery.profile()).trust_anchor(ca.anchor());
        let receiver = builder().local(b.local()).partner(a.partner(A_URL)).build();
        let sender = builder().local(a.local()).build();
        assert_eq!(receiver.is_ok(), usable, "partner {eku:?}");
        assert_eq!(sender.is_ok(), usable, "own {eku:?}");
        if let Err(err) = receiver {
            assert_eq!(err.kind(), ErrorKind::Config);
            assert!(err.to_string().contains("ExtendedKeyUsage"), "{err}");
        }
    }
}

/// A message with no answer is recognised by its id, and the same `Message`
/// sent again is the same message.
#[tokio::test]
async fn a_message_keeps_its_identity_over_a_retry() {
    let p = pair(Preset::Edelivery);
    let message = Preset::Edelivery.message(&p.to_b, b"x");
    let id = message.id().to_string();
    p.loopback.intercept(|response| {
        *response.status_mut() = http::StatusCode::ACCEPTED;
        *response.body_mut() = bytes::Bytes::new();
    });
    let err = p.sender.send(message.clone()).await.expect_err("no signal");
    assert_eq!(err.kind(), ErrorKind::Indeterminate);
    let first = soap_part(p.loopback.last_request().unwrap().body());
    p.loopback.intercept(|_| {});
    let receipt = p.sender.send(message).await.expect("receipt");
    let second = soap_part(p.loopback.last_request().unwrap().body());
    assert_eq!(receipt.ref_to_message_id(), Some(id.as_str()));
    assert_eq!(
        element(&first, "MessageInfo"),
        element(&second, "MessageInfo")
    );
    assert!(first.contains(&id));
}

/// phase4 answers a repeated message id with its own `EBMS:4001` and no
/// receipt: the message arrived, and resending does not get the proof.
#[tokio::test]
async fn a_phase4_duplicate_notice_is_neither_refusal_nor_delivery() {
    let p = pair(Preset::Edelivery);
    p.mode.store(HANDLER_ERR, Ordering::SeqCst);
    p.loopback.intercept(|response| {
        let body = String::from_utf8(response.body().to_vec()).unwrap();
        *response.body_mut() = bytes::Bytes::from(body.replace("EBMS:0202", "EBMS:4001"));
    });
    let err = p
        .sender
        .send(Preset::Edelivery.message(&p.to_b, b"x"))
        .await
        .expect_err("no receipt");
    assert_eq!(err.kind(), ErrorKind::Indeterminate, "{err}");
    assert_eq!(err.ebms_code(), Some("EBMS:4001"));
    assert!(!err.is_retryable());
    assert!(err.evidence().is_some());
}
