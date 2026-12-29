//! One crafted message per ebMS3 error code asx answers with. The table is
//! the "What the sender is told" section of `site/content/docs/as4.md`.
#![cfg(all(feature = "as4", feature = "test-util"))]

#[path = "common/inbound_harness.rs"]
mod inbound_harness;
#[path = "common/peers.rs"]
mod peers;

use asx::__fuzz::Ebms;
use asx::as4::UserMessage;
use asx::testkit::pki::TestParty;
use asx::{MemoryDedup, Reject, Verified};
use inbound_harness::{Answer, Genuine, genuine_with, post};
use peers::{A_URL, B_URL, Preset, pair_with};

/// The code a sender reads and the message that provokes it. No wildcard: a
/// new `Ebms` does not compile until it has a row here and in [`ALL`].
async fn provoked(error: Ebms, g: &Genuine) -> (&'static str, Answer) {
    let refused = |request| async { g.receiver().post(request).await };
    match error {
        Ebms::ValueInconsistent => {
            let to = format!(">{}</ebms:PartyId>", g.pair.b.id);
            let other = format!(">{}</ebms:PartyId>", g.pair.a.id);
            (
                "EBMS:0003",
                refused(g.resigned(|s| s.replace(&to, &other))).await,
            )
        }
        Ebms::Other => ("EBMS:0004", handler(g, true).await),
        Ebms::MimeInconsistency => {
            let mut parts = g.parts();
            parts.push(parts[1].clone());
            ("EBMS:0007", refused(g.with_parts(&parts)).await)
        }
        Ebms::FeatureNotSupported => (
            "EBMS:0008",
            refused(g.mutated(|s| {
                s.replace("<ebms:UserMessage", "<ebms:SignalMessage")
                    .replace("</ebms:UserMessage>", "</ebms:SignalMessage>")
            }))
            .await,
        ),
        Ebms::InvalidHeader => (
            "EBMS:0009",
            refused(g.mutated(|s| {
                let action = element(&s, "Action");
                s.replace(&action, &action.repeat(2))
            }))
            .await,
        ),
        Ebms::ProcessingModeMismatch => (
            "EBMS:0010",
            refused(g.resigned(|s| {
                let agreed = element(&s, "AgreementRef");
                s.replace(&agreed, "<ebms:AgreementRef>urn:other</ebms:AgreementRef>")
            }))
            .await,
        ),
        Ebms::ExternalPayloadError => ("EBMS:0011", refused(g.with_parts(&g.parts()[..1])).await),
        Ebms::FailedAuthentication => (
            "EBMS:0101",
            refused(g.mutated(|s| {
                let action = element(&s, "ConversationId");
                s.replace(&action, &action.replace("</", "x</"))
            }))
            .await,
        ),
        Ebms::FailedDecryption => {
            let mut parts = g.parts();
            *parts[1].body.last_mut().expect("ciphertext") ^= 1;
            ("EBMS:0102", refused(g.with_parts(&parts)).await)
        }
        Ebms::PolicyNoncompliance => (
            "EBMS:0103",
            refused(g.mutated(|s| {
                ["xenc:EncryptedKey", "xenc:EncryptedData"]
                    .iter()
                    .fold(s, |s, name| without(&s, name))
            }))
            .await,
        ),
        Ebms::DeliveryFailure => ("EBMS:0202", handler(g, false).await),
        Ebms::DecompressionFailure => (
            "EBMS:0303",
            refused(g.resigned(|s| {
                s.replace(
                    "\"CompressionType\">application/gzip<",
                    "\"CompressionType\">application/zip<",
                )
            }))
            .await,
        ),
    }
}

const ALL: [Ebms; 12] = [
    Ebms::ValueInconsistent,
    Ebms::Other,
    Ebms::MimeInconsistency,
    Ebms::FeatureNotSupported,
    Ebms::InvalidHeader,
    Ebms::ProcessingModeMismatch,
    Ebms::ExternalPayloadError,
    Ebms::FailedAuthentication,
    Ebms::FailedDecryption,
    Ebms::PolicyNoncompliance,
    Ebms::DeliveryFailure,
    Ebms::DecompressionFailure,
];

/// `soap` without its `name` elements.
fn without(soap: &str, name: &str) -> String {
    let (open, close) = (format!("<{name}"), format!("</{name}>"));
    let mut soap = soap.to_owned();
    while let Some(start) = soap.find(&open) {
        let end = start + soap[start..].find(&close).expect("closed") + close.len();
        soap.replace_range(start..end, "");
    }
    soap
}

/// The element `ebms:{name}`, tags included.
fn element(soap: &str, name: &str) -> String {
    let close = format!("</ebms:{name}>");
    let start = soap.find(&format!("<ebms:{name}")).expect("present");
    let end = start + soap[start..].find(&close).expect("closed") + close.len();
    soap[start..end].to_owned()
}

/// The answer when the application's handler refuses the message.
async fn handler(g: &Genuine, permanent: bool) -> Answer {
    let inbound = g.pair.receiver.inbound(
        MemoryDedup::default(),
        move |_: Verified<UserMessage>| async move {
            let cause = std::io::Error::other("refused");
            Err(if permanent {
                Reject::permanent(cause)
            } else {
                Reject::new(cause)
            })
        },
    );
    post(&inbound, g.with_parts(&g.parts())).await
}

async fn every_code(preset: Preset) {
    let agree = |party: &TestParty, url| match preset {
        // The one preset whose test parties have no agreement.
        Preset::Edelivery => party.partner(url).agreement("urn:agreed"),
        _ => party.partner(url),
    };
    let pair = pair_with(preset, |b| agree(b, B_URL), |a| agree(a, A_URL));
    let g = genuine_with(pair, b"x").await;
    for error in ALL {
        let (code, answer) = provoked(error, &g).await;
        assert_eq!(answer.ebms_code(), Some(code), "{error:?}: {answer:?}");
        let by_handler = matches!(error, Ebms::Other | Ebms::DeliveryFailure);
        assert_eq!(
            answer.status,
            if by_handler { 200 } else { 400 },
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn bdew_answers_every_code() {
    every_code(Preset::Bdew).await;
}

#[tokio::test]
async fn peppol_answers_every_code() {
    every_code(Preset::Peppol).await;
}

#[tokio::test]
async fn edelivery_answers_every_code() {
    every_code(Preset::Edelivery).await;
}

#[tokio::test]
async fn entsog_answers_every_code() {
    every_code(Preset::Entsog).await;
}
