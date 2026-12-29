#![cfg(all(feature = "as4", feature = "http-client"))]
//! phase4 as the live counterparty for the RSA presets: `Profile::peppol()`
//! against phase4's Peppol sender and receiver, `Profile::edelivery()`
//! against its four-corner eDelivery (`cef`) ones. Both directions, a Two-Way
//! reply, the header values on both sides, and one tampered message each way.
//!
//! phase4 checks the seat ids, the header against its profile, the SBDH it
//! sends and every signature with its own code. Only the check that the
//! receiver's certificate comes from OpenPeppol is off: the run has its own CA.
//!
//! `#[ignore]`d, needs Docker:
//!
//! ```text
//! just interop
//! ```

#[path = "common/peers.rs"]
mod peers;
#[path = "common/phase4/mod.rs"]
mod phase4;

use asx::as4::Message;
use asx::{Payload, peppol::Envelope};
use phase4::exchange::{
    CORNER_1, CORNER_4, Case, Expectation, cef_header, crate_client, crate_to_phase4, expect,
    phase4_to_crate, phase4_to_crate_with, refused_phase4_to_crate, send_to_phase4,
    tampered_crate_to_phase4, tampered_phase4_to_crate,
};
use phase4::http::Tamper;
use phase4::inbound::{CrateInbound, Fault};
use phase4::peer::{PeerConfig, Phase4Peer, TestPayload};
use phase4::pki::RunPki;
use phase4::variant::{INITIATOR_ROLE, ProfileVariant, RESPONDER_ROLE};
use serde_json::{Value, json};

struct Run {
    variant: ProfileVariant,
    peer: Phase4Peer,
    pki: RunPki,
    inbound: CrateInbound,
}

async fn start(variant: ProfileVariant) -> Run {
    let pki = RunPki::generate(&variant);
    let peer = Phase4Peer::start(PeerConfig {
        variants: vec![variant],
        pki: vec![(variant, &pki)],
        ..PeerConfig::default()
    })
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    let as4 = crate_client(
        &pki,
        &variant,
        peer.http_client(),
        asx::testkit::audit::MemoryAuditSink::new(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let inbound = CrateInbound::start(&as4)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    Run {
        variant,
        peer,
        pki,
        inbound,
    }
}

impl Run {
    async fn passes<T>(&self, what: &str, result: Result<T, phase4::HarnessError>) -> T {
        match result {
            Ok(value) => {
                println!("{what}: ok");
                value
            }
            failed => {
                println!("{what}: failed");
                expect(failed, Expectation::Pass, &self.peer.log().await);
                unreachable!("a failed case panics")
            }
        }
    }

    /// What phase4 reads when the crate refuses its message.
    async fn answers_with_codes(&self, case: &Case) {
        let Run {
            variant: v,
            peer,
            inbound,
            ..
        } = self;
        for (fault, code) in [
            (
                Fault::Tampered(Tamper::FlipByteInSignedMessaging),
                "EBMS:0101",
            ),
            (Fault::Tampered(Tamper::FlipByteInCiphertext), "EBMS:0102"),
            (Fault::Rejected, "EBMS:0202"),
        ] {
            inbound.fault(Some(fault));
            let refused = refused_phase4_to_crate(peer, inbound, v, case, true).await;
            inbound.fault(None);
            let answered = self.passes("refused by the crate", refused).await;
            assert_eq!(answered, code, "{fault:?}");
        }
    }

    /// One flipped byte in the header and in the ciphertext, both ways.
    async fn refuses_tampering(&self, case: &Case) {
        let Run {
            variant: v,
            peer,
            pki,
            inbound,
        } = self;
        for (tamper, code) in [
            (Tamper::FlipByteInCiphertext, "EBMS:0102"),
            (Tamper::FlipByteInSignedMessaging, "EBMS:0101"),
        ] {
            let there = tampered_crate_to_phase4(peer, pki, v, case, tamper).await;
            self.passes("tampered to phase4", there).await;
            let here = tampered_phase4_to_crate(peer, inbound, v, case, true, tamper).await;
            let answer = self.passes("tampered from phase4", here).await;
            assert_eq!(
                answer.ebms_error_code().as_deref(),
                Some(code),
                "{tamper:?}"
            );
        }
    }
}

fn property<'a>(inbox: &'a Value, name: &str) -> (&'a str, &'a str) {
    let of = |p: &'a Value, k| p[k].as_str().unwrap_or_default();
    let mut found = inbox["properties"]
        .as_array()
        .expect("properties")
        .iter()
        .filter(|p| p["name"] == name);
    let p = found.next().unwrap_or_else(|| panic!("no {name}: {inbox}"));
    assert!(found.next().is_none(), "{name} twice: {inbox}");
    (of(p, "type"), of(p, "value"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the phase4 peer: just interop"]
async fn peppol_both_ways() {
    let run = start(ProfileVariant::Peppol).await;
    let sbd = peers::sbd_bytes(
        b"<Invoice xmlns=\"urn:oasis:names:specification:ubl:schema:xsd:Invoice-2\"/>",
    );
    let envelope = Envelope::parse(sbd.clone()).expect("envelope");
    let case = Case::Payloads(vec![TestPayload {
        mime_type: "application/xml".into(),
        bytes: sbd,
    }]);
    let Run {
        variant: v,
        peer,
        pki,
        inbound,
    } = &run;

    // crate → phase4: its Peppol receiver delivers what the envelope says.
    let sent = crate_to_phase4(peer, pki, v, &case).await;
    let inbox = run
        .passes("peppol to phase4", sent)
        .await
        .inbox
        .expect("delivered");
    let (scheme, id) = property(&inbox, "originalSender");
    assert_eq!(format!("{scheme}::{id}"), envelope.sender());
    let (scheme, id) = property(&inbox, "finalRecipient");
    assert_eq!(format!("{scheme}::{id}"), envelope.receiver());
    assert_eq!(inbox["action"], envelope.document_type());
    let service = [&inbox["serviceType"], &inbox["service"]].map(|v| v.as_str().unwrap_or(""));
    assert_eq!(service.join("::"), envelope.process());

    // phase4 → crate: its Peppol sender reads the same envelope.
    let received = phase4_to_crate(peer, pki, inbound, v, &case, true).await;
    let got = run
        .passes("peppol from phase4", received)
        .await
        .delivered
        .expect("delivered");
    assert_eq!(got.original_sender.as_deref(), Some(envelope.sender()));
    assert_eq!(got.final_recipient.as_deref(), Some(envelope.receiver()));
    assert_eq!(got.action, envelope.document_type());
    assert_eq!(got.properties.len(), 2, "{:?}", got.properties);

    run.refuses_tampering(&case).await;
    run.answers_with_codes(&case).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the phase4 peer: just interop"]
async fn edelivery_both_ways() {
    let run = start(ProfileVariant::Cef).await;
    let Run {
        variant: v,
        peer,
        pki,
        inbound,
    } = &run;
    let part = |bytes: &[u8]| TestPayload {
        mime_type: "application/xml".into(),
        bytes: bytes.to_vec(),
    };
    // Two parts: eDelivery has no limit of one.
    let case = Case::Payloads(vec![part(b"<Order/>"), part(b"<Attachment/>")]);

    // Test messages, never delivered on either side.
    let ping = crate_to_phase4(peer, pki, v, &Case::Ping).await;
    run.passes("ping to phase4", ping).await;
    let ping = phase4_to_crate(peer, pki, inbound, v, &Case::Ping, true).await;
    run.passes("ping from phase4", ping).await;

    // crate → phase4, every optional header value.
    let partner = pki.phase4_partner(v);
    let message = |payloads: Vec<TestPayload>| {
        payloads.into_iter().fold(
            Message::to(&partner)
                .service(v.collaboration().service)
                .service_type("urn:asx:test:services")
                .action("Order")
                .four_corner(CORNER_1, CORNER_4)
                .property("trackingIdentifier", "track-1"),
            |m, p| m.payload(Payload::new(p.bytes, p.mime_type)),
        )
    };
    let request = message(case.payloads())
        .roles("buyer", "seller")
        .conversation_id("case-7");
    let sent = send_to_phase4(peer, pki, v, request, &case).await;
    let sent = run.passes("request to phase4", sent).await;
    let inbox = sent.inbox.expect("delivered");
    for (field, value) in [
        ("serviceType", "urn:asx:test:services"),
        ("action", "Order"),
        ("agreement", "urn:asx:test:agreement"),
        ("fromRole", "buyer"),
        ("toRole", "seller"),
        ("conversationId", "case-7"),
    ] {
        assert_eq!(inbox[field], value, "{field}: {inbox}");
    }
    assert_eq!(inbox["refToMessageId"], Value::Null);
    let unregistered = "urn:oasis:names:tc:ebcore:partyid-type:unregistered";
    assert_eq!(
        property(&inbox, "originalSender"),
        (unregistered, "corner-1")
    );
    assert_eq!(
        property(&inbox, "finalRecipient"),
        (unregistered, "corner-4")
    );
    assert_eq!(property(&inbox, "trackingIdentifier"), ("", "track-1"));

    // phase4 answers it (Two-Way/Push-and-Push).
    let mut header = cef_header();
    header["refToMessageId"] = json!(sent.message_id);
    header["conversationId"] = json!("case-7");
    header["fromRole"] = json!("seller");
    header["toRole"] = json!("buyer");
    header["properties"] = json!([{"name": "trackingIdentifier", "value": "track-2"}]);
    let answer = phase4_to_crate_with(peer, pki, inbound, v, &case, true, header).await;
    let got = run
        .passes("reply from phase4", answer)
        .await
        .delivered
        .expect("delivered");
    assert_eq!(got.in_reply_to.as_ref(), Some(&sent.message_id));
    assert_eq!(got.conversation_id, "case-7");
    assert_eq!(got.roles, ("seller".into(), "buyer".into()));
    assert_eq!(got.service_type.as_deref(), Some("urn:asx:test:services"));
    assert_eq!(got.original_sender.as_deref(), Some(CORNER_1));
    assert_eq!(got.final_recipient.as_deref(), Some(CORNER_4));
    let tracking = (
        "trackingIdentifier".to_string(),
        None,
        "track-2".to_string(),
    );
    assert!(got.properties.contains(&tracking), "{:?}", got.properties);

    // The crate answers phase4's message; the roles turn round by default.
    // phase4 takes a reply only under a Two-Way P-Mode, which the peer has for this action.
    let reply = message(case.payloads())
        .action("OrderResponse")
        .in_reply_to(&got.message_id, &got.conversation_id);
    let sent = send_to_phase4(peer, pki, v, reply, &case).await;
    let inbox = run
        .passes("reply to phase4", sent)
        .await
        .inbox
        .expect("delivered");
    assert_eq!(inbox["refToMessageId"], got.message_id.as_str());
    assert_eq!(inbox["conversationId"], "case-7");
    assert_eq!(inbox["fromRole"], RESPONDER_ROLE);
    assert_eq!(inbox["toRole"], INITIATOR_ROLE);

    // An agreement nobody made.
    let mut header = cef_header();
    header["agreement"] = json!("urn:asx:test:other");
    let before = inbound.handler_calls();
    let refused = phase4_to_crate_with(peer, pki, inbound, v, &case, true, header).await;
    let refusal = refused.expect_err("a foreign agreement").to_string();
    assert!(refusal.contains("EBMS:0010"), "{refusal}");
    assert_eq!(inbound.handler_calls(), before);

    // Somebody else's message: the signature is good, `eb:To` is not ours.
    let mut other = pki.clone();
    other.crate_side.party_id = "somebody-else".into();
    let client = crate_client(&other, v, peer.http_client(), Default::default())
        .unwrap_or_else(|e| panic!("{e}"));
    let somebody = CrateInbound::start(&client)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let refused = refused_phase4_to_crate(peer, &somebody, v, &case, true).await;
    let code = run.passes("not addressed to us", refused).await;
    assert_eq!(code, "EBMS:0003");

    run.refuses_tampering(&case).await;
    run.answers_with_codes(&case).await;
}
