#![cfg(all(feature = "as4", feature = "http-client"))]
//! phase4 witnesses the test messages: the 4ÜNB Fahrplan connectivity test
//! („Regelungen zum sicheren Austausch im Fahrplanprozess" 2.3 §4.3.1, §5.3:
//! service FP, the ebMS3 test action, no payload) and the payload-less ebMS3
//! ping.
//!
//! ```text
//! just interop
//! # or, against a locally built peer:
//! ASX_PHASE4_IMAGE=$(docker build -q tests/fixtures/phase4) cargo test --all-features --test interop_phase4_connectivity -- --ignored --nocapture
//! ```
//!
//! crate → phase4: `As4::send(Message::ping(..).service(FP))` and
//! `Message::ping(..)`, both payload-less, signed and unencrypted, must be
//! receipted by phase4's BDEW servlet with a receipt the crate verifies as
//! NRR. phase4 classifies only the ebMS3 pair as a ping
//! (`AS4Helper.isPingMessage`), so it hands the Fahrplan test to its SPI;
//! that is reported, not asserted (it is phase4's to fix).
//!
//! phase4 → crate: phase4's `Phase4BDEWSender` sends FP + test with an
//! encrypted payload (it refuses a payload-less send outside the path
//! switch); phase4 must verify the crate's receipt (`SUCCESS`), and the
//! crate's handler must never see the message.

#[path = "common/phase4/mod.rs"]
mod phase4;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use asx::as4::{Message, UserMessage};
use asx::testkit::audit::MemoryAuditSink;
use asx::{AuditOutcome, MemoryDedup, Reject, Verified};
use base64::Engine as _;
use phase4::exchange::{Expectation, crate_client, expect};
use phase4::peer::{PeerConfig, Phase4Peer};
use phase4::pki::RunPki;
use phase4::variant::ProfileVariant;
use phase4::{CaseFailure, HarnessError, sha256_hex};
use serde_json::{Value, json};

const FP: &str = "https://www.bdew.de/as4/communication/services/FP";

const TEST_ACTION: &str = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/test";

fn case(msg: impl Into<String>) -> HarnessError {
    HarnessError::Case(CaseFailure(msg.into()))
}

fn infra(msg: impl std::fmt::Display) -> HarnessError {
    HarnessError::infra(msg.to_string())
}

async fn start(variant: ProfileVariant) -> (Phase4Peer, RunPki) {
    let pki = RunPki::generate(&variant);
    let peer = Phase4Peer::start(PeerConfig {
        variants: vec![variant],
        pki: vec![(variant, &pki)],
        ..PeerConfig::default()
    })
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    (peer, pki)
}

/// phase4's inbox entry for `message_id`, if its SPI got the message.
async fn inbox_json(peer: &Phase4Peer, message_id: &str) -> Result<Option<Value>, HarnessError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let resp = reqwest::get(format!("{}/control/inbox/{message_id}", peer.base_url()))
            .await
            .map_err(infra)?;
        if resp.status().is_success() {
            return Ok(Some(resp.json().await.map_err(infra)?));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// crate → phase4: one payload-less test message (`service` `None` is the
/// ebMS3 ping). phase4 must receipt it; the receipt must be phase4's and NRR
/// over the two signed references (`eb:Messaging`, Body).
async fn crate_to_phase4(
    peer: &Phase4Peer,
    pki: &RunPki,
    v: &ProfileVariant,
    service: Option<&str>,
) -> Result<String, HarnessError> {
    let audit = MemoryAuditSink::new();
    let as4 = crate_client(pki, v, peer.http_client(), audit.clone())?;
    let message_id = format!("{}@asx.phase4.test", uuid::Uuid::new_v4());
    let mut message = Message::ping(&pki.phase4_partner(v)).message_id(&message_id);
    if let Some(service) = service {
        message = message.service(service);
    }
    let receipt = as4.send(message).await.map_err(|e| {
        case(format!(
            "As4::send(ping {service:?}) to phase4 failed: kind {:?}, ebms {:?}: {e}",
            e.kind(),
            e.ebms_code()
        ))
    })?;
    if sha256_hex(receipt.signer().der()) != pki.phase4_side.sign.fingerprint() {
        return Err(case(
            "the receipt signer is not phase4's signing certificate",
        ));
    }
    if !receipt.is_nrr() {
        return Err(case("phase4's receipt is not NRR"));
    }
    let record = receipt.evidence();
    if !record.is_test() || record.outcome() != AuditOutcome::Delivered {
        return Err(case(format!(
            "record: is_test {} outcome {:?}",
            record.is_test(),
            record.outcome()
        )));
    }
    let uris: Vec<&str> = record.references().iter().map(|r| r.uri()).collect();
    if uris.len() != 2 || uris.iter().any(|u| u.starts_with("cid:")) {
        return Err(case(format!("signed references {uris:?}")));
    }
    match inbox_json(peer, &message_id).await? {
        Some(entry) => println!(
            "phase4 handed {message_id} to its SPI as service {} action {} \
             (phase4 classifies only the ebMS3 pair as a ping)",
            entry["service"], entry["action"]
        ),
        None => println!("phase4 receipted {message_id} without delivering it"),
    }
    Ok(message_id)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the phase4 peer: just interop"]
async fn bdew_fahrplan_test_and_payload_less_ping_to_phase4() {
    let v = ProfileVariant::Bdew;
    let (peer, pki) = start(v).await;
    for service in [Some(FP), None] {
        let result = crate_to_phase4(&peer, &pki, &v, service).await;
        if let Ok(id) = &result {
            println!("phase4 receipted the payload-less test {service:?} {id} with NRR");
        }
        expect(result, Expectation::Pass, &peer.log().await);
    }
}

/// phase4 → crate: FP + test with an encrypted payload. phase4 verifies our
/// receipt; our handler never runs; our record is a test.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the phase4 peer: just interop"]
async fn bdew_fahrplan_test_from_phase4_is_receipted_not_delivered() {
    let v = ProfileVariant::Bdew;
    let (peer, pki) = start(v).await;
    let result = from_phase4(&peer, &pki, &v).await;
    expect(result, Expectation::Pass, &peer.log().await);
}

async fn from_phase4(
    peer: &Phase4Peer,
    pki: &RunPki,
    v: &ProfileVariant,
) -> Result<(), HarnessError> {
    let audit = MemoryAuditSink::new();
    let as4 = crate_client(pki, v, peer.http_client(), audit.clone())?;
    let calls = Arc::new(AtomicUsize::new(0));
    let inbound = {
        let calls = calls.clone();
        as4.inbound(MemoryDedup::default(), move |_: Verified<UserMessage>| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok::<(), Reject>(()) }
        })
    };
    let app = axum::Router::new().route_service("/as4", inbound);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0")
        .await
        .map_err(infra)?;
    let port = listener.local_addr().map_err(infra)?.port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let message_id = format!("{}@asx.phase4.test", uuid::Uuid::new_v4());
    let body = json!({
        "variant": v.id(),
        "toUrl": format!("http://host.docker.internal:{port}/as4"),
        "messageId": message_id,
        "ping": false,
        "encrypt": true,
        "service": FP,
        "action": TEST_ACTION,
        "payloads": [{
            "mimeType": "application/octet-stream",
            "base64": base64::engine::general_purpose::STANDARD.encode(b"a Fahrplan test payload"),
        }],
    });
    let resp = reqwest::Client::new()
        .post(format!("{}/control/send", peer.base_url()))
        .json(&body)
        .send()
        .await
        .map_err(infra)?;
    let status = resp.status();
    let value: Value = resp.json().await.map_err(infra)?;
    let outcome = (|| {
        if !status.is_success() {
            return Err(case(format!("/control/send answered {status}: {value}")));
        }
        if value["result"] != "SUCCESS" {
            return Err(case(format!(
                "phase4 did not get a receipt it verifies: result {} error {}",
                value["result"], value["error"]
            )));
        }
        if calls.load(Ordering::SeqCst) != 0 {
            return Err(case("the handler saw the Fahrplan test"));
        }
        let records = audit.records();
        let record = records
            .iter()
            .find(|r| r.message_id() == message_id)
            .ok_or_else(|| case("no audit record"))?;
        if !record.is_test() || record.outcome() != AuditOutcome::Accepted {
            return Err(case(format!(
                "record: is_test {} outcome {:?}",
                record.is_test(),
                record.outcome()
            )));
        }
        println!("phase4 sent the Fahrplan test {message_id}; receipted, not delivered");
        Ok(())
    })();
    server.abort();
    outcome
}
