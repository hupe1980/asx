#![cfg(feature = "peppol")]
//! Peppol PKI 2025: the trust anchor is the access point CA, not the root
//! it shares with the SMP CA. A certificate the message carries is never an
//! anchor; the access point presents its leaf alone (`#X509v3`, P §4.7).

use asx::as4::{As4, Message, UserMessage};
use asx::testkit::loopback::Loopback;
use asx::testkit::pki::{KeyAlg, TestCa, TestParty};
use asx::{MemoryDedup, Payload, Profile, Reject, Verified};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const B_URL: &str = "https://b.example/as4";

struct Network {
    ap_ca: TestCa,
    smp_ca: TestCa,
}

fn network() -> Network {
    let root = TestCa::new("Peppol-like Root CA", KeyAlg::Rsa2048);
    let ap_ca = root.sub_ca("Peppol-like ACCESS POINT CA", KeyAlg::Rsa2048);
    let smp_ca = root.sub_ca("Peppol-like SMP CA", KeyAlg::Rsa2048);
    Network { ap_ca, smp_ca }
}

/// B trusts the access point CA only; it knows no partner (P §4.5).
fn receiver(n: &Network, b: &TestParty, loopback: &Loopback) -> Arc<AtomicUsize> {
    let inbound = As4::builder(Profile::peppol())
        .local(b.local())
        .trust_anchor(n.ap_ca.certificate())
        .http_client(loopback.clone())
        .build()
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    loopback.mount(
        B_URL,
        inbound.inbound(MemoryDedup::default(), move |_m: Verified<UserMessage>| {
            let calls = counter.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<(), Reject>(())
            }
        }),
    );
    calls
}

async fn send(
    from: &TestParty,
    anchor: &TestCa,
    to: &TestParty,
    loopback: &Loopback,
) -> asx::Result<()> {
    let partner = to.partner(B_URL);
    let sender = As4::builder(Profile::peppol())
        .local(from.local())
        .trust_anchor(anchor.certificate())
        .partner(partner.clone())
        .http_client(loopback.clone())
        .build()?;
    sender
        .send(
            Message::to(&partner)
                .service("urn:fdc:peppol.eu:2017:poacc:billing:01:1.0")
                .action("busdox-docid-qns::urn:oasis:names:specification:ubl:schema:xsd:Invoice-2::Invoice##urn:cen.eu:en16931:2017::2.1")
                .payload(Payload::new(b"<Invoice/>".to_vec(), "application/xml")),
        )
        .await
        .map(|_| ())
}

#[tokio::test]
async fn an_access_point_chaining_to_the_ap_ca_is_delivered() {
    let n = network();
    let loopback = Loopback::new();
    let b = n.ap_ca.peppol_party("POP000002");
    let calls = receiver(&n, &b, &loopback);
    let a = n.ap_ca.peppol_party("POP000001");
    send(&a, &n.ap_ca, &b, &loopback).await.expect("delivered");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_certificate_from_the_sibling_smp_ca_is_refused() {
    let n = network();
    let loopback = Loopback::new();
    let b = n.ap_ca.peppol_party("POP000002");
    let calls = receiver(&n, &b, &loopback);
    // Valid under the shared root, its CN its party id: still no access point.
    let smp = n.smp_ca.peppol_party("POP000003");
    let err = send(&smp, &n.smp_ca, &b, &loopback)
        .await
        .expect_err("an SMP certificate is no AP certificate");
    assert_eq!(err.ebms_code(), Some("EBMS:0101"), "{err}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
