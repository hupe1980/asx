#![cfg(feature = "peppol")]
//! `peppol::mls` on delivered messages: the receiver comes from the
//! envelope and the verified signer's seat id (Peppol MLS 1.1.0 §4.1, §4.2;
//! SPOG on MLS 1.0.0 §5.1), and no MLS answers an MLS (OP-MLS-03).

use asx::as4::{As4, Message, UserMessage};
use asx::peppol::{MLS_DOCUMENT_TYPE, MLS_PROCESS, Mls};
use asx::testkit::loopback::Loopback;
use asx::testkit::pki::{KeyAlg, TestCa};
use asx::{MemoryDedup, Payload, Profile, Reject, Verified};
use std::sync::{Arc, Mutex};

const B_URL: &str = "https://b.example/as4";
const INVOICE_PROCESS: &str = "urn:fdc:peppol.eu:2017:poacc:billing:01:1.0";
const INVOICE: &str = "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2::Invoice##urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0::2.1";

/// A Business Message Envelope 2.0 around `<Invoice/>` with `extra` scopes.
fn envelope(extra: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<StandardBusinessDocument xmlns="http://www.unece.org/cefact/namespaces/StandardBusinessDocumentHeader">
  <StandardBusinessDocumentHeader>
    <HeaderVersion>1.0</HeaderVersion>
    <Sender><Identifier Authority="iso6523-actorid-upis">0088:7315458756324</Identifier></Sender>
    <Receiver><Identifier Authority="iso6523-actorid-upis">0088:4562458856624</Identifier></Receiver>
    <DocumentIdentification>
      <Standard>urn:oasis:names:specification:ubl:schema:xsd:Invoice-2</Standard>
      <TypeVersion>2.1</TypeVersion>
      <InstanceIdentifier>90f14eff-3705-4869-ad3c-caae270a234e</InstanceIdentifier>
      <Type>Invoice</Type>
      <CreationDateAndTime>2026-12-16T12:00:00Z</CreationDateAndTime>
    </DocumentIdentification>
    <BusinessScope>
      <Scope><Type>DOCUMENTID</Type><InstanceIdentifier>{INVOICE}</InstanceIdentifier><Identifier>busdox-docid-qns</Identifier></Scope>
      <Scope><Type>PROCESSID</Type><InstanceIdentifier>{INVOICE_PROCESS}</InstanceIdentifier><Identifier>cenbii-procid-ubl</Identifier></Scope>
      {extra}
    </BusinessScope>
  </StandardBusinessDocumentHeader>
  <Invoice/>
</StandardBusinessDocument>"#
    )
    .into_bytes()
}

type Seen = Arc<Mutex<Vec<asx::Result<Option<Mls>>>>>;

/// Send `body` from seat POP000001 to POP000002 as (`service`, `action`);
/// the handler records `peppol::mls` of what it received.
async fn received(service: &str, action: &str, body: Vec<u8>) -> asx::Result<Option<Mls>> {
    let ca = TestCa::new("Peppol-like ACCESS POINT CA", KeyAlg::Rsa2048);
    let (a, b) = (ca.peppol_party("POP000001"), ca.peppol_party("POP000002"));
    let loopback = Loopback::new();
    let seen: Seen = Arc::default();
    let receiver = As4::builder(Profile::peppol())
        .local(b.local())
        .trust_anchor(ca.certificate())
        .http_client(loopback.clone())
        .build()
        .unwrap();
    let record = seen.clone();
    loopback.mount(
        B_URL,
        receiver.inbound(MemoryDedup::default(), move |m: Verified<UserMessage>| {
            record.lock().unwrap().push(asx::peppol::mls(&m));
            async { Ok::<(), Reject>(()) }
        }),
    );
    let partner = b.partner(B_URL);
    As4::builder(Profile::peppol())
        .local(a.local())
        .trust_anchor(ca.certificate())
        .partner(partner.clone())
        .http_client(loopback.clone())
        .build()
        .unwrap()
        .send(
            Message::to(&partner)
                .service(service)
                .action(action)
                .payload(Payload::new(body, "application/xml")),
        )
        .await
        .expect("delivered");
    let mut seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    seen.pop().unwrap()
}

#[tokio::test]
async fn the_mls_goes_to_the_senders_mls_to_and_honours_always_send() {
    let mls = received(
        INVOICE_PROCESS,
        INVOICE,
        envelope(
            r#"<Scope><Type>MLS_TO</Type><InstanceIdentifier>0242:000001-MLS</InstanceIdentifier><Identifier>iso6523-actorid-upis</Identifier></Scope>
               <Scope><Type>MLS_TYPE</Type><InstanceIdentifier>ALWAYS_SEND</InstanceIdentifier></Scope>"#,
        ),
    )
    .await
    .expect("resolved")
    .expect("an MLS is due");
    assert!(mls.always_send());
    assert_eq!(mls.receiver(), "0242:000001-MLS");
    assert_eq!(mls.fallback_receiver(), "0242:000001");
    assert_eq!(
        mls.document_reference(),
        "90f14eff-3705-4869-ad3c-caae270a234e"
    );
}

#[tokio::test]
async fn an_mls_to_of_another_provider_is_ignored() {
    let mls = received(
        INVOICE_PROCESS,
        INVOICE,
        envelope(
            r#"<Scope><Type>MLS_TO</Type><InstanceIdentifier>0242:999999</InstanceIdentifier><Identifier>iso6523-actorid-upis</Identifier></Scope>"#,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!mls.always_send(), "absent MLS_TYPE is FAILURE_ONLY");
    assert_eq!(
        mls.receiver(),
        "0242:000001",
        "the signer's SPID, not the envelope's"
    );
}

#[tokio::test]
async fn no_mls_answers_an_mls() {
    let mls = received(
        MLS_PROCESS,
        MLS_DOCUMENT_TYPE,
        b"<ApplicationResponse/>".to_vec(),
    )
    .await;
    assert_eq!(mls.unwrap(), None);
}

#[tokio::test]
async fn a_payload_that_is_no_envelope_has_no_mls_receiver() {
    let err = received(INVOICE_PROCESS, INVOICE, b"<Invoice/>".to_vec())
        .await
        .expect_err("no envelope");
    assert_eq!(err.kind(), asx::ErrorKind::Rejected, "{err}");
}
