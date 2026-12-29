//! The AS4 header each profile requires: Two-Way replies, agreements, roles,
//! typed services and message properties, on the wire and in the handler.
#![cfg(all(feature = "as4", feature = "test-util"))]

#[path = "common/peers.rs"]
mod peers;

use asx::as4::{As4, Message, UserMessage};
use asx::testkit::loopback::Loopback;
use asx::testkit::pki::{ENTSOG_AGREEMENT, TestParty};
use asx::{ErrorKind, MemoryDedup, Partner, Payload, Verified};
use peers::{A_URL, B_URL, Pair, Preset, pair, pair_with, soap_part};
use std::sync::{Arc, Mutex};

const ORDER: &str = "urn:example:order";
const C1: &str = "urn:oasis:names:tc:ebcore:partyid-type:unregistered::C1";
const C4: &str = "urn:oasis:names:tc:ebcore:partyid-type:unregistered::C4";
const EIC: &str = "http://www.entsoe.eu/eic-codes/eic-party-codes-x";
const INITIATOR: &str = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/initiator";
const RESPONDER: &str = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/responder";

type Seen = Arc<Mutex<Vec<Verified<UserMessage>>>>;

/// Remount `p.receiver` with a handler that keeps what it gets.
fn keep(p: &Pair) -> Seen {
    let seen = Seen::default();
    let sink = seen.clone();
    p.loopback.mount(
        B_URL,
        p.receiver
            .inbound(MemoryDedup::default(), move |msg: Verified<UserMessage>| {
                sink.lock().unwrap().push(msg);
                async { Ok(()) }
            }),
    );
    seen
}

fn payload() -> Payload {
    Payload::new(&b"<Order/>"[..], "application/xml")
}

fn order(to: &Partner) -> Message {
    Message::to(to).service(ORDER).payload(payload())
}

fn last_soap(loopback: &Loopback) -> String {
    soap_part(loopback.last_request().expect("a request").body())
}

/// `<…:name …>value</` with its attributes, prefix ignored.
#[track_caller]
fn assert_element(soap: &str, name: &str, attribute: &str, value: &str) {
    let found = soap.split('<').any(|tag| {
        let Some((open, text)) = tag.split_once('>') else {
            return tag.trim_end_matches('/').ends_with(&format!(":{name}")) && value.is_empty();
        };
        let element = open.split(' ').next().unwrap_or_default();
        element.trim_end_matches('/').ends_with(&format!(":{name}"))
            && !element.starts_with('/')
            && open.contains(attribute)
            && text == value
    });
    assert!(found, "no {name} [{attribute}] with {value:?} in {soap}");
}

// ── ENTSOG ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_entsog_message_carries_what_the_profile_fixes() {
    let p = pair(Preset::Entsog);
    let seen = keep(&p);
    let nomination = Message::to(&p.to_b)
        .service("A06")
        .roles("ZSH", "ZSO")
        .payload(payload().property("EDIGASDocumentType", "01G"));
    p.sender.send(nomination).await.expect("sent");

    let soap = last_soap(&p.loopback);
    assert_eq!(
        soap.matches(&format!("type=\"{EIC}\"")).count(),
        2,
        "both parties"
    );
    assert_element(
        &soap,
        "Service",
        "type=\"http://edigas.org/service\"",
        "A06",
    );
    assert_element(&soap, "AgreementRef", "", ENTSOG_AGREEMENT);
    assert_element(&soap, "ConversationId", "", "");
    assert_element(&soap, "Role", "", "ZSH");
    assert_element(&soap, "Role", "", "ZSO");
    assert!(!soap.contains("RefToMessageId"));

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].service_type(), Some("http://edigas.org/service"));
    assert_eq!((seen[0].from_role(), seen[0].to_role()), ("ZSH", "ZSO"));
    assert_eq!(seen[0].conversation_id(), "");
}

/// ENTSOG §2.3.1.2.1: the AS4 default service and every other URI go without
/// a type unless the caller names one.
#[tokio::test]
async fn an_entsog_uri_service_has_no_invented_type() {
    let p = pair(Preset::Entsog);
    p.sender.send(order(&p.to_b)).await.expect("sent");
    assert!(!last_soap(&p.loopback).contains("edigas.org"));

    let default = "http://docs.oasis-open.org/ebxml-msg/as4/200902/service";
    let typed = Message::to(&p.to_b)
        .service(default)
        .service_type("http://edigas.org/service")
        .payload(payload());
    let err = p.sender.send(typed).await.expect_err("typed default");
    assert_eq!(err.kind(), ErrorKind::Config);
}

// ── Two-Way ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_reply_names_its_request_and_keeps_the_conversation() {
    let p = pair(Preset::Edelivery);
    let requests = keep(&p);
    let answers = Seen::default();
    let sink = answers.clone();
    p.loopback.mount(
        A_URL,
        p.sender
            .inbound(MemoryDedup::default(), move |msg: Verified<UserMessage>| {
                sink.lock().unwrap().push(msg);
                async { Ok(()) }
            }),
    );
    let request = order(&p.to_b).conversation_id("case-7");
    let request_id = request.id().to_string();
    p.sender.send(request).await.expect("request");
    assert_eq!(requests.lock().unwrap()[0].in_reply_to(), None);

    let reply = {
        let requests = requests.lock().unwrap();
        Message::to(&p.a.partner(A_URL))
            .in_reply_to(requests[0].message_id(), requests[0].conversation_id())
            .service(ORDER)
            .payload(payload())
    };
    p.receiver.send(reply).await.expect("reply");

    let answers = answers.lock().unwrap();
    assert_eq!(answers[0].in_reply_to(), Some(request_id.as_str()));
    assert_eq!(answers[0].conversation_id(), "case-7");
    // The second leg goes from the responder to the initiator.
    assert_eq!(
        (answers[0].from_role(), answers[0].to_role()),
        (RESPONDER, INITIATOR)
    );
}

// ── Message properties ──────────────────────────────────────────────────────

#[tokio::test]
async fn four_corner_properties_arrive_with_their_types() {
    let p = pair(Preset::Edelivery);
    let seen = keep(&p);
    let message = order(&p.to_b)
        .service_type("urn:example:services")
        .property("trackingIdentifier", "a < b & \"c\"")
        .typed_property("region", "iso3166", "DE")
        .four_corner(C1, C4);
    p.sender.send(message).await.expect("sent");

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].original_sender(), Some(C1));
    assert_eq!(seen[0].final_recipient(), Some(C4));
    assert_eq!(seen[0].service_type(), Some("urn:example:services"));
    let unregistered = Some("urn:oasis:names:tc:ebcore:partyid-type:unregistered");
    assert_eq!(
        seen[0].properties().collect::<Vec<_>>(),
        [
            ("originalSender", unregistered, "C1"),
            ("finalRecipient", unregistered, "C4"),
            ("trackingIdentifier", None, "a < b & \"c\""),
            ("region", Some("iso3166"), "DE"),
        ]
    );
}

/// The envelope and the header read the same, so a receiver can route on
/// either.
#[tokio::test]
async fn peppol_corners_equal_the_envelopes() {
    let p = pair(Preset::Peppol);
    let seen = keep(&p);
    let envelope = peers::sbd(b"<Invoice/>");
    p.sender
        .send(envelope.message_to(&p.to_b))
        .await
        .expect("sent");
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].original_sender(), Some(envelope.sender()));
    assert_eq!(seen[0].final_recipient(), Some(envelope.receiver()));
    assert_eq!(seen[0].service_type(), Some("cenbii-procid-ubl"));
}

// ── Refusals before anything is sent ────────────────────────────────────────

#[tokio::test]
async fn a_value_the_profile_fixes_is_refused() {
    type Set = fn(Message) -> Message;
    let reply: Set = |m| m.in_reply_to("a@b", "");
    let roles: Set = |m| m.roles("ZSH", "ZSO");
    let service_type: Set = |m| m.service_type("urn:t");
    let property: Set = |m| m.property("trackingIdentifier", "1");
    let table: [(Preset, &str, Set, &str); 9] = [
        (Preset::Bdew, "in_reply_to", reply, "Kap. 2.3.1.2.4"),
        (Preset::Entsog, "in_reply_to", reply, "§2.3.1.3"),
        (Preset::Peppol, "in_reply_to", reply, "§4.1"),
        (Preset::Bdew, "roles", roles, "Kap. 2.3.1.2.3"),
        (Preset::Peppol, "roles", roles, "§4.5"),
        (Preset::Bdew, "service_type", service_type, "Kap. 2.3.1.2.1"),
        (
            Preset::Peppol,
            "service",
            |m| m.service("urn:s"),
            "envelope",
        ),
        (Preset::Peppol, "property", property, "envelope"),
        (
            Preset::Entsog,
            "conversation_id",
            |m| m.conversation_id("1"),
            "§2.3.1.3",
        ),
    ];
    for (preset, field, set, names) in table {
        let p = pair(preset);
        let message = set(preset.message(&p.to_b, b"x"));
        let err = p.sender.send(message).await.expect_err(field);
        assert_eq!(err.kind(), ErrorKind::Config, "{preset:?} {field}: {err}");
        let text = err.to_string();
        assert!(text.contains(names), "{preset:?} {field}: {text}");
        assert!(p.loopback.requests() == 0, "{preset:?} {field}");
    }
}

#[tokio::test]
async fn a_value_a_receiver_would_change_is_refused() {
    let p = pair(Preset::Edelivery);
    let bad = ["", " padded", "line\nbreak", "tab\there", "nul\0"];
    for value in bad {
        let messages = [
            order(&p.to_b).property("p", value),
            order(&p.to_b).property(value, "v"),
            order(&p.to_b).typed_property("p", value, "v"),
            order(&p.to_b).four_corner(value, "C4"),
            order(&p.to_b).roles(value, "to"),
            order(&p.to_b).service_type(value),
            order(&p.to_b).action(value),
            order(&p.to_b).in_reply_to(value, ""),
        ];
        for message in messages {
            let err = p.sender.send(message).await.expect_err(value);
            assert_eq!(err.kind(), ErrorKind::Config, "{value:?}: {err}");
        }
    }
    let half = order(&p.to_b).property("finalRecipient", "C4");
    assert_eq!(
        p.sender.send(half).await.unwrap_err().kind(),
        ErrorKind::Config
    );
    let twice = order(&p.to_b)
        .four_corner(C1, C4)
        .property("finalRecipient", "C5");
    assert_eq!(
        p.sender.send(twice).await.unwrap_err().kind(),
        ErrorKind::Config
    );
    assert!(p.loopback.requests() == 0, "nothing left");
}

// ── The agreement ───────────────────────────────────────────────────────────

fn agreed(party: &TestParty, url: &str, agreements: &[&str]) -> Partner {
    let bare = TestParty {
        agreement: None,
        ..party.clone()
    };
    agreements
        .iter()
        .fold(bare.partner(url), |partner, a| partner.agreement(*a))
}

/// (what the sender names, what the receiver agreed to, delivered)
#[tokio::test]
async fn only_an_agreed_agreement_is_delivered() {
    let table: [(&[&str], &[&str], bool); 6] = [
        (&["urn:a:1"], &["urn:a:1"], true),
        (&["urn:a:2"], &["urn:a:1"], false),
        (&[], &["urn:a:1"], false),
        // A change of certificates: both are accepted, the last is sent.
        (&["urn:a:1"], &["urn:a:1", "urn:a:2"], true),
        (&["urn:a:1", "urn:a:2"], &["urn:a:1", "urn:a:2"], true),
        // None agreed: none is checked.
        (&["urn:a:1"], &[], true),
    ];
    for (theirs, ours, delivered) in table {
        let p = pair_with(
            Preset::Edelivery,
            |b| agreed(b, B_URL, theirs),
            |a| agreed(a, A_URL, ours),
        );
        let result = p.sender.send(order(&p.to_b)).await;
        assert_eq!(
            p.delivered.lock().unwrap().len(),
            usize::from(delivered),
            "{theirs:?} {ours:?}"
        );
        match (result, delivered) {
            (Ok(_), true) => {
                if let Some(sent) = theirs.last() {
                    assert_element(&last_soap(&p.loopback), "AgreementRef", "", sent);
                }
            }
            (Err(err), false) => {
                assert_eq!(err.kind(), ErrorKind::PartnerError, "{err}");
                assert!(err.to_string().contains("EBMS:0010"), "{err}");
            }
            (result, _) => panic!("{theirs:?} {ours:?}: {result:?}"),
        }
    }
}

/// The agreement decides before any key is used, also for a test message.
#[tokio::test]
async fn a_foreign_agreement_reaches_no_decrypter() {
    let ca = Preset::Edelivery.ca();
    let (a, b) = Preset::Edelivery.parties(&ca);
    let keys = asx::testkit::keys::CountingKeys::new(&b.encryption);
    let loopback = Loopback::new();
    let receiver = As4::builder(asx::Profile::edelivery())
        .local(
            asx::LocalParty::new(&b.id)
                .party_type(b.party_type.clone().expect("type"))
                .signer(b.signing.key_pair())
                .decrypter(keys.clone()),
        )
        .trust_anchor(ca.anchor())
        .partner(agreed(&a, A_URL, &["urn:a:1"]))
        .http_client(loopback.clone())
        .build()
        .expect("receiver");
    loopback.mount(
        B_URL,
        receiver.inbound(MemoryDedup::default(), |_: Verified<UserMessage>| async {
            panic!("delivered")
        }),
    );
    let to_b = agreed(&b, B_URL, &["urn:a:9"]);
    let sender = As4::builder(asx::Profile::edelivery())
        .local(a.local())
        .trust_anchor(ca.anchor())
        .partner(to_b.clone())
        .http_client(loopback)
        .build()
        .expect("sender");
    for message in [order(&to_b), Message::ping(&to_b).payload(payload())] {
        let err = sender.send(message).await.expect_err("foreign agreement");
        assert!(err.to_string().contains("EBMS:0010"), "{err}");
    }
    assert_eq!(keys.decrypts(), 0);
}
