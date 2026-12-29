#![cfg(feature = "as4")]
//! Every document the crate emits is written by one writer that a caller value
//! cannot break: a value with
//! `< & " ' >` reads back unchanged, and a value XML 1.0 cannot carry
//! (U+0001, U+FFFE) is refused with `InvalidInput` naming the field — never
//! stripped, never emitted ill-formed.

use asx::__fuzz::soap_builder::SoapEnvelopeBuilder;
use asx::__fuzz::{AsxError, ErrorCode, SessionContext};
use asx::__fuzz::{Ebms, generate_error_signal, generate_receipt_with_nri};

const TRICKY: &str = "a<b&c\"d'e>f\tg";
const EB: &str = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/";

fn session() -> SessionContext {
    SessionContext::new("emission", "partner", "strict").unwrap()
}

fn doc(bytes: &[u8]) -> roxmltree::Document<'_> {
    let text = std::str::from_utf8(bytes).expect("utf8");
    roxmltree::Document::parse(text).unwrap_or_else(|e| panic!("well-formed: {e}\n{text}"))
}

fn text_of(doc: &roxmltree::Document<'_>, local: &str) -> Vec<String> {
    doc.descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == local)
        .map(|n| {
            let text: String = n
                .children()
                .filter(|c| c.is_text())
                .filter_map(|c| c.text())
                .collect();
            if text.trim().is_empty() {
                String::new()
            } else {
                text
            }
        })
        .collect()
}

fn assert_refused(result: Result<impl std::fmt::Debug, AsxError>, field: &str) {
    let err = result.expect_err("a character XML cannot carry must be refused");
    assert_eq!(err.code, ErrorCode::InvalidInput, "{}", err.message);
    assert!(
        err.message.contains(field),
        "must name {field}: {}",
        err.message
    );
}

fn envelope(value: &str) -> SoapEnvelopeBuilder {
    SoapEnvelopeBuilder::new(
        format!("id-{value}"),
        format!("from-{value}"),
        format!("to-{value}"),
    )
    .with_message_timestamp("2026-10-16T12:00:00Z")
    .with_action(format!("action-{value}"))
    .with_service(format!("service-{value}"), format!("type-{value}"))
    .with_ref_to_message_id(format!("ref-{value}"))
    .with_conversation_id(format!("conv-{value}"))
    .with_roles(format!("rf-{value}"), format!("rt-{value}"))
    .with_party_id_types(Some(format!("ft-{value}")), Some(format!("tt-{value}")))
    .with_agreement_ref(format!("agr-{value}"), Some(format!("agrt-{value}")))
    .with_message_property(
        "originalSender",
        Some(&format!("c1t-{value}")),
        format!("c1-{value}"),
    )
    .with_message_property(
        "finalRecipient",
        Some(&format!("c4t-{value}")),
        format!("c4-{value}"),
    )
    .with_detached_payload_reference()
    .with_payload_content_id(format!("cid-{value}"))
    .with_payload_mime_type(format!("mime-{value}"))
    .with_payload_compression_type(format!("gz-{value}"))
    .with_payload_properties(vec![(format!("pn-{value}"), format!("pv-{value}"))])
    .with_extra_part_infos(vec![(
        format!("x-{value}"),
        format!("xm-{value}"),
        Some(format!("xg-{value}")),
        vec![(format!("xpn-{value}"), format!("xpv-{value}"))],
    )])
}

#[test]
fn soap_envelope_values_round_trip() {
    let bytes = envelope(TRICKY).build().expect("build");
    let d = doc(&bytes);
    let t = |local: &str| text_of(&d, local);
    assert_eq!(t("MessageId"), [format!("id-{TRICKY}")]);
    assert_eq!(t("Action"), [format!("action-{TRICKY}")]);
    assert_eq!(t("Service"), [format!("service-{TRICKY}")]);
    assert_eq!(t("RefToMessageId"), [format!("ref-{TRICKY}")]);
    assert_eq!(t("ConversationId"), [format!("conv-{TRICKY}")]);
    assert_eq!(t("Role"), [format!("rf-{TRICKY}"), format!("rt-{TRICKY}")]);
    assert_eq!(t("AgreementRef"), [format!("agr-{TRICKY}")]);
    let properties: Vec<(String, String)> = d
        .descendants()
        .filter(|n| n.tag_name().name() == "Property" && n.tag_name().namespace() == Some(EB))
        .map(|n| {
            (
                n.attribute("name").unwrap().to_string(),
                n.text().unwrap_or_default().to_string(),
            )
        })
        .collect();
    for (name, value) in [
        ("originalSender", format!("c1-{TRICKY}")),
        ("finalRecipient", format!("c4-{TRICKY}")),
        ("MimeType", format!("mime-{TRICKY}")),
        ("CompressionType", format!("gz-{TRICKY}")),
        ("MimeType", format!("xm-{TRICKY}")),
        ("CompressionType", format!("xg-{TRICKY}")),
    ] {
        assert!(
            properties.contains(&(name.to_string(), value.clone())),
            "{name}={value} missing in {properties:?}"
        );
    }
    let types: Vec<_> = d
        .descendants()
        .filter_map(|n| n.attribute("name").and(n.attribute("type")))
        .collect();
    assert_eq!(types, [format!("c1t-{TRICKY}"), format!("c4t-{TRICKY}")]);
    // The embedder's part properties survive escaping, names included.
    for (name, value) in [
        (format!("pn-{TRICKY}"), format!("pv-{TRICKY}")),
        (format!("xpn-{TRICKY}"), format!("xpv-{TRICKY}")),
    ] {
        assert!(
            properties.contains(&(name.clone(), value.clone())),
            "{name}={value} missing in {properties:?}"
        );
    }
    let hrefs: Vec<&str> = d
        .descendants()
        .filter(|n| n.tag_name().name() == "PartInfo")
        .filter_map(|n| n.attribute("href"))
        .collect();
    assert_eq!(
        hrefs,
        [format!("cid:cid-{TRICKY}"), format!("cid:x-{TRICKY}")]
    );
    let party_types: Vec<&str> = d
        .descendants()
        .filter(|n| n.tag_name().name() == "PartyId")
        .filter_map(|n| n.attribute("type"))
        .collect();
    assert_eq!(
        party_types,
        [format!("ft-{TRICKY}"), format!("tt-{TRICKY}")]
    );
}

#[test]
fn soap_envelope_refuses_forbidden_characters() {
    assert_refused(envelope("x").with_action("a\u{1}b").build(), "Action");
    assert_refused(
        envelope("x")
            .with_message_property("originalSender", Some("t"), "c1\u{FFFE}")
            .with_message_property("finalRecipient", Some("t"), "c4")
            .build(),
        "eb:Property",
    );
    assert_refused(
        envelope("x").with_payload_content_id("p\u{1}").build(),
        "PartInfo",
    );
}

#[test]
fn signals_round_trip_and_refuse() {
    let s = session();
    let receipt =
        generate_receipt_with_nri(&s, &format!("r-{TRICKY}"), &format!("ref-{TRICKY}"), &[])
            .unwrap();
    let d = doc(&receipt);
    assert_eq!(text_of(&d, "MessageId"), [format!("r-{TRICKY}")]);
    assert_eq!(text_of(&d, "RefToMessageId"), [format!("ref-{TRICKY}")]);
    assert_refused(
        generate_receipt_with_nri(&s, "r\u{1}", "ref", &[]),
        "MessageId",
    );

    let error =
        generate_error_signal(&s, "e@x", "ref@x", Ebms::Other, &format!("desc-{TRICKY}")).unwrap();
    assert_eq!(
        text_of(&doc(&error), "Description"),
        [format!("desc-{TRICKY}")]
    );
    assert_refused(
        generate_error_signal(&s, "e@x", "ref@x", Ebms::Other, "d\u{FFFE}"),
        "Description",
    );
}
