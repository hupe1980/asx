//! Peppol Service Metadata Publishing (SMP) 1.4.0: where a participant
//! receives a document type, and with which certificate.
//!
//! 1. [`bdxl`] finds the SMP that holds the participant's metadata in DNS.
//! 2. `GET {smp}/{participant}/services/{document type}` returns a
//!    `SignedServiceMetadata`.
//! 3. [`read_metadata`] verifies its signature against the network's SMP CA,
//!    checks that it answers *this* question, and selects the endpoint.
//!
//! The answer decides where a message goes and which key it is encrypted to.
//! TLS authenticates the SMP host, not the metadata; the signature
//! authenticates the metadata, not which participant was asked about. Both
//! the signature and the identifiers are therefore checked.

use crate::core::{AsxError, ErrorCode, ErrorContext, Result};
use crate::crypto::wssec::{ChainPolicy, OwnedChainPolicy};
use crate::xml::NodeExt as _;
use roxmltree::Node;
use std::time::SystemTime;

pub mod bdxl;

pub use bdxl::{BdxlResolver, HickoryBdxlResolver, bdxl_dns_name, select_smp_base_url};

/// The Peppol AS4 transport profile.
pub const PEPPOL_AS4_TRANSPORT_PROFILE: &str = "peppol-transport-as4-v2_0";

/// SML zone answering for the Peppol production network. The European
/// Commission zone it replaced stopped answering on 31 August 2026.
pub const PEPPOL_PRODUCTION_SML_ZONE: &str = "participant.sml.prod.tech.peppol.org";

/// SML zone answering for the Peppol test network (SMK).
pub const PEPPOL_TEST_SML_ZONE: &str = "participant.sml.test.tech.peppol.org";

/// Largest SMP response body read (real `SignedServiceMetadata` is a few KiB).
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

const SMP_NS: &str = "http://busdox.org/serviceMetadata/publishing/1.0/";
/// The namespace of `ids:ParticipantIdentifier` and its siblings.
const IDS_NS: &str = "http://busdox.org/transport/identifiers/1.0/";
const WSA_NS: &str = "http://www.w3.org/2005/08/addressing";

fn error(code: ErrorCode, message: impl Into<String>) -> AsxError {
    AsxError::new(code, message, ErrorContext::new("smp_lookup"))
}

/// A Peppol identifier `scheme::value` (Policy for use of identifiers 4.4.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Id<'a> {
    pub scheme: &'a str,
    pub value: &'a str,
}

impl<'a> Id<'a> {
    /// Split `scheme::value`. The value may contain `::` itself; a string that
    /// starts with a bare value (`urn:…::Invoice##…`) is refused, because
    /// cutting it at its first `::` would silently ask for something else.
    pub fn parse(what: &str, id: &'a str) -> Result<Self> {
        id.split_once("::")
            .filter(|(scheme, value)| {
                !scheme.is_empty()
                    && !value.trim().is_empty()
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            .map(|(scheme, value)| Id { scheme, value })
            .ok_or_else(|| {
                error(
                    ErrorCode::InvalidInput,
                    format!("the {what} {id:?} is not a `scheme::value` identifier"),
                )
            })
    }
}

/// What a lookup asks for.
#[derive(Debug, Clone, Copy)]
pub struct Question<'a> {
    pub participant: Id<'a>,
    pub document_type: Id<'a>,
    pub process: Id<'a>,
}

/// The receiving access point.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub url: String,
    /// The access point's certificate, base64 without whitespace.
    pub certificate_b64: String,
}

/// One verified SMP answer.
#[derive(Debug, Clone)]
pub enum Answer {
    /// The endpoint, or `None` when no active one serves the process.
    Endpoint(Option<Endpoint>),
    /// Another SMP holds the metadata: its full resource URL.
    Redirect(String),
}

/// The resource URL of the question at the SMP `base` (SMP 1.4.0 §5.3.2).
pub fn service_url(base: &str, question: &Question<'_>) -> String {
    let id = |id: &Id<'_>| percent_encode(&format!("{}::{}", id.scheme, id.value));
    format!(
        "{}/{}/services/{}",
        base.trim_end_matches('/'),
        id(&question.participant),
        id(&question.document_type),
    )
}

/// `GET url`: the body, or `None` for 404 (SMP 1.4.0 §5.1: the resource does
/// not exist).
pub(crate) async fn fetch(http: &dyn crate::HttpClient, url: &str) -> Result<Option<bytes::Bytes>> {
    let request = ::http::Request::get(url)
        .body(bytes::Bytes::new())
        .map_err(|e| {
            error(
                ErrorCode::InvalidInput,
                format!("the SMP URL {url:?} is not valid: {e}"),
            )
        })?;
    let response = http.send(request).await.map_err(|e| {
        error(
            ErrorCode::TransportFailure,
            format!("the SMP request to {url} failed: {e}"),
        )
    })?;
    let status = response.status();
    if status == ::http::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        let transient = status.is_server_error()
            || status == ::http::StatusCode::TOO_MANY_REQUESTS
            || status == ::http::StatusCode::REQUEST_TIMEOUT;
        return Err(error(
            if transient {
                ErrorCode::TransportFailure
            } else {
                ErrorCode::InteropViolation
            },
            format!("the SMP answered HTTP {status} for {url}"),
        ));
    }
    let body = response.into_body();
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(error(
            ErrorCode::PayloadTooLarge,
            format!("the SMP response of {} bytes exceeds the limit", body.len()),
        ));
    }
    Ok(Some(body))
}

/// Verify and read a `SignedServiceMetadata`. Returns the answer and the
/// signer's certification path (signer first), whose revocation the caller
/// checks.
pub fn read_metadata(
    xml: &[u8],
    question: &Question<'_>,
    anchors: &OwnedChainPolicy,
    now: SystemTime,
) -> Result<(Answer, Vec<openssl::x509::X509>)> {
    let text = std::str::from_utf8(xml)
        .map_err(|_| error(ErrorCode::ParseFailed, "the SMP response is not UTF-8"))?;
    let doc = crate::xml::parse(text, crate::xml::XmlLimits::SMP, "smp_parse").map_err(|e| {
        error(
            ErrorCode::ParseFailed,
            format!("the SMP response is not XML: {}", e.message),
        )
    })?;
    // The DOM that is verified is the DOM that is read.
    let verified = crate::crypto::wssec::verify::verify_enveloped_document_signature_with_doc(
        &doc,
        &[],
        &ChainPolicy::from(anchors),
        now,
    )
    .map_err(|e| {
        error(
            ErrorCode::SecurityVerificationFailed,
            format!("the SMP signature does not verify: {}", e.message),
        )
    })?;
    Ok((
        read_answer(doc.root_element(), question, now)?,
        verified.signer_path,
    ))
}

pub(crate) fn read_answer(
    root: Node<'_, '_>,
    question: &Question<'_>,
    now: SystemTime,
) -> Result<Answer> {
    let malformed = |what: &str| error(ErrorCode::ParseFailed, format!("SMP metadata: {what}"));
    if !is_named(root, SMP_NS, "SignedServiceMetadata") {
        return Err(malformed("the document is no busdox SignedServiceMetadata"));
    }
    let metadata = only_child(root, SMP_NS, "ServiceMetadata")
        .ok_or_else(|| malformed("not exactly one ServiceMetadata"))?;
    if let Some(redirect) = only_child(metadata, SMP_NS, "Redirect") {
        let href = redirect.plain("href").unwrap_or_default().trim();
        if !href.starts_with("https://") {
            return Err(malformed("the Redirect names no https URL"));
        }
        return Ok(Answer::Redirect(href.to_string()));
    }
    let info = only_child(metadata, SMP_NS, "ServiceInformation")
        .ok_or_else(|| malformed("neither one ServiceInformation nor one Redirect"))?;

    // A genuinely signed answer about someone else is still the wrong answer.
    let is = |node: Node<'_, '_>, name: &str, id: &Id<'_>, ignore_case: bool| {
        only_child(node, IDS_NS, name).is_some_and(|n| {
            let value = n.value().unwrap_or_default();
            n.plain("scheme") == Some(id.scheme)
                && if ignore_case {
                    value.eq_ignore_ascii_case(id.value)
                } else {
                    value == id.value
                }
        })
    };
    if !is(info, "ParticipantIdentifier", &question.participant, true)
        || !is(info, "DocumentIdentifier", &question.document_type, false)
    {
        return Err(error(
            ErrorCode::SecurityVerificationFailed,
            "the SMP answered for another participant or document type",
        ));
    }

    let mut found: Option<Endpoint> = None;
    let processes =
        children(info, SMP_NS, "ProcessList").flat_map(|l| children(l, SMP_NS, "Process"));
    for process in processes {
        if !is(process, "ProcessIdentifier", &question.process, false) {
            continue;
        }
        let endpoints = children(process, SMP_NS, "ServiceEndpointList")
            .flat_map(|l| children(l, SMP_NS, "Endpoint"))
            .filter(|e| e.plain("transportProfile") == Some(PEPPOL_AS4_TRANSPORT_PROFILE));
        for endpoint in endpoints {
            if !is_active(endpoint, now)? {
                continue;
            }
            // Document order never settles where a message goes.
            if found.is_some() {
                return Err(malformed(
                    "more than one active AS4 endpoint for the process",
                ));
            }
            found = Some(Endpoint {
                url: only_child(endpoint, WSA_NS, "EndpointReference")
                    .and_then(|r| only_child(r, WSA_NS, "Address"))
                    .and_then(|n| n.value())
                    .ok_or_else(|| malformed("the endpoint has no address"))?,
                certificate_b64: only_child(endpoint, SMP_NS, "Certificate")
                    .and_then(|n| n.value())
                    .map(|c| c.split_whitespace().collect())
                    .ok_or_else(|| malformed("the endpoint has no certificate"))?,
            });
        }
    }
    Ok(Answer::Endpoint(found))
}

/// "Senders MUST ignore services that are not yet activated" / "expired"
/// (SMP 1.4.0 §4.3.1). A date that cannot be read is an error, not "forever".
fn is_active(endpoint: Node<'_, '_>, now: SystemTime) -> Result<bool> {
    let date = |name: &'static str| -> Result<Option<SystemTime>> {
        let Some(node) = children(endpoint, SMP_NS, name).next() else {
            return Ok(None);
        };
        let text = node.value().unwrap_or_default();
        crate::time_utils::parse_xsd_datetime(&text)
            .map(Some)
            .ok_or_else(|| {
                error(
                    ErrorCode::ParseFailed,
                    format!("SMP metadata: {name} {text:?} is no xs:dateTime"),
                )
            })
    };
    Ok(
        date("ServiceActivationDate")?.is_none_or(|from| from <= now)
            && date("ServiceExpirationDate")?.is_none_or(|until| now < until),
    )
}

fn is_named(node: Node<'_, '_>, namespace: &str, local: &str) -> bool {
    node.is_element()
        && node.tag_name().name() == local
        && node.tag_name().namespace() == Some(namespace)
}

fn children<'a, 'i>(
    node: Node<'a, 'i>,
    namespace: &'static str,
    local: &'static str,
) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children()
        .filter(move |c| is_named(*c, namespace, local))
}

/// The child `{namespace}local`, if there is exactly one.
fn only_child<'a, 'i>(node: Node<'a, 'i>, namespace: &str, local: &str) -> Option<Node<'a, 'i>> {
    let mut found = node.children().filter(|c| is_named(*c, namespace, local));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// Percent-encode one URL path segment: everything but the RFC 3986 §2.3
/// unreserved characters.
fn percent_encode(s: &str) -> String {
    use std::fmt::Write as _;
    s.bytes()
        .fold(String::with_capacity(s.len() * 2), |mut out, b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                let _ = write!(out, "%{b:02X}");
            }
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const PARTICIPANT: &str = "iso6523-actorid-upis::0010:5798000000001";
    const ORDER: &str =
        "busdox-docid-qns::urn:oasis:names:specification:ubl:schema:xsd:Order-2::Order##UBL-2.0";
    const PROCESS: &str = "cenbii-procid-ubl::urn:test:process";

    fn question<'a>(participant: &'a str, document: &'a str, process: &'a str) -> Question<'a> {
        Question {
            participant: Id::parse("participant", participant).unwrap(),
            document_type: Id::parse("document type", document).unwrap(),
            process: Id::parse("process", process).unwrap(),
        }
    }

    /// The worked example of SMP 1.4.0 §5.3.3.
    #[test]
    fn service_url_is_the_specifications_example() {
        assert_eq!(
            service_url(
                "https://serviceMetadata.org/",
                &question(PARTICIPANT, ORDER, PROCESS)
            )
            .to_ascii_lowercase(),
            "https://serviceMetadata.org/iso6523-actorid-upis%3a%3a0010%3a5798000000001/services/\
             busdox-docid-qns%3A%3Aurn%3Aoasis%3Anames%3Aspecification%3Aubl%3Aschema%3Axsd%3A\
             Order-2%3A%3AOrder%23%23UBL-2.0"
                .to_ascii_lowercase()
        );
    }

    #[test]
    fn an_identifier_without_its_scheme_is_refused() {
        for id in [
            "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2::Invoice##x",
            "0088:1",
            "::x",
            "busdox-docid-qns::",
            "",
        ] {
            let err = Id::parse("document type", id).expect_err(id);
            assert_eq!(err.code, ErrorCode::InvalidInput);
        }
    }

    fn endpoint(url: &str, extra: &str) -> String {
        format!(
            r#"<Endpoint transportProfile="peppol-transport-as4-v2_0"><w:EndpointReference><w:Address>{url}</w:Address></w:EndpointReference><Certificate>MII
B</Certificate>{extra}</Endpoint>"#
        )
    }

    fn answer(endpoints: &str, now: SystemTime) -> Result<Answer> {
        answer_to(endpoints, now, &question(PARTICIPANT, ORDER, PROCESS))
    }

    fn answer_to(endpoints: &str, now: SystemTime, q: &Question<'_>) -> Result<Answer> {
        let (_, document) = ORDER.split_once("::").unwrap();
        read(
            &format!(
                r#"<ServiceInformation>
  <i:ParticipantIdentifier scheme="iso6523-actorid-upis">
     0010:5798000000001
  </i:ParticipantIdentifier>
  <i:DocumentIdentifier scheme="busdox-docid-qns">{document}</i:DocumentIdentifier>
  <ProcessList><Process>
    <i:ProcessIdentifier scheme="cenbii-procid-ubl">urn:test:process</i:ProcessIdentifier>
    <ServiceEndpointList>{endpoints}</ServiceEndpointList>
  </Process></ProcessList>
</ServiceInformation>"#
            ),
            now,
            q,
        )
    }

    fn read(metadata: &str, now: SystemTime, q: &Question<'_>) -> Result<Answer> {
        let xml = format!(
            r#"<SignedServiceMetadata xmlns="{SMP_NS}" xmlns:i="{IDS_NS}" xmlns:w="{WSA_NS}"><ServiceMetadata>{metadata}</ServiceMetadata></SignedServiceMetadata>"#
        );
        let doc = crate::xml::parse(&xml, crate::xml::XmlLimits::SMP, "test").unwrap();
        read_answer(doc.root_element(), q, now)
    }

    fn url(answer: Result<Answer>) -> Option<String> {
        match answer.expect("readable") {
            Answer::Endpoint(e) => e.map(|e| e.url),
            Answer::Redirect(to) => panic!("redirect to {to}"),
        }
    }

    fn day(s: &str) -> SystemTime {
        crate::time_utils::parse_xsd_datetime(&format!("{s}T00:00:00")).unwrap()
    }

    #[test]
    fn the_endpoint_of_the_process_is_selected() {
        let now = day("2026-12-29");
        let e = endpoint("https://ap.example/as4", "");
        match answer(&e, now).unwrap() {
            Answer::Endpoint(Some(e)) => {
                assert_eq!(e.url, "https://ap.example/as4");
                assert_eq!(e.certificate_b64, "MIIB");
            }
            other => panic!("{other:?}"),
        }
        // Another process, by value, by case and by scheme: not served.
        for process in [
            "cenbii-procid-ubl::urn:other",
            "cenbii-procid-ubl::urn:test:PROCESS",
            "other-scheme::urn:test:process",
        ] {
            assert_eq!(
                url(answer_to(&e, now, &question(PARTICIPANT, ORDER, process))),
                None,
                "{process}"
            );
        }
    }

    #[test]
    fn an_answer_about_someone_else_is_refused() {
        let now = day("2026-12-29");
        let e = endpoint("https://ap.example/as4", "");
        for (participant, document) in [
            ("iso6523-actorid-upis::0010:9999999999999", ORDER),
            ("other-scheme::0010:5798000000001", ORDER),
            (PARTICIPANT, "busdox-docid-qns::urn:other::Order##UBL-2.0"),
            (
                PARTICIPANT,
                "peppol-doctype-wildcard::urn:oasis:names:specification:ubl:schema:xsd:Order-2::Order##UBL-2.0",
            ),
        ] {
            let err = answer_to(&e, now, &question(participant, document, PROCESS))
                .expect_err("another question's answer");
            assert_eq!(err.code, ErrorCode::SecurityVerificationFailed);
        }
    }

    #[test]
    fn inactive_endpoints_are_ignored_and_unreadable_dates_refused() {
        let dates = |from: &str, until: &str| {
            format!(
                "<ServiceActivationDate>{from}</ServiceActivationDate>\
                 <ServiceExpirationDate>{until}</ServiceExpirationDate>"
            )
        };
        let old = endpoint(
            "https://old.example/as4",
            &dates("2009-05-01T09:00:00", "2026-06-01T00:00:00"),
        );
        let new = endpoint(
            "https://new.example/as4",
            &dates("2026-06-01T00:00:00Z", "2030-01-01T00:00:00Z"),
        );
        // A migration: both are published, one is active at any time.
        let both = format!("{old}{new}");
        assert_eq!(
            url(answer(&both, day("2026-05-31"))).as_deref(),
            Some("https://old.example/as4")
        );
        assert_eq!(
            url(answer(&both, day("2026-06-01"))).as_deref(),
            Some("https://new.example/as4")
        );
        assert_eq!(url(answer(&both, day("2030-01-01"))), None);
        assert_eq!(
            url(answer(&new, day("2026-06-01") - Duration::from_secs(1))),
            None
        );
        let bad = endpoint("https://x.example", &dates("soon", "2030-01-01T00:00:00Z"));
        assert_eq!(
            answer(&bad, day("2026-06-01")).expect_err("date").code,
            ErrorCode::ParseFailed
        );
    }

    #[test]
    fn two_active_endpoints_are_ambiguous() {
        let two = endpoint("https://a.example", "") + &endpoint("https://b.example", "");
        let err = answer(&two, day("2026-12-29")).expect_err("ambiguous");
        assert!(err.message.contains("more than one"), "{}", err.message);
    }

    #[test]
    fn a_redirect_names_an_https_smp() {
        let q = question(PARTICIPANT, ORDER, PROCESS);
        let redirect = |href: &str| {
            read(
                &format!(
                    r#"<Redirect href="{href}"><CertificateUID>x</CertificateUID></Redirect>"#
                ),
                day("2026-12-29"),
                &q,
            )
        };
        assert!(matches!(
            redirect("https://smp2.example/a/services/b"),
            Ok(Answer::Redirect(to)) if to == "https://smp2.example/a/services/b"
        ));
        assert_eq!(
            redirect("http://smp2.example").expect_err("http").code,
            ErrorCode::ParseFailed
        );
    }
}
