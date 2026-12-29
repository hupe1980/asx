#![cfg(feature = "peppol")]
//! `peppol::Smp` returns a `Partner`, and the Peppol sender
//! rule (Peppol AS4 2.0.3 §4.5) authorizes unconfigured access points.

#[path = "common/peers.rs"]
mod peers;

use asx::as4::{As4, UserMessage};
use asx::peppol::{Network, Smp};
use asx::{ErrorKind, MemoryDedup, Profile, Reject, Verified};
use peers::{B_URL, Preset, pair};
use std::sync::atomic::Ordering;

const METADATA: &[u8] =
    include_bytes!("fixtures/smp/peppol_production_signed_service_metadata.xml");

/// An SMP answering every GET with the captured production document.
#[derive(Debug, Clone)]
struct CapturedSmp;

impl asx::HttpClient for CapturedSmp {
    fn send(
        &self,
        request: http::Request<bytes::Bytes>,
    ) -> asx::BoxFuture<
        '_,
        Result<http::Response<bytes::Bytes>, Box<dyn std::error::Error + Send + Sync>>,
    > {
        // The SMP answers its metadata; the SMP signer's CRL and OCSP URLs
        // are unreachable from here: 404, accepted with a WARN for the SMP
        // signer (soft-fail).
        let smp = request.uri().host() == Some("smp.example");
        if smp {
            assert_eq!(request.method(), http::Method::GET);
        }
        Box::pin(async move {
            Ok(http::Response::builder()
                .status(if smp { 200 } else { 404 })
                .body(if smp {
                    bytes::Bytes::from_static(METADATA)
                } else {
                    bytes::Bytes::new()
                })
                .unwrap())
        })
    }
}

fn smp(network: Network) -> Smp {
    Smp::new(network).expect("smp").http_client(CapturedSmp)
}

const PARTICIPANT: &str = "iso6523-actorid-upis::0088:5790002590993";
const DOCUMENT: &str = "busdox-docid-qns::urn:oasis:names:specification:ubl:schema:xsd:Invoice-2::Invoice##urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0::2.1";
const PROCESS: &str = "cenbii-procid-ubl::urn:fdc:peppol.eu:2017:poacc:billing:01:1.0";

/// The captured production document verifies against the shipped G3 SMP
/// CA alone: the anchor is the CA, not the root (Peppol PKI 2025).
#[tokio::test(flavor = "multi_thread")]
async fn captured_smp_document_gives_a_partner() {
    let smp = smp(Network::Production).__with_static_smp("https://smp.example");
    let partner = smp
        .lookup(PARTICIPANT, DOCUMENT, PROCESS)
        .await
        .expect("lookup")
        .expect("partner");
    let debug = format!("{partner:?}");
    assert!(debug.contains("https://"), "endpoint: {debug}");
    assert!(debug.contains("signing"), "{debug}");
}

#[tokio::test(flavor = "multi_thread")]
async fn smp_signature_not_chaining_to_the_anchor_is_rejected() {
    let foreign = asx::testkit::pki::TestCa::new("not peppol", asx::testkit::pki::KeyAlg::Rsa2048);
    let smp = smp(Network::Production)
        .__with_anchor(foreign.anchor())
        .__with_static_smp("https://smp.example");
    let err = smp
        .lookup(PARTICIPANT, DOCUMENT, PROCESS)
        .await
        .expect_err("untrusted SMP");
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err}");
}

/// A production SMP's signature is no evidence on the test network.
#[tokio::test(flavor = "multi_thread")]
async fn production_smp_document_is_refused_on_the_test_network() {
    let smp = smp(Network::Test).__with_static_smp("https://smp.example");
    let err = smp
        .lookup(PARTICIPANT, DOCUMENT, PROCESS)
        .await
        .expect_err("wrong network");
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err}");
}

fn stranger(p: &peers::Pair) -> asx::Inbound {
    // The receiver knows no partner: Peppol admits any AP whose CN is its
    // PartyId (P §4.5).
    let receiver = As4::builder(Profile::peppol())
        .local(p.b.local())
        .trust_anchor(p.ca.anchor())
        .http_client(p.loopback.clone())
        .build()
        .unwrap();
    let calls = p.calls.clone();
    receiver.inbound(MemoryDedup::default(), move |_m: Verified<UserMessage>| {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<(), Reject>(())
        }
    })
}

#[tokio::test]
async fn unconfigured_access_point_with_matching_cn_is_accepted() {
    let p = pair(Preset::Peppol);
    p.loopback.mount(B_URL, stranger(&p));
    p.sender
        .send(Preset::Peppol.message(&p.to_b, b"<Invoice/>"))
        .await
        .expect("accepted");
    assert_eq!(p.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn access_point_whose_cn_is_not_its_party_id_is_refused() {
    let p = pair(Preset::Peppol);
    p.loopback.mount(B_URL, stranger(&p));
    // The sender claims POP000009 but signs with the POP000001 certificate.
    let liar = asx::testkit::pki::TestParty {
        id: "POP000009".into(),
        ..p.a.clone()
    };
    let sender = As4::builder(Profile::peppol())
        .local(liar.local())
        .trust_anchor(p.ca.anchor())
        .partner(p.to_b.clone())
        .http_client(p.loopback.clone())
        .build()
        .unwrap();
    let err = sender
        .send(Preset::Peppol.message(&p.to_b, b"<Invoice/>"))
        .await
        .expect_err("CN mismatch");
    assert_eq!(err.ebms_code(), Some("EBMS:0101"), "{err}");
    assert_eq!(p.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn not_serviced_is_ebms_0004_with_peppol_detail() {
    let p = pair(Preset::Peppol);
    let receiver = As4::builder(Profile::peppol())
        .local(p.b.local())
        .trust_anchor(p.ca.anchor())
        .http_client(p.loopback.clone())
        .build()
        .unwrap();
    p.loopback.mount(
        B_URL,
        receiver.inbound(MemoryDedup::default(), |_m: Verified<UserMessage>| async {
            Err::<(), Reject>(asx::peppol::not_serviced())
        }),
    );
    let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    {
        let captured = captured.clone();
        p.loopback.intercept(move |r| {
            *captured.lock().unwrap() = String::from_utf8_lossy(r.body()).into_owned()
        });
    }
    let err = p
        .sender
        .send(Preset::Peppol.message(&p.to_b, b"<Invoice/>"))
        .await
        .expect_err("not serviced");
    assert_eq!(err.ebms_code(), Some("EBMS:0004"));
    assert!(captured.lock().unwrap().contains("PEPPOL:NOT_SERVICED"));
}

// ── A scripted SMP ──────────────────────────────────────────────────────────

/// Answers by URL; anything else is 404, as are the signer's CRL URLs.
#[derive(Debug, Clone, Default)]
struct Scripted(std::collections::HashMap<String, (u16, String)>);

impl asx::HttpClient for Scripted {
    fn send(
        &self,
        request: http::Request<bytes::Bytes>,
    ) -> asx::BoxFuture<
        '_,
        Result<http::Response<bytes::Bytes>, Box<dyn std::error::Error + Send + Sync>>,
    > {
        let (status, body) = self
            .0
            .get(&request.uri().to_string())
            .cloned()
            .unwrap_or((404, String::new()));
        Box::pin(async move {
            Ok(http::Response::builder()
                .status(status)
                .body(bytes::Bytes::from(body))
                .unwrap())
        })
    }
}

/// A network of its own: a CA, one SMP signer and one access point.
struct Peppol {
    ca: asx::testkit::pki::TestCa,
    signer: asx::testkit::pki::TestKey,
    access_point: asx::testkit::pki::TestKey,
}

const RECEIVER: &str = "iso6523-actorid-upis::0088:5790000000001";

impl Peppol {
    fn new() -> Self {
        use asx::testkit::pki::{IssueOptions, KeyAlg, TestCa};
        let ca = TestCa::new("SMP CA", KeyAlg::Rsa2048);
        let issue = |cn: &str| ca.issue_with_options(cn, KeyAlg::Rsa2048, IssueOptions::default());
        Peppol {
            signer: issue("PSM000001"),
            access_point: issue("POP000002"),
            ca,
        }
    }

    /// `ServiceMetadata/ServiceInformation` about `participant`, whose AS4
    /// endpoint carries `dates`.
    fn endpoint(&self, participant: &str, dates: &str) -> String {
        let id = |name: &str, id: &str| {
            let (scheme, value) = id.split_once("::").unwrap();
            format!("<i:{name} scheme=\"{scheme}\">{value}</i:{name}>")
        };
        let certificate: String = String::from_utf8(self.access_point.cert_pem.clone())
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        format!(
            "<ServiceInformation>{}{}<ProcessList><Process>{}<ServiceEndpointList>\
             <Endpoint transportProfile=\"peppol-transport-as4-v2_0\">\
             <a:EndpointReference xmlns:a=\"http://www.w3.org/2005/08/addressing\">\
             <a:Address>https://ap.example/as4</a:Address></a:EndpointReference>\
             <RequireBusinessLevelSignature>false</RequireBusinessLevelSignature>{dates}\
             <Certificate>{certificate}</Certificate></Endpoint></ServiceEndpointList>\
             </Process></ProcessList></ServiceInformation>",
            id("ParticipantIdentifier", participant),
            id("DocumentIdentifier", DOCUMENT),
            id("ProcessIdentifier", PROCESS),
        )
    }

    /// The enveloped signature an SMP puts on its answer.
    fn signed(&self, metadata: &str) -> String {
        use asx::__fuzz::wssec::{WsSecCanonicalizationProfile, canonicalize_enveloped_document};
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
        let around = |signature: &str| {
            format!(
                "<SignedServiceMetadata xmlns=\"http://busdox.org/serviceMetadata/publishing/1.0/\" \
                 xmlns:i=\"http://busdox.org/transport/identifiers/1.0/\"><ServiceMetadata>\
                 {metadata}</ServiceMetadata>{signature}</SignedServiceMetadata>"
            )
        };
        let empty = around(&format!("<ds:Signature xmlns:ds=\"{DS}\"></ds:Signature>"));
        let doc = roxmltree::Document::parse(&empty).unwrap();
        let placeholder = doc.root_element().last_element_child().unwrap();
        let profile = WsSecCanonicalizationProfile::default();
        let digest = canonicalize_enveloped_document(&doc, &profile, placeholder)
            .unwrap()
            .digest_value_base64;
        // Written in canonical form, so these are the bytes to sign.
        let info = format!(
            "<ds:SignedInfo xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod \
             Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
             <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\">\
             </ds:SignatureMethod><ds:Reference URI=\"\"><ds:Transforms><ds:Transform \
             Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>\
             <ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>\
             </ds:Transforms><ds:DigestMethod \
             Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
             <ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        let key = openssl::pkey::PKey::private_key_from_pem(&self.signer.key_pem).unwrap();
        let value = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &key)
            .unwrap()
            .sign_oneshot_to_vec(info.as_bytes())
            .unwrap();
        let certificate = openssl::x509::X509::from_pem(&self.signer.cert_pem).unwrap();
        around(&format!(
            "<ds:Signature xmlns:ds=\"{DS}\">{info}<ds:SignatureValue>{}</ds:SignatureValue>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>\
             </ds:KeyInfo></ds:Signature>",
            STANDARD.encode(value),
            STANDARD.encode(certificate.to_der().unwrap()),
        ))
    }

    fn redirect(&self, to: &str) -> String {
        self.signed(&format!("<Redirect href=\"{to}\"></Redirect>"))
    }

    async fn lookup(
        &self,
        answers: impl IntoIterator<Item = (String, u16, String)>,
    ) -> asx::Result<Option<asx::Partner>> {
        let script = answers
            .into_iter()
            .map(|(url, status, body)| (url, (status, body)))
            .collect();
        Smp::new(Network::Test)
            .unwrap()
            .http_client(Scripted(script))
            .__with_anchor(self.ca.anchor())
            .__with_static_smp("https://smp.example")
            .lookup(RECEIVER, DOCUMENT, PROCESS)
            .await
    }
}

/// The resource of [`RECEIVER`] and [`DOCUMENT`] at `host`.
fn resource(host: &str) -> String {
    let encode = |id: &str| -> String {
        id.bytes()
            .map(|b| match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    format!(
        "https://{host}/{}/services/{}",
        encode(RECEIVER),
        encode(DOCUMENT)
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registered_receiver_is_a_partner_named_by_its_certificate() {
    let p = Peppol::new();
    let answer = p.signed(&p.endpoint(RECEIVER, ""));
    let partner = p
        .lookup([(resource("smp.example"), 200, answer)])
        .await
        .expect("verified")
        .expect("registered");
    assert!(format!("{partner:?}").contains("POP000002"), "{partner:?}");
}

/// Not registered, not yet active and expired are one answer; an SMP that is
/// down is another, and only that one is worth a retry.
#[tokio::test(flavor = "multi_thread")]
async fn not_registered_differs_from_out_of_order() {
    let p = Peppol::new();
    assert!(p.lookup([]).await.expect("404 is an answer").is_none());
    for dates in [
        "<ServiceActivationDate>2099-01-01T00:00:00Z</ServiceActivationDate>",
        "<ServiceExpirationDate>2020-01-01T00:00:00Z</ServiceExpirationDate>",
    ] {
        let answer = p.signed(&p.endpoint(RECEIVER, dates));
        let found = p.lookup([(resource("smp.example"), 200, answer)]).await;
        assert!(found.expect("verified").is_none(), "{dates}");
    }
    for (status, kind) in [
        (503, ErrorKind::Transport),
        (429, ErrorKind::Transport),
        (403, ErrorKind::Rejected),
    ] {
        let err = p
            .lookup([(resource("smp.example"), status, String::new())])
            .await
            .expect_err("no answer");
        assert_eq!(err.kind(), kind, "{status}: {err}");
        assert_eq!(err.is_retryable(), kind == ErrorKind::Transport);
    }
}

/// A genuine answer about somebody else, or one changed after signing, is
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_answer_about_another_participant_is_refused() {
    let p = Peppol::new();
    let other = p.signed(&p.endpoint("iso6523-actorid-upis::0088:5790000000002", ""));
    let changed = p
        .signed(&p.endpoint(RECEIVER, ""))
        .replace("https://ap.example/as4", "https://evil.example/as4");
    for answer in [other, changed] {
        let err = p
            .lookup([(resource("smp.example"), 200, answer)])
            .await
            .expect_err("refused");
        assert_eq!(err.kind(), ErrorKind::Rejected, "{err}");
    }
}

/// One redirect is followed and its target verified like the first answer; a
/// second is refused.
#[tokio::test(flavor = "multi_thread")]
async fn one_redirect_is_followed_and_verified() {
    let p = Peppol::new();
    let stranger = Peppol::new();
    let first = || {
        let to = resource("other.example");
        (resource("smp.example"), 200, p.redirect(&to))
    };
    let at_target = |body: String| (resource("other.example"), 200, body);

    let good = at_target(p.signed(&p.endpoint(RECEIVER, "")));
    let partner = p.lookup([first(), good]).await.expect("followed");
    let partner = partner.expect("registered");
    assert!(format!("{partner:?}").contains("POP000002"), "{partner:?}");

    let forged = at_target(stranger.signed(&stranger.endpoint(RECEIVER, "")));
    let again = at_target(p.redirect(&resource("third.example")));
    for target in [forged, again] {
        let err = p.lookup([first(), target]).await.expect_err("refused");
        assert_eq!(err.kind(), ErrorKind::Rejected, "{err}");
    }
}
