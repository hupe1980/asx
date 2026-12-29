//! Peppol network rules that sit above a single protocol: the G3 trust
//! anchors ([`ap_anchor`]), participant discovery
//! (`Smp`, BDXL on the OpenPeppol SML; feature `peppol`), the business
//! message envelope ([`Envelope`]), the Message
//! Level Status answer ([`mls`](crate::peppol::mls())) and the "not serviced
//! here" handler answer ([`not_serviced`]).
//! The wire is [`crate::as4`] under [`crate::Profile::peppol`]. MLS phase-in
//! (Peppol MLS Phase-In 1.0.0): receiving from 2027-02-28, sending from
//! 2027-03-31; MLR is retired on 2027-05-01.
//!
//! ```no_run
//! # fn f(local: asx::LocalParty) -> asx::Result<()> {
//! use asx::peppol::{Network, Smp, ap_anchor};
//! let as4 = asx::as4::As4::builder(asx::Profile::peppol())
//!     .local(local)
//!     .trust_anchor(ap_anchor(Network::Production))
//!     .build()?;
//! let smp = Smp::new(Network::Production)?;
//! # Ok(()) }
//! ```

/// The Peppol participant identifier scheme, used everywhere a party is named.
///
/// ISO 6523 ICD-qualified identifiers, e.g. `0088:5790002590993` for a trading
/// participant or `0242:987654` for a Service Provider.
pub(crate) const PEPPOL_PARTICIPANT_SCHEME: &str = "iso6523-actorid-upis";

/// The scheme of a document type identifier that names none.
pub(crate) const DOCUMENT_TYPE_SCHEME: &str = "busdox-docid-qns";
/// The scheme of a process identifier that names none.
pub(crate) const PROCESS_SCHEME: &str = "cenbii-procid-ubl";

mod envelope;
mod mls;
mod sbdh;
pub use envelope::Envelope;
pub use mls::{MLS_DOCUMENT_TYPE, MLS_PROCESS, Mls, mls};

use crate::keys::Certificate;
#[cfg(feature = "peppol")]
use {
    crate::error::{Error, ErrorKind, Result, Stage},
    crate::http_client::HttpClient,
    crate::party::Partner,
    std::sync::Arc,
};

/// A Peppol network: its SML and its G3 certificate authorities
/// (Peppol PKI 2025).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// The production network (`sml.prod.tech.peppol.org`).
    Production,
    /// The test network (`sml.test.tech.peppol.org`).
    Test,
}

/// `PEPPOL SERVICE METADATA PUBLISHER CA - G3`, production and test.
#[cfg(any(feature = "peppol", test))]
const SMP_CAS: [&[u8]; 2] = [
    include_bytes!("peppol/g3/smp-ca.pem"),
    include_bytes!("peppol/g3/smp-test-ca.pem"),
];

/// The trust anchor for the access points of `network`: `PEPPOL ACCESS
/// POINT CA - G3` (or its `TEST` twin), shipped with the crate. Pass it to
/// [`Builder::trust_anchor`](crate::Builder::trust_anchor). The G3 root is
/// not an anchor: it also issues SMP certificates.
pub fn ap_anchor(network: Network) -> Certificate {
    Certificate::from_pem(crate::profile::PEPPOL_AP_CAS[network as usize])
        .expect("the shipped G3 certificate parses")
}

/// Finds the access point that receives for a participant: BDXL on the
/// network's SML, then the SMP it names (Peppol SMP 1.4.0). The SMP's
/// signature must chain to the shipped G3 SMP CA of that network.
///
/// Keep one per network: it reuses its DNS resolver, its connections and the
/// revocation answers. Clones share them.
#[cfg(feature = "peppol")]
#[derive(Debug, Clone)]
pub struct Smp {
    zone: &'static str,
    http: Arc<dyn HttpClient>,
    anchor: Certificate,
    static_smp: Option<String>,
    resolver: Arc<dyn crate::smp::BdxlResolver>,
    clock: crate::clock::SharedClock,
    /// The SMP signer's revocation, over `http`.
    revocation: Arc<crate::revocation::Revocation>,
}

#[cfg(feature = "peppol")]
impl Smp {
    /// Lookups on `network`, over the built-in HTTPS client and the system's
    /// DNS configuration. Fails with [`ErrorKind::Config`] when either cannot
    /// be set up.
    pub fn new(network: Network) -> Result<Smp> {
        let http = crate::http_client::BuiltinClient::new(
            crate::transport::tls::TlsPolicy::Platform,
            None,
            Arc::default(),
        )
        .map_err(|detail| Error::config(format!("the SMP client: {detail}")))?;
        let resolver = crate::smp::HickoryBdxlResolver::from_system_config()
            .map_err(|e| Error::from_internal(Stage::SmpLookup, e))?;
        let http: Arc<dyn HttpClient> = Arc::new(http);
        let anchor = Certificate::from_pem(SMP_CAS[network as usize])
            .expect("the shipped G3 certificate parses");
        let clock = crate::clock::system();
        Ok(Smp {
            zone: match network {
                Network::Production => crate::smp::PEPPOL_PRODUCTION_SML_ZONE,
                Network::Test => crate::smp::PEPPOL_TEST_SML_ZONE,
            },
            revocation: Self::revocation(&http, &anchor, &clock),
            http,
            anchor,
            static_smp: None,
            resolver: Arc::new(resolver),
            clock,
        })
    }

    /// Use this client instead of the built-in one, e.g. behind a proxy.
    pub fn http_client(mut self, http: impl HttpClient) -> Smp {
        self.http = Arc::new(http);
        self.revocation = Self::revocation(&self.http, &self.anchor, &self.clock);
        self
    }

    /// The SMP signer rule: CRL-DP then OCSP; revoked refuses, a status
    /// that cannot be obtained is accepted with a WARN.
    fn revocation(
        http: &Arc<dyn HttpClient>,
        anchor: &Certificate,
        clock: &crate::clock::SharedClock,
    ) -> Arc<crate::revocation::Revocation> {
        Arc::new(crate::revocation::Revocation::new(
            crate::revocation::RevocationRule::smp(),
            http.clone(),
            clock.clone(),
            vec![anchor.x509().clone()],
            Vec::new(),
            None,
        ))
    }

    /// Test hook: skip BDXL and query this SMP base URL.
    #[doc(hidden)]
    pub fn __with_static_smp(mut self, base_url: &str) -> Smp {
        self.static_smp = Some(base_url.to_string());
        self
    }

    /// Test hook: trust this anchor instead of the shipped G3 SMP CA.
    #[doc(hidden)]
    pub fn __with_anchor(mut self, certificate: Certificate) -> Smp {
        self.anchor = certificate;
        self.revocation = Self::revocation(&self.http, &self.anchor, &self.clock);
        self
    }

    /// The access point that receives `document_type` in `process` for
    /// `participant`, or `None` when the participant is not registered or has
    /// no active AS4 endpoint for them.
    ///
    /// Identifiers are `scheme::value`, as [`Envelope`] returns them. The
    /// partner carries the endpoint, the access point's certificate (signing
    /// and encryption) and its CN as party id (Peppol AS4 2.0.3 §4.5).
    ///
    /// An SMP or DNS outage is [`ErrorKind::Transport`] and worth a retry. An
    /// answer that is not signed by the network's SMP CA, or that is about
    /// another participant or document type, is [`ErrorKind::Rejected`].
    pub async fn lookup(
        &self,
        participant: &str,
        document_type: &str,
        process: &str,
    ) -> Result<Option<Partner>> {
        use tracing::Instrument as _;
        let lookup = |e| Error::from_internal(Stage::SmpLookup, e);
        let question = crate::smp::Question {
            participant: crate::smp::Id::parse("participant", participant).map_err(lookup)?,
            document_type: crate::smp::Id::parse("document type", document_type).map_err(lookup)?,
            process: crate::smp::Id::parse("process", process).map_err(lookup)?,
        };
        // Schemes only: a participant identifier is a party, not telemetry.
        let span = tracing::debug_span!(
            target: "asx",
            "asx.smp_lookup",
            participant_scheme = question.participant.scheme,
            document_type = question.document_type.scheme,
            transport_profile = crate::smp::PEPPOL_AS4_TRANSPORT_PROFILE,
            outcome = tracing::field::Empty,
        );
        let result = self.find(&question).instrument(span.clone()).await;
        crate::telemetry::child_outcome(&span, &result);
        result
    }

    async fn find(&self, question: &crate::smp::Question<'_>) -> Result<Option<Partner>> {
        let lookup = |e| Error::from_internal(Stage::SmpLookup, e);
        let base = match &self.static_smp {
            Some(base) => base.clone(),
            None => {
                let name = crate::smp::bdxl_dns_name(
                    question.participant.scheme,
                    question.participant.value,
                    self.zone,
                );
                let records = self.resolver.lookup_naptr(&name).await.map_err(lookup)?;
                match crate::smp::select_smp_base_url(&records) {
                    Err(e) if e.code == crate::core::ErrorCode::NotFound => return Ok(None),
                    base => base.map_err(lookup)?,
                }
            }
        };
        let url = crate::smp::service_url(&base, question);
        let endpoint = match self.ask(&url, question).await? {
            // "the client MUST follow the first redirect reference", and
            // SHOULD NOT follow a second (SMP 1.4.0 §4.3). The answer there
            // is verified like any other.
            Some(crate::smp::Answer::Redirect(to)) => match self.ask(&to, question).await? {
                Some(crate::smp::Answer::Redirect(_)) => {
                    return Err(Error::new(
                        ErrorKind::Rejected,
                        "the SMP redirect leads to another redirect",
                    ));
                }
                Some(crate::smp::Answer::Endpoint(endpoint)) => endpoint,
                None => None,
            },
            Some(crate::smp::Answer::Endpoint(endpoint)) => endpoint,
            None => None,
        };
        endpoint.map(partner).transpose()
    }

    /// One SMP resource: fetched, verified, its signer not revoked.
    async fn ask(
        &self,
        url: &str,
        question: &crate::smp::Question<'_>,
    ) -> Result<Option<crate::smp::Answer>> {
        let lookup = |e| Error::from_internal(Stage::SmpLookup, e);
        let Some(body) = crate::smp::fetch(self.http.as_ref(), url)
            .await
            .map_err(lookup)?
        else {
            return Ok(None);
        };
        let anchors = crate::crypto::wssec::OwnedChainPolicy::production(vec![self.anchor.pem()]);
        let (answer, signer_path) =
            crate::smp::read_metadata(&body, question, &anchors, self.clock.now())
                .map_err(lookup)?;
        let outcome = self.revocation.check(&signer_path).await;
        if outcome.refused() {
            return Err(Error::new(
                ErrorKind::Rejected,
                format!("the SMP signer: {}", outcome.describe()),
            ));
        }
        Ok(Some(answer))
    }
}

/// The access point an endpoint names.
#[cfg(feature = "peppol")]
fn partner(endpoint: crate::smp::Endpoint) -> Result<Partner> {
    use base64::Engine as _;
    let rejected = |detail: String| Error::new(ErrorKind::Rejected, detail);
    let certificate = base64::engine::general_purpose::STANDARD
        .decode(&endpoint.certificate_b64)
        .ok()
        .and_then(|der| Certificate::from_der(&der).ok())
        .ok_or_else(|| rejected("the SMP endpoint's certificate is not readable".into()))?;
    let cn = certificate.subject_cn().ok_or_else(|| {
        rejected(format!(
            "the access point certificate has no single CN ({})",
            crate::Profile::peppol().cite("4.5")
        ))
    })?;
    Ok(Partner::new(cn)
        .endpoint(endpoint.url)
        .signing_cert(certificate.clone())
        .encryption_cert(certificate))
}

/// The handler answer "receiver not serviced here": EBMS:0004 with
/// `PEPPOL:NOT_SERVICED` (Peppol AS4 §4.4).
pub fn not_serviced() -> crate::Reject {
    crate::Reject::with_fault(crate::inbound::Fault::NotServiced)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shipped CAs are the ones OpenPeppol publishes ("Peppol PKI 2025 -
    /// Certificate Authorities", SHA-256 fingerprints).
    #[test]
    fn shipped_g3_cas_match_the_published_fingerprints() {
        let sha256 = |pem: &[u8]| {
            let der = Certificate::from_pem(pem).unwrap().der().to_vec();
            openssl::sha::sha256(&der)
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":")
        };
        for (pem, published) in [
            (
                crate::profile::PEPPOL_AP_CAS[0],
                "B6:5E:37:5A:58:26:AD:A1:65:17:B2:AA:8A:88:1B:6F:CA:FF:5E:48:E7:55:9B:9E:96:BB:A5:C6:49:21:F9:00",
            ),
            (
                crate::profile::PEPPOL_AP_CAS[1],
                "D2:44:5A:0F:11:5E:E6:4C:C1:41:A8:49:FE:14:29:27:FE:57:01:B7:D9:B5:8D:3E:6F:53:99:31:62:11:5C:C0",
            ),
            (
                SMP_CAS[0],
                "D9:E1:74:67:C6:9E:51:FC:4F:5C:52:63:54:2F:C6:8D:2A:BB:A5:DF:AA:E6:2E:87:FB:D6:82:9F:1D:E6:21:C4",
            ),
            (
                SMP_CAS[1],
                "EB:78:DA:BB:62:2B:BC:70:15:92:F0:85:BC:27:AB:81:7F:E1:C0:D4:75:3A:E8:29:68:2E:81:27:B3:B0:0C:E7",
            ),
        ] {
            assert_eq!(sha256(pem), published);
        }
        assert!(
            ap_anchor(Network::Test)
                .subject_cn()
                .unwrap()
                .contains("TEST")
        );
        assert!(
            !ap_anchor(Network::Production)
                .subject_cn()
                .unwrap()
                .contains("TEST")
        );
    }
}
