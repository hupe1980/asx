//! Peppol network rules that sit above a single protocol: the G3 trust
//! anchors ([`ap_anchor`](crate::peppol::ap_anchor)), participant discovery
//! ([`Smp`](crate::peppol::Smp), BDXL on the OpenPeppol SML), the Message
//! Level Status answer ([`mls`](crate::peppol::mls())) and the "not serviced
//! here" handler answer ([`not_serviced`](crate::peppol::not_serviced)).
//! The wire is [`crate::as4`] under [`crate::Profile::peppol`]. MLS phase-in
//! (Peppol MLS Phase-In 1.0.0): receiving from 2027-02-28, sending from
//! 2027-03-31; MLR is retired on 2027-05-01.
//!
//! ```no_run
//! # async fn f(http: impl asx::HttpClient, local: asx::LocalParty) -> asx::Result<()> {
//! use asx::peppol::{Network, Smp, ap_anchor};
//! let as4 = asx::as4::As4::builder(asx::Profile::peppol())
//!     .local(local)
//!     .trust_anchor(ap_anchor(Network::Production))
//!     .build()?;
//! let smp = Smp::new(http, Network::Production);
//! # Ok(()) }
//! ```

/// The Peppol participant identifier scheme, used everywhere a party is named.
///
/// ISO 6523 ICD-qualified identifiers, e.g. `0088:5790002590993` for a trading
/// participant or `0242:987654` for a Service Provider.
pub(crate) const PEPPOL_PARTICIPANT_SCHEME: &str = "iso6523-actorid-upis";

mod mls;
pub use mls::{MLS_DOCUMENT_TYPE, MLS_PROCESS, Mls, mls};

#[cfg(feature = "peppol")]
use crate::error::{Error, Result, Stage};
#[cfg(feature = "peppol")]
use crate::http_client::HttpClient;
#[cfg(feature = "peppol")]
use crate::keys::Certificate;
#[cfg(feature = "peppol")]
use crate::party::Partner;
#[cfg(feature = "peppol")]
use std::sync::Arc;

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

#[cfg(feature = "peppol")]
/// SMP lookup through BDXL on the network's SML, over the given
/// [`HttpClient`]. The SMP's signature must chain to the shipped G3 SMP CA
/// of that network.
#[derive(Debug, Clone)]
pub struct Smp {
    zone: &'static str,
    http: Arc<dyn HttpClient>,
    anchors: Vec<Certificate>,
    static_smp: Option<String>,
    resolver: Option<Arc<dyn crate::smp::bdxl::BdxlResolver>>,
    /// The SMP signer's revocation, over `http`.
    revocation: Arc<crate::revocation::Revocation>,
}

#[cfg(feature = "peppol")]
impl Smp {
    /// Lookups on the SML of `network`, over `http`. The SMP's signature
    /// must chain to that network's `PEPPOL SERVICE METADATA PUBLISHER CA -
    /// G3`, shipped with the crate.
    pub fn new(http: impl HttpClient, network: Network) -> Smp {
        let zone = match network {
            Network::Production => crate::smp::PEPPOL_PRODUCTION_SML_ZONE,
            Network::Test => crate::smp::PEPPOL_TEST_SML_ZONE,
        };
        let anchor = Certificate::from_pem(SMP_CAS[network as usize])
            .expect("the shipped G3 certificate parses");
        let http: Arc<dyn HttpClient> = Arc::new(http);
        let anchors = vec![anchor];
        Smp {
            zone,
            revocation: Self::revocation(&http, &anchors),
            http,
            anchors,
            static_smp: None,
            resolver: None,
        }
    }

    /// The SMP signer rule: CRL-DP then OCSP; revoked refuses, a status
    /// that cannot be obtained is accepted with a WARN.
    fn revocation(
        http: &Arc<dyn HttpClient>,
        anchors: &[Certificate],
    ) -> Arc<crate::revocation::Revocation> {
        Arc::new(crate::revocation::Revocation::new(
            crate::revocation::RevocationRule::smp(),
            http.clone(),
            crate::clock::system(),
            anchors.iter().map(|a| a.x509().clone()).collect(),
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
        self.anchors = vec![certificate];
        self.revocation = Self::revocation(&self.http, &self.anchors);
        self
    }

    /// `participant` / `document_type` / `process` are `scheme::value`
    /// identifiers (Peppol Policy for use of identifiers 4.4.0). Returns a
    /// `Partner` carrying endpoint, AP certificate (signing and encryption)
    /// and party id = certificate CN, type
    /// `urn:fdc:peppol.eu:2017:identifiers:ap` (Peppol AS4 §4.5).
    pub async fn lookup(
        &self,
        participant: &str,
        document_type: &str,
        process: &str,
    ) -> Result<Partner> {
        let value = |id: &str| id.split_once("::").map_or(id, |(_, v)| v).to_string();
        let mut config = match &self.static_smp {
            Some(url) => crate::smp::SmpConfig::with_static_smp(url.clone()),
            None => crate::smp::SmpConfig {
                sml_zone: self.zone.to_string(),
                ..crate::smp::SmpConfig::peppol_production()
            },
        };
        let anchors = crate::crypto::wssec::OwnedChainPolicy::production(
            self.anchors.iter().map(Certificate::pem).collect(),
        );
        config.signature_policy = crate::smp::SmpSignaturePolicy::Verify(Box::new(anchors));
        let mut client = crate::smp::SmpClient::with_config(config);
        if let Some(resolver) = &self.resolver {
            client = client.with_resolver(resolver.clone());
        } else if self.static_smp.is_none() {
            let resolver = crate::smp::bdxl::HickoryBdxlResolver::from_system_config()
                .map_err(|e| Error::from_internal(Stage::SmpLookup, e))?;
            client = client.with_resolver(Arc::new(resolver));
        }
        let request = crate::smp::SmpLookupRequest::new(
            value(participant),
            value(document_type),
            value(process),
        );
        let endpoint = client
            .lookup_endpoint_with(request, self.http.as_ref())
            .await
            .map_err(|e| Error::from_internal(Stage::SmpLookup, e))?;
        let outcome = self.revocation.check(&endpoint.signer_path).await;
        if outcome.refused() {
            return Err(Error::new(
                crate::ErrorKind::Rejected,
                format!("the SMP signer: {}", outcome.describe()),
            ));
        }
        let der = endpoint
            .certificate_der_b64
            .as_deref()
            .and_then(|b64| {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(b64.split_whitespace().collect::<String>())
                    .ok()
            })
            .ok_or_else(|| {
                Error::new(
                    crate::ErrorKind::Rejected,
                    "the SMP endpoint carries no access point certificate",
                )
            })?;
        let certificate = Certificate::from_der(&der)?;
        let cn = certificate.subject_cn().ok_or_else(|| {
            Error::new(
                crate::ErrorKind::Rejected,
                format!(
                    "the access point certificate has no single CN ({})",
                    crate::Profile::peppol().cite("4.5")
                ),
            )
        })?;
        Ok(Partner::new(cn)
            .endpoint(endpoint.url)
            .signing_cert(certificate.clone())
            .encryption_cert(certificate))
    }
}

#[cfg(feature = "peppol")]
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
