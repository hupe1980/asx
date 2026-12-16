/// The algorithm registry: the one URI table.
#[cfg(any(feature = "as2", feature = "as4"))]
pub(crate) mod alg;
#[cfg(feature = "as2")]
pub mod as2_smime;
/// The CMS algorithm table AS2 signs, seals, verifies and opens with.
#[cfg(feature = "as2")]
pub(crate) mod cms_alg;
#[cfg(any(feature = "as2", feature = "as4"))]
pub mod compression;
pub mod fingerprint;
/// Signing key abstraction — `SigningKeyProvider` trait + `PemSigningKeyProvider` default.
#[cfg(any(feature = "as2", feature = "as4"))]
pub mod signing;
#[cfg(feature = "as4")]
pub mod soap_builder;
#[cfg(any(feature = "as2", feature = "as4"))]
pub mod wssec;

pub use fingerprint::CertFingerprint;

/// A store of trust anchors. An anchor is a trust point in its own right
/// (RFC 5280 §6.1.1 (d)): a path may end at a configured intermediate CA,
/// so `PEPPOL ACCESS POINT CA - G3` alone admits access points and not the
/// SMPs that share its root. A configured CA issued by another configured
/// anchor is no trust point but an intermediate: the path runs on to its
/// issuer, whose CRL can revoke it. Certificates a message carries are
/// never anchors.
#[cfg(any(feature = "as2", feature = "as4"))]
pub(crate) fn anchor_store<'a>(
    anchors: impl IntoIterator<Item = &'a openssl::x509::X509>,
    at: Option<std::time::SystemTime>,
) -> Result<openssl::x509::store::X509Store, openssl::error::ErrorStack> {
    use openssl::x509::X509VerifyResult;
    use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
    let anchors: Vec<&openssl::x509::X509> = anchors.into_iter().collect();
    let hierarchy = anchors.iter().any(|issuer| {
        anchors.iter().any(|subject| {
            issuer.to_der().ok() != subject.to_der().ok()
                && issuer.issued(subject) == X509VerifyResult::OK
        })
    });
    let mut builder = openssl::x509::store::X509StoreBuilder::new()?;
    let mut param = X509VerifyParam::new()?;
    if !hierarchy {
        param.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
    }
    if let Some(at) = at {
        param.set_time(crate::time_utils::unix_secs(at) as _);
    }
    builder.set_param(&param)?;
    for anchor in anchors {
        builder.add_cert(anchor.clone())?;
    }
    Ok(builder.build())
}
