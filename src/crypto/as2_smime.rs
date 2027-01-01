//! Verification of the CMS `SignedData` AS2 carries (RFC 5652 §5), on the
//! octets the MIME framing hands over.

use openssl::cms::CmsContentInfo;
use openssl::stack::Stack;
use openssl::x509::{X509, X509StoreContext};
use std::borrow::Cow;

use crate::core::{AsxError, ErrorCode, ErrorContext, Result};
use crate::crypto::wssec;

/// What a CMS signature is verified against.
#[derive(Debug, Clone)]
pub(crate) struct As2SmimeVerificationOptions<'a> {
    /// The certificates the signer may be (the partner's pinned signing
    /// certificates). The `SignerInfo`'s `sid` selects exactly one of them;
    /// a certificate carried in the message never becomes the signer.
    pub signers: &'a [crate::keys::Certificate],
    /// The signature algorithms the profile accepts.
    pub algorithms: crate::crypto::cms_alg::As2Algorithms,
    /// The anchors the signer must chain to (offline; revocation is the
    /// caller's, on [`VerifiedSmimeEntity::signer_path`]).
    pub chain_policy: wssec::ChainPolicy<'a>,
    /// Intermediate CA certificates (PEM) for path building.
    pub intermediate_ca_pems: &'a [String],
}

/// Verify the `SignedData` in `cms` (BER). `detached` is the signed content of
/// a `multipart/signed`; without it the content is the encapsulated one.
///
/// # Cancel Safety
///
/// Synchronous and CPU-bound: run it on a blocking thread
/// (`crate::runtime::spawn_crypto`).
pub(crate) fn verify_signed_data<'a>(
    cms: &[u8],
    detached: Option<&'a [u8]>,
    options: As2SmimeVerificationOptions<'_>,
) -> Result<VerifiedSmimeEntity<'a>> {
    let span = crate::telemetry::verify_span("cms-signed-data", None);
    let result = span.in_scope(|| verify_signed_data_inner(cms, detached, options));
    crate::telemetry::child_outcome(&span, &result);
    result
}

/// Read a BER `ContentInfo` with OpenSSL without panicking: the `openssl`
/// crate unwraps the UTF-8 decoding of OpenSSL's error data, which hostile
/// input can reach. Such input is unparseable, not a crash.
pub(crate) fn read_cms(ber: &[u8]) -> std::result::Result<CmsContentInfo, String> {
    std::panic::catch_unwind(|| CmsContentInfo::from_der(ber).map_err(|err| err.to_string()))
        .unwrap_or_else(|_| Err("the CMS structure is not parseable".to_string()))
}

/// `ber` re-encoded as DER through OpenSSL (a streaming sender uses
/// indefinite lengths).
pub(crate) fn normalize_cms(ber: &[u8]) -> Option<Vec<u8>> {
    read_cms(ber).ok()?.to_der().ok()
}

fn verify_failed(detail: impl Into<String>) -> AsxError {
    AsxError::new(
        ErrorCode::SecurityVerificationFailed,
        detail,
        ErrorContext::new("as2_smime_verify"),
    )
}

/// The signature algorithm is outside the profile's set: a policy refusal
/// (`insufficient-message-security`), decided before any signature work.
fn algorithm_refused(detail: impl Into<String>) -> AsxError {
    AsxError::new(
        ErrorCode::PolicyViolation,
        detail,
        ErrorContext::new("as2_smime_verify_algorithm"),
    )
}

/// Whether `sid` names `cert` (issuer-serial or SKI).
fn sid_names(sid: &cms::signed_data::SignerIdentifier, cert: &crate::keys::Certificate) -> bool {
    use cms::signed_data::SignerIdentifier;
    use der::Decode as _;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            cms::cert::x509::Certificate::from_der(cert.der()).is_ok_and(|parsed| {
                let tbs = &parsed.tbs_certificate;
                ias.issuer == tbs.issuer && ias.serial_number == tbs.serial_number
            })
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => cert
            .ski_candidates()
            .iter()
            .any(|c| c.as_slice() == ski.0.as_bytes()),
    }
}

/// The fields of the one `SignerInfo` that decide who signed and how.
struct SignerFields {
    sid: cms::signed_data::SignerIdentifier,
    digest_alg: cms::cert::x509::spki::AlgorithmIdentifierOwned,
    signature_algorithm: cms::cert::x509::spki::AlgorithmIdentifierOwned,
}

/// The one `SignerInfo` of a DER `ContentInfo` carrying `SignedData`
/// (RFC 5652 §5.1, §5.3), read field by field: the certificate and CRL
/// sets are left to OpenSSL, because senders put duplicates and unsorted
/// members there, which a strict `SET OF` decoder refuses.
fn one_signer_info(der: &[u8]) -> std::result::Result<SignerFields, String> {
    use der::asn1::AnyRef;
    use der::{Decode as _, Encode as _, Reader as _, Tag, TagNumber, Tagged as _};
    let bad = |what: &str| format!("the CMS SignedData does not parse: {what}");
    let info = cms::content_info::ContentInfo::from_der(der).map_err(|e| bad(&e.to_string()))?;
    if info.content_type != crate::crypto::cms_alg::ID_SIGNED_DATA {
        return Err("the CMS content is not SignedData".into());
    }
    let fields: Vec<AnyRef<'_>> = AnyRef::from(&info.content)
        .sequence(|reader| {
            let mut fields = Vec::new();
            while !reader.is_finished() {
                fields.push(reader.decode::<AnyRef<'_>>()?);
            }
            Ok(fields)
        })
        .map_err(|e| bad(&e.to_string()))?;
    // version, digestAlgorithms, encapContentInfo, [0] certificates,
    // [1] crls, signerInfos: the last field is the SignerInfo SET.
    let signer_infos = fields
        .last()
        .filter(|f| f.tag() == Tag::Set && fields.len() >= 4)
        .ok_or_else(|| bad("no signerInfos"))?;
    let mut members =
        der::SliceReader::new(signer_infos.value()).map_err(|e| bad(&e.to_string()))?;
    let mut infos = Vec::new();
    while !members.is_finished() {
        infos.push(
            members
                .decode::<AnyRef<'_>>()
                .map_err(|e| bad(&e.to_string()))?,
        );
    }
    let [info] = infos.as_slice() else {
        return Err("the CMS SignedData must carry exactly one SignerInfo".into());
    };
    let parts: Vec<AnyRef<'_>> = info
        .sequence(|reader| {
            let mut parts = Vec::new();
            while !reader.is_finished() {
                parts.push(reader.decode::<AnyRef<'_>>()?);
            }
            Ok(parts)
        })
        .map_err(|e| bad(&e.to_string()))?;
    // version, sid, digestAlgorithm, [0] signedAttrs OPTIONAL,
    // signatureAlgorithm, signature, [1] unsignedAttrs OPTIONAL.
    let signed_attrs = parts.get(3).is_some_and(|p| {
        p.tag()
            == Tag::ContextSpecific {
                constructed: true,
                number: TagNumber::N0,
            }
    });
    let at = |i: usize| -> std::result::Result<Vec<u8>, String> {
        parts
            .get(i)
            .ok_or_else(|| bad("a SignerInfo field is missing"))?
            .to_der()
            .map_err(|e| bad(&e.to_string()))
    };
    let decode_err = |e: der::Error| bad(&e.to_string());
    Ok(SignerFields {
        sid: cms::signed_data::SignerIdentifier::from_der(&at(1)?).map_err(decode_err)?,
        digest_alg: cms::cert::x509::spki::AlgorithmIdentifierOwned::from_der(&at(2)?)
            .map_err(decode_err)?,
        signature_algorithm: cms::cert::x509::spki::AlgorithmIdentifierOwned::from_der(&at(
            if signed_attrs { 4 } else { 3 },
        )?)
        .map_err(decode_err)?,
    })
}

fn verify_signed_data_inner<'a>(
    ber: &[u8],
    detached: Option<&'a [u8]>,
    options: As2SmimeVerificationOptions<'_>,
) -> Result<VerifiedSmimeEntity<'a>> {
    use crate::crypto::cms_alg::SignatureAlg;
    use der::Decode as _;

    if options.chain_policy.trust_anchor_pems.is_empty() {
        return Err(verify_failed(
            "AS2 CMS verification requires at least one trust anchor",
        ));
    }

    let mut cms = read_cms(ber)
        .map_err(|e| verify_failed(format!("failed to parse the CMS structure: {e}")))?;
    // What decides the signer is read from the octets OpenSSL verifies; only
    // BER that is not DER is re-encoded for it.
    let der = if cms::content_info::ContentInfo::from_der(ber).is_ok() {
        Cow::Borrowed(ber)
    } else {
        Cow::Owned(
            cms.to_der()
                .map_err(|e| verify_failed(format!("the CMS structure cannot be encoded: {e}")))?,
        )
    };

    // The structure first: exactly one signer, an accepted algorithm, and a
    // configured certificate it names — before any signature operation.
    let signer_info = one_signer_info(&der).map_err(verify_failed)?;
    let algorithm =
        SignatureAlg::classify(&signer_info.digest_alg, &signer_info.signature_algorithm)
            .ok_or_else(|| {
                algorithm_refused(format!(
                    "signature algorithm {} with digest {} is not accepted (SHA-2 only)",
                    signer_info.signature_algorithm.oid, signer_info.digest_alg.oid
                ))
            })?;
    if !options.algorithms.accepts_signature(algorithm) {
        return Err(algorithm_refused(format!(
            "{algorithm:?} is not accepted by the profile"
        )));
    }
    let mut named = options
        .signers
        .iter()
        .filter(|cert| sid_names(&signer_info.sid, cert));
    let signer = match (named.next(), named.next()) {
        (Some(one), None) => one,
        (None, _) => {
            return Err(verify_failed(
                "the CMS signer is not a pinned certificate of the partner",
            ));
        }
        (Some(_), Some(_)) => {
            return Err(verify_failed(
                "the CMS signer identifier names more than one pinned certificate",
            ));
        }
    };
    tracing::Span::current().record(
        "signer.fingerprint",
        crate::telemetry::fingerprint(signer.der()).as_str(),
    );

    let fresh_store;
    let store: &openssl::x509::store::X509StoreRef =
        match options.chain_policy.pre_built_x509_store.as_deref() {
            Some(store) => store,
            None => {
                let mut anchors = Vec::new();
                for pem in options.chain_policy.trust_anchor_pems {
                    anchors.extend(X509::stack_from_pem(pem.as_bytes()).map_err(|e| {
                        verify_failed(format!("invalid trust-anchor certificate PEM: {e}"))
                    })?);
                }
                fresh_store = crate::crypto::anchor_store(&anchors, None)
                    .map_err(|e| verify_failed(format!("the X509 trust store: {e}")))?;
                &fresh_store
            }
        };
    let mut certs = Stack::new().map_err(|e| verify_failed(format!("certificate stack: {e}")))?;
    certs
        .push(signer.x509().clone())
        .map_err(|e| verify_failed(format!("certificate stack: {e}")))?;
    for pem in options.intermediate_ca_pems {
        for cert in X509::stack_from_pem(pem.as_bytes())
            .map_err(|e| verify_failed(format!("invalid intermediate CA certificate PEM: {e}")))?
        {
            certs
                .push(cert)
                .map_err(|e| verify_failed(format!("certificate stack: {e}")))?;
        }
    }

    // CMS_verify (PKCS7_verify cannot verify RSASSA-PSS). NOINTERN: the
    // signer comes from `certs`, never from the message.
    let mut encapsulated = Vec::new();
    cms.verify(
        Some(&certs),
        Some(store),
        detached,
        detached.is_none().then_some(&mut encapsulated),
        openssl::cms::CMSOptions::NOINTERN | openssl::cms::CMSOptions::BINARY,
    )
    .map_err(|err| verify_failed(format!("CMS signature verification failed: {err}")))?;

    Ok(VerifiedSmimeEntity {
        digest: algorithm.hash(),
        // Detached: the exact octets that were signed. Opaque: the
        // encapsulated content.
        entity: detached.map_or(Cow::Owned(encapsulated), Cow::Borrowed),
        signer_path: signer_path(store, signer.x509(), &certs)?,
        signer: signer.clone(),
    })
}

/// The certification path of `signer` through `untrusted` to an anchor in
/// `store`, signer first, anchor last.
fn signer_path(
    store: &openssl::x509::store::X509StoreRef,
    signer: &openssl::x509::X509Ref,
    untrusted: &Stack<X509>,
) -> Result<Vec<X509>> {
    let failed = |detail: String| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            detail,
            ErrorContext::new("as2_smime_verify"),
        )
    };
    let mut context = X509StoreContext::new().map_err(|e| failed(format!("PKIX context: {e}")))?;
    let (valid, path) = context
        .init(store, signer, untrusted, |ctx| {
            let valid = ctx.verify_cert()?;
            let path = ctx
                .chain()
                .map(|chain| chain.iter().map(|c| c.to_owned()).collect::<Vec<_>>())
                .unwrap_or_default();
            Ok((valid, path))
        })
        .map_err(|e| failed(format!("PKIX certificate validation failed: {e}")))?;
    if !valid || path.is_empty() {
        return Err(failed(
            "the CMS signer does not chain to a configured trust anchor".into(),
        ));
    }
    Ok(path)
}

/// The MIME entity a CMS `SignedData` covered, and who signed it.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedSmimeEntity<'a> {
    /// The exact signed octets, headers and content: the RFC 4130 §7.3.1 MIC
    /// input. Never re-serialized or normalized, or the MIC would not match
    /// the sender's.
    pub(crate) entity: Cow<'a, [u8]>,
    /// The digest algorithm of the signature (RFC 4130 §7.4.3: the MIC's,
    /// unless the sender asked for another).
    pub(crate) digest: crate::crypto::cms_alg::Hash,
    /// The pinned certificate whose signature verified.
    pub(crate) signer: crate::keys::Certificate,
    /// The signer's validated path, signer first, anchor last.
    pub(crate) signer_path: Vec<X509>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::cms::CMSOptions;
    use openssl::pkey::PKey;

    /// Self-signed RSA-2048 certificate and PKCS#8 key (PEM), generated
    /// inline so the test also runs without the `testing` feature.
    fn self_signed_rsa_pair(common_name: &str) -> (Vec<u8>, Vec<u8>) {
        use openssl::asn1::Asn1Time;
        use openssl::bn::BigNum;
        use openssl::rsa::Rsa;
        use openssl::x509::X509NameBuilder;
        use openssl::x509::extension::{BasicConstraints, KeyUsage};

        let pkey = PKey::from_rsa(Rsa::generate(2048).expect("rsa")).expect("pkey");
        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_text("CN", common_name).expect("cn");
        let name = name.build();
        let mut builder = X509::builder().expect("builder");
        builder.set_version(2).expect("version");
        builder
            .set_serial_number(
                &BigNum::from_u32(1)
                    .expect("bn")
                    .to_asn1_integer()
                    .expect("serial"),
            )
            .expect("serial");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("nb"))
            .expect("not before");
        builder
            .set_not_after(&Asn1Time::days_from_now(1).expect("na"))
            .expect("not after");
        builder.set_pubkey(&pkey).expect("pubkey");
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .expect("ku"),
            )
            .expect("ku ext");
        builder
            .append_extension(BasicConstraints::new().critical().build().expect("bc"))
            .expect("bc ext");
        builder
            .sign(&pkey, openssl::hash::MessageDigest::sha256())
            .expect("sign");
        let cert = builder.build();
        (
            cert.to_pem().expect("cert pem"),
            pkey.private_key_to_pem_pkcs8().expect("key pem"),
        )
    }

    /// A `SignedData` over `content` made by OpenSSL.
    fn sign(content: &[u8], key_pem: &[u8], cert_pem: &[u8], options: CMSOptions) -> Vec<u8> {
        let key = PKey::private_key_from_pem(key_pem).expect("key");
        let cert = X509::from_pem(cert_pem).expect("cert");
        CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(content),
            options | CMSOptions::BINARY,
        )
        .expect("sign")
        .to_der()
        .expect("der")
    }

    #[test]
    fn only_a_configured_certificate_can_be_the_signer() {
        let (cert_pem, key_pem) = self_signed_rsa_pair("as2-pin");
        let (other_pem, _) = self_signed_rsa_pair("as2-other");
        let entity = b"Content-Type: text/plain\r\n\r\nhello";
        // The message embeds its signer; NOINTERN never takes it from there.
        let signed = sign(entity, &key_pem, &cert_pem, CMSOptions::DETACHED);
        let opaque = sign(entity, &key_pem, &cert_pem, CMSOptions::empty());
        let anchors = vec![String::from_utf8(cert_pem.clone()).expect("utf8")];
        let verify = |cms: &[u8], detached: Option<&'static [u8]>, signer: &[u8]| {
            let signers = [crate::keys::Certificate::from_pem(signer).expect("cert")];
            verify_signed_data(
                cms,
                detached,
                As2SmimeVerificationOptions {
                    signers: &signers,
                    algorithms: crate::crypto::cms_alg::As2Algorithms::Rfc4130,
                    chain_policy: wssec::ChainPolicy {
                        trust_anchor_pems: &anchors,
                        require_chain_validation: true,
                        pre_parsed_trust_anchors: None,
                        pre_built_x509_store: None,
                    },
                    intermediate_ca_pems: &[],
                },
            )
        };
        for (cms, detached) in [(&signed, Some(&entity[..])), (&opaque, None)] {
            let verified = verify(cms, detached, &cert_pem).expect("the configured signer");
            assert_eq!(verified.entity.as_ref(), entity);
        }
        assert!(verify(&signed, Some(b"other"), &cert_pem).is_err());
        assert!(verify(&signed, None, &cert_pem).is_err());
        let err = verify(&signed, Some(entity), &other_pem)
            .expect_err("another certificate is not the signer");
        assert!(
            err.message.contains("not a pinned certificate"),
            "{}",
            err.message
        );
    }

    /// A second `SignerInfo` is refused before any signature is
    /// verified.
    #[test]
    fn two_signer_infos_are_refused() {
        use der::{Decode as _, Encode as _};
        let (cert_pem, key_pem) = self_signed_rsa_pair("as2-two");
        let der = sign(b"hi", &key_pem, &cert_pem, CMSOptions::DETACHED);
        assert!(one_signer_info(&der).is_ok());
        // Re-encode the SignedData with its SignerInfo twice, the copy's
        // signature changed (the certificate SET stays as OpenSSL wrote it).
        use der::asn1::{Any, AnyRef};
        use der::{Reader as _, Tag};
        let info = cms::content_info::ContentInfo::from_der(&der).expect("content info");
        let fields: Vec<Vec<u8>> = AnyRef::from(&info.content)
            .sequence(|reader| {
                let mut fields = Vec::new();
                while !reader.is_finished() {
                    fields.push(reader.decode::<AnyRef<'_>>()?.to_der()?);
                }
                Ok(fields)
            })
            .expect("fields");
        let (set, rest) = fields.split_last().expect("signerInfos");
        let member = AnyRef::from_der(set).expect("set").value().to_vec();
        let mut copy = member.clone();
        *copy.last_mut().expect("signature") ^= 1;
        let set = Any::new(Tag::Set, [member, copy].concat())
            .expect("set")
            .to_der()
            .expect("der");
        let body: Vec<u8> = rest.iter().flatten().copied().chain(set).collect();
        let two = cms::content_info::ContentInfo {
            content_type: info.content_type,
            content: Any::new(Tag::Sequence, body).expect("seq"),
        }
        .to_der()
        .expect("der");
        let err = one_signer_info(&two).err().expect("refused");
        assert!(err.contains("exactly one SignerInfo"), "{err}");
    }
}
