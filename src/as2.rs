use crate::core::{AsxError, ErrorCode, ErrorContext, Result, SessionContext};
use crate::crypto::as2_smime::VerifiedSmimeEntity;

pub(crate) mod client;
pub(crate) mod cms_keys;
pub(crate) mod cms_seal;
pub use client::{As2, Message, PendingMdn, Received};
mod inbound;
pub(crate) mod mdn;
mod mic;
pub(crate) mod mime;
mod send_client;
pub(crate) mod send_path;
mod types;

pub(crate) use types::{As2MicAlgorithm, As2SendPolicy, MicRequest, ParsedMdn};

/// The most of an MDN this side reads.
const MAX_AS2_MDN_BYTES: usize = 256 * 1024;

/// The content of an RFC 5402 `CompressedData`, refusing more than `limit`
/// octets. A streaming sender's BER (indefinite lengths) is re-encoded first.
fn decompress(cms: &[u8], limit: usize) -> Result<Vec<u8>> {
    const INDEFINITE: u8 = 0x80;
    let der = (cms.get(1) == Some(&INDEFINITE))
        .then(|| crate::crypto::as2_smime::normalize_cms(cms))
        .flatten();
    crate::crypto::compression::decompress_cms_zlib(der.as_deref().unwrap_or(cms), limit)
}

/// An RFC 5322 msg-id without surrounding whitespace and angle brackets.
/// Comparison stays case-sensitive.
fn normalize_message_id(id: &str) -> &str {
    let id = id.trim();
    let id = id.strip_prefix('<').unwrap_or(id);
    id.strip_suffix('>').unwrap_or(id).trim()
}

/// `"base64-digest, algorithm"` (RFC 4130 §7.4.3) → `(algorithm, digest)`.
/// A folded header puts whitespace anywhere in the value; none of it counts.
fn split_mic(value: &str) -> Option<(String, Vec<u8>)> {
    use base64::Engine as _;
    let compact: String = value.split_ascii_whitespace().collect();
    let (digest, algorithm) = compact.split_once(',').unwrap_or((&compact, ""));
    let digest = base64::engine::general_purpose::STANDARD
        .decode(digest.trim_matches('"'))
        .ok()?;
    Some((algorithm.trim_matches('"').to_string(), digest))
}

/// The anchors an AS2 signature must chain to, from the session's cached
/// store.
pub(crate) fn chain_policy(
    session: &SessionContext,
) -> Result<crate::crypto::wssec::ChainPolicy<'_>> {
    if session.cert_handle().trust_anchor_pems.is_empty() {
        return Err(AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            "AS2 signature verification needs at least one trust anchor",
            ErrorContext::for_session("as2_smime_chain_policy", session),
        ));
    }
    Ok(crate::crypto::wssec::ChainPolicy {
        trust_anchor_pems: &session.cert_handle().trust_anchor_pems,
        require_chain_validation: true,
        pre_parsed_trust_anchors: Some(session.trust_anchors_x509()?),
        pre_built_x509_store: Some(session.trust_anchor_x509_store()?),
    })
}

/// Verify the S/MIME signature on `entity` as made by one of `policy`'s
/// partner's pinned certificates, under the profile's algorithms.
fn verify_signed<'a>(
    session: &SessionContext,
    policy: &crate::profile::PartnerPolicy,
    entity: &mime::Entity<'a>,
    signed: &mime::Signed<'_>,
) -> Result<VerifiedSmimeEntity<'a>> {
    let signers = policy
        .partner
        .as_ref()
        .map(|p| p.signing_certs())
        .unwrap_or_default();
    let (content, cms) = match signed {
        mime::Signed::Multipart => {
            let (content, cms) = entity.signed_parts()?;
            (Some(content), cms)
        }
        mime::Signed::Opaque(cms) => (None, std::borrow::Cow::Borrowed(cms.as_ref())),
    };
    let verified = crate::crypto::as2_smime::verify_signed_data(
        &cms,
        content,
        crate::crypto::as2_smime::As2SmimeVerificationOptions {
            signers,
            algorithms: policy.profile.as2_algorithms(),
            chain_policy: chain_policy(session)?,
            intermediate_ca_pems: &session.cert_handle().intermediate_ca_pems,
        },
    )?;
    if !policy.pins.contains(verified.signer.fingerprint()) {
        return Err(AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            "the signer is not a pinned certificate of the partner",
            ErrorContext::for_session("as2_smime_verify", session),
        ));
    }
    Ok(verified)
}
