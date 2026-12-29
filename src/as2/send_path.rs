//! The outbound MIME entity and its MIC, and the crafting hook of the suites.

use super::mic::{build_outbound_entity, compute_mic};
use super::mime::Outgoing;
use super::{As2MicAlgorithm, cms_seal};
use crate::core::{AsxError, ErrorCode, ErrorContext, Result};

/// The MIME entity of an outbound message, which the signature and the MIC
/// (RFC 4130 §7.3.1) both cover.
pub(crate) struct OutboundEntity {
    pub(crate) entity: Vec<u8>,
    pub(crate) mic_base64: String,
    pub(crate) digest_alg: &'static str,
}

pub(crate) fn outbound_entity(
    payload: &[u8],
    content_type: &str,
    mic_algorithm: As2MicAlgorithm,
) -> OutboundEntity {
    let entity = build_outbound_entity(content_type, payload);
    let (mic_base64, digest_alg) = compute_mic(&entity, mic_algorithm);
    OutboundEntity {
        entity,
        mic_base64,
        digest_alg,
    }
}

/// The crafting hook behind `asx::__fuzz::as2_raw_message`: `payload` as an
/// AS2 message, signed by `signer` (`(cert PEM, key PEM)`) and encrypted to
/// `recipient_cert_pem` only when given. Returns `(Content-Type, HTTP body)`.
///
/// The clients always sign and encrypt; the receive suites use this to present
/// an `Inbound` with what a client never sends (an unsigned or unencrypted
/// message, a signer that is not the pinned one). Signature and encryption
/// are the client's.
pub fn raw_message(
    payload: &[u8],
    content_type: &str,
    signer: Option<(&[u8], &[u8])>,
    recipient_cert_pem: Option<&[u8]>,
) -> Result<(String, Vec<u8>)> {
    let refuse = |detail: String| {
        AsxError::new(
            ErrorCode::PolicyViolation,
            detail,
            ErrorContext::new("as2_raw_message"),
        )
    };
    let signed = signer
        .map(|(cert, key)| {
            let pair =
                crate::keys::KeyPair::from_pem(cert, key).map_err(|e| refuse(e.to_string()))?;
            super::cms_keys::sign_detached_ready(
                &pair,
                super::send_client::signing_algorithm(&crate::profile::Profile::as2(), &pair),
                &build_outbound_entity(content_type, payload),
                crate::clock::system().now(),
            )
            .map_err(|e| refuse(e.to_string()))
        })
        .transpose()?;
    let message = match recipient_cert_pem {
        Some(pem) => {
            let recipient = openssl::x509::X509::from_pem(pem)
                .map_err(|e| refuse(format!("the recipient certificate: {e}")))?;
            let entity = match signed {
                Some(signed) => signed.into_entity(),
                None => build_outbound_entity(content_type, payload),
            };
            cms_seal::encrypt(&entity, &recipient, cms_seal::SmimeCipher::Aes256Cbc)?
        }
        None => signed.unwrap_or_else(|| Outgoing {
            content_type: content_type.to_string(),
            body: payload.to_vec(),
        }),
    };
    Ok((message.content_type, message.body))
}
