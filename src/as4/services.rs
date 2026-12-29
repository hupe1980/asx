use crate::as4::types::As4SendPolicy;
use crate::core::{AsxError, ErrorCode, ErrorContext, Result, SessionContext};
use crate::crypto::CertFingerprint;
use crate::crypto::wssec::ChainPolicy;

/// The single-partner pin configured on the session, as a permitted-signer set.
///
/// Empty when nothing is pinned. A malformed value is an error, never "no
/// pin". `SessionContext` already refuses one at `build()`, `with_cert_handle`
/// and `rotate_cert_handle`, so this is defence in depth.
pub(crate) fn session_signer_pins(session: &SessionContext) -> Result<Vec<CertFingerprint>> {
    if session.metadata().profile_built {
        return Ok(session.metadata().signer_pins.clone());
    }
    let fp = session.cert_handle().fingerprint_sha256.trim();
    if fp.is_empty() {
        return Ok(Vec::new());
    }
    CertFingerprint::parse(fp).map(|f| vec![f]).map_err(|err| {
        AsxError::new(
            ErrorCode::InvalidInput,
            format!(
                "session cert_handle.fingerprint_sha256 is a malformed signer pin: {}",
                err.message
            ),
            ErrorContext::for_session("as4_signer_pins", session),
        )
    })
}

/// The session's anchors as the offline chain policy (revocation is the
/// caller's).
pub(crate) fn wssec_chain_policy_from_session<'a>(
    session: &'a SessionContext,
) -> Result<ChainPolicy<'a>> {
    Ok(ChainPolicy {
        trust_anchor_pems: &session.cert_handle().trust_anchor_pems,
        require_chain_validation: true,
        pre_parsed_trust_anchors: Some(session.trust_anchors_x509()?),
        pre_built_x509_store: Some(session.trust_anchor_x509_store()?),
    })
}

pub(crate) fn enforce_strict_as4_send_runtime_policy_consistency(
    session: &SessionContext,
    stage: &'static str,
    policy: &As4SendPolicy,
) -> Result<()> {
    if !policy.sign {
        return Err(AsxError::new(
            ErrorCode::PolicyViolation,
            "strict AS4 send policy forbids sign=false",
            ErrorContext::for_session(stage, session),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signal signature coverage (XML Signature Wrapping defence)
// ---------------------------------------------------------------------------

/// Require that the `eb:SignalMessage` a caller acts on is
/// `Envelope/Header/eb:Messaging/eb:SignalMessage` and is itself covered by
/// the verified WS-Security signature. Peers sign `eb:Messaging` or
/// `eb:SignalMessage`; both are conformant.
pub(super) fn enforce_signal_signature_coverage(
    session: &SessionContext,
    doc: &roxmltree::Document<'_>,
    stage: &'static str,
    message_id: &str,
    coverage: &crate::crypto::wssec::verify::VerifiedSignatureCoverage,
) -> Result<()> {
    use crate::xml::ns;
    let refused = |detail: String| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            detail,
            ErrorContext::for_session_with_message(stage, session, message_id),
        )
    };
    let signals: Vec<_> = doc
        .descendants()
        .filter(|n| n.is_element() && n.has_tag_name((ns::EBMS3, "SignalMessage")))
        .collect();
    let [signal] = signals.as_slice() else {
        return Err(refused(format!(
            "AS4 signal must contain exactly one eb:SignalMessage (found {})",
            signals.len()
        )));
    };
    let path = [
        (ns::EBMS3, "SignalMessage"),
        (ns::EBMS3, "Messaging"),
        (ns::SOAP12, "Header"),
        (ns::SOAP12, "Envelope"),
    ];
    let in_place = signal
        .ancestors()
        .filter(|n| n.is_element())
        .map(Some)
        .chain(std::iter::repeat(None))
        .zip(path.map(Some).into_iter().chain([None]))
        .all(|(node, name)| match (node, name) {
            (Some(node), Some(name)) => node.has_tag_name(name),
            (node, name) => node.is_none() && name.is_none(),
        });
    if !in_place {
        return Err(refused(
            "the eb:SignalMessage is not in the eb:Messaging header block of the SOAP envelope"
                .to_string(),
        ));
    }
    if !coverage.covers(*signal) {
        return Err(refused(
            "AS4 eb:SignalMessage is not covered by the verified WS-Security signature".to_string(),
        ));
    }
    Ok(())
}
