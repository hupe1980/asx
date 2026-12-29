//! AS4 signal generation: Receipt and Error signals.

use super::types::{As4NriReference, As4ReceiptCredentials};
use crate::core::{AsxError, ErrorCode, ErrorContext, Result, SessionContext};
use crate::xml::{Slot, XmlDoc, XmlOut, ns};

/// An unsigned receipt echoing `nri_refs`: what a partner may send and this
/// library never does. For the vector and property suites.
pub fn generate_receipt_with_nri(
    session: &SessionContext,
    message_id: &str,
    ref_to_message_id: &str,
    nri_refs: &[As4NriReference],
) -> Result<Vec<u8>> {
    let timestamp = crate::time_utils::format_rfc3339_millis(session.clock().now());
    let namespaces: &[(&'static str, &'static str)] = if nri_refs.is_empty() {
        &[("ebbpsig", ns::EBBP_SIGNALS)]
    } else {
        &[("ebbpsig", ns::EBBP_SIGNALS), ("ds", ns::DS)]
    };
    let (doc, _) = write_signal(
        &SignalEnvelope {
            namespaces,
            reserve_security: false,
            messaging_id: None,
            body_id: None,
            timestamp: &timestamp,
            message_id,
            ref_to_message_id: Some(ref_to_message_id),
        },
        |out| write_receipt(out, nri_refs),
    )?;
    Ok(doc.into_string()?.into_bytes())
}

/// A receipt signed with a PEM key, through the draft and finish halves the
/// receive path uses. For the vector and property suites.
pub fn generate_signed_receipt_with_nri(
    session: &SessionContext,
    message_id: &str,
    ref_to_message_id: &str,
    nri_refs: &[As4NriReference],
    credentials: &As4ReceiptCredentials,
) -> Result<Vec<u8>> {
    let (key, cert, algorithm) = crate::crypto::wssec::sign::pem_signer(
        &credentials.signing_key_pem,
        &credentials.signing_cert_pem,
    )?;
    let draft = draft_receipt(
        session.clock().now(),
        message_id,
        ref_to_message_id,
        nri_refs,
        algorithm,
    )?;
    let raw = crate::crypto::wssec::sign::sign_with(&key, algorithm, draft.to_sign().1)?;
    finish_signal(draft, raw, &[cert], credentials.key_info_profile)
}

/// `error_signal` by its table row. For the vector and property suites.
pub fn generate_error_signal(
    session: &SessionContext,
    message_id: &str,
    ref_to_message_id: &str,
    error: super::types::Ebms,
    description: &str,
) -> Result<Vec<u8>> {
    error_signal(
        session.clock().now(),
        message_id,
        Some(ref_to_message_id),
        error,
        description,
        None,
    )
}

/// The fixed frame of every signal this crate emits.
struct SignalEnvelope<'a> {
    /// Namespaces beyond `S12` and `eb`, declared on the envelope.
    namespaces: &'a [(&'static str, &'static str)],
    /// Reserve the `wsse:Security` position (before `eb:Messaging`).
    reserve_security: bool,
    messaging_id: Option<&'static str>,
    body_id: Option<&'static str>,
    timestamp: &'a str,
    message_id: &'a str,
    ref_to_message_id: Option<&'a str>,
}

/// Write `S12:Envelope/S12:Header/eb:Messaging/eb:SignalMessage` with its
/// `eb:MessageInfo`; `body` writes the signal itself.
fn write_signal(
    spec: &SignalEnvelope<'_>,
    body: impl FnOnce(&mut XmlOut) -> Result<()>,
) -> Result<(XmlDoc, Option<Slot>)> {
    let mut out = XmlOut::new();
    out.start("S12:Envelope")?
        .ns("S12", ns::SOAP12)?
        .ns("eb", ns::EBMS3)?;
    for (prefix, uri) in spec.namespaces {
        out.ns(prefix, uri)?;
    }
    out.start("S12:Header")?;
    let slot = spec.reserve_security.then(|| out.slot());
    out.start("eb:Messaging")?
        .attr("S12:mustUnderstand", "true", "S12:mustUnderstand")?;
    if let Some(id) = spec.messaging_id {
        out.attr("wsu:Id", id, "wsu:Id")?;
    }
    out.start("eb:SignalMessage")?;
    out.start("eb:MessageInfo")?;
    out.leaf("eb:Timestamp", spec.timestamp, "eb:Timestamp")?;
    out.leaf("eb:MessageId", spec.message_id, "eb:MessageId")?;
    if let Some(ref_to) = spec.ref_to_message_id {
        out.leaf("eb:RefToMessageId", ref_to, "eb:RefToMessageId")?;
    }
    out.end()?;
    body(&mut out)?;
    out.end()?; // SignalMessage
    out.end()?; // Messaging
    out.end()?; // Header
    out.start("S12:Body")?;
    if let Some(id) = spec.body_id {
        out.attr("wsu:Id", id, "wsu:Id")?;
    }
    out.end()?;
    out.end()?;
    Ok((out.finish()?, slot))
}

/// `eb:Receipt` with its `ebbpsig:NonRepudiationInformation`: one
/// `MessagePartNRInformation/ds:Reference` per echoed reference, or an empty
/// block. Each is the whole `ds:Reference` of the received `ds:SignedInfo`
/// (AS4 §5.1.8 (b)), `ds:Transforms` included: a sender may compare them.
fn write_receipt(out: &mut XmlOut, nri_refs: &[As4NriReference]) -> Result<()> {
    out.start("eb:Receipt")?
        .start("ebbpsig:NonRepudiationInformation")?;
    for r in nri_refs {
        out.start("ebbpsig:MessagePartNRInformation")?
            .start("ds:Reference")?
            .attr("URI", &r.uri, "ds:Reference/@URI")?;
        if !r.transforms.is_empty() {
            out.start("ds:Transforms")?;
            for transform in &r.transforms {
                out.start("ds:Transform")?.attr(
                    "Algorithm",
                    &transform.algorithm,
                    "ds:Transform/@Algorithm",
                )?;
                if !transform.inclusive_ns_prefixes.is_empty() {
                    let prefixes = transform.inclusive_ns_prefixes.join(" ");
                    out.start("ec:InclusiveNamespaces")?
                        .ns("ec", ns::EXC_C14N)?
                        .attr(
                            "PrefixList",
                            &prefixes,
                            "ec:InclusiveNamespaces/@PrefixList",
                        )?
                        .end()?;
                }
                out.end()?;
            }
            out.end()?;
        }
        out.start("ds:DigestMethod")?
            .attr(
                "Algorithm",
                &r.digest_method_uri,
                "ds:DigestMethod/@Algorithm",
            )?
            .end()?;
        out.leaf("ds:DigestValue", &r.digest_value_b64, "ds:DigestValue")?;
        out.end()?.end()?;
    }
    out.end()?.end()?;
    Ok(())
}

const RECEIPT_MESSAGING_WSU_ID: &str = "as4-receipt-messaging";
const RECEIPT_BODY_WSU_ID: &str = "as4-receipt-body";

// ── Draft/finish signals ────────────────────────────────────────────────────

/// A signal built up to its signature: sign
/// [`SignalDraft::to_sign`], then [`finish_signal`].
pub(crate) struct SignalDraft {
    doc: XmlDoc,
    slot: Slot,
    prepared: crate::crypto::wssec::sign::PreparedSignature,
    /// The draft's clock reading, reused for the `wsu:Timestamp`.
    now: std::time::SystemTime,
}

impl SignalDraft {
    pub(crate) fn to_sign(&self) -> (crate::crypto::alg::SignatureAlgorithm, &[u8]) {
        (
            self.prepared.algorithm,
            &self.prepared.canonical_signed_info,
        )
    }
}

/// An NRR receipt for `ref_to_message_id`, echoing `nri_refs`, up to its
/// signature.
pub(crate) fn draft_receipt(
    now: std::time::SystemTime,
    message_id: &str,
    ref_to_message_id: &str,
    nri_refs: &[As4NriReference],
    algorithm: crate::crypto::alg::SignatureAlgorithm,
) -> Result<SignalDraft> {
    let timestamp = crate::time_utils::format_rfc3339_millis(now);
    let (doc, slot) = write_signal(
        &SignalEnvelope {
            namespaces: &[
                ("ebbpsig", ns::EBBP_SIGNALS),
                ("wsse", ns::WSSE),
                ("wsu", ns::WSU),
                ("ds", ns::DS),
            ],
            reserve_security: true,
            messaging_id: Some(RECEIPT_MESSAGING_WSU_ID),
            body_id: Some(RECEIPT_BODY_WSU_ID),
            timestamp: &timestamp,
            message_id,
            ref_to_message_id: Some(ref_to_message_id),
        },
        |out| write_receipt(out, nri_refs),
    )?;
    let slot = slot.ok_or_else(|| {
        AsxError::new(
            ErrorCode::InvalidInput,
            "a signed signal needs a reserved wsse:Security slot",
            ErrorContext::new("as4_generate_signed_receipt"),
        )
    })?;
    let messaging_ref = format!("#{RECEIPT_MESSAGING_WSU_ID}");
    let body_ref = format!("#{RECEIPT_BODY_WSU_ID}");
    let prepared = crate::crypto::wssec::sign::prepare_envelope_signature(
        &doc.text_with_empty_slots(),
        &[messaging_ref.as_str(), body_ref.as_str()],
        &[],
        algorithm,
    )?;
    Ok(SignalDraft {
        doc,
        slot,
        prepared,
        now,
    })
}

/// Seal a signal with the key's `raw_signature` (DER for ECDSA) and the
/// signer chain (leaf first, DER) in the profile's token form.
pub(crate) fn finish_signal(
    draft: SignalDraft,
    raw_signature: Vec<u8>,
    chain_der: &[Vec<u8>],
    key_info: crate::crypto::wssec::WsSecOutboundKeyInfoProfile,
) -> Result<Vec<u8>> {
    let SignalDraft {
        mut doc,
        slot,
        prepared,
        now,
    } = draft;
    let header = crate::crypto::soap_builder::security_header(
        prepared,
        raw_signature,
        chain_der,
        key_info,
        now,
        None,
    )?;
    doc.fill(slot, header)?;
    Ok(doc.into_string()?.into_bytes())
}

/// An `eb:Error` signal (ebMS3 §6.7) with a free-form code and an optional
/// `eb:ErrorDetail`. `ref_to_message_id` is absent when the message could not
/// be read.
#[allow(clippy::too_many_arguments)]
pub(crate) fn error_signal(
    now: std::time::SystemTime,
    message_id: &str,
    ref_to_message_id: Option<&str>,
    error: crate::as4::types::Ebms,
    description: &str,
    detail: Option<&str>,
) -> Result<Vec<u8>> {
    let (code, short_description, category, origin) = error.row();
    let timestamp = crate::time_utils::format_rfc3339_millis(now);
    let (doc, _) = write_signal(
        &SignalEnvelope {
            namespaces: &[],
            reserve_security: false,
            messaging_id: None,
            body_id: None,
            timestamp: &timestamp,
            message_id,
            ref_to_message_id,
        },
        |out| {
            out.start("eb:Error")?
                .attr("errorCode", code, "eb:Error/@errorCode")?
                .attr("severity", "failure", "eb:Error/@severity")?
                .attr(
                    "shortDescription",
                    short_description,
                    "eb:Error/@shortDescription",
                )?
                .attr("category", category, "eb:Error/@category")?
                .attr("origin", origin, "eb:Error/@origin")?;
            if let Some(ref_to) = ref_to_message_id {
                out.attr(
                    "refToMessageInError",
                    ref_to,
                    "eb:Error/@refToMessageInError",
                )?;
            }
            out.start("eb:Description")?
                .attr("xml:lang", "en", "xml:lang")?
                .text(description, "eb:Description")?
                .end()?;
            if let Some(detail) = detail {
                out.leaf("eb:ErrorDetail", detail, "eb:ErrorDetail")?;
            }
            out.end()?;
            Ok(())
        },
    )?;
    Ok(doc.into_string()?.into_bytes())
}
