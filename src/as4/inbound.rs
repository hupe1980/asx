//! The AS4 side of `Inbound`: verify (signature, sender, revocation,
//! decryption, in that order), settle the dedup claim from the handler's answer, and
//! answer with a signed receipt, an `eb:Error` or a status.

use super::client::{As4, UserMessage};
use super::receive::{SenderAuthorization, SenderAuthorizer, VerifiedInbound};
use super::types::Ebms;
use crate::audit::{AuditOutcome, Direction, Protocol, RecordBuilder};
use crate::core::{AsxError, ErrorCode, ErrorContext};
use crate::crypto::wssec::xmlenc::{self, RecipientRef};
use crate::dedup::{Claim, ClaimToken, DedupProtocol, DedupStore, dedup_key};
use crate::error::BoxFuture;
use crate::inbound::{Fault, Handler, Inbound, InboundCore, empty, run_handler, with_body};
use crate::keys::{Certificate, KeyPair, OwnedKeyOp};
use crate::profile::{SenderRule, TokenRef};
use crate::telemetry::{ReceiveOutcome, finish_receive_coded, receive_span};
use crate::verified::{Payload, Verified};
use bytes::Bytes;
use http::StatusCode;
use http_body_util::Full;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// The external decrypters' answers, by (decrypter index, operation).
type Answers = Arc<Mutex<HashMap<(usize, OwnedKeyOp), Option<Zeroizing<Vec<u8>>>>>>;

const SOAP: &str = "application/soap+xml";

pub(crate) fn inbound(
    client: As4,
    dedup: Arc<dyn DedupStore>,
    handler: Arc<dyn Handler<UserMessage>>,
) -> Inbound {
    Inbound::new(Arc::new(As4Inbound {
        client,
        dedup,
        handler,
    }))
}

#[derive(Clone)]
struct As4Inbound {
    client: As4,
    dedup: Arc<dyn DedupStore>,
    handler: Arc<dyn Handler<UserMessage>>,
}

impl InboundCore for As4Inbound {
    fn max_bytes(&self) -> u64 {
        self.client.config().profile.max_bytes()
    }

    fn process(
        &self,
        request: http::Request<Bytes>,
    ) -> BoxFuture<'static, http::Response<Full<Bytes>>> {
        let this = self.clone();
        Box::pin(async move {
            let session = this.client.0.inbound_session.clone();
            let span = receive_span("as4", &session);
            let started = tokio::time::Instant::now();
            let (response, outcome, message_id, err, code) =
                tracing::Instrument::instrument(this.handle(request), span.clone()).await;
            finish_receive_coded(
                &span,
                "as4",
                outcome,
                err.as_ref(),
                code,
                message_id.as_deref(),
                started,
            );
            response
        })
    }
}

type Answer = (
    http::Response<Full<Bytes>>,
    ReceiveOutcome,
    Option<String>,
    Option<AsxError>,
    // The eb:Error code of a refusal the error does not determine.
    Option<&'static str>,
);

impl As4Inbound {
    async fn handle(&self, request: http::Request<Bytes>) -> Answer {
        // Two Content-Type headers are two readings of the MIME structure;
        // neither is chosen (constitution III).
        if request
            .headers()
            .get_all(http::header::CONTENT_TYPE)
            .iter()
            .nth(1)
            .is_some()
        {
            let err = AsxError::new(
                ErrorCode::InteropViolation,
                "the request carries more than one Content-Type header",
                crate::core::ErrorContext::new("as4_receive_push"),
            )
            .answered(Ebms::MimeInconsistency);
            let (response, code) = refusal(&err, self.client.config());
            return (response, ReceiveOutcome::Rejected, None, Some(err), code);
        }
        let content_type = request
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = request.into_body();
        let verified = match self.verify(body, content_type).await {
            Ok(verified) => verified,
            Err(err) if err.code == ErrorCode::StorageBackendFailure => {
                let message_id = err.context.message_id.clone().unwrap_or_default();
                return self.backend_failure(&message_id, err.message);
            }
            Err(err) => {
                let (response, code) = refusal(&err, self.client.config());
                return (
                    response,
                    ReceiveOutcome::Rejected,
                    err.context.message_id.clone(),
                    Some(err),
                    code,
                );
            }
        };
        let message_id = verified.parsed.message_id.clone();

        // The test service is receipted and recorded, never delivered or
        // claimed.
        if crate::audit::is_test_message(
            verified.parsed.service.as_deref(),
            &verified.parsed.action,
        ) {
            let builder = self.leg_builder(&verified);
            let response = match self
                .issue_and_record(&verified, builder, AuditOutcome::Accepted)
                .await
            {
                Ok(receipt) => with_body(StatusCode::OK, SOAP, receipt),
                Err(err) => return self.backend_failure(&message_id, err),
            };
            return (
                response,
                ReceiveOutcome::Accepted,
                Some(message_id),
                None,
                None,
            );
        }

        let from = verified.parsed.sender_party_id().to_string();
        let from_type = verified.parsed.from_party_type.clone().unwrap_or_default();
        let key = dedup_key(DedupProtocol::As4, &from_type, &from, &message_id);
        let token = match self.dedup.claim(&key).await {
            Ok(Claim::Claimed(token)) => token,
            Ok(Claim::Duplicate) => {
                // A verified duplicate gets a fresh signed receipt, recorded
                // like the first: the sender may hold only this one.
                let builder = self.leg_builder(&verified);
                let response = match self
                    .issue_and_record(&verified, builder, AuditOutcome::Duplicate)
                    .await
                {
                    Ok(receipt) => with_body(StatusCode::OK, SOAP, receipt),
                    Err(err) => return self.backend_failure(&message_id, err),
                };
                return (
                    response,
                    ReceiveOutcome::Duplicate,
                    Some(message_id),
                    None,
                    None,
                );
            }
            Ok(Claim::InFlight) => {
                // The sender's reception awareness retries.
                return (
                    empty(StatusCode::SERVICE_UNAVAILABLE),
                    ReceiveOutcome::InFlight,
                    Some(message_id),
                    None,
                    None,
                );
            }
            Err(err) => {
                return self.backend_failure(&message_id, format!("dedup claim failed: {err}"));
            }
        };
        let this = self.clone();
        crate::inbound::to_the_end(async move { this.deliver(verified, key, token).await })
            .await
            .unwrap_or_else(|| self.backend_failure(&message_id, "the delivery panicked"))
    }

    /// The record builder of one authenticated inbound leg. Its `record_id`
    /// is minted here, so the handler's record and the stored one share it.
    fn leg_builder(&self, verified: &VerifiedInbound) -> RecordBuilder {
        let config = self.client.config();
        let parsed = &verified.parsed;
        RecordBuilder::new(
            &config.clock,
            Protocol::As4,
            Direction::Inbound,
            parsed.message_id.as_str(),
            config.local.id.as_str(),
            parsed.sender_party_id(),
        )
        .ref_to_message_id(parsed.ref_to_message_id.as_deref())
        .conversation_id(parsed.conversation_id.as_deref())
        .profile(Some(config.profile.name()))
        .service_action(parsed.service.as_deref(), Some(parsed.action.as_str()))
        .message_timestamp(parsed.timestamp.as_deref())
        .signer_der(Some(verified.signer_der.clone()))
        .references(
            verified
                .references
                .iter()
                .map(|(uri, alg, digest)| (uri.as_str(), alg.as_str(), digest.as_str())),
        )
    }

    /// Sign a fresh receipt, record it with `outcome` (its id and timestamp
    /// as on the wire), then return it. Nothing leaves unrecorded: a durable
    /// sink failure is an `Err` for the retryable storage failure.
    async fn issue_and_record(
        &self,
        verified: &VerifiedInbound,
        builder: RecordBuilder,
        outcome: AuditOutcome,
    ) -> Result<Vec<u8>, String> {
        let config = self.client.config();
        let issued = self.receipt(verified).await?;
        // The references the receipt echoes, exactly as it writes them.
        let nrr: Vec<(&str, &str, &str)> = verified
            .nri
            .iter()
            .map(|r| {
                (
                    r.uri.as_str(),
                    r.digest_method_uri.as_str(),
                    r.digest_value_b64.as_str(),
                )
            })
            .collect();
        let record = builder
            .signal(crate::audit::Signal {
                bytes: &issued.bytes,
                message_id: Some(&issued.message_id),
                ref_to_message_id: Some(&verified.parsed.message_id),
                timestamp: Some(&issued.timestamp),
                signed: true,
                nrr: &nrr,
            })
            .disposition(Some("receipt"))
            .finish(outcome, None)
            .map_err(|err| err.to_string())?;
        crate::audit::record(
            config.audit.as_deref().map(|s| s as _),
            &record,
            "as4_inbound_audit",
        )
        .await
        .map_err(|err| err.to_string())?;
        Ok(issued.bytes)
    }

    async fn deliver(&self, verified: VerifiedInbound, key: String, token: ClaimToken) -> Answer {
        let config = self.client.config();
        let parsed = &verified.parsed;
        let message_id = parsed.message_id.clone();
        // One clock read: the handoff instant is the handler record's
        // `recorded_at` and the stored record's `handed_off_at`.
        let handed_off = config.clock.now();
        let builder = self.leg_builder(&verified).handed_off(handed_off);
        let (record, signer) = match (
            builder
                .clone()
                .finish_at(AuditOutcome::Accepted, None, handed_off),
            Certificate::from_der(&verified.signer_der),
        ) {
            (Ok(record), Ok(signer)) => (record, signer),
            _ => {
                self.abandon(&key, &token).await;
                return self
                    .backend_failure(&message_id, "the inbound evidence could not be built");
            }
        };
        let user_message = UserMessage {
            dedup_key: key.clone(),
            message_id: parsed.message_id.clone(),
            conversation_id: parsed.conversation_id.clone().unwrap_or_default(),
            from: parsed.sender_party_id().to_string(),
            service: parsed.service.clone().unwrap_or_default(),
            action: parsed.action.clone(),
            service_type: parsed.service_type.clone(),
            roles: (
                parsed.from_role.clone().unwrap_or_default(),
                parsed.to_role.clone().unwrap_or_default(),
            ),
            in_reply_to: parsed.ref_to_message_id.clone(),
            original_sender: parsed
                .property(super::ORIGINAL_SENDER)
                .map(super::Property::as_participant),
            final_recipient: parsed
                .property(super::FINAL_RECIPIENT)
                .map(super::Property::as_participant),
            properties: parsed.properties.clone(),
            payloads: verified
                .payloads
                .iter()
                .map(|(_, bytes, mime_type, properties)| {
                    properties.iter().fold(
                        Payload::new(bytes.clone(), mime_type.as_str()),
                        |payload, (name, value)| payload.property(name, value),
                    )
                })
                .collect(),
            // Derived once from the verified header, BDEW only.
            path_switch: config
                .profile
                .path_switch()
                .then(|| {
                    super::client::classify_path_switch(
                        parsed.service.as_deref().unwrap_or_default(),
                        &parsed.action,
                    )
                })
                .flatten(),
        };
        let answer = run_handler(
            self.handler.clone(),
            Verified::new(user_message, signer, record),
        )
        .await;
        match answer {
            Ok(()) => {
                let receipt = match self
                    .issue_and_record(&verified, builder, AuditOutcome::Accepted)
                    .await
                {
                    Ok(receipt) => receipt,
                    Err(err) => {
                        self.abandon(&key, &token).await;
                        return self.backend_failure(&message_id, err);
                    }
                };
                if let Err(err) = self.dedup.accept(&key, &token).await {
                    // No abandon: the current holder, if any, settles.
                    return self
                        .backend_failure(&message_id, format!("dedup accept failed: {err}"));
                }
                (
                    with_body(StatusCode::OK, SOAP, receipt),
                    ReceiveOutcome::Accepted,
                    Some(message_id),
                    None,
                    None,
                )
            }
            Err(reject) => {
                self.abandon(&key, &token).await;
                // A refusal is an ebMS signal (eDelivery 1.16 §3.3.2).
                let (error, description, detail) = match reject.fault {
                    Fault::DeliveryFailure => (
                        Ebms::DeliveryFailure,
                        "the receiving application refused the message",
                        None,
                    ),
                    Fault::Permanent => (
                        Ebms::Other,
                        "the receiving application refused the message permanently",
                        None,
                    ),
                    Fault::NotServiced => (
                        Ebms::Other,
                        "the receiver is not serviced by this access point",
                        Some("PEPPOL:NOT_SERVICED"),
                    ),
                };
                let code = error.code();
                let body = error_body(
                    self.client.config().clock.now(),
                    Some(&message_id),
                    error,
                    description,
                    detail,
                );
                (
                    with_body(StatusCode::OK, SOAP, body),
                    ReceiveOutcome::Rejected,
                    Some(message_id),
                    Some(AsxError::new(
                        ErrorCode::PolicyViolation,
                        reject.describe(),
                        ErrorContext::new("as4_inbound_handler"),
                    )),
                    Some(code),
                )
            }
        }
    }

    async fn abandon(&self, key: &str, token: &ClaimToken) {
        if let Err(err) = self.dedup.abandon(key, token).await {
            tracing::warn!(
                target: "asx",
                error = %err,
                "failed to release an AS4 dedup claim; it stays held until its lease expires"
            );
        }
    }

    fn backend_failure(&self, message_id: &str, detail: impl std::fmt::Display) -> Answer {
        let err = AsxError::new(
            ErrorCode::StorageBackendFailure,
            detail.to_string(),
            ErrorContext::new("as4_inbound").with_message_id(message_id.to_string()),
        );
        let body = error_body(
            self.client.config().clock.now(),
            Some(message_id),
            Ebms::Other,
            "the message could not be processed; retry later",
            None,
        );
        (
            with_body(StatusCode::INTERNAL_SERVER_ERROR, SOAP, body),
            ReceiveOutcome::Storage,
            Some(message_id.to_string()),
            Some(err),
            Some("EBMS:0004"),
        )
    }

    /// Verification up to (not including) the claim. The signature, the sender
    /// rule and `eb:To` on the crypto pool; then the revocation of the
    /// signer's path (async, outside the pool, only for an authorized
    /// signer); then decryption on the pool. An external decrypter
    /// needs a second pass of the last step: the first records the key
    /// operations it asks for, they are awaited here, and the second pass
    /// uses the answers.
    async fn verify(&self, body: Bytes, content_type: String) -> Result<VerifiedInbound, AsxError> {
        let session = self.client.0.inbound_session.clone();
        let authenticated = {
            let client = self.client.clone();
            let body = body.clone();
            let content_type = content_type.clone();
            let session = session.clone();
            crate::runtime::spawn_crypto("as4_inbound_verify", &session.clone(), move || {
                let config = client.config();
                let policy = crate::profile::receive_view(&config.profile);
                super::receive::authenticate_inbound(
                    &session,
                    &policy,
                    &body,
                    &content_type,
                    &Authorizer { client: &client },
                    (config.local.id.as_str(), config.local.party_type.as_deref()),
                )
            })
            .await?
        };
        check_agreement(self.client.config(), &authenticated.parsed)?;
        let outcome = self
            .client
            .config()
            .revocation
            .check(&authenticated.signer_path)
            .await;
        if outcome.refused() {
            return Err(AsxError::new(
                if outcome.is_revoked() {
                    ErrorCode::CertificateRevoked
                } else {
                    ErrorCode::SecurityVerificationFailed
                },
                outcome.describe(),
                ErrorContext::for_session_with_message(
                    "as4_inbound_revocation",
                    &session,
                    &authenticated.parsed.message_id,
                ),
            ));
        }
        let authenticated = Arc::new(authenticated);
        let answers: Answers = Arc::default();
        let message_id = authenticated.parsed.message_id.clone();
        let config_owner = self.client.clone();
        for pass in 0..2 {
            let keys = Arc::new(Keys::new(&config_owner, answers.clone()));
            let session = session.clone();
            let client = config_owner.clone();
            let body = body.clone();
            let content_type = content_type.clone();
            let pass_keys = keys.clone();
            let authenticated = authenticated.clone();
            let result =
                crate::runtime::spawn_crypto("as4_inbound_verify", &session.clone(), move || {
                    let config = client.config();
                    let policy = crate::profile::receive_view(&config.profile);
                    super::receive::open_inbound(
                        &session,
                        &policy,
                        &body,
                        &content_type,
                        &authenticated,
                        pass_keys.as_ref(),
                        &config.profile.encryption_suite(),
                    )
                })
                .await;
            let pending = keys.take_pending();
            if pending.is_empty() || pass == 1 {
                return result;
            }
            let decrypters = &self.client.config().local.decrypters;
            for (index, op) in pending {
                let decrypter = decrypters[index].decrypter.as_ref();
                let answer =
                    crate::keys::ask(decrypter, op.as_public())
                        .await
                        .map_err(|mut err| {
                            err.context.message_id = Some(message_id.clone());
                            err
                        })?;
                answers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert((index, op), answer);
            }
        }
        unreachable!("the loop returns on its second pass")
    }

    /// A fresh signed NRR receipt for a verified message, with its
    /// `eb:MessageId` and `eb:Timestamp` exactly as written.
    async fn receipt(&self, verified: &VerifiedInbound) -> Result<IssuedReceipt, String> {
        let config = self.client.config();
        let signer = &config.local.signer_ref().signer;
        let algorithm = config.profile.signature_algorithm();
        let receipt_id = crate::message_id::fresh();
        // One clock read for the wire and the record.
        let now = config.clock.now();
        let draft = super::signals::draft_receipt(
            now,
            &receipt_id,
            &verified.parsed.message_id,
            &verified.nri,
            algorithm
                .xmldsig()
                .ok_or_else(|| format!("{algorithm:?} has no XMLDSig form"))?,
        )
        .map_err(|e| e.to_string())?;
        let (_, data) = draft.to_sign();
        let raw = signer
            .sign(algorithm, data)
            .await
            .map_err(|e| format!("the signer failed: {e}"))?;
        let chain: Vec<Vec<u8>> = signer
            .certificate_chain()
            .iter()
            .map(|c| c.der().to_vec())
            .collect();
        let key_info = match config.profile.token_ref() {
            TokenRef::PkiPath => crate::crypto::wssec::WsSecOutboundKeyInfoProfile::X509PKIPathv1,
            TokenRef::X509v3 => {
                crate::crypto::wssec::WsSecOutboundKeyInfoProfile::BinarySecurityTokenX509v3
            }
        };
        let bytes = super::signals::finish_signal(draft, raw, &chain, key_info)
            .map_err(|e| e.to_string())?;
        Ok(IssuedReceipt {
            bytes,
            message_id: receipt_id,
            timestamp: crate::time_utils::format_rfc3339_millis(now),
        })
    }
}

/// A receipt the library signed: the bytes and the identity written in them.
struct IssuedReceipt {
    bytes: Vec<u8>,
    /// `eb:MessageInfo/eb:MessageId`.
    message_id: String,
    /// `eb:MessageInfo/eb:Timestamp`, the string `draft_receipt` wrote.
    timestamp: String,
}

fn error_body(
    now: std::time::SystemTime,
    ref_to: Option<&str>,
    error: Ebms,
    description: &str,
    detail: Option<&str>,
) -> Vec<u8> {
    let id = crate::message_id::fresh();
    super::signals::error_signal(now, &id, ref_to, error, description, detail).unwrap_or_default()
}

/// The HTTP response for a refused message, and the `eb:Error` code it
/// carries (none for 413): the one the refusal names, else by its kind.
fn refusal(
    err: &AsxError,
    config: &crate::builder::ClientConfig,
) -> (http::Response<Full<Bytes>>, Option<&'static str>) {
    if err.code == ErrorCode::PayloadTooLarge {
        return (empty(StatusCode::PAYLOAD_TOO_LARGE), None);
    }
    let error = err.context.ebms.unwrap_or(match err.code {
        ErrorCode::DecryptionFailed => Ebms::FailedDecryption,
        ErrorCode::SecurityVerificationFailed
        | ErrorCode::CertificateExpired
        | ErrorCode::CertificateRevoked => Ebms::FailedAuthentication,
        ErrorCode::PolicyViolation => Ebms::PolicyNoncompliance,
        _ => Ebms::Other,
    });
    let code = error.code();
    // A refusal names the rule, so the partner can act on it. A decryption
    // failure has one text: its cause would be an oracle.
    let description = match error {
        Ebms::FailedDecryption => "decryption failed",
        _ => &err.message,
    };
    let body = error_body(
        config.clock.now(),
        err.context.message_id.as_deref(),
        error,
        description,
        None,
    );
    (with_body(StatusCode::BAD_REQUEST, SOAP, body), Some(code))
}

/// The signed `eb:AgreementRef` is one the profile fixes or the configured
/// partner names (eDelivery AS4 1.16 §3.2.2: a receiver takes it into
/// account). Checked before revocation and any key use.
fn check_agreement(
    config: &crate::builder::ClientConfig,
    parsed: &super::ParsedAs4UserMessage,
) -> Result<(), AsxError> {
    let from = parsed.sender_party_id();
    let agreed = match config.policy_for(parsed.from_party_type.as_deref(), from) {
        Some(policy) => policy.agreements(),
        None => config
            .profile
            .agreement_ref()
            .map(str::to_owned)
            .into_iter()
            .collect(),
    };
    let named = parsed.agreement.as_deref();
    if agreed.is_empty() || agreed.iter().any(|a| Some(a.as_str()) == named) {
        return Ok(());
    }
    let mut context = ErrorContext::new("as4_inbound_agreement");
    context.message_id = Some(parsed.message_id.clone());
    Err(AsxError::new(
        ErrorCode::PolicyViolation,
        match named {
            Some(named) => format!("eb:AgreementRef {named:?} is not an agreement with {from:?}"),
            None => format!("no eb:AgreementRef; messages from {from:?} are sent under one"),
        },
        context,
    )
    .answered(Ebms::ProcessingModeMismatch))
}

// ── Sender authorization ─────────────────────────────────────────────────────

struct Authorizer<'a> {
    client: &'a As4,
}

fn unauthorized(message: impl Into<String>) -> AsxError {
    AsxError::new(
        ErrorCode::SecurityVerificationFailed,
        message,
        ErrorContext::new("as4_inbound_authorize"),
    )
}

impl SenderAuthorizer for Authorizer<'_> {
    fn authorize(
        &self,
        parsed: &super::ParsedAs4UserMessage,
    ) -> crate::core::Result<SenderAuthorization> {
        let config = self.client.config();
        let from = parsed.sender_party_id().to_string();
        let registered = config.policy_for(parsed.from_party_type.as_deref(), &from);
        let rule = config.profile.sender_rule();
        if registered.is_none() && rule == SenderRule::RegisteredOnly {
            return Err(unauthorized(format!(
                "the sender {from:?} is not a configured partner"
            )));
        }
        let check: Option<Box<crate::crypto::wssec::verify::SignerCheck>> = match rule {
            SenderRule::AnchorAndSubject => {
                let from = from.clone();
                let partner_enc = registered.and_then(|p| p.encryption_cert.clone());
                let profile = config.profile.clone();
                Some(Box::new(move |der: &[u8]| {
                    let cert = Certificate::from_der(der)
                        .map_err(|_| unauthorized("the signer certificate is unreadable"))?;
                    if !crate::builder::bdew_subject_carries(&cert, &from) {
                        return Err(unauthorized(format!(
                            "the signer's subject (OU) does not carry the claimed MP-ID {from:?} \
                             ({})",
                            profile.cite("2.3.2, 2.3.4.4")
                        )));
                    }
                    // RzÜ AS4 2.6 Kap. 5.2 and Kap. 9 Verstoßvariante 2: a
                    // signer outside the certificate rules is refused as
                    // FailedAuthentication.
                    crate::builder::bdew_endpoint_uri(&cert).map_err(|detail| {
                        unauthorized(format!(
                            "the signer certificate: {detail} (RzÜ AS4 2.6 Kap. 5.2)"
                        ))
                    })?;
                    // `build()` separates a configured partner's pinned
                    // signing keys from its encryption key; a signer
                    // admitted on the subject rule alone is checked here,
                    // before anything is decrypted.
                    if profile.separate_keys()
                        && partner_enc.as_ref().is_some_and(|enc| enc.same_key(&cert))
                    {
                        return Err(unauthorized(format!(
                            "the signer certificate certifies the key of the partner's \
                             encryption certificate; signing and encryption key pairs must \
                             differ ({})",
                            profile.cite("2.3.4.4")
                        )));
                    }
                    Ok(())
                }))
            }
            SenderRule::AnchorAndCn => {
                let from = from.clone();
                let profile = config.profile.clone();
                Some(Box::new(move |der: &[u8]| {
                    let cert = Certificate::from_der(der)
                        .map_err(|_| unauthorized("the signer certificate is unreadable"))?;
                    if cert.subject_cn().as_deref() == Some(from.as_str()) {
                        Ok(())
                    } else {
                        Err(unauthorized(format!(
                            "the signer's CN is not the claimed party {from:?} ({})",
                            profile.cite("4.5")
                        )))
                    }
                }))
            }
            SenderRule::RegisteredOnly => None,
        };
        let pins = registered.map(|p| p.pins.clone()).unwrap_or_default();
        if pins.is_empty() && check.is_none() {
            return Err(unauthorized(format!(
                "no pinned signing certificate for {from:?}"
            )));
        }
        Ok(SenderAuthorization { pins, check })
    }
}

// ── Key selection and the second pass ───────────────────────────────────────

struct LocalKey {
    cert: Certificate,
    key_pair: Option<KeyPair>,
}

struct Keys {
    keys: Vec<LocalKey>,
    deferred: Vec<Deferred>,
    pending: Arc<Mutex<Vec<(usize, OwnedKeyOp)>>>,
}

impl Keys {
    fn new(client: &As4, answers: Answers) -> Self {
        let pending: Arc<Mutex<Vec<(usize, OwnedKeyOp)>>> = Arc::default();
        let decrypters = &client.config().local.decrypters;
        Keys {
            keys: decrypters
                .iter()
                .map(|d| LocalKey {
                    cert: d.decrypter.certificate().clone(),
                    key_pair: d.key_pair.clone(),
                })
                .collect(),
            deferred: (0..decrypters.len())
                .map(|index| Deferred {
                    index,
                    answers: answers.clone(),
                    pending: pending.clone(),
                })
                .collect(),
            pending,
        }
    }

    fn take_pending(&self) -> Vec<(usize, OwnedKeyOp)> {
        std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl xmlenc::RecipientKeys for Keys {
    fn select(
        &self,
        spec: &xmlenc::EncryptedKeySpec,
    ) -> Option<(xmlenc::RecipientKey, &dyn xmlenc::PrivateKeyStep)> {
        let matching: Vec<usize> = (0..self.keys.len())
            .filter(|&i| {
                let cert = &self.keys[i].cert;
                match &spec.recipient {
                    Some(RecipientRef::Ski(ski)) => cert.ski_candidates().contains(ski),
                    Some(RecipientRef::Certificate(der)) => cert.der() == der.as_slice(),
                    Some(RecipientRef::IssuerSerial { issuer, serial }) => {
                        issuer_serial_matches(cert, issuer, serial)
                    }
                    // Selection is by reference only, never by trial or by
                    // key type: no reference, no key.
                    None => false,
                }
            })
            .collect();
        let index = crate::keys::one_key(&matching, |i| &self.keys[i].cert)?;
        let key = &self.keys[index];
        let recipient = crate::keys::recipient_key(&key.cert)?;
        let decrypter: &dyn xmlenc::PrivateKeyStep = match &key.key_pair {
            Some(pair) => pair,
            None => &self.deferred[index],
        };
        Some((recipient, decrypter))
    }
}

/// An external decrypter on the synchronous seam: answers from the previous
/// pass, or records the operation and fails (uniformly) for this one.
struct Deferred {
    index: usize,
    answers: Answers,
    pending: Arc<Mutex<Vec<(usize, OwnedKeyOp)>>>,
}

impl xmlenc::PrivateKeyStep for Deferred {
    fn decrypt(&self, op: xmlenc::KeyOp<'_>) -> crate::core::Result<Zeroizing<Vec<u8>>> {
        let fail = || {
            AsxError::new(
                ErrorCode::DecryptionFailed,
                "XML Encryption decryption failed",
                ErrorContext::new("wssec_xmlenc"),
            )
        };
        let owned = crate::keys::public_op(&op).ok_or_else(fail)?;
        let key = (self.index, owned);
        let answered = self
            .answers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned();
        match answered {
            Some(Some(secret)) => Ok(secret),
            Some(None) => Err(fail()),
            None => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(key);
                Err(fail())
            }
        }
    }
}

/// `ds:X509IssuerSerial`: the decimal serial and the issuer DN, compared
/// attribute by attribute in either order (RFC 2253 reverses it).
fn issuer_serial_matches(cert: &Certificate, issuer: &str, serial: &str) -> bool {
    let Ok(wanted) = openssl::bn::BigNum::from_dec_str(serial.trim()) else {
        return false;
    };
    let Ok(own) = cert.x509().serial_number().to_bn() else {
        return false;
    };
    if own != wanted {
        return false;
    }
    let normalize = |s: &str| -> Vec<String> {
        s.split(',')
            .map(|part| {
                let (k, v) = part.split_once('=').unwrap_or((part, ""));
                format!("{}={}", k.trim().to_ascii_uppercase(), v.trim())
            })
            .collect()
    };
    let mut ours: Vec<String> = cert
        .x509()
        .issuer_name()
        .entries()
        .map(|e| {
            format!(
                "{}={}",
                e.object()
                    .nid()
                    .short_name()
                    .unwrap_or("?")
                    .to_ascii_uppercase(),
                String::from_utf8_lossy(e.data().as_slice()).trim()
            )
        })
        .collect();
    let theirs = normalize(issuer);
    if ours == theirs {
        return true;
    }
    ours.reverse();
    ours == theirs
}
