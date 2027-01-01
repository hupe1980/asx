//! The AS2 side of `Inbound`: refuse an unknown `AS2-From` before any
//! private-key operation, decrypt, verify the signature by the partner's pin,
//! settle the dedup claim from the handler's answer and answer with a signed
//! MDN.
//!
//! The order differs from AS4 in one place: the signature is inside the CMS
//! envelope, so decryption comes before authentication (RFC 4130 §2.4
//! encrypt(sign(content))). The decryption error is uniform.

use super::MicRequest;
use super::client::{As2, Received, header_id, parse_header_id, receive_view};
use super::mic::compute_mic;
use super::mime::{Entity, HttpHead, Layer, Outgoing};
use crate::audit::{AuditOutcome, Direction, Protocol, RecordBuilder, Signal};
use crate::core::{AsxError, ErrorCode, ErrorContext, SessionContext};
use crate::dedup::{Claim, ClaimToken, DedupProtocol, DedupStore, dedup_key};
use crate::error::BoxFuture;
use crate::inbound::{Handler, Inbound, InboundCore, empty, run_handler, with_body};
use crate::keys::{Certificate, Decrypter};
use crate::profile::PartnerPolicy;
use crate::telemetry::{ReceiveOutcome, finish_receive, receive_span};
use crate::verified::{Payload, Verified};
use bytes::Bytes;
use http::StatusCode;
use http_body_util::Full;
use std::sync::Arc;

const PROCESSED: &str = "automatic-action/MDN-sent-automatically; processed";
const DUPLICATE: &str =
    "automatic-action/MDN-sent-automatically; processed/warning: duplicate-document";

/// The `processed/error` and `failed/failure` dispositions this side issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    AuthenticationFailed,
    DecryptionFailed,
    InsufficientSecurity,
    DecompressionFailed,
    UnsupportedMic,
    Unexpected,
}

impl Refusal {
    fn disposition(self) -> &'static str {
        match self {
            Refusal::AuthenticationFailed => {
                "automatic-action/MDN-sent-automatically; processed/error: authentication-failed"
            }
            Refusal::DecryptionFailed => {
                "automatic-action/MDN-sent-automatically; processed/error: decryption-failed"
            }
            Refusal::InsufficientSecurity => {
                "automatic-action/MDN-sent-automatically; processed/error: insufficient-message-security"
            }
            Refusal::DecompressionFailed => {
                "automatic-action/MDN-sent-automatically; processed/error: decompression-failed"
            }
            // RFC 4130 §7.5.3.
            Refusal::UnsupportedMic => {
                "automatic-action/MDN-sent-automatically; failed/failure: unsupported MIC-algorithms"
            }
            Refusal::Unexpected => {
                "automatic-action/MDN-sent-automatically; processed/error: unexpected-processing-error"
            }
        }
    }

    /// The human-readable part. Never the cause.
    fn text(self) -> &'static str {
        match self {
            Refusal::AuthenticationFailed => "The message could not be authenticated.",
            Refusal::DecryptionFailed => {
                "The message could not be decrypted, or it is not correctly signed."
            }
            Refusal::InsufficientSecurity => "The message must be signed and encrypted.",
            Refusal::DecompressionFailed => "The message could not be decompressed.",
            Refusal::UnsupportedMic => "None of the required MIC algorithms is supported.",
            Refusal::Unexpected => "The message could not be processed.",
        }
    }
}

pub(crate) fn inbound(
    client: As2,
    dedup: Arc<dyn DedupStore>,
    handler: Arc<dyn Handler<Received>>,
) -> Inbound {
    Inbound::new(Arc::new(As2Inbound {
        client,
        dedup,
        handler,
    }))
}

#[derive(Clone)]
struct As2Inbound {
    client: As2,
    dedup: Arc<dyn DedupStore>,
    handler: Arc<dyn Handler<Received>>,
}

impl InboundCore for As2Inbound {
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
            let span = receive_span("as2", &session);
            let started = tokio::time::Instant::now();
            let (response, outcome, message_id, err) =
                tracing::Instrument::instrument(this.handle(request), span.clone()).await;
            finish_receive(
                &span,
                "as2",
                outcome,
                err.as_ref(),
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
);

/// What the request headers say.
struct Request {
    message_id: String,
    from: Option<String>,
    to: Option<String>,
    head: HttpHead,
    mic_request: MicRequest,
}

/// A decrypted, verified message.
struct Opened {
    content: Vec<u8>,
    media_type: String,
    signer: Certificate,
    /// The signer's validated path (signer first, anchor last).
    signer_path: Vec<openssl::x509::X509>,
    mic_base64: String,
    mic_alg: &'static str,
}

impl Opened {
    fn mic(&self) -> String {
        format!("{}, {}", self.mic_base64, self.mic_alg)
    }
}

/// The AS2 headers a receiver acts on. A second occurrence of any of them is
/// ambiguous — which `AS2-From` or `Message-ID` is the message's? — and the
/// message is refused before anything else is read.
const SINGLE_HEADERS: [&str; 9] = [
    "message-id",
    "as2-from",
    "as2-to",
    "as2-version",
    "content-type",
    "content-transfer-encoding",
    "disposition-notification-to",
    "disposition-notification-options",
    "receipt-delivery-option",
];

/// The first of [`SINGLE_HEADERS`] that occurs more than once.
fn repeated_header(headers: &http::HeaderMap) -> Option<&'static str> {
    SINGLE_HEADERS
        .into_iter()
        .find(|name| headers.get_all(*name).iter().nth(1).is_some())
}

fn header(headers: &http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

impl As2Inbound {
    async fn handle(&self, request: http::Request<Bytes>) -> Answer {
        let config = self.client.config();
        let headers = request.headers();
        if let Some(name) = repeated_header(headers) {
            tracing::debug!(target: "asx", header = name, "AS2 header repeated; refused");
            return (
                empty(StatusCode::BAD_REQUEST),
                ReceiveOutcome::Rejected,
                None,
                None,
            );
        }
        let message_id = header(headers, "message-id")
            .map(|v| super::normalize_message_id(&v).to_string())
            .filter(|id| !id.is_empty() && !id.bytes().any(|b| b.is_ascii_control()));
        let Some(message_id) = message_id else {
            // No Message-ID: an MDN cannot be addressed.
            return (
                empty(StatusCode::BAD_REQUEST),
                ReceiveOutcome::Rejected,
                None,
                None,
            );
        };
        if header(headers, "receipt-delivery-option").is_some() {
            tracing::debug!(
                target: "asx",
                message_id = %message_id,
                "AS2 asynchronous MDN requested; answered synchronously"
            );
        }
        let as2_version = header(headers, "as2-version");
        let req = Request {
            from: header(headers, "as2-from").map(|v| parse_header_id(&v)),
            to: header(headers, "as2-to").map(|v| parse_header_id(&v)),
            head: HttpHead::of(headers),
            mic_request: header(headers, "disposition-notification-options")
                .map_or(MicRequest::SignatureDigest, |o| MicRequest::of(&o)),
            message_id,
        };
        let body = request.into_body();
        let message_id = req.message_id.clone();

        if let Some(version) = as2_version.filter(|v| !supported_version(v)) {
            return self
                .refuse(
                    &req,
                    StatusCode::BAD_REQUEST,
                    Refusal::Unexpected,
                    format!("AS2-Version {version:?} is not 1.0 to 1.9"),
                )
                .await;
        }

        let Some(from) = req.from.clone().filter(|f| crate::builder::is_as2_id(f)) else {
            return self
                .refuse(
                    &req,
                    StatusCode::BAD_REQUEST,
                    Refusal::Unexpected,
                    "no valid AS2-From",
                )
                .await;
        };
        // An unknown sender is refused before any private-key operation.
        let Some(policy) = config.policy_for(None, &from).cloned() else {
            return self
                .refuse(
                    &req,
                    StatusCode::OK,
                    Refusal::AuthenticationFailed,
                    format!("AS2-From {from:?} is not a configured partner"),
                )
                .await;
        };
        if req.to.as_deref() != Some(config.local.id.as_str()) {
            return self
                .refuse(
                    &req,
                    StatusCode::OK,
                    Refusal::Unexpected,
                    "AS2-To is not the local party",
                )
                .await;
        }
        if body.is_empty() {
            return self
                .refuse(
                    &req,
                    StatusCode::BAD_REQUEST,
                    Refusal::Unexpected,
                    "empty body",
                )
                .await;
        }
        // Decided by the headers alone, so before any private-key operation.
        if req.mic_request == MicRequest::Unsupported {
            return self
                .refuse(
                    &req,
                    StatusCode::OK,
                    Refusal::UnsupportedMic,
                    "signed-receipt-micalg requires an unsupported algorithm",
                )
                .await;
        }
        let view = receive_view(&config.profile);
        let session = match policy
            .partner
            .as_ref()
            .and_then(|p| self.client.0.sessions.get(&p.key()))
        {
            Some(session) => session.clone(),
            None => {
                return self
                    .refuse(
                        &req,
                        StatusCode::OK,
                        Refusal::AuthenticationFailed,
                        "no session for the partner",
                    )
                    .await;
            }
        };
        let opened = match self.open(&session, &policy, &req, body, view).await {
            Ok(Ok(opened)) => opened,
            Ok(Err((refusal, detail))) => {
                return self.refuse(&req, StatusCode::OK, refusal, detail).await;
            }
            Err(err) => return self.backend_failure(&message_id, err.message),
        };
        // Revocation of the signer's whole path, after the signature and the
        // partner pin, before the claim.
        let outcome = config.revocation.check(&opened.signer_path).await;
        if outcome.refused() {
            return self
                .refuse(
                    &req,
                    StatusCode::OK,
                    Refusal::AuthenticationFailed,
                    outcome.describe(),
                )
                .await;
        }

        let key = dedup_key(DedupProtocol::As2, "", &from, &message_id);
        let token = match self.dedup.claim(&key).await {
            Ok(Claim::Claimed(token)) => token,
            Ok(Claim::Duplicate) => {
                // A verified duplicate is answered and recorded, never
                // delivered: the sender may hold only this MDN.
                let builder = self.leg_builder(&message_id, &from, &opened);
                return match self
                    .issue_and_record(
                        &req,
                        builder,
                        AuditOutcome::Duplicate,
                        DUPLICATE,
                        "The message was already received.",
                        &opened.mic(),
                    )
                    .await
                {
                    Ok(mdn) => (
                        self.response(&req, StatusCode::OK, mdn),
                        ReceiveOutcome::Duplicate,
                        Some(message_id),
                        None,
                    ),
                    Err(err) => self.backend_failure(&message_id, err),
                };
            }
            Ok(Claim::InFlight) => {
                return (
                    empty(StatusCode::SERVICE_UNAVAILABLE),
                    ReceiveOutcome::InFlight,
                    Some(message_id),
                    None,
                );
            }
            Err(err) => {
                return self.backend_failure(&message_id, format!("dedup claim failed: {err}"));
            }
        };
        let this = self.clone();
        crate::inbound::to_the_end(async move { this.deliver(req, from, opened, key, token).await })
            .await
            .unwrap_or_else(|| self.backend_failure(&message_id, "the delivery panicked"))
    }

    /// The record builder of one authenticated inbound leg. Its `record_id`
    /// is minted here, so the handler's record and the stored one share it.
    fn leg_builder(&self, message_id: &str, from: &str, opened: &Opened) -> RecordBuilder {
        use base64::Engine as _;
        let config = self.client.config();
        let builder = RecordBuilder::new(
            &config.clock,
            Protocol::As2,
            Direction::Inbound,
            message_id,
            config.local.id.as_str(),
            from,
        )
        .profile(Some(config.profile.name()))
        .signer_der(Some(opened.signer.der().to_vec()));
        match base64::engine::general_purpose::STANDARD.decode(&opened.mic_base64) {
            Ok(digest) => builder.mic(opened.mic_alg, digest),
            Err(_) => builder,
        }
    }

    /// Sign a positive MDN, record it with `outcome` (its `Message-ID` and
    /// `signingTime`), then return it. Nothing leaves unrecorded: a durable
    /// sink failure is an `Err` for the retryable storage failure.
    async fn issue_and_record(
        &self,
        req: &Request,
        builder: RecordBuilder,
        outcome: AuditOutcome,
        disposition: &str,
        text: &str,
        mic: &str,
    ) -> Result<IssuedMdn, String> {
        let config = self.client.config();
        let mdn = self.mdn_bytes(req, disposition, text, Some(mic)).await?;
        let signed_at = crate::time_utils::format_rfc3339_secs(mdn.signed_at);
        let record = builder
            .disposition(Some(disposition))
            .signal(Signal {
                bytes: &mdn.entity.body,
                message_id: Some(&mdn.message_id),
                ref_to_message_id: Some(&req.message_id),
                timestamp: Some(&signed_at),
                signed: true,
                nrr: &[],
            })
            .finish(outcome, None)
            .map_err(|err| err.to_string())?;
        crate::audit::record(
            config.audit.as_deref().map(|s| s as _),
            &record,
            "as2_inbound_audit",
        )
        .await
        .map_err(|err| err.to_string())?;
        Ok(mdn)
    }

    async fn deliver(
        &self,
        req: Request,
        from: String,
        opened: Opened,
        key: String,
        token: ClaimToken,
    ) -> Answer {
        let config = self.client.config();
        let message_id = req.message_id.clone();
        // One clock read: the handoff instant is the handler record's
        // `recorded_at` and the stored record's `handed_off_at`.
        let handed_off = config.clock.now();
        let builder = self
            .leg_builder(&message_id, &from, &opened)
            .handed_off(handed_off);
        let Ok(record) = builder
            .clone()
            .finish_at(AuditOutcome::Accepted, None, handed_off)
        else {
            self.abandon(&key, &token).await;
            return self.backend_failure(&message_id, "the inbound evidence could not be built");
        };
        let mic = opened.mic();
        let received = Received {
            dedup_key: key.clone(),
            message_id: message_id.clone(),
            from,
            payload: Payload::new(Bytes::from(opened.content), opened.media_type),
        };
        let answer = run_handler(
            self.handler.clone(),
            Verified::new(received, opened.signer, record),
        )
        .await;
        match answer {
            Ok(()) => {
                let mdn = match self
                    .issue_and_record(
                        &req,
                        builder,
                        AuditOutcome::Accepted,
                        PROCESSED,
                        "The message has been received and processed.",
                        &mic,
                    )
                    .await
                {
                    Ok(mdn) => mdn,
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
                    self.response(&req, StatusCode::OK, mdn),
                    ReceiveOutcome::Accepted,
                    Some(message_id),
                    None,
                )
            }
            Err(reject) => {
                self.abandon(&key, &token).await;
                let refusal = Refusal::Unexpected;
                match self
                    .mdn(&req, refusal.disposition(), refusal.text(), None)
                    .await
                {
                    Ok(response) => (
                        response,
                        ReceiveOutcome::Rejected,
                        Some(message_id),
                        Some(AsxError::new(
                            ErrorCode::PolicyViolation,
                            reject.describe(),
                            ErrorContext::new("as2_inbound_handler"),
                        )),
                    ),
                    Err(err) => self.backend_failure(&message_id, err),
                }
            }
        }
    }

    async fn abandon(&self, key: &str, token: &ClaimToken) {
        if let Err(err) = self.dedup.abandon(key, token).await {
            tracing::warn!(
                target: "asx",
                error = %err,
                "failed to release an AS2 dedup claim; it stays held until its lease expires"
            );
        }
    }

    fn backend_failure(&self, message_id: &str, detail: impl std::fmt::Display) -> Answer {
        let err = AsxError::new(
            ErrorCode::StorageBackendFailure,
            detail.to_string(),
            ErrorContext::new("as2_inbound").with_message_id(message_id.to_string()),
        );
        (
            empty(StatusCode::INTERNAL_SERVER_ERROR),
            ReceiveOutcome::Storage,
            Some(message_id.to_string()),
            Some(err),
        )
    }

    /// A refused message: a signed `processed/error` MDN, or `status` without
    /// a body when no MDN can be signed.
    async fn refuse(
        &self,
        req: &Request,
        status: StatusCode,
        refusal: Refusal,
        detail: impl Into<String>,
    ) -> Answer {
        let err = AsxError::new(
            match refusal {
                Refusal::AuthenticationFailed => ErrorCode::SecurityVerificationFailed,
                Refusal::DecryptionFailed => ErrorCode::DecryptionFailed,
                Refusal::InsufficientSecurity | Refusal::UnsupportedMic => {
                    ErrorCode::PolicyViolation
                }
                Refusal::DecompressionFailed | Refusal::Unexpected => ErrorCode::InvalidInput,
            },
            detail,
            ErrorContext::new("as2_inbound").with_message_id(req.message_id.clone()),
        );
        tracing::debug!(target: "asx", error = %err.message, "AS2 inbound message refused");
        let response = match self
            .mdn_bytes(req, refusal.disposition(), refusal.text(), None)
            .await
        {
            Ok(mdn) => self.response(req, status, mdn),
            Err(_) => empty(StatusCode::BAD_REQUEST),
        };
        (
            response,
            ReceiveOutcome::Rejected,
            Some(req.message_id.clone()),
            Some(err),
        )
    }

    async fn mdn(
        &self,
        req: &Request,
        disposition: &str,
        text: &str,
        mic: Option<&str>,
    ) -> Result<http::Response<Full<Bytes>>, String> {
        let mdn = self.mdn_bytes(req, disposition, text, mic).await?;
        Ok(self.response(req, StatusCode::OK, mdn))
    }

    /// A signed MDN: one `Signer::sign` through the CMS assembly, with the
    /// `Message-ID` its response will carry and the `signingTime` it signed.
    async fn mdn_bytes(
        &self,
        req: &Request,
        disposition: &str,
        text: &str,
        mic: Option<&str>,
    ) -> Result<IssuedMdn, String> {
        let config = self.client.config();
        let original = format!("<{}>", req.message_id);
        let report = super::mdn::mdn_report(&config.local.id, &original, disposition, mic, text)
            .map_err(|err| err.message)?;
        let signer = config.local.signer_ref().signer.clone();
        let message_id = crate::message_id::fresh();
        let signed_at = config.clock.now();
        let algorithm = super::send_client::signing_algorithm(&config.profile, signer.as_ref());
        let entity = super::cms_keys::sign_detached(signer.as_ref(), algorithm, &report, signed_at)
            .await
            .map_err(|err| format!("the MDN could not be signed: {err}"))?;
        Ok(IssuedMdn {
            entity,
            message_id,
            signed_at,
        })
    }

    fn response(
        &self,
        req: &Request,
        status: StatusCode,
        mdn: IssuedMdn,
    ) -> http::Response<Full<Bytes>> {
        let config = self.client.config();
        let mut response = with_body(status, &mdn.entity.content_type, mdn.entity.body);
        let headers = response.headers_mut();
        let mut set = |name: &'static str, value: String| {
            if let Ok(value) = http::HeaderValue::from_str(&value) {
                headers.insert(name, value);
            }
        };
        set("as2-version", "1.2".to_string());
        set("as2-from", header_id(&config.local.id));
        if let Some(from) = &req.from {
            set("as2-to", header_id(from));
        }
        set("message-id", format!("<{}>", mdn.message_id));
        set("mime-version", "1.0".to_string());
        response
    }
}

/// An MDN the library signed: the entity, the `Message-ID` its response
/// carries and the CMS `signingTime`.
struct IssuedMdn {
    entity: Outgoing,
    message_id: String,
    signed_at: std::time::SystemTime,
}

/// Whether `value` is an `AS2-Version` this side reads. RFC 4130 §6.1: a
/// receiver must not fail on an absent header, and reads every version from
/// 1.0 to 1.9 as an extension of 1.0.
fn supported_version(value: &str) -> bool {
    matches!(value.as_bytes(), [b'1', b'.', minor] if minor.is_ascii_digit())
}

const DECRYPTION_FAILED: &str = "decryption failed";

/// The outcome of opening a message; the outer error is an internal failure.
type OpenResult<T> = crate::core::Result<Result<T, (Refusal, String)>>;

impl As2Inbound {
    /// The encryption requirement, decryption and authentication, in RFC
    /// 4130 order: parse and select the recipient, one `Decrypter::decrypt`,
    /// then the content and the signature. Every decryption failure is the
    /// same refusal; see [`authenticate`] for an envelope without a tag.
    async fn open(
        &self,
        session: &SessionContext,
        policy: &PartnerPolicy,
        req: &Request,
        body: Bytes,
        view: super::client::ReceiveView,
    ) -> OpenResult<Opened> {
        let decrypters: Vec<Arc<dyn Decrypter>> = self
            .client
            .config()
            .local
            .decrypters
            .iter()
            .map(|d| d.decrypter.clone())
            .collect();
        let certificates: Vec<Certificate> =
            decrypters.iter().map(|d| d.certificate().clone()).collect();
        let head = req.head.clone();
        let algorithms = policy.profile.as2_algorithms();
        let envelope = crate::runtime::spawn_crypto("as2_inbound_verify", session, move || {
            Ok(match head.entity(&body).layer() {
                Ok(Layer::Enveloped(cms)) => {
                    super::cms_keys::parse_envelope(&cms, &certificates, algorithms).map_err(
                        |unopened| match unopened {
                            super::cms_keys::Unopened::Refused(what) => (
                                Refusal::InsufficientSecurity,
                                format!("the {what} algorithm is not accepted"),
                            ),
                            super::cms_keys::Unopened::Failed(_) => {
                                (Refusal::DecryptionFailed, DECRYPTION_FAILED.to_string())
                            }
                        },
                    )
                }
                Ok(_) => Err((
                    Refusal::InsufficientSecurity,
                    "the message is not encrypted".to_string(),
                )),
                Err(err) => Err((Refusal::Unexpected, err.message)),
            })
        })
        .await?;
        let envelope = match envelope {
            Ok(envelope) => envelope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The one private-key operation; a failed unwrap continues with a
        // random CEK.
        let span = tracing::debug_span!(
            target: "asx",
            "asx.decrypt",
            algorithm = "cms-enveloped-data",
            outcome = tracing::field::Empty,
        );
        let cek = tracing::Instrument::instrument(
            super::cms_keys::unwrap_cek(&envelope, &decrypters),
            span.clone(),
        )
        .await?;
        let policy = policy.clone();
        let mic_request = req.mic_request;
        let limit = usize::try_from(view.max_decompressed_bytes).unwrap_or(usize::MAX);
        let session = session.clone();
        crate::runtime::spawn_crypto("as2_inbound_verify", &session.clone(), move || {
            let tagged = envelope.is_authenticated();
            let decrypted = span.in_scope(|| super::cms_keys::decrypt_content(&envelope, &cek));
            crate::telemetry::child_outcome(&span, &decrypted);
            Ok(match decrypted {
                Ok(entity) => authenticate(&session, &policy, &entity, tagged, mic_request, limit),
                Err(_) => Err((Refusal::DecryptionFailed, DECRYPTION_FAILED.to_string())),
            })
        })
        .await
    }
}

/// The signature by a pin of the partner over the decrypted entity, then the
/// document inside it.
///
/// RFC 5402 §3 lets a sender compress before or after signing, never both.
/// The MIC covers the signed entity either way (§4.1).
///
/// `tagged` says the envelope carried an authentication tag (AES-GCM). Under
/// AES-CBC anyone can alter or append ciphertext, and an answer that tells
/// "bad padding" from "bad signature" decrypts the message for them block by
/// block. There every failure before the signature verifies is the one
/// `decryption-failed`, and octets after the signed structure are a failure.
fn authenticate(
    session: &SessionContext,
    policy: &PartnerPolicy,
    decrypted: &[u8],
    tagged: bool,
    mic_request: MicRequest,
    decompress_limit: usize,
) -> Result<Opened, (Refusal, String)> {
    let unexpected = |err: AsxError| (Refusal::Unexpected, err.message);
    let decompress = |cms: &[u8]| {
        super::decompress(cms, decompress_limit)
            .map_err(|err| (Refusal::DecompressionFailed, err.message))
    };
    let unverified = |(refusal, detail): (Refusal, String)| {
        let refusal = if tagged {
            refusal
        } else {
            Refusal::DecryptionFailed
        };
        (refusal, detail)
    };
    let mut entity = Entity::parse(decrypted);
    let mut layer = entity.layer().map_err(unexpected).map_err(unverified)?;
    let expanded;
    let compressed_signature = matches!(layer, Layer::Compressed(_));
    if let Layer::Compressed(cms) = &layer {
        expanded = decompress(cms).map_err(unverified)?;
        entity = Entity::parse(&expanded);
        layer = entity.layer().map_err(unexpected).map_err(unverified)?;
    }
    let Layer::Signed(signed) = layer else {
        return Err(unverified((
            Refusal::InsufficientSecurity,
            "the message is not signed".to_string(),
        )));
    };
    if !tagged && entity.has_trailer(&signed).unwrap_or(true) {
        return Err(unverified((
            Refusal::AuthenticationFailed,
            "octets follow the signed structure".to_string(),
        )));
    }
    let verified = super::verify_signed(session, policy, &entity, &signed)
        .map_err(|e| {
            // An algorithm outside the profile's set is insufficient security
            // (RFC 4130 §7.5.3), decided before any signature operation.
            if e.code == ErrorCode::PolicyViolation {
                (Refusal::InsufficientSecurity, e.message)
            } else {
                (Refusal::AuthenticationFailed, e.message)
            }
        })
        .map_err(unverified)?;
    let mic_algorithm = match mic_request {
        MicRequest::Named(algorithm) => algorithm,
        MicRequest::SignatureDigest | MicRequest::Unsupported => verified.digest.into(),
    };
    let (mic_base64, mic_alg) = compute_mic(&verified.entity, mic_algorithm);

    let mut document = Entity::parse(&verified.entity);
    let inner;
    if let Layer::Compressed(cms) = document.layer().map_err(unexpected)? {
        if compressed_signature {
            return Err((
                Refusal::DecompressionFailed,
                "the message is compressed both before and after signing".to_string(),
            ));
        }
        inner = decompress(&cms)?;
        document = Entity::parse(&inner);
        // RFC 3274 §1.1: the compressed content is a MIME entity. Without a
        // header naming its type it is refused rather than guessed at.
        if !matches!(document.content_type(), Ok(Some(_))) {
            return Err((
                Refusal::DecompressionFailed,
                "the decompressed content is not a MIME entity with a Content-Type".to_string(),
            ));
        }
    }
    Ok(Opened {
        content: document.decoded().map_err(unexpected)?.into_owned(),
        media_type: document
            .content_type()
            .map_err(unexpected)?
            .unwrap_or("application/octet-stream")
            .to_string(),
        signer: verified.signer.clone(),
        signer_path: verified.signer_path.clone(),
        mic_base64,
        mic_alg,
    })
}
