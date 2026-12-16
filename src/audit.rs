//! Evidence of each exchange leg: one [`AuditRecord`] per receipt, MDN or
//! authenticated inbound message, handed to the embedder's [`AuditSink`].
//!
//! The record is the non-repudiation evidence a regulated access point keeps:
//! who signed, which digests were signed, the receipt or MDN exactly as it
//! arrived (or as it was issued), the MIC and the disposition. It is opaque:
//! the library alone builds it, and its serde form — fixed by the stored-data
//! contract in `site/content/docs/observability.md` — is how a sink persists
//! it. The accessors cover the keys a store indexes on.
//!
//! Records are written **before** the caller can settle an inbound dedup claim
//! and before a verified receipt or MDN is returned on send. A sink that
//! declares [`AuditDurability::Durable`] fails the exchange when it fails; a
//! [`AuditDurability::BestEffort`] sink's failure is logged and counted.
//! Nothing is recorded for a message whose sender did not authenticate.
//!
//! The sink is set with `Builder::audit`; without one nothing is recorded.
//!
//! Proving that an outbound business message was delivered with
//! Non-Repudiation of Receipt takes typed calls only:
//!
//! ```
//! # #[cfg(any(feature = "as2", feature = "as4"))]
//! fn proves_delivery(record: &asx::AuditRecord) -> bool {
//!     record.direction() == asx::Direction::Outbound
//!         && !record.is_test()
//!         && record.receipt().is_some_and(|receipt| receipt.is_nrr())
//! }
//! ```
//!
//! ```
//! use asx::{AuditDurability, AuditRecord, AuditSink, BoxFuture};
//!
//! #[derive(Debug)]
//! struct LogSink;
//!
//! impl AuditSink for LogSink {
//!     fn durability(&self) -> AuditDurability {
//!         AuditDurability::BestEffort
//!     }
//!     fn record<'a>(
//!         &'a self,
//!         record: &'a AuditRecord,
//!     ) -> BoxFuture<'a, Result<(), Box<dyn std::error::Error + Send + Sync>>> {
//!         println!("{} {}", record.record_id(), record.message_id());
//!         Box::pin(std::future::ready(Ok(())))
//!     }
//! }
//! ```

use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::{AsxError, ErrorCode, ErrorContext, Result};
use crate::error::BoxFuture;
#[cfg(any(feature = "as2", feature = "as4"))]
use crate::verified::Receipt;

/// Where evidence of each exchange leg is kept.
///
/// The library calls [`record`](Self::record) once per leg. Implementations
/// must be idempotent on [`AuditRecord::record_id`] (a retried write must not
/// store a second copy) and must not call back into the library. There is no
/// read, replay or acknowledge method: querying the store is the embedder's.
///
/// Check an implementation with the conformance suite in `asx::testkit`
/// (`asx::testkit::audit::conformance`) before relying on it.
pub trait AuditSink: Send + Sync + fmt::Debug {
    /// `Durable`: a record whose `record` returned `Ok` survives process and
    /// host failure, and an `Err` fails the exchange. `BestEffort`: errors are
    /// logged and counted, and the exchange continues.
    fn durability(&self) -> AuditDurability;

    /// Store `record`. Awaited inline: a slow durable sink slows the exchange.
    fn record<'a>(
        &'a self,
        record: &'a AuditRecord,
    ) -> BoxFuture<'a, std::result::Result<(), Box<dyn StdError + Send + Sync>>>;
}

impl<T: AuditSink + ?Sized> AuditSink for Arc<T> {
    fn durability(&self) -> AuditDurability {
        (**self).durability()
    }

    fn record<'a>(
        &'a self,
        record: &'a AuditRecord,
    ) -> BoxFuture<'a, std::result::Result<(), Box<dyn StdError + Send + Sync>>> {
        (**self).record(record)
    }
}

/// What a sink promises about a record it acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditDurability {
    /// Survives process and host failure; a failed write fails the exchange.
    Durable,
    /// May lose records; a failed write is logged and counted only.
    BestEffort,
}

impl AuditDurability {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::BestEffort => "best_effort",
        }
    }
}

/// One exchange leg's evidence.
///
/// The library cannot build a record whose receipt or MDN names another
/// message. A record read back from a store is read as stored and never
/// refused; [`Receipt::is_nrr`](crate::Receipt::is_nrr) re-applies the send-time
/// rule to it, so an altered record does not read as evidence.
///
/// The library alone builds it. `Serialize`/`Deserialize` produce and
/// read the stored-data contract (byte fields standard padded base64, digests
/// lowercase hex, `recorded_at` RFC 3339 UTC with milliseconds, `null` for an
/// absent value, unknown fields ignored on read), which is how an embedder
/// persists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuditRecord {
    record_id: String,
    #[serde(with = "rfc3339_millis")]
    recorded_at: SystemTime,
    #[serde(default, with = "rfc3339_millis_opt")]
    handed_off_at: Option<SystemTime>,
    protocol: Protocol,
    direction: Direction,
    outcome: AuditOutcome,
    message_id: String,
    ref_to_message_id: Option<String>,
    conversation_id: Option<String>,
    local_party: String,
    partner: String,
    profile: Option<String>,
    service: Option<String>,
    action: Option<String>,
    message_timestamp: Option<String>,
    signer: Option<SignerEvidence>,
    #[serde(default)]
    references: Vec<SignedReference>,
    mic: Option<Mic>,
    signal: Option<SignalEvidence>,
    disposition: Option<String>,
    error_kind: Option<String>,
    ebms_code: Option<String>,
    #[serde(default)]
    quirks: Vec<String>,
}

impl AuditRecord {
    /// Lowercase hyphenated UUIDv7; the sink's primary and idempotency key.
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    /// The user message's `eb:MessageId` / AS2 `Message-ID`.
    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    /// The counterparty's id: the configured partner on a send, the
    /// sender's `eb:From` PartyId (AS4) or `AS2-From` on a receive.
    pub fn partner(&self) -> &str {
        &self.partner
    }

    /// The local party's configured id ([`LocalParty`](crate::LocalParty)):
    /// the sender on a send, the receiver on a receive.
    pub fn local_party(&self) -> &str {
        &self.local_party
    }

    /// AS2 or AS4.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Whether this leg sent or received the user message.
    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// Whether the user message was an AS4 test message, receipted and never
    /// delivered: the ebMS3 test action with the ebMS3 test service (ebMS3
    /// Core §5.2.2.9) or with the BDEW Fahrplan service (4ÜNB „Regelungen zum
    /// sicheren Austausch im Fahrplanprozess" 2.3 §4.3.1, §5.3). Read from
    /// the stored service and action, so a stored record answers the same.
    pub fn is_test(&self) -> bool {
        is_test_message(
            self.service.as_deref(),
            self.action.as_deref().unwrap_or_default(),
        )
    }

    /// The `ds:Reference`s the user message's signature committed to, in
    /// document order: on a send, what the library signed; on a receive,
    /// what the sender signed and the issued receipt echoes. A receipt that
    /// [`is_nrr`](crate::Receipt::is_nrr) echoes each of them with a matching
    /// digest. Empty for AS2, whose CMS signature is evidenced by the MIC.
    pub fn references(&self) -> &[SignedReference] {
        &self.references
    }

    /// The counterparty certificate whose signature the library verified on
    /// this leg: the receipt or MDN signer on a send, the message signer on a
    /// receive. `None` when nothing verified (an indeterminate send, an
    /// unsigned partner error) or when the stored certificate does not parse.
    /// It is the certificate as stored: the library verified it when it
    /// recorded the leg; the store's integrity is the embedder's.
    #[cfg(any(feature = "as2", feature = "as4"))]
    pub fn signer(&self) -> Option<crate::keys::Certificate> {
        self.signer
            .as_ref()
            .and_then(|s| crate::keys::Certificate::from_der(&s.certificate_der).ok())
    }

    /// The receipt, MDN or `eb:Error` exactly as on the wire, if this leg has one.
    pub fn signal(&self) -> Option<&[u8]> {
        self.signal.as_ref().map(|s| s.bytes.as_slice())
    }

    /// What happened on this leg.
    pub fn outcome(&self) -> AuditOutcome {
        self.outcome
    }

    /// The positive receipt or MDN of this leg: the partner's on a
    /// [`Delivered`](AuditOutcome::Delivered) send, the one issued on an
    /// [`Accepted`](AuditOutcome::Accepted) or
    /// [`Duplicate`](AuditOutcome::Duplicate) receive. `None` for every other
    /// outcome: an `eb:Error` or a negative MDN is not a receipt. Equal to the
    /// [`Receipt`] that `send` returns for the same leg.
    #[cfg(any(feature = "as2", feature = "as4"))]
    pub fn receipt(&self) -> Option<Receipt> {
        Receipt::from_record(self)
    }

    /// When the verified message was handed to the handler: inbound legs whose
    /// handler ran (outcome [`Accepted`](AuditOutcome::Accepted)), otherwise
    /// `None`. The receipt time is
    /// [`receipt()`](Self::receipt)`.timestamp()`; this is the handoff.
    pub fn handed_off_at(&self) -> Option<SystemTime> {
        self.handed_off_at
    }

    /// The signal's own message id and wire timestamp, as recorded.
    #[cfg_attr(not(any(feature = "as2", feature = "as4")), allow(dead_code))]
    pub(crate) fn signal_identity(&self) -> Option<(Option<&str>, Option<&str>)> {
        self.signal
            .as_ref()
            .map(|s| (s.message_id.as_deref(), s.timestamp.as_deref()))
    }

    /// The verified signer's certificate, DER.
    #[cfg_attr(not(any(feature = "as2", feature = "as4")), allow(dead_code))]
    pub(crate) fn signer_certificate_der(&self) -> Option<&[u8]> {
        self.signer.as_ref().map(|s| s.certificate_der.as_slice())
    }

    /// The quirks applied on this leg and the preset name.
    #[cfg_attr(not(any(feature = "as2", feature = "as4")), allow(dead_code))]
    pub(crate) fn stamp_profile(&mut self, profile: &str, quirks: Vec<String>) {
        self.profile = Some(profile.to_string());
        self.quirks = quirks;
    }

    /// Whether the leg's signal is Non-Repudiation of Receipt, decided from
    /// the record as stored: the signal is signed, its reference names
    /// [`message_id`](Self::message_id) (a missing reference is not NRR), and (AS4) it echoes every
    /// [`references`](Self::references) entry with the same algorithm and
    /// digest, no URI twice, in any order, or (AS2) the MIC matched. This is
    /// the rule `send` applies to the partner's receipt, re-applied on every
    /// read, so a record changed in storage does not read as evidence.
    #[cfg_attr(not(any(feature = "as2", feature = "as4")), allow(dead_code))]
    pub(crate) fn signal_is_nrr(&self) -> bool {
        self.signal.as_ref().is_some_and(|s| {
            s.signed
                && s.ref_to_message_id
                    .as_deref()
                    .is_some_and(|r| bare_id(r) == bare_id(&self.message_id))
                && match self.protocol {
                    Protocol::As4 => echoes_every_reference(&self.references, &s.nrr),
                    Protocol::As2 => self.mic.is_some(),
                }
        })
    }

    /// The signal's reference (`eb:RefToMessageId`, MDN
    /// `Original-Message-ID`) and its echoed NRR references, as stored.
    #[cfg_attr(not(any(feature = "as2", feature = "as4")), allow(dead_code))]
    pub(crate) fn signal_acknowledgement(&self) -> Option<(Option<&str>, &[SignedReference])> {
        self.signal
            .as_ref()
            .map(|s| (s.ref_to_message_id.as_deref(), s.nrr.as_slice()))
    }

    pub(crate) fn signal_sha256(&self) -> Option<&str> {
        self.signal.as_ref().map(|s| s.sha256.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SignerEvidence {
    #[serde(with = "b64")]
    certificate_der: Vec<u8>,
    fingerprint_sha256: String,
}

/// One `ds:Reference` of a signature: what it points at, how it was
/// digested, and the digest ([`AuditRecord::references`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SignedReference {
    uri: String,
    digest_algorithm: String,
    #[serde(with = "b64")]
    digest: Vec<u8>,
}

impl SignedReference {
    /// The reference's `URI`: `#id` for a signed header or the Body,
    /// `cid:…` for an attachment.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The `ds:DigestMethod` algorithm URI.
    pub fn digest_algorithm(&self) -> &str {
        &self.digest_algorithm
    }

    /// The raw `ds:DigestValue`.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Mic {
    algorithm: String,
    #[serde(with = "b64")]
    value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SignalEvidence {
    #[serde(with = "b64")]
    bytes: Vec<u8>,
    sha256: String,
    message_id: Option<String>,
    ref_to_message_id: Option<String>,
    timestamp: Option<String>,
    signed: bool,
    #[serde(default)]
    nrr: Vec<SignedReference>,
}

/// What happened on one exchange leg ([`AuditRecord::outcome`]). The stored
/// form is the snake_case name (`delivered`, `partner_error`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuditOutcome {
    /// Sent; the partner's receipt or `processed` MDN verified.
    Delivered,
    /// Sent; the partner answered with an `eb:Error` or a negative MDN.
    PartnerError,
    /// Sent; the answer could not be verified, so delivery is unknown.
    Indeterminate,
    /// Received; the handler returned `Ok` and the receipt or MDN was issued
    /// (also an AS4 test-service message, which is receipted, not delivered).
    Accepted,
    /// Received again after an acceptance; a fresh receipt or MDN was issued
    /// and the handler was not called.
    Duplicate,
}

impl AuditOutcome {
    fn requires_error_kind(self) -> bool {
        matches!(self, Self::PartnerError | Self::Indeterminate)
    }
}

/// The protocol of a leg ([`AuditRecord::protocol`]). Stored as `as2` /
/// `as4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Protocol {
    /// AS2 (RFC 4130).
    As2,
    /// AS4 (ebMS 3.0 and the AS4 profile).
    As4,
}

/// Which way a leg's user message went ([`AuditRecord::direction`]). Stored
/// as `outbound` / `inbound`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Direction {
    /// Sent by the local party; the signal is the partner's.
    Outbound,
    /// Received by the local party; the signal is the one the library issued.
    Inbound,
}

/// The ebMS3 test service (ebMS3 Core §5.2.2.9; BDEW AS4-Profil 1.2 Kap.
/// 2.3.6).
pub(crate) const TEST_SERVICE: &str =
    "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/service";
/// The ebMS3 test action (ebMS3 Core §5.2.2.9).
pub(crate) const TEST_ACTION: &str =
    "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/test";
/// The BDEW Fahrplan service (BDEW AS4-Profil 1.2 Kap. 2.3.1.2.1), whose
/// test is FP with the ebMS3 test action (4ÜNB 2.3 §4.3.1, §5.3).
pub(crate) const FP_SERVICE: &str = "https://www.bdew.de/as4/communication/services/FP";

/// The one test rule: the ebMS3 test action with the ebMS3 test service or
/// the BDEW Fahrplan service. A test is receipted and recorded, never
/// claimed, decrypted or delivered.
pub(crate) fn is_test_message(service: Option<&str>, action: &str) -> bool {
    action == TEST_ACTION && matches!(service, Some(TEST_SERVICE | FP_SERVICE))
}

// ── Building ────────────────────────────────────────────────────────────────

/// Assembles a record from pipeline state and enforces its invariants.
///
/// The `record_id` is minted in [`new`](Self::new), so every clone finishes
/// with the same id: one leg, one id (the handler's record and the stored one).
#[derive(Debug, Clone)]
pub(crate) struct RecordBuilder {
    rec: AuditRecord,
    /// The leg's id, or the randomness failure `finish` reports.
    record_id: std::result::Result<String, AsxError>,
    /// `recorded_at` is read from it at `finish`.
    clock: crate::clock::SharedClock,
}

#[cfg_attr(not(all(feature = "as2", feature = "as4")), allow(dead_code))]
impl RecordBuilder {
    pub(crate) fn new(
        clock: &crate::clock::SharedClock,
        protocol: Protocol,
        direction: Direction,
        message_id: impl Into<String>,
        local_party: impl Into<String>,
        partner: impl Into<String>,
    ) -> Self {
        Self {
            record_id: new_record_id(clock.now()),
            clock: clock.clone(),
            rec: AuditRecord {
                record_id: String::new(),
                recorded_at: UNIX_EPOCH,
                handed_off_at: None,
                protocol,
                direction,
                outcome: AuditOutcome::Accepted,
                message_id: message_id.into(),
                ref_to_message_id: None,
                conversation_id: None,
                local_party: local_party.into(),
                partner: partner.into(),
                profile: None,
                service: None,
                action: None,
                message_timestamp: None,
                signer: None,
                references: Vec::new(),
                mic: None,
                signal: None,
                disposition: None,
                error_kind: None,
                ebms_code: None,
                quirks: Vec::new(),
            },
        }
    }

    pub(crate) fn ref_to_message_id(mut self, value: Option<&str>) -> Self {
        self.rec.ref_to_message_id = value.map(str::to_owned);
        self
    }

    pub(crate) fn conversation_id(mut self, value: Option<&str>) -> Self {
        self.rec.conversation_id = value.map(str::to_owned);
        self
    }

    pub(crate) fn profile(mut self, value: Option<&str>) -> Self {
        self.rec.profile = value.map(str::to_owned);
        self
    }

    pub(crate) fn service_action(mut self, service: Option<&str>, action: Option<&str>) -> Self {
        self.rec.service = service.map(str::to_owned);
        self.rec.action = action.map(str::to_owned);
        self
    }

    pub(crate) fn message_timestamp(mut self, value: Option<&str>) -> Self {
        self.rec.message_timestamp = value.map(str::to_owned);
        self
    }

    /// The counterparty certificate that verified; the fingerprint is computed.
    pub(crate) fn signer_der(mut self, certificate_der: Option<Vec<u8>>) -> Self {
        self.rec.signer = certificate_der.map(|der| SignerEvidence {
            fingerprint_sha256: sha256_hex(&der),
            certificate_der: der,
        });
        self
    }

    /// `(uri, digest algorithm URI, base64 digest)` as in `ds:Reference`.
    /// A digest that is not base64 is kept as its text bytes rather than lost.
    pub(crate) fn references<'a>(
        mut self,
        references: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
    ) -> Self {
        self.rec.references = reference_digests(references);
        self
    }

    pub(crate) fn mic(mut self, algorithm: &str, value: Vec<u8>) -> Self {
        self.rec.mic = Some(Mic {
            algorithm: algorithm.to_owned(),
            value,
        });
        self
    }

    pub(crate) fn signal(mut self, signal: Signal<'_>) -> Self {
        self.rec.signal = Some(SignalEvidence {
            sha256: sha256_hex(signal.bytes),
            bytes: signal.bytes.to_vec(),
            message_id: signal.message_id.map(str::to_owned),
            ref_to_message_id: signal.ref_to_message_id.map(str::to_owned),
            timestamp: signal.timestamp.map(str::to_owned),
            signed: signal.signed,
            nrr: reference_digests(signal.nrr.iter().copied()),
        });
        self
    }

    /// The instant the verified message was handed to the handler.
    pub(crate) fn handed_off(mut self, at: SystemTime) -> Self {
        self.rec.handed_off_at = Some(millis(at));
        self
    }

    pub(crate) fn disposition(mut self, value: Option<&str>) -> Self {
        self.rec.disposition = value.map(str::to_owned);
        self
    }

    pub(crate) fn ebms_code(mut self, value: Option<&str>) -> Self {
        self.rec.ebms_code = value.map(str::to_owned);
        self
    }

    /// Stamp identity and time, set the outcome, and check the invariants:
    /// a signal acknowledges this record's message, and `error_kind` is present
    /// exactly when the outcome is a failure.
    pub(crate) fn finish(
        self,
        outcome: AuditOutcome,
        error_kind: Option<&'static str>,
    ) -> Result<AuditRecord> {
        let now = self.clock.now();
        self.finish_at(outcome, error_kind, now)
    }

    /// [`finish`](Self::finish) with `recorded_at = now`, for a caller that
    /// already read the clock (the handoff).
    pub(crate) fn finish_at(
        mut self,
        outcome: AuditOutcome,
        error_kind: Option<&'static str>,
        now: SystemTime,
    ) -> Result<AuditRecord> {
        let invalid = |detail: String| {
            AsxError::new(
                ErrorCode::InvalidInput,
                format!("invalid audit record: {detail}"),
                ErrorContext::new("audit_record_build"),
            )
        };
        if outcome.requires_error_kind() != error_kind.is_some() {
            return Err(invalid(format!(
                "outcome {outcome:?} with error_kind {error_kind:?}"
            )));
        }
        if let Some(signal) = &self.rec.signal
            && let Some(ref_to) = signal.ref_to_message_id.as_deref()
            && bare_id(ref_to) != bare_id(&self.rec.message_id)
        {
            return Err(invalid(format!(
                "signal acknowledges {ref_to:?}, record is for {:?}",
                self.rec.message_id
            )));
        }
        self.rec.outcome = outcome;
        self.rec.error_kind = error_kind.map(str::to_owned);
        self.rec.record_id = self.record_id?;
        self.rec.recorded_at = millis(now);
        Ok(self.rec)
    }
}

/// A receipt, MDN or error signal for [`RecordBuilder::signal`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Signal<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) message_id: Option<&'a str>,
    pub(crate) ref_to_message_id: Option<&'a str>,
    pub(crate) timestamp: Option<&'a str>,
    pub(crate) signed: bool,
    pub(crate) nrr: &'a [(&'a str, &'a str, &'a str)],
}

fn reference_digests<'a>(
    references: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
) -> Vec<SignedReference> {
    use base64::Engine as _;
    references
        .into_iter()
        .map(|(uri, algorithm, digest_b64)| SignedReference {
            uri: uri.to_owned(),
            digest_algorithm: algorithm.to_owned(),
            digest: base64::engine::general_purpose::STANDARD
                .decode(digest_b64.trim())
                .unwrap_or_else(|_| digest_b64.as_bytes().to_vec()),
        })
        .collect()
}

/// Whether `echo` is a complete NRR echo of `signed`: both non-empty, no URI
/// echoed twice, and every signed reference echoed by URI with an equal
/// algorithm and digest (compared in constant time). Order is irrelevant and
/// extra echoes are tolerated, as on send
/// (`as4::receipt_verify::verify_non_repudiation`).
fn echoes_every_reference(signed: &[SignedReference], echo: &[SignedReference]) -> bool {
    use subtle::ConstantTimeEq as _;
    if signed.is_empty() || echo.is_empty() {
        return false;
    }
    let unique = echo
        .iter()
        .enumerate()
        .all(|(i, r)| echo[..i].iter().all(|earlier| earlier.uri != r.uri));
    unique
        && signed.iter().all(|reference| {
            echo.iter().any(|e| {
                e.uri == reference.uri
                    && e.digest_algorithm == reference.digest_algorithm
                    && bool::from(e.digest.ct_eq(&reference.digest))
            })
        })
}

/// A message id without the angle brackets AS2 headers carry.
fn bare_id(id: &str) -> &str {
    let id = id.trim();
    let id = id.strip_prefix('<').unwrap_or(id);
    id.strip_suffix('>').unwrap_or(id).trim()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// `now` truncated to the millisecond the stored form keeps, so a record
/// equals its own serde round trip.
fn millis(now: SystemTime) -> SystemTime {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    UNIX_EPOCH + Duration::from_millis(since.as_millis() as u64)
}

/// RFC 9562 §5.7 UUIDv7: 48-bit Unix milliseconds, version 7, variant `10`,
/// 74 random bits. Unique across processes without coordination.
pub(crate) fn new_record_id(now: SystemTime) -> Result<String> {
    let ms = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as u64;
    let mut b = [0u8; 16];
    getrandom::fill(&mut b[6..]).map_err(|err| {
        AsxError::new(
            ErrorCode::StorageBackendFailure,
            format!("no randomness for an audit record id: {err}"),
            ErrorContext::new("audit_record_id"),
        )
    })?;
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

// ── Writing ─────────────────────────────────────────────────────────────────

/// Hand `rec` to `sink`, applying its declared durability: a `Durable` sink's
/// error fails with [`ErrorCode::StorageBackendFailure`] naming the record,
/// the message and the signal digest; a `BestEffort` sink's error is logged at
/// `ERROR` and counted, and the call succeeds. `None` records nothing.
#[cfg_attr(not(any(feature = "as2", feature = "as4")), allow(dead_code))]
pub(crate) async fn record(
    sink: Option<&dyn AuditSink>,
    rec: &AuditRecord,
    stage: &'static str,
) -> Result<()> {
    use tracing::Instrument as _;

    let Some(sink) = sink else {
        return Ok(());
    };
    let durability = sink.durability();
    let span = tracing::debug_span!(
        target: "asx",
        "asx.audit",
        record_id = %rec.record_id,
        durability = durability.as_str(),
        outcome = tracing::field::Empty,
    );
    let result = sink.record(rec).instrument(span.clone()).await;
    let Err(err) = result else {
        span.record("outcome", "ok");
        return Ok(());
    };
    span.record("outcome", "failed");
    let signal_sha256 = rec.signal_sha256().unwrap_or("");
    tracing::error!(
        target: "asx",
        parent: &span,
        record_id = %rec.record_id,
        message_id = %rec.message_id,
        signal.sha256 = signal_sha256,
        durability = durability.as_str(),
        "audit record not written"
    );
    crate::telemetry::audit_failed(durability);
    match durability {
        AuditDurability::BestEffort => Ok(()),
        AuditDurability::Durable => Err(AsxError::new(
            ErrorCode::StorageBackendFailure,
            format!(
                "durable audit sink failed to record {} for message {} (signal sha256 {}): {err}",
                rec.record_id,
                rec.message_id,
                if signal_sha256.is_empty() {
                    "none"
                } else {
                    signal_sha256
                },
            ),
            ErrorContext::new(stage).with_message_id(rec.message_id.clone()),
        )),
    }
}

// ── Serde helpers ───────────────────────────────────────────────────────────

/// Standard base64 with padding (RFC 4648 §4).
mod b64 {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

/// RFC 3339 UTC, exactly three fractional digits, `Z`.
mod rfc3339_millis {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::SystemTime;

    pub(super) fn serialize<S: Serializer>(t: &SystemTime, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::time_utils::format_rfc3339_millis(*t))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SystemTime, D::Error> {
        let text = String::deserialize(d)?;
        crate::time_utils::parse_rfc3339_millis(&text).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "recorded_at must be RFC 3339 UTC with milliseconds (YYYY-MM-DDTHH:MM:SS.mmmZ), got {text:?}"
            ))
        })
    }
}

/// [`rfc3339_millis`] for an optional instant; `null` when absent.
mod rfc3339_millis_opt {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::SystemTime;

    pub(super) fn serialize<S: Serializer>(
        t: &Option<SystemTime>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match t {
            Some(t) => s.serialize_some(&crate::time_utils::format_rfc3339_millis(*t)),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<SystemTime>, D::Error> {
        let Some(text) = Option::<String>::deserialize(d)? else {
            return Ok(None);
        };
        crate::time_utils::parse_rfc3339_millis(&text)
            .map(Some)
            .ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "handed_off_at must be RFC 3339 UTC with milliseconds or null, got {text:?}"
                ))
            })
    }
}

#[cfg(test)]
mod tests;
