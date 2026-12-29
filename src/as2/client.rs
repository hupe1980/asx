//! The AS2 client: [`As2`], its outbound [`Message`], the asynchronous-MDN
//! state [`PendingMdn`] and the verified inbound [`Received`].

use super::cms_seal::SmimeCipher;
use super::{As2MicAlgorithm, As2SendPolicy};
use crate::builder::{Builder, ClientConfig};
use crate::core::SessionContext;
use crate::error::{Error, Result};
use crate::keys::Certificate;
use crate::party::Partner;
use crate::profile::{PartnerPolicy, Profile, Quirk};
use crate::verified::{Payload, Receipt, Verified};
use std::collections::HashMap;
use std::sync::Arc;

/// An AS2 client: `Clone` (Arc inside), validated once at `build()`.
#[derive(Debug, Clone)]
pub struct As2(pub(crate) Arc<As2Inner>);

#[derive(Debug)]
pub(crate) struct As2Inner {
    pub(crate) config: ClientConfig,
    /// One internal session per registered partner, keyed like the partners:
    /// the anchors, the partner's encryption certificate and its pins.
    pub(crate) sessions: HashMap<(Option<String>, String), SessionContext>,
    /// The session inbound telemetry is reported under.
    pub(crate) inbound_session: SessionContext,
}

impl As2 {
    /// Start configuring a client for `profile`.
    pub fn builder(profile: Profile) -> Builder<As2> {
        Builder::new(profile)
    }

    pub(crate) fn from_config(config: ClientConfig) -> Result<As2> {
        let mut sessions = HashMap::new();
        for (key, policy) in &config.partners {
            sessions.insert(key.clone(), session_for(&config, policy)?);
        }
        let inbound_session =
            crate::builder::base_session(&config, "inbound", Vec::new(), None, &[])?;
        Ok(As2(Arc::new(As2Inner {
            config,
            sessions,
            inbound_session,
        })))
    }

    /// Sign, encrypt, POST requesting a synchronous signed MDN, verify it.
    ///
    /// Returns only an MDN that is signed by a pinned certificate of the
    /// partner (absent only with [`Quirk::UnsignedMdn`]), names the sent
    /// message id in `Original-Message-ID`, echoes the MIC computed over the
    /// signed entity and reports `processed` (a warning is allowed). A
    /// `processed/error` or `failed` MDN is
    /// [`ErrorKind::PartnerError`](crate::ErrorKind::PartnerError). On
    /// `Transport` and `Indeterminate` errors resend the same `Message` with
    /// the same message id.
    pub async fn send(&self, message: Message) -> Result<Verified<Receipt>> {
        super::send_client::send(self, message).await
    }

    /// Same, requesting an asynchronous MDN to `receipt_url`
    /// (`Receipt-Delivery-Option`); persist the returned value and hand it to
    /// [`verify_async_mdn`](As2::verify_async_mdn) when the MDN arrives.
    pub async fn send_async_mdn(&self, message: Message, receipt_url: &str) -> Result<PendingMdn> {
        super::send_client::send_async_mdn(self, message, receipt_url).await
    }

    /// Verify an asynchronous MDN request against what was sent.
    ///
    /// A request that is not an MDN for `pending` is
    /// [`ErrorKind::Rejected`](crate::ErrorKind::Rejected); an MDN for it
    /// that fails verification is
    /// [`ErrorKind::Indeterminate`](crate::ErrorKind::Indeterminate).
    pub async fn verify_async_mdn(
        &self,
        request: http::Request<bytes::Bytes>,
        pending: &PendingMdn,
    ) -> Result<Verified<Receipt>> {
        super::send_client::verify_async_mdn(self, request, pending).await
    }

    /// A receive endpoint for this client's local party. An inbound
    /// asynchronous-MDN request is answered synchronously.
    pub fn inbound(
        &self,
        dedup: impl crate::DedupStore,
        handler: impl crate::Handler<Received>,
    ) -> crate::Inbound {
        super::inbound::inbound(self.clone(), Arc::new(dedup), Arc::new(handler))
    }

    pub(crate) fn config(&self) -> &ClientConfig {
        &self.0.config
    }
}

/// The internal session of one partner policy: anchors, the partner's
/// encryption certificate, its pins (never taken from the message), the
/// profile's revocation rule.
pub(crate) fn session_for(config: &ClientConfig, policy: &PartnerPolicy) -> Result<SessionContext> {
    let partner_id = policy
        .partner
        .as_ref()
        .map(|p| p.id().to_string())
        .unwrap_or_else(|| "unregistered".to_string());
    let signing: &[Certificate] = policy
        .partner
        .as_ref()
        .map(|p| p.signing_certs())
        .unwrap_or_default();
    crate::builder::base_session(
        config,
        &partner_id,
        policy.pins.clone(),
        policy.encryption_cert.as_ref(),
        signing,
    )
}

// ── Policy views: the only places the internal AS2 policies are built ─────

/// The AS2 send policy view of `policy`.
pub(crate) fn send_view(policy: &PartnerPolicy) -> As2SendPolicy {
    let view = As2SendPolicy {
        mic_algorithm: As2MicAlgorithm::Sha256,
        encryption_cipher: if policy.profile.as2_algorithms().seals_gcm() {
            SmimeCipher::Aes128Gcm
        } else {
            SmimeCipher::Aes256Cbc
        },
    };
    crate::profile::probe::record("as2.send", &view);
    view
}

/// What the profile decides about an inbound AS2 message. That it is signed,
/// encrypted, deduplicated and answered with a signed MDN is not a setting.
#[derive(Debug, Clone)]
pub(crate) struct ReceiveView {
    /// The most an RFC 5402 compressed entity may expand to: the profile's
    /// `max_message_bytes`.
    pub(crate) max_decompressed_bytes: u64,
}

/// The AS2 inbound view of `profile`: the same for every sender, because
/// inbound acceptance is the profile's (the sender must be configured).
pub(crate) fn receive_view(profile: &Profile) -> ReceiveView {
    let view = ReceiveView {
        max_decompressed_bytes: profile.max_bytes(),
    };
    crate::profile::probe::record("as2.receive", &view);
    view
}

/// How an MDN answering our message is verified.
#[derive(Debug, Clone)]
pub(crate) struct MdnVerifyView {
    /// `false` only with [`Quirk::UnsignedMdn`]; a present signature is
    /// verified either way.
    pub(crate) require_signed_mdn: bool,
}

/// The MDN-verification view of `policy`.
pub(crate) fn mdn_verify_view(policy: &PartnerPolicy) -> MdnVerifyView {
    let view = MdnVerifyView {
        require_signed_mdn: !policy.has_quirk(Quirk::UnsignedMdn),
    };
    crate::profile::probe::record("as2.mdn_verify", &view);
    view
}

// ── Message ─────────────────────────────────────────────────────────────────

/// An outbound AS2 message: one payload to one partner.
#[derive(Debug, Clone)]
#[must_use]
pub struct Message {
    pub(crate) partner: Partner,
    pub(crate) payload: Payload,
    pub(crate) message_id: String,
}

impl Message {
    /// `payload` to `partner`, with a fresh [`id`](Self::id). The id stays
    /// with the `Message`: sending a clone again is a retry.
    pub fn to(partner: &Partner, payload: Payload) -> Message {
        Message {
            partner: partner.clone(),
            payload,
            message_id: crate::message_id::fresh(),
        }
    }

    /// Replace the generated `Message-ID`: an RFC 2822 `id-left@id-right`
    /// without angle brackets.
    pub fn message_id(self, id: impl Into<String>) -> Message {
        Message {
            message_id: id.into(),
            ..self
        }
    }

    /// The `Message-ID` it is sent under, without angle brackets. Store it
    /// before sending to match the receipt or to resend after a restart.
    pub fn id(&self) -> &str {
        &self.message_id
    }
}

// ── PendingMdn ──────────────────────────────────────────────────────────────

/// What is needed to verify an asynchronous MDN later. Holds no secret.
/// Serialized form is versioned JSON (`"v": 1`; another version fails to
/// deserialize).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingMdn {
    #[serde(deserialize_with = "version_one")]
    pub(crate) v: u8,
    pub(crate) message_id: String,
    /// (type, id).
    pub(crate) partner: (Option<String>, String),
    /// The computed MIC, base64.
    pub(crate) mic: String,
    pub(crate) mic_alg: String,
    pub(crate) signed: bool,
    /// RFC 3339.
    pub(crate) sent_at: String,
}

fn version_one<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<u8, D::Error> {
    let v = <u8 as serde::Deserialize>::deserialize(deserializer)?;
    if v == 1 {
        Ok(v)
    } else {
        Err(serde::de::Error::custom(format!(
            "unsupported PendingMdn version {v}; this release reads version 1"
        )))
    }
}

impl PendingMdn {
    /// The sent `Message-ID` this MDN is awaited for.
    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    /// The `Original-Message-ID` an MDN request claims, without angle
    /// brackets. **Unauthenticated**: use it only to look up the
    /// `PendingMdn`; [`As2::verify_async_mdn`] checks it. `None` when the
    /// request is not an MDN with one well-formed value, or its body exceeds
    /// 256 KiB.
    pub fn lookup_key(request: &http::Request<bytes::Bytes>) -> Option<String> {
        let body = request.body();
        if body.len() > super::MAX_AS2_MDN_BYTES {
            return None;
        }
        let head = super::mime::HttpHead::of(request.headers());
        let claimed = super::mdn::claimed_message_id(&head.entity(body))?;
        let id = super::normalize_message_id(&claimed);
        let well_formed =
            !id.is_empty() && id.len() <= 998 && id.bytes().all(|b| (0x21..0x7f).contains(&b));
        well_formed.then(|| id.to_string())
    }
}

// ── Received ────────────────────────────────────────────────────────────────

/// A verified inbound AS2 message (only ever inside `Verified`).
#[derive(Debug)]
pub struct Received {
    pub(crate) dedup_key: String,
    pub(crate) message_id: String,
    pub(crate) from: String,
    pub(crate) payload: Payload,
}

impl Received {
    /// 64 hex digits that name this message: a digest of the sender and the
    /// message id, the key the [`DedupStore`](crate::DedupStore) claimed. The
    /// same on every redelivery and safe in a path, a URL or a database key,
    /// so make the handler idempotent on it.
    pub fn dedup_key(&self) -> &str {
        &self.dedup_key
    }

    /// The `Message-ID`, without angle brackets. Text the partner chose: for
    /// a file name or a key use [`dedup_key`](Self::dedup_key).
    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    /// `AS2-From` (a configured partner whose pinned certificate signed).
    pub fn from(&self) -> &str {
        &self.from
    }

    /// Decrypted, signature-verified and (if compressed) decompressed; the
    /// media type is the signed entity's `Content-Type`.
    pub fn payload(&self) -> &Payload {
        &self.payload
    }
}

// ── Send-time validation ────────────────────────────────────────────────────

fn refuse(field: &str, detail: impl std::fmt::Display) -> Error {
    Error::config(format!("Message::{field}: {detail}"))
}

/// An RFC 2045 `type/subtype` with optional `; name=value` parameters,
/// no CR or LF.
pub(crate) fn valid_media_type(value: &str) -> bool {
    fn is_tchar(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
    }
    fn token(bytes: &[u8], mut i: usize) -> Option<usize> {
        let start = i;
        while i < bytes.len() && is_tchar(bytes[i]) {
            i += 1;
        }
        (i > start).then_some(i)
    }
    fn quoted_string(bytes: &[u8], mut i: usize) -> Option<usize> {
        if bytes.get(i) != Some(&b'"') {
            return None;
        }
        i += 1;
        while i < bytes.len() {
            match bytes[i] {
                b'"' => return Some(i + 1),
                b'\\' => i += 2,
                b'\r' | b'\n' => return None,
                _ => i += 1,
            }
        }
        None
    }
    fn skip_spaces(bytes: &[u8], mut i: usize) -> usize {
        while bytes.get(i) == Some(&b' ') {
            i += 1;
        }
        i
    }
    fn parse(bytes: &[u8]) -> Option<()> {
        let mut i = token(bytes, 0)?;
        if bytes.get(i) != Some(&b'/') {
            return None;
        }
        i = token(bytes, i + 1)?;
        loop {
            let j = skip_spaces(bytes, i);
            if j == bytes.len() {
                return (j == i).then_some(());
            }
            if bytes[j] != b';' {
                return None;
            }
            i = token(bytes, skip_spaces(bytes, j + 1))?;
            if bytes.get(i) != Some(&b'=') {
                return None;
            }
            i = token(bytes, i + 1).or_else(|| quoted_string(bytes, i + 1))?;
        }
    }
    value.len() <= 255 && parse(value.as_bytes()).is_some()
}

/// Validate `message` (media type, size, message id, and AS2's single
/// unnamed payload).
pub(crate) fn check_message(config: &ClientConfig, message: &Message) -> Result<()> {
    let payload = &message.payload;
    if payload.bytes().is_empty() {
        return Err(refuse("payload", "the payload is empty"));
    }
    if !valid_media_type(payload.mime_type()) {
        return Err(refuse(
            "payload",
            format!(
                "{:?} is not an RFC 2045 type/subtype (with optional parameters) without CR or LF",
                payload.mime_type()
            ),
        ));
    }
    // AS2 carries no file name: refuse rather than drop it silently.
    if payload.name().is_some() {
        return Err(refuse(
            "payload",
            "an AS2 message carries no file name (RFC 4130 sends one MIME entity); remove Payload::named",
        ));
    }
    // AS2 has no part properties: a setting that would be dropped fails.
    if !payload.properties().is_empty() {
        return Err(refuse(
            "payload",
            "an AS2 message carries no part properties (they are AS4 eb:PartProperties); \
             remove Payload::property",
        ));
    }
    let total = payload.bytes().len() as u64;
    if total > config.profile.max_bytes() {
        return Err(refuse(
            "payload",
            format!(
                "{total} bytes exceed max_message_bytes {}",
                config.profile.max_bytes()
            ),
        ));
    }
    if !crate::message_id::is_valid(&message.message_id) {
        return Err(refuse(
            "message_id",
            format!(
                "{:?} is not an RFC 2822 id-left@id-right of at most 255 bytes without angle brackets",
                message.message_id
            ),
        ));
    }
    Ok(())
}

/// An AS2 identifier as a header value (RFC 4130 §6.2): quoted when it
/// contains a space or a quote.
pub(crate) fn header_id(id: &str) -> String {
    if id.bytes().any(|b| matches!(b, b' ' | b'"' | b'\\')) {
        format!("\"{}\"", id.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        id.to_string()
    }
}

/// The inverse of [`header_id`]: a received `AS2-From`/`AS2-To` value.
pub(crate) fn parse_header_id(value: &str) -> String {
    let value = value.trim();
    match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        Some(inner) => {
            let mut out = String::with_capacity(inner.len());
            let mut escaped = false;
            for c in inner.chars() {
                if escaped {
                    out.push(c);
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else {
                    out.push(c);
                }
            }
            out
        }
        None => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_id_rule() {}

    #[test]
    fn media_type_rule() {
        assert!(valid_media_type("application/edi-x12"));
        assert!(valid_media_type("text/plain; charset=utf-8"));
        assert!(!valid_media_type("text/plain\r\nX: y"));
        assert!(!valid_media_type("textplain"));
    }

    #[test]
    fn header_ids_round_trip() {
        for id in ["OURAS2ID", "with space", "q\"uote"] {
            assert_eq!(parse_header_id(&header_id(id)), id);
        }
    }

    #[test]
    fn pending_mdn_rejects_unknown_versions() {
        let pending = PendingMdn {
            v: 1,
            message_id: "a@b".into(),
            partner: (None, "P".into()),
            mic: "AAAA".into(),
            mic_alg: "sha-256".into(),
            signed: true,
            sent_at: "2026-01-01T00:00:00Z".into(),
        };
        let json = serde_json::to_string(&pending).unwrap();
        assert_eq!(serde_json::from_str::<PendingMdn>(&json).unwrap(), pending);
        let v2 = json.replace("\"v\":1", "\"v\":2");
        assert!(serde_json::from_str::<PendingMdn>(&v2).is_err());
    }
}
