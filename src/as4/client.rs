//! The AS4 client: [`As4`], its outbound [`Message`] and `send`.

use super::{FINAL_RECIPIENT, ORIGINAL_SENDER, Property};
use crate::builder::{Builder, ClientConfig};
use crate::core::SessionContext;
use crate::error::{Error, Result, Stage};
use crate::keys::Certificate;
use crate::party::Partner;
use crate::profile::{
    CONFIRM_SWITCH_ACTION, DEFAULT_ACTION, FP_SERVICE, INITIATOR_ROLE, PATH_SWITCH_SERVICE,
    PartnerPolicy, PartyTypeRule, Profile, REQUEST_SWITCH_ACTION, RESPONDER_ROLE, SendHeader,
    ServiceRule, TEST_ACTION, TEST_SERVICE,
};
use crate::verified::{Payload, Receipt, Verified};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

/// An AS4 client: `Clone` (Arc inside), validated once at `build()`.
#[derive(Debug, Clone)]
pub struct As4(pub(crate) Arc<As4Inner>);

#[derive(Debug)]
pub(crate) struct As4Inner {
    pub(crate) config: ClientConfig,
    /// One internal session per registered partner, keyed like the partners.
    pub(crate) sessions: HashMap<(Option<String>, String), SessionContext>,
    /// The session inbound messages are verified under: the anchors and the
    /// revocation rule; who may sign is decided per sender.
    pub(crate) inbound_session: SessionContext,
}

impl As4 {
    /// Start configuring a client for `profile`.
    pub fn builder(profile: Profile) -> Builder<As4> {
        Builder::new(profile)
    }

    pub(crate) fn from_config(config: ClientConfig) -> Result<As4> {
        let mut sessions = HashMap::new();
        for (key, policy) in &config.partners {
            sessions.insert(key.clone(), session_for(&config, policy)?);
        }
        let inbound_session =
            crate::builder::base_session(&config, "inbound", Vec::new(), None, &[])?;
        Ok(As4(Arc::new(As4Inner {
            config,
            sessions,
            inbound_session,
        })))
    }

    /// Build, sign, compress, encrypt, POST and verify the receipt.
    ///
    /// Returns only a receipt that is signed by a pinned certificate of the
    /// partner, refers to the sent message id and (unless the partner has
    /// [`Quirk::ReceiptWithoutNonRepudiation`](crate::Quirk)) echoes the
    /// digests the message was signed over. On `Transport` and
    /// `Indeterminate` errors resend the same `Message` with the same message
    /// id and timestamp.
    pub async fn send(&self, message: Message) -> Result<Verified<Receipt>> {
        crate::as4::send_client::send(self, message).await
    }

    /// A receive endpoint for this client's local party.
    pub fn inbound(
        &self,
        dedup: impl crate::DedupStore,
        handler: impl crate::Handler<UserMessage>,
    ) -> crate::Inbound {
        crate::as4::inbound::inbound(self.clone(), Arc::new(dedup), Arc::new(handler))
    }

    pub(crate) fn config(&self) -> &ClientConfig {
        &self.0.config
    }
}

/// The internal session of one partner policy: anchors, the partner's
/// encryption certificate, its pins, the profile's revocation rule.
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

/// The BDEW transmission-path-switch service (BDEW AS4-Profil 1.2 Kap. 2.2.8,
/// 2.3.7). Only [`Profile::bdew()`] has it.
///
/// B Kap. 2.2.8: a BDEW endpoint "MUSS zusätzlich einen
/// AS4-Übertragungspfadänderungsdienst (Kapitel 2.3.7) implementieren".
/// B Kap. 2.3.7: party A sends a user message with Service
/// `https://www.bdew.de/as4/communication/services/pathSwitch` and Action
/// `https://www.bdew.de/as4/communication/actions/requestSwitch`; party B
/// answers "mit einer neuen Nachricht" with the Action
/// `https://www.bdew.de/as4/communication/actions/confirmSwitch`. "Die
/// zwischen Partei A und Partei B ausgetauschten Nachrichten MÜSSEN keine
/// Nutzdaten enthalten."
///
/// Send one with [`Message::path_switch`]; an inbound one is recognised by
/// [`UserMessage::path_switch`]. Correlating a confirmation with its request
/// and recording that AS4 is now mandatory for a partner are the
/// application's.
///
/// ```no_run
/// use asx::{as4::{As4, Message, PathSwitch, UserMessage}, Partner, Reject, Verified};
///
/// async fn handle(msg: Verified<UserMessage>) -> Result<(), Reject> {
///     if let Some(PathSwitch::Request) = msg.path_switch() {
///         record_switch_request(msg.from()).await?; // application state; confirm later
///         return Ok(());
///     }
///     deliver(&msg).await
/// }
///
/// async fn confirm(as4: &As4, requester: &Partner) -> asx::Result<()> {
///     as4.send(Message::path_switch(requester, PathSwitch::Confirm)).await.map(drop)
/// }
/// # async fn record_switch_request(_: &str) -> Result<(), std::io::Error> { Ok(()) }
/// # async fn deliver(_: &Verified<UserMessage>) -> Result<(), Reject> { Ok(()) }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PathSwitch {
    /// Action `https://www.bdew.de/as4/communication/actions/requestSwitch`:
    /// ask the partner to switch the transmission path to AS4.
    Request,
    /// Action `https://www.bdew.de/as4/communication/actions/confirmSwitch`:
    /// a new message answering a request (not a receipt, no
    /// `RefToMessageId`, B Kap. 2.3.1.2.4).
    Confirm,
}

impl PathSwitch {
    fn action(self) -> &'static str {
        match self {
            PathSwitch::Request => REQUEST_SWITCH_ACTION,
            PathSwitch::Confirm => CONFIRM_SWITCH_ACTION,
        }
    }
}

/// The path-switch kind of a (verified) Service/Action pair: both URIs must
/// match byte for byte (B Kap. 2.3.1.2.1, 2.3.1.2.2). Profile-agnostic:
/// callers gate it on [`Profile::path_switch`].
pub(crate) fn classify_path_switch(service: &str, action: &str) -> Option<PathSwitch> {
    if service != PATH_SWITCH_SERVICE {
        return None;
    }
    match action {
        REQUEST_SWITCH_ACTION => Some(PathSwitch::Request),
        CONFIRM_SWITCH_ACTION => Some(PathSwitch::Confirm),
        _ => None,
    }
}

/// What a [`Message`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MessageKind {
    Business,
    Ping,
    PathSwitch(PathSwitch),
}

/// An outbound user message.
#[derive(Debug, Clone)]
#[must_use]
pub struct Message {
    pub(crate) partner: Partner,
    pub(crate) service: Option<String>,
    pub(crate) action: Option<String>,
    pub(crate) conversation_id: Option<String>,
    pub(crate) message_id: String,
    pub(crate) timestamp: SystemTime,
    pub(crate) payloads: Vec<Payload>,
    pub(crate) kind: MessageKind,
    pub(crate) service_type: Option<String>,
    /// From and To.
    pub(crate) roles: Option<(String, String)>,
    pub(crate) in_reply_to: Option<String>,
    pub(crate) properties: Vec<Property>,
    /// Built by [`Envelope::message_to`](crate::peppol::Envelope::message_to):
    /// the header stays the envelope's.
    pub(crate) envelope: Option<crate::peppol::Envelope>,
}

impl Message {
    /// A user message to `partner`, with a fresh [`id`](Self::id) and the
    /// current time. Both stay with the `Message`: sending a clone again is a
    /// retry. Under [`Profile::peppol`] build it with
    /// [`Envelope::message_to`](crate::peppol::Envelope::message_to) instead.
    pub fn to(partner: &Partner) -> Message {
        Message {
            partner: partner.clone(),
            service: None,
            action: None,
            conversation_id: None,
            message_id: crate::message_id::fresh(),
            timestamp: crate::clock::system().now(),
            payloads: Vec::new(),
            kind: MessageKind::Business,
            service_type: None,
            roles: None,
            in_reply_to: None,
            properties: Vec::new(),
            envelope: None,
        }
    }

    /// A test message: the receiver authenticates it, answers with a signed
    /// receipt, records it and never delivers it
    /// ([`AuditRecord::is_test`](crate::AuditRecord::is_test)).
    ///
    /// - **ebMS3 test service** (default; ebMS3 Core §5.2.2.9, eDelivery AS4
    ///   1.16 §3.2.4, BDEW AS4-Profil 1.2 Kap. 2.3.6), with or without a
    ///   [`payload`](Self::payload) (any content: BDEW Kap. 2.3.5 lifts the
    ///   schema rules for test payloads).
    /// - **Fahrplan connectivity test**, under [`Profile::bdew()`]:
    ///   `.service("https://www.bdew.de/as4/communication/services/FP")`,
    ///   without a payload (4ÜNB „Regelungen zum sicheren Austausch im
    ///   Fahrplanprozess" 2.3 §4.3.1, §5.3; in force since 01.10.2026, and the
    ///   only test the Fahrplan process allows).
    ///
    /// Without a payload the message is one signed `application/soap+xml`
    /// envelope, neither encrypted nor compressed (nothing to encrypt, AS4
    /// Profile 1.0 §5.1.6), so the partner needs no encryption certificate.
    /// `send` refuses with [`ErrorKind::Config`](crate::ErrorKind) an
    /// [`action`](Self::action), any other service, the Fahrplan service under
    /// another profile, and a payload on the Fahrplan test.
    ///
    /// ```
    /// # fn f(partner: &asx::Partner) -> [asx::as4::Message; 2] {
    /// // The Fahrplan connectivity test toward a TSO (Profile::bdew()).
    /// let fahrplan = asx::as4::Message::ping(partner)
    ///     .service("https://www.bdew.de/as4/communication/services/FP");
    /// // The ebMS3 ping, here with a payload.
    /// let ebms3 = asx::as4::Message::ping(partner)
    ///     .payload(asx::Payload::new(&b"ping"[..], "text/plain"));
    /// [fahrplan, ebms3]
    /// # }
    /// ```
    pub fn ping(partner: &Partner) -> Message {
        Message {
            kind: MessageKind::Ping,
            ..Message::to(partner)
        }
    }

    /// A payload-less BDEW path-switch message to `partner` (BDEW
    /// AS4-Profil 1.2 Kap. 2.2.8, 2.3.7): Service
    /// `https://www.bdew.de/as4/communication/services/pathSwitch`, Action
    /// `…/actions/requestSwitch` or `…/actions/confirmSwitch`, an empty
    /// `ConversationId`, no `RefToMessageId`, no `eb:PayloadInfo`.
    ///
    /// Sent as one signed `application/soap+xml` envelope, neither encrypted
    /// nor compressed (there is nothing to encrypt, AS4 Profile 1.0 §5.1.6),
    /// so the partner needs no encryption certificate. `send` refuses it with
    /// [`ErrorKind::Config`](crate::ErrorKind) under any profile but
    /// [`Profile::bdew()`], and with a payload, service, action or
    /// conversation id set. Retry it like any message: the same `Message`
    /// with the same message id and timestamp.
    pub fn path_switch(partner: &Partner, kind: PathSwitch) -> Message {
        Message {
            kind: MessageKind::PathSwitch(kind),
            ..Message::to(partner)
        }
    }

    /// `eb:Service`. On a [`ping`](Self::ping) it selects the test (only the
    /// Fahrplan service, under `Profile::bdew()`).
    pub fn service(self, service: impl Into<String>) -> Message {
        Message {
            service: Some(service.into()),
            ..self
        }
    }

    /// The `type` of `eb:Service`, naming the scheme the service comes from.
    /// Under [`Profile::entsog`] an EDIG@S service such as `A06` has it
    /// already.
    pub fn service_type(self, service_type: impl Into<String>) -> Message {
        Message {
            service_type: Some(service_type.into()),
            ..self
        }
    }

    /// The business roles of sender and receiver (`eb:From/eb:Role`,
    /// `eb:To/eb:Role`), such as `ZSH` and `ZSO` under [`Profile::entsog`].
    /// Without them the ebMS3 defaults `initiator` and `responder` are sent, a
    /// [reply](Self::in_reply_to) the other way round.
    pub fn roles(self, from: impl Into<String>, to: impl Into<String>) -> Message {
        Message {
            roles: Some((from.into(), to.into())),
            ..self
        }
    }

    /// Make this message the answer to a received one (Two-Way/Push-and-Push,
    /// eDelivery AS4 1.16 §3.2.1): pass the
    /// [`message_id`](UserMessage::message_id) and
    /// [`conversation_id`](UserMessage::conversation_id) of the request. An
    /// answer keeps the conversation of its request (§3.4.2).
    ///
    /// ```
    /// use asx::{Partner, Payload, as4::{Message, UserMessage}};
    ///
    /// fn answer(request: &UserMessage, partner: &Partner, reply: Payload) -> Message {
    ///     Message::to(partner)
    ///         .in_reply_to(request.message_id(), request.conversation_id())
    ///         .service(request.service())
    ///         .action("OrderResponse")
    ///         .payload(reply)
    /// }
    /// ```
    ///
    /// Send it from a spawned task or later from storage, not from inside the
    /// handler: the requester's receipt waits for the handler. BDEW, ENTSOG
    /// and Peppol know One-Way exchanges only and refuse it.
    pub fn in_reply_to(
        self,
        message_id: impl Into<String>,
        conversation_id: impl Into<String>,
    ) -> Message {
        Message {
            in_reply_to: Some(message_id.into()),
            conversation_id: Some(conversation_id.into()),
            ..self
        }
    }

    /// Name the parties the two access points act for (eDelivery AS4 1.16
    /// §4.1.2): the `originalSender` and `finalRecipient` properties.
    ///
    /// A party is `type::value` or a bare value, as
    /// [`UserMessage::original_sender`] and
    /// [`final_recipient`](UserMessage::final_recipient) return it:
    /// `urn:oasis:names:tc:ebcore:partyid-type:unregistered::C1`. A Peppol
    /// message has both from its envelope.
    pub fn four_corner(
        mut self,
        original_sender: impl AsRef<str>,
        final_recipient: impl AsRef<str>,
    ) -> Message {
        self.properties
            .retain(|p| ![ORIGINAL_SENDER, FINAL_RECIPIENT].contains(&p.name.as_str()));
        self.properties.insert(
            0,
            Property::participant(ORIGINAL_SENDER, original_sender.as_ref()),
        );
        self.properties.insert(
            1,
            Property::participant(FINAL_RECIPIENT, final_recipient.as_ref()),
        );
        self
    }

    /// Add a message property, such as the `trackingIdentifier` of a
    /// four-corner exchange.
    pub fn property(mut self, name: impl Into<String>, value: impl Into<String>) -> Message {
        self.properties.push(Property {
            name: name.into(),
            property_type: None,
            value: value.into(),
        });
        self
    }

    /// Add a message property with a `type`.
    pub fn typed_property(
        mut self,
        name: impl Into<String>,
        property_type: impl Into<String>,
        value: impl Into<String>,
    ) -> Message {
        self.properties.push(Property {
            name: name.into(),
            property_type: Some(property_type.into()),
            value: value.into(),
        });
        self
    }

    /// `eb:Action`. Refused on a [`ping`](Self::ping), whose action is the
    /// ebMS3 test action.
    pub fn action(self, action: impl Into<String>) -> Message {
        Message {
            action: Some(action.into()),
            ..self
        }
    }

    /// `eb:ConversationId`.
    pub fn conversation_id(self, id: impl Into<String>) -> Message {
        Message {
            conversation_id: Some(id.into()),
            ..self
        }
    }

    /// Replace the generated `eb:MessageId`: an RFC 2822 `id-left@id-right`
    /// without angle brackets.
    pub fn message_id(self, id: impl Into<String>) -> Message {
        Message {
            message_id: id.into(),
            ..self
        }
    }

    /// The `eb:MessageId` this message is sent with. Store it before `send`
    /// to recognise the message after a crash.
    pub fn id(&self) -> &str {
        &self.message_id
    }

    /// Replace `eb:Timestamp`. A retry rebuilt from storage needs the first
    /// attempt's value, so the NRR digests do not vary (AS4 Profile 1.0 §3.2).
    pub fn timestamp(self, at: SystemTime) -> Message {
        Message {
            timestamp: at,
            ..self
        }
    }

    /// Add a payload part.
    pub fn payload(mut self, payload: Payload) -> Message {
        self.payloads.push(payload);
        self
    }
}

/// A verified inbound user message (only ever inside `Verified`).
#[derive(Debug)]
pub struct UserMessage {
    pub(crate) dedup_key: String,
    pub(crate) message_id: String,
    pub(crate) conversation_id: String,
    pub(crate) from: String,
    pub(crate) service: String,
    pub(crate) action: String,
    pub(crate) service_type: Option<String>,
    pub(crate) roles: (String, String),
    pub(crate) in_reply_to: Option<String>,
    pub(crate) original_sender: Option<String>,
    pub(crate) final_recipient: Option<String>,
    pub(crate) properties: Vec<Property>,
    pub(crate) payloads: Vec<Payload>,
    pub(crate) path_switch: Option<PathSwitch>,
}

impl UserMessage {
    /// 64 hex digits that name this message: a digest of the sender and the
    /// message id, the key the [`DedupStore`](crate::DedupStore) claimed. The
    /// same on every redelivery and safe in a path, a URL or a database key,
    /// so make the handler idempotent on it.
    pub fn dedup_key(&self) -> &str {
        &self.dedup_key
    }

    /// `eb:MessageId`. Text the partner chose: for a file name or a key use
    /// [`dedup_key`](Self::dedup_key).
    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    /// `eb:ConversationId` (empty when absent).
    pub fn conversation_id(&self) -> &str {
        &self.conversation_id
    }

    /// The sender's `eb:From/eb:PartyId` value (authorized per the profile).
    pub fn from(&self) -> &str {
        &self.from
    }

    /// `eb:Service`.
    pub fn service(&self) -> &str {
        &self.service
    }

    /// `eb:Action`.
    pub fn action(&self) -> &str {
        &self.action
    }

    /// The `type` of `eb:Service`.
    pub fn service_type(&self) -> Option<&str> {
        self.service_type.as_deref()
    }

    /// The business role of the sender (`eb:From/eb:Role`).
    pub fn from_role(&self) -> &str {
        &self.roles.0
    }

    /// The business role it addresses (`eb:To/eb:Role`).
    pub fn to_role(&self) -> &str {
        &self.roles.1
    }

    /// The [`Message::id`] of the request this message answers
    /// (`eb:RefToMessageId`), as the sender states it: check that you sent
    /// that request to this partner.
    pub fn in_reply_to(&self) -> Option<&str> {
        self.in_reply_to.as_deref()
    }

    /// All message properties as `(name, type, value)`, in document order.
    pub fn properties(&self) -> impl Iterator<Item = (&str, Option<&str>, &str)> {
        self.properties.iter().map(|p| {
            (
                p.name.as_str(),
                p.property_type.as_deref(),
                p.value.as_str(),
            )
        })
    }

    /// The `originalSender` property: who the sending access point acts for,
    /// as `type::value` or a bare value without a type. Always present on a
    /// [`Profile::peppol`] business message, equal to
    /// [`Envelope::sender`](crate::peppol::Envelope::sender) at an honest
    /// sender.
    pub fn original_sender(&self) -> Option<&str> {
        self.original_sender.as_deref()
    }

    /// The `finalRecipient` property: who the message is for, like
    /// [`original_sender`](Self::original_sender).
    pub fn final_recipient(&self) -> Option<&str> {
        self.final_recipient.as_deref()
    }

    /// Decrypted, decompressed, digest-verified.
    pub fn payloads(&self) -> &[Payload] {
        &self.payloads
    }

    /// `Some` if the verified Service and Action are a BDEW path-switch pair
    /// under [`Profile::bdew()`] (BDEW AS4-Profil 1.2 Kap. 2.2.8, 2.3.7; both
    /// URIs compared exactly): Service
    /// `https://www.bdew.de/as4/communication/services/pathSwitch` with Action
    /// `https://www.bdew.de/as4/communication/actions/requestSwitch`
    /// ([`PathSwitch::Request`]) or `…/actions/confirmSwitch`
    /// ([`PathSwitch::Confirm`]). `None` under every other profile.
    ///
    /// [`payloads`](Self::payloads) is then usually empty ("MÜSSEN keine
    /// Nutzdaten enthalten"). Record the switch; answer a `Request` with
    /// `Message::path_switch(&partner, PathSwitch::Confirm)` from a spawned
    /// task after returning `Ok` (the handler holds the duplicate-detection
    /// claim until it returns).
    pub fn path_switch(&self) -> Option<PathSwitch> {
        self.path_switch
    }
}

// ── Send-time validation ─────────────────────────────────────────────────────

fn refuse(profile: &Profile, field: &str, detail: impl std::fmt::Display, section: &str) -> Error {
    if section.is_empty() {
        Error::config(format!("Message::{field}: {detail}"))
    } else {
        Error::config(format!(
            "Message::{field}: {detail} ({})",
            profile.cite(section)
        ))
    }
}

/// A valid `Content-Disposition` file name.
pub(crate) fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'"' | b'\\' | b'/') || !(0x20..0x7f).contains(&b))
}

/// AS4 Profile 1.0 §5.2.5: the service of an exchange nobody classified.
const DEFAULT_SERVICE: &str = "http://docs.oasis-open.org/ebxml-msg/as4/200902/service";

/// The validated parts of a message.
pub(crate) struct Checked {
    pub(crate) header: SendHeader,
    pub(crate) message_id: String,
    pub(crate) timestamp: String,
}

/// Validate `message` for `policy`. The partner (endpoint, encryption
/// certificate, an unregistered partner's validity) is checked by `send`.
pub(crate) fn check_message(config: &ClientConfig, message: &Message) -> Result<Checked> {
    let profile = &config.profile;
    if let MessageKind::PathSwitch(_) = message.kind {
        check_path_switch(profile, message)?;
    }
    check_envelope(profile, message)?;
    check_header(profile, message)?;
    let (service, action) = if let MessageKind::PathSwitch(kind) = message.kind {
        (PATH_SWITCH_SERVICE.to_string(), kind.action().to_string())
    } else if message.kind == MessageKind::Ping {
        (
            check_ping(profile, message)?.to_string(),
            TEST_ACTION.to_string(),
        )
    } else {
        let service = match (profile.service_rule(), message.service.as_deref()) {
            (_, None) => {
                return Err(refuse(profile, "service", "a service is required", ""));
            }
            (ServiceRule::OneOf(allowed), Some(s)) if !allowed.contains(&s) => {
                return Err(refuse(
                    profile,
                    "service",
                    format!("{s:?} is not one of {allowed:?}"),
                    "2.3.1.2.1",
                ));
            }
            (_, Some(s)) => s.to_string(),
        };
        let action = match (profile.fixed_action(), message.action.as_deref()) {
            (Some(fixed), Some(a)) if a != fixed => {
                return Err(refuse(
                    profile,
                    "action",
                    format!("the profile fixes the action to {fixed:?}"),
                    "2.3.1.2.2",
                ));
            }
            (Some(fixed), _) => fixed.to_string(),
            (None, Some(a)) => a.to_string(),
            (None, None) => DEFAULT_ACTION.to_string(),
        };
        (service, action)
    };
    if message.conversation_id.is_some() && !profile.conversation_id_allowed() {
        return Err(refuse(
            profile,
            "conversation_id",
            "the profile requires an empty ConversationId",
            profile.one_way_only().unwrap_or_default(),
        ));
    }
    // A path switch carries no payload, a ping may carry none.
    let payload_less = message.payloads.is_empty();
    if payload_less && message.kind == MessageKind::Business {
        return Err(refuse(
            profile,
            "payload",
            "at least one payload is required",
            "",
        ));
    }
    if let Some(max) = profile.max_payloads()
        && message.payloads.len() > max
    {
        return Err(refuse(
            profile,
            "payload",
            format!(
                "{} payloads; {} allows {max} per message ({})",
                message.payloads.len(),
                profile.citation(),
                profile.max_payloads_clause(),
            ),
            "",
        ));
    }
    let mut total: u64 = 0;
    for payload in &message.payloads {
        if payload.name().is_some() && !profile.filename_allowed() {
            return Err(refuse(
                profile,
                "payload",
                "file names are not allowed",
                "4.10",
            ));
        }
        crate::as4::mime_packaging::validate_media_type(payload.mime_type(), "Payload::mime_type")
            .map_err(|err| refuse(profile, "payload", err.message, ""))?;
        if let Some(name) = payload.name()
            && !valid_file_name(name)
        {
            return Err(refuse(
                profile,
                "payload",
                "the file name contains CR, LF, '\"', '\\', a path separator or is longer than 255 bytes",
                "",
            ));
        }
        total = total.saturating_add(payload.bytes().len() as u64);
    }
    for payload in &message.payloads {
        check_properties(profile, payload)?;
    }
    if total > profile.max_bytes() {
        return Err(refuse(
            profile,
            "payload",
            format!(
                "{total} bytes exceed max_message_bytes {}",
                profile.max_bytes()
            ),
            "",
        ));
    }
    let message_id = message.message_id.clone();
    if !crate::message_id::is_valid(&message_id) {
        return Err(refuse(
            profile,
            "message_id",
            format!(
                "{message_id:?} is not an RFC 2822 id-left@id-right of at most 255 bytes without angle brackets"
            ),
            "",
        ));
    }
    let timestamp = crate::time_utils::format_rfc3339_millis(message.timestamp);
    let (from_type, to_type) = match profile.party_types() {
        PartyTypeRule::Fixed(fixed, _) => (Some(fixed.to_string()), Some(fixed.to_string())),
        _ => (
            config.local.party_type.clone(),
            message.partner.type_ref().map(str::to_owned),
        ),
    };
    let service_type = message
        .service_type
        .clone()
        .or_else(|| profile.default_service_type(&service).map(str::to_owned));
    let default_roles = || {
        let (initiator, responder) = (INITIATOR_ROLE.to_string(), RESPONDER_ROLE.to_string());
        // The second leg goes from the responder to the initiator.
        if message.in_reply_to.is_some() {
            (responder, initiator)
        } else {
            (initiator, responder)
        }
    };
    Ok(Checked {
        header: SendHeader {
            from_party: config.local.id.clone(),
            from_type,
            to_party: message.partner.id().to_string(),
            to_type,
            service,
            service_type,
            roles: message.roles.clone().unwrap_or_else(default_roles),
            in_reply_to: message.in_reply_to.clone(),
            properties: message.properties.clone(),
            action,
            // The schema-mandatory element is written empty.
            conversation_id: if profile.conversation_id_allowed() {
                message.conversation_id.clone()
            } else {
                Some(String::new())
            },
            payload_less,
        },
        message_id,
        timestamp,
    })
}

/// The part properties the library writes itself (ebMS3 Core §5.2.2.13,
/// AS4 Profile §3.1).
const RESERVED_PROPERTIES: [&str; 2] = ["MimeType", "CompressionType"];

/// Every profile: an embedder's part property has a non-empty name without
/// whitespace that is neither the library's nor repeated in the part, and a
/// non-empty value without CR or LF (header text an ebMS processor may trim
/// or fold is ambiguous).
pub(crate) fn check_properties(profile: &Profile, payload: &Payload) -> Result<()> {
    let refuse_property = |detail: String| refuse(profile, "Payload::property", detail, "");
    let mut seen: Vec<&str> = Vec::new();
    for (name, value) in payload.properties() {
        if RESERVED_PROPERTIES.contains(&name.as_str()) {
            return Err(refuse_property(format!(
                "{name:?} is written by the library and cannot be set"
            )));
        }
        if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(refuse_property(format!(
                "{name:?} is not a property name (empty, whitespace or control characters)"
            )));
        }
        if value.is_empty() || value.contains(['\r', '\n']) {
            return Err(refuse_property(format!(
                "the value of {name:?} is empty or contains CR or LF"
            )));
        }
        if seen.contains(&name.as_str()) {
            return Err(refuse_property(format!(
                "{name:?} is set twice on one payload"
            )));
        }
        seen.push(name);
    }
    Ok(())
}

/// The optional header values: refused where the profile fixes them, and
/// anything a receiver would trim or fold.
fn check_header(profile: &Profile, message: &Message) -> Result<()> {
    if message.in_reply_to.is_some()
        && let Some(section) = profile.one_way_only()
    {
        let detail = "the profile has One-Way exchanges only; RefToMessageId is not sent";
        return Err(refuse(profile, "in_reply_to", detail, section));
    }
    if message.roles.is_some() {
        if let Some(section) = profile.fixed_roles() {
            let detail = "the profile fixes both roles";
            return Err(refuse(profile, "roles", detail, section));
        }
        // ENTSOG §2.3.1.2.3: the test service has the default roles.
        if message.kind == MessageKind::Ping && profile.agreement_required() {
            let detail = "a ping has the default roles";
            return Err(refuse(profile, "roles", detail, "2.3.1.2.3"));
        }
    }
    if message.service_type.is_some() && message.envelope.is_none() {
        if message.kind != MessageKind::Business {
            let detail = "the service of a test message has no type";
            return Err(refuse(profile, "service_type", detail, ""));
        }
        if matches!(profile.service_rule(), ServiceRule::OneOf(_)) {
            let detail = "the services of the profile have no type";
            return Err(refuse(profile, "service_type", detail, "2.3.1.2.1"));
        }
        // ENTSOG §2.3.1.2.1: "With this value, the type attribute MUST NOT
        // be used."
        if message.service.as_deref() == Some(DEFAULT_SERVICE) {
            let detail = "the AS4 default service has no type";
            return Err(refuse(profile, "service_type", detail, ""));
        }
    }
    if message.envelope.is_none() && !message.properties.is_empty() && profile.four_corner() {
        let detail = "a Peppol message has the two properties of its envelope and no other";
        return Err(refuse(profile, "property", detail, "4.5"));
    }
    let mut corners = 0;
    for property in &message.properties {
        if [ORIGINAL_SENDER, FINAL_RECIPIENT].contains(&property.name.as_str()) {
            corners += 1;
        }
    }
    if corners != 0 && corners != 2 {
        let detail = "name originalSender and finalRecipient with Message::four_corner, once";
        return Err(refuse(profile, "property", detail, ""));
    }
    let (from_role, to_role) = message.roles.as_ref().map_or((None, None), |(from, to)| {
        (Some(from.as_str()), Some(to.as_str()))
    });
    let values = [
        ("service", message.service.as_deref()),
        ("service_type", message.service_type.as_deref()),
        ("action", message.action.as_deref()),
        ("roles", from_role),
        ("roles", to_role),
        ("in_reply_to", message.in_reply_to.as_deref()),
        // An empty conversation is one.
        (
            "conversation_id",
            message.conversation_id.as_deref().filter(|c| !c.is_empty()),
        ),
    ];
    let properties = message.properties.iter().flat_map(|p| {
        [
            ("property", Some(p.name.as_str())),
            ("property", p.property_type.as_deref()),
            ("property", Some(p.value.as_str())),
        ]
    });
    for (field, value) in values.into_iter().chain(properties) {
        if let Some(value) = value
            && !crate::party::is_header_text(value)
        {
            let detail = format!("{value:?} is empty, padded or has a control character");
            return Err(refuse(profile, field, detail, ""));
        }
    }
    Ok(())
}

/// A Peppol business message is an envelope, and an envelope is sent only
/// under Peppol.
fn check_envelope(profile: &Profile, message: &Message) -> Result<()> {
    if let Some(envelope) = &message.envelope {
        let own = envelope.message_to(&message.partner);
        if (&message.service, &message.service_type, &message.action)
            != (&own.service, &own.service_type, &own.action)
            || message.properties != own.properties
        {
            return Err(Error::config(
                "Message: the service, action and properties of a Peppol message are its envelope's",
            ));
        }
    }
    if message.kind != MessageKind::Business || message.envelope.is_some() == profile.four_corner()
    {
        return Ok(());
    }
    Err(Error::config(if profile.four_corner() {
        "Message: under Profile::peppol() the payload is a Business Message Envelope and the \
         header is read from it; build the message with asx::peppol::Envelope::message_to"
            .to_string()
    } else {
        format!(
            "Message: a Peppol envelope is sent only under Profile::peppol(), not {}",
            profile.citation()
        )
    }))
}

/// A ping's service: the ebMS3 test service, or the Fahrplan service under a
/// profile that has it (`Profile::bdew()`), which then carries no payload
/// (4ÜNB 2.3 §4.3.1, §5.3). The action is always the ebMS3 test action, so
/// setting one is refused rather than ignored.
fn check_ping(profile: &Profile, message: &Message) -> Result<&'static str> {
    if message.action.is_some() {
        return Err(Error::config(
            "Message::action: a ping's action is the ebMS3 test action (ebMS3 Core §5.2.2.9); \
             it cannot be set",
        ));
    }
    let fp_allowed = matches!(profile.service_rule(), ServiceRule::OneOf(allowed) if allowed.contains(&FP_SERVICE));
    match message.service.as_deref() {
        None | Some(TEST_SERVICE) => Ok(TEST_SERVICE),
        Some(FP_SERVICE) if fp_allowed => {
            if message.payloads.is_empty() {
                Ok(FP_SERVICE)
            } else {
                Err(Error::config(
                    "Message::payload: the Fahrplan connectivity test carries no payload and no part \
                     properties (4ÜNB Regelungen zum sicheren Austausch im Fahrplanprozess 2.3 §4.3.1)",
                ))
            }
        }
        Some(service) => Err(Error::config(format!(
            "Message::service: a ping uses the ebMS3 test service (ebMS3 Core §5.2.2.9{}); {service:?} \
             has no test under {}",
            if fp_allowed {
                ", BDEW AS4-Profil 1.2 Kap. 2.3.6) or the Fahrplan service \
                 https://www.bdew.de/as4/communication/services/FP (4ÜNB 2.3 §5.3"
            } else {
                ""
            },
            profile.citation()
        ))),
    }
}

/// A path-switch message exists only under BDEW, and its header is the
/// library's.
fn check_path_switch(profile: &Profile, message: &Message) -> Result<()> {
    if !profile.path_switch() {
        return Err(Error::config(format!(
            "Message::path_switch: the transmission-path-switch service is defined only by \
             BDEW AS4-Profil 1.2 Kap. 2.2.8, 2.3.7; {} has none",
            profile.citation()
        )));
    }
    let set = [
        (!message.payloads.is_empty(), "payload"),
        (message.service.is_some(), "service"),
        (message.action.is_some(), "action"),
        (message.conversation_id.is_some(), "conversation_id"),
        (!message.properties.is_empty(), "property"),
    ];
    if let Some((_, field)) = set.iter().find(|(is_set, _)| *is_set) {
        return Err(refuse(
            profile,
            field,
            "a path-switch message carries no payload and a library-set Service, Action and \
             empty ConversationId",
            "2.3.7",
        ));
    }
    Ok(())
}

/// The receipt value of a verified AS4 receipt: its id and time, read from
/// the record the sink received (so `send`'s receipt equals
/// `evidence().receipt()`).
pub(crate) fn as4_receipt(record: &crate::AuditRecord) -> Receipt {
    Receipt::of_delivered(record)
}

/// Map an internal failure of the inbound side to `Rejected` (used by
/// `verify` helpers that report through the public error).
#[allow(dead_code)]
pub(crate) fn rejected(err: crate::core::AsxError) -> Error {
    Error::from_internal(Stage::Inbound, err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_id_rule() {}

    /// Exactly the two Kap. 2.3.7 pairs classify (byte-exact).
    #[test]
    fn path_switch_classification_table() {
        const S: &str = PATH_SWITCH_SERVICE;
        const MP: &str = "https://www.bdew.de/as4/communication/services/MP";
        let variants = |uri: &str| -> Vec<String> {
            vec![
                format!("{uri} "),
                format!(" {uri}"),
                format!("{uri}\n"),
                uri[..uri.len() - 1].to_string(),
                format!("{}X", &uri[..uri.len() - 1]),
                uri.to_ascii_uppercase(),
                uri.replace("https:", "http:"),
                format!("{uri}/"),
            ]
        };
        let mut rows: Vec<(String, String, Option<PathSwitch>)> = vec![
            (
                S.into(),
                REQUEST_SWITCH_ACTION.into(),
                Some(PathSwitch::Request),
            ),
            (
                S.into(),
                CONFIRM_SWITCH_ACTION.into(),
                Some(PathSwitch::Confirm),
            ),
            (TEST_SERVICE.into(), TEST_ACTION.into(), None),
            (MP.into(), DEFAULT_ACTION.into(), None),
            // swapped and mixed pairs
            (REQUEST_SWITCH_ACTION.into(), S.into(), None),
            (TEST_SERVICE.into(), REQUEST_SWITCH_ACTION.into(), None),
            (S.into(), TEST_ACTION.into(), None),
            (MP.into(), CONFIRM_SWITCH_ACTION.into(), None),
            (S.into(), DEFAULT_ACTION.into(), None),
            (S.into(), String::new(), None),
            (String::new(), REQUEST_SWITCH_ACTION.into(), None),
            // a `type` attribute rendered into the value is not the URI
            (format!("type={S}"), REQUEST_SWITCH_ACTION.into(), None),
        ];
        for service in variants(S) {
            rows.push((service.clone(), REQUEST_SWITCH_ACTION.into(), None));
            rows.push((service, CONFIRM_SWITCH_ACTION.into(), None));
        }
        for action in variants(REQUEST_SWITCH_ACTION)
            .into_iter()
            .chain(variants(CONFIRM_SWITCH_ACTION))
        {
            rows.push((S.into(), action, None));
        }
        let mut classified = 0;
        for (service, action, want) in &rows {
            let got = classify_path_switch(service, action);
            assert_eq!(got, *want, "{service:?} / {action:?}");
            classified += usize::from(got.is_some());
        }
        assert_eq!(classified, 2, "exactly two rows are a path switch");
    }

    /// The path-switch rows of send-time validation.
    #[test]
    fn path_switch_send_rows() {
        let partner = Partner::new("9900000000002");
        let request = || Message::path_switch(&partner, PathSwitch::Request);
        assert!(check_path_switch(&Profile::bdew(), &request()).is_ok());
        assert!(
            check_path_switch(
                &Profile::bdew(),
                &Message::path_switch(&partner, PathSwitch::Confirm)
            )
            .is_ok()
        );
        // Refused under every other AS4 preset.
        for profile in [Profile::peppol(), Profile::edelivery(), Profile::entsog()] {
            let err = check_path_switch(&profile, &request()).unwrap_err();
            assert_eq!(err.kind(), crate::ErrorKind::Config);
            assert!(
                err.to_string()
                    .contains("BDEW AS4-Profil 1.2 Kap. 2.2.8, 2.3.7"),
                "{err}"
            );
        }
        // Nothing the library sets may be set by the caller.
        for (message, field) in [
            (
                request().payload(Payload::new(b"x".to_vec(), "application/octet-stream")),
                "payload",
            ),
            (request().service(PATH_SWITCH_SERVICE), "service"),
            (request().action(REQUEST_SWITCH_ACTION), "action"),
            (request().conversation_id(""), "conversation_id"),
        ] {
            let err = check_path_switch(&Profile::bdew(), &message).unwrap_err();
            assert_eq!(err.kind(), crate::ErrorKind::Config);
            assert!(
                err.to_string().contains(&format!("Message::{field}")),
                "{err}"
            );
        }
        assert_eq!(request().kind, MessageKind::PathSwitch(PathSwitch::Request));
        assert_eq!(Message::to(&partner).kind, MessageKind::Business);
        assert_eq!(Message::ping(&partner).kind, MessageKind::Ping);
    }

    #[test]
    fn file_name_rule() {
        assert!(valid_file_name("UTILMD_9900000000001.txt"));
        assert!(!valid_file_name("a/b"));
        assert!(!valid_file_name("a\\b"));
        assert!(!valid_file_name("a\"b"));
        assert!(!valid_file_name("a\r\nb"));
        assert!(!valid_file_name(&"a".repeat(256)));
    }
}
