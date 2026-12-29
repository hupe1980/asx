+++
title = "AS4"
description = "Send and receive AS4 (ebMS3) messages in Rust: signed receipts, error codes, the BDEW path switch, Peppol envelopes and SMP lookup."
aliases = ["/docs/transport/"]

[extra]
seo_title = "AS4 (ebMS3) in Rust: send, receive, verify receipts"
+++

AS4 is the OASIS profile of ebMS 3.0 for exchanging business documents over
HTTPS: a SOAP message, signed and encrypted with WS-Security, answered by a
signed receipt. `asx::as4` sends and receives it. What each network fixes is on
the [profiles page](@/docs/profiles.md).

## Sending

A [`Message`](https://docs.rs/asx/latest/asx/as4/struct.Message.html) is
the partner plus, depending on the profile, service, action and payloads.

```rust
use asx::{as4::{As4, Message}, Partner, Payload};

async fn send_invoice(as4: &As4, partner: &Partner, invoice: Vec<u8>, attachment: Vec<u8>) -> asx::Result<()> {
    let receipt = as4
        .send(Message::to(partner)
            .service("urn:example:services:invoicing")
            .action("urn:example:actions:submit")
            .conversation_id("order-4711")
            .payload(Payload::new(invoice, "application/xml"))
            .payload(Payload::new(attachment, "application/pdf").named("invoice.pdf")))
        .await?;
    println!("signed by {:?}", receipt.signer());
    Ok(())
}
```

- **Payloads.** One MIME part (SwA) each, with Content-IDs derived from the
  message id and part index, so a resend produces the same parts. `named` sets
  a file name (`Content-Disposition`); Peppol refuses it.
- **Part properties.** `Payload::property(name, value)` adds an `eb:Property`
  to the part's signed `eb:PartProperties`, after the library's `MimeType` and
  `CompressionType`, in the order added (ebMS3 Core §5.2.2.13), under every
  profile. Refused: those two names, empty or whitespace names, empty values,
  CR/LF, a name repeated in one part.

  German market processes fill the RzÜ AS4 2.6 Kap. 6 properties from the
  EDIFACT envelope: the library carries the values and does not check them
  (BDEW AS4-Profil 1.2 Kap. 2.3.5). One Übertragungsdatei per message
  (Kap. 7.2) is enforced under `Profile::bdew()`: `send` refuses a second
  payload (`ErrorKind::Config`), and an inbound message declaring more than
  one part is answered `EBMS:0010` before any key is used.

  | Property | From |
  |---|---|
  | `BDEWDocumentType` | UNH DE0065, the message type (`UTILMD`, `MSCONS`, …) |
  | `BDEWDocumentDate` | the creation date, `YYYY-MM-DD` |
  | `BDEWDocumentNo` | UNB DE0020, the interchange reference |
  | `BDEWApplicationReference` | UNB DE0026, if present |

  `BDEWFulfillmentDate`, `BDEWSubjectPartyID` and `BDEWSubjectPartyRole` are
  "nicht verwendet" in market communication.

```rust
use asx::{as4::{As4, Message}, Partner, Payload};

async fn send_utilmd(as4: &As4, partner: &Partner, interchange: Vec<u8>) -> asx::Result<()> {
    as4.send(Message::to(partner)
        .service("https://www.bdew.de/as4/communication/services/MP")
        .payload(Payload::new(interchange, "application/edifact")
            .property("BDEWDocumentType", "UTILMD")
            .property("BDEWDocumentDate", "2026-11-16")
            .property("BDEWDocumentNo", "ABC123")
            .property("BDEWApplicationReference", "TL")))
        .await?;
    Ok(())
}
```

- **Action.** Unless the profile fixes it or you set one, the ebMS3 default
  `http://docs.oasis-open.org/ebxml-msg/as4/200902/action`.
- **Header values.** `service_type`, `roles(from, to)`, `property(name, value)`
  and `typed_property(name, type, value)` set the rest of the signed header.
  What the profile fixes is refused from you, with the section
  ([profiles](@/docs/profiles.md#as4-presets)). `Partner::agreement` sets
  `eb:AgreementRef` and is checked inbound too.
- **Four corners.** Outside Peppol, `four_corner(sender, recipient)` names
  corners 1 and 4 as `type::value` (eDelivery AS4 §4.1). Under Peppol they
  come from the [envelope](#sending-a-document).
- **Message id and timestamp.** Fresh by default; set both from your outbox
  for [retries](@/docs/getting-started.md#retrying).
- **Ping.** `Message::ping(&partner)` sends a test message: receipted, never
  delivered, recorded with `is_test()`. By default the ebMS3 test service
  (ebMS3 §5.2.2.9, BDEW Kap. 2.3.6), with or without a payload. Under
  `Profile::bdew()`, `.service(FP)` sends the **4ÜNB Fahrplan connectivity
  test** (Regelungen Fahrplanprozess 2.3 §4.3.1, §5.3): no payload. A
  payload-less ping is signed only and needs no encryption certificate.

```rust
use asx::{as4::{As4, Message}, Partner};

const FP: &str = "https://www.bdew.de/as4/communication/services/FP";

/// Test the connection to a TSO: Ok means its gateway answered with a
/// signed, non-repudiable receipt.
async fn fahrplan_test(as4: &As4, tso: &Partner) -> asx::Result<bool> {
    let receipt = as4.send(Message::ping(tso).service(FP)).await?;
    Ok(receipt.is_nrr())
}
```

### Answering a request

A reply is a message of its own (Two-Way/Push-and-Push, eDelivery AS4 §3.4.2).
`in_reply_to` takes the two ids of the request; keep them with your work item
and answer whenever you are done.

```rust
use asx::{as4::{As4, Message}, Partner, Payload};

async fn answer(as4: &As4, buyer: &Partner, request_id: &str, conversation: &str, response: Vec<u8>) -> asx::Result<()> {
    as4.send(Message::to(buyer)
        .service("urn:example:services:ordering")
        .action("urn:example:actions:order-response")
        .in_reply_to(request_id, conversation)
        .payload(Payload::new(response, "application/xml")))
        .await?;
    Ok(())
}
```

The roles turn round (responder to initiator) unless you set them. On the
other side, `msg.in_reply_to()` is the id its `send` returned. BDEW, ENTSOG
and Peppol know One-Way exchanges only, so `send` refuses a reply there.

### The BDEW path switch

Mandatory under BDEW (Kap. 2.2.8). `Message::path_switch(&partner, PathSwitch::Request)`
sends a payload-less user message (pathSwitch service, requestSwitch action);
the partner answers with a new message carrying `PathSwitch::Confirm`. It is
signed but not encrypted (no payload part, AS4 §5.1.6), so the partner needs no
encryption certificate. `send` refuses it under other profiles and with a
payload, service, action or conversation id.

```rust
use asx::{as4::{As4, Message, PathSwitch, UserMessage}, Partner, Reject, Verified};

async fn handle(msg: Verified<UserMessage>) -> Result<(), Reject> {
    if let Some(PathSwitch::Request) = msg.path_switch() {
        // Record it; confirm from a task spawned after returning Ok, because
        // the handler holds the duplicate-detection claim until it returns.
        return Ok(());
    }
    Ok(())
}

async fn confirm(as4: &As4, requester: &Partner) -> asx::Result<()> {
    as4.send(Message::path_switch(requester, PathSwitch::Confirm)).await?;
    Ok(())
}
```

Correlating confirmations with requests and recording the active path are up
to the application.

## Receipts are evidence

`send` returns `Ok(Verified<Receipt>)` only when the receipt:

1. is signed (a receipt without a signature is never accepted) by a
   certificate pinned for the partner (`Partner::signing_cert`, repeatable for
   rollover) that chains to a trust anchor;
2. refers to the message id that was sent (`eb:RefToMessageId`);
3. carries `ebbp:NonRepudiationInformation` whose digests equal the
   `ds:Reference` digests of the message you signed, every one of them (only
   `Quirk::ReceiptWithoutNonRepudiation` tolerates an absent NRI block);
4. has a fresh `eb:Timestamp` (300 s).

Any failure is `ErrorKind::Indeterminate` (possibly delivered; resend the
same message). An `eb:Error` signal is `ErrorKind::PartnerError` with
`ebms_code()`. `receipt.evidence()` holds the receipt bytes as received, their
SHA-256 and the NRR digest list.

### Receipt time

A positive receipt carries its own `eb:MessageId` and `eb:Timestamp`. GPKE
Teil 1 Kap. 7 takes the day and time of receipt (ÜT, ÜZ) from it.

- **Send**: `receipt.message_id()`, `receipt.timestamp()`, the partner's values.
- **Receive**: per stored record, `receipt()` is the receipt issued,
  `handed_off_at()` the handoff to your handler, and `outcome()` tells
  `Accepted` from `Duplicate`.

```rust
use asx::{AuditOutcome, AuditRecord};

/// What a deadline calculation needs from one stored record.
fn receipt_time(record: &AuditRecord) -> Option<(AuditOutcome, String, std::time::SystemTime)> {
    let receipt = record.receipt()?; // None for eb:Error, negative MDNs, failures
    Some((record.outcome(), receipt.message_id()?.to_owned(), receipt.timestamp()?))
}
```

The values are UTC instants. Local time and day counting are yours. When a
handler crosses midnight, the handoff and the receipt fall on two days, and
the receipt's day counts. Each retransmission gets a fresh receipt, recorded
as `duplicate`. The sender may hold only that one.

asx writes `eb:Timestamp` with milliseconds. Without `Z` it is read as UTC
(ebMS3 §5.2.2.1).

## Receiving

[`As4::inbound(dedup, handler)`](https://docs.rs/asx/latest/asx/as4/struct.As4.html#method.inbound)
returns an `Inbound`: a tower `Service<http::Request<B>>` with error type
`Infallible` (axum: `Router::route_service(path, inbound)`).

The handler is any `Fn(Verified<UserMessage>) -> impl Future<Output = Result<(), Reject>>`
(or a `Handler<UserMessage>`). It runs only for a message that verified,
decrypted and was claimed in the `DedupStore`. Make it idempotent on the
message id: delivery is at least once (a crashed holder's claim is released
when its lease expires). `?` converts any error into a `Reject`.
`msg.evidence().record_id()` is the id the audit sink stores this leg under,
with its receipt.

Each payload's `mime_type()` is the `MimeType` part property of its signed
`eb:PartInfo`, else `application/octet-stream`; `properties()` returns the
other part properties in document order (for example the BDEW metadata of
RzÜ AS4 2.6 Kap. 6). The message itself has `service_type()`, `from_role()`,
`to_role()`, `conversation_id()`, `in_reply_to()`, `properties()` and, as
`type::value`, `original_sender()` and `final_recipient()`. A part property
named twice in one `eb:PartInfo` is refused with `EBMS:0009`.

```rust
use asx::{as4::{As4, UserMessage}, DedupStore, Inbound, Reject, Verified};

async fn deliver(msg: Verified<UserMessage>) -> Result<(), Reject> {
    println!(
        "{} from {} ({} / {}), signer {:?}, {} part(s)",
        msg.message_id(), msg.from(), msg.service(), msg.action(), msg.signer(), msg.payloads().len()
    );
    Ok(())
}

fn endpoint(as4: &As4, store: impl DedupStore) -> Inbound {
    as4.inbound(store, deliver)
}
```

### What the sender is told

| Situation | Response | Handler | Dedup |
|---|---|---|---|
| Body above `max_message_bytes` | HTTP 413 | no | — |
| MIME that contradicts itself: not SwA, a repeated `Content-Type` or part header, a part that `eb:PartInfo` does not declare or that appears twice | HTTP 400 + `EBMS:0007` MimeInconsistency | no | — |
| A feature asx does not have: a pull request or another signal, several bundled messages, a fragment, an unknown mandatory SOAP header, a payload in the SOAP Body | HTTP 400 + `EBMS:0008` FeatureNotSupported | no | — |
| Malformed XML or `eb:Messaging`: a missing or repeated element, the wrong SOAP version | HTTP 400 + `EBMS:0009` InvalidHeader | no | — |
| A declared part is missing, or its `href` is not a `cid:` | HTTP 400 + `EBMS:0011` ExternalPayloadError | no | — |
| Signature invalid, or signer not authorized for the claimed sender | HTTP 400 + `EBMS:0101` | no | — |
| `eb:To` is not the local party, or `CompressionType` contradicts the part's type | HTTP 400 + `EBMS:0003` ValueInconsistent | no | — |
| `eb:AgreementRef` missing or not one agreed: the value BDEW and Peppol fix, else one of `Partner::agreement` (unchecked when the partner has none) | HTTP 400 + `EBMS:0010` | no | — |
| Unsigned | HTTP 400 + `EBMS:0101` under `bdew()` (RzÜ AS4 2.6 Kap. 5), `EBMS:0103` elsewhere | no | — |
| Signed but unencrypted | HTTP 400 + `EBMS:0103` | no | — |
| More than one payload part under `bdew()` (RzÜ AS4 2.6 Kap. 7.2) | HTTP 400 + `EBMS:0010` | no | — |
| Decryption failed (any cause, one indistinguishable answer) | HTTP 400 + `EBMS:0102` | no | — |
| Attachment digest mismatch | HTTP 400 + `EBMS:0101` | no | — |
| Decompression failed, or output above `max_message_bytes` | HTTP 400 + `EBMS:0303` | no | — |
| Test message (ebMS3 test service, or the Fahrplan service, with the ebMS3 test action; a payload is opened and checked, never delivered) | HTTP 200 + signed receipt (recorded, `accepted`, `is_test()`) | no | — |
| Duplicate (`Claim::Duplicate`) | HTTP 200 + a fresh signed receipt (recorded, `duplicate`) | no | unchanged |
| In flight (`Claim::InFlight`) | HTTP 503 | no | unchanged |
| `claim` failed | HTTP 500 + `EBMS:0004` | no | — |
| Handler `Ok`, audit record and `accept` succeed | HTTP 200 + signed NRR receipt | yes | accepted |
| Handler `Err(Reject::new(..))`, or a panic | HTTP 200 + `EBMS:0202` DeliveryFailure (the sender may retry) | yes | abandoned |
| Handler `Err(Reject::permanent(..))` | HTTP 200 + `EBMS:0004` Other (the sender does not retry) | yes | abandoned |
| Handler returns `peppol::not_serviced()` | HTTP 200 + `EBMS:0004` with `PEPPOL:NOT_SERVICED` | yes | abandoned |
| Handler `Ok`, then the audit record or `accept` fails | HTTP 500, no receipt | yes | abandoned |

`eb:Description` names the violated rule, never a computed value; phase4 reads
it from a response with HTTP 400 too. Every code has a crafted message in
`tests/as4_error_codes.rs`.

An unauthenticated sender never causes a private-key operation, dedup write
or audit record. The order of checks is on the
[security page](@/docs/security.md#verification-order).

### Who may send

`bdew()` and `peppol()` accept unconfigured senders whose certificate
matches the claimed party id; eDelivery and ENTSOG accept configured partners
only (see the [profiles table](@/docs/profiles.md#what-each-preset-fixes)). A
configured partner's pinned certificates always apply. To refuse unconfigured
senders, check `msg.from()` in the handler and return `Err`.

## The wire

For comparing captures with a partner's:

- **Signature.** `ds:Signature` inside the `wsse:Security` header targeted at
  the receiver, covering `eb:Messaging` (`wsu:Id="as4-messaging"`), the SOAP
  Body and every attachment (`cid:` references with the
  Attachment-Content-Signature transform). Reference digests are SHA-256.
  ECDSA signature values are XMLDSig 1.1 `r ‖ s` (64 octets on
  BrainpoolP256r1), never ASN.1 DER. `eb:MessageId` carries no `wsu:Id`.
- **Signing token.** BDEW: a `#X509PKIPathv1` BinarySecurityToken, chain
  issuer first, with `wsse11:TokenType="…#X509PKIPathv1"` (WS-I BSP R5215).
  Others: `#X509v3`.
- **Encryption (WSS SwA 1.1 §5.5).** Signed first, then encrypted. The
  `wsse:Security` header holds `xenc:EncryptedKey` (one fresh 128-bit content
  key per message, its `ReferenceList` naming every `EncryptedData`), one
  `xenc:EncryptedData` per part (`Type="…#Attachment-Content-Only"`,
  `MimeType` = the pre-encryption type, `aes128-gcm`, a `CipherReference` to
  the part's `cid:`), the signer token and the signature. Each part travels as
  `application/octet-stream`: IV, ciphertext, tag. Key transport and
  recipient reference are per preset ([profiles](@/docs/profiles.md#as4-presets)).
  Inbound, an `xenc:ReferenceList` directly in `wsse:Security` (phase4's
  shape) is accepted too.
- **Properties.** `eb:Property` values are element text; `CompressionType` and
  `MimeType` are read from the signed `eb:PartProperties` only.

## Peppol

With the `peppol` feature, the crate ships the Peppol PKI 2025 (G3)
certificate authorities. Trust the access point CA of your network:

```rust
use asx::{as4::As4, peppol::{ap_anchor, Network, Smp}, LocalParty, Profile};

fn peppol(local: LocalParty) -> asx::Result<(As4, Smp)> {
    let as4 = As4::builder(Profile::peppol())
        .local(local)
        .trust_anchor(ap_anchor(Network::Production))
        .build()?;
    Ok((as4, Smp::new(Network::Production)?))
}
```

`ap_anchor` is `PEPPOL ACCESS POINT CA - G3`, not the G3 root: the root also
issues SMP certificates, which are no access points. Under `Profile::peppol()`,
`build()` refuses any other OpenPeppol certificate as an anchor (the root, an
SMP CA, a G2 CA) and the production and test CA together. A private test PKI
is accepted as it is. Inbound, the signer must be named by a reference to an
`#X509v3` BinarySecurityToken (Peppol AS4 2.0.3 §4.7); inline `X509Data` or a
PKI path is refused with `EBMS:0103`.

### Sending a document

The unit of a Peppol message is the envelope: the business document inside a
`StandardBusinessDocument` (Business Message Envelope 2.0). `Envelope::parse`
reads its header once, and everything the AS4 message says comes from there:
service, action, `originalSender`, `finalRecipient`.

`Smp::lookup` finds the receiver through BDXL on the network's SML, verifies
the SMP signature against the shipped G3 SMP CA, and returns a `Partner`
(endpoint, AP certificate, party id from its CN), or `None` when the receiver
is not registered for the document type and process.

```rust
use asx::{as4::As4, peppol::{Envelope, Smp}};

async fn send(smp: &Smp, as4: &As4, envelope: Vec<u8>) -> asx::Result<bool> {
    let envelope = Envelope::parse(envelope)?;
    let partner = smp
        .lookup(envelope.receiver(), envelope.document_type(), envelope.process())
        .await?;
    let Some(partner) = partner else {
        return Ok(false); // not registered: no retry will change that
    };
    as4.send(envelope.message_to(&partner)).await?;
    Ok(true)
}
```

`Smp::new` uses the built-in HTTP client; `.http_client(..)` replaces it with
an [`HttpClient`](https://docs.rs/asx/latest/asx/trait.HttpClient.html) of
yours. A looked-up partner is not registered with the client; it is validated
against the profile at send. Inbound, `original_sender()` and
`final_recipient()` name corners 1 and 4; a business message without them is
refused. asx does not compare them with the envelope: route on
`Envelope::parse(payload.bytes().clone())?.receiver()`, which is what the
business document says. A receiver that does not serve a document type returns
`Err(asx::peppol::not_serviced())` from its handler.

### Message Level Status

Every Peppol access point receives MLS from 2027-02-28 and sends it from
2027-03-31. `peppol::mls(&message)` says how to answer a received business
document (Peppol MLS 1.1.0):

```rust
fn answer(message: &asx::Verified<asx::as4::UserMessage>, rejected: bool) -> asx::Result<()> {
    if let Some(mls) = asx::peppol::mls(message)? {
        if rejected || mls.always_send() {
            // Build the ApplicationResponse with cbc:ID = mls.document_reference(),
            // look up mls.receiver() (or mls.fallback_receiver() when the SMP has
            // no MLS registration) for peppol::MLS_DOCUMENT_TYPE / MLS_PROCESS,
            // and send it.
        }
    }
    Ok(())
}
```

| Envelope | Result |
|---|---|
| `MLS_TYPE` `ALWAYS_SEND` | `always_send()`: answer AP, AB and RE |
| `MLS_TYPE` absent, `FAILURE_ONLY`, or anything else | answer RE only (§4.2) |
| `MLS_TO` `0242:<main id>`, `…-MLS`, `…-MLS.<x>` of the signing provider | `receiver()` is that value |
| `MLS_TO` of another provider, another scheme, malformed, repeated | `receiver()` is `0242:<main id>` from the signer's seat id (§4.1) |
| the message is an MLS or an MLR | `None`: never answered (OP-MLS-03) |

The main id is the six digits of the signer certificate's CN (`POP000123` →
`0242:000123`); the CN is the verified one, so an envelope cannot redirect the
MLS to another provider. Building the ApplicationResponse, the accept/reject
decision, queueing and service-level monitoring stay the access point's.

## Not supported

One-Way/Pull and the Two-Way bindings that need it, Two-Way/Sync,
split/join of large messages, ordered delivery.
