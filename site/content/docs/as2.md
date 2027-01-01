+++
title = "AS2"
description = "Send and receive AS2 (RFC 4130) in Rust: S/MIME signing and encryption, verified synchronous or asynchronous MDNs, MIC and dispositions."

[extra]
seo_title = "AS2 (RFC 4130) in Rust: send, receive, verify MDNs"
+++

AS2 (RFC 4130) exchanges business documents as S/MIME over HTTP, answered by a
signed Message Disposition Notification (MDN) as receipt. `Profile::as2()` fixes the security settings for classic
trading partners, `Profile::bdew_as2()` those of the German energy market
(RzÜ 1.11: RSASSA-PSS, AES-128-GCM, RSAES-OAEP, the MP-ID as AS2-ID); see
[profiles](@/docs/profiles.md#as2).

## Sending with a synchronous MDN

An AS2 [`Message`](https://docs.rs/asx/latest/asx/as2/struct.Message.html)
is one payload to one partner.

```rust
use asx::{as2::{As2, Message}, ErrorKind, Partner, Payload};

async fn send_x12(as2: &As2, partner: &Partner, outbox_id: &str, x12: Vec<u8>) -> asx::Result<()> {
    let msg = Message::to(partner, Payload::new(x12, "application/edi-x12"))
        .message_id(format!("{outbox_id}@sender.example"));
    match as2.send(msg).await {
        Ok(mdn) => {
            println!("processed; MDN record {}", mdn.evidence().record_id());
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::PartnerError => {
            println!("partner refused: {:?}", e.mdn_disposition());
            Err(e)
        }
        Err(e) => Err(e),
    }
}
```

`send` returns `Ok(Verified<Receipt>)` only for an MDN that is signed by a
pinned partner certificate (unsigned only with `Quirk::UnsignedMdn`), names
the sent id in `Original-Message-ID`, echoes the MIC over the signed entity
(RFC 4130 §7.3.1) and reports `processed` (warnings allowed). A
`processed/error` or `failed` MDN is `ErrorKind::PartnerError` with
`mdn_disposition()`. An MDN that fails any check is `ErrorKind::Indeterminate`:
resend with the same message id.

A `Message` has its id from the start: `msg.id()` returns it, and sending a
clone again is a retry. `message_id` replaces it with your own RFC 2822
`id-left@id-right` value (sent as `<id>`). `Payload::named` is refused.

## Asynchronous MDNs

`send_async_mdn(msg, receipt_url)` sends with
`Receipt-Delivery-Option: receipt_url` and returns a
[`PendingMdn`](https://docs.rs/asx/latest/asx/as2/struct.PendingMdn.html),
which holds no secret; persist its `serde` form (versioned JSON) with the
outbox entry. When the MDN arrives on your receipt URL, look it up and verify:

```rust
use asx::{as2::{As2, PendingMdn}, ErrorKind};
use bytes::Bytes;

async fn on_mdn(as2: &As2, request: http::Request<Bytes>, load: impl Fn(&str) -> Option<PendingMdn>) -> asx::Result<bool> {
    // Unauthenticated: only a lookup key. verify_async_mdn checks it.
    let Some(key) = PendingMdn::lookup_key(&request) else { return Ok(false) };
    let Some(pending) = load(&key) else { return Ok(false) };
    match as2.verify_async_mdn(request, &pending).await {
        Ok(_mdn) => Ok(true),
        Err(e) if e.kind() == ErrorKind::Rejected => Ok(false), // not an MDN for this message
        Err(e) => Err(e),
    }
}
```

`lookup_key` returns `None` for a body over 256 KiB. A request that is not an
MDN for `pending` is `ErrorKind::Rejected`; one that fails verification is
`ErrorKind::Indeterminate`. The audit record is written when the MDN is
verified.

## Receiving

`As2::inbound(dedup, handler)` returns the same `Inbound` tower `Service` as
[AS4](@/docs/as4.md#receiving), with a handler over [`Received`](https://docs.rs/asx/latest/asx/as2/struct.Received.html).

```rust
use asx::{as2::{As2, Received}, MemoryDedup, Reject, Verified};

async fn deliver(msg: Verified<Received>) -> Result<(), Reject> {
    let p = msg.payload();
    // The same name on every redelivery, and safe in a path.
    tokio::fs::write(format!("inbox/{}", msg.dedup_key()), p.bytes()).await?;
    println!("{} from {}: {}", msg.message_id(), msg.from(), p.mime_type());
    Ok(())
}

fn router(as2: &As2) -> axum::Router {
    axum::Router::new().route_service("/as2", as2.inbound(MemoryDedup::default(), deliver))
}
```

The payload is decrypted, verified and, if it was compressed before or after
signing (RFC 5402; not both), decompressed. Encrypted bodies may be binary or
base64; the signature is checked over the exact octets the partner signed.
`mime_type()` is the signed entity's `Content-Type`; for a compressed entity,
that of the MIME entity inside the CompressedData.
`AS2-From` must be a configured partner whose pinned certificate signed.

### MDN dispositions

| Situation | Answer | Handler | Dedup |
|---|---|---|---|
| Body above `max_message_bytes` | HTTP 413 | no | — |
| A receiver header (`Message-ID`, `AS2-From`, `AS2-To`, `Content-Type`, …) repeated | HTTP 400, no MDN | no | — |
| Unparseable, or an `AS2-Version` other than 1.0 to 1.9 (absent is accepted) | HTTP 400, with an MDN `processed/error: unexpected-processing-error` when one can be addressed | no | — |
| Unknown sender | MDN `processed/error: authentication-failed` | no | — |
| `AS2-To` is not the local party | MDN `processed/error: unexpected-processing-error` | no | — |
| `signed-receipt-micalg=required` with no supported algorithm (SHA-256, SHA-384, SHA-512) | MDN `failed/failure: unsupported MIC-algorithms` | no | — |
| Unencrypted | MDN `processed/error: insufficient-message-security` | no | — |
| Decryption failed (one answer for every cause) | MDN `processed/error: decryption-failed` | no | — |
| Unsigned, or signed with a refused algorithm: under AES-GCM | MDN `processed/error: insufficient-message-security` | no | — |
| Bad signature or unpinned signer: under AES-GCM | MDN `processed/error: authentication-failed` | no | — |
| Any of the two: under AES-CBC | MDN `processed/error: decryption-failed` | no | — |
| Revoked signer | MDN `processed/error: authentication-failed` | no | — |
| Decompression failed, or the compressed content is not a MIME entity | MDN `processed/error: decompression-failed` | no | — |
| The key store is unavailable (`DecryptError::Unavailable`) | HTTP 500, no MDN | no | — |
| Duplicate `(AS2-From, Message-ID)` | MDN `processed/warning: duplicate-document` (recorded, `duplicate`) | no | unchanged |
| In flight | HTTP 503 | no | unchanged |
| `claim` failed | HTTP 500, no MDN | no | — |
| Handler `Ok`, audit record and `accept` succeed | signed MDN `processed` with the MIC | yes | accepted |
| Handler `Err`, or a panic | MDN `processed/error: unexpected-processing-error` | yes | abandoned |
| Handler `Ok`, then the audit record fails | HTTP 500, no MDN | yes | abandoned |
| Handler `Ok`, then `accept` fails | HTTP 500, no MDN | yes | held until its lease expires |

The MIC uses the first supported algorithm in the sender's
`signed-receipt-micalg`, or else the digest of the message's signature
(RFC 4130 §7.4.3).

Every MDN is signed and returned synchronously, even when the sender asked
for an asynchronous one. An unknown sender never causes a private-key
operation. AS2 cannot tell the partner "do not retry": `Reject::permanent` is
answered like `Reject::new`.

AES-CBC does not protect the ciphertext, so an answer that told a bad
signature from bad padding would let anyone who can post to the endpoint
decrypt a captured message. Your log has the real cause: the `error` field of
the `message rejected` event.

## Not supported

Sending asynchronous MDNs as receiver, streaming receive, outbound
compression.
