# asx

**AS2 and AS4 B2B messaging for Rust: async, memory-safe, and strict by default.**

[![Crates.io](https://img.shields.io/crates/v/asx.svg)](https://crates.io/crates/asx)
[![Docs.rs](https://docs.rs/asx/badge.svg)](https://docs.rs/asx)
[![License](https://img.shields.io/crates/l/asx.svg)](#license)

`asx` is a Rust library for exchanging signed and encrypted business documents
over [AS2 (RFC 4130)](https://www.rfc-editor.org/rfc/rfc4130) and
[AS4 (OASIS ebMS3)](https://docs.oasis-open.org/ebxml-msg/ebms/v3.0/profiles/AS4-profile/v1.0/).
Its profiles cover the German energy market (BDEW), Peppol, eDelivery, ENTSOG
and classic AS2 trading partners.

It is a crate you embed, not a gateway: no container, no database, no JVM.
Storage, keys and deployment stay yours.

📖 **[Documentation](https://hupe1980.github.io/asx)** ·
🦀 **[API reference](https://docs.rs/asx)** ·
📋 **[Changelog](CHANGELOG.md)**

---

## Install

```toml
[dependencies]
asx = "0.26"
```

Features are additive and none changes security behaviour:

| Flag | Enables | Default |
|------|---------|---------|
| `as2` | AS2 (RFC 4130): `asx::as2` | ✅ |
| `as4` | AS4 (ebMS3, eDelivery, BDEW, Peppol, ENTSOG): `asx::as4` | ✅ |
| `http-client` | The built-in HTTPS client (OpenSSL, pooled, mTLS, private addresses refused) | ✅ |
| `peppol` | Envelopes, G3 trust anchors, SMP lookup through BDXL, Message Level Status (`asx::peppol`); implies `as4` | ❌ |
| `metrics` | Counters and histograms through the `metrics` facade (spans via `tracing` are always on) | ❌ |
| `test-util` | `asx::testkit`: test PKI, loopback partner, a TLS MSH on 127.0.0.1, store suites; `[dev-dependencies]` only | ❌ |

## Golden paths

Pick a network profile, say who you are and who your partners are; the client
signs, encrypts, compresses and verifies as that network requires.

**Send a BDEW AS4 message and keep the verified receipt**
([`examples/as4_send.rs`](examples/as4_send.rs)):

```rust,no_run
//! Golden path 1: send a BDEW AS4 message and keep the verified receipt.
//! (Formatted by hand: the README includes this file verbatim.)
#[rustfmt::skip]
use asx::{as4::{As4, Message}, Certificate, KeyPair, LocalParty, Partner, Payload, Profile};
use std::fs::read;

#[rustfmt::skip]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The endpoint is the URI the partner's encryption certificate names (RzÜ AS4 2.6 Kap. 2).
    let partner = Partner::new("9900000000002").party_type("urn:oasis:names:tc:ebcore:partyid-type:unregistered:BDEW")
        .signing_cert(Certificate::from_pem(&read("partner-sig.crt")?)?)
        .encryption_cert(Certificate::from_pem(&read("partner-enc.crt")?)?);
    let as4 = As4::builder(Profile::bdew())
        .local(LocalParty::new("9900000000001").party_type("urn:oasis:names:tc:ebcore:partyid-type:unregistered:BDEW")
            .signer(KeyPair::from_pem(&read("sig.crt")?, &read("sig.key")?)?)
            .decrypter(KeyPair::from_pem(&read("enc.crt")?, &read("enc.key")?)?)
            .tls_identity(KeyPair::from_pem(&read("tls.crt")?, &read("tls.key")?)?)) // BrainpoolP256r1 mutual TLS
        .trust_anchor(Certificate::from_pem(&read("sm-pki-root.crt")?)?)
        .trust_anchor(Certificate::from_pem(&read("partner-sub-ca.crt")?)?) // issued the partner's certificates
        .partner(partner.clone())
        .build()?;
    let receipt = as4.send(Message::to(&partner).service("https://www.bdew.de/as4/communication/services/MP")
        .payload(Payload::new(read("UTILMD.edi")?, "application/octet-stream").named("UTILMD.txt")
            .property("BDEWDocumentType", "UTILMD").property("BDEWDocumentDate", "2026-11-16") // RzÜ AS4 2.6 Kap. 6
            .property("BDEWDocumentNo", "ABC123"))).await?;
    std::fs::write("receipt.json", serde_json::to_vec(receipt.evidence())?)?; // the audit record as JSON
    println!("receipt {:?} at {:?}", receipt.message_id(), receipt.timestamp()); // the partner's ÜZ (GPKE Teil 1 Kap. 7)
    Ok(())
}
```

On `Err`, `kind()` and `is_retryable()` say what happened and whether
resending the same message is safe.

**Receive AS4 messages in axum**
([`examples/as4_receive_axum.rs`](examples/as4_receive_axum.rs)):

```rust,no_run
//! Golden path 2: receive BDEW AS4 messages in an axum router.
//! (Formatted by hand: the README includes this file verbatim.)
#[rustfmt::skip]
use asx::{as4::{As4, UserMessage}, Certificate, KeyPair, LocalParty, MemoryDedup, Partner, Profile, Reject, Verified};
use std::fs::read;

#[rustfmt::skip]
async fn deliver(msg: Verified<UserMessage>) -> Result<(), Reject> {
    for (i, p) in msg.payloads().iter().enumerate() {
        tokio::fs::write(format!("inbox/{}-{i}", msg.dedup_key()), p.bytes()).await?; // the same name on a redelivery
    }
    Ok(()) // -> signed receipt; Err -> EBMS:0202; duplicates are answered (and recorded) without calling this
}

#[rustfmt::skip]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let as4 = As4::builder(Profile::bdew())
        .local(LocalParty::new("9900000000001").party_type("urn:oasis:names:tc:ebcore:partyid-type:unregistered:BDEW")
            .signer(KeyPair::from_pem(&read("sig.crt")?, &read("sig.key")?)?)
            .decrypter(KeyPair::from_pem(&read("enc.crt")?, &read("enc.key")?)?)
            .tls_identity(KeyPair::from_pem(&read("tls.crt")?, &read("tls.key")?)?)) // the SM-PKI triple (RzÜ AS4 2.6 Kap. 1.3)
        .trust_anchor(Certificate::from_pem(&read("sm-pki-root.crt")?)?)
        .partner(Partner::new("9900000000002").party_type("urn:oasis:names:tc:ebcore:partyid-type:unregistered:BDEW")
            .signing_cert(Certificate::from_pem(&read("partner-sig.crt")?)?))
        .build()?;
    let app = axum::Router::new().route_service("/as4", as4.inbound(MemoryDedup::default(), deliver));
    axum::serve(tokio::net::TcpListener::bind("0.0.0.0:8443").await?, app).await?; // terminate TLS in front
    Ok(())
}
```

`Inbound` is a tower `Service`: it verifies, claims the message in the
`DedupStore`, calls your handler and answers with a signed receipt, an ebMS
error or 503.

**Send AS2 and keep the verified MDN**
([`examples/as2_send_mdn.rs`](examples/as2_send_mdn.rs)):

```rust,no_run
//! Golden path 3: send an AS2 message and keep the verified MDN.
//! (Formatted by hand: the README includes this file verbatim.)
#[rustfmt::skip]
use asx::{as2::{As2, Message}, Certificate, KeyPair, LocalParty, Partner, Payload, Profile};
use std::fs::read;

#[rustfmt::skip]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cert = Certificate::from_pem(&read("partner.crt")?)?;
    let partner = Partner::new("THEIRAS2ID").endpoint("https://partner.example/as2")
        .signing_cert(cert.clone()).encryption_cert(cert);
    let key = KeyPair::from_pem(&read("me.crt")?, &read("me.key")?)?;
    let as2 = As2::builder(Profile::as2())
        .local(LocalParty::new("OURAS2ID").signer(key.clone()).decrypter(key))
        .trust_anchor(Certificate::from_pem(&read("ca.crt")?)?)
        .partner(partner.clone()).build()?;
    let mdn = as2.send(Message::to(&partner, Payload::new(read("po.x12")?, "application/edi-x12"))).await?;
    std::fs::write("mdn.json", serde_json::to_vec(mdn.evidence())?)?; // signature, MIC and Original-Message-ID verified, or Err
    Ok(())
}
```

Key material to try them: `cargo run -p xtask -- example-pki examples/pki`
(run the examples from that directory).

## What is verified for you

`send` returns a receipt, and your handler gets a message, only as a
`Verified<T>`, which nothing but the library can construct. By then asx has
checked:

- the signer: chain to a trust anchor, revocation, and that it may speak for
  the claimed sender;
- the signature, the digest of every signed part and the timestamp;
- the addressee, decryption and duplicate detection;
- on a receipt, that its digests equal what you signed; on an MDN, the MIC and
  `Original-Message-ID`.

`evidence()` is the audit record of the exchange.

## Design

- **A profile, not knobs.** The preset fixes algorithms, packaging, header
  values and receipt rules, and `build()` refuses a configuration it does not
  allow. Only a per-partner `Quirk` tolerates one absent element, on record.
- **A verified signature is not an identity.** BDEW senders must carry their
  MP-ID in the certificate, Peppol access points their party id; other profiles
  accept configured partners only.
- **Keys can live in an HSM or KMS**, behind the async `Signer` and
  `Decrypter` traits.
- **Storage is yours.** `DedupStore` and `AuditSink` are traits, and
  `asx::testkit` has the conformance suites. No retry scheduler or listener is
  built in.

Read the [security model](https://hupe1980.github.io/asx/docs/security/) for
trust boundaries and the [threat model](THREAT_MODEL.md) for every known threat
class.

## Supported

| Profile | Implements |
|---|---|
| `Profile::bdew()` | BDEW AS4-Profil 1.2, RzÜ AS4 2.6, SM-PKI mutual TLS (BSI TR-03116-3), path switch, Fahrplan connectivity test |
| `Profile::peppol()` | Peppol AS4 2.0.3, G3 PKI, SMP lookup, Message Level Status 1.1.0 |
| `Profile::edelivery()` | eDelivery AS4 1.16, One-Way and Two-Way/Push-and-Push |
| `Profile::entsog()` | ENTSOG AS4 Usage Profile 3.6 |
| `Profile::as2()` | AS2 (RFC 4130), synchronous and asynchronous MDNs |
| `Profile::bdew_as2()` | *Regelungen zum Übertragungsweg* 1.11: RSASSA-PSS, AES-GCM, RSA-OAEP |

Every setting with its source is on the
[profiles page](https://hupe1980.github.io/asx/docs/profiles/). asx is tested
against phase4, Holodeck B2B, xmlsec1 and OpenSSL
([conformance](https://hupe1980.github.io/asx/docs/conformance/)); it holds no
official conformance certificate.

Not supported: AS4 pull, split/join, a Two-Way answer on the same connection,
sending asynchronous AS2 MDNs, streaming receive.

**Status:** beta. MSRV Rust 1.88, OpenSSL 3, no `unsafe`
(`#![forbid(unsafe_code)]`).

## Contributing

`just ci` runs the CI checks locally; [`RELEASING.md`](RELEASING.md) lists
the workflows. The site is built with [Zola](https://www.getzola.org) from
`site/`.

## Versioning

Before 1.0, breaking changes ship in minor versions. The
[changelog](CHANGELOG.md) separates wire and crypto changes, which can break
interop even when your code compiles, from API changes, and has the upgrade
notes.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
