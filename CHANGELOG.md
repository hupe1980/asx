# Changelog

Each release lists what changes for an integrator:

- **Wire / crypto**: what goes on the network, or is accepted from it. These
  can break interop even when your code compiles.
- **API**: signatures, types and features. These break the build.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions
follow the [SemVer policy](#semver-policy).

## [Unreleased]

## [0.26.0] — 2027-01-01

Corrects the MIC digest in AS2 MDNs. No API change.

### Wire / crypto

- **AS2 MIC digest.** When the sender names no supported
  `signed-receipt-micalg`, the MDN's MIC uses the digest of the message's
  signature (RFC 4130 §7.4.3). It was always SHA-256, which a partner signing
  with SHA-384 or SHA-512 could report as a mismatch.
- **AS2 `signed-receipt-micalg=required`** with only unsupported algorithms
  (SHA-1, MD5) is answered `failed/failure: unsupported MIC-algorithms`
  (§7.5.3) and not delivered. It was answered `processed` with a SHA-256 MIC.

## [0.25.0] — 2026-12-29

Closes a padding oracle in AS2, checks revocation before a send, sends the
whole AS4 header and builds Peppol messages from their envelope.

### Security

- **AS2 padding oracle (AES-CBC envelopes).** Anyone able to post to the
  endpoint could decrypt a captured message block by block, from the
  different answers for bad padding and for a bad signature. Every failure
  before the signature verifies is now `decryption-failed`, and octets after
  the signed structure are refused. AES-GCM (`bdew_as2()`) was not affected.
- **CRL issuer names** are compared in canonical form (RFC 5280 §7.1). Another
  string encoding of the same name hid a revoked certificate.
- **XML that other parsers refuse is refused**: `:name`, `p:xmlns="…"`,
  `xmlns:p=""`, damaged processing instructions and XML declarations, and a
  declared encoding other than UTF-8. A signed message changed that way
  verified here and nowhere else.
- **XML signatures**: text split by a comment is read as a whole; a second
  `ds:Signature` anywhere in the envelope, repeated ebMS header elements and a
  PrefixList of more than 32 entries are refused.
- **A revoked partner certificate stops a send.** AS4 and AS2 check the
  encryption certificate and its CAs before anything is signed: revoked is
  `Config`, an unknown status `Transport`.
- **Signer certificates** must allow signing (`keyUsage`, extended key usage);
  yours is checked at `build()`.
- **AS4 refusals** no longer contain computed digests.
- **Built-in client**: the private-address filter covers all of
  `64:ff9b:1::/48`, and `192.0.0.0/24` instead of `192.0.0.0/16`.

### Wire / crypto

- **AS2 HTTP bodies** carry only the content the HTTP headers describe
  (RFC 4130 §5.2.1).
- **AS2 inbound** accepts binary DER as well as base64, `AS2-Version` absent
  or 1.0 to 1.9 (§6.1), and compression before or after signing, not both
  (RFC 5402 §3). The signature is verified over the exact octets received.
- **MDNs**: `sha256` and `sha-256` are one algorithm; `Error`, `Failure`,
  `Warning` and extension fields may repeat (RFC 3798 §3.1).
- **AS4 receipts** repeat each `ds:Reference` of the message with its
  `ds:Transforms` (AS4 §5.1.8). phase4 logged every earlier receipt as a
  mismatch.
- **AS4 error codes** name the cause: `EBMS:0007` MimeInconsistency, `0008`
  FeatureNotSupported, `0009` InvalidHeader, `0011` ExternalPayloadError.
  `EBMS:0004` now comes only from a handler or a backend.
- **`eb:AgreementRef`** is checked inbound: the value `bdew()` and `peppol()`
  fix, else one of `Partner::agreement`; otherwise `EBMS:0010`.
- **`entsog()`** writes the header ENTSOG §2.3 requires: the EIC party type,
  the EDIG@S service type, an empty `ConversationId` and the agreement.
- **Peppol**: the four-corner properties come from the business document
  header, and an inbound business message without them is refused. SMP lookups
  follow one redirect and honour activation and expiration dates.
- **LDAP CRL distribution points** are read. Some SM-PKI Sub-CAs publish
  nowhere else; `bdew()` refused their partners.
- **An unavailable key store** answers HTTP 500, so the sender retries.
- **AS4 test messages with a payload** are decrypted and checked before the
  receipt.
- **`EBMS:4001`**, phase4's answer to a repeated message id, is
  `Indeterminate` and not retryable.
- **C14N** writes a carriage return in a processing instruction or a comment
  as a line feed (XML 1.0 §2.11).

### API

- **`peppol::Envelope`** parses a Standard Business Document and builds the
  message from it.
- **The whole AS4 header**: `Message::{service_type, roles, four_corner,
  property, typed_property}`, `Partner::agreement`, and
  `UserMessage::{service_type, from_role, to_role, properties}`. A value the
  profile fixes is refused with its section.
- **Two-Way**: `Message::in_reply_to` answers a request and
  `UserMessage::in_reply_to` finds it (eDelivery AS4 §3.4.2).
- **`Message::id()`**: the id exists before `send`; sending a clone is a retry.
- **`dedup_key()`** on `UserMessage` and `Received`: a safe, stable key for
  files and databases.
- **`Certificate::{from_der, not_after, sha256}`**.
- **Telemetry**: `message rejected` carries the cause in `error`;
  `send_async_mdn` closes its span with `outcome=sent`; `ebms.code` is absent
  when there is none.

### Fixed

- Applications with the `peppol` feature link: the DNS resolver left undefined
  `critical_section` symbols.
- gzip payloads of several members are read completely.
- A closed connection no longer stops a claimed message between its handler
  and its evidence.
- The built-in client tries the next address after 250 ms; concurrent checks
  of one certificate share an OCSP request.

### Upgrading from 0.24

| 0.24 | 0.25 |
|---|---|
| `Profile::edelivery_1_15()` | `Profile::edelivery()`: eDelivery AS4 1.16, the same on the wire |
| a partner's encryption certificate from any CA | must chain to a trust anchor: add its issuing CA with `Builder::trust_anchor` |
| `.party_type(..)`, `.conversation_id(..)` under `entsog()` | drop them; set `Partner::agreement` |
| `original_sender()`, `final_recipient()` as a bare value | `type::value` |
| `Decrypter::decrypt` → `Result<_, Box<dyn Error>>` | `Result<_, DecryptError>`: `Failed` for a refused input, `Unavailable` for an outage |
| `Smp::new(http, network)` | `Smp::new(network)?`, and `.http_client(..)` for your own client |
| `Smp::lookup(..)` → `Result<Partner>` | `Result<Option<Partner>>`: `None` when the receiver is not registered |
| a hand-built Peppol `Message` | `peppol::Envelope::parse(sbd)?.message_to(&partner)` |
| `message_id()` as a file name or database key | `dedup_key()` |
| `testkit::pki::KeyPair` | `testkit::pki::TestKey` |

## [0.24.0] — 2026-12-16

German energy-market AS2: `Profile::bdew_as2()` implements the *Regelungen
zum Übertragungsweg* 1.11 (binding from 01.04.2027). AS2 verification moves
to OpenSSL's CMS code with a per-preset algorithm allowlist. See the
[migration page](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

### Wire / crypto

- **`Profile::bdew_as2()`** (RzÜ 1.11 Kap. 5.3): sends RSASSA-PSS (SHA-256)
  and AES-128-GCM `AuthEnvelopedData` (RFC 5083/5084) under RSAES-OAEP
  SHA-256; accepts PSS (SHA-256/512) or ECDSA, AES-GCM, OAEP (SHA-256/512) or
  ECDH with the X9.63 KDF and AES key wrap. Anything else is
  `insufficient-message-security`, an encryption algorithm before any key is
  used. The MDN is requested synchronous and signed (Kap. 7.5); the built-in
  client speaks BSI TR-03116-4 TLS (Kap. 7.4). Witnessed both ways by the
  `openssl` CLI (`tests/interop_openssl_smime_oracle.rs`).
- **AS2 inbound under `as2()`**: SHA-1 signatures are refused
  (`insufficient-message-security`); RSASSA-PSS, AES-GCM `AuthEnvelopedData`,
  RSAES-OAEP (SHA-256/512) and ECDH are accepted.
- **AS2 signer**: exactly one `SignerInfo`, naming a pinned partner
  certificate, is required before the signature is checked (was: any
  embedded certificate that verified, compared afterwards). Verification
  uses `CMS_verify` (which knows RSASSA-PSS) instead of `PKCS7_verify`.
- **Stored AS4 receipts**: a receipt without `RefToMessageId` is no longer
  NRR (`Receipt::is_nrr()` was true for a missing reference).

### API

- **`Profile::bdew_as2()`** with its `build()` rules: RSA ≥ 3072, every RSA
  certificate RSASSA-PSS-signed (Kap. 5.2), one certificate for signing and
  decryption on each side, the 13-digit MP-ID as AS2-ID (Kap. 7.1.1), `https`
  on port 443 (Kap. 7.4); `send_async_mdn` is refused.
- **`SignatureAlgorithm::RsaPssSha256`** and **`KeyOp::RsaOaepSha512`**: an
  external `Signer` or `Decrypter` implements them for the preset.
- **`testkit::pki::KeyAlg::RsaPss3072`** (a CA that signs with RSASSA-PSS) and
  **`TestCa::bdew_as2_party`**.

## [0.23.0] — 2026-12-16

BDEW transfer rules enforced, Peppol on the G3 PKI with Message Level
Status, refusal codes from one mapping, and stored receipts that re-check
themselves. A hard cut; see the
[migration page](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

### Wire / crypto

- **BDEW: one payload per message** (RzÜ AS4 2.6 Kap. 7.2). `send` refuses
  a second payload; an inbound message declaring more than one part is
  refused with `EBMS:0010` after authentication, before any key operation.
  Witnessed against phase4 4.8.1 (`bdew_from_phase4_wire_shape`).
- **BDEW: an unsigned message is answered `EBMS:0101`** (RzÜ AS4 2.6 Kap. 5,
  Verstoßvariante 2); other presets keep `EBMS:0103`.
- **Every `eb:Error` from one table** (ebMS3 Core §6.7, AS4 §3.6): `origin`
  is `security` for 0101–0103 and `reliability` for 0202 (was always
  `ebMS`); 0303 is category `Communication`. `eb:To` naming another party
  is `EBMS:0003` ValueInconsistent (was `EBMS:0004`).
- **One code mapping.** The `ebms.code` of a refused receive is the code on
  the wire; a second mapping that could disagree is deleted, and AS2
  rejections no longer log an ebMS code.
- **Peppol: G3 only** (Peppol PKI 2025). Under `Profile::peppol()`,
  `build()` refuses an OpenPeppol anchor that is not the G3 access point CA
  (the root, which also issues SMP certificates; an SMP CA; G2) and the
  production and test CA together.
- **Peppol: the signer is a `#X509v3` token** (Peppol AS4 2.0.3 §4.7).
  Inbound, a signature naming its signer any other way (inline `X509Data`, a
  PKI path) is refused with `EBMS:0103` before any key operation.
- **Trust anchors are trust points** (RFC 5280 §6.1.1): a path may end at a
  configured intermediate CA. A CA configured next to its own issuer stays an
  intermediate, so the issuer's CRL still revokes it. Certificates a message
  carries never become anchors.

### API

- **`peppol::ap_anchor(Network)`**: the G3 access point CA, shipped with the
  crate (fingerprints checked against OpenPeppol's published values).
- **`peppol::Smp::new(http, Network)`** replaces `Smp::production(http,
  anchor)` and `Smp::test(http, anchor)`: the G3 SMP CA is built in.
- **`peppol::mls(&message)`**: the Message Level Status answer per Peppol MLS
  1.1.0 and SPOG on MLS 1.0.0, ahead of the 2027-02-28 / 2027-03-31
  phase-in. `Mls::always_send()` (`MLS_TYPE`), `receiver()` (a valid
  `MLS_TO` of the signing provider, else its SPIS Main ID from the verified
  certificate), `fallback_receiver()`, `document_reference()`; `None` for an
  MLS or MLR. `MLS_PROCESS` and `MLS_DOCUMENT_TYPE` for the SMP lookup.
- **`Receipt::ref_to_message_id()`** and **`Receipt::references()`**: the
  message the receipt names and the references it echoed, as stored.
- **`Receipt::is_nrr()` re-checks the stored record**: the signal must name
  `message_id()` and (AS4) echo every `references()` entry with the same
  algorithm and digest, in any order, no URI twice. A record changed in
  storage reads `false`; it still deserializes.

## [0.22.0] — 2026-12-16

Stored records read as typed evidence, and the 4ÜNB Fahrplan connectivity
test is sent and received. A hard cut; see the
[migration page](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

### Wire / crypto

- **Payload-less ping.** `Message::ping` without a payload is one signed
  `application/soap+xml` envelope, neither encrypted nor compressed (AS4
  Profile 1.0 §5.1.6: nothing to encrypt), so it needs no encryption
  certificate.
- **Fahrplan connectivity test** (4ÜNB Regelungen zum sicheren Austausch im
  Fahrplanprozess 2.3 §4.3.1, §5.3). `Message::ping(..).service(FP)` under
  `Profile::bdew()` sends Service `https://www.bdew.de/as4/communication/services/FP`
  with the ebMS3 test action and no payload. A received test, ebMS3 or FP, is
  receipted and recorded as a test and never delivered, under every profile.
- **Payload-less test with encryption refused.** A test without payload parts
  that carries `xenc:*` is refused: it has nothing to encrypt.
- **Ping refusals.** An action, a service other than the ebMS3 test service
  (or FP under `bdew()`), and a payload on the FP test are refused before
  anything is sent; 0.21 ignored them silently.
- Witnessed against phase4 4.8.1 in both directions
  (`interop_phase4_connectivity`).

### API

- **`AuditRecord`**: `local_party()`, `protocol()`, `direction()`,
  `is_test()`, `signer()` (the stored certificate) and `references()` (the
  signed receipt's `ds:Reference`s).
- **`Receipt::is_nrr()`**: a signed receipt with non-repudiation (AS4 NRR
  references, AS2 MIC).
- **`Protocol`, `Direction`, `SignedReference`** are public.
- **Issued AS4 receipt records carry their NRR references** (0.21 stored
  none).
- **Outbound `local_party`** is always the configured local party id, never
  the session id.

## [0.21.0] — 2026-11-27

Every positive receipt identified, timed and recorded: the receipt's own id
and `eb:Timestamp` are the GPKE time of receipt (Teil 1 Kap. 7). A hard cut;
see the [migration page](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

### Wire / crypto

- **`eb:Timestamp` in milliseconds.** Every `eb:Timestamp` asx writes (user
  messages, receipts, error signals) is `YYYY-MM-DDThh:mm:ss.mmmZ`, so a
  receipt is never stamped before the handoff it acknowledges and two receipts
  within a second are ordered. Signed `eb:Messaging` digests change with it.
- **`eb:Timestamp` read as `xsd:dateTime`.** Without a zone designator it is
  UTC (ebMS3 §5.2.2.1); a fraction without digits (`….Z`) and anything after
  the zone are refused. The same strictness applies to `wsu:Timestamp`, which
  keeps its required designator.
- **AS2 MDN `Message-ID`** is minted once per MDN and recorded with it.

### API

- **`Receipt::message_id()`, `Receipt::timestamp()`**: the receipt's own id and
  time, read from the verified signal. `send` returns the partner's; a received
  AS2 MDN exposes neither (its `Message-ID` is unsigned).
- **`AuditRecord::outcome()`** and the public **`AuditOutcome`** (`Delivered`,
  `PartnerError`, `Indeterminate`, `Accepted`, `Duplicate`). The never-written
  `sent` and `rejected` are gone.
- **`AuditRecord::receipt()`**: the positive receipt of a leg, equal to the one
  `send` returns; `None` for an `eb:Error`, a negative MDN or a failure.
- **`AuditRecord::handed_off_at()`** and the stored field `handed_off_at`: when
  the handler got the message.
- **One `record_id` per inbound leg**, shared by the handler's
  `Verified::evidence()` and the stored record.
- **Duplicates and the AS4 test service are recorded** (`duplicate`,
  `accepted`) with the receipt or MDN issued for them; a failing durable sink
  withholds that receipt. Issued receipts record their `eb:MessageId` and
  `eb:Timestamp` (AS2: `Message-ID` and `signingTime`), and inbound AS4
  records carry `disposition: "receipt"` like outbound ones.
- **testkit:** `sample_records()` holds one record per `AuditOutcome`.
- **Packaging:** the crate is published from an `include` allowlist (library,
  examples, the rustdoc-included documents, the one fixture `testkit` reads);
  CI workflows, scripts and the test suite are no longer shipped.
- **Fixed:** the `peppol` feature without `http-client`, and `http-client`
  alone, build again.

## [0.20.0] — 2026-11-22

The package is renamed from `asx-rs` to `asx`. No code change; see the
[migration page](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

### API

- **Package `asx`.** Depend on `asx = "0.20"` instead of `asx-rs`. The library
  name stays `asx`, so `use asx::…` is unchanged. `asx-rs` receives no further
  releases.

## [0.19.0] — 2026-11-16

Decryption keys selected by key; the key comparison public. A hard cut; see
the [migration page](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

### Wire / crypto

- **Inbound key selection by key.** A key reference (AS4 issuer-serial,
  certificate or SKI; AS2 recipient identifier) may name several decrypters
  over one key: the first configured performs the one key operation. A
  reference naming several keys, or two matching AS2 recipient infos, stays
  the uniform decryption failure. A message encrypted to either certificate of
  a renewed key is decrypted (RzÜ AS4 2.6 Kap. 5.3).

### API

- **`Certificate::same_key`** is public: the value comparison (`EVP_PKEY_eq`)
  `build()` uses.
- **Two decrypter certificates over one key** (a renewal) build, except under
  `Profile::bdew()` (CP SM-PKI §4.5).
- **Decrypter refusals** name both decrypters by position and serial.
- **testkit:** `IssueOptions::compressed_point`, `IssueOptions::ski`.

## [0.18.0] — 2026-11-16

BDEW key pairs separated by key, and every citation in its source's own
numbering. A hard cut; see the
[migration page](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

### Wire / crypto

- **Inbound BDEW signer vs. the partner's encryption key.** A message from a
  configured partner whose signing certificate certifies the key of that
  partner's encryption certificate is refused as `EBMS:0101` before
  decryption (BDEW AS4-Profil 1.2 Kap. 2.3.4.4). It concerns signers admitted
  on the SM-PKI subject rule; pinned signers are checked at `build()`.

### API

- **`build()` compares keys, not certificates.** Under `Profile::bdew()` a
  signer, decrypter and TLS identity whose certificates certify one key pair
  are refused even when the certificates differ (another serial, another
  validity), and so is a partner whose signing certificate (current or
  rollover) certifies its encryption key. Keys are compared by value, so a
  compressed and an uncompressed EC point are one key.
- **Two decrypters over one key** are refused under every profile (inbound
  key selection would be ambiguous), also with different certificates.
- **Citations.** BDEW refusals cite „BDEW AS4-Profil 1.2 Kap. n" (was „§n");
  the other profiles keep „§n". Assertions on refusal texts change.
- **testkit:** `IssueOptions::key_pem` certifies an existing key pair, for
  testing re-certified keys.

## [0.17.0] — 2026-11-16

BDEW end to end: SM-PKI mutual TLS and the *Regelungen zum Übertragungsweg
für AS4* 2.6 (RzÜ). A hard cut; see the
[migration page](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

### Wire / crypto

- **The built-in HTTPS client is OpenSSL** (hyper, pooled per client). rustls
  could not use a BrainpoolP256r1 key, so a BDEW `tls_identity` failed every
  send. Under `Profile::bdew()`: BSI TR-03116-3 §4 (TLS ≥ 1.2, TLS 1.3 from
  OpenSSL 3.2; ECDHE-ECDSA suites, ECDSA signature schemes, Brainpool groups
  first), the trust anchors as the only TLS roots, no wildcard host names,
  and the server chain CRL-checked before a request is written (BDEW
  AS4-Profil 1.2 §2.2.6.1, §2.3.7). Other profiles use the platform's roots.
- **SNI** for every DNS name (RzÜ AS4 2.6 Kap. 3).
- **The private-address filter runs per connection**, inside the connector.
- **Part properties**: the embedder's `eb:Property` entries after `MimeType`
  and `CompressionType`, under every AS4 profile.
- **Inbound BDEW signers** need exactly one URI subjectAltName (RzÜ AS4 2.6
  Kap. 5.2), else `EBMS:0101`.
- **Repeated headers are refused**: an AS2 header the receiver reads
  (`AS2-From`, `AS2-To`, `Message-ID`, `Content-Type`, …) with a bare 400; an
  AS4 `Content-Type`, a MIME part's `Content-ID`/`Content-Type` and a signed
  AS2 entity's `Content-Type`/`Content-Transfer-Encoding` as malformed.
  They were read first-wins.
- **Decompression is limited to `max_message_bytes` per message** (was
  128 MiB per part).
- Without OS randomness the implicit-rejection content key fails closed
  instead of being all zero.

### API

- `Builder::build()` under BDEW checks the SM-PKI certificate triple (RzÜ AS4
  2.6 Kap. 1.3, 5.2): MP-ID in the OU and exactly one URI subjectAltName on
  the local signing, decryption and TLS certificates and the partner's signing
  and encryption certificates. The partner endpoint must be the encryption
  certificate's URI (Kap. 2); omit it and it is taken from there. The
  built-in client needs an EC `tls_identity`, loaded at `build()`.
- `Payload::property(name, value)` and `Payload::properties()`. `send`
  refuses `MimeType`/`CompressionType`, empty or whitespace names, empty
  values, CR/LF and repeated names; AS2 refuses part properties.
- `Builder::resolve(host, SocketAddr)`: pin a host to an address (exempt from
  the private-address filter, shown in `Debug`).
- `asx::threat_model`: the threat model, also `THREAT_MODEL.md`.
- testkit: `TestCa::bdew_party_at(mp_id, url)`; `bdew_party(mp_id)` issues
  at `https://mp<mp_id>.testkit.example/as4`; `IssueOptions::{uri_sans,
  dns_sans, eku}`, `pki::Eku`, `pki::CRL_HOST`, `TestParty::endpoint`;
  `tls::TlsMsh`, a TLS MSH on 127.0.0.1 that requires client certificates.
- reqwest is no longer a dependency.

### Fixed

- Dependency advisories RUSTSEC-2026-0382, -0383 (dev only) and -0385
  (`ctutils`): lock updated.

## [0.16.2] — 2026-10-18

### Fixed

- The published package was missing `asx::testkit`: an unanchored `exclude`
  pattern also dropped `src/testkit/`, so `features = ["test-util"]` did not
  compile from crates.io. Releases now build the packaged crate with every
  feature before publishing.

### Wire / crypto

- An inbound AS4 `eb:Timestamp` is accepted up to 7 days in the past (was
  24 h), so a sender that retries with the original timestamp — BDEW for
  72 h — is answered as a duplicate instead of refused. A `DedupStore` must
  now remember accepted keys for at least 7 days; `MemoryDedup` does.

### API

- `Reject::permanent` refuses a message for good: AS4 answers `EBMS:0004`,
  which the sender does not retry (use it after dead-lettering).
  `Reject::new` still answers the retryable `EBMS:0202`.

## [0.16.1] — 2026-10-18

### Wire / crypto

- A CRL entry with a `CertificateIssuer` extension is refused unless the CRL's
  `IssuingDistributionPoint` sets `indirectCRL` (RFC 5280 §5.3.3), on every
  OpenSSL version. Before, only OpenSSL 4 enforced it.

### API

- Test support is the additive `test-util` feature: `asx::testkit` replaces
  the `asx-rs-testkit` crate, which is not published. Use
  `asx-rs = { version = "0.16", features = ["test-util"] }` under
  `[dev-dependencies]` and import `asx::testkit::…` instead of `asx_testkit::…`.
  The feature only adds the module and changes no library behaviour.

## [0.16.0] — 2026-10-17

0.16.0 is a hard cut: one small async API replaces the 0.15 API, with no
deprecation shims. A `Profile` preset (`bdew`, `peppol`, `edelivery_1_15`,
`entsog`, `as2`) fixes every security and wire setting; `As4`/`As2` clients
send and return a `Verified<Receipt>`, and one `Inbound` tower `Service`
receives, verifies, deduplicates and answers. Encrypted AS4 does not
interoperate with asx 0.15: upgrade every asx peer together.

### Wire / crypto

- AS4 signs, then encrypts (WSS SwA 1.1 §5.5 envelope, one `xenc:EncryptedKey`, AES-GCM parts as `application/octet-stream`); every AS4 preset signs and encrypts.
- `Profile::bdew()`: ECDH-ES/ConcatKDF on brainpoolP256r1 with an SKI recipient reference; others use RSA-OAEP-SHA-256 with a BST.
- ECDSA `ds:SignatureValue` is XMLDSig 1.1 `r ‖ s`; DER is refused.
- Inbound AS4 verifies the signature before any private-key operation; every decryption failure is one `EBMS:0102`.
- Inbound XML Encryption parameters (KDF, curve, OAEP) are required and checked; `rsa-1_5`, `rsa-oaep-mgf1p`, SHA-1 MGF and CBC are refused.
- `eb:Property` values are element text; `eb:PartInfo` properties are read from the signed `eb:Messaging` only, and a property repeated in one `eb:PartInfo` is refused.
- `eb:MessageId` carries no `wsu:Id`; a PKIPath token reference carries `wsse11:TokenType`, and the last certificate of the path is the signer.
- BDEW header: gzip always, fixed Action, roles and `AgreementRef`, empty `ConversationId`, no `eb:MessageProperties`.
- BDEW path switch (`requestSwitch`/`confirmSwitch`) is sent and accepted.
- BDEW accepts an unconfigured sender whose SM-PKI certificate carries the claimed MP-ID as subject OU.
- Content-IDs and gzip output are deterministic, so a resend reproduces every digest.
- `eb:Timestamp` is accepted up to 300 s ahead and 24 h back.
- Revocation: every non-anchor certificate of a verified signer path is checked against its CRL distribution points (BDEW: CRL only, with the three-day distrust rule; other profiles: CRL, then OCSP).
- Duplicates get a fresh signed receipt (AS4) or `processed/warning: duplicate-document` (AS2); a message in flight gets HTTP 503; a handler refusal gets `EBMS:0202` or `processed/error: unexpected-processing-error`.
- The ebMS3 test service is receipted, never delivered.
- An unsigned AS4 message is answered `EBMS:0103`; unsigned or unencrypted AS2 is refused `insufficient-message-security`.
- AS2 always requests a signed MDN with `sha-256` and sends `Message-ID: <id>` as given (an RFC 2822 msg-id).
- AS2 surfaces the Content-Type of the signed entity; an RFC 5402 compressed entity must contain a MIME entity, else `decompression-failed`.
- Peppol payload parts carry no `Content-Disposition`.

### API

- Library name `asx` (package `asx-rs`); features `as2`, `as4`, `http-client` (default), `peppol`, `metrics`.
- `As4::builder(Profile)` / `As2::builder(Profile)` with `LocalParty`, `Partner`, trust anchors, `Builder::crl_signer`, an `HttpClient` and an optional `AuditSink`.
- `as4::Message`, `as2::Message`, `Payload`; `send` returns `Verified<Receipt>`; `As2::send_async_mdn` and `verify_async_mdn` with `PendingMdn`.
- `inbound(dedup, handler)` returns an `Inbound` tower `Service`; the handler receives `Verified<UserMessage>` or `Verified<Received>`, each payload with its declared media type.
- `DedupStore` claims with a `ClaimToken` (`accept`/`abandon` fenced by it); `MemoryDedup` for tests and single processes.
- Keys behind the async `Signer` and `Decrypter` traits; `KeyPair` and `Certificate` for PEM.
- One `Error` with `kind()`, `is_retryable()`, `ebms_code()`, `mdn_disposition()` and the evidence.
- `AuditSink` and the opaque, serializable `AuditRecord` for every exchange leg.
- Telemetry: `tracing` spans under target `asx`, and counters and histograms with the `metrics` feature.
- `peppol::Smp` for SMP lookup through BDXL.

### Removed

- The 0.15 API: free functions, request/policy/session types, P-Modes, transports, ingress, verifiers, `presets`, `storage`, `wire`, `http`, `interop`.
- Pull, split/join, ordered delivery, AS2 streaming and spooling, the event bus, the axum server router.
- Relaxed interop mode, per-message security settings and revocation settings (OCSP modes, static CRLs, stapled responses).
- Features `crypto`, `client`, `server`, `compression`, `trace`, `async-ocsp`, `dns`, `testing`, `interop-strict`, `interop-relaxed`, `prometheus`, `opentelemetry`.
- Test support moved to the dev-only `asx-rs-testkit` crate.

Every 0.15 name and its replacement: [migration guide](https://github.com/hupe1980/asx/blob/v0.24.0/site/content/docs/migration.md).

## 0.15.0 and earlier

Published as `asx-rs`; see the
[changelog at v0.24.0](https://github.com/hupe1980/asx/blob/v0.24.0/CHANGELOG.md#0150--2026-09-20).

## SemVer policy

Before 1.0, a **minor** version (`0.x` → `0.x+1`) is the breaking one.

| Change | Version |
|---|---|
| Breaking API change | minor |
| Bytes on the wire, or what is accepted from it, even if the API is unchanged | minor |
| A tightened security default | minor |
| New API, bug fix, documentation, performance | patch |

`asx = "0.26"` receives patches only. Read the wire / crypto entries before
moving to the next minor version.

`test-util` (`asx::testkit`) is exempt: it is for tests, and its API may change
in any release.
