+++
title = "Profiles"
description = "What each network preset fixes for BDEW, Peppol, eDelivery, ENTSOG and AS2, partner quirks, and what build() refuses."
aliases = ["/docs/interop/"]

[extra]
seo_title = "AS4 and AS2 profiles: BDEW, Peppol, eDelivery, ENTSOG"
+++

A [`Profile`](https://docs.rs/asx/latest/asx/struct.Profile.html) is the
only source of security and wire settings. It is opaque, has no `Default` and
no method that loosens a value: pick the preset your network publishes.

## Choosing a preset

| Network | Preset | Protocol |
|---|---|---|
| German energy market (MaKo): BDEW AS4-Profil 1.2 with *Regelungen zum Übertragungsweg AS4* 2.6 | `Profile::bdew()` | AS4 |
| Peppol AS4 Profile 2.0.3 | `Profile::peppol()` | AS4 |
| eDelivery AS4 1.16 Common Profile | `Profile::edelivery()` | AS4 |
| ENTSOG AS4 Usage Profile 3.6 | `Profile::entsog()` | AS4 |
| German energy market (MaKo, Redispatch 2.0) over AS2: *Regelungen zum Übertragungsweg* 1.11, binding from 01.04.2027 | `Profile::bdew_as2()` | AS2 |
| AS2 (RFC 4130) | `Profile::as2()` | AS2 |

`build()` refuses an AS2 preset on `As4::builder` and vice versa.

## What each preset fixes

Sources: **B** BDEW AS4-Profil 1.2 (01.04.2026); **RzÜ** Regelungen zum
Übertragungsweg AS4 2.6; **TR** BSI TR-03116-3; **P** Peppol AS4 Profile
2.0.3; **E** eDelivery AS4 1.16; **G4** ENTSOG AS4 Usage Profile 4.0;
**G-FAQ** ENTSOG AS4 FAQ 2025 §2.4 (rows citing G4 hold for 3.6 too); **AS4** OASIS AS4 Profile 1.0;
**R4130** RFC 4130; **RzÜ 1.11** Regelungen zum Übertragungsweg 1.11; **TR-4** BSI
TR-03116-4 (2025). Each preset's rustdoc carries the same table.

### AS4 presets

| Setting | `bdew()` | `peppol()` | `edelivery()` | `entsog()` |
|---|---|---|---|---|
| MEP | One-Way/Push, receipts and errors synchronous (B Kap. 2.2.1, 2.2.2, 2.2.4, 2.2.5) | One-Way/Push (P §4.1) | One-Way/Push and Two-Way/Push-and-Push (`in_reply_to`), signed receipt synchronous (E §3.2.1, §3.3.2, §3.4.2) | One-Way/Push (G4 §2.2.1–2.2.2) |
| Packaging | SwA, one MIME part per payload, empty Body, part type `application/octet-stream` (B Kap. 2.2.3.2) | attachments only (P §4.10) | SwA (E §3.2.3) | SwA (G4 §2.2.3) |
| Compression | gzip, always (B Kap. 2.2.3.3 "MUSS") | gzip (P §4.10) | gzip (E §3.3.1 "SHOULD compress") | gzip, always (3.6 "Mandatory", G-FAQ §2.4) |
| File name (`Payload::named`) | allowed (BDEW file names) | **refused** (P §4.10 "SHALL NOT be used") | allowed | allowed |
| Signature | `ecdsa-sha256` on BrainpoolP256r1, SHA-256 digests (B Kap. 2.2.6.2.1; TR §9.1) | `rsa-sha256`, RSA ≥ 2048 (P §3 → E §3.2.6) | `rsa-sha256`, RSA ≥ 2048 (E §3.2.6) | `rsa-sha256`, RSA ≥ 2048 (G-FAQ §2.4 on §2.2.6.2) |
| Signing token | BST `#X509PKIPathv1` with the chain (B Kap. 2.2.6.2.1) | BST `#X509v3` (P §4.7); inbound, any other signer reference is refused (`EBMS:0103`) | BST `#X509v3` (E §3.2.6) | BST `#X509v3` |
| Key transport | ECDH-ES + ConcatKDF (SHA-256) + `kw-aes128` (B Kap. 2.2.6.2.2; TR §9.2) | RSA-OAEP, MGF1-SHA-256, SHA-256 (E §3.2.6) | RSA-OAEP, MGF1-SHA-256, SHA-256 (E §3.2.6) | RSA-OAEP (G-FAQ §2.4 on §2.2.6.3) |
| Recipient reference | `X509SKI` (B Kap. 2.2.6.2.2, 2.3.4.3) | BST `#X509v3` (P §4.7) | BST (E §3.2.6) | BST |
| Keys | separate EC BrainpoolP256r1 pairs for signing, encryption and TLS (B Kap. 2.3.4.4), compared by key, not by certificate, for the local triple and the partner's signing and encryption certificates; each certificate carries the MP-ID in the OU and the AS4 address as its one URI subjectAltName (RzÜ AS4 2.6 Kap. 5.2) | one AP certificate for both (P §4.7) | not required to differ | not required to differ |
| Decryption keys | one certificate per key: a renewal is refused (CP SM-PKI §4.5); a rollover runs the old and the new key side by side (RzÜ AS4 2.6 Kap. 5.3) | a renewal (two certificates over one key) acts as one key | as Peppol | as Peppol |
| Endpoint | taken from the encryption certificate's URI subjectAltName (RzÜ AS4 2.6 Kap. 2); a DNS name (Kap. 3, SNI) | set on the `Partner` (or from the SMP) | set on the `Partner` | set on the `Partner` |
| Transport | mutual TLS, BSI TR-03116-3 §4: TLS ≥ 1.2, ECDHE-ECDSA suites, Brainpool groups, the SM-PKI root as the only TLS trust, server chain CRL-checked (B Kap. 2.2.6.1, 2.3.7) | TLS ≥ 1.2, platform roots | TLS ≥ 1.2, platform roots | TLS ≥ 1.2, platform roots |
| Party id | the 13-digit MP-ID; type one of `urn:oasis:names:tc:ebcore:partyid-type:iso6523:0088`, `…:unregistered:BDEW`, `…:unregistered:DVGW`, `…:unregistered:BAHN` (B Kap. 2.3.1.1) | fixed type `urn:fdc:peppol.eu:2017:identifiers:ap`; id = the AP certificate's CN (P §4.5) | caller-set (E §3.4.1) | your EIC; fixed type `http://www.entsoe.eu/eic-codes/eic-party-codes-x` (G4 §2.3.1.1) |
| Service | one of `https://www.bdew.de/as4/communication/services/{MP,FP,RD,KW,SO}` (B Kap. 2.3.1.2.1) | the process id (P §4.6) | caller-set, required, with `service_type` if it is no URI (E §3.4.4) | caller-set, required; an EDIG@S code such as `A06` gets the type `http://edigas.org/service` (G4 §2.3.1.2.1) |
| Action | fixed `http://docs.oasis-open.org/ebxml-msg/as4/200902/action` (B Kap. 2.3.1.2.2) | the document type id (P §4.6) | caller-set (E §3.4.4) | caller-set |
| Roles | fixed initiator / responder (B Kap. 2.3.1.2.3) | fixed, same (P §4.5) | default, same; `roles` sets others (E §3.4.4) | default, same; `roles` sets others, such as `ZSH` and `ZSO` (G4 §2.3.1.2.3) |
| ConversationId | always empty; setting one fails (B Kap. 2.3.1.2.4) | caller-set | caller-set | always empty; setting one fails (G4 §2.3.1.3) |
| AgreementRef | `https://www.bdew.de/as4/communication/agreement`, no `pmode`/`type` (B Kap. 2.3.2) | `urn:fdc:peppol.eu:2017:agreements:tia:ap_provider` (P §4.3) | `Partner::agreement`, optional (E §3.2.2) | `Partner::agreement`, required (G4 §2.3.2) |
| Message properties | none | `originalSender`, `finalRecipient` from the envelope, no others (P §4.5) | `four_corner`, `property`, `typed_property` (E §3.2.2, §4.1.2) | `property`, `typed_property` |
| Who may send to you | any sender whose verified certificate chains to an anchor, carries the claimed MP-ID as the subject's OU and exactly one URI subjectAltName and, for a configured partner, does not certify its encryption key, plus the pins of a configured partner (B Kap. 2.3.2, 2.3.4.4; RzÜ AS4 2.6 Kap. 5.2) | any AP whose certificate chains to an anchor and whose CN equals `eb:From/PartyId`, plus pins (P §4.5, §4.7) | configured partners with pinned certificates only | configured partners with pinned certificates only |
| Test service | ebMS3 test service (B Kap. 2.3.6); the Fahrplan test FP + test action, payload-less (4ÜNB Fahrplan 2.3 §4.3.1, §5.3); both receipted, never delivered | as eDelivery | ebMS3 test service, receipted, never delivered (E §3.2.4, §3.4.3) | as eDelivery |
| Path switch | requestSwitch / confirmSwitch, payload-less (B Kap. 2.2.8, 2.3.7) | — | — | — |

Common to all four: sign, then encrypt, `eb:Messaging` never encrypted
(B Kap. 2.2.6.2; E §3.2.6; AS4 §5.1.6); content encryption `aes128-gcm`
(B Kap. 2.2.6.2.2; E §3.2.6); uncompressed inbound accepted (E §3.3.1); duplicate
detection required (B Kap. 2.2.5; E §3.3.2; AS4 §3.2); size ceiling 256 MiB.

**Revocation** of every non-anchor certificate in the path of a verified signer
(inbound senders, receipt and MDN signers) and of the certificate you encrypt
to, per preset. The mechanics are on
the [security page](@/docs/security.md#revocation).

| | BDEW | Peppol, eDelivery, ENTSOG, AS2 |
|---|---|---|
| Sources | CRL distribution point only, HTTP or LDAP (the SM-PKI has no OCSP, CP §4.9) | CRL-DP, then OCSP from the AIA |
| CRL without `nextUpdate` | refused (TR-03109-4 Anhang B) | valid 24 h after the fetch |
| Refetch | after 24 h, in the background (CP Tabelle 10) | same |
| CRL not obtainable | last known CRL used for 72 h after its last successful fetch, then the CA and everything below it is refused (RzÜ AS4 2.6 Kap. 5.4) | OCSP decides; neither → refused |
| CRL past `nextUpdate`, no newer | CA refused at once (RzÜ AS4 2.6 Kap. 5.4) | OCSP decides |
| No CDP and no OCSP responder | refused (TR Anhang A item 10) | Peppol: refused; others: accepted, recorded (`reason=no_source`) |

Under BDEW, pass the SM-PKI Root-CA CRL signer to `Builder::crl_signer`
(TR-03109-4 §4.2.1). Revoked from either source is final. A refusal is
`EBMS:0101` / `authentication-failed` inbound and `Indeterminate` for a
receipt or MDN signer. For the certificate you encrypt to, revoked is `Config`
and an unknown status `Transport`; nothing is sent.

**Peppol trust and MLS**: the anchor is the shipped G3 access point CA
(`peppol::ap_anchor`); `peppol::mls` resolves the Message Level Status answer
(see [AS4](@/docs/as4.md#message-level-status)).

**Not supported**: the ENTSOG ebCore Agreement Update.

### `as2()`

| Setting | Value |
|---|---|
| Outbound | signed (RSA PKCS#1 v1.5 or ECDSA, SHA-256; RFC 5751/5754) and encrypted (AES-256-CBC `EnvelopedData`, RSA PKCS#1 v1.5 key transport), not compressed (R4130 §2.4) |
| Inbound algorithms | any SHA-2 signature (RSA PKCS#1 v1.5, RSASSA-PSS, ECDSA); AES-CBC `EnvelopedData` or AES-GCM `AuthEnvelopedData`; RSA PKCS#1 v1.5, RSAES-OAEP (SHA-256/512) or ECDH key management. SHA-1 is refused: `insufficient-message-security` |
| MDN request | synchronous unless `send_async_mdn`, signed, `signed-receipt-micalg=sha-256` (R4130 §7.3) |
| MDN verification | signed by a pinned partner certificate (absent only with `Quirk::UnsignedMdn`); `Original-Message-ID` = the sent id; MIC = the computed MIC; disposition `processed`, warnings allowed (R4130 §7.3.1, §7.4.3, §7.5) |
| Inbound | must be signed and encrypted, else `processed/error: insufficient-message-security` (R4130 §7.5.3); compressed accepted |
| Decryption keys | selected by the CMS recipient (issuer and serial or SKI); a renewal (two certificates over one key) acts as one key; two matching recipient infos are refused |
| MDN sent | signed with SHA-256; the MIC uses the first supported algorithm of `signed-receipt-micalg`, else the digest of the message's signature (R4130 §7.3, §7.4.3) |
| Inbound duplicates | `(AS2-From, Message-ID)` claimed; a duplicate is answered `processed/warning: duplicate-document` (R4130 §9.3, §7.5.6) |
| Inbound asynchronous-MDN request | answered synchronously |
| Senders | configured partners with pinned certificates |
| Signer key | RSA ≥ 2048 or EC P-256/P-384 |

### `bdew_as2()`

| Setting | Value |
|---|---|
| Signature | RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32, the MDN too (RzÜ 1.11 Kap. 5.3; RFC 4056) |
| Encryption | AES-128-GCM `AuthEnvelopedData`, `smime-type=authEnveloped-data` (RFC 5083/5084); key transport RSAES-OAEP SHA-256 (Kap. 5.3; RFC 8017) |
| Inbound algorithms | RSASSA-PSS (SHA-256/512) or ECDSA; AES-GCM; RSAES-OAEP (SHA-256/512) or ECDH with the X9.63 KDF and AES key wrap (Kap. 5.3: ECC is received, never sent). Anything else is `insufficient-message-security`, an encryption algorithm before any key is used |
| Keys | RSA ≥ 3072; a decrypter may also be EC (brainpoolP256/384/512r1, P-256/384/521) for ECDH; a partner may sign with ECDSA (Kap. 5.3, TR-4 Kap. 4) |
| Certificates | every RSA certificate, local and partner, signed with RSASSA-PSS; one certificate signs and decrypts („Kombizertifikat"): the signing certificate is also a decryption certificate, the partner's encryption certificate one of its signing certificates (Kap. 5.2, 7.2) |
| AS2-ID | the 13-digit MP-ID, local and partner (Kap. 7.1.1) |
| Endpoint and TLS | `https` on port 443; the built-in client: TLS 1.2/1.3, ECDHE with AES-GCM, Brainpool groups first, the platform's roots (Kap. 7.4; TR-4 Kap. 2) |
| MDN | requested synchronous and signed (`signed-receipt-protocol=required`), MIC SHA-256; `send_async_mdn` is refused (Kap. 7.5) |
| Senders | configured partners with pinned certificates |

## Tightening

`max_message_bytes` lowers the inbound and outbound size limit. Zero or a
value above the preset's ceiling is refused by `build()`, never clamped.

```rust
use asx::Profile;

fn bdew_with_a_64_mib_limit() -> Profile {
    Profile::bdew().max_message_bytes(64 << 20)
}
```

An inbound body above the limit gets HTTP 413 before parsing. Timeouts and
rate limits are tower layers on the route (for example
`tower_http::timeout::RequestBodyTimeoutLayer`).

## Partners and quirks

A [`Quirk`](https://docs.rs/asx/latest/asx/enum.Quirk.html) tolerates one
**absent** element from one partner, never a wrong value. Every acceptance it
enables is recorded in the audit record's `quirks`; a quirk of the other
protocol is refused by `build()`.

| Quirk | Protocol | Tolerates | Still refused |
|---|---|---|---|
| `Quirk::ReceiptWithoutNonRepudiation` | AS4 | a signed receipt without `ebbp:NonRepudiationInformation` | an unsigned receipt; a receipt signed by an unpinned certificate; NRR digests that are present and differ |
| `Quirk::UnsignedMdn` | AS2 | an MDN without a signature although a signed one was requested | a signature that is present and fails; a wrong MIC or `Original-Message-ID` |

```rust
use asx::{Certificate, Partner, Quirk};

fn legacy_partner(cert: Certificate) -> Partner {
    Partner::new("legacy-ap")
        .endpoint("https://legacy.partner.example/as4")
        .signing_cert(cert.clone())
        .encryption_cert(cert)
        .quirk(Quirk::ReceiptWithoutNonRepudiation)
}
```

## What `build()` refuses

Every refusal is `ErrorKind::Config`, naming the setting and the profile
section (tested in `tests/build_rejections.rs`).

| Area | Refused |
|---|---|
| Local party | missing; no signer; no decrypter (every preset encrypts inbound); signer or decrypter key type not allowed by the profile; empty signer chain or a leaf not valid now; signer not chaining to a trust anchor; one certificate configured as two decrypters; two decrypters over different keys with one subject key identifier (refusals name both positions) |
| BDEW local party | signer, decrypter and TLS identity not on three different keys (B Kap. 2.3.4.4; compared by key, so two certificates over one key count as one); TLS identity missing with the built-in client (B Kap. 2.2.6.1) or not EC (B Kap. 2.3.4.4); a signing, decryption or TLS certificate whose OU is not the local MP-ID or which does not carry exactly one URI subjectAltName (RzÜ AS4 2.6 Kap. 5.2); party id not a 13-digit MP-ID; party type missing or not one of the four of B Kap. 2.3.1.1; two decrypters over one key (a renewal, CP SM-PKI §4.5) |
| Peppol, ENTSOG local party | a party type set (the profile fixes it) |
| Trust | no trust anchor; under Peppol, an OpenPeppol anchor that is not a G3 access point CA (the root, an SMP CA, G2), or the production and test CA together (Peppol PKI 2025) |
| Partners | endpoint not `https`, unparseable or carrying userinfo; an endpoint without an encryption certificate (except BDEW, where the path switch needs none); a registered partner without a signing certificate (eDelivery, ENTSOG, AS2); a certificate key type the profile does not allow; an expired or not-yet-valid certificate; two partners with the same (type, id); a partner id equal to the local id |
| BDEW partners | a signing certificate (current or rollover) on the encryption certificate's key (B Kap. 2.3.4.4); a signing or encryption certificate whose subject OU does not carry the partner's MP-ID, or which does not carry exactly one URI subjectAltName (RzÜ AS4 2.6 Kap. 5.2); an endpoint that is not the encryption certificate's URI (Kap. 2; compared with scheme and host case-insensitive and the default port dropped) or names an IP address (Kap. 3) |
| Peppol partners | a signing certificate whose CN is not the partner id |
| Agreements | `Partner::agreement` under `bdew()` and `peppol()` (the profile fixes it) and on AS2; an ENTSOG partner without one (G4 §2.3.2) |
| `bdew_as2()` | an RSA key below 3072 bits; an RSA certificate (local or partner) not signed with RSASSA-PSS (RzÜ 1.11 Kap. 5.2); a local or partner AS2-ID that is not a 13-digit MP-ID (Kap. 7.1.1); a partner endpoint not `https` on port 443 (Kap. 7.4); a signing certificate that is not also a decryption certificate, or a partner encryption certificate that is not one of its signing certificates (Kap. 5.2) |
| Transport | a TLS identity the linked OpenSSL cannot load or whose key does not match its certificate; a `Builder::resolve` host given twice or not a host name; a pin while a custom `HttpClient` is set |
| Other | `max_message_bytes` zero or above the ceiling; a profile of the other protocol; a quirk of the other protocol; an AS2 id that is not 1–128 printable ASCII characters (RFC 4130 §6.2); no HTTP client with `http-client` off |

`send` refuses with `Config`, before signing anything: a missing or disallowed
service; a header value the profile fixes (action, conversation id, roles,
service type, properties or a reply, per the table above); zero payloads
(except a path switch); a file name under Peppol or an unsafe one; a media
type that is not RFC 2045 `type/subtype`; a message id that is not RFC 2822
`id-left@id-right`; a part property named `MimeType` or `CompressionType`,
with an empty or whitespace name, an empty value or CR/LF, or set twice on a
payload; a part property on AS2; a partner without endpoint or encryption
certificate; a message above `max_message_bytes`. Certificate validity is
checked again at use.
