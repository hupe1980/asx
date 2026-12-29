+++
title = "Keys and certificates"
description = "Use in-memory, HSM or KMS keys for AS2 and AS4, roll signing and decryption keys over, and configure the mTLS identity."

[extra]
seo_title = "AS2 and AS4 keys: HSM, KMS, rollover and mTLS"
+++

The library does everything around a private-key operation (XMLDSig and CMS
structures, ConcatKDF, key unwrap, content decryption). The key only signs
prepared bytes or performs one
[`KeyOp`](https://docs.rs/asx/latest/asx/enum.KeyOp.html), so it can live
in an HSM or KMS.

## Certificates

`Certificate::from_pem` and `from_der` parse exactly one certificate.
`not_after()` tells when to renew it, `sha256()` is the fingerprint to compare
with a partner over another channel. `Debug` prints subject, issuer, serial
and fingerprint; equality and hashing compare the DER (`der()`).

`Certificate::same_key(&other)` compares the certified public keys by value
(OpenSSL `EVP_PKEY_eq`): one key with a compressed or uncompressed point, or a
named or explicit curve, is one key. `build()` and inbound key selection use
the same comparison.

## `KeyPair`: keys in memory

```rust
use asx::{KeyPair, LocalParty};
use std::fs::read;

fn local_party() -> Result<LocalParty, Box<dyn std::error::Error>> {
    // chain: leaf first, then intermediates. key: PKCS#8, SEC1 or PKCS#1.
    let sig = KeyPair::from_pem(&read("sig.crt")?, &read("sig.key")?)?;
    let enc = KeyPair::from_pem(&read("enc.crt")?, &read("enc.key")?)?;
    let tls = KeyPair::from_pem(&read("tls.crt")?, &read("tls.key")?)?;
    Ok(LocalParty::new("9900000000001")
        .party_type("urn:oasis:names:tc:ebcore:partyid-type:unregistered:BDEW")
        .signer(sig)
        .decrypter(enc)
        .tls_identity(tls))
}
```

`from_pem` refuses a key that does not match the leaf. A `KeyPair` is both
`Signer` and `Decrypter`, zeroizes its key on drop and `Debug`-prints only the
certificate. BDEW requires three different BrainpoolP256r1 key pairs for
signing, decryption and TLS (B Kap. 2.3.4.4).

## HSM and KMS: implementing `Signer` and `Decrypter`

Both traits are object-safe and async, returning a
[`BoxFuture`](https://docs.rs/asx/latest/asx/type.BoxFuture.html).

| Trait | Method | Contract |
|---|---|---|
| `Signer` | `certificate_chain()` | leaf first; BDEW emits the chain in its `#X509PKIPathv1` token |
| `Signer` | `sign(algorithm, message)` | sign the **unhashed** `message`. `SignatureAlgorithm::RsaSha256`: PKCS #1 v1.5 signature octets. `SignatureAlgorithm::EcdsaSha256`: an ASN.1 DER `ECDSA-Sig-Value` (what HSMs and KMS return); the library converts it to XMLDSig 1.1 `r ‖ s`; any other encoding fails signing. `SignatureAlgorithm::RsaPssSha256` (`bdew_as2()`): RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-octet salt |
| `Decrypter` | `certificate()` | identifies the key for inbound key-reference matching (SKI, BST, issuer-serial) |
| `Decrypter` | `decrypt(op)` | `KeyOp::RsaOaep(wrapped)`: RSA-OAEP with SHA-256, MGF1-SHA-256, empty label; return the content key. `KeyOp::RsaOaepSha512(wrapped)` (AS2): the same with SHA-512. `KeyOp::RsaPkcs1v15(wrapped)`: RSAES-PKCS1-v1_5 (CMS, AS2); return the content key and do not distinguish padding failures. `KeyOp::Ecdh(peer_spki_der)`: ECDH with the originator's ephemeral public key (SubjectPublicKeyInfo DER); return the shared secret Z |

Both enums are `#[non_exhaustive]`: return an error for an operation your key
cannot perform.

```rust
use asx::{BoxFuture, Certificate, DecryptError, Decrypter, KeyOp, SignatureAlgorithm, Signer};
use zeroize::Zeroizing;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A key held by a KMS. `key_id` names it there; the chain is exported once.
#[derive(Debug)]
struct KmsKey {
    key_id: String,
    chain: Vec<Certificate>,
}

impl Signer for KmsKey {
    fn certificate_chain(&self) -> &[Certificate] {
        &self.chain
    }

    fn sign<'a>(&'a self, algorithm: SignatureAlgorithm, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, BoxError>> {
        Box::pin(async move {
            let kms_algorithm = match algorithm {
                SignatureAlgorithm::EcdsaSha256 => "ECDSA_SHA_256", // returns DER
                SignatureAlgorithm::RsaSha256 => "RSASSA_PKCS1_V1_5_SHA_256",
                _ => return Err("unsupported signature algorithm".into()),
            };
            kms_sign(&self.key_id, kms_algorithm, message).await
        })
    }
}

impl Decrypter for KmsKey {
    fn certificate(&self) -> &Certificate {
        &self.chain[0]
    }

    fn decrypt<'a>(&'a self, op: KeyOp<'a>) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, DecryptError>> {
        Box::pin(async move {
            match op {
                KeyOp::Ecdh(peer_spki_der) => kms_derive_shared_secret(&self.key_id, peer_spki_der).await,
                KeyOp::RsaOaep(wrapped) => kms_decrypt(&self.key_id, "RSAES_OAEP_SHA_256", wrapped).await,
                _ => Err(DecryptError::Failed("unsupported key operation".into())),
            }
        })
    }
}

// Your KMS client goes here.
async fn kms_sign(_key: &str, _alg: &str, _msg: &[u8]) -> Result<Vec<u8>, BoxError> {
    Err("not connected".into())
}
async fn kms_decrypt(_key: &str, _alg: &str, _wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
    // A timeout or a throttled call. "Invalid ciphertext" is `Failed`.
    Err(DecryptError::Unavailable("not connected".into()))
}
async fn kms_derive_shared_secret(_key: &str, _peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
    Err(DecryptError::Unavailable("not connected".into()))
}
```

Expect one `sign` per outbound message, receipt or MDN, and one `decrypt` per
inbound encrypted message, only after the sender authenticated and the key
reference selected this key. For tests, `asx::testkit::keys::CountingKeys`
counts operations, and its `fail()` simulates an outage.

`DecryptError` decides what the sender does next:

| Your key store | Return | The sender |
|---|---|---|
| refused the ciphertext or the operation | `Failed` | gets the same decryption failure as for a wrong key and stops |
| timed out, throttled, lost its credentials | `Unavailable` | gets HTTP 500 and sends the message again |

Never report a padding or ciphertext error as `Unavailable`: the difference
would tell a sender about the plaintext. A failed `sign` is always an outage:
on receive the sender gets HTTP 500, on send you get `ErrorKind::Backend`.

## Key rollover

- **Your decryption key.** Configure the old and the new key with
  `LocalParty::decrypter` until every partner encrypts to the new certificate
  (RzÜ AS4 2.6 Kap. 5.3). The message's key reference (SKI, BST or
  issuer-serial; in AS2 the CMS recipient) selects the key; a reference naming
  no key, or several, is refused without trying any.
- **A renewal** (a new certificate over the same key): configure both; they
  act as one key. `Profile::bdew()` refuses it (CP SM-PKI §4.5).
- `build()` refuses one certificate configured twice and one subject key
  identifier over different keys, naming both decrypters.
- **Your signing key.** Exactly one signer (a second is refused). Partners pin
  your certificate, so send them the new one first.
- **A partner's signing key.** Call `Partner::signing_cert` for old and new.
- **A partner's encryption key.** Replace `Partner::encryption_cert`.

Rebuilding a client is cheap: build a new one and swap the shared value.

## The mTLS identity

`LocalParty::tls_identity(KeyPair)` is the client certificate the built-in
HTTP client presents when a server asks for one. It is loaded at `build()`:
a key the linked OpenSSL cannot use, or one that does not match its
certificate, is `ErrorKind::Config`.

Under `Profile::bdew()` it is required with the built-in client (BDEW
AS4-Profil 1.2 Kap. 2.2.6.1), must be an EC key of its own (Kap. 2.3.4.4), and its
certificate carries the MP-ID in the OU and your AS4 address as its one URI
subjectAltName, like the signing and decryption certificates (RzÜ AS4 2.6
Kap. 1.3, 5.2).

Inbound TLS terminates in front of the `Inbound` service; the library has no
listener. Under BDEW that terminator must speak BSI TR-03116-3 with Brainpool
and require a client certificate verified against the SM-PKI root.
