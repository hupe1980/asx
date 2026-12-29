//! Outbound encryption: `EnvelopedData` with AES-CBC, or `AuthEnvelopedData`
//! (RFC 5083) with AES-GCM (RFC 5084) and an RSAES-OAEP recipient (RFC 8017,
//! parameters per RFC 4055 §4.1), which RzÜ 1.11 Kap. 5.3 fixes for German
//! energy-market AS2.
//!
//! The result is the DER `ContentInfo`: AS2 sends it as the HTTP body as it
//! is, without a transfer encoding (RFC 4130 §5.2.1).
//!
//! The `openssl` crate cannot set OAEP on a CMS recipient without FFI, and
//! `cms` 0.2 has no `AuthEnvelopedData` type: the structure is assembled
//! here from the `cms` building blocks, the primitives are OpenSSL's.

use super::mime::Outgoing;
use crate::core::{AsxError, ErrorCode, ErrorContext};
use crate::crypto::cms_alg::{
    AES128_GCM, GcmParams, Hash, ID_AUTH_ENVELOPED_DATA, ID_DATA, KeyTransport,
};
use cms::cert::IssuerAndSerialNumber;
use cms::cert::x509::attr::Attributes;
use cms::cert::x509::spki::AlgorithmIdentifierOwned;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{
    EncryptedContentInfo, KeyTransRecipientInfo, OriginatorInfo, RecipientIdentifier,
    RecipientInfo, RecipientInfos,
};
use der::asn1::{OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use zeroize::Zeroizing;

/// How an outbound message is encrypted; the profile decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmimeCipher {
    /// AES-256-CBC `EnvelopedData` under RSAES-PKCS1-v1_5 (`Profile::as2()`).
    Aes256Cbc,
    /// AES-128-GCM `AuthEnvelopedData` under RSAES-OAEP SHA-256
    /// (`Profile::bdew_as2()`, RzÜ 1.11 Kap. 5.3).
    Aes128Gcm,
}

/// Encrypt `entity` (the signed MIME entity) to `recipient`.
pub(crate) fn encrypt(
    entity: &[u8],
    recipient: &openssl::x509::X509Ref,
    cipher: SmimeCipher,
) -> crate::core::Result<Outgoing> {
    let (algorithm, key_transport, smime_type) = match cipher {
        SmimeCipher::Aes256Cbc => ("aes256-cbc", "rsa", "enveloped-data"),
        SmimeCipher::Aes128Gcm => ("aes128-gcm", "rsa-oaep", "authEnveloped-data"),
    };
    let span = tracing::debug_span!(target: "asx", "asx.encrypt", algorithm, key_transport);
    let der = span
        .in_scope(|| match cipher {
            SmimeCipher::Aes256Cbc => seal_cbc(entity, recipient).map_err(|e| e.to_string()),
            SmimeCipher::Aes128Gcm => seal(entity, recipient),
        })
        .map_err(|detail| {
            AsxError::new(
                ErrorCode::SecurityVerificationFailed,
                format!("the message could not be encrypted: {detail}"),
                ErrorContext::new("as2_smime_encrypt"),
            )
        })?;
    Ok(Outgoing {
        content_type: format!(
            "application/pkcs7-mime; smime-type={smime_type}; name=\"smime.p7m\""
        ),
        body: der,
    })
}

fn seal_cbc(
    entity: &[u8],
    recipient: &openssl::x509::X509Ref,
) -> Result<Vec<u8>, openssl::error::ErrorStack> {
    let mut recipients = openssl::stack::Stack::new()?;
    recipients.push(recipient.to_owned())?;
    openssl::pkcs7::Pkcs7::encrypt(
        &recipients,
        entity,
        openssl::symm::Cipher::aes_256_cbc(),
        openssl::pkcs7::Pkcs7Flags::BINARY,
    )?
    .to_der()
}

/// `AuthEnvelopedData` (RFC 5083 §2.1).
#[derive(der::Sequence)]
pub(crate) struct AuthEnvelopedData {
    pub(crate) version: CmsVersion,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) originator_info: Option<OriginatorInfo>,
    pub(crate) recip_infos: RecipientInfos,
    pub(crate) auth_encrypted_content: EncryptedContentInfo,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) auth_attrs: Option<Attributes>,
    pub(crate) mac: OctetString,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) unauth_attrs: Option<Attributes>,
}

/// GCM tag length: 16 octets, stated explicitly (the RFC 5084 default is 12).
pub(crate) const TAG_LEN: usize = 16;
/// RFC 5084 §3.2: "the nonce length is 12 octets" is recommended.
const NONCE_LEN: usize = 12;

/// Seal `entity` (the signed MIME entity) for `recipient`: a fresh
/// AES-128 key and nonce, the key under RSAES-OAEP SHA-256. Returns the DER
/// `ContentInfo`.
pub(crate) fn seal(entity: &[u8], recipient: &openssl::x509::X509Ref) -> Result<Vec<u8>, String> {
    seal_oaep(entity, recipient, Hash::Sha256)
}

/// [`seal`] with the OAEP hash (and MGF1 hash) `oaep`.
pub(crate) fn seal_oaep(
    entity: &[u8],
    recipient: &openssl::x509::X509Ref,
    oaep: Hash,
) -> Result<Vec<u8>, String> {
    let fail = |what: &str, err: &dyn std::fmt::Display| format!("{what}: {err}");
    let mut cek = Zeroizing::new([0u8; 16]);
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(cek.as_mut()).map_err(|e| fail("random key", &e))?;
    getrandom::fill(&mut nonce).map_err(|e| fail("random nonce", &e))?;

    let mut tag = [0u8; TAG_LEN];
    let ciphertext = openssl::symm::encrypt_aead(
        openssl::symm::Cipher::aes_128_gcm(),
        cek.as_ref(),
        Some(&nonce),
        &[],
        entity,
        &mut tag,
    )
    .map_err(|e| fail("AES-GCM", &e))?;

    let public = recipient
        .public_key()
        .map_err(|e| fail("recipient key", &e))?;
    let mut encrypter =
        openssl::encrypt::Encrypter::new(&public).map_err(|e| fail("RSAES-OAEP", &e))?;
    encrypter
        .set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)
        .and_then(|()| encrypter.set_rsa_oaep_md(oaep.md()))
        .and_then(|()| encrypter.set_rsa_mgf1_md(oaep.md()))
        .map_err(|e| fail("RSAES-OAEP", &e))?;
    let mut wrapped = vec![
        0u8;
        encrypter
            .encrypt_len(cek.as_ref())
            .map_err(|e| fail("RSAES-OAEP", &e))?
    ];
    let len = encrypter
        .encrypt(cek.as_ref(), &mut wrapped)
        .map_err(|e| fail("RSAES-OAEP", &e))?;
    wrapped.truncate(len);

    assemble(recipient, oaep, wrapped, &nonce, ciphertext, &tag)
        .map_err(|e| fail("AuthEnvelopedData", &e))
}

fn assemble(
    recipient: &openssl::x509::X509Ref,
    oaep: Hash,
    wrapped: Vec<u8>,
    nonce: &[u8],
    ciphertext: Vec<u8>,
    tag: &[u8],
) -> Result<Vec<u8>, der::Error> {
    let cert = cms::cert::x509::Certificate::from_der(
        &recipient.to_der().map_err(|_| der::ErrorKind::Failed)?,
    )?;
    let ktri = KeyTransRecipientInfo {
        // RFC 5652 §6.2.1: version 0 with issuerAndSerialNumber.
        version: CmsVersion::V0,
        rid: RecipientIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate.issuer.clone(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        }),
        key_enc_alg: KeyTransport::oaep_identifier(oaep)?,
        enc_key: OctetString::new(wrapped)?,
    };
    let params = GcmParams {
        nonce: OctetString::new(nonce)?,
        icv_len: TAG_LEN as u8,
    };
    let data = AuthEnvelopedData {
        version: CmsVersion::V0,
        originator_info: None,
        recip_infos: RecipientInfos(SetOfVec::try_from(vec![RecipientInfo::Ktri(ktri)])?),
        auth_encrypted_content: EncryptedContentInfo {
            content_type: ID_DATA,
            content_enc_alg: AlgorithmIdentifierOwned {
                oid: AES128_GCM,
                parameters: Some(Any::from_der(&params.to_der()?)?),
            },
            encrypted_content: Some(OctetString::new(ciphertext)?),
        },
        auth_attrs: None,
        mac: OctetString::new(tag)?,
        unauth_attrs: None,
    };
    ContentInfo {
        content_type: ID_AUTH_ENVELOPED_DATA,
        content: Any::encode_from(&data)?,
    }
    .to_der()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsa_pair(
        bits: u32,
    ) -> (
        openssl::x509::X509,
        openssl::pkey::PKey<openssl::pkey::Private>,
    ) {
        use openssl::asn1::Asn1Time;
        use openssl::x509::{X509, X509NameBuilder};
        let key =
            openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(bits).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "seal").unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        (b.build(), key)
    }

    /// OpenSSL's CMS code opens what we seal, with either cipher, from the
    /// DER body the HTTP message carries (RFC 4130 §5.2.1).
    #[test]
    fn openssl_opens_the_sealed_entity() {
        let (cert, key) = rsa_pair(3072);
        let entity = b"Content-Type: application/edifact\r\n\r\nUNA:+.? '";
        for (cipher, smime_type) in [
            (SmimeCipher::Aes256Cbc, "smime-type=enveloped-data"),
            (SmimeCipher::Aes128Gcm, "smime-type=authEnveloped-data"),
        ] {
            let sealed = encrypt(entity, &cert, cipher).unwrap();
            assert!(sealed.content_type.contains(smime_type));
            let cms = openssl::cms::CmsContentInfo::from_der(&sealed.body).unwrap();
            assert_eq!(cms.decrypt_without_cert_check(&key).unwrap(), entity);
        }
    }

    /// A fresh key and nonce per message.
    #[test]
    fn every_seal_has_a_fresh_key_and_nonce() {
        let (cert, _) = rsa_pair(2048);
        let a = seal(b"Content-Type: text/plain\r\n\r\nx", &cert).unwrap();
        let b = seal(b"Content-Type: text/plain\r\n\r\nx", &cert).unwrap();
        assert_ne!(a, b);
    }
}
