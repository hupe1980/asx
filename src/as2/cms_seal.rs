//! Outbound `AuthEnvelopedData` (RFC 5083) with AES-GCM (RFC 5084) and an
//! RSAES-OAEP recipient (RFC 8017, parameters per RFC 4055 §4.1): the
//! encryption RzÜ 1.11 Kap. 5.3 fixes for German energy-market AS2.
//!
//! The `openssl` crate cannot set OAEP on a CMS recipient without FFI, and
//! `cms` 0.2 has no `AuthEnvelopedData` type: the structure is assembled
//! here from the `cms` building blocks, the primitives are OpenSSL's.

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
/// AES-128 key and nonce, the key under RSAES-OAEP SHA-256. Returns the
/// S/MIME entity, laid out as `openssl cms -encrypt` writes it.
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

    let der = assemble(recipient, oaep, wrapped, &nonce, ciphertext, &tag)
        .map_err(|e| fail("AuthEnvelopedData", &e))?;
    Ok(smime_entity(&der))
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

/// The S/MIME entity `openssl cms -encrypt` writes for `AuthEnvelopedData`
/// (RFC 8551 §3.2.2 `smime-type=authEnveloped-data`).
fn smime_entity(der: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let mut out = format!(
        "MIME-Version: 1.0\nContent-Disposition: attachment; filename=\"smime.p7m\"\n\
         Content-Type: {CONTENT_TYPE}\nContent-Transfer-Encoding: base64\n\n"
    )
    .into_bytes();
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    for line in encoded.as_bytes().chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.push(b'\n');
    out
}

/// The HTTP and MIME `Content-Type` of an `AuthEnvelopedData` entity.
pub(crate) const CONTENT_TYPE: &str =
    "application/pkcs7-mime; smime-type=authEnveloped-data; name=\"smime.p7m\"";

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

    /// OpenSSL's CMS code opens what we seal: AuthEnvelopedData, OAEP-256,
    /// AES-128-GCM, a 16-octet tag.
    #[test]
    fn openssl_opens_the_sealed_entity() {
        let (cert, key) = rsa_pair(3072);
        let entity = b"Content-Type: application/edifact\r\n\r\nUNA:+.? '";
        let sealed = seal(entity, &cert).unwrap();
        let text = String::from_utf8(sealed.clone()).unwrap();
        assert!(text.contains("smime-type=authEnveloped-data"));
        let cms = openssl::cms::CmsContentInfo::smime_read_cms(&sealed).unwrap();
        let plain = cms.decrypt_without_cert_check(&key).unwrap();
        let _ = cert;
        assert_eq!(plain, entity);
    }

    /// SR-004: a fresh key and nonce per message.
    #[test]
    fn every_seal_has_a_fresh_key_and_nonce() {
        let (cert, _) = rsa_pair(2048);
        let a = seal(b"Content-Type: text/plain\r\n\r\nx", &cert).unwrap();
        let b = seal(b"Content-Type: text/plain\r\n\r\nx", &cert).unwrap();
        assert_ne!(a, b);
    }
}
