//! AS2 CMS through the key seams.
//!
//! OpenSSL's `CMS_sign`/`CMS_decrypt` need the private key in process, so the
//! two private-key steps of AS2 are done here around the public traits:
//!
//! - **Signing**: the `SignedData` is assembled with the RustCrypto `cms`/`der`
//!   types. The signed attributes (content-type, message-digest, signing-time)
//!   are DER-encoded as a `SET OF` and handed to one [`Signer::sign`]; the
//!   result is emitted as the detached `multipart/signed` entity, laid out
//!   as OpenSSL writes it.
//! - **Decryption**: the `EnvelopedData` is parsed, the one
//!   `KeyTransRecipientInfo` naming a configured decrypter's certificate (by
//!   issuer-serial or SKI) is selected — never trial decryption — and one
//!   [`Decrypter::decrypt`] unwraps the CEK. A failed unwrap continues with a
//!   random CEK, and every cause ends in the same [`DecryptionFailed`] after
//!   the content step (RFC 3218 §2.3.2).
//!
//! Outbound encryption and inbound signature verification stay on OpenSSL:
//! neither needs a private key.

use super::cms_seal::AuthEnvelopedData;
use crate::crypto::cms_alg::{
    As2Algorithms, ContentAlg, GcmParams, Hash, ID_AUTH_ENVELOPED_DATA, ID_DATA, ID_EC_PUBLIC_KEY,
    ID_ENVELOPED_DATA, ID_SHA256, ID_SIGNED_DATA, KeyAgreement, KeyTransport,
};
use crate::keys::{Certificate, Decrypter, KeyKind, KeyOp, SignatureAlgorithm, Signer};
use cms::cert::x509::Certificate as X509Certificate;
use cms::cert::x509::attr::Attribute;
use cms::cert::x509::spki::AlgorithmIdentifierOwned;
use cms::cert::x509::time::Time;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{
    EnvelopedData, KeyAgreeRecipientIdentifier, KeyAgreeRecipientInfo, OriginatorIdentifierOrKey,
    OriginatorPublicKey, RecipientIdentifier, RecipientInfo,
};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{ObjectIdentifier as Oid, OctetString, SetOfVec, UtcTime};
use der::{Any, Decode, Encode};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const ID_CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const ID_MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const ID_SIGNING_TIME: Oid = Oid::new_unwrap("1.2.840.113549.1.9.5");

// ── Signing ─────────────────────────────────────────────────────────────────

/// Why a `SignedData` could not be produced.
#[derive(Debug)]
pub(crate) enum SignError {
    /// The [`Signer`] failed (an HSM/KMS outage): `ErrorKind::Backend`.
    Signer(crate::error::BoxError),
    /// The structure around the signature could not be built (an unusable
    /// certificate or key type).
    Build(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::Signer(err) => write!(f, "the signer failed: {err}"),
            SignError::Build(detail) => write!(f, "the CMS signature could not be built: {detail}"),
        }
    }
}

impl SignError {
    /// The public error: a signer failure is `Backend` (retryable), anything
    /// else is the configured key's fault.
    pub(crate) fn into_error(self) -> crate::error::Error {
        match self {
            SignError::Signer(err) => crate::error::Error::backend("the signer failed", err),
            SignError::Build(detail) => crate::error::Error::config(format!(
                "LocalParty::signer: the CMS signature could not be built: {detail}"
            )),
        }
    }
}

fn build_err(detail: impl std::fmt::Display) -> SignError {
    SignError::Build(detail.to_string())
}

/// Everything of a `SignerInfo` except the signature.
struct Unsigned {
    algorithm: SignatureAlgorithm,
    signature_algorithm: AlgorithmIdentifierOwned,
    sid: SignerIdentifier,
    attrs: SetOfVec<Attribute>,
    attrs_der: Vec<u8>,
    certificates: Vec<X509Certificate>,
}

fn attribute(oid: Oid, value: Any) -> Result<Attribute, SignError> {
    Ok(Attribute {
        oid,
        values: SetOfVec::try_from(vec![value]).map_err(build_err)?,
    })
}

fn prepare(
    signer: &dyn Signer,
    algorithm: SignatureAlgorithm,
    entity: &[u8],
    now: SystemTime,
) -> Result<Unsigned, SignError> {
    use crate::crypto::cms_alg::{Hash, SignatureAlg};
    let chain = signer.certificate_chain();
    let leaf = chain
        .first()
        .ok_or_else(|| build_err("the signer has no certificate"))?;
    let cms = match (algorithm, leaf.key_kind()) {
        (SignatureAlgorithm::RsaSha256, KeyKind::Rsa { .. }) => {
            SignatureAlg::RsaPkcs1(Hash::Sha256)
        }
        (SignatureAlgorithm::RsaPssSha256, KeyKind::Rsa { .. }) => {
            SignatureAlg::RsaPss(Hash::Sha256)
        }
        (SignatureAlgorithm::EcdsaSha256, KeyKind::Ec { .. }) => SignatureAlg::Ecdsa(Hash::Sha256),
        (alg, kind) => {
            return Err(build_err(format!(
                "a {} key cannot make {alg:?} AS2 signatures",
                kind.describe()
            )));
        }
    };
    let signature_algorithm = cms.algorithm_identifier().map_err(build_err)?;
    let certificates = chain
        .iter()
        .map(|c| X509Certificate::from_der(c.der()).map_err(build_err))
        .collect::<Result<Vec<_>, _>>()?;
    let tbs = &certificates[0].tbs_certificate;
    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: tbs.issuer.clone(),
        serial_number: tbs.serial_number.clone(),
    });
    let digest = openssl::sha::sha256(entity);
    let seconds = now.duration_since(UNIX_EPOCH).map_err(build_err)?.as_secs();
    let signing_time = Time::UtcTime(
        UtcTime::from_unix_duration(Duration::from_secs(seconds)).map_err(build_err)?,
    );
    let attrs = SetOfVec::try_from(vec![
        attribute(
            ID_CONTENT_TYPE,
            Any::encode_from(&ID_DATA).map_err(build_err)?,
        )?,
        attribute(
            ID_SIGNING_TIME,
            Any::encode_from(&signing_time).map_err(build_err)?,
        )?,
        attribute(
            ID_MESSAGE_DIGEST,
            Any::encode_from(&OctetString::new(digest.to_vec()).map_err(build_err)?)
                .map_err(build_err)?,
        )?,
    ])
    .map_err(build_err)?;
    // RFC 5652 §5.4: the signature covers the DER `SET OF`, not the
    // `[0] IMPLICIT` form that travels in the SignerInfo.
    let attrs_der = attrs.to_der().map_err(build_err)?;
    Ok(Unsigned {
        algorithm,
        signature_algorithm,
        sid,
        attrs,
        attrs_der,
        certificates,
    })
}

fn assemble(unsigned: Unsigned, signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
    let digest_alg = AlgorithmIdentifierOwned {
        oid: ID_SHA256,
        parameters: None,
    };
    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid: unsigned.sid,
        digest_alg: digest_alg.clone(),
        signed_attrs: Some(unsigned.attrs),
        signature_algorithm: unsigned.signature_algorithm,
        signature: OctetString::new(signature).map_err(build_err)?,
        unsigned_attrs: None,
    };
    let certificates = SetOfVec::try_from(
        unsigned
            .certificates
            .into_iter()
            .map(CertificateChoices::Certificate)
            .collect::<Vec<_>>(),
    )
    .map_err(build_err)?;
    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![digest_alg]).map_err(build_err)?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent: None,
        },
        certificates: Some(CertificateSet(certificates)),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![signer_info]).map_err(build_err)?),
    };
    ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).map_err(build_err)?,
    }
    .to_der()
    .map_err(build_err)
}

/// The detached S/MIME entity, laid out octet for octet as OpenSSL's
/// `SMIME_write_PKCS7(DETACHED | BINARY)` writes it: LF line ends around the
/// parts, the entity verbatim.
fn multipart_signed(entity: &[u8], signature_der: &[u8]) -> Result<Vec<u8>, SignError> {
    use base64::Engine as _;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(build_err)?;
    let boundary: String = random.iter().map(|b| format!("{b:02X}")).collect();
    let mut out = format!(
        "MIME-Version: 1.0\nContent-Type: multipart/signed; \
         protocol=\"application/x-pkcs7-signature\"; micalg=\"sha-256\"; \
         boundary=\"----{boundary}\"\n\nThis is an S/MIME signed message\n\n------{boundary}\n"
    )
    .into_bytes();
    out.extend_from_slice(entity);
    out.extend_from_slice(
        format!(
            "\n------{boundary}\nContent-Type: application/x-pkcs7-signature; \
             name=\"smime.p7s\"\nContent-Transfer-Encoding: base64\n\
             Content-Disposition: attachment; filename=\"smime.p7s\"\n\n"
        )
        .as_bytes(),
    );
    let encoded = base64::engine::general_purpose::STANDARD.encode(signature_der);
    for line in encoded.as_bytes().chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(format!("\n------{boundary}--\n\n").as_bytes());
    Ok(out)
}

/// Sign `entity` (the complete MIME entity) with one `Signer::sign` and
/// return the `multipart/signed` S/MIME entity.
/// `now` is the CMS `signingTime` (the client's clock).
pub(crate) async fn sign_detached(
    signer: &dyn Signer,
    algorithm: SignatureAlgorithm,
    entity: &[u8],
    now: SystemTime,
) -> Result<Vec<u8>, SignError> {
    let span = tracing::debug_span!(
        target: "asx",
        "asx.sign",
        algorithm = "cms-signed-data",
        reference_count = 1usize,
    );
    let unsigned = span.in_scope(|| prepare(signer, algorithm, entity, now))?;
    let signature = tracing::Instrument::instrument(
        signer.sign(unsigned.algorithm, &unsigned.attrs_der),
        span.clone(),
    )
    .await
    .map_err(SignError::Signer)?;
    let der = span.in_scope(|| assemble(unsigned, signature))?;
    multipart_signed(entity, &der)
}

/// [`sign_detached`] for a signer whose future is ready at once (the
/// in-memory `KeyPair` of the crafting hooks); anything else is refused.
pub(crate) fn sign_detached_ready(
    signer: &dyn Signer,
    algorithm: SignatureAlgorithm,
    entity: &[u8],
    now: SystemTime,
) -> Result<Vec<u8>, SignError> {
    use std::future::Future as _;
    let future = sign_detached(signer, algorithm, entity, now);
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => Err(build_err("the signer did not complete synchronously")),
    }
}

// ── Decryption ──────────────────────────────────────────────────────────────

/// The one decryption outcome. Carries no cause by design.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DecryptionFailed;

/// How the content-encryption key reaches the selected decrypter.
enum Recipient {
    Transport(KeyTransport),
    /// ECDH with the originator's ephemeral key (as an SPKI on the
    /// decrypter's curve), then the X9.63 KDF and AES key unwrap.
    Agreement {
        agreement: KeyAgreement,
        originator: Vec<u8>,
        ukm: Option<Vec<u8>>,
    },
}

/// A parsed `EnvelopedData` or `AuthEnvelopedData` with the recipient
/// selected and every algorithm checked.
pub(crate) struct Envelope {
    decrypter: usize,
    recipient: Recipient,
    wrapped: Vec<u8>,
    content: ContentAlg,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
    /// `AuthEnvelopedData` only: the GCM tag and the DER `authAttrs`.
    tag: Vec<u8>,
    aad: Vec<u8>,
}

/// Why an envelope is not opened. The algorithms are public in the message,
/// so naming one leaks nothing; everything else is [`DecryptionFailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unopened {
    Failed(DecryptionFailed),
    /// An algorithm the profile does not accept.
    Refused(&'static str),
}

impl From<DecryptionFailed> for Unopened {
    fn from(failed: DecryptionFailed) -> Self {
        Unopened::Failed(failed)
    }
}

/// The IV (CBC) or nonce, tag length (GCM) of the content algorithm.
fn content_params(alg: ContentAlg, params: Option<&Any>) -> Option<(Vec<u8>, usize)> {
    let params = params?;
    match alg {
        ContentAlg::AesCbc(_) => {
            let iv = params.decode_as::<OctetString>().ok()?;
            (iv.as_bytes().len() == 16).then(|| (iv.as_bytes().to_vec(), 0))
        }
        ContentAlg::AesGcm(_) => {
            let gcm = params.decode_as::<GcmParams>().ok()?;
            // RFC 5084 §3.2: 12-octet nonce; tag 12..=16 octets.
            (gcm.nonce.as_bytes().len() == 12 && (12..=16).contains(&gcm.icv_len))
                .then(|| (gcm.nonce.as_bytes().to_vec(), usize::from(gcm.icv_len)))
        }
    }
}

/// Whether `rid` names `cert` (issuer-serial or SKI).
fn names(rid: &RecipientIdentifier, cert: &Certificate, parsed: &X509Certificate) -> bool {
    match rid {
        RecipientIdentifier::IssuerAndSerialNumber(ias) => {
            let tbs = &parsed.tbs_certificate;
            ias.issuer == tbs.issuer && ias.serial_number == tbs.serial_number
        }
        RecipientIdentifier::SubjectKeyIdentifier(ski) => cert
            .ski_candidates()
            .iter()
            .any(|c| c.as_slice() == ski.0.as_bytes()),
    }
}

/// The DER `ContentInfo` carried by the S/MIME entity `smime`: the body with
/// its transfer encoding removed. DER passes unchanged; anything else (BER
/// from a streaming sender) is re-encoded through OpenSSL.
fn content_info_der(smime: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let raw = mailparse::parse_mail(smime).ok()?.get_body_raw().ok()?;
    // DER (a SEQUENCE) as it is, otherwise base64 — what an S/MIME reader
    // assumes for `application/pkcs7-mime` without a transfer encoding.
    let raw = if raw.first() == Some(&0x30) {
        raw
    } else {
        let text: Vec<u8> = raw
            .into_iter()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .ok()?
    };
    // A re-encode need not reproduce `authAttrs`, the AES-GCM AAD, byte for
    // byte (OpenSSL 3.0 releases differ), so DER is never re-encoded.
    let strict = ContentInfo::from_der(&raw).is_ok_and(|info| {
        info.content.decode_as::<EnvelopedData>().is_ok()
            || info.content.decode_as::<AuthEnvelopedData>().is_ok()
    });
    if strict {
        return Some(raw);
    }
    // The `openssl` crate panics on an error string that is not UTF-8;
    // hostile input must end in the uniform failure instead.
    std::panic::catch_unwind(|| {
        openssl::cms::CmsContentInfo::from_der(&raw)
            .and_then(|cms| cms.to_der())
            .ok()
    })
    .ok()
    .flatten()
}

/// The originator's ephemeral key as an SPKI on the curve of `recipient`:
/// RFC 5753 §3.1.1 leaves the curve to the recipient's certificate. The point
/// must lie on that curve.
fn originator_spki(
    key: &OriginatorPublicKey,
    recipient: &Certificate,
    parsed: &X509Certificate,
) -> Option<Vec<u8>> {
    use der::Tagged as _;
    use openssl::ec::{EcKey, EcPoint};
    if key.algorithm.oid != ID_EC_PUBLIC_KEY {
        return None;
    }
    // Parameters absent, NULL or the recipient's own curve.
    if let Some(params) = &key.algorithm.parameters
        && params.tag() != der::Tag::Null
        && Some(params)
            != parsed
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .parameters
                .as_ref()
    {
        return None;
    }
    let ours = recipient.x509().public_key().ok()?.ec_key().ok()?;
    let group = ours.group();
    let mut ctx = openssl::bn::BigNumContext::new().ok()?;
    let point = EcPoint::from_bytes(group, key.public_key.as_bytes()?, &mut ctx).ok()?;
    let peer = EcKey::from_public_key(group, &point).ok()?;
    peer.check_key().ok()?;
    openssl::pkey::PKey::from_ec_key(peer)
        .ok()?
        .public_key_to_der()
        .ok()
}

/// Whether a key agreement `rid` names `cert`.
fn names_agree(
    rid: &KeyAgreeRecipientIdentifier,
    cert: &Certificate,
    parsed: &X509Certificate,
) -> bool {
    match rid {
        KeyAgreeRecipientIdentifier::IssuerAndSerialNumber(ias) => names(
            &RecipientIdentifier::IssuerAndSerialNumber(ias.clone()),
            cert,
            parsed,
        ),
        KeyAgreeRecipientIdentifier::RKeyId(rkey) => cert
            .ski_candidates()
            .iter()
            .any(|c| c.as_slice() == rkey.subject_key_identifier.0.as_bytes()),
    }
}

/// One recipient-info entry that names configured decrypters.
struct Named<'a> {
    decrypters: Vec<usize>,
    wrapped: &'a OctetString,
    recipient: RecipientRef<'a>,
}

enum RecipientRef<'a> {
    Ktri(&'a AlgorithmIdentifierOwned),
    Kari(&'a KeyAgreeRecipientInfo),
}

/// Parse the S/MIME `EnvelopedData` or `AuthEnvelopedData` in `smime` and
/// select the one recipient entry that names `recipients` (RSA keys for key
/// transport, EC keys for key agreement), and of the recipients it names the
/// first, when they all certify one key. No match, more than one matching
/// entry, or several keys is [`DecryptionFailed`]. An algorithm `algorithms`
/// does not accept is [`Unopened::Refused`]. No key is used either way.
pub(crate) fn parse_envelope(
    smime: &[u8],
    recipients: &[Certificate],
    algorithms: As2Algorithms,
) -> Result<Envelope, Unopened> {
    let der = content_info_der(smime).ok_or(DecryptionFailed)?;
    let info = ContentInfo::from_der(&der).map_err(|_| DecryptionFailed)?;
    let (recip_infos, content, tag, aad, authenticated) = match info.content_type {
        oid if oid == ID_ENVELOPED_DATA => {
            let data: EnvelopedData = info.content.decode_as().map_err(|_| DecryptionFailed)?;
            (
                data.recip_infos,
                data.encrypted_content,
                Vec::new(),
                Vec::new(),
                false,
            )
        }
        oid if oid == ID_AUTH_ENVELOPED_DATA => {
            let data: AuthEnvelopedData = info.content.decode_as().map_err(|_| DecryptionFailed)?;
            // RFC 5083 §2.2: the AAD is the DER `authAttrs` with its SET tag.
            let aad = match &data.auth_attrs {
                Some(attrs) => attrs.to_der().map_err(|_| DecryptionFailed)?,
                None => Vec::new(),
            };
            (
                data.recip_infos,
                data.auth_encrypted_content,
                data.mac.as_bytes().to_vec(),
                aad,
                true,
            )
        }
        _ => return Err(DecryptionFailed.into()),
    };
    if content.content_type != ID_DATA {
        return Err(DecryptionFailed.into());
    }
    let alg = ContentAlg::from_oid(content.content_enc_alg.oid)
        .ok_or(Unopened::Refused("content encryption"))?;
    // RFC 5084 §1: GCM only in AuthEnvelopedData, CBC only in EnvelopedData.
    if matches!(alg, ContentAlg::AesGcm(_)) != authenticated {
        return Err(DecryptionFailed.into());
    }
    if !algorithms.accepts_content(alg) {
        return Err(Unopened::Refused("content encryption"));
    }
    let (iv, tag_len) =
        content_params(alg, content.content_enc_alg.parameters.as_ref()).ok_or(DecryptionFailed)?;
    if authenticated && tag.len() != tag_len {
        return Err(DecryptionFailed.into());
    }
    let ciphertext = content
        .encrypted_content
        .ok_or(DecryptionFailed)?
        .as_bytes()
        .to_vec();

    let parsed: Vec<Option<X509Certificate>> = recipients
        .iter()
        .map(|c| X509Certificate::from_der(c.der()).ok())
        .collect();
    let matching = |kind: fn(KeyKind) -> bool, named: &dyn Fn(usize, &X509Certificate) -> bool| {
        (0..recipients.len())
            .filter(|&i| {
                kind(recipients[i].key_kind()) && parsed[i].as_ref().is_some_and(|p| named(i, p))
            })
            .collect::<Vec<usize>>()
    };
    let rsa = |k: KeyKind| matches!(k, KeyKind::Rsa { .. });
    let ec = |k: KeyKind| matches!(k, KeyKind::Ec { .. });
    // Exactly one entry may name configured decrypters (message order never
    // chooses the wrapped key), and they must certify one key.
    let mut selected = Vec::new();
    for info in recip_infos.0.iter() {
        match info {
            RecipientInfo::Ktri(ktri) => {
                let decrypters = matching(rsa, &|i, p| names(&ktri.rid, &recipients[i], p));
                if !decrypters.is_empty() {
                    selected.push(Named {
                        decrypters,
                        wrapped: &ktri.enc_key,
                        recipient: RecipientRef::Ktri(&ktri.key_enc_alg),
                    });
                }
            }
            RecipientInfo::Kari(kari) => {
                for key in &kari.recipient_enc_keys {
                    let decrypters = matching(ec, &|i, p| names_agree(&key.rid, &recipients[i], p));
                    if !decrypters.is_empty() {
                        selected.push(Named {
                            decrypters,
                            wrapped: &key.enc_key,
                            recipient: RecipientRef::Kari(kari),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    let [named] = selected.as_slice() else {
        return Err(DecryptionFailed.into());
    };
    let decrypter =
        crate::keys::one_key(&named.decrypters, |i| &recipients[i]).ok_or(DecryptionFailed)?;
    let recipient = match named.recipient {
        RecipientRef::Ktri(alg) => {
            let transport =
                KeyTransport::classify(alg).ok_or(Unopened::Refused("key transport"))?;
            // `KeyOp` carries OAEP with SHA-256 or SHA-512.
            if !algorithms.accepts_transport(transport)
                || transport == KeyTransport::RsaOaep(Hash::Sha384)
            {
                return Err(Unopened::Refused("key transport"));
            }
            Recipient::Transport(transport)
        }
        RecipientRef::Kari(kari) => {
            let agreement = KeyAgreement::classify(&kari.key_enc_alg)
                .ok_or(Unopened::Refused("key agreement"))?;
            let OriginatorIdentifierOrKey::OriginatorKey(key) = &kari.originator else {
                return Err(DecryptionFailed.into());
            };
            Recipient::Agreement {
                agreement,
                originator: parsed[decrypter]
                    .as_ref()
                    .and_then(|p| originator_spki(key, &recipients[decrypter], p))
                    .ok_or(DecryptionFailed)?,
                ukm: kari.ukm.as_ref().map(|u| u.as_bytes().to_vec()),
            }
        }
    };
    Ok(Envelope {
        decrypter,
        recipient,
        wrapped: named.wrapped.as_bytes().to_vec(),
        content: alg,
        iv,
        ciphertext,
        tag,
        aad,
    })
}

/// `ECC-CMS-SharedInfo` (RFC 5753 §7.2).
#[derive(der::Sequence)]
struct EccCmsSharedInfo {
    key_info: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    entity_u_info: Option<OctetString>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT")]
    supp_pub_info: OctetString,
}

/// The KEK from the shared secret `z`: the ANSI X9.63 KDF (SEC 1 §3.6.1)
/// over `ECC-CMS-SharedInfo`.
fn x963_kek(z: &[u8], agreement: KeyAgreement, ukm: Option<&[u8]>) -> Option<Zeroizing<Vec<u8>>> {
    let bits = u32::try_from(agreement.kek_len * 8).ok()?;
    let shared = EccCmsSharedInfo {
        key_info: AlgorithmIdentifierOwned {
            oid: agreement.wrap,
            parameters: None,
        },
        entity_u_info: ukm.map(OctetString::new).transpose().ok()?,
        supp_pub_info: OctetString::new(bits.to_be_bytes()).ok()?,
    }
    .to_der()
    .ok()?;
    let mut kek = Zeroizing::new(Vec::with_capacity(agreement.kek_len + 64));
    let mut counter = 1u32;
    while kek.len() < agreement.kek_len {
        let mut hasher = openssl::hash::Hasher::new(agreement.kdf.md()).ok()?;
        hasher.update(z).ok()?;
        hasher.update(&counter.to_be_bytes()).ok()?;
        hasher.update(&shared).ok()?;
        kek.extend_from_slice(&hasher.finish().ok()?);
        counter += 1;
    }
    kek.truncate(agreement.kek_len);
    Some(kek)
}

/// RFC 3394 AES key unwrap; the integrity value is checked.
fn aes_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    use aes_kw::{KeyInit, KwAes128, KwAes192, KwAes256};
    let mut out = Zeroizing::new(vec![0u8; wrapped.len()]);
    let len = match kek.len() {
        16 => KwAes128::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .ok()?
            .len(),
        24 => KwAes192::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .ok()?
            .len(),
        32 => KwAes256::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .ok()?
            .len(),
        _ => return None,
    };
    out.truncate(len);
    Some(out)
}

/// Unwrap the CEK with the selected decrypter: one key operation. Never
/// fails: a failed or malformed unwrap yields a random CEK, so the outcome is
/// decided only by the content step.
pub(crate) async fn unwrap_cek(
    envelope: &Envelope,
    decrypters: &[Arc<dyn Decrypter>],
) -> Zeroizing<Vec<u8>> {
    let key_len = envelope.content.cipher().key_len();
    let op = match &envelope.recipient {
        Recipient::Transport(KeyTransport::RsaPkcs1v15) => KeyOp::RsaPkcs1v15(&envelope.wrapped),
        Recipient::Transport(KeyTransport::RsaOaep(Hash::Sha512)) => {
            KeyOp::RsaOaepSha512(&envelope.wrapped)
        }
        Recipient::Transport(KeyTransport::RsaOaep(_)) => KeyOp::RsaOaep(&envelope.wrapped),
        Recipient::Agreement { originator, .. } => KeyOp::Ecdh(originator),
    };
    let output = match decrypters.get(envelope.decrypter) {
        Some(decrypter) => decrypter.decrypt(op).await.ok(),
        None => None,
    };
    let unwrapped = match (&envelope.recipient, output) {
        (Recipient::Agreement { agreement, ukm, .. }, Some(z)) => {
            x963_kek(&z, *agreement, ukm.as_deref())
                .and_then(|kek| aes_unwrap(&kek, &envelope.wrapped))
        }
        (_, output) => output,
    };
    match unwrapped {
        Some(cek) if cek.len() == key_len => cek,
        _ => {
            let mut random = Zeroizing::new(vec![0u8; key_len]);
            // Without randomness the zero key still fails uniformly.
            let _ = getrandom::fill(&mut random);
            random
        }
    }
}

/// Decrypt the content with `cek`: AES-CBC, or AES-GCM with the tag checked.
/// The plaintext must be a MIME entity: the octets a random CEK yields are
/// refused here too, with the same outcome.
pub(crate) fn decrypt_content(
    envelope: &Envelope,
    cek: &[u8],
) -> Result<Vec<u8>, DecryptionFailed> {
    let cipher = envelope.content.cipher();
    let plain = match envelope.content {
        ContentAlg::AesCbc(_) => {
            openssl::symm::decrypt(cipher, cek, Some(&envelope.iv), &envelope.ciphertext)
        }
        ContentAlg::AesGcm(_) => openssl::symm::decrypt_aead(
            cipher,
            cek,
            Some(&envelope.iv),
            &envelope.aad,
            &envelope.ciphertext,
            &envelope.tag,
        ),
    }
    .map_err(|_| DecryptionFailed)?;
    if super::body_starts_with_mime_header(&plain) {
        Ok(plain)
    } else {
        Err(DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    fn pair(
        rsa: bool,
    ) -> (
        KeyPair,
        openssl::x509::X509,
        openssl::pkey::PKey<openssl::pkey::Private>,
    ) {
        let (cert, key) = if rsa {
            crate::test_support::self_signed_rsa("cms-keys")
        } else {
            let group =
                openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
            let key =
                openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap())
                    .unwrap();
            let mut name = openssl::x509::X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "cms-ec")
                .unwrap();
            let name = name.build();
            let mut b = openssl::x509::X509::builder().unwrap();
            b.set_version(2).unwrap();
            b.set_subject_name(&name).unwrap();
            b.set_issuer_name(&name).unwrap();
            b.set_pubkey(&key).unwrap();
            b.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&openssl::asn1::Asn1Time::days_from_now(2).unwrap())
                .unwrap();
            b.sign(&key, openssl::hash::MessageDigest::sha256())
                .unwrap();
            (
                b.build().to_pem().unwrap(),
                key.private_key_to_pem_pkcs8().unwrap(),
            )
        };
        (
            KeyPair::from_pem(&cert, &key).unwrap(),
            openssl::x509::X509::from_pem(&cert).unwrap(),
            openssl::pkey::PKey::private_key_from_pem(&key).unwrap(),
        )
    }

    const ENTITY: &[u8] = b"Content-Type: text/plain\r\n\r\nhello";

    #[test]
    fn signed_entity_verifies_with_openssl_for_rsa_and_ec() {
        for rsa in [true, false] {
            let (keys, cert, _) = pair(rsa);
            let algorithm = if rsa {
                SignatureAlgorithm::RsaSha256
            } else {
                SignatureAlgorithm::EcdsaSha256
            };
            let signed =
                sign_detached_ready(&keys, algorithm, ENTITY, crate::clock::system().now())
                    .unwrap();
            let (pkcs7, content) = openssl::pkcs7::Pkcs7::from_smime(&signed).unwrap();
            let content = content.expect("detached content");
            assert_eq!(content, ENTITY);
            let mut certs = openssl::stack::Stack::new().unwrap();
            certs.push(cert.clone()).unwrap();
            let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
            store.add_cert(cert).unwrap();
            let store = store.build();
            let mut out = Vec::new();
            pkcs7
                .verify(
                    &certs,
                    &store,
                    Some(&content),
                    Some(&mut out),
                    openssl::pkcs7::Pkcs7Flags::BINARY | openssl::pkcs7::Pkcs7Flags::NOVERIFY,
                )
                .unwrap_or_else(|e| panic!("rsa={rsa}: {e}"));
            assert_eq!(out, ENTITY);
            let text = String::from_utf8_lossy(&signed);
            assert!(text.contains("micalg=\"sha-256\""));
        }
    }

    /// OpenSSL's `CMS_verify` (not ours) accepts the RSASSA-PSS signature,
    /// and the SignerInfo carries `id-RSASSA-PSS` with explicit parameters.
    #[test]
    fn a_pss_signature_verifies_with_openssl_cms() {
        let (keys, cert, _) = pair(true);
        let signed = sign_detached_ready(
            &keys,
            SignatureAlgorithm::RsaPssSha256,
            ENTITY,
            crate::clock::system().now(),
        )
        .unwrap();
        let (pkcs7, content) = openssl::pkcs7::Pkcs7::from_smime(&signed).unwrap();
        let der = pkcs7.to_der().unwrap();
        let mut cms = openssl::cms::CmsContentInfo::from_der(&der).unwrap();
        let mut certs = openssl::stack::Stack::new().unwrap();
        certs.push(cert).unwrap();
        let mut out = Vec::new();
        cms.verify(
            Some(&certs),
            None,
            content.as_deref(),
            Some(&mut out),
            openssl::cms::CMSOptions::BINARY | openssl::cms::CMSOptions::NOVERIFY,
        )
        .unwrap();
        assert_eq!(out, ENTITY);
        // 1.2.840.113549.1.1.10 in DER.
        let pss_oid = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
        ];
        assert!(der.windows(pss_oid.len()).any(|w| w == pss_oid));
    }

    /// A PSS request with an EC key is refused, never silently downgraded.
    #[test]
    fn pss_with_an_ec_key_is_refused() {
        let (keys, _, _) = pair(false);
        assert!(
            sign_detached_ready(
                &keys,
                SignatureAlgorithm::RsaPssSha256,
                ENTITY,
                crate::clock::system().now()
            )
            .is_err()
        );
    }

    fn encrypt(cert: &openssl::x509::X509, cipher: openssl::symm::Cipher) -> Vec<u8> {
        let mut certs = openssl::stack::Stack::new().unwrap();
        certs.push(cert.clone()).unwrap();
        let p7 = openssl::pkcs7::Pkcs7::encrypt(
            &certs,
            ENTITY,
            cipher,
            openssl::pkcs7::Pkcs7Flags::BINARY,
        )
        .unwrap();
        p7.to_smime(ENTITY, openssl::pkcs7::Pkcs7Flags::BINARY)
            .unwrap()
    }

    async fn open(smime: &[u8], keys: &KeyPair) -> Result<Vec<u8>, Unopened> {
        open_under(smime, keys, As2Algorithms::Rfc4130).await
    }

    async fn open_under(
        smime: &[u8],
        keys: &KeyPair,
        algorithms: As2Algorithms,
    ) -> Result<Vec<u8>, Unopened> {
        let certs = [Decrypter::certificate(keys).clone()];
        let envelope = parse_envelope(smime, &certs, algorithms)?;
        let decrypters: Vec<Arc<dyn Decrypter>> = vec![Arc::new(keys.clone())];
        let cek = unwrap_cek(&envelope, &decrypters).await;
        Ok(decrypt_content(&envelope, &cek)?)
    }

    #[tokio::test]
    async fn aes_cbc_envelopes_open_through_the_decrypter() {
        let (keys, cert, _) = pair(true);
        for cipher in [
            openssl::symm::Cipher::aes_128_cbc(),
            openssl::symm::Cipher::aes_192_cbc(),
            openssl::symm::Cipher::aes_256_cbc(),
        ] {
            let smime = encrypt(&cert, cipher);
            assert_eq!(open(&smime, &keys).await.unwrap(), ENTITY);
        }
    }

    #[tokio::test]
    async fn ski_and_oaep_recipients_open() {
        // `openssl cms -keyid -keyopt rsa_padding_mode:oaep -keyopt
        // rsa_oaep_md:sha256` shape: the KTRI re-keyed by SKI and the CEK
        // re-wrapped with RSA-OAEP-SHA-256.
        let (keys, cert, pkey) = pair(true);
        let mut certs = openssl::stack::Stack::new().unwrap();
        certs.push(cert.clone()).unwrap();
        let cms = openssl::cms::CmsContentInfo::encrypt(
            &certs,
            ENTITY,
            openssl::symm::Cipher::aes_256_cbc(),
            openssl::cms::CMSOptions::BINARY,
        )
        .unwrap();
        let der = cms.to_der().unwrap();
        // Re-key the KTRI by SKI.
        let info = ContentInfo::from_der(&der).unwrap();
        let mut enveloped: EnvelopedData = info.content.decode_as().unwrap();
        let mut ris: Vec<RecipientInfo> = enveloped.recip_infos.0.into();
        let RecipientInfo::Ktri(ktri) = &mut ris[0] else {
            panic!("ktri")
        };
        let ski = Decrypter::certificate(&keys).ski_candidates()[0].clone();
        let mut dec = openssl::encrypt::Decrypter::new(&pkey).unwrap();
        dec.set_rsa_padding(openssl::rsa::Padding::PKCS1).unwrap();
        let mut cek = vec![0u8; dec.decrypt_len(ktri.enc_key.as_bytes()).unwrap()];
        let n = dec.decrypt(ktri.enc_key.as_bytes(), &mut cek).unwrap();
        cek.truncate(n);
        let public = cert.public_key().unwrap();
        let mut enc = openssl::encrypt::Encrypter::new(&public).unwrap();
        enc.set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)
            .unwrap();
        enc.set_rsa_oaep_md(openssl::hash::MessageDigest::sha256())
            .unwrap();
        enc.set_rsa_mgf1_md(openssl::hash::MessageDigest::sha256())
            .unwrap();
        let mut wrapped = vec![0u8; enc.encrypt_len(&cek).unwrap()];
        let n = enc.encrypt(&cek, &mut wrapped).unwrap();
        wrapped.truncate(n);
        ktri.key_enc_alg = KeyTransport::oaep_identifier(Hash::Sha256).unwrap();
        ktri.enc_key = OctetString::new(wrapped).unwrap();
        ktri.version = CmsVersion::V2;
        ktri.rid = RecipientIdentifier::SubjectKeyIdentifier(
            cms::cert::x509::ext::pkix::SubjectKeyIdentifier(OctetString::new(ski).unwrap()),
        );
        enveloped.recip_infos =
            cms::enveloped_data::RecipientInfos(SetOfVec::try_from(ris).unwrap());
        let der = ContentInfo {
            content_type: ID_ENVELOPED_DATA,
            content: Any::encode_from(&enveloped).unwrap(),
        }
        .to_der()
        .unwrap();
        use base64::Engine as _;
        let smime = format!(
            "MIME-Version: 1.0\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\nContent-Transfer-Encoding: base64\n\n{}\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        assert_eq!(open(smime.as_bytes(), &keys).await.unwrap(), ENTITY);
    }

    #[tokio::test]
    async fn an_unknown_recipient_is_the_uniform_failure_without_a_key_operation() {
        let (keys, _, _) = pair(true);
        let (_, other, _) = pair(true);
        let smime = encrypt(&other, openssl::symm::Cipher::aes_256_cbc());
        assert!(
            parse_envelope(
                &smime,
                &[Decrypter::certificate(&keys).clone()],
                As2Algorithms::Rfc4130
            )
            .is_err()
        );
        // Two certificates naming one key answer as one key: the first.
        let smime = encrypt(
            &openssl::x509::X509::from_der(Decrypter::certificate(&keys).der()).unwrap(),
            openssl::symm::Cipher::aes_256_cbc(),
        );
        let cert = Decrypter::certificate(&keys).clone();
        let envelope = parse_envelope(
            &smime,
            &[cert.clone(), cert.clone()],
            As2Algorithms::Rfc4130,
        )
        .unwrap();
        assert_eq!(envelope.decrypter, 0);
    }

    #[test]
    fn two_matching_recipient_infos_are_the_uniform_failure() {
        let (a, a_cert, _) = pair(true);
        let (b, b_cert, _) = pair(true);
        let mut certs = openssl::stack::Stack::new().unwrap();
        certs.push(a_cert).unwrap();
        certs.push(b_cert).unwrap();
        let p7 = openssl::pkcs7::Pkcs7::encrypt(
            &certs,
            ENTITY,
            openssl::symm::Cipher::aes_256_cbc(),
            openssl::pkcs7::Pkcs7Flags::BINARY,
        )
        .unwrap();
        let smime = p7
            .to_smime(ENTITY, openssl::pkcs7::Pkcs7Flags::BINARY)
            .unwrap();
        let a = Decrypter::certificate(&a).clone();
        let b = Decrypter::certificate(&b).clone();
        // One configured: its recipient info alone matches.
        assert_eq!(
            parse_envelope(&smime, std::slice::from_ref(&a), As2Algorithms::Rfc4130)
                .unwrap()
                .decrypter,
            0
        );
        // Both configured: which wrapped key to open would be chosen by order.
        assert!(parse_envelope(&smime, &[a, b], As2Algorithms::Rfc4130).is_err());
    }

    #[tokio::test]
    async fn a_corrupted_key_and_corrupted_content_fail_alike() {
        let (keys, cert, _) = pair(true);
        let smime = encrypt(&cert, openssl::symm::Cipher::aes_256_cbc());
        let certs = [Decrypter::certificate(&keys).clone()];
        let decrypters: Vec<Arc<dyn Decrypter>> = vec![Arc::new(keys.clone())];
        let mut bad_key = parse_envelope(&smime, &certs, As2Algorithms::Rfc4130).unwrap();
        bad_key.wrapped[10] ^= 0xff;
        let cek = unwrap_cek(&bad_key, &decrypters).await;
        assert_eq!(decrypt_content(&bad_key, &cek), Err(DecryptionFailed));
        let mut bad_content = parse_envelope(&smime, &certs, As2Algorithms::Rfc4130).unwrap();
        bad_content.ciphertext.pop();
        let cek = unwrap_cek(&bad_content, &decrypters).await;
        assert_eq!(decrypt_content(&bad_content, &cek), Err(DecryptionFailed));
    }

    fn openssl_encrypt(cert: &openssl::x509::X509, cipher: openssl::symm::Cipher) -> Vec<u8> {
        let mut certs = openssl::stack::Stack::new().unwrap();
        certs.push(cert.clone()).unwrap();
        let cms = openssl::cms::CmsContentInfo::encrypt(
            &certs,
            ENTITY,
            cipher,
            openssl::cms::CMSOptions::BINARY,
        )
        .unwrap();
        use base64::Engine as _;
        format!(
            "MIME-Version: 1.0\nContent-Type: application/pkcs7-mime; smime-type=authEnveloped-data\nContent-Transfer-Encoding: base64\n\n{}\n",
            base64::engine::general_purpose::STANDARD.encode(cms.to_der().unwrap())
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn gcm_under_oaep_256_and_512_opens_under_both_profiles() {
        let (keys, cert, _) = pair(true);
        for hash in [Hash::Sha256, Hash::Sha512] {
            let sealed = super::super::cms_seal::seal_oaep(ENTITY, &cert, hash).unwrap();
            for algorithms in [As2Algorithms::Rfc4130, As2Algorithms::Rzue111] {
                assert_eq!(
                    open_under(&sealed, &keys, algorithms).await.unwrap(),
                    ENTITY,
                    "{hash:?} {algorithms:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn rzue_refuses_cbc_and_pkcs1_by_name() {
        let (keys, cert, _) = pair(true);
        let cbc = encrypt(&cert, openssl::symm::Cipher::aes_256_cbc());
        assert_eq!(
            open_under(&cbc, &keys, As2Algorithms::Rzue111).await,
            Err(Unopened::Refused("content encryption"))
        );
        // OpenSSL's own AuthEnvelopedData: AES-GCM under PKCS#1 v1.5.
        let gcm = openssl_encrypt(&cert, openssl::symm::Cipher::aes_128_gcm());
        assert_eq!(open(&gcm, &keys).await.unwrap(), ENTITY);
        assert_eq!(
            open_under(&gcm, &keys, As2Algorithms::Rzue111).await,
            Err(Unopened::Refused("key transport"))
        );
    }

    #[tokio::test]
    async fn a_sha1_key_agreement_is_refused_by_name() {
        // OpenSSL's default ECDH KDF is SHA-1.
        let (keys, cert, _) = pair(false);
        let gcm = openssl_encrypt(&cert, openssl::symm::Cipher::aes_128_gcm());
        assert_eq!(
            open(&gcm, &keys).await,
            Err(Unopened::Refused("key agreement"))
        );
    }

    #[tokio::test]
    async fn a_tampered_tag_or_ciphertext_is_the_uniform_failure() {
        let (keys, cert, _) = pair(true);
        let sealed = super::super::cms_seal::seal(ENTITY, &cert).unwrap();
        let certs = [Decrypter::certificate(&keys).clone()];
        let decrypters: Vec<Arc<dyn Decrypter>> = vec![Arc::new(keys.clone())];
        let envelope = parse_envelope(&sealed, &certs, As2Algorithms::Rzue111).unwrap();
        let cek = unwrap_cek(&envelope, &decrypters).await;
        assert_eq!(decrypt_content(&envelope, &cek).unwrap(), ENTITY);
        let mut tag = parse_envelope(&sealed, &certs, As2Algorithms::Rzue111).unwrap();
        tag.tag[0] ^= 1;
        assert_eq!(decrypt_content(&tag, &cek), Err(DecryptionFailed));
        let mut body = parse_envelope(&sealed, &certs, As2Algorithms::Rzue111).unwrap();
        body.ciphertext[0] ^= 1;
        assert_eq!(decrypt_content(&body, &cek), Err(DecryptionFailed));
    }

    /// SR-002: `authAttrs` are the GCM AAD — present and intact they open,
    /// changed they are the uniform failure.
    #[tokio::test]
    async fn auth_attrs_are_authenticated_as_the_aad() {
        use cms::cert::x509::attr::{AttributeValue, Attributes};
        let (keys, cert, pkey) = pair(true);
        let sealed = super::super::cms_seal::seal(ENTITY, &cert).unwrap();
        let der = content_info_der(&sealed).unwrap();
        let info = ContentInfo::from_der(&der).unwrap();
        let mut data: AuthEnvelopedData = info.content.decode_as().unwrap();
        // The CEK, recovered with the private key.
        let RecipientInfo::Ktri(ktri) = data.recip_infos.0.get(0).unwrap() else {
            panic!("ktri")
        };
        let mut dec = openssl::encrypt::Decrypter::new(&pkey).unwrap();
        dec.set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)
            .unwrap();
        dec.set_rsa_oaep_md(openssl::hash::MessageDigest::sha256())
            .unwrap();
        dec.set_rsa_mgf1_md(openssl::hash::MessageDigest::sha256())
            .unwrap();
        let mut cek = vec![0u8; dec.decrypt_len(ktri.enc_key.as_bytes()).unwrap()];
        let n = dec.decrypt(ktri.enc_key.as_bytes(), &mut cek).unwrap();
        cek.truncate(n);
        // Re-seal with a content-type attribute as AAD.
        let mut values = SetOfVec::<AttributeValue>::new();
        values.insert(Any::encode_from(&ID_DATA).unwrap()).unwrap();
        let mut attrs = Attributes::new();
        attrs
            .insert(Attribute {
                oid: ID_CONTENT_TYPE,
                values,
            })
            .unwrap();
        let params: GcmParams = data
            .auth_encrypted_content
            .content_enc_alg
            .parameters
            .as_ref()
            .unwrap()
            .decode_as()
            .unwrap();
        let mut tag = [0u8; 16];
        let ciphertext = openssl::symm::encrypt_aead(
            openssl::symm::Cipher::aes_128_gcm(),
            &cek,
            Some(params.nonce.as_bytes()),
            &attrs.to_der().unwrap(),
            ENTITY,
            &mut tag,
        )
        .unwrap();
        data.auth_encrypted_content.encrypted_content = Some(OctetString::new(ciphertext).unwrap());
        data.auth_attrs = Some(attrs);
        data.mac = OctetString::new(tag.to_vec()).unwrap();
        use base64::Engine as _;
        let smime = format!(
            "Content-Type: {}\nContent-Transfer-Encoding: base64\n\n{}\n",
            super::super::cms_seal::CONTENT_TYPE,
            base64::engine::general_purpose::STANDARD.encode(
                ContentInfo {
                    content_type: ID_AUTH_ENVELOPED_DATA,
                    content: Any::encode_from(&data).unwrap(),
                }
                .to_der()
                .unwrap()
            )
        );
        assert_eq!(
            open_under(smime.as_bytes(), &keys, As2Algorithms::Rzue111)
                .await
                .unwrap(),
            ENTITY
        );
        let certs = [Decrypter::certificate(&keys).clone()];
        let mut changed = parse_envelope(smime.as_bytes(), &certs, As2Algorithms::Rzue111).unwrap();
        let last = changed.aad.len() - 1;
        changed.aad[last] ^= 1;
        assert_eq!(decrypt_content(&changed, &cek), Err(DecryptionFailed));
    }

    /// SR-003: the originator key must lie on the recipient's curve.
    #[test]
    fn an_originator_key_on_another_curve_is_refused() {
        use openssl::ec::{EcGroup, EcKey, PointConversionForm};
        use openssl::nid::Nid;
        let key = {
            let group = EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1).unwrap();
            openssl::pkey::PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
        };
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "bp").unwrap();
        let name = name.build();
        let mut b = openssl::x509::X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.set_pubkey(&key).unwrap();
        b.sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        let recipient = Certificate::from_der(&b.build().to_der().unwrap()).unwrap();
        let parsed = X509Certificate::from_der(recipient.der()).unwrap();
        let point = |nid: Nid| {
            let group = EcGroup::from_curve_name(nid).unwrap();
            let key = EcKey::generate(&group).unwrap();
            let mut ctx = openssl::bn::BigNumContext::new().unwrap();
            key.public_key()
                .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
                .unwrap()
        };
        let originator = |bytes: Vec<u8>, parameters: Option<Any>| OriginatorPublicKey {
            algorithm: AlgorithmIdentifierOwned {
                oid: ID_EC_PUBLIC_KEY,
                parameters,
            },
            public_key: der::asn1::BitString::from_bytes(&bytes).unwrap(),
        };
        // On the recipient's curve, parameters absent or naming it.
        let own = point(Nid::BRAINPOOL_P256R1);
        assert!(originator_spki(&originator(own.clone(), None), &recipient, &parsed).is_some());
        let own_curve = parsed
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters
            .clone();
        assert!(
            originator_spki(&originator(own.clone(), own_curve), &recipient, &parsed).is_some()
        );
        // A P-256 point (same length, another curve), or parameters naming P-256.
        let p256 = point(Nid::X9_62_PRIME256V1);
        assert!(originator_spki(&originator(p256, None), &recipient, &parsed).is_none());
        let p256_oid = Any::encode_from(&Oid::new_unwrap("1.2.840.10045.3.1.7")).unwrap();
        assert!(originator_spki(&originator(own, Some(p256_oid)), &recipient, &parsed).is_none());
    }

    /// SR-004: a fresh nonce and a fresh wrapped key per seal.
    #[test]
    fn every_seal_has_its_own_nonce_and_wrapped_key() {
        let (keys, cert, _) = pair(true);
        let certs = [Decrypter::certificate(&keys).clone()];
        let open = || {
            let sealed = super::super::cms_seal::seal(ENTITY, &cert).unwrap();
            parse_envelope(&sealed, &certs, As2Algorithms::Rzue111).unwrap()
        };
        let (a, b) = (open(), open());
        assert_eq!(a.iv.len(), 12);
        assert_ne!(a.iv, b.iv);
        assert_ne!(a.wrapped, b.wrapped);
    }

    /// The X9.63 KDF over `ECC-CMS-SharedInfo` against `openssl kdf X963KDF`
    /// with the hand-encoded SharedInfo (RFC 5753 §7.2).
    #[test]
    fn x963_kek_matches_openssl() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let z: Vec<u8> = (0u8..32).collect();
        let aes128 = KeyAgreement {
            kdf: Hash::Sha256,
            wrap: crate::crypto::cms_alg::AES128_WRAP,
            kek_len: 16,
        };
        assert_eq!(
            x963_kek(&z, aes128, None).unwrap().as_slice(),
            hex("1983cc4d05d34db303458415c914b607")
        );
        let aes256 = KeyAgreement {
            kdf: Hash::Sha512,
            wrap: crate::crypto::cms_alg::AES256_WRAP,
            kek_len: 32,
        };
        assert_eq!(
            x963_kek(&z, aes256, Some(b"key\xff")).unwrap().as_slice(),
            hex("8246b48f5de9f9c3878ecaa1cd75b020cf2201fee7f6027440f6000740c2860d")
        );
    }
}
