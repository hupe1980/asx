use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::PKey;
use openssl::stack::Stack;
use openssl::x509::{X509, X509Ref, X509StoreContext};
use std::borrow::Cow;

use crate::core::{AsxError, ErrorCode, ErrorContext, Result};
use crate::crypto::wssec;

/// What a CMS signature is verified against.
#[derive(Debug, Clone)]
pub struct As2SmimeVerificationOptions<'a> {
    /// The certificates the signer may be (the partner's pinned signing
    /// certificates). The `SignerInfo`'s `sid` selects exactly one of them;
    /// a certificate carried in the message never becomes the signer.
    pub signers: &'a [crate::keys::Certificate],
    /// The signature algorithms the profile accepts.
    pub algorithms: crate::crypto::cms_alg::As2Algorithms,
    /// The anchors the signer must chain to (offline; revocation is the
    /// caller's, on [`VerifiedSmimeEntity`]'s path).
    pub chain_policy: wssec::ChainPolicy<'a>,
    /// Intermediate CA certificates (PEM) for path building.
    pub intermediate_ca_pems: &'a [String],
}

/// # Cancel Safety
///
/// Synchronous and CPU-bound: run it on a blocking thread
/// (`crate::runtime::spawn_crypto`).
pub fn verify_smime_signed_payload(
    payload: &[u8],
    options: As2SmimeVerificationOptions<'_>,
) -> Result<VerifiedSmimeEntity> {
    let span = crate::telemetry::verify_span("cms-signed-data", None);
    let result = span.in_scope(|| verify_smime_signed_payload_inner(payload, options));
    crate::telemetry::child_outcome(&span, &result);
    result
}

fn verify_failed(detail: impl Into<String>) -> AsxError {
    AsxError::new(
        ErrorCode::SecurityVerificationFailed,
        detail,
        ErrorContext::new("as2_smime_verify"),
    )
}

/// The signature algorithm is outside the profile's set: a policy refusal
/// (`insufficient-message-security`), decided before any signature work.
fn algorithm_refused(detail: impl Into<String>) -> AsxError {
    AsxError::new(
        ErrorCode::PolicyViolation,
        detail,
        ErrorContext::new("as2_smime_verify_algorithm"),
    )
}

/// Whether `sid` names `cert` (issuer-serial or SKI).
fn sid_names(sid: &cms::signed_data::SignerIdentifier, cert: &crate::keys::Certificate) -> bool {
    use cms::signed_data::SignerIdentifier;
    use der::Decode as _;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            cms::cert::x509::Certificate::from_der(cert.der()).is_ok_and(|parsed| {
                let tbs = &parsed.tbs_certificate;
                ias.issuer == tbs.issuer && ias.serial_number == tbs.serial_number
            })
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => cert
            .ski_candidates()
            .iter()
            .any(|c| c.as_slice() == ski.0.as_bytes()),
    }
}

/// The fields of the one `SignerInfo` that decide who signed and how.
struct SignerFields {
    sid: cms::signed_data::SignerIdentifier,
    digest_alg: cms::cert::x509::spki::AlgorithmIdentifierOwned,
    signature_algorithm: cms::cert::x509::spki::AlgorithmIdentifierOwned,
}

/// The one `SignerInfo` of a DER `ContentInfo` carrying `SignedData`
/// (RFC 5652 §5.1, §5.3), read field by field: the certificate and CRL
/// sets are left to OpenSSL, because senders put duplicates and unsorted
/// members there, which a strict `SET OF` decoder refuses.
fn one_signer_info(der: &[u8]) -> std::result::Result<SignerFields, String> {
    use der::asn1::AnyRef;
    use der::{Decode as _, Encode as _, Reader as _, Tag, TagNumber, Tagged as _};
    let bad = |what: &str| format!("the CMS SignedData does not parse: {what}");
    let info = cms::content_info::ContentInfo::from_der(der).map_err(|e| bad(&e.to_string()))?;
    if info.content_type != crate::crypto::cms_alg::ID_SIGNED_DATA {
        return Err("the CMS content is not SignedData".into());
    }
    let fields: Vec<AnyRef<'_>> = AnyRef::from(&info.content)
        .sequence(|reader| {
            let mut fields = Vec::new();
            while !reader.is_finished() {
                fields.push(reader.decode::<AnyRef<'_>>()?);
            }
            Ok(fields)
        })
        .map_err(|e| bad(&e.to_string()))?;
    // version, digestAlgorithms, encapContentInfo, [0] certificates,
    // [1] crls, signerInfos: the last field is the SignerInfo SET.
    let signer_infos = fields
        .last()
        .filter(|f| f.tag() == Tag::Set && fields.len() >= 4)
        .ok_or_else(|| bad("no signerInfos"))?;
    let mut members =
        der::SliceReader::new(signer_infos.value()).map_err(|e| bad(&e.to_string()))?;
    let mut infos = Vec::new();
    while !members.is_finished() {
        infos.push(
            members
                .decode::<AnyRef<'_>>()
                .map_err(|e| bad(&e.to_string()))?,
        );
    }
    let [info] = infos.as_slice() else {
        return Err("the CMS SignedData must carry exactly one SignerInfo".into());
    };
    let parts: Vec<AnyRef<'_>> = info
        .sequence(|reader| {
            let mut parts = Vec::new();
            while !reader.is_finished() {
                parts.push(reader.decode::<AnyRef<'_>>()?);
            }
            Ok(parts)
        })
        .map_err(|e| bad(&e.to_string()))?;
    // version, sid, digestAlgorithm, [0] signedAttrs OPTIONAL,
    // signatureAlgorithm, signature, [1] unsignedAttrs OPTIONAL.
    let signed_attrs = parts.get(3).is_some_and(|p| {
        p.tag()
            == Tag::ContextSpecific {
                constructed: true,
                number: TagNumber::N0,
            }
    });
    let at = |i: usize| -> std::result::Result<Vec<u8>, String> {
        parts
            .get(i)
            .ok_or_else(|| bad("a SignerInfo field is missing"))?
            .to_der()
            .map_err(|e| bad(&e.to_string()))
    };
    let decode_err = |e: der::Error| bad(&e.to_string());
    Ok(SignerFields {
        sid: cms::signed_data::SignerIdentifier::from_der(&at(1)?).map_err(decode_err)?,
        digest_alg: cms::cert::x509::spki::AlgorithmIdentifierOwned::from_der(&at(2)?)
            .map_err(decode_err)?,
        signature_algorithm: cms::cert::x509::spki::AlgorithmIdentifierOwned::from_der(&at(
            if signed_attrs { 4 } else { 3 },
        )?)
        .map_err(decode_err)?,
    })
}

fn verify_smime_signed_payload_inner(
    payload: &[u8],
    options: As2SmimeVerificationOptions<'_>,
) -> Result<VerifiedSmimeEntity> {
    use crate::crypto::cms_alg::SignatureAlg;

    if options.chain_policy.trust_anchor_pems.is_empty() {
        return Err(verify_failed(
            "AS2 CMS verification requires at least one trust anchor",
        ));
    }

    let (pkcs7, detached_content) = pkcs7_from_smime(payload).map_err(|err| {
        // RFC 5652 types a legacy partner may send but AS2 does not carry
        // as its signature layer.
        let hint = match detect_smime_format(payload) {
            SmimeFormat::AuthenticatedData => Some("CMS AuthenticatedData"),
            SmimeFormat::DigestedData => Some("CMS DigestedData"),
            _ => None,
        };
        match hint {
            Some(kind) => AsxError::new(
                ErrorCode::InteropViolation,
                format!("{kind} is not supported for AS2; use SignedData (RFC 5652 §5)"),
                ErrorContext::new("as2_smime_verify"),
            ),
            None => verify_failed(format!("failed to parse S/MIME payload: {err}")),
        }
    })?;
    let der = pkcs7
        .to_der()
        .map_err(|e| verify_failed(format!("the CMS structure cannot be encoded: {e}")))?;

    // The structure first: exactly one signer, an accepted algorithm, and a
    // configured certificate it names — before any signature operation.
    let signer_info = one_signer_info(&der).map_err(verify_failed)?;
    let algorithm =
        SignatureAlg::classify(&signer_info.digest_alg, &signer_info.signature_algorithm)
            .ok_or_else(|| {
                algorithm_refused(format!(
                    "signature algorithm {} with digest {} is not accepted (SHA-2 only)",
                    signer_info.signature_algorithm.oid, signer_info.digest_alg.oid
                ))
            })?;
    if !options.algorithms.accepts_signature(algorithm) {
        return Err(algorithm_refused(format!(
            "{algorithm:?} is not accepted by the profile"
        )));
    }
    let mut named = options
        .signers
        .iter()
        .filter(|cert| sid_names(&signer_info.sid, cert));
    let signer = match (named.next(), named.next()) {
        (Some(one), None) => one,
        (None, _) => {
            return Err(verify_failed(
                "the CMS signer is not a pinned certificate of the partner",
            ));
        }
        (Some(_), Some(_)) => {
            return Err(verify_failed(
                "the CMS signer identifier names more than one pinned certificate",
            ));
        }
    };
    tracing::Span::current().record(
        "signer.fingerprint",
        crate::telemetry::fingerprint(signer.der()).as_str(),
    );

    let fresh_store;
    let store: &openssl::x509::store::X509StoreRef =
        match options.chain_policy.pre_built_x509_store.as_deref() {
            Some(store) => store,
            None => {
                let mut anchors = Vec::new();
                for pem in options.chain_policy.trust_anchor_pems {
                    anchors.extend(X509::stack_from_pem(pem.as_bytes()).map_err(|e| {
                        verify_failed(format!("invalid trust-anchor certificate PEM: {e}"))
                    })?);
                }
                fresh_store = crate::crypto::anchor_store(&anchors, None)
                    .map_err(|e| verify_failed(format!("the X509 trust store: {e}")))?;
                &fresh_store
            }
        };
    let mut certs = Stack::new().map_err(|e| verify_failed(format!("certificate stack: {e}")))?;
    certs
        .push(signer.x509().clone())
        .map_err(|e| verify_failed(format!("certificate stack: {e}")))?;
    for pem in options.intermediate_ca_pems {
        for cert in X509::stack_from_pem(pem.as_bytes())
            .map_err(|e| verify_failed(format!("invalid intermediate CA certificate PEM: {e}")))?
        {
            certs
                .push(cert)
                .map_err(|e| verify_failed(format!("certificate stack: {e}")))?;
        }
    }

    // CMS_verify (PKCS7_verify cannot verify RSASSA-PSS). NOINTERN: the
    // signer comes from `certs`, never from the message.
    let mut cms = openssl::cms::CmsContentInfo::from_der(&der)
        .map_err(|e| verify_failed(format!("failed to parse the CMS structure: {e}")))?;
    let mut verified_payload = Vec::new();
    cms.verify(
        Some(&certs),
        Some(store),
        detached_content.as_deref(),
        Some(&mut verified_payload),
        openssl::cms::CMSOptions::NOINTERN | openssl::cms::CMSOptions::BINARY,
    )
    .map_err(|err| verify_failed(format!("CMS signature verification failed: {err}")))?;

    let signer_path = signer_path(store, signer.x509(), &certs)?;
    // Detached: the exact octets that were signed. Opaque: the encapsulated
    // content. Either way the MIME entity RFC 4130 §7.3.1 computes the MIC
    // over.
    let entity = detached_content.unwrap_or(verified_payload);
    let mut verified = VerifiedSmimeEntity::from_entity_bytes(entity);
    verified.signer_der = Some(signer.der().to_vec());
    verified.signer_path = signer_path;
    Ok(verified)
}

/// The certification path of `signer` through `untrusted` to an anchor in
/// `store`, signer first, anchor last.
fn signer_path(
    store: &openssl::x509::store::X509StoreRef,
    signer: &openssl::x509::X509Ref,
    untrusted: &Stack<X509>,
) -> Result<Vec<X509>> {
    let failed = |detail: String| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            detail,
            ErrorContext::new("as2_smime_verify"),
        )
    };
    let mut context = X509StoreContext::new().map_err(|e| failed(format!("PKIX context: {e}")))?;
    let (valid, path) = context
        .init(store, signer, untrusted, |ctx| {
            let valid = ctx.verify_cert()?;
            let path = ctx
                .chain()
                .map(|chain| chain.iter().map(|c| c.to_owned()).collect::<Vec<_>>())
                .unwrap_or_default();
            Ok((valid, path))
        })
        .map_err(|e| failed(format!("PKIX certificate validation failed: {e}")))?;
    if !valid || path.is_empty() {
        return Err(failed(
            "the CMS signer does not chain to a configured trust anchor".into(),
        ));
    }
    Ok(path)
}

/// The MIME entity a CMS `SignedData` actually covered.
///
/// AS2 signs a complete MIME entity — headers *and* content — so both halves
/// matter downstream:
///
/// - [`entity`](Self::entity) is the exact signed octet sequence and is the
///   input to the RFC 4130 §7.3.1 MIC. It must not be re-serialized or
///   normalized, or the MIC will not match the sender's.
/// - [`content`](Self::content) is the business document with the entity's MIME
///   headers stripped — what the application actually wants.
#[derive(Debug, Clone)]
pub struct VerifiedSmimeEntity {
    entity: Vec<u8>,
    content_start: usize,
    /// The certificate (DER) whose signature verified, when this entity
    /// came out of signature verification.
    signer_der: Option<Vec<u8>>,
    /// The signer's validated path, signer first, anchor last.
    signer_path: Vec<X509>,
}

impl VerifiedSmimeEntity {
    /// Split a signed MIME entity into its header block and content.
    ///
    /// A MIME entity separates headers from content with a blank line. If no
    /// separator is present the whole buffer is treated as content, matching
    /// how partners that sign bare payloads (no headers) behave.
    pub fn from_entity_bytes(entity: Vec<u8>) -> Self {
        let content_start = find_mime_header_break(&entity).unwrap_or(0);
        Self {
            entity,
            content_start,
            signer_der: None,
            signer_path: Vec::new(),
        }
    }

    /// The certificate (DER) that made the verified signature, if any.
    #[cfg_attr(not(feature = "as2"), allow(dead_code))]
    pub(crate) fn signer_der(&self) -> Option<&[u8]> {
        self.signer_der.as_deref()
    }

    /// The signer's validated certification path (signer first, anchor last)
    /// for the revocation check.
    #[cfg_attr(not(feature = "as2"), allow(dead_code))]
    pub(crate) fn signer_path(&self) -> &[X509] {
        &self.signer_path
    }

    /// Exact signed octets (headers + content) — the RFC 4130 §7.3.1 MIC input.
    pub fn entity(&self) -> &[u8] {
        &self.entity
    }

    /// The entity content with MIME headers stripped, still transfer-encoded.
    ///
    /// Prefer [`decoded_content`](Self::decoded_content) unless you specifically
    /// need the wire form.
    pub fn content(&self) -> &[u8] {
        &self.entity[self.content_start..]
    }

    /// The entity content with its `Content-Transfer-Encoding` reversed.
    ///
    /// Signed entities carrying binary payloads are base64-encoded per RFC 5751
    /// §3.1.1; handing that back undecoded would give the application base64
    /// text where it expected its document.
    pub fn decoded_content(&self) -> Result<Cow<'_, [u8]>> {
        let encoding = header_value(self.headers(), "content-transfer-encoding")?
            .unwrap_or_default()
            .to_ascii_lowercase();

        match encoding.trim() {
            "base64" => {
                // Line breaks are folding artefacts, not data.
                let compact: Vec<u8> = self
                    .content()
                    .iter()
                    .copied()
                    .filter(|b| !b.is_ascii_whitespace())
                    .collect();
                let decoded = BASE64_STANDARD.decode(&compact).map_err(|err| {
                    AsxError::new(
                        ErrorCode::ParseFailed,
                        format!("signed MIME entity has invalid base64 content: {err}"),
                        ErrorContext::new("as2_smime_entity_decode"),
                    )
                })?;
                Ok(Cow::Owned(decoded))
            }
            // `binary`, `8bit`, `7bit`, and an absent header all mean the
            // content is already the payload octets.
            _ => Ok(Cow::Borrowed(self.content())),
        }
    }

    /// The entity's MIME header block (empty when the entity carried no headers).
    pub fn headers(&self) -> &[u8] {
        &self.entity[..self.content_start]
    }

    /// Value of the entity's `Content-Type` header, if present.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InteropViolation`] when the header occurs twice.
    pub fn content_type(&self) -> Result<Option<String>> {
        header_value(self.headers(), "content-type")
    }
}

/// Byte offset just past the `CRLF CRLF` (or `LF LF`) that ends a MIME header
/// block. Returns `None` when the buffer contains no header/body separator.
fn find_mime_header_break(bytes: &[u8]) -> Option<usize> {
    let crlf = memchr::memmem::find(bytes, b"\r\n\r\n").map(|i| i + 4);
    let lf = memchr::memmem::find(bytes, b"\n\n").map(|i| i + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Read a header value out of a raw MIME header block, unfolding continuation
/// lines. Header names are matched case-insensitively per RFC 5322. A header
/// that occurs twice is ambiguous (which type, which encoding?) and refused,
/// never resolved by order.
fn header_value(headers: &[u8], wanted_lower: &str) -> Result<Option<String>> {
    let text = String::from_utf8_lossy(headers);
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        // A leading space or tab continues the previous header (RFC 5322 §2.2.3
        // folding); unfold it rather than treating it as a new header.
        if let Some(last) = lines.last_mut()
            && (line.starts_with(' ') || line.starts_with('\t'))
        {
            last.push(' ');
            last.push_str(line.trim());
            continue;
        }
        lines.push(line.to_string());
    }

    let mut found = lines.iter().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case(wanted_lower)
            .then(|| value.trim().to_string())
    });
    let first = found.next();
    if found.next().is_some() {
        return Err(AsxError::new(
            ErrorCode::InteropViolation,
            format!("the signed MIME entity carries the {wanted_lower} header more than once"),
            ErrorContext::new("as2_smime_entity_decode"),
        ));
    }
    Ok(first)
}

/// `Pkcs7::from_smime` that cannot panic: the `openssl` crate unwraps the
/// UTF-8 decoding of OpenSSL's error data, and the MIME parser puts octets
/// of hostile input there. Such input is unparseable, not a crash.
fn pkcs7_from_smime(payload: &[u8]) -> std::result::Result<(Pkcs7, Option<Vec<u8>>), String> {
    std::panic::catch_unwind(|| Pkcs7::from_smime(payload).map_err(|err| err.to_string()))
        .unwrap_or_else(|_| Err("the S/MIME structure is not parseable".to_string()))
}

/// Sign a prepared AS2 MIME entity with S/MIME (CMS).
///
/// `entity` must be the complete MIME entity to sign — headers, a blank line,
/// then content — because that is exactly what RFC 4130 §7.3.1 makes the MIC
/// input. Build it with the AS2 send path's MIME entity builder so the payload's real
/// `Content-Type` travels on the wire.
pub fn sign_smime_message(
    payload: &[u8],
    signing_key_pem: &[u8],
    signing_cert_pem: &[u8],
) -> Result<Vec<u8>> {
    let signing_key = PKey::private_key_from_pem(signing_key_pem).map_err(|err| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            format!("failed to parse signing key PEM: {err}"),
            ErrorContext::new("as2_smime_sign"),
        )
    })?;
    let signing_cert = X509::from_pem(signing_cert_pem).map_err(|err| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            format!("failed to parse signing certificate PEM: {err}"),
            ErrorContext::new("as2_smime_sign"),
        )
    })?;

    sign_smime_message_preparsed(payload, &signing_key, &signing_cert)
}

pub fn sign_smime_message_preparsed(
    payload: &[u8],
    signing_key: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
    signing_cert: &X509Ref,
) -> Result<Vec<u8>> {
    tracing::debug_span!(
        target: "asx",
        "asx.sign",
        algorithm = "cms-signed-data",
        reference_count = 1usize,
    )
    .in_scope(|| sign_smime_message_inner(payload, signing_key, signing_cert))
}

fn sign_smime_message_inner(
    payload: &[u8],
    signing_key: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
    signing_cert: &X509Ref,
) -> Result<Vec<u8>> {
    let mut certs = Stack::new().map_err(|err| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            format!("failed to create certificate stack: {err}"),
            ErrorContext::new("as2_smime_sign"),
        )
    })?;

    certs.push(signing_cert.to_owned()).map_err(|err| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            format!("failed to add certificate to stack: {err}"),
            ErrorContext::new("as2_smime_sign"),
        )
    })?;

    // No `Pkcs7Flags::TEXT`: that flag makes OpenSSL prepend its own
    // `Content-Type: text/plain` to the signed content, which would overwrite
    // the payload's real media type (application/edi-x12, EDIFACT, XML, …) and
    // desynchronize the MIC from what the caller believes it sent. The caller
    // supplies a fully-formed MIME entity instead.
    let sign_flags = Pkcs7Flags::DETACHED | Pkcs7Flags::BINARY;

    let pkcs7 =
        Pkcs7::sign(signing_cert, signing_key, &certs, payload, sign_flags).map_err(|err| {
            AsxError::new(
                ErrorCode::SecurityVerificationFailed,
                format!("failed to create S/MIME signed message: {err}"),
                ErrorContext::new("as2_smime_sign"),
            )
        })?;

    let signed_data = pkcs7.to_smime(payload, sign_flags).map_err(|err| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            format!("failed to encode S/MIME signed message: {err}"),
            ErrorContext::new("as2_smime_sign_encode"),
        )
    })?;

    Ok(signed_data)
}

// ── Envelope detection helpers ──────────────────────────────────────────────

/// Classifies the S/MIME wire format of an AS2 payload per RFC 5751.
///
/// Distinguishing the two signed formats is necessary for correct wire
/// handling: `multipart/signed` carries the signed content as a separate MIME
/// body part (detached signature), while `application/pkcs7-mime;
/// smime-type=signed-data` embeds the content inside the PKCS#7 structure.
///
/// Callers should use [`detect_smime_format`] rather than inspecting headers
/// manually.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SmimeFormat {
    /// `application/pkcs7-mime; smime-type=enveloped-data` or
    /// `authEnveloped-data` — encrypted.
    Enveloped,
    /// `application/pkcs7-mime; smime-type=signed-data` — opaque signed.
    OpaqueSignedData,
    /// `multipart/signed; protocol="application/pkcs7-signature"` — detached
    /// signature.  The signed content is the first MIME part and the
    /// signature is the second.
    MultipartSigned,
    /// Could not be classified (unknown or missing Content-Type).
    Unknown,
    /// `application/pkcs7-mime; smime-type=authenticated-data` — RFC 5652
    /// `AuthenticatedData` CMS type. Not supported for AS2; rejected with an
    /// explicit `InteropViolation` error rather than a generic `ParseFailed`.
    AuthenticatedData,
    /// `application/pkcs7-mime; smime-type=digested-data` — RFC 5652
    /// `DigestedData` CMS type. Not supported for AS2; rejected with an
    /// explicit `InteropViolation` error rather than a generic `ParseFailed`.
    DigestedData,
}

/// Inspect the MIME headers (first 512 bytes) and classify the S/MIME format.
///
/// This allows the receive path to dispatch correctly before invoking
/// OpenSSL's parser, producing better error messages when the wire format
/// does not match what a policy expects.
pub fn detect_smime_format(payload: &[u8]) -> SmimeFormat {
    let header_region = &payload[..payload.len().min(512)];
    let Ok(header_str) = std::str::from_utf8(header_region) else {
        return detect_smime_format_from_pkcs7(payload).unwrap_or(SmimeFormat::Unknown);
    };
    let lower = header_str.to_ascii_lowercase();
    let header_hint = if lower.contains("multipart/signed") {
        SmimeFormat::MultipartSigned
    } else if lower.contains("smime-type=enveloped-data")
        || lower.contains("smime-type=authenveloped-data")
    {
        SmimeFormat::Enveloped
    } else if lower.contains("smime-type=signed-data") {
        SmimeFormat::OpaqueSignedData
    } else if lower.contains("smime-type=authenticated-data") {
        SmimeFormat::AuthenticatedData
    } else if lower.contains("smime-type=digested-data") {
        SmimeFormat::DigestedData
    } else {
        SmimeFormat::Unknown
    };

    if matches!(header_hint, SmimeFormat::MultipartSigned) {
        return header_hint;
    }

    // When the payload is a PKCS7 MIME container, prefer ASN.1-level type
    // detection over `smime-type=` header heuristics. Legacy partners may emit
    // incomplete or incorrect `smime-type` parameters.
    if (lower.contains("application/pkcs7-mime") || lower.contains("application/x-pkcs7-mime"))
        && let Some(parsed) = detect_smime_format_from_pkcs7(payload)
    {
        return parsed;
    }

    header_hint
}

fn detect_smime_format_from_pkcs7(payload: &[u8]) -> Option<SmimeFormat> {
    let (pkcs7, _) = pkcs7_from_smime(payload).ok()?;
    match pkcs7.type_()?.nid() {
        Nid::PKCS7_ENVELOPED => Some(SmimeFormat::Enveloped),
        Nid::PKCS7_SIGNED => Some(SmimeFormat::OpaqueSignedData),
        _ => None,
    }
}

// ── Encryption ──────────────────────────────────────────────────────────────

/// Symmetric cipher used for S/MIME (CMS EnvelopedData) encryption.
///
/// The cipher is negotiated per partner via [`crate::as2::As2SendPolicy::encryption_cipher`].
/// `Aes256Cbc` is the default and is required in strict interop mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SmimeCipher {
    /// AES-256-CBC `EnvelopedData` under RSAES-PKCS1-v1_5 (`Profile::as2()`).
    #[default]
    Aes256Cbc,
    /// AES-128-GCM `AuthEnvelopedData` under RSAES-OAEP SHA-256
    /// (`Profile::bdew_as2()`, RzÜ 1.11 Kap. 5.3).
    Aes128Gcm,
}

pub fn encrypt_smime_message_preparsed(
    payload: &[u8],
    recipient_cert: &X509Ref,
    cipher: SmimeCipher,
) -> Result<Vec<u8>> {
    match cipher {
        SmimeCipher::Aes256Cbc => tracing::debug_span!(
            target: "asx",
            "asx.encrypt",
            algorithm = "aes256-cbc",
            key_transport = "rsa"
        )
        .in_scope(|| encrypt_smime_message_inner(payload, recipient_cert)),
        SmimeCipher::Aes128Gcm => tracing::debug_span!(
            target: "asx",
            "asx.encrypt",
            algorithm = "aes128-gcm",
            key_transport = "rsa-oaep"
        )
        .in_scope(|| {
            crate::as2::cms_seal::seal(payload, recipient_cert).map_err(|detail| {
                AsxError::new(
                    ErrorCode::SecurityVerificationFailed,
                    format!("failed to create the AuthEnvelopedData: {detail}"),
                    ErrorContext::new("as2_smime_encrypt"),
                )
            })
        }),
    }
}

fn encrypt_smime_message_inner(payload: &[u8], recipient_cert: &X509Ref) -> Result<Vec<u8>> {
    let openssl_cipher = openssl::symm::Cipher::aes_256_cbc();

    let mut recipients = Stack::new().map_err(|err| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            format!("failed to create recipient certificate stack: {err}"),
            ErrorContext::new("as2_smime_encrypt"),
        )
    })?;

    recipients.push(recipient_cert.to_owned()).map_err(|err| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            format!("failed to add recipient certificate to stack: {err}"),
            ErrorContext::new("as2_smime_encrypt"),
        )
    })?;

    let pkcs7 = Pkcs7::encrypt(&recipients, payload, openssl_cipher, Pkcs7Flags::BINARY).map_err(
        |err| {
            AsxError::new(
                ErrorCode::SecurityVerificationFailed,
                format!("failed to create S/MIME encrypted message: {err}"),
                ErrorContext::new("as2_smime_encrypt"),
            )
        },
    )?;

    pkcs7.to_smime(payload, Pkcs7Flags::BINARY).map_err(|err| {
        AsxError::new(
            ErrorCode::SecurityVerificationFailed,
            format!("failed to encode S/MIME encrypted message: {err}"),
            ErrorContext::new("as2_smime_encrypt_encode"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_entity_header_is_refused() {
        let entity = VerifiedSmimeEntity::from_entity_bytes(
            b"Content-Type: application/edi-x12\r\nContent-Type: text/plain\r\n\r\nISA".to_vec(),
        );
        let err = entity.content_type().expect_err("two Content-Type headers");
        assert_eq!(err.code, ErrorCode::InteropViolation);
        let entity = VerifiedSmimeEntity::from_entity_bytes(
            b"Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: binary\r\n\r\nSVNB"
                .to_vec(),
        );
        assert!(entity.decoded_content().is_err());
        // One of each is read.
        let entity = VerifiedSmimeEntity::from_entity_bytes(
            b"Content-Type: application/edi-x12\r\n\r\nISA".to_vec(),
        );
        assert_eq!(
            entity.content_type().unwrap().as_deref(),
            Some("application/edi-x12")
        );
    }

    #[test]
    fn detect_smime_format_enveloped() {
        let payload = b"Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\r\n";
        assert_eq!(detect_smime_format(payload), SmimeFormat::Enveloped);
    }

    #[test]
    fn detect_smime_format_opaque_signed() {
        let payload = b"Content-Type: application/pkcs7-mime; smime-type=signed-data\r\n\r\n";
        assert_eq!(detect_smime_format(payload), SmimeFormat::OpaqueSignedData);
    }

    #[test]
    fn detect_smime_format_multipart_signed() {
        let payload =
            b"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"\r\n\r\n";
        assert_eq!(detect_smime_format(payload), SmimeFormat::MultipartSigned);
    }

    #[test]
    fn detect_smime_format_unknown() {
        assert_eq!(
            detect_smime_format(b"Content-Type: text/plain\r\n\r\n"),
            SmimeFormat::Unknown
        );
        assert_eq!(detect_smime_format(b""), SmimeFormat::Unknown);
    }

    #[test]
    fn detect_smime_format_is_case_insensitive() {
        let payload = b"Content-Type: Application/PKCS7-Mime; SMIME-Type=Enveloped-Data\r\n\r\n";
        assert_eq!(detect_smime_format(payload), SmimeFormat::Enveloped);
    }

    #[test]
    fn detect_smime_format_only_inspects_first_512_bytes() {
        // Build a payload whose content-type header is beyond byte 512.
        let padding = vec![b'X'; 512];
        let mut payload = padding;
        payload.extend_from_slice(
            b"\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n",
        );
        // The format cannot be detected from the header region — returns Unknown.
        assert_eq!(detect_smime_format(&payload), SmimeFormat::Unknown);
    }

    #[test]
    fn detect_smime_format_uses_pkcs7_type_when_signed_smime_type_missing() {
        let payload = b"content";
        let key_pem = include_bytes!("../../tests/fixtures/pki/receipt_signing.key.pem");
        let cert_pem = include_bytes!("../../tests/fixtures/pki/receipt_signing.cert.pem");

        let signing_key = PKey::private_key_from_pem(key_pem).expect("private key");
        let signing_cert = X509::from_pem(cert_pem).expect("signing cert");
        let mut certs = Stack::new().expect("stack");
        certs.push(signing_cert.clone()).expect("push signing cert");

        let pkcs7 = Pkcs7::sign(
            &signing_cert,
            &signing_key,
            &certs,
            payload,
            Pkcs7Flags::BINARY,
        )
        .expect("opaque signed pkcs7");
        let mut signed = pkcs7
            .to_smime(payload, Pkcs7Flags::BINARY)
            .expect("opaque signed smime");
        let text = String::from_utf8(signed.clone()).expect("smime utf8 envelope");
        let rewritten = text.replace("; smime-type=signed-data", "");
        signed = rewritten.into_bytes();

        assert_eq!(detect_smime_format(&signed), SmimeFormat::OpaqueSignedData);
    }

    #[test]
    fn detect_smime_format_uses_pkcs7_type_when_enveloped_smime_type_missing() {
        let payload = b"content";
        let cert_pem = include_bytes!("../../tests/fixtures/pki/receipt_signing.cert.pem");

        let cert = X509::from_pem(cert_pem).expect("cert");
        let mut enveloped = encrypt_smime_message_preparsed(payload, &cert, SmimeCipher::Aes256Cbc)
            .expect("enveloped smime");
        let text = String::from_utf8(enveloped.clone()).expect("smime utf8 envelope");
        let rewritten = text.replace("; smime-type=enveloped-data", "");
        enveloped = rewritten.into_bytes();

        assert_eq!(detect_smime_format(&enveloped), SmimeFormat::Enveloped);
    }

    // ── a malformed pin fails closed ────────────────────────────────────────

    /// Self-signed RSA-2048 certificate and PKCS#8 key (PEM), generated
    /// inline so the test also runs without the `testing` feature.
    fn self_signed_rsa_pair(common_name: &str) -> (Vec<u8>, Vec<u8>) {
        use openssl::asn1::Asn1Time;
        use openssl::bn::BigNum;
        use openssl::rsa::Rsa;
        use openssl::x509::X509NameBuilder;
        use openssl::x509::extension::{BasicConstraints, KeyUsage};

        let pkey = PKey::from_rsa(Rsa::generate(2048).expect("rsa")).expect("pkey");
        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_text("CN", common_name).expect("cn");
        let name = name.build();
        let mut builder = X509::builder().expect("builder");
        builder.set_version(2).expect("version");
        builder
            .set_serial_number(
                &BigNum::from_u32(1)
                    .expect("bn")
                    .to_asn1_integer()
                    .expect("serial"),
            )
            .expect("serial");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("nb"))
            .expect("not before");
        builder
            .set_not_after(&Asn1Time::days_from_now(1).expect("na"))
            .expect("not after");
        builder.set_pubkey(&pkey).expect("pubkey");
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .expect("ku"),
            )
            .expect("ku ext");
        builder
            .append_extension(BasicConstraints::new().critical().build().expect("bc"))
            .expect("bc ext");
        builder
            .sign(&pkey, openssl::hash::MessageDigest::sha256())
            .expect("sign");
        let cert = builder.build();
        (
            cert.to_pem().expect("cert pem"),
            pkey.private_key_to_pem_pkcs8().expect("key pem"),
        )
    }

    #[test]
    fn only_a_configured_certificate_can_be_the_signer() {
        let (cert_pem, key_pem) = self_signed_rsa_pair("as2-pin");
        let (other_pem, _) = self_signed_rsa_pair("as2-other");
        let entity = b"Content-Type: text/plain\r\n\r\nhello";
        // The message embeds its signer; NOINTERN never takes it from there.
        let signed = sign_smime_message(entity, &key_pem, &cert_pem).expect("sign");
        let anchors = vec![String::from_utf8(cert_pem.clone()).expect("utf8")];
        let verify = |signer: &[u8]| {
            let signers = [crate::keys::Certificate::from_pem(signer).expect("cert")];
            verify_smime_signed_payload(
                &signed,
                As2SmimeVerificationOptions {
                    signers: &signers,
                    algorithms: crate::crypto::cms_alg::As2Algorithms::Rfc4130,
                    chain_policy: wssec::ChainPolicy {
                        trust_anchor_pems: &anchors,
                        require_chain_validation: true,
                        pre_parsed_trust_anchors: None,
                        pre_built_x509_store: None,
                    },
                    intermediate_ca_pems: &[],
                },
            )
        };
        verify(&cert_pem).expect("the configured signer verifies");
        let err = verify(&other_pem).expect_err("another certificate is not the signer");
        assert!(
            err.message.contains("not a pinned certificate"),
            "{}",
            err.message
        );
    }

    /// SR-005: a second `SignerInfo` is refused before any signature is
    /// verified.
    #[test]
    fn two_signer_infos_are_refused() {
        use der::{Decode as _, Encode as _};
        let (cert_pem, key_pem) = self_signed_rsa_pair("as2-two");
        let signed = sign_smime_message(b"Content-Type: text/plain\r\n\r\nhi", &key_pem, &cert_pem)
            .expect("sign");
        let der = pkcs7_from_smime(&signed)
            .expect("pkcs7")
            .0
            .to_der()
            .expect("der");
        assert!(one_signer_info(&der).is_ok());
        // Re-encode the SignedData with its SignerInfo twice, the copy's
        // signature changed (the certificate SET stays as OpenSSL wrote it).
        use der::asn1::{Any, AnyRef};
        use der::{Reader as _, Tag};
        let info = cms::content_info::ContentInfo::from_der(&der).expect("content info");
        let fields: Vec<Vec<u8>> = AnyRef::from(&info.content)
            .sequence(|reader| {
                let mut fields = Vec::new();
                while !reader.is_finished() {
                    fields.push(reader.decode::<AnyRef<'_>>()?.to_der()?);
                }
                Ok(fields)
            })
            .expect("fields");
        let (set, rest) = fields.split_last().expect("signerInfos");
        let member = AnyRef::from_der(set).expect("set").value().to_vec();
        let mut copy = member.clone();
        *copy.last_mut().expect("signature") ^= 1;
        let set = Any::new(Tag::Set, [member, copy].concat())
            .expect("set")
            .to_der()
            .expect("der");
        let body: Vec<u8> = rest.iter().flatten().copied().chain(set).collect();
        let two = cms::content_info::ContentInfo {
            content_type: info.content_type,
            content: Any::new(Tag::Sequence, body).expect("seq"),
        }
        .to_der()
        .expect("der");
        let err = one_signer_info(&two).err().expect("refused");
        assert!(err.contains("exactly one SignerInfo"), "{err}");
    }
}
