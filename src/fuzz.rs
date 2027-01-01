//! The parsers of untrusted octets, one function each, for the fuzz targets
//! (`tests/common/fuzz_targets.rs`; re-exported as `asx::__fuzz::parsers`, not
//! part of the API). Where a signature guards a parser, the function here
//! starts behind it: a mutated input would otherwise never get there.

use crate::as2::mdn::parse_mdn;
use crate::as2::mime::Entity;
use crate::core::SessionContext;
use crate::crypto::as2_smime::{
    As2SmimeVerificationOptions, VerifiedSmimeEntity, verify_signed_data,
};
use crate::crypto::cms_alg::As2Algorithms;
use crate::keys::Certificate;
use crate::xml::{XmlLimits, parse_bytes};

fn session() -> SessionContext {
    SessionContext::new("fuzz", "fuzz", "fuzz").expect("a session")
}

/// The document in C14N 1.0 (`inclusive`) or exclusive C14N with a
/// `PrefixList`.
pub fn c14n(xml: &[u8], inclusive: bool, comments: bool, prefixes: &[&str]) -> Option<String> {
    use crate::crypto::wssec::{WsSecCanonicalizationProfile, canonicalize};
    let mut profile = match inclusive {
        true => WsSecCanonicalizationProfile::inclusive(),
        false => WsSecCanonicalizationProfile::default(),
    };
    profile.include_comments = comments;
    profile.inclusive_ns_prefixes = prefixes.iter().map(|p| p.to_string()).collect();
    canonicalize::canonicalize_document(std::str::from_utf8(xml).ok()?, &profile).ok()
}

/// The SOAP root and the attachments of an AS4 body.
pub fn as4_mime<'a>(content_type: &str, body: &'a [u8]) -> Option<Vec<&'a [u8]>> {
    let session = session();
    crate::as4::stream::extract_multipart_related_payload_if_present(
        body,
        content_type,
        &session,
        "fuzz",
    )
    .ok()?
    .map(|m| {
        std::iter::once(m.soap_xml)
            .chain(m.payloads.iter().map(|p| p.bytes))
            .collect()
    })
}

/// An `eb:UserMessage` envelope.
pub fn as4_user_message(xml: &[u8]) -> bool {
    let session = session();
    parse_bytes(xml, XmlLimits::ENVELOPE, "fuzz").is_ok_and(|doc| {
        crate::as4::parser::parse_as4_user_message_from_doc(&session, &doc).is_ok()
    })
}

/// A receipt or an error signal.
pub fn as4_signal(xml: &[u8]) -> bool {
    let session = session();
    parse_bytes(xml, XmlLimits::ENVELOPE, "fuzz").is_ok_and(|doc| {
        crate::as4::parser::parse_as4_signal_envelope(&doc, &session, "fuzz")
            .is_ok_and(|signal| signal.has_signal_message)
    })
}

/// An AS2 entity through every reader; its parts when it is a multipart.
pub fn as2_mime(entity: &[u8]) -> Option<Vec<&[u8]>> {
    let entity = Entity::parse(entity);
    let _ = entity.decoded();
    if let Ok(crate::as2::mime::Layer::Signed(signed)) = entity.layer() {
        let _ = entity.has_trailer(&signed);
        let _ = entity.signed_parts();
    }
    entity.parts().ok()
}

/// An MDN, read as if its signature by `signer` had verified.
pub fn mdn(entity: &[u8], signer: &Certificate) -> bool {
    parse_mdn(&Entity::parse(entity), false, |entity, _| {
        Ok(VerifiedSmimeEntity {
            digest: crate::crypto::cms_alg::Hash::Sha256,
            entity: entity.signed_parts()?.0.into(),
            signer: signer.clone(),
            signer_path: Vec::new(),
        })
    })
    .is_ok_and(|(mdn, _)| {
        let _ = crate::as2::mdn::parse_disposition(&mdn.disposition);
        true
    })
}

/// A CMS envelope for `recipients`, up to the key operation.
pub fn cms_envelope(cms: &[u8], recipients: &[Certificate]) -> bool {
    crate::as2::cms_keys::parse_envelope(cms, recipients, As2Algorithms::Rfc4130).is_ok()
}

/// The content of an opaque CMS signature by `signer`, a self-signed
/// certificate that is its own anchor.
pub fn cms_signed(cms: &[u8], signer: &Certificate, anchor_pem: &str) -> Option<Vec<u8>> {
    let anchors = [anchor_pem.to_string()];
    verify_signed_data(
        cms,
        None,
        As2SmimeVerificationOptions {
            signers: std::slice::from_ref(signer),
            algorithms: As2Algorithms::Rfc4130,
            chain_policy: crate::crypto::wssec::ChainPolicy {
                trust_anchor_pems: &anchors,
                require_chain_validation: true,
                ..Default::default()
            },
            intermediate_ca_pems: &[],
        },
    )
    .ok()
    .map(|verified| verified.entity.into_owned())
}

/// The answer in SMP metadata, whoever signed it.
pub fn smp(xml: &[u8], question: &crate::smp::Question<'_>, now: std::time::SystemTime) -> bool {
    parse_bytes(xml, XmlLimits::SMP, "fuzz")
        .is_ok_and(|doc| crate::smp::read_answer(doc.root_element(), question, now).is_ok())
}

/// A CRL of the CA `issuer` (DER), its signature not checked.
pub fn crl(der: &[u8], issuer: &openssl::x509::X509Ref) -> bool {
    crate::revocation::crl::read(der, issuer, true).is_ok()
}

/// What a directory server answers to the CRL search.
pub fn ldap(answer: &[u8]) -> Option<Vec<u8>> {
    let mut stream = tokio::io::join(answer, tokio::io::sink());
    let read = crate::transport::ldap::read_crl(&mut stream, "cn=ca", 1 << 16);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(read).poll(&mut context) {
        std::task::Poll::Ready(crl) => crl.ok(),
        std::task::Poll::Pending => None,
    }
}

/// gzip (AS4), at most `limit` octets out.
pub fn gzip(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    crate::crypto::compression::decompress_gzip(data, limit).ok()
}

/// CMS `CompressedData` (AS2), at most `limit` octets out.
pub fn zlib(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    crate::crypto::compression::decompress_cms_zlib(data, limit).ok()
}
