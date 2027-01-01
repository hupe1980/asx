//! The internal types the AS2 send and receive paths are configured with and
//! report through.

use super::cms_seal::SmimeCipher;

/// Algorithm of the RFC 4130 §7.3.1 Message Integrity Check (MIC). SHA-1 and
/// MD5 are not implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum As2MicAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl As2MicAlgorithm {
    /// The algorithm a partner names. RFC 5751 §3.4.3.2 spells it `sha-256`;
    /// older implementations write `sha256`.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "sha-256" | "sha256" => Some(Self::Sha256),
            "sha-384" | "sha384" => Some(Self::Sha384),
            "sha-512" | "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

impl From<crate::crypto::cms_alg::Hash> for As2MicAlgorithm {
    fn from(hash: crate::crypto::cms_alg::Hash) -> Self {
        use crate::crypto::cms_alg::Hash;
        match hash {
            Hash::Sha256 => Self::Sha256,
            Hash::Sha384 => Self::Sha384,
            Hash::Sha512 => Self::Sha512,
        }
    }
}

/// What a sender's `Disposition-Notification-Options` ask of the MIC
/// (`signed-receipt-micalg`, RFC 4130 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MicRequest {
    /// The first algorithm of the list this side supports.
    Named(As2MicAlgorithm),
    /// None named, or only unsupported ones marked `optional`: the digest of
    /// the message's signature (RFC 4130 §7.4.3).
    SignatureDigest,
    /// Only unsupported ones, marked `required` (RFC 4130 §7.5.3).
    Unsupported,
}

impl MicRequest {
    pub(crate) fn of(options: &str) -> Self {
        let Some(value) = options.split(';').find_map(|param| {
            let (name, value) = param.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("signed-receipt-micalg")
                .then_some(value)
        }) else {
            return Self::SignatureDigest;
        };
        let mut required = false;
        let mut unsupported = false;
        for token in value.split(',').map(|t| t.trim().trim_matches('"').trim()) {
            if let Some(algorithm) = As2MicAlgorithm::parse(token) {
                return Self::Named(algorithm);
            }
            if token.eq_ignore_ascii_case("required") {
                required = true;
            } else if !token.is_empty() && !token.eq_ignore_ascii_case("optional") {
                unsupported = true;
            }
        }
        if required && unsupported {
            Self::Unsupported
        } else {
            Self::SignatureDigest
        }
    }
}

/// How an outbound message is packaged; it is always signed and encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct As2SendPolicy {
    pub(crate) mic_algorithm: As2MicAlgorithm,
    pub(crate) encryption_cipher: SmimeCipher,
}

/// Parsed MDN (RFC 4130 §7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedMdn {
    pub(crate) original_message_id: Option<String>,
    pub(crate) disposition: String,
    pub(crate) received_content_mic: Option<String>,
    pub(crate) is_signed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_requested_mic_algorithm_is_the_first_usable_one() {
        use As2MicAlgorithm::{Sha256, Sha384, Sha512};
        use MicRequest::{Named, SignatureDigest, Unsupported};
        for (options, expected) in [
            ("signed-receipt-micalg=required,sha-256", Named(Sha256)),
            (
                "Signed-Receipt-Micalg=\"required, sha256\"; \
                 signed-receipt-protocol=required,pkcs7-signature",
                Named(Sha256),
            ),
            (
                "signed-receipt-protocol=required,pkcs7-signature; \
                 signed-receipt-micalg=required,SHA-384,sha-256",
                Named(Sha384),
            ),
            ("signed-receipt-micalg=required,sha512", Named(Sha512)),
            ("signed-receipt-micalg=required,sha1,sha-512", Named(Sha512)),
            ("signed-receipt-micalg=required,sha-1", Unsupported),
            ("signed-receipt-micalg=\"Required, md5, sha1\"", Unsupported),
            ("signed-receipt-micalg=optional,sha1,md5", SignatureDigest),
            ("signed-receipt-micalg=sha1", SignatureDigest),
            ("signed-receipt-micalg=required", SignatureDigest),
            (
                "signed-receipt-protocol=required,pkcs7-signature",
                SignatureDigest,
            ),
            ("", SignatureDigest),
        ] {
            assert_eq!(MicRequest::of(options), expected, "{options}");
        }
    }
}
