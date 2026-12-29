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

    /// The first usable algorithm of a `Disposition-Notification-Options`
    /// header's `signed-receipt-micalg` (RFC 4130 §7.3).
    pub(crate) fn requested(options: &str) -> Option<Self> {
        options.split(';').find_map(|param| {
            let (name, value) = param.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("signed-receipt-micalg")
                .then(|| {
                    value
                        .split(',')
                        .find_map(|token| Self::parse(token.trim().trim_matches('"')))
                })
                .flatten()
        })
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
        for (options, expected) in [
            (
                "signed-receipt-micalg=required,sha-256",
                Some(As2MicAlgorithm::Sha256),
            ),
            (
                "Signed-Receipt-Micalg=\"required, sha256\"; \
                 signed-receipt-protocol=required,pkcs7-signature",
                Some(As2MicAlgorithm::Sha256),
            ),
            (
                "signed-receipt-protocol=required,pkcs7-signature; \
                 signed-receipt-micalg=required,SHA-384,sha-256",
                Some(As2MicAlgorithm::Sha384),
            ),
            (
                "signed-receipt-micalg=required,sha512",
                Some(As2MicAlgorithm::Sha512),
            ),
            ("signed-receipt-micalg=required,sha-1", None),
            ("signed-receipt-micalg=required,md5", None),
        ] {
            assert_eq!(As2MicAlgorithm::requested(options), expected, "{options}");
        }
    }
}
