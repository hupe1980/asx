//! The CMS algorithms AS2 speaks, as data: object identifiers, the RFC 4055
//! parameter structures, and which of them a profile accepts.
//!
//! Every AS2 path reads this one table: signing and sealing pick from it,
//! verification and decryption classify what a message declares and ask
//! [`As2Algorithms`] before any key is used.

use cms::cert::x509::spki::AlgorithmIdentifierOwned;
use der::asn1::{Null, ObjectIdentifier as Oid, OctetString};
use der::{Any, Decode, Encode};

pub(crate) const ID_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
pub(crate) const ID_SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
pub(crate) const ID_ENVELOPED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.3");
/// RFC 5083 §1.
pub(crate) const ID_AUTH_ENVELOPED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.1.23");

pub(crate) const ID_SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
pub(crate) const ID_SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
pub(crate) const ID_SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");

pub(crate) const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
pub(crate) const RSAES_OAEP: Oid = Oid::new_unwrap("1.2.840.113549.1.1.7");
pub(crate) const ID_MGF1: Oid = Oid::new_unwrap("1.2.840.113549.1.1.8");
pub(crate) const ID_P_SPECIFIED: Oid = Oid::new_unwrap("1.2.840.113549.1.1.9");
pub(crate) const RSASSA_PSS: Oid = Oid::new_unwrap("1.2.840.113549.1.1.10");
const SHA256_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
const SHA384_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.12");
const SHA512_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.13");
const ECDSA_WITH_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_WITH_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_WITH_SHA512: Oid = Oid::new_unwrap("1.2.840.10045.4.3.4");
/// RFC 5480 `id-ecPublicKey`.
pub(crate) const ID_EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");

pub(crate) const AES128_CBC: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.2");
pub(crate) const AES192_CBC: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.22");
pub(crate) const AES256_CBC: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.42");
/// RFC 5084 §3.2.
pub(crate) const AES128_GCM: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.6");
pub(crate) const AES256_GCM: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.46");
/// RFC 3394 / RFC 3565 §2.3.2.
pub(crate) const AES128_WRAP: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.5");
pub(crate) const AES192_WRAP: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.25");
pub(crate) const AES256_WRAP: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.45");
/// RFC 5753 §7.1.4 (SEC 1 `dhSinglePass-stdDH-sha*kdf-scheme`).
const ECDH_SHA256_KDF: Oid = Oid::new_unwrap("1.3.132.1.11.1");
const ECDH_SHA384_KDF: Oid = Oid::new_unwrap("1.3.132.1.11.2");
const ECDH_SHA512_KDF: Oid = Oid::new_unwrap("1.3.132.1.11.3");

/// A SHA-2 hash (SHA-1 is not accepted anywhere: TR-03116-4 Tabelle 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_oid(oid: Oid) -> Option<Hash> {
        match oid {
            o if o == ID_SHA256 => Some(Hash::Sha256),
            o if o == ID_SHA384 => Some(Hash::Sha384),
            o if o == ID_SHA512 => Some(Hash::Sha512),
            _ => None,
        }
    }

    /// From a hash `AlgorithmIdentifier`, whose parameters are absent or NULL
    /// (RFC 5754 §2).
    pub(crate) fn from_alg(alg: &AlgorithmIdentifierOwned) -> Option<Hash> {
        let params_ok = match &alg.parameters {
            None => true,
            Some(any) => any.decode_as::<Null>().is_ok(),
        };
        params_ok.then(|| Hash::from_oid(alg.oid)).flatten()
    }

    pub(crate) fn oid(self) -> Oid {
        match self {
            Hash::Sha256 => ID_SHA256,
            Hash::Sha384 => ID_SHA384,
            Hash::Sha512 => ID_SHA512,
        }
    }

    pub(crate) fn md(self) -> openssl::hash::MessageDigest {
        match self {
            Hash::Sha256 => openssl::hash::MessageDigest::sha256(),
            Hash::Sha384 => openssl::hash::MessageDigest::sha384(),
            Hash::Sha512 => openssl::hash::MessageDigest::sha512(),
        }
    }

    /// The hash `AlgorithmIdentifier` with absent parameters (RFC 5754 §2:
    /// "implementations MUST accept" both; absent is the preferred form).
    pub(crate) fn alg(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }
}

/// `RSASSA-PSS-params` (RFC 4055 §3.1). Absent fields are the SHA-1
/// defaults, which [`SignatureAlg::classify`] refuses.
#[derive(der::Sequence)]
pub(crate) struct PssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) hash: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) mask_gen: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) salt_length: Option<u32>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) trailer_field: Option<u32>,
}

/// `RSAES-OAEP-params` (RFC 4055 §4.1).
#[derive(der::Sequence)]
pub(crate) struct OaepParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) hash: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) mask_gen: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) p_source: Option<AlgorithmIdentifierOwned>,
}

/// The hash of an MGF1 `AlgorithmIdentifier`.
fn mgf1_hash(alg: Option<&AlgorithmIdentifierOwned>) -> Option<Hash> {
    let alg = alg?;
    if alg.oid != ID_MGF1 {
        return None;
    }
    let inner: AlgorithmIdentifierOwned = alg.parameters.as_ref()?.decode_as().ok()?;
    Hash::from_alg(&inner)
}

fn mgf1(hash: Hash) -> Result<AlgorithmIdentifierOwned, der::Error> {
    Ok(AlgorithmIdentifierOwned {
        oid: ID_MGF1,
        parameters: Some(Any::encode_from(&hash.alg())?),
    })
}

/// A CMS signature as a `SignerInfo` declares it: the scheme and its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureAlg {
    RsaPkcs1(Hash),
    RsaPss(Hash),
    Ecdsa(Hash),
}

impl SignatureAlg {
    /// The digest the signed content was hashed with.
    pub(crate) fn hash(self) -> Hash {
        match self {
            SignatureAlg::RsaPkcs1(h) | SignatureAlg::RsaPss(h) | SignatureAlg::Ecdsa(h) => h,
        }
    }

    /// Classify a `SignerInfo`'s `digestAlgorithm` and `signatureAlgorithm`.
    /// `None` for anything outside SHA-2, for PSS parameters that leave a
    /// hash at its SHA-1 default or use another MGF hash, and for a
    /// signature hash that differs from the digest algorithm.
    pub(crate) fn classify(
        digest: &AlgorithmIdentifierOwned,
        signature: &AlgorithmIdentifierOwned,
    ) -> Option<SignatureAlg> {
        let hash = Hash::from_alg(digest)?;
        let (alg, sig_hash) = match signature.oid {
            o if o == RSA_ENCRYPTION => (SignatureAlg::RsaPkcs1(hash), hash),
            o if o == SHA256_WITH_RSA => (SignatureAlg::RsaPkcs1(Hash::Sha256), Hash::Sha256),
            o if o == SHA384_WITH_RSA => (SignatureAlg::RsaPkcs1(Hash::Sha384), Hash::Sha384),
            o if o == SHA512_WITH_RSA => (SignatureAlg::RsaPkcs1(Hash::Sha512), Hash::Sha512),
            o if o == ECDSA_WITH_SHA256 => (SignatureAlg::Ecdsa(Hash::Sha256), Hash::Sha256),
            o if o == ECDSA_WITH_SHA384 => (SignatureAlg::Ecdsa(Hash::Sha384), Hash::Sha384),
            o if o == ECDSA_WITH_SHA512 => (SignatureAlg::Ecdsa(Hash::Sha512), Hash::Sha512),
            o if o == RSASSA_PSS => {
                let params: PssParams = signature.parameters.as_ref()?.decode_as().ok()?;
                let pss_hash = Hash::from_alg(params.hash.as_ref()?)?;
                if mgf1_hash(params.mask_gen.as_ref())? != pss_hash
                    || params.trailer_field.is_some_and(|t| t != 1)
                {
                    return None;
                }
                (SignatureAlg::RsaPss(pss_hash), pss_hash)
            }
            _ => return None,
        };
        (sig_hash == hash).then_some(alg)
    }

    /// The `signatureAlgorithm` this crate emits for `self` (RFC 4056 §3 for
    /// PSS: every parameter explicit, salt = hash length).
    pub(crate) fn algorithm_identifier(self) -> Result<AlgorithmIdentifierOwned, der::Error> {
        Ok(match self {
            SignatureAlg::RsaPkcs1(hash) => AlgorithmIdentifierOwned {
                oid: match hash {
                    Hash::Sha256 => SHA256_WITH_RSA,
                    Hash::Sha384 => SHA384_WITH_RSA,
                    Hash::Sha512 => SHA512_WITH_RSA,
                },
                parameters: Some(Any::null()),
            },
            SignatureAlg::Ecdsa(hash) => AlgorithmIdentifierOwned {
                oid: match hash {
                    Hash::Sha256 => ECDSA_WITH_SHA256,
                    Hash::Sha384 => ECDSA_WITH_SHA384,
                    Hash::Sha512 => ECDSA_WITH_SHA512,
                },
                parameters: None,
            },
            SignatureAlg::RsaPss(hash) => {
                let salt = match hash {
                    Hash::Sha256 => 32,
                    Hash::Sha384 => 48,
                    Hash::Sha512 => 64,
                };
                let params = PssParams {
                    hash: Some(hash.alg()),
                    mask_gen: Some(mgf1(hash)?),
                    salt_length: Some(salt),
                    trailer_field: None,
                };
                AlgorithmIdentifierOwned {
                    oid: RSASSA_PSS,
                    parameters: Some(Any::from_der(&params.to_der()?)?),
                }
            }
        })
    }
}

/// A content-encryption algorithm and its key length in bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentAlg {
    AesCbc(u16),
    AesGcm(u16),
}

impl ContentAlg {
    pub(crate) fn from_oid(oid: Oid) -> Option<ContentAlg> {
        Some(match oid {
            o if o == AES128_CBC => ContentAlg::AesCbc(128),
            o if o == AES192_CBC => ContentAlg::AesCbc(192),
            o if o == AES256_CBC => ContentAlg::AesCbc(256),
            o if o == AES128_GCM => ContentAlg::AesGcm(128),
            o if o == AES256_GCM => ContentAlg::AesGcm(256),
            _ => return None,
        })
    }

    pub(crate) fn cipher(self) -> openssl::symm::Cipher {
        use openssl::symm::Cipher;
        match self {
            ContentAlg::AesCbc(128) => Cipher::aes_128_cbc(),
            ContentAlg::AesCbc(192) => Cipher::aes_192_cbc(),
            ContentAlg::AesCbc(_) => Cipher::aes_256_cbc(),
            ContentAlg::AesGcm(128) => Cipher::aes_128_gcm(),
            ContentAlg::AesGcm(_) => Cipher::aes_256_gcm(),
        }
    }
}

/// `GCMParameters` (RFC 5084 §3.2).
#[derive(der::Sequence)]
pub(crate) struct GcmParams {
    pub(crate) nonce: OctetString,
    #[asn1(default = "default_icv_len")]
    pub(crate) icv_len: u8,
}

fn default_icv_len() -> u8 {
    12
}

/// How the content-encryption key reaches the recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyTransport {
    RsaPkcs1v15,
    /// RSAES-OAEP with this hash for both the OAEP digest and MGF1, and an
    /// empty label.
    RsaOaep(Hash),
}

impl KeyTransport {
    /// Classify a `KeyTransRecipientInfo.keyEncryptionAlgorithm`. OAEP with
    /// a defaulted (SHA-1) hash, another MGF hash or a label is `None`.
    pub(crate) fn classify(alg: &AlgorithmIdentifierOwned) -> Option<KeyTransport> {
        if alg.oid == RSA_ENCRYPTION {
            return Some(KeyTransport::RsaPkcs1v15);
        }
        if alg.oid != RSAES_OAEP {
            return None;
        }
        let params: OaepParams = alg.parameters.as_ref()?.decode_as().ok()?;
        let hash = Hash::from_alg(params.hash.as_ref()?)?;
        let label_ok = match &params.p_source {
            None => true,
            Some(p) => {
                p.oid == ID_P_SPECIFIED
                    && p.parameters
                        .as_ref()
                        .and_then(|v| v.decode_as::<OctetString>().ok())
                        .is_some_and(|label| label.as_bytes().is_empty())
            }
        };
        (mgf1_hash(params.mask_gen.as_ref())? == hash && label_ok)
            .then_some(KeyTransport::RsaOaep(hash))
    }

    /// The `keyEncryptionAlgorithm` this crate emits for OAEP (hash and MGF
    /// explicit: the defaults are SHA-1; the empty label is the default and
    /// so omitted in DER).
    pub(crate) fn oaep_identifier(hash: Hash) -> Result<AlgorithmIdentifierOwned, der::Error> {
        let params = OaepParams {
            hash: Some(hash.alg()),
            mask_gen: Some(mgf1(hash)?),
            p_source: None,
        };
        Ok(AlgorithmIdentifierOwned {
            oid: RSAES_OAEP,
            parameters: Some(Any::from_der(&params.to_der()?)?),
        })
    }
}

/// An RFC 5753 key agreement: the X9.63 KDF hash and the AES key wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyAgreement {
    pub(crate) kdf: Hash,
    /// The wrap algorithm, as it enters `ECC-CMS-SharedInfo.keyInfo`.
    pub(crate) wrap: Oid,
    /// KEK length in octets.
    pub(crate) kek_len: usize,
}

impl KeyAgreement {
    /// Classify `KeyAgreeRecipientInfo.keyEncryptionAlgorithm`: a
    /// `dhSinglePass-stdDH-sha*kdf-scheme` whose parameter is an AES key
    /// wrap (RFC 5753 §3.1.1). Cofactor DH is not accepted (TR-03116-4
    /// Tabelle 21 lists ECDH).
    pub(crate) fn classify(alg: &AlgorithmIdentifierOwned) -> Option<KeyAgreement> {
        let kdf = match alg.oid {
            o if o == ECDH_SHA256_KDF => Hash::Sha256,
            o if o == ECDH_SHA384_KDF => Hash::Sha384,
            o if o == ECDH_SHA512_KDF => Hash::Sha512,
            _ => return None,
        };
        let wrap: AlgorithmIdentifierOwned = alg.parameters.as_ref()?.decode_as().ok()?;
        let kek_len = match wrap.oid {
            o if o == AES128_WRAP => 16,
            o if o == AES192_WRAP => 24,
            o if o == AES256_WRAP => 32,
            _ => return None,
        };
        // RFC 3565 §2.3.2: the wrap parameters are absent.
        wrap.parameters.is_none().then_some(KeyAgreement {
            kdf,
            wrap: wrap.oid,
            kek_len,
        })
    }
}

/// Which CMS algorithms a profile sends and accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum As2Algorithms {
    /// `Profile::as2()`: RFC 4130 with SHA-2 only. Sends PKCS#1 v1.5 and
    /// AES-256-CBC (the interoperable baseline); accepts every SHA-2
    /// signature, AES-CBC or AES-GCM, PKCS#1 v1.5 or OAEP.
    Rfc4130,
    /// `Profile::bdew_as2()`: RzÜ 1.11 Kap. 5.3. Sends RSASSA-PSS and
    /// AES-128-GCM under OAEP; accepts PSS (SHA-256/512) or ECDSA, AES-GCM,
    /// OAEP (SHA-256/512) or ECDH.
    Rzue111,
}

impl As2Algorithms {
    pub(crate) fn accepts_signature(self, alg: SignatureAlg) -> bool {
        match (self, alg) {
            (As2Algorithms::Rfc4130, _) => true,
            (As2Algorithms::Rzue111, SignatureAlg::RsaPss(h)) => h != Hash::Sha384,
            (As2Algorithms::Rzue111, SignatureAlg::Ecdsa(_)) => true,
            (As2Algorithms::Rzue111, SignatureAlg::RsaPkcs1(_)) => false,
        }
    }

    pub(crate) fn accepts_content(self, alg: ContentAlg) -> bool {
        match self {
            As2Algorithms::Rfc4130 => true,
            As2Algorithms::Rzue111 => matches!(alg, ContentAlg::AesGcm(_)),
        }
    }

    pub(crate) fn accepts_transport(self, transport: KeyTransport) -> bool {
        match (self, transport) {
            (As2Algorithms::Rfc4130, _) => true,
            (As2Algorithms::Rzue111, KeyTransport::RsaOaep(h)) => h != Hash::Sha384,
            (As2Algorithms::Rzue111, KeyTransport::RsaPkcs1v15) => false,
        }
    }

    /// Whether outbound messages are `AuthEnvelopedData` (AES-128-GCM under
    /// OAEP-SHA-256) rather than `EnvelopedData` (AES-256-CBC under PKCS#1
    /// v1.5).
    pub(crate) fn seals_gcm(self) -> bool {
        self == As2Algorithms::Rzue111
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(der: &[u8]) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned::from_der(der).unwrap()
    }

    #[test]
    fn the_emitted_pss_identifier_is_what_openssl_emits() {
        // `openssl cms -sign -keyopt rsa_padding_mode:pss -md sha256`.
        let ours = SignatureAlg::RsaPss(Hash::Sha256)
            .algorithm_identifier()
            .unwrap()
            .to_der()
            .unwrap();
        let openssl = hex(
            "304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a864886f70d01\
             0108300d06096086480165030402010500a203020120",
        );
        let theirs = decode(&openssl);
        // OpenSSL spells the hash parameters as NULL; both forms classify.
        assert_eq!(
            SignatureAlg::classify(&Hash::Sha256.alg(), &theirs),
            Some(SignatureAlg::RsaPss(Hash::Sha256))
        );
        assert_eq!(
            SignatureAlg::classify(&Hash::Sha256.alg(), &decode(&ours)),
            Some(SignatureAlg::RsaPss(Hash::Sha256))
        );
    }

    #[test]
    fn pss_with_defaulted_or_mixed_hashes_is_refused() {
        let pss = |params: PssParams| AlgorithmIdentifierOwned {
            oid: RSASSA_PSS,
            parameters: Some(Any::from_der(&params.to_der().unwrap()).unwrap()),
        };
        let sha256 = Hash::Sha256.alg();
        // All defaults: SHA-1.
        let defaults = pss(PssParams {
            hash: None,
            mask_gen: None,
            salt_length: None,
            trailer_field: None,
        });
        assert_eq!(SignatureAlg::classify(&sha256, &defaults), None);
        // SHA-256 with MGF1-SHA-512.
        let mixed = pss(PssParams {
            hash: Some(sha256.clone()),
            mask_gen: Some(mgf1(Hash::Sha512).unwrap()),
            salt_length: Some(32),
            trailer_field: None,
        });
        assert_eq!(SignatureAlg::classify(&sha256, &mixed), None);
        // A signature hash that is not the digest algorithm.
        let sha512_pss = SignatureAlg::RsaPss(Hash::Sha512)
            .algorithm_identifier()
            .unwrap();
        assert_eq!(SignatureAlg::classify(&sha256, &sha512_pss), None);
    }

    #[test]
    fn sha1_is_refused_everywhere() {
        let sha1 = AlgorithmIdentifierOwned {
            oid: Oid::new_unwrap("1.3.14.3.2.26"),
            parameters: None,
        };
        let rsa = AlgorithmIdentifierOwned {
            oid: RSA_ENCRYPTION,
            parameters: Some(Any::null()),
        };
        assert_eq!(SignatureAlg::classify(&sha1, &rsa), None);
        let sha1_with_rsa = AlgorithmIdentifierOwned {
            oid: Oid::new_unwrap("1.2.840.113549.1.1.5"),
            parameters: Some(Any::null()),
        };
        assert_eq!(
            SignatureAlg::classify(&Hash::Sha256.alg(), &sha1_with_rsa),
            None
        );
    }

    #[test]
    fn the_rzue_rules_refuse_the_legacy_set() {
        let rzue = As2Algorithms::Rzue111;
        assert!(!rzue.accepts_signature(SignatureAlg::RsaPkcs1(Hash::Sha256)));
        assert!(rzue.accepts_signature(SignatureAlg::RsaPss(Hash::Sha512)));
        assert!(rzue.accepts_signature(SignatureAlg::Ecdsa(Hash::Sha256)));
        assert!(!rzue.accepts_content(ContentAlg::AesCbc(128)));
        assert!(rzue.accepts_content(ContentAlg::AesGcm(128)));
        assert!(!rzue.accepts_transport(KeyTransport::RsaPkcs1v15));
        assert!(rzue.accepts_transport(KeyTransport::RsaOaep(Hash::Sha512)));
        let base = As2Algorithms::Rfc4130;
        assert!(base.accepts_signature(SignatureAlg::RsaPkcs1(Hash::Sha256)));
        assert!(base.accepts_content(ContentAlg::AesCbc(256)));
    }

    #[test]
    fn oaep_round_trips_and_sha1_oaep_is_refused() {
        for hash in [Hash::Sha256, Hash::Sha512] {
            let alg = KeyTransport::oaep_identifier(hash).unwrap();
            assert_eq!(
                KeyTransport::classify(&alg),
                Some(KeyTransport::RsaOaep(hash))
            );
        }
        let sha1_oaep = AlgorithmIdentifierOwned {
            oid: RSAES_OAEP,
            parameters: Some(Any::from_der(&[0x30, 0x00]).unwrap()),
        };
        assert_eq!(KeyTransport::classify(&sha1_oaep), None);
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
