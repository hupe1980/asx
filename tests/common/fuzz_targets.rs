//! The fuzz targets: every parser of untrusted octets, with the seeds the
//! fuzzer starts from. `tests/fuzz_targets.rs` replays the seeds and every
//! input that once failed; `fuzz/` (`just fuzz`) searches for new ones.
//!
//! A target returns whether the parser accepted the input, and panics when an
//! invariant does not hold.
#![allow(dead_code, unreachable_pub)]

use asx::__fuzz::parsers;
use asx::__fuzz::smp::{Id, Question, read_metadata};
use asx::__fuzz::wssec::{
    OwnedChainPolicy, WsSecCanonicalizationProfile, WsSecVerifyOptions, XmlEncPayloadAlgorithm,
    canonicalize_reference, decrypt_swa, encrypt_swa, parse_signature_references,
    verify_enveloped_signature,
};
use asx::Certificate;
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::pkey::PKey;
use openssl::x509::X509;
use std::sync::LazyLock;
use std::time::{Duration, UNIX_EPOCH};

type Run = fn(&[u8]) -> bool;

pub struct Target {
    pub name: &'static str,
    /// Inputs the parser accepts, so that mutations start deep inside it.
    pub seeds: fn() -> Vec<Vec<u8>>,
    pub run: Run,
}

macro_rules! targets {
    ($($name:ident: $seeds:expr;)*) => {
        &[$(Target { name: stringify!($name), seeds: || $seeds, run: $name }),*]
    };
}

pub const TARGETS: &[Target] = targets! {
    c14n: vec![C14N.into(), SIGNED.into(), SMP.into()];
    as4_mime: vec![with_type("multipart/related; boundary=b", AS4_MIME)];
    as4_user_message: vec![USER_MESSAGE.into()];
    as4_signal: vec![RECEIPT.into(), ERROR.into()];
    signature: vec![SIGNED.into(), SIGNED_BY_XMLSEC.into()];
    decryption: vec![encrypted()];
    forgery: (0..GENUINE.len() as u8).map(|i| vec![i]).collect();
    as2_mime: vec![MDN.into(), signed_entity()];
    cms_envelope: vec![enveloped(), ECDH.into()];
    cms_signature: vec![OPAQUE.clone()];
    mdn: vec![MDN.into(), signed_mdn()];
    sbdh: vec![SBDH.into()];
    smp: vec![SMP.into()];
    crl: vec![CRL.clone()];
    ocsp: vec![OCSP.into()];
    ldap: vec![directory_answer()];
    gzip: vec![packed(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()))];
    zlib: vec![asx::__fuzz::compress_cms_zlib(TEXT, 6).unwrap()];
};

// ── XML ─────────────────────────────────────────────────────────────────────

/// `(inclusive, comments, PrefixList)`: every form a signature can name.
pub const C14N_FORMS: [(bool, bool, &[&str]); 6] = [
    (false, false, &[]),
    (false, true, &[]),
    (false, false, &["a", "u", "wsu"]),
    (false, true, &["a", "u", "wsu"]),
    (true, false, &[]),
    (true, true, &[]),
];

/// C14N of a canonical document changes nothing. The fuzzer also compares it
/// with libxml2's.
fn c14n(data: &[u8]) -> bool {
    C14N_FORMS.iter().all(|(inclusive, comments, prefixes)| {
        let form = |xml: &[u8]| parsers::c14n(xml, *inclusive, *comments, prefixes);
        form(data).is_some_and(|once| {
            assert_eq!(
                form(once.as_bytes()).as_ref(),
                Some(&once),
                "C14N is not idempotent"
            );
            true
        })
    })
}

fn as4_user_message(data: &[u8]) -> bool {
    parsers::as4_user_message(data)
}

fn as4_signal(data: &[u8]) -> bool {
    parsers::as4_signal(data)
}

/// Only what the key holder signed verifies.
fn signature(data: &[u8]) -> bool {
    let signed_octets = |xml: &str| -> Vec<Vec<u8>> {
        parse_signature_references(xml)
            .unwrap()
            .iter()
            .map(|r| {
                canonicalize_reference(xml, &r.uri, WsSecCanonicalizationProfile::default())
                    .unwrap()
                    .canonical_bytes
            })
            .collect()
    };
    let Ok(xml) = std::str::from_utf8(data) else {
        return false;
    };
    let pin = [asx::__fuzz::CertFingerprint::from_cert_pem(SIGNER_CERT.as_bytes()).unwrap()];
    let options = WsSecVerifyOptions::new().with_expected_fingerprints(&pin);
    if verify_enveloped_signature(xml, options).is_err() {
        return false;
    }
    let octets = signed_octets(xml);
    assert!(
        [SIGNED, SIGNED_BY_XMLSEC]
            .map(signed_octets)
            .contains(&octets),
        "a signature verified over octets nobody signed"
    );
    true
}

/// The header, a zero octet, the attachment. An open envelope holds what was
/// sealed.
fn decryption(data: &[u8]) -> bool {
    let Some(at) = data.iter().position(|b| *b == 0) else {
        return false;
    };
    let parts = [("part@asx", &data[at + 1..])];
    let Ok(plain) = decrypt_swa(&data[..at], &parts, EC_KEY.as_bytes()) else {
        return false;
    };
    // An envelope that encrypts no part opens nothing. The receive path refuses
    // it: every declared part must be encrypted.
    if plain.is_empty() {
        return false;
    }
    assert_eq!(plain, [TEXT], "a forged ciphertext decrypted");
    true
}

/// What is signed or sealed, and the target that must not take a changed one.
static GENUINE: LazyLock<[(Vec<u8>, Run); 6]> = LazyLock::new(|| {
    [
        (SIGNED.into(), signature),
        (SIGNED_BY_XMLSEC.into(), signature),
        (SMP.into(), smp),
        (encrypted(), decryption),
        (OPAQUE.clone(), cms_signature),
        (OCSP.into(), ocsp),
    ]
});

/// Which genuine message, then edits of it, eight octets each: where (2), how
/// many octets go (1), a range of the message that comes instead (2 + 2, so a
/// signed element can move), one more octet. Mutations of the message itself
/// drift away from it; these stay a few edits from what verifies.
fn forgery(data: &[u8]) -> bool {
    let Some(((genuine, target), edits)) = data
        .split_first()
        .and_then(|(which, edits)| Some((GENUINE.get(usize::from(*which))?, edits)))
    else {
        return false;
    };
    let mut forged = genuine.clone();
    for edit in edits.as_chunks::<8>().0.iter().take(4) {
        let number = |i: usize| usize::from(u16::from_be_bytes([edit[i], edit[i + 1]]));
        let at = number(0) % (forged.len() + 1);
        let end = forged.len().min(at + usize::from(edit[2]));
        let from = number(3) % genuine.len();
        let to = genuine.len().min(from + number(5) % 4096);
        let moved = genuine[from..to]
            .iter()
            .chain(edit[7..].iter().filter(|b| **b != 0));
        forged.splice(at..end, moved.copied());
    }
    target(&forged)
}

fn sbdh(data: &[u8]) -> bool {
    asx::peppol::Envelope::parse(data.to_vec()).is_ok()
}

/// Read with and without its signature; a verified answer is the SMP's.
fn smp(data: &[u8]) -> bool {
    let question = Question {
        participant: Id::parse("participant", "iso6523-actorid-upis::0088:5790002590993").unwrap(),
        document_type: Id::parse("document type", "busdox-docid-qns::urn:oasis:names:specification:ubl:schema:xsd:Invoice-2::Invoice##urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0::2.1").unwrap(),
        process: Id::parse("process", "cenbii-procid-ubl::urn:fdc:peppol.eu:2017:poacc:billing:01:1.0").unwrap(),
    };
    // 2026-12-29, inside the life of the certificates.
    let now = UNIX_EPOCH + Duration::from_secs(1_798_502_400);
    let anchors = OwnedChainPolicy::production(vec![
        include_str!("../fixtures/smp/peppol_root_ca_g3.cert.pem").into(),
        include_str!("../fixtures/smp/peppol_smp_ca_g3.cert.pem").into(),
    ]);
    let verified = |xml: &[u8]| {
        read_metadata(xml, &question, &anchors, now).map(|(answer, _)| format!("{answer:?}"))
    };
    if let Ok(answer) = verified(data) {
        assert_eq!(
            answer,
            verified(SMP.as_bytes()).unwrap(),
            "a forged SMP answer"
        );
    }
    parsers::smp(data, &question, now)
}

// ── MIME ────────────────────────────────────────────────────────────────────

/// The `Content-Type`, a line feed, the body. The parts lie in the body in
/// order and do not overlap.
fn as4_mime(data: &[u8]) -> bool {
    let Some(at) = data.iter().position(|b| *b == b'\n') else {
        return false;
    };
    let (Ok(content_type), body) = (std::str::from_utf8(&data[..at]), &data[at + 1..]) else {
        return false;
    };
    parsers::as4_mime(content_type, body).is_some_and(|parts| disjoint(body, &parts))
}

fn as2_mime(data: &[u8]) -> bool {
    parsers::as2_mime(data).is_some_and(|parts| disjoint(data, &parts))
}

fn disjoint(whole: &[u8], parts: &[&[u8]]) -> bool {
    let mut end = whole.as_ptr() as usize;
    for part in parts {
        let start = part.as_ptr() as usize;
        assert!(end <= start, "a MIME part starts inside the one before");
        end = start + part.len();
    }
    assert!(end <= whole.as_ptr() as usize + whole.len());
    true
}

fn mdn(data: &[u8]) -> bool {
    static SIGNER: LazyLock<Certificate> =
        LazyLock::new(|| Certificate::from_pem(SIGNER_CERT.as_bytes()).unwrap());
    parsers::mdn(data, &SIGNER)
}

// ── CMS, PKIX, LDAP, compression ────────────────────────────────────────────

fn cms_envelope(data: &[u8]) -> bool {
    static RECIPIENTS: LazyLock<Vec<Certificate>> = LazyLock::new(|| {
        [RSA_CERT, EC_CERT]
            .map(|pem| Certificate::from_pem(pem.as_bytes()).unwrap())
            .into()
    });
    parsers::cms_envelope(data, &RECIPIENTS)
}

/// Only what the key holder signed verifies.
fn cms_signature(data: &[u8]) -> bool {
    static SIGNER: LazyLock<Certificate> =
        LazyLock::new(|| Certificate::from_pem(SIGNER_CERT.as_bytes()).unwrap());
    parsers::cms_signed(data, &SIGNER, SIGNER_CERT).is_some_and(|content| {
        assert_eq!(content, TEXT, "a CMS signature verified over other content");
        true
    })
}

fn crl(data: &[u8]) -> bool {
    static ISSUER: LazyLock<X509> = LazyLock::new(|| X509::from_pem(CA_CERT).unwrap());
    parsers::crl(data, &ISSUER)
}

/// Only what the responder signed is a status.
fn ocsp(data: &[u8]) -> bool {
    static CERTS: LazyLock<[Vec<u8>; 2]> = LazyLock::new(|| {
        [include_bytes!("../fixtures/pki/leaf.cert.pem"), CA_CERT]
            .map(|pem| X509::from_pem(pem).unwrap().to_der().unwrap())
    });
    // An hour after the response was produced (2026-05-17T13:04:36Z).
    let now = UNIX_EPOCH + Duration::from_secs(1_779_026_676);
    asx::__fuzz::revocation::ocsp_status(data, &CERTS[0], &CERTS[1], now).is_ok_and(|status| {
        assert_eq!(status, "revoked", "a forged OCSP status");
        true
    })
}

fn ldap(data: &[u8]) -> bool {
    parsers::ldap(data).is_some()
}

const LIMIT: usize = 1 << 16;

fn gzip(data: &[u8]) -> bool {
    parsers::gzip(data, LIMIT).is_some_and(|out| {
        assert!(out.len() <= LIMIT);
        true
    })
}

fn zlib(data: &[u8]) -> bool {
    parsers::zlib(data, LIMIT).is_some_and(|out| {
        assert!(out.len() <= LIMIT);
        true
    })
}

// ── Seeds ───────────────────────────────────────────────────────────────────

const TEXT: &[u8] = b"UNB+UNOC:3+9900000000001:500+9900000000002:500'UNZ+0+1'";
const SIGNER_CERT: &str = include_str!("../fixtures/wssec/ecdsa/p256.cert.pem");
const SIGNER_KEY: &str = include_str!("../fixtures/wssec/ecdsa/p256.key.pem");
const EC_CERT: &str = include_str!("../fixtures/wssec/swa-enc/recipient-bp256.cert.pem");
const EC_KEY: &str = include_str!("../fixtures/wssec/swa-enc/recipient-bp256.key.pem");
const RSA_CERT: &str = include_str!("../fixtures/pki/receipt_signing.cert.pem");
const CA_CERT: &[u8] = include_bytes!("../fixtures/pki/intermediate.cert.pem");

const SIGNED: &str = include_str!("../fixtures/wssec/ecdsa/asx-p256.xml");
const SIGNED_BY_XMLSEC: &str = include_str!("../fixtures/wssec/ecdsa/xmlsec1-p256.xml");
const USER_MESSAGE: &str = include_str!("../fixtures/as4_push_user_message.golden");
const RECEIPT: &str = include_str!("../fixtures/as4_push_signed_receipt.golden");
const SMP: &str = include_str!("../fixtures/smp/peppol_production_signed_service_metadata.xml");
/// By `openssl cms -encrypt -aes-128-gcm -keyopt ecdh_kdf_md:sha256`.
const ECDH: &[u8] = include_bytes!("../fixtures/cms/ecdh-bp256-aes128-gcm.der");
const OCSP: &[u8] = include_bytes!("../fixtures/pki/leaf_stale.ocsp.der");

const C14N: &str = "<?p a?><!--c--><a:r xmlns:a='urn:a' xmlns='urn:d' xmlns:u='urn:u' b='&lt;&#9;' a:c=\"'\">\
    <x xmlns=''/><![CDATA[<&]]>&#13;<a:y z=''>t<?q?></a:y><u:v u:k='1' k='2'/></a:r><!--e-->\n<?s  t ?>";

const ERROR: &str = "<S12:Envelope xmlns:S12='http://www.w3.org/2003/05/soap-envelope' \
    xmlns:eb='http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/'><S12:Header>\
    <eb:Messaging><eb:SignalMessage><eb:MessageInfo><eb:Timestamp>2026-12-29T12:00:00Z</eb:Timestamp>\
    <eb:MessageId>e@b</eb:MessageId><eb:RefToMessageId>m@a</eb:RefToMessageId></eb:MessageInfo>\
    <eb:Error errorCode='EBMS:0004' severity='failure' refToMessageInError='m@a'>\
    <eb:Description xml:lang='en'>d</eb:Description><eb:ErrorDetail>x</eb:ErrorDetail></eb:Error>\
    </eb:SignalMessage></eb:Messaging></S12:Header><S12:Body/></S12:Envelope>";

const AS4_MIME: &str = "\r\n--b\r\nContent-Type: application/soap+xml\r\n\r\n<e/>\r\n\
    --b\r\nContent-ID: <p@a>\r\nContent-Type: application/gzip\r\n\r\npayload\r\n--b--\r\n";

const MDN: &str = "Content-Type: multipart/report; report-type=disposition-notification; boundary=\"r\"\r\n\r\n\
    --r\r\nContent-Type: text/plain\r\n\r\nreceived\r\n\
    --r\r\nContent-Type: message/disposition-notification\r\nContent-Transfer-Encoding: 7bit\r\n\r\n\
    Final-Recipient: rfc822; b\r\nOriginal-Message-ID: <m@a>\r\n\
    Disposition: automatic-action/MDN-sent-automatically;\r\n processed/error: decryption-failed\r\n\
    Received-Content-MIC: ZXELZG2MstvZ8CzynjCRhlEuxafCsnlFN6wFAV9r8AA=, sha-256\r\n\r\n--r--\r\n";

const SBDH: &str = "<StandardBusinessDocument xmlns='http://www.unece.org/cefact/namespaces/StandardBusinessDocumentHeader'>\
    <StandardBusinessDocumentHeader><HeaderVersion>1.0</HeaderVersion>\
    <Sender><Identifier Authority='iso6523-actorid-upis'>0088:1</Identifier></Sender>\
    <Receiver><Identifier Authority='iso6523-actorid-upis'>0088:2</Identifier></Receiver>\
    <DocumentIdentification><Standard>s</Standard><TypeVersion>2.1</TypeVersion>\
    <InstanceIdentifier>i</InstanceIdentifier><Type>Invoice</Type>\
    <CreationDateAndTime>2026-12-29T12:00:00Z</CreationDateAndTime></DocumentIdentification><BusinessScope>\
    <Scope><Type>DOCUMENTID</Type><InstanceIdentifier>urn:x::Invoice##y</InstanceIdentifier></Scope>\
    <Scope><Type>PROCESSID</Type><InstanceIdentifier>urn:p</InstanceIdentifier><Identifier>s</Identifier></Scope>\
    </BusinessScope></StandardBusinessDocumentHeader><Invoice/></StandardBusinessDocument>";

static CRL: LazyLock<Vec<u8>> = LazyLock::new(|| {
    openssl::x509::X509Crl::from_pem(include_bytes!("../fixtures/pki/intermediate.crl.pem"))
        .unwrap()
        .to_der()
        .unwrap()
});

/// `TEXT` signed with ECDSA P-256, the content inside.
static OPAQUE: LazyLock<Vec<u8>> = LazyLock::new(|| {
    CmsContentInfo::sign(
        Some(&X509::from_pem(SIGNER_CERT.as_bytes()).unwrap()),
        Some(&PKey::private_key_from_pem(SIGNER_KEY.as_bytes()).unwrap()),
        None,
        Some(TEXT),
        CMSOptions::BINARY | CMSOptions::NOSMIMECAP,
    )
    .unwrap()
    .to_der()
    .unwrap()
});

fn with_type(content_type: &str, body: &str) -> Vec<u8> {
    format!("{content_type}\n{body}").into_bytes()
}

fn encrypted() -> Vec<u8> {
    let (header, bodies) = encrypt_swa(
        &[("part@asx", "text/plain", TEXT)],
        EC_CERT.as_bytes(),
        XmlEncPayloadAlgorithm::Aes128Gcm,
    )
    .unwrap();
    [header.as_bytes(), &[0], &bodies[0]].concat()
}

/// A raw AS2 message around `payload`, as one entity.
fn as2_entity(payload: &[u8], content_type: &str) -> Vec<u8> {
    let signer = (SIGNER_CERT.as_bytes(), SIGNER_KEY.as_bytes());
    let (content_type, body) =
        asx::__fuzz::as2_raw_message(payload, content_type, Some(signer), None).unwrap();
    [
        format!("Content-Type: {content_type}\r\n\r\n").as_bytes(),
        &body,
    ]
    .concat()
}

fn signed_entity() -> Vec<u8> {
    as2_entity(TEXT, "application/edifact")
}

fn signed_mdn() -> Vec<u8> {
    let (head, body) = MDN.split_once("\r\n\r\n").unwrap();
    as2_entity(
        body.as_bytes(),
        head.strip_prefix("Content-Type: ").unwrap(),
    )
}

fn enveloped() -> Vec<u8> {
    asx::__fuzz::as2_raw_message(TEXT, "application/edifact", None, Some(RSA_CERT.as_bytes()))
        .unwrap()
        .1
}

/// `SearchResultEntry` with one CRL value (RFC 4511 §4.5.2).
fn directory_answer() -> Vec<u8> {
    let tlv = |tag: u8, value: &[u8]| [&[tag, value.len() as u8][..], value].concat();
    let attribute = [
        tlv(4, b"certificateRevocationList;binary"),
        tlv(0x31, &tlv(4, b"crl")),
    ];
    let attributes = tlv(0x30, &tlv(0x30, &attribute.concat()));
    let entry = tlv(0x64, &[tlv(4, b"cn=ca"), attributes].concat());
    tlv(0x30, &[tlv(2, &[1]), entry].concat())
}

fn packed(mut encoder: flate2::write::GzEncoder<Vec<u8>>) -> Vec<u8> {
    use std::io::Write as _;
    encoder.write_all(TEXT).unwrap();
    encoder.finish().unwrap()
}
