//! One anonymous LDAPv3 read: the CRL a distribution point of the form
//! `ldap://host/dn?certificateRevocationList` names (RFC 4511, 4516, 4523).
//!
//! SM-PKI CAs publish CRLs "wahlweise über HTTP oder LDAP" (BSI TR-03109-4),
//! and some publish them over LDAP only. No bind is sent (anonymous, RFC 4511
//! §4.2), no referral is followed, and the CRL is signed, so plain LDAP is as
//! good as plain HTTP.

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const SEQUENCE: u8 = 0x30;
const SEARCH_REQUEST: u8 = 0x63;
const SEARCH_ENTRY: u8 = 0x64;
const SEARCH_DONE: u8 = 0x65;
const SEARCH_REFERENCE: u8 = 0x73;

const CRL: &str = "certificateRevocationList";
/// What a message may hold besides the CRL.
const ENVELOPE: usize = 16 * 1024;

/// The entry an `ldap` URL names. Its scope must be `base` and its attribute
/// the CRL, both of which RFC 4516 §2 also gives an absent field.
pub(crate) fn entry(url: &http::Uri) -> Result<String, String> {
    let mut fields = url.query().unwrap_or_default().split('?');
    let attribute = fields.next().unwrap_or_default();
    let name = attribute.split(';').next().unwrap_or_default();
    if !name.is_empty() && !name.eq_ignore_ascii_case(CRL) {
        return Err(format!("{attribute:?} is not {CRL}"));
    }
    let scope = fields.next().unwrap_or_default();
    if !scope.is_empty() && !scope.eq_ignore_ascii_case("base") {
        return Err(format!("the scope {scope:?} is not \"base\""));
    }
    let dn = percent_decode(url.path().trim_start_matches('/'))?;
    if dn.is_empty() {
        return Err("the URL names no entry".into());
    }
    Ok(dn)
}

fn percent_decode(text: &str) -> Result<String, String> {
    let invalid = || format!("{text:?} is not percent-encoded UTF-8");
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'%' => {
                let mut digit = || bytes.next().and_then(|d| char::from(d).to_digit(16));
                match (digit(), digit()) {
                    (Some(high), Some(low)) => (high * 16 + low) as u8,
                    _ => return Err(invalid()),
                }
            }
            other => other,
        });
    }
    String::from_utf8(out).map_err(|_| invalid())
}

/// Read the CRL of `dn`, at most `max_bytes` long.
pub(crate) async fn read_crl(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    dn: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let io = |e: std::io::Error| format!("LDAP: {e}");
    stream.write_all(&search(dn)).await.map_err(io)?;
    stream.flush().await.map_err(io)?;
    // A server may send references before the entry; it has no reason to
    // send many.
    for _ in 0..8 {
        let message = message(stream, max_bytes + ENVELOPE).await?;
        let (id, rest) = expect(&message, INTEGER)?;
        if id != [1] {
            return Err("the LDAP server closed the session".into());
        }
        let (operation, body, _) = tlv(rest)?;
        match operation {
            SEARCH_ENTRY => {
                if let Some(crl) = crl_of(body)? {
                    return Ok(crl.to_vec());
                }
            }
            SEARCH_REFERENCE => {}
            SEARCH_DONE => {
                let (_, code, _) = tlv(body)?;
                return Err(match code {
                    [0] => format!("the LDAP entry {dn:?} has no {CRL}"),
                    _ => format!("the LDAP search failed with result code {code:?}"),
                });
            }
            other => return Err(format!("unexpected LDAP operation {other:#04x}")),
        }
    }
    Err("the LDAP server sent no result".into())
}

/// The first value of the entry's CRL attribute, whatever its options
/// (`;binary`, RFC 4523 §2).
fn crl_of(entry: &[u8]) -> Result<Option<&[u8]>, String> {
    let (_, rest) = expect(entry, OCTET_STRING)?;
    let (mut attributes, _) = expect(rest, SEQUENCE)?;
    while !attributes.is_empty() {
        let (attribute, next) = expect(attributes, SEQUENCE)?;
        attributes = next;
        let (name, values) = expect(attribute, OCTET_STRING)?;
        let name = name.split(|b| *b == b';').next().unwrap_or_default();
        if name.eq_ignore_ascii_case(CRL.as_bytes()) {
            let (_, set, _) = tlv(values)?;
            if !set.is_empty() {
                return Ok(Some(expect(set, OCTET_STRING)?.0));
            }
        }
    }
    Ok(None)
}

/// `SearchRequest`: base object, `(objectClass=*)`, the one attribute.
fn search(dn: &str) -> Vec<u8> {
    let body = [
        encode(OCTET_STRING, dn.as_bytes()),
        encode(0x0a, &[0]),     // baseObject
        encode(0x0a, &[0]),     // neverDerefAliases
        encode(INTEGER, &[1]),  // sizeLimit
        encode(INTEGER, &[10]), // timeLimit, seconds
        encode(0x01, &[0]),     // typesOnly FALSE
        encode(0x87, b"objectClass"),
        encode(
            SEQUENCE,
            &encode(OCTET_STRING, format!("{CRL};binary").as_bytes()),
        ),
    ]
    .concat();
    let message = [encode(INTEGER, &[1]), encode(SEARCH_REQUEST, &body)].concat();
    encode(SEQUENCE, &message)
}

fn encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else {
        let length = value.len().to_be_bytes();
        let length = &length[length.iter().take_while(|b| **b == 0).count()..];
        out.push(0x80 | length.len() as u8);
        out.extend_from_slice(length);
    }
    out.extend_from_slice(value);
    out
}

/// The content of the next `LDAPMessage`; nothing over `limit` is read.
async fn message(stream: &mut (impl AsyncRead + Unpin), limit: usize) -> Result<Vec<u8>, String> {
    let io = |e: std::io::Error| format!("LDAP: {e}");
    if stream.read_u8().await.map_err(io)? != SEQUENCE {
        return Err("the answer is not an LDAP message".into());
    }
    let length = match stream.read_u8().await.map_err(io)? {
        short @ 0..=0x7f => usize::from(short),
        long @ 0x81..=0x84 => {
            let mut length = 0;
            for _ in 0x80..long {
                length = length << 8 | usize::from(stream.read_u8().await.map_err(io)?);
            }
            length
        }
        _ => return Err("an LDAP message of indefinite or absurd length".into()),
    };
    if length > limit {
        return Err(format!("the LDAP answer exceeds {limit} bytes"));
    }
    let mut content = Vec::new();
    stream
        .take(length as u64)
        .read_to_end(&mut content)
        .await
        .map_err(io)?;
    if content.len() != length {
        return Err("the LDAP answer is truncated".into());
    }
    Ok(content)
}

/// The first element of `input`: tag, content, what follows. LDAP lengths are
/// definite but need not be minimal (RFC 4511 §5.1).
fn tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let malformed = || "malformed LDAP answer".to_string();
    let [tag, first, rest @ ..] = input else {
        return Err(malformed());
    };
    let (length, rest) = match first {
        0..=0x7f => (usize::from(*first), rest),
        0x81..=0x84 => {
            let (octets, rest) = rest
                .split_at_checked(usize::from(first - 0x80))
                .ok_or_else(malformed)?;
            let length = octets.iter().fold(0, |n, b| n << 8 | usize::from(*b));
            (length, rest)
        }
        _ => return Err(malformed()),
    };
    let (content, rest) = rest.split_at_checked(length).ok_or_else(malformed)?;
    Ok((*tag, content, rest))
}

/// The first element of `input`, which must be a `tag`, and what follows.
fn expect(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
    match tlv(input)? {
        (found, content, rest) if found == tag => Ok((content, rest)),
        _ => Err("malformed LDAP answer".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DN: &str = "serialNumber=6,cn=EXAMPLE.CA,o=SM-PKI-DE,c=de";

    fn wrap(id: u8, operation: u8, body: &[u8]) -> Vec<u8> {
        encode(
            SEQUENCE,
            &[encode(INTEGER, &[id]), encode(operation, body)].concat(),
        )
    }

    fn found(attribute: &str, value: &[u8]) -> Vec<u8> {
        let values = encode(0x31, &encode(OCTET_STRING, value));
        let attribute = [encode(OCTET_STRING, attribute.as_bytes()), values].concat();
        let attributes = encode(SEQUENCE, &encode(SEQUENCE, &attribute));
        wrap(
            1,
            SEARCH_ENTRY,
            &[encode(OCTET_STRING, DN.as_bytes()), attributes].concat(),
        )
    }

    fn done(code: u8) -> Vec<u8> {
        wrap(1, SEARCH_DONE, &[0x0a, 1, code, 4, 0, 4, 0])
    }

    /// `read_crl` against a server that answers `answer` and hangs up.
    async fn read(answer: Vec<u8>, max_bytes: usize) -> Result<Vec<u8>, String> {
        let (mut client, mut server) = tokio::io::duplex(1 << 20);
        let request = search(DN);
        let served = tokio::spawn(async move {
            let mut asked = vec![0; request.len()];
            server.read_exact(&mut asked).await.unwrap();
            assert_eq!(asked, request);
            server.write_all(&answer).await.unwrap();
        });
        let crl = read_crl(&mut client, DN, max_bytes).await;
        served.await.unwrap();
        crl
    }

    #[tokio::test]
    async fn the_crl_is_read_whatever_the_attribute_options_and_case() {
        let crl = vec![7; 70_000];
        for name in [
            "certificateRevocationList;binary",
            "certificaterevocationlist",
        ] {
            assert_eq!(read(found(name, &crl), crl.len()).await.unwrap(), crl);
        }
        // A reference before the entry is passed over, never followed.
        let referred = [
            wrap(1, SEARCH_REFERENCE, &encode(OCTET_STRING, b"ldap://x/")),
            found("certificateRevocationList;binary", b"crl"),
        ]
        .concat();
        assert_eq!(read(referred, 10).await.unwrap(), b"crl");
    }

    #[tokio::test]
    async fn everything_else_is_an_error() {
        for (answer, reason) in [
            (done(0), "has no certificateRevocationList"),
            (done(32), "result code [32]"),
            (found("cACertificate;binary", b"x"), "LDAP"),
            (wrap(0, 0x78, &[]), "closed the session"),
            (wrap(1, 0x61, &[]), "unexpected LDAP operation"),
            (b"HTTP/1.1 400 Bad Request".to_vec(), "not an LDAP message"),
            (vec![SEQUENCE, 0x80], "indefinite"),
            (vec![SEQUENCE, 0x84, 0xff, 0xff, 0xff, 0xff], "exceeds"),
            (vec![SEQUENCE, 5, 2, 1], "truncated"),
            (vec![SEQUENCE, 5, 2, 1, 1, SEARCH_ENTRY, 9], "malformed"),
            (vec![], "LDAP"),
        ] {
            let err = read(answer, 10).await.unwrap_err();
            assert!(err.contains(reason), "{reason}: {err}");
        }
    }

    #[test]
    fn the_url_names_one_entry_and_its_crl() {
        let of = |url: &str| entry(&url.parse().unwrap());
        for query in [
            "",
            "?certificateRevocationList",
            "?CertificateRevocationList;binary?base?(objectClass=*)",
        ] {
            let url = format!("ldap://dir.example/{DN}{query}");
            assert_eq!(of(&url).unwrap(), DN, "{query}");
        }
        assert_eq!(of("ldap://dir.example/cn=A%20B").unwrap(), "cn=A B");
        for url in [
            "ldap://dir.example/cn=a?userPassword",
            "ldap://dir.example/cn=a??sub",
            "ldap://dir.example/",
            "ldap://dir.example/cn=%zz",
            "ldap://dir.example/cn=%ff",
        ] {
            assert!(of(url).is_err(), "{url}");
        }
    }
}
