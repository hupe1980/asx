//! MIME framing on exact octets: the one place AS2 splits headers from
//! content, a multipart into its parts, and decides what S/MIME layer an
//! entity is.
//!
//! A signature and a MIC cover octets, so nothing here re-serializes or
//! normalizes: every part is a sub-slice of what arrived. An HTTP message's
//! own headers are the headers of its MIME entity (RFC 4130 §2.1, §5.2.1), so
//! [`HttpHead`] supplies them and the body is the entity's body.

use crate::core::{AsxError, ErrorCode, ErrorContext, Result};
use crate::crypto::cms_alg::{ID_AUTH_ENVELOPED_DATA, ID_ENVELOPED_DATA, ID_SIGNED_DATA};
use crate::crypto::compression::OID_CT_COMPRESSED_DATA;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mailparse::ParsedContentType;
use std::borrow::Cow;

fn malformed(detail: impl Into<String>) -> AsxError {
    AsxError::new(
        ErrorCode::ParseFailed,
        detail,
        ErrorContext::new("as2_mime"),
    )
}

/// The entity headers an HTTP message carries.
#[derive(Debug, Clone, Default)]
pub(crate) struct HttpHead {
    content_type: Option<String>,
    transfer_encoding: Option<String>,
}

impl HttpHead {
    pub(crate) fn of(headers: &http::HeaderMap) -> Self {
        let get = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        };
        Self {
            content_type: get("content-type"),
            transfer_encoding: get("content-transfer-encoding"),
        }
    }

    /// The entity whose headers these are and whose body is `body`.
    ///
    /// Two deviations are read as what they can only mean: a message without
    /// a `Content-Type`, and a CMS media type whose body is neither DER nor
    /// base64 but starts with a header field, carry the entity's headers in
    /// the body. (A multipart that repeats its headers needs no rule: they
    /// are its preamble.)
    pub(crate) fn entity<'a>(&self, body: &'a [u8]) -> Entity<'a> {
        let Some(content_type) = &self.content_type else {
            return Entity::parse(body);
        };
        let cms = is_pkcs7_mime(&mailparse::parse_content_type(content_type).mimetype);
        if cms && body.first() != Some(&DER_SEQUENCE) && starts_with_field(body) {
            return Entity::parse(body);
        }
        let mut fields = vec![("content-type".to_string(), content_type.clone())];
        if let Some(encoding) = &self.transfer_encoding {
            fields.push(("content-transfer-encoding".to_string(), encoding.clone()));
        }
        Entity { fields, body }
    }
}

/// A MIME entity to put on the wire: as an HTTP message, or nested as octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outgoing {
    pub(crate) content_type: String,
    pub(crate) body: Vec<u8>,
}

impl Outgoing {
    /// The complete entity: its header block, then the body.
    pub(crate) fn into_entity(self) -> Vec<u8> {
        let mut out = format!("Content-Type: {}\r\n\r\n", self.content_type).into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

/// The S/MIME layer an entity is.
#[derive(Debug)]
pub(crate) enum Layer<'a> {
    Signed(Signed<'a>),
    /// The CMS octets of an `EnvelopedData` or `AuthEnvelopedData`.
    Enveloped(Cow<'a, [u8]>),
    /// The CMS octets of an RFC 5402 `CompressedData`.
    Compressed(Cow<'a, [u8]>),
    /// Not a layer AS2 unwraps: the document itself.
    Content,
}

/// The two S/MIME signature forms (RFC 8551 §3.5).
#[derive(Debug)]
pub(crate) enum Signed<'a> {
    /// `multipart/signed`: detached.
    Multipart,
    /// The CMS octets of a `SignedData` that encapsulates the content.
    Opaque(Cow<'a, [u8]>),
}

/// One MIME entity: unfolded header fields (names in lower case) and the
/// body octets as they arrived.
#[derive(Debug)]
pub(crate) struct Entity<'a> {
    fields: Vec<(String, String)>,
    body: &'a [u8],
}

impl<'a> Entity<'a> {
    /// Split `bytes` at the blank line that ends the header block. Octets
    /// that do not start with a header block are all body.
    pub(crate) fn parse(bytes: &'a [u8]) -> Self {
        let mut fields: Vec<(String, String)> = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let end = memchr::memchr(b'\n', &bytes[at..]).map_or(bytes.len(), |i| at + i);
            let line = &bytes[at..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let next = bytes.len().min(end + 1);
            if line.is_empty() {
                return Self {
                    fields,
                    body: &bytes[next..],
                };
            }
            if matches!(line[0], b' ' | b'\t') && !fields.is_empty() {
                continue_field(&mut fields, &String::from_utf8_lossy(line));
            } else if let Some((name, value)) = field(line) {
                fields.push((name.to_ascii_lowercase(), value));
            } else {
                break;
            }
            at = next;
        }
        Self {
            fields: Vec::new(),
            body: bytes,
        }
    }

    /// The value of `name` (lower case). A header that occurs twice is
    /// ambiguous (which type, which encoding?) and refused.
    fn single(&self, name: &str) -> Result<Option<&str>> {
        let mut found = self.fields.iter().filter(|(n, _)| n == name);
        let first = found.next();
        if found.next().is_some() {
            return Err(AsxError::new(
                ErrorCode::InteropViolation,
                format!("the MIME entity carries the {name} header more than once"),
                ErrorContext::new("as2_mime"),
            ));
        }
        Ok(first.map(|(_, v)| v.as_str()).filter(|v| !v.is_empty()))
    }

    /// The `Content-Type` as written.
    pub(crate) fn content_type(&self) -> Result<Option<&str>> {
        self.single("content-type")
    }

    /// The parsed `Content-Type`; `text/plain` when there is none (RFC 2045
    /// §5.2).
    pub(crate) fn media(&self) -> Result<ParsedContentType> {
        Ok(mailparse::parse_content_type(
            self.content_type()?.unwrap_or("text/plain"),
        ))
    }

    /// The body with its `Content-Transfer-Encoding` removed. `binary`,
    /// `8bit`, `7bit` and no encoding are the octets themselves.
    pub(crate) fn decoded(&self) -> Result<Cow<'a, [u8]>> {
        let encoding = self
            .single("content-transfer-encoding")?
            .unwrap_or_default()
            .to_ascii_lowercase();
        match encoding.as_str() {
            "base64" => base64_text(self.body)
                .map(Cow::Owned)
                .ok_or_else(|| malformed("the MIME entity has invalid base64 content")),
            "quoted-printable" => {
                let mut entity = b"Content-Transfer-Encoding: quoted-printable\r\n\r\n".to_vec();
                entity.extend_from_slice(self.body);
                mailparse::parse_mail(&entity)
                    .and_then(|mail| mail.get_body_raw())
                    .map(Cow::Owned)
                    .map_err(|e| malformed(format!("invalid quoted-printable content: {e}")))
            }
            _ => Ok(Cow::Borrowed(self.body)),
        }
    }

    /// The body as CMS octets: BER as it is, otherwise base64, whatever the
    /// transfer encoding claims. The two cannot be confused: a `ContentInfo`
    /// starts with 0x30, its base64 with `M`.
    fn cms_octets(&self) -> Option<Cow<'a, [u8]>> {
        if self.body.first() == Some(&DER_SEQUENCE) {
            return Some(Cow::Borrowed(self.body));
        }
        base64_text(self.body).map(Cow::Owned)
    }

    /// Which S/MIME layer this is. The CMS content type decides; the
    /// `smime-type` parameter, which partners omit or get wrong, only names a
    /// structure too damaged to say.
    pub(crate) fn layer(&self) -> Result<Layer<'a>> {
        let media = self.media()?;
        if media.mimetype == "multipart/signed" {
            return Ok(Layer::Signed(Signed::Multipart));
        }
        if !is_pkcs7_mime(&media.mimetype) {
            return Ok(Layer::Content);
        }
        let octets = self.cms_octets().unwrap_or(Cow::Borrowed(&[]));
        let is = |oid: &[u8]| content_info_type(&octets) == Some(oid);
        let known = content_info_type(&octets).is_some();
        let claims = |names: &[&str]| {
            !known
                && media
                    .params
                    .get("smime-type")
                    .is_some_and(|t| names.iter().any(|n| t.eq_ignore_ascii_case(n)))
        };
        Ok(
            if is(ID_ENVELOPED_DATA.as_bytes())
                || is(ID_AUTH_ENVELOPED_DATA.as_bytes())
                || claims(&["enveloped-data", "authEnveloped-data"])
            {
                Layer::Enveloped(octets)
            } else if is(ID_SIGNED_DATA.as_bytes()) || claims(&["signed-data"]) {
                Layer::Signed(Signed::Opaque(octets))
            } else if is(OID_CT_COMPRESSED_DATA) || claims(&["compressed-data"]) {
                Layer::Compressed(octets)
            } else {
                Layer::Content
            },
        )
    }

    /// The body parts of a multipart, octet for octet.
    pub(crate) fn parts(&self) -> Result<Vec<&'a [u8]>> {
        self.split().map(|(parts, _)| parts)
    }

    /// The parts, and what follows the closing delimiter.
    fn split(&self) -> Result<(Vec<&'a [u8]>, &'a [u8])> {
        let media = self.media()?;
        let boundary = media
            .params
            .get("boundary")
            .filter(|b| !b.is_empty())
            .ok_or_else(|| {
                AsxError::new(
                    ErrorCode::InteropViolation,
                    format!("{} is missing its boundary parameter", media.mimetype),
                    ErrorContext::new("as2_mime"),
                )
            })?;
        split_parts(self.body, boundary)
            .ok_or_else(|| malformed("the multipart has no complete set of boundary delimiters"))
    }

    /// Whether octets other than white space follow the signed structure of
    /// this entity. MIME and BER readers ignore them; behind an envelope
    /// without an authentication tag they are where an attacker appends
    /// ciphertext blocks to a genuine message to learn their padding.
    pub(crate) fn has_trailer(&self, signed: &Signed<'_>) -> Result<bool> {
        let rest = match signed {
            Signed::Multipart => {
                let (_, epilogue) = self.split()?;
                epilogue
            }
            Signed::Opaque(cms) => ber_end(cms).map_or(&cms[..], |end| &cms[end..]),
        };
        Ok(!rest.trim_ascii().is_empty())
    }

    /// The signed octets and the CMS signature of a `multipart/signed`
    /// (RFC 1847 §2.1: exactly two parts).
    pub(crate) fn signed_parts(&self) -> Result<(&'a [u8], Cow<'a, [u8]>)> {
        let parts = self.parts()?;
        let [content, signature] = parts.as_slice() else {
            return Err(malformed("multipart/signed must have exactly two parts"));
        };
        let signature = Entity::parse(signature);
        let mimetype = signature.media()?.mimetype;
        if !matches!(
            mimetype.as_str(),
            "application/pkcs7-signature" | "application/x-pkcs7-signature"
        ) {
            return Err(malformed(format!(
                "the second part of multipart/signed is {mimetype}, not application/pkcs7-signature"
            )));
        }
        let octets = signature
            .cms_octets()
            .ok_or_else(|| malformed("the signature part is neither DER nor base64"))?;
        Ok((content, octets))
    }
}

/// The header fields of `text`, unfolded, in order. Lines that are not
/// fields are skipped.
pub(crate) fn fields(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with([' ', '\t']) && !out.is_empty() {
            continue_field(&mut out, line);
        } else if let Some((name, value)) = field(line.as_bytes()) {
            out.push((name.to_ascii_lowercase(), value));
        }
    }
    out
}

const DER_SEQUENCE: u8 = 0x30;

fn is_pkcs7_mime(mimetype: &str) -> bool {
    matches!(
        mimetype,
        "application/pkcs7-mime" | "application/x-pkcs7-mime"
    )
}

/// `name: value` with an RFC 5322 field name.
fn field(line: &[u8]) -> Option<(&str, String)> {
    let colon = memchr::memchr(b':', line)?;
    let name = line[..colon].trim_ascii_end();
    let token = !name.is_empty() && name.iter().all(|b| (0x21..0x7f).contains(b));
    let value = String::from_utf8_lossy(&line[colon + 1..]);
    token
        .then(|| std::str::from_utf8(name).ok())
        .flatten()
        .map(|name| (name, value.trim().to_string()))
}

/// RFC 5322 §2.2.3: a continuation line belongs to the field before it.
fn continue_field(fields: &mut [(String, String)], line: &str) {
    if let Some((_, value)) = fields.last_mut() {
        if !value.is_empty() {
            value.push(' ');
        }
        value.push_str(line.trim());
    }
}

/// Whether the first line of `bytes` is a header field.
pub(crate) fn starts_with_field(bytes: &[u8]) -> bool {
    let end = memchr::memchr(b'\n', bytes).unwrap_or(bytes.len());
    field(&bytes[..end]).is_some()
}

fn base64_text(text: &[u8]) -> Option<Vec<u8>> {
    let compact: Vec<u8> = text
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    STANDARD.decode(compact).ok()
}

/// The `contentType` OID of a BER `ContentInfo` (definite or indefinite
/// length).
fn content_info_type(ber: &[u8]) -> Option<&[u8]> {
    let (&tag, rest) = ber.split_first()?;
    let (&length, rest) = rest.split_first()?;
    let long = if length & 0x80 == 0 { 0 } else { length & 0x7f };
    let rest = rest.get(usize::from(long)..)?;
    let [0x06, len, oid @ ..] = rest else {
        return None;
    };
    (tag == DER_SEQUENCE)
        .then(|| oid.get(..usize::from(*len)))
        .flatten()
}

/// Where the first BER element of `ber` ends (definite or indefinite length).
fn ber_end(ber: &[u8]) -> Option<usize> {
    let mut at = 0;
    let mut open = 0usize;
    loop {
        let tag = *ber.get(at)?;
        at += 1;
        if tag & 0x1f == 0x1f {
            while ber.get(at)? & 0x80 != 0 {
                at += 1;
            }
            at += 1;
        }
        let length = *ber.get(at)?;
        at += 1;
        match length {
            0x80 => open += 1,
            0 if tag == 0 => open = open.checked_sub(1)?,
            short if short < 0x80 => at += usize::from(short),
            long => {
                let octets = ber.get(at..at + usize::from(long & 0x7f))?;
                at += octets.len();
                let length = octets.iter().try_fold(0usize, |n, b| {
                    n.checked_mul(256)?.checked_add(usize::from(*b))
                })?;
                at = at.checked_add(length)?;
            }
        }
        if at > ber.len() {
            return None;
        }
        if open == 0 {
            return Some(at);
        }
    }
}

/// Split a multipart body at its delimiter lines (RFC 2046 §5.1.1). The line
/// break before a delimiter belongs to the delimiter; it is a bare LF where
/// the part's opening delimiter line ended in one, so that a part ending in
/// CR keeps it. Returns the parts and the epilogue; `None` without an opening
/// and a closing delimiter.
fn split_parts<'a>(body: &'a [u8], boundary: &str) -> Option<(Vec<&'a [u8]>, &'a [u8])> {
    let delimiter = format!("--{boundary}");
    let mut parts = Vec::new();
    let mut open: Option<(usize, bool)> = None;
    for at in memchr::memmem::find_iter(body, delimiter.as_bytes()) {
        if at > 0 && body[at - 1] != b'\n' {
            continue;
        }
        let after = at + delimiter.len();
        let eol = memchr::memchr(b'\n', &body[after..]).map(|i| after + i);
        let line = &body[after..eol.unwrap_or(body.len())];
        let (closing, padding) = match line.strip_prefix(b"--") {
            Some(padding) => (true, padding),
            None => (false, line),
        };
        if !padding.trim_ascii().is_empty() {
            continue; // a longer boundary, or content
        }
        if let Some((start, crlf)) = open {
            let mut end = at.max(start + 1) - 1;
            if crlf && end > start && body[end - 1] == b'\r' {
                end -= 1;
            }
            parts.push(&body[start..end]);
        }
        if closing {
            let epilogue = eol.map_or(&[][..], |eol| &body[eol + 1..]);
            return open.map(|_| (parts, epilogue));
        }
        open = Some((eol? + 1, line.ends_with(b"\r")));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(content_type: &str) -> HttpHead {
        HttpHead {
            content_type: Some(content_type.to_string()),
            transfer_encoding: None,
        }
    }

    #[test]
    fn a_header_block_is_split_at_the_first_blank_line() {
        let e = Entity::parse(b"Content-Type: a/b;\r\n name=x\r\nX: y\r\n\r\nbody\r\n\r\nmore");
        assert_eq!(e.content_type().unwrap(), Some("a/b; name=x"));
        assert_eq!(e.body, b"body\r\n\r\nmore");
        // No header block: all body, blank lines included.
        for bare in [
            &b"ISA*00*\n\nGS*"[..],
            b"",
            b"Content-Type: x/y",
            b"a b: c\n\nd",
        ] {
            assert_eq!(Entity::parse(bare).body, bare);
        }
        // An empty header block.
        assert_eq!(Entity::parse(b"\r\nbody").body, b"body");
    }

    #[test]
    fn a_repeated_header_is_refused() {
        let e = Entity::parse(b"Content-Type: a/b\r\ncontent-type: c/d\r\n\r\nx");
        assert_eq!(
            e.content_type().unwrap_err().code,
            ErrorCode::InteropViolation
        );
        let e = Entity::parse(
            b"Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: binary\r\n\r\nSVNB",
        );
        assert!(e.decoded().is_err());
    }

    #[test]
    fn transfer_encodings_are_removed() {
        let decode = |encoding: &str, body: &str| {
            let raw = format!("Content-Transfer-Encoding: {encoding}\r\n\r\n{body}");
            Entity::parse(raw.as_bytes())
                .decoded()
                .map(|b| b.into_owned())
        };
        assert_eq!(decode("Base64", "SVN\r\nB").unwrap(), b"ISA");
        assert_eq!(decode("quoted-printable", "a=3Db=\r\nc").unwrap(), b"a=bc");
        assert_eq!(decode("binary", "a=3D\n").unwrap(), b"a=3D\n");
        assert!(decode("base64", "!").is_err());
    }

    /// RFC 2046 §5.1.1 on exact octets, with CRLF and with LF framing.
    #[test]
    fn parts_keep_every_octet() {
        for content in [
            &b"a\nb\n"[..],
            b"a\r\nb\r\n",
            b"ends in cr\r",
            b"--bb\r\n--b x",
            b"\xff\x00\r",
            b"",
        ] {
            for eol in ["\r\n", "\n"] {
                let mut body = format!("preamble{eol}--b{eol}").into_bytes();
                body.extend_from_slice(content);
                body.extend_from_slice(format!("{eol}--b \t{eol}two{eol}--b--{eol}x").as_bytes());
                assert_eq!(
                    split_parts(&body, "b").unwrap(),
                    (vec![content, b"two"], &b"x"[..]),
                    "{content:?} {eol:?}"
                );
            }
        }
        // An empty part whose delimiters are adjacent lines.
        assert_eq!(split_parts(b"--b\r\n--b--", "b").unwrap().0, [b""]);
        for incomplete in [
            "",
            "--b",
            "--b\r\nx",
            "--b--",
            "--b\r\nx\r\n--b",
            "x--b\n--b--",
        ] {
            assert_eq!(
                split_parts(incomplete.as_bytes(), "b"),
                None,
                "{incomplete}"
            );
        }
    }

    #[test]
    fn a_ber_element_ends_where_its_length_says() {
        for element in [
            &b"\x30\x00"[..],
            b"\x04\x02\x00\x00",
            b"\x04\x81\x01x",
            b"\x1f\x81\x01\x01x",
            b"\x30\x80\x04\x02\x00\x00\xa0\x80\x02\x01\x05\x00\x00\x00\x00",
        ] {
            assert_eq!(ber_end(element), Some(element.len()));
            let longer = [element, b"tail"].concat();
            assert_eq!(ber_end(&longer), Some(element.len()));
            for cut in 0..element.len() {
                assert_eq!(ber_end(&element[..cut]), None, "{element:?} {cut}");
            }
        }
        assert_eq!(ber_end(b"\x00\x00"), None);
        assert_eq!(
            ber_end(&[0x04, 0x88, 255, 255, 255, 255, 255, 255, 255, 255]),
            None
        );
        assert_eq!(ber_end(&[0x04, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn multipart_signed_has_two_parts_and_a_signature() {
        let body = |parts: &str| format!("--s\r\n{parts}\r\n--s--\r\n");
        let signed = head("multipart/signed; boundary=\"s\"");
        let good = body("x\r\n--s\r\nContent-Type: application/x-pkcs7-signature\r\n\r\nMAA=");
        let (content, signature) = signed.entity(good.as_bytes()).signed_parts().unwrap();
        assert_eq!((content, signature.as_ref()), (&b"x"[..], &b"\x30\x00"[..]));
        for bad in [
            body("x"),
            body("x\r\n--s\r\nContent-Type: text/plain\r\n\r\nMAA="),
            body("x\r\n--s\r\nContent-Type: application/pkcs7-signature\r\n\r\nMAA=\r\n--s\r\ny"),
        ] {
            assert!(signed.entity(bad.as_bytes()).signed_parts().is_err());
        }
        let no_boundary = head("multipart/signed").entity(good.as_bytes()).parts();
        assert_eq!(no_boundary.unwrap_err().code, ErrorCode::InteropViolation);
    }

    /// The CMS content type decides, in DER and base64, whatever `smime-type`
    /// says; a structure too damaged to say falls back to it.
    #[test]
    fn the_layer_is_the_cms_content_type() {
        let info = |oid: &[u8]| {
            let mut der = vec![0x30, 0x80, 0x06, oid.len() as u8];
            der.extend_from_slice(oid);
            der
        };
        let name = |content_type: &str, body: &[u8]| match head(content_type).entity(body).layer() {
            Ok(Layer::Enveloped(_)) => "enveloped",
            Ok(Layer::Signed(Signed::Opaque(_))) => "opaque",
            Ok(Layer::Signed(Signed::Multipart)) => "multipart",
            Ok(Layer::Compressed(_)) => "compressed",
            Ok(Layer::Content) => "content",
            Err(_) => "error",
        };
        for (oid, expected) in [
            (ID_ENVELOPED_DATA.as_bytes(), "enveloped"),
            (ID_AUTH_ENVELOPED_DATA.as_bytes(), "enveloped"),
            (ID_SIGNED_DATA.as_bytes(), "opaque"),
            (OID_CT_COMPRESSED_DATA, "compressed"),
            (&[0x2a], "content"),
        ] {
            let der = info(oid);
            for ct in [
                "application/pkcs7-mime",
                "Application/X-PKCS7-MIME; smime-type=enveloped-data",
            ] {
                assert_eq!(name(ct, &der), expected);
                assert_eq!(name(ct, STANDARD.encode(&der).as_bytes()), expected);
            }
            assert_eq!(name("application/octet-stream", &der), "content");
        }
        let claims = "application/pkcs7-mime; smime-type=Enveloped-Data";
        assert_eq!(name(claims, b"junk"), "enveloped");
        assert_eq!(name(claims, b""), "enveloped");
        assert_eq!(name("application/pkcs7-mime", b"junk"), "content");
        assert_eq!(name("Multipart/Signed; boundary=x", b""), "multipart");
        // A body that repeats the entity's headers.
        let repeated = b"Content-Type: application/pkcs7-mime\r\n\r\nMAA=";
        assert_eq!(head(claims).entity(repeated).body, b"MAA=");
    }
}
