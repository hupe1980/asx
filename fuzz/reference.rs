//! The same input read by an independent implementation.

use crate::fuzz_targets::C14N_FORMS;
use asx::__fuzz::parsers;
use libxml::error::XmlErrorLevel;
use libxml::tree::c14n::{CanonicalizationMode, CanonicalizationOptions};

/// libxml2, which xmlsec1 canonicalizes with: what we accept is well-formed,
/// namespaces included, and has the same canonical form.
pub fn c14n(data: &[u8]) {
    if parsers::c14n(data, false, false, &[]).is_none() {
        return;
    }
    // Not the default, which repairs what is not well-formed.
    let strict = libxml::parser::ParserOptions {
        recover: false,
        ..Default::default()
    };
    let parser = libxml::parser::Parser::default();
    let (doc, problems) = parser
        .parse_string_with_diagnostics(data, strict)
        .unwrap_or_else(|e| panic!("we accept what libxml2 refuses: {e:?}"));
    // A namespace error leaves the document readable. Namespace names are
    // compared as strings, so one that is no URI (99) does no harm.
    if let Some(problem) = problems
        .iter()
        .find(|p| p.code != 99 && !matches!(p.level, XmlErrorLevel::Warning))
    {
        panic!("we accept what libxml2 refuses: {problem:?}");
    }
    for (inclusive, with_comments, prefixes) in C14N_FORMS {
        let options = CanonicalizationOptions {
            mode: match inclusive {
                true => CanonicalizationMode::Canonical1_0,
                false => CanonicalizationMode::ExclusiveCanonical1_0,
            },
            inclusive_ns_prefixes: prefixes.iter().map(|p| p.to_string()).collect(),
            with_comments,
        };
        // libxml2 refuses to canonicalize a relative namespace name.
        if let Ok(theirs) = doc.canonicalize(options, None) {
            let ours = parsers::c14n(data, inclusive, with_comments, prefixes);
            assert_eq!(
                ours,
                Some(theirs),
                "{inclusive} {with_comments} {prefixes:?}"
            );
        }
    }
}

/// `mailparse` on a multipart both accept. It takes every line that starts
/// with the boundary for a delimiter (RFC 2046 §5.1.1: only the boundary and
/// white space), so inputs with such a line are left out.
pub fn mime(data: &[u8]) {
    let (Some(ours), Ok(mail)) = (parsers::as2_mime(data), mailparse::parse_mail(data)) else {
        return;
    };
    let theirs: Vec<&[u8]> = mail.subparts.iter().map(|part| part.raw_bytes).collect();
    if !mail.ctype.mimetype.starts_with("multipart/") {
        return;
    }
    let boundary = mail
        .ctype
        .params
        .get("boundary")
        .cloned()
        .unwrap_or_default();
    let starts = data
        .split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"--")?.strip_prefix(boundary.as_bytes()));
    if !starts
        .clone()
        .all(|rest| matches!(rest, b"" | b"\r" | b"--" | b"--\r"))
    {
        return;
    }
    assert_eq!(ours.len(), theirs.len(), "another number of parts");
    for (ours, theirs) in ours.iter().zip(theirs) {
        assert_eq!(ours.trim_ascii_end(), theirs.trim_ascii_end());
    }
}
