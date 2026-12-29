//! The MDN (RFC 4130 §7, RFC 3798): reading a partner's, bound to its
//! signature, and writing ours.

use super::mime::{self, Entity, Layer, Signed};
use super::{As2MicAlgorithm, ParsedMdn, split_mic};
use crate::core::{AsxError, ErrorCode, ErrorContext, Result};
use crate::crypto::as2_smime::VerifiedSmimeEntity;
use std::borrow::Cow;

fn refuse(code: ErrorCode, detail: impl Into<String>) -> AsxError {
    AsxError::new(code, detail, ErrorContext::new("as2_receive_mdn_parse"))
}

/// Compare a received `Received-Content-MIC` with the one of the sent
/// message: the digest octets and, when the partner names one, the algorithm
/// (RFC 4130 §7.4.3).
pub(super) fn mic_values_match(actual: &str, expected: &str) -> bool {
    let (Some((actual_alg, actual)), Some((expected_alg, expected))) =
        (split_mic(actual), split_mic(expected))
    else {
        return false;
    };
    let same_algorithm = actual_alg.is_empty()
        || As2MicAlgorithm::parse(&actual_alg)
            .is_some_and(|alg| Some(alg) == As2MicAlgorithm::parse(&expected_alg));
    same_algorithm && crate::core::constant_time_eq(&actual, &expected)
}

/// Read the MDN in `entity`. A signed MDN is verified with `verify` first and
/// every field is read from the octets the signature covers; an unsigned one
/// is refused when `require_signed`.
pub(crate) fn parse_mdn<'a>(
    entity: &Entity<'a>,
    require_signed: bool,
    verify: impl FnOnce(&Entity<'a>, &Signed<'_>) -> Result<VerifiedSmimeEntity<'a>>,
) -> Result<(ParsedMdn, Option<VerifiedSmimeEntity<'a>>)> {
    let verified = match entity.layer()? {
        Layer::Signed(signed @ Signed::Multipart) => {
            // A present signature that fails is fatal.
            Some(verify(entity, &signed).map_err(|err| {
                refuse(
                    ErrorCode::SecurityVerificationFailed,
                    format!("signed MDN signature verification failed: {err}"),
                )
            })?)
        }
        // RFC 4130 §7.3: an unsigned MDN where a signed one was requested
        // proves nothing about who received the message.
        _ if require_signed => {
            return Err(refuse(
                ErrorCode::SecurityVerificationFailed,
                "a signed MDN was requested but the received MDN is not multipart/signed",
            ));
        }
        _ => None,
    };
    let fields = match &verified {
        Some(verified) => Fields::read(&Entity::parse(&verified.entity), true)?,
        None => Fields::read(entity, false)?,
    };
    let disposition = fields
        .disposition
        .ok_or_else(|| refuse(ErrorCode::ParseFailed, "mdn is missing disposition field"))?;
    if !disposition
        .to_ascii_lowercase()
        .contains("automatic-action/")
    {
        return Err(refuse(
            ErrorCode::InteropViolation,
            "the MDN disposition is not an automatic-action",
        ));
    }
    if fields.final_recipient.is_none() {
        return Err(refuse(
            ErrorCode::InteropViolation,
            "the MDN has no Final-Recipient",
        ));
    }
    Ok((
        ParsedMdn {
            original_message_id: fields.original_message_id,
            disposition,
            received_content_mic: fields.received_content_mic,
            is_signed: verified.is_some(),
        },
        verified,
    ))
}

/// The `Original-Message-ID` an MDN claims, its signature unverified.
pub(super) fn claimed_message_id(entity: &Entity<'_>) -> Option<String> {
    let fields = match entity.layer().ok()? {
        Layer::Signed(Signed::Multipart) => {
            Fields::read(&Entity::parse(entity.signed_parts().ok()?.0), true)
        }
        _ => Fields::read(entity, false),
    };
    fields.ok()?.original_message_id
}

/// The fields of a `message/disposition-notification` this side acts on.
#[derive(Debug)]
struct Fields {
    final_recipient: Option<String>,
    original_message_id: Option<String>,
    disposition: Option<String>,
    received_content_mic: Option<String>,
}

impl Fields {
    fn read(entity: &Entity<'_>, signed: bool) -> Result<Self> {
        let raw = notification(entity, signed)?;
        let text = std::str::from_utf8(&raw).map_err(|_| {
            refuse(
                ErrorCode::ParseFailed,
                "the MDN notification is not valid UTF-8",
            )
        })?;
        let fields = mime::fields(text);
        // A second occurrence of a field that decides the outcome is
        // ambiguous. Others may repeat: RFC 3798 §3.1 allows any number of
        // Error, Failure, Warning and extension fields.
        let single = |name: &str| {
            let mut found = fields.iter().filter(|(n, _)| n == name);
            let first = found.next().map(|(_, value)| value.clone());
            if found.next().is_some() {
                return Err(refuse(
                    ErrorCode::InteropViolation,
                    format!("mdn contains duplicate {name} field"),
                ));
            }
            Ok(first)
        };
        Ok(Self {
            final_recipient: single("final-recipient")?,
            original_message_id: single("original-message-id")?,
            disposition: single("disposition")?,
            received_content_mic: single("received-content-mic")?,
        })
    }
}

/// The octets of the machine-readable part: the `multipart/report`'s second
/// part (RFC 3798 §3), or signed content that is itself a disposition
/// notification.
///
/// The part is identified by its media type: reading a `Disposition:` line out
/// of anything else would let a human-readable part decide the outcome. Two
/// notifications are two verdicts and refused.
fn notification<'a>(entity: &Entity<'a>, signed: bool) -> Result<Cow<'a, [u8]>> {
    const NOTIFICATION: &str = "message/disposition-notification";
    let media = entity.media()?;
    if signed && media.mimetype == NOTIFICATION {
        return entity.decoded();
    }
    let report = media.mimetype == "multipart/report"
        && media
            .params
            .get("report-type")
            .is_some_and(|t| t.eq_ignore_ascii_case("disposition-notification"));
    if !report {
        return Err(refuse(
            ErrorCode::InteropViolation,
            format!(
                "the MDN is '{}', not a multipart/report of a disposition notification",
                media.mimetype
            ),
        ));
    }
    let parts: Vec<Entity<'a>> = entity.parts()?.into_iter().map(Entity::parse).collect();
    if parts.len() > 3 {
        return Err(refuse(
            ErrorCode::InteropViolation,
            "the MDN multipart/report has more than three parts",
        ));
    }
    let mut found = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if part.media()?.mimetype == NOTIFICATION {
            found.push(i);
        }
    }
    match found.as_slice() {
        [1] => parts[1].decoded(),
        [_, _, ..] => Err(refuse(
            ErrorCode::InteropViolation,
            "the MDN carries more than one message/disposition-notification part",
        )),
        _ => Err(refuse(
            ErrorCode::InteropViolation,
            "part 2 of the MDN multipart/report is not message/disposition-notification",
        )),
    }
}

/// The action half of a `Disposition` value (RFC 3798 §3.2.6), lower case.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Disposition {
    /// `processed`, `failed`, ...
    pub(super) kind: String,
    /// The class of the modifier, without the partner's text: `error`,
    /// `warning`, ... `error` when any modifier of a list is one.
    pub(super) modifier: Option<String>,
}

pub(crate) fn parse_disposition(value: &str) -> Disposition {
    let action = value.split_once(';').map_or("", |(_, action)| action);
    let (kind, modifiers) = action.split_once('/').unwrap_or((action, ""));
    let class = |m: &str| {
        let class = m.split(':').next().unwrap_or(m);
        class.trim().to_ascii_lowercase()
    };
    let mut classes = modifiers.split(',').map(class).filter(|c| !c.is_empty());
    let first = classes.next();
    let modifier = match classes.any(|c| c == "error") {
        true => Some("error".to_string()),
        false => first,
    };
    Disposition {
        kind: kind.trim().to_ascii_lowercase(),
        modifier,
    }
}

/// The RFC 3798 `multipart/report` of an MDN: the complete MIME entity a
/// signature covers. A value with a CR, LF or NUL would end its line and
/// inject another field: refused.
pub fn mdn_report(
    final_recipient: &str,
    original_message_id: &str,
    disposition: &str,
    received_content_mic: Option<&str>,
    text: &str,
) -> Result<Vec<u8>> {
    for (field, value) in [
        ("final_recipient", final_recipient),
        ("original_message_id", original_message_id),
        ("disposition", disposition),
        ("received_content_mic", received_content_mic.unwrap_or("")),
        ("text", text),
    ] {
        if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(AsxError::new(
                ErrorCode::InvalidInput,
                format!("{field} must not contain CR, LF or NUL"),
                ErrorContext::new("as2_generate_mdn"),
            ));
        }
    }
    let boundary = mdn_boundary_from_message_id(original_message_id);
    let mic = received_content_mic
        .map(|mic| format!("Received-Content-MIC: {}\r\n", mic.trim()))
        .unwrap_or_default();
    Ok(format!(
        "Content-Type: multipart/report; report-type=disposition-notification; boundary=\"{boundary}\"\r\n\
MIME-Version: 1.0\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: text/plain; charset=us-ascii\r\n\
\r\n\
{text}\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: message/disposition-notification\r\n\
\r\n\
Final-Recipient: rfc822; {final_recipient}\r\n\
Original-Message-ID: {original_message_id}\r\n\
Disposition: {disposition}\r\n\
{mic}\
\r\n\
--{boundary}--\r\n"
    )
    .into_bytes())
}

fn mdn_boundary_from_message_id(original_message_id: &str) -> String {
    // FNV-1a: fast non-cryptographic hash sufficient for MIME boundary uniqueness.
    const OFFSET: u64 = 14_695_981_039_346_656_037;
    const PRIME: u64 = 1_099_511_628_211;
    let mut h: u64 = OFFSET;
    for &b in original_message_id.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    format!("asx-mdn-{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "hvfkN/qlp/zhXR3cuerq6jd2Z7g+/Z9nDkNbLmXcU0k=";
    const PROCESSED: &str = "automatic-action/MDN-sent-automatically; processed";

    #[test]
    fn mics_match_by_digest_and_algorithm() {
        let expected = format!("{DIGEST}, sha-256");
        let (left, right) = DIGEST.split_at(20);
        for same in [
            expected.clone(),
            // RFC 5322 §2.2.3 lets the header fold inside the base64.
            format!("{left}\r\n {right}, sha-256"),
            // The spelling of older implementations.
            format!("{DIGEST}, sha256"),
            format!("{DIGEST},SHA256"),
            format!("\"{DIGEST}\", \"sha-256\""),
            DIGEST.to_string(),
        ] {
            assert!(mic_values_match(&same, &expected), "{same}");
        }
        for other in [
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=, sha-256".to_string(),
            format!("{DIGEST}, md5"),
            format!("{DIGEST}, sha512"),
            "not base64!, sha-256".to_string(),
            String::new(),
        ] {
            assert!(!mic_values_match(&other, &expected), "{other}");
        }
    }

    #[test]
    fn a_disposition_is_its_type_and_modifier_class() {
        for (action, kind, modifier) in [
            ("processed", "processed", None),
            ("Processed/Warning: duplicate", "processed", Some("warning")),
            (
                "processed/error: a, processing aborted",
                "processed",
                Some("error"),
            ),
            (
                "processed/warning: x/y, error: z",
                "processed",
                Some("error"),
            ),
            ("failed/Failure: no", "failed", Some("failure")),
        ] {
            let parsed = parse_disposition(&format!("automatic-action/MDN; {action}"));
            assert_eq!(parsed.kind, kind, "{action}");
            assert_eq!(parsed.modifier.as_deref(), modifier, "{action}");
        }
        assert_eq!(parse_disposition("processed").kind, "");
    }

    fn report(parts: &[(&str, &str)]) -> String {
        let mut out = String::from(
            "Content-Type: multipart/report; report-type=disposition-notification; \
             boundary=REP\r\n\r\n",
        );
        for (content_type, body) in parts {
            out.push_str(&format!(
                "--REP\r\nContent-Type: {content_type}\r\n\r\n{body}\r\n"
            ));
        }
        out + "--REP--"
    }

    const NOTIFICATION: &str = "message/disposition-notification";

    fn read(entity: &str, signed: bool) -> Result<Fields> {
        Fields::read(&Entity::parse(entity.as_bytes()), signed)
    }

    #[test]
    fn only_the_notification_part_gives_a_verdict() {
        let fields = format!("Disposition: {PROCESSED}\r\n");
        let good = report(&[("text/plain", "ok"), (NOTIFICATION, &fields)]);
        for signed in [true, false] {
            assert_eq!(
                read(&good, signed).unwrap().disposition.as_deref(),
                Some(PROCESSED)
            );
            for bad in [
                // No machine-readable part.
                report(&[("text/plain", "no"), ("text/plain", &fields)]),
                // Two verdicts.
                report(&[(NOTIFICATION, &fields), (NOTIFICATION, &fields)]),
                // The wrong place.
                report(&[(NOTIFICATION, &fields), ("text/plain", "ok")]),
                format!("Content-Type: text/html\r\n\r\n{fields}"),
                format!("Content-Type: multipart/report; boundary=REP\r\n\r\n{fields}"),
            ] {
                let err = read(&bad, signed).expect_err("no verdict");
                assert_eq!(err.code, ErrorCode::InteropViolation, "{bad}");
            }
        }
        // Signed content may be the notification itself.
        let bare = format!("Content-Type: {NOTIFICATION}\r\n\r\n{fields}");
        assert!(read(&bare, true).unwrap().disposition.is_some());
        assert!(read(&bare, false).is_err());
    }

    /// RFC 3798 §3.1: `*error-field *failure-field *warning-field` may
    /// repeat; the fields that decide the outcome may not.
    #[test]
    fn only_deciding_fields_must_be_single() {
        let base = format!(
            "Final-Recipient: rfc822; b\r\nOriginal-Message-ID:\r\n <a@b>\r\n\
             Disposition: {PROCESSED}\r\nReceived-Content-MIC: {DIGEST}, sha-256\r\n"
        );
        let with = |extra: &str| {
            let text = format!("{base}{extra}");
            read(
                &report(&[("text/plain", "ok"), (NOTIFICATION, &text)]),
                true,
            )
        };
        let fields = with("Error: a\r\nError: b\r\nWarning: c\r\nWarning: d\r\nFailure: e\r\nFailure: f\r\nX: 1\r\nX: 2\r\n")
            .expect("repeatable fields");
        assert_eq!(fields.original_message_id.as_deref(), Some("<a@b>"));
        for name in [
            "Final-Recipient",
            "Original-Message-ID",
            "disposition",
            "Received-Content-MIC",
        ] {
            let err = with(&format!("{name}: x\r\n")).expect_err("ambiguous");
            assert_eq!(err.code, ErrorCode::InteropViolation, "{name}");
        }
    }

    #[test]
    fn a_report_reads_back_and_refuses_injection() {
        let id = "<msg-1@example.com>";
        let mic = format!("{DIGEST}, sha-256");
        let out = mdn_report("B", id, PROCESSED, Some(&mic), "Processed.").expect("report");
        let fields = Fields::read(&Entity::parse(&out), true).expect("reads back");
        assert_eq!(fields.final_recipient.as_deref(), Some("rfc822; B"));
        assert_eq!(fields.original_message_id.as_deref(), Some(id));
        assert_eq!(fields.disposition.as_deref(), Some(PROCESSED));
        assert_eq!(fields.received_content_mic.as_deref(), Some(mic.as_str()));

        for bad in ["\r", "\n", "\0"] {
            let evil = |value: &str| format!("{value}{bad}X-Injected: y");
            for result in [
                mdn_report(&evil("B"), id, PROCESSED, Some(&mic), "t"),
                mdn_report("B", &evil(id), PROCESSED, Some(&mic), "t"),
                mdn_report("B", id, &evil(PROCESSED), Some(&mic), "t"),
                mdn_report("B", id, PROCESSED, Some(&evil(&mic)), "t"),
                mdn_report("B", id, PROCESSED, Some(&mic), &evil("t")),
            ] {
                assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);
            }
        }
    }
}
