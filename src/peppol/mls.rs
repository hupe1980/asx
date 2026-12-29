//! Message Level Status (Peppol MLS 1.1.0): whether and to whom an access
//! point (C3) answers a received business document. Building the MLS
//! document (a UBL ApplicationResponse) and the decision accept/reject are
//! the access point's.

use super::sbdh::{self, Header};
use crate::as4::UserMessage;
use crate::error::{Error, ErrorKind, Result};
use crate::verified::Verified;

/// The process of an MLS, with its scheme, as `Smp::lookup` takes it (MLS 1.1.0 §9.1; SPOG on MLS 1.0.0 §4.1.3).
pub const MLS_PROCESS: &str = "cenbii-procid-ubl::urn:peppol:edec:mls";

/// Its value alone: the `eb:Service` of an MLS.
const MLS_SERVICE: &str = "urn:peppol:edec:mls";

/// The document type of an MLS, with its scheme, as `Smp::lookup` takes it
/// (MLS 1.1.0 §9.1; SPOG on MLS 1.0.0 §4.1.2): also the `eb:Action`.
pub const MLS_DOCUMENT_TYPE: &str = "busdox-docid-qns::urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2::ApplicationResponse##urn:peppol:edec:mls:1.0::2.1";

/// The Peppol BIS MLR 3.0 process (retired 2027-05-01): no MLS answers it.
const MLR_PROCESS: &str = "urn:fdc:peppol.eu:poacc:bis:mlr:3";

/// The Service Provider Identification Scheme ICD.
const SPIS_ICD: &str = "0242";
const PARTICIPANT_SCHEME: &str = super::PEPPOL_PARTICIPANT_SCHEME;

/// How to answer one received business document with an MLS, resolved
/// from its envelope and its verified signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mls {
    always_send: bool,
    receiver: String,
    fallback: String,
    reference: String,
}

impl Mls {
    /// `MLS_TYPE` = `ALWAYS_SEND`: answer every outcome (AP, AB, RE). False
    /// for `FAILURE_ONLY`, which is also what an absent or invalid value
    /// means: answer a rejection (RE) only, never a success (MLS 1.1.0
    /// §4.2; SPOG on MLS §5.2).
    pub fn always_send(&self) -> bool {
        self.always_send
    }

    /// The participant to send the MLS to, as `scheme::value`: a valid
    /// `MLS_TO` of the sending provider, else its SPIS Main ID
    /// `0242:<6 digits>` from the access point certificate (MLS 1.1.0 §4.1;
    /// SPOG on MLS §5.1). Look it up with `Smp::lookup`,
    /// [`MLS_DOCUMENT_TYPE`] and [`MLS_PROCESS`].
    pub fn receiver(&self) -> &str {
        &self.receiver
    }

    /// The SPIS Main ID, for when [`Mls::receiver`] has no MLS registration
    /// in the SMP: an `MLS_TO` that cannot be found MUST be ignored (MLS
    /// 1.1.0 §4.1).
    pub fn fallback_receiver(&self) -> &str {
        &self.fallback
    }

    /// The envelope's `InstanceIdentifier`: the MLS's
    /// `cac:DocumentReference/cbc:ID` (MLS 1.1.0 §8.4).
    pub fn document_reference(&self) -> &str {
        &self.reference
    }
}

/// The MLS answer to `message`, or `None` when it is itself an MLS or an
/// MLR (OP-MLS-03). The message's one payload is its Business Message
/// Envelope (SBDH); the sender's SPID comes from the verified signer, so
/// an `MLS_TO` cannot redirect the MLS to another provider.
///
/// Fails (`Rejected`) when the payload is no envelope or the signer's CN
/// is no Peppol seat id (`P` + two letters + six digits): there is then no
/// receiver to answer, and none is guessed.
///
/// ```no_run
/// # fn f(message: &asx::Verified<asx::as4::UserMessage>) -> asx::Result<()> {
/// if let Some(mls) = asx::peppol::mls(message)? {
///     let rejected = false; // the access point's validation
///     if rejected || mls.always_send() {
///         // send an MLS with cbc:ID = mls.document_reference() to
///         // mls.receiver(), or to mls.fallback_receiver() when the SMP has
///         // no MLS registration for it
///     }
/// }
/// # Ok(()) }
/// ```
pub fn mls(message: &Verified<UserMessage>) -> Result<Option<Mls>> {
    if [MLS_SERVICE, MLR_PROCESS].contains(&message.service()) {
        return Ok(None);
    }
    let [payload] = message.payloads() else {
        return Err(rejected(
            "a Peppol business message carries exactly one envelope",
        ));
    };
    let envelope = sbdh::read(payload.bytes())
        .map_err(|e| rejected(&format!("the Business Message Envelope: {}", e.message)))?;
    let cn = message.signer().subject_cn().unwrap_or_default();
    let main_id = seat_main_id(&cn)
        .ok_or_else(|| rejected(&format!("the signer CN {cn:?} is no Peppol seat id (SPIS)")))?;
    Ok(Some(resolve(&envelope, main_id)))
}

fn rejected(detail: &str) -> Error {
    Error::new(ErrorKind::Rejected, format!("MLS: {detail}"))
}

/// The six-digit SPIS Main ID of a seat id `P` + two letters + six digits
/// (SPOG on MLS §4.1.1: "without the leading characters but including
/// leading zeroes").
fn seat_main_id(cn: &str) -> Option<&str> {
    let b = cn.as_bytes();
    (b.len() == 9
        && b[0] == b'P'
        && b[1..3].iter().all(u8::is_ascii_uppercase)
        && b[3..].iter().all(u8::is_ascii_digit))
    .then(|| &cn[3..])
}

fn resolve(header: &Header, main_id: &str) -> Mls {
    let fallback = format!("{SPIS_ICD}:{main_id}");
    // §4.2: case sensitive; anything else is the default.
    let always_send = header
        .scope("MLS_TYPE")
        .is_some_and(|s| s.value == "ALWAYS_SEND");
    // §4.1 / SPOG §4.1.1, §5.1: the SPIS scheme, the C2 Main ID, optionally
    // the use case "MLS" (`-MLS`, `-MLS.<anything>`).
    let receiver = header
        .scope("MLS_TO")
        .filter(|s| s.scheme.as_deref() == Some(PARTICIPANT_SCHEME))
        .map(|s| {
            let value = s.value.as_str();
            value
                .strip_prefix(PARTICIPANT_SCHEME)
                .and_then(|v| v.strip_prefix("::"))
                .unwrap_or(value)
        })
        .filter(|value| {
            value.strip_prefix(fallback.as_str()).is_some_and(|rest| {
                rest.is_empty()
                    || rest == "-MLS"
                    || rest.strip_prefix("-MLS.").is_some_and(|x| !x.is_empty())
            })
        })
        .unwrap_or(&fallback);
    Mls {
        always_send,
        receiver: format!("{PARTICIPANT_SCHEME}::{receiver}"),
        fallback: format!("{PARTICIPANT_SCHEME}::{fallback}"),
        reference: header.instance_identifier.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peppol::sbdh::Scope;

    fn header(scopes: &[(&str, &str, Option<&str>)]) -> Header {
        let party = |id: &str| (PARTICIPANT_SCHEME.to_string(), id.to_string());
        Header {
            sender: party("0088:1"),
            receiver: party("0088:2"),
            instance_identifier: "90f14eff-3705-4869-ad3c-caae270a234e".into(),
            scopes: scopes
                .iter()
                .map(|(kind, value, scheme)| Scope {
                    kind: (*kind).into(),
                    value: (*value).into(),
                    scheme: scheme.map(Into::into),
                })
                .collect(),
        }
    }

    const UPIS: Option<&str> = Some(PARTICIPANT_SCHEME);

    /// Each row: the scopes, then (always_send, receiver), with its clause.
    #[test]
    fn mls_type_and_receiver_follow_mls_1_1_0() {
        type Row<'a> = (
            &'a str,
            &'a [(&'a str, &'a str, Option<&'a str>)],
            bool,
            &'a str,
        );
        let rows: &[Row<'_>] = &[
            ("§4.2 absent: FAILURE_ONLY", &[], false, "0242:987654"),
            (
                "§4.2 ALWAYS_SEND",
                &[("MLS_TYPE", "ALWAYS_SEND", None)],
                true,
                "0242:987654",
            ),
            (
                "§4.2 FAILURE_ONLY",
                &[("MLS_TYPE", "FAILURE_ONLY", None)],
                false,
                "0242:987654",
            ),
            (
                "§4.2 case sensitive",
                &[("MLS_TYPE", "always_send", None)],
                false,
                "0242:987654",
            ),
            (
                "§4.2 other value",
                &[("MLS_TYPE", "ALL", None)],
                false,
                "0242:987654",
            ),
            (
                "§4.2 empty",
                &[("MLS_TYPE", "", None)],
                false,
                "0242:987654",
            ),
            (
                "SPOG §5.2 repeated",
                &[
                    ("MLS_TYPE", "ALWAYS_SEND", None),
                    ("MLS_TYPE", "ALWAYS_SEND", None),
                ],
                false,
                "0242:987654",
            ),
            (
                "§4.1 Main ID",
                &[("MLS_TO", "0242:987654", UPIS)],
                false,
                "0242:987654",
            ),
            (
                "SPOG §4.1.1 use case MLS",
                &[("MLS_TO", "0242:987654-MLS", UPIS)],
                false,
                "0242:987654-MLS",
            ),
            (
                "SPOG §4.1.1 MLS.<x>",
                &[("MLS_TO", "0242:987654-MLS.svc99", UPIS)],
                false,
                "0242:987654-MLS.svc99",
            ),
            (
                "§4.1 scheme::value form",
                &[("MLS_TO", "iso6523-actorid-upis::0242:987654-MLS", UPIS)],
                false,
                "0242:987654-MLS",
            ),
            (
                "SPOG §4.1.1 other use case",
                &[("MLS_TO", "0242:987654-TEST", UPIS)],
                false,
                "0242:987654",
            ),
            (
                "SPOG §5.1 another provider",
                &[("MLS_TO", "0242:123456", UPIS)],
                false,
                "0242:987654",
            ),
            (
                "SPOG §4.1.1 other ICD",
                &[("MLS_TO", "0208:012345678", UPIS)],
                false,
                "0242:987654",
            ),
            (
                "§4.1 no meta scheme",
                &[("MLS_TO", "0242:987654-MLS", None)],
                false,
                "0242:987654",
            ),
            (
                "§4.1 longer Main ID",
                &[("MLS_TO", "0242:9876541", UPIS)],
                false,
                "0242:987654",
            ),
            (
                "repeated MLS_TO",
                &[
                    ("MLS_TO", "0242:987654-MLS", UPIS),
                    ("MLS_TO", "0242:987654", UPIS),
                ],
                false,
                "0242:987654",
            ),
        ];
        for (clause, scopes, always_send, receiver) in rows {
            let mls = resolve(&header(scopes), "987654");
            assert_eq!(mls.always_send(), *always_send, "{clause}");
            assert_eq!(
                mls.receiver(),
                format!("{PARTICIPANT_SCHEME}::{receiver}"),
                "{clause}"
            );
            assert_eq!(
                mls.fallback_receiver(),
                "iso6523-actorid-upis::0242:987654",
                "{clause}"
            );
            assert_eq!(
                mls.document_reference(),
                "90f14eff-3705-4869-ad3c-caae270a234e"
            );
        }
    }

    #[test]
    fn the_main_id_is_the_six_digits_of_the_seat_id() {
        assert_eq!(seat_main_id("POP987654"), Some("987654"));
        assert_eq!(seat_main_id("PDE000001"), Some("000001"));
        for cn in [
            "",
            "POP98765",
            "POP9876543",
            "pOP987654",
            "XOP987654",
            "P1P987654",
            "POPABCDEF",
        ] {
            assert_eq!(seat_main_id(cn), None, "{cn}");
        }
    }
}
