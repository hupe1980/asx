//! ebMS3 error codes and severities.

/// AS4 error signal error codes per ebMS3 specification §6.7.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum As4ErrorCode {
    /// EBMS:0001 — Value not recognised.
    ValueNotRecognized,
    /// EBMS:0002 — Feature not supported.
    FeatureNotSupported,
    /// EBMS:0003 — Value inconsistent.
    ValueInconsistent,
    /// EBMS:0004 — Other.
    Other,
    /// EBMS:0301 — Missing receipt.
    MissingReceipt,
    /// EBMS:0302 — Invalid receipt.
    InvalidReceipt,
    /// EBMS:0303 — Decompression failure.
    DecompressionFailure,
}

impl As4ErrorCode {
    /// Returns the OASIS-defined `errorCode` attribute string, e.g. `"EBMS:0001"`.
    pub fn ebms_code(self) -> &'static str {
        match self {
            As4ErrorCode::ValueNotRecognized => "EBMS:0001",
            As4ErrorCode::FeatureNotSupported => "EBMS:0002",
            As4ErrorCode::ValueInconsistent => "EBMS:0003",
            As4ErrorCode::Other => "EBMS:0004",
            As4ErrorCode::MissingReceipt => "EBMS:0301",
            As4ErrorCode::InvalidReceipt => "EBMS:0302",
            As4ErrorCode::DecompressionFailure => "EBMS:0303",
        }
    }

    /// Map an `errorCode` attribute received from a counterparty back onto the
    /// modelled variants, or `None` for any code outside this subset.
    ///
    /// The ebMS3 registry is larger than what this crate generates; callers
    /// receiving an unmodelled code should keep the raw
    /// [`As4ReceivedError::error_code`](super::As4ReceivedError::error_code) string rather than discarding it.
    /// Matching is ASCII case-insensitive on the `EBMS:` prefix.
    pub fn from_ebms_code(code: &str) -> Option<Self> {
        let code = code.trim();
        let (prefix, digits) = code.split_at_checked(5)?;
        if !prefix.eq_ignore_ascii_case("EBMS:") {
            return None;
        }
        match digits {
            "0001" => Some(As4ErrorCode::ValueNotRecognized),
            "0002" => Some(As4ErrorCode::FeatureNotSupported),
            "0003" => Some(As4ErrorCode::ValueInconsistent),
            "0004" => Some(As4ErrorCode::Other),
            "0301" => Some(As4ErrorCode::MissingReceipt),
            "0302" => Some(As4ErrorCode::InvalidReceipt),
            "0303" => Some(As4ErrorCode::DecompressionFailure),
            _ => None,
        }
    }
}

/// Error severity for AS4 Error signal messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum As4ErrorSeverity {
    /// Processing must stop; the message cannot be delivered.
    Failure,
    /// Processing may continue but the sender should be aware.
    Warning,
}

impl As4ErrorSeverity {
    /// The `severity` attribute value written on outbound `eb:Error` signals.
    pub fn as_str(self) -> &'static str {
        match self {
            As4ErrorSeverity::Failure => "Failure",
            As4ErrorSeverity::Warning => "Warning",
        }
    }

    /// Parse a received `severity` attribute, ASCII case-insensitively.
    ///
    /// Returns `None` for any value outside the ebMS3 vocabulary; callers
    /// should treat an unrecognised severity as a failure rather than assuming
    /// it is benign.
    pub fn from_ebms_severity(severity: &str) -> Option<Self> {
        let severity = severity.trim();
        if severity.eq_ignore_ascii_case("failure") {
            Some(As4ErrorSeverity::Failure)
        } else if severity.eq_ignore_ascii_case("warning") {
            Some(As4ErrorSeverity::Warning)
        } else {
            None
        }
    }
}

/// An ebMS3 error this crate emits, with the attributes its table prints:
/// ebMS3 Core §6.7.1 (`origin="ebMS"`), §6.7.2 (`security`), §6.7.3
/// (`reliability`), AS4 Profile §3.6 (`ebMS`; the profile names no origin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ebms {
    /// EBMS:0003 ValueInconsistent (§6.7.1).
    ValueInconsistent,
    /// EBMS:0004 Other (§6.7.1).
    Other,
    /// EBMS:0010 ProcessingModeMismatch (§6.7.1).
    ProcessingModeMismatch,
    /// EBMS:0101 FailedAuthentication (§6.7.2).
    FailedAuthentication,
    /// EBMS:0102 FailedDecryption (§6.7.2).
    FailedDecryption,
    /// EBMS:0103 PolicyNoncompliance (§6.7.2).
    PolicyNoncompliance,
    /// EBMS:0202 DeliveryFailure (§6.7.3).
    DeliveryFailure,
    /// EBMS:0303 DecompressionFailure (AS4 §3.6).
    DecompressionFailure,
}

impl Ebms {
    /// `(errorCode, shortDescription, category, origin)`, as the source
    /// table prints them; the severity of every emitted code is `failure`.
    pub(crate) fn row(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::ValueInconsistent => ("EBMS:0003", "ValueInconsistent", "Content", "ebMS"),
            Self::Other => ("EBMS:0004", "Other", "Content", "ebMS"),
            Self::ProcessingModeMismatch => {
                ("EBMS:0010", "ProcessingModeMismatch", "Processing", "ebMS")
            }
            Self::FailedAuthentication => (
                "EBMS:0101",
                "FailedAuthentication",
                "Processing",
                "security",
            ),
            Self::FailedDecryption => ("EBMS:0102", "FailedDecryption", "Processing", "security"),
            Self::PolicyNoncompliance => {
                ("EBMS:0103", "PolicyNoncompliance", "Processing", "security")
            }
            Self::DeliveryFailure => (
                "EBMS:0202",
                "DeliveryFailure",
                "Communication",
                "reliability",
            ),
            Self::DecompressionFailure => {
                ("EBMS:0303", "DecompressionFailure", "Communication", "ebMS")
            }
        }
    }

    /// The `errorCode`.
    pub(crate) fn code(self) -> &'static str {
        self.row().0
    }
}

#[cfg(test)]
mod ebms_table_tests {
    use super::Ebms;

    /// Every row as ebMS3 Core §6.7 (p. 55–56) and AS4 Profile §3.6 print it.
    #[test]
    fn ebms_rows_match_the_specification() {
        let rows = [
            (
                Ebms::ValueInconsistent,
                ("EBMS:0003", "ValueInconsistent", "Content", "ebMS"),
            ),
            (Ebms::Other, ("EBMS:0004", "Other", "Content", "ebMS")),
            (
                Ebms::ProcessingModeMismatch,
                ("EBMS:0010", "ProcessingModeMismatch", "Processing", "ebMS"),
            ),
            (
                Ebms::FailedAuthentication,
                (
                    "EBMS:0101",
                    "FailedAuthentication",
                    "Processing",
                    "security",
                ),
            ),
            (
                Ebms::FailedDecryption,
                ("EBMS:0102", "FailedDecryption", "Processing", "security"),
            ),
            (
                Ebms::PolicyNoncompliance,
                ("EBMS:0103", "PolicyNoncompliance", "Processing", "security"),
            ),
            (
                Ebms::DeliveryFailure,
                (
                    "EBMS:0202",
                    "DeliveryFailure",
                    "Communication",
                    "reliability",
                ),
            ),
            (
                Ebms::DecompressionFailure,
                ("EBMS:0303", "DecompressionFailure", "Communication", "ebMS"),
            ),
        ];
        for (error, row) in rows {
            assert_eq!(error.row(), row);
        }
    }
}
