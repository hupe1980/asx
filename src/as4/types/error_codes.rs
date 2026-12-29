//! The ebMS3 errors this crate emits.

/// An ebMS3 error this crate emits, with the attributes its table prints:
/// ebMS3 Core §6.7.1 (`origin="ebMS"`), §6.7.2 (`security`), §6.7.3
/// (`reliability`), AS4 Profile §3.6 (`ebMS`; the profile names no origin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ebms {
    /// EBMS:0003 ValueInconsistent (§6.7.1).
    ValueInconsistent,
    /// EBMS:0004 Other (§6.7.1).
    Other,
    /// EBMS:0007 MimeInconsistency (§6.7.1).
    MimeInconsistency,
    /// EBMS:0008 FeatureNotSupported (§6.7.1).
    FeatureNotSupported,
    /// EBMS:0009 InvalidHeader (§6.7.1).
    InvalidHeader,
    /// EBMS:0010 ProcessingModeMismatch (§6.7.1).
    ProcessingModeMismatch,
    /// EBMS:0011 ExternalPayloadError (§6.7.1).
    ExternalPayloadError,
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
            Self::MimeInconsistency => ("EBMS:0007", "MimeInconsistency", "Unpackaging", "ebMS"),
            Self::FeatureNotSupported => {
                ("EBMS:0008", "FeatureNotSupported", "Unpackaging", "ebMS")
            }
            Self::InvalidHeader => ("EBMS:0009", "InvalidHeader", "Unpackaging", "ebMS"),
            Self::ProcessingModeMismatch => {
                ("EBMS:0010", "ProcessingModeMismatch", "Processing", "ebMS")
            }
            Self::ExternalPayloadError => ("EBMS:0011", "ExternalPayloadError", "Content", "ebMS"),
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
                Ebms::MimeInconsistency,
                ("EBMS:0007", "MimeInconsistency", "Unpackaging", "ebMS"),
            ),
            (
                Ebms::FeatureNotSupported,
                ("EBMS:0008", "FeatureNotSupported", "Unpackaging", "ebMS"),
            ),
            (
                Ebms::InvalidHeader,
                ("EBMS:0009", "InvalidHeader", "Unpackaging", "ebMS"),
            ),
            (
                Ebms::ExternalPayloadError,
                ("EBMS:0011", "ExternalPayloadError", "Content", "ebMS"),
            ),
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
