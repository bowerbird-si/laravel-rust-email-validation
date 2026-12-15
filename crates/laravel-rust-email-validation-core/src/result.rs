//! Errors and validation reports from egulias/email-validator 4.0.5 (MIT).

use crate::Warning;

/// Reason for a failed check, corresponding to PHP `Result\Reason`.
///
/// ```
/// use laravel_rust_email_validation_core::InvalidReason;
/// assert_eq!(InvalidReason::NoDomainPart.code(), 131);
/// ```
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{}", self.description())]
#[non_exhaustive]
pub enum InvalidReason {
    /// PHP reason `AtextAfterCFWS`.
    AtextAfterCfws,
    /// PHP reason `CRLFAtTheEnd`.
    CrlfAtTheEnd,
    /// PHP reason `CRLFX2`.
    CrlfX2,
    /// PHP reason `CRNoLF`.
    CrNoLf,
    /// PHP reason `CharNotAllowed`.
    CharNotAllowed,
    /// PHP reason `CommaInDomain`.
    CommaInDomain,
    /// PHP reason `CommentsInIDRight`.
    CommentsInIdRight,
    /// PHP reason `ConsecutiveAt`.
    ConsecutiveAt,
    /// PHP reason `ConsecutiveDot`.
    ConsecutiveDot,
    /// PHP reason `DomainAcceptsNoMail`.
    DomainAcceptsNoMail,
    /// PHP reason `DomainHyphened`. Stores the parser context.
    DomainHyphened(String),
    /// PHP reason `DomainTooLong`.
    DomainTooLong,
    /// PHP reason `DotAtEnd`.
    DotAtEnd,
    /// PHP reason `DotAtStart`.
    DotAtStart,
    /// PHP reason `EmptyReason`.
    EmptyReason,
    /// PHP reason `ExceptionFound`. Stores the parser context.
    ExceptionFound(String),
    /// PHP reason `ExpectingATEXT`. Stores the parser context.
    ExpectingAtext(String),
    /// PHP reason `ExpectingCTEXT`.
    ExpectingCtext,
    /// PHP reason `ExpectingDTEXT`.
    ExpectingDtext,
    /// PHP reason `ExpectingDomainLiteralClose`.
    ExpectingDomainLiteralClose,
    /// PHP reason `LabelTooLong`.
    LabelTooLong,
    /// PHP reason `LocalOrReservedDomain`.
    LocalOrReservedDomain,
    /// PHP reason `NoDNSRecord`.
    NoDnsRecord,
    /// PHP reason `NoDomainPart`.
    NoDomainPart,
    /// PHP reason `NoLocalPart`.
    NoLocalPart,
    /// PHP reason `RFCWarnings`.
    RfcWarnings,
    /// PHP reason `SpoofEmail`.
    SpoofEmail,
    /// PHP reason `UnOpenedComment`.
    UnopenedComment,
    /// PHP reason `UnableToGetDNSRecord`.
    UnableToGetDnsRecord,
    /// PHP reason `UnclosedComment`.
    UnclosedComment,
    /// PHP reason `UnclosedQuotedString`.
    UnclosedQuotedString,
    /// PHP reason `UnusualElements`. Stores the parser context.
    UnusualElements(String),
    /// The input exceeded the parser byte budget.
    InputTooLong,
    /// A comment exceeded the parser nesting limit.
    CommentNestingTooDeep,
    /// PHP-style email filtering rejected the address.
    FilterInvalid,
}

impl InvalidReason {
    /// Numeric PHP reason code. Port-specific reasons use codes above 999.
    pub const fn code(&self) -> u16 {
        match self {
            Self::AtextAfterCfws => 133,
            Self::CrlfAtTheEnd => 149,
            Self::CrlfX2 => 148,
            Self::CrNoLf => 150,
            Self::CharNotAllowed => 1,
            Self::CommaInDomain => 200,
            Self::CommentsInIdRight => 400,
            Self::ConsecutiveAt => 128,
            Self::ConsecutiveDot => 132,
            Self::DomainAcceptsNoMail => 154,
            Self::DomainHyphened(..) => 144,
            Self::DomainTooLong => 244,
            Self::DotAtEnd => 142,
            Self::DotAtStart => 141,
            Self::EmptyReason => 0,
            Self::ExceptionFound(..) => 999,
            Self::ExpectingAtext(..) => 137,
            Self::ExpectingCtext => 139,
            Self::ExpectingDtext => 129,
            Self::ExpectingDomainLiteralClose => 137,
            Self::LabelTooLong => 245,
            Self::LocalOrReservedDomain => 153,
            Self::NoDnsRecord => 5,
            Self::NoDomainPart => 131,
            Self::NoLocalPart => 130,
            Self::RfcWarnings => 997,
            Self::SpoofEmail => 298,
            Self::UnopenedComment => 152,
            Self::UnableToGetDnsRecord => 3,
            Self::UnclosedComment => 146,
            Self::UnclosedQuotedString => 145,
            Self::UnusualElements(..) => 201,
            Self::InputTooLong => 1000,
            Self::CommentNestingTooDeep => 1001,
            Self::FilterInvalid => 1002,
        }
    }

    /// Short name of the PHP reason class, or the port-specific variant.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::AtextAfterCfws => "AtextAfterCFWS",
            Self::CrlfAtTheEnd => "CRLFAtTheEnd",
            Self::CrlfX2 => "CRLFX2",
            Self::CrNoLf => "CRNoLF",
            Self::CharNotAllowed => "CharNotAllowed",
            Self::CommaInDomain => "CommaInDomain",
            Self::CommentsInIdRight => "CommentsInIDRight",
            Self::ConsecutiveAt => "ConsecutiveAt",
            Self::ConsecutiveDot => "ConsecutiveDot",
            Self::DomainAcceptsNoMail => "DomainAcceptsNoMail",
            Self::DomainHyphened(..) => "DomainHyphened",
            Self::DomainTooLong => "DomainTooLong",
            Self::DotAtEnd => "DotAtEnd",
            Self::DotAtStart => "DotAtStart",
            Self::EmptyReason => "EmptyReason",
            Self::ExceptionFound(..) => "ExceptionFound",
            Self::ExpectingAtext(..) => "ExpectingATEXT",
            Self::ExpectingCtext => "ExpectingCTEXT",
            Self::ExpectingDtext => "ExpectingDTEXT",
            Self::ExpectingDomainLiteralClose => "ExpectingDomainLiteralClose",
            Self::LabelTooLong => "LabelTooLong",
            Self::LocalOrReservedDomain => "LocalOrReservedDomain",
            Self::NoDnsRecord => "NoDNSRecord",
            Self::NoDomainPart => "NoDomainPart",
            Self::NoLocalPart => "NoLocalPart",
            Self::RfcWarnings => "RFCWarnings",
            Self::SpoofEmail => "SpoofEmail",
            Self::UnopenedComment => "UnOpenedComment",
            Self::UnableToGetDnsRecord => "UnableToGetDNSRecord",
            Self::UnclosedComment => "UnclosedComment",
            Self::UnclosedQuotedString => "UnclosedQuotedString",
            Self::UnusualElements(..) => "UnusualElements",
            Self::InputTooLong => "InputTooLong",
            Self::CommentNestingTooDeep => "CommentNestingTooDeep",
            Self::FilterInvalid => "FilterInvalid",
        }
    }

    /// Diagnostic text from PHP `Reason::description`.
    pub fn description(&self) -> String {
        match self {
            Self::AtextAfterCfws => "ATEXT found after CFWS".into(),
            Self::CrlfAtTheEnd => "CRLF at the end".into(),
            Self::CrlfX2 => "CR  LF tokens found twice".into(),
            Self::CrNoLf => "Missing LF after CR".into(),
            Self::CharNotAllowed => "Character not allowed".into(),
            Self::CommaInDomain => "Comma ',' is not allowed in domain part".into(),
            Self::CommentsInIdRight => "Comments are not allowed in IDRight for message-id".into(),
            Self::ConsecutiveAt => "@ found after another @".into(),
            Self::ConsecutiveDot => "Concecutive DOT found".into(),
            Self::DomainAcceptsNoMail => "Domain accepts no mail (Null MX, RFC7505)".into(),
            Self::DomainHyphened(..) => "S_HYPHEN found in domain".into(),
            Self::DomainTooLong => "Domain is longer than 253 characters".into(),
            Self::DotAtEnd => "Dot at the end".into(),
            Self::DotAtStart => "Starts with a DOT".into(),
            Self::EmptyReason => "Empty reason".into(),
            Self::ExceptionFound(details) => details.clone(),
            Self::ExpectingAtext(details) => {
                format!("Expecting ATEXT (Printable US-ASCII). Extended: {details}")
            }
            Self::ExpectingCtext => "Expecting CTEXT".into(),
            Self::ExpectingDtext => "Expecting DTEXT".into(),
            Self::ExpectingDomainLiteralClose => "Closing bracket ']' for domain literal not found".into(),
            Self::LabelTooLong => "Domain \"label\" is longer than 63 characters".into(),
            Self::LocalOrReservedDomain => "Local, mDNS or reserved domain (RFC2606, RFC6762)".into(),
            Self::NoDnsRecord => "No MX or A DNS record was found for this email".into(),
            Self::NoDomainPart => "No domain part found".into(),
            Self::NoLocalPart => "No local part".into(),
            Self::RfcWarnings => "Warnings found after validating".into(),
            Self::SpoofEmail => "The email contains mixed UTF8 chars that makes it suspicious".into(),
            Self::UnopenedComment => {
                "Missing opening comment parentheses - https://tools.ietf.org/html/rfc5322#section-3.2.2"
                    .into()
            }
            Self::UnableToGetDnsRecord => "Unable to get DNS records for the host".into(),
            Self::UnclosedComment => "No closing comment token found".into(),
            Self::UnclosedQuotedString => "Unclosed quoted string".into(),
            Self::UnusualElements(details) => format!(
                "Unusual element found, wourld render invalid in majority of cases. Element found: {details}"
            ),
            Self::InputTooLong => "Input exceeds the configured byte limit".into(),
            Self::CommentNestingTooDeep => "Comment exceeds the configured nesting limit".into(),
            Self::FilterInvalid => "Address failed email filter validation".into(),
        }
    }
}

/// Diagnostic corresponding to PHP `InvalidEmail`, `SpoofEmail` or `MultipleErrors`.
///
/// ```
/// use laravel_rust_email_validation_core::{InvalidEmail, InvalidReason};
/// let failure = InvalidEmail::new(InvalidReason::NoDomainPart, "");
/// assert_eq!(failure.code(), 131);
/// ```
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{}", self.description())]
pub struct InvalidEmail {
    reasons: Vec<InvalidReason>,
    token: String,
    multiple: bool,
}

impl InvalidEmail {
    /// Build a PHP `InvalidEmail` from its reason and offending token.
    pub fn new(reason: InvalidReason, token: impl Into<String>) -> Self {
        Self {
            reasons: vec![reason],
            token: token.into(),
            multiple: false,
        }
    }

    /// Build PHP `MultipleErrors`. Repeated codes replace earlier reasons in place.
    pub fn multiple(reasons: impl IntoIterator<Item = InvalidReason>) -> Self {
        let mut unique = Vec::<InvalidReason>::new();
        for reason in reasons {
            if let Some(previous) = unique.iter_mut().find(|item| item.code() == reason.code()) {
                *previous = reason;
            } else {
                unique.push(reason);
            }
        }
        Self {
            reasons: unique,
            token: String::new(),
            multiple: true,
        }
    }

    /// PHP result class represented by this diagnostic.
    pub fn name(&self) -> &'static str {
        if self.multiple {
            "MultipleErrors"
        } else if matches!(self.reason(), InvalidReason::SpoofEmail) {
            "SpoofEmail"
        } else {
            "InvalidEmail"
        }
    }

    /// Ordered reasons, as in PHP `MultipleErrors::getReasons`.
    pub fn reasons(&self) -> &[InvalidReason] {
        &self.reasons
    }

    /// First reason, or PHP `EmptyReason` for an empty aggregate.
    pub fn reason(&self) -> &InvalidReason {
        self.reasons.first().unwrap_or(&InvalidReason::EmptyReason)
    }

    /// PHP `InvalidEmail::code`. An aggregate has code zero.
    pub fn code(&self) -> u16 {
        if self.multiple { 0 } else { self.reason().code() }
    }

    /// PHP diagnostic text, including the raw token for a single reason.
    pub fn description(&self) -> String {
        if self.multiple {
            self.reasons
                .iter()
                .map(|reason| reason.description() + "\n")
                .collect()
        } else {
            format!("{} in char {}", self.reason().description(), self.token)
        }
    }
}

/// A validity decision and the diagnostics from one PHP-style validation call.
///
/// ```
/// use laravel_rust_email_validation_core::ValidationOutcome;
/// assert!(ValidationOutcome::valid().is_valid());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationOutcome {
    valid: bool,
    warnings: Vec<Warning>,
    error: Option<InvalidEmail>,
}

impl ValidationOutcome {
    /// Create a report from a PHP `EmailValidation` decision and diagnostics.
    ///
    /// The PHP DNS strategy may succeed at a deeper suffix after recording an earlier error.
    pub fn new(valid: bool, warnings: Vec<Warning>, error: Option<InvalidEmail>) -> Self {
        Self {
            valid,
            warnings,
            error,
        }
    }

    /// Create a successful report with no diagnostics, equivalent to PHP `ValidEmail`.
    pub fn valid() -> Self {
        Self::new(true, Vec::new(), None)
    }

    /// Create a failed report with a PHP-style diagnostic.
    pub fn invalid(error: InvalidEmail) -> Self {
        Self::new(false, Vec::new(), Some(error))
    }

    /// Decision corresponding to PHP `EmailValidation::isValid`.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Whether PHP `EmailValidator::hasWarnings` would report warnings.
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }

    /// Warnings corresponding to PHP `EmailValidation::getWarnings`.
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// Diagnostic corresponding to PHP `EmailValidation::getError`.
    pub fn error(&self) -> Option<&InvalidEmail> {
        self.error.as_ref()
    }

    pub(crate) fn reject_warnings(mut self) -> Self {
        if self.valid && self.has_warnings() {
            self.valid = false;
            self.error = Some(InvalidEmail::new(InvalidReason::RfcWarnings, ""));
        }
        self
    }

    pub(crate) fn into_diagnostics(self) -> (Vec<Warning>, Option<InvalidEmail>) {
        (self.warnings, self.error)
    }
}
