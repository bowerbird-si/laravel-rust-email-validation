//! Warning classes from egulias/email-validator 4.0.5 (MIT).

/// Advisory finding from an upstream `Warning` subclass.
///
/// ```
/// use laravel_rust_email_validation_core::Warning;
/// assert_eq!(Warning::Tld.code(), 9);
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Warning {
    /// PHP `AddressLiteral`. Address literal in domain part.
    AddressLiteral,
    /// PHP `CFWSNearAt`. Deprecated folding white space near @.
    CfwsNearAt,
    /// PHP `CFWSWithFWS`. Folding whites space followed by folding white space.
    CfwsWithFws,
    /// PHP `Comment`. Comments found in this email.
    Comment,
    /// PHP `DeprecatedComment`. Deprecated comments.
    DeprecatedComment,
    /// PHP `DomainLiteral`. Domain Literal.
    DomainLiteral,
    /// PHP `EmailTooLong`. Email is too long, exceeds 254.
    EmailTooLong,
    /// PHP `IPV6BadChar`. Bad char in IPV6 domain literal.
    Ipv6BadChar,
    /// PHP `IPV6ColonEnd`. :: found at the end of the domain literal.
    Ipv6ColonEnd,
    /// PHP `IPV6ColonStart`. :: found at the start of the domain literal.
    Ipv6ColonStart,
    /// PHP `IPV6Deprecated`. Deprecated form of IPV6.
    Ipv6Deprecated,
    /// PHP `IPV6DoubleColon`. Double colon found after IPV6 tag.
    Ipv6DoubleColon,
    /// PHP `IPV6GroupCount`. Group count is not IPV6 valid.
    Ipv6GroupCount,
    /// PHP `IPV6MaxGroups`. Reached the maximum number of IPV6 groups allowed.
    Ipv6MaxGroups,
    /// PHP `LocalTooLong`. Local part is too long, exceeds 64 chars (octets).
    LocalTooLong,
    /// PHP `NoDNSMXRecord`. No MX DSN record was found for this email.
    NoDnsMxRecord,
    /// PHP `ObsoleteDTEXT`. Obsolete DTEXT in domain literal.
    ObsoleteDtext,
    /// PHP `QuotedPart`. Stores the preceding and escape token codes.
    QuotedPart(i16, i16),
    /// PHP `QuotedString`. Stores the preceding token and the quote.
    QuotedString(String, String),
    /// PHP `TLD`. RFC5321, TLD.
    Tld,
}

impl Warning {
    /// Numeric code declared by the PHP warning class.
    pub const fn code(&self) -> u16 {
        match self {
            Self::AddressLiteral => 12,
            Self::CfwsNearAt => 49,
            Self::CfwsWithFws => 18,
            Self::Comment => 17,
            Self::DeprecatedComment => 37,
            Self::DomainLiteral => 70,
            Self::EmailTooLong => 66,
            Self::Ipv6BadChar => 74,
            Self::Ipv6ColonEnd => 77,
            Self::Ipv6ColonStart => 76,
            Self::Ipv6Deprecated => 13,
            Self::Ipv6DoubleColon => 73,
            Self::Ipv6GroupCount => 72,
            Self::Ipv6MaxGroups => 75,
            Self::LocalTooLong => 64,
            Self::NoDnsMxRecord => 6,
            Self::ObsoleteDtext => 71,
            Self::QuotedPart(..) => 36,
            Self::QuotedString(..) => 11,
            Self::Tld => 9,
        }
    }

    /// RFC number from PHP `Warning::RFCNumber`, or zero when unspecified.
    pub const fn rfc_number(&self) -> u16 {
        match self {
            Self::AddressLiteral => 5321,
            Self::CfwsNearAt => 0,
            Self::CfwsWithFws => 0,
            Self::Comment => 0,
            Self::DeprecatedComment => 0,
            Self::DomainLiteral => 5322,
            Self::EmailTooLong => 0,
            Self::Ipv6BadChar => 5322,
            Self::Ipv6ColonEnd => 5322,
            Self::Ipv6ColonStart => 5322,
            Self::Ipv6Deprecated => 5321,
            Self::Ipv6DoubleColon => 5322,
            Self::Ipv6GroupCount => 5322,
            Self::Ipv6MaxGroups => 5321,
            Self::LocalTooLong => 5322,
            Self::NoDnsMxRecord => 5321,
            Self::ObsoleteDtext => 5322,
            Self::QuotedPart(..) => 0,
            Self::QuotedString(..) => 0,
            Self::Tld => 0,
        }
    }

    /// Short name of the PHP warning class.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::AddressLiteral => "AddressLiteral",
            Self::CfwsNearAt => "CFWSNearAt",
            Self::CfwsWithFws => "CFWSWithFWS",
            Self::Comment => "Comment",
            Self::DeprecatedComment => "DeprecatedComment",
            Self::DomainLiteral => "DomainLiteral",
            Self::EmailTooLong => "EmailTooLong",
            Self::Ipv6BadChar => "IPV6BadChar",
            Self::Ipv6ColonEnd => "IPV6ColonEnd",
            Self::Ipv6ColonStart => "IPV6ColonStart",
            Self::Ipv6Deprecated => "IPV6Deprecated",
            Self::Ipv6DoubleColon => "IPV6DoubleColon",
            Self::Ipv6GroupCount => "IPV6GroupCount",
            Self::Ipv6MaxGroups => "IPV6MaxGroups",
            Self::LocalTooLong => "LocalTooLong",
            Self::NoDnsMxRecord => "NoDNSMXRecord",
            Self::ObsoleteDtext => "ObsoleteDTEXT",
            Self::QuotedPart(..) => "QuotedPart",
            Self::QuotedString(..) => "QuotedString",
            Self::Tld => "TLD",
        }
    }

    /// Text from PHP `Warning::message`.
    pub fn message(&self) -> String {
        match self {
            Self::AddressLiteral => "Address literal in domain part".into(),
            Self::CfwsNearAt => "Deprecated folding white space near @".into(),
            Self::CfwsWithFws => "Folding whites space followed by folding white space".into(),
            Self::Comment => "Comments found in this email".into(),
            Self::DeprecatedComment => "Deprecated comments".into(),
            Self::DomainLiteral => "Domain Literal".into(),
            Self::EmailTooLong => "Email is too long, exceeds 254".into(),
            Self::Ipv6BadChar => "Bad char in IPV6 domain literal".into(),
            Self::Ipv6ColonEnd => ":: found at the end of the domain literal".into(),
            Self::Ipv6ColonStart => ":: found at the start of the domain literal".into(),
            Self::Ipv6Deprecated => "Deprecated form of IPV6".into(),
            Self::Ipv6DoubleColon => "Double colon found after IPV6 tag".into(),
            Self::Ipv6GroupCount => "Group count is not IPV6 valid".into(),
            Self::Ipv6MaxGroups => "Reached the maximum number of IPV6 groups allowed".into(),
            Self::LocalTooLong => "Local part is too long, exceeds 64 chars (octets)".into(),
            Self::NoDnsMxRecord => "No MX DSN record was found for this email".into(),
            Self::ObsoleteDtext => "Obsolete DTEXT in domain literal".into(),
            Self::QuotedPart(before, quote) => {
                format!("Deprecated Quoted String found between {before} and {quote}")
            }
            Self::QuotedString(before, quote) => format!("Quoted String found between {before} and {quote}"),
            Self::Tld => "RFC5321, TLD".into(),
        }
    }
}
