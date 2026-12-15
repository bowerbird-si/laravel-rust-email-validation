//! Validation strategies from egulias/email-validator 4.0.5 (MIT) and PHP email filters.

pub mod dns;
pub mod filter;
pub mod multiple;
pub mod spoof;

use crate::{EmailParser, EmailValidation, MessageIdParser, ParserLimits, ValidationOutcome};

// A strategy that performs no I/O can participate in an async composite directly.
macro_rules! impl_ready_validation {
    ($strategy:ty) => {
        impl $crate::AsyncEmailValidation for $strategy {
            fn validate_async<'a>(&'a self, email: &'a str) -> $crate::ValidationFuture<'a> {
                Box::pin(async move { $crate::EmailValidation::validate(self, email) })
            }
        }
    };
}

pub(super) use impl_ready_validation;

/// PHP `RFCValidation`, accepting valid addresses with or without warnings.
///
/// ```
/// use laravel_rust_email_validation_core::{EmailValidation, RfcValidation};
/// assert!(RfcValidation::default().validate("user@example.com").is_valid());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct RfcValidation(EmailParser);

impl RfcValidation {
    /// Configure parser limits for PHP-style RFC validation.
    pub fn new(limits: ParserLimits) -> Self {
        Self(EmailParser::new(limits))
    }
}

impl EmailValidation for RfcValidation {
    fn validate(&self, email: &str) -> ValidationOutcome {
        self.0.parse(email).into_outcome()
    }
}

/// PHP `NoRFCWarningsValidation`, rejecting an RFC warning on otherwise valid input.
///
/// ```
/// use laravel_rust_email_validation_core::{EmailValidation, NoRfcWarningsValidation};
/// assert!(!NoRfcWarningsValidation::default().validate("user@localhost").is_valid());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRfcWarningsValidation(RfcValidation);

impl NoRfcWarningsValidation {
    /// Configure parser limits for PHP-style strict validation.
    pub fn new(limits: ParserLimits) -> Self {
        Self(RfcValidation::new(limits))
    }
}

impl EmailValidation for NoRfcWarningsValidation {
    fn validate(&self, email: &str) -> ValidationOutcome {
        self.0.validate(email).reject_warnings()
    }
}

/// PHP `MessageIDValidation`, checking the unbracketed `id-left@id-right` syntax.
///
/// ```
/// use laravel_rust_email_validation_core::{EmailValidation, MessageIdValidation};
/// assert!(MessageIdValidation::default().validate("message@example.com").is_valid());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct MessageIdValidation(MessageIdParser);

impl MessageIdValidation {
    /// Configure parser limits for PHP-style Message-ID validation.
    pub fn new(limits: ParserLimits) -> Self {
        Self(MessageIdParser::new(limits))
    }
}

impl EmailValidation for MessageIdValidation {
    fn validate(&self, email: &str) -> ValidationOutcome {
        self.0.parse(email).into_outcome()
    }
}

impl_ready_validation!(RfcValidation);
impl_ready_validation!(NoRfcWarningsValidation);
impl_ready_validation!(MessageIdValidation);
