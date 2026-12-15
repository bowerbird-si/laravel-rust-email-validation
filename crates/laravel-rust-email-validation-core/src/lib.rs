//! Framework-free email validation following egulias/email-validator 4.0.5 (MIT).
//!
//! ```
//! use laravel_rust_email_validation_core::{EmailValidator, RfcValidation};
//!
//! assert!(EmailValidator::new().validate("user@example.com", &RfcValidation::default()).is_valid());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod lexer;
pub mod parser;
pub mod result;
pub mod validation;
pub mod validator;
pub mod warning;

pub use parser::{EmailParser, MessageIdParser, ParseOutcome, ParserLimits};
pub use result::{InvalidEmail, InvalidReason, ValidationOutcome};
pub use validation::dns;
#[cfg(feature = "dns-hickory")]
pub use validation::dns::HickoryDnsResolver;
pub use validation::dns::{
    AsyncDnsResolver, DnsCheckOptions, DnsCheckValidation, DnsLookupStrategy, DnsResolver,
};
pub use validation::filter::{FilterEmailValidation, FilterUnicodeEmailValidation};
pub use validation::multiple::{MultipleMode, MultipleValidationWithAnd, ValidationConfigError};
pub use validation::spoof::{
    SPOOF_UNICODE_VERSION, SpoofCheckValidation, are_confusable, confusable_skeleton,
};
pub use validation::{MessageIdValidation, NoRfcWarningsValidation, RfcValidation};
pub use validator::{AsyncEmailValidation, EmailValidation, EmailValidator, ValidationFuture};
pub use warning::Warning;
