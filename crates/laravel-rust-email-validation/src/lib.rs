//! Rust port of egulias/email-validator: RFC email address, DNS, and Unicode spoof validation for Laravel for Rust.
//!
//! Upstream: <https://github.com/egulias/EmailValidator>
//!
//! ```
//! assert_eq!(laravel_rust_email_validation::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod provider;
mod rule;
mod service;
pub mod testing;

pub use config::{ConfigError, DEFAULT_VALIDATION_MESSAGE, EmailValidationConfig};
pub use laravel_rust_email_validation_core::dns::{
    DnsLookupError, DnsLookupFuture, DnsQuery, DnsQueryType, DnsRecord, FakeDnsResolver,
};
pub use laravel_rust_email_validation_core::*;
pub use provider::EmailValidationServiceProvider;
pub use rule::{EmailMode, EmailRule, RuleParseError};
pub use service::EmailValidationService;

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_email_validation::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
