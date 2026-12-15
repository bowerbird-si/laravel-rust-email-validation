use std::time::Duration;

use laravel::{config::Section, time::ExactDuration};

use crate::{DnsCheckOptions, ParserLimits};

/// Laravel's default `validation.email` message template.
pub const DEFAULT_VALIDATION_MESSAGE: &str = "The :attribute field must be a valid email address.";

/// Invalid application settings for Laravel's email rule.
///
/// ```
/// use laravel_rust_email_validation::{ConfigError, EmailValidationConfig};
/// let mut config = EmailValidationConfig::default();
/// config.max_input_bytes = 0;
/// assert_eq!(config.validate(), Err(ConfigError::InputBytes));
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The DNS deadline must be positive.
    #[error("EMAIL_VALIDATION_DNS_TIMEOUT must be greater than zero")]
    DnsTimeout,
    /// The overall DNS deadline must be positive.
    #[error("EMAIL_VALIDATION_DNS_OVERALL_TIMEOUT must be greater than zero")]
    DnsOverallTimeout,
    /// The DNS query budget must be positive.
    #[error("EMAIL_VALIDATION_MAX_DNS_QUERIES must be greater than zero")]
    DnsQueries,
    /// The DNS label count exceeds the bounds of a DNS name or is zero.
    #[error("EMAIL_VALIDATION_MAX_DNS_LABELS must be between 1 and 127")]
    DnsLabels,
    /// The parser byte budget must be positive.
    #[error("EMAIL_VALIDATION_MAX_INPUT_BYTES must be greater than zero")]
    InputBytes,
    /// The parser nesting budget must be positive.
    #[error("EMAIL_VALIDATION_MAX_COMMENT_DEPTH must be greater than zero")]
    CommentDepth,
}

/// Application settings for Laravel's `email` rule and its Egulias strategies.
///
/// ```
/// use laravel_rust_email_validation::EmailValidationConfig;
/// let config = EmailValidationConfig::default();
/// assert_eq!(config.dns_options().max_labels, 127);
/// assert_eq!(config.parser_limits().max_comment_depth, 64);
/// ```
#[derive(Clone, Debug, Section)]
#[non_exhaustive]
pub struct EmailValidationConfig {
    /// Timeout per Hickory query group in seconds, defaulting to five.
    #[env("EMAIL_VALIDATION_DNS_TIMEOUT", seconds, default = 5)]
    pub dns_timeout: ExactDuration,
    /// Total DNS validation timeout in seconds, defaulting to five.
    #[env("EMAIL_VALIDATION_DNS_OVERALL_TIMEOUT", seconds, default = 5)]
    pub dns_overall_timeout: ExactDuration,
    /// Upper bound on DNS query groups per validation, defaulting to eight.
    #[env("EMAIL_VALIDATION_MAX_DNS_QUERIES", default = 8)]
    pub max_dns_queries: usize,
    /// Allow Egulias DNS validation to query reserved names, defaulting to false.
    #[env("EMAIL_VALIDATION_ALLOW_RESERVED_DOMAINS", default = false)]
    pub allow_reserved_domains: bool,
    /// Upper bound on DNS labels, defaulting to 127.
    #[env("EMAIL_VALIDATION_MAX_DNS_LABELS", default = 127)]
    pub max_dns_labels: usize,
    /// Upper bound on RFC parser input bytes, defaulting to 4096.
    #[env("EMAIL_VALIDATION_MAX_INPUT_BYTES", default = 4096)]
    pub max_input_bytes: usize,
    /// Upper bound on RFC comment nesting, defaulting to 64.
    #[env("EMAIL_VALIDATION_MAX_COMMENT_DEPTH", default = 64)]
    pub max_comment_depth: usize,
    /// Template corresponding to Laravel's `validation.email`.
    #[env("EMAIL_VALIDATION_MESSAGE", default = DEFAULT_VALIDATION_MESSAGE.to_owned())]
    pub message: String,
}

impl EmailValidationConfig {
    /// Check the operational limits for Laravel's email rule.
    ///
    /// # Errors
    ///
    /// Returns the first invalid timeout or bound.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if Duration::from(self.dns_timeout).is_zero() {
            return Err(ConfigError::DnsTimeout);
        }
        if Duration::from(self.dns_overall_timeout).is_zero() {
            return Err(ConfigError::DnsOverallTimeout);
        }
        if self.max_dns_queries == 0 {
            return Err(ConfigError::DnsQueries);
        }
        if !(1..=127).contains(&self.max_dns_labels) {
            return Err(ConfigError::DnsLabels);
        }
        if self.max_input_bytes == 0 {
            return Err(ConfigError::InputBytes);
        }
        if self.max_comment_depth == 0 {
            return Err(ConfigError::CommentDepth);
        }
        Ok(())
    }

    /// Build options for Egulias `DNSCheckValidation`.
    pub fn dns_options(&self) -> DnsCheckOptions {
        DnsCheckOptions::default()
            .allow_reserved_domains(self.allow_reserved_domains)
            .with_timeout(self.dns_timeout.into())
            .with_overall_timeout(self.dns_overall_timeout.into())
            .with_max_queries(self.max_dns_queries)
            .with_max_labels(self.max_dns_labels)
    }

    /// Build limits for the Egulias RFC parser.
    pub fn parser_limits(&self) -> ParserLimits {
        ParserLimits::default()
            .with_max_input_bytes(self.max_input_bytes)
            .with_max_comment_depth(self.max_comment_depth)
    }
}
