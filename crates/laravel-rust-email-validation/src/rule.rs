use std::{fmt, sync::Arc};

use laravel::{
    context::Context,
    validation::{Field, InputValue, Rule, RuleError, ValidationRule},
};

use crate::{
    AsyncDnsResolver, AsyncEmailValidation, DEFAULT_VALIDATION_MESSAGE, DnsCheckOptions, DnsCheckValidation,
    EmailValidation, EmailValidationConfig, EmailValidationService, FilterEmailValidation,
    FilterUnicodeEmailValidation, InvalidEmail, InvalidReason, MultipleMode, MultipleValidationWithAnd,
    NoRfcWarningsValidation, ParserLimits, RfcValidation, SpoofCheckValidation, ValidationOutcome,
};

/// Strategy names accepted by Laravel's email rule.
///
/// ```
/// use laravel_rust_email_validation::{EmailMode, EmailRule};
/// assert_eq!(EmailRule::new().modes(), &[EmailMode::Rfc]);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EmailMode {
    /// `rfc` uses Egulias `RFCValidation`.
    Rfc,
    /// `strict` uses Egulias `NoRFCWarningsValidation`.
    Strict,
    /// `dns` uses Egulias `DNSCheckValidation`.
    Dns,
    /// `spoof` uses Egulias `SpoofCheckValidation`.
    Spoof,
    /// `filter` uses Egulias `FilterEmailValidation`.
    Filter,
    /// `filter_unicode` uses Egulias `FilterEmailValidation::unicode`.
    FilterUnicode,
}

/// Unsupported parameter to Laravel's email rule.
///
/// ```
/// use laravel_rust_email_validation::EmailRule;
/// assert!(EmailRule::from_modes("unknown").is_err());
/// ```
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
#[error("unknown email validation mode {mode:?}")]
pub struct RuleParseError {
    /// The unrecognized mode.
    pub mode: String,
}

/// Laravel's email validation rule and `Illuminate\Validation\Rules\Email` builder.
///
/// With no modes specified, the rule runs RFC validation. Non-DNS modes run first
/// in the supplied order. All must pass before any DNS lookup. Combine this rule
/// with `required` for presence.
///
/// ```
/// use laravel_rust_email_validation::EmailRule;
/// #[laravel::input]
/// #[validate(anyone)]
/// struct SignUp {
///     #[validate(required, EmailRule::new().rfc().prevent_spoofing())]
///     email: String,
/// }
/// ```
#[derive(Clone, Default)]
pub struct EmailRule {
    modes: Vec<EmailMode>,
    message: Option<String>,
    resolver: Option<Arc<dyn AsyncDnsResolver>>,
    dns_options: Option<DnsCheckOptions>,
    parser_limits: Option<ParserLimits>,
    multiple_mode: MultipleMode,
}

impl fmt::Debug for EmailRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailRule")
            .field("modes", &self.modes())
            .field("dns_options", &self.dns_options)
            .field("parser_limits", &self.parser_limits)
            .field("multiple_mode", &self.multiple_mode)
            .finish_non_exhaustive()
    }
}

impl EmailRule {
    /// Create a rule equivalent to Laravel's `Rule::email()`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse the comma-separated parameters of Laravel's email rule.
    ///
    /// An empty specification selects RFC validation. Duplicates are removed in input order.
    ///
    /// # Errors
    ///
    /// Returns [`RuleParseError`] for an unrecognized parameter.
    pub fn from_modes(spec: &str) -> Result<Self, RuleParseError> {
        let mut rule = Self::new();
        if !spec.trim().is_empty() {
            for mode in spec.split(',').map(str::trim) {
                let mode = match mode {
                    "rfc" => EmailMode::Rfc,
                    "strict" => EmailMode::Strict,
                    "dns" => EmailMode::Dns,
                    "spoof" => EmailMode::Spoof,
                    "filter" => EmailMode::Filter,
                    "filter_unicode" => EmailMode::FilterUnicode,
                    _ => {
                        return Err(RuleParseError {
                            mode: mode.to_owned(),
                        });
                    }
                };
                rule = rule.with_mode(mode);
            }
        }
        Ok(rule)
    }

    /// Return the effective parameters for Laravel's email rule.
    pub fn modes(&self) -> &[EmailMode] {
        if self.modes.is_empty() {
            &[EmailMode::Rfc]
        } else {
            &self.modes
        }
    }

    /// Add Laravel's `rfc` mode.
    #[must_use]
    pub fn rfc(self) -> Self {
        self.with_mode(EmailMode::Rfc)
    }

    /// Add the RFC strategy selected by Laravel's `Email::rfcCompliant`.
    #[must_use]
    pub fn rfc_compliant(self, strict: bool) -> Self {
        if strict { self.strict() } else { self.rfc() }
    }

    /// Add Laravel's `strict` mode.
    #[must_use]
    pub fn strict(self) -> Self {
        self.with_mode(EmailMode::Strict)
    }

    /// Add Laravel's `dns` mode.
    #[must_use]
    pub fn dns(self) -> Self {
        self.with_mode(EmailMode::Dns)
    }

    /// Add the DNS strategy selected by Laravel's `Email::validateMxRecord`.
    #[must_use]
    pub fn validate_mx_record(self) -> Self {
        self.dns()
    }

    /// Add Laravel's `spoof` mode.
    #[must_use]
    pub fn spoof(self) -> Self {
        self.with_mode(EmailMode::Spoof)
    }

    /// Add the spoof strategy selected by Laravel's `Email::preventSpoofing`.
    #[must_use]
    pub fn prevent_spoofing(self) -> Self {
        self.spoof()
    }

    /// Add Laravel's `filter` mode.
    #[must_use]
    pub fn filter(self) -> Self {
        self.with_mode(EmailMode::Filter)
    }

    /// Add Laravel's `filter_unicode` mode.
    #[must_use]
    pub fn filter_unicode(self) -> Self {
        self.with_mode(EmailMode::FilterUnicode)
    }

    /// Add the native filter selected by Laravel's `Email::withNativeValidation`.
    #[must_use]
    pub fn with_native_validation(self, allow_unicode: bool) -> Self {
        if allow_unicode {
            self.filter_unicode()
        } else {
            self.filter()
        }
    }

    /// Override Laravel's `validation.email` template for this rule.
    #[must_use]
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    /// Convert to a Laravel rule with an overriding message template.
    #[must_use]
    pub fn message(self, message: impl Into<String>) -> Rule {
        Rule::custom(self).message(message)
    }

    /// Supply an explicit Egulias DNS resolver for this rule in any application scope.
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn AsyncDnsResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Override Egulias DNS policy for this rule.
    #[must_use]
    pub fn with_dns_options(mut self, options: DnsCheckOptions) -> Self {
        self.dns_options = Some(options);
        self
    }

    /// Override the Egulias RFC parser limits for this rule.
    #[must_use]
    pub fn with_parser_limits(mut self, limits: ParserLimits) -> Self {
        self.parser_limits = Some(limits);
        self
    }

    /// Configure whether Egulias `MultipleValidationWithAnd` stops after the first rejection.
    #[must_use]
    pub fn with_multiple_mode(mut self, mode: MultipleMode) -> Self {
        self.multiple_mode = mode;
        self
    }

    /// Apply the byte and control-character guards and run the selected strategies.
    ///
    /// A missing DNS resolver yields an invalid report with
    /// [`InvalidReason::UnableToGetDnsRecord`]. Reports may include raw input tokens.
    pub async fn validate_str(&self, value: &str) -> ValidationOutcome {
        let service = current_service().await;
        self.evaluate(value, service.as_ref())
            .await
            .unwrap_or_else(|MissingResolver| invalid(InvalidReason::UnableToGetDnsRecord))
    }

    /// Apply Laravel's email rule to a submitted value without an HTTP request.
    ///
    /// Empty strings pass. Other values must be strings that pass the strategies.
    pub async fn validate_input_value(&self, value: &InputValue) -> bool {
        match value {
            InputValue::String(value) => value.is_empty() || self.validate_str(value).await.is_valid(),
            _ => false,
        }
    }

    fn with_mode(mut self, mode: EmailMode) -> Self {
        if !self.modes.contains(&mode) {
            self.modes.push(mode);
        }
        self
    }

    async fn evaluate(
        &self,
        value: &str,
        service: Option<&EmailValidationService>,
    ) -> Result<ValidationOutcome, MissingResolver> {
        if value.len() > 254 {
            return Ok(invalid(InvalidReason::InputTooLong));
        }
        if value.contains(['\r', '\n', '\0']) {
            return Ok(invalid(InvalidReason::CharNotAllowed));
        }
        let config = service.map(EmailValidationService::config);
        let limits = self
            .parser_limits
            .or_else(|| config.map(EmailValidationConfig::parser_limits))
            .unwrap_or_default();

        let strategies: Vec<Box<dyn EmailValidation>> = self
            .modes()
            .iter()
            .filter_map(|mode| -> Option<Box<dyn EmailValidation>> {
                Some(match mode {
                    EmailMode::Rfc => Box::new(RfcValidation::new(limits)),
                    EmailMode::Strict => Box::new(NoRfcWarningsValidation::new(limits)),
                    EmailMode::Spoof => Box::new(SpoofCheckValidation),
                    EmailMode::Filter => Box::new(FilterEmailValidation),
                    EmailMode::FilterUnicode => Box::new(FilterUnicodeEmailValidation),
                    EmailMode::Dns => return None,
                })
            })
            .collect();
        let mut report = MultipleValidationWithAnd::try_new(strategies, self.multiple_mode)
            .map_or_else(|_| ValidationOutcome::valid(), |checks| checks.validate(value));
        if report.is_valid() && self.modes().contains(&EmailMode::Dns) {
            let options = self
                .dns_options
                .or_else(|| config.map(EmailValidationConfig::dns_options))
                .unwrap_or_default();
            let resolver = self
                .resolver
                .clone()
                .or_else(|| service.and_then(|service| service.resolver(options)))
                .ok_or(MissingResolver)?;
            let dns = DnsCheckValidation::with_options(resolver, options)
                .validate_async(value)
                .await;
            let warnings = report.warnings().iter().chain(dns.warnings()).cloned().collect();
            let error = dns
                .error()
                .filter(|_| !dns.is_valid())
                .map(|error| InvalidEmail::multiple([error.reason().clone()]));
            report = ValidationOutcome::new(dns.is_valid(), warnings, error);
        }
        Ok(report)
    }
}

#[derive(Debug)]
struct MissingResolver;

fn invalid(reason: InvalidReason) -> ValidationOutcome {
    ValidationOutcome::invalid(InvalidEmail::new(reason, ""))
}

async fn current_service() -> Option<EmailValidationService> {
    Context::current()?;
    laravel::resolve::<EmailValidationService>()
        .await
        .ok()
        .map(|service| (*service).clone())
}

impl ValidationRule for EmailRule {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let value = match field.value {
            None => return Ok(()),
            Some(InputValue::String(value)) if value.is_empty() => return Ok(()),
            value => value,
        };

        let service = current_service().await;
        let message = self
            .message
            .as_deref()
            .or_else(|| service.as_ref().map(|service| service.config().message.as_str()))
            .unwrap_or(DEFAULT_VALIDATION_MESSAGE);
        let Some(InputValue::String(value)) = value else {
            return Err(field.reject(message));
        };
        let outcome = self
            .evaluate(value, service.as_ref())
            .await
            .map_err(|MissingResolver| {
                tracing::error!(
                    category = "dns_resolver_unavailable",
                    "Email DNS validation cannot run"
                );
                laravel::abort_with(500, "Email DNS validation resolver is not configured.")
            })?;
        if outcome.is_valid() {
            Ok(())
        } else {
            Err(field.reject(message))
        }
    }
}

impl From<EmailRule> for Rule {
    fn from(rule: EmailRule) -> Self {
        Self::custom(rule)
    }
}
