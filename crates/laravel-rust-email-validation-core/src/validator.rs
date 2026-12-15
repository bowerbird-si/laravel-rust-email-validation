//! PHP `EmailValidator` facade and Rust validation traits.

use std::{future::Future, pin::Pin};

use crate::{InvalidEmail, ValidationOutcome, Warning};

/// Strategy corresponding to PHP `EmailValidation`.
///
/// ```
/// use laravel_rust_email_validation_core::{EmailValidation, RfcValidation};
/// assert!(!RfcValidation::default().validate("invalid").is_valid());
/// ```
pub trait EmailValidation: Send + Sync {
    /// Evaluate one input as PHP `EmailValidation::isValid` and return its diagnostics.
    fn validate(&self, email: &str) -> ValidationOutcome;
}

/// Boxed report future for an asynchronous PHP-style validation strategy.
pub type ValidationFuture<'a> = Pin<Box<dyn Future<Output = ValidationOutcome> + Send + 'a>>;

/// Async counterpart of PHP `EmailValidation` for strategies that await I/O.
///
/// ```
/// use laravel_rust_email_validation_core::{AsyncEmailValidation, RfcValidation};
/// let strategy = RfcValidation::default();
/// let future = strategy.validate_async("user@example.com");
/// # drop(future);
/// ```
pub trait AsyncEmailValidation: Send + Sync {
    /// Evaluate one input and return an awaitable validity report.
    fn validate_async<'a>(&'a self, email: &'a str) -> ValidationFuture<'a>;
}

impl<T: EmailValidation + ?Sized> EmailValidation for Box<T> {
    fn validate(&self, email: &str) -> ValidationOutcome {
        (**self).validate(email)
    }
}

impl<T: AsyncEmailValidation + ?Sized> AsyncEmailValidation for Box<T> {
    fn validate_async<'a>(&'a self, email: &'a str) -> ValidationFuture<'a> {
        (**self).validate_async(email)
    }
}

impl<T: EmailValidation + ?Sized> EmailValidation for &T {
    fn validate(&self, email: &str) -> ValidationOutcome {
        (**self).validate(email)
    }
}

impl<T: AsyncEmailValidation + ?Sized> AsyncEmailValidation for &T {
    fn validate_async<'a>(&'a self, email: &'a str) -> ValidationFuture<'a> {
        (**self).validate_async(email)
    }
}

/// PHP `EmailValidator`, with stateful and stateless entry points.
///
/// ```
/// use laravel_rust_email_validation_core::{EmailValidator, RfcValidation};
/// let mut validator = EmailValidator::new();
/// assert!(!validator.is_valid("invalid", &RfcValidation::default()));
/// assert!(validator.error().is_some());
/// ```
#[derive(Clone, Debug, Default)]
pub struct EmailValidator {
    warnings: Vec<Warning>,
    error: Option<InvalidEmail>,
}

impl EmailValidator {
    /// Create a validator with empty diagnostics, like PHP `EmailValidator::__construct`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a fresh report without storing it on the PHP-style facade.
    pub fn validate(&self, email: &str, validation: &dyn EmailValidation) -> ValidationOutcome {
        validation.validate(email)
    }

    /// Await a fresh report without storing it on the PHP-style facade.
    pub async fn validate_async(
        &self,
        email: &str,
        validation: &dyn AsyncEmailValidation,
    ) -> ValidationOutcome {
        validation.validate_async(email).await
    }

    /// Evaluate a strategy and remember its diagnostics like PHP `EmailValidator::isValid`.
    pub fn is_valid(&mut self, email: &str, validation: &dyn EmailValidation) -> bool {
        let outcome = self.validate(email, validation);
        let valid = outcome.is_valid();
        (self.warnings, self.error) = outcome.into_diagnostics();
        valid
    }

    /// Report warnings from the latest stateful call, like PHP `EmailValidator::hasWarnings`.
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }

    /// Warnings from the latest stateful call, like PHP `EmailValidator::getWarnings`.
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// Error from the latest stateful call, like PHP `EmailValidator::getError`.
    pub fn error(&self) -> Option<&InvalidEmail> {
        self.error.as_ref()
    }
}
