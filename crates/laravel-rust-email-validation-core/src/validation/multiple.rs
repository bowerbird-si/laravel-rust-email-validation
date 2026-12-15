//! PHP `MultipleValidationWithAnd` composition (egulias/email-validator 4.0.5, MIT).

use crate::{
    AsyncEmailValidation, EmailValidation, InvalidEmail, InvalidReason, ValidationFuture, ValidationOutcome,
    Warning,
};

/// Whether PHP `MultipleValidationWithAnd` continues after a child fails.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum MultipleMode {
    /// Evaluate all strategies, like PHP `ALLOW_ALL_ERRORS`.
    #[default]
    AllowAllErrors,
    /// Stop at the first rejection, like PHP `STOP_ON_ERROR`.
    StopOnError,
}

/// Errors configuring validation strategies.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ValidationConfigError {
    /// PHP `EmptyValidationList`.
    #[error("Empty validation list is not allowed")]
    EmptyValidationList,
}

/// PHP `MultipleValidationWithAnd`, for synchronous or asynchronous strategies.
///
/// ```
/// use laravel_rust_email_validation_core::{
///     EmailValidation, MultipleMode, MultipleValidationWithAnd, RfcValidation, SpoofCheckValidation,
/// };
/// let strategies: Vec<Box<dyn EmailValidation>> = vec![
///     Box::new(RfcValidation::default()), Box::new(SpoofCheckValidation),
/// ];
/// let validation = MultipleValidationWithAnd::try_new(strategies, MultipleMode::StopOnError)?;
/// assert!(validation.validate("user@example.com").is_valid());
/// # Ok::<(), laravel_rust_email_validation_core::ValidationConfigError>(())
/// ```
#[derive(Clone, Debug)]
pub struct MultipleValidationWithAnd<V = Box<dyn EmailValidation>> {
    validations: Vec<V>,
    mode: MultipleMode,
}

impl<V> MultipleValidationWithAnd<V> {
    /// Build a nonempty collection like PHP `MultipleValidationWithAnd::__construct`.
    pub fn try_new(validations: Vec<V>, mode: MultipleMode) -> Result<Self, ValidationConfigError> {
        if validations.is_empty() {
            return Err(ValidationConfigError::EmptyValidationList);
        }
        Ok(Self { validations, mode })
    }
}

impl<V: EmailValidation> EmailValidation for MultipleValidationWithAnd<V> {
    fn validate(&self, email: &str) -> ValidationOutcome {
        let mut combined = Combined::default();
        for validation in &self.validations {
            if combined.record(validation.validate(email), self.mode) {
                break;
            }
        }
        combined.finish()
    }
}

impl<V: AsyncEmailValidation> AsyncEmailValidation for MultipleValidationWithAnd<V> {
    fn validate_async<'a>(&'a self, email: &'a str) -> ValidationFuture<'a> {
        Box::pin(async move {
            let mut combined = Combined::default();
            for validation in &self.validations {
                if combined.record(validation.validate_async(email).await, self.mode) {
                    break;
                }
            }
            combined.finish()
        })
    }
}

#[derive(Default)]
struct Combined {
    failed: bool,
    warnings: Vec<Warning>,
    reasons: Vec<InvalidReason>,
}

impl Combined {
    fn record(&mut self, result: ValidationOutcome, mode: MultipleMode) -> bool {
        let failed = !result.is_valid();
        let (warnings, error) = result.into_diagnostics();
        self.warnings.extend(warnings);
        if failed {
            self.failed = true;
            if let Some(error) = error {
                self.reasons.push(error.reason().clone());
            }
        }
        failed && mode == MultipleMode::StopOnError
    }

    fn finish(self) -> ValidationOutcome {
        let error = (!self.reasons.is_empty()).then(|| InvalidEmail::multiple(self.reasons));
        ValidationOutcome::new(!self.failed, self.warnings, error)
    }
}
