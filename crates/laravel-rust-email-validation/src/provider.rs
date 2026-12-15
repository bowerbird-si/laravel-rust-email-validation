use laravel::{
    config::{Config, Env, app::Environment},
    container::{Container, Registrar},
    foundation::ServiceProvider,
};

use crate::{EmailValidationConfig, EmailValidationService};

/// Registers application settings and the singleton for Laravel's `email` rule.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_email_validation::EmailValidationServiceProvider;
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(EmailValidationServiceProvider::new());
/// });
/// ```
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct EmailValidationServiceProvider;

impl EmailValidationServiceProvider {
    /// Create a provider for Laravel's `email` rule.
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for EmailValidationServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            let config = app.config();
            Ok(EmailValidationService::new(
                config.section::<EmailValidationConfig>().clone(),
                matches!(config.app.env, Environment::Testing),
            ))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.config()
            .section::<EmailValidationConfig>()
            .validate()
            .map_err(|error| laravel::abort_with(500, error.to_string()))?;
        app.resolve::<EmailValidationService>().await?;
        Ok(())
    }
}
