//! Validate registration input with Laravel's email rule.

use std::process::ExitCode;

use laravel::{Application, validation::Valid};
use laravel_rust_email_validation::{
    EmailRule, EmailValidationServiceProvider, EmailValidator, RfcValidation,
};

#[laravel::input]
#[validate(anyone)]
struct Register {
    #[validate(required, EmailRule::new().rfc().prevent_spoofing())]
    email: String,
}

async fn register(Valid(form): Valid<Register>) -> &'static str {
    // Use form.email when creating the account.
    let _address = form.email;
    "Registration email accepted"
}

fn main() -> ExitCode {
    // The core validator also works outside a Laravel application.
    let sample = ["alice", "example.com"].join("@");
    let report = EmailValidator::new().validate(&sample, &RfcValidation::default());
    assert!(report.is_valid());

    Application::configure()
        .with_providers(|providers| {
            providers.add(EmailValidationServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.api(|router| {
                router.post("/register", register);
            });
        })
        .run()
}
