# Getting started

Install `laravel-rust-email-validation`, register the service provider, and validate incoming addresses in Laravel for Rust or directly with the core crate.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- Laravel for Rust 0.3 when using the adapter crate (the core crate has no framework dependency)

## Installation

Add the adapter crate to your application `Cargo.toml`:

```toml
[dependencies]
laravel-rust = { version = "0.3", default-features = false }
laravel-rust-email-validation = { git = "https://github.com/bowerbird-si/laravel-rust-email-validation" }
```

If you only need syntax, spoof, filter, or custom-resolver DNS checks outside a Laravel application, depend on the core crate directly:

```toml
[dependencies]
laravel-rust-email-validation-core = { git = "https://github.com/bowerbird-si/laravel-rust-email-validation" }
```

## Validate directly with the core crate

Create an `EmailValidator` and pass any strategy that implements `EmailValidation`:

```rust
use laravel_rust_email_validation_core::{EmailValidator, NoRfcWarningsValidation, RfcValidation};

fn main() {
    let candidate = ["user", "example.com"].join("@");
    let validator = EmailValidator::new();

    let rfc = validator.validate(&candidate, &RfcValidation::default());
    assert!(rfc.is_valid());
    assert!(!rfc.has_warnings());

    let strict = validator.validate(&candidate, &NoRfcWarningsValidation::default());
    assert!(strict.is_valid());
}
```

## Validate HTTP input in Laravel for Rust

Register `EmailValidationServiceProvider` on your application and attach `EmailRule` to any `String` field in a `#[laravel::input]` struct:

```rust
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
    let _address = form.email;
    "Registration email accepted"
}

fn main() -> ExitCode {
    let sample = ["user", "example.com"].join("@");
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
```

Syntax and spoof rules also work without registering `EmailValidationServiceProvider`. Register the provider whenever you use environment configuration, `EmailRule::dns()`, or `testing::fake()`.

## Next

- Read [Validation strategies](strategies.md) to pick the right combination of checks.
- Read [Configuration](configuration.md) to tune parser limits, DNS timeouts, and validation messages.
- Read [Testing](testing.md) to run offline DNS tests with `testing::fake()`.
