# Configuration

Configure parser limits, DNS timeouts, reserved-namespace policy, validation messages, Cargo features, and `EmailRule` modes for Laravel for Rust applications.

## Service provider and environment variables

Register `EmailValidationServiceProvider` to load `EmailValidationConfig` from environment variables and validate its bounds at boot:

```rust
use laravel::Application;
use laravel_rust_email_validation::EmailValidationServiceProvider;

fn configure() -> laravel::foundation::ApplicationBuilder {
    Application::configure().with_providers(|providers| {
        providers.add(EmailValidationServiceProvider::new());
    })
}
```

| Environment variable | Field | Default | Meaning |
| --- | --- | --- | --- |
| `EMAIL_VALIDATION_DNS_TIMEOUT` | `dns_timeout` | `5s` | Timeout per Hickory DNS query group (in seconds when set via env) |
| `EMAIL_VALIDATION_DNS_OVERALL_TIMEOUT` | `dns_overall_timeout` | `5s` | Timeout for the full DNS validation (in seconds when set via env) |
| `EMAIL_VALIDATION_MAX_DNS_QUERIES` | `max_dns_queries` | `8` | Maximum query groups per DNS validation |
| `EMAIL_VALIDATION_ALLOW_RESERVED_DOMAINS` | `allow_reserved_domains` | `false` | Allow DNS queries for reserved/local suffixes |
| `EMAIL_VALIDATION_MAX_DNS_LABELS` | `max_dns_labels` | `127` | Maximum number of DNS labels accepted before rejection |
| `EMAIL_VALIDATION_MAX_INPUT_BYTES` | `max_input_bytes` | `4096` | Maximum input byte length accepted by RFC and Message-ID parsers |
| `EMAIL_VALIDATION_MAX_COMMENT_DEPTH` | `max_comment_depth` | `64` | Maximum nested comment depth in RFC parsing |
| `EMAIL_VALIDATION_MESSAGE` | `message` | `The :attribute field must be a valid email address.` | Default validation failure template (`:attribute` is expanded by Laravel) |

You can also override fields in code through `Application::configure().with_config(...)`:

```rust
use std::time::Duration;

use laravel::Application;
use laravel_rust_email_validation::{EmailValidationConfig, EmailValidationServiceProvider};

fn configure_custom() -> laravel::foundation::ApplicationBuilder {
    Application::configure()
        .with_providers(|providers| {
            providers.add(EmailValidationServiceProvider::new());
        })
        .with_config(|config, _env| {
            let section = config.section_mut::<EmailValidationConfig>();
            section.dns_timeout = Duration::from_secs(3).into();
            section.max_input_bytes = 2048;
        })
}
```

At boot, `EmailValidationConfig::validate()` rejects zero durations or zero limits with `ConfigError`, preventing misconfigured deployments from starting.

## `EmailRule` modes

`EmailRule` maps Laravel's `email:rfc,strict,dns,spoof,filter,filter_unicode` specification and fluent `Rule::email()` builders:

| Laravel mode string | Fluent method | Underlying strategy |
| --- | --- | --- |
| `rfc` (default) | `.rfc()` / `.rfc_compliant(false)` | `RfcValidation` |
| `strict` | `.strict()` / `.rfc_compliant(true)` | `NoRfcWarningsValidation` |
| `dns` | `.dns()` / `.validate_mx_record()` | `DnsCheckValidation` |
| `spoof` | `.spoof()` / `.prevent_spoofing()` | `SpoofCheckValidation` |
| `filter` | `.filter()` / `.with_native_validation(false)` | `FilterEmailValidation` |
| `filter_unicode` | `.filter_unicode()` / `.with_native_validation(true)` | `FilterUnicodeEmailValidation` |

You can also construct a rule from a comma-separated mode string with `EmailRule::from_modes("rfc,strict,spoof")?`. Unknown mode names return `Err(RuleParseError)`.

Laravel skips ordinary rules on missing fields, blank strings, and null on nullable fields.
Use `Option<String>` for a typed nullable field, or `Rules::nullable` for an untyped field.
The default HTTP input middleware can convert an empty string to null before validation.
Use `required` when a field must be present and nonblank.

`EmailRule` rejects an explicit null on a plain field and rejects other non-string values.
When the rule evaluates a string, it rejects input over 254 bytes or containing `\r`, `\n`, or `\0`.
Non-DNS modes must pass before DNS runs.

## Cargo features

- `laravel-rust-email-validation` enables `dns-hickory` by default so `EmailValidationServiceProvider` can construct a lazy `HickoryDnsResolver` from system DNS settings when a rule requests `dns`.
- Disable default features (`default-features = false`) when your application does not need system DNS lookups or supplies its own `AsyncDnsResolver` via `EmailRule::with_resolver`.
- `laravel-rust-email-validation-core` keeps `dns-hickory` off by default so the core stays runtime-free unless enabled.
