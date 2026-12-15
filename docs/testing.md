# Testing

Run deterministic email validation tests with `testing::fake()` and `FakeDnsResolver` without making any network DNS lookups.

## Faking DNS in Laravel application tests

Inside an application booted with `APP_ENV=testing` and `EmailValidationServiceProvider`, call `testing::fake().await?` within `app.scope(...)` to install an in-memory DNS fake for that application instance:

```rust
use laravel::Application;
use laravel::testing::MakesHttpRequests;
use laravel::validation::Valid;
use laravel_rust_email_validation::{EmailRule, EmailValidationServiceProvider, testing};

#[laravel::input]
#[validate(anyone)]
struct Invite {
    #[validate(required, EmailRule::new().rfc().dns())]
    email: String,
}

async fn invite(Valid(_form): Valid<Invite>) -> &'static str {
    "ok"
}

async fn test_invite_mx_check() -> laravel::Result<()> {
    let app = Application::configure()
        .with_env("APP_ENV", "testing")
        .with_providers(|providers| {
            providers.add(EmailValidationServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.api(|router| {
                router.post("/invites", invite);
            });
        })
        .create();
    app.boot().await?;

    let fake = app.scope(|| async { testing::fake().await }).await?;
    fake.allow_mx("example.com", "mail.example.com");

    let candidate = ["alice", "example.com"].join("@");
    app.post("/api/invites")
        .header("accept", "application/json")
        .json(serde_json::json!({ "email": candidate }))
        .await
        .assert_ok();

    fake.assert_queried("example.com");
    Ok(())
}
```

### Fake lifecycle and safety guarantees

- `testing::fake()` returns an error outside `APP_ENV=testing`, preventing accidental test-double installation in production.
- Each `Application` owns its own `EmailValidationService`, so parallel tests never interfere with each other.
- Each handle carries a monotonic generation stamp: dropping a handle restores the previous resolver only if no newer fake replaced it, and a stale handle cannot mutate a newer fake.

### Available fake helpers

| Method | Behaviour |
| --- | --- |
| `fake.allow_mx(host, target)` | Returns an `MX` record pointing to `target` for `host` |
| `fake.allow_a(host)` | Returns an `A` record for `host` |
| `fake.allow_aaaa(host)` | Returns an `AAAA` record for `host` |
| `fake.null_mx(host)` | Returns an RFC 7505 Null MX (`"."`) record for `host` |
| `fake.empty(host)` | Returns empty `A+MX` and `AAAA` answers |
| `fake.fail_lookup(host)` | Simulates `DnsLookupError::LookupFailed` on `A+MX` |
| `fake.queries()` | Returns every `DnsQuery` recorded so far |
| `fake.assert_queried(host)` | Panics unless `host` was queried |
| `fake.assert_not_queried(host)` | Panics if `host` was queried |
| `fake.assert_no_queries()` | Panics if any DNS query occurred |

## Faking DNS in core unit tests

When using `laravel-rust-email-validation-core` directly, construct `FakeDnsResolver::default()` and insert responses per `(host, DnsQueryType)`:

```rust
use laravel_rust_email_validation_core::{
    DnsCheckValidation, EmailValidator,
    dns::{DnsQueryType, DnsRecord, FakeDnsResolver},
};

fn test_core_dns() {
    let mut resolver = FakeDnsResolver::default();
    resolver.insert(
        "example.com",
        DnsQueryType::AAndMx,
        Ok(vec![DnsRecord::Mx("mail.example.com".to_owned())]),
    );

    let validator = EmailValidator::new();
    let candidate = ["alice", "example.com"].join("@");
    let outcome = validator.validate(&candidate, &DnsCheckValidation::new(resolver.clone()));
    assert!(outcome.is_valid());
    assert!(!resolver.queries().is_empty());
}
```

Always use reserved test domains (`example.com`, `example.org`, `example.net`, `.test`, `.invalid`) and synthetic local parts in test suites.
