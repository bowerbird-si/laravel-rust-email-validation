# Cookbook

End-to-end recipes for validating registration forms, combining DNS and spoof checks, inspecting RFC warnings, validating Message-IDs, and checking confusables.

## Strict registration form with spoof protection

**Goal:** Reject legacy syntax (quoted local parts, comments, missing TLDs, address literals) and mixed-script homographs on a user registration endpoint without triggering DNS lookups.

**Setup:** Add `laravel-rust-email-validation` to `Cargo.toml` and register `EmailValidationServiceProvider`.

**Complete code:**

```rust
use laravel::validation::Valid;
use laravel_rust_email_validation::EmailRule;

#[laravel::input]
#[validate(anyone)]
pub struct RegisterAccount {
    #[validate(
        required,
        EmailRule::new()
            .strict()
            .prevent_spoofing()
            .with_message("Please provide a valid work email address.")
    )]
    pub email: String,
}

pub async fn register(Valid(input): Valid<RegisterAccount>) -> String {
    format!("Registered {}", input.email)
}
```

**How it works and pitfalls:** `.strict()` runs `NoRfcWarningsValidation`, rejecting any address that triggers an RFC warning (such as a single-label host or quoted string). `.prevent_spoofing()` adds UTS #39 mixed-script detection. Because Laravel's pre-check runs first, values longer than 254 bytes or containing `\r` or `\n` are rejected before parsing.

## Combining DNS, spoof, and filter checks in an HTTP test

**Goal:** Validate an address with `rfc`, `strict`, `dns`, `spoof`, and `filter`, verify rejection of RFC 7505 Null MX domains, and test offline with `testing::fake()`.

**Setup:** Run tests with `APP_ENV=testing` and `EmailValidationServiceProvider` registered.

**Complete code:**

```rust
use laravel::Application;
use laravel::testing::MakesHttpRequests;
use laravel::validation::Valid;
use laravel_rust_email_validation::{EmailRule, EmailValidationServiceProvider, testing};

#[laravel::input]
#[validate(anyone)]
pub struct ContactSubmission {
    #[validate(required, EmailRule::new().rfc().strict().dns().spoof().filter())]
    pub email: String,
}

pub async fn submit(Valid(_form): Valid<ContactSubmission>) -> &'static str {
    "accepted"
}

pub async fn verify_null_mx_is_rejected() -> laravel::Result<()> {
    let app = Application::configure()
        .with_env("APP_ENV", "testing")
        .with_providers(|providers| {
            providers.add(EmailValidationServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.api(|router| {
                router.post("/contact", submit);
            });
        })
        .create();
    app.boot().await?;

    let fake = app.scope(|| async { testing::fake().await }).await?;
    fake.null_mx("example.com");

    let candidate = ["alice", "example.com"].join("@");
    app.post("/api/contact")
        .header("accept", "application/json")
        .json(serde_json::json!({ "email": candidate }))
        .await
        .assert_unprocessable();

    fake.assert_queried("example.com");
    Ok(())
}
```

**How it works and pitfalls:** `EmailRule` deduplicates modes and runs them in order. A Null MX record (`"."`) fails `DnsCheckValidation` with `InvalidReason::DomainAcceptsNoMail` even if the domain also publishes other records. Avoid placing real third-party domains in tests; always use reserved domains with `testing::fake()`.

## Inspecting parsed parts, warnings, and typed failure reasons

**Goal:** Parse an address outside HTTP validation, extract its local and domain parts, and inspect RFC warnings separately from hard syntax failures.

**Setup:** Depend on `laravel-rust-email-validation-core` (or re-exports from `laravel-rust-email-validation`).

**Complete code:**

```rust
use laravel_rust_email_validation_core::{
    EmailParser, EmailValidator, InvalidReason, ParserLimits, RfcValidation, Warning,
};

pub fn inspect_address(candidate: &str) -> Result<(String, String, Vec<Warning>), InvalidReason> {
    let limits = ParserLimits::default()
        .with_max_input_bytes(2048)
        .with_max_comment_depth(16);

    let parsed = EmailParser::new(limits).parse(candidate);
    if !parsed.outcome().is_valid() {
        let reason = parsed
            .outcome()
            .error()
            .map(|err| err.reason().clone())
            .unwrap_or(InvalidReason::EmptyReason);
        return Err(reason);
    }

    let report = EmailValidator::new().validate(candidate, &RfcValidation::new(limits));
    Ok((
        parsed.local_part().to_owned(),
        parsed.domain_part().to_owned(),
        report.warnings().to_vec(),
    ))
}
```

**How it works and pitfalls:** `EmailParser::parse` returns both `local_part()` and `domain_part()` alongside any `Warning` values. Remember that `RfcValidation` can succeed with warnings (for example `Warning::QuotedString` or `Warning::Tld`); reject `\r` and `\n` explicitly before inserting any parsed value into mail headers.

## Validating RFC 5322 Message-ID headers

**Goal:** Validate incoming `Message-ID` values (without surrounding angle brackets) using `MessageIdValidation` and extract `id-left` and `id-right`.

**Setup:** Use `MessageIdParser` and `MessageIdValidation` from the core crate.

**Complete code:**

```rust
use laravel_rust_email_validation_core::{EmailValidator, MessageIdParser, MessageIdValidation};

pub fn validate_message_id(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_start_matches('<').trim_end_matches('>');
    let validator = EmailValidator::new();
    let outcome = validator.validate(trimmed, &MessageIdValidation::default());
    if !outcome.is_valid() {
        return None;
    }

    let parsed = MessageIdParser::default().parse(trimmed);
    Some((parsed.left_part().to_owned(), parsed.right_part().to_owned()))
}
```

**How it works and pitfalls:** Unlike `RfcValidation`, `MessageIdValidation` rejects comments (`InvalidReason::CommentsInIdRight`, code `400`) and allows a broader set of characters on the right-hand side while rejecting quotes, backticks, semicolons, and angle brackets in `id-right`. Strip outer `<...>` delimiters before passing the header value.

## Detecting confusable lookalike domains and accounts

**Goal:** Compare a newly submitted domain or mailbox against an existing protected domain to catch same-script and cross-script lookalikes.

**Setup:** Use `are_confusable` and `confusable_skeleton` from the core crate.

**Complete code:**

```rust
use laravel_rust_email_validation_core::{are_confusable, confusable_skeleton};

pub fn looks_like_protected_domain(candidate_domain: &str, protected_domain: &str) -> bool {
    are_confusable(candidate_domain, protected_domain)
}

pub fn canonical_confusable_key(label: &str) -> String {
    confusable_skeleton(label)
}
```

**How it works and pitfalls:** `SpoofCheckValidation` detects mixed-script attacks inside a single address, while `are_confusable` compares two strings using UTS #39 confusable skeletons so it can also flag same-script lookalikes (for example `rn` versus `m`, or Cyrillic versus Latin letters). Store skeletons only as a comparison signal; never replace the original address with its skeleton.
