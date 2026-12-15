//! Laravel provider, rule, and per-application DNS fake integration.

use std::{error::Error, sync::Arc, time::Duration};

use laravel::{
    Application,
    testing::MakesHttpRequests,
    validation::{InputValue, Valid},
};
use laravel_rust_email_validation::{
    EmailMode, EmailRule, EmailValidationConfig, EmailValidationService, EmailValidationServiceProvider,
    FakeDnsResolver, InvalidReason, MultipleMode, testing,
};
use serde_json::json;

#[laravel::input]
#[validate(anyone)]
struct OptionalEmail {
    #[validate(EmailRule::new())]
    email: Option<String>,
}

#[laravel::input]
#[validate(anyone)]
struct RequiredEmail {
    #[validate(required, EmailRule::new())]
    email: String,
}

#[laravel::input]
#[validate(anyone)]
struct DnsEmail {
    #[validate(required, EmailRule::new().rfc().validate_mx_record())]
    email: String,
}

#[laravel::input]
#[validate(anyone)]
struct CustomMessageEmail {
    #[validate(EmailRule::new().with_message("First :attribute.").message("Check :attribute again."))]
    email: String,
}

async fn optional(_: Valid<OptionalEmail>) -> &'static str {
    "valid"
}
async fn required(_: Valid<RequiredEmail>) -> &'static str {
    "valid"
}
async fn dns(_: Valid<DnsEmail>) -> &'static str {
    "valid"
}
async fn custom(_: Valid<CustomMessageEmail>) -> &'static str {
    "valid"
}

fn application<'a>(env: impl IntoIterator<Item = (&'a str, &'a str)>) -> Application {
    Application::configure()
        .with_env("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .with_env("APP_ENV", "testing")
        .with_envs(env)
        .with_providers(|providers| {
            providers.add(EmailValidationServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.api(|router| {
                router.post("/optional", optional);
                router.post("/required", required);
                router.post("/dns", dns);
                router.post("/custom", custom);
            });
        })
        .create()
}

#[tokio::test]
async fn provider_discovers_config_and_rejects_invalid_bounds() -> laravel::Result<()> {
    let app = application([
        ("EMAIL_VALIDATION_DNS_TIMEOUT", "2"),
        ("EMAIL_VALIDATION_DNS_OVERALL_TIMEOUT", "3"),
        ("EMAIL_VALIDATION_MAX_DNS_QUERIES", "4"),
        ("EMAIL_VALIDATION_ALLOW_RESERVED_DOMAINS", "true"),
        ("EMAIL_VALIDATION_MAX_DNS_LABELS", "12"),
        ("EMAIL_VALIDATION_MAX_INPUT_BYTES", "128"),
        ("EMAIL_VALIDATION_MAX_COMMENT_DEPTH", "4"),
        ("EMAIL_VALIDATION_MESSAGE", "Enter a valid :attribute."),
    ]);
    app.boot().await?;
    let service = app.resolve::<EmailValidationService>().await;
    let config = service.config();
    assert_eq!(config.dns_options().timeout, Duration::from_secs(2));
    assert_eq!(config.dns_options().overall_timeout, Duration::from_secs(3));
    assert_eq!(config.dns_options().max_queries, 4);
    assert!(config.dns_options().allow_reserved_domains);
    assert_eq!(config.dns_options().max_labels, 12);
    assert_eq!(config.parser_limits().max_input_bytes, 128);
    assert_eq!(config.parser_limits().max_comment_depth, 4);
    assert_eq!(config.message, "Enter a valid :attribute.");
    let fake = app.scope(testing::fake).await?;
    fake.assert_no_queries();

    for (name, value) in [
        ("EMAIL_VALIDATION_DNS_TIMEOUT", "0"),
        ("EMAIL_VALIDATION_DNS_OVERALL_TIMEOUT", "0"),
        ("EMAIL_VALIDATION_MAX_DNS_QUERIES", "0"),
        ("EMAIL_VALIDATION_MAX_DNS_LABELS", "0"),
        ("EMAIL_VALIDATION_MAX_DNS_LABELS", "128"),
        ("EMAIL_VALIDATION_MAX_INPUT_BYTES", "0"),
        ("EMAIL_VALIDATION_MAX_COMMENT_DEPTH", "0"),
    ] {
        let app = application([(name, value)]);
        let Err(error) = app.boot().await else {
            panic!("boot accepted {name}={value}");
        };
        assert!(format!("{error:#}").contains(name));
    }
    Ok(())
}

#[tokio::test]
async fn typed_http_input_checks_value_type_presence_and_laravel_guards() -> laravel::Result<()> {
    let app = application([]);
    let fake = app.scope(testing::fake).await?;
    let boundary = format!(
        "{}@{}.{}.{}.example",
        "a".repeat(64),
        "b".repeat(59),
        "c".repeat(60),
        "d".repeat(60)
    );
    assert_eq!(boundary.len(), 254);
    for value in [json!("member@example.com"), json!(boundary)] {
        app.post("/api/required")
            .json(json!({"email": value}))
            .await
            .assert_ok();
    }
    for value in [
        json!("invalid"),
        json!(1),
        json!(1.5),
        json!(true),
        json!([]),
        json!({}),
        json!("member\r\n@example.com"),
        json!("member\n@example.com"),
        json!(format!("{boundary}x")),
    ] {
        app.post("/api/optional")
            .json(json!({"email": value}))
            .await
            .assert_unprocessable();
    }
    for body in [
        json!({}),
        json!({"email": null}),
        json!({"email": ""}),
        json!({"email": " "}),
    ] {
        app.post("/api/optional").json(body.clone()).await.assert_ok();
        app.post("/api/required").json(body).await.assert_unprocessable();
    }
    fake.assert_no_queries();
    Ok(())
}

#[tokio::test]
async fn http_messages_use_the_config_and_rule_override_without_input() -> laravel::Result<()> {
    let app = application([("EMAIL_VALIDATION_MESSAGE", "Enter a valid :attribute.")]);
    let fake = app.scope(testing::fake).await?;
    for (path, expected) in [
        ("/api/required", "Enter a valid email."),
        ("/api/custom", "Check email again."),
    ] {
        let response = app
            .post(path)
            .json(json!({"email": "invalid@example.invalid@"}))
            .await;
        response.assert_unprocessable().assert_see(expected);
        assert!(!response.text().contains("invalid@example.invalid@"));
    }
    fake.assert_no_queries();
    Ok(())
}

#[tokio::test]
async fn dns_fake_is_per_application_and_latest_generation_controls_restore() -> laravel::Result<()> {
    let first = application([]);
    let second = application([]);
    let previous = first.scope(testing::fake).await?;
    previous.null_mx("example.com");
    let active = first.scope(testing::fake).await?;
    active.allow_mx("example.com", "mx.example.com");
    let independent = second.scope(testing::fake).await?;
    independent.empty("example.com");

    drop(previous);
    let body = json!({"email": "member@example.com"});
    first.post("/api/dns").json(body.clone()).await.assert_ok();
    active.assert_queried("example.com");
    independent.assert_no_queries();
    second
        .post("/api/dns")
        .json(body.clone())
        .await
        .assert_unprocessable();
    independent.assert_queried("example.com");

    drop(active);
    first.post("/api/dns").json(body.clone()).await.assert_status(500);
    second.post("/api/dns").json(body).await.assert_unprocessable();
    Ok(())
}

#[tokio::test]
async fn dns_blocks_reserved_domains_and_invalid_transport_input_before_lookup() -> laravel::Result<()> {
    let app = application([]);
    let fake = app.scope(testing::fake).await?;
    fake.allow_a("private.test");
    for value in [
        "member@private.test",
        "member.account",
        "member\0@example.com",
        "member\r@example.com",
        "member\n@example.com",
    ] {
        app.post("/api/dns")
            .json(json!({"email": value}))
            .await
            .assert_unprocessable();
    }
    fake.assert_not_queried("private.test");
    fake.assert_no_queries();

    fake.allow_aaaa("example.org");
    app.post("/api/dns")
        .json(json!({"email": "member@example.org"}))
        .await
        .assert_ok();
    fake.assert_queried("example.org");
    fake.fail_lookup("example.org");
    app.post("/api/dns")
        .json(json!({"email": "member@example.org"}))
        .await
        .assert_unprocessable();
    Ok(())
}

#[tokio::test]
async fn fake_refuses_production_and_outside_application_scope() {
    let app = application([("APP_ENV", "production")]);
    assert!(app.scope(testing::fake).await.is_err());
    assert!(testing::fake().await.is_err());
}

#[tokio::test]
async fn direct_rule_works_without_provider_and_supports_per_rule_options() {
    let mut fake = FakeDnsResolver::default();
    fake.insert(
        "private.test",
        laravel_rust_email_validation::DnsQueryType::AAndMx,
        Ok(vec![laravel_rust_email_validation::DnsRecord::A]),
    );
    let rule = EmailRule::new().rfc().dns().with_resolver(Arc::new(fake.clone()));

    assert!(!rule.validate_str("member@private.test").await.is_valid());
    assert!(fake.queries().is_empty());
    let rule = rule.with_dns_options(
        EmailValidationConfig::default()
            .dns_options()
            .allow_reserved_domains(true),
    );
    let stop = rule.clone().with_multiple_mode(MultipleMode::StopOnError);
    assert!(!stop.validate_str("bad..member@private.test").await.is_valid());
    assert!(fake.queries().is_empty());
    assert!(rule.validate_str("member@private.test").await.is_valid());
    assert!(!fake.queries().is_empty());

    let short = EmailRule::new().with_parser_limits(
        EmailValidationConfig::default()
            .parser_limits()
            .with_max_input_bytes(5),
    );
    assert!(!short.validate_str("member@example.com").await.is_valid());
    assert!(
        EmailRule::new()
            .validate_input_value(&InputValue::from("member@example.com"))
            .await
    );
    let report = EmailRule::new().dns().validate_str("member@example.com").await;
    assert_eq!(
        report.error().map(|error| error.reason()),
        Some(&InvalidReason::UnableToGetDnsRecord)
    );
}

#[test]
fn parsed_and_fluent_modes_are_ordered_and_deduplicated() -> Result<(), Box<dyn Error>> {
    assert_eq!(EmailRule::from_modes("")?.modes(), &[EmailMode::Rfc]);
    let modes = EmailRule::from_modes(" rfc,strict,dns,spoof,filter,filter_unicode,dns ")?;
    let fluent = EmailRule::new()
        .rfc_compliant(false)
        .rfc_compliant(true)
        .validate_mx_record()
        .prevent_spoofing()
        .with_native_validation(false)
        .with_native_validation(true)
        .dns();
    assert_eq!(
        modes.modes(),
        &[
            EmailMode::Rfc,
            EmailMode::Strict,
            EmailMode::Dns,
            EmailMode::Spoof,
            EmailMode::Filter,
            EmailMode::FilterUnicode,
        ]
    );
    assert_eq!(fluent.modes(), modes.modes());
    let err = EmailRule::from_modes("strict,native")
        .err()
        .ok_or("invalid mode accepted")?;
    assert_eq!(err.mode, "native");
    assert!(EmailRule::from_modes("rfc,,strict").is_err());
    Ok(())
}

#[tokio::test]
async fn composite_runs_all_eligible_non_dns_checks_before_dns() {
    let fake = Arc::new(FakeDnsResolver::default());
    let compat = laravel_rust_email_validation::DnsCheckOptions::php_compat();
    let rfc_first = EmailRule::new().rfc().dns().with_resolver(fake.clone());
    assert!(!rfc_first.validate_str("member.account").await.is_valid());

    for (mode, input) in [
        ("rfc", "member.account"),
        ("strict", "user@localhost"),
        ("spoof", "brаnd@example.com"),
        ("filter", "ümlaut@example.com"),
        ("filter_unicode", "user(comment)@example.com"),
    ] {
        let rule = EmailRule::from_modes(&format!("dns,{mode}"))
            .unwrap_or_else(|error| panic!("invalid test mode: {error}"))
            .with_resolver(fake.clone())
            .with_dns_options(compat);
        assert!(!rule.validate_str(input).await.is_valid(), "{mode}");
    }
    assert!(fake.queries().is_empty());

    // A failure in a local mode still gives a validation error without a DNS resolver.
    assert!(
        !EmailRule::new()
            .dns()
            .rfc()
            .validate_str("member.account")
            .await
            .is_valid()
    );
}

#[tokio::test]
async fn adapter_rejects_cr_lf_and_nul_in_quoted_pairs() -> laravel::Result<()> {
    let app = application([]);
    let fake = app.scope(testing::fake).await?;
    for ch in ['\r', '\n', '\0'] {
        let input = format!("\"user\\{ch}member\"@example.com");
        for rule in [
            EmailRule::new(),
            EmailRule::new().strict(),
            EmailRule::new().filter(),
            EmailRule::new().filter_unicode(),
        ] {
            let outcome = rule.validate_str(&input).await;
            assert_eq!(
                outcome.error().map(|error| error.reason()),
                Some(&InvalidReason::CharNotAllowed)
            );
        }
        app.post("/api/optional")
            .json(json!({"email": input}))
            .await
            .assert_unprocessable();
    }
    fake.assert_no_queries();
    Ok(())
}
