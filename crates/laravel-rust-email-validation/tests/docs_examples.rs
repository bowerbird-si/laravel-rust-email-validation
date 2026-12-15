//! Compiles and exercises the snippets documented in `docs/`.

use std::time::Duration;

use laravel::Application;
use laravel::testing::MakesHttpRequests;
use laravel::validation::Valid;
use laravel_rust_email_validation::{
    DnsCheckValidation, EmailParser, EmailRule, EmailValidation, EmailValidationConfig,
    EmailValidationServiceProvider, EmailValidator, InvalidReason, MessageIdParser, MessageIdValidation,
    MultipleMode, MultipleValidationWithAnd, NoRfcWarningsValidation, ParserLimits, RfcValidation,
    SpoofCheckValidation, Warning, are_confusable, confusable_skeleton,
    dns::{DnsQueryType, DnsRecord, FakeDnsResolver},
    testing,
};

#[laravel::input]
#[validate(anyone)]
struct RegisterAccount {
    #[validate(
        required,
        EmailRule::new()
            .strict()
            .prevent_spoofing()
            .with_message("Please provide a valid work email address.")
    )]
    email: String,
}

async fn register(Valid(input): Valid<RegisterAccount>) -> String {
    format!("Registered {}", input.email)
}

#[laravel::input]
#[validate(anyone)]
struct ContactSubmission {
    #[validate(required, EmailRule::new().rfc().strict().dns().spoof().filter())]
    email: String,
}

async fn submit(Valid(_form): Valid<ContactSubmission>) -> &'static str {
    "accepted"
}

fn inspect_address(candidate: &str) -> Result<(String, String, Vec<Warning>), InvalidReason> {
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

fn validate_message_id(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_start_matches('<').trim_end_matches('>');
    let validator = EmailValidator::new();
    let outcome = validator.validate(trimmed, &MessageIdValidation::default());
    if !outcome.is_valid() {
        return None;
    }

    let parsed = MessageIdParser::default().parse(trimmed);
    Some((parsed.left_part().to_owned(), parsed.right_part().to_owned()))
}

#[tokio::test]
async fn cookbook_strict_registration_and_null_mx_recipes() {
    let app = Application::configure()
        .with_env("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .with_env("APP_ENV", "testing")
        .with_providers(|providers| {
            providers.add(EmailValidationServiceProvider::new());
        })
        .with_config(|config, _env| {
            let section = config.section_mut::<EmailValidationConfig>();
            section.dns_timeout = Duration::from_secs(3).into();
            section.max_input_bytes = 2048;
        })
        .with_routing(|routing, _| {
            routing.api(|router| {
                router.post("/register", register);
                router.post("/contact", submit);
            });
        })
        .create();
    app.boot().await.expect("app boots");

    let candidate = ["alice", "example.com"].join("@");
    app.post("/api/register")
        .header("accept", "application/json")
        .json(serde_json::json!({ "email": candidate }))
        .await
        .assert_ok();

    let fake = app
        .scope(|| async { testing::fake().await })
        .await
        .expect("fake installs");
    fake.null_mx("example.com");

    app.post("/api/contact")
        .header("accept", "application/json")
        .json(serde_json::json!({ "email": candidate }))
        .await
        .assert_unprocessable();
    fake.assert_queried("example.com");
}

#[test]
fn cookbook_core_parsing_message_id_dns_and_confusables() {
    let candidate = ["alice", "example.com"].join("@");
    let (local, domain, warnings) = inspect_address(&candidate).expect("valid email");
    assert_eq!(local, "alice");
    assert_eq!(domain, "example.com");
    assert!(warnings.is_empty());

    let msg_id = format!("<{}>", ["msg-123", "example.com"].join("@"));
    let (left, right) = validate_message_id(&msg_id).expect("valid message id");
    assert_eq!(left, "msg-123");
    assert_eq!(right, "example.com");

    assert!(are_confusable("p\u{0430}ypal.example", "paypal.example"));
    assert_eq!(
        confusable_skeleton("p\u{0430}ypal"),
        confusable_skeleton("paypal")
    );

    let validations: Vec<Box<dyn EmailValidation>> = vec![
        Box::new(NoRfcWarningsValidation::default()),
        Box::new(SpoofCheckValidation),
    ];
    let checks =
        MultipleValidationWithAnd::try_new(validations, MultipleMode::StopOnError).expect("non-empty checks");
    assert!(EmailValidator::new().validate(&candidate, &checks).is_valid());

    let mut resolver = FakeDnsResolver::default();
    resolver.insert(
        "example.com",
        DnsQueryType::AAndMx,
        Ok(vec![DnsRecord::Mx("mail.example.com".to_owned())]),
    );
    let outcome = EmailValidator::new().validate(&candidate, &DnsCheckValidation::new(resolver));
    assert!(outcome.is_valid());
}
