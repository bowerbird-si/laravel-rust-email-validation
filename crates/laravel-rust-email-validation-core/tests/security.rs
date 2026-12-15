//! Hardening checks that deliberately exercise more than the PHP fixture set.

use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

use laravel_rust_email_validation_core::{
    AsyncEmailValidation, DnsCheckOptions, DnsCheckValidation, EmailParser, EmailValidation, EmailValidator,
    FilterEmailValidation, FilterUnicodeEmailValidation, InvalidReason, MessageIdParser, MultipleMode,
    MultipleValidationWithAnd, ParserLimits, RfcValidation, SpoofCheckValidation, ValidationOutcome,
    are_confusable, confusable_skeleton,
    dns::{DnsQueryType, DnsRecord, FakeDnsResolver},
};

fn assert_reason(outcome: &ValidationOutcome, reason: InvalidReason) {
    assert!(!outcome.is_valid());
    assert_eq!(outcome.error().map(|error| error.reason()), Some(&reason));
}

#[test]
fn parser_byte_limit_precedes_tokenization() {
    let input = format!("{}@example.com", "ü".repeat(4096));
    assert_reason(
        EmailParser::default().parse(&input).outcome(),
        InvalidReason::InputTooLong,
    );
    assert_reason(
        MessageIdParser::default().parse(&input).outcome(),
        InvalidReason::InputTooLong,
    );

    let input = "a@example.com";
    let at_limit = EmailParser::new(ParserLimits::default().with_max_input_bytes(input.len()));
    assert!(at_limit.parse(input).outcome().is_valid());
}

#[test]
fn comment_nesting_boundaries() {
    for (depth, valid) in [(64, true), (65, false)] {
        let local = format!("a{}x{}@example.com", "(".repeat(depth), ")".repeat(depth));
        let domain = format!("a@b{}x{}.com", "(".repeat(depth), ")".repeat(depth));
        for input in [local, domain] {
            let parsed = EmailParser::default().parse(&input);
            assert_eq!(parsed.outcome().is_valid(), valid);
            if !valid {
                assert_reason(parsed.outcome(), InvalidReason::CommentNestingTooDeep);
            }
        }
    }

    let unclosed = format!("a{}@example.com", "(".repeat(4000));
    assert_reason(
        EmailParser::default().parse(&unclosed).outcome(),
        InvalidReason::CommentNestingTooDeep,
    );
    let parser = EmailParser::new(ParserLimits::default().with_max_comment_depth(0));
    assert_reason(
        parser.parse("a(x)@example.com").outcome(),
        InvalidReason::CommentNestingTooDeep,
    );
}

#[test]
fn pathological_open_delimiters_and_deep_iterative_comments() {
    // At these sizes, rescanning once per opener would require billions of token comparisons.
    let depth = 70_000;
    let parser = EmailParser::new(
        ParserLimits::default()
            .with_max_input_bytes(2 * depth + 32)
            .with_max_comment_depth(depth),
    );
    let opens = "(".repeat(depth);
    let unclosed = format!("a{opens}@example.com");
    assert_reason(parser.parse(&unclosed).outcome(), InvalidReason::UnclosedComment);
    let closed = format!("a{opens}{}@example.com", ")".repeat(depth));
    assert!(parser.parse(&closed).outcome().is_valid());
}

#[test]
fn reserved_dns_is_blocked_before_any_queries() {
    let fake = FakeDnsResolver::default();
    let validation = DnsCheckValidation::new(fake.clone());
    for input in [
        "user@EXAMPLE.TEST",
        "user@sub.LOCALHOST",
        "user@sub.test.",
        "user@localhost.",
        "user@sub。test",
        "user@sub.ＴＥＳＴ",
        "user@sub.ＬＯＣＡＬＨＯＳＴ｡",
    ] {
        assert_reason(&validation.validate(input), InvalidReason::LocalOrReservedDomain);
        assert!(fake.queries().is_empty(), "{input}");
    }
}

#[test]
fn explicit_dns_opt_in_allows_reserved_names() {
    for (input, host) in [
        ("user@EXAMPLE.TEST", "example.test"),
        ("user@sub.LOCALHOST", "sub.localhost"),
        ("user@sub.test.", "sub.test"),
        ("user@localhost.", "localhost"),
    ] {
        let mut fake = FakeDnsResolver::default();
        fake.insert(host, DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
        let validation = DnsCheckValidation::with_options(
            fake.clone(),
            DnsCheckOptions::default().allow_reserved_domains(true),
        );
        assert!(validation.validate(input).is_valid(), "{input}");
        let queries = fake.queries();
        assert_eq!(queries.len(), 2);
        assert_eq!(queries[0].host, host);
        assert_eq!(queries[0].query_type, DnsQueryType::AAndMx);
        assert_eq!(queries[1].query_type, DnsQueryType::Aaaa);
    }
}

#[test]
fn malformed_dns_names_are_never_queried() {
    let fake = FakeDnsResolver::default();
    let validation = DnsCheckValidation::with_options(
        fake.clone(),
        DnsCheckOptions::default()
            .allow_reserved_domains(true)
            .with_max_labels(2),
    );
    for input in [
        "user@",
        "user@ordinary",
        "user@lamp..com",
        "user@lamp.com..",
        "user@lamp\t.com",
        "user@lamp.\u{00a0}com",
        "user@lamp.\0com",
        "user@lamp.\u{200b}com",
        "user@[192.0.2.1]",
        "user@[IPv6:2001:db8::1]",
        "user@one.two.com",
        "user@xn--.com",
    ] {
        assert!(!validation.validate(input).is_valid(), "{input}");
        assert!(fake.queries().is_empty(), "{input}");
    }
}

#[test]
fn idn_dns_uses_ascii_and_checks_punycode_octets() {
    let mut fake = FakeDnsResolver::default();
    fake.insert(
        "xn--mller-kva.com",
        DnsQueryType::AAndMx,
        Ok(vec![DnsRecord::Mx("mail.example.com".into())]),
    );
    let validation = DnsCheckValidation::new(fake.clone());
    assert!(validation.validate("user@müller.com").is_valid());
    let queries = fake.queries();
    assert_eq!(queries.len(), 2);
    assert!(queries.iter().all(|query| query.host == "xn--mller-kva.com"));

    let fits = format!("a@{}.com", "ü".repeat(57));
    let overflows = format!("a@{}.com", "ü".repeat(58));
    assert!(EmailParser::default().parse(&fits).outcome().is_valid());
    assert_reason(
        EmailParser::default().parse(&overflows).outcome(),
        InvalidReason::LabelTooLong,
    );
    assert!(!validation.validate(&overflows).is_valid());
    assert_eq!(fake.queries(), queries);
}

#[test]
fn confusable_comparison_detects_mixed_and_single_script_lookalikes() {
    assert_eq!(confusable_skeleton("pаypal"), confusable_skeleton("paypal"));
    assert!(are_confusable("rn", "m"));
    assert!(are_confusable("é", "e\u{301}"));
    assert!(!are_confusable("apple", "orange"));
    assert!(!SpoofCheckValidation.validate("pаypal@example.com").is_valid());
}

#[test]
fn php_filter_distinguishes_unicode_letters_and_marks() {
    assert!(!FilterEmailValidation.validate("müller@example.com").is_valid());
    assert!(
        FilterUnicodeEmailValidation
            .validate("müller@example.com")
            .is_valid()
    );
    assert!(
        !FilterUnicodeEmailValidation
            .validate("mu\u{308}ller@example.com")
            .is_valid()
    );
    let fits = format!("{}@example.com", "ü".repeat(64));
    let overflows = format!("{}@example.com", "ü".repeat(65));
    assert!(FilterUnicodeEmailValidation.validate(&fits).is_valid());
    assert!(!FilterUnicodeEmailValidation.validate(&overflows).is_valid());
}

#[test]
fn validator_stateless_and_stateful_calls_keep_correct_diagnostics() {
    let validation = RfcValidation::default();
    let mut validator = EmailValidator::new();
    assert!(validator.is_valid("user@localhost", &validation));
    assert!(validator.has_warnings());
    assert_eq!(validator.warnings().len(), 1);
    assert!(validator.error().is_none());

    assert_reason(
        &validator.validate("user@", &validation),
        InvalidReason::NoDomainPart,
    );
    assert!(validator.has_warnings());
    assert!(validator.error().is_none());

    assert!(!validator.is_valid("user@", &validation));
    assert!(!validator.has_warnings());
    assert_eq!(
        validator.error().map(|error| error.reason()),
        Some(&InvalidReason::NoDomainPart)
    );

    assert!(validator.is_valid("user@example.com", &validation));
    assert!(validator.error().is_none());
}

#[test]
fn async_composite_matches_sync_dns_order_and_short_circuit() {
    let mut fake = FakeDnsResolver::default();
    fake.insert("inner.example.com", DnsQueryType::Aaaa, Ok(vec![DnsRecord::Aaaa]));

    let strategies: Vec<Box<dyn AsyncEmailValidation>> = vec![
        Box::new(RfcValidation::default()),
        Box::new(DnsCheckValidation::new(fake.clone())),
    ];
    let validation = MultipleValidationWithAnd::try_new(strategies, MultipleMode::StopOnError)
        .unwrap_or_else(|error| panic!("invalid async strategies: {error}"));
    let validator = EmailValidator::new();
    let mut bad = Box::pin(validator.validate_async("user@", &validation));
    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(bad_report) = bad.as_mut().poll(&mut context) else {
        panic!("fake resolver unexpectedly pending");
    };
    assert_reason(&bad_report, InvalidReason::NoDomainPart);
    assert!(fake.queries().is_empty());

    let mut clean = Box::pin(validator.validate_async("user@inner.example.com", &validation));
    let Poll::Ready(clean_report) = clean.as_mut().poll(&mut context) else {
        panic!("fake resolver unexpectedly pending");
    };
    assert!(clean_report.is_valid());
    assert_eq!(
        fake.queries()
            .iter()
            .map(|query| (query.host.as_str(), query.query_type.name()))
            .collect::<Vec<_>>(),
        [
            ("example.com", "A+MX"),
            ("example.com", "AAAA"),
            ("inner.example.com", "A+MX"),
            ("inner.example.com", "AAAA"),
        ]
    );
}
