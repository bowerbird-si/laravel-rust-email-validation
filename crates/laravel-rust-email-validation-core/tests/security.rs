//! Hardening checks that deliberately exercise more than the PHP fixture set.

use std::{
    future::Future,
    task::{Context, Poll, Waker},
    time::Duration,
};

use laravel_rust_email_validation_core::{
    AsyncEmailValidation, DnsCheckOptions, DnsCheckValidation, DnsLookupStrategy, EmailParser,
    EmailValidation, EmailValidator, FilterEmailValidation, FilterUnicodeEmailValidation, InvalidReason,
    MessageIdParser, MultipleMode, MultipleValidationWithAnd, NoRfcWarningsValidation, ParserLimits,
    RfcValidation, SpoofCheckValidation, ValidationOutcome, are_confusable, confusable_skeleton,
    dns::{DnsLookupError, DnsQueryType, DnsRecord, FakeDnsResolver},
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
        "user@home.arpa",
        "user@sub.home.arpa",
        "user@sub.HOME.ARPA.",
        "user@sub。home。arpa",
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
        ("user@sub.home.arpa", "sub.home.arpa"),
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
        "xn--mlaut-jva.com",
        DnsQueryType::AAndMx,
        Ok(vec![DnsRecord::Mx("mail.example.com".into())]),
    );
    let validation = DnsCheckValidation::new(fake.clone());
    assert!(validation.validate("user@ümlaut.com").is_valid());
    let queries = fake.queries();
    assert_eq!(queries.len(), 2);
    assert!(queries.iter().all(|query| query.host == "xn--mlaut-jva.com"));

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
    assert_eq!(confusable_skeleton("brаnd"), confusable_skeleton("brand"));
    assert!(are_confusable("rn", "m"));
    assert!(are_confusable("é", "e\u{301}"));
    assert!(!are_confusable("apple", "orange"));
    assert!(!SpoofCheckValidation.validate("brаnd@example.com").is_valid());
}

#[test]
fn php_filter_distinguishes_unicode_letters_and_marks() {
    assert!(!FilterEmailValidation.validate("ümlaut@example.com").is_valid());
    assert!(
        FilterUnicodeEmailValidation
            .validate("ümlaut@example.com")
            .is_valid()
    );
    assert!(
        !FilterUnicodeEmailValidation
            .validate("u\u{308}mlaut@example.com")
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
        [("inner.example.com", "A+MX"), ("inner.example.com", "AAAA"),]
    );
}

#[test]
fn dns_requires_separator_and_both_mailbox_parts_by_default() {
    let mut fake = FakeDnsResolver::default();
    fake.insert("member.account", DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
    let validation = DnsCheckValidation::new(fake.clone());
    for (input, reason) in [
        ("member.account", InvalidReason::NoLocalPart),
        ("localhost", InvalidReason::NoLocalPart),
        ("@example.com", InvalidReason::NoLocalPart),
        ("user@", InvalidReason::NoDomainPart),
    ] {
        assert_reason(&validation.validate(input), reason);
    }
    assert!(fake.queries().is_empty());

    let compat = DnsCheckValidation::with_options(fake.clone(), DnsCheckOptions::php_compat());
    assert_reason(
        &compat.validate("localhost"),
        InvalidReason::LocalOrReservedDomain,
    );
    assert!(fake.queries().is_empty());
    assert!(compat.validate("member.account").is_valid());
    assert!(fake.queries().iter().all(|q| q.host == "member.account"));
}

#[test]
fn dns_rejects_ip_addresses_even_in_php_compat_mode_with_reserved_opt_in() {
    let fake = FakeDnsResolver::default();
    let validation = DnsCheckValidation::with_options(
        fake.clone(),
        DnsCheckOptions::php_compat().allow_reserved_domains(true),
    );
    for host in [
        "192.0.2.1",
        "192.0.2.1.",
        "192。0。2。1",
        "２００.０.２.１",
        "2001:db8::1",
    ] {
        assert_reason(&validation.validate(host), InvalidReason::NoDnsRecord);
        assert_reason(
            &validation.validate(&format!("user@{host}")),
            InvalidReason::NoDnsRecord,
        );
    }
    assert!(fake.queries().is_empty());
}

#[tokio::test]
async fn exact_host_dns_does_not_use_a_positive_parent_in_sync_or_async_checks() {
    for (answer, reason, query_count) in [
        (
            Ok(vec![DnsRecord::Mx(".".into())]),
            InvalidReason::DomainAcceptsNoMail,
            2,
        ),
        (Ok(vec![]), InvalidReason::NoDnsRecord, 2),
        (
            Err(DnsLookupError::LookupFailed),
            InvalidReason::UnableToGetDnsRecord,
            1,
        ),
    ] {
        let mut fake = FakeDnsResolver::default();
        fake.insert(
            "example.com",
            DnsQueryType::AAndMx,
            Ok(vec![DnsRecord::Mx("mx.example.com".into())]),
        );
        fake.insert("sub.example.com", DnsQueryType::AAndMx, answer);
        let validation = DnsCheckValidation::new(fake.clone());
        let input = "user@sub.example.com";
        assert_reason(&validation.validate(input), reason.clone());
        assert_reason(&validation.validate_async(input).await, reason);
        let queries = fake.queries();
        assert_eq!(queries.len(), query_count * 2);
        assert!(queries.iter().all(|q| q.host == "sub.example.com"));

        let parent_first = DnsCheckValidation::with_options(
            fake.clone(),
            DnsCheckOptions::default().with_lookup_strategy(DnsLookupStrategy::ParentFirst),
        );
        assert!(parent_first.validate(input).is_valid());
        assert_eq!(fake.queries()[queries.len()].host, "example.com");
    }
}

#[tokio::test]
async fn parent_walk_counts_each_query_group_against_one_budget() {
    let options = DnsCheckOptions::php_compat().with_max_queries(3);
    let fake = FakeDnsResolver::default();
    let validation = DnsCheckValidation::with_options(fake.clone(), options);
    let input = "user@deep.sub.zone.example.com";
    for outcome in [validation.validate(input), validation.validate_async(input).await] {
        assert_reason(&outcome, InvalidReason::UnableToGetDnsRecord);
    }
    let queries = fake.queries();
    assert_eq!(queries.len(), 6);
    for query_groups in queries.as_chunks::<3>().0 {
        let observed = query_groups.each_ref().map(|q| (q.host.as_str(), q.query_type));
        assert_eq!(
            observed,
            [
                ("example.com", DnsQueryType::AAndMx),
                ("example.com", DnsQueryType::Aaaa),
                ("zone.example.com", DnsQueryType::AAndMx),
            ]
        );
    }
}

#[test]
fn zero_dns_deadline_prevents_even_the_first_query() {
    let fake = FakeDnsResolver::default();
    let validation = DnsCheckValidation::with_options(
        fake.clone(),
        DnsCheckOptions::default().with_overall_timeout(Duration::ZERO),
    );
    assert_reason(
        &validation.validate("user@example.com"),
        InvalidReason::UnableToGetDnsRecord,
    );
    assert!(fake.queries().is_empty());
}

#[cfg(feature = "dns-hickory")]
#[tokio::test(start_paused = true)]
async fn async_dns_deadline_interrupts_a_stalled_lookup() {
    use laravel_rust_email_validation_core::{AsyncDnsResolver, dns::DnsLookupFuture};
    struct StalledResolver;

    impl AsyncDnsResolver for StalledResolver {
        fn lookup_async<'a>(&'a self, _: &'a str, query: DnsQueryType) -> DnsLookupFuture<'a> {
            Box::pin(async move {
                match query {
                    DnsQueryType::AAndMx => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        Ok(vec![DnsRecord::A])
                    }
                    _ => std::future::pending().await,
                }
            })
        }
    }

    let timeout = Duration::from_secs(5);
    let validation = DnsCheckValidation::with_options(
        StalledResolver,
        DnsCheckOptions::default().with_overall_timeout(timeout),
    );
    let started = tokio::time::Instant::now();
    assert_reason(
        &validation.validate_async("user@example.com").await,
        InvalidReason::UnableToGetDnsRecord,
    );
    assert_eq!(started.elapsed(), timeout);
}

#[test]
fn unrelated_dns_records_do_not_establish_a_mail_route() {
    let mut fake = FakeDnsResolver::default();
    fake.insert("example.com", DnsQueryType::AAndMx, Ok(vec![DnsRecord::Other]));
    assert_reason(
        &DnsCheckValidation::new(fake).validate("user@example.com"),
        InvalidReason::NoDnsRecord,
    );
}

#[test]
fn escaped_controls_are_rejected_by_native_filters_but_rfc_retains_warning_behavior() {
    for ch in ['\r', '\n', '\0'] {
        let input = format!("\"user\\{ch}member\"@example.com");
        assert_reason(
            &FilterEmailValidation.validate(&input),
            InvalidReason::FilterInvalid,
        );
        assert_reason(
            &FilterUnicodeEmailValidation.validate(&input),
            InvalidReason::FilterInvalid,
        );
        let rfc = RfcValidation::default().validate(&input);
        assert!(rfc.is_valid());
        assert!(rfc.has_warnings());
        assert_reason(
            &NoRfcWarningsValidation::default().validate(&input),
            InvalidReason::RfcWarnings,
        );
    }
}

#[test]
fn syntax_spoof_and_dns_treat_unicode_controls_and_alabels_differently() {
    let mut fake = FakeDnsResolver::default();
    fake.insert("example.com", DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
    let unicode_host = "brаnd.example.com";
    let ascii_host =
        idna::domain_to_ascii(unicode_host).unwrap_or_else(|error| panic!("unexpected IDNA error: {error}"));
    fake.insert(&ascii_host, DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
    let dns = DnsCheckValidation::new(fake.clone());
    let rfc = RfcValidation::default();

    for ch in ['\u{200B}', '\u{FE0F}', '\u{202E}'] {
        let mapped = ch == '\u{FE0F}';
        let input = format!("u{ch}ser@example.com");
        assert_eq!(
            rfc.validate(&input).is_valid(),
            mapped,
            "local U+{:04X}",
            ch as u32
        );
        assert!(SpoofCheckValidation.validate(&input).is_valid());
        assert!(dns.validate(&input).is_valid());

        let domain = format!("user@exam{ch}ple.com");
        assert_eq!(
            rfc.validate(&domain).is_valid(),
            mapped,
            "domain U+{:04X}",
            ch as u32
        );
        assert!(SpoofCheckValidation.validate(&domain).is_valid());
        let before = fake.queries().len();
        assert_eq!(dns.validate(&domain).is_valid(), mapped);
        assert_eq!(fake.queries().len() - before, if mapped { 2 } else { 0 });
    }

    let before = fake.queries().len();
    for (host, spoof_valid) in [(unicode_host, false), (&ascii_host, true)] {
        let input = format!("user@{host}");
        assert!(rfc.validate(&input).is_valid());
        assert_eq!(SpoofCheckValidation.validate(&input).is_valid(), spoof_valid);
        assert!(dns.validate(&input).is_valid());
    }
    let queries = fake.queries();
    assert_eq!(queries.len() - before, 4);
    assert!(queries[before..].iter().all(|q| q.host == ascii_host));
}

#[test]
fn reused_strategies_return_fresh_errors_and_warnings() {
    let mut fake = FakeDnsResolver::default();
    fake.insert(
        "example.org",
        DnsQueryType::AAndMx,
        Ok(vec![DnsRecord::Mx(".".into())]),
    );
    fake.insert("example.com", DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
    let strategies: [(Box<dyn EmailValidation>, &str, bool); 7] = [
        (
            Box::new(RfcValidation::default()),
            "user..member@example.com",
            false,
        ),
        (
            Box::new(NoRfcWarningsValidation::default()),
            "\"user\"@example.com",
            true,
        ),
        (
            Box::new(laravel_rust_email_validation_core::MessageIdValidation::default()),
            "user(comment)@example.com",
            false,
        ),
        (Box::new(SpoofCheckValidation), "brаnd@example.com", false),
        (Box::new(DnsCheckValidation::new(fake)), "user@example.org", true),
        (
            Box::new(
                MultipleValidationWithAnd::try_new(
                    vec![
                        Box::new(NoRfcWarningsValidation::default()) as Box<dyn EmailValidation>,
                        Box::new(SpoofCheckValidation),
                    ],
                    MultipleMode::AllowAllErrors,
                )
                .unwrap_or_else(|error| panic!("invalid strategies: {error}")),
            ),
            "\"brаnd\"@example.com",
            true,
        ),
        (
            Box::new(
                MultipleValidationWithAnd::try_new(
                    vec![
                        Box::new(NoRfcWarningsValidation::default()) as Box<dyn EmailValidation>,
                        Box::new(SpoofCheckValidation),
                    ],
                    MultipleMode::StopOnError,
                )
                .unwrap_or_else(|error| panic!("invalid strategies: {error}")),
            ),
            "\"brаnd\"@example.com",
            true,
        ),
    ];
    for (strategy, invalid, expect_warning) in strategies {
        let first = strategy.validate(invalid);
        assert!(!first.is_valid(), "{invalid}");
        assert!(first.error().is_some(), "{invalid}");
        if expect_warning {
            assert!(
                first.has_warnings(),
                "expected warning on first call for {invalid}"
            );
        }
        let reused = strategy.validate("user@example.com");
        assert!(reused.is_valid(), "{invalid}");
        assert!(reused.error().is_none(), "{invalid}");
        assert!(reused.warnings().is_empty(), "{invalid}");
    }
}

#[test]
fn parent_first_skips_parsed_ip_suffixes_in_sync_and_async_paths() {
    let mut fake = FakeDnsResolver::default();
    fake.insert("192.0.2.1", DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
    let validation = DnsCheckValidation::with_options(fake.clone(), DnsCheckOptions::php_compat());

    let sync_out = validation.validate("user@sub.192.0.2.1");
    assert!(!sync_out.is_valid());
    assert!(
        fake.queries().iter().all(|q| q.host != "192.0.2.1"),
        "sync ParentFirst must never query a parsed IP suffix: {:?}",
        fake.queries()
    );

    let fake_async = FakeDnsResolver::default();
    let validation_async =
        DnsCheckValidation::with_options(fake_async.clone(), DnsCheckOptions::php_compat());
    let async_out = futures_block_on(validation_async.validate_async("user@sub.192.0.2.1"));
    assert!(!async_out.is_valid());
    assert!(
        fake_async.queries().iter().all(|q| q.host != "192.0.2.1"),
        "async ParentFirst must never query a parsed IP suffix: {:?}",
        fake_async.queries()
    );
}

#[cfg(feature = "dns-hickory")]
#[test]
fn async_dns_does_not_panic_on_timer_disabled_tokio_runtime() {
    let mut fake = FakeDnsResolver::default();
    fake.insert("example.com", DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
    let validation = DnsCheckValidation::new(fake.clone());

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("timer-disabled runtime builds");
    let outcome = rt.block_on(validation.validate_async("user@example.com"));
    assert!(outcome.is_valid());
    assert!(!fake.queries().is_empty());
}

fn futures_block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Box::pin(future);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}
