#![no_main]

use std::net::IpAddr;

use laravel_rust_email_validation_core::{
    DnsCheckValidation, EmailParser, EmailValidator, FilterEmailValidation,
    FilterUnicodeEmailValidation, InvalidReason, MessageIdParser, MessageIdValidation,
    NoRfcWarningsValidation, ParserLimits, RfcValidation, SpoofCheckValidation,
    dns::{DnsQueryType, DnsRecord, FakeDnsResolver},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);
    let validator = EmailValidator::new();

    let default_limits = ParserLimits::default();
    let email_parse = EmailParser::default().parse(&input);
    let msg_parse = MessageIdParser::default().parse(&input);

    if input.len() > default_limits.max_input_bytes {
        assert!(!email_parse.outcome().is_valid());
        assert!(matches!(
            email_parse.outcome().error().map(|e| e.reason()),
            Some(InvalidReason::InputTooLong { .. })
        ));
        assert!(!msg_parse.outcome().is_valid());
        assert!(matches!(
            msg_parse.outcome().error().map(|e| e.reason()),
            Some(InvalidReason::InputTooLong { .. })
        ));
    }

    let rfc = validator.validate(&input, &RfcValidation::default());
    let strict = validator.validate(&input, &NoRfcWarningsValidation::default());
    if strict.is_valid() {
        assert!(rfc.is_valid());
        assert!(!rfc.has_warnings());
    }

    let _ = validator.validate(&input, &MessageIdValidation::default());
    let _ = validator.validate(&input, &SpoofCheckValidation::default());

    let filter = validator.validate(&input, &FilterEmailValidation::default());
    let filter_unicode = validator.validate(&input, &FilterUnicodeEmailValidation::default());
    if filter.is_valid() {
        assert!(filter_unicode.is_valid());
    }

    // Populate a parent domain with a valid MX and a child with Null MX so exact-host
    // policy is exercised against non-empty answers.
    let mut resolver = FakeDnsResolver::default();
    resolver.insert(
        "example.com",
        DnsQueryType::AAndMx,
        Ok(vec![DnsRecord::Mx("mail.example.com".to_owned())]),
    );
    resolver.insert(
        "sub.example.com",
        DnsQueryType::AAndMx,
        Ok(vec![DnsRecord::Mx(".".to_owned())]),
    );
    let dns = DnsCheckValidation::new(resolver.clone());
    let dns_out = validator.validate(&input, &dns);
    let queries = resolver.queries();

    if !input.contains('@') {
        assert!(queries.is_empty(), "bare input without @ queried DNS: {queries:?}");
        assert!(!dns_out.is_valid());
    }
    if let Some((_, domain)) = input.rsplit_once('@') {
        if domain.trim_end_matches('.').eq_ignore_ascii_case("sub.example.com") {
            assert!(!dns_out.is_valid(), "parent MX must not mask child Null MX");
        }
    }

    for query in queries {
        assert!(
            query.host.parse::<IpAddr>().is_err(),
            "parsed IP address queried: {}",
            query.host
        );
        assert!(
            query.host != "home.arpa" && !query.host.ends_with(".home.arpa"),
            "home.arpa namespace queried: {}",
            query.host
        );
        let last_label = query.host.rsplit('.').next().unwrap_or("");
        assert!(
            !matches!(
                last_label,
                "test"
                    | "example"
                    | "invalid"
                    | "localhost"
                    | "local"
                    | "intranet"
                    | "internal"
                    | "private"
                    | "corp"
                    | "home"
                    | "lan"
            ),
            "reserved suffix queried: {}",
            query.host
        );
    }
});
