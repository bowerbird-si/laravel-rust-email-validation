#![no_main]

use laravel_rust_email_validation_core::{
    DnsCheckValidation, EmailParser, EmailValidator, FilterEmailValidation,
    FilterUnicodeEmailValidation, InvalidReason, MessageIdParser, MessageIdValidation,
    NoRfcWarningsValidation, ParserLimits, RfcValidation, SpoofCheckValidation,
    dns::FakeDnsResolver,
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

    let resolver = FakeDnsResolver::default();
    let dns = DnsCheckValidation::new(resolver.clone());
    let dns_out = validator.validate(&input, &dns);
    assert!(!dns_out.is_valid());
    for query in resolver.queries() {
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
