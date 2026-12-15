#![no_main]

use laravel_rust_email_validation_core::{
    EmailParser, InvalidReason, MessageIdParser, ParserLimits,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);
    let limits = ParserLimits::default()
        .with_max_input_bytes(64)
        .with_max_comment_depth(4);

    let email_out = EmailParser::new(limits).parse(&input);
    let msg_out = MessageIdParser::new(limits).parse(&input);

    if input.len() > 64 {
        assert!(!email_out.outcome().is_valid());
        assert!(matches!(
            email_out.outcome().error().map(|e| e.reason()),
            Some(InvalidReason::InputTooLong { .. })
        ));
        assert!(!msg_out.outcome().is_valid());
        assert!(matches!(
            msg_out.outcome().error().map(|e| e.reason()),
            Some(InvalidReason::InputTooLong { .. })
        ));
        return;
    }

    // Construct a bounded nested-comment candidate from the fuzz input and assert the
    // comment depth limit of 4 rejects nesting depth 5 with CommentNestingTooDeep.
    let safe_byte = data.first().copied().unwrap_or(b'a');
    let ch = if safe_byte.is_ascii_alphanumeric() {
        safe_byte as char
    } else {
        'a'
    };
    let deep = format!("{ch}((((({ch})))))@example.com");
    let deep_out = EmailParser::new(limits).parse(&deep);
    assert!(!deep_out.outcome().is_valid());
    assert!(matches!(
        deep_out.outcome().error().map(|e| e.reason()),
        Some(InvalidReason::CommentNestingTooDeep { .. })
    ));
});
