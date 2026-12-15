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
    }
});
