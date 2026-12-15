//! Mixed-script checks corresponding to PHP `SpoofCheckValidation`.

use unicode_script::Script;
use unicode_security::mixed_script::AugmentedScriptSet;

use crate::{EmailValidation, InvalidEmail, InvalidReason, ValidationOutcome};

/// Unicode data version reported by `unicode-security` (MIT OR Apache-2.0).
///
/// PHP uses the Unicode tables in its installed ICU. This constant identifies the tables
/// used for the Rust UTS #39 spoof and confusable checks.
pub const SPOOF_UNICODE_VERSION: (u64, u64, u64) = unicode_security::UNICODE_VERSION;

/// PHP `SpoofCheckValidation` with the `SINGLE_SCRIPT` rule.
///
/// ```
/// use laravel_rust_email_validation_core::{EmailValidation, SpoofCheckValidation};
/// assert!(!SpoofCheckValidation.validate("αlpha@example.com").is_valid());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct SpoofCheckValidation;

impl EmailValidation for SpoofCheckValidation {
    fn validate(&self, email: &str) -> ValidationOutcome {
        let mut scripts = AugmentedScriptSet::default();
        let mut excluding_latin = AugmentedScriptSet::default();
        for ch in email.chars() {
            let letter = AugmentedScriptSet::for_char(ch);
            scripts.intersect_with(letter);
            if !letter.base.contains_script(Script::Latin) {
                excluding_latin.intersect_with(letter);
            }
        }

        if !scripts.is_empty() || excluding_latin.kore || excluding_latin.hanb || excluding_latin.jpan {
            ValidationOutcome::valid()
        } else {
            ValidationOutcome::invalid(InvalidEmail::new(InvalidReason::SpoofEmail, ""))
        }
    }
}

super::impl_ready_validation!(SpoofCheckValidation);

/// UTS #39 confusable skeleton, a companion to PHP's spoof validation.
///
/// ```
/// use laravel_rust_email_validation_core::confusable_skeleton;
/// assert_eq!(confusable_skeleton("а"), confusable_skeleton("a"));
/// ```
pub fn confusable_skeleton(input: &str) -> String {
    unicode_security::skeleton(input).collect()
}

/// Compare two UTS #39 confusable skeletons, including same-script lookalikes.
///
/// ```
/// use laravel_rust_email_validation_core::are_confusable;
/// assert!(are_confusable("pаypal", "paypal"));
/// ```
pub fn are_confusable(a: &str, b: &str) -> bool {
    unicode_security::skeleton(a).eq(unicode_security::skeleton(b))
}
