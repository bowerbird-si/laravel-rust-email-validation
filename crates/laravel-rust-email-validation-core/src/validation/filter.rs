//! Behavior-based implementations of PHP's ASCII and Unicode email filters.

use std::net::{Ipv4Addr, Ipv6Addr};

use unicode_general_category::{GeneralCategory, get_general_category};

use crate::{EmailValidation, InvalidEmail, InvalidReason, ValidationOutcome};

/// PHP `FILTER_VALIDATE_EMAIL`, used by Laravel's `email:filter`.
///
/// ```
/// use laravel_rust_email_validation_core::{EmailValidation, FilterEmailValidation};
/// assert!(FilterEmailValidation.validate("user@example.com").is_valid());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct FilterEmailValidation;

impl EmailValidation for FilterEmailValidation {
    fn validate(&self, email: &str) -> ValidationOutcome {
        filter(email, false)
    }
}

/// PHP `FILTER_FLAG_EMAIL_UNICODE`, used by Laravel's `email:filter_unicode`.
///
/// ```
/// use laravel_rust_email_validation_core::{EmailValidation, FilterUnicodeEmailValidation};
/// assert!(FilterUnicodeEmailValidation.validate("ümlaut@example.com").is_valid());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct FilterUnicodeEmailValidation;

impl EmailValidation for FilterUnicodeEmailValidation {
    fn validate(&self, email: &str) -> ValidationOutcome {
        filter(email, true)
    }
}

super::impl_ready_validation!(FilterEmailValidation);
super::impl_ready_validation!(FilterUnicodeEmailValidation);

fn filter(email: &str, unicode: bool) -> ValidationOutcome {
    let valid = email.chars().take(255).count() <= 254
        && email.rsplit_once('@').is_some_and(|(local, domain)| {
            local.chars().take(65).count() <= 64
                && valid_local(local, unicode)
                && valid_domain(domain, unicode)
        });
    if valid {
        ValidationOutcome::valid()
    } else {
        ValidationOutcome::invalid(InvalidEmail::new(InvalidReason::FilterInvalid, ""))
    }
}

fn valid_local(local: &str, unicode: bool) -> bool {
    let mut chars = local.chars().peekable();
    loop {
        if chars.next_if_eq(&'"').is_some() {
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some(ch)
                            if (ch.is_ascii() || (unicode && matches!(ch, 'K' | 'ſ')))
                                && !matches!(ch, '\r' | '\n' | '\0') => {}
                        _ => return false,
                    },
                    Some(ch) if ch.is_ascii() && !matches!(ch, '\\' | '\0' | '\t' | '\r' | '\n' | ' ') => {}
                    Some(ch) if unicode && unicode_letter_or_number(ch) => {}
                    _ => return false,
                }
            }
        } else {
            let atom_char = |&ch: &char| {
                ch.is_ascii_alphanumeric()
                    || "!#$%&'*+-/=?^_`{|}~".contains(ch)
                    || (unicode && unicode_letter_or_number(ch))
            };
            if chars.next_if(atom_char).is_none() {
                return false;
            }
            while chars.next_if(atom_char).is_some() {}
        }
        match chars.next() {
            None => return true,
            Some('.') => {}
            _ => return false,
        }
    }
}

fn unicode_letter_or_number(ch: char) -> bool {
    !ch.is_ascii()
        && matches!(
            get_general_category(ch),
            GeneralCategory::UppercaseLetter
                | GeneralCategory::LowercaseLetter
                | GeneralCategory::TitlecaseLetter
                | GeneralCategory::ModifierLetter
                | GeneralCategory::OtherLetter
                | GeneralCategory::DecimalNumber
                | GeneralCategory::LetterNumber
                | GeneralCategory::OtherNumber
        )
}

fn valid_domain(domain: &str, unicode: bool) -> bool {
    if let Some(literal) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        return literal.parse::<Ipv4Addr>().is_ok()
            || (literal
                .get(..5)
                .is_some_and(|tag| tag.eq_ignore_ascii_case("ipv6:"))
                && valid_ipv6(&literal[5..]));
    }
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    let ascii_class_letter = |ch: char| ch.is_ascii_alphabetic() || (unicode && matches!(ch, 'K' | 'ſ'));
    tld.chars().next().is_some_and(ascii_class_letter)
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.chars().count() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|ch| ascii_class_letter(ch) || ch.is_ascii_digit() || ch == '-')
        })
}

fn valid_ipv6(address: &str) -> bool {
    address.parse::<Ipv6Addr>().is_ok()
        && (!address.contains("::")
            || address
                .split(':')
                .filter(|group| !group.is_empty())
                .map(|group| if group.contains('.') { 2 } else { 1 })
                .sum::<usize>()
                <= 6)
}
