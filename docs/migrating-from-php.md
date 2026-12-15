# Migrating from PHP

Map `egulias/email-validator` 4.0.5 classes and Laravel `email:...` validation rules to Rust, including deliberate security differences.

## Core API mapping (`egulias/email-validator` 4.0.5)

| PHP (`Egulias\EmailValidator`) | Rust (`laravel_rust_email_validation_core`) |
| --- | --- |
| `EmailValidator::isValid($email, $validation)` | `EmailValidator::validate(email, &validation)` or `is_valid(email, &validation)` |
| `EmailValidator::hasWarnings()` / `getWarnings()` | `ValidationOutcome::has_warnings()` / `warnings()` (or `EmailValidator::has_warnings()` / `warnings()`) |
| `EmailValidator::getError()` | `ValidationOutcome::error()` (or `EmailValidator::error()`) |
| `EmailParser::parse()`, `getLocalPart()`, `getDomainPart()` | `EmailParser::parse()`, `local_part()`, `domain_part()` |
| `MessageIDParser::parse()`, `getLeftPart()`, `getRightPart()` | `MessageIdParser::parse()`, `left_part()`, `right_part()` |
| `RFCValidation` | `RfcValidation` |
| `NoRFCWarningsValidation` | `NoRfcWarningsValidation` |
| `MessageIDValidation` | `MessageIdValidation` |
| `SpoofCheckValidation` | `SpoofCheckValidation` |
| `DNSCheckValidation` | `DnsCheckValidation::new(resolver)` (or `with_options`) |
| `DNSGetRecordWrapper` | `DnsResolver` (sync) / `AsyncDnsResolver` (async) |
| `MultipleValidationWithAnd(..., ALLOW_ALL_ERRORS)` | `MultipleValidationWithAnd::try_new(validations, MultipleMode::AllowAllErrors)` |
| `MultipleValidationWithAnd(..., STOP_ON_ERROR)` | `MultipleValidationWithAnd::try_new(validations, MultipleMode::StopOnError)` |
| `EmptyValidationList` exception | `Err(ValidationConfigError::EmptyValidationList)` |

## Laravel rule mapping (`Illuminate\Validation`)

| PHP Laravel | Rust (`laravel_rust_email_validation`) |
| --- | --- |
| `'email'` / `'email:rfc'` | `EmailRule::new()` / `EmailRule::new().rfc()` |
| `'email:strict'` / `Rule::email()->strict()` | `EmailRule::new().strict()` |
| `'email:dns'` / `Rule::email()->validateMxRecord()` | `EmailRule::new().dns()` / `.validate_mx_record()` |
| `'email:spoof'` / `Rule::email()->preventSpoofing()` | `EmailRule::new().spoof()` / `.prevent_spoofing()` |
| `'email:filter'` / `Rule::email()->withNativeValidation()` | `EmailRule::new().filter()` / `.with_native_validation(false)` |
| `'email:filter_unicode'` / `Rule::email()->withNativeValidation(true)` | `EmailRule::new().filter_unicode()` / `.with_native_validation(true)` |
| `'email:rfc,strict,dns,spoof'` | `EmailRule::from_modes("rfc,strict,dns,spoof")?` |
| `FilterEmailValidation` | `FilterEmailValidation` |
| `FilterEmailValidation::unicode()` | `FilterUnicodeEmailValidation` |

## Before and after

PHP:

```php
use Egulias\EmailValidator\EmailValidator;
use Egulias\EmailValidator\Validation\MultipleValidationWithAnd;
use Egulias\EmailValidator\Validation\NoRFCWarningsValidation;
use Egulias\EmailValidator\Validation\Extra\SpoofCheckValidation;

$validator = new EmailValidator();
$checks = new MultipleValidationWithAnd([
    new NoRFCWarningsValidation(),
    new SpoofCheckValidation(),
]);

$ok = $validator->isValid($candidate, $checks);
```

Rust:

```rust
use laravel_rust_email_validation_core::{
    EmailValidation, EmailValidator, MultipleMode, MultipleValidationWithAnd,
    NoRfcWarningsValidation, SpoofCheckValidation,
};

fn check(candidate: &str) -> bool {
    let validations: Vec<Box<dyn EmailValidation>> = vec![
        Box::new(NoRfcWarningsValidation::default()),
        Box::new(SpoofCheckValidation),
    ];
    let Ok(checks) = MultipleValidationWithAnd::try_new(validations, MultipleMode::AllowAllErrors)
    else {
        return false;
    };

    EmailValidator::new().validate(candidate, &checks).is_valid()
}
```

## Deliberate differences from PHP

The following three abilities are marked `diverged` in [`parity.toml`](../parity.toml):

1. **Bounded parser input and comment nesting (`parser.email_parts`, `parser.message_id_parts`):**
   `EmailParser` and `MessageIdParser` reject inputs over 4,096 bytes (`InvalidReason::InputTooLong`) and comments nested deeper than 64 levels (`InvalidReason::CommentNestingTooDeep`) by default. Pass a custom `ParserLimits` when a larger budget is required.
2. **Hardened DNS namespace and syntax policy (`validation.dns.reserved_and_local`):**
   `DnsCheckValidation` strips trailing root dots and compares reserved and local suffixes case-insensitively both before and after UTS #46 normalization, and rejects malformed hosts (empty labels, whitespace, controls, bracketed IP literals) before calling the resolver. If you operate a trusted internal namespace and explicitly want DNS lookups on reserved suffixes, set `DnsCheckOptions::default().allow_reserved_domains(true)` or `EMAIL_VALIDATION_ALLOW_RESERVED_DOMAINS=true`.
3. **Unicode version for spoof checks:**
   `SpoofCheckValidation` uses `unicode-security` (whose Unicode version is exported as `SPOOF_UNICODE_VERSION`), whereas PHP uses the Unicode version built into its local `intl` / ICU library. Newly assigned code points or script-extension changes between Unicode releases can classify differently.

## Migration traps

- **Unknown modes in `EmailRule::from_modes`:** Laravel PHP falls back to `RFCValidation` for unrecognized mode strings that are not class names. `EmailRule::from_modes` returns `Err(RuleParseError)` so typos fail loudly instead of silently weakening validation.
- **No implicit network DNS in core:** `DnsCheckValidation` requires an explicit resolver. In Laravel applications, register `EmailValidationServiceProvider` (with default `dns-hickory` feature enabled) or pass a custom resolver via `EmailRule::with_resolver`.
- **Two reasons share code `137`:** Both `InvalidReason::ExpectingAtext` and `InvalidReason::ExpectingDomainLiteralClose` carry upstream code `137`. Match on enum variants rather than numeric codes when distinguishing errors.
