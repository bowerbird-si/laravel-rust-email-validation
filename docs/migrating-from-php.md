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

The following abilities are marked `diverged` in [the parity matrix](../parity.toml).

| Ability | Rust behavior |
| --- | --- |
| `validator.warnings` and `validator.error` | Every `EmailValidator` and strategy invocation computes fresh errors and warnings instead of retaining diagnostics from a prior failure when a strategy instance is reused. |
| `parser.email_parts` | `EmailParser` limits input to 4,096 bytes and comment nesting to 64 levels by default. Change these budgets with `ParserLimits`. |
| `parser.message_id_parts` | `MessageIdParser` applies the configurable 4,096-byte input limit. |
| `validation.no_rfc_warnings` and `validation.message_id` | Reusing `NoRfcWarningsValidation` or `MessageIdValidation` computes fresh diagnostics on each call rather than retaining earlier failures. |
| `validation.spoof_check` | Classification uses the tables identified by `SPOOF_UNICODE_VERSION`. PHP uses the installed ICU tables, so classification may differ by version. Each Rust call returns fresh diagnostics. |
| `validation.dns.mx_and_fallback` | DNS requires a nonempty local part and host separated by `@`, checks only the exact host by default, requires an A, AAAA, or usable MX record, limits each validation to five seconds and eight query groups by default, and returns fresh diagnostics on reuse. Use `DnsCheckOptions::php_compat()` to enable bare hosts and parent-first lookup. |
| `validation.dns.reserved_and_local` | DNS checks case, trailing dots, and UTS #46 spellings of local and reserved names, including `home.arpa` and its descendants. Use `.allow_reserved_domains(true)` or `EMAIL_VALIDATION_ALLOW_RESERVED_DOMAINS=true` to opt into reserved namespaces. Parsed IP addresses (including IP suffixes during `ParentFirst`) and malformed names remain blocked. |
| `validation.multiple.allow_all_errors` and `validation.multiple.stop_on_error` | Each invocation computes fresh errors and warnings even if a previous invocation failed. |
| `laravel.rule.filter` and `laravel.rule.filter_unicode` | Both filters reject CR, LF, and NUL in quoted pairs. |
| `laravel.rule.combined` | All non-DNS modes must pass before DNS runs, regardless of the supplied order. The adapter rejects NUL. `EmailRule::from_modes` returns `RuleParseError` on an unknown mode. |

## Migration traps

- **Nullable input.** Use `Option<String>` for typed Laravel for Rust fields that accept null, or `Rules::nullable` for untyped validation. The default HTTP middleware can convert an empty string to null before the rule receives it.
- **No implicit network DNS in core:** `DnsCheckValidation` requires an explicit resolver. In Laravel applications, register `EmailValidationServiceProvider` (with default `dns-hickory` feature enabled) or pass a custom resolver via `EmailRule::with_resolver`.
- **Two reasons share code `137`:** Both `InvalidReason::ExpectingAtext` and `InvalidReason::ExpectingDomainLiteralClose` carry upstream code `137`. Match on enum variants rather than numeric codes when distinguishing errors.
