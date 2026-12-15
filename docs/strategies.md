# Validation strategies

Choose between RFC syntax, strict no-warnings, Message-ID, Unicode spoof, PHP-compatible filter, DNS record, and composite validation strategies.

Every strategy in `laravel-rust-email-validation-core` implements `EmailValidation` (for synchronous checks) or `AsyncEmailValidation` (for asynchronous checks, including DNS). Running a strategy through `EmailValidator::validate` returns a `ValidationOutcome` with `is_valid()`, `has_warnings()`, `warnings()`, and `error()`.

## Strategy summary

| Strategy | PHP equivalent | Behaviour |
| --- | --- | --- |
| `RfcValidation` | `RFCValidation` | Parses RFC 5321/5322/6531 address syntax, returning errors and RFC warnings |
| `NoRfcWarningsValidation` | `NoRFCWarningsValidation` | Runs `RfcValidation` and rejects any address that produces a warning (`InvalidReason::RfcWarnings`) |
| `MessageIdValidation` | `MessageIDValidation` | Validates RFC 5322 `msg-id` syntax (`id-left` and `id-right`), rejecting comments |
| `SpoofCheckValidation` | `SpoofCheckValidation` | Applies UTS #39 single-script / highly-restrictive mixed-script detection |
| `DnsCheckValidation<R>` | `DNSCheckValidation` | Queries MX, A, and AAAA records through an injected `DnsResolver` or `AsyncDnsResolver` |
| `FilterEmailValidation` | `FilterEmailValidation` | Matches PHP `FILTER_VALIDATE_EMAIL` (ASCII local part and domain or IP literal) |
| `FilterUnicodeEmailValidation` | `FilterEmailValidation::unicode()` | Matches PHP `FILTER_FLAG_EMAIL_UNICODE` (UTF-8 letters/digits allowed in local part; ASCII domain required) |
| `MultipleValidationWithAnd` | `MultipleValidationWithAnd` | Combines multiple strategies with `MultipleMode::AllowAllErrors` or `MultipleMode::StopOnError` |

## RFC parsing and warnings

`EmailParser::parse` extracts `local_part()` and `domain_part()` while collecting `Warning` values such as `Warning::Tld`, `Warning::QuotedString`, `Warning::Comment`, `Warning::AddressLiteral`, `Warning::LocalTooLong`, and `Warning::EmailTooLong`. Each warning carries its upstream `code()`, `rfc_number()`, `name()`, and `message()`.

`RfcValidation` succeeds when syntax is valid even if warnings are present. Use `NoRfcWarningsValidation` (or Laravel's `strict` mode) when quoted strings, comments, folding whitespace, domain literals, missing TLDs, or over-length parts should be rejected.

Both `EmailParser` and `MessageIdParser` accept a `ParserLimits` budget (4,096 input bytes and 64 nested comments by default). Exceeding either limit fails cleanly with `InvalidReason::InputTooLong` or `InvalidReason::CommentNestingTooDeep`.

## Unicode spoof and confusable checks

`SpoofCheckValidation` implements UTS #39 mixed-script detection using `unicode-security` (MIT OR Apache-2.0) and `unicode-script` (MIT OR Apache-2.0). The Unicode table version is exposed as `SPOOF_UNICODE_VERSION`.

Matching PHP's `Spoofchecker::SINGLE_SCRIPT`:

- Single-script addresses (ASCII, Latin, Cyrillic, Han, etc.) pass.
- East Asian combinations permitted by UTS #39 Highly Restrictive (`Latin + Han + Hiragana + Katakana`, `Latin + Han + Hangul`, `Latin + Han + Bopomofo`) pass.
- Cross-script mixtures such as Latin plus Cyrillic, Greek, Arabic, Hebrew, or Devanagari fail with `InvalidReason::SpoofEmail` (code `298`).

For comparing two caller-supplied addresses or domains for same-script or cross-script lookalikes, the core also exports `confusable_skeleton(&str) -> String` and `are_confusable(&str, &str) -> bool`.

## DNS record checks

`DnsCheckValidation` never performs network calls on its own: you inject either a synchronous `DnsResolver` or an asynchronous `AsyncDnsResolver` (such as `HickoryDnsResolver` when the `dns-hickory` feature is enabled, or `FakeDnsResolver` in tests).

Before calling the resolver, `DnsCheckValidation` normalizes the host via UTS #46 punycode (`idna`) and rejects:

- Single-label local names
- Reserved, mDNS, and private suffixes (`test`, `example`, `invalid`, `localhost`, `local`, `intranet`, `internal`, `private`, `corp`, `home`, `lan`) regardless of ASCII case, trailing dots, or UTS #46 width/separator variants
- Empty labels, whitespace, control characters, and bracketed IP literals

The resolver walk starts at the two-label parent domain and moves outward toward the full host, querying `A+MX` and `AAAA`:

- An `A+MX` lookup error fails with `InvalidReason::UnableToGetDnsRecord` (code `3`).
- An `AAAA` lookup error is ignored if `A+MX` succeeded.
- No MX, A, or AAAA records fails with `InvalidReason::NoDnsRecord` (code `5`).
- An RFC 7505 Null MX record (target `"."` or `""`) fails with `InvalidReason::DomainAcceptsNoMail` (code `154`) and records `Warning::NoDnsMxRecord` (code `6`) when no prior valid MX record was seen.

## Composite validation

Combine strategies with `MultipleValidationWithAnd::try_new(validations, mode)`:

- `MultipleMode::AllowAllErrors` runs every strategy, merges warnings, and collects every failure into `InvalidEmail` (`reasons()` returns all reasons; `code()` returns `0` matching PHP `MultipleErrors`).
- `MultipleMode::StopOnError` stops at the first failing strategy, skipping later checks such as DNS lookups.
- Passing an empty list returns `Err(ValidationConfigError::EmptyValidationList)`.
