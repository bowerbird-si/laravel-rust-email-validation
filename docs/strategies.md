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

Both parsers apply the configurable 4,096-byte input limit and return `InvalidReason::InputTooLong`
when it is exceeded. `EmailParser` also limits nested comments to 64 by default and returns
`InvalidReason::CommentNestingTooDeep` at that boundary. RFC validation can accept escaped CR, LF,
and NUL in a quoted local part with warnings. Strict validation rejects those warnings. The native
filters and `EmailRule` reject all three controls in quoted pairs.

## Unicode spoof and confusable checks

`SpoofCheckValidation` implements UTS #39 mixed-script detection using `unicode-security` (MIT OR Apache-2.0) and `unicode-script` (MIT OR Apache-2.0). The Unicode table version is exposed as `SPOOF_UNICODE_VERSION`.

Matching PHP's `Spoofchecker::SINGLE_SCRIPT`:

- Single-script addresses (ASCII, Latin, Cyrillic, Han, etc.) pass.
- East Asian combinations permitted by UTS #39 Highly Restrictive (`Latin + Han + Hiragana + Katakana`, `Latin + Han + Hangul`, `Latin + Han + Bopomofo`) pass.
- Cross-script mixtures such as Latin plus Cyrillic, Greek, Arabic, Hebrew, or Devanagari fail with `InvalidReason::SpoofEmail` (code `298`).

For comparing two caller-supplied addresses or domains for same-script or cross-script lookalikes, the core also exports `confusable_skeleton(&str) -> String` and `are_confusable(&str, &str) -> bool`.

The strategies operate on different representations:

| Input | RFC syntax | Spoof check | DNS check |
| --- | --- | --- | --- |
| Zero-width space (U+200B) or right-to-left override (U+202E) | Rejects these format characters in either part | Can pass in an otherwise single-script string | Rejects them in the host, ignores the local part |
| Variation selector 16 (U+FE0F) | Can pass in either part | Can pass in an otherwise single-script string | UTS #46 can remove it from the host |
| Mixed-script Unicode domain (U-label) | Can pass | Checks the supplied scripts and may reject the mixture | Converts the domain to an ASCII A-label for lookup |
| Equivalent punycode domain (A-label) | Can pass | Examines the supplied ASCII without decoding it to Unicode | Queries the same normalized name as for the U-label |

## DNS record checks

Inject a synchronous `DnsResolver` or an asynchronous `AsyncDnsResolver`. Use
`HickoryDnsResolver` with `dns-hickory` for network DNS or `FakeDnsResolver` for offline tests.

The default requires a nonempty local part and domain separated by `@`, then queries only the
normalized exact host. `DnsCheckOptions::php_compat()` accepts bare hosts and starts the lookup at
the two-label suffix, walking toward the full host until a suffix succeeds. Set
`.with_lookup_strategy(DnsLookupStrategy::ParentFirst)` to change only the lookup order.

The policy rejects single-label local names, reserved suffixes, and `home.arpa` and its descendants.
The reserved-suffix check accounts for case, trailing root dots, and UTS #46 width and separator
variants. The reserved-namespace override permits those names. Malformed names, parsed IP
addresses, and bracketed address literals remain blocked before lookup.

Each A+MX and AAAA resolver call counts separately toward `max_queries` (eight by default).
The total `overall_timeout` defaults to five seconds. Deadline or budget exhaustion returns
`InvalidReason::UnableToGetDnsRecord`. With `dns-hickory` and a time-enabled Tokio runtime, the
deadline can interrupt a pending lookup. Other paths check elapsed time before and after each
resolver call.

- An A+MX lookup error returns `InvalidReason::UnableToGetDnsRecord` for that host.
- An AAAA lookup error is ignored if the A+MX lookup succeeded.
- A, AAAA, or usable MX records can establish success. An empty answer or unrelated records alone yield `InvalidReason::NoDnsRecord`.
- Null MX yields `InvalidReason::DomainAcceptsNoMail` and records `Warning::NoDnsMxRecord` when no prior usable MX record was seen.

## Composite validation

Combine strategies with `MultipleValidationWithAnd::try_new(validations, mode)`:

- `MultipleMode::AllowAllErrors` runs every strategy, merges warnings, and collects every failure into `InvalidEmail` (`reasons()` returns all reasons; `code()` returns `0` matching PHP `MultipleErrors`).
- `MultipleMode::StopOnError` stops at the first failing strategy, skipping later checks such as DNS lookups.
- Passing an empty list returns `Err(ValidationConfigError::EmptyValidationList)`.

In Laravel's `EmailRule`, all non-DNS modes must pass before DNS can run, including in `AllowAllErrors` mode.
