# Troubleshooting

Diagnose and fix common configuration, DNS resolver, parser limit, spoof check, and testing errors.

## HTTP 500: "Email DNS validation resolver is not configured."

- **Cause:** A route uses `EmailRule::dns()` (or `from_modes("dns")`), but no `AsyncDnsResolver` is available: either the `dns-hickory` Cargo feature was disabled without supplying `EmailRule::with_resolver(...)`, or `EmailValidationServiceProvider` was not registered on the application.
- **Fix:** Enable the default `dns-hickory` feature and register `EmailValidationServiceProvider::new()`, or attach a resolver explicitly with `EmailRule::new().dns().with_resolver(resolver)`.

## Boot failure with `ConfigError`

- **Cause:** One of `EMAIL_VALIDATION_DNS_TIMEOUT`, `EMAIL_VALIDATION_MAX_DNS_LABELS`, `EMAIL_VALIDATION_MAX_INPUT_BYTES`, or `EMAIL_VALIDATION_MAX_COMMENT_DEPTH` was configured to zero (or an invalid value).
- **Fix:** Set positive non-zero values (defaults are `5` seconds, `127` labels, `4096` bytes, and `64` comment depth).

## `testing::fake()` returns an error

- **Cause:** `testing::fake()` was called outside `APP_ENV=testing`, or `EmailValidationServiceProvider` was not registered on the test `Application`.
- **Fix:** Configure `.with_env("APP_ENV", "testing")` and `.with_providers(|p| { p.add(EmailValidationServiceProvider::new()); })`, boot the app, and call `testing::fake().await` inside `app.scope(...)`.

## Valid-looking test domain fails with `InvalidReason::LocalOrReservedDomain`

- **Cause:** `DnsCheckValidation` blocks single-label hosts and reserved/mDNS/private top-level names (`.test`, `.example`, `.invalid`, `.localhost`, `.local`, `.intranet`, `.internal`, `.private`, `.corp`, `.home`, `.lan`) before calling any resolver.
- **Fix:** Use `example.com`, `example.org`, or `example.net` with `FakeDnsResolver` or `testing::fake()` in tests (their TLDs are `.com`/`.org`/`.net`, not `.example`). If an internal service intentionally queries a private suffix, opt in with `DnsCheckOptions::default().allow_reserved_domains(true)`.

## Input fails with `InvalidReason::InputTooLong` or `InvalidReason::CommentNestingTooDeep`

- **Cause:** The raw input exceeded `ParserLimits::max_input_bytes` (default `4096`) or contained comments nested deeper than `ParserLimits::max_comment_depth` (default `64`).
- **Fix:** For normal email forms, keep the defaults (RFC 5321 caps real addresses at 254 bytes). If you intentionally parse unusually large legacy inputs with `EmailParser`, construct a larger `ParserLimits` explicitly.

## Address passes `RfcValidation` but fails `EmailRule::new().rfc()`

- **Cause:** Laravel's HTTP `email` rule enforces two pre-checks before running `RfcValidation`: total byte length must be at most 254 bytes, and `\r` and `\n` are always rejected (even inside quoted strings or folding whitespace).
- **Fix:** This is intentional parity with Laravel's `ValidatesAttributes::validateEmail` and guards against header injection. Keep addresses under 254 bytes and free of line breaks.

## `EmailRule::from_modes` returns `Err(RuleParseError)`

- **Cause:** The mode string contained an unrecognized mode token (only `rfc`, `strict`, `dns`, `spoof`, `filter`, and `filter_unicode` are valid).
- **Fix:** Check spelling and comma separation (for example `"rfc,strict,spoof"`).

## Spoof check disagrees with a specific PHP/ICU installation on a rare character

- **Cause:** `SpoofCheckValidation` uses the Unicode version exported as `SPOOF_UNICODE_VERSION` (from `unicode-security`), while PHP's `intl` extension uses whatever Unicode version its linked ICU build ships.
- **Fix:** Check `SPOOF_UNICODE_VERSION` against `IntlChar::UNICODE_VERSION` in your PHP environment when auditing newly added Unicode blocks.
