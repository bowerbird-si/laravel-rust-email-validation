# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update both dependencies if you use the Laravel adapter.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-email-validation = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-email-validation = "0.4"
```

If you use only `laravel-rust-email-validation-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.2

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-email-validation = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-email-validation = "0.3"
```

If you use only `laravel-rust-email-validation-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).
- Framework 0.4 compatibility: fix: migrate InputValue pattern matches to accessor methods.

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-email-validation = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-email-validation = "0.2"
```

If you use only `laravel-rust-email-validation-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-15

### Added

- Framework-free RFC email and Message-ID parsers, strict no-warning validation, Unicode spoof
  and confusable checks, PHP-style ASCII and Unicode filters, and reusable composite strategies.
- Laravel for Rust's fluent `EmailRule`, application configuration and service provider, and
  an offline per-application DNS fake.
- Synchronous and asynchronous DNS resolver traits, an optional Hickory resolver, and
  `DnsLookupStrategy` with `DnsCheckOptions::php_compat()` for PHP's bare-host and parent-first behavior.
- 253 PHP 8.5 conformance fixtures covering Egulias and the Laravel rule, including nullable input,
  IPv6 compression and Unicode quoted pairs.

### Security

- Exact-host DNS and a nonempty local part and domain by default. DNS requires a usable MX, A, or AAAA
  record and blocks malformed hosts, IP addresses, and reserved namespaces including `home.arpa`.
- A five-second overall DNS deadline and eight-query-group budget by default, configurable via
  `DnsCheckOptions` or `EmailValidationConfig`.
- Run syntax, spoof and filter checks before DNS. Reject CR, LF and NUL in the adapter and in native
  filter quoted pairs. Default parser limits bound input size and email comment nesting.
