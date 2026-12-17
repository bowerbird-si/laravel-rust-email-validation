# laravel-rust-email-validation

Rust port of [`egulias/email-validator`](https://github.com/egulias/EmailValidator): RFC email address, DNS, and Unicode spoof validation for Laravel for Rust.

The workspace ships a framework-free core crate (`laravel-rust-email-validation-core`) implementing all six upstream validation strategies and a Laravel for Rust 0.4 adapter (`laravel-rust-email-validation`) mapping Laravel's `email:rfc,strict,dns,spoof,filter,filter_unicode` rule, configuration, service provider, and in-memory testing fake.

| If you want to… | Read |
| --- | --- |
| Install the package and validate your first address | [Getting started](getting-started.md) |
| Understand RFC, strict, Message-ID, spoof, filter, and DNS strategies | [Validation strategies](strategies.md) |
| Configure timeouts, limits, messages, and Cargo features | [Configuration](configuration.md) |
| Test DNS and HTTP validation without network calls | [Testing](testing.md) |
| Follow end-to-end recipes for HTTP forms, parsing, and confusables | [Cookbook](cookbook.md) |
| Map PHP `egulias/email-validator` and Laravel rules to Rust | [Migrating from PHP](migrating-from-php.md) |
| Diagnose configuration, DNS, limit, or testing failures | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, parser bounds, and DNS hardening | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of deliberate differences from the PHP package.

Community package, not affiliated with Laravel.
