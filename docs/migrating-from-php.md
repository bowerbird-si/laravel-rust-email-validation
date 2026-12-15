# Migrating from PHP

This page lists each egulias/email-validator call and its Rust equivalent, for code moving from PHP.

| PHP | Rust |
| --- | --- |
| `EmailValidator::isValid` and `getError` | `EmailValidator::is_valid` and `error` |
| `EmailParser::parse` and `MessageIDParser::parse` | `EmailParser::parse` and `MessageIdParser::parse` |
| `DNSCheckValidation` | `DnsCheckValidation` with a caller-provided resolver |
| `SpoofCheckValidation` | `SpoofCheckValidation`, using the crate's Unicode tables |
| `FILTER_VALIDATE_EMAIL` | `FilterEmailValidation` |
| `FILTER_VALIDATE_EMAIL` with `FILTER_FLAG_EMAIL_UNICODE` | `FilterUnicodeEmailValidation` |

## Differences from PHP

RFC and Message-ID parsers reject input above 4,096 bytes and comments nested more than 64 levels
by default. Use `ParserLimits` to configure the budget when you construct a parser or RFC strategy.

DNS validates the host before invoking the resolver, including its normalized UTS #46 spelling.
The reserved-suffix check ignores case and a trailing root dot. For a trusted private DNS
namespace, opt in with `DnsCheckOptions::allow_reserved_domains(true)`. The `dns-hickory` feature
provides an asynchronous system resolver with a configurable timeout.

The core reports its spoof table version through `SPOOF_UNICODE_VERSION`. PHP reports results
using the Unicode tables from its ICU installation. Version differences can affect newly assigned
characters or characters whose script properties changed.
