# Security

Review the trust boundaries, parser resource bounds, Unicode homograph checks, DNS hardening, and application responsibilities for `laravel-rust-email-validation`.

For vulnerability disclosure procedures and supported version lines, see [SECURITY.md](../SECURITY.md). For the full threat analysis, see the [threat model](../design/threat-model.md).

## Trust boundaries

All candidate email strings, HTTP request fields, and DNS responses are treated as untrusted input:

- Both crates enforce `#![forbid(unsafe_code)]` and forbid `unwrap` / `expect` in library code.
- The core crate performs no network I/O and no telemetry. Network lookups happen only when a caller explicitly invokes `DnsCheckValidation` with a network resolver (such as `HickoryDnsResolver`) or uses `EmailRule::dns()`.
- DNS queries send only the normalized domain (or its suffix in parent-first mode) to the configured resolver; the mailbox local part is never transmitted over DNS.

## Parser resource bounds

Untrusted strings cannot trigger catastrophic backtracking, recursion stack overflows, or quadratic delimiter scans:

- Both the lexer and parser are hand-written linear-time (`O(n)`) scanners with zero regular expressions and iterative comment handling.
- Final closing-delimiter positions (`"`, `)`, `]`) are precomputed during tokenization so lookahead checks execute in `O(1)`.
- `ParserLimits` defaults to 4,096 bytes before tokenization and caps email comment nesting at 64 during parsing. Exceeding a limit returns `InvalidReason::InputTooLong` or `InvalidReason::CommentNestingTooDeep`.
- Two libFuzzer targets (`parse_email` and `parse_limits`) are available and exercised against malformed inputs spanning the lexer, parsers, filters, spoof checker, and offline DNS policy.

## IDN, punycode, and Unicode spoof defense

- RFC syntax rejects format characters such as U+200B (zero-width space) and U+202E (right-to-left override) in both parts of the mailbox. U+FE0F (variation selector 16) can pass.
- `SpoofCheckValidation` checks the scripts of the submitted string via UTS #39 and exposes `SPOOF_UNICODE_VERSION`. These three characters can pass that check in a single-script string. An ASCII A-label also passes the script check without revealing the mixed scripts its Unicode equivalent may contain.
- DNS preflight rejects U+200B and U+202E in the host and leaves the local part out of processing. UTS #46 can remove U+FE0F and maps Unicode names and their equivalent A-labels to the same lookup host.
- `confusable_skeleton` and `are_confusable` compare two caller-supplied strings for lookalikes. See the [strategy guide](strategies.md#unicode-spoof-and-confusable-checks) for the differences between these checks.

## DNS lookup hardening

- By default a bare value, empty local part, or empty domain produces zero DNS queries. `EmailRule` also finishes the selected syntax, spoof, and filter checks before it invokes DNS.
- Exact-host checks prevent a parent record from masking a child lookup failure or Null MX. `DnsCheckOptions::php_compat()` explicitly enables bare-host input and parent-first lookup.
- Single-label hosts and reserved suffixes, including `home.arpa` and its descendants, are blocked by default after accounting for ASCII case, trailing root dots, and UTS #46 normalization. The reserved-namespace override is available for trusted internal namespaces.
- Malformed hosts, bracketed address literals, parsed IPv4 or IPv6 addresses, and hosts exceeding `max_dns_labels` (default 127) are rejected before calling the resolver.
- `HickoryDnsResolver` disables hosts-file resolution, uses absolute names, and limits each query group to five seconds by default. DNS validation has its own five-second overall deadline and eight-query-group limit. A+MX and AAAA count separately. Tokio can interrupt a pending lookup when `dns-hickory` is enabled. Otherwise the deadline is checked around each resolver call.
- When the earlier modes pass and DNS needs a resolver, a missing resolver yields HTTP 500.

## What your application must still do

- **Mail header and envelope safety.** `EmailRule` rejects `\r`, `\n`, and `\0` in strings supplied to the rule. The native filters reject those controls inside quoted pairs. Core RFC validation can accept them in escaped local-part quotes with warnings, which strict validation rejects. Reject these controls at the mail boundary and use a mail library to construct envelopes and headers.
- **Deliverability and ownership:** DNS validation checks only that MX, A, or AAAA records exist and never connects to a mail server. Verify mailbox ownership with a confirmation flow.
- **Rate limiting and request deadlines:** Apply HTTP rate limits and overall request timeouts on endpoints that enable `dns` validation, because each request can trigger multiple outbound DNS queries.
- **Logging and error output:** The adapter never logs raw email addresses via `tracing`, only field names and static categories. Avoid logging raw `InvalidEmail::description()` strings in routine logs because they may quote untrusted tokens from the submitted input.
