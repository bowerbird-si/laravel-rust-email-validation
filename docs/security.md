# Security

Review the trust boundaries, parser resource bounds, Unicode homograph checks, DNS hardening, and application responsibilities for `laravel-rust-email-validation`.

For vulnerability disclosure procedures and supported version lines, see [SECURITY.md](../SECURITY.md). For the full threat analysis, see the [threat model](../design/threat-model.md).

## Trust boundaries

All candidate email strings, HTTP request fields, and DNS responses are treated as untrusted input:

- Both crates enforce `#![forbid(unsafe_code)]` and forbid `unwrap` / `expect` in library code.
- The core crate performs no network I/O and no telemetry. Network lookups happen only when a caller explicitly invokes `DnsCheckValidation` with a network resolver (such as `HickoryDnsResolver`) or uses `EmailRule::dns()`.
- DNS queries send only the normalized domain suffix to the configured resolver; the mailbox local part is never transmitted over DNS.

## Parser resource bounds

Untrusted strings cannot trigger catastrophic backtracking, recursion stack overflows, or quadratic delimiter scans:

- Both the lexer and parser are hand-written linear-time (`O(n)`) scanners with zero regular expressions and iterative comment handling.
- Final closing-delimiter positions (`"`, `)`, `]`) are precomputed during tokenization so lookahead checks execute in `O(1)`.
- `ParserLimits` enforces hard caps before tokenization (`max_input_bytes = 4096` and `max_comment_depth = 64` by default), returning typed `InvalidReason::InputTooLong` and `InvalidReason::CommentNestingTooDeep` failures.
- Two libFuzzer targets (`parse_email` and `parse_limits`) continuously exercise the lexer, parsers, filters, spoof checker, and offline DNS policy against malformed inputs.

## IDN, punycode, and Unicode spoof defense

- Internationalized domain labels are measured and converted to ASCII using UTS #46 (`idna`), preventing oversized punycode labels and width/separator spoofing.
- `SpoofCheckValidation` runs UTS #39 mixed-script detection (`unicode-security`, MIT OR Apache-2.0) and exports `SPOOF_UNICODE_VERSION`.
- Companion helpers `confusable_skeleton` and `are_confusable` support comparing two caller-supplied domains or identifiers for same-script lookalikes.

## DNS lookup hardening

- Single-label hosts and reserved/mDNS/private top-level names (`test`, `example`, `invalid`, `localhost`, `local`, `intranet`, `internal`, `private`, `corp`, `home`, `lan`) are rejected before any DNS query, regardless of ASCII case, trailing dots, or UTS #46 normalization, unless the operator explicitly enables `allow_reserved_domains`.
- Malformed hosts (empty labels, whitespace, control characters, bracketed IP literals) and hosts exceeding `max_dns_labels` (default `127`) are rejected before calling the resolver.
- `HickoryDnsResolver` sets `ResolveHosts::Never`, queries absolute FQDNs (preventing local search-domain expansion), and wraps every lookup group in a finite timeout (`5s` default).
- When `EmailRule::dns()` is requested without a configured resolver, validation fails closed with HTTP 500 instead of passing silently.

## What your application must still do

- **Header injection:** `EmailRule` rejects `\r` and `\n`, but direct calls to `RfcValidation` or `MessageIdValidation` accept legacy folding whitespace for RFC 5322 parity. Always reject CR/LF and use a dedicated mail library before placing any address into SMTP envelopes or mail headers.
- **Deliverability and ownership:** DNS validation checks only that MX, A, or AAAA records exist and never connects to a mail server. Verify mailbox ownership with a confirmation flow.
- **Rate limiting and request deadlines:** Apply HTTP rate limits and overall request timeouts on endpoints that enable `dns` validation, because each request can trigger multiple outbound DNS queries.
- **Logging and error output:** The adapter never logs raw email addresses via `tracing`, only field names and static categories. Avoid logging raw `InvalidEmail::description()` strings in routine logs because they may quote untrusted tokens from the submitted input.
