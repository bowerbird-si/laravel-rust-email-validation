# Email validation threat model

The core takes untrusted UTF-8 strings and returns syntax, warning, spoof or DNS results according
to the selected strategy. Applications decide which checks to compose and how to use their output.
The core has no telemetry. DNS observers can learn the domain being validated and any queried
suffixes. The resolver receives only the normalized host or a suffix of that host.

## Parsing and resource use

Both parsers reject inputs over 4,096 bytes before tokenization by default. The email parser
also caps comment nesting at 64 levels. Both limits are configurable and produce typed failures.
The lexer consumes each token once and precomputes the final closing-parenthesis, quote and bracket
positions. The parser advances without recursion, regular expressions or backtracking. It processes
labels individually and bounds the input to Unicode conversion by the byte limit. Raising these
limits raises the memory and input-processing budget for each request.

## Internationalized addresses

RFC syntax rejects Unicode format characters, including U+200B (zero-width space) and U+202E
(right-to-left override), in the local part and domain. U+FE0F (variation selector 16) can pass.
RFC parsing uses UTS #46 conversion to measure internationalized domains for label-length limits.

The spoof strategy classifies the scripts of the original string, including the local part. All
three characters above can pass the mixed-script check when surrounded by a single script. The
strategy allows supported Latin and East Asian combinations and exposes `SPOOF_UNICODE_VERSION`.
An ASCII A-label can pass even when the equivalent Unicode name fails the mixed-script check.
The spoof strategy examines the supplied characters directly. Applications that screen IDNs for
display need to check the Unicode spelling. The confusable skeleton helpers compare caller-supplied
strings and can identify some same-script lookalikes. Neither check establishes identity.

DNS examines the host alone. It rejects U+200B and U+202E before UTS #46 mapping. UTS #46 can
remove U+FE0F, which is a mark, and both U-labels and equivalent A-labels yield the same ASCII
lookup host. Namespace policy is applied before and after mapping to catch variants of blocked
suffixes.

## DNS trust boundary

Default DNS validation requires a nonempty local part and domain separated by `@`. Bare values
and missing parts produce zero DNS queries. The default `ExactHost` strategy queries only the
normalized full host, so a parent record cannot mask a child's Null MX, empty answer or lookup
failure. `DnsCheckOptions::php_compat()` enables bare-host checking and PHP's `ParentFirst`
walk starting at the two-label suffix.

The policy blocks reserved and local namespaces, including `home.arpa` and its descendants,
after taking ASCII case, trailing root dots and UTS #46 variants into account. Use the override
only with a trusted resolver and private namespace. Malformed names, parsed IP addresses,
bracketed address literals, and any parsed IP suffix generated during a `ParentFirst` walk are
rejected before any lookup even with the override.

An A, AAAA or usable MX record is required for success. Each resolver A+MX or AAAA call counts
toward `max_queries` (default eight). Each DNS validation has a separate `overall_timeout`
(default five seconds). With `dns-hickory` and a time-enabled Tokio runtime the deadline
interrupts stalled async lookups; when called on a Tokio runtime without a timer driver or on
sync and runtime-free paths, validation falls back cleanly without panicking and checks elapsed
time before and after each call. Callers on those paths need a resolver with its own deadline to
bound the duration of an in-progress call. Hickory also has a per-group timeout and uses absolute
names without hosts-file or search-suffix expansion. Application rate limits still bound
concurrent DNS work. Tests use offline resolvers.

DNS results can be stale, forged by an untrusted resolver, or point to private IP addresses.
Validation never connects to a mail server or an address record. Any application that connects
to one needs its own destination policy, including checks after DNS resolution. Mailbox ownership
and deliverability require separate verification.

## Header injection and output handling

The RFC and Message-ID paths accept some legacy folding and comments for PHP parity.
RFC validation can accept backslash-escaped CR, LF and NUL in quoted local parts with warnings.
Strict validation rejects those warnings. Both native filters reject CR, LF and NUL in quoted
pairs. Reject these characters at the mail boundary and use a mail library to build envelopes
and headers. Diagnostic text can preserve raw input tokens. Escape values for the output
context and avoid collecting addresses in routine logs.

## Laravel HTTP boundary

`EmailRule` rejects strings over 254 bytes or containing CR, LF or NUL before running any
strategy. All selected non-DNS modes must pass before the rule calls a resolver. Laravel can
trim input and convert an empty string to null before validation. Its ordinary-rule dispatch
also skips blank strings, including strings consisting entirely of whitespace and NUL.
The rule accepts missing and empty values when called directly and rejects explicit null.
Use `Option<String>` for nullable typed fields, or `Rules::nullable` for untyped fields.
Use `required` for presence.

HTTP rejections use the configured field message. A requested DNS check without an available
resolver yields HTTP 500 and logs a static category. Neither path emits core diagnostics or raw
address tokens. The direct Rust API can return core diagnostics, so the same output handling
rules apply to its reports. The provider initializes system DNS lazily and keeps it disabled in
`APP_ENV=testing`. The app-scoped fake supplies in-memory records when installed.
