# Email validation threat model

The core takes untrusted UTF-8 strings and returns syntax, warning, spoof or DNS results according
to the selected validation. Applications decide which checks to compose and how to use their output.
The core has no telemetry, and only the DNS strategy calls a resolver. DNS observers can learn the
domain being validated and its queried suffixes. The resolver never receives the mailbox local part.

## Parsing and resource use

The default parser rejects inputs over 4,096 bytes before tokenization and caps comment nesting at
64 levels. Both limits are configurable and produce typed failures. The lexer consumes each token
once and precomputes the final closing-parenthesis, quote and bracket positions. The parser advances
through that token stream without recursion, regular expressions or backtracking. It processes each
label separately and bounds the input to Unicode conversion by the byte limit. Raising the limits
raises the memory and input-processing budget for each request.

## Internationalized addresses

UTS #46 processing measures internationalized RFC labels and converts DNS names to ASCII. DNS name
policy is applied before and after mapping because width variants and alternate label separators
can otherwise bypass a textual suffix test. The mixed-script check uses UTS #39 data and applies
the PHP single-script rule to the entire supplied string, including the mailbox local part.
Allowed Latin and East Asian script combinations preserve the upstream behavior. The confusable
skeleton helpers compare two caller-supplied strings, which can detect some same-script lookalikes
that pass the mixed-script check. Neither signal establishes ownership or identity. Unicode data
updates can affect classification. The core exposes the spoof table version for reproducibility.

## DNS trust boundary

The DNS strategy rejects reserved and local namespaces by default. It checks case and trailing
dots and rejects empty labels, whitespace, controls and address literals before any lookup.
The reserved-name override is intended for callers that explicitly trust their resolver and
private namespace. The maximum label count bounds the suffix walk. Each suffix requests A and MX
together at the resolver interface and AAAA separately. The optional Hickory resolver applies a
configurable timeout per resolver call and uses absolute names to avoid local search suffixes.
Applications using their own resolver control its timeout, DNS trust and network configuration.
Applications can impose an overall deadline or rate limit to bound many concurrent or sequential
queries. Tests use an in-memory resolver and make no network calls.

DNS results can be stale, forged by an untrusted resolver, or point to private IP addresses.
Validation never connects to an MX or address record. Any application that connects to one needs
its own destination policy, including checks after DNS resolution. A parent record or A/AAAA
fallback establishes only the compatibility signal defined by the strategy. Mailbox ownership and
deliverability require separate verification.

## Header injection and output handling

The RFC and Message-ID paths accept some legacy folding and comments for PHP parity. Callers must
reject CR and LF before using untrusted input in an envelope or header and use a mail library to
build headers and addresses. RFC validation and parse-part extraction alone do not make a string
safe to interpolate. Diagnostic text can preserve raw input tokens, including controls or
personal data. Applications should escape values for the output context and avoid collecting
addresses in routine logs.

## Laravel HTTP boundary

The adapter rejects submitted strings over 254 bytes or containing CR or LF before running any
strategy, including DNS. It checks the value Laravel passes to validation after input middleware.
Applications that need to reject leading or trailing line breaks in the original submission can
exclude that field from Laravel's `TrimStrings` middleware. Missing, null and empty values pass
the email rule. Use Laravel's `required` rule when the field must be present.

HTTP rejections use the configured field message. A requested DNS check without an available
resolver yields HTTP 500 and logs a static category. Neither path emits core diagnostics or raw
address tokens. The direct Rust API can return core diagnostics, so the same output handling
rules apply to its reports. The provider initializes system DNS lazily and keeps it disabled in
`APP_ENV=testing`. The app-scoped fake supplies in-memory records when installed.
