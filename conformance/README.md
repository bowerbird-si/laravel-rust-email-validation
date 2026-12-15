# Conformance

PHP is the oracle. The pinned PHP 8.5 (+ `intl`) project in `php/` runs every case in `cases/`
through `egulias/email-validator` 4.0.5 (and `illuminate/validation` for Laravel's `email:...` rule
mapping) and writes the results to `fixtures/`. The Rust tests and tandem Go tests compare against
those fixtures.

```text
conformance/
├── cases/       inputs, one case per call or scenario, each with a stable id
├── php/         the Composer project pinning egulias/email-validator 4.0.5 and illuminate/validation
├── fixtures/    PHP's output, generated and committed, with provenance
└── generate.sh  the regeneration command named in parity.toml
```

## Case counting rule

`[fixtures] count` in `parity.toml` equals the total number of entries across the `cases` arrays of
every JSON file in `conformance/fixtures/`.

## Offline DNS testing

DNS cases provide synthetic zone maps (for reserved domains such as `example.com`, `example.org`,
`.test`, and `.invalid`) through a deterministic `DNSGetRecordWrapper` subclass. Fixture generation
and tests perform no network lookups.

## Regeneration

Regenerate in the pinned image (`[environment] image` in `parity.toml`), then compare:

```sh
scripts/kit parity regenerate
scripts/kit parity check     # fails if the committed fixtures differ from what PHP generates
```

Never edit a fixture by hand. The `php-parity` skill describes cases, diffs, and differences from PHP.
