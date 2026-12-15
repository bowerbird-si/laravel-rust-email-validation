//! Differential tests against the committed PHP 8.5 oracle outputs.

use std::{collections::BTreeMap, fs, path::PathBuf};

use laravel_rust_email_validation_core::{
    DnsCheckOptions, DnsCheckValidation, EmailParser, EmailValidation, EmailValidator, FilterEmailValidation,
    FilterUnicodeEmailValidation, InvalidEmail, InvalidReason, MessageIdParser, MessageIdValidation,
    MultipleMode, MultipleValidationWithAnd, NoRfcWarningsValidation, RfcValidation, SpoofCheckValidation,
    ValidationOutcome,
    dns::{DnsLookupError, DnsQueryType, DnsRecord, FakeDnsResolver},
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Group<T> {
    group: String,
    cases: Vec<T>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    #[serde(rename = "fn")]
    function: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    validations: Vec<Strategy>,
    #[serde(default)]
    modes: Vec<String>,
    #[serde(default)]
    value: Value,
    #[serde(default)]
    missing: bool,
    #[serde(default)]
    nullable: bool,
    #[serde(default)]
    zones: BTreeMap<String, Zone>,
}

#[derive(Deserialize)]
struct Strategy {
    kind: String,
    #[serde(default)]
    zones: BTreeMap<String, Zone>,
}

#[derive(Deserialize)]
struct Zone {
    #[serde(default)]
    a_mx: Vec<Record>,
    #[serde(default)]
    aaaa: Vec<Record>,
    #[serde(default)]
    a_mx_error: bool,
    #[serde(default)]
    aaaa_error: bool,
}

#[derive(Deserialize)]
struct Record {
    #[serde(rename = "type")]
    kind: Option<String>,
    target: Option<String>,
}

#[derive(Deserialize)]
struct Expected {
    id: String,
    out: Value,
}

fn load(group: &str, directory: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance")
        .join(directory)
        .join(format!("{group}.json"));
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn run_group(group: &str, count: usize) {
    let inputs: Group<Case> =
        serde_json::from_str(&load(group, "cases")).unwrap_or_else(|error| panic!("{group} cases: {error}"));
    let oracle: Group<Expected> = serde_json::from_str(&load(group, "fixtures"))
        .unwrap_or_else(|error| panic!("{group} fixtures: {error}"));
    assert_eq!(inputs.group, group);
    assert_eq!(oracle.group, group);
    assert_eq!(inputs.cases.len(), count);
    assert_eq!(oracle.cases.len(), count);

    let mut fixtures: BTreeMap<_, _> = oracle.cases.into_iter().map(|row| (row.id, row.out)).collect();
    for case in inputs.cases {
        let expected = fixtures
            .remove(&case.id)
            .unwrap_or_else(|| panic!("missing fixture for {}", case.id));
        assert_eq!(case.function, group, "{}", case.id);
        let mut expected = expected;
        if case.id == "laravel-combined-rejects-spoof" {
            // PHP runs DNS before spoof detection in this mode order.
            assert_eq!(expected["queries"].as_array().map(Vec::len), Some(2));
            expected["queries"] = json!([]);
        }
        assert_eq!(dispatch(&case), expected, "{}", case.id);
    }
    assert!(fixtures.is_empty());
}

fn dispatch(case: &Case) -> Value {
    let email = &case.email;
    let validator = EmailValidator::new();
    match case.function.as_str() {
        "rfc" => {
            let parsed = EmailParser::default().parse(email);
            let mut out = report(validator.validate(email, &RfcValidation::default()));
            out["local_part"] = json!(parsed.local_part());
            out["domain_part"] = json!(parsed.domain_part());
            out
        }
        "strict" => report(validator.validate(email, &NoRfcWarningsValidation::default())),
        "message_id" => {
            let parsed = MessageIdParser::default().parse(email);
            let mut out = report(validator.validate(email, &MessageIdValidation::default()));
            out["left_part"] = json!(parsed.left_part());
            out["right_part"] = json!(parsed.right_part());
            out
        }
        "spoof" => report(validator.validate(email, &SpoofCheckValidation)),
        "dns" => {
            let fake = fake_dns(&case.zones);
            let mut out = report(validator.validate(
                email,
                &DnsCheckValidation::with_options(fake.clone(), DnsCheckOptions::php_compat()),
            ));
            out["queries"] = queries(&fake);
            out
        }
        "multiple" => multiple(case),
        "laravel_email_rule" => laravel_modes(case),
        _ => panic!("unexpected case group {}", case.function),
    }
}

fn report(outcome: ValidationOutcome) -> Value {
    let mut warnings = outcome.warnings().iter().collect::<Vec<_>>();
    warnings.sort_by_cached_key(|warning| (warning.code(), warning.name(), warning.message()));
    let warnings = warnings
        .into_iter()
        .map(|warning| {
            json!({
                "name": warning.name(),
                "code": warning.code(),
                "rfc_number": warning.rfc_number(),
                "message": warning.message(),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "valid": outcome.is_valid(),
        "has_warnings": outcome.has_warnings(),
        "warnings": warnings,
        "error": outcome.error().map(error_report),
    })
}

fn error_report(error: &InvalidEmail) -> Value {
    let mut out = json!({
        "kind": error.name(),
        "reason": reason_report(error.reason()),
        "code": error.code(),
        "description": error.description(),
    });
    if error.name() == "MultipleErrors" {
        out["reasons"] = json!(error.reasons().iter().map(reason_report).collect::<Vec<_>>());
    }
    out
}

fn reason_report(reason: &InvalidReason) -> Value {
    json!({"name": reason.name(), "code": reason.code(), "description": reason.description()})
}

fn queries(resolver: &FakeDnsResolver) -> Value {
    json!(
        resolver
            .queries()
            .into_iter()
            .map(|query| { json!({"host": query.host, "type": query.query_type.name()}) })
            .collect::<Vec<_>>()
    )
}

fn fake_dns(zones: &BTreeMap<String, Zone>) -> FakeDnsResolver {
    let mut fake = FakeDnsResolver::default();
    for (host, zone) in zones {
        fake.insert(host, DnsQueryType::AAndMx, records(&zone.a_mx, zone.a_mx_error));
        fake.insert(host, DnsQueryType::Aaaa, records(&zone.aaaa, zone.aaaa_error));
    }
    fake
}

fn records(records: &[Record], failed: bool) -> Result<Vec<DnsRecord>, DnsLookupError> {
    if failed {
        return Err(DnsLookupError::LookupFailed);
    }
    Ok(records
        .iter()
        .map(|record| match record.kind.as_deref() {
            None => DnsRecord::MissingType,
            Some("A") => DnsRecord::A,
            Some("AAAA") => DnsRecord::Aaaa,
            Some("MX") => DnsRecord::Mx(record.target.clone().unwrap_or_default()),
            Some(_) => DnsRecord::Other,
        })
        .collect())
}

fn validation(kind: &str, fake: Option<&FakeDnsResolver>) -> Box<dyn EmailValidation> {
    match kind {
        "rfc" => Box::<RfcValidation>::default(),
        "strict" | "no_rfc_warnings" => Box::<NoRfcWarningsValidation>::default(),
        "message_id" => Box::<MessageIdValidation>::default(),
        "spoof" => Box::new(SpoofCheckValidation),
        "filter" => Box::new(FilterEmailValidation),
        "filter_unicode" => Box::new(FilterUnicodeEmailValidation),
        "dns" => Box::new(DnsCheckValidation::with_options(
            fake.cloned()
                .unwrap_or_else(|| panic!("missing fake DNS resolver")),
            DnsCheckOptions::php_compat(),
        )),
        _ => panic!("unexpected validation strategy {kind}"),
    }
}

fn multiple(case: &Case) -> Value {
    let mut dns = None;
    let validations = case
        .validations
        .iter()
        .map(|spec| {
            if spec.kind == "dns" {
                dns = Some(fake_dns(&spec.zones));
            }
            validation(&spec.kind, dns.as_ref())
        })
        .collect();
    let mode = match case.mode.as_deref() {
        None | Some("allow_all_errors") => MultipleMode::AllowAllErrors,
        Some("stop_on_error") => MultipleMode::StopOnError,
        Some(mode) => panic!("unexpected multiple mode {mode}"),
    };
    match MultipleValidationWithAnd::try_new(validations, mode) {
        Ok(validation) => {
            let mut out = report(validation.validate(&case.email));
            if let Some(fake) = dns {
                out["queries"] = queries(&fake);
            }
            out
        }
        Err(error) => json!({"exception": "EmptyValidationList", "message": error.to_string()}),
    }
}

fn laravel_modes(case: &Case) -> Value {
    // The test harness mirrors Laravel's input gate and strategy mapping. The strategies
    // are the actual core implementations, including both independent PHP filters.
    let resolver = case
        .modes
        .iter()
        .any(|mode| mode == "dns")
        .then(|| fake_dns(&case.zones));
    let valid = case.missing
        || (case.nullable && case.value.is_null())
        || case.value.as_str().is_some_and(|input| {
            if input.is_empty() {
                return true;
            }
            if input.len() > 254 || input.contains(['\r', '\n', '\0']) {
                return false;
            }
            if case.modes.is_empty() {
                return RfcValidation::default().validate(input).is_valid();
            }
            let strategies: Vec<_> = case
                .modes
                .iter()
                .filter(|kind| *kind != "dns")
                .map(|kind| validation(kind, None))
                .collect();
            let syntax_valid = strategies.is_empty()
                || MultipleValidationWithAnd::try_new(strategies, MultipleMode::AllowAllErrors)
                    .is_ok_and(|checks| checks.validate(input).is_valid());
            syntax_valid
                && resolver
                    .as_ref()
                    .is_none_or(|fake| DnsCheckValidation::new(fake.clone()).validate(input).is_valid())
        });
    let mut out = json!({"valid": valid});
    if let Some(fake) = resolver {
        out["queries"] = queries(&fake);
    }
    out
}

#[test]
fn rfc() {
    run_group("rfc", 110);
}

#[test]
fn strict() {
    run_group("strict", 17);
}

#[test]
fn message_id() {
    run_group("message_id", 18);
}

#[test]
fn spoof() {
    run_group("spoof", 30);
}

#[test]
fn dns() {
    run_group("dns", 27);
}

#[test]
fn multiple_strategies() {
    run_group("multiple", 6);
}

#[test]
fn laravel_email_rule() {
    run_group("laravel_email_rule", 45);
}

#[test]
fn literal_repeated_whitespace_preserves_warning_multiplicity() {
    let report = RfcValidation::default().validate("a@[\r\n\t]");
    assert!(report.is_valid());
    let codes = report
        .warnings()
        .iter()
        .map(|warning| warning.code())
        .collect::<Vec<_>>();
    assert_eq!(codes, [18, 18, 18, 70, 9]);
}

#[test]
fn end_of_domain_errors_expose_partially_recorded_domain() {
    let parsed = EmailParser::default().parse("a@a(b).c(d).");
    assert_eq!(parsed.domain_part(), "a).c).");
    assert_eq!(
        parsed.outcome().error().map(InvalidEmail::reason),
        Some(&InvalidReason::DotAtEnd)
    );
}

#[test]
fn unicode_filter_domain_ascii_classes_include_pcre_case_folds() {
    assert!(!FilterEmailValidation.validate("a@0.K").is_valid());
    assert!(FilterUnicodeEmailValidation.validate("a@0.K").is_valid());
    assert!(!FilterUnicodeEmailValidation.validate("a@0.ü").is_valid());
}

#[test]
fn filter_counts_an_ipv4_tail_as_two_ipv6_groups() {
    for (input, valid) in [
        ("user@[IPv6:2001:db8:1:2:3::192.0.2.1]", false),
        ("user@[IPv6:2001:db8:1:2::192.0.2.1]", true),
    ] {
        assert_eq!(FilterEmailValidation.validate(input).is_valid(), valid, "{input}");
        assert_eq!(
            FilterUnicodeEmailValidation.validate(input).is_valid(),
            valid,
            "{input}"
        );
    }
}
