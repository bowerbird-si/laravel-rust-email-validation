//! PHP oracle comparisons through the public and Laravel HTTP validation paths.

use std::{collections::BTreeMap, error::Error, sync::Arc};

use laravel::{
    Application,
    http::{Json, middleware::ConvertEmptyStringsToNull},
    testing::MakesHttpRequests,
    validation::{InputValue, Rule, Rules},
};
use laravel_rust_email_validation::{
    DnsLookupError, DnsQueryType, DnsRecord, EmailRule, EmailValidationServiceProvider,
    testing::{self, EmailValidationFake},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

const CASES: &str = include_str!("../../../conformance/cases/laravel_email_rule.json");
const FIXTURES: &str = include_str!("../../../conformance/fixtures/laravel_email_rule.json");

#[derive(Deserialize)]
struct Group<T> {
    group: String,
    cases: Vec<T>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    modes: Vec<String>,
    value: Value,
    #[serde(default)]
    missing: bool,
    #[serde(default)]
    nullable: bool,
    #[serde(default)]
    zones: BTreeMap<String, Zone>,
}

#[derive(Clone, Deserialize)]
struct Zone {
    a_mx: Option<Answer>,
    aaaa: Option<Answer>,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum Answer {
    Records(Vec<Record>),
    Failed(bool),
}

#[derive(Clone, Deserialize)]
struct Record {
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    target: String,
}

impl Answer {
    fn into_result(self) -> Result<Vec<DnsRecord>, DnsLookupError> {
        match self {
            Self::Failed(false) => Err(DnsLookupError::LookupFailed),
            Self::Failed(true) => panic!("a PHP DNS lookup can only return records or false"),
            Self::Records(records) => Ok(records
                .into_iter()
                .map(|record| match record.kind.as_deref() {
                    Some("A") => DnsRecord::A,
                    Some("AAAA") => DnsRecord::Aaaa,
                    Some("MX") => DnsRecord::Mx(record.target),
                    Some(_) => DnsRecord::Other,
                    None => DnsRecord::MissingType,
                })
                .collect()),
        }
    }
}

#[derive(Deserialize)]
struct Fixture {
    id: String,
    out: Output,
}

#[derive(Deserialize)]
struct Output {
    valid: bool,
    #[serde(default)]
    queries: Vec<Value>,
}

fn seed(fake: &EmailValidationFake, zones: BTreeMap<String, Zone>) {
    for (host, zone) in zones {
        if let Some(answer) = zone.a_mx {
            fake.insert(host.clone(), DnsQueryType::AAndMx, answer.into_result());
        }
        if let Some(answer) = zone.aaaa {
            fake.insert(host, DnsQueryType::Aaaa, answer.into_result());
        }
    }
}

fn assert_queries(fake: &EmailValidationFake, fixture: &Fixture) {
    let actual: Vec<Value> = fake
        .queries()
        .into_iter()
        .map(|query| json!({"host": query.host, "type": query.query_type.name()}))
        .collect();
    if fixture.id == "laravel-combined-rejects-spoof" {
        // PHP runs DNS first in this fixture. Rust rejects the spoof before any queries.
        assert_eq!(fixture.out.queries.len(), 2);
        assert!(actual.is_empty(), "{}", fixture.id);
    } else {
        assert_eq!(actual, fixture.out.queries, "{}", fixture.id);
    }
}

#[tokio::test]
async fn laravel_email_rule_matches_all_php_fixtures() -> Result<(), Box<dyn Error>> {
    let cases: Group<Case> = serde_json::from_str(CASES)?;
    let fixtures: Group<Fixture> = serde_json::from_str(FIXTURES)?;
    assert_eq!(cases.group, "laravel_email_rule");
    assert_eq!(cases.group, fixtures.group);
    assert_eq!(cases.cases.len(), 45);
    assert_eq!(cases.cases.len(), fixtures.cases.len());
    let routes = cases
        .cases
        .iter()
        .map(|case| {
            Ok((
                format!("/{}", case.id),
                EmailRule::from_modes(&case.modes.join(","))?,
                case.nullable,
            ))
        })
        .collect::<Result<Vec<_>, laravel_rust_email_validation::RuleParseError>>()?;

    let app = Application::configure()
        .with_env("APP_ENV", "testing")
        .with_env("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .with_middleware(|middleware, _| {
            // The oracle exercises validator inputs, before HTTP empty-string normalization.
            middleware
                .global
                .replace(ConvertEmptyStringsToNull::except(["email"]));
        })
        .with_providers(|providers| {
            providers.add(EmailValidationServiceProvider::new());
        })
        .with_routing(move |routing, _| {
            routing.api(move |router| {
                for (path, rule, nullable) in routes {
                    let mut rules = Rules::new().field("email", [Rule::from(rule)]);
                    if nullable {
                        rules = rules.nullable("email");
                    }
                    let rules = Arc::new(rules);
                    router.post(&path, move |Json(input): Json<Map<String, Value>>| {
                        let rules = rules.clone();
                        async move {
                            rules.validate(&input).await?;
                            Ok::<_, laravel::Error>("valid")
                        }
                    });
                }
            });
        })
        .create();

    for (case, fixture) in cases.cases.into_iter().zip(fixtures.cases) {
        assert_eq!(case.id, fixture.id);
        let fake = app
            .scope(testing::fake)
            .await
            .map_err(|error| format!("{error:#}"))?;
        seed(&fake, case.zones.clone());

        let body = if case.missing {
            json!({})
        } else {
            json!({"email": case.value.clone()})
        };
        let response = app
            .post(format!("/api/{}", case.id))
            .header("accept", "application/json")
            .json(body)
            .await;
        assert_eq!(
            response.status().as_u16(),
            if fixture.out.valid { 200 } else { 422 },
            "{}: {}",
            case.id,
            response.text()
        );
        assert_queries(&fake, &fixture);
        drop(fake);

        // A direct InputValue has no field presence or Laravel nullability metadata.
        if case.missing || (case.nullable && case.value.is_null()) {
            continue;
        }
        let rule = EmailRule::from_modes(&case.modes.join(","))?;
        let fake = app
            .scope(testing::fake)
            .await
            .map_err(|error| format!("{error:#}"))?;
        seed(&fake, case.zones);
        let value = InputValue::from(case.value);
        let actual = app
            .scope(|| async { rule.validate_input_value(&value).await })
            .await;
        assert_eq!(actual, fixture.out.valid, "{}", case.id);
        assert_queries(&fake, &fixture);
    }
    Ok(())
}
