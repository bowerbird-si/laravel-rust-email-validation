//! PHP `DNSCheckValidation` with injected synchronous or asynchronous resolvers.
//!
//! The default core performs no DNS requests until a caller supplies a resolver.

#[cfg(feature = "dns-hickory")]
mod hickory;

#[cfg(feature = "dns-hickory")]
pub use hickory::HickoryDnsResolver;

use std::{
    collections::HashMap,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use unicode_general_category::{GeneralCategory, get_general_category};

use crate::{
    AsyncEmailValidation, EmailValidation, InvalidEmail, InvalidReason, ValidationFuture, ValidationOutcome,
    Warning,
};

/// PHP `DNSCheckValidation::RESERVED_DNS_TOP_LEVEL_NAMES`.
pub const RESERVED_DNS_TOP_LEVEL_NAMES: &[&str] = &[
    "test",
    "example",
    "invalid",
    "localhost",
    "local",
    "intranet",
    "internal",
    "private",
    "corp",
    "home",
    "lan",
];

/// Host selection for PHP `DNSCheckValidation`.
///
/// ```
/// use laravel_rust_email_validation_core::{DnsCheckOptions, DnsLookupStrategy};
/// assert_eq!(DnsCheckOptions::default().lookup_strategy, DnsLookupStrategy::ExactHost);
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum DnsLookupStrategy {
    /// Query only the full normalized host.
    #[default]
    ExactHost,
    /// Walk from the two-label suffix to the full host, stopping at the first successful suffix.
    ParentFirst,
}

/// Options for PHP-style DNS validation and the optional Hickory resolver.
///
/// ```
/// use laravel_rust_email_validation_core::DnsCheckOptions;
/// let options = DnsCheckOptions::default().with_max_labels(16);
/// assert_eq!(options.max_labels, 16);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DnsCheckOptions {
    /// Allow names ending in a reserved suffix, including a reserved single-label name.
    pub allow_reserved_domains: bool,
    /// Timeout per query group for the Hickory resolver.
    pub timeout: Duration,
    /// Maximum number of labels in the original or normalized host.
    pub max_labels: usize,
    /// Require an `@` separator and a nonempty local part and domain before DNS.
    pub require_at_separator: bool,
    /// Select which normalized host or suffixes to query.
    pub lookup_strategy: DnsLookupStrategy,
    /// Time budget for the entire check, including all resolver calls.
    ///
    /// Interrupts a pending async lookup with `dns-hickory` on a time-enabled Tokio runtime.
    /// On other paths the deadline is checked before and after each resolver call.
    pub overall_timeout: Duration,
    /// Maximum resolver calls per check. A+MX and AAAA count separately.
    pub max_queries: usize,
}

impl Default for DnsCheckOptions {
    fn default() -> Self {
        Self {
            allow_reserved_domains: false,
            timeout: Duration::from_secs(5),
            max_labels: 127,
            require_at_separator: true,
            lookup_strategy: DnsLookupStrategy::ExactHost,
            overall_timeout: Duration::from_secs(5),
            max_queries: 8,
        }
    }
}

impl DnsCheckOptions {
    /// Enable PHP's bare-host and parent-first lookup behavior while retaining resource limits.
    ///
    /// ```
    /// use laravel_rust_email_validation_core::{DnsCheckOptions, DnsLookupStrategy};
    /// let options = DnsCheckOptions::php_compat();
    /// assert!(!options.require_at_separator);
    /// assert_eq!(options.lookup_strategy, DnsLookupStrategy::ParentFirst);
    /// ```
    pub fn php_compat() -> Self {
        Self::default()
            .require_at_separator(false)
            .with_lookup_strategy(DnsLookupStrategy::ParentFirst)
    }

    /// Set whether to require a nonempty mailbox and host separated by `@`.
    pub fn require_at_separator(mut self, require: bool) -> Self {
        self.require_at_separator = require;
        self
    }

    /// Select exact-host DNS validation or PHP's parent-first walk.
    pub fn with_lookup_strategy(mut self, strategy: DnsLookupStrategy) -> Self {
        self.lookup_strategy = strategy;
        self
    }

    /// Set the maximum elapsed time for one DNS validation.
    pub fn with_overall_timeout(mut self, timeout: Duration) -> Self {
        self.overall_timeout = timeout;
        self
    }

    /// Set the maximum number of query groups per DNS validation.
    pub fn with_max_queries(mut self, max_queries: usize) -> Self {
        self.max_queries = max_queries;
        self
    }

    /// Configure access to the namespaces blocked by PHP `DNSCheckValidation`.
    pub fn allow_reserved_domains(mut self, allow: bool) -> Self {
        self.allow_reserved_domains = allow;
        self
    }

    /// Set the maximum duration of a Hickory resolver call.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configure the maximum depth of the DNS suffix walk.
    pub fn with_max_labels(mut self, max_labels: usize) -> Self {
        self.max_labels = max_labels;
        self
    }
}

/// Query groups used by PHP `DNSGetRecordWrapper`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum DnsQueryType {
    /// Combined A and MX lookups.
    AAndMx,
    /// Independent AAAA lookup.
    Aaaa,
}

impl DnsQueryType {
    /// Query label used by the PHP fixture oracle.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AAndMx => "A+MX",
            Self::Aaaa => "AAAA",
        }
    }
}

/// Fields relevant to PHP's `DNSRecords` checks.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DnsRecord {
    /// IPv4 address record.
    A,
    /// IPv6 address record.
    Aaaa,
    /// Mail exchange target. Empty and root targets represent Null MX.
    Mx(String),
    /// Record with a type other than A, AAAA or MX.
    Other,
    /// Malformed record with no type field.
    MissingType,
}

/// Resolver failure that maps to PHP `DNSRecords::withError`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum DnsLookupError {
    /// The configured name service could not be initialized.
    #[error("Unable to initialize the DNS resolver")]
    Configuration,
    /// A DNS query exceeded its configured deadline.
    #[error("DNS query timed out")]
    Timeout,
    /// A DNS query failed.
    #[error("DNS query failed")]
    LookupFailed,
}

/// Synchronous counterpart of PHP `DNSGetRecordWrapper`.
pub trait DnsResolver: Send + Sync {
    /// Query one ASCII host. Return an empty vector for an authoritative empty answer.
    fn lookup(&self, host: &str, query: DnsQueryType) -> Result<Vec<DnsRecord>, DnsLookupError>;
}

/// Boxed query future for the asynchronous counterpart of PHP `DNSGetRecordWrapper`.
pub type DnsLookupFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<DnsRecord>, DnsLookupError>> + Send + 'a>>;

/// Async counterpart of PHP `DNSGetRecordWrapper`.
pub trait AsyncDnsResolver: Send + Sync {
    /// Query one ASCII host. Return an empty vector for an authoritative empty answer.
    fn lookup_async<'a>(&'a self, host: &'a str, query: DnsQueryType) -> DnsLookupFuture<'a>;
}

impl<R: DnsResolver + ?Sized> DnsResolver for Arc<R> {
    fn lookup(&self, host: &str, query: DnsQueryType) -> Result<Vec<DnsRecord>, DnsLookupError> {
        (**self).lookup(host, query)
    }
}

impl<R: AsyncDnsResolver + ?Sized> AsyncDnsResolver for Arc<R> {
    fn lookup_async<'a>(&'a self, host: &'a str, query: DnsQueryType) -> DnsLookupFuture<'a> {
        (**self).lookup_async(host, query)
    }
}

/// One recorded request to the fake PHP-style DNS resolver.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DnsQuery {
    /// ASCII host passed to the resolver.
    pub host: String,
    /// Record group passed to the resolver.
    pub query_type: DnsQueryType,
}

type DnsAnswer = Result<Vec<DnsRecord>, DnsLookupError>;

/// In-memory `DNSGetRecordWrapper` for deterministic tests.
///
/// Clones share the query log. An unconfigured answer is empty.
///
/// ```
/// use laravel_rust_email_validation_core::{
///     DnsCheckValidation, EmailValidation, dns::{DnsQueryType, DnsRecord, FakeDnsResolver},
/// };
/// let mut resolver = FakeDnsResolver::default();
/// resolver.insert("example.com", DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
/// assert!(DnsCheckValidation::new(resolver).validate("user@example.com").is_valid());
/// ```
#[derive(Clone, Debug, Default)]
pub struct FakeDnsResolver {
    answers: HashMap<String, HashMap<DnsQueryType, DnsAnswer>>,
    queries: Arc<Mutex<Vec<DnsQuery>>>,
}

impl FakeDnsResolver {
    /// Install a PHP-style success or error answer for an ASCII host and query group.
    pub fn insert(
        &mut self,
        host: impl Into<String>,
        query: DnsQueryType,
        result: Result<Vec<DnsRecord>, DnsLookupError>,
    ) {
        self.answers.entry(host.into()).or_default().insert(query, result);
    }

    /// Copy the observed queries in call order.
    pub fn queries(&self) -> Vec<DnsQuery> {
        self.queries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl DnsResolver for FakeDnsResolver {
    fn lookup(&self, host: &str, query: DnsQueryType) -> DnsAnswer {
        self.queries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(DnsQuery {
                host: host.into(),
                query_type: query,
            });

        self.answers
            .get(host)
            .and_then(|zone| zone.get(&query))
            .cloned()
            .unwrap_or_else(|| Ok(Vec::new()))
    }
}

impl AsyncDnsResolver for FakeDnsResolver {
    fn lookup_async<'a>(&'a self, host: &'a str, query: DnsQueryType) -> DnsLookupFuture<'a> {
        Box::pin(async move { self.lookup(host, query) })
    }
}

/// PHP `DNSCheckValidation`, parameterized by the caller's resolver.
///
/// The default checks the exact host and requires a mailbox separator. Use
/// [`DnsCheckOptions::php_compat`] for PHP's bare-host and parent-first behavior.
/// DNS is a separate strategy from syntax validation. For an interruptible async deadline,
/// enable `dns-hickory` and use a Tokio runtime with time enabled.
///
/// ```
/// use laravel_rust_email_validation_core::{DnsCheckValidation, EmailValidation, dns::FakeDnsResolver};
/// let validation = DnsCheckValidation::new(FakeDnsResolver::default());
/// let input = format!("{}@{}", "user", "printer.local");
/// assert!(!validation.validate(&input).is_valid());
/// ```
#[derive(Clone, Debug)]
pub struct DnsCheckValidation<R> {
    resolver: R,
    options: DnsCheckOptions,
}

impl<R> DnsCheckValidation<R> {
    /// Construct PHP-style DNS validation with default policy.
    pub fn new(resolver: R) -> Self {
        Self::with_options(resolver, DnsCheckOptions::default())
    }

    /// Construct PHP-style DNS validation with explicit policy.
    pub fn with_options(resolver: R, options: DnsCheckOptions) -> Self {
        Self { resolver, options }
    }
}

impl<R: DnsResolver> EmailValidation for DnsCheckValidation<R> {
    fn validate(&self, email: &str) -> ValidationOutcome {
        let started = Instant::now();
        let host = match dns_host(email, self.options) {
            Ok(host) => host,
            Err(error) => return ValidationOutcome::invalid(error),
        };
        let mut budget = DnsBudget::new(started, self.options);
        let mut state = DnsState::default();
        for suffix in suffixes(&host, self.options.lookup_strategy) {
            if !budget.take_query() {
                return exhausted();
            }
            let a_and_mx = self.resolver.lookup(suffix, DnsQueryType::AAndMx);
            let aaaa = if a_and_mx.is_ok() {
                if !budget.take_query() {
                    return exhausted();
                }
                Some(self.resolver.lookup(suffix, DnsQueryType::Aaaa))
            } else {
                None
            };
            if budget.timed_out() {
                return exhausted();
            }
            if state.evaluate(a_and_mx, aaaa) {
                return state.finish(true);
            }
        }
        state.finish(false)
    }
}

impl<R: AsyncDnsResolver> AsyncEmailValidation for DnsCheckValidation<R> {
    fn validate_async<'a>(&'a self, email: &'a str) -> ValidationFuture<'a> {
        Box::pin(async move {
            #[cfg(feature = "dns-hickory")]
            if tokio::runtime::Handle::try_current().is_ok()
                && std::panic::catch_unwind(|| tokio::time::sleep(Duration::ZERO)).is_ok()
            {
                return tokio::time::timeout(self.options.overall_timeout, self.check_async(email))
                    .await
                    .unwrap_or_else(|_| exhausted());
            }
            self.check_async(email).await
        })
    }
}

impl<R: AsyncDnsResolver> DnsCheckValidation<R> {
    async fn check_async(&self, email: &str) -> ValidationOutcome {
        let started = Instant::now();
        let host = match dns_host(email, self.options) {
            Ok(host) => host,
            Err(error) => return ValidationOutcome::invalid(error),
        };
        let mut budget = DnsBudget::new(started, self.options);
        let mut state = DnsState::default();
        for suffix in suffixes(&host, self.options.lookup_strategy) {
            if !budget.take_query() {
                return exhausted();
            }
            let a_and_mx = self.resolver.lookup_async(suffix, DnsQueryType::AAndMx).await;
            let aaaa = if a_and_mx.is_ok() {
                if !budget.take_query() {
                    return exhausted();
                }
                Some(self.resolver.lookup_async(suffix, DnsQueryType::Aaaa).await)
            } else {
                None
            };
            if budget.timed_out() {
                return exhausted();
            }
            if state.evaluate(a_and_mx, aaaa) {
                return state.finish(true);
            }
        }
        state.finish(false)
    }
}

struct DnsBudget {
    started: Instant,
    timeout: Duration,
    remaining: usize,
}

impl DnsBudget {
    fn new(started: Instant, options: DnsCheckOptions) -> Self {
        Self {
            started,
            timeout: options.overall_timeout,
            remaining: options.max_queries,
        }
    }

    fn take_query(&mut self) -> bool {
        if self.remaining == 0 || self.timed_out() {
            return false;
        }
        self.remaining -= 1;
        true
    }

    fn timed_out(&self) -> bool {
        self.started.elapsed() >= self.timeout
    }
}

fn exhausted() -> ValidationOutcome {
    ValidationOutcome::invalid(InvalidEmail::new(InvalidReason::UnableToGetDnsRecord, ""))
}

fn dns_host(email: &str, options: DnsCheckOptions) -> Result<String, InvalidEmail> {
    // Limit preprocessing as a standalone DNS check can be used without the RFC parser.
    if email.len() > crate::ParserLimits::default().max_input_bytes {
        return Err(InvalidEmail::new(InvalidReason::InputTooLong, ""));
    }
    let raw = match email.rsplit_once('@') {
        None | Some(("", _)) if options.require_at_separator => {
            return Err(InvalidEmail::new(InvalidReason::NoLocalPart, ""));
        }
        Some((_, "")) if options.require_at_separator => {
            return Err(InvalidEmail::new(InvalidReason::NoDomainPart, ""));
        }
        Some((_, host)) => host,
        None => email,
    };
    let dot = ['.', '。', '．', '｡'];
    let host = raw.strip_suffix(dot).unwrap_or(raw);
    let blocked = || InvalidEmail::new(InvalidReason::LocalOrReservedDomain, raw);
    let invalid = || InvalidEmail::new(InvalidReason::NoDnsRecord, "");

    if host.parse::<IpAddr>().is_ok() {
        return Err(invalid());
    }

    let labels = host.split(dot);
    if !allowed_namespace(labels.clone(), options) {
        return Err(blocked());
    }
    if labels.clone().count() > options.max_labels
        || labels.clone().any(str::is_empty)
        || host.chars().any(|ch| {
            ch.is_whitespace() || ch.is_control() || get_general_category(ch) == GeneralCategory::Format
        })
    {
        return Err(invalid());
    }

    let ascii = Uts46::new()
        .to_ascii(
            host.as_bytes(),
            AsciiDenyList::EMPTY,
            Hyphens::Check,
            DnsLength::Verify,
        )
        .map_err(|_| invalid())?;
    if !allowed_namespace(ascii.split('.'), options)
        || (!options.allow_reserved_domains && (ascii == "home.arpa" || ascii.ends_with(".home.arpa")))
    {
        return Err(blocked());
    }
    if ascii.parse::<IpAddr>().is_ok()
        || ascii.split('.').count() > options.max_labels
        || !ascii
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(invalid());
    }
    Ok(ascii.into_owned())
}

fn allowed_namespace<'a>(
    mut labels: impl DoubleEndedIterator<Item = &'a str>,
    options: DnsCheckOptions,
) -> bool {
    let Some(tld) = labels.next_back() else {
        return false;
    };
    let reserved = RESERVED_DNS_TOP_LEVEL_NAMES
        .iter()
        .any(|name| tld.eq_ignore_ascii_case(name));
    if reserved {
        return options.allow_reserved_domains;
    }
    labels.next().is_some()
}

fn suffixes(host: &str, strategy: DnsLookupStrategy) -> impl Iterator<Item = &str> {
    (strategy == DnsLookupStrategy::ParentFirst)
        .then(|| host.rmatch_indices('.').skip(1))
        .into_iter()
        .flatten()
        .map(|(dot, _)| &host[dot + 1..])
        .chain(std::iter::once(host))
        .filter(|candidate| candidate.parse::<IpAddr>().is_err())
}

#[derive(Default)]
struct DnsState {
    error: Option<InvalidEmail>,
    saw_mx: bool,
    missing_mx_warning: bool,
}

impl DnsState {
    fn evaluate(&mut self, a_and_mx: DnsAnswer, aaaa: Option<DnsAnswer>) -> bool {
        let Ok(records) = a_and_mx else {
            return self.fail(InvalidReason::UnableToGetDnsRecord);
        };

        let records = records
            .into_iter()
            .chain(aaaa.and_then(Result::ok).into_iter().flatten());
        let mut usable = false;
        for record in records {
            match record {
                DnsRecord::MissingType => {
                    self.missing_mx_warning |= !self.saw_mx;
                    return self.fail(InvalidReason::NoDnsRecord);
                }
                DnsRecord::Mx(target) if target.is_empty() || target == "." || target == "0" => {
                    self.missing_mx_warning |= !self.saw_mx;
                    return self.fail(InvalidReason::DomainAcceptsNoMail);
                }
                DnsRecord::Mx(_) => {
                    self.saw_mx = true;
                    usable = true;
                }
                DnsRecord::A | DnsRecord::Aaaa => usable = true,
                DnsRecord::Other => {}
            }
        }
        usable || self.fail(InvalidReason::NoDnsRecord)
    }

    fn fail(&mut self, reason: InvalidReason) -> bool {
        self.error = Some(InvalidEmail::new(reason, ""));
        false
    }

    fn finish(self, valid: bool) -> ValidationOutcome {
        let warnings = self
            .missing_mx_warning
            .then_some(Warning::NoDnsMxRecord)
            .into_iter()
            .collect();
        ValidationOutcome::new(valid, warnings, self.error)
    }
}
