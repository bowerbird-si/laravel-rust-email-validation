//! Per-application counterpart of Laravel's fake DNS lookups for the email rule.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use laravel::{config::app::Environment, context::Context};

use crate::{
    AsyncDnsResolver, DnsLookupError, DnsLookupFuture, DnsQuery, DnsQueryType, DnsRecord, DnsResolver,
    EmailValidationService, FakeDnsResolver,
};

#[derive(Default)]
pub(crate) struct FakeResolver(Mutex<FakeDnsResolver>);

impl FakeResolver {
    fn lock(&self) -> MutexGuard<'_, FakeDnsResolver> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl AsyncDnsResolver for FakeResolver {
    fn lookup_async<'a>(&'a self, host: &'a str, query: DnsQueryType) -> DnsLookupFuture<'a> {
        Box::pin(async move { self.lock().lookup(host, query) })
    }
}

/// A scoped equivalent of Laravel's fake DNS lookups for `email:dns`.
///
/// Each installation starts with empty answers and query history. Dropping the active
/// handle restores the application's normal resolver policy.
///
/// ```no_run
/// use laravel_rust_email_validation::testing;
/// # async fn configure_dns() -> laravel::Result<()> {
/// let fake = testing::fake().await?;
/// fake.allow_mx("example.com", "mail.example.com");
/// # Ok(())
/// # }
/// ```
#[must_use = "the fake is only installed while its handle is alive"]
pub struct EmailValidationFake {
    service: EmailValidationService,
    generation: u64,
    resolver: Arc<FakeResolver>,
}

impl EmailValidationFake {
    /// Answer the Egulias A/MX query with a mail exchange.
    pub fn allow_mx(&self, host: impl Into<String>, target: impl Into<String>) {
        self.insert(host, DnsQueryType::AAndMx, Ok(vec![DnsRecord::Mx(target.into())]));
    }

    /// Answer the Egulias A/MX query with an IPv4 address record.
    pub fn allow_a(&self, host: impl Into<String>) {
        self.insert(host, DnsQueryType::AAndMx, Ok(vec![DnsRecord::A]));
    }

    /// Answer the Egulias AAAA query with an IPv6 address record.
    pub fn allow_aaaa(&self, host: impl Into<String>) {
        self.insert(host, DnsQueryType::Aaaa, Ok(vec![DnsRecord::Aaaa]));
    }

    /// Answer the Egulias A/MX query with a Null MX.
    pub fn null_mx(&self, host: impl Into<String>) {
        self.allow_mx(host, ".");
    }

    /// Return empty answers to both Egulias query groups for a host.
    pub fn empty(&self, host: impl Into<String>) {
        let host = host.into();
        let mut resolver = self.resolver.lock();
        resolver.insert(host.clone(), DnsQueryType::AAndMx, Ok(Vec::new()));
        resolver.insert(host, DnsQueryType::Aaaa, Ok(Vec::new()));
    }

    /// Fail both Egulias query groups for a host.
    pub fn fail_lookup(&self, host: impl Into<String>) {
        let host = host.into();
        let mut resolver = self.resolver.lock();
        resolver.insert(
            host.clone(),
            DnsQueryType::AAndMx,
            Err(DnsLookupError::LookupFailed),
        );
        resolver.insert(host, DnsQueryType::Aaaa, Err(DnsLookupError::LookupFailed));
    }

    /// Replace the answer for a host and Egulias query group.
    pub fn insert(
        &self,
        host: impl Into<String>,
        query_type: DnsQueryType,
        result: Result<Vec<DnsRecord>, DnsLookupError>,
    ) {
        self.resolver.lock().insert(host, query_type, result);
    }

    /// Copy the Egulias query history in call order.
    pub fn queries(&self) -> Vec<DnsQuery> {
        self.resolver.lock().queries()
    }

    /// Assert that the Egulias DNS check queried the given host.
    ///
    /// # Panics
    ///
    /// Panics if there is no query for the host.
    pub fn assert_queried(&self, host: &str) {
        assert!(
            self.queries().iter().any(|query| query.host == host),
            "expected a query for {host}"
        );
    }

    /// Assert that the Egulias DNS check left the given host unqueried.
    ///
    /// # Panics
    ///
    /// Panics if there is a query for the host.
    pub fn assert_not_queried(&self, host: &str) {
        assert!(
            !self.queries().iter().any(|query| query.host == host),
            "unexpected query for {host}"
        );
    }

    /// Assert that the Egulias DNS check made no queries.
    ///
    /// # Panics
    ///
    /// Panics if there is any recorded query.
    pub fn assert_no_queries(&self) {
        assert!(self.queries().is_empty(), "expected no DNS queries");
    }

    /// Copy the configured Egulias answers for use outside the container, sharing the query log.
    pub fn resolver(&self) -> FakeDnsResolver {
        self.resolver.lock().clone()
    }
}

impl Drop for EmailValidationFake {
    fn drop(&mut self) {
        self.service.remove_fake(self.generation);
    }
}

/// Install fresh fake DNS answers for Laravel's email rule in the current testing application.
///
/// # Errors
///
/// Returns an error outside a testing application or when the provider is missing.
pub async fn fake() -> laravel::Result<EmailValidationFake> {
    if Context::current().is_none() || !matches!(laravel::config().app.env, Environment::Testing) {
        return Err(laravel::abort_with(
            500,
            "The email validation fake requires APP_ENV=testing.",
        ));
    }
    let service = (*laravel::resolve::<EmailValidationService>().await?).clone();
    let resolver = Arc::new(FakeResolver::default());
    let generation = service.install_fake(resolver.clone());
    Ok(EmailValidationFake {
        service,
        generation,
        resolver,
    })
}
