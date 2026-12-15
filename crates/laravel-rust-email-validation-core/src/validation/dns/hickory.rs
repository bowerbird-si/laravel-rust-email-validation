//! Optional network implementation of the PHP-style DNS resolver interface.

use std::time::Duration;

use hickory_resolver::{
    TokioResolver,
    config::ResolveHosts,
    net::{DnsError, NetError, NoRecords},
    proto::{
        op::ResponseCode,
        rr::{Name, RData, RecordType},
    },
};

use super::{AsyncDnsResolver, DnsCheckOptions, DnsLookupError, DnsLookupFuture, DnsQueryType, DnsRecord};

/// Tokio-based counterpart of PHP `DNSGetRecordWrapper`.
///
/// Construct using trusted system DNS settings and call it from a Tokio runtime with
/// networking and time enabled. Each lookup uses an absolute DNS name and a deadline.
///
/// ```no_run
/// use std::time::Duration;
/// use laravel_rust_email_validation_core::{
///     AsyncEmailValidation, DnsCheckOptions, DnsCheckValidation, HickoryDnsResolver,
///     dns::DnsLookupError,
/// };
///
/// async fn check(input: &str) -> Result<bool, DnsLookupError> {
///     let options = DnsCheckOptions::default().with_timeout(Duration::from_secs(2));
///     let resolver = HickoryDnsResolver::from_system(options)?;
///     let validation = DnsCheckValidation::with_options(resolver, options);
///     Ok(validation.validate_async(input).await.is_valid())
/// }
/// ```
pub struct HickoryDnsResolver {
    resolver: TokioResolver,
    timeout: Duration,
}

impl HickoryDnsResolver {
    /// Load system resolver settings for PHP-style DNS validation.
    pub fn from_system(options: DnsCheckOptions) -> Result<Self, DnsLookupError> {
        let mut builder = TokioResolver::builder_tokio().map_err(|_| DnsLookupError::Configuration)?;
        builder.options_mut().timeout = options.timeout;
        builder.options_mut().use_hosts_file = ResolveHosts::Never;

        Ok(Self {
            resolver: builder.build().map_err(|_| DnsLookupError::Configuration)?,
            timeout: options.timeout,
        })
    }

    async fn lookup_type(
        &self,
        name: Name,
        record_type: RecordType,
    ) -> Result<Vec<DnsRecord>, DnsLookupError> {
        match self.resolver.lookup(name, record_type).await {
            Ok(result) => Ok(result
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(_) if record_type == RecordType::A => Some(DnsRecord::A),
                    RData::AAAA(_) if record_type == RecordType::AAAA => Some(DnsRecord::Aaaa),
                    RData::MX(mx) if record_type == RecordType::MX => {
                        Some(DnsRecord::Mx(mx.exchange.to_ascii()))
                    }
                    _ => None,
                })
                .collect()),
            Err(NetError::Dns(DnsError::NoRecordsFound(NoRecords {
                response_code: ResponseCode::NXDomain | ResponseCode::NoError,
                ..
            }))) => Ok(Vec::new()),
            Err(_) => Err(DnsLookupError::LookupFailed),
        }
    }
}

impl AsyncDnsResolver for HickoryDnsResolver {
    fn lookup_async<'a>(&'a self, host: &'a str, query: DnsQueryType) -> DnsLookupFuture<'a> {
        Box::pin(async move {
            let mut name = Name::from_ascii(host).map_err(|_| DnsLookupError::LookupFailed)?;
            name.set_fqdn(true);
            tokio::time::timeout(self.timeout, async {
                match query {
                    DnsQueryType::AAndMx => {
                        let mut records = self.lookup_type(name.clone(), RecordType::A).await?;
                        records.extend(self.lookup_type(name, RecordType::MX).await?);
                        Ok(records)
                    }
                    DnsQueryType::Aaaa => self.lookup_type(name, RecordType::AAAA).await,
                }
            })
            .await
            .map_err(|_| DnsLookupError::Timeout)?
        })
    }
}
