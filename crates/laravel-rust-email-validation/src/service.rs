#[cfg(feature = "dns-hickory")]
use std::sync::OnceLock;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::testing::FakeResolver;
use crate::{AsyncDnsResolver, DnsCheckOptions, EmailValidationConfig};

type Resolver = Arc<dyn AsyncDnsResolver>;

/// Application singleton backing Laravel's `email` rule.
///
/// ```no_run
/// use laravel_rust_email_validation::EmailValidationService;
/// # async fn read_settings() -> laravel::Result<()> {
/// let service = laravel::resolve::<EmailValidationService>().await?;
/// let timeout = service.config().dns_options().timeout;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct EmailValidationService {
    inner: Arc<ServiceState>,
}

struct ServiceState {
    config: EmailValidationConfig,
    #[cfg(feature = "dns-hickory")]
    testing: bool,
    #[cfg(feature = "dns-hickory")]
    resolver: OnceLock<Option<Resolver>>,
    fake: Mutex<FakeSlot>,
}

#[derive(Default)]
struct FakeSlot {
    generation: u64,
    resolver: Option<Arc<FakeResolver>>,
}

impl EmailValidationService {
    pub(crate) fn new(config: EmailValidationConfig, _testing: bool) -> Self {
        Self {
            inner: Arc::new(ServiceState {
                config,
                #[cfg(feature = "dns-hickory")]
                testing: _testing,
                #[cfg(feature = "dns-hickory")]
                resolver: OnceLock::new(),
                fake: Mutex::default(),
            }),
        }
    }

    /// Read the application settings used by Laravel's email rule.
    pub fn config(&self) -> &EmailValidationConfig {
        &self.inner.config
    }

    pub(crate) fn resolver(&self, _options: DnsCheckOptions) -> Option<Resolver> {
        if let Some(fake) = self.fake_slot().resolver.clone() {
            return Some(fake);
        }
        #[cfg(feature = "dns-hickory")]
        if !self.inner.testing {
            let from_system = || {
                crate::HickoryDnsResolver::from_system(_options)
                    .ok()
                    .map(|resolver| Arc::new(resolver) as Resolver)
            };
            if _options.timeout != self.config().dns_options().timeout {
                return from_system();
            }
            return self.inner.resolver.get_or_init(from_system).clone();
        }
        None
    }

    pub(crate) fn install_fake(&self, resolver: Arc<FakeResolver>) -> u64 {
        let mut slot = self.fake_slot();
        slot.generation += 1;
        slot.resolver = Some(resolver);
        slot.generation
    }

    pub(crate) fn remove_fake(&self, generation: u64) {
        let mut slot = self.fake_slot();
        if slot.generation == generation {
            slot.resolver = None;
        }
    }

    fn fake_slot(&self) -> MutexGuard<'_, FakeSlot> {
        self.inner.fake.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
