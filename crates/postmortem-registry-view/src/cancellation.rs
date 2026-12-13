use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Cheap cooperative cancellation shared by API requests, evidence providers,
/// parsers, and searches.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Fail the current operation if cooperative cancellation was requested.
    pub fn check(&self) -> crate::Result<()> {
        if self.is_cancelled() {
            Err(crate::RegistryError::Cancelled)
        } else {
            Ok(())
        }
    }
}
