use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use serde_json::{Value, json};
use thiserror::Error;

use crate::protocol::{BackendOperation, BackendResult, ProgressUpdate};

pub type ProgressSink = Arc<dyn Fn(ProgressUpdate) + Send + Sync + 'static>;

#[derive(Clone)]
pub struct OperationContext {
    canceled: Arc<AtomicBool>,
    progress: ProgressSink,
}

impl OperationContext {
    pub fn new(canceled: Arc<AtomicBool>, progress: ProgressSink) -> Self {
        Self { canceled, progress }
    }

    pub fn is_canceled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }

    pub fn check_canceled(&self) -> Result<(), BackendError> {
        if self.is_canceled() {
            Err(BackendError::canceled())
        } else {
            Ok(())
        }
    }

    pub fn progress(&self, update: ProgressUpdate) {
        (self.progress)(update);
    }
}

pub trait SourceBackend: Send {
    fn execute(
        &mut self,
        operation: BackendOperation,
        context: &OperationContext,
    ) -> Result<BackendResult, BackendError>;
}

#[derive(Debug, Error)]
#[error("{message}")]
pub struct BackendError {
    pub code: String,
    pub message: String,
    pub recoverable: bool,
    pub details: Value,
}

impl BackendError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            recoverable: false,
            details: Value::Null,
        }
    }

    pub fn recoverable(mut self, recoverable: bool) -> Self {
        self.recoverable = recoverable;
        self
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    pub fn canceled() -> Self {
        Self::new("CANCELED", "operation was canceled").recoverable(true)
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("INVALID_REQUEST", message).recoverable(true)
    }

    pub fn io(action: &str, error: std::io::Error) -> Self {
        Self::new("IO_ERROR", format!("{action}: {error}"))
            .recoverable(true)
            .with_details(json!({"os_error": error.raw_os_error()}))
    }
}
