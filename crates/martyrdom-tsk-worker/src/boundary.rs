use crate::{
    backend::{BackendError, OperationContext, SourceBackend},
    fixture::{FixtureBackend, all_formats},
    native::NativeBridge,
    protocol::{
        BackendOperation, BackendResult, FormatCapability, MAX_ENUMERATE_LIMIT, MAX_READ_BYTES,
        ProbeResult, ReadOnlyGuarantees, SourceKind, WorkerCapabilities, WorkerWarning,
    },
    source::inspect_source,
};

pub struct BoundaryBackend {
    fixture: FixtureBackend,
    #[cfg(feature = "native-tsk")]
    native: Option<NativeBridge>,
    native_load_error: Option<String>,
}

impl BoundaryBackend {
    pub fn new() -> Self {
        #[cfg(feature = "native-tsk")]
        {
            match NativeBridge::load_from_env() {
                Ok(native) => Self {
                    fixture: FixtureBackend::default(),
                    native,
                    native_load_error: None,
                },
                Err(error) => Self {
                    fixture: FixtureBackend::default(),
                    native: None,
                    native_load_error: Some(format!("{}: {}", error.code, error.message)),
                },
            }
        }
        #[cfg(not(feature = "native-tsk"))]
        {
            let _ = NativeBridge::load_from_env();
            Self {
                fixture: FixtureBackend::default(),
                native_load_error: None,
            }
        }
    }

    fn fallback_capabilities(&self) -> WorkerCapabilities {
        let mut notes = vec![
            "metadata-only format probing is available; image open/enumeration requires the native-tsk feature and a compatible bridge library".into(),
            "synthetic sources with kind=fixture are supported for deterministic protocol tests".into(),
        ];
        if let Some(error) = &self.native_load_error {
            notes.push(format!("native bridge load failed: {error}"));
        }
        WorkerCapabilities {
            protocol: crate::protocol::PROTOCOL_VERSION.into(),
            worker_version: env!("CARGO_PKG_VERSION").into(),
            backend: "metadata-probe".into(),
            backend_available: false,
            native_tsk_version: None,
            formats: all_formats()
                .into_iter()
                .map(|format| FormatCapability {
                    format,
                    probe: true,
                    open: false,
                    enumerate: false,
                    read: false,
                    detail: Some("extension/hint probe only without native bridge".into()),
                })
                .collect(),
            supports_volume_systems: false,
            supports_filesystems: false,
            supports_deleted_entries: false,
            supports_unallocated_ranges: false,
            supports_device_sources: false,
            supports_bitlocker_recovery_password: false,
            bitlocker_random_access_only: true,
            max_read_bytes: MAX_READ_BYTES,
            max_enumerate_rows: MAX_ENUMERATE_LIMIT,
            read_only: ReadOnlyGuarantees {
                worker_never_requests_write_access: true,
                no_evidence_output_paths: true,
                source_identity_rechecked_on_open: true,
                source_identity_rechecked_on_read: true,
                native_bridge_must_open_read_only: true,
                decrypted_volume_is_never_materialized: true,
            },
            notes,
        }
    }

    fn validate_operation(operation: &BackendOperation) -> Result<(), BackendError> {
        match operation {
            BackendOperation::Enumerate { limit, .. }
                if *limit == 0 || *limit > MAX_ENUMERATE_LIMIT =>
            {
                Err(BackendError::invalid(format!(
                    "enumeration limit must be between 1 and {MAX_ENUMERATE_LIMIT}"
                )))
            }
            BackendOperation::Read { length, .. } if *length == 0 || *length > MAX_READ_BYTES => {
                Err(BackendError::invalid(format!(
                    "read length must be between 1 and {MAX_READ_BYTES} bytes"
                )))
            }
            _ => Ok(()),
        }
    }

    #[cfg(feature = "native-tsk")]
    fn execute_native(
        &mut self,
        operation: BackendOperation,
        context: &OperationContext,
    ) -> Result<BackendResult, BackendError> {
        let native = self.native.as_mut().ok_or_else(native_unavailable)?;
        if !native.source_available() {
            return Err(native_unavailable());
        }
        native.execute(operation, context)
    }

    #[cfg(not(feature = "native-tsk"))]
    fn execute_native(
        &mut self,
        _operation: BackendOperation,
        _context: &OperationContext,
    ) -> Result<BackendResult, BackendError> {
        Err(native_unavailable())
    }
}

impl Default for BoundaryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SourceBackend for BoundaryBackend {
    fn execute(
        &mut self,
        mut operation: BackendOperation,
        context: &OperationContext,
    ) -> Result<BackendResult, BackendError> {
        Self::validate_operation(&operation)?;
        match &mut operation {
            BackendOperation::Capabilities => {
                #[cfg(feature = "native-tsk")]
                if self
                    .native
                    .as_ref()
                    .is_some_and(NativeBridge::source_available)
                {
                    return self.execute_native(operation, context);
                }
                Ok(BackendResult::Capabilities(self.fallback_capabilities()))
            }
            BackendOperation::Probe { source } if source.kind == SourceKind::Fixture => {
                self.fixture.execute(operation, context)
            }
            BackendOperation::Open { source } if source.kind == SourceKind::Fixture => {
                self.fixture.execute(operation, context)
            }
            BackendOperation::Probe { source } => {
                #[cfg(feature = "native-tsk")]
                if self
                    .native
                    .as_ref()
                    .is_some_and(NativeBridge::source_available)
                {
                    return self.execute_native(operation, context);
                }
                let (identity, format, confidence, mut warnings) = inspect_source(source)?;
                warnings.push(WorkerWarning {
                    code: "NATIVE_TSK_UNAVAILABLE".into(),
                    message: "format signature validation and filesystem enumeration require a compatible native TSK bridge".into(),
                    details: serde_json::Value::Null,
                });
                Ok(BackendResult::Probe(ProbeResult {
                    detected_format: format,
                    confidence,
                    identity,
                    open_supported: false,
                    required_segments: source
                        .segments
                        .iter()
                        .map(|segment| segment.path.clone())
                        .collect(),
                    warnings,
                }))
            }
            BackendOperation::Open { .. } => {
                let result = self.execute_native(operation, context)?;
                match result {
                    BackendResult::Open(mut opened) => {
                        opened.handle = format!("native:{}", opened.handle);
                        Ok(BackendResult::Open(opened))
                    }
                    other => Err(BackendError::new(
                        "NATIVE_BRIDGE_INVALID_RESPONSE",
                        format!("native open returned unexpected result {other:?}"),
                    )),
                }
            }
            BackendOperation::UnlockBitlocker { handle, .. } => {
                let Some(native_handle) = handle.strip_prefix("native:") else {
                    return Err(BackendError::new(
                        "UNKNOWN_HANDLE",
                        format!("unknown source handle {handle}"),
                    )
                    .recoverable(true));
                };
                *handle = native_handle.to_owned();
                let result = self.execute_native(operation, context)?;
                match result {
                    BackendResult::Unlocked(mut unlocked) => {
                        unlocked.handle = format!("native:{}", unlocked.handle);
                        Ok(BackendResult::Unlocked(unlocked))
                    }
                    other => Err(BackendError::new(
                        "NATIVE_BRIDGE_INVALID_RESPONSE",
                        format!("native BitLocker unlock returned unexpected result {other:?}"),
                    )),
                }
            }
            BackendOperation::Enumerate { handle, .. }
            | BackendOperation::Read { handle, .. }
            | BackendOperation::Close { handle } => {
                if handle.starts_with("fixture:") {
                    return self.fixture.execute(operation, context);
                }
                let Some(native_handle) = handle.strip_prefix("native:") else {
                    return Err(BackendError::new(
                        "UNKNOWN_HANDLE",
                        format!("unknown source handle {handle}"),
                    )
                    .recoverable(true));
                };
                *handle = native_handle.to_owned();
                let result = self.execute_native(operation, context)?;
                match result {
                    BackendResult::Closed { handle } => Ok(BackendResult::Closed {
                        handle: format!("native:{handle}"),
                    }),
                    other => Ok(other),
                }
            }
        }
    }
}

fn native_unavailable() -> BackendError {
    BackendError::new(
        "NATIVE_TSK_UNAVAILABLE",
        "image open/enumeration is unavailable: build with --features native-tsk and set MARTYRDOM_TSK_BRIDGE_PATH",
    )
    .recoverable(true)
}
