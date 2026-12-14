#[cfg(feature = "native-tsk")]
mod implementation {
    use std::{
        ffi::{c_char, c_int, c_void},
        path::Path,
        slice,
    };

    use libloading::Library;
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use zeroize::Zeroizing;

    use crate::{
        backend::{BackendError, OperationContext, SourceBackend},
        protocol::{
            BackendOperation, BackendResult, NATIVE_BRIDGE_ABI_VERSION, PROTOCOL_VERSION,
            ProgressUpdate,
        },
    };

    #[repr(C)]
    #[derive(Default)]
    struct BridgeBuffer {
        data: *mut u8,
        len: usize,
    }

    type AbiVersionFn = unsafe extern "C" fn() -> u32;
    type ExecuteFn = unsafe extern "C" fn(
        request: *const u8,
        request_len: usize,
        is_canceled: unsafe extern "C" fn(*mut c_void) -> c_int,
        progress: unsafe extern "C" fn(*const u8, usize, *mut c_void),
        context: *mut c_void,
        output: *mut BridgeBuffer,
    ) -> c_int;
    type FreeFn = unsafe extern "C" fn(buffer: BridgeBuffer);
    type VersionFn = unsafe extern "C" fn() -> *const c_char;
    type CapabilitiesFn = unsafe extern "C" fn() -> u64;
    type ExecuteSecretFn = unsafe extern "C" fn(
        request: *const u8,
        request_len: usize,
        secret: *const u8,
        secret_len: usize,
        is_canceled: unsafe extern "C" fn(*mut c_void) -> c_int,
        progress: unsafe extern "C" fn(*const u8, usize, *mut c_void),
        context: *mut c_void,
        output: *mut BridgeBuffer,
    ) -> c_int;

    const CAPABILITY_TSK_READ_ONLY: u64 = 1 << 0;
    const CAPABILITY_BITLOCKER_RECOVERY_PASSWORD: u64 = 1 << 1;

    pub struct NativeBridge {
        _library: Library,
        execute_fn: ExecuteFn,
        free_fn: FreeFn,
        tsk_version_fn: VersionFn,
        capabilities: u64,
        execute_secret_fn: Option<ExecuteSecretFn>,
    }

    #[derive(Serialize)]
    struct BridgeRequest<'a> {
        protocol: &'static str,
        bridge_abi: u32,
        operation: &'a BackendOperation,
    }

    #[derive(Deserialize)]
    struct BridgeResponse {
        #[serde(default)]
        result: Option<BackendResult>,
        #[serde(default)]
        error: Option<BridgeError>,
    }

    #[derive(Deserialize)]
    struct BridgeError {
        code: String,
        message: String,
        #[serde(default)]
        recoverable: bool,
        #[serde(default)]
        details: Value,
    }

    struct CallbackContext<'a> {
        context: &'a OperationContext,
    }

    impl NativeBridge {
        pub fn load_from_env() -> Result<Option<Self>, BackendError> {
            let Some(path) = std::env::var_os("MARTYRDOM_TSK_BRIDGE_PATH") else {
                return Ok(None);
            };
            Self::load(Path::new(&path)).map(Some)
        }

        pub fn load(path: &Path) -> Result<Self, BackendError> {
            let library = unsafe { Library::new(path) }.map_err(|error| {
                BackendError::new(
                    "NATIVE_BRIDGE_LOAD_FAILED",
                    format!("could not load {}: {error}", path.display()),
                )
            })?;
            let abi_version_fn: AbiVersionFn = unsafe {
                *library
                    .get(b"pm_tsk_bridge_abi_version\0")
                    .map_err(|error| missing_symbol("pm_tsk_bridge_abi_version", error))?
            };
            let execute_fn: ExecuteFn = unsafe {
                *library
                    .get(b"pm_tsk_execute_json\0")
                    .map_err(|error| missing_symbol("pm_tsk_execute_json", error))?
            };
            let free_fn: FreeFn = unsafe {
                *library
                    .get(b"pm_tsk_free_buffer\0")
                    .map_err(|error| missing_symbol("pm_tsk_free_buffer", error))?
            };
            let tsk_version_fn: VersionFn = unsafe {
                *library
                    .get(b"pm_tsk_version\0")
                    .map_err(|error| missing_symbol("pm_tsk_version", error))?
            };
            let capabilities_fn = unsafe {
                library
                    .get::<CapabilitiesFn>(b"pm_tsk_bridge_capabilities\0")
                    .ok()
                    .map(|symbol| *symbol)
            };
            let execute_secret_fn = unsafe {
                library
                    .get::<ExecuteSecretFn>(b"pm_tsk_execute_json_with_secret\0")
                    .ok()
                    .map(|symbol| *symbol)
            };
            let observed = unsafe { abi_version_fn() };
            if observed != NATIVE_BRIDGE_ABI_VERSION {
                return Err(BackendError::new(
                    "NATIVE_BRIDGE_ABI_MISMATCH",
                    format!(
                        "native bridge ABI {observed} is incompatible with required ABI {NATIVE_BRIDGE_ABI_VERSION}"
                    ),
                ));
            }
            Ok(Self {
                _library: library,
                execute_fn,
                free_fn,
                tsk_version_fn,
                capabilities: capabilities_fn
                    .map(|function| unsafe { function() })
                    .unwrap_or(CAPABILITY_TSK_READ_ONLY),
                execute_secret_fn,
            })
        }

        pub fn source_available(&self) -> bool {
            self.capabilities & CAPABILITY_TSK_READ_ONLY != 0
        }

        pub fn bitlocker_available(&self) -> bool {
            self.capabilities & CAPABILITY_BITLOCKER_RECOVERY_PASSWORD != 0
                && self.execute_secret_fn.is_some()
        }

        pub fn tsk_version(&self) -> Option<String> {
            let pointer = unsafe { (self.tsk_version_fn)() };
            if pointer.is_null() {
                return None;
            }
            let value = unsafe { std::ffi::CStr::from_ptr(pointer) };
            value.to_str().ok().map(str::to_owned)
        }
    }

    impl SourceBackend for NativeBridge {
        fn execute(
            &mut self,
            operation: BackendOperation,
            context: &OperationContext,
        ) -> Result<BackendResult, BackendError> {
            context.check_canceled()?;
            let request = serde_json::to_vec(&BridgeRequest {
                protocol: PROTOCOL_VERSION,
                bridge_abi: NATIVE_BRIDGE_ABI_VERSION,
                operation: &operation,
            })
            .map_err(|error| {
                BackendError::new(
                    "NATIVE_BRIDGE_REQUEST_FAILED",
                    format!("could not serialize native bridge request: {error}"),
                )
            })?;
            let secret = match &operation {
                BackendOperation::UnlockBitlocker {
                    recovery_password, ..
                } => Some(recovery_password.expose().as_bytes()),
                _ => None,
            };
            let mut output = BridgeBuffer::default();
            let mut callback_context = CallbackContext { context };
            let status = if let Some(secret) = secret {
                if !self.bitlocker_available() {
                    return Err(BackendError::new(
                        "BITLOCKER_UNAVAILABLE",
                        "native bridge was not built with libbde recovery-password support",
                    )
                    .recoverable(true));
                }
                let execute = self.execute_secret_fn.expect("capability checked");
                unsafe {
                    execute(
                        request.as_ptr(),
                        request.len(),
                        secret.as_ptr(),
                        secret.len(),
                        is_canceled_callback,
                        progress_callback,
                        (&mut callback_context as *mut CallbackContext<'_>).cast(),
                        &mut output,
                    )
                }
            } else {
                unsafe {
                    (self.execute_fn)(
                        request.as_ptr(),
                        request.len(),
                        is_canceled_callback,
                        progress_callback,
                        (&mut callback_context as *mut CallbackContext<'_>).cast(),
                        &mut output,
                    )
                }
            };
            let bytes = Zeroizing::new(if output.data.is_null() || output.len == 0 {
                Vec::new()
            } else {
                unsafe { slice::from_raw_parts(output.data, output.len).to_vec() }
            });
            if !output.data.is_null() {
                unsafe { (self.free_fn)(output) };
            }
            if let Some(secret) = secret {
                if bytes.windows(secret.len()).any(|window| window == secret) {
                    return Err(BackendError::new(
                        "NATIVE_BRIDGE_SECRET_REFLECTION",
                        "native bridge response reflected BitLocker recovery material",
                    ));
                }
            }
            if bytes.is_empty() {
                return Err(BackendError::new(
                    "NATIVE_BRIDGE_EMPTY_RESPONSE",
                    format!("native bridge returned status {status} without a response"),
                ));
            }
            let response: BridgeResponse = serde_json::from_slice(&bytes).map_err(|error| {
                BackendError::new(
                    "NATIVE_BRIDGE_INVALID_RESPONSE",
                    format!("native bridge returned invalid JSON: {error}"),
                )
            })?;
            if let Some(error) = response.error {
                return Err(BackendError {
                    code: error.code,
                    message: error.message,
                    recoverable: error.recoverable,
                    details: error.details,
                });
            }
            if status != 0 {
                return Err(BackendError::new(
                    "NATIVE_BRIDGE_FAILURE",
                    format!("native bridge returned status {status}"),
                ));
            }
            let mut result = response.result.ok_or_else(|| {
                BackendError::new(
                    "NATIVE_BRIDGE_INVALID_RESPONSE",
                    "native bridge response contained neither result nor error",
                )
            })?;
            if let BackendResult::Capabilities(capabilities) = &mut result {
                capabilities.supports_bitlocker_recovery_password = self.bitlocker_available();
                capabilities.bitlocker_random_access_only = true;
                capabilities
                    .read_only
                    .decrypted_volume_is_never_materialized = true;
            }
            Ok(result)
        }
    }

    unsafe extern "C" fn is_canceled_callback(context: *mut c_void) -> c_int {
        let context = unsafe { &*(context.cast::<CallbackContext<'static>>()) };
        i32::from(context.context.is_canceled())
    }

    unsafe extern "C" fn progress_callback(json: *const u8, len: usize, context: *mut c_void) {
        if json.is_null() || len == 0 {
            return;
        }
        let context = unsafe { &*(context.cast::<CallbackContext<'static>>()) };
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        if let Ok(progress) = serde_json::from_slice::<ProgressUpdate>(bytes) {
            context.context.progress(progress);
        }
    }

    fn missing_symbol(name: &str, error: libloading::Error) -> BackendError {
        BackendError::new(
            "NATIVE_BRIDGE_SYMBOL_MISSING",
            format!("native bridge is missing {name}: {error}"),
        )
    }

    pub use NativeBridge as ExportedNativeBridge;
}

#[cfg(feature = "native-tsk")]
pub use implementation::ExportedNativeBridge as NativeBridge;

#[cfg(not(feature = "native-tsk"))]
pub struct NativeBridge;

#[cfg(not(feature = "native-tsk"))]
impl NativeBridge {
    pub fn load_from_env() -> Result<Option<Self>, crate::backend::BackendError> {
        Ok(None)
    }
}
