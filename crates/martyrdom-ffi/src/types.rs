use std::{
    ffi::{CStr, CString, c_char, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

use martyrdom_api::{
    AppError, NativeCore,
    native::{NativeEventStream, NativeEventSubscription},
};
use martyrdom_registry_view::CancellationToken as RegistryCancellationToken;
use martyrdom_workbench::{
    WorkbenchError, WorkbenchErrorKind, investigation::InvestigationSnapshot,
    session_ipc::SessionClient,
};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, Zeroizing};

pub const MARTYRDOM_ABI_VERSION: u32 = 1;
pub const MARTYRDOM_CAP_COORDINATOR: u64 = 1 << 0;
pub const MARTYRDOM_CAP_SECRETS: u64 = 1 << 1;
pub const MARTYRDOM_CAP_EVENTS: u64 = 1 << 2;
pub const MARTYRDOM_CAP_REGISTRY: u64 = 1 << 3;
pub const MARTYRDOM_CAP_ACCOUNTS: u64 = 1 << 4;
pub const MARTYRDOM_CAP_WORKBENCH: u64 = 1 << 5;
pub const MARTYRDOM_CAP_LIVE_SESSION: u64 = 1 << 6;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MartyrdomStatus {
    Ok = 0,
    InvalidArgument = 1,
    NotFound = 2,
    BadRequest = 3,
    Conflict = 4,
    RangeNotSatisfiable = 5,
    PayloadTooLarge = 6,
    Unavailable = 7,
    Canceled = 8,
    Io = 9,
    Sqlite = 10,
    DuckDb = 11,
    Json = 12,
    Task = 13,
    Internal = 14,
    Panic = 15,
    Forbidden = 16,
}

impl MartyrdomStatus {
    pub const fn name_cstr(self) -> &'static CStr {
        match self {
            Self::Ok => c"ok",
            Self::InvalidArgument => c"invalid_argument",
            Self::NotFound => c"not_found",
            Self::BadRequest => c"bad_request",
            Self::Conflict => c"conflict",
            Self::RangeNotSatisfiable => c"range_not_satisfiable",
            Self::PayloadTooLarge => c"payload_too_large",
            Self::Unavailable => c"unavailable",
            Self::Canceled => c"canceled",
            Self::Io => c"io",
            Self::Sqlite => c"sqlite",
            Self::DuckDb => c"duckdb",
            Self::Json => c"json",
            Self::Task => c"task",
            Self::Internal => c"internal",
            Self::Panic => c"panic",
            Self::Forbidden => c"forbidden",
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MartyrdomSecretKind {
    Password = 0,
    RecoveryPassword = 1,
    RawKeyHex = 2,
    Text = 3,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MartyrdomSafePreviewKind {
    ImageRgba = 0,
    HtmlSource = 1,
}

#[repr(C)]
pub struct MartyrdomBuffer {
    pub data: *mut u8,
    pub len: usize,
    pub capacity: usize,
}

impl Default for MartyrdomBuffer {
    fn default() -> Self {
        Self::empty()
    }
}

impl MartyrdomBuffer {
    pub const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        }
    }

    pub fn from_bytes(mut bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        let capacity = bytes.capacity();
        let data = if capacity == 0 {
            ptr::null_mut()
        } else {
            let p = bytes.as_mut_ptr();
            std::mem::forget(bytes);
            p
        };
        Self {
            data,
            len,
            capacity,
        }
    }

    pub fn from_utf8(s: String) -> Self {
        let mut bytes = s.into_bytes();
        let len = bytes.len();
        bytes.push(0);
        let capacity = bytes.capacity();
        let data = bytes.as_mut_ptr();
        std::mem::forget(bytes);
        Self {
            data,
            len,
            capacity,
        }
    }

    pub fn from_zeroizing_utf8_bytes(mut bytes: Zeroizing<Vec<u8>>) -> Self {
        let mut raw = std::mem::take(&mut *bytes);
        let len = raw.len();
        raw.push(0);
        let capacity = raw.capacity();
        let data = raw.as_mut_ptr();
        std::mem::forget(raw);
        Self {
            data,
            len,
            capacity,
        }
    }

    /// Safety: must only be called with a buffer produced by `MartyrdomBuffer`.
    pub unsafe fn free(self) {
        if !self.data.is_null() && self.capacity > 0 {
            let _ = unsafe { Vec::from_raw_parts(self.data, self.len, self.capacity) };
        }
    }
}

#[repr(C)]
pub struct MartyrdomSecretBuffer {
    pub data: *mut u8,
    pub len: usize,
    pub capacity: usize,
}

impl Default for MartyrdomSecretBuffer {
    fn default() -> Self {
        Self::empty()
    }
}

impl MartyrdomSecretBuffer {
    pub const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        }
    }

    pub fn from_utf8(s: String) -> Self {
        let mut bytes = s.into_bytes();
        let len = bytes.len();
        bytes.push(0);
        let capacity = bytes.capacity();
        let data = bytes.as_mut_ptr();
        std::mem::forget(bytes);
        Self {
            data,
            len,
            capacity,
        }
    }

    pub fn from_zeroizing_utf8_bytes(mut bytes: Zeroizing<Vec<u8>>) -> Self {
        let mut raw = std::mem::take(&mut *bytes);
        let len = raw.len();
        raw.push(0);
        let capacity = raw.capacity();
        let data = raw.as_mut_ptr();
        std::mem::forget(raw);
        Self {
            data,
            len,
            capacity,
        }
    }

    /// Safety: must only be called with a buffer produced by `MartyrdomSecretBuffer`.
    pub unsafe fn free_zeroizing(self) {
        if !self.data.is_null() && self.capacity > 0 {
            // Wipe the entire backing allocation, including trailing NUL and spare bytes.
            let backing = unsafe { slice::from_raw_parts_mut(self.data, self.capacity) };
            backing.zeroize();
            let _ = unsafe { Vec::from_raw_parts(self.data, self.len, self.capacity) };
        }
    }
}

#[repr(C)]
pub struct MartyrdomContentSlice {
    pub bytes: MartyrdomBuffer,
    pub mime_type: MartyrdomBuffer,
    pub offset: u64,
    pub total: u64,
    pub partial: bool,
}

impl Default for MartyrdomContentSlice {
    fn default() -> Self {
        Self {
            bytes: MartyrdomBuffer::empty(),
            mime_type: MartyrdomBuffer::empty(),
            offset: 0,
            total: 0,
            partial: false,
        }
    }
}

#[repr(C)]
pub struct MartyrdomSafePreview {
    pub kind: MartyrdomSafePreviewKind,
    pub width: u32,
    pub height: u32,
    pub data: MartyrdomBuffer,
}

impl Default for MartyrdomSafePreview {
    fn default() -> Self {
        Self::empty()
    }
}

impl MartyrdomSafePreview {
    pub const fn empty() -> Self {
        Self {
            kind: MartyrdomSafePreviewKind::ImageRgba,
            width: 0,
            height: 0,
            data: MartyrdomBuffer::empty(),
        }
    }
}

pub struct MartyrdomCore {
    pub(crate) inner: NativeCore,
}

pub struct MartyrdomError {
    pub(crate) code: MartyrdomStatus,
    pub(crate) message: CString,
}

pub struct MartyrdomCancelToken {
    pub(crate) inner: RegistryCancellationToken,
}

pub struct MartyrdomSubscription {
    pub(crate) inner: Option<NativeEventSubscription>,
}

pub struct MartyrdomEventStream {
    pub(crate) inner: Option<NativeEventStream>,
}

pub struct MartyrdomInvestigationSnapshot {
    pub(crate) inner: InvestigationSnapshot,
}

pub struct MartyrdomSession {
    pub(crate) client: SessionClient,
}

pub type MartyrdomEventCallback =
    Option<unsafe extern "C" fn(event_json: *const u8, event_len: usize, user_data: *mut c_void)>;

pub type MartyrdomExtractProgressCallback =
    Option<unsafe extern "C" fn(bytes: u64, files: u64, folders: u64, user_data: *mut c_void)>;

pub(crate) struct FfiError {
    pub(crate) code: MartyrdomStatus,
    pub(crate) message: String,
}

impl FfiError {
    pub(crate) fn invalid_arg(message: impl Into<String>) -> Self {
        Self {
            code: MartyrdomStatus::InvalidArgument,
            message: message.into(),
        }
    }

    pub(crate) fn bad_request(message: impl Into<String>) -> Self {
        Self {
            code: MartyrdomStatus::BadRequest,
            message: message.into(),
        }
    }

    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        Self {
            code: MartyrdomStatus::Forbidden,
            message: message.into(),
        }
    }

    pub(crate) fn json(error: serde_json::Error) -> Self {
        Self {
            code: MartyrdomStatus::Json,
            message: format!("JSON error: {error}"),
        }
    }

    pub(crate) fn from_workbench_error(error: WorkbenchError) -> Self {
        let code = match error.kind {
            WorkbenchErrorKind::InvalidArgument => MartyrdomStatus::InvalidArgument,
            WorkbenchErrorKind::NotFound => MartyrdomStatus::NotFound,
            WorkbenchErrorKind::BadRequest => MartyrdomStatus::BadRequest,
            WorkbenchErrorKind::Conflict => MartyrdomStatus::Conflict,
            WorkbenchErrorKind::RangeNotSatisfiable => MartyrdomStatus::RangeNotSatisfiable,
            WorkbenchErrorKind::PayloadTooLarge => MartyrdomStatus::PayloadTooLarge,
            WorkbenchErrorKind::Unavailable => MartyrdomStatus::Unavailable,
            WorkbenchErrorKind::Canceled => MartyrdomStatus::Canceled,
            WorkbenchErrorKind::Io => MartyrdomStatus::Io,
            WorkbenchErrorKind::Internal => MartyrdomStatus::Internal,
        };
        Self {
            code,
            message: error.message,
        }
    }

    pub(crate) fn from_workbench(message: String) -> Self {
        Self::from_workbench_error(WorkbenchError::from_message(message))
    }

    pub(crate) fn from_app(error: AppError) -> Self {
        let code = match &error {
            AppError::NotFound(_) => MartyrdomStatus::NotFound,
            AppError::BadRequest(_) => MartyrdomStatus::BadRequest,
            AppError::Conflict(_) => MartyrdomStatus::Conflict,
            AppError::RangeNotSatisfiable(_) => MartyrdomStatus::RangeNotSatisfiable,
            AppError::PayloadTooLarge(_) => MartyrdomStatus::PayloadTooLarge,
            AppError::Unavailable(msg) if msg.to_ascii_lowercase().contains("cancel") => {
                MartyrdomStatus::Canceled
            }
            AppError::Unavailable(_) => MartyrdomStatus::Unavailable,
            AppError::Io(_) => MartyrdomStatus::Io,
            AppError::Sqlite(_) => MartyrdomStatus::Sqlite,
            AppError::DuckDb(_) => MartyrdomStatus::DuckDb,
            AppError::Json(_) => MartyrdomStatus::Json,
            AppError::Task(msg) if msg.to_ascii_lowercase().contains("cancel") => {
                MartyrdomStatus::Canceled
            }
            AppError::Task(_) => MartyrdomStatus::Task,
            AppError::Internal(_) => MartyrdomStatus::Internal,
        };
        Self {
            code,
            message: error.to_string(),
        }
    }
}

impl From<AppError> for FfiError {
    fn from(value: AppError) -> Self {
        Self::from_app(value)
    }
}

impl From<WorkbenchError> for FfiError {
    fn from(value: WorkbenchError) -> Self {
        Self::from_workbench_error(value)
    }
}

pub(crate) type FfiResult<T> = Result<T, FfiError>;

pub(crate) fn write_error(out_error: *mut *mut MartyrdomError, error: FfiError) -> MartyrdomStatus {
    let code = error.code;
    if !out_error.is_null() {
        let sanitized = error.message.replace('\0', " ");
        let cstr = CString::new(sanitized).unwrap_or_else(|_| {
            CString::new("error message contained interior NUL").expect("static string")
        });
        let boxed = Box::new(MartyrdomError {
            code,
            message: cstr,
        });
        unsafe {
            *out_error = Box::into_raw(boxed);
        }
    }
    code
}

pub(crate) fn clear_out_error(out_error: *mut *mut MartyrdomError) {
    if !out_error.is_null() {
        unsafe {
            *out_error = ptr::null_mut();
        }
    }
}

pub(crate) fn guard_ffi(
    out_error: *mut *mut MartyrdomError,
    f: impl FnOnce() -> FfiResult<()>,
) -> MartyrdomStatus {
    clear_out_error(out_error);
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => MartyrdomStatus::Ok,
        Ok(Err(error)) => write_error(out_error, error),
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                format!("internal panic across FFI: {s}")
            } else if let Some(s) = payload.downcast_ref::<String>() {
                format!("internal panic across FFI: {s}")
            } else {
                "internal panic across FFI".to_owned()
            };
            write_error(
                out_error,
                FfiError {
                    code: MartyrdomStatus::Panic,
                    message: msg,
                },
            )
        }
    }
}

pub(crate) unsafe fn require_core<'a>(core: *const MartyrdomCore) -> FfiResult<&'a NativeCore> {
    if core.is_null() {
        return Err(FfiError::invalid_arg("core handle must not be null"));
    }
    Ok(unsafe { &(*core).inner })
}

pub(crate) unsafe fn require_snapshot<'a>(
    snapshot: *const MartyrdomInvestigationSnapshot,
) -> FfiResult<&'a InvestigationSnapshot> {
    if snapshot.is_null() {
        return Err(FfiError::invalid_arg("snapshot handle must not be null"));
    }
    Ok(unsafe { &(*snapshot).inner })
}

pub(crate) unsafe fn require_event_stream<'a>(
    stream: *const MartyrdomEventStream,
) -> FfiResult<&'a NativeEventStream> {
    if stream.is_null() {
        return Err(FfiError::invalid_arg("event stream handle must not be null"));
    }
    unsafe { (*stream).inner.as_ref() }
        .ok_or_else(|| FfiError::invalid_arg("event stream is closed"))
}

pub(crate) unsafe fn require_session<'a>(
    session: *const MartyrdomSession,
) -> FfiResult<&'a SessionClient> {
    if session.is_null() {
        return Err(FfiError::invalid_arg("session handle must not be null"));
    }
    Ok(unsafe { &(*session).client })
}

pub(crate) unsafe fn require_cstr<'a>(ptr: *const c_char, name: &str) -> FfiResult<&'a str> {
    if ptr.is_null() {
        return Err(FfiError::invalid_arg(format!("{name} must not be null")));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| FfiError::invalid_arg(format!("{name} must be valid UTF-8")))
}

pub(crate) unsafe fn optional_cstr<'a>(
    ptr: *const c_char,
    name: &str,
) -> FfiResult<Option<&'a str>> {
    if ptr.is_null() {
        return Ok(None);
    }
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| FfiError::invalid_arg(format!("{name} must be valid UTF-8")))?;
    Ok(Some(s))
}

pub(crate) unsafe fn require_bytes<'a>(
    ptr: *const u8,
    len: usize,
    name: &str,
) -> FfiResult<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(FfiError::invalid_arg(format!(
            "{name} must not be null when len > 0"
        )));
    }
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

pub(crate) unsafe fn require_utf8_bytes<'a>(
    ptr: *const u8,
    len: usize,
    name: &str,
) -> FfiResult<&'a str> {
    let bytes = unsafe { require_bytes(ptr, len, name) }?;
    std::str::from_utf8(bytes)
        .map_err(|_| FfiError::invalid_arg(format!("{name} must be valid UTF-8")))
}

pub(crate) unsafe fn require_out_ptr<'a, T>(
    out: *mut T,
    name: &str,
) -> FfiResult<&'a mut T> {
    if out.is_null() {
        return Err(FfiError::invalid_arg(format!("{name} must not be null")));
    }
    Ok(unsafe { &mut *out })
}

pub(crate) unsafe fn parse_json_required<T: DeserializeOwned>(
    ptr: *const c_char,
    name: &str,
) -> FfiResult<T> {
    let raw = unsafe { require_cstr(ptr, name) }?;
    serde_json::from_str(raw).map_err(FfiError::json)
}

pub(crate) unsafe fn parse_json_or_default<T: DeserializeOwned + Default>(
    ptr: *const c_char,
    name: &str,
) -> FfiResult<T> {
    match unsafe { optional_cstr(ptr, name) }? {
        None => Ok(T::default()),
        Some(raw) if raw.trim().is_empty() => Ok(T::default()),
        Some(raw) => serde_json::from_str(raw).map_err(FfiError::json),
    }
}

pub(crate) fn write_json_out<T: Serialize>(
    out: *mut MartyrdomBuffer,
    value: &T,
) -> FfiResult<()> {
    let slot = unsafe { require_out_ptr(out, "out_json") }?;
    let json = serde_json::to_string(value).map_err(FfiError::json)?;
    *slot = MartyrdomBuffer::from_utf8(json);
    Ok(())
}

pub(crate) fn write_secret_json_out<T: Serialize>(
    out: *mut MartyrdomSecretBuffer,
    value: &T,
) -> FfiResult<()> {
    let slot = unsafe { require_out_ptr(out, "out_secret_json") }?;
    let json = serde_json::to_string(value).map_err(FfiError::json)?;
    *slot = MartyrdomSecretBuffer::from_utf8(json);
    Ok(())
}

pub(crate) fn write_bytes_out(out: *mut MartyrdomBuffer, bytes: Vec<u8>) -> FfiResult<()> {
    let slot = unsafe { require_out_ptr(out, "out_bytes") }?;
    *slot = MartyrdomBuffer::from_bytes(bytes);
    Ok(())
}

pub(crate) fn write_utf8_out(out: *mut MartyrdomBuffer, text: String) -> FfiResult<()> {
    let slot = unsafe { require_out_ptr(out, "out_utf8") }?;
    *slot = MartyrdomBuffer::from_utf8(text);
    Ok(())
}

pub(crate) unsafe fn optional_cancel_token(
    cancel: *const MartyrdomCancelToken,
) -> RegistryCancellationToken {
    if cancel.is_null() {
        RegistryCancellationToken::new()
    } else {
        unsafe { (*cancel).inner.clone() }
    }
}
