pub mod accounts;
pub mod analysis;
pub mod cases;
mod config;
pub mod evidence;
pub mod events;
pub mod registry;
pub mod secrets;
pub mod session;
pub mod sources;
pub mod types;
pub mod workbench;

use std::{
    ffi::{CStr, c_char},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

use martyrdom_api::{Config, NativeCore};
use martyrdom_registry_view::CancellationToken as RegistryCancellationToken;

use crate::{
    config::FfiConfig,
    types::{
        MARTYRDOM_ABI_VERSION, MARTYRDOM_CAP_ACCOUNTS, MARTYRDOM_CAP_COORDINATOR,
        MARTYRDOM_CAP_EVENTS, MARTYRDOM_CAP_LIVE_SESSION, MARTYRDOM_CAP_REGISTRY,
        MARTYRDOM_CAP_SECRETS, MARTYRDOM_CAP_WORKBENCH, MartyrdomBuffer, MartyrdomCancelToken,
        MartyrdomContentSlice, MartyrdomCore, MartyrdomError, MartyrdomSecretBuffer,
        MartyrdomStatus, guard_ffi, parse_json_or_default, require_out_ptr,
    },
};

const VERSION_CSTR: &CStr =
    match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
        Ok(c) => c,
        Err(_) => panic!("CARGO_PKG_VERSION contains interior NUL"),
    };

#[unsafe(no_mangle)]
pub extern "C" fn martyrdom_abi_version() -> u32 {
    MARTYRDOM_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn martyrdom_version() -> *const c_char {
    VERSION_CSTR.as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn martyrdom_capabilities() -> u64 {
    MARTYRDOM_CAP_COORDINATOR
        | MARTYRDOM_CAP_SECRETS
        | MARTYRDOM_CAP_EVENTS
        | MARTYRDOM_CAP_REGISTRY
        | MARTYRDOM_CAP_ACCOUNTS
        | MARTYRDOM_CAP_WORKBENCH
        | MARTYRDOM_CAP_LIVE_SESSION
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_buffer_free(buffer: MartyrdomBuffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        buffer.free();
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_buffer_free(buffer: MartyrdomSecretBuffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        buffer.free_zeroizing();
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_content_slice_free(slice: MartyrdomContentSlice) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        slice.bytes.free();
        slice.mime_type.free();
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn martyrdom_error_code_name(code: MartyrdomStatus) -> *const c_char {
    code.name_cstr().as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_error_code(error: *const MartyrdomError) -> MartyrdomStatus {
    if error.is_null() {
        MartyrdomStatus::Ok
    } else {
        unsafe { (*error).code }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_error_message(error: *const MartyrdomError) -> *const c_char {
    if error.is_null() {
        ptr::null()
    } else {
        unsafe { (*error).message.as_ptr() }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_error_free(error: *mut MartyrdomError) {
    if !error.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let _ = Box::from_raw(error);
        }));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn martyrdom_cancel_token_new() -> *mut MartyrdomCancelToken {
    Box::into_raw(Box::new(MartyrdomCancelToken {
        inner: RegistryCancellationToken::new(),
    }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_cancel_token_cancel(token: *const MartyrdomCancelToken) {
    if !token.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            (*token).inner.cancel();
        }));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_cancel_token_is_canceled(
    token: *const MartyrdomCancelToken,
) -> bool {
    if token.is_null() {
        false
    } else {
        unsafe { (*token).inner.is_cancelled() }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_cancel_token_free(token: *mut MartyrdomCancelToken) {
    if !token.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let _ = Box::from_raw(token);
        }));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_core_open(
    config_json: *const c_char,
    out_core: *mut *mut MartyrdomCore,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let slot = unsafe { require_out_ptr(out_core, "out_core") }?;
        *slot = ptr::null_mut();
        let ffi_config: FfiConfig = unsafe { parse_json_or_default(config_json, "config_json") }?;
        let config = ffi_config.into_config()?;
        let core = NativeCore::bootstrap(config)?;
        *slot = Box::into_raw(Box::new(MartyrdomCore { inner: core }));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_core_open_env(
    out_core: *mut *mut MartyrdomCore,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let slot = unsafe { require_out_ptr(out_core, "out_core") }?;
        *slot = ptr::null_mut();
        let config = Config::from_native_env()?;
        let core = NativeCore::bootstrap(config)?;
        *slot = Box::into_raw(Box::new(MartyrdomCore { inner: core }));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_core_free(core: *mut MartyrdomCore) {
    if !core.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let _ = Box::from_raw(core);
        }));
    }
}
