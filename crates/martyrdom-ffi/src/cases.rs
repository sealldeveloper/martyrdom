use std::{ffi::c_char, path::Path};

use martyrdom_api::NativeCore;
use martyrdom_core::models::{CreateCase, UpdateCase};

use crate::types::{
    MartyrdomBuffer, MartyrdomCore, MartyrdomError, MartyrdomStatus, guard_ffi, optional_cstr,
    parse_json_required, require_bytes, require_core, require_cstr, write_bytes_out,
    write_json_out, write_utf8_out,
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_health(
    core: *const MartyrdomCore,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let health = core.health();
        write_json_out(out_json, &health)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_runtime_diagnostics(
    core: *const MartyrdomCore,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let diag = core.runtime_diagnostics();
        write_json_out(out_json, &diag)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_deletion_capabilities(
    core: *const MartyrdomCore,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let capabilities = core.deletion_capabilities();
        write_json_out(out_json, &capabilities)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_techniques(
    core: *const MartyrdomCore,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let techniques = core.list_techniques();
        write_json_out(out_json, &techniques)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_browse_filesystem(
    path_or_null: *const c_char,
    mode_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let path = unsafe { optional_cstr(path_or_null, "path") }?;
        let mode = unsafe { optional_cstr(mode_or_null, "mode") }?;
        let response = NativeCore::browse_filesystem(path, mode)?;
        write_json_out(out_json, &response)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_cases(
    core: *const MartyrdomCore,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let cases = core.list_cases()?;
        write_json_out(out_json, &cases)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_get_case(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let record = core.get_case(case_id)?;
        write_json_out(out_json, &record)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_create_case(
    core: *const MartyrdomCore,
    request_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let input: CreateCase = unsafe { parse_json_required(request_json, "request_json") }?;
        let record = core.create_case(input)?;
        write_json_out(out_json, &record)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_update_case(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    request_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let input: UpdateCase = unsafe { parse_json_required(request_json, "request_json") }?;
        let record = core.update_case(case_id, input)?;
        write_json_out(out_json, &record)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_delete_case(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        core.delete_case(case_id)?;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_export_case(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_bytes: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let bytes = core.export_case(case_id)?;
        write_bytes_out(out_bytes, bytes)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_import_case(
    core: *const MartyrdomCore,
    bytes: *const u8,
    len: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let raw = unsafe { require_bytes(bytes, len, "bytes") }?;
        let result = core.import_case(raw)?;
        write_json_out(out_json, &result)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_export_destination(
    core: *const MartyrdomCore,
    path: *const c_char,
    out_path_utf8: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let path = unsafe { require_cstr(path, "path") }?;
        let dest = core.export_destination(Path::new(path))?;
        write_utf8_out(out_path_utf8, dest.to_string_lossy().into_owned())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_audit_events(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    limit: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let events = core.list_audit_events(case_id, limit)?;
        write_json_out(out_json, &events)
    })
}
