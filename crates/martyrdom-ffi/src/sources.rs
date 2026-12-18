use std::ffi::c_char;

use martyrdom_api::NativeCore;
use martyrdom_core::models::{CreateDataSource, FileHierarchyQuery, ProbeBitlockerSource};
use serde_json::Value;

use crate::{
    secrets::{MartyrdomSecretBag, reject_json_secrets_in_create_source},
    types::{
        MartyrdomBuffer, MartyrdomCore, MartyrdomError, MartyrdomStatus, guard_ffi,
        parse_json_or_default, parse_json_required, require_core, require_cstr, write_json_out,
        write_utf8_out,
    },
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_probe_bitlocker_source(
    core: *const MartyrdomCore,
    path: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let path = unsafe { require_cstr(path, "path") }?;
        let response = core.probe_bitlocker_source(ProbeBitlockerSource {
            path: path.to_owned(),
        })?;
        write_json_out(out_json, &response)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_sources(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let sources = core.list_sources(case_id)?;
        write_json_out(out_json, &sources)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_get_source(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let source = core.get_source(case_id, source_id)?;
        write_json_out(out_json, &source)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_create_source(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    request_json: *const c_char,
    secrets_or_null: *mut MartyrdomSecretBag,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let mut input: CreateDataSource =
            unsafe { parse_json_required(request_json, "request_json") }?;
        reject_json_secrets_in_create_source(&input)?;
        if !secrets_or_null.is_null() {
            unsafe { (*secrets_or_null).apply_to_create_source(&mut input) }?;
        }
        let record = core.create_source(case_id, input)?;
        write_json_out(out_json, &record)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_create_memory_source(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    request_json: *const c_char,
    memory_config_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let input: CreateDataSource =
            unsafe { parse_json_required(request_json, "request_json") }?;
        reject_json_secrets_in_create_source(&input)?;
        let config: Value =
            unsafe { parse_json_required(memory_config_json, "memory_config_json") }?;
        let record = core.create_memory_source(case_id, input, config)?;
        write_json_out(out_json, &record)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_verified_memory_path(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    out_path_utf8: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let path = core.verified_memory_path(case_id, source_id)?;
        write_utf8_out(out_path_utf8, path.to_string_lossy().into_owned())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_platform(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let platform = core.memory_platform(case_id, source_id)?;
        write_json_out(out_json, &platform)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_symbol_root(
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let root = NativeCore::memory_symbol_root().map(|p| p.to_string_lossy().into_owned());
        write_json_out(out_json, &root)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_delete_source(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        core.delete_source(case_id, source_id)?;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_source_summary(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    facet_limit: u16,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let summary = core.source_summary(case_id, source_id, facet_limit)?;
        write_json_out(out_json, &summary)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_source_file_roots(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    query_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let query: FileHierarchyQuery =
            unsafe { parse_json_or_default(query_json_or_null, "query_json") }?;
        let page = core.source_file_roots(case_id, source_id, query)?;
        write_json_out(out_json, &page)
    })
}
