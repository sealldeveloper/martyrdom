use std::ffi::c_char;

use martyrdom_core::models::CreateAnalysisRun;
use serde_json::Value;

use crate::{
    secrets::{MartyrdomSecretBag, reject_json_secrets_in_analysis_run},
    types::{
        MartyrdomBuffer, MartyrdomCore, MartyrdomError, MartyrdomStatus, guard_ffi, optional_cstr,
        parse_json_required, require_core, require_cstr, write_json_out,
    },
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_start_analysis(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    request_json: *const c_char,
    secrets_or_null: *mut MartyrdomSecretBag,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let mut input: CreateAnalysisRun =
            unsafe { parse_json_required(request_json, "request_json") }?;
        reject_json_secrets_in_analysis_run(&input)?;
        if !secrets_or_null.is_null() {
            unsafe { (*secrets_or_null).apply_to_analysis_run(&mut input) }?;
        }
        let response = core.start_analysis(case_id, source_id, input)?;
        write_json_out(out_json, &response)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_start_memory_analysis(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    request_json: *const c_char,
    memory_config_json: *const c_char,
    secrets_or_null: *mut MartyrdomSecretBag,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let mut input: CreateAnalysisRun =
            unsafe { parse_json_required(request_json, "request_json") }?;
        reject_json_secrets_in_analysis_run(&input)?;
        if !secrets_or_null.is_null() {
            unsafe { (*secrets_or_null).apply_to_analysis_run(&mut input) }?;
        }
        let config: Value =
            unsafe { parse_json_required(memory_config_json, "memory_config_json") }?;
        let response = core.start_memory_analysis(case_id, source_id, input, config)?;
        write_json_out(out_json, &response)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_cancel_analysis_job(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    job_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let job_id = unsafe { require_cstr(job_id, "job_id") }?;
        let response = core.cancel_analysis_job(case_id, source_id, job_id)?;
        write_json_out(out_json, &response)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_retry_analysis_job(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    job_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let job_id = unsafe { require_cstr(job_id, "job_id") }?;
        let response = core.retry_analysis_job(case_id, source_id, job_id)?;
        write_json_out(out_json, &response)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_jobs(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let jobs = core.list_jobs(case_id)?;
        write_json_out(out_json, &jobs)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_technique_runs(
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
        let runs = core.list_technique_runs(case_id, source_id)?;
        write_json_out(out_json, &runs)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_technique_coverage(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let jobs = core.technique_coverage(case_id)?;
        write_json_out(out_json, &jobs)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_analysis_progress(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let progress = core.analysis_progress(case_id, source_id)?;
        write_json_out(out_json, &progress)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_analysis_progress_snapshot(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let snapshot = core.analysis_progress_snapshot(case_id, source_id)?;
        write_json_out(out_json, &snapshot)
    })
}
