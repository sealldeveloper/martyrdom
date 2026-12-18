use std::{
    ffi::c_char,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

use martyrdom_workbench::session_ipc::{SessionClient, SessionResponse, SessionSecrets};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::types::{
    FfiError, FfiResult, MartyrdomBuffer, MartyrdomError, MartyrdomSecretBuffer, MartyrdomSession,
    MartyrdomStatus, guard_ffi, optional_cstr, require_cstr, require_out_ptr, require_session,
};

fn map_session_status(status: &str) -> MartyrdomStatus {
    match status {
        "invalid_argument" | "invalid_arg" => MartyrdomStatus::InvalidArgument,
        "not_found" => MartyrdomStatus::NotFound,
        "bad_request" => MartyrdomStatus::BadRequest,
        "conflict" => MartyrdomStatus::Conflict,
        "range_not_satisfiable" => MartyrdomStatus::RangeNotSatisfiable,
        "payload_too_large" => MartyrdomStatus::PayloadTooLarge,
        "unavailable" => MartyrdomStatus::Unavailable,
        "canceled" | "cancelled" => MartyrdomStatus::Canceled,
        "io" => MartyrdomStatus::Io,
        "sqlite" => MartyrdomStatus::Sqlite,
        "duckdb" => MartyrdomStatus::DuckDb,
        "json" => MartyrdomStatus::Json,
        "task" => MartyrdomStatus::Task,
        "internal" => MartyrdomStatus::Internal,
        "panic" => MartyrdomStatus::Panic,
        "forbidden" => MartyrdomStatus::Forbidden,
        _ => MartyrdomStatus::Internal,
    }
}

fn check_response_ok(response: &SessionResponse) -> FfiResult<()> {
    if response.ok {
        return Ok(());
    }
    let code = map_session_status(response.status.as_str());
    let message = response
        .error
        .clone()
        .unwrap_or_else(|| format!("session operation failed: {}", response.status));
    Err(FfiError { code, message })
}

fn require_non_secret(response: &SessionResponse) -> FfiResult<()> {
    if response.is_secret {
        return Err(FfiError::forbidden(
            "Secret responses must be requested with martyrdom_session_call_secret",
        ));
    }
    Ok(())
}

unsafe fn parse_optional_params(ptr: *const c_char) -> FfiResult<Value> {
    match unsafe { optional_cstr(ptr, "params_json") }? {
        None => Ok(json!({})),
        Some(raw) if raw.trim().is_empty() => Ok(json!({})),
        Some(raw) => serde_json::from_str::<Value>(raw).map_err(FfiError::json),
    }
}

unsafe fn parse_optional_secrets(ptr: *const c_char) -> FfiResult<Option<SessionSecrets>> {
    match unsafe { optional_cstr(ptr, "secrets_json") }? {
        None => Ok(None),
        Some(raw) if raw.trim().is_empty() => Ok(None),
        Some(raw) => {
            let copy = Zeroizing::new(raw.to_owned());
            let parsed: SessionSecrets = serde_json::from_str(&copy).map_err(FfiError::json)?;
            Ok(Some(parsed))
        }
    }
}

unsafe fn init_optional_buf(out: *mut MartyrdomBuffer) {
    if !out.is_null() {
        unsafe {
            *out = MartyrdomBuffer::empty();
        }
    }
}

unsafe fn write_optional_json_out(out: *mut MartyrdomBuffer, value: &Value) -> FfiResult<()> {
    if !out.is_null() {
        let json = serde_json::to_string(value).map_err(FfiError::json)?;
        unsafe {
            *out = MartyrdomBuffer::from_utf8(json);
        }
    }
    Ok(())
}

fn run_ui_call(
    client: &SessionClient,
    op: &str,
    params: Value,
    out_json_or_null: *mut MartyrdomBuffer,
) -> FfiResult<()> {
    let response = client.call(op, params, None)?;
    check_response_ok(&response)?;
    require_non_secret(&response)?;
    unsafe { write_optional_json_out(out_json_or_null, &response.data) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_session_connect(
    port: u16,
    token: *const c_char,
    out_session: *mut *mut MartyrdomSession,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let slot = unsafe { require_out_ptr(out_session, "out_session") }?;
        *slot = ptr::null_mut();
        let token_str = unsafe { require_cstr(token, "token") }?;
        let client = SessionClient::connect(port, token_str.to_owned())?;
        *slot = Box::into_raw(Box::new(MartyrdomSession { client }));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_session_connect_env(
    out_session: *mut *mut MartyrdomSession,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let slot = unsafe { require_out_ptr(out_session, "out_session") }?;
        *slot = ptr::null_mut();
        let client = SessionClient::from_env()?;
        *slot = Box::into_raw(Box::new(MartyrdomSession { client }));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_session_free(session: *mut MartyrdomSession) {
    if !session.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let _ = Box::from_raw(session);
        }));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_session_call(
    session: *const MartyrdomSession,
    op: *const c_char,
    params_json_or_null: *const c_char,
    secrets_json_or_null: *const c_char,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        let op = unsafe { require_cstr(op, "op") }?;
        if op.trim().is_empty() {
            return Err(FfiError::invalid_arg("op must not be empty"));
        }
        let params = unsafe { parse_optional_params(params_json_or_null) }?;
        let secrets = unsafe { parse_optional_secrets(secrets_json_or_null) }?;
        let response = client.call(op, params, secrets)?;
        check_response_ok(&response)?;
        require_non_secret(&response)?;
        unsafe { write_optional_json_out(out_json_or_null, &response.data) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_session_call_binary(
    session: *const MartyrdomSession,
    op: *const c_char,
    params_json_or_null: *const c_char,
    secrets_json_or_null: *const c_char,
    out_meta_json_or_null: *mut MartyrdomBuffer,
    out_bytes: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_meta_json_or_null) };
        let bytes_slot = unsafe { require_out_ptr(out_bytes, "out_bytes") }?;
        *bytes_slot = MartyrdomBuffer::empty();

        let client = unsafe { require_session(session) }?;
        let op = unsafe { require_cstr(op, "op") }?;
        if op.trim().is_empty() {
            return Err(FfiError::invalid_arg("op must not be empty"));
        }
        let params = unsafe { parse_optional_params(params_json_or_null) }?;
        let secrets = unsafe { parse_optional_secrets(secrets_json_or_null) }?;
        let response = client.call(op, params, secrets)?;
        check_response_ok(&response)?;
        require_non_secret(&response)?;
        let bytes = response.decode_binary()?;
        unsafe { write_optional_json_out(out_meta_json_or_null, &response.data) }?;
        *bytes_slot = MartyrdomBuffer::from_bytes(bytes);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_session_call_secret(
    session: *const MartyrdomSession,
    op: *const c_char,
    params_json_or_null: *const c_char,
    secrets_json_or_null: *const c_char,
    out_secret_json: *mut MartyrdomSecretBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let secret_slot = unsafe { require_out_ptr(out_secret_json, "out_secret_json") }?;
        *secret_slot = MartyrdomSecretBuffer::empty();

        let client = unsafe { require_session(session) }?;
        let op = unsafe { require_cstr(op, "op") }?;
        if op.trim().is_empty() {
            return Err(FfiError::invalid_arg("op must not be empty"));
        }
        let params = unsafe { parse_optional_params(params_json_or_null) }?;
        let secrets = unsafe { parse_optional_secrets(secrets_json_or_null) }?;
        let response = client.call(op, params, secrets)?;
        check_response_ok(&response)?;

        let mut encoded = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *encoded, &response.data).map_err(FfiError::json)?;
        *secret_slot = MartyrdomSecretBuffer::from_zeroizing_utf8_bytes(encoded);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_ui_get_state(
    session: *const MartyrdomSession,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        run_ui_call(client, "ui.state", json!({}), out_json_or_null)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_ui_navigate(
    session: *const MartyrdomSession,
    view: *const c_char,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        let view = unsafe { require_cstr(view, "view") }?;
        run_ui_call(client, "ui.navigate", json!({ "view": view }), out_json_or_null)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_ui_select_case(
    session: *const MartyrdomSession,
    case_id: *const c_char,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        run_ui_call(
            client,
            "ui.select_case",
            json!({ "caseId": case_id }),
            out_json_or_null,
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_ui_select_source(
    session: *const MartyrdomSession,
    source_id_or_null: *const c_char,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        run_ui_call(
            client,
            "ui.select_source",
            json!({ "sourceId": source_id }),
            out_json_or_null,
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_ui_select_file(
    session: *const MartyrdomSession,
    file_id: *const c_char,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        run_ui_call(
            client,
            "ui.select_file",
            json!({ "fileId": file_id }),
            out_json_or_null,
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_ui_select_artifact(
    session: *const MartyrdomSession,
    artifact_id: *const c_char,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        let artifact_id = unsafe { require_cstr(artifact_id, "artifact_id") }?;
        run_ui_call(
            client,
            "ui.select_artifact",
            json!({ "artifactId": artifact_id }),
            out_json_or_null,
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_ui_open_tool(
    session: *const MartyrdomSession,
    tool: *const c_char,
    open: bool,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        let tool = unsafe { require_cstr(tool, "tool") }?;
        run_ui_call(
            client,
            "ui.open_tool",
            json!({ "tool": tool, "open": open }),
            out_json_or_null,
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_ui_refresh(
    session: *const MartyrdomSession,
    out_json_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        unsafe { init_optional_buf(out_json_or_null) };
        let client = unsafe { require_session(session) }?;
        run_ui_call(client, "ui.refresh", json!({}), out_json_or_null)
    })
}
