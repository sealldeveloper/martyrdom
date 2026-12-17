use std::ffi::c_char;

use martyrdom_registry_view::{
    DEFAULT_PAGE_LIMIT, HiveLocator, KeyPageRequest, OpaqueCursor, PageQuery, SearchRequest,
    SearchScope, ValuePageRequest,
};
use serde::{Deserialize, Serialize};

use crate::types::{
    MartyrdomBuffer, MartyrdomCancelToken, MartyrdomCore, MartyrdomError, MartyrdomStatus,
    guard_ffi, optional_cancel_token, optional_cstr, parse_json_required, require_core,
    require_cstr, write_json_out,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistryCandidatesPage<T> {
    items: Vec<T>,
    next_cursor: Option<String>,
}

fn default_registry_limit() -> u16 {
    DEFAULT_PAGE_LIMIT
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiKeyPageRequest {
    locator: HiveLocator,
    #[serde(default)]
    parent_path: String,
    #[serde(default)]
    cursor: Option<OpaqueCursor>,
    #[serde(default = "default_registry_limit")]
    limit: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiValuePageRequest {
    locator: HiveLocator,
    #[serde(default)]
    key_path: String,
    #[serde(default)]
    cursor: Option<OpaqueCursor>,
    #[serde(default = "default_registry_limit")]
    limit: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiSearchRequest {
    locator: HiveLocator,
    query: String,
    scope: SearchScope,
    #[serde(default)]
    cursor: Option<OpaqueCursor>,
    #[serde(default = "default_registry_limit")]
    limit: u16,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_registry_hive_candidates(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    cursor_or_null: *const c_char,
    limit: u16,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let cursor = unsafe { optional_cstr(cursor_or_null, "cursor") }?;
        let effective_limit = if limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            limit
        };
        let (items, next_cursor) =
            core.registry_hive_candidates(case_id, source_id, cursor, effective_limit)?;
        write_json_out(out_json, &RegistryCandidatesPage { items, next_cursor })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_registry_file(
    core: *const MartyrdomCore,
    locator_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let locator: HiveLocator = unsafe { parse_json_required(locator_json, "locator_json") }?;
        let file = core.registry_file(&locator)?;
        write_json_out(out_json, &file)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_open_registry_hive(
    core: *const MartyrdomCore,
    locator_json: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let locator: HiveLocator = unsafe { parse_json_required(locator_json, "locator_json") }?;
        let cancel = unsafe { optional_cancel_token(cancel_or_null) };
        let response = core.open_registry_hive(&locator, &cancel)?;
        write_json_out(out_json, &response)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_registry_subkeys(
    core: *const MartyrdomCore,
    request_json: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let req: FfiKeyPageRequest =
            unsafe { parse_json_required(request_json, "request_json") }?;
        let request = KeyPageRequest {
            locator: req.locator,
            parent_path: req.parent_path,
            page: PageQuery {
                cursor: req.cursor,
                limit: req.limit,
            },
        };
        let cancel = unsafe { optional_cancel_token(cancel_or_null) };
        let page = core.registry_subkeys(&request, &cancel)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_registry_values(
    core: *const MartyrdomCore,
    request_json: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let req: FfiValuePageRequest =
            unsafe { parse_json_required(request_json, "request_json") }?;
        let request = ValuePageRequest {
            locator: req.locator,
            key_path: req.key_path,
            page: PageQuery {
                cursor: req.cursor,
                limit: req.limit,
            },
        };
        let cancel = unsafe { optional_cancel_token(cancel_or_null) };
        let page = core.registry_values(&request, &cancel)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_registry_search(
    core: *const MartyrdomCore,
    request_json: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let req: FfiSearchRequest = unsafe { parse_json_required(request_json, "request_json") }?;
        let request = SearchRequest {
            locator: req.locator,
            query: req.query,
            scope: req.scope,
            page: PageQuery {
                cursor: req.cursor,
                limit: req.limit,
            },
        };
        let cancel = unsafe { optional_cancel_token(cancel_or_null) };
        let page = core.registry_search(&request, &cancel)?;
        write_json_out(out_json, &page)
    })
}
