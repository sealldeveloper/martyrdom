use std::ffi::c_char;

use martyrdom_accounts::{
    AccountQuery, AssociationKind, AssociationQuery, AttributeQuery, CredentialQuery,
    DEFAULT_PAGE_LIMIT, OpaqueCursor,
};
use serde::Deserialize;

use crate::types::{
    MartyrdomBuffer, MartyrdomCore, MartyrdomError, MartyrdomSecretBuffer, MartyrdomStatus,
    guard_ffi, optional_cstr, parse_json_or_default, parse_json_required, require_core,
    require_cstr, write_json_out, write_secret_json_out,
};

fn default_account_limit() -> u16 {
    DEFAULT_PAGE_LIMIT
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiAccountQuery {
    #[serde(default)]
    search: String,
    #[serde(default)]
    realm_id: Option<String>,
    #[serde(default)]
    host_id: Option<String>,
    #[serde(default)]
    cursor: Option<OpaqueCursor>,
    #[serde(default = "default_account_limit")]
    limit: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiAttributeQuery {
    account_id: String,
    #[serde(default)]
    cursor: Option<OpaqueCursor>,
    #[serde(default = "default_account_limit")]
    limit: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiAssociationQuery {
    account_id: String,
    #[serde(default)]
    kind: Option<AssociationKind>,
    #[serde(default)]
    cursor: Option<OpaqueCursor>,
    #[serde(default = "default_account_limit")]
    limit: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiCredentialQuery {
    account_id: String,
    #[serde(default)]
    cursor: Option<OpaqueCursor>,
    #[serde(default = "default_account_limit")]
    limit: u16,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_search_accounts(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    query_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let q: FfiAccountQuery =
            unsafe { parse_json_or_default(query_json_or_null, "query_json") }?;
        let query = AccountQuery {
            search: q.search,
            realm_id: q.realm_id,
            host_id: q.host_id,
            cursor: q.cursor,
            limit: if q.limit == 0 {
                DEFAULT_PAGE_LIMIT
            } else {
                q.limit
            },
        };
        let page = core.search_accounts(case_id, source_id, query)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_get_account(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    account_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let account_id = unsafe { require_cstr(account_id, "account_id") }?;
        let account = core.get_account(case_id, source_id, account_id)?;
        write_json_out(out_json, &account)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_account_attributes(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    query_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let q: FfiAttributeQuery = unsafe { parse_json_required(query_json, "query_json") }?;
        let query = AttributeQuery {
            account_id: q.account_id,
            cursor: q.cursor,
            limit: q.limit,
        };
        let page = core.list_account_attributes(case_id, source_id, query)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_account_associations(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    query_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let q: FfiAssociationQuery = unsafe { parse_json_required(query_json, "query_json") }?;
        let query = AssociationQuery {
            account_id: q.account_id,
            kind: q.kind,
            cursor: q.cursor,
            limit: q.limit,
        };
        let page = core.list_account_associations(case_id, source_id, query)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_account_credentials(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    query_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let q: FfiCredentialQuery = unsafe { parse_json_required(query_json, "query_json") }?;
        let query = CredentialQuery {
            account_id: q.account_id,
            cursor: q.cursor,
            limit: q.limit,
        };
        let page = core.list_account_credentials(case_id, source_id, query)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_get_account_credential(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    account_id: *const c_char,
    credential_id: *const c_char,
    out_secret_json: *mut MartyrdomSecretBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let account_id = unsafe { require_cstr(account_id, "account_id") }?;
        let credential_id = unsafe { require_cstr(credential_id, "credential_id") }?;
        let credential =
            core.get_account_credential(case_id, source_id, account_id, credential_id)?;
        write_secret_json_out(out_secret_json, &credential)
    })
}
