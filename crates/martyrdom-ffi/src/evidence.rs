use std::ffi::c_char;

use martyrdom_api::strings::StringsQuery;
use martyrdom_core::models::{ArtifactQuery, FileHierarchyQuery, FileQuery, FileRecord};

use crate::types::{
    MartyrdomBuffer, MartyrdomContentSlice, MartyrdomCore, MartyrdomError, MartyrdomSecretBuffer,
    MartyrdomStatus, guard_ffi, optional_cstr, parse_json_or_default, parse_json_required,
    require_core, require_cstr, require_out_ptr, write_bytes_out, write_json_out,
    write_secret_json_out,
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_files(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    query_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let query: FileQuery = unsafe { parse_json_or_default(query_json_or_null, "query_json") }?;
        let page = core.list_files(case_id, query)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_get_file(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let file = core.get_file(case_id, file_id)?;
        write_json_out(out_json, &file)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_file_children(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    parent_id: *const c_char,
    query_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let parent_id = unsafe { require_cstr(parent_id, "parent_id") }?;
        let query: FileHierarchyQuery =
            unsafe { parse_json_or_default(query_json_or_null, "query_json") }?;
        let page = core.file_children(case_id, source_id, parent_id, query)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_is_image_slack(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_record_json: *const c_char,
    out_is_slack: *mut bool,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let slot = unsafe { require_out_ptr(out_is_slack, "out_is_slack") }?;
        let mut value: serde_json::Value =
            unsafe { parse_json_required(file_record_json, "file_record_json") }?;
        if let Some(map) = value.as_object_mut() {
            map.entry("caseId".to_owned())
                .or_insert_with(|| serde_json::Value::String(case_id.to_owned()));
        }
        let record: FileRecord =
            serde_json::from_value(value).map_err(crate::types::FfiError::json)?;
        *slot = core.is_image_slack(&record)?;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_read_file_range(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    offset: u64,
    length: u64,
    out_slice: *mut MartyrdomContentSlice,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let slot = unsafe { require_out_ptr(out_slice, "out_slice") }?;
        let slice = core.read_file_range(case_id, file_id, offset, length)?;
        *slot = MartyrdomContentSlice {
            bytes: MartyrdomBuffer::from_bytes(slice.bytes),
            mime_type: MartyrdomBuffer::from_utf8(slice.mime_type),
            offset: slice.offset,
            total: slice.total,
            partial: slice.partial,
        };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_read_strings_page(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    query_json_or_null: *const c_char,
    cursor_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let query: StringsQuery =
            unsafe { parse_json_or_default(query_json_or_null, "query_json") }?;
        let cursor = unsafe { optional_cstr(cursor_or_null, "cursor") }?;
        let page = core.read_strings_page(case_id, file_id, query, cursor)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_artifacts(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    query_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let query: ArtifactQuery =
            unsafe { parse_json_or_default(query_json_or_null, "query_json") }?;
        let page = core.list_artifacts(case_id, query)?;
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_get_artifact(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    artifact_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let artifact_id = unsafe { require_cstr(artifact_id, "artifact_id") }?;
        let artifact = core.get_artifact(case_id, artifact_id)?;
        write_json_out(out_json, &artifact)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_artifact_source_file(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    artifact_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let artifact_id = unsafe { require_cstr(artifact_id, "artifact_id") }?;
        let file = core.artifact_source_file(case_id, source_id, artifact_id)?;
        write_json_out(out_json, &file)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_reveal_artifact_secret(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    artifact_id: *const c_char,
    field_path: *const c_char,
    out_secret_json: *mut MartyrdomSecretBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let artifact_id = unsafe { require_cstr(artifact_id, "artifact_id") }?;
        let field_path = unsafe { require_cstr(field_path, "field_path") }?;
        let reveal = core.reveal_artifact_secret(case_id, source_id, artifact_id, field_path)?;
        write_secret_json_out(out_secret_json, &reveal)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_artifact_facets(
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
        let facets = core.artifact_facets(case_id, source_id)?;
        write_json_out(out_json, &facets)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_file_type_facets(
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
        let limit_opt = (limit > 0).then_some(limit);
        let facets = core.file_type_facets(case_id, source_id, cursor, limit_opt)?;
        write_json_out(out_json, &facets)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_email_clients(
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
        let clients = core.email_clients(case_id, source_id)?;
        write_json_out(out_json, &clients)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_favicon_png(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    artifact_id: *const c_char,
    out_png_bytes: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let artifact_id = unsafe { require_cstr(artifact_id, "artifact_id") }?;
        let bytes = core.favicon_png(case_id, artifact_id)?;
        write_bytes_out(out_png_bytes, bytes)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_web_artifact_tree(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let tree = core.web_artifact_tree(case_id)?;
        write_json_out(out_json, &tree)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_navigation_presence(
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
        let presence = core.navigation_presence(case_id, source_id)?;
        write_json_out(out_json, &presence)
    })
}
