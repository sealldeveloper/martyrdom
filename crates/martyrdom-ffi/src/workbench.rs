use std::{
    ffi::{c_char, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    ptr,
};

use martyrdom_workbench::{
    WorkbenchError,
    application_dispatch::{self, ApplicationViewerKind, MediaFormat},
    artifact_taxonomy, biography,
    bmp_preflight::{self, BmpPreflightError},
    coverage,
    evidence_links::{self, EvidenceLinkMode},
    extract, finder_preview,
    firmware::{self, FirmwareImportOptions},
    gallery::{self, GalleryClusterFilter, GalleryItemSummary},
    geolocation::{self, GeoQuery},
    hex_search::{self, SearchMode},
    html_document, i30,
    investigation::{
        self,
        conversations::ConversationThreadKey,
        history::HistoryCategory,
        notebook::NotebookEntry,
        report::ReportOptions,
        similarity,
    },
    lab::{self, LabAction},
    linux_snapshot,
    memory::{self, MemoryProcessFilter, MemoryRelatedFilter},
    safe_preview::{self, SafePreview},
    sessions, snapshots, sqlite_preview,
    structured::{self, StructuredKind},
    technique_selection,
    tiff_preflight::{self, TiffPreflightError},
    wifi_preview,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{
    FfiError, FfiResult, MartyrdomBuffer, MartyrdomCancelToken, MartyrdomCore, MartyrdomError,
    MartyrdomExtractProgressCallback, MartyrdomInvestigationSnapshot, MartyrdomSafePreview,
    MartyrdomSafePreviewKind, MartyrdomStatus, guard_ffi, optional_cancel_token, optional_cstr,
    parse_json_or_default, parse_json_required, require_bytes, require_core, require_cstr,
    require_out_ptr, require_snapshot, require_utf8_bytes, write_json_out, write_utf8_out,
};

fn default_hex_max_matches() -> usize {
    64
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiHexSearchRequest {
    query: String,
    #[serde(default)]
    mode: Option<SearchMode>,
    #[serde(default)]
    start_offset: u64,
    #[serde(default = "default_hex_max_matches")]
    max_matches: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileClassification {
    viewer_kind: ApplicationViewerKind,
    media_format: Option<MediaFormat>,
    safe_preview_max_bytes: Option<u64>,
    structured_kind: Option<StructuredKind>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FfiGalleryAnalyzeOutput {
    summary: GalleryItemSummary,
    has_rgba: bool,
    rgba_width: Option<u32>,
    rgba_height: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InvestigationSnapshotSummary<'a> {
    case_id: &'a str,
    row_count: usize,
    partial: bool,
}

fn default_timeline_buckets() -> usize {
    24
}

fn default_investigation_limit() -> usize {
    250
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiTimelineRequest {
    #[serde(default = "default_timeline_buckets")]
    bucket_count: usize,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    newest_first: bool,
    #[serde(default = "default_investigation_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
}

fn default_conversations_page_size() -> usize {
    100
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiConversationsRequest {
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    thread: Option<ConversationThreadKey>,
    #[serde(default)]
    page: usize,
    #[serde(default = "default_conversations_page_size")]
    page_size: usize,
}

fn default_graph_page_size() -> usize {
    100
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiGraphNeighborsRequest {
    #[serde(alias = "sourceId")]
    source: String,
    id: String,
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    page: usize,
    #[serde(default = "default_graph_page_size")]
    page_size: usize,
}

fn default_similarity_metric() -> String {
    "phash".to_owned()
}

fn default_similarity_max_distance() -> u32 {
    10
}

fn default_similarity_limit() -> usize {
    100
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiSimilarityFindRequest {
    reference_source: String,
    reference_id: String,
    #[serde(default = "default_similarity_metric")]
    metric: String,
    #[serde(default = "default_similarity_max_distance")]
    max_distance: u32,
    #[serde(default)]
    other_sources_only: bool,
    #[serde(default = "default_similarity_limit")]
    limit: usize,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiHistoryRequest {
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    category: Option<HistoryCategory>,
    #[serde(default)]
    focus_source: Option<String>,
    #[serde(default)]
    focus_path: Option<String>,
    #[serde(default)]
    newest_first: bool,
    #[serde(default = "default_investigation_limit")]
    limit: usize,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiMemoryProcessFilter {
    #[serde(default)]
    query: String,
    #[serde(default)]
    terminated_only: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiMemoryRelatedFilter {
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiFirmwareImportOptions {
    #[serde(default)]
    candidate_index: usize,
    #[serde(default)]
    second_index: Option<usize>,
    #[serde(default)]
    compare: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FirmwareOverlayReport {
    regular_files: usize,
    comparison: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImagePreflightDimensions {
    width: u32,
    height: u32,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiTechniqueSelectionRequest {
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    selection: Vec<String>,
}

unsafe fn with_cancel_hook<T>(
    cancel_or_null: *const MartyrdomCancelToken,
    f: impl FnOnce(Option<&dyn Fn() -> bool>) -> T,
) -> T {
    if cancel_or_null.is_null() {
        f(None)
    } else {
        let token = unsafe { optional_cancel_token(cancel_or_null) };
        let check = || token.is_cancelled();
        f(Some(&check))
    }
}

fn validate_similarity_metric(metric: &str) -> FfiResult<()> {
    if similarity::SUPPORTED_METRICS.contains(&metric) {
        Ok(())
    } else {
        Err(FfiError::invalid_arg(format!(
            "metric must be one of: {}",
            similarity::SUPPORTED_METRICS.join(", ")
        )))
    }
}

/* ============================================================================
 * Extraction & Hex Search (2)
 * ============================================================================ */

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_extract_file(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    destination_path: *const c_char,
    max_content_bytes: u64,
    cancel_or_null: *const MartyrdomCancelToken,
    progress_cb_or_null: MartyrdomExtractProgressCallback,
    user_data: *mut c_void,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let destination = unsafe { require_cstr(destination_path, "destination_path") }?;
        let effective_max = if max_content_bytes == 0 {
            core.max_content_bytes()
        } else {
            max_content_bytes
        };
        let progress_fn = move |bytes: u64, files: u64, folders: u64| {
            if let Some(cb) = progress_cb_or_null {
                unsafe {
                    cb(bytes, files, folders, user_data);
                }
            }
        };
        let on_progress: Option<&dyn Fn(u64, u64, u64)> = progress_cb_or_null
            .map(|_| &progress_fn as &dyn Fn(u64, u64, u64));

        let report = unsafe {
            with_cancel_hook(cancel_or_null, |canceled| {
                extract::lookup_and_extract_typed(
                    core,
                    case_id,
                    file_id,
                    Path::new(destination),
                    effective_max,
                    canceled,
                    on_progress,
                )
            })
        }
        .map_err(FfiError::from_workbench_error)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_hex_search_file(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    request_json: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let req: FfiHexSearchRequest =
            unsafe { parse_json_required(request_json, "request_json") }?;

        let (query_str, mode) = match req.mode {
            Some(mode) => (req.query, mode),
            None => {
                let parsed = hex_search::parse_search_pattern(&req.query)
                    .map_err(|e| FfiError::bad_request(e.to_string()))?;
                (parsed.label, parsed.mode)
            }
        };

        let report = unsafe {
            with_cancel_hook(cancel_or_null, |canceled| {
                hex_search::search_file(
                    core,
                    case_id,
                    file_id,
                    &query_str,
                    mode,
                    req.start_offset,
                    req.max_matches,
                    canceled,
                )
            })
        }
        .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

/* ============================================================================
 * Previews & Classifiers (8)
 * ============================================================================ */

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_classify_file(
    mime_type: *const c_char,
    file_name: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let mime = unsafe { require_cstr(mime_type, "mime_type") }?;
        let name = unsafe { require_cstr(file_name, "file_name") }?;
        let classification = FileClassification {
            viewer_kind: application_dispatch::infer_application_viewer_kind(mime, name),
            media_format: application_dispatch::media_format(mime, name),
            safe_preview_max_bytes: safe_preview::max_bytes_for_file(mime, name),
            structured_kind: structured::kind(name, mime),
        };
        write_json_out(out_json, &classification)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_decode_safe_preview(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    max_bytes: u64,
    out_preview: *mut MartyrdomSafePreview,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let slot = unsafe { require_out_ptr(out_preview, "out_preview") }?;
        *slot = MartyrdomSafePreview::empty();
        let effective_max = if max_bytes == 0 {
            core.max_content_bytes()
        } else {
            max_bytes
        };
        let preview = safe_preview::decode_indexed_file(core, case_id, file_id, effective_max)
            .map_err(FfiError::from_workbench)?;
        *slot = match preview {
            SafePreview::Image(img) => MartyrdomSafePreview {
                kind: MartyrdomSafePreviewKind::ImageRgba,
                width: img.width,
                height: img.height,
                data: MartyrdomBuffer::from_bytes(img.rgba),
            },
            SafePreview::HtmlSource(html) => MartyrdomSafePreview {
                kind: MartyrdomSafePreviewKind::HtmlSource,
                width: 0,
                height: 0,
                data: MartyrdomBuffer::from_utf8(html),
            },
        };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_safe_preview_free(preview: MartyrdomSafePreview) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        preview.data.free();
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_structured_preview(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    max_bytes: u64,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let effective_max = if max_bytes == 0 {
            core.max_content_bytes()
        } else {
            max_bytes
        };
        let preview = structured::load_preview(core, case_id, file_id, effective_max)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &preview)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_parse_i30(
    bytes: *const u8,
    len: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let data = unsafe { require_bytes(bytes, len, "bytes") }?;
        let parsed = i30::parse(data).map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &parsed)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_parse_sqlite_preview(
    bytes: *const u8,
    len: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let data = unsafe { require_bytes(bytes, len, "bytes") }?;
        let parsed = sqlite_preview::parse(data).map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &parsed)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_parse_finder_preview(
    file_name: *const c_char,
    bytes: *const u8,
    len: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let name = unsafe { require_cstr(file_name, "file_name") }?;
        let data = unsafe { require_bytes(bytes, len, "bytes") }?;
        let parsed = finder_preview::parse(name, data).map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &parsed)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_wifi_preview(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    target_json: *const c_char,
    max_bytes: u64,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let target: wifi_preview::Target =
            unsafe { parse_json_required(target_json, "target_json") }?;
        let effective_max = if max_bytes == 0 {
            core.max_content_bytes()
        } else {
            max_bytes
        };
        let file = core.get_file(case_id, file_id)?;
        let preview = wifi_preview::load(core, &file, effective_max, target)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &preview)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_preflight_image(
    kind: *const c_char,
    bytes: *const u8,
    len: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let kind = unsafe { require_cstr(kind, "kind") }?;
        let data = unsafe { require_bytes(bytes, len, "bytes") }?;
        let (width, height) = match kind.trim().to_ascii_lowercase().as_str() {
            "bmp" => bmp_preflight::check_bmp(data).map_err(|err| {
                let code = match err {
                    BmpPreflightError::EncodedLimit | BmpPreflightError::DimensionLimit => {
                        MartyrdomStatus::PayloadTooLarge
                    }
                    _ => MartyrdomStatus::BadRequest,
                };
                FfiError {
                    code,
                    message: format!("BMP preflight failed: {err:?}"),
                }
            })?,
            "tiff" => tiff_preflight::check_tiff(data).map_err(|err| {
                let code = match err {
                    TiffPreflightError::EncodedLimit | TiffPreflightError::DimensionLimit => {
                        MartyrdomStatus::PayloadTooLarge
                    }
                    _ => MartyrdomStatus::BadRequest,
                };
                FfiError {
                    code,
                    message: format!("TIFF preflight failed: {err:?}"),
                }
            })?,
            _ => {
                return Err(FfiError::invalid_arg(
                    "kind must be \"bmp\" or \"tiff\"",
                ));
            }
        };
        write_json_out(out_json, &ImagePreflightDimensions { width, height })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_parse_safe_html(
    html_utf8: *const u8,
    html_len: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let html = unsafe { require_utf8_bytes(html_utf8, html_len, "html_utf8") }?;
        let doc = html_document::parse_safe_html(html);
        write_json_out(out_json, &doc)
    })
}

/* ============================================================================
 * Lab Analyzers (2)
 * ============================================================================ */

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_lab_list_readers(
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let readers = lab::list_readers();
        write_json_out(out_json, &readers)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_lab_run_action(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    action_json: *const c_char,
    out_report_json: *mut MartyrdomBuffer,
    out_sheet_rgb_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let action: LabAction = unsafe { parse_json_required(action_json, "action_json") }?;
        let _ = unsafe { require_out_ptr(out_report_json, "out_report_json") }?;
        if !out_sheet_rgb_or_null.is_null() {
            unsafe {
                *out_sheet_rgb_or_null = MartyrdomBuffer::empty();
            }
        }
        let report = lab::run_file_action(core, case_id, file_id, action)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_report_json, &report)?;
        if !out_sheet_rgb_or_null.is_null()
            && let Some((_w, _h, rgb)) = report.sheet_rgb
        {
            unsafe {
                *out_sheet_rgb_or_null = MartyrdomBuffer::from_bytes(rgb);
            }
        }
        Ok(())
    })
}

/* ============================================================================
 * Investigation Workspaces (8)
 * ============================================================================ */

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_file_biography(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let report = unsafe {
            with_cancel_hook(cancel_or_null, |canceled| {
                biography::run_cancellable(core, case_id, file_id, canceled)
            })
        }
        .map_err(FfiError::from_workbench_error)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_compare_snapshots(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_a_id: *const c_char,
    source_b_id: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_a = unsafe { require_cstr(source_a_id, "source_a_id") }?;
        let source_b = unsafe { require_cstr(source_b_id, "source_b_id") }?;
        let report = unsafe {
            with_cancel_hook(cancel_or_null, |canceled| {
                snapshots::run_cancellable(core, case_id, source_a, source_b, canceled)
            })
        }
        .map_err(FfiError::from_workbench_error)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_activity_sessions(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    gap_minutes: i64,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let effective_gap = if gap_minutes <= 0 {
            sessions::DEFAULT_GAP_MINUTES
        } else {
            gap_minutes
        };
        let report = unsafe {
            with_cancel_hook(cancel_or_null, |canceled| {
                sessions::run_with_gap_cancellable(core, case_id, source_id, effective_gap, canceled)
            })
        }
        .map_err(FfiError::from_workbench_error)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_evidence_links(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id_or_null: *const c_char,
    mode: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let mode_str = unsafe { require_cstr(mode, "mode") }?;
        let link_mode = match mode_str.trim().to_ascii_lowercase().as_str() {
            "downloads" => EvidenceLinkMode::Downloads,
            "devices" => EvidenceLinkMode::Devices,
            _ => {
                return Err(FfiError::invalid_arg(
                    "mode must be \"downloads\" or \"devices\"",
                ));
            }
        };
        let report = unsafe {
            with_cancel_hook(cancel_or_null, |canceled| {
                evidence_links::run_scoped_cancellable(core, case_id, source_id, link_mode, canceled)
            })
        }
        .map_err(FfiError::from_workbench_error)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_gallery_analyze_file(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    file_id: *const c_char,
    ocr: bool,
    out_json: *mut MartyrdomBuffer,
    out_rgba_or_null: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let file_id = unsafe { require_cstr(file_id, "file_id") }?;
        let _ = unsafe { require_out_ptr(out_json, "out_json") }?;
        if !out_rgba_or_null.is_null() {
            unsafe {
                *out_rgba_or_null = MartyrdomBuffer::empty();
            }
        }
        let result =
            gallery::analyze_file(core, case_id, file_id, ocr).map_err(FfiError::from_workbench)?;
        let (has_rgba, rgba_width, rgba_height, rgba_bytes) = match result.rgba {
            Some((w, h, bytes)) => (true, Some(w), Some(h), Some(bytes)),
            None => (false, None, None, None),
        };
        let payload = FfiGalleryAnalyzeOutput {
            summary: result.summary,
            has_rgba,
            rgba_width,
            rgba_height,
        };
        write_json_out(out_json, &payload)?;
        if !out_rgba_or_null.is_null()
            && let Some(bytes) = rgba_bytes
        {
            unsafe {
                *out_rgba_or_null = MartyrdomBuffer::from_bytes(bytes);
            }
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_gallery_cluster(
    items_json: *const c_char,
    filter_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let items: Vec<GalleryItemSummary> =
            unsafe { parse_json_required(items_json, "items_json") }?;
        let filter: GalleryClusterFilter =
            unsafe { parse_json_or_default(filter_json_or_null, "filter_json") }?;
        let report = gallery::cluster_items(&items, &filter);
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_case_coverage(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let report = coverage::compute(core, case_id).map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_geolocation_extract(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    query_json_or_null: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let query: GeoQuery = unsafe { parse_json_or_default(query_json_or_null, "query_json") }?;
        let report = unsafe {
            with_cancel_hook(cancel_or_null, |canceled| {
                geolocation::extract_cancellable(core, case_id, &query, canceled)
            })
        }
        .map_err(FfiError::from_workbench_error)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_plan_technique_selection(
    core: *const MartyrdomCore,
    case_id_or_null: *const c_char,
    source_id_or_null: *const c_char,
    source_kind: *const c_char,
    request_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { optional_cstr(case_id_or_null, "case_id") }?;
        let source_id = unsafe { optional_cstr(source_id_or_null, "source_id") }?;
        let source_kind = unsafe { require_cstr(source_kind, "source_kind") }?;
        let req: FfiTechniqueSelectionRequest =
            unsafe { parse_json_or_default(request_json_or_null, "request_json") }?;
        let catalog = core.list_techniques();
        let selected = match req.preset.as_deref() {
            Some(raw_preset) => match raw_preset.trim().to_ascii_lowercase().as_str() {
                "all" => technique_selection::all_ids(&catalog),
                "compatible" => technique_selection::compatible_ids(&catalog, source_kind),
                "defaults" | "default" => technique_selection::default_ids(&catalog, source_kind),
                "missing" => {
                    if let (Some(cid), Some(sid)) = (case_id, source_id)
                        && !cid.is_empty()
                        && !sid.is_empty()
                    {
                        let jobs = core.technique_coverage(cid)?;
                        technique_selection::missing_ids(&catalog, source_kind, &jobs, sid)
                    } else {
                        technique_selection::missing_ids(
                            &catalog,
                            source_kind,
                            &[],
                            source_id.unwrap_or(""),
                        )
                    }
                }
                _ => {
                    return Err(FfiError::invalid_arg(
                        "preset must be \"all\", \"compatible\", \"defaults\", or \"missing\"",
                    ));
                }
            },
            None => req.selection,
        };
        let plan = technique_selection::plan_selection(&catalog, source_kind, &selected);
        write_json_out(out_json, &plan)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_artifact_taxonomy(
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
        let report = artifact_taxonomy::build_taxonomy(&facets);
        write_json_out(out_json, &report)
    })
}

/* ============================================================================
 * Investigation Snapshot, Views, Notebook & HTML Report (18)
 * ============================================================================ */

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_snapshot_load(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    cancel_or_null: *const MartyrdomCancelToken,
    out_snapshot: *mut *mut MartyrdomInvestigationSnapshot,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let slot = unsafe { require_out_ptr(out_snapshot, "out_snapshot") }?;
        *slot = ptr::null_mut();
        let snap = unsafe {
            with_cancel_hook(cancel_or_null, |canceled| {
                investigation::load_snapshot_cancellable(core, case_id, canceled)
            })
        }
        .map_err(FfiError::from_workbench_error)?;
        *slot = Box::into_raw(Box::new(MartyrdomInvestigationSnapshot { inner: snap }));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_snapshot_summary(
    snapshot: *const MartyrdomInvestigationSnapshot,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let summary = InvestigationSnapshotSummary {
            case_id: &snap.case_id,
            row_count: snap.rows.len(),
            partial: snap.partial,
        };
        write_json_out(out_json, &summary)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_snapshot_get_item(
    snapshot: *const MartyrdomInvestigationSnapshot,
    source_id: *const c_char,
    item_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let item_id = unsafe { require_cstr(item_id, "item_id") }?;
        let item = snap.get_item(source_id, item_id);
        write_json_out(out_json, &item)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_snapshot_page_items(
    snapshot: *const MartyrdomInvestigationSnapshot,
    offset: usize,
    limit: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let effective_limit = if limit == 0 {
            default_investigation_limit()
        } else {
            limit
        };
        let page = snap.page_items(offset, effective_limit);
        write_json_out(out_json, &page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_snapshot_free(
    snapshot: *mut MartyrdomInvestigationSnapshot,
) {
    if !snapshot.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let _ = Box::from_raw(snapshot);
        }));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_query(
    snapshot: *const MartyrdomInvestigationSnapshot,
    query: *const c_char,
    limit: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let query = unsafe { require_cstr(query, "query") }?;
        let effective_limit = if limit == 0 { 500 } else { limit };
        let report = investigation::query::evaluate(snap, query, effective_limit)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_timeline(
    snapshot: *const MartyrdomInvestigationSnapshot,
    request_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let req: FfiTimelineRequest =
            unsafe { parse_json_or_default(request_json_or_null, "request_json") }?;
        let buckets = if req.bucket_count == 0 {
            default_timeline_buckets()
        } else {
            req.bucket_count
        };
        let limit = if req.limit == 0 {
            default_investigation_limit()
        } else {
            req.limit
        };
        let report = investigation::timeline::build_with_order(
            snap,
            buckets,
            req.filter.as_deref(),
            req.newest_first,
            limit,
            req.offset,
        );
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_conversations(
    snapshot: *const MartyrdomInvestigationSnapshot,
    request_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let req: FfiConversationsRequest =
            unsafe { parse_json_or_default(request_json_or_null, "request_json") }?;
        let page_size = if req.page_size == 0 {
            default_conversations_page_size()
        } else {
            req.page_size
        };
        let report = investigation::conversations::list(
            snap,
            req.filter.as_deref(),
            req.thread.as_ref(),
            req.page,
            page_size,
        );
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_graph_anchors(
    snapshot: *const MartyrdomInvestigationSnapshot,
    query_or_null: *const c_char,
    limit: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let query = unsafe { optional_cstr(query_or_null, "query") }?;
        let effective_limit = if limit == 0 { 100 } else { limit };
        let anchors = investigation::graph::search_anchors(snap, query, effective_limit);
        write_json_out(out_json, &anchors)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_graph_neighbors(
    snapshot: *const MartyrdomInvestigationSnapshot,
    request_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let req: FfiGraphNeighborsRequest =
            unsafe { parse_json_required(request_json, "request_json") }?;
        let page_size = if req.page_size == 0 {
            default_graph_page_size()
        } else {
            req.page_size
        };
        let report = investigation::graph::neighbors(
            snap,
            &req.source,
            &req.id,
            req.field.as_deref(),
            req.page,
            page_size,
        );
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_similarity_references(
    snapshot: *const MartyrdomInvestigationSnapshot,
    metric: *const c_char,
    filter_or_null: *const c_char,
    limit: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let metric = unsafe { require_cstr(metric, "metric") }?;
        validate_similarity_metric(metric)?;
        let filter = unsafe { optional_cstr(filter_or_null, "filter") }?;
        let effective_limit = if limit == 0 { 200 } else { limit };
        let refs = similarity::list_references(snap, metric, filter, effective_limit);
        write_json_out(out_json, &refs)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_similarity_find(
    snapshot: *const MartyrdomInvestigationSnapshot,
    request_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let req: FfiSimilarityFindRequest =
            unsafe { parse_json_required(request_json, "request_json") }?;
        validate_similarity_metric(&req.metric)?;
        let limit = if req.limit == 0 {
            default_similarity_limit()
        } else {
            req.limit
        };
        let report = similarity::find_similar(
            snap,
            &req.reference_source,
            &req.reference_id,
            &req.metric,
            req.max_distance,
            req.other_sources_only,
            limit,
        );
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_investigation_history(
    snapshot: *const MartyrdomInvestigationSnapshot,
    request_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let snap = unsafe { require_snapshot(snapshot) }?;
        let req: FfiHistoryRequest =
            unsafe { parse_json_or_default(request_json_or_null, "request_json") }?;
        let focus = match (req.focus_source.as_deref(), req.focus_path.as_deref()) {
            (Some(src), Some(path)) => Some((src, path)),
            (None, None) => None,
            _ => {
                return Err(FfiError::invalid_arg(
                    "focusSource and focusPath must be provided together",
                ));
            }
        };
        let limit = if req.limit == 0 {
            default_investigation_limit()
        } else {
            req.limit
        };
        let report = investigation::history::build_filtered(
            snap,
            req.filter.as_deref(),
            req.category,
            focus,
            req.newest_first,
            limit,
        );
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_notebook_load(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let book = investigation::notebook::load(core.data_dir(), case_id)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &book)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_notebook_upsert(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    entry_json: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let entry: NotebookEntry = unsafe { parse_json_required(entry_json, "entry_json") }?;
        let book = investigation::notebook::upsert(core.data_dir(), case_id, entry)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &book)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_notebook_remove(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    kind: *const c_char,
    entry_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let kind = unsafe { require_cstr(kind, "kind") }?;
        let entry_id = unsafe { require_cstr(entry_id, "entry_id") }?;
        let book =
            investigation::notebook::remove(core.data_dir(), case_id, source_id, kind, entry_id)
                .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &book)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_report_render_html(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    options_json_or_null: *const c_char,
    out_html_utf8: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let options: ReportOptions =
            unsafe { parse_json_or_default(options_json_or_null, "options_json") }?;
        let html = investigation::report::render_html(core.data_dir(), case_id, &options)
            .map_err(FfiError::from_workbench)?;
        write_utf8_out(out_html_utf8, html)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_report_write_html(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    destination_path: *const c_char,
    options_json_or_null: *const c_char,
    out_path_utf8: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let destination_path = unsafe { require_cstr(destination_path, "destination_path") }?;
        let options: ReportOptions =
            unsafe { parse_json_or_default(options_json_or_null, "options_json") }?;
        let _ = unsafe { require_out_ptr(out_path_utf8, "out_path_utf8") }?;
        let destination = core.export_destination(Path::new(destination_path))?;
        let html = investigation::report::render_html(core.data_dir(), case_id, &options)
            .map_err(FfiError::from_workbench)?;
        investigation::report::write_html_noclobber(&destination, &html)
            .map_err(|e| FfiError::from_workbench_error(WorkbenchError::from(e)))?;
        write_utf8_out(out_path_utf8, destination.to_string_lossy().into_owned())
    })
}

/* ============================================================================
 * Memory, Linux Snapshot & Firmware (11)
 * ============================================================================ */

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_linux_snapshot_build(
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
        let report = linux_snapshot::build_for_source(core, case_id, source_id)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_explorer_load(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    primary_source_id: *const c_char,
    other_source_id_or_null: *const c_char,
    other_is_disk: bool,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let primary_source_id = unsafe { require_cstr(primary_source_id, "primary_source_id") }?;
        let other_source_id = unsafe { optional_cstr(other_source_id_or_null, "other_source_id") }?;
        let snapshot =
            memory::load(core, case_id, primary_source_id, other_source_id, other_is_disk)
                .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &snapshot)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_compare_sources(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    before_source_id: *const c_char,
    after_source_id: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let before_source_id = unsafe { require_cstr(before_source_id, "before_source_id") }?;
        let after_source_id = unsafe { require_cstr(after_source_id, "after_source_id") }?;
        let report = memory::compare_sources(core, case_id, before_source_id, after_source_id)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_timeline(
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
        let report = memory::timeline_for_source(core, case_id, source_id)
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_process_tree(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    filter_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let filter = match unsafe { optional_cstr(filter_json_or_null, "filter_json") }? {
            None => None,
            Some(raw) if raw.trim().is_empty() => None,
            Some(raw) => {
                let parsed: FfiMemoryProcessFilter =
                    serde_json::from_str(raw).map_err(FfiError::json)?;
                Some(MemoryProcessFilter {
                    query: parsed.query,
                    terminated_only: parsed.terminated_only,
                })
            }
        };
        let report = memory::process_tree_for_source(core, case_id, source_id, filter.as_ref())
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_related_evidence(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    memory_source_id: *const c_char,
    disk_source_id_or_null: *const c_char,
    filter_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let memory_source_id = unsafe { require_cstr(memory_source_id, "memory_source_id") }?;
        let disk_source_id = unsafe { optional_cstr(disk_source_id_or_null, "disk_source_id") }?;
        let filter = match unsafe { optional_cstr(filter_json_or_null, "filter_json") }? {
            None => None,
            Some(raw) if raw.trim().is_empty() => None,
            Some(raw) => {
                let parsed: FfiMemoryRelatedFilter =
                    serde_json::from_str(raw).map_err(FfiError::json)?;
                Some(MemoryRelatedFilter {
                    pid: parsed.pid,
                    name: parsed.name,
                })
            }
        };
        let report = memory::related_for_sources(
            core,
            case_id,
            memory_source_id,
            disk_source_id,
            filter.as_ref(),
        )
        .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_coverage(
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
        let jobs = core.list_jobs(case_id)?;
        let snapshot =
            memory::load(core, case_id, source_id, None, false).map_err(FfiError::from_workbench)?;
        let report =
            memory::coverage_report(&jobs, source_id, &snapshot.primary, memory::is_snapshot(&source));
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_export_timeline_csv(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    destination_path: *const c_char,
    out_rows_written: *mut usize,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let destination_path = unsafe { require_cstr(destination_path, "destination_path") }?;
        let rows_slot = unsafe { require_out_ptr(out_rows_written, "out_rows_written") }?;
        *rows_slot = 0;
        let destination = core.export_destination(Path::new(destination_path))?;
        let _ = core.get_source(case_id, source_id)?;
        let snapshot =
            memory::load(core, case_id, source_id, None, false).map_err(FfiError::from_workbench)?;
        let written = memory::export_timeline_csv(&destination, &snapshot.primary)
            .map_err(FfiError::from_workbench)?;
        *rows_slot = written;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_snapshot_attach(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    workspace_dir: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let workspace_dir = unsafe { require_cstr(workspace_dir, "workspace_dir") }?;
        let report = memory::attach(core, case_id, source_id, Path::new(workspace_dir))
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_memory_snapshot_run(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    source_id: *const c_char,
    workspace_dir: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let source_id = unsafe { require_cstr(source_id, "source_id") }?;
        let workspace_dir = unsafe { require_cstr(workspace_dir, "workspace_dir") }?;
        let report = memory::run(core, case_id, source_id, Path::new(workspace_dir))
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_firmware_scan(
    image_path: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let image_path = unsafe { require_cstr(image_path, "image_path") }?;
        let summary =
            firmware::scan_firmware(Path::new(image_path)).map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &summary)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_firmware_import(
    image_path: *const c_char,
    destination_dir: *const c_char,
    options_json_or_null: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let image_path = unsafe { require_cstr(image_path, "image_path") }?;
        let destination_dir = unsafe { require_cstr(destination_dir, "destination_dir") }?;
        let opts: FfiFirmwareImportOptions =
            unsafe { parse_json_or_default(options_json_or_null, "options_json") }?;
        let options = FirmwareImportOptions {
            candidate_index: opts.candidate_index,
            second_index: opts.second_index,
            compare: opts.compare,
        };
        let report = firmware::import_firmware_image_with_options(
            Path::new(image_path),
            Path::new(destination_dir),
            &options,
        )
        .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_firmware_inspect_tree(
    root_dir: *const c_char,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let root_dir = unsafe { require_cstr(root_dir, "root_dir") }?;
        let inventory = firmware::inventory::inspect_folder(Path::new(root_dir))
            .map_err(FfiError::from_workbench)?;
        write_json_out(out_json, &inventory)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_firmware_merge_overlay(
    lower_dir: *const c_char,
    upper_dir: *const c_char,
    output_dir: *const c_char,
    compare: bool,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let lower_dir = unsafe { require_cstr(lower_dir, "lower_dir") }?;
        let upper_dir = unsafe { require_cstr(upper_dir, "upper_dir") }?;
        let output_dir = unsafe { require_cstr(output_dir, "output_dir") }?;
        let (regular_files, comparison) = firmware::overlay::merge_layers(
            Path::new(lower_dir),
            Path::new(upper_dir),
            Path::new(output_dir),
            compare,
        )
        .map_err(FfiError::from_workbench)?;
        write_json_out(
            out_json,
            &FirmwareOverlayReport {
                regular_files,
                comparison,
            },
        )
    })
}
