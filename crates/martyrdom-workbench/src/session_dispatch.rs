//! Universal live-session operation dispatcher for Martyrdom Desktop.
//!
//! Routes `session.*`, `ui.*`, `core.*`, and `workbench.*` calls directly
//! against the desktop's in-process `NativeCore` and UI action queue, enforcing
//! fail-closed secret gating and automatic UI refreshes after mutations.

use std::{
    collections::VecDeque,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use martyrdom_api::{
    AppError, NativeCore,
    models::{
        AnalysisSecretInput, AnalysisSecretKind, ArtifactQuery, BitlockerSourceUnlock,
        CreateAnalysisRun, CreateCase, CreateDataSource, EphemeralSecret, FileHierarchyQuery,
        FileQuery, FileRecord, ProbeBitlockerSource, UpdateCase,
    },
    strings::StringsQuery,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use crate::{
    WorkbenchError, WorkbenchErrorKind,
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
    session_ipc::{
        SESSION_PROTOCOL_VERSION, SessionRequest, SessionResponse, SessionSecrets, UiAction,
        UiStateSnapshot,
    },
    sessions, snapshots, sqlite_preview,
    structured::{self, StructuredKind},
    technique_selection,
    tiff_preflight::{self, TiffPreflightError},
    wifi_preview,
};

const VALID_VIEWS: [&str; 9] = [
    "files",
    "artifacts",
    "accounts",
    "registry",
    "summary",
    "explorer",
    "web",
    "geo",
    "deleted",
];

const VALID_TOOLS: [&str; 8] = [
    "coverage",
    "snapshots",
    "gallery",
    "investigation",
    "sessions",
    "memory_explorer",
    "browser_downloads",
    "cross_device_correlation",
];

const MAX_QUEUED_UI_ACTIONS: usize = 256;
const DEFAULT_REGISTRY_PAGE_LIMIT: u16 = 100;
const DEFAULT_ACCOUNT_PAGE_LIMIT: u16 = 50;
const DEFAULT_AUDIT_OR_EVENT_LIMIT: usize = 100;
const DEFAULT_READ_FILE_LENGTH: u64 = 64 * 1024;
const DEFAULT_HEX_MAX_MATCHES: usize = 64;
const DEFAULT_TIMELINE_BUCKETS: usize = 24;
const DEFAULT_INVESTIGATION_LIMIT: usize = 250;
const DEFAULT_CONVERSATIONS_PAGE_SIZE: usize = 100;
const DEFAULT_GRAPH_PAGE_SIZE: usize = 100;
const DEFAULT_SIMILARITY_MAX_DISTANCE: u32 = 10;
const DEFAULT_SIMILARITY_LIMIT: usize = 100;
const MAX_ANALYSIS_SECRETS: usize = 48;

const SUPPORTED_OPERATIONS: &[&str] = &[
    // Session metadata
    "session.ping",
    "session.ops",
    // Live UI control
    "ui.state",
    "ui.navigate",
    "ui.select_case",
    "ui.select_source",
    "ui.select_file",
    "ui.select_artifact",
    "ui.open_tool",
    "ui.refresh",
    // Coordinator operations
    "core.health",
    "core.runtime_diagnostics",
    "core.deletion_capabilities",
    "core.list_techniques",
    "core.browse_filesystem",
    "core.list_cases",
    "core.get_case",
    "core.create_case",
    "core.update_case",
    "core.delete_case",
    "core.export_case",
    "core.import_case",
    "core.export_destination",
    "core.list_audit_events",
    "core.probe_bitlocker_source",
    "core.list_sources",
    "core.get_source",
    "core.create_source",
    "core.create_memory_source",
    "core.verified_memory_path",
    "core.delete_source",
    "core.source_summary",
    "core.source_file_roots",
    "core.start_analysis",
    "core.start_memory_analysis",
    "core.cancel_analysis_job",
    "core.retry_analysis_job",
    "core.list_jobs",
    "core.list_technique_runs",
    "core.technique_coverage",
    "core.analysis_progress",
    "core.analysis_progress_snapshot",
    "core.list_files",
    "core.get_file",
    "core.file_children",
    "core.is_image_slack",
    "core.read_file_range",
    "core.read_strings_page",
    "core.list_artifacts",
    "core.get_artifact",
    "core.artifact_source_file",
    "core.reveal_artifact_secret",
    "core.artifact_facets",
    "core.file_type_facets",
    "core.email_clients",
    "core.favicon_png",
    "core.web_artifact_tree",
    "core.navigation_presence",
    "core.registry_hive_candidates",
    "core.registry_file",
    "core.open_registry_hive",
    "core.registry_subkeys",
    "core.registry_values",
    "core.registry_search",
    "core.search_accounts",
    "core.get_account",
    "core.list_account_attributes",
    "core.list_account_associations",
    "core.list_account_credentials",
    "core.get_account_credential",
    "core.list_events_after",
    "core.recent_events",
    "core.memory_platform",
    "core.memory_symbol_root",
    // Workbench operations
    "workbench.extract_file",
    "workbench.hex_search_file",
    "workbench.classify_file",
    "workbench.decode_safe_preview",
    "workbench.structured_preview",
    "workbench.parse_i30",
    "workbench.parse_sqlite_preview",
    "workbench.parse_finder_preview",
    "workbench.wifi_preview",
    "workbench.lab_list_readers",
    "workbench.lab_run_action",
    "workbench.file_biography",
    "workbench.compare_snapshots",
    "workbench.activity_sessions",
    "workbench.evidence_links",
    "workbench.gallery_analyze_file",
    "workbench.gallery_cluster",
    "workbench.case_coverage",
    "workbench.geolocation_extract",
    "workbench.investigation_query",
    "workbench.investigation_timeline",
    "workbench.investigation_conversations",
    "workbench.investigation_graph_anchors",
    "workbench.investigation_graph_neighbors",
    "workbench.investigation_similarity_references",
    "workbench.investigation_similarity_find",
    "workbench.investigation_history",
    "workbench.investigation_page_items",
    "workbench.notebook_load",
    "workbench.notebook_upsert",
    "workbench.notebook_remove",
    "workbench.report_render_html",
    "workbench.report_write_html",
    "workbench.linux_snapshot_build",
    "workbench.memory_explorer_load",
    "workbench.memory_compare_sources",
    "workbench.memory_timeline",
    "workbench.memory_process_tree",
    "workbench.memory_related_evidence",
    "workbench.memory_coverage",
    "workbench.memory_export_timeline_csv",
    "workbench.memory_snapshot_attach",
    "workbench.memory_snapshot_run",
    "workbench.firmware_scan",
    "workbench.firmware_import",
    "workbench.firmware_inspect_tree",
    "workbench.firmware_merge_overlay",
    "workbench.preflight_image",
    "workbench.plan_technique_selection",
    "workbench.artifact_taxonomy",
    "workbench.parse_safe_html",
];

pub fn supported_operations() -> &'static [&'static str] {
    SUPPORTED_OPERATIONS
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
struct GalleryAnalyzeOutput {
    summary: GalleryItemSummary,
    has_rgba: bool,
    rgba_width: Option<u32>,
    rgba_height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HexSearchParams {
    query: String,
    #[serde(default)]
    mode: Option<SearchMode>,
    #[serde(default)]
    start_offset: u64,
    #[serde(default = "default_hex_max_matches")]
    max_matches: usize,
}

fn default_hex_max_matches() -> usize {
    DEFAULT_HEX_MAX_MATCHES
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelineParams {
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

fn default_timeline_buckets() -> usize {
    DEFAULT_TIMELINE_BUCKETS
}

fn default_investigation_limit() -> usize {
    DEFAULT_INVESTIGATION_LIMIT
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConversationsParams {
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    thread: Option<ConversationThreadKey>,
    #[serde(default)]
    page: usize,
    #[serde(default = "default_conversations_page_size")]
    page_size: usize,
}

fn default_conversations_page_size() -> usize {
    DEFAULT_CONVERSATIONS_PAGE_SIZE
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphNeighborsParams {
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

fn default_graph_page_size() -> usize {
    DEFAULT_GRAPH_PAGE_SIZE
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimilarityFindParams {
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

fn default_similarity_metric() -> String {
    "phash".to_owned()
}

fn default_similarity_max_distance() -> u32 {
    DEFAULT_SIMILARITY_MAX_DISTANCE
}

fn default_similarity_limit() -> usize {
    DEFAULT_SIMILARITY_LIMIT
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryParams {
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
struct MemoryProcessFilterParams {
    #[serde(default)]
    query: String,
    #[serde(default)]
    terminated_only: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemoryRelatedFilterParams {
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FirmwareImportOptionsParams {
    #[serde(default)]
    candidate_index: usize,
    #[serde(default)]
    second_index: Option<usize>,
    #[serde(default)]
    compare: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TechniqueSelectionParams {
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    selection: Vec<String>,
}

pub fn dispatch(
    core: &Arc<Mutex<Option<NativeCore>>>,
    ui_state: &Arc<Mutex<UiStateSnapshot>>,
    ui_actions: &Arc<Mutex<VecDeque<UiAction>>>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    allow_secrets: &Arc<AtomicBool>,
    request: SessionRequest,
) -> SessionResponse {
    if request.secrets.is_some() && !allow_secrets.load(Ordering::Acquire) {
        return secrets_disabled_err();
    }

    match dispatch_inner(core, ui_state, ui_actions, wake, allow_secrets, request) {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

fn dispatch_inner(
    core_slot: &Arc<Mutex<Option<NativeCore>>>,
    ui_state: &Arc<Mutex<UiStateSnapshot>>,
    ui_actions: &Arc<Mutex<VecDeque<UiAction>>>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    allow_secrets: &Arc<AtomicBool>,
    request: SessionRequest,
) -> Result<SessionResponse, SessionResponse> {
    let op = request.op.as_str();
    let params = &request.params;
    let secrets = request.secrets;

    match op {
        // ====================================================================
        // Session meta
        // ====================================================================
        "session.ping" => Ok(SessionResponse::ok_json(json!({
            "ok": true,
            "protocol": SESSION_PROTOCOL_VERSION,
            "secretsAllowed": allow_secrets.load(Ordering::Acquire),
        }))),
        "session.ops" => Ok(SessionResponse::ok_json(json!({
            "operations": supported_operations(),
        }))),

        // ====================================================================
        // Live UI operations
        // ====================================================================
        "ui.state" => {
            let mut snapshot = ui_state.lock().unwrap_or_else(|e| e.into_inner()).clone();
            snapshot.secrets_allowed = allow_secrets.load(Ordering::Acquire);
            ok_serializable(&snapshot)
        }
        "ui.navigate" => {
            let view = require_str(params, &["view"])?.trim().to_ascii_lowercase();
            if !VALID_VIEWS.contains(&view.as_str()) {
                return Err(SessionResponse::err(
                    "invalid_argument",
                    format!("view must be one of: {}", VALID_VIEWS.join(", ")),
                ));
            }
            queue_ui_action(
                ui_actions,
                wake,
                UiAction::Navigate { view: view.clone() },
            );
            Ok(SessionResponse::ok_json(json!({ "queued": view })))
        }
        "ui.select_case" => {
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            if let Some(core) = try_clone_core(core_slot) {
                core.get_case(case_id).map_err(err_from_app)?;
            }
            queue_ui_action(
                ui_actions,
                wake,
                UiAction::SelectCase {
                    case_id: case_id.to_owned(),
                },
            );
            Ok(SessionResponse::ok_json(json!({ "queued": case_id })))
        }
        "ui.select_source" => {
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?
                .map(str::to_owned);
            queue_ui_action(
                ui_actions,
                wake,
                UiAction::SelectSource {
                    source_id: source_id.clone(),
                },
            );
            Ok(SessionResponse::ok_json(json!({ "queued": source_id })))
        }
        "ui.select_file" => {
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            queue_ui_action(
                ui_actions,
                wake,
                UiAction::SelectFile {
                    file_id: file_id.to_owned(),
                },
            );
            Ok(SessionResponse::ok_json(json!({ "queued": file_id })))
        }
        "ui.select_artifact" => {
            let artifact_id = require_nonempty_str(params, &["artifactId", "artifact_id"])?;
            queue_ui_action(
                ui_actions,
                wake,
                UiAction::SelectArtifact {
                    artifact_id: artifact_id.to_owned(),
                },
            );
            Ok(SessionResponse::ok_json(json!({ "queued": artifact_id })))
        }
        "ui.open_tool" => {
            let tool = require_str(params, &["tool"])?.trim().to_ascii_lowercase();
            if !VALID_TOOLS.contains(&tool.as_str()) {
                return Err(SessionResponse::err(
                    "invalid_argument",
                    format!("tool must be one of: {}", VALID_TOOLS.join(", ")),
                ));
            }
            let open = optional_bool(params, &["open"])?.unwrap_or(true);
            queue_ui_action(
                ui_actions,
                wake,
                UiAction::OpenTool {
                    tool: tool.clone(),
                    open,
                },
            );
            Ok(SessionResponse::ok_json(json!({
                "queued": tool,
                "open": open,
            })))
        }
        "ui.refresh" => {
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            Ok(SessionResponse::ok_json(json!({ "queued": true })))
        }

        // ====================================================================
        // Coordinator operations (core.*)
        // ====================================================================
        "core.health" => {
            let core = require_core(core_slot)?;
            ok_serializable(&core.health())
        }
        "core.runtime_diagnostics" => {
            let core = require_core(core_slot)?;
            ok_serializable(&core.runtime_diagnostics())
        }
        "core.deletion_capabilities" => {
            let core = require_core(core_slot)?;
            ok_serializable(&core.deletion_capabilities())
        }
        "core.list_techniques" => {
            let core = require_core(core_slot)?;
            ok_serializable(&core.list_techniques())
        }
        "core.browse_filesystem" => {
            let path = optional_nonempty_str(params, &["path"])?;
            let mode = optional_nonempty_str(params, &["mode"])?;
            let response = NativeCore::browse_filesystem(path, mode).map_err(err_from_app)?;
            ok_serializable(&response)
        }
        "core.list_cases" => {
            let core = require_core(core_slot)?;
            let cases = core.list_cases().map_err(err_from_app)?;
            ok_serializable(&cases)
        }
        "core.get_case" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let record = core.get_case(case_id).map_err(err_from_app)?;
            ok_serializable(&record)
        }
        "core.create_case" => {
            let core = require_core(core_slot)?;
            let input: CreateCase = parse_nested_or_root(params, "request")?;
            let record = core.create_case(input).map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&record)
        }
        "core.update_case" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let input: UpdateCase =
                parse_nested_or_stripped(params, "request", &["caseId", "case_id"])?;
            let record = core.update_case(case_id, input).map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&record)
        }
        "core.delete_case" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            core.delete_case(case_id).map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            Ok(SessionResponse::ok_json(json!({ "deleted": true })))
        }
        "core.export_case" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let bytes = core.export_case(case_id).map_err(err_from_app)?;
            Ok(SessionResponse::ok_binary(
                json!({ "caseId": case_id, "len": bytes.len() }),
                &bytes,
            ))
        }
        "core.import_case" => {
            let core = require_core(core_slot)?;
            let encoded = require_str(params, &["packageBase64", "package_base64"])?;
            let raw = decode_base64(encoded, "packageBase64")?;
            let result = core.import_case(&raw).map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&result)
        }
        "core.export_destination" => {
            let core = require_core(core_slot)?;
            let path = require_nonempty_str(params, &["path"])?;
            let dest = core
                .export_destination(Path::new(path))
                .map_err(err_from_app)?;
            Ok(SessionResponse::ok_json(json!({
                "path": dest.to_string_lossy(),
            })))
        }
        "core.list_audit_events" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let limit = optional_usize(params, &["limit"])?
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_AUDIT_OR_EVENT_LIMIT);
            let events = core.list_audit_events(case_id, limit).map_err(err_from_app)?;
            ok_serializable(&events)
        }
        "core.probe_bitlocker_source" => {
            let core = require_core(core_slot)?;
            let path = require_nonempty_str(params, &["path"])?;
            let response = core
                .probe_bitlocker_source(ProbeBitlockerSource {
                    path: path.to_owned(),
                })
                .map_err(err_from_app)?;
            ok_serializable(&response)
        }
        "core.list_sources" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let sources = core.list_sources(case_id).map_err(err_from_app)?;
            ok_serializable(&sources)
        }
        "core.get_source" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let source = core.get_source(case_id, source_id).map_err(err_from_app)?;
            ok_serializable(&source)
        }
        "core.create_source" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let mut input: CreateDataSource =
                parse_nested_or_stripped(params, "request", &["caseId", "case_id"])?;
            reject_json_secrets_in_create_source(&input)?;
            if let Some(sec) = secrets {
                require_secrets_allowed(allow_secrets)?;
                apply_secrets_to_create_source(&sec, &mut input)?;
            }
            let record = core.create_source(case_id, input).map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&record)
        }
        "core.create_memory_source" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let memory_config = params
                .get("memoryConfig")
                .or_else(|| params.get("memory_config"))
                .cloned()
                .ok_or_else(|| {
                    SessionResponse::err("invalid_argument", "memoryConfig is required")
                })?;
            let input: CreateDataSource = parse_nested_or_stripped(
                params,
                "request",
                &["caseId", "case_id", "memoryConfig", "memory_config"],
            )?;
            reject_json_secrets_in_create_source(&input)?;
            let record = core
                .create_memory_source(case_id, input, memory_config)
                .map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&record)
        }
        "core.verified_memory_path" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let path = core
                .verified_memory_path(case_id, source_id)
                .map_err(err_from_app)?;
            Ok(SessionResponse::ok_json(json!({
                "path": path.to_string_lossy(),
            })))
        }
        "core.delete_source" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            core.delete_source(case_id, source_id)
                .map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            Ok(SessionResponse::ok_json(json!({ "deleted": true })))
        }
        "core.source_summary" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let facet_limit = optional_u16(params, &["facetLimit", "facet_limit"])?.unwrap_or(20);
            let summary = core
                .source_summary(case_id, source_id, facet_limit)
                .map_err(err_from_app)?;
            ok_serializable(&summary)
        }
        "core.source_file_roots" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let query: FileHierarchyQuery = parse_nested_or_default(
                params,
                "query",
                &["caseId", "case_id", "sourceId", "source_id"],
            )?;
            let page = core
                .source_file_roots(case_id, source_id, query)
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.start_analysis" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let mut input: CreateAnalysisRun = parse_nested_or_stripped(
                params,
                "request",
                &["caseId", "case_id", "sourceId", "source_id"],
            )?;
            reject_json_secrets_in_analysis_run(&input)?;
            if let Some(sec) = secrets {
                require_secrets_allowed(allow_secrets)?;
                apply_secrets_to_analysis_run(&sec, &mut input)?;
            }
            let response = core
                .start_analysis(case_id, source_id, input)
                .map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&response)
        }
        "core.start_memory_analysis" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let memory_config = params
                .get("memoryConfig")
                .or_else(|| params.get("memory_config"))
                .cloned()
                .ok_or_else(|| {
                    SessionResponse::err("invalid_argument", "memoryConfig is required")
                })?;
            let mut input: CreateAnalysisRun = parse_nested_or_stripped(
                params,
                "request",
                &[
                    "caseId",
                    "case_id",
                    "sourceId",
                    "source_id",
                    "memoryConfig",
                    "memory_config",
                ],
            )?;
            reject_json_secrets_in_analysis_run(&input)?;
            if let Some(sec) = secrets {
                require_secrets_allowed(allow_secrets)?;
                apply_secrets_to_analysis_run(&sec, &mut input)?;
            }
            let response = core
                .start_memory_analysis(case_id, source_id, input, memory_config)
                .map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&response)
        }
        "core.cancel_analysis_job" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let job_id = require_nonempty_str(params, &["jobId", "job_id"])?;
            let response = core
                .cancel_analysis_job(case_id, source_id, job_id)
                .map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&response)
        }
        "core.retry_analysis_job" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let job_id = require_nonempty_str(params, &["jobId", "job_id"])?;
            let response = core
                .retry_analysis_job(case_id, source_id, job_id)
                .map_err(err_from_app)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&response)
        }
        "core.list_jobs" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let jobs = core.list_jobs(case_id).map_err(err_from_app)?;
            ok_serializable(&jobs)
        }
        "core.list_technique_runs" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let runs = core
                .list_technique_runs(case_id, source_id)
                .map_err(err_from_app)?;
            ok_serializable(&runs)
        }
        "core.technique_coverage" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let jobs = core.technique_coverage(case_id).map_err(err_from_app)?;
            ok_serializable(&jobs)
        }
        "core.analysis_progress" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let progress = core
                .analysis_progress(case_id, source_id)
                .map_err(err_from_app)?;
            ok_serializable(&progress)
        }
        "core.analysis_progress_snapshot" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let snapshot = core
                .analysis_progress_snapshot(case_id, source_id)
                .map_err(err_from_app)?;
            ok_serializable(&snapshot)
        }
        "core.list_files" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let query: FileQuery = parse_nested_or_default(params, "query", &["caseId", "case_id"])?;
            let page = core.list_files(case_id, query).map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.get_file" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let file = core.get_file(case_id, file_id).map_err(err_from_app)?;
            ok_serializable(&file)
        }
        "core.file_children" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let parent_id = require_nonempty_str(params, &["parentId", "parent_id"])?;
            let query: FileHierarchyQuery = parse_nested_or_default(
                params,
                "query",
                &[
                    "caseId",
                    "case_id",
                    "sourceId",
                    "source_id",
                    "parentId",
                    "parent_id",
                ],
            )?;
            let page = core
                .file_children(case_id, source_id, parent_id, query)
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.is_image_slack" => {
            let core = require_core(core_slot)?;
            let record: FileRecord = if let Some(raw_record) = params
                .get("fileRecord")
                .or_else(|| params.get("file_record"))
            {
                let mut val = raw_record.clone();
                if let (Some(map), Some(case_id)) = (
                    val.as_object_mut(),
                    optional_nonempty_str(params, &["caseId", "case_id"])?,
                ) {
                    map.entry("caseId".to_owned())
                        .or_insert_with(|| Value::String(case_id.to_owned()));
                }
                serde_json::from_value(val).map_err(err_json)?
            } else {
                let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
                let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
                core.get_file(case_id, file_id).map_err(err_from_app)?
            };
            let is_slack = core.is_image_slack(&record).map_err(err_from_app)?;
            Ok(SessionResponse::ok_json(json!({ "isSlack": is_slack })))
        }
        "core.read_file_range" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let offset = optional_u64(params, &["offset"])?.unwrap_or(0);
            let length = optional_u64(params, &["length"])?
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_READ_FILE_LENGTH);
            let slice = core
                .read_file_range(case_id, file_id, offset, length)
                .map_err(err_from_app)?;
            Ok(SessionResponse::ok_binary(
                json!({
                    "mimeType": slice.mime_type,
                    "offset": slice.offset,
                    "total": slice.total,
                    "partial": slice.partial,
                    "len": slice.bytes.len(),
                }),
                &slice.bytes,
            ))
        }
        "core.read_strings_page" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let cursor = optional_nonempty_str(params, &["cursor"])?;
            let query: StringsQuery = parse_nested_or_default(
                params,
                "query",
                &["caseId", "case_id", "fileId", "file_id", "cursor"],
            )?;
            let page = core
                .read_strings_page(case_id, file_id, query, cursor)
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.list_artifacts" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let query: ArtifactQuery =
                parse_nested_or_default(params, "query", &["caseId", "case_id"])?;
            let page = core.list_artifacts(case_id, query).map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.get_artifact" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let artifact_id = require_nonempty_str(params, &["artifactId", "artifact_id"])?;
            let artifact = core
                .get_artifact(case_id, artifact_id)
                .map_err(err_from_app)?;
            ok_serializable(&artifact)
        }
        "core.artifact_source_file" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let artifact_id = require_nonempty_str(params, &["artifactId", "artifact_id"])?;
            let file = core
                .artifact_source_file(case_id, source_id, artifact_id)
                .map_err(err_from_app)?;
            ok_serializable(&file)
        }
        "core.reveal_artifact_secret" => {
            require_secrets_allowed(allow_secrets)?;
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let artifact_id = require_nonempty_str(params, &["artifactId", "artifact_id"])?;
            let field_path = require_nonempty_str(params, &["fieldPath", "field_path"])?;
            let reveal = core
                .reveal_artifact_secret(case_id, source_id, artifact_id, field_path)
                .map_err(err_from_app)?;
            ok_secret_serializable(&reveal)
        }
        "core.artifact_facets" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let facets = core
                .artifact_facets(case_id, source_id)
                .map_err(err_from_app)?;
            ok_serializable(&facets)
        }
        "core.file_type_facets" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let cursor = optional_nonempty_str(params, &["cursor"])?;
            let limit = optional_u16(params, &["limit"])?.filter(|&v| v > 0);
            let facets = core
                .file_type_facets(case_id, source_id, cursor, limit)
                .map_err(err_from_app)?;
            ok_serializable(&facets)
        }
        "core.email_clients" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let clients = core
                .email_clients(case_id, source_id)
                .map_err(err_from_app)?;
            ok_serializable(&clients)
        }
        "core.favicon_png" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let artifact_id = require_nonempty_str(params, &["artifactId", "artifact_id"])?;
            let bytes = core
                .favicon_png(case_id, artifact_id)
                .map_err(err_from_app)?;
            Ok(SessionResponse::ok_binary(
                json!({ "mimeType": "image/png", "len": bytes.len() }),
                &bytes,
            ))
        }
        "core.web_artifact_tree" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let tree = core.web_artifact_tree(case_id).map_err(err_from_app)?;
            ok_serializable(&tree)
        }
        "core.navigation_presence" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let presence = core
                .navigation_presence(case_id, source_id)
                .map_err(err_from_app)?;
            ok_serializable(&presence)
        }
        "core.registry_hive_candidates" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let cursor = optional_nonempty_str(params, &["cursor"])?;
            let limit = optional_u16(params, &["limit"])?
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_REGISTRY_PAGE_LIMIT);
            let (items, next_cursor) = core
                .registry_hive_candidates(case_id, source_id, cursor, limit)
                .map_err(err_from_app)?;
            Ok(SessionResponse::ok_json(json!({
                "items": items,
                "nextCursor": next_cursor,
            })))
        }
        "core.registry_file" => {
            let core = require_core(core_slot)?;
            let locator_val = extract_nested_or_root_value(params, "locator");
            let locator = serde_json::from_value(locator_val).map_err(err_json)?;
            let file = core.registry_file(&locator).map_err(err_from_app)?;
            ok_serializable(&file)
        }
        "core.open_registry_hive" => {
            let core = require_core(core_slot)?;
            let locator_val = extract_nested_or_root_value(params, "locator");
            let locator = serde_json::from_value(locator_val).map_err(err_json)?;
            let response = core
                .open_registry_hive(&locator, &Default::default())
                .map_err(err_from_app)?;
            ok_serializable(&response)
        }
        "core.registry_subkeys" => {
            let core = require_core(core_slot)?;
            let req_val = normalize_registry_page_value(
                extract_nested_or_root_value(params, "request"),
                Some("parentPath"),
            );
            let req = serde_json::from_value(req_val).map_err(err_json)?;
            let page = core
                .registry_subkeys(&req, &Default::default())
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.registry_values" => {
            let core = require_core(core_slot)?;
            let req_val = normalize_registry_page_value(
                extract_nested_or_root_value(params, "request"),
                Some("keyPath"),
            );
            let req = serde_json::from_value(req_val).map_err(err_json)?;
            let page = core
                .registry_values(&req, &Default::default())
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.registry_search" => {
            let core = require_core(core_slot)?;
            let req_val = normalize_registry_page_value(
                extract_nested_or_root_value(params, "request"),
                None,
            );
            let req = serde_json::from_value(req_val).map_err(err_json)?;
            let page = core
                .registry_search(&req, &Default::default())
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.search_accounts" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let query_val = normalize_account_search_value(params);
            let query = serde_json::from_value(query_val).map_err(err_json)?;
            let page = core
                .search_accounts(case_id, source_id, query)
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.get_account" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let account_id = require_nonempty_str(params, &["accountId", "account_id"])?;
            let account = core
                .get_account(case_id, source_id, account_id)
                .map_err(err_from_app)?;
            ok_serializable(&account)
        }
        "core.list_account_attributes" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let query_val = normalize_account_child_value(params, false);
            let query = serde_json::from_value(query_val).map_err(err_json)?;
            let page = core
                .list_account_attributes(case_id, source_id, query)
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.list_account_associations" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let query_val = normalize_account_child_value(params, true);
            let query = serde_json::from_value(query_val).map_err(err_json)?;
            let page = core
                .list_account_associations(case_id, source_id, query)
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.list_account_credentials" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let query_val = normalize_account_child_value(params, false);
            let query = serde_json::from_value(query_val).map_err(err_json)?;
            let page = core
                .list_account_credentials(case_id, source_id, query)
                .map_err(err_from_app)?;
            ok_serializable(&page)
        }
        "core.get_account_credential" => {
            require_secrets_allowed(allow_secrets)?;
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let account_id = require_nonempty_str(params, &["accountId", "account_id"])?;
            let credential_id =
                require_nonempty_str(params, &["credentialId", "credential_id"])?;
            let credential = core
                .get_account_credential(case_id, source_id, account_id, credential_id)
                .map_err(err_from_app)?;
            ok_secret_serializable(&credential)
        }
        "core.list_events_after" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let after_sequence =
                optional_u64(params, &["afterSequence", "after_sequence"])?.unwrap_or(0);
            let limit = optional_usize(params, &["limit"])?
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_AUDIT_OR_EVENT_LIMIT);
            let events = core
                .list_events_after(case_id, after_sequence, limit)
                .map_err(err_from_app)?;
            ok_serializable(&events)
        }
        "core.recent_events" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let limit = optional_usize(params, &["limit"])?
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_AUDIT_OR_EVENT_LIMIT);
            let events = core.recent_events(case_id, limit).map_err(err_from_app)?;
            ok_serializable(&events)
        }
        "core.memory_platform" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let platform = core
                .memory_platform(case_id, source_id)
                .map_err(err_from_app)?;
            ok_serializable(&platform)
        }
        "core.memory_symbol_root" => {
            let root = NativeCore::memory_symbol_root().map(|p| p.to_string_lossy().into_owned());
            ok_serializable(&root)
        }

        // ====================================================================
        // Workbench operations (workbench.*)
        // ====================================================================
        "workbench.extract_file" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let destination =
                require_nonempty_str(params, &["destinationPath", "destination_path"])?;
            let effective_max =
                optional_u64(params, &["maxContentBytes", "max_content_bytes"])?
                    .filter(|&v| v > 0)
                    .unwrap_or_else(|| core.max_content_bytes());
            let report = extract::lookup_and_extract_typed(
                &core,
                case_id,
                file_id,
                Path::new(destination),
                effective_max,
                None,
                None,
            )
            .map_err(err_from_workbench)?;
            ok_serializable(&report)
        }
        "workbench.hex_search_file" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let req: HexSearchParams = parse_nested_or_stripped(
                params,
                "request",
                &["caseId", "case_id", "fileId", "file_id"],
            )?;
            let (query_str, mode) = match req.mode {
                Some(mode) => (req.query, mode),
                None => {
                    let parsed = hex_search::parse_search_pattern(&req.query)
                        .map_err(|e| SessionResponse::err("bad_request", e.to_string()))?;
                    (parsed.label, parsed.mode)
                }
            };
            let max_matches = if req.max_matches == 0 {
                DEFAULT_HEX_MAX_MATCHES
            } else {
                req.max_matches
            };
            let report = hex_search::search_file(
                &core,
                case_id,
                file_id,
                &query_str,
                mode,
                req.start_offset,
                max_matches,
                None,
            )
            .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.classify_file" => {
            let mime = require_str(params, &["mimeType", "mime_type"])?;
            let name = require_str(params, &["fileName", "file_name"])?;
            let classification = FileClassification {
                viewer_kind: application_dispatch::infer_application_viewer_kind(mime, name),
                media_format: application_dispatch::media_format(mime, name),
                safe_preview_max_bytes: safe_preview::max_bytes_for_file(mime, name),
                structured_kind: structured::kind(name, mime),
            };
            ok_serializable(&classification)
        }
        "workbench.decode_safe_preview" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let effective_max = optional_u64(params, &["maxBytes", "max_bytes"])?
                .filter(|&v| v > 0)
                .unwrap_or_else(|| core.max_content_bytes());
            let preview = safe_preview::decode_indexed_file(&core, case_id, file_id, effective_max)
                .map_err(err_from_workbench_str)?;
            match preview {
                SafePreview::Image(img) => Ok(SessionResponse::ok_binary(
                    json!({
                        "kind": "imageRgba",
                        "width": img.width,
                        "height": img.height,
                    }),
                    &img.rgba,
                )),
                SafePreview::HtmlSource(html) => Ok(SessionResponse::ok_binary(
                    json!({
                        "kind": "htmlSource",
                        "width": 0,
                        "height": 0,
                    }),
                    html.as_bytes(),
                )),
            }
        }
        "workbench.structured_preview" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let effective_max = optional_u64(params, &["maxBytes", "max_bytes"])?
                .filter(|&v| v > 0)
                .unwrap_or_else(|| core.max_content_bytes());
            let preview = structured::load_preview(&core, case_id, file_id, effective_max)
                .map_err(err_from_workbench_str)?;
            ok_serializable(&preview)
        }
        "workbench.parse_i30" => {
            let encoded = require_str(params, &["bytesBase64", "bytes_base64"])?;
            let data = decode_base64(encoded, "bytesBase64")?;
            let parsed = i30::parse(&data).map_err(err_from_workbench_str)?;
            ok_serializable(&parsed)
        }
        "workbench.parse_sqlite_preview" => {
            let encoded = require_str(params, &["bytesBase64", "bytes_base64"])?;
            let data = decode_base64(encoded, "bytesBase64")?;
            let parsed = sqlite_preview::parse(&data).map_err(err_from_workbench_str)?;
            ok_serializable(&parsed)
        }
        "workbench.parse_finder_preview" => {
            let file_name = require_str(params, &["fileName", "file_name"])?;
            let encoded = require_str(params, &["bytesBase64", "bytes_base64"])?;
            let data = decode_base64(encoded, "bytesBase64")?;
            let parsed = finder_preview::parse(file_name, &data).map_err(err_from_workbench_str)?;
            ok_serializable(&parsed)
        }
        "workbench.wifi_preview" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let target_val = params
                .get("target")
                .cloned()
                .ok_or_else(|| SessionResponse::err("invalid_argument", "target is required"))?;
            let target: wifi_preview::Target =
                serde_json::from_value(target_val).map_err(err_json)?;
            let effective_max = optional_u64(params, &["maxBytes", "max_bytes"])?
                .filter(|&v| v > 0)
                .unwrap_or_else(|| core.max_content_bytes());
            let file = core.get_file(case_id, file_id).map_err(err_from_app)?;
            let preview = wifi_preview::load(&core, &file, effective_max, target)
                .map_err(err_from_workbench_str)?;
            ok_serializable(&preview)
        }
        "workbench.lab_list_readers" => ok_serializable(&lab::list_readers()),
        "workbench.lab_run_action" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let action_val = params
                .get("action")
                .cloned()
                .ok_or_else(|| SessionResponse::err("invalid_argument", "action is required"))?;
            let action: LabAction = serde_json::from_value(action_val).map_err(err_json)?;
            let report =
                lab::run_file_action(&core, case_id, file_id, action).map_err(err_from_workbench_str)?;
            let report_json = serde_json::to_value(&report).map_err(err_json)?;
            if let Some((_w, _h, rgb)) = report.sheet_rgb {
                Ok(SessionResponse::ok_binary(report_json, &rgb))
            } else {
                Ok(SessionResponse::ok_json(report_json))
            }
        }
        "workbench.file_biography" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let report =
                biography::run_cancellable(&core, case_id, file_id, None).map_err(err_from_workbench)?;
            ok_serializable(&report)
        }
        "workbench.compare_snapshots" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_a = require_nonempty_str(params, &["sourceAId", "source_a_id"])?;
            let source_b = require_nonempty_str(params, &["sourceBId", "source_b_id"])?;
            let report = snapshots::run_cancellable(&core, case_id, source_a, source_b, None)
                .map_err(err_from_workbench)?;
            ok_serializable(&report)
        }
        "workbench.activity_sessions" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let effective_gap = optional_i64(params, &["gapMinutes", "gap_minutes"])?
                .filter(|&v| v > 0)
                .unwrap_or(sessions::DEFAULT_GAP_MINUTES);
            let report = sessions::run_with_gap_cancellable(
                &core,
                case_id,
                source_id,
                effective_gap,
                None,
            )
            .map_err(err_from_workbench)?;
            ok_serializable(&report)
        }
        "workbench.evidence_links" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let mode_str = require_nonempty_str(params, &["mode"])?;
            let link_mode = match mode_str.trim().to_ascii_lowercase().as_str() {
                "downloads" => EvidenceLinkMode::Downloads,
                "devices" => EvidenceLinkMode::Devices,
                _ => {
                    return Err(SessionResponse::err(
                        "invalid_argument",
                        "mode must be \"downloads\" or \"devices\"",
                    ));
                }
            };
            let report = evidence_links::run_scoped_cancellable(
                &core, case_id, source_id, link_mode, None,
            )
            .map_err(err_from_workbench)?;
            ok_serializable(&report)
        }
        "workbench.gallery_analyze_file" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let file_id = require_nonempty_str(params, &["fileId", "file_id"])?;
            let ocr = optional_bool(params, &["ocr"])?.unwrap_or(false);
            let include_rgba =
                optional_bool(params, &["includeRgba", "include_rgba"])?.unwrap_or(false);
            let result =
                gallery::analyze_file(&core, case_id, file_id, ocr).map_err(err_from_workbench_str)?;
            let (has_rgba, rgba_width, rgba_height, rgba_bytes) = match result.rgba {
                Some((w, h, bytes)) => (true, Some(w), Some(h), Some(bytes)),
                None => (false, None, None, None),
            };
            let payload = GalleryAnalyzeOutput {
                summary: result.summary,
                has_rgba,
                rgba_width,
                rgba_height,
            };
            let payload_json = serde_json::to_value(&payload).map_err(err_json)?;
            if include_rgba && let Some(bytes) = rgba_bytes {
                Ok(SessionResponse::ok_binary(payload_json, &bytes))
            } else {
                Ok(SessionResponse::ok_json(payload_json))
            }
        }
        "workbench.gallery_cluster" => {
            let items_val = params
                .get("items")
                .cloned()
                .ok_or_else(|| SessionResponse::err("invalid_argument", "items is required"))?;
            let items: Vec<GalleryItemSummary> =
                serde_json::from_value(items_val).map_err(err_json)?;
            let filter: GalleryClusterFilter = match params.get("filter") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone()).map_err(err_json)?,
                _ => GalleryClusterFilter::default(),
            };
            let report = gallery::cluster_items(&items, &filter);
            ok_serializable(&report)
        }
        "workbench.case_coverage" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let report = coverage::compute(&core, case_id).map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.geolocation_extract" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let query: GeoQuery =
                parse_nested_or_default(params, "query", &["caseId", "case_id"])?;
            let report = geolocation::extract_cancellable(&core, case_id, &query, None)
                .map_err(err_from_workbench)?;
            ok_serializable(&report)
        }
        "workbench.investigation_query" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let query = require_str(params, &["query"])?;
            let limit = optional_usize(params, &["limit"])?
                .filter(|&v| v > 0)
                .unwrap_or(500);
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let report = investigation::query::evaluate(&snap, query, limit)
                .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.investigation_timeline" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let req: TimelineParams =
                parse_nested_or_default(params, "request", &["caseId", "case_id"])?;
            let buckets = if req.bucket_count == 0 {
                DEFAULT_TIMELINE_BUCKETS
            } else {
                req.bucket_count
            };
            let limit = if req.limit == 0 {
                DEFAULT_INVESTIGATION_LIMIT
            } else {
                req.limit
            };
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let report = investigation::timeline::build_with_order(
                &snap,
                buckets,
                req.filter.as_deref(),
                req.newest_first,
                limit,
                req.offset,
            );
            ok_serializable(&report)
        }
        "workbench.investigation_conversations" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let req: ConversationsParams =
                parse_nested_or_default(params, "request", &["caseId", "case_id"])?;
            let page_size = if req.page_size == 0 {
                DEFAULT_CONVERSATIONS_PAGE_SIZE
            } else {
                req.page_size
            };
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let report = investigation::conversations::list(
                &snap,
                req.filter.as_deref(),
                req.thread.as_ref(),
                req.page,
                page_size,
            );
            ok_serializable(&report)
        }
        "workbench.investigation_graph_anchors" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let query = optional_nonempty_str(params, &["query"])?;
            let limit = optional_usize(params, &["limit"])?
                .filter(|&v| v > 0)
                .unwrap_or(100);
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let anchors = investigation::graph::search_anchors(&snap, query, limit);
            ok_serializable(&anchors)
        }
        "workbench.investigation_graph_neighbors" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let req: GraphNeighborsParams =
                parse_nested_or_stripped(params, "request", &["caseId", "case_id"])?;
            let page_size = if req.page_size == 0 {
                DEFAULT_GRAPH_PAGE_SIZE
            } else {
                req.page_size
            };
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let report = investigation::graph::neighbors(
                &snap,
                &req.source,
                &req.id,
                req.field.as_deref(),
                req.page,
                page_size,
            );
            ok_serializable(&report)
        }
        "workbench.investigation_similarity_references" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let metric = optional_nonempty_str(params, &["metric"])?.unwrap_or("phash");
            validate_similarity_metric(metric)?;
            let filter = optional_nonempty_str(params, &["filter"])?;
            let limit = optional_usize(params, &["limit"])?
                .filter(|&v| v > 0)
                .unwrap_or(200);
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let refs = similarity::list_references(&snap, metric, filter, limit);
            ok_serializable(&refs)
        }
        "workbench.investigation_similarity_find" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let req: SimilarityFindParams =
                parse_nested_or_stripped(params, "request", &["caseId", "case_id"])?;
            validate_similarity_metric(&req.metric)?;
            let limit = if req.limit == 0 {
                DEFAULT_SIMILARITY_LIMIT
            } else {
                req.limit
            };
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let report = similarity::find_similar(
                &snap,
                &req.reference_source,
                &req.reference_id,
                &req.metric,
                req.max_distance,
                req.other_sources_only,
                limit,
            );
            ok_serializable(&report)
        }
        "workbench.investigation_history" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let req: HistoryParams =
                parse_nested_or_default(params, "request", &["caseId", "case_id"])?;
            let focus = match (req.focus_source.as_deref(), req.focus_path.as_deref()) {
                (Some(src), Some(path)) => Some((src, path)),
                (None, None) => None,
                _ => {
                    return Err(SessionResponse::err(
                        "invalid_argument",
                        "focusSource and focusPath must be provided together",
                    ));
                }
            };
            let limit = if req.limit == 0 {
                DEFAULT_INVESTIGATION_LIMIT
            } else {
                req.limit
            };
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let report = investigation::history::build_filtered(
                &snap,
                req.filter.as_deref(),
                req.category,
                focus,
                req.newest_first,
                limit,
            );
            ok_serializable(&report)
        }
        "workbench.investigation_page_items" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let offset = optional_usize(params, &["offset"])?.unwrap_or(0);
            let limit = optional_usize(params, &["limit"])?
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_INVESTIGATION_LIMIT);
            let snap = investigation::load_snapshot_cancellable(&core, case_id, None)
                .map_err(err_from_workbench)?;
            let page = snap.page_items(offset, limit);
            ok_serializable(&page)
        }
        "workbench.notebook_load" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let book = investigation::notebook::load(core.data_dir(), case_id)
                .map_err(err_from_workbench_str)?;
            ok_serializable(&book)
        }
        "workbench.notebook_upsert" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let entry: NotebookEntry =
                parse_nested_or_stripped(params, "entry", &["caseId", "case_id"])?;
            let book = investigation::notebook::upsert(core.data_dir(), case_id, entry)
                .map_err(err_from_workbench_str)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&book)
        }
        "workbench.notebook_remove" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let kind = require_nonempty_str(params, &["kind"])?;
            let entry_id = require_nonempty_str(params, &["entryId", "entry_id"])?;
            let book = investigation::notebook::remove(
                core.data_dir(),
                case_id,
                source_id,
                kind,
                entry_id,
            )
            .map_err(err_from_workbench_str)?;
            queue_ui_action(ui_actions, wake, UiAction::Refresh);
            ok_serializable(&book)
        }
        "workbench.report_render_html" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let options: ReportOptions =
                parse_nested_or_default(params, "options", &["caseId", "case_id"])?;
            let html = investigation::report::render_html(core.data_dir(), case_id, &options)
                .map_err(err_from_workbench_str)?;
            Ok(SessionResponse::ok_json(json!({ "html": html })))
        }
        "workbench.report_write_html" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let destination_path =
                require_nonempty_str(params, &["destinationPath", "destination_path"])?;
            let options: ReportOptions = parse_nested_or_default(
                params,
                "options",
                &[
                    "caseId",
                    "case_id",
                    "destinationPath",
                    "destination_path",
                ],
            )?;
            let destination = core
                .export_destination(Path::new(destination_path))
                .map_err(err_from_app)?;
            let html = investigation::report::render_html(core.data_dir(), case_id, &options)
                .map_err(err_from_workbench_str)?;
            investigation::report::write_html_noclobber(&destination, &html)
                .map_err(|e| err_from_workbench(WorkbenchError::from(e)))?;
            Ok(SessionResponse::ok_json(json!({
                "path": destination.to_string_lossy(),
            })))
        }
        "workbench.linux_snapshot_build" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let report = linux_snapshot::build_for_source(&core, case_id, source_id)
                .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.memory_explorer_load" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let primary_source_id = require_nonempty_str(
                params,
                &["primarySourceId", "primary_source_id", "sourceId", "source_id"],
            )?;
            let other_source_id =
                optional_nonempty_str(params, &["otherSourceId", "other_source_id"])?;
            let other_is_disk =
                optional_bool(params, &["otherIsDisk", "other_is_disk"])?.unwrap_or(false);
            let snapshot = memory::load(
                &core,
                case_id,
                primary_source_id,
                other_source_id,
                other_is_disk,
            )
            .map_err(err_from_workbench_str)?;
            ok_serializable(&snapshot)
        }
        "workbench.memory_compare_sources" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let before_source_id =
                require_nonempty_str(params, &["beforeSourceId", "before_source_id"])?;
            let after_source_id =
                require_nonempty_str(params, &["afterSourceId", "after_source_id"])?;
            let report =
                memory::compare_sources(&core, case_id, before_source_id, after_source_id)
                    .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.memory_timeline" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let report = memory::timeline_for_source(&core, case_id, source_id)
                .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.memory_process_tree" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let filter = match params.get("filter") {
                Some(v) if !v.is_null() => {
                    let parsed: MemoryProcessFilterParams =
                        serde_json::from_value(v.clone()).map_err(err_json)?;
                    Some(MemoryProcessFilter {
                        query: parsed.query,
                        terminated_only: parsed.terminated_only,
                    })
                }
                _ => None,
            };
            let report = memory::process_tree_for_source(&core, case_id, source_id, filter.as_ref())
                .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.memory_related_evidence" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let memory_source_id = require_nonempty_str(
                params,
                &["memorySourceId", "memory_source_id", "sourceId", "source_id"],
            )?;
            let disk_source_id =
                optional_nonempty_str(params, &["diskSourceId", "disk_source_id"])?;
            let filter = match params.get("filter") {
                Some(v) if !v.is_null() => {
                    let parsed: MemoryRelatedFilterParams =
                        serde_json::from_value(v.clone()).map_err(err_json)?;
                    Some(MemoryRelatedFilter {
                        pid: parsed.pid,
                        name: parsed.name,
                    })
                }
                _ => None,
            };
            let report = memory::related_for_sources(
                &core,
                case_id,
                memory_source_id,
                disk_source_id,
                filter.as_ref(),
            )
            .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.memory_coverage" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let source = core.get_source(case_id, source_id).map_err(err_from_app)?;
            let jobs = core.list_jobs(case_id).map_err(err_from_app)?;
            let snapshot = memory::load(&core, case_id, source_id, None, false)
                .map_err(err_from_workbench_str)?;
            let report = memory::coverage_report(
                &jobs,
                source_id,
                &snapshot.primary,
                memory::is_snapshot(&source),
            );
            ok_serializable(&report)
        }
        "workbench.memory_export_timeline_csv" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let destination_path =
                require_nonempty_str(params, &["destinationPath", "destination_path"])?;
            let destination = core
                .export_destination(Path::new(destination_path))
                .map_err(err_from_app)?;
            let _ = core.get_source(case_id, source_id).map_err(err_from_app)?;
            let snapshot = memory::load(&core, case_id, source_id, None, false)
                .map_err(err_from_workbench_str)?;
            let rows_written = memory::export_timeline_csv(&destination, &snapshot.primary)
                .map_err(err_from_workbench_str)?;
            Ok(SessionResponse::ok_json(json!({
                "path": destination.to_string_lossy(),
                "rowsWritten": rows_written,
            })))
        }
        "workbench.memory_snapshot_attach" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let workspace_dir =
                require_nonempty_str(params, &["workspaceDir", "workspace_dir"])?;
            let report = memory::attach(&core, case_id, source_id, Path::new(workspace_dir))
                .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.memory_snapshot_run" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = require_nonempty_str(params, &["sourceId", "source_id"])?;
            let workspace_dir =
                require_nonempty_str(params, &["workspaceDir", "workspace_dir"])?;
            let report = memory::run(&core, case_id, source_id, Path::new(workspace_dir))
                .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.firmware_scan" => {
            let image_path = require_nonempty_str(params, &["imagePath", "image_path"])?;
            let summary =
                firmware::scan_firmware(Path::new(image_path)).map_err(err_from_workbench_str)?;
            ok_serializable(&summary)
        }
        "workbench.firmware_import" => {
            let image_path = require_nonempty_str(params, &["imagePath", "image_path"])?;
            let destination_dir =
                require_nonempty_str(params, &["destinationDir", "destination_dir"])?;
            let opts: FirmwareImportOptionsParams = parse_nested_or_default(
                params,
                "options",
                &[
                    "imagePath",
                    "image_path",
                    "destinationDir",
                    "destination_dir",
                ],
            )?;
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
            .map_err(err_from_workbench_str)?;
            ok_serializable(&report)
        }
        "workbench.firmware_inspect_tree" => {
            let root_dir = require_nonempty_str(params, &["rootDir", "root_dir"])?;
            let inventory = firmware::inventory::inspect_folder(Path::new(root_dir))
                .map_err(err_from_workbench_str)?;
            ok_serializable(&inventory)
        }
        "workbench.firmware_merge_overlay" => {
            let lower_dir = require_nonempty_str(params, &["lowerDir", "lower_dir"])?;
            let upper_dir = require_nonempty_str(params, &["upperDir", "upper_dir"])?;
            let output_dir = require_nonempty_str(params, &["outputDir", "output_dir"])?;
            let compare = optional_bool(params, &["compare"])?.unwrap_or(false);
            let (regular_files, comparison) = firmware::overlay::merge_layers(
                Path::new(lower_dir),
                Path::new(upper_dir),
                Path::new(output_dir),
                compare,
            )
            .map_err(err_from_workbench_str)?;
            Ok(SessionResponse::ok_json(json!({
                "regularFiles": regular_files,
                "comparison": comparison,
            })))
        }
        "workbench.preflight_image" => {
            let kind = require_nonempty_str(params, &["kind"])?;
            let encoded = require_str(params, &["bytesBase64", "bytes_base64"])?;
            let data = decode_base64(encoded, "bytesBase64")?;
            let (width, height) = match kind.trim().to_ascii_lowercase().as_str() {
                "bmp" => bmp_preflight::check_bmp(&data).map_err(|err| {
                    let status = match err {
                        BmpPreflightError::EncodedLimit | BmpPreflightError::DimensionLimit => {
                            "payload_too_large"
                        }
                        _ => "bad_request",
                    };
                    SessionResponse::err(status, format!("BMP preflight failed: {err:?}"))
                })?,
                "tiff" => tiff_preflight::check_tiff(&data).map_err(|err| {
                    let status = match err {
                        TiffPreflightError::EncodedLimit | TiffPreflightError::DimensionLimit => {
                            "payload_too_large"
                        }
                        _ => "bad_request",
                    };
                    SessionResponse::err(status, format!("TIFF preflight failed: {err:?}"))
                })?,
                _ => {
                    return Err(SessionResponse::err(
                        "invalid_argument",
                        "kind must be \"bmp\" or \"tiff\"",
                    ));
                }
            };
            Ok(SessionResponse::ok_json(json!({
                "width": width,
                "height": height,
            })))
        }
        "workbench.plan_technique_selection" => {
            let core = require_core(core_slot)?;
            let case_id = optional_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let source_kind = require_nonempty_str(params, &["sourceKind", "source_kind"])?;
            let req: TechniqueSelectionParams = parse_nested_or_default(
                params,
                "request",
                &[
                    "caseId",
                    "case_id",
                    "sourceId",
                    "source_id",
                    "sourceKind",
                    "source_kind",
                ],
            )?;
            let catalog = core.list_techniques();
            let selected = match req.preset.as_deref() {
                Some(raw_preset) => match raw_preset.trim().to_ascii_lowercase().as_str() {
                    "all" => technique_selection::all_ids(&catalog),
                    "compatible" => technique_selection::compatible_ids(&catalog, source_kind),
                    "defaults" | "default" => {
                        technique_selection::default_ids(&catalog, source_kind)
                    }
                    "missing" => {
                        if let (Some(cid), Some(sid)) = (case_id, source_id) {
                            let jobs = core.technique_coverage(cid).map_err(err_from_app)?;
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
                        return Err(SessionResponse::err(
                            "invalid_argument",
                            "preset must be \"all\", \"compatible\", \"defaults\", or \"missing\"",
                        ));
                    }
                },
                None => req.selection,
            };
            let plan = technique_selection::plan_selection(&catalog, source_kind, &selected);
            ok_serializable(&plan)
        }
        "workbench.artifact_taxonomy" => {
            let core = require_core(core_slot)?;
            let case_id = require_nonempty_str(params, &["caseId", "case_id"])?;
            let source_id = optional_nonempty_str(params, &["sourceId", "source_id"])?;
            let facets = core
                .artifact_facets(case_id, source_id)
                .map_err(err_from_app)?;
            let report = artifact_taxonomy::build_taxonomy(&facets);
            ok_serializable(&report)
        }
        "workbench.parse_safe_html" => {
            let html = if let Some(raw) = params.get("html").and_then(Value::as_str) {
                raw.to_owned()
            } else if let Some(b64) = params
                .get("htmlBase64")
                .or_else(|| params.get("html_base64"))
                .and_then(Value::as_str)
            {
                let bytes = decode_base64(b64, "htmlBase64")?;
                String::from_utf8(bytes).map_err(|_| {
                    SessionResponse::err("invalid_argument", "htmlBase64 must be valid UTF-8")
                })?
            } else {
                return Err(SessionResponse::err(
                    "invalid_argument",
                    "html or htmlBase64 is required",
                ));
            };
            let doc = html_document::parse_safe_html(&html);
            ok_serializable(&doc)
        }
        _ => Err(SessionResponse::err(
            "not_found",
            format!("Unsupported session operation: {op}"),
        )),
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn try_clone_core(core_slot: &Arc<Mutex<Option<NativeCore>>>) -> Option<NativeCore> {
    core_slot.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn require_core(core_slot: &Arc<Mutex<Option<NativeCore>>>) -> Result<NativeCore, SessionResponse> {
    try_clone_core(core_slot)
        .ok_or_else(|| SessionResponse::err("unavailable", "Desktop core is offline"))
}

fn queue_ui_action(
    ui_actions: &Arc<Mutex<VecDeque<UiAction>>>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    action: UiAction,
) {
    {
        let mut queue = ui_actions.lock().unwrap_or_else(|e| e.into_inner());
        if queue.len() >= MAX_QUEUED_UI_ACTIONS {
            queue.pop_front();
        }
        queue.push_back(action);
    }
    wake();
}

fn secrets_disabled_err() -> SessionResponse {
    SessionResponse::err(
        "unavailable",
        "Secrets access is disabled for this live session",
    )
}

fn require_secrets_allowed(allow_secrets: &Arc<AtomicBool>) -> Result<(), SessionResponse> {
    if allow_secrets.load(Ordering::Acquire) {
        Ok(())
    } else {
        Err(secrets_disabled_err())
    }
}

fn reject_json_secrets_in_create_source(input: &CreateDataSource) -> Result<(), SessionResponse> {
    if input.bitlocker_unlock.is_some() {
        return Err(SessionResponse::err(
            "bad_request",
            "BitLocker recovery passwords must be supplied in SessionRequest.secrets, never in params",
        ));
    }
    Ok(())
}

fn reject_json_secrets_in_analysis_run(input: &CreateAnalysisRun) -> Result<(), SessionResponse> {
    if !input.analysis_secrets.is_empty()
        || input.firefox_primary_password.is_some()
        || input.chromium_safe_storage_password.is_some()
        || input.chromium_master_key_hex.is_some()
        || input.electron_safe_storage_password.is_some()
        || input.electron_master_key_hex.is_some()
    {
        return Err(SessionResponse::err(
            "bad_request",
            "Ephemeral analysis secrets must be supplied in SessionRequest.secrets, never in params",
        ));
    }
    Ok(())
}

fn apply_secrets_to_create_source(
    secrets: &SessionSecrets,
    input: &mut CreateDataSource,
) -> Result<(), SessionResponse> {
    match (
        secrets.bitlocker_volume_object_id.as_deref(),
        secrets.bitlocker_recovery_password.as_deref(),
    ) {
        (Some(vol_id), Some(recovery)) => {
            if vol_id.trim().is_empty() || recovery.is_empty() {
                return Err(SessionResponse::err(
                    "invalid_argument",
                    "bitlockerVolumeObjectId and bitlockerRecoveryPassword must be non-empty",
                ));
            }
            input.bitlocker_unlock = Some(BitlockerSourceUnlock {
                volume_object_id: vol_id.to_owned(),
                recovery_password: EphemeralSecret::new(recovery.to_owned()),
            });
            Ok(())
        }
        (None, None) => Ok(()),
        _ => Err(SessionResponse::err(
            "invalid_argument",
            "bitlockerVolumeObjectId and bitlockerRecoveryPassword must be supplied together",
        )),
    }
}

fn parse_secret_kind(raw: &str) -> Result<AnalysisSecretKind, SessionResponse> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "password" => Ok(AnalysisSecretKind::Password),
        "recovery_password" | "recovery-password" | "recoverypassword" => {
            Ok(AnalysisSecretKind::RecoveryPassword)
        }
        "raw_key_hex" | "raw-key-hex" | "rawkeyhex" => Ok(AnalysisSecretKind::RawKeyHex),
        "text" => Ok(AnalysisSecretKind::Text),
        other => Err(SessionResponse::err(
            "invalid_argument",
            format!("Unsupported analysis secret kind: {other}"),
        )),
    }
}

fn apply_secrets_to_analysis_run(
    secrets: &SessionSecrets,
    input: &mut CreateAnalysisRun,
) -> Result<(), SessionResponse> {
    if secrets.analysis_secrets.len() > MAX_ANALYSIS_SECRETS {
        return Err(SessionResponse::err(
            "bad_request",
            format!("At most {MAX_ANALYSIS_SECRETS} analysis secrets are allowed per run"),
        ));
    }
    for entry in &secrets.analysis_secrets {
        let kind = parse_secret_kind(&entry.kind)?;
        input.analysis_secrets.push(AnalysisSecretInput {
            technique_id: entry.technique_id.clone(),
            slot: entry.slot.clone(),
            kind,
            value: EphemeralSecret::new(entry.value.clone()),
        });
    }
    if let Some(pw) = &secrets.firefox_primary_password {
        input.firefox_primary_password = Some(EphemeralSecret::new(pw.clone()));
    }
    if let Some(pw) = &secrets.chromium_safe_storage_password {
        input.chromium_safe_storage_password = Some(EphemeralSecret::new(pw.clone()));
    }
    if let Some(key) = &secrets.chromium_master_key_hex {
        input.chromium_master_key_hex = Some(EphemeralSecret::new(key.clone()));
    }
    if let Some(pw) = &secrets.electron_safe_storage_password {
        input.electron_safe_storage_password = Some(EphemeralSecret::new(pw.clone()));
    }
    if let Some(key) = &secrets.electron_master_key_hex {
        input.electron_master_key_hex = Some(EphemeralSecret::new(key.clone()));
    }
    Ok(())
}

fn validate_similarity_metric(metric: &str) -> Result<(), SessionResponse> {
    if similarity::SUPPORTED_METRICS.contains(&metric) {
        Ok(())
    } else {
        Err(SessionResponse::err(
            "invalid_argument",
            format!(
                "metric must be one of: {}",
                similarity::SUPPORTED_METRICS.join(", ")
            ),
        ))
    }
}

fn ok_serializable<T: Serialize>(value: &T) -> Result<SessionResponse, SessionResponse> {
    let data = serde_json::to_value(value).map_err(err_json)?;
    Ok(SessionResponse::ok_json(data))
}

fn ok_secret_serializable<T: Serialize>(value: &T) -> Result<SessionResponse, SessionResponse> {
    let data = serde_json::to_value(value).map_err(err_json)?;
    Ok(SessionResponse::ok_secret(data))
}

fn err_json(err: serde_json::Error) -> SessionResponse {
    SessionResponse::err("json", format!("JSON error: {err}"))
}

fn err_from_app(err: AppError) -> SessionResponse {
    let status = match &err {
        AppError::NotFound(_) => "not_found",
        AppError::BadRequest(_) => "bad_request",
        AppError::Conflict(_) => "conflict",
        AppError::RangeNotSatisfiable(_) => "range_not_satisfiable",
        AppError::PayloadTooLarge(_) => "payload_too_large",
        AppError::Unavailable(msg) if msg.to_ascii_lowercase().contains("cancel") => "canceled",
        AppError::Unavailable(_) => "unavailable",
        AppError::Io(_) => "io",
        AppError::Sqlite(_) => "sqlite",
        AppError::DuckDb(_) => "duckdb",
        AppError::Json(_) => "json",
        AppError::Task(msg) if msg.to_ascii_lowercase().contains("cancel") => "canceled",
        AppError::Task(_) => "task",
        AppError::Internal(_) => "internal",
    };
    SessionResponse::err(status, err.to_string())
}

fn err_from_workbench(err: WorkbenchError) -> SessionResponse {
    let status = match err.kind {
        WorkbenchErrorKind::InvalidArgument => "invalid_argument",
        WorkbenchErrorKind::NotFound => "not_found",
        WorkbenchErrorKind::BadRequest => "bad_request",
        WorkbenchErrorKind::Conflict => "conflict",
        WorkbenchErrorKind::RangeNotSatisfiable => "range_not_satisfiable",
        WorkbenchErrorKind::PayloadTooLarge => "payload_too_large",
        WorkbenchErrorKind::Unavailable => "unavailable",
        WorkbenchErrorKind::Canceled => "canceled",
        WorkbenchErrorKind::Io => "io",
        WorkbenchErrorKind::Internal => "internal",
    };
    SessionResponse::err(status, err.message)
}

fn err_from_workbench_str(msg: String) -> SessionResponse {
    err_from_workbench(WorkbenchError::from_message(msg))
}

fn get_field<'a>(params: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let map = params.as_object()?;
    for key in keys {
        if let Some(val) = map.get(*key) {
            return Some(val);
        }
    }
    None
}

fn require_str<'a>(params: &'a Value, keys: &[&str]) -> Result<&'a str, SessionResponse> {
    let name = keys[0];
    match get_field(params, keys) {
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(SessionResponse::err(
            "invalid_argument",
            format!("{name} must be a string"),
        )),
        None => Err(SessionResponse::err(
            "invalid_argument",
            format!("{name} is required"),
        )),
    }
}

fn require_nonempty_str<'a>(params: &'a Value, keys: &[&str]) -> Result<&'a str, SessionResponse> {
    let s = require_str(params, keys)?;
    if s.trim().is_empty() {
        return Err(SessionResponse::err(
            "invalid_argument",
            format!("{} must not be empty", keys[0]),
        ));
    }
    Ok(s)
}

fn optional_nonempty_str<'a>(
    params: &'a Value,
    keys: &[&str],
) -> Result<Option<&'a str>, SessionResponse> {
    let name = keys[0];
    match get_field(params, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s.as_str()))
            }
        }
        Some(_) => Err(SessionResponse::err(
            "invalid_argument",
            format!("{name} must be a string"),
        )),
    }
}

fn optional_bool(params: &Value, keys: &[&str]) -> Result<Option<bool>, SessionResponse> {
    let name = keys[0];
    match get_field(params, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(SessionResponse::err(
            "invalid_argument",
            format!("{name} must be a boolean"),
        )),
    }
}

fn optional_u16(params: &Value, keys: &[&str]) -> Result<Option<u16>, SessionResponse> {
    let name = keys[0];
    match get_field(params, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n.as_u64().and_then(|u| u16::try_from(u).ok()).ok_or_else(|| {
                SessionResponse::err("invalid_argument", format!("{name} must be a valid u16"))
            })?;
            Ok(Some(v))
        }
        Some(_) => Err(SessionResponse::err(
            "invalid_argument",
            format!("{name} must be an integer"),
        )),
    }
}

fn optional_u64(params: &Value, keys: &[&str]) -> Result<Option<u64>, SessionResponse> {
    let name = keys[0];
    match get_field(params, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n.as_u64().ok_or_else(|| {
                SessionResponse::err("invalid_argument", format!("{name} must be an unsigned integer"))
            })?;
            Ok(Some(v))
        }
        Some(_) => Err(SessionResponse::err(
            "invalid_argument",
            format!("{name} must be an integer"),
        )),
    }
}

fn optional_i64(params: &Value, keys: &[&str]) -> Result<Option<i64>, SessionResponse> {
    let name = keys[0];
    match get_field(params, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n.as_i64().ok_or_else(|| {
                SessionResponse::err("invalid_argument", format!("{name} must be a signed integer"))
            })?;
            Ok(Some(v))
        }
        Some(_) => Err(SessionResponse::err(
            "invalid_argument",
            format!("{name} must be an integer"),
        )),
    }
}

fn optional_usize(params: &Value, keys: &[&str]) -> Result<Option<usize>, SessionResponse> {
    let name = keys[0];
    match get_field(params, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n
                .as_u64()
                .and_then(|u| usize::try_from(u).ok())
                .ok_or_else(|| {
                    SessionResponse::err("invalid_argument", format!("{name} must be a valid usize"))
                })?;
            Ok(Some(v))
        }
        Some(_) => Err(SessionResponse::err(
            "invalid_argument",
            format!("{name} must be an integer"),
        )),
    }
}

fn decode_base64(encoded: &str, field_name: &str) -> Result<Vec<u8>, SessionResponse> {
    BASE64.decode(encoded).map_err(|err| {
        SessionResponse::err(
            "invalid_argument",
            format!("{field_name} is not valid base64: {err}"),
        )
    })
}

fn extract_nested_or_root_value(params: &Value, nested_key: &str) -> Value {
    if let Some(nested) = params.get(nested_key)
        && !nested.is_null()
    {
        return nested.clone();
    }
    params.clone()
}

fn parse_nested_or_root<T: DeserializeOwned>(
    params: &Value,
    nested_key: &str,
) -> Result<T, SessionResponse> {
    let val = extract_nested_or_root_value(params, nested_key);
    serde_json::from_value(val).map_err(err_json)
}

fn strip_keys(params: &Value, keys_to_strip: &[&str]) -> Value {
    match params.as_object() {
        Some(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if !keys_to_strip.contains(&k.as_str()) {
                    out.insert(k.clone(), v.clone());
                }
            }
            Value::Object(out)
        }
        None => Value::Object(Map::new()),
    }
}

fn parse_nested_or_stripped<T: DeserializeOwned>(
    params: &Value,
    nested_key: &str,
    keys_to_strip: &[&str],
) -> Result<T, SessionResponse> {
    let val = if let Some(nested) = params.get(nested_key)
        && !nested.is_null()
    {
        nested.clone()
    } else {
        strip_keys(params, keys_to_strip)
    };
    serde_json::from_value(val).map_err(err_json)
}

fn parse_nested_or_default<T: DeserializeOwned + Default>(
    params: &Value,
    nested_key: &str,
    keys_to_strip: &[&str],
) -> Result<T, SessionResponse> {
    if let Some(nested) = params.get(nested_key) {
        if nested.is_null() {
            return Ok(T::default());
        }
        return serde_json::from_value(nested.clone()).map_err(err_json);
    }
    let stripped = strip_keys(params, keys_to_strip);
    if stripped.as_object().is_none_or(Map::is_empty) {
        return Ok(T::default());
    }
    serde_json::from_value(stripped).map_err(err_json)
}

fn normalize_registry_page_value(mut val: Value, default_path_key: Option<&str>) -> Value {
    if let Some(map) = val.as_object_mut() {
        if let Some(path_key) = default_path_key {
            map.entry(path_key.to_owned())
                .or_insert_with(|| Value::String(String::new()));
        }
        map.entry("cursor".to_owned()).or_insert(Value::Null);
        let needs_default_limit = match map.get("limit") {
            None | Some(Value::Null) => true,
            Some(Value::Number(n)) => n.as_u64() == Some(0),
            _ => false,
        };
        if needs_default_limit {
            map.insert("limit".to_owned(), json!(DEFAULT_REGISTRY_PAGE_LIMIT));
        }
    }
    val
}

fn normalize_account_search_value(params: &Value) -> Value {
    let mut val = if let Some(q) = params.get("query")
        && !q.is_null()
    {
        q.clone()
    } else {
        strip_keys(params, &["caseId", "case_id", "sourceId", "source_id"])
    };
    if !val.is_object() {
        val = Value::Object(Map::new());
    }
    if let Some(map) = val.as_object_mut() {
        map.entry("search".to_owned())
            .or_insert_with(|| Value::String(String::new()));
        map.entry("realmId".to_owned()).or_insert(Value::Null);
        map.entry("hostId".to_owned()).or_insert(Value::Null);
        map.entry("cursor".to_owned()).or_insert(Value::Null);
        let needs_default_limit = match map.get("limit") {
            None | Some(Value::Null) => true,
            Some(Value::Number(n)) => n.as_u64() == Some(0),
            _ => false,
        };
        if needs_default_limit {
            map.insert("limit".to_owned(), json!(DEFAULT_ACCOUNT_PAGE_LIMIT));
        }
    }
    val
}

fn normalize_account_child_value(params: &Value, include_kind: bool) -> Value {
    let mut val = if let Some(q) = params.get("query")
        && !q.is_null()
    {
        q.clone()
    } else {
        strip_keys(params, &["caseId", "case_id", "sourceId", "source_id"])
    };
    if !val.is_object() {
        val = Value::Object(Map::new());
    }
    if let Some(map) = val.as_object_mut() {
        if !map.contains_key("accountId")
            && let Some(aid) = params.get("accountId").or_else(|| params.get("account_id"))
        {
            map.insert("accountId".to_owned(), aid.clone());
        }
        if include_kind {
            map.entry("kind".to_owned()).or_insert(Value::Null);
        }
        map.entry("cursor".to_owned()).or_insert(Value::Null);
        let needs_default_limit = match map.get("limit") {
            None | Some(Value::Null) => true,
            Some(Value::Number(n)) => n.as_u64() == Some(0),
            _ => false,
        };
        if needs_default_limit {
            map.insert("limit".to_owned(), json!(DEFAULT_ACCOUNT_PAGE_LIMIT));
        }
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_ipc::{SessionClient, SessionSecretEntry, SessionServer};
    use martyrdom_api::Config;
    use std::{
        collections::HashSet,
        sync::atomic::AtomicUsize,
        thread,
        time::{Duration, Instant},
    };

    fn wait_for_indexed_files(client: &SessionClient, case_id: &str) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let resp = client
                .call("core.list_files", json!({ "caseId": case_id }), None)
                .unwrap();
            assert!(resp.ok, "list_files failed: {resp:?}");
            let items = resp.data["items"].as_array().cloned().unwrap_or_default();
            if items
                .iter()
                .any(|item| item["name"].as_str() == Some("evidence.txt"))
            {
                return items;
            }
            if Instant::now() >= deadline {
                panic!("Timed out waiting for indexed files; last page: {}", resp.data);
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn supported_operations_list_is_unique_and_exposed() {
        let ops = supported_operations();
        let unique: HashSet<&str> = ops.iter().copied().collect();
        assert_eq!(ops.len(), unique.len(), "duplicate operation name in table");
        assert!(ops.contains(&"session.ping"));
        assert!(ops.contains(&"ui.navigate"));
        assert!(ops.contains(&"core.reveal_artifact_secret"));
        assert!(ops.contains(&"workbench.report_render_html"));

        let core = Arc::new(Mutex::new(None));
        let allow_secrets = Arc::new(AtomicBool::new(false));
        let server = SessionServer::start(core, allow_secrets, || {}).unwrap();
        let client = SessionClient::connect(server.port(), server.token().to_owned()).unwrap();
        let resp = client.call("session.ops", json!({}), None).unwrap();
        assert!(resp.ok);
        let returned = resp.data["operations"].as_array().unwrap();
        assert_eq!(returned.len(), ops.len());
    }

    #[test]
    fn end_to_end_session_core_workbench_and_secret_gating() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = Config::for_data_dir(temp.path().join("workspace"));
        config.technique_root =
            Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../techniques"));
        let native_core = NativeCore::bootstrap(config).unwrap();

        let evidence_dir = temp.path().join("evidence");
        std::fs::create_dir_all(&evidence_dir).unwrap();
        let payload_bytes = b"Martyrdom live session IPC fixture: NEEDLE_987654321!";
        std::fs::write(evidence_dir.join("evidence.txt"), payload_bytes).unwrap();

        let core_slot = Arc::new(Mutex::new(Some(native_core)));
        let allow_secrets = Arc::new(AtomicBool::new(false));
        let wake_count = Arc::new(AtomicUsize::new(0));
        let wake_counter = Arc::clone(&wake_count);
        let server = SessionServer::start(core_slot, allow_secrets, move || {
            wake_counter.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();

        let client = SessionClient::connect(server.port(), server.token().to_owned()).unwrap();

        // 1. core.create_case (mutating -> queues UiAction::Refresh + wake)
        let case_resp = client
            .call(
                "core.create_case",
                json!({
                    "name": "Session IPC Case",
                    "number": "IPC-001",
                    "examiner": "Test Examiner",
                    "description": "Disposable live-session fixture"
                }),
                None,
            )
            .unwrap();
        assert!(case_resp.ok, "create_case failed: {case_resp:?}");
        let case_id = case_resp.data["id"].as_str().unwrap().to_owned();
        assert!(wake_count.load(Ordering::SeqCst) >= 1);
        assert!(server.drain_ui_actions().contains(&UiAction::Refresh));

        // ui.select_case validates case exists on live NativeCore!
        let missing_case = client
            .call("ui.select_case", json!({ "caseId": "nonexistent-case" }), None)
            .unwrap();
        assert!(!missing_case.ok);
        assert_eq!(missing_case.status, "not_found");
        let valid_select = client
            .call("ui.select_case", json!({ "caseId": &case_id }), None)
            .unwrap();
        assert!(valid_select.ok);
        assert_eq!(
            server.drain_ui_actions(),
            vec![UiAction::SelectCase {
                case_id: case_id.clone()
            }]
        );

        // 2. core.create_source (with empty techniqueIds for fast indexing)
        let source_resp = client
            .call(
                "core.create_source",
                json!({
                    "caseId": &case_id,
                    "name": "Evidence Folder",
                    "kind": "directory",
                    "path": evidence_dir.to_string_lossy(),
                    "techniqueIds": []
                }),
                None,
            )
            .unwrap();
        assert!(source_resp.ok, "create_source failed: {source_resp:?}");
        let source_id = source_resp.data["id"].as_str().unwrap().to_owned();
        assert!(server.drain_ui_actions().contains(&UiAction::Refresh));

        // Wait for folder indexing to record evidence.txt.
        let files = wait_for_indexed_files(&client, &case_id);
        let file_entry = files
            .iter()
            .find(|f| f["name"].as_str() == Some("evidence.txt"))
            .unwrap();
        let file_id = file_entry["id"].as_str().unwrap().to_owned();

        // 3. core.get_file
        let get_file_resp = client
            .call(
                "core.get_file",
                json!({ "caseId": &case_id, "fileId": &file_id }),
                None,
            )
            .unwrap();
        assert!(get_file_resp.ok, "get_file failed: {get_file_resp:?}");
        assert_eq!(get_file_resp.data["name"], "evidence.txt");

        // 4. core.read_file_range (binary payload + metadata)
        let range_resp = client
            .call(
                "core.read_file_range",
                json!({
                    "caseId": &case_id,
                    "fileId": &file_id,
                    "offset": 0,
                    "length": 1024
                }),
                None,
            )
            .unwrap();
        assert!(range_resp.ok, "read_file_range failed: {range_resp:?}");
        assert_eq!(range_resp.data["offset"], 0);
        assert_eq!(range_resp.data["total"], payload_bytes.len() as u64);
        assert_eq!(range_resp.decode_binary().unwrap(), payload_bytes);

        // 5. workbench.hex_search_file
        let hex_resp = client
            .call(
                "workbench.hex_search_file",
                json!({
                    "caseId": &case_id,
                    "fileId": &file_id,
                    "query": "NEEDLE_987654321",
                    "maxMatches": 10
                }),
                None,
            )
            .unwrap();
        assert!(hex_resp.ok, "hex_search_file failed: {hex_resp:?}");
        let matches = hex_resp.data["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1);
        let expected_start = payload_bytes
            .windows(b"NEEDLE_987654321".len())
            .position(|w| w == b"NEEDLE_987654321")
            .unwrap() as u64;
        assert_eq!(matches[0]["start"].as_u64().unwrap(), expected_start);
        assert_eq!(
            matches[0]["end"].as_u64().unwrap(),
            expected_start + b"NEEDLE_987654321".len() as u64 - 1
        );

        // 6. workbench.notebook_upsert (mutating -> Refresh) + workbench.report_render_html
        let upsert_resp = client
            .call(
                "workbench.notebook_upsert",
                json!({
                    "caseId": &case_id,
                    "entry": {
                        "source": &source_id,
                        "kind": "file",
                        "id": &file_id,
                        "title": "evidence.txt",
                        "note": "Contains NEEDLE marker"
                    }
                }),
                None,
            )
            .unwrap();
        assert!(upsert_resp.ok, "notebook_upsert failed: {upsert_resp:?}");
        assert!(server.drain_ui_actions().contains(&UiAction::Refresh));

        let html_resp = client
            .call(
                "workbench.report_render_html",
                json!({
                    "caseId": &case_id,
                    "options": { "includeNotes": true, "title": "IPC Report" }
                }),
                None,
            )
            .unwrap();
        assert!(html_resp.ok, "report_render_html failed: {html_resp:?}");
        let html = html_resp.data["html"].as_str().unwrap();
        assert!(html.contains("IPC Report"));
        assert!(html.contains("Contains NEEDLE marker"));
        assert!(html.contains("evidence.txt"));

        // 7. Fail-closed secret gating when allow_secrets == false!
        assert!(!server.allow_secrets());

        // 7a. core.reveal_artifact_secret blocked while allow_secrets == false
        let blocked_reveal = client
            .call(
                "core.reveal_artifact_secret",
                json!({
                    "caseId": &case_id,
                    "sourceId": &source_id,
                    "artifactId": "art-missing",
                    "fieldPath": "password"
                }),
                None,
            )
            .unwrap();
        assert!(!blocked_reveal.ok);
        assert_eq!(blocked_reveal.status, "unavailable");
        assert!(
            blocked_reveal
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Secrets access is disabled")
        );

        // 7b. core.get_account_credential blocked while allow_secrets == false
        let blocked_cred = client
            .call(
                "core.get_account_credential",
                json!({
                    "caseId": &case_id,
                    "accountId": "acct-1",
                    "credentialId": "cred-1"
                }),
                None,
            )
            .unwrap();
        assert!(!blocked_cred.ok);
        assert_eq!(blocked_cred.status, "unavailable");

        // 7c. secrets-bearing core.start_analysis blocked fail-closed while allow_secrets == false
        let mut secret_payload = SessionSecrets::default();
        secret_payload.analysis_secrets.push(SessionSecretEntry {
            technique_id: "firefox".into(),
            slot: "primary".into(),
            kind: "password".into(),
            value: "test-pw".into(),
        });
        let blocked_analysis = client
            .call(
                "core.start_analysis",
                json!({
                    "caseId": &case_id,
                    "sourceId": &source_id,
                    "techniqueIds": []
                }),
                Some(secret_payload.clone()),
            )
            .unwrap();
        assert!(!blocked_analysis.ok);
        assert_eq!(blocked_analysis.status, "unavailable");
        assert!(
            blocked_analysis
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Secrets access is disabled")
        );

        // 7d. secrets-bearing core.create_source blocked fail-closed while allow_secrets == false
        let mut bitlocker_secret = SessionSecrets::default();
        bitlocker_secret.bitlocker_volume_object_id = Some("vol-0".into());
        bitlocker_secret.bitlocker_recovery_password = Some("111111-222222-333333".into());
        let blocked_source = client
            .call(
                "core.create_source",
                json!({
                    "caseId": &case_id,
                    "name": "Locked Disk",
                    "kind": "directory",
                    "path": evidence_dir.to_string_lossy(),
                    "techniqueIds": []
                }),
                Some(bitlocker_secret),
            )
            .unwrap();
        assert!(!blocked_source.ok);
        assert_eq!(blocked_source.status, "unavailable");

        // 8. Enable allow_secrets -> secret-gated calls now pass the gate and reach NativeCore!
        server.set_allow_secrets(true);
        assert!(server.allow_secrets());

        let ping_after = client.call("session.ping", json!({}), None).unwrap();
        assert!(ping_after.ok);
        assert_eq!(ping_after.data["secretsAllowed"], true);

        let allowed_reveal = client
            .call(
                "core.reveal_artifact_secret",
                json!({
                    "caseId": &case_id,
                    "sourceId": &source_id,
                    "artifactId": "art-missing",
                    "fieldPath": "password"
                }),
                None,
            )
            .unwrap();
        // Now passes the secret gate and hits NativeCore's real not_found check!
        assert!(!allowed_reveal.ok);
        assert_ne!(allowed_reveal.status, "unavailable");
        assert!(
            !allowed_reveal
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Secrets access is disabled")
        );

        let allowed_analysis = client
            .call(
                "core.start_analysis",
                json!({
                    "caseId": &case_id,
                    "sourceId": &source_id,
                    "techniqueIds": []
                }),
                Some(secret_payload),
            )
            .unwrap();
        // Passes the secret gate and hits NativeCore's validation ("techniqueIds" empty -> bad_request)!
        assert!(!allowed_analysis.ok);
        assert_eq!(allowed_analysis.status, "bad_request");

        // Even with allow_secrets == true, secrets smuggled in params JSON are rejected!
        let smuggled = client
            .call(
                "core.start_analysis",
                json!({
                    "caseId": &case_id,
                    "sourceId": &source_id,
                    "firefoxPrimaryPassword": "leaked-in-params"
                }),
                None,
            )
            .unwrap();
        assert!(!smuggled.ok);
        assert_eq!(smuggled.status, "bad_request");
        assert!(
            smuggled
                .error
                .as_deref()
                .unwrap_or("")
                .contains("SessionRequest.secrets")
        );
    }
}
