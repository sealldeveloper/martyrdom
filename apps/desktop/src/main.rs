//! Native Martyrdom workbench. No browser, embedded webview, or HTTP listener.
//! All storage calls run on a dedicated worker thread, never in egui's render loop.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod application_dispatch;
mod artifact_columns;
mod artifact_display;
mod artifact_facets;
mod artifact_inspector;
mod artifact_reader;
mod autorun_preview;
mod autoscroll;
mod bmp_preflight;
mod case_preferences;
mod compare_view;
mod cypher_view;
mod deleted_files_view;
mod directory_tree;
mod document;
mod editor;
mod explorer;
mod extract;
mod extract_view;
mod favicon_view;
mod finder_preview;
mod geolocation_view;
mod group_icons;
mod hex_search;
mod hex_selection;
mod i30;
mod image_tools;
mod image_view_controls;
mod linux_snapshot;
mod abi_session_view;
mod media_playback;
mod memory_compare;
mod memory_explorer;
mod memory_process;
mod memory_related;
mod memory_snapshot;
#[cfg(target_os = "linux")]
mod firmware;
mod memory_view;
mod menu_history;
mod navigation;
mod os_accounts_view;
mod packaged_workers;
mod progress_view;
mod registry_view;
mod safe_preview;
mod source_summary;
mod sqlite_preview;
mod strings_view;
mod structured;
mod summary_navigation;
mod theme;
mod tiff_preflight;
mod updater;
mod web_artifact_tree_view;
mod wifi_preview;

use artifact_facets::{ArtifactFacetsRequest, ArtifactFacetsView, ArtifactTypeSelection};
use case_preferences::{Preferences, Selection, SourceGroup, SourceRef, WorkspaceOptions};
use compare_view::CompareView;
use cypher_view::CypherView;
use deleted_files_view::{DeletedFilesRequest, DeletedFilesView, FilesNavigation};
use explorer::{ExplorerRequest, SourceExplorer};
use geolocation_view::{GeoPoint, GeoRequest, GeoSelection, GeolocationView};
use hex_search::{
    ByteSearch, MAX_SEARCH_BYTES, ParsedSearchPattern, SearchMatch, parse_search_pattern,
    start_after_selection,
};
use os_accounts_view::{AccountOperation, OsAccountsRequest, OsAccountsResponse, OsAccountsView};
use source_summary::{SourceSummaryView, SummaryStatus};
use std::{
    collections::{HashMap, VecDeque},
    env,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, Sender, SyncSender, TryRecvError, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};
use strings_view::{StringsRequest, StringsView};
use summary_navigation::{SummaryDestination, destination as summary_destination};
use web_artifact_tree_view::{
    BrowserRoute, BrowserSelection, WebArtifactTreeRequest, WebArtifactTreeView,
};

use eframe::egui::{self, Align, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use martyrdom_api::{
    Config, ContentSlice, NativeCore, PortableImportResult,
    models::{
        AnalysisJobActionResponse, AnalysisRunResponse, AnalysisSecretInput, AnalysisSecretKind,
        AnalysisSecretReference, ArtifactFacetsResponse, ArtifactQuery, ArtifactRecord,
        ArtifactSecretReveal, BitlockerProbeResponse, BitlockerSourceUnlock, BitlockerVolume,
        CaseRecord, CreateAnalysisRun, CreateCase, CreateDataSource, DataSourceRecord,
        EphemeralSecret, FileQuery, FileRecord, HealthCapabilities, JobRecord, Page,
        ProbeBitlockerSource, TechniqueSummary, UpdateCase, WebArtifactTree,
    },
    portability::MAX_PACKAGE_BYTES,
    strings::StringsPage,
};
use martyrdom_source_summary::DataSourceSummarySnapshot;
use zeroize::Zeroize;

mod biography;
mod coverage;
mod gallery;
mod sessions;
mod investigation;
mod evidence_links;
mod lab;
mod snapshots;
mod analysis_picker;
mod source_picker;
mod technique_selection;
type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum ArtifactSplitMode {
    #[default]
    Combined,
    BySource,
    ByGroup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultsTab {
    Files,
    DeletedFiles,
    Geolocation,
    Registry,
    Artifacts,
    Cypher,
    Compare,
    Explorer,
    Summary,
    Accounts,
    Browser,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BrowserFileScope {
    source_id: String,
    profile_path: String,
    web_category: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BrowserArtifactScope {
    source_id: String,
    profile_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeychainSecretCandidate {
    artifact_id: String,
    service: String,
    account: String,
    chromium_eligible: bool,
    electron_eligible: bool,
}

const CHROMIUM_SAFE_STORAGE_SERVICES: &[&str] = &[
    "Chrome Safe Storage",
    "Chromium Safe Storage",
    "Microsoft Edge Safe Storage",
    "Brave Safe Storage",
    "Vivaldi Safe Storage",
    "Opera Safe Storage",
];
const ELECTRON_SAFE_STORAGE_SERVICES: &[&str] = &[
    "discord Safe Storage",
    "Discord Safe Storage",
    "discordcanary Safe Storage",
    "DiscordCanary Safe Storage",
    "discordptb Safe Storage",
    "DiscordPTB Safe Storage",
    "Signal Safe Storage",
    "Slack Safe Storage",
    "Microsoft Teams Safe Storage",
    "Teams Safe Storage",
    "zoom Safe Storage",
    "Zoom Safe Storage",
];

fn keychain_secret_candidate_label(candidate: &KeychainSecretCandidate) -> String {
    if candidate.account.trim().is_empty() {
        candidate.service.clone()
    } else {
        format!("{} · {}", candidate.service, candidate.account)
    }
}

fn keychain_secret_reference_selector(
    ui: &mut egui::Ui,
    id_salt: &'static str,
    candidates: &[KeychainSecretCandidate],
    selected: &mut Option<String>,
    electron: bool,
) -> bool {
    let prior = selected.clone();
    let selected_text = selected
        .as_deref()
        .and_then(|id| {
            candidates
                .iter()
                .find(|candidate| candidate.artifact_id == id)
        })
        .map(keychain_secret_candidate_label)
        .unwrap_or_else(|| "Manual ephemeral input".into());
    egui::ComboBox::from_id_salt(id_salt)
        .selected_text(selected_text)
        .width(420.)
        .show_ui(ui, |ui| {
            ui.selectable_value(selected, None, "Manual ephemeral input");
            for candidate in candidates.iter().filter(|candidate| {
                if electron {
                    candidate.electron_eligible
                } else {
                    candidate.chromium_eligible
                }
            }) {
                ui.selectable_value(
                    selected,
                    Some(candidate.artifact_id.clone()),
                    keychain_secret_candidate_label(candidate),
                );
            }
        });
    prior != *selected
}

fn clear_same_run_target_secret_sources(
    reference: &mut Option<String>,
    password: &mut String,
    keyring_password: &mut String,
    master_key: &mut String,
) {
    *reference = None;
    password.zeroize();
    keyring_password.zeroize();
    master_key.zeroize();
}

fn clear_dpapi_secret_sources(
    password: &mut String,
    nt_hash: &mut String,
    prekey: &mut String,
    machine_key: &mut String,
    user_key: &mut String,
) {
    password.zeroize();
    nt_hash.zeroize();
    prekey.zeroize();
    machine_key.zeroize();
    user_key.zeroize();
}

fn keychain_secret_candidate(record: &ArtifactRecord) -> Option<KeychainSecretCandidate> {
    let attributes = record.details.get("attributes")?.as_object()?;
    let service = attributes.get("service")?.as_str()?;
    let chromium_eligible = CHROMIUM_SAFE_STORAGE_SERVICES.contains(&service);
    let electron_eligible = ELECTRON_SAFE_STORAGE_SERVICES.contains(&service);
    let eligible = record.artifact_type == "os.keychain_item"
        && record.parser_id == "org.martyrdom.macos.keychain"
        && record
            .provenance
            .get("parser")
            .and_then(serde_json::Value::as_str)
            == Some("org.martyrdom.macos.keychain")
        && record
            .provenance
            .get("locator")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|locator| locator.starts_with("table=legacy-genp;"))
        && attributes
            .get("itemClass")
            .and_then(serde_json::Value::as_str)
            == Some("generic-password")
        && attributes
            .get("decryption_state")
            .and_then(serde_json::Value::as_str)
            == Some("decrypted")
        && attributes
            .get("decryption_method")
            .and_then(serde_json::Value::as_str)
            == Some("legacy_keychain_3des_cbc")
        && attributes
            .get("decryption_authenticated")
            .and_then(serde_json::Value::as_bool)
            == Some(false)
        && attributes
            .get("secretEncoding")
            .and_then(serde_json::Value::as_str)
            == Some("utf8")
        && attributes.get("secret_fields") == Some(&serde_json::json!(["secret"]))
        && attributes.get("secret").and_then(serde_json::Value::as_str) == Some("[REDACTED]")
        && (chromium_eligible || electron_eligible);
    eligible.then(|| KeychainSecretCandidate {
        artifact_id: record.id.clone(),
        service: service.to_owned(),
        account: attributes
            .get("account")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        chromium_eligible,
        electron_eligible,
    })
}

/// Keep browser profile/category filters on the *query builder*, so refresh,
/// opaque-cursor pagination and server-side sort cannot widen the result set.
fn apply_browser_file_scope(query: &mut FileQuery, scope: Option<&BrowserFileScope>) {
    if let Some(scope) = scope.filter(|scope| {
        query
            .data_source_id
            .as_ref()
            .is_none_or(|id| id == &scope.source_id)
    }) {
        query.data_source_id = Some(scope.source_id.clone());
        query.kind = Some("file".into());
        query.path_prefix = Some(scope.profile_path.clone());
        query.web_category = Some(scope.web_category.clone());
    }
}

fn apply_browser_artifact_scope(query: &mut ArtifactQuery, scope: Option<&BrowserArtifactScope>) {
    if let Some(scope) = scope.filter(|scope| {
        query
            .data_source_id
            .as_ref()
            .is_none_or(|id| id == &scope.source_id)
    }) {
        query.data_source_id = Some(scope.source_id.clone());
        query.profile_path = Some(scope.profile_path.clone());
    }
}

/// A browser click is usable only with the current verified case/source
/// catalog; the tree itself validates category membership and exact filters.
fn current_browser_route(
    selection: &BrowserSelection,
    active_case: Option<&str>,
    source_filter: Option<&str>,
    verified: bool,
    sources: &[DataSourceRecord],
) -> Option<BrowserRoute> {
    if !verified
        || active_case != Some(&selection.case_id)
        || source_filter.is_some_and(|source| source != selection.source_id)
        || !sources
            .iter()
            .any(|source| source.case_id == selection.case_id && source.id == selection.source_id)
    {
        return None;
    }
    match &selection.route {
        BrowserRoute::Artifacts(query)
            if query.data_source_id.as_deref() == Some(&selection.source_id)
                && query
                    .profile_path
                    .as_deref()
                    .is_some_and(|path| !path.is_empty())
                && query
                    .artifact_type
                    .as_deref()
                    .is_some_and(|kind| kind.starts_with("web.")) =>
        {
            Some(BrowserRoute::Artifacts(query.clone()))
        }
        BrowserRoute::Evidence(query)
            if query.data_source_id.as_deref() == Some(&selection.source_id)
                && query
                    .path_prefix
                    .as_deref()
                    .is_some_and(|path| !path.is_empty())
                && query
                    .web_category
                    .as_deref()
                    .is_some_and(|key| !key.is_empty()) =>
        {
            Some(BrowserRoute::Evidence(query.clone()))
        }
        _ => None,
    }
}

/// Both the worker reply and a Files navigation must still belong to exactly
/// the verified active case catalog. Source revisions are fenced separately
/// when Opened replaces the catalog (even if an ID was reused).
#[derive(Clone, Debug, PartialEq, Eq)]
struct GeoSourceStamp {
    id: String,
    created_at: String,
    updated_at: String,
    status: String,
    artifact_count: u64,
}

struct ContentTextCache {
    text: Arc<str>,
    had_invalid_utf8: bool,
}

impl ContentTextCache {
    fn from_bytes(bytes: &[u8]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(valid) => Self {
                text: Arc::from(valid),
                had_invalid_utf8: false,
            },
            Err(_) => Self {
                text: Arc::from(String::from_utf8_lossy(bytes).into_owned()),
                had_invalid_utf8: true,
            },
        }
    }
}

fn retain_current_folders(
    folders: &mut HashMap<(String, Option<String>), SourceExplorer>,
    previous: &[DataSourceRecord],
    current: &[DataSourceRecord],
) {
    use std::collections::HashSet;
    fn revision(s: &DataSourceRecord) -> (&str, u64, &str) {
        (&s.id, s.file_count, &s.status)
    }
    let unchanged = |id: &str| {
        current
            .iter()
            .any(|s| s.id == id && previous.iter().any(|old| revision(old) == revision(s)))
    };
    if folders.len() < 128 || previous.len().min(current.len()) < 32 {
        folders.retain(|(id, _), _| unchanged(id));
        return;
    }
    // Deep trees often share one source. Check that revision just once.
    if let Some((first, _)) = folders.keys().next()
        && folders.keys().all(|(id, _)| id == first)
    {
        if !unchanged(first) {
            folders.clear();
        }
        return;
    }
    // Keep any matching revision, even when a source ID occurs twice.
    let prior: HashSet<_> = previous.iter().map(revision).collect();
    let valid: HashSet<_> = current
        .iter()
        .filter(|s| prior.contains(&revision(s)))
        .map(|s| s.id.as_str())
        .collect();
    folders.retain(|(id, _), _| valid.contains(id.as_str()));
}

fn source_identities_changed(previous: &[DataSourceRecord], current: &[DataSourceRecord]) -> bool {
    fn identity(s: &DataSourceRecord) -> (&str, &str, &str) {
        (&s.id, &s.case_id, &s.created_at)
    }
    if previous.len() != current.len() {
        return true;
    }
    // Live updates normally preserve order. Search only for identities that
    // moved, retaining the original membership semantics for duplicate IDs.
    previous.iter().zip(current).any(|(old, new)| {
        identity(old) != identity(new) && !current.iter().any(|s| identity(s) == identity(old))
    })
}

// Compare borrowed records on repaint. Sources arrive in creation order,
// so preserve the catalog's stable ID ordering even for equal IDs.
fn geo_catalog_matches(
    catalog: &[GeoSourceStamp],
    sources: &[DataSourceRecord],
    case_id: &str,
) -> bool {
    let mut scoped = sources.iter().filter(|s| s.case_id == case_id);
    if catalog.is_empty() {
        return scoped.next().is_none();
    }
    let mut rows: Vec<_> = scoped.collect();
    if rows.len() != catalog.len() {
        return false;
    }
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    rows.into_iter().zip(catalog).all(|(s, stamp)| {
        s.id == stamp.id
            && s.created_at == stamp.created_at
            && s.updated_at == stamp.updated_at
            && s.status == stamp.status
            && s.artifact_count == stamp.artifact_count
    })
}

fn geo_source_catalog(sources: &[DataSourceRecord], case_id: &str) -> Vec<GeoSourceStamp> {
    let mut catalog: Vec<_> = sources
        .iter()
        .filter(|source| source.case_id == case_id)
        .map(|source| GeoSourceStamp {
            id: source.id.clone(),
            created_at: source.created_at.clone(),
            updated_at: source.updated_at.clone(),
            status: source.status.clone(),
            artifact_count: source.artifact_count,
        })
        .collect();
    catalog.sort_by(|left, right| left.id.cmp(&right.id));
    catalog
}

#[derive(Clone, Debug)]
struct GeoNavigateRequest {
    generation: u128,
    selection: GeoSelection,
    point: GeoPoint,
    catalog: Vec<GeoSourceStamp>,
}

struct GeoLocatedPage {
    page: Page<ArtifactRecord>,
    cursor: Option<String>,
    history: Vec<Option<String>>,
}

/// An exact-ID lookup is not exposed by the list API. Scan only this source's
/// geo.location cursor pages, at most the same 5,000 indexed rows as the map.
/// A missing or changed ID never falls back to selecting an unrelated page.
fn locate_geo_artifact<F>(request: &GeoNavigateRequest, mut list: F) -> Result<GeoLocatedPage>
where
    F: FnMut(ArtifactQuery) -> Result<Page<ArtifactRecord>>,
{
    let mut cursor = None;
    let mut seen = std::collections::HashSet::new();
    let mut history = Vec::new();
    let mut watermark = None;
    let mut total = None;
    let mut scanned = 0_u64;
    for page_number in 1..=50_u64 {
        let query = ArtifactQuery {
            page: Some(page_number),
            limit: Some(100),
            cursor: cursor.clone(),
            data_source_id: Some(request.selection.source_id.clone()),
            artifact_type: Some("geo.location".into()),
            sort_by: Some("timestamp".into()),
            sort_direction: Some("asc".into()),
            ..ArtifactQuery::default()
        };
        let page = list(query)?;
        if page.page != page_number
            || page.page_size != 100
            || page.items.len() > 100
            || page.items.is_empty() && page.next_cursor.is_some()
            || page.total < scanned + page.items.len() as u64
            || page.as_of_watermark == 0 && page.next_cursor.is_some()
            || page.next_cursor.is_none() && scanned + (page.items.len() as u64) < page.total
            || page.next_cursor.is_some() && scanned + (page.items.len() as u64) >= page.total
            || watermark.is_some_and(|value| page.as_of_watermark != value)
            || total.is_some_and(|value| page.total != value)
            || page.next_cursor.as_ref().is_some_and(|next| {
                next.is_empty() || next.len() > 8192 || !seen.insert(next.clone())
            })
            || page.items.iter().any(|artifact| {
                artifact.case_id != request.selection.case_id
                    || artifact.data_source_id != request.selection.source_id
                    || artifact.artifact_type != "geo.location"
            })
        {
            return Err(
                "Geolocation results changed during exact-ID navigation; refresh the snapshot."
                    .into(),
            );
        }
        watermark = Some(page.as_of_watermark);
        total = Some(page.total);
        scanned += page.items.len() as u64;
        if let Some(artifact) = page
            .items
            .iter()
            .find(|item| item.id == request.selection.artifact_id)
        {
            let point = GeoPoint::from_artifact(artifact)
                .ok_or("The selected geolocation is no longer valid.")?;
            if point.latitude != request.point.latitude
                || point.longitude != request.point.longitude
                || point.timestamp != request.point.timestamp
                || point.evidence_path != request.point.evidence_path
                || point.parser != request.point.parser
                || point.parser_version != request.point.parser_version
            {
                return Err("The selected geolocation changed; refresh before navigating.".into());
            }
            return Ok(GeoLocatedPage {
                page,
                cursor,
                history,
            });
        }
        if scanned >= 5_000 {
            break;
        }
        let Some(next) = page.next_cursor else {
            break;
        };
        history.push(cursor);
        cursor = Some(next);
    }
    Err("The selected geolocation was not found within 5,000 scoped artifacts; refresh the snapshot.".into())
}

fn same_source_catalog(ids: &[String], sources: &[DataSourceRecord], case_id: &str) -> bool {
    let mut matched = 0usize;
    let mut ordered = true;
    let mut prev: Option<&str> = None;
    for source in sources.iter().filter(|source| source.case_id == case_id) {
        let id = source.id.as_str();
        if prev.is_some_and(|p| p >= id) || ids.get(matched).map(String::as_str) != Some(id) {
            ordered = false;
            break;
        }
        prev = Some(id);
        matched += 1;
    }
    if ordered && matched == ids.len() {
        return true;
    }
    let mut actual: Vec<_> = sources
        .iter()
        .filter(|source| source.case_id == case_id)
        .map(|source| source.id.as_str())
        .collect();
    actual.sort_unstable();
    actual.len() == ids.len()
        && actual.windows(2).all(|pair| pair[0] != pair[1])
        && actual
            .into_iter()
            .zip(ids)
            .all(|(actual, expected)| actual == expected)
}

/// Do not select a row merely because the old ID appeared in a reply: the
/// requested case, exact catalog, filter, cursor page and source provenance
/// must match the newly fetched Files page.
fn deleted_navigation_page_matches(
    selection: &FilesNavigation,
    page: &Page<FileRecord>,
    active_case: Option<&str>,
    source_filter: Option<&str>,
    verified: bool,
    sources: &[DataSourceRecord],
) -> bool {
    let request = &selection.request;
    verified
        && active_case == Some(selection.case_id.as_str())
        && selection.case_id == request.case_id
        && source_filter == request.source_id.as_deref()
        && same_source_catalog(&request.source_ids, sources, &selection.case_id)
        && sources
            .iter()
            .any(|source| source.case_id == selection.case_id && source.id == selection.source_id)
        && page.page == request.page
        && page.page_size == request.query().bounded_page_size()
        && page.items.len() <= page.page_size as usize
        && page.items.iter().any(|file| {
            file.id == selection.file_id
                && file.case_id == selection.case_id
                && file.data_source_id == selection.source_id
                && request
                    .source_id
                    .as_ref()
                    .is_none_or(|source| source == &file.data_source_id)
                && request
                    .query()
                    .allocation
                    .as_deref()
                    .is_none_or(|mode| mode == file.allocation)
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectorTab {
    Parsed,
    Metadata,
    Text,
    Hex,
    Strings,
    Artifacts,
    Preview,
    Application,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DeletionTarget {
    Case {
        case_id: String,
        name: String,
    },
    Source {
        case_id: String,
        source_id: String,
        name: String,
    },
}

impl DeletionTarget {
    fn name(&self) -> &str {
        match self {
            Self::Case { name, .. } | Self::Source { name, .. } => name,
        }
    }

    /// A confirmation is valid only while the selected, currently loaded
    /// record still has exactly the name displayed when this dialog opened.
    fn is_current(
        &self,
        cases: &[CaseRecord],
        sources: &[DataSourceRecord],
        active_case: Option<&str>,
        capabilities: &HealthCapabilities,
    ) -> bool {
        match self {
            Self::Case { case_id, name } => {
                capabilities.delete_cases
                    && active_case == Some(case_id.as_str())
                    && cases.iter().any(|record| {
                        record.id == *case_id
                            && (if record.name.is_empty() {
                                &record.id
                            } else {
                                &record.name
                            }) == name
                    })
            }
            Self::Source {
                case_id,
                source_id,
                name,
            } => {
                capabilities.delete_data_sources
                    && active_case == Some(case_id.as_str())
                    && cases.iter().any(|record| record.id == *case_id)
                    && sources.iter().any(|record| {
                        record.id == *source_id
                            && record.case_id == *case_id
                            && (if record.name.is_empty() {
                                &record.id
                            } else {
                                &record.name
                            }) == name
                    })
            }
        }
    }
}

const TEXT_WINDOW_BYTES: u64 = 4 * 1024;
const HEX_WINDOW_BYTES: u64 = 64 * 1024;
const MAX_CONTENT_HISTORY: usize = 64;

fn preferred_tab(name: &str, mime: &str) -> InspectorTab {
    if structured::supports(name, mime) || safe_preview::max_bytes_for_file(mime, name).is_some() {
        return InspectorTab::Preview;
    }
    match document::format(name, mime) {
        Some(document::Format::Code) => InspectorTab::Text,
        Some(_) => InspectorTab::Preview,
        None => InspectorTab::Hex,
    }
}

fn file_tab(file: &FileRecord) -> InspectorTab {
    if file.kind == "file" {
        preferred_tab(&file.name, &file.mime_type)
    } else {
        InspectorTab::Metadata
    }
}

#[test]
fn file_selection_prefers_content() {
    assert_eq!(
        preferred_tab("photo.png", "image/png"),
        InspectorTab::Preview
    );
    assert_eq!(
        preferred_tab("config.xml", "text/xml"),
        InspectorTab::Preview
    );
    assert_eq!(
        preferred_tab("readme.txt", "text/plain"),
        InspectorTab::Text
    );
    assert_eq!(
        preferred_tab("unknown.bin", "application/octet-stream"),
        InspectorTab::Hex
    );
}

fn binary_preview(name: &str, mime: &str) -> bool {
    !structured::supports(name, mime)
        && safe_preview::max_bytes_for_file(mime, name).is_none()
        && document::format(name, mime).is_none()
}

#[test]
fn binary_preview_preserves_supported_renderers() {
    for name in [
        ".DS_Store",
        "._.installer_cache.dmg",
        ".installer_cache.dmg",
        "info.plist",
        "zoom.db",
    ] {
        assert!(!binary_preview(name, "application/octet-stream"));
    }
    for name in ["unknown.bin", "app.exe"] {
        assert!(binary_preview(name, "application/octet-stream"), "{name}");
    }
    for (name, mime) in [
        ("test.png", "image/png"),
        ("test.html", "text/html"),
        ("test.yaml", "application/octet-stream"),
        ("test.py", "text/plain"),
    ] {
        assert!(!binary_preview(name, mime), "{name}");
    }
}

fn inspector_window_bytes(tab: InspectorTab) -> u64 {
    if tab == InspectorTab::Preview {
        1024 * 1024
    } else if tab == InspectorTab::Hex {
        HEX_WINDOW_BYTES
    } else {
        TEXT_WINDOW_BYTES
    }
}

/// The native reader's configured per-range cap may be lower than the usual
/// inspector page. Zero disables reads rather than submitting an invalid range.
fn bounded_inspector_window(tab: InspectorTab, max_content_bytes: Option<u64>) -> Option<u64> {
    let cap = max_content_bytes?;
    (cap > 0).then(|| inspector_window_bytes(tab).min(cap))
}

/// Advance by bytes actually returned (never the requested length), so a
/// partial read cannot silently skip evidence bytes or wrap a u64 offset.
fn next_content_offset(offset: u64, returned: usize, total: u64) -> Option<u64> {
    let returned = u64::try_from(returned).ok()?;
    if returned == 0 {
        return None;
    }
    let next = offset.checked_add(returned)?;
    (next < total).then_some(next)
}

/// Only the currently loaded artifact page is available to this inspector.
/// Never infer that a missing link means this file has no other artifacts.
fn linked_artifacts_on_page<'a>(
    artifacts: &'a [ArtifactRecord],
    file_id: &str,
) -> impl Iterator<Item = &'a ArtifactRecord> {
    artifacts
        .iter()
        .filter(move |artifact| artifact.file_id.as_deref() == Some(file_id))
}

/// The linked-file button is a separate renderer from artifact tables and
/// inspectors; never put private profile paths in its label or hover text.
fn linked_artifact_source_label(artifact: &ArtifactRecord) -> &str {
    if artifact_display::skype_classic_row(artifact)
        || artifact_display::zoom_qos_row(artifact)
        || artifact_display::opencode_log_row(artifact)
        || artifact_display::filezilla_client_row(artifact)
        || artifact_display::mirc_log_row(artifact)
        || artifact_display::cline_task_history_row(artifact)
        || matches!(artifact.artifact_type.as_str(),
            "cloud.onedrive_odl_record"
                | "cloud.syncthing_configured_folder"
                | "security.keepass2_recent_vault"
                | "chat.telegram_log_lifecycle"
                | "cloud.google_drive_sync_log_event"
                | "cloud.megasync_log_level") {
        "[source path hidden]"
    } else {
        artifact.source.as_str()
    }
}

// Cline's task history contains private prompts and tool output. A structural
// artifact cannot act as a shortcut into the verbatim Files inspector; analysts
// can still deliberately open the original file from the Files tab.
fn artifact_allows_source_navigation(row: &ArtifactRecord) -> bool {
    !artifact_display::cline_task_history_row(row)
        && !artifact_display::zoom_qos_row(row)
        && !artifact_display::opencode_log_row(row)
}

fn artifact_header_time(row: &ArtifactRecord) -> Option<&str> {
    if artifact_display::cline_task_history_row(row) || artifact_display::zoom_qos_row(row) {
        None
    } else if artifact_display::opencode_log_row(row) {
        artifact_display::opencode_log_header_time(row)
    } else {
        row.timestamp.as_deref().filter(|time| !time.is_empty())
    }
}

/// Reject a selection from another case/source before opening a bounded page.
/// Catalog labels and type prefixes are never used as query filters.
fn facet_navigation_query(
    selection: &ArtifactTypeSelection,
    active_case: Option<&str>,
    source_filter: Option<&str>,
) -> Option<ArtifactQuery> {
    (active_case == Some(selection.case_id.as_str())
        && source_filter == selection.source_id.as_deref()
        && !selection.artifact_type.is_empty())
    .then(|| selection.query())
}

/// Prefer the matched 64 KiB page. If the match crosses its edge, shift the
/// bounded page to the first matching row when the full pattern fits. For a
/// configured cap smaller than the pattern, start at the match itself.
fn match_page_offset(found: SearchMatch, page_window: u64) -> u64 {
    if page_window == 0 {
        return found.start;
    }
    let canonical_start = (found.start / HEX_WINDOW_BYTES) * HEX_WINDOW_BYTES;
    let subpage = canonical_start + ((found.start - canonical_start) / page_window) * page_window;
    let fits = |offset: u64| {
        found
            .end
            .checked_sub(offset)
            .is_some_and(|span| span < page_window)
    };
    if fits(subpage) {
        subpage
    } else {
        let row_start = (found.start / 16) * 16;
        if fits(row_start) {
            row_start
        } else {
            found.start
        }
    }
}

fn hex_row(chunk: &[u8], offset: u64) -> String {
    let mut output = format!("{offset:016x}  ");
    for column in 0..16 {
        if let Some(byte) = chunk.get(column) {
            let cell = hex_cell(*byte, b"0123456789abcdef");
            output.push_str(std::str::from_utf8(&cell).unwrap());
        } else {
            output.push_str("   ");
        }
        if column == 7 {
            output.push(' ');
        }
    }
    output.push_str(" | ");
    for byte in chunk {
        output.push(if (0x20..=0x7e).contains(byte) {
            char::from(*byte)
        } else {
            '.'
        });
    }
    output
}

fn hex_cell(byte: u8, digits: &[u8; 16]) -> [u8; 3] {
    [
        digits[(byte >> 4) as usize],
        digits[(byte & 15) as usize],
        b' ',
    ]
}

#[test]
fn hex_cells_preserve_case_and_spacing() {
    for byte in 0..=255u8 {
        assert_eq!(
            hex_cell(byte, b"0123456789ABCDEF"),
            format!("{byte:02X} ").as_bytes()
        );
        assert_eq!(
            hex_cell(byte, b"0123456789abcdef"),
            format!("{byte:02x} ").as_bytes()
        );
    }
}

/// Highlight the exact selected byte offsets in both the hex and ASCII columns.
fn highlighted_hex_row(
    ui: &egui::Ui,
    chunk: &[u8],
    offset: u64,
    found: Option<SearchMatch>,
    selection: Option<hex_selection::Selection>,
    row_start: usize,
) -> egui::text::LayoutJob {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum HexStyle {
        Normal,
        Selected,
        Manual,
        Muted,
        Accent,
    }

    let mut job = egui::text::LayoutJob::default();
    // Fixed address, hex cells, separators, and ASCII bytes (coalesced by style).
    job.text.reserve(70 + chunk.len());
    job.sections.reserve(12);
    let normal = egui::TextFormat {
        font_id: egui::TextStyle::Monospace.resolve(ui.style()),
        color: ui.visuals().text_color(),
        ..Default::default()
    };
    let selected = egui::TextFormat {
        color: ui.visuals().selection.stroke.color,
        background: ui.visuals().selection.bg_fill,
        ..normal.clone()
    };
    let manual = egui::TextFormat {
        background: theme::ACCENT,
        color: Color32::BLACK,
        ..normal.clone()
    };
    let muted = egui::TextFormat {
        color: theme::MUTED,
        ..normal.clone()
    };
    let accent = egui::TextFormat {
        color: theme::ACCENT,
        ..normal.clone()
    };
    let mut run_style: Option<HexStyle> = None;
    let mut run_buf = [0u8; 96];
    let mut run_len = 0usize;
    let flush = |job: &mut egui::text::LayoutJob,
                 style: &mut Option<HexStyle>,
                 buf: &[u8; 96],
                 len: &mut usize| {
        if let Some(current) = style.take()
            && *len > 0
        {
            let format = match current {
                HexStyle::Normal => normal.clone(),
                HexStyle::Selected => selected.clone(),
                HexStyle::Manual => manual.clone(),
                HexStyle::Muted => muted.clone(),
                HexStyle::Accent => accent.clone(),
            };
            job.append(std::str::from_utf8(&buf[..*len]).unwrap(), 0.0, format);
            *len = 0;
        }
    };
    {
        let mut push = |style: HexStyle, bytes: &[u8]| {
            if bytes.is_empty() {
                return;
            }
            if run_style != Some(style) || run_len + bytes.len() > run_buf.len() {
                flush(&mut job, &mut run_style, &run_buf, &mut run_len);
                run_style = Some(style);
            }
            run_buf[run_len..run_len + bytes.len()].copy_from_slice(bytes);
            run_len += bytes.len();
        };

        let mut offset_buf = [0u8; 16];
        for (i, slot) in offset_buf.iter_mut().enumerate() {
            let shift = (15 - i) * 4;
            *slot = HEX_UPPER[((offset >> shift) & 0xF) as usize];
        }
        let address_selected =
            selection.is_some_and(|s| s.contains(hex_selection::Pane::Offset, row_start));
        push(
            if address_selected {
                HexStyle::Manual
            } else {
                HexStyle::Accent
            },
            &offset_buf,
        );
        push(HexStyle::Normal, b"  ");
        for column in 0..16 {
            if let Some(byte) = chunk.get(column) {
                let absolute = offset.checked_add(column as u64);
                let style = if selection
                    .is_some_and(|s| s.contains(hex_selection::Pane::Hex, row_start + column))
                {
                    HexStyle::Manual
                } else if absolute.is_some_and(|value| {
                    found
                        .as_ref()
                        .is_some_and(|m| (m.start..=m.end).contains(&value))
                }) {
                    HexStyle::Selected
                } else if *byte == 0 {
                    HexStyle::Muted
                } else {
                    HexStyle::Normal
                };
                let cell = hex_cell(*byte, HEX_UPPER);
                push(style, &cell);
            } else {
                push(HexStyle::Normal, b"   ");
            }
            if column == 7 {
                push(HexStyle::Normal, b" ");
            }
        }
        push(HexStyle::Muted, b" | ");
        for (index, byte) in chunk.iter().enumerate() {
            let absolute = offset.checked_add(index as u64);
            let style = if selection
                .is_some_and(|s| s.contains(hex_selection::Pane::Ascii, row_start + index))
            {
                HexStyle::Manual
            } else if absolute.is_some_and(|value| {
                found
                    .as_ref()
                    .is_some_and(|m| (m.start..=m.end).contains(&value))
            }) {
                HexStyle::Selected
            } else if (0x20..=0x7e).contains(byte) {
                HexStyle::Accent
            } else {
                HexStyle::Muted
            };
            let ascii = if (0x20..=0x7e).contains(byte) {
                *byte
            } else {
                b'.'
            };
            push(style, &[ascii]);
        }
    }
    flush(&mut job, &mut run_style, &run_buf, &mut run_len);
    job
}

/// Convert only an explicitly requested bounded byte window, never an entire
/// evidence file, into stable forensic offsets and printable ASCII.
fn hex_dump(bytes: &[u8], start_offset: u64) -> String {
    let mut output = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        let offset = start_offset.saturating_add((row as u64).saturating_mul(16));
        output.push_str(&hex_row(chunk, offset));
        output.push('\n');
    }
    output
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HexSearchIdentity {
    generation: u64,
    case_id: String,
    file_id: String,
}

struct HexSearchRequest {
    identity: HexSearchIdentity,
    pattern: ParsedSearchPattern,
    start: u64,
    file_size: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HexSearchStop {
    FileEnd,
    Bounded,
    OffsetCeiling,
    EarlyEmptyRead,
}

enum HexSearchUpdate {
    Progress {
        scanned: u64,
        short_read: bool,
    },
    Found(SearchMatch),
    NoMatch {
        scanned: u64,
        reason: HexSearchStop,
        saw_short_read: bool,
    },
    Error(String),
}

/// Pure stale-response fence; the worker also checks the atomic generation
/// between bounded reads to stop searches when their owner changes.
fn current_hex_search(
    identity: &HexSearchIdentity,
    generation: u64,
    case_id: Option<&str>,
    file_id: Option<&str>,
    results_tab: ResultsTab,
    inspector_tab: InspectorTab,
) -> bool {
    identity.generation == generation
        && case_id == Some(identity.case_id.as_str())
        && file_id == Some(identity.file_id.as_str())
        && matches!(
            results_tab,
            ResultsTab::Files | ResultsTab::Explorer | ResultsTab::Artifacts
        )
        && inspector_tab == InspectorTab::Hex
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreviewRequest {
    case_id: String,
    file_id: String,
    generation: u64,
    indexed_size: Option<u64>,
    mime: String,
    name: String,
    kind: String,
    inspector_tab: InspectorTab,
}

/// Generation is a one-way fence even for case A → B → A or file A → B → A.
/// A response may only apply to the same visible file AND inspector tab.
fn current_preview(
    request: &PreviewRequest,
    generation: u64,
    case_id: Option<&str>,
    file_id: Option<&str>,
    results_tab: ResultsTab,
    inspector_tab: InspectorTab,
) -> bool {
    request.generation == generation
        && case_id == Some(request.case_id.as_str())
        && file_id == Some(request.file_id.as_str())
        && matches!(
            results_tab,
            ResultsTab::Files | ResultsTab::Explorer | ResultsTab::Artifacts
        )
        && matches!(
            request.inspector_tab,
            InspectorTab::Preview | InspectorTab::Application
        )
        && request.inspector_tab == inspector_tab
}

fn preview_metadata_matches(
    request: &PreviewRequest,
    indexed_size: Option<u64>,
    mime: &str,
    kind: &str,
) -> bool {
    request.indexed_size == indexed_size && request.mime == mime && request.kind == kind
}

fn preview_preflight(
    kind: &str,
    indexed_size: Option<u64>,
    mime: &str,
    range_cap: Option<u64>,
) -> std::result::Result<u64, &'static str> {
    preview_preflight_for_file(kind, indexed_size, mime, "", range_cap)
}

fn preview_preflight_for_file(
    kind: &str,
    indexed_size: Option<u64>,
    mime: &str,
    name: &str,
    range_cap: Option<u64>,
) -> std::result::Result<u64, &'static str> {
    if kind != "file" {
        return Err("Preview is available only for indexed regular files.");
    }
    let limit = if application_dispatch::media_format(mime, name).is_some() {
        media_playback::MAX_BYTES
    } else {
        safe_preview::max_bytes_for_file(mime, name).ok_or(
            "Unsupported native Preview/Application format. PDF, SQLite, plist, SVG and HTML rendering are not implemented.",
        )?
    };
    let requested = if limit == safe_preview::MAX_HTML_BYTES {
        // The live application also reads a bounded prefix when the indexed
        // HTML size is unknown; the pinned evidence reply supplies its total.
        indexed_size.unwrap_or(limit).min(limit)
    } else {
        let size =
            indexed_size.ok_or("A complete image or media preview requires a known size.")?;
        if size > limit {
            return Err("File exceeds the native Preview/Application encoded-byte limit.");
        }
        if size == 0 {
            return Err("An empty image or media file cannot be previewed.");
        }
        size
    };
    if range_cap.is_none_or(|cap| cap < requested || cap == 0) {
        return Err("The native reader's per-range cap is below the bounded preview read.");
    }
    Ok(requested)
}

enum PreparedPreview {
    Media(media_playback::Clip),
    Image(egui::ColorImage),
    HtmlSource(safe_preview::HtmlSourcePreview),
}

fn prepared_image_is_bounded(image: &egui::ColorImage) -> bool {
    let [width, height] = image.resolution();
    width > 0
        && height > 0
        && width <= safe_preview::MAX_DIMENSION as usize
        && height <= safe_preview::MAX_DIMENSION as usize
        && width.checked_mul(height).is_some_and(|pixels| {
            pixels <= safe_preview::MAX_PIXELS as usize && pixels == image.pixels().len()
        })
}

#[derive(Default)]
struct SearchPages {
    cursor: Option<String>,
    history: CursorHistory,
}

#[test]
fn quick_search_history_detaches_after_opening_results() {
    let mut pages = SearchPages::default();
    pages.step(Some("two".into()));
    pages.step(Some("three".into()));
    let mut opened = pages.history.clone();
    assert!(Arc::ptr_eq(&opened.0, &pages.history.0));
    pages.step(None);
    assert_eq!(pages.cursor.as_deref(), Some("two"));
    assert_eq!(opened.pop(), Some(Some("two".into())));
    assert_eq!(opened.pop(), Some(None));
    assert_eq!(pages.history.len(), 1);
}

impl SearchPages {
    fn step(&mut self, next: Option<String>) {
        if let Some(next) = next {
            self.history.push(self.cursor.replace(next));
        } else if let Some(previous) = self.history.pop() {
            self.cursor = previous;
        }
    }
}

enum Command {
    Structured(Box<FileRecord>, u64, u64),
    Wifi(Box<FileRecord>, u64, u64, wifi_preview::Target),
    ParseDocument(String, u64, document::Format, String),
    Lab(lab::Request),
    Snapshots(snapshots::Request),
    Biography(biography::Request),
    Links(evidence_links::Request),
    Investigation(investigation::Request),
    Sessions(sessions::Request),
    Gallery(gallery::Request),
    ListCases,
    PrepareUpdate(u64),
    ListTechniques,
    QuickSearch {
        case_id: String,
        search: String,
        request_id: u64,
        files: FileQuery,
        artifacts: ArtifactQuery,
    },
    CreateCase(CreateCase),
    Delete(DeletionTarget),
    UpdateCase {
        case_id: String,
        input: UpdateCase,
    },
    ExportCase {
        case_id: String,
        path: PathBuf,
    },
    ImportCase {
        path: PathBuf,
    },
    CreateSource {
        case_id: String,
        input: CreateDataSource,
        memory_config: Option<serde_json::Value>,
    },
    ProbeBitlockerSource {
        path: String,
    },
    StartAnalysis {
        case_id: String,
        source_id: String,
        input: CreateAnalysisRun,
        memory_config: Option<serde_json::Value>,
    },
    KeychainSecretCandidates {
        case_id: String,
        source_id: String,
        request_id: u64,
    },
    CancelAnalysis {
        case_id: String,
        source_id: String,
        job_id: String,
    },
    CancelTechnique {
        case_id: String,
        source_id: String,
        job_id: String,
    },
    DeferTechnique {
        case_id: String,
        source_id: String,
        job_id: String,
    },
    RetryAnalysis {
        case_id: String,
        source_id: String,
        job_id: String,
    },
    Progress(progress_view::Request),
    OpenCase(String),
    OpenCaseStamped {
        case_id: String,
        request_id: u64,
    },
    SourceSummary {
        case_id: String,
        source_id: String,
        request_id: u64,
    },
    Explorer(ExplorerRequest),
    Registry(
        registry_view::Request,
        martyrdom_registry_view::CancellationToken,
    ),
    ExportRegistry(PathBuf, String, usize),
    DeletedFiles(DeletedFilesRequest),
    Geolocation {
        request: GeoRequest,
        catalog: Vec<GeoSourceStamp>,
    },
    GeoNavigate(GeoNavigateRequest),
    Files {
        case_id: String,
        request_id: u64,
        query: FileQuery,
    },
    Artifacts {
        case_id: String,
        request_id: u64,
        query: ArtifactQuery,
    },
    ArtifactFacets(ArtifactFacetsRequest),
    ArtifactSecretReveal(artifact_display::RevealRequest),
    WebArtifactTree(WebArtifactTreeRequest),
    OsAccounts(OsAccountsRequest),
    Cypher {
        case_id: String,
        source_id: Option<String>,
        request_id: u64,
        query: String,
    },
    Compare {
        case_id: String,
        request_id: u64,
        query: martyrdom_api::compare::SourceComparisonQuery,
    },
    ReadRange {
        case_id: String,
        file_id: String,
        request_id: u64,
        offset: u64,
        length: u64,
    },
    SearchHex(HexSearchRequest),
    Strings(StringsRequest),
    Preview(PreviewRequest),
    Favicon(favicon_view::Ticket),
    MemoryInventory(memory_explorer::Request),
    MemorySnapshot(String, String, PathBuf),
    AutoFilesystem(String, String),
    Extract(Box<FileRecord>, PathBuf, Arc<extract::Progress>),
    OpenEditor(Box<FileRecord>, &'static str),
    Mail(u64, Box<ArtifactRecord>),
    InlineFile(u64, String, String, String),
    SourceFile(u64, String, String, String),
    LocateSourceFile(u64, Box<FileRecord>),
}

#[derive(Debug, Clone)]
struct ExplorerFileLocation {
    file: FileRecord,
    breadcrumbs: Vec<(String, String)>,
    history: Vec<(u64, Option<String>)>,
    page: Page<FileRecord>,
}

fn resolve_explorer_location(
    core: &NativeCore,
    file: FileRecord,
) -> Result<ExplorerFileLocation> {
    let mut breadcrumbs = Vec::new();
    let mut seen = std::collections::HashSet::new();
    seen.insert(file.id.clone());
    let mut cursor_parent = file.parent_id.clone();
    while let Some(parent_id) = cursor_parent {
        if breadcrumbs.len() >= explorer::MAX_DIRECTORY_DEPTH || !seen.insert(parent_id.clone()) {
            break;
        }
        match core.get_file(&file.case_id, &parent_id) {
            Ok(dir) if dir.data_source_id == file.data_source_id => {
                breadcrumbs.push((dir.id.clone(), dir.name.clone()));
                cursor_parent = dir.parent_id;
            }
            _ => break,
        }
    }
    breadcrumbs.reverse();

    let parent_id = breadcrumbs.last().map(|(id, _)| id.as_str());
    const MAX_LOCATE_PAGES: u64 = 400;
    let mut history: Vec<(u64, Option<String>)> = Vec::new();
    let mut next_cursor: Option<String> = None;
    let mut first_page: Option<Page<FileRecord>> = None;

    for page_num in 1..=MAX_LOCATE_PAGES {
        let query = martyrdom_api::models::FileHierarchyQuery {
            data_source_id: Some(file.data_source_id.clone()),
            page: Some(page_num),
            page_size: Some(explorer::EXPLORER_PAGE_SIZE),
            limit: None,
            cursor: next_cursor.clone(),
        };
        let page = if let Some(pid) = parent_id {
            core.file_children(&file.case_id, &file.data_source_id, pid, query)
        } else {
            core.source_file_roots(&file.case_id, &file.data_source_id, query)
        }
        .map_err(|e| e.to_string())?;
        history.push((page_num, next_cursor.clone()));
        let found = page.items.iter().any(|entry| entry.id == file.id);
        if found {
            return Ok(ExplorerFileLocation {
                file,
                breadcrumbs,
                history,
                page,
            });
        }
        next_cursor = page.next_cursor.clone();
        if first_page.is_none() {
            first_page = Some(page);
        }
        if next_cursor.is_none() {
            break;
        }
    }
    let page = first_page.ok_or_else(|| "Folder listing returned no pages".to_owned())?;
    Ok(ExplorerFileLocation {
        file,
        breadcrumbs,
        history: vec![(1, None)],
        page,
    })
}

enum Event {
    Structured(String, u64, Result<document::Document>),
    Lab(lab::Request, Result<lab::Report>),
    Snapshots(snapshots::Request, Result<Vec<snapshots::Difference>>),
    Biography(biography::Request, Result<biography::History>),
    Links(evidence_links::Request, Result<evidence_links::Report>),
    Investigation(investigation::Request, Result<investigation::Snapshot>),
    Sessions(sessions::Request, Result<sessions::Report>),
    Gallery(gallery::Request, Result<gallery::Item>),
    Ready {
        image_tools: String,
        capabilities: HealthCapabilities,
        max_content_bytes: u64,
        data_dir: PathBuf,
    },
    Cases(Result<Vec<CaseRecord>>),
    UpdatePrepared(u64, Result<()>),
    Techniques(Vec<TechniqueSummary>),
    Navigation(
        navigation::Scope,
        u64,
        Result<martyrdom_api::native::NavigationPresence>,
    ),
    QuickResults {
        case_id: String,
        search: String,
        request_id: u64,
        result: Result<(Page<FileRecord>, Page<ArtifactRecord>)>,
    },
    Created(Result<CaseRecord>),
    Deleted {
        target: DeletionTarget,
        result: Result<()>,
    },
    CaseUpdated {
        case_id: String,
        result: Result<CaseRecord>,
    },
    Exported(Result<()>),
    Registry(registry_view::Request, Result<registry_view::Reply>),
    RegistryExported(Result<usize>),
    Imported(Result<PortableImportResult>),
    SourceCreated {
        case_id: String,
        result: Result<DataSourceRecord>,
    },
    BitlockerSourceProbed {
        path: String,
        result: Result<BitlockerProbeResponse>,
    },
    AnalysisStarted {
        case_id: String,
        result: Result<AnalysisRunResponse>,
    },
    KeychainSecretCandidates {
        case_id: String,
        source_id: String,
        request_id: u64,
        result: Result<Vec<KeychainSecretCandidate>>,
    },
    AnalysisCancelled {
        case_id: String,
        result: Result<AnalysisJobActionResponse>,
    },
    TechniqueAction {
        case_id: String,
        message: &'static str,
        result: Result<AnalysisJobActionResponse>,
    },
    AnalysisRetried {
        case_id: String,
        result: Result<AnalysisRunResponse>,
    },
    Progress(progress_view::Request, Result<progress_view::Snapshot>),
    Opened {
        case_id: String,
        request_id: u64,
        sources: Result<Vec<DataSourceRecord>>,
        jobs: Result<Vec<JobRecord>>,
        coverage: Result<Vec<JobRecord>>,
    },
    Explorer {
        request: ExplorerRequest,
        page: Result<Page<FileRecord>>,
    },
    DeletedFiles {
        request: DeletedFilesRequest,
        page: Result<Page<FileRecord>>,
    },
    Geolocation {
        request: GeoRequest,
        catalog: Vec<GeoSourceStamp>,
        page: Result<Page<ArtifactRecord>>,
    },
    GeoNavigate {
        request: GeoNavigateRequest,
        result: Result<GeoLocatedPage>,
    },
    SourceSummary {
        case_id: String,
        source_id: String,
        request_id: u64,
        snapshot: Result<DataSourceSummarySnapshot>,
    },
    Files {
        case_id: String,
        request_id: u64,
        page: Result<Page<FileRecord>>,
    },
    Artifacts {
        case_id: String,
        request_id: u64,
        page: Result<Page<ArtifactRecord>>,
    },
    ArtifactFacets {
        request: ArtifactFacetsRequest,
        result: Result<ArtifactFacetsResponse>,
    },
    ArtifactSecretReveal {
        request: artifact_display::RevealRequest,
        result: Result<ArtifactSecretReveal>,
    },
    WebArtifactTree {
        request: WebArtifactTreeRequest,
        result: Result<WebArtifactTree>,
    },
    OsAccounts {
        request: OsAccountsRequest,
        result: Result<OsAccountsResponse>,
    },
    Cypher {
        case_id: String,
        source_id: Option<String>,
        request_id: u64,
        result: Result<martyrdom_api::cypher::CypherQueryResult>,
    },
    Compare {
        case_id: String,
        request_id: u64,
        result: Result<martyrdom_api::compare::SourceComparisonResult>,
    },
    Range {
        case_id: String,
        file_id: String,
        request_id: u64,
        offset: u64,
        length: u64,
        result: Result<ContentSlice>,
    },
    HexSearch {
        identity: HexSearchIdentity,
        update: HexSearchUpdate,
    },
    Strings {
        request: StringsRequest,
        page: Result<StringsPage>,
    },
    Favicon(favicon_view::Ticket, Result<egui::ColorImage>),
    MemoryInventory(memory_explorer::Request, Result<memory_explorer::Snapshot>),
    MemorySnapshotReady(String, Result<PathBuf>),
    FilesystemReady(String, Result<String>),
    Extracted(Result<String>),
    EditorOpened(String, Result<()>),
    Mail(u64, String, Result<artifact_reader::Preview>),
    InlineFile(u64, Result<FileRecord>),
    SourceFile(u64, String, Result<ExplorerFileLocation>),
    LocatedSourceFile(u64, Result<ExplorerFileLocation>),
    Preview {
        request: PreviewRequest,
        result: Result<PreparedPreview>,
    },
    ParentComplete(String, String),
    WorkspaceInUse {
        data_dir: PathBuf,
        detail: String,
    },
    StartupError(String),
}

fn is_workspace_lock_conflict(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("another martyrdom process owns")
        || lower.contains(".martyrdom.lock")
        || lower.contains(".control.sqlite.martyrdom.lock")
        || lower.contains(".analytics.duckdb.martyrdom.lock")
}

#[derive(Debug, Clone)]
struct WorkspaceInUseNotice {
    data_dir: PathBuf,
    detail: String,
    show_details: bool,
    retrying: bool,
    retry_count: u32,
}

fn send_event(tx: &Sender<Event>, ctx: &egui::Context, event: Event) {
    if tx.send(event).is_ok() {
        ctx.request_repaint();
    }
}

/// Runs only on the native core worker; each request is bounded to one 64 KiB
/// evidence read and the total read budget is at most 16 MiB. A switched case,
/// file, or tab increments the generation without waiting for the worker.
fn run_hex_search(
    core: &NativeCore,
    tx: &Sender<Event>,
    ctx: &egui::Context,
    generation: &AtomicU64,
    max_content_bytes: u64,
    request: &HexSearchRequest,
) -> Option<HexSearchUpdate> {
    let is_current = || generation.load(Ordering::Acquire) == request.identity.generation;
    if !is_current() {
        return None;
    }
    let chunk_size = HEX_WINDOW_BYTES.min(max_content_bytes) as usize;
    let mut search = match ByteSearch::new(
        request.pattern.clone(),
        request.start,
        request.file_size,
        chunk_size,
    ) {
        Ok(search) => search,
        Err(error) => return Some(HexSearchUpdate::Error(error.to_string())),
    };
    let mut known_size = request.file_size;
    let mut saw_short_read = false;
    loop {
        if !is_current() {
            return None;
        }
        let Some(window) = search.next_window() else {
            let scanned = search.scanned_bytes();
            let reason = if known_size
                .is_some_and(|size| size <= request.start.saturating_add(MAX_SEARCH_BYTES))
            {
                HexSearchStop::FileEnd
            } else if scanned == MAX_SEARCH_BYTES {
                HexSearchStop::Bounded
            } else {
                HexSearchStop::OffsetCeiling
            };
            return Some(HexSearchUpdate::NoMatch {
                scanned,
                reason,
                saw_short_read,
            });
        };
        let result = core.read_file_range(
            &request.identity.case_id,
            &request.identity.file_id,
            window.offset,
            window.length,
        );
        if !is_current() {
            return None;
        }
        let range = match result {
            Ok(range) => range,
            Err(error) => return Some(HexSearchUpdate::Error(error.to_string())),
        };
        let short_read = !range.bytes.is_empty() && (range.bytes.len() as u64) < window.length;
        saw_short_read |= short_read;
        let found = match search.accept_window(range.offset, &range.bytes, Some(range.total)) {
            Ok(found) => found,
            Err(error) => return Some(HexSearchUpdate::Error(error.to_string())),
        };
        known_size = Some(known_size.map_or(range.total, |old| old.min(range.total)));
        if let Some(found) = found {
            return Some(HexSearchUpdate::Found(found));
        }
        let scanned = search.scanned_bytes();
        if range.bytes.is_empty() {
            let reason = if window.offset >= range.total {
                HexSearchStop::FileEnd
            } else {
                HexSearchStop::EarlyEmptyRead
            };
            return Some(HexSearchUpdate::NoMatch {
                scanned,
                reason,
                saw_short_read,
            });
        }
        if is_current() {
            send_event(
                tx,
                ctx,
                Event::HexSearch {
                    identity: request.identity.clone(),
                    update: HexSearchUpdate::Progress {
                        scanned,
                        short_read,
                    },
                },
            );
        }
    }
}

/// On the native core worker only: one bounded evidence read and all
/// decoding/conversion occur here, never in egui's UI/render callback.
fn run_preview(
    core: &NativeCore,
    generation: &AtomicU64,
    range_cap: u64,
    request: &PreviewRequest,
) -> Option<Result<PreparedPreview>> {
    let is_current = || generation.load(Ordering::Acquire) == request.generation;
    if !is_current() {
        return None;
    }
    let result = (|| {
        let requested = preview_preflight_for_file(
            &request.kind,
            request.indexed_size,
            &request.mime,
            &request.name,
            Some(range_cap),
        )
        .map_err(str::to_owned)?;
        let media = application_dispatch::media_format(&request.mime, &request.name).is_some();
        if media && request.inspector_tab != InspectorTab::Application {
            return Err("Use Application for local media playback.".into());
        }
        if !is_current() {
            return Err("Preview request changed before the evidence read".into());
        }
        let content = core
            .read_file_range(&request.case_id, &request.file_id, 0, requested)
            .map_err(|error| {
                if media {
                    "Unable to read complete local media. Check source availability and retry."
                        .to_owned()
                } else {
                    error.to_string()
                }
            })?;
        if !is_current() {
            return Err("Preview request changed during the evidence read".into());
        }
        if media {
            return media_playback::Clip::prepare(
                &request.mime,
                &request.name,
                request.indexed_size,
                &content.mime_type,
                content.offset,
                content.total,
                content.bytes,
            )
            .map(PreparedPreview::Media)
            .map_err(str::to_owned);
        }
        // `partial` records use of explicit range parameters, not whether
        // the HTML source was intentionally truncated. The decoded result
        // checks exact requested byte count, original total, offset and MIME.
        let evidence = safe_preview::PreviewEvidence {
            bytes: &content.bytes,
            // For unknown indexed HTML size, bind the bounded prefix to the
            // total reported by the pinned evidence handle, not its length.
            indexed_size: request.indexed_size.unwrap_or(content.total),
            returned_total: content.total,
            returned_offset: content.offset,
            indexed_mime: &request.mime,
            returned_mime: &content.mime_type,
        };
        if safe_preview::max_bytes_for_file(&request.mime, &request.name)
            == Some(safe_preview::MAX_HTML_BYTES)
        {
            let source = safe_preview::decode_html_source_for_file(evidence, &request.name)
                .map_err(|error| {
                    format!("Native preview refused incomplete or unsafe evidence: {error:?}")
                })?;
            return Ok(PreparedPreview::HtmlSource(source));
        }
        let decoded =
            safe_preview::decode_preview_for_file(evidence, &request.name).map_err(|error| {
                format!("Native preview refused incomplete or unsafe evidence: {error:?}")
            })?;
        match decoded {
            safe_preview::SafePreview::Image(rgba) => {
                let image = egui::ColorImage::from_rgba_unmultiplied(
                    [rgba.width as usize, rgba.height as usize],
                    &rgba.rgba,
                );
                if !prepared_image_is_bounded(&image) {
                    return Err("Decoded preview exceeded the bounded texture dimensions".into());
                }
                Ok(PreparedPreview::Image(image))
            }
            safe_preview::SafePreview::HtmlSource(_) => {
                Err("Unexpected HTML source in the raster preview path".into())
            }
        }
    })();
    is_current().then_some(result)
}

/// Find a relocatable, explicitly packaged catalog before considering the
/// source checkout's development path. No arbitrary current directory is used.
fn packaged_technique_root(executable: &Path) -> Option<PathBuf> {
    let binary_dir = executable.parent()?;
    [
        binary_dir.join("techniques"),
        binary_dir.join("../Resources/techniques"),
        binary_dir.join("../share/martyrdom/techniques"),
    ]
    .into_iter()
    .find_map(|candidate| {
        std::fs::symlink_metadata(&candidate)
            .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
            .then(|| std::fs::canonicalize(candidate).ok())
            .flatten()
    })
}

/// Installed catalogs stage each worker beside the GUI executable, rather than
/// beside its manifest. Only auto-select that directory for a discovered bundled
/// catalog; explicit catalog/bin overrides retain their developer semantics.
fn use_packaged_catalog(config: &mut Config, executable: &Path) -> Result<bool> {
    if config.technique_root.is_some() {
        return Ok(false);
    }
    let Some(catalog) = packaged_technique_root(executable) else {
        return Ok(false);
    };
    let worker_root = if config.technique_bin_dir.is_none() {
        Some(packaged_workers::packaged_worker_root(executable).map_err(str::to_owned)?)
    } else {
        None
    };
    config.technique_root = Some(catalog);
    if let Some(worker_root) = worker_root {
        config.technique_bin_dir = Some(worker_root);
    }
    Ok(true)
}

/// Use a fresh desktop workspace by default. Existing API case data is opened
/// only by an explicit MARTYRDOM_DATA_DIR, never silently migrated in place.
fn missing_release_catalog(release: bool, configured: bool, explicit_dev: bool) -> bool {
    release && !configured && !explicit_dev
}

fn desktop_config() -> Result<Config> {
    let mut config = Config::from_native_env().map_err(|error| error.to_string())?;
    if config.technique_root.is_none()
        && let Ok(executable) = env::current_exe()
    {
        use_packaged_catalog(&mut config, &executable)?;
    }
    // Release binaries must not silently fall back to the API crate's
    // build-machine checkout path when moved to another computer. An explicit
    // developer catalog override remains available for deliberate local use.
    if missing_release_catalog(
        !cfg!(debug_assertions),
        config.technique_root.is_some(),
        env::var_os("MARTYRDOM_TECHNIQUE_DEV_ROOT").is_some_and(|path| !path.is_empty()),
    ) {
        return Err("Bundled technique catalog is missing. Install Resources/techniques alongside Martyrdom or explicitly configure MARTYRDOM_TECHNIQUE_ROOT.".into());
    }
    // The development default embeds a build-machine checkout path. Its
    // presence would break relocation or duplicate IDs in installed packages.
    // Preserve explicit dev overrides for developers using multiple roots.
    if config.technique_root.is_some() && env::var_os("MARTYRDOM_TECHNIQUE_DEV_ROOT").is_none() {
        config.technique_dev_root = None;
    }
    if env::var_os("MARTYRDOM_DATA_DIR").is_none() {
        let home = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .ok_or("Set MARTYRDOM_DATA_DIR: user home is unavailable")?;
        let root = if cfg!(target_os = "windows") {
            env::var_os("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join("AppData/Roaming"))
        } else if cfg!(target_os = "macos") {
            home.join("Library/Application Support")
        } else {
            env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/share"))
        };
        let data_dir = root.join("Martyrdom");
        if env::var_os("MARTYRDOM_CONTROL_DB").is_none() {
            config.control_db = data_dir.join("control.sqlite");
        }
        if env::var_os("MARTYRDOM_ANALYTICS_DB").is_none() {
            config.analytics_db = data_dir.join("analytics.duckdb");
        }
        if env::var_os("MARTYRDOM_TECHNIQUE_RESOURCE_DIR").is_none() {
            config.technique_resource_dir = data_dir.join("technique-resources");
        }
        config.data_dir = data_dir;
    }
    Ok(config)
}

fn write_new_package(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("Choose a package directory")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    temporary.write_all(bytes).map_err(|e| e.to_string())?;
    temporary.flush().map_err(|e| e.to_string())?;
    temporary.as_file().sync_all().map_err(|e| e.to_string())?;
    temporary
        .persist_noclobber(path)
        .map_err(|e| e.error.to_string())?;
    Ok(())
}

fn read_bounded_package(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err("Portable case package must be a regular file".into());
    }
    if metadata.len() > MAX_PACKAGE_BYTES as u64 {
        return Err("Portable case package exceeds the 64 MiB limit".into());
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take((MAX_PACKAGE_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err("Portable case package exceeds the 64 MiB limit".into());
    }
    Ok(bytes)
}

fn startup_trace(stage: &str) {
    if std::env::var_os("MARTYRDOM_TRACE_STARTUP").is_some() {
        eprintln!("Martyrdom startup: {stage}");
    }
}

fn run_core(
    inspector_rx: Receiver<Command>,
    control_rx: Receiver<Command>,
    navigation_rx: Receiver<(navigation::Scope, u64)>,
    rx: Receiver<Command>,
    tx: Sender<Event>,
    ctx: egui::Context,
    hex_generation: Arc<AtomicU64>,
    preview_generation: Arc<AtomicU64>,
    core_handle: Arc<Mutex<Option<NativeCore>>>,
) {
    let mut resolved_data_dir: Option<PathBuf> = None;
    let core = desktop_config().and_then(|config| {
        let max_content_bytes = config.max_content_bytes;
        let data_dir = config.data_dir.clone();
        resolved_data_dir = Some(data_dir.clone());
        startup_trace("opening workspace");
        let core = NativeCore::bootstrap(config).map_err(|error| error.to_string())?;
        startup_trace("workspace opened");
        Ok((core, max_content_bytes, data_dir))
    });
    let (core, max_content_bytes, data_dir) = match core {
        Ok(core) => core,
        Err(error) => {
            startup_trace(&error);
            if is_workspace_lock_conflict(&error) {
                send_event(
                    &tx,
                    &ctx,
                    Event::WorkspaceInUse {
                        data_dir: resolved_data_dir.unwrap_or_default(),
                        detail: error,
                    },
                );
            } else {
                send_event(&tx, &ctx, Event::StartupError(error));
            }
            return;
        }
    };
    struct CoreSlotGuard(Arc<Mutex<Option<NativeCore>>>);
    impl Drop for CoreSlotGuard {
        fn drop(&mut self) {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
    *core_handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(core.clone());
    let _core_slot_guard = CoreSlotGuard(core_handle);
    let completion_tx = tx.clone();
    let completion_ctx = ctx.clone();
    core.on_parent_complete(move |case, job| {
        send_event(
            &completion_tx,
            &completion_ctx,
            Event::ParentComplete(case, job),
        );
    });
    // Inspector reads and parsing never queue behind case scans. Only the newest
    // pending inspection is useful; generation checks fence work already in flight.
    let inspector_core = core.clone();
    let inspector_tx = tx.clone();
    let inspector_ctx = ctx.clone();
    thread::Builder::new()
        .name("martyrdom-inspector".into())
        .spawn(move || {
            while let Ok(first) = inspector_rx.recv() {
                let cmd = inspector_rx.try_iter().last().unwrap_or(first);
                let event = match cmd {
                    Command::Wifi(file, cap, id, target) => {
                        let result = wifi_preview::load(&inspector_core, &file, cap, target);
                        Event::Structured(file.id, id, result)
                    }
                    Command::Structured(file, cap, id) => {
                        let result = structured::load(&inspector_core, &file, cap);
                        Event::Structured(file.id, id, result)
                    }
                    Command::ParseDocument(file, id, kind, text) => {
                        Event::Structured(file, id, document::Document::parse(kind, &text))
                    }
                    Command::ReadRange {
                        case_id,
                        file_id,
                        request_id,
                        offset,
                        length,
                    } => Event::Range {
                        result: inspector_core
                            .read_file_range(&case_id, &file_id, offset, length)
                            .map_err(|e| e.to_string()),
                        case_id,
                        file_id,
                        request_id,
                        offset,
                        length,
                    },
                    Command::Preview(request) => {
                        let Some(result) = run_preview(
                            &inspector_core,
                            &preview_generation,
                            max_content_bytes,
                            &request,
                        ) else {
                            continue;
                        };
                        Event::Preview { request, result }
                    }
                    _ => unreachable!("not an inspector command"),
                };
                send_event(&inspector_tx, &inspector_ctx, event);
            }
        })
        .expect("start inspector reader");
    // Job cancellation and deferral must take effect immediately and never queue
    // behind multi-second DuckDB queries running on the main core worker.
    let control_core = core.clone();
    let control_tx = tx.clone();
    let control_ctx = ctx.clone();
    thread::Builder::new()
        .name("martyrdom-job-control".into())
        .spawn(move || {
            for cmd in control_rx {
                let event = match cmd {
                    Command::CancelAnalysis {
                        case_id,
                        source_id,
                        job_id,
                    } => Event::AnalysisCancelled {
                        result: control_core
                            .cancel_analysis_job(&case_id, &source_id, &job_id)
                            .map_err(|e| e.to_string()),
                        case_id,
                    },
                    Command::CancelTechnique {
                        case_id,
                        source_id,
                        job_id,
                    } => Event::TechniqueAction {
                        message: "Technique cancellation requested.",
                        result: control_core
                            .cancel_technique_job(&case_id, &source_id, &job_id)
                            .map_err(|e| e.to_string()),
                        case_id,
                    },
                    Command::DeferTechnique {
                        case_id,
                        source_id,
                        job_id,
                    } => Event::TechniqueAction {
                        message: "Technique moved later in queue.",
                        result: control_core
                            .defer_technique_job(&case_id, &source_id, &job_id)
                            .map_err(|e| e.to_string()),
                        case_id,
                    },
                    _ => unreachable!("not a job control command"),
                };
                send_event(&control_tx, &control_ctx, event);
            }
        })
        .expect("start job control worker");
    // Large sorted pages must not starve source navigation. Coalesce changes
    // on a single independent reader, retaining the coordinator's read leases.
    let reader = core.clone();
    let nav_tx = tx.clone();
    let nav_ctx = ctx.clone();
    thread::Builder::new()
        .name("martyrdom-navigation".into())
        .spawn(move || {
            while let Ok(first) = navigation_rx.recv() {
                let (scope, generation) = navigation_rx.try_iter().last().unwrap_or(first);
                let result = reader
                    .navigation_presence(&scope.case, scope.source.as_deref())
                    .map_err(|e| e.to_string());
                send_event(
                    &nav_tx,
                    &nav_ctx,
                    Event::Navigation(scope, generation, result),
                );
            }
        })
        .expect("start navigation reader");
    send_event(
        &tx,
        &ctx,
        Event::Ready {
            image_tools: image_tools::availability(),
            capabilities: core.deletion_capabilities(),
            max_content_bytes,
            data_dir: data_dir.clone(),
        },
    );
    // Long media jobs and catalog scans must not stall case navigation or job controls.
    // Queue only requests; evidence bytes are read on the bounded analysis lane.
    let (analysis_tx, analysis_rx) = std::sync::mpsc::sync_channel::<Command>(4);
    let analysis_core = core.clone();
    let replies = tx.clone();
    let repaint = ctx.clone();
    let _analysis_worker = std::thread::Builder::new()
        .name("martyrdom-analysis".into())
        .spawn(move || {
            for request in analysis_rx {
                let result = match request {
                    Command::Links(r) => {
                        let result = evidence_links::run(&analysis_core, &r);
                        Event::Links(r, result)
                    }
                    Command::Investigation(r) => {
                        let result = investigation::load(&analysis_core, &r);
                        Event::Investigation(r, result)
                    }
                    Command::Sessions(r) => {
                        let result = sessions::run(&analysis_core, &r);
                        Event::Sessions(r, result)
                    }
                    Command::Gallery(r) => {
                        let result = gallery::run(&analysis_core, max_content_bytes, &r);
                        Event::Gallery(r, result)
                    }
                    Command::Biography(r) => {
                        let result = biography::run(&analysis_core, &r);
                        Event::Biography(r, result)
                    }
                    Command::Snapshots(r) => {
                        let result = snapshots::run(&analysis_core, &r);
                        Event::Snapshots(r, result)
                    }
                    Command::Lab(r) => {
                        let result = lab::run(&analysis_core, max_content_bytes, &r);
                        Event::Lab(r, result)
                    }
                    _ => unreachable!("non-analysis command"),
                };
                send_event(&replies, &repaint, result);
            }
        });
    let (accounts_tx, accounts_rx) = std::sync::mpsc::sync_channel::<OsAccountsRequest>(16);
    let accounts_core = core.clone();
    let accounts_replies = tx.clone();
    let accounts_repaint = ctx.clone();
    let _accounts_worker = std::thread::Builder::new()
        .name("martyrdom-accounts".into())
        .spawn(move || {
            for request in accounts_rx {
                let result = match &request.operation {
                    AccountOperation::Search(query) => accounts_core
                        .search_accounts(
                            &request.case_id,
                            request.source_id.as_deref(),
                            query.clone(),
                        )
                        .map(OsAccountsResponse::Accounts),
                    AccountOperation::Detail { account_id } => accounts_core
                        .get_account(&request.case_id, request.source_id.as_deref(), account_id)
                        .map(OsAccountsResponse::Detail),
                    AccountOperation::Attributes(query) => accounts_core
                        .list_account_attributes(
                            &request.case_id,
                            request.source_id.as_deref(),
                            query.clone(),
                        )
                        .map(OsAccountsResponse::Attributes),
                    AccountOperation::Associations(query) => accounts_core
                        .list_account_associations(
                            &request.case_id,
                            request.source_id.as_deref(),
                            query.clone(),
                        )
                        .map(OsAccountsResponse::Associations),
                    AccountOperation::Credentials(query) => accounts_core
                        .list_account_credentials(
                            &request.case_id,
                            request.source_id.as_deref(),
                            query.clone(),
                        )
                        .map(OsAccountsResponse::Credentials),
                    AccountOperation::RevealCredential {
                        account_id,
                        credential_id,
                    } => accounts_core
                        .get_account_credential(
                            &request.case_id,
                            request.source_id.as_deref(),
                            account_id,
                            credential_id,
                        )
                        .map(OsAccountsResponse::RevealedCredential),
                }
                .map_err(|error| error.to_string());
                send_event(
                    &accounts_replies,
                    &accounts_repaint,
                    Event::OsAccounts { request, result },
                );
            }
        });
    let (artifacts_tx, artifacts_rx) =
        std::sync::mpsc::sync_channel::<(String, u64, ArtifactQuery)>(16);
    let latest_artifact_req = Arc::new(AtomicU64::new(0));
    let artifacts_latest = Arc::clone(&latest_artifact_req);
    let artifacts_core = core.clone();
    let artifacts_replies = tx.clone();
    let artifacts_repaint = ctx.clone();
    let _artifacts_worker = std::thread::Builder::new()
        .name("martyrdom-artifacts".into())
        .spawn(move || {
            for (case_id, request_id, query) in artifacts_rx {
                // Skip superseded searches immediately so rapid filter/Event ID
                // toggles never pile up behind an older DuckDB scan.
                if request_id < artifacts_latest.load(Ordering::Acquire) {
                    continue;
                }
                let page = if query.artifact_type.as_deref() == Some("os.shell_history") {
                    artifact_reader::history(&artifacts_core, &case_id, query, max_content_bytes)
                } else {
                    artifacts_core
                        .list_artifacts(&case_id, query)
                        .map_err(|e| e.to_string())
                };
                send_event(
                    &artifacts_replies,
                    &artifacts_repaint,
                    Event::Artifacts {
                        page,
                        case_id,
                        request_id,
                    },
                );
            }
        });
    let (cypher_tx, cypher_rx) =
        std::sync::mpsc::sync_channel::<(String, Option<String>, u64, String)>(8);
    let latest_cypher_req = Arc::new(AtomicU64::new(0));
    let cypher_latest = Arc::clone(&latest_cypher_req);
    let cypher_core = core.clone();
    let cypher_replies = tx.clone();
    let cypher_repaint = ctx.clone();
    let _cypher_worker = std::thread::Builder::new()
        .name("martyrdom-cypher".into())
        .spawn(move || {
            for (case_id, source_id, request_id, query) in cypher_rx {
                if request_id < cypher_latest.load(Ordering::Acquire) {
                    continue;
                }
                let result = cypher_core
                    .run_cypher_query(&case_id, source_id.as_deref(), &query)
                    .map_err(|e| e.to_string());
                send_event(
                    &cypher_replies,
                    &cypher_repaint,
                    Event::Cypher {
                        case_id,
                        source_id,
                        request_id,
                        result,
                    },
                );
            }
        });
    let (compare_tx, compare_rx) = std::sync::mpsc::sync_channel::<(
        String,
        u64,
        martyrdom_api::compare::SourceComparisonQuery,
    )>(8);
    let latest_compare_req = Arc::new(AtomicU64::new(0));
    let compare_latest = Arc::clone(&latest_compare_req);
    let compare_core = core.clone();
    let compare_replies = tx.clone();
    let compare_repaint = ctx.clone();
    let _compare_worker = std::thread::Builder::new()
        .name("martyrdom-compare".into())
        .spawn(move || {
            for (case_id, request_id, query) in compare_rx {
                if request_id < compare_latest.load(Ordering::Acquire) {
                    continue;
                }
                let result = compare_core
                    .compare_sources(&case_id, &query)
                    .map_err(|e| e.to_string());
                send_event(
                    &compare_replies,
                    &compare_repaint,
                    Event::Compare {
                        case_id,
                        request_id,
                        result,
                    },
                );
            }
        });
    for command in rx {
        let event = match command {
            Command::ListCases => Event::Cases(core.list_cases().map_err(|e| e.to_string())),
            // FIFO barrier: imports, creation and other queued mutations finish first.
            // Check all cases, not only the UI's currently selected job list.
            Command::PrepareUpdate(request_id) => Event::UpdatePrepared(
                request_id,
                (|| {
                    for case in core.list_cases().map_err(|e| e.to_string())? {
                        let jobs = core.list_jobs(&case.id).map_err(|e| e.to_string())?;
                        if jobs.iter().any(|job| {
                            !matches!(
                                job.status.as_str(),
                                "complete" | "failed" | "cancelled" | "skipped" | "blocked"
                            )
                        }) {
                            return Err("Analysis is still active. Wait for all cases to finish before installing.".into());
                        }
                    }
                    Ok(())
                })(),
            ),
            Command::ListTechniques => Event::Techniques(core.list_techniques()),
            Command::QuickSearch {
                case_id,
                search,
                request_id,
                files,
                artifacts,
            } => Event::QuickResults {
                request_id,
                result: (|| {
                    let files = core
                        .list_files(&case_id, files)
                        .map_err(|e| e.to_string())?;
                    let artifacts = core
                        .list_artifacts(&case_id, artifacts)
                        .map_err(|e| e.to_string())?;
                    Ok((files, artifacts))
                })(),
                case_id,
                search,
            },
            Command::CreateCase(input) => {
                Event::Created(core.create_case(input).map_err(|e| e.to_string()))
            }
            Command::Delete(target) => {
                let result = match &target {
                    DeletionTarget::Case { case_id, .. } => core.delete_case(case_id),
                    DeletionTarget::Source {
                        case_id, source_id, ..
                    } => core.delete_source(case_id, source_id),
                };
                Event::Deleted {
                    target,
                    result: result.map_err(|error| error.to_string()),
                }
            }
            Command::UpdateCase { case_id, input } => Event::CaseUpdated {
                result: core
                    .update_case(&case_id, input)
                    .map_err(|error| error.to_string()),
                case_id,
            },
            Command::ExportCase { case_id, path } => Event::Exported((|| {
                let path = core.export_destination(&path).map_err(|e| e.to_string())?;
                let package =
                    zeroize::Zeroizing::new(core.export_case(&case_id).map_err(|e| e.to_string())?);
                write_new_package(&path, &package)
            })()),
            Command::ImportCase { path } => Event::Imported((|| {
                let package = read_bounded_package(&path)?;
                core.import_case(&package).map_err(|e| e.to_string())
            })()),
            Command::CreateSource {
                case_id,
                input,
                memory_config,
            } => Event::SourceCreated {
                result: match memory_config {
                    Some(config) => core.create_memory_source(&case_id, input, config),
                    None => core.create_source(&case_id, input),
                }
                .map_err(|e| e.to_string()),
                case_id,
            },
            Command::ProbeBitlockerSource { path } => Event::BitlockerSourceProbed {
                result: core
                    .probe_bitlocker_source(ProbeBitlockerSource { path: path.clone() })
                    .map_err(|error| error.to_string()),
                path,
            },
            Command::StartAnalysis {
                case_id,
                source_id,
                input,
                memory_config,
            } => Event::AnalysisStarted {
                result: match memory_config {
                    Some(config) => core.start_memory_analysis(&case_id, &source_id, input, config),
                    None => core.start_analysis(&case_id, &source_id, input),
                }
                .map_err(|e| e.to_string()),
                case_id,
            },
            Command::KeychainSecretCandidates {
                case_id,
                source_id,
                request_id,
            } => Event::KeychainSecretCandidates {
                result: (|| {
                    let mut cursor = None;
                    let mut candidates = Vec::new();
                    for _ in 0..16 {
                        let page = core
                            .list_artifacts(
                                &case_id,
                                ArtifactQuery {
                                    cursor: cursor.take(),
                                    limit: Some(500),
                                    data_source_id: Some(source_id.clone()),
                                    artifact_type: Some("os.keychain_item".into()),
                                    sort_by: Some("timestamp".into()),
                                    sort_direction: Some("desc".into()),
                                    ..ArtifactQuery::default()
                                },
                            )
                            .map_err(|error| error.to_string())?;
                        candidates.extend(page.items.iter().filter_map(keychain_secret_candidate));
                        cursor = page.next_cursor;
                        if cursor.is_none() {
                            candidates.sort_by(|left, right| {
                                left.service
                                    .cmp(&right.service)
                                    .then(left.account.cmp(&right.account))
                                    .then(left.artifact_id.cmp(&right.artifact_id))
                            });
                            candidates
                                .dedup_by(|left, right| left.artifact_id == right.artifact_id);
                            return Ok(candidates);
                        }
                    }
                    Err("Too many Keychain artifacts to safely enumerate; narrow the source before analysis.".into())
                })(),
                case_id,
                source_id,
                request_id,
            },
            Command::CancelAnalysis {
                case_id,
                source_id,
                job_id,
            } => Event::AnalysisCancelled {
                result: core
                    .cancel_analysis_job(&case_id, &source_id, &job_id)
                    .map_err(|e| e.to_string()),
                case_id,
            },
            Command::CancelTechnique {
                case_id,
                source_id,
                job_id,
            } => Event::TechniqueAction {
                message: "Technique cancellation requested.",
                result: core
                    .cancel_technique_job(&case_id, &source_id, &job_id)
                    .map_err(|e| e.to_string()),
                case_id,
            },
            Command::DeferTechnique {
                case_id,
                source_id,
                job_id,
            } => Event::TechniqueAction {
                message: "Technique moved later in queue.",
                result: core
                    .defer_technique_job(&case_id, &source_id, &job_id)
                    .map_err(|e| e.to_string()),
                case_id,
            },
            Command::RetryAnalysis {
                case_id,
                source_id,
                job_id,
            } => Event::AnalysisRetried {
                result: core
                    .retry_analysis_job(&case_id, &source_id, &job_id)
                    .map_err(|e| e.to_string()),
                case_id,
            },
            Command::OpenCaseStamped {
                case_id,
                request_id,
            } => Event::Opened {
                sources: core.list_sources(&case_id).map_err(|e| e.to_string()),
                jobs: core.list_jobs(&case_id).map_err(|e| e.to_string()),
                coverage: core.technique_coverage(&case_id).map_err(|e| e.to_string()),
                case_id,
                request_id,
            },
            Command::OpenCase(_) => unreachable!("OpenCase is stamped before dispatch"),
            Command::Progress(request) => {
                let result = request.load(&core);
                Event::Progress(request, result)
            }
            Command::SourceSummary {
                case_id,
                source_id,
                request_id,
            } => Event::SourceSummary {
                snapshot: core
                    .source_summary(&case_id, &source_id, 12)
                    .map_err(|error| error.to_string()),
                case_id,
                source_id,
                request_id,
            },
            Command::Registry(request, token) => {
                let reply = request.execute(&core, &token);
                Event::Registry(request, reply)
            }
            Command::ExportRegistry(path, contents, redacted) => Event::RegistryExported((|| {
                let path = core.export_destination(&path).map_err(|e| e.to_string())?;
                write_new_package(&path, contents.as_bytes())?;
                Ok(redacted)
            })(
            )),
            Command::Explorer(request) => {
                let page = if let Some(parent_id) = request.parent_id.as_deref() {
                    core.file_children(
                        &request.case_id,
                        &request.source_id,
                        parent_id,
                        request.query.clone(),
                    )
                } else {
                    core.source_file_roots(
                        &request.case_id,
                        &request.source_id,
                        request.query.clone(),
                    )
                };
                Event::Explorer {
                    request,
                    page: page.map_err(|error| error.to_string()),
                }
            }
            Command::DeletedFiles(request) => Event::DeletedFiles {
                page: core
                    .list_files(&request.case_id, request.query())
                    .map_err(|error| error.to_string()),
                request,
            },
            Command::Geolocation { request, catalog } => Event::Geolocation {
                page: core
                    .list_artifacts(&request.case_id, request.query())
                    .map_err(|error| error.to_string()),
                request,
                catalog,
            },
            Command::GeoNavigate(request) => Event::GeoNavigate {
                result: locate_geo_artifact(&request, |query| {
                    core.list_artifacts(&request.selection.case_id, query)
                        .map_err(|error| error.to_string())
                }),
                request,
            },
            Command::Files {
                case_id,
                request_id,
                query,
            } => Event::Files {
                page: core.list_files(&case_id, query).map_err(|e| e.to_string()),
                case_id,
                request_id,
            },
            Command::Artifacts {
                case_id,
                request_id,
                query,
            } => {
                use std::sync::mpsc::TrySendError;
                latest_artifact_req.store(request_id, Ordering::Release);
                match artifacts_tx.try_send((case_id, request_id, query)) {
                    Ok(()) => continue,
                    Err(TrySendError::Full((case_id, request_id, _))) => Event::Artifacts {
                        case_id,
                        request_id,
                        page: Err(
                            "Artifact search queue is busy; retry after current query finishes."
                                .into(),
                        ),
                    },
                    Err(TrySendError::Disconnected((case_id, request_id, _))) => Event::Artifacts {
                        case_id,
                        request_id,
                        page: Err("Artifact search worker is unavailable; restart the desktop.".into()),
                    },
                }
            }
            Command::ArtifactFacets(request) => Event::ArtifactFacets {
                result: core
                    .artifact_facets(&request.case_id, request.source_id.as_deref())
                    .map_err(|error| error.to_string()),
                request,
            },
            Command::ArtifactSecretReveal(request) => Event::ArtifactSecretReveal {
                result: core
                    .reveal_artifact_secret(
                        &request.case_id,
                        &request.data_source_id,
                        &request.artifact_id,
                        &request.field_path,
                    )
                    .map_err(|error| error.to_string()),
                request,
            },
            Command::WebArtifactTree(request) => Event::WebArtifactTree {
                result: core
                    .web_artifact_tree(&request.case_id)
                    .map_err(|error| error.to_string()),
                request,
            },
            Command::OsAccounts(request) => {
                use std::sync::mpsc::TrySendError;
                match accounts_tx.try_send(request) {
                    Ok(()) => continue,
                    Err(TrySendError::Full(request)) => Event::OsAccounts {
                        request,
                        result: Err(
                            "OS Accounts query queue is busy; retry after current query finishes."
                                .into(),
                        ),
                    },
                    Err(TrySendError::Disconnected(request)) => Event::OsAccounts {
                        request,
                        result: Err(
                            "OS Accounts worker is unavailable; restart the desktop.".into(),
                        ),
                    },
                }
            }
            Command::Cypher {
                case_id,
                source_id,
                request_id,
                query,
            } => {
                use std::sync::mpsc::TrySendError;
                latest_cypher_req.store(request_id, Ordering::Release);
                match cypher_tx.try_send((case_id, source_id, request_id, query)) {
                    Ok(()) => continue,
                    Err(TrySendError::Full((case_id, source_id, request_id, _))) => Event::Cypher {
                        case_id,
                        source_id,
                        request_id,
                        result: Err(
                            "Cypher query queue is busy; wait for the current query to finish."
                                .into(),
                        ),
                    },
                    Err(TrySendError::Disconnected((case_id, source_id, request_id, _))) => {
                        Event::Cypher {
                            case_id,
                            source_id,
                            request_id,
                            result: Err(
                                "Cypher query worker is unavailable; restart the desktop.".into(),
                            ),
                        }
                    }
                }
            }
            Command::Compare {
                case_id,
                request_id,
                query,
            } => {
                use std::sync::mpsc::TrySendError;
                latest_compare_req.store(request_id, Ordering::Release);
                match compare_tx.try_send((case_id, request_id, query)) {
                    Ok(()) => continue,
                    Err(TrySendError::Full((case_id, request_id, _))) => Event::Compare {
                        case_id,
                        request_id,
                        result: Err(
                            "Compare queue is busy; wait for the current comparison to finish."
                                .into(),
                        ),
                    },
                    Err(TrySendError::Disconnected((case_id, request_id, _))) => Event::Compare {
                        case_id,
                        request_id,
                        result: Err(
                            "Compare worker is unavailable; restart the desktop.".into(),
                        ),
                    },
                }
            }
            Command::Structured(..)
            | Command::ReadRange { .. }
            | Command::ParseDocument(..)
            | Command::Preview(_)
            | Command::Wifi(..) => unreachable!("dedicated inspector reader"),
            Command::Strings(request) => Event::Strings {
                page: core
                    .read_strings_page(
                        &request.case_id,
                        &request.file_id,
                        request.query.clone(),
                        request.cursor.as_deref(),
                    )
                    .map_err(|error| error.to_string()),
                request,
            },
            Command::MemoryInventory(request) => {
                let reader = core.clone();
                let replies = tx.clone();
                let repaint = ctx.clone();
                let original = request.clone();
                match std::thread::Builder::new()
                    .name("memory-inventory".into())
                    .spawn(move || {
                        let result = request.load(&reader);
                        send_event(&replies, &repaint, Event::MemoryInventory(request, result));
                    }) {
                    Ok(_) => continue,
                    Err(e) => Event::MemoryInventory(original, Err(e.to_string())),
                }
            }
            Command::AutoFilesystem(case, source) => {
                let reader = core.clone();
                let replies = tx.clone();
                let repaint = ctx.clone();
                let workspace = data_dir.clone();
                let original = case.clone();
                match thread::Builder::new()
                    .name("memory-filesystem".into())
                    .spawn(move || {
                        let result = memory_snapshot::attach(&reader, &case, &source, &workspace);
                        send_event(&replies, &repaint, Event::FilesystemReady(case, result));
                    }) {
                    Ok(_) => continue,
                    Err(e) => Event::FilesystemReady(original, Err(e.to_string())),
                }
            }
            Command::MemorySnapshot(case, source, parent) => {
                let reader = core.clone();
                let replies = tx.clone();
                let repaint = ctx.clone();
                let original = case.clone();
                match std::thread::Builder::new()
                    .name("memory-snapshot".into())
                    .spawn(move || {
                        let result = memory_snapshot::run(&reader, &case, &source, &parent);
                        send_event(&replies, &repaint, Event::MemorySnapshotReady(case, result));
                    }) {
                    Ok(_) => continue,
                    Err(e) => Event::MemorySnapshotReady(original, Err(e.to_string())),
                }
            }
            Command::Extract(file, destination, progress) => {
                let reader = core.clone();
                let replies = tx.clone();
                let repaint = ctx.clone();
                match std::thread::Builder::new()
                    .name("image-extraction".into())
                    .spawn(move || {
                        let result = extract::run(
                            &reader,
                            &file,
                            &destination,
                            max_content_bytes,
                            &progress,
                        );
                        send_event(&replies, &repaint, Event::Extracted(result));
                    }) {
                    Ok(_) => continue,
                    Err(e) => Event::Extracted(Err(e.to_string())),
                }
            }
            Command::OpenEditor(file, program) => Event::EditorOpened(
                file.case_id.clone(),
                editor::open(&core, &file, max_content_bytes, program),
            ),
            Command::Mail(g, row) => Event::Mail(
                g,
                row.id.clone(),
                artifact_reader::load(&core, &row, max_content_bytes),
            ),
            Command::InlineFile(request, case, source, id) => Event::InlineFile(
                request,
                core.artifact_source_file(&case, &source, &id)
                    .map_err(|e| e.to_string()),
            ),
            Command::SourceFile(g, case, source, id) => Event::SourceFile(
                g,
                id.clone(),
                core.artifact_source_file(&case, &source, &id)
                    .map_err(|e| e.to_string())
                    .and_then(|file| resolve_explorer_location(&core, file)),
            ),
            Command::LocateSourceFile(g, file) => Event::LocatedSourceFile(
                g,
                resolve_explorer_location(&core, *file),
            ),
            Command::Favicon(ticket) => {
                let Some(request) = ticket.upgrade() else {
                    continue;
                };
                Event::Favicon(ticket, favicon_view::load(&core, &request))
            }
            request @ (Command::Investigation(_) | Command::Links(_) | Command::Sessions(_) | Command::Gallery(_)
            | Command::Biography(_)
            | Command::Snapshots(_)
            | Command::Lab(_)) => {
                use std::sync::mpsc::TrySendError;
                let (request, message) = match analysis_tx.try_send(request) {
                    Ok(()) => continue,
                    Err(TrySendError::Full(r)) => {
                        (r, "Analysis queue full; retry after a job finishes")
                    }
                    Err(TrySendError::Disconnected(r)) => {
                        (r, "Analysis worker unavailable; restart the desktop")
                    }
                };
                match request {
                    Command::Links(r) => Event::Links(r, Err(message.into())),
                    Command::Investigation(r) => Event::Investigation(r, Err(message.into())),
                    Command::Sessions(r) => Event::Sessions(r, Err(message.into())),
                    Command::Gallery(r) => Event::Gallery(r, Err(message.into())),
                    Command::Biography(r) => Event::Biography(r, Err(message.into())),
                    Command::Snapshots(r) => Event::Snapshots(r, Err(message.into())),
                    Command::Lab(r) => Event::Lab(r, Err(message.into())),
                    _ => unreachable!("non-analysis command"),
                }
            }

            Command::SearchHex(request) => {
                let Some(update) = run_hex_search(
                    &core,
                    &tx,
                    &ctx,
                    &hex_generation,
                    max_content_bytes,
                    &request,
                ) else {
                    continue;
                };
                Event::HexSearch {
                    identity: request.identity,
                    update,
                }
            }
        };
        send_event(&tx, &ctx, event);
    }
}

// A separate I/O lane owns the preference files. The egui thread only sends
// bounded messages and accepts generation-fenced load replies; it never reads,
// writes or deletes preference files during a render callback.
fn current_preferences_load(
    active_case: Option<&str>,
    generation: u64,
    loading: bool,
    reply_case: &str,
    reply_generation: u64,
) -> bool {
    loading && active_case == Some(reply_case) && generation == reply_generation
}

enum PreferenceCommand {
    Load { case_id: String, generation: u64 },
    Save(Preferences),
    Remove(String),
}

enum PreferenceReply {
    Loaded {
        case_id: String,
        generation: u64,
        state: Option<Preferences>,
    },
    Saved {
        state: Preferences,
        success: bool,
    },
    Removed {
        case_id: String,
        success: bool,
    },
}

fn run_preference_worker(
    commands: Receiver<PreferenceCommand>,
    replies: Sender<PreferenceReply>,
    data_dir: PathBuf,
    ctx: egui::Context,
) {
    for command in commands {
        match command {
            PreferenceCommand::Load {
                case_id,
                generation,
            } => {
                let state = case_preferences::load(&data_dir, &case_id);
                let _ = replies.send(PreferenceReply::Loaded {
                    case_id,
                    generation,
                    state,
                });
                ctx.request_repaint();
            }
            PreferenceCommand::Save(preferences) => {
                let success = case_preferences::save(&data_dir, &preferences).is_ok();
                let _ = replies.send(PreferenceReply::Saved {
                    state: preferences,
                    success,
                });
                ctx.request_repaint();
            }
            PreferenceCommand::Remove(case_id) => {
                let success = case_preferences::remove(&data_dir, &case_id).is_ok();
                let _ = replies.send(PreferenceReply::Removed { case_id, success });
                ctx.request_repaint();
            }
        }
    }
}

/// Menu visits snapshot both cursor stacks each frame. Detach only when
/// navigating, so restoring a visit never mutates another visit's cursors.
#[derive(Clone, Default)]
struct CursorHistory(Arc<Vec<Option<String>>>);

impl PartialEq for CursorHistory {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.0 == other.0
    }
}

impl Eq for CursorHistory {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreferenceSaveStatus {
    Current,
    PendingWrite,
    Skipped,
}

fn matches_bounded_text(live: &str, saved: &str) -> bool {
    const MAX_QUERY: usize = 256;
    if live.len() <= MAX_QUERY && !live.chars().any(char::is_control) {
        live == saved
    } else {
        saved.is_empty()
    }
}

fn valid_selection_parts(id: &str, source: &DataSourceRecord) -> bool {
    !id.is_empty()
        && id.len() <= 192
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
        && !source.id.is_empty()
        && source.id.len() <= 128
        && source
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && !source.created_at.is_empty()
        && source.created_at.len() <= 64
        && !source.created_at.chars().any(char::is_control)
        && !source.updated_at.is_empty()
        && source.updated_at.len() <= 64
        && !source.updated_at.chars().any(char::is_control)
}

impl CursorHistory {
    fn clear(&mut self) {
        if !self.is_empty() {
            *self = Self::default();
        }
    }

    fn push(&mut self, cursor: Option<String>) {
        Arc::make_mut(&mut self.0).push(cursor);
    }

    fn pop(&mut self) -> Option<Option<String>> {
        Arc::make_mut(&mut self.0).pop()
    }

    fn len(&self) -> usize {
        self.0.len()
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[test]
fn menu_cursor_snapshots_detach_only_on_change() {
    let mut current = CursorHistory::default();
    current.push(None);
    current.push(Some("page-two".into()));
    let mut saved = current.clone();
    assert!(Arc::ptr_eq(&saved.0, &current.0));
    assert_eq!(current.pop(), Some(Some("page-two".into())));
    current.clear();
    assert!(current.is_empty());
    assert_eq!(saved.pop(), Some(Some("page-two".into())));
    assert_eq!(saved.pop(), Some(None));
    assert_eq!(saved.pop(), None);
}

/// Ephemeral in-process view state. Disk serialization uses a separate strict
/// allowlist in `case_preferences`; no raw result pages or content are captured.
struct CaseViewState {
    search_text: String,
    applied_search: String,
    source_filter: Option<String>,
    file_kind_filter: Option<String>,
    file_allocation_filter: Option<String>,
    file_derived_filter: Option<bool>,
    mime_family_filter: Option<String>,
    mime_type_input: String,
    applied_mime_type: String,
    artifact_type_input: String,
    applied_artifact_type: String,
    file_sort_by: String,
    file_desc: bool,
    artifact_sort_by: String,
    artifact_desc: bool,
    file_cursor: Option<String>,
    artifact_cursor: Option<String>,
    file_history: CursorHistory,
    artifact_history: CursorHistory,
    tab: ResultsTab,
    inspector_tab: InspectorTab,
    selected_file: Option<String>,
    selected_artifact: Option<String>,
    quick_query: String,
    explorer_source: Option<String>,
}

impl Default for CaseViewState {
    fn default() -> Self {
        Self {
            search_text: String::new(),
            applied_search: String::new(),
            source_filter: None,
            file_kind_filter: None,
            file_allocation_filter: None,
            file_derived_filter: None,
            mime_family_filter: None,
            mime_type_input: String::new(),
            applied_mime_type: String::new(),
            artifact_type_input: String::new(),
            applied_artifact_type: String::new(),
            file_sort_by: "name".into(),
            file_desc: false,
            artifact_sort_by: "timestamp".into(),
            artifact_desc: true,
            file_cursor: None,
            artifact_cursor: None,
            file_history: CursorHistory::default(),
            artifact_history: CursorHistory::default(),
            tab: ResultsTab::Files,
            inspector_tab: InspectorTab::Metadata,
            selected_file: None,
            selected_artifact: None,
            quick_query: String::new(),
            explorer_source: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaseListState {
    Loading,
    Ready,
    Failed,
}

struct Desktop {
    updates: updater::Updater,
    update_barrier_pending: bool,
    update_core_ready: bool,
    update_request_id: u64,
    update_prepare_started: Option<Instant>,
    lab: lab::Lab,
    coverage: coverage::Dashboard,
    snapshots: snapshots::Window,
    biography: biography::Window,
    links: evidence_links::Workspace,
    investigation: investigation::Workspace,
    sessions: sessions::Workspace,
    gallery: gallery::Gallery,
    case_list: CaseListState,
    navigation: navigation::Navigation,
    inspector_tx: mpsc::SyncSender<Command>,
    control_tx: mpsc::SyncSender<Command>,
    line_starts: VecDeque<(u64, usize)>,
    background_files: Option<u64>,
    background_artifacts: Option<u64>,
    navigation_tx: std::sync::mpsc::SyncSender<(navigation::Scope, u64)>,
    #[cfg(debug_assertions)]
    smoke: Option<WindowCheck>,
    options: WorkspaceOptions,
    menus: menu_history::History,
    commands: SyncSender<Command>,
    events: Receiver<Event>,
    online: bool,
    worker_failed: bool,
    workspace_in_use: Option<WorkspaceInUseNotice>,
    image_tools: String,
    deletion_capabilities: HealthCapabilities,
    max_content_bytes: Option<u64>,
    deletion_target: Option<DeletionTarget>,
    deletion_confirmation: String,
    deletion_pending: Option<DeletionTarget>,
    error: Option<String>,
    snapshot_busy: bool,
    pending_filesystems: std::collections::HashSet<(String, String)>,
    extraction: extract_view::Extraction,
    notice: Option<String>,
    cases: Vec<CaseRecord>,
    techniques: Vec<TechniqueSummary>,
    case_search: String,
    case_status: String,
    compact_explorer: bool,
    quick_open: bool,
    quick_just_opened: bool,
    quick_query: String,
    quick_loading: bool,
    quick_results: Option<(Page<FileRecord>, Page<ArtifactRecord>)>,
    quick_request_id: u64,
    quick_files: SearchPages,
    quick_artifacts: SearchPages,
    quick_tab: ResultsTab,
    quick_error: Option<String>,
    active_case: Option<String>,
    case_views: HashMap<String, Preferences>,
    preference_sender: Option<SyncSender<PreferenceCommand>>,
    preference_replies_tx: Sender<PreferenceReply>,
    preference_replies: Receiver<PreferenceReply>,
    pending_removals: VecDeque<String>,
    removal_inflight: VecDeque<String>,
    saves_inflight: usize,
    preference_generation: u64,
    open_case_request_id: u64,
    preferences_loading: bool,
    pending_preference_load: Option<(String, u64)>,
    preference_load_started: Instant,
    last_saved_preferences: Option<Preferences>,
    acknowledged_preferences: Option<Preferences>,
    pending_preference_close: Option<Instant>,
    allow_unflushed_exit: bool,
    last_preference_write: Instant,
    sources_verified: bool,
    sources_error: Option<String>,
    pending_open_case_retry: Option<String>,
    pending_source_scope: Option<SourceRef>,
    pending_explorer_source: Option<SourceRef>,
    pending_file: Option<Selection>,
    pending_artifact: Option<Selection>,
    explorer: SourceExplorer,
    folders: HashMap<(String, Option<String>), SourceExplorer>,
    explorer_resume_source: Option<String>,
    sources: Arc<Vec<DataSourceRecord>>,
    jobs: Vec<JobRecord>,
    latest_techniques: Option<Vec<JobRecord>>,
    progress_view: progress_view::ProgressView,
    summary_source: Option<String>,
    summary_snapshot: Option<DataSourceSummarySnapshot>,
    summary_error: Option<String>,
    summary_loading: bool,
    summary_request_id: u64,
    summary_view: SourceSummaryView,
    files: Vec<FileRecord>,
    file_total: u64,
    file_next: Option<String>,
    file_cursor: Option<String>,
    file_history: CursorHistory,
    file_request_id: u64,
    file_page: u64,
    file_page_size: u64,
    pending_deleted_file: Option<(FilesNavigation, u64)>,
    deleted_files_view: DeletedFilesView,
    deleted_files_catalog: Vec<String>,
    geolocation_view: GeolocationView,
    registry_view: registry_view::RegistryView,
    registry_file_only: bool,
    geo_catalog: Vec<GeoSourceStamp>,
    geo_navigation_generation: u128,
    geo_navigation: Option<GeoNavigateRequest>,
    file_sort_by: String,
    file_desc: bool,
    artifacts: artifact_columns::ArtifactPage,
    artifact_total: u64,
    artifact_next: Option<String>,
    artifact_cursor: Option<String>,
    artifact_history: CursorHistory,
    artifact_request_id: u64,
    inline_file: Option<artifact_inspector::InlineFile>,
    artifact_sort_by: String,
    artifact_desc: bool,
    artifact_facets_view: ArtifactFacetsView,
    catalog_open: bool,
    filters_open: bool,
    files_loading: bool,
    artifacts_loading: bool,
    web_artifact_tree_view: WebArtifactTreeView,
    web_tree_catalog: Vec<String>,
    browser_file_scope: Option<BrowserFileScope>,
    browser_artifact_scope: Option<BrowserArtifactScope>,
    os_accounts_view: OsAccountsView,
    tab: ResultsTab,
    selected_file: Option<String>,
    selected_artifact: Option<String>,
    artifact_reveal: artifact_display::RevealState,
    inspector_tab: InspectorTab,
    strings_view: StringsView,
    preview_generation: Arc<AtomicU64>,
    preview_request: Option<PreviewRequest>,
    preview_loading: bool,
    preview_error: Option<String>,
    favicon_view: favicon_view::View,
    reader: artifact_reader::Reader,
    preview_texture: Option<egui::TextureHandle>,
    preview_media: Option<media_playback::Clip>,
    preview_player: media_playback::Player,
    preview_image_controls: image_view_controls::ImageViewControls,
    preview_html: Option<safe_preview::HtmlSourcePreview>,
    preview_html_page: usize,
    content: Option<ContentSlice>,
    content_text: Option<ContentTextCache>,
    content_error: Option<String>,
    content_loading: bool,
    content_offset: u64,
    document: Option<Result<document::Document>>,
    content_requested_length: u64,
    content_request_id: u64,
    content_history: VecDeque<u64>,
    hex_generation: Arc<AtomicU64>,
    byte_jump: String,
    hex_search_value: String,
    hex_search_status: Option<String>,
    hex_search_loading: bool,
    hex_search_match: Option<SearchMatch>,
    hex_scroll_target: Option<u64>,
    hex_selection: Option<hex_selection::Selection>,
    source_filter: Option<String>,
    file_kind_filter: Option<String>,
    file_allocation_filter: Option<String>,
    file_derived_filter: Option<bool>,
    mime_family_filter: Option<String>,
    mime_type_input: String,
    applied_mime_type: String,
    artifact_type_input: String,
    applied_artifact_type: String,
    search_text: String,
    applied_search: String,
    cypher_view: CypherView,
    cypher_request_id: u64,
    compare_view: CompareView,
    compare_request_id: u64,
    source_paths: Vec<String>,
    analysis_sources: Vec<String>,
    source_groups: Vec<SourceGroup>,
    active_source_group: Option<String>,
    group_editor_open: bool,
    group_editor_editing_id: Option<String>,
    group_editor_name: String,
    group_editor_ids: Vec<String>,
    artifact_split: ArtifactSplitMode,
    new_case: bool,
    edit_case: Option<CaseRecord>,
    new_source: bool,
    source_picker: source_picker::SourcePicker,
    analysis_open: bool,
    analysis_source: Option<String>,
    analysis_picker: analysis_picker::Picker,
    analysis_custom: bool,
    analysis_selection: Vec<String>,
    analysis_decrypt_logins: bool,
    analysis_password: String,
    analysis_decrypt_chromium: bool,
    analysis_chromium_platform: String,
    analysis_chromium_password: String,
    analysis_chromium_keyring_password: String,
    analysis_chromium_key: String,
    analysis_chromium_v20_key: String,
    analysis_chromium_abe_key: String,
    analysis_decrypt_electron: bool,
    analysis_decrypt_zoom: bool,
    analysis_zoom_passphrase: String,
    analysis_decrypt_dropbox: bool,
    analysis_dropbox_dbx_key: String,
    analysis_electron_platform: String,
    analysis_electron_password: String,
    analysis_electron_keyring_password: String,
    analysis_electron_key: String,
    analysis_aes_key: String,
    analysis_aes_iv: String,
    analysis_dpapi_password: String,
    analysis_dpapi_nt_hash: String,
    analysis_dpapi_prekey: String,
    analysis_dpapi_system_machine_key: String,
    analysis_dpapi_system_user_key: String,
    analysis_keepass_password: String,
    analysis_keychain_password: String,
    analysis_keychain_master_key: String,
    analysis_android_backup_password: String,
    analysis_ios_backup_password: String,
    analysis_efs_private_key_pem: String,
    analysis_efs_private_key_password: String,
    analysis_efs_use_pfx: bool,
    analysis_efs_pfx_password: String,
    analysis_archive_password: String,
    analysis_document_password: String,
    analysis_pwsafe_password: String,
    analysis_bitwarden_password: String,
    analysis_bitwarden_email: String,
    analysis_onepassword_password: String,
    analysis_wallet_password: String,
    analysis_winscp_master_password: String,
    analysis_mremoteng_master_password: String,
    analysis_rclone_config_password: String,
    analysis_telegram_passcode: String,
    analysis_telegram_recover_auth_keys: bool,
    analysis_decrypt_whatsapp: bool,
    analysis_defender_extract_sample: bool,
    analysis_ai_ide_capture_secret_env: bool,
    analysis_whatsapp_e2ee_key: String,
    analysis_whatsapp_key: String,
    analysis_onedrive_key_hex: String,
    analysis_filezilla_master_password: String,
    analysis_mobaxterm_master_password: String,
    analysis_mobaxterm_session_p: String,
    analysis_pdf_password: String,
    analysis_sevenzip_password: String,
    analysis_pgadmin_master_password: String,
    analysis_ssh_pgp_passphrase: String,
    analysis_volume_passphrase: String,
    analysis_volume_format: String,
    analysis_volume_veracrypt_pim: String,
    analysis_apple_notes_password: String,
    analysis_authenticator_password: String,
    analysis_tier2_vault_password: String,
    analysis_tier2_vault_email: String,
    analysis_tier2_lastpass_iterations: String,
    analysis_tier2_keyfile_hex: String,
    analysis_desktop_wallet_password: String,
    analysis_cloud_vault_password: String,
    analysis_backup_container_password: String,
    analysis_apple_dmg_passphrase: String,
    analysis_apple_dmg_extract_decrypted: bool,
    analysis_mail_primary_password: String,
    analysis_notes_password: String,
    analysis_session_db_key_hex: String,
    analysis_securecrt_passphrase: String,
    analysis_terminal_windows_username: String,
    analysis_terminal_windows_user_sid: String,
    analysis_royalts_password: String,
    analysis_ansible_vault_password: String,
    analysis_keychain_candidates: Vec<KeychainSecretCandidate>,
    analysis_keychain_candidates_loading: bool,
    analysis_keychain_candidates_error: Option<String>,
    analysis_keychain_candidates_request_id: u64,
    analysis_chromium_secret_reference: Option<String>,
    analysis_electron_secret_reference: Option<String>,
    analysis_chromium_use_recovered_keychain_secret: bool,
    analysis_electron_use_recovered_keychain_secret: bool,
    analysis_busy: bool,
    export_dialog: bool,
    import_dialog: bool,
    source_path: String,
    source_name: String,
    source_kind: String,
    #[cfg(target_os = "linux")]
    firmware: firmware::Dialog,
    source_bitlocker_password: String,
    source_bitlocker_probe: Option<BitlockerProbeResponse>,
    source_bitlocker_probe_path: String,
    source_bitlocker_selected_volume: Option<String>,
    source_bitlocker_loading: bool,
    source_bitlocker_error: Option<String>,
    memory_explorer: memory_explorer::Explorer,
    memory_options: memory_view::MemoryOptions,
    core_handle: Arc<Mutex<Option<NativeCore>>>,
    abi_session: abi_session_view::Integration,
    autoscroll: autoscroll::MiddleMouseAutoscroll,
    custom_techniques: bool,
    selected_techniques: Vec<String>,
    last_poll: Instant,
    last_duckdb_poll: Instant,
    probed_empty_page: bool,
    completion_page: Option<(String, ResultsTab, u64)>,
    new_name: String,
    new_number: String,
    new_examiner: String,
    new_description: String,
}

impl Desktop {
    fn new(ctx: egui::Context, build_version: &'static str) -> Self {
        let updates = updater::Updater::new(ctx.clone(), build_version);
        let (preference_replies_tx, preference_replies) = mpsc::channel();
        let (commands, rx) = mpsc::sync_channel(64);
        document::warmup(&ctx);
        let (inspector_tx, inspector_rx) = mpsc::sync_channel(16);
        let (control_tx, control_rx) = mpsc::sync_channel(32);
        let (navigation_tx, navigation_rx) = mpsc::sync_channel(8);
        let (tx, events) = mpsc::channel();
        let hex_generation = Arc::new(AtomicU64::new(0));
        let worker_hex_generation = Arc::clone(&hex_generation);
        let preview_generation = Arc::new(AtomicU64::new(0));
        let worker_preview_generation = Arc::clone(&preview_generation);
        let core_handle = Arc::new(Mutex::new(None));
        let worker_core_handle = Arc::clone(&core_handle);
        thread::Builder::new()
            .name("martyrdom-core".into())
            .spawn(move || {
                run_core(
                    inspector_rx,
                    control_rx,
                    navigation_rx,
                    rx,
                    tx,
                    ctx,
                    worker_hex_generation,
                    worker_preview_generation,
                    worker_core_handle,
                )
            })
            .expect("create desktop core worker");
        Self {
            updates,
            update_barrier_pending: false,
            update_core_ready: false,
            update_request_id: 0,
            update_prepare_started: None,
            #[cfg(debug_assertions)]
            smoke: WindowCheck::requested(),
            navigation: Default::default(),
            navigation_tx,
            inspector_tx,
            control_tx,
            line_starts: VecDeque::new(),
            background_files: None,
            background_artifacts: None,
            options: WorkspaceOptions::default(),
            menus: menu_history::History::default(),
            commands,
            events,
            online: false,
            worker_failed: false,
            workspace_in_use: None,
            image_tools: String::new(),
            deletion_capabilities: HealthCapabilities::default(),
            max_content_bytes: None,
            deletion_target: None,
            deletion_confirmation: String::new(),
            deletion_pending: None,
            error: None,
            snapshot_busy: false,
            pending_filesystems: Default::default(),
            extraction: Default::default(),
            notice: None,
            case_list: CaseListState::Loading,
            cases: vec![],
            techniques: vec![],
            case_search: String::new(),
            case_status: "all".into(),
            compact_explorer: false,
            quick_open: false,
            quick_just_opened: false,
            quick_query: String::new(),
            quick_loading: false,
            quick_results: None,
            quick_request_id: 0,
            quick_files: SearchPages::default(),
            quick_artifacts: SearchPages::default(),
            quick_tab: ResultsTab::Files,
            quick_error: None,
            active_case: None,
            case_views: HashMap::new(),
            preference_sender: None,
            preference_replies_tx,
            preference_replies,
            pending_removals: VecDeque::new(),
            removal_inflight: VecDeque::new(),
            saves_inflight: 0,
            preference_generation: 0,
            open_case_request_id: 0,
            preferences_loading: false,
            pending_preference_load: None,
            preference_load_started: Instant::now(),
            last_saved_preferences: None,
            acknowledged_preferences: None,
            pending_preference_close: None,
            allow_unflushed_exit: false,
            last_preference_write: Instant::now() - Duration::from_secs(2),
            sources_verified: false,
            sources_error: None,
            pending_open_case_retry: None,
            pending_source_scope: None,
            pending_explorer_source: None,
            pending_file: None,
            pending_artifact: None,
            explorer: SourceExplorer::new(""),
            folders: HashMap::new(),
            explorer_resume_source: None,
            sources: Arc::default(),
            jobs: vec![],
            latest_techniques: None,
            progress_view: progress_view::ProgressView::default(),
            summary_source: None,
            summary_snapshot: None,
            summary_error: None,
            summary_loading: false,
            summary_request_id: 0,
            summary_view: SourceSummaryView::default(),
            lab: lab::Lab::default(),
            coverage: coverage::Dashboard::default(),
            snapshots: snapshots::Window::default(),
            biography: biography::Window::default(),
            links: evidence_links::Workspace::default(),
            investigation: investigation::Workspace::default(),
            sessions: sessions::Workspace::default(),
            gallery: gallery::Gallery::default(),
            files: vec![],
            file_total: 0,
            file_next: None,
            file_cursor: None,
            file_history: CursorHistory::default(),
            file_request_id: 0,
            file_page: 1,
            file_page_size: 100,
            pending_deleted_file: None,
            deleted_files_view: DeletedFilesView::new(),
            deleted_files_catalog: Vec::new(),
            geolocation_view: GeolocationView::new(),
            registry_view: registry_view::RegistryView::new(),
            registry_file_only: false,
            geo_catalog: vec![],
            geo_navigation_generation: 0,
            geo_navigation: None,
            file_sort_by: "name".into(),
            file_desc: false,
            artifacts: artifact_columns::ArtifactPage::default(),
            artifact_total: 0,
            artifact_next: None,
            artifact_cursor: None,
            artifact_history: CursorHistory::default(),
            artifact_request_id: 0,
            inline_file: None,
            artifact_sort_by: "timestamp".into(),
            artifact_desc: true,
            artifact_facets_view: ArtifactFacetsView::new(),
            catalog_open: false,
            filters_open: false,
            files_loading: false,
            artifacts_loading: false,
            web_artifact_tree_view: WebArtifactTreeView::new(),
            web_tree_catalog: Vec::new(),
            browser_file_scope: None,
            browser_artifact_scope: None,
            os_accounts_view: OsAccountsView::new(),
            tab: ResultsTab::Files,
            selected_file: None,
            selected_artifact: None,
            artifact_reveal: Default::default(),
            inspector_tab: InspectorTab::Metadata,
            strings_view: StringsView::new(),
            preview_generation,
            preview_request: None,
            preview_loading: false,
            preview_error: None,
            favicon_view: favicon_view::View::default(),
            reader: Default::default(),
            preview_texture: None,
            preview_media: None,
            preview_player: media_playback::Player::default(),
            preview_image_controls: image_view_controls::ImageViewControls::default(),
            preview_html: None,
            preview_html_page: 0,
            content: None,
            content_text: None,
            content_error: None,
            content_loading: false,
            content_offset: 0,
            document: None,
            content_requested_length: 0,
            content_request_id: 0,
            content_history: VecDeque::new(),
            hex_generation,
            byte_jump: String::new(),
            hex_search_value: String::new(),
            hex_search_status: None,
            hex_search_loading: false,
            hex_search_match: None,
            hex_scroll_target: None,
            hex_selection: None,
            source_filter: None,
            file_kind_filter: None,
            file_allocation_filter: None,
            file_derived_filter: None,
            mime_family_filter: None,
            mime_type_input: String::new(),
            applied_mime_type: String::new(),
            artifact_type_input: String::new(),
            applied_artifact_type: String::new(),
            search_text: String::new(),
            applied_search: String::new(),
            cypher_view: CypherView::default(),
            cypher_request_id: 0,
            compare_view: CompareView::default(),
            compare_request_id: 0,
            source_paths: Vec::new(),
            analysis_sources: Vec::new(),
            source_groups: Vec::new(),
            active_source_group: None,
            group_editor_open: false,
            group_editor_editing_id: None,
            group_editor_name: String::new(),
            group_editor_ids: Vec::new(),
            artifact_split: ArtifactSplitMode::Combined,
            new_case: false,
            edit_case: None,
            new_source: false,
            source_picker: Default::default(),
            analysis_open: false,
            analysis_source: None,
            analysis_picker: Default::default(),
            analysis_custom: false,
            analysis_selection: Vec::new(),
            analysis_decrypt_logins: false,
            analysis_password: String::new(),
            analysis_decrypt_chromium: false,
            analysis_chromium_platform: "auto".into(),
            analysis_chromium_password: String::new(),
            analysis_chromium_keyring_password: String::new(),
            analysis_chromium_key: String::new(),
            analysis_chromium_v20_key: String::new(),
            analysis_chromium_abe_key: String::new(),
            analysis_decrypt_electron: false,
            analysis_decrypt_zoom: false,
            analysis_zoom_passphrase: String::new(),
            analysis_decrypt_dropbox: false,
            analysis_dropbox_dbx_key: String::new(),
            analysis_electron_platform: "auto".into(),
            analysis_electron_password: String::new(),
            analysis_electron_keyring_password: String::new(),
            analysis_electron_key: String::new(),
            analysis_aes_key: String::new(),
            analysis_aes_iv: String::new(),
            analysis_dpapi_password: String::new(),
            analysis_dpapi_nt_hash: String::new(),
            analysis_dpapi_prekey: String::new(),
            analysis_dpapi_system_machine_key: String::new(),
            analysis_dpapi_system_user_key: String::new(),
            analysis_keepass_password: String::new(),
            analysis_keychain_password: String::new(),
            analysis_keychain_master_key: String::new(),
            analysis_android_backup_password: String::new(),
            analysis_ios_backup_password: String::new(),
            analysis_efs_private_key_pem: String::new(),
            analysis_efs_private_key_password: String::new(),
            analysis_efs_use_pfx: false,
            analysis_efs_pfx_password: String::new(),
            analysis_archive_password: String::new(),
            analysis_document_password: String::new(),
            analysis_pwsafe_password: String::new(),
            analysis_bitwarden_password: String::new(),
            analysis_bitwarden_email: String::new(),
            analysis_onepassword_password: String::new(),
            analysis_wallet_password: String::new(),
            analysis_winscp_master_password: String::new(),
            analysis_mremoteng_master_password: String::new(),
            analysis_rclone_config_password: String::new(),
            analysis_telegram_passcode: String::new(),
            analysis_telegram_recover_auth_keys: false,
            analysis_decrypt_whatsapp: false,
            analysis_defender_extract_sample: false,
            analysis_ai_ide_capture_secret_env: false,
            analysis_whatsapp_e2ee_key: String::new(),
            analysis_whatsapp_key: String::new(),
            analysis_onedrive_key_hex: String::new(),
            analysis_filezilla_master_password: String::new(),
            analysis_mobaxterm_master_password: String::new(),
            analysis_mobaxterm_session_p: String::new(),
            analysis_pdf_password: String::new(),
            analysis_sevenzip_password: String::new(),
            analysis_pgadmin_master_password: String::new(),
            analysis_ssh_pgp_passphrase: String::new(),
            analysis_volume_passphrase: String::new(),
            analysis_volume_format: "auto".into(),
            analysis_volume_veracrypt_pim: String::new(),
            analysis_apple_notes_password: String::new(),
            analysis_authenticator_password: String::new(),
            analysis_tier2_vault_password: String::new(),
            analysis_tier2_vault_email: String::new(),
            analysis_tier2_lastpass_iterations: String::new(),
            analysis_tier2_keyfile_hex: String::new(),
            analysis_desktop_wallet_password: String::new(),
            analysis_cloud_vault_password: String::new(),
            analysis_backup_container_password: String::new(),
            analysis_apple_dmg_passphrase: String::new(),
            analysis_apple_dmg_extract_decrypted: false,
            analysis_mail_primary_password: String::new(),
            analysis_notes_password: String::new(),
            analysis_session_db_key_hex: String::new(),
            analysis_securecrt_passphrase: String::new(),
            analysis_terminal_windows_username: String::new(),
            analysis_terminal_windows_user_sid: String::new(),
            analysis_royalts_password: String::new(),
            analysis_ansible_vault_password: String::new(),
            analysis_keychain_candidates: Vec::new(),
            analysis_keychain_candidates_loading: false,
            analysis_keychain_candidates_error: None,
            analysis_keychain_candidates_request_id: 0,
            analysis_chromium_secret_reference: None,
            analysis_electron_secret_reference: None,
            analysis_chromium_use_recovered_keychain_secret: false,
            analysis_electron_use_recovered_keychain_secret: false,
            analysis_busy: false,
            export_dialog: false,
            import_dialog: false,
            source_path: String::new(),
            source_name: String::new(),
            source_kind: "directory".into(),
            #[cfg(target_os = "linux")]
            firmware: Default::default(),
            source_bitlocker_password: String::new(),
            source_bitlocker_probe: None,
            source_bitlocker_probe_path: String::new(),
            source_bitlocker_selected_volume: None,
            source_bitlocker_loading: false,
            source_bitlocker_error: None,
            memory_options: Default::default(),
            memory_explorer: Default::default(),
            core_handle,
            abi_session: Default::default(),
            autoscroll: Default::default(),
            custom_techniques: false,
            selected_techniques: vec![],
            last_poll: Instant::now(),
            last_duckdb_poll: Instant::now(),
            probed_empty_page: false,
            completion_page: None,
            new_name: String::new(),
            new_number: String::new(),
            new_examiner: String::new(),
            new_description: String::new(),
        }
    }

    fn dispatch(&mut self, command: Command) -> bool {
        if self.updates.preparing() && !matches!(&command, Command::PrepareUpdate(_)) {
            return false;
        }
        // No new reads or mutations enter the worker while durable deletion is
        // in progress. Previously queued responses are discarded below.
        if self.deletion_pending.is_some() {
            return false;
        }
        let command = match command {
            Command::OpenCase(case_id) => {
                self.open_case_request_id = self.open_case_request_id.wrapping_add(1);
                Command::OpenCaseStamped {
                    case_id,
                    request_id: self.open_case_request_id,
                }
            }
            other => other,
        };
        let initial_list =
            matches!(&command, Command::ListCases) && self.case_list != CaseListState::Ready;
        let queue = match &command {
            Command::Structured(..)
            | Command::ReadRange { .. }
            | Command::ParseDocument(..)
            | Command::Preview(_)
            | Command::Wifi(..) => &self.inspector_tx,
            Command::CancelAnalysis { .. }
            | Command::CancelTechnique { .. }
            | Command::DeferTechnique { .. } => &self.control_tx,
            _ => &self.commands,
        };
        match queue.try_send(command) {
            Ok(()) => {
                if initial_list {
                    self.case_list = CaseListState::Loading;
                }
                true
            }
            Err(TrySendError::Full(_)) => {
                if initial_list {
                    self.case_list = CaseListState::Failed;
                }
                self.error = Some(
                    "The case worker is busy. Wait for a result before issuing more queries."
                        .into(),
                );
                false
            }
            Err(TrySendError::Disconnected(_)) => {
                self.error =
                    Some("The native case worker has stopped; restart the application.".into());
                self.online = false;
                self.worker_failed = true;
                false
            }
        }
    }

    fn active_id(&self) -> Option<String> {
        self.active_case.clone()
    }

    fn artifact_reveal_view_generation(&self) -> u128 {
        u128::from(self.artifact_request_id)
            | ((self.tab as u128) << 64)
            | ((self.inspector_tab as u128) << 72)
    }

    fn sync_artifact_reveal_selection(&mut self) {
        let row = (self.tab == ResultsTab::Artifacts)
            .then(|| {
                self.selected_artifact.as_ref().and_then(|id| {
                    self.artifacts.iter().find(|row| {
                        &row.id == id
                            && self.active_case.as_ref() == Some(&row.case_id)
                            && self
                                .source_filter
                                .as_ref()
                                .is_none_or(|source| source == &row.data_source_id)
                    })
                })
            })
            .flatten()
            .cloned()
            .or_else(|| {
                (self.inspector_tab == InspectorTab::Parsed)
                    .then(|| self.direct_artifact().cloned())
                    .flatten()
            });
        self.artifact_reveal
            .select(row.as_ref(), self.artifact_reveal_view_generation());
    }

    fn dispatch_artifact_reveal(&mut self, request: Option<artifact_display::RevealRequest>) {
        let Some(request) = request else {
            return;
        };
        if !self.dispatch(Command::ArtifactSecretReveal(request.clone())) {
            self.artifact_reveal.dispatch_failed(&request);
        }
    }

    fn clear_source_bitlocker(&mut self) {
        self.source_bitlocker_password.zeroize();
        self.source_bitlocker_probe = None;
        self.source_bitlocker_probe_path.zeroize();
        self.source_bitlocker_selected_volume = None;
        self.source_bitlocker_loading = false;
        self.source_bitlocker_error = None;
    }

    fn invalidate_source_bitlocker_probe(&mut self) {
        self.source_bitlocker_probe = None;
        self.source_bitlocker_probe_path.zeroize();
        self.source_bitlocker_selected_volume = None;
        self.source_bitlocker_loading = false;
        self.source_bitlocker_error = None;
    }

    fn clear_analysis_secrets(&mut self) {
        self.analysis_password.zeroize();
        self.analysis_chromium_password.zeroize();
        self.analysis_chromium_keyring_password.zeroize();
        self.analysis_chromium_key.zeroize();
        self.analysis_chromium_v20_key.zeroize();
        self.analysis_chromium_abe_key.zeroize();
        self.analysis_chromium_platform.zeroize();
        self.analysis_chromium_platform.push_str("auto");
        self.analysis_zoom_passphrase.zeroize();
        self.analysis_dropbox_dbx_key.zeroize();
        self.analysis_electron_password.zeroize();
        self.analysis_electron_keyring_password.zeroize();
        self.analysis_electron_key.zeroize();
        self.analysis_electron_platform.zeroize();
        self.analysis_electron_platform.push_str("auto");
        self.analysis_aes_key.zeroize();
        self.analysis_aes_iv.zeroize();
        self.analysis_dpapi_password.zeroize();
        self.analysis_dpapi_nt_hash.zeroize();
        self.analysis_dpapi_prekey.zeroize();
        self.analysis_dpapi_system_machine_key.zeroize();
        self.analysis_dpapi_system_user_key.zeroize();
        self.analysis_keepass_password.zeroize();
        self.analysis_keychain_password.zeroize();
        self.analysis_keychain_master_key.zeroize();
        self.analysis_android_backup_password.zeroize();
        self.analysis_ios_backup_password.zeroize();
        self.analysis_efs_private_key_pem.zeroize();
        self.analysis_efs_private_key_password.zeroize();
        self.analysis_efs_use_pfx = false;
        self.analysis_efs_pfx_password.zeroize();
        self.analysis_archive_password.zeroize();
        self.analysis_document_password.zeroize();
        self.analysis_pwsafe_password.zeroize();
        self.analysis_bitwarden_password.zeroize();
        self.analysis_bitwarden_email.zeroize();
        self.analysis_onepassword_password.zeroize();
        self.analysis_wallet_password.zeroize();
        self.analysis_winscp_master_password.zeroize();
        self.analysis_mremoteng_master_password.zeroize();
        self.analysis_rclone_config_password.zeroize();
        self.analysis_telegram_passcode.zeroize();
        self.analysis_telegram_recover_auth_keys = false;
        self.analysis_decrypt_whatsapp = false;
        self.analysis_defender_extract_sample = false;
        self.analysis_ai_ide_capture_secret_env = false;
        self.analysis_whatsapp_e2ee_key.zeroize();
        self.analysis_whatsapp_key.zeroize();
        self.analysis_onedrive_key_hex.zeroize();
        self.analysis_filezilla_master_password.zeroize();
        self.analysis_mobaxterm_master_password.zeroize();
        self.analysis_mobaxterm_session_p.zeroize();
        self.analysis_pdf_password.zeroize();
        self.analysis_sevenzip_password.zeroize();
        self.analysis_pgadmin_master_password.zeroize();
        self.analysis_ssh_pgp_passphrase.zeroize();
        self.analysis_volume_passphrase.zeroize();
        self.analysis_volume_format = "auto".into();
        self.analysis_volume_veracrypt_pim.zeroize();
        self.analysis_apple_notes_password.zeroize();
        self.analysis_authenticator_password.zeroize();
        self.analysis_tier2_vault_password.zeroize();
        self.analysis_tier2_vault_email.zeroize();
        self.analysis_tier2_lastpass_iterations.zeroize();
        self.analysis_tier2_keyfile_hex.zeroize();
        self.analysis_desktop_wallet_password.zeroize();
        self.analysis_cloud_vault_password.zeroize();
        self.analysis_backup_container_password.zeroize();
        self.analysis_apple_dmg_passphrase.zeroize();
        self.analysis_apple_dmg_extract_decrypted = false;
        self.analysis_mail_primary_password.zeroize();
        self.analysis_notes_password.zeroize();
        self.analysis_session_db_key_hex.zeroize();
        self.analysis_securecrt_passphrase.zeroize();
        self.analysis_terminal_windows_username.zeroize();
        self.analysis_terminal_windows_user_sid.zeroize();
        self.analysis_royalts_password.zeroize();
        self.analysis_ansible_vault_password.zeroize();
        self.clear_analysis_secret_references();
    }

    fn clear_analysis_secret_references(&mut self) {
        self.analysis_keychain_candidates_request_id =
            self.analysis_keychain_candidates_request_id.wrapping_add(1);
        self.analysis_keychain_candidates.clear();
        self.analysis_keychain_candidates_loading = false;
        self.analysis_keychain_candidates_error = None;
        self.analysis_chromium_secret_reference = None;
        self.analysis_electron_secret_reference = None;
        self.analysis_chromium_use_recovered_keychain_secret = false;
        self.analysis_electron_use_recovered_keychain_secret = false;
    }

    fn request_analysis_keychain_candidates(&mut self, case_id: String, source_id: String) {
        self.analysis_keychain_candidates_request_id =
            self.analysis_keychain_candidates_request_id.wrapping_add(1);
        self.analysis_keychain_candidates.clear();
        self.analysis_keychain_candidates_error = None;
        let request_id = self.analysis_keychain_candidates_request_id;
        self.analysis_keychain_candidates_loading =
            self.dispatch(Command::KeychainSecretCandidates {
                case_id,
                source_id,
                request_id,
            });
        if !self.analysis_keychain_candidates_loading {
            self.analysis_keychain_candidates_error =
                Some("The Keychain candidate request could not be queued.".into());
        }
    }

    fn select_same_run_keychain_handoff(&mut self, technique_id: &str, selected: bool) {
        match technique_id {
            "org.martyrdom.browser.chromium" => {
                self.analysis_chromium_use_recovered_keychain_secret = selected;
                if selected {
                    clear_same_run_target_secret_sources(
                        &mut self.analysis_chromium_secret_reference,
                        &mut self.analysis_chromium_password,
                        &mut self.analysis_chromium_keyring_password,
                        &mut self.analysis_chromium_key,
                    );
                    self.analysis_chromium_v20_key.zeroize();
                    self.analysis_chromium_abe_key.zeroize();
                }
            }
            "org.martyrdom.chat.electron-secrets" => {
                self.analysis_electron_use_recovered_keychain_secret = selected;
                if selected {
                    clear_same_run_target_secret_sources(
                        &mut self.analysis_electron_secret_reference,
                        &mut self.analysis_electron_password,
                        &mut self.analysis_electron_keyring_password,
                        &mut self.analysis_electron_key,
                    );
                }
            }
            _ => return,
        }
        if selected {
            clear_dpapi_secret_sources(
                &mut self.analysis_dpapi_password,
                &mut self.analysis_dpapi_nt_hash,
                &mut self.analysis_dpapi_prekey,
                &mut self.analysis_dpapi_system_machine_key,
                &mut self.analysis_dpapi_system_user_key,
            );
        }
    }

    fn select_analysis_secret_reference(
        &mut self,
        technique_id: &str,
        artifact_id: Option<String>,
    ) {
        match technique_id {
            "org.martyrdom.browser.chromium" => {
                self.analysis_chromium_secret_reference = artifact_id;
                if self.analysis_chromium_secret_reference.is_some() {
                    self.analysis_chromium_use_recovered_keychain_secret = false;
                    self.analysis_decrypt_chromium = true;
                    self.analysis_chromium_platform.zeroize();
                    self.analysis_chromium_platform.push_str("macos");
                    self.analysis_chromium_password.zeroize();
                    self.analysis_chromium_keyring_password.zeroize();
                    self.analysis_chromium_key.zeroize();
                    self.analysis_chromium_v20_key.zeroize();
                    self.analysis_chromium_abe_key.zeroize();
                }
            }
            "org.martyrdom.chat.electron-secrets" => {
                self.analysis_electron_secret_reference = artifact_id;
                if self.analysis_electron_secret_reference.is_some() {
                    self.analysis_electron_use_recovered_keychain_secret = false;
                    self.analysis_decrypt_electron = true;
                    self.analysis_electron_platform.zeroize();
                    self.analysis_electron_platform.push_str("macos");
                    self.analysis_electron_password.zeroize();
                    self.analysis_electron_keyring_password.zeroize();
                    self.analysis_electron_key.zeroize();
                }
            }
            _ => {}
        }
    }

    fn ask_delete(&mut self, target: DeletionTarget) {
        if self.deletion_pending.is_some() || !self.online {
            return;
        }
        self.deletion_target = Some(target);
        self.deletion_confirmation.clear();
        // No other dialog should permit a competing mutation while deletion
        // confirmation is on screen.
        self.new_case = false;
        self.edit_case = None;
        self.new_source = false;
        self.source_picker.reset();
        self.clear_source_bitlocker();
        self.analysis_open = false;
        self.clear_analysis_secrets();
        self.import_dialog = false;
        self.export_dialog = false;
        self.quick_open = false;
    }

    fn invalidate_preview(&mut self) {
        self.preview_generation.fetch_add(1, Ordering::AcqRel);
        self.preview_player.stop();
        self.preview_media = None;
        self.preview_request = None;
        self.preview_loading = false;
        self.preview_error = None;
        self.preview_texture = None;
        self.preview_image_controls.reset();
        self.preview_html = None;
        self.preview_html_page = 0;
    }

    fn invalidate_content(&mut self) {
        self.lab.clear();
        self.invalidate_preview();
        self.strings_view.clear();
        self.content_request_id = self.content_request_id.wrapping_add(1);
        self.content_history.clear();
        self.line_starts.clear();
        self.document = None;
        self.content_requested_length = 0;
        self.byte_jump.clear();
        self.content = None;
        self.content_text = None;
        self.content_loading = false;
        self.content_error = None;
        self.content_offset = 0;
    }

    fn invalidate_hex_search(&mut self) {
        self.hex_generation.fetch_add(1, Ordering::AcqRel);
        self.hex_search_loading = false;
        self.hex_search_status = None;
        self.hex_search_match = None;
        self.hex_scroll_target = None;
    }

    fn invalidate_evidence(&mut self) {
        self.favicon_view.clear();
        self.registry_view.clear();
        self.registry_file_only = false;
        self.progress_view.clear();
        self.sources_verified = false;
        self.preferences_loading = false;
        self.pending_preference_load = None;
        self.preference_generation = self.preference_generation.wrapping_add(1);
        self.pending_source_scope = None;
        self.pending_explorer_source = None;
        self.invalidate_hex_search();
        self.invalidate_content();
        self.hex_search_value.clear();
        self.file_request_id = self.file_request_id.wrapping_add(1);
        self.artifact_request_id = self.artifact_request_id.wrapping_add(1);
        self.files_loading = false;
        self.artifacts_loading = false;
        self.catalog_open = false;
        self.filters_open = false;
        self.pending_deleted_file = None;
        self.deleted_files_view.clear();
        self.deleted_files_catalog.clear();
        self.geolocation_view.clear();
        self.geo_catalog.clear();
        self.geo_navigation = None;
        self.file_page = 1;
        self.file_page_size = 100;
        self.artifact_facets_view.clear();
        self.web_artifact_tree_view.clear();
        self.web_tree_catalog.clear();
        self.browser_file_scope = None;
        self.browser_artifact_scope = None;
        self.os_accounts_view.clear();
        self.explorer
            .reset_for_case(self.active_case.clone().unwrap_or_default());
        self.explorer_resume_source = None;
        self.clear_source_summary();
        self.source_filter = None;
        self.file_history.clear();
        self.artifact_history.clear();
        self.file_cursor = None;
        self.artifact_cursor = None;
        self.file_next = None;
        self.artifact_next = None;
        self.file_total = 0;
        self.artifact_total = 0;
        self.files.clear();
        self.artifacts.clear();
        self.selected_file = None;
        self.selected_artifact = None;
        self.artifact_reveal.clear();
        self.pending_source_scope = None;
        self.pending_explorer_source = None;
        self.pending_file = None;
        self.pending_artifact = None;
        self.content = None;
        self.content_text = None;
        self.content_error = None;
        self.content_loading = false;
        self.quick_loading = false;
        self.quick_results = None;
        self.quick_error = None;
        if let Some(case_id) = &self.active_case {
            self.case_views.remove(case_id);
            self.pending_removals.push_back(case_id.clone());
            self.flush_pending_removals();
            self.last_saved_preferences = None;
            self.acknowledged_preferences = None;
        }
    }

    fn forget_active_case(&mut self) {
        self.memory_explorer = Default::default();
        self.abi_session.invalidate_snapshot();
        self.invalidate_evidence();
        self.active_case = None;
        self.sources_verified = false;
        self.sources_error = None;
        self.pending_open_case_retry = None;
        self.sources = Arc::default();
        self.jobs.clear();
        self.latest_techniques = None;
        self.analysis_busy = false;
        self.analysis_open = false;
        self.clear_analysis_secrets();
        self.edit_case = None;
    }

    fn capture_case_view(&self) -> CaseViewState {
        CaseViewState {
            search_text: self.search_text.clone(),
            applied_search: self.applied_search.clone(),
            source_filter: self.source_filter.clone(),
            file_kind_filter: self.file_kind_filter.clone(),
            file_allocation_filter: self.file_allocation_filter.clone(),
            file_derived_filter: self.file_derived_filter,
            mime_family_filter: self.mime_family_filter.clone(),
            mime_type_input: self.mime_type_input.clone(),
            applied_mime_type: self.applied_mime_type.clone(),
            artifact_type_input: self.artifact_type_input.clone(),
            applied_artifact_type: self.applied_artifact_type.clone(),
            file_sort_by: self.file_sort_by.clone(),
            file_desc: self.file_desc,
            artifact_sort_by: self.artifact_sort_by.clone(),
            artifact_desc: self.artifact_desc,
            file_cursor: self.file_cursor.clone(),
            artifact_cursor: self.artifact_cursor.clone(),
            file_history: self.file_history.clone(),
            artifact_history: self.artifact_history.clone(),
            tab: self.tab,
            inspector_tab: self.inspector_tab,
            selected_file: self.selected_file.clone(),
            selected_artifact: self.selected_artifact.clone(),
            quick_query: self.quick_query.clone(),
            explorer_source: self.explorer.source_id().map(str::to_owned),
        }
    }

    fn matches_case_view(&self, view: &CaseViewState) -> bool {
        view.tab == self.tab
            && view.inspector_tab == self.inspector_tab
            && view.file_desc == self.file_desc
            && view.artifact_desc == self.artifact_desc
            && view.file_derived_filter == self.file_derived_filter
            && view.source_filter == self.source_filter
            && view.explorer_source.as_deref() == self.explorer.source_id()
            && view.selected_file == self.selected_file
            && view.selected_artifact == self.selected_artifact
            && view.file_cursor == self.file_cursor
            && view.artifact_cursor == self.artifact_cursor
            && view.file_history == self.file_history
            && view.artifact_history == self.artifact_history
            && view.file_kind_filter == self.file_kind_filter
            && view.file_allocation_filter == self.file_allocation_filter
            && view.mime_family_filter == self.mime_family_filter
            && view.file_sort_by == self.file_sort_by
            && view.artifact_sort_by == self.artifact_sort_by
            && view.search_text == self.search_text
            && view.applied_search == self.applied_search
            && view.mime_type_input == self.mime_type_input
            && view.applied_mime_type == self.applied_mime_type
            && view.artifact_type_input == self.artifact_type_input
            && view.applied_artifact_type == self.applied_artifact_type
            && view.quick_query == self.quick_query
    }

    fn restore_case_view(&mut self, view: CaseViewState) {
        self.search_text = view.search_text;
        self.applied_search = view.applied_search;
        self.source_filter = view.source_filter;
        self.file_kind_filter = view.file_kind_filter;
        self.file_allocation_filter = view.file_allocation_filter;
        self.file_derived_filter = view.file_derived_filter;
        self.mime_family_filter = view.mime_family_filter;
        self.mime_type_input = view.mime_type_input;
        self.applied_mime_type = view.applied_mime_type;
        self.artifact_type_input = view.artifact_type_input;
        self.applied_artifact_type = view.applied_artifact_type;
        self.file_sort_by = view.file_sort_by;
        self.file_desc = view.file_desc;
        self.artifact_sort_by = view.artifact_sort_by;
        self.artifact_desc = view.artifact_desc;
        self.file_cursor = view.file_cursor;
        self.artifact_cursor = view.artifact_cursor;
        self.file_history = view.file_history;
        self.artifact_history = view.artifact_history;
        self.tab = view.tab;
        self.inspector_tab = view.inspector_tab;
        self.selected_file = view.selected_file;
        self.selected_artifact = view.selected_artifact;
        self.quick_query = view.quick_query;
        self.explorer_resume_source = view.explorer_source;
    }

    fn find_source_record(&self, id: &str) -> Option<&DataSourceRecord> {
        self.sources
            .iter()
            .find(|source| source.id == id && self.active_case.as_deref() == Some(&source.case_id))
    }

    fn source_reference(&self, id: &str) -> Option<SourceRef> {
        self.find_source_record(id).map(|source| SourceRef {
            id: source.id.clone(),
            created_at: source.created_at.clone(),
            updated_at: source.updated_at.clone(),
        })
    }

    fn matches_source_ref(&self, id: Option<&str>, saved: Option<&SourceRef>) -> bool {
        match (id.and_then(|id| self.find_source_record(id)), saved) {
            (None, None) => true,
            (Some(source), Some(saved)) => {
                source.id == saved.id
                    && source.created_at == saved.created_at
                    && source.updated_at == saved.updated_at
            }
            _ => false,
        }
    }

    fn preference_tab_name(&self) -> &'static str {
        match self.tab {
            ResultsTab::Files => "files",
            ResultsTab::DeletedFiles => "deleted",
            ResultsTab::Geolocation => "geo",
            ResultsTab::Registry => "registry",
            ResultsTab::Artifacts => "artifacts",
            ResultsTab::Cypher => "cypher",
            ResultsTab::Compare => "compare",
            ResultsTab::Explorer => "explorer",
            ResultsTab::Summary => "summary",
            ResultsTab::Accounts => "accounts",
            ResultsTab::Browser => "browser",
        }
    }

    fn preference_inspector_tab_name(&self) -> &'static str {
        match self.inspector_tab {
            InspectorTab::Parsed | InspectorTab::Metadata => "metadata",
            InspectorTab::Text => "text",
            InspectorTab::Hex => "hex",
            InspectorTab::Strings => "strings",
            InspectorTab::Artifacts => "artifacts",
            InspectorTab::Preview => "preview",
            InspectorTab::Application => "application",
        }
    }

    fn matches_preferences(&self, case_id: &str, saved: &Preferences) -> bool {
        if saved.case_id != case_id
            || saved.tab != self.preference_tab_name()
            || saved.inspector_tab != self.preference_inspector_tab_name()
            || saved.options != self.options
            || saved.file_desc != self.file_desc
            || saved.artifact_desc != self.artifact_desc
            || saved.file_derived_filter != self.file_derived_filter
            || saved.file_kind_filter != self.file_kind_filter
            || saved.file_allocation_filter != self.file_allocation_filter
            || saved.mime_family_filter != self.mime_family_filter
            || saved.file_sort_by != self.file_sort_by
            || saved.artifact_sort_by != self.artifact_sort_by
            || !matches_bounded_text(&self.search_text, &saved.search_text)
            || !matches_bounded_text(&self.applied_search, &saved.applied_search)
            || !matches_bounded_text(&self.mime_type_input, &saved.mime_type_input)
            || !matches_bounded_text(&self.applied_mime_type, &saved.applied_mime_type)
            || !matches_bounded_text(&self.artifact_type_input, &saved.artifact_type_input)
            || !matches_bounded_text(&self.applied_artifact_type, &saved.applied_artifact_type)
            || !self.matches_source_ref(self.source_filter.as_deref(), saved.source_filter.as_ref())
            || self.source_groups != saved.source_groups
            || !self.matches_source_ref(self.explorer.source_id(), saved.explorer_source.as_ref())
        {
            return false;
        }
        let live_file = (self.tab == ResultsTab::Files)
            .then(|| {
                self.selected_file.as_deref().and_then(|id| {
                    self.files
                        .iter()
                        .find(|file| {
                            file.id == id
                                && file.case_id == case_id
                                && saved
                                    .source_filter
                                    .as_ref()
                                    .is_none_or(|scope| scope.id == file.data_source_id)
                        })
                        .and_then(|file| self.find_source_record(&file.data_source_id))
                        .filter(|source| valid_selection_parts(id, source))
                        .map(|source| (id, source))
                })
            })
            .flatten();
        let file_matches = match (live_file, saved.selected_file.as_ref()) {
            (None, None) => true,
            (Some((id, source)), Some(sel)) => {
                id == sel.id
                    && source.id == sel.source.id
                    && source.created_at == sel.source.created_at
                    && source.updated_at == sel.source.updated_at
            }
            _ => false,
        };
        if !file_matches {
            return false;
        }
        let live_artifact = (self.tab == ResultsTab::Artifacts)
            .then(|| {
                self.selected_artifact.as_deref().and_then(|id| {
                    self.artifacts
                        .iter()
                        .find(|artifact| {
                            artifact.id == id
                                && artifact.case_id == case_id
                                && saved
                                    .source_filter
                                    .as_ref()
                                    .is_none_or(|scope| scope.id == artifact.data_source_id)
                        })
                        .and_then(|artifact| self.find_source_record(&artifact.data_source_id))
                        .filter(|source| valid_selection_parts(id, source))
                        .map(|source| (id, source))
                })
            })
            .flatten();
        match (live_artifact, saved.selected_artifact.as_ref()) {
            (None, None) => true,
            (Some((id, source)), Some(sel)) => {
                id == sel.id
                    && source.id == sel.source.id
                    && source.created_at == sel.source.created_at
                    && source.updated_at == sel.source.updated_at
            }
            _ => false,
        }
    }

    fn capture_preferences(&self, case_id: &str) -> Preferences {
        // Preferences never persist pagination history. Borrow the live fields
        // instead of cloning every cursor in both histories on each repaint.
        let view = self;
        let mut saved = Preferences::new(case_id.to_owned());
        saved.options = self.options.clone();
        saved.tab = self.preference_tab_name().into();
        saved.inspector_tab = self.preference_inspector_tab_name().into();
        saved.search_text = case_preferences::bounded_text(&view.search_text);
        saved.applied_search = case_preferences::bounded_text(&view.applied_search);
        saved.source_filter = view
            .source_filter
            .as_deref()
            .and_then(|id| self.source_reference(id));
        saved.source_groups = self.source_groups.clone();
        saved.explorer_source = view
            .explorer
            .source_id()
            .and_then(|id| self.source_reference(id));
        saved.file_kind_filter = view.file_kind_filter.clone();
        saved.file_allocation_filter = view.file_allocation_filter.clone();
        saved.file_derived_filter = view.file_derived_filter;
        saved.mime_family_filter = view.mime_family_filter.clone();
        saved.mime_type_input = case_preferences::bounded_text(&view.mime_type_input);
        saved.applied_mime_type = case_preferences::bounded_text(&view.applied_mime_type);
        saved.artifact_type_input = case_preferences::bounded_text(&view.artifact_type_input);
        saved.applied_artifact_type = case_preferences::bounded_text(&view.applied_artifact_type);
        saved.file_sort_by = view.file_sort_by.clone();
        saved.file_desc = view.file_desc;
        saved.artifact_sort_by = view.artifact_sort_by.clone();
        saved.artifact_desc = view.artifact_desc;
        // A row ID is only useful when it came from this exact current page,
        // belongs to this case, and its source metadata is present.
        if saved.tab == "files" {
            saved.selected_file = view.selected_file.as_deref().and_then(|id| {
                self.files
                    .iter()
                    .find(|file| {
                        file.id == id
                            && file.case_id == case_id
                            && saved
                                .source_filter
                                .as_ref()
                                .is_none_or(|scope| scope.id == file.data_source_id)
                    })
                    .and_then(|file| self.source_reference(&file.data_source_id))
                    .map(|source| Selection {
                        id: id.into(),
                        source,
                    })
            });
        }
        if saved.tab == "artifacts" {
            saved.selected_artifact = view.selected_artifact.as_deref().and_then(|id| {
                self.artifacts
                    .iter()
                    .find(|artifact| {
                        artifact.id == id
                            && artifact.case_id == case_id
                            && saved
                                .source_filter
                                .as_ref()
                                .is_none_or(|scope| scope.id == artifact.data_source_id)
                    })
                    .and_then(|artifact| self.source_reference(&artifact.data_source_id))
                    .map(|source| Selection {
                        id: id.into(),
                        source,
                    })
            });
        }
        saved.selected_file = saved
            .selected_file
            .filter(case_preferences::valid_selection);
        saved.selected_artifact = saved
            .selected_artifact
            .filter(case_preferences::valid_selection);
        saved
    }

    fn flush_pending_removals(&mut self) {
        let Some(sender) = &self.preference_sender else {
            return;
        };
        let mut disconnected = false;
        while let Some(case_id) = self.pending_removals.front() {
            match sender.try_send(PreferenceCommand::Remove(case_id.clone())) {
                Ok(()) => {
                    self.removal_inflight.push_back(case_id.clone());
                    self.pending_removals.pop_front();
                }
                Err(TrySendError::Full(_)) => break,
                Err(TrySendError::Disconnected(_)) => {
                    disconnected = true;
                    break;
                }
            }
        }
        if disconnected {
            self.preference_sender = None;
            self.notice = Some("UI preference storage stopped; this session's view changes may not survive restart.".into());
        }
    }

    fn process_preference_replies(&mut self) {
        let mut load_failed = false;
        if let Some((case_id, generation)) = self.pending_preference_load.clone() {
            if let Some(sender) = &self.preference_sender {
                match sender.try_send(PreferenceCommand::Load {
                    case_id,
                    generation,
                }) {
                    Ok(()) => self.pending_preference_load = None,
                    Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Disconnected(_)) => {
                        load_failed = true;
                    }
                }
            } else {
                load_failed = true;
            }
        }
        if let Some(case_id) = self.pending_open_case_retry.clone() {
            if self.active_case.as_deref() != Some(case_id.as_str()) || self.sources_verified {
                self.pending_open_case_retry = None;
            } else if !self.preferences_loading && self.online && self.dispatch(Command::OpenCase(case_id)) {
                self.pending_open_case_retry = None;
            }
        }
        if load_failed {
            self.preferences_loading = false;
            self.pending_preference_load = None;
            self.sources_verified = false;
            self.sources_error = None;
            self.sources = Arc::default();
            if let Some(case_id) = self.active_case.clone() {
                if !self.dispatch(Command::OpenCase(case_id.clone())) {
                    self.pending_open_case_retry = Some(case_id);
                }
            }
        }
        // Preference I/O is non-critical; never freeze navigation if the
        // independent preference lane is stalled or disconnected.
        if self.preferences_loading
            && self.preference_load_started.elapsed() > Duration::from_secs(3)
        {
            self.preferences_loading = false;
            self.pending_preference_load = None;
            self.sources_verified = false;
            self.sources_error = None;
            self.sources = Arc::default();
            if let Some(case_id) = self.active_case.clone() {
                if !self.dispatch(Command::OpenCase(case_id.clone())) {
                    self.pending_open_case_retry = Some(case_id);
                }
            }
        }
        while let Ok(reply) = self.preference_replies.try_recv() {
            match reply {
                PreferenceReply::Loaded {
                    case_id,
                    generation,
                    state,
                } if current_preferences_load(
                    self.active_case.as_deref(),
                    self.preference_generation,
                    self.preferences_loading,
                    &case_id,
                    generation,
                ) =>
                {
                    self.preferences_loading = false;
                    self.last_saved_preferences = state.clone();
                    self.acknowledged_preferences = state.clone();
                    if let Some(state) = state {
                        self.restore_preferences(state);
                    }
                    // Current source metadata must be re-read after applying
                    // a saved scope; no page is queried against unverified IDs.
                    self.sources_verified = false;
                    self.sources_error = None;
                    self.sources = Arc::default();
                    if !self.dispatch(Command::OpenCase(case_id.clone())) {
                        self.pending_open_case_retry = Some(case_id);
                    }
                }
                PreferenceReply::Removed { case_id, success } => {
                    if let Some(index) = self.removal_inflight.iter().position(|id| id == &case_id)
                    {
                        self.removal_inflight.remove(index);
                    }
                    if !success {
                        if !self.pending_removals.contains(&case_id) {
                            self.pending_removals.push_back(case_id);
                        }
                        if self.notice.is_none() {
                            self.notice = Some("Could not remove stale UI preferences; retrying in the background.".into());
                        }
                    }
                }
                PreferenceReply::Saved {
                    state,
                    success: true,
                } => {
                    self.saves_inflight = self.saves_inflight.saturating_sub(1);
                    if self.active_case.as_deref() == Some(&state.case_id)
                        && self.last_saved_preferences.as_ref() == Some(&state)
                    {
                        self.acknowledged_preferences = Some(state);
                    }
                }
                PreferenceReply::Saved {
                    state,
                    success: false,
                } => {
                    self.saves_inflight = self.saves_inflight.saturating_sub(1);
                    if self.active_case.as_deref() == Some(&state.case_id)
                        && self.last_saved_preferences.as_ref() == Some(&state)
                    {
                        self.last_saved_preferences = None;
                        if self.notice.is_none() {
                            self.notice = Some("UI preferences could not be saved; this case's view may reset on restart.".into());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn preferences_flushed_for_exit(&self) -> bool {
        if self.preferences_loading
            || !self.pending_removals.is_empty()
            || !self.removal_inflight.is_empty()
            || self.saves_inflight != 0
        {
            return false;
        }
        let Some(case_id) = self.active_case.as_deref() else {
            return true;
        };
        !self.sources_verified
            || self
                .acknowledged_preferences
                .as_ref()
                .is_some_and(|saved| self.matches_preferences(case_id, saved))
    }

    fn save_active_preferences(&mut self, force: bool) -> PreferenceSaveStatus {
        let Some(case_id) = self.active_case.as_deref() else {
            return PreferenceSaveStatus::Skipped;
        };
        if self.deletion_pending.is_some()
            || !self.sources_verified
            || self.pending_file.is_some()
            || self.pending_artifact.is_some()
            || self
                .pending_removals
                .iter()
                .any(|removed| removed == case_id)
            || self
                .removal_inflight
                .iter()
                .any(|removed| removed == case_id)
        {
            return PreferenceSaveStatus::Skipped;
        }
        if self
            .last_saved_preferences
            .as_ref()
            .is_some_and(|saved| self.matches_preferences(case_id, saved))
        {
            return PreferenceSaveStatus::Current;
        }
        if self.preference_sender.is_none() {
            return PreferenceSaveStatus::Skipped;
        }
        if !force && self.last_preference_write.elapsed() < Duration::from_millis(750) {
            return PreferenceSaveStatus::PendingWrite;
        }
        let saved = self.capture_preferences(case_id);
        if let Some(sender) = &self.preference_sender {
            if sender
                .try_send(PreferenceCommand::Save(saved.clone()))
                .is_ok()
            {
                self.saves_inflight = self.saves_inflight.saturating_add(1);
                self.last_saved_preferences = Some(saved);
                self.last_preference_write = Instant::now();
                return PreferenceSaveStatus::Current;
            }
        }
        PreferenceSaveStatus::PendingWrite
    }

    fn restore_preferences(&mut self, saved: Preferences) {
        self.options = saved.options;
        let mut view = CaseViewState::default();
        view.tab = match saved.tab.as_str() {
            "artifacts" => ResultsTab::Artifacts,
            "cypher" | "query" => ResultsTab::Cypher,
            "compare" => ResultsTab::Compare,
            "explorer" => ResultsTab::Explorer,
            "summary" => ResultsTab::Summary,
            "accounts" => ResultsTab::Accounts,
            "browser" => ResultsTab::Browser,
            "deleted" => ResultsTab::DeletedFiles,
            "geo" => ResultsTab::Geolocation,
            "registry" => ResultsTab::Registry,
            _ => ResultsTab::Files,
        };
        view.inspector_tab = match saved.inspector_tab.as_str() {
            "text" => InspectorTab::Text,
            "hex" => InspectorTab::Hex,
            "strings" => InspectorTab::Strings,
            "artifacts" => InspectorTab::Artifacts,
            "preview" => InspectorTab::Preview,
            "application" => InspectorTab::Application,
            _ => InspectorTab::Metadata,
        };
        view.search_text = saved.search_text;
        view.applied_search = saved.applied_search;
        view.source_filter = saved.source_filter.as_ref().map(|scope| scope.id.clone());
        view.explorer_source = saved.explorer_source.as_ref().map(|scope| scope.id.clone());
        view.file_kind_filter = saved.file_kind_filter;
        view.file_allocation_filter = saved.file_allocation_filter;
        view.file_derived_filter = saved.file_derived_filter;
        view.mime_family_filter = saved.mime_family_filter;
        view.mime_type_input = saved.mime_type_input;
        view.applied_mime_type = saved.applied_mime_type;
        view.artifact_type_input = saved.artifact_type_input;
        view.applied_artifact_type = saved.applied_artifact_type;
        view.file_sort_by = saved.file_sort_by;
        view.file_desc = saved.file_desc;
        view.artifact_sort_by = saved.artifact_sort_by;
        view.artifact_desc = saved.artifact_desc;
        // Never apply a saved row before the current source catalog AND a
        // freshly queried result page independently confirm its identity.
        self.pending_source_scope = saved.source_filter.clone();
        self.source_groups = saved.source_groups;
        self.active_source_group = None;
        self.pending_explorer_source = saved.explorer_source.clone();
        self.pending_file = saved.selected_file;
        self.pending_artifact = saved.selected_artifact;
        self.restore_case_view(view);
        self.file_cursor = None;
        self.artifact_cursor = None;
        self.file_history.clear();
        self.artifact_history.clear();
        self.file_page = 1;
        self.file_page_size = 100;
        self.selected_file = None;
        self.selected_artifact = None;
        self.artifact_reveal.clear();
    }

    fn open_case(&mut self, id: String) {
        self.memory_explorer = Default::default();
        self.registry_view.clear();
        self.registry_file_only = false;
        if self.deletion_pending.is_some() {
            return;
        }
        self.compact_explorer = false;
        self.flush_pending_removals();
        self.save_active_preferences(true);
        if let Some(previous) = self.active_case.clone() {
            // Keep a bounded in-memory copy even when disk persistence is not
            // available. Both paths use the same allowlisted representation.
            if self.sources_verified {
                let saved = self.capture_preferences(&previous);
                self.case_views.insert(previous, saved);
            }
        }
        self.active_case = None;
        self.web_artifact_tree_view.clear();
        self.deleted_files_view.clear();
        self.geolocation_view.clear();
        self.geo_catalog.clear();
        self.geo_navigation = None;
        self.pending_deleted_file = None;
        self.file_page = 1;
        self.file_page_size = 100;
        self.browser_file_scope = None;
        self.browser_artifact_scope = None;
        self.invalidate_hex_search();
        self.invalidate_content();
        self.hex_search_value.clear();
        self.active_case = Some(id.clone());
        self.sources_verified = false;
        self.sources_error = None;
        self.pending_open_case_retry = None;
        self.pending_source_scope = None;
        self.pending_explorer_source = None;
        self.pending_file = None;
        self.pending_artifact = None;
        self.folders.clear();
        self.explorer.reset_for_case(id.clone());
        self.preference_generation = self.preference_generation.wrapping_add(1);
        self.preferences_loading = false;
        self.pending_preference_load = None;
        let restored = self.case_views.remove(&id);
        // An in-memory view may have an unacknowledged prior write. Queue it
        // again after validating the current catalog rather than assuming it
        // already reached disk.
        self.last_saved_preferences = None;
        self.acknowledged_preferences = None;
        if let Some(restored) = restored {
            self.restore_preferences(restored);
        } else {
            self.options = WorkspaceOptions::default();
            self.restore_case_view(CaseViewState::default());
            self.file_cursor = None;
            self.artifact_cursor = None;
            self.file_history.clear();
            self.artifact_history.clear();
            if self.preference_sender.is_some() {
                self.preferences_loading = true;
                self.preference_load_started = Instant::now();
                self.pending_preference_load = Some((id.clone(), self.preference_generation));
            }
        }
        self.quick_open = false;
        self.quick_results = None;
        self.quick_loading = false;
        self.quick_error = None;
        self.edit_case = None;
        self.analysis_open = false;
        self.analysis_source = None;
        self.analysis_busy = false;
        self.clear_analysis_secrets();
        self.sources = Arc::default();
        self.jobs.clear();
        self.latest_techniques = None;
        self.progress_view.clear();
        self.clear_source_summary();
        self.files_loading = false;
        self.artifacts_loading = false;
        self.catalog_open = false;
        self.filters_open = false;
        self.artifact_facets_view.clear();
        self.os_accounts_view.clear();
        self.files.clear();
        self.artifacts.clear();
        self.selected_artifact = None;
        self.artifact_reveal.clear();
        self.content = None;
        self.content_text = None;
        self.content_error = None;
        self.content_loading = false;
        self.content_offset = 0;
        self.file_next = None;
        self.artifact_next = None;
        self.file_total = 0;
        self.artifact_total = 0;
        // The worker's source catalog is authoritative. Do not query scoped
        // pages (or restore a row) until the source reference is verified.
        self.dispatch(Command::OpenCase(id));
    }

    fn dispatch_os_accounts(&mut self, requests: Vec<OsAccountsRequest>) {
        for request in requests {
            if !self.dispatch(Command::OsAccounts(request.clone())) {
                self.os_accounts_view.apply_reply(
                    &request,
                    Err("The case worker is unavailable or busy".into()),
                );
            }
        }
    }

    fn sync_os_accounts_scope(&mut self) {
        let Some(case_id) = self.active_id() else {
            self.os_accounts_view.clear();
            return;
        };
        let requests = self
            .os_accounts_view
            .select_scope(&case_id, self.source_filter.as_deref());
        self.dispatch_os_accounts(requests);
    }

    fn refresh_os_accounts(&mut self) {
        if self.os_accounts_view.scope()
            != self
                .active_case
                .as_deref()
                .map(|case| (case, self.source_filter.as_deref()))
        {
            self.sync_os_accounts_scope();
        } else {
            let requests = self.os_accounts_view.refresh();
            self.dispatch_os_accounts(requests);
        }
    }

    fn dispatch_artifact_facets(&mut self, request: ArtifactFacetsRequest) {
        if !self.dispatch(Command::ArtifactFacets(request.clone())) {
            self.artifact_facets_view
                .apply_error(&request, "The case worker is unavailable or busy");
        }
    }

    fn sync_artifact_facets_scope(&mut self) {
        let Some(case_id) = self.active_id() else {
            self.artifact_facets_view.clear();
            return;
        };
        if let Some(request) = self
            .artifact_facets_view
            .select_scope(case_id, self.source_filter.clone())
        {
            self.dispatch_artifact_facets(request);
        }
    }

    fn refresh_artifact_facets(&mut self) {
        let case_id = self.active_id();
        if self.artifact_facets_view.scope()
            != case_id
                .as_deref()
                .map(|case| (case, self.source_filter.as_deref()))
        {
            self.sync_artifact_facets_scope();
            return;
        }
        if let Some(request) = self.artifact_facets_view.refresh() {
            self.dispatch_artifact_facets(request);
        }
    }

    fn registry_scope_valid(&self, case: &str, source: Option<&str>) -> bool {
        self.sources_verified
            && !self.preferences_loading
            && self.deletion_pending.is_none()
            && self.active_case.as_deref() == Some(case)
            && source.is_none_or(|id| {
                self.sources.iter().any(|s| s.case_id == case && s.id == id)
                    && self
                        .source_filter
                        .as_deref()
                        .is_none_or(|filter| filter == id)
            })
    }

    fn dispatch_registry(&mut self, request: registry_view::Request) {
        let token = self.registry_view.cancellation();
        if !self.dispatch(Command::Registry(request.clone(), token)) {
            self.apply_registry(request, Err("Registry worker unavailable or busy.".into()));
        }
    }

    fn apply_registry(
        &mut self,
        request: registry_view::Request,
        mut reply: Result<registry_view::Reply>,
    ) {
        if self.tab != ResultsTab::Registry
            || self.source_filter != request.source_id
            || !self.registry_scope_valid(&request.case_id, request.source_id.as_deref())
            || self.registry_view.scope()
                != Some((request.case_id.as_str(), request.source_id.as_deref()))
        {
            return;
        }
        if let Ok(registry_view::Reply::Catalog(page)) = &reply
            && page.items.iter().any(|item| {
                !self
                    .registry_scope_valid(&item.locator.case_id, Some(&item.locator.data_source_id))
            })
        {
            reply = Err("Registry sources changed. Refresh the case before retrying.".into());
        }
        if matches!(request.operation, registry_view::Operation::Inspect(_)) {
            match self.registry_view.finish_inspection(&request, reply) {
                Some(Ok(file))
                    if self.registry_scope_valid(&file.case_id, Some(&file.data_source_id)) =>
                {
                    self.registry_view.clear();
                    self.file_request_id = self.file_request_id.wrapping_add(1);
                    let g = self.file_request_id;
                    self.dispatch(Command::LocateSourceFile(g, Box::new(file)));
                }
                Some(Err(error)) => self.error = Some(error),
                _ => {}
            }
            return;
        }
        for next in self.registry_view.apply_reply(&request, reply) {
            self.dispatch_registry(next);
        }
    }

    fn open_registry_file(&mut self, file: &FileRecord) {
        if !self.registry_scope_valid(&file.case_id, Some(&file.data_source_id))
            || self.inspector_file_id() != Some(file.id.as_str())
        {
            return;
        }
        self.invalidate_content();
        self.invalidate_hex_search();
        self.tab = ResultsTab::Registry;
        self.registry_view.clear();
        let catalog =
            self.registry_view
                .select_scope(&file.case_id, self.source_filter.as_deref(), None);
        let locator = martyrdom_registry_view::HiveLocator::new(
            &file.case_id,
            &file.data_source_id,
            &file.id,
        );
        let open = self.registry_view.open_indexed(locator);
        for request in catalog.into_iter().chain(open) {
            self.dispatch_registry(request);
        }
    }

    fn registry_panel(&mut self, ui: &mut egui::Ui) {
        use registry_view::Action;
        let Some(case) = self.active_id() else {
            return;
        };
        if !self.registry_scope_valid(&case, self.source_filter.as_deref()) {
            self.registry_view.clear();
            ui.label("Waiting for the current source index…");
            return;
        }
        if self.registry_view.scope() != Some((case.as_str(), self.source_filter.as_deref())) {
            for request in
                self.registry_view
                    .select_scope(&case, self.source_filter.as_deref(), None)
            {
                self.dispatch_registry(request);
            }
        }
        for action in self.registry_view.show(ui) {
            match action {
                Action::Request(request) => self.dispatch_registry(request),
                Action::OpenIndexedFile(locator) => {
                    if let Some(request) = self.registry_view.inspect(locator) {
                        self.dispatch_registry(request);
                    }
                }
                Action::ExportCurrentKeyPage {
                    locator,
                    key_path,
                    filename,
                    contents,
                    redacted_values,
                } => {
                    if self.registry_view.selected_hive() == Some(&locator)
                        && self
                            .registry_view
                            .selected_key()
                            .is_some_and(|key| key.path == key_path)
                        && let Some(path) = rfd::FileDialog::new()
                            .set_title("Save Registry page · may contain sensitive data")
                            .set_file_name(filename)
                            .save_file()
                    {
                        self.dispatch(Command::ExportRegistry(path, contents, redacted_values));
                    }
                }
            }
        }
    }

    fn dispatch_geolocation(&mut self, request: GeoRequest) {
        let catalog = self.geo_catalog.clone();
        if !self.dispatch(Command::Geolocation {
            request: request.clone(),
            catalog,
        }) {
            self.geolocation_view
                .apply_error(&request, "The case worker is unavailable or busy");
        }
    }

    fn sync_geolocation_scope(&mut self) {
        let Some(case_id) = self.active_id().filter(|_| {
            self.sources_verified && self.deletion_pending.is_none() && !self.preferences_loading
        }) else {
            self.geolocation_view.clear();
            self.geo_catalog.clear();
            self.geo_navigation = None;
            return;
        };
        let replacement = (!geo_catalog_matches(&self.geo_catalog, &self.sources, &case_id))
            .then(|| geo_source_catalog(&self.sources, &case_id));
        let catalog = replacement.as_ref().unwrap_or(&self.geo_catalog);
        if catalog.windows(2).any(|pair| pair[0].id == pair[1].id)
            || self
                .source_filter
                .as_ref()
                .is_some_and(|source| !catalog.iter().any(|entry| &entry.id == source))
        {
            self.geolocation_view.clear();
            self.geo_catalog.clear();
            self.geo_navigation = None;
            return;
        }
        if let Some(catalog) = replacement {
            self.geolocation_view.clear();
            self.geo_navigation = None;
            self.geo_catalog = catalog;
        }
        if let Some(request) = self
            .geolocation_view
            .select_scope(&case_id, self.source_filter.as_deref())
        {
            self.geo_navigation = None;
            self.dispatch_geolocation(request);
        }
    }

    fn open_geolocation_artifact(&mut self, selection: GeoSelection) {
        let Some(point) = self.geolocation_view.selected().cloned() else {
            return;
        };
        if self.tab != ResultsTab::Geolocation
            || !self.sources_verified
            || self.preferences_loading
            || self.deletion_pending.is_some()
            || self.active_case.as_deref() != Some(&selection.case_id)
            || point.selection() != selection
            || self.geolocation_view.scope()
                != Some((selection.case_id.as_str(), self.source_filter.as_deref()))
            || !geo_catalog_matches(&self.geo_catalog, &self.sources, &selection.case_id)
            || !self
                .geo_catalog
                .iter()
                .any(|source| source.id == selection.source_id)
        {
            return;
        }
        self.geo_navigation_generation = self
            .geo_navigation_generation
            .checked_add(1)
            .expect("geolocation navigation generation exhausted");
        let request = GeoNavigateRequest {
            generation: self.geo_navigation_generation,
            selection,
            point,
            catalog: self.geo_catalog.clone(),
        };
        self.geo_navigation = Some(request.clone());
        if !self.dispatch(Command::GeoNavigate(request)) {
            self.geo_navigation = None;
        }
    }

    fn dispatch_deleted_files(&mut self, request: DeletedFilesRequest) {
        if !self.dispatch(Command::DeletedFiles(request.clone())) {
            self.deleted_files_view
                .apply_error(&request, "The case worker is unavailable or busy");
        }
    }

    fn sync_deleted_files_scope(&mut self) {
        let Some(case_id) = self.active_id().filter(|_| {
            self.sources_verified && self.deletion_pending.is_none() && !self.preferences_loading
        }) else {
            self.deleted_files_view.clear();
            self.deleted_files_catalog.clear();
            return;
        };
        if self.deleted_files_view.scope()
            == Some((case_id.as_str(), self.source_filter.as_deref()))
            && same_source_catalog(&self.deleted_files_catalog, &self.sources, &case_id)
        {
            return;
        }
        let mut source_ids: Vec<_> = self
            .sources
            .iter()
            .filter(|source| source.case_id == case_id)
            .map(|source| source.id.clone())
            .collect();
        if let Some(request) = self.deleted_files_view.select_scope(
            &case_id,
            self.source_filter.as_deref(),
            &source_ids,
        ) {
            self.dispatch_deleted_files(request);
        }
        if self.deleted_files_view.scope().is_some() {
            source_ids.sort_unstable();
            self.deleted_files_catalog = source_ids;
        } else {
            self.deleted_files_catalog.clear();
        }
    }

    fn open_deleted_in_files(&mut self, selection: FilesNavigation) {
        if self.tab != ResultsTab::DeletedFiles
            || !self.sources_verified
            || self.preferences_loading
            || self.deletion_pending.is_some()
            || self.active_case.as_deref() != Some(&selection.case_id)
            || self.source_filter != selection.request.source_id
            || !same_source_catalog(
                &selection.request.source_ids,
                &self.sources,
                &selection.case_id,
            )
            || !self.sources.iter().any(|source| {
                source.case_id == selection.case_id && source.id == selection.source_id
            })
            || self
                .deleted_files_view
                .open_in_files(&selection.file_id)
                .as_ref()
                != Some(&selection)
        {
            return;
        }
        let query = selection.query();
        // Keep the original query scope. A case-wide deleted-files cursor
        // cannot be replayed with a newly added single-source filter.
        self.source_filter = query.data_source_id.clone();
        self.search_text.clear();
        self.applied_search.clear();
        self.file_kind_filter = None;
        self.options.file_tag = None;
        self.options.high_entropy = false;
        self.file_allocation_filter = query.allocation.clone();
        self.file_derived_filter = None;
        self.mime_family_filter = None;
        self.mime_type_input.clear();
        self.applied_mime_type.clear();
        self.browser_file_scope = None;
        self.browser_artifact_scope = None;
        self.artifact_type_input.clear();
        self.applied_artifact_type.clear();
        self.file_sort_by = query.sort_by.clone().unwrap_or_else(|| "name".into());
        self.file_desc = query.sort_direction.as_deref() == Some("desc");
        self.file_page = selection.request.page;
        self.file_page_size = query.bounded_page_size();
        self.file_cursor = query.cursor.clone();
        self.file_history.clear();
        self.pending_file = None;
        self.selected_file = None;
        self.selected_artifact = None;
        self.files.clear();
        self.file_total = 0;
        self.file_next = None;
        self.invalidate_hex_search();
        self.invalidate_content();
        self.tab = ResultsTab::Files;
        self.inspector_tab = InspectorTab::Preview;
        self.file_request_id = self.file_request_id.wrapping_add(1);
        let request_id = self.file_request_id;
        self.pending_deleted_file = Some((selection.clone(), request_id));
        self.files_loading = self.dispatch(Command::Files {
            case_id: selection.case_id,
            request_id,
            query,
        });
        if !self.files_loading {
            self.pending_deleted_file = None;
        }
    }

    fn dispatch_web_artifact_tree(&mut self, request: WebArtifactTreeRequest) {
        if !self.dispatch(Command::WebArtifactTree(request.clone())) {
            self.web_artifact_tree_view
                .apply_error(&request, "The case worker is unavailable or busy");
        }
    }

    fn sync_web_artifact_tree_scope(&mut self) {
        let Some(case_id) = self.active_id().filter(|_| {
            self.sources_verified && self.deletion_pending.is_none() && !self.preferences_loading
        }) else {
            self.web_artifact_tree_view.clear();
            self.web_tree_catalog.clear();
            return;
        };
        if self.web_artifact_tree_view.scope()
            == Some((case_id.as_str(), self.source_filter.as_deref()))
            && same_source_catalog(&self.web_tree_catalog, &self.sources, &case_id)
        {
            return;
        }
        let mut source_ids: Vec<_> = self
            .sources
            .iter()
            .filter(|source| source.case_id == case_id)
            .map(|source| source.id.clone())
            .collect();
        if let Some(request) = self.web_artifact_tree_view.select_scope(
            &case_id,
            self.source_filter.as_deref(),
            &source_ids,
        ) {
            self.dispatch_web_artifact_tree(request);
        }
        if self.web_artifact_tree_view.scope().is_some() {
            source_ids.sort_unstable();
            self.web_tree_catalog = source_ids;
        } else {
            self.web_tree_catalog.clear();
        }
    }

    fn refresh_web_artifact_tree(&mut self) {
        if !self.sources_verified || self.preferences_loading || self.deletion_pending.is_some() {
            self.web_artifact_tree_view.clear();
            return;
        }
        if self.web_artifact_tree_view.scope()
            != self
                .active_case
                .as_deref()
                .map(|case| (case, self.source_filter.as_deref()))
        {
            self.sync_web_artifact_tree_scope();
        } else if let Some(request) = self.web_artifact_tree_view.refresh() {
            self.dispatch_web_artifact_tree(request);
        }
    }

    fn open_web_category(&mut self, selection: BrowserSelection) {
        let Some(route) = current_browser_route(
            &selection,
            self.active_case.as_deref(),
            self.source_filter.as_deref(),
            self.sources_verified,
            &self.sources,
        ) else {
            return;
        };
        // Keep the explorer scope stable. Only the result query targets this profile's source.
        self.compact_explorer = false;
        // A browser category is a new exact result scope. Do not silently
        // combine it with unrelated searches, MIME or allocation filters.
        self.search_text.clear();
        self.applied_search.clear();
        self.file_kind_filter = None;
        self.options.file_tag = None;
        self.options.high_entropy = false;
        self.file_allocation_filter = None;
        self.file_derived_filter = None;
        self.mime_family_filter = None;
        self.mime_type_input.clear();
        self.applied_mime_type.clear();
        self.artifact_type_input.clear();
        self.applied_artifact_type.clear();
        self.browser_file_scope = None;
        self.browser_artifact_scope = None;
        self.artifact_facets_view.clear_selection();
        self.file_history.clear();
        self.artifact_history.clear();
        self.selected_file = None;
        self.selected_artifact = None;
        self.invalidate_hex_search();
        self.invalidate_content();
        match route {
            BrowserRoute::Artifacts(query) => {
                self.artifact_type_input = query.artifact_type.clone().unwrap_or_default();
                self.applied_artifact_type = self.artifact_type_input.clone();
                self.browser_artifact_scope = Some(BrowserArtifactScope {
                    source_id: selection.source_id,
                    profile_path: query.profile_path.unwrap_or_default(),
                });
                self.tab = ResultsTab::Artifacts;
            }
            BrowserRoute::Evidence(query) => {
                self.file_kind_filter = Some("file".into());
                self.browser_file_scope = Some(BrowserFileScope {
                    source_id: selection.source_id,
                    profile_path: query.path_prefix.unwrap_or_default(),
                    web_category: query.web_category.unwrap_or_default(),
                });
                self.tab = ResultsTab::Files;
            }
        }
        self.refresh_files(None);
        self.refresh_artifacts(None);
    }

    fn open_artifact_facet(&mut self, selection: ArtifactTypeSelection) {
        let Some(query) = facet_navigation_query(
            &selection,
            self.active_case.as_deref(),
            self.source_filter.as_deref(),
        ) else {
            return;
        };
        // The counts cover the entire case/source, not any prior text filter.
        // Refresh both pages if clearing global search so the displayed rows
        // agree with the selected facet's exact case/source/type scope.
        let had_search = !self.applied_search.is_empty();
        self.search_text.clear();
        self.applied_search.clear();
        self.browser_artifact_scope = None;
        self.web_artifact_tree_view.clear_selection();
        self.artifact_type_input = selection.artifact_type;
        self.options.high_entropy = false;
        self.applied_artifact_type = query
            .artifact_type
            .expect("selected type is exact and present");
        self.artifact_history.clear();
        self.selected_artifact = None;
        self.tab = ResultsTab::Artifacts;
        if had_search {
            self.file_history.clear();
            self.refresh_files(None);
        }
        self.refresh_artifacts(None);
    }

    fn clear_source_summary(&mut self) {
        self.summary_request_id = self.summary_request_id.wrapping_add(1);
        self.summary_source = None;
        self.summary_snapshot = None;
        self.summary_error = None;
        self.summary_loading = false;
        self.summary_view.clear();
    }

    fn request_source_summary(&mut self, source_id: String) {
        let switched = self.summary_source.as_deref() != Some(&source_id);
        self.summary_request_id = self.summary_request_id.wrapping_add(1);
        self.summary_source = Some(source_id.clone());
        if switched {
            self.summary_snapshot = None;
            if let Some(case_id) = self.active_case.as_deref() {
                self.summary_view.select_source(case_id, &source_id);
            }
        }
        self.summary_error = None;
        self.summary_loading = false;
        if let Some(case_id) = self.active_id() {
            self.summary_loading = self.dispatch(Command::SourceSummary {
                case_id,
                source_id,
                request_id: self.summary_request_id,
            });
            if !self.summary_loading {
                self.summary_error = Some("The case worker is unavailable or busy".into());
            }
        }
    }

    fn dispatch_explorer(&mut self, request: ExplorerRequest) {
        if !self.dispatch(Command::Explorer(request.clone())) {
            self.explorer
                .apply_error(&request, "The case worker is unavailable or busy");
        }
    }

    // Changing the Explorer scope invalidates both result pages immediately.
    // Background polls of the same scope must preserve the user's selection.
    fn clear_scoped_pages(&mut self) {
        self.files.clear();
        self.artifacts.clear();
        self.file_next = None;
        self.artifact_next = None;
        self.file_total = 0;
        self.artifact_total = 0;
        self.pending_file = None;
        self.pending_artifact = None;
        self.selected_file = None;
        self.selected_artifact = None;
        self.invalidate_hex_search();
        self.invalidate_content();
    }

    fn refresh_files(&mut self, cursor: Option<String>) {
        if self.registry_file_only {
            self.registry_file_only = false;
            self.files.clear();
            self.selected_file = None;
            self.invalidate_hex_search();
            self.invalidate_content();
        }
        // Explicit refresh, filters, pagination and active-ingest polling all
        // retire any completed preview. Same-sized evidence may have changed.
        self.invalidate_preview();
        self.pending_deleted_file = None;
        if cursor.is_none() {
            self.file_page = 1;
        }
        self.file_cursor = cursor.clone();
        self.file_request_id = self.file_request_id.wrapping_add(1);
        self.query_files(cursor, false);
    }

    // Always refresh progress and authoritative totals with the visible page.
    fn live_page_generation(&self) -> Option<u64> {
        match self.tab {
            ResultsTab::Files
                if !self.registry_file_only && self.pending_deleted_file.is_none() =>
            {
                Some(self.file_request_id)
            }
            ResultsTab::Artifacts => Some(self.artifact_request_id),
            _ => None,
        }
    }

    fn poll_job_status(&mut self) {
        if let Some(id) = self.active_id() {
            self.dispatch(Command::OpenCase(id));
        }
    }

    fn poll_visible_page(&mut self) {
        self.poll_job_status();
        self.poll_visible_duckdb_page();
    }

    fn poll_visible_duckdb_page(&mut self) {
        match self.tab {
            ResultsTab::Files => self.query_files(self.file_cursor.clone(), true),
            ResultsTab::Artifacts => self.query_artifacts(self.artifact_cursor.clone(), true),
            _ => {}
        }
    }

    fn can_poll_files(&self) -> bool {
        !self.files_loading
            && self.background_files != Some(self.file_request_id)
            && !self.registry_file_only
            && self.pending_deleted_file.is_none()
    }

    fn query_files(&mut self, cursor: Option<String>, background: bool) {
        let id = self.file_request_id;
        if background && !self.can_poll_files() {
            return;
        }
        if let Some(case_id) = self.active_id() {
            let group_ids = (self.source_filter.is_none())
                .then(|| self.active_group_source_ids())
                .flatten();
            let mut query = FileQuery {
                cursor,
                page: Some(self.file_page),
                limit: Some(self.file_page_size),
                search: nonempty(&self.applied_search),
                data_source_id: self.source_filter.clone(),
                data_source_ids: group_ids,
                kind: self.file_kind_filter.clone(),
                allocation: self.file_allocation_filter.clone(),
                derived: self.file_derived_filter,
                detected_mime_family: self.mime_family_filter.clone(),
                detected_mime_type: nonempty(&self.applied_mime_type),
                sort_by: Some(self.file_sort_by.clone()),
                sort_direction: Some(if self.file_desc { "desc" } else { "asc" }.into()),
                ..FileQuery::default()
            };
            match self.options.file_tag.as_deref() {
                Some("Browser data") => query.browser_only = Some(true),
                tag => query.tag = tag.map(str::to_owned),
            }
            apply_browser_file_scope(&mut query, self.browser_file_scope.as_ref());
            let sent = self.dispatch(Command::Files {
                case_id,
                request_id: id,
                query,
            });
            if background {
                self.background_files = sent.then_some(id);
            } else {
                self.files_loading = sent;
            }
        }
    }

    fn refresh_artifacts(&mut self, cursor: Option<String>) {
        self.favicon_view.clear();
        self.artifact_cursor = cursor.clone();
        self.artifact_request_id = self.artifact_request_id.wrapping_add(1);
        self.query_artifacts(cursor, false);
    }

    fn can_poll_artifacts(&self) -> bool {
        !self.artifacts_loading && self.background_artifacts != Some(self.artifact_request_id)
    }

    fn query_artifacts(&mut self, cursor: Option<String>, background: bool) {
        let id = self.artifact_request_id;
        if background && !self.can_poll_artifacts() {
            return;
        }
        if let Some(case_id) = self.active_id() {
            let group_ids = (self.source_filter.is_none())
                .then(|| self.active_group_source_ids())
                .flatten();
            let mut query = ArtifactQuery {
                cursor,
                limit: Some(self.options.artifact_rows),
                analysis_reason: self.options.high_entropy.then(|| "high_entropy".into()),
                search: nonempty(&self.applied_search),
                data_source_id: self.source_filter.clone(),
                data_source_ids: group_ids,
                artifact_type: nonempty(&self.applied_artifact_type),
                sort_by: Some(self.artifact_sort_by.clone()),
                sort_direction: Some(if self.artifact_desc { "desc" } else { "asc" }.into()),
                ..ArtifactQuery::default()
            };
            apply_browser_artifact_scope(&mut query, self.browser_artifact_scope.as_ref());
            // Never relabel the previous category's rows with the new schema.
            if query
                .artifact_type
                .as_ref()
                .is_some_and(|kind| self.artifacts.iter().any(|row| &row.artifact_type != kind))
            {
                self.artifacts.clear();
                self.selected_artifact = None;
                self.artifact_next = None;
                self.artifact_total = 0;
            }
            let sent = self.dispatch(Command::Artifacts {
                case_id,
                request_id: id,
                query,
            });
            if background {
                self.background_artifacts = sent.then_some(id);
            } else {
                self.artifacts_loading = sent;
            }
        }
    }

    fn sort_files(&mut self, key: &str) {
        if self.file_sort_by == key {
            self.file_desc = !self.file_desc;
        } else {
            self.file_sort_by = key.into();
            self.file_desc = false;
        }
        self.file_history.clear();
        self.refresh_files(None);
    }

    fn sort_artifacts(&mut self, key: &str) {
        if self.artifact_sort_by == key {
            self.artifact_desc = !self.artifact_desc;
        } else {
            self.artifact_sort_by = key.into();
            self.artifact_desc = false;
        }
        self.artifact_history.clear();
        self.refresh_artifacts(None);
    }

    fn apply_search(&mut self) {
        self.applied_search = self.search_text.trim().to_owned();
        self.file_history.clear();
        self.artifact_history.clear();
        self.refresh_files(None);
        self.refresh_artifacts(None);
    }

    fn selection_on_current_page(&self, selection: &Selection, files: bool) -> bool {
        if !self.sources_verified {
            return false;
        }
        let Some(case_id) = self.active_case.as_deref() else {
            return false;
        };
        let sources = self.sources.iter().map(|source| {
            (
                source.case_id.as_str(),
                source.id.as_str(),
                source.created_at.as_str(),
                source.updated_at.as_str(),
            )
        });
        if files {
            case_preferences::selection_is_current(
                selection,
                case_id,
                self.source_filter.as_deref(),
                sources,
                self.files.iter().map(|file| {
                    (
                        file.case_id.as_str(),
                        file.data_source_id.as_str(),
                        file.id.as_str(),
                    )
                }),
            )
        } else {
            case_preferences::selection_is_current(
                selection,
                case_id,
                self.source_filter.as_deref(),
                sources,
                self.artifacts.iter().map(|artifact| {
                    (
                        artifact.case_id.as_str(),
                        artifact.data_source_id.as_str(),
                        artifact.id.as_str(),
                    )
                }),
            )
        }
    }

    fn selected_preview_matches(&self, request: &PreviewRequest) -> bool {
        self.inspector_file().is_some_and(|file| {
            file.id == request.file_id
                && file.case_id == request.case_id
                && file.name == request.name
                && preview_metadata_matches(request, file.size, &file.mime_type, &file.kind)
        })
    }

    fn process_events(&mut self, ctx: &egui::Context) {
        self.process_preference_replies();
        self.flush_pending_removals();
        let mut disconnected = false;
        loop {
            let event = match self.events.try_recv() {
                Ok(event) => event,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            };
            // A previously queued read is not evidence of a surviving row once
            // deletion has begun. The one OS worker delivers its delete result
            // only after the service completes (or reports an ambiguous error).
            if self.deletion_pending.is_some()
                && !matches!(&event, Event::Deleted { .. } | Event::StartupError(_))
            {
                continue;
            }
            match event {
                Event::Ready { image_tools, capabilities, max_content_bytes, data_dir } => {
                    self.workspace_in_use = None;
                    self.worker_failed = false;
                    self.error = None;
                    self.image_tools = image_tools;
                    let (sender, receiver) = mpsc::sync_channel(32);
                    let replies = self.preference_replies_tx.clone();
                    let preference_ctx = ctx.clone();
                    if thread::Builder::new().name("martyrdom-preferences".into())
                        .spawn(move || run_preference_worker(receiver, replies, data_dir, preference_ctx))
                        .is_ok()
                    {
                        self.preference_sender = Some(sender);
                    }
                    self.deletion_capabilities = capabilities;
                    self.max_content_bytes = Some(max_content_bytes);
                    self.online = true;
                    startup_trace("requesting cases");
                    self.dispatch(Command::ListCases);
                    self.dispatch(Command::ListTechniques);
                }
                // Only accelerate the last known parent. Staggered completions
                // otherwise cause a full case refresh per source.
                Event::ParentComplete(case, id)
                    if self.active_case.as_ref() == Some(&case)
                        && self.sources_verified && !self.preferences_loading
                        && self.pending_file.is_none() && self.pending_artifact.is_none()
                        && last_active_parent(&self.jobs, &case, &id) => {
                    self.completion_page = self.live_page_generation().map(|generation| (case, self.tab, generation));
                }
                Event::WorkspaceInUse { data_dir, detail } => {
                    self.worker_failed = true;
                    self.error = None;
                    let (show_details, retry_count) = match &self.workspace_in_use {
                        Some(prev) => (prev.show_details, prev.retry_count.saturating_add(1)),
                        None => (false, 0),
                    };
                    self.workspace_in_use = Some(WorkspaceInUseNotice {
                        data_dir,
                        detail,
                        show_details,
                        retrying: false,
                        retry_count,
                    });
                }
                Event::StartupError(error) => {
                    self.workspace_in_use = None;
                    self.worker_failed = true;
                    self.error = Some(format!("Could not open the case workspace: {error}"));
                }
                Event::UpdatePrepared(request_id, result) => {
                    if request_id != self.update_request_id { continue; }
                    self.update_barrier_pending = false;
                    if self.updates.preparing() {
                        match result {
                            // Authorization happens only after the entire event batch
                            // has drained and current preference saves are acknowledged.
                            Ok(()) => self.update_core_ready = true,
                            Err(error) => self.updates.preparation_failed(error),
                        }
                    }
                }
                Event::Cases(result) => match result {
                    Ok(cases) => {
                        if self.active_case.as_ref().is_some_and(|id| {
                            !cases.iter().any(|record: &CaseRecord| &record.id == id)
                        }) {
                            // A deletion may have committed before returning
                            // an error; the refreshed store is authoritative.
                            self.forget_active_case();
                        }
                        self.cases = cases;
                        self.case_list = CaseListState::Ready;
                        startup_trace("case list ready");
                        #[cfg(debug_assertions)]
                        if let Some(check) = &mut self.smoke {
                            check.cases_loaded = true;
                        }
                    }
                    Err(error) => {
                        if self.case_list != CaseListState::Ready {self.case_list = CaseListState::Failed;}
                        self.error = Some(error);
                    },
                },
                Event::Deleted { target, result }
                    if self.deletion_pending.as_ref() == Some(&target) =>
                {
                    self.deletion_pending = None;
                    self.deletion_target = None;
                    self.deletion_confirmation.clear();
                    let succeeded = result.is_ok();
                    match &target {
                        DeletionTarget::Case { case_id, .. } if succeeded => {
                            self.cases.retain(|record| record.id != *case_id);
                            self.case_views.remove(case_id);
                            if self.active_case.as_deref() == Some(case_id) {
                                self.forget_active_case();
                            }
                        }
                        DeletionTarget::Source { case_id, source_id, .. } if succeeded => {
                            if self.active_case.as_deref() == Some(case_id) {
                                Arc::make_mut(&mut self.sources).retain(|record| record.id != *source_id);
                            }
                        }
                        _ => {}
                    }
                    // Even a failure can follow a durable intent or a committed
                    // phase: never assume rollback, and re-read authoritative
                    // metadata instead of restoring a pre-delete view.
                    self.invalidate_evidence();
                    self.sources = Arc::default();
                    self.jobs.clear();
                    self.latest_techniques = None;
                    self.analysis_busy = false;
                    self.analysis_open = false;
                    self.clear_analysis_secrets();
                    if let Some(case_id) = self.active_id() {
                        self.dispatch(Command::OpenCase(case_id));
                        self.refresh_files(None);
                        self.refresh_artifacts(None);
                        self.sync_artifact_facets_scope();
                    }
                    self.dispatch(Command::ListCases);
                    match result {
                        Ok(()) => {
                            self.notice = Some("Application-owned case workspace data deleted. Original evidence files were not removed.".into());
                        }
                        Err(error) => {
                            self.error = Some(format!("Deletion did not complete successfully: {error}. Cleanup may already have started or committed; do not assume rollback. Refresh or retry this same deletion if a pending cleanup remains."));
                        }
                    }
                },
                Event::Techniques(techniques) => self.techniques = techniques,
                Event::Navigation(scope,generation,result) => self.apply_navigation(scope,generation,result),
                Event::QuickResults { case_id, search, request_id, result }
                    if self.quick_loading && self.quick_request_id == request_id
                        && self.active_case.as_deref() == Some(&case_id) && self.quick_query.trim() == search => {
                    self.quick_loading = false;
                    match result {
                        Ok(results) => {
                            if results.0.total == 0 { self.quick_tab = ResultsTab::Artifacts; }
                            if results.1.total == 0 { self.quick_tab = ResultsTab::Files; }
                            self.quick_results = Some(results);
                            self.quick_error = None;
                        }
                        Err(error) => { self.quick_results = None; self.quick_error = Some(error); }
                    }
                }
                Event::Exported(result) => match result {
                    Ok(()) => self.notice = Some("Case package saved. Declared account-secret fields were redacted; other sensitive artifact values may remain. Original evidence bytes were excluded.".into()),
                    Err(error) => self.error = Some(error),
                },
                Event::Imported(result) => match result {
                    Ok(imported) => {
                        let id = imported.case.id.clone();
                        self.notice = Some(format!("Case imported: {} indexed files, {} artifacts. Original evidence is detached. {}",
                            imported.file_count, imported.artifact_count, imported.warnings.join(" ")));
                        self.dispatch(Command::ListCases);
                        self.open_case(id);
                    }
                    Err(error) => self.error = Some(error),
                },
                Event::SourceCreated { case_id, result }
                    if self.active_case.as_deref() == Some(&case_id) =>
                {
                    match result {
                        Ok(source) => {
                            if source.kind == "memory-dump" {
                                self.pending_filesystems.insert((case_id.clone(), source.id));
                            }
                            self.new_source = false;
                            self.source_picker.reset();
                            self.source_path.clear();
                            self.source_name.clear();
                            self.clear_source_bitlocker();
                            self.custom_techniques = false;
                            self.selected_techniques.clear();
                            self.dispatch(Command::OpenCase(case_id));
                        }
                        Err(error) => self.error = Some(error),
                    }
                }
                Event::BitlockerSourceProbed { path, result }
                    if self.new_source && self.source_kind == "disk-image"
                        && self.source_path.trim() == path =>
                {
                    self.source_bitlocker_loading = false;
                    match result {
                        Ok(probe) => {
                            self.source_bitlocker_probe_path = path;
                            self.source_bitlocker_selected_volume = probe
                                .volumes
                                .iter()
                                .find(|volume| volume.allocated)
                                .or_else(|| probe.volumes.first())
                                .map(|volume| volume.object_id.clone());
                            self.source_bitlocker_error = (!probe.available).then(|| {
                                "The installed read-only image bridge cannot unlock BitLocker recovery-password volumes.".into()
                            });
                            self.source_bitlocker_probe = Some(probe);
                        }
                        Err(error) => {
                            self.source_bitlocker_probe = None;
                            self.source_bitlocker_probe_path.zeroize();
                            self.source_bitlocker_selected_volume = None;
                            self.source_bitlocker_error = Some(error);
                        }
                    }
                }
                Event::KeychainSecretCandidates {
                    case_id,
                    source_id,
                    request_id,
                    result,
                } if self.analysis_open
                    && self.active_case.as_deref() == Some(&case_id)
                    && self.analysis_source.as_deref() == Some(&source_id)
                    && self.analysis_keychain_candidates_request_id == request_id =>
                {
                    self.analysis_keychain_candidates_loading = false;
                    match result {
                        Ok(candidates) => {
                            self.analysis_keychain_candidates = candidates;
                            if self.analysis_chromium_secret_reference.as_ref().is_some_and(|id| {
                                !self.analysis_keychain_candidates.iter().any(|candidate| {
                                    candidate.artifact_id == *id && candidate.chromium_eligible
                                })
                            }) {
                                self.analysis_chromium_secret_reference = None;
                            }
                            if self.analysis_electron_secret_reference.as_ref().is_some_and(|id| {
                                !self.analysis_keychain_candidates.iter().any(|candidate| {
                                    candidate.artifact_id == *id && candidate.electron_eligible
                                })
                            }) {
                                self.analysis_electron_secret_reference = None;
                            }
                            self.analysis_keychain_candidates_error = None;
                        }
                        Err(error) => {
                            self.analysis_keychain_candidates.clear();
                            self.analysis_keychain_candidates_error = Some(error);
                        }
                    }
                }
                Event::AnalysisStarted { case_id, result } => {
                    self.analysis_busy = false;
                    if self.active_case.as_deref() == Some(&case_id) {
                        match result {
                            Ok(run) => {
                                if self.sources.iter().any(|s| s.id == run.job.data_source_id && s.kind == "memory-dump") {
                                    self.pending_filesystems.insert((case_id.clone(), run.job.data_source_id.clone()));
                                }
                                self.notice = Some(format!("Analysis queued: {} technique runs. Job {}", run.technique_runs.len(), run.job.id));
                                self.dispatch(Command::OpenCase(case_id));
                            }
                            Err(error) => self.error = Some(error),
                        }
                    }
                }
                Event::AnalysisCancelled { case_id, result } => {
                    self.analysis_busy = false;
                    if self.active_case.as_deref() == Some(&case_id) {
                        match result {
                            Ok(action) => {
                                self.notice = Some(format!("Cancellation requested or job already terminal: {}. Refresh to confirm final status.", action.job.id));
                                self.dispatch(Command::OpenCase(case_id));
                            }
                            Err(error) => self.error = Some(error),
                        }
                    }
                }
                Event::TechniqueAction {
                    case_id,
                    message,
                    result,
                } => {
                    self.analysis_busy = false;
                    if self.active_case.as_deref() == Some(&case_id) {
                        match result {
                            Ok(_) => {
                                self.notice = Some(message.into());
                                self.dispatch(Command::OpenCase(case_id));
                            }
                            Err(error) => self.error = Some(error),
                        }
                    }
                }
                Event::AnalysisRetried { case_id, result } => {
                    self.analysis_busy = false;
                    if self.active_case.as_deref() == Some(&case_id) {
                        match result {
                            Ok(run) => {
                                if self.sources.iter().any(|s| s.id == run.job.data_source_id && s.kind == "memory-dump") {
                                    self.pending_filesystems.insert((case_id.clone(), run.job.data_source_id.clone()));
                                }
                                self.notice = Some(format!("Analysis retry queued as a new job: {}", run.job.id));
                                self.dispatch(Command::OpenCase(case_id));
                            }
                            Err(error) => self.error = Some(error),
                        }
                    }
                }
                Event::CaseUpdated { case_id, result } => match result {
                    Ok(updated) => {
                        if let Some(existing) = self.cases.iter_mut().find(|case| case.id == case_id) {
                            *existing = updated.clone();
                        }
                        if self.active_case.as_deref() == Some(&case_id) {
                            self.edit_case = None;
                            self.notice = Some(format!("Case updated: {} ({})", updated.name, updated.status));
                        }
                        self.dispatch(Command::ListCases);
                    }
                    Err(error) if self.active_case.as_deref() == Some(&case_id) => {
                        self.error = Some(error);
                    }
                    Err(_) => {}
                },
                Event::Created(result) => match result {
                    Ok(case) => {
                        let id = case.id.clone();
                        self.new_case = false;
                        self.new_name.clear();
                        self.new_number.clear();
                        self.new_description.clear();
                        self.dispatch(Command::ListCases);
                        self.open_case(id);
                    }
                    Err(error) => self.error = Some(error),
                },
                Event::Progress(request, result) => self.progress_view.apply(request, result),
                Event::Opened {
                    case_id,
                    request_id,
                    sources,
                    jobs,
                    coverage,
                } if self.active_case.as_deref() == Some(&case_id)
                    && self.open_case_request_id == request_id => {
                    if self.preferences_loading {
                        // The load reply is fenced by case and generation. A
                        // second fresh OpenCase follows its application.
                        if let Err(error) = sources { self.error = Some(error); }
                        if let Err(error) = jobs { self.error = Some(error); }
                        continue;
                    }
                    let jobs_active_after = jobs.as_ref().is_ok_and(|list| {
                        list.iter()
                            .any(|job| matches!(job.status.as_str(), "queued" | "running"))
                    });
                    match sources {
                        Ok(sources) => {
                            let initial_open = !self.sources_verified;
                            let source_matches = |reference: &SourceRef| {
                                case_preferences::source_is_current(reference, &case_id,
                                    sources.iter().map(|source| {
                                        (source.case_id.as_str(), source.id.as_str(), source.created_at.as_str())
                                    }))
                            };
                            let restored_scope_is_stale = self.pending_source_scope.take()
                                .as_ref().is_some_and(|reference| !source_matches(reference));
                            let source_identity_changed = source_identities_changed(&self.sources, &sources);
                            let previously_selected_source_changed = self.selected_file.as_ref()
                                .and_then(|id| self.files.iter().find(|file| &file.id == id))
                                .is_some_and(|file| !self.sources.iter().find(|source| source.id == file.data_source_id)
                                    .is_some_and(|source| source_matches(&SourceRef {
                                        id: source.id.clone(), created_at: source.created_at.clone(),
                                        updated_at: source.updated_at.clone(),
                                    }) && sources.iter().any(|current| current.id == source.id
                                        && current.updated_at == source.updated_at)))
                                || self.selected_artifact.as_ref()
                                    .and_then(|id| self.artifacts.iter().find(|artifact| &artifact.id == id))
                                    .is_some_and(|artifact| !self.sources.iter().find(|source| source.id == artifact.data_source_id)
                                        .is_some_and(|source| source_matches(&SourceRef {
                                            id: source.id.clone(), created_at: source.created_at.clone(),
                                            updated_at: source.updated_at.clone(),
                                        }) && sources.iter().any(|current| current.id == source.id
                                            && current.updated_at == source.updated_at)));
                            if previously_selected_source_changed {
                                self.selected_file = None;
                                self.selected_artifact = None;
                                self.pending_file = None;
                                self.pending_artifact = None;
                                self.invalidate_content();
                            }
                            self.explorer_resume_source = self.explorer_resume_source.take().filter(|id| {
                                self.pending_explorer_source.take().as_ref()
                                    .is_some_and(|reference| reference.id == *id && source_matches(reference))
                            });
                            if restored_scope_is_stale {
                                self.pending_file = None;
                                self.pending_artifact = None;
                            }
                            if self.sources.len() != sources.len()
                                || self.sources.iter().zip(&sources).any(|(old, current)| {
                                    old.id != current.id || old.status != current.status
                                        || old.updated_at != current.updated_at
                                        || old.file_count != current.file_count
                                        || old.artifact_count != current.artifact_count
                                })
                            {
                                self.invalidate_preview();
                            }
                            let scope_invalid = restored_scope_is_stale || self.source_filter.as_ref().is_some_and(|filter| {
                                !sources.iter().any(|source| source.case_id == case_id && &source.id == filter)
                                || self.sources.iter().any(|previous| previous.id == *filter && !source_matches(&SourceRef {
                                    id: previous.id.clone(), created_at: previous.created_at.clone(),
                                    updated_at: previous.updated_at.clone(),
                                }))
                            });
                            if scope_invalid {
                                self.web_artifact_tree_view.clear();
                                self.browser_file_scope = None;
                                self.browser_artifact_scope = None;
                                self.source_filter = None;
                                self.pending_file = None;
                                self.pending_artifact = None;
                                self.selected_file = None;
                                self.selected_artifact = None;
                                self.invalidate_content();
                                self.os_accounts_view.clear();
                                self.clear_source_summary();
                                self.file_history.clear();
                                self.artifact_history.clear();
                            }
                            if self.explorer.source_id().is_some_and(|id| {
                                !sources.iter().any(|source| source.case_id == case_id && source.id == id)
                                    || self.sources.iter().any(|previous| previous.id == id && !source_matches(&SourceRef {
                                        id: previous.id.clone(), created_at: previous.created_at.clone(),
                                        updated_at: previous.updated_at.clone(),
                                    }))
                            }) {
                                self.explorer.select_source("");
                            }
                            if let Some(saved_source) = self.explorer_resume_source.take()
                                && self.explorer.source_id().is_none()
                                && sources.iter().any(|source| source.id == saved_source)
                            {
                                if let Some(request) = self.explorer.select_source(saved_source) {
                                    self.dispatch_explorer(request);
                                }
                            }
                            if self.summary_source.as_ref().is_some_and(|source_id| {
                                !sources.iter().any(|source| &source.id == source_id)
                            }) {
                                self.clear_source_summary();
                            }
                            let changed_summary = self.summary_source.as_deref().is_some_and(|id| {
                                match (
                                    self.sources.iter().find(|source| source.id == id),
                                    sources.iter().find(|source| source.id == id),
                                ) {
                                    (Some(previous), Some(current)) => {
                                        previous.updated_at != current.updated_at
                                            || previous.status != current.status
                                            || previous.file_count != current.file_count
                                            || previous.artifact_count != current.artifact_count
                                    }
                                    (None, Some(_)) => true,
                                    _ => false,
                                }
                            });
                            let facet_counts_changed = self.sources.len() != sources.len()
                                || self.sources.iter().zip(&sources).any(|(previous, current)| {
                                    previous.id != current.id
                                        || previous.artifact_count != current.artifact_count
                                        || previous.status != current.status
                                        || previous.updated_at != current.updated_at
                                });
                            let web_counts_changed = facet_counts_changed || self.sources.iter()
                                .zip(&sources).any(|(previous, current)|
                                    previous.file_count != current.file_count);
                            // A source can be deleted and recreated with the same ID,
                            // or revised without changing the case-wide ID catalog.
                            // Neither an old page nor an in-flight Files selection
                            // may cross the freshly loaded source metadata boundary.
                            let deleted_catalog_changed = source_identity_changed
                                || self.sources.iter().zip(&sources).any(|(old, new)|
                                    old.updated_at != new.updated_at || old.status != new.status);
                            if !geo_catalog_matches(&self.geo_catalog, &sources, &case_id) {
                                self.geolocation_view.clear();
                                self.geo_catalog.clear();
                                self.geo_navigation = None;
                            }
                            if initial_open || scope_invalid || deleted_catalog_changed || web_counts_changed {
                                self.registry_view.clear();
                                if self.registry_file_only { self.refresh_files(None); }
                            }
                            let navigation_invalidated = deleted_catalog_changed
                                && self.pending_deleted_file.take().is_some();
                            if deleted_catalog_changed {
                                self.deleted_files_view.clear();
                            }
                            if navigation_invalidated {
                                self.file_request_id = self.file_request_id.wrapping_add(1);
                                self.files_loading = false;
                                self.files.clear();
                                self.selected_file = None;
                                self.file_next = None;
                                self.file_total = 0;
                                self.file_history.clear();
                                self.file_cursor = None;
                                self.file_page = 1;
                                self.file_page_size = 100;
                            }
                            retain_current_folders(&mut self.folders, &self.sources, &sources);
                            self.sources = Arc::new(sources);
                            self.sources_verified = true;
                            self.sources_error = None;
                            self.pending_open_case_retry = None;
                            if source_identity_changed {
                                self.progress_view.clear();
                                self.web_artifact_tree_view.clear();
                                self.browser_file_scope = None;
                                self.browser_artifact_scope = None;
                            }
                            if initial_open || scope_invalid || source_identity_changed {
                                self.refresh_files(None);
                                self.refresh_artifacts(None);
                                self.sync_artifact_facets_scope();
                            } else {
                                // While analysis jobs are actively running, avoid firing
                                // a full wave of heavy DuckDB queries on every 2s job poll;
                                // the throttled LIVE_DUCKDB_REFRESH_INTERVAL handles live
                                // table/facet updates, and completion refreshes immediately.
                                if navigation_invalidated && self.tab == ResultsTab::Files {
                                    self.refresh_files(None);
                                } else if !jobs_active_after
                                    && web_counts_changed
                                    && self.file_cursor.is_none()
                                    && !self.registry_file_only
                                    && self.pending_deleted_file.is_none()
                                {
                                    self.query_files(None, true);
                                }
                                if !jobs_active_after
                                    && facet_counts_changed
                                    && self.artifact_cursor.is_none()
                                {
                                    self.query_artifacts(None, true);
                                }
                            }
                            if (self.tab == ResultsTab::Browser || self.web_artifact_tree_view.scope().is_some()) &&
                                (initial_open || scope_invalid || source_identity_changed || (!jobs_active_after && web_counts_changed)) {
                                self.refresh_web_artifact_tree();
                            }
                            if self.tab == ResultsTab::Geolocation {
                                self.sync_geolocation_scope();
                            }
                            if self.tab == ResultsTab::DeletedFiles
                                && (initial_open || scope_invalid || deleted_catalog_changed || (!jobs_active_after && web_counts_changed))
                            {
                                self.sync_deleted_files_scope();
                                if !deleted_catalog_changed && !initial_open && !scope_invalid {
                                    if let Some(request) = self.deleted_files_view.refresh() {
                                        self.dispatch_deleted_files(request);
                                    }
                                }
                            }
                            if !jobs_active_after && facet_counts_changed {
                                self.refresh_artifact_facets();
                            }
                            if !jobs_active_after
                                && changed_summary
                                && self.summary_source == self.source_filter
                                && let Some(source_id) = self.summary_source.clone()
                            {
                                self.request_source_summary(source_id);
                            }
                        }
                        Err(e) => {
                            self.sources_verified = false;
                            self.sources_error = Some(e.clone());
                            self.registry_view.clear();
                            self.web_artifact_tree_view.clear();
                            self.deleted_files_view.clear();
                            self.pending_deleted_file = None;
                            self.geolocation_view.clear();
                            self.geo_catalog.clear();
                            self.geo_navigation = None;
                            self.browser_file_scope = None;
                            self.browser_artifact_scope = None;
                            self.pending_file = None;
                            self.pending_artifact = None;
                            self.selected_file = None;
                            self.selected_artifact = None;
                            self.invalidate_content();
                            self.error = Some(e);
                        }
                    }
                    self.latest_techniques = coverage.map_err(|e| self.error = Some(e)).ok();
                    match jobs {
                        Ok(jobs) => {
                            let active = |status: &str| matches!(status, "queued" | "running");
                            let finished = self.jobs.iter().any(|job| active(&job.status))
                                && !jobs.iter().any(|job| active(&job.status));
                            self.jobs = jobs;
                            if finished {
                                self.last_duckdb_poll = Instant::now();
                                self.refresh_navigation_index();
                                self.refresh_artifact_facets();
                                if self.tab == ResultsTab::Accounts { self.refresh_os_accounts(); }
                                if self.tab == ResultsTab::Files { self.query_files(self.file_cursor.clone(), true); }
                                if self.tab == ResultsTab::Artifacts { self.query_artifacts(self.artifact_cursor.clone(), true); }
                                if self.tab == ResultsTab::Browser || self.web_artifact_tree_view.scope().is_some() {
                                    self.refresh_web_artifact_tree();
                                }
                                if self.tab == ResultsTab::Summary
                                    && !self.summary_loading
                                    && let Some(source_id) = self.summary_source.clone()
                                    && self.source_filter.as_deref() == Some(&source_id)
                                {
                                    self.request_source_summary(source_id);
                                }
                            }
                        },
                        Err(e) => self.error = Some(e),
                    }
                }
                Event::Registry(request, reply) => self.apply_registry(request, reply),
                Event::RegistryExported(result) => match result {
                    Ok(count) => self.notice = Some(format!("Saved the current Registry value page ({count} restricted values redacted).")),
                    Err(error) => self.error = Some(error),
                },
                Event::Explorer { request, page } if request.sidebar => {
                    let lookup: (&str, Option<&str>) =
                        (&request.source_id, request.parent_id.as_deref());
                    if let Some(folder) = self
                        .folders
                        .get_mut(&lookup as &dyn directory_tree::FolderKeyRef)
                    {
                        match page {
                            Ok(page)=>{folder.apply_page(&request,page);}
                            Err(err)=>{folder.apply_error(&request,err);}
                        }
                    }
                }
                Event::Explorer { request, page } => {
                    match page {
                        Ok(page) => { self.explorer.apply_page(&request, page); }
                        Err(error) => { self.explorer.apply_error(&request, error); }
                    }
                    if self.tab == ResultsTab::Explorer
                        && self.preview_request.as_ref().is_some_and(|request| !self.selected_preview_matches(request))
                    {
                        self.invalidate_preview();
                    }
                }
                Event::SourceSummary { case_id, source_id, request_id, snapshot }
                    if self.active_case.as_deref() == Some(&case_id)
                        && self.summary_source.as_deref() == Some(&source_id)
                        && self.source_filter.as_deref() == Some(&source_id)
                        && self.summary_request_id == request_id =>
                {
                    self.summary_loading = false;
                    match snapshot {
                        Ok(snapshot) if snapshot.identity.case_id == case_id && snapshot.identity.id == source_id => {
                            match snapshot.validate() {
                                Ok(()) => {
                                    self.summary_snapshot = Some(snapshot);
                                    self.summary_error = None;
                                }
                                Err(error) => {
                                    self.summary_error = Some(format!("Invalid source summary: {error}"));
                                }
                            }
                        }
                        Ok(_) => self.summary_error = Some("Source summary identity changed during loading".into()),
                        Err(error) => self.summary_error = Some(error),
                    }
                }
                Event::DeletedFiles { request, page } => {
                    if !self.sources_verified || self.preferences_loading || self.deletion_pending.is_some()
                        || self.active_case.as_deref() != Some(&request.case_id)
                        || self.source_filter != request.source_id
                        || !same_source_catalog(&request.source_ids, &self.sources, &request.case_id)
                    {
                        continue;
                    }
                    match page {
                        Ok(page) => { self.deleted_files_view.apply_page(&request, page); }
                        Err(error) => { self.deleted_files_view.apply_error(&request, error); }
                    }
                }
                Event::Geolocation { request, catalog, page } => {
                    if self.tab != ResultsTab::Geolocation || !self.sources_verified || self.preferences_loading
                        || self.deletion_pending.is_some() || self.active_case.as_deref() != Some(&request.case_id)
                        || self.source_filter != request.source_id || self.geo_catalog != catalog
                        || !geo_catalog_matches(&catalog, &self.sources, &request.case_id)
                    { continue; }
                    match page {
                        Ok(page) => {
                            if let Some(next) = self.geolocation_view.apply_page(&request, page) {
                                self.dispatch_geolocation(next);
                            }
                        }
                        Err(error) => { self.geolocation_view.apply_error(&request, error); }
                    }
                }
                Event::GeoNavigate { request, result } => {
                    if self.tab != ResultsTab::Geolocation || !self.sources_verified || self.preferences_loading
                        || self.deletion_pending.is_some() || self.active_case.as_deref() != Some(&request.selection.case_id)
                        || self.geo_catalog != request.catalog
                        || !geo_catalog_matches(&request.catalog, &self.sources, &request.selection.case_id)
                        || self.geolocation_view.scope() != Some((request.selection.case_id.as_str(), self.source_filter.as_deref()))
                        || self.geo_navigation.as_ref().is_none_or(|pending|
                            pending.generation != request.generation || pending.selection != request.selection)
                    { continue; }
                    self.geo_navigation = None;
                    match result {
                        Ok(found) => {
                            self.source_filter = Some(request.selection.source_id.clone());
                            self.search_text.clear();
                            self.applied_search.clear();
                            self.artifact_type_input = "geo.location".into();
                            self.applied_artifact_type = "geo.location".into();
                            self.options.high_entropy = false;
                            // Exact navigation uses 100-row pages; the next cursor must match.
                            self.options.artifact_rows = 100;
                            self.browser_artifact_scope = None;
                            self.artifact_facets_view.clear_selection();
                            self.artifact_sort_by = "timestamp".into();
                            self.artifact_desc = false;
                            self.artifact_request_id = self.artifact_request_id.wrapping_add(1);
                            self.artifacts_loading = false;
                            self.artifact_cursor = found.cursor;
                            self.artifact_history = CursorHistory(Arc::new(found.history));
                            self.artifact_total = found.page.total;
                            self.artifact_next = found.page.next_cursor;
                            self.artifacts = found.page.items.into();
                            self.selected_artifact = Some(request.selection.artifact_id);
                            self.selected_file = None;
                            self.pending_artifact = None;
                            self.invalidate_hex_search();
                            self.invalidate_content();
                            self.geolocation_view.clear();
                            self.geo_catalog.clear();
                            self.tab = ResultsTab::Artifacts;
                            self.file_history.clear();
                            self.refresh_files(None);
                            self.sync_artifact_facets_scope();
                        }
                        Err(error) => { self.error = Some(error); }
                    }
                }
                Event::Files { case_id, request_id, page } if self.active_case.as_deref() == Some(&case_id) && self.file_request_id == request_id => {
                    self.files_loading = false;
                    self.background_files = None;
                    match page {
                        Ok(page) => {
                            let selected_from_deleted = self.pending_deleted_file.take()
                                .filter(|(_, expected_id)| *expected_id == request_id);
                            if let Some((selection, _)) = &selected_from_deleted {
                                if !deleted_navigation_page_matches(selection, &page,
                                    self.active_case.as_deref(), self.source_filter.as_deref(),
                                    self.sources_verified, &self.sources)
                                {
                                    self.error = Some("Deleted-file destination changed or is no longer on this page; refresh from the start.".into());
                                    self.selected_file = None;
                                    continue;
                                }
                            }
                            self.files = page.items;
                            if self.tab == ResultsTab::Files
                                && self.preview_request.as_ref().is_some_and(|request| !self.selected_preview_matches(request))
                            {
                                self.invalidate_preview();
                            }
                            if self.selected_file.is_some() && !self
                                .files
                                .iter()
                                .any(|file| Some(&file.id) == self.selected_file.as_ref())
                            {
                                if self.tab == ResultsTab::Files {
                                    self.invalidate_hex_search();
                                    self.invalidate_content();
                                }
                                self.selected_file = None;
                            }
                            self.file_total = page.total;
                            self.file_next = page.next_cursor;
                            if let Some((selection, _)) = selected_from_deleted {
                                if self.tab == ResultsTab::Files {
                                    self.select_files_row(selection.file_id);
                                }
                            } else if let Some(selection) = self.pending_file.take() {
                                if self.tab == ResultsTab::Files && self.selection_on_current_page(&selection, true) {
                                    self.selected_file = Some(selection.id);
                                }
                            }
                        }
                        Err(e) => {
                            self.pending_deleted_file = None;
                            self.pending_file = None;
                            self.error = Some(e);
                        },
                    }
                }
                Event::Artifacts { case_id, request_id, page }
                    if self.active_case.as_deref() == Some(&case_id) && self.artifact_request_id == request_id =>
                {
                    self.artifacts_loading = false;
                    self.background_artifacts = None;
                    match page {
                        Ok(page) => {
                            self.artifacts = page.items.into();
                            self.artifact_total = page.total;
                            self.artifact_next = page.next_cursor;
                            if self.selected_artifact.as_ref().is_some_and(|id| {
                                !self.artifacts.iter().any(|artifact| &artifact.id == id && artifact.case_id == case_id)
                            }) {
                                self.selected_artifact = None;
                            }
                            if let Some(selection) = self.pending_artifact.take() {
                                if self.tab == ResultsTab::Artifacts && self.selection_on_current_page(&selection, false) {
                                    self.selected_artifact = Some(selection.id);
                                }
                            }
                            // Only clear an active reveal if the selected artifact
                            // disappeared or changed identity; never auto-recensor
                            // on a background live-poll refresh of the same row.
                            self.sync_artifact_reveal_selection();
                        }
                        Err(e) => {
                            self.pending_artifact = None;
                            self.error = Some(e);
                        },
                    }
                }
                Event::ArtifactSecretReveal { request, result } => {
                    self.sync_artifact_reveal_selection();
                    self.artifact_reveal.apply(&request, result);
                    if let Some(text) = self.artifact_reveal.take_pending_clipboard() {
                        ctx.copy_text(text);
                    }
                }
                Event::ArtifactFacets { request, result } => {
                    if self.active_case.as_deref() != Some(&request.case_id)
                        || self.source_filter != request.source_id
                    {
                        continue;
                    }
                    match result {
                        Ok(response) => {
                            let changed = self.artifact_facets_view.response().is_none_or(|prior| prior.watermark != response.watermark);
                            if self.artifact_facets_view.apply_response(&request, response) && changed {
                                self.refresh_navigation_index();
                            }
                        }
                        Err(error) => {
                            self.artifact_facets_view.apply_error(&request, error);
                        }
                    }
                }
                Event::WebArtifactTree { request, result } => {
                    if !self.sources_verified || self.deletion_pending.is_some()
                        || self.active_case.as_deref() != Some(&request.case_id)
                        || self.source_filter != request.source_id
                    {
                        continue;
                    }
                    let current_ids: std::collections::HashSet<_> = self.sources.iter()
                        .filter(|source| source.case_id == request.case_id)
                        .map(|source| source.id.as_str()).collect();
                    if current_ids.len() != request.source_ids.len() || request.source_ids.iter()
                        .any(|id| !current_ids.contains(id.as_str())) {
                        continue;
                    }
                    match result {
                        Ok(response) => { self.web_artifact_tree_view.apply_response(&request, response); }
                        Err(error) => { self.web_artifact_tree_view.apply_error(&request, error); }
                    }
                }
                Event::OsAccounts { request, result } => {
                    if self.active_case.as_deref() != Some(&request.case_id)
                        || self.source_filter != request.source_id
                    {
                        continue;
                    }
                    let followups = self.os_accounts_view.apply_reply(&request, result);
                    if let Some(text) = self.os_accounts_view.take_pending_clipboard() {
                        ctx.copy_text(text);
                    }
                    self.dispatch_os_accounts(followups);
                }
                Event::Cypher {
                    case_id,
                    source_id,
                    request_id,
                    result,
                } => {
                    if self.active_case.as_deref() != Some(case_id.as_str())
                        || self.source_filter != source_id
                    {
                        continue;
                    }
                    self.cypher_view.apply_result(request_id, result);
                }
                Event::Compare {
                    case_id,
                    request_id,
                    result,
                } => {
                    if self.active_case.as_deref() != Some(case_id.as_str()) {
                        continue;
                    }
                    self.compare_view.apply_result(request_id, result);
                }
                Event::Structured(file, id, result) if self.content_request_id == id && self.inspector_file_id() == Some(file.as_str()) => {
                    self.content_loading = false;
                    self.document = Some(result);
                }
                Event::Range {
                    case_id,
                    file_id,
                    request_id,
                    offset,
                    length,
                    result,
                } if self.active_case.as_deref() == Some(&case_id)
                    && self.inspector_file_id() == Some(file_id.as_str())
                    && self.content_request_id == request_id
                    && self.content_offset == offset
                    && self.content_requested_length == length
                    && bounded_inspector_window(self.effective_inspector(), self.max_content_bytes) == Some(length) =>
                {
                    self.content_loading = false;
                    match result {
                        Ok(content) if content.offset == offset
                            && content.bytes.len() as u64 <= length
                            && content.offset.checked_add(content.bytes.len() as u64).is_some_and(|end| end <= content.total) =>
                        {
                            self.hex_selection = None;
                            if self.inspector_tab == InspectorTab::Text {
                                let first = self.line_starts.iter().rev().find(|p| p.0 == offset).map_or(1, |p| p.1);
                                let lines = content.bytes.iter().filter(|&&b| b == b'\n').count();
                                self.line_starts.push_back((offset + content.bytes.len() as u64, first + lines));
                                if self.line_starts.len() > MAX_CONTENT_HISTORY + 2 { self.line_starts.pop_front(); }
                                self.content_text = Some(ContentTextCache::from_bytes(&content.bytes));
                            } else {
                                self.content_text = None;
                            }
                            self.content = Some(content);
                            self.content_error = None;
                        }
                        Ok(_) => {
                            self.content = None;
                            self.content_text = None;
                            self.content_error = Some("The native evidence reader returned an inconsistent byte range".into());
                        }
                        Err(error) => {
                            self.content = None;
                            self.content_text = None;
                            self.content_error = Some(error);
                        }
                    }
                }
                Event::MemoryInventory(request, result) => self.memory_explorer.apply(request, result),
                Event::FilesystemReady(case, result) => {
                    self.snapshot_busy = false;
                    if self.active_case.as_ref() == Some(&case) {
                        self.notice = Some(match result {
                            Ok(message) => message,
                            Err(error) => format!("Memory filesystem not added: {error}"),
                        });
                        self.dispatch(Command::OpenCase(case));
                    }
                }
                Event::MemorySnapshotReady(case, result) => {
                    self.snapshot_busy = false;
                    match result {
                        Ok(path) if self.active_case.as_ref() == Some(&case) && !self.new_source => {
                            self.source_path = path.to_string_lossy().into_owned();
                            self.source_kind = "directory".into();
                            self.source_name = "Memory metadata snapshot".into();
                            self.source_picker.reset();
                            self.custom_techniques = false;
                            self.selected_techniques.clear();
                            self.new_source = true;
                            self.notice = Some("Snapshot saved. Choose directory techniques and click Add source to index it.".into());
                        }
                        Ok(_) => self.notice = Some("Memory snapshot saved. Add the folder to the original case to index it.".into()),
                        Err(error) => { self.notice = None; self.error = Some(error); }
                    }
                }
                Event::Extracted(result) => {
                    self.extraction.busy = false;
                    self.extraction.result = Some(result);
                }
                Event::EditorOpened(case,result) if self.active_case.as_ref()==Some(&case) => match result {
                    Ok(())=>self.notice=Some("Opened a temporary read-only copy in the editor".into()),
                    Err(err)=>self.error=Some(err),
                },
                Event::Mail(g,id,result) => {
                    if self.reader.key.as_ref()==Some(&(g,id)) && g==self.artifact_request_id { self.reader.result=Some(result); }
                }
                Event::InlineFile(request, result) => self.receive_inline_file(request, result),
                Event::SourceFile(g, id, result) => {
                    if g == self.artifact_request_id
                        && self.tab == ResultsTab::Artifacts
                        && self.selected_artifact.as_ref() == Some(&id)
                    {
                        match result {
                            Ok(location)
                                if self.registry_scope_valid(
                                    &location.file.case_id,
                                    Some(&location.file.data_source_id),
                                ) && self.artifacts.iter().any(|r| {
                                    r.id == id
                                        && r.file_id.as_ref() == Some(&location.file.id)
                                        && artifact_allows_source_navigation(r)
                                }) =>
                            {
                                let preferred = file_tab(&location.file);
                                self.open_file_in_explorer(location, preferred);
                            }
                            Err(e) => self.error = Some(e),
                            _ => {}
                        }
                    }
                }
                Event::LocatedSourceFile(g, result) => {
                    if g == self.file_request_id {
                        match result {
                            Ok(location)
                                if self.registry_scope_valid(
                                    &location.file.case_id,
                                    Some(&location.file.data_source_id),
                                ) =>
                            {
                                let preferred = file_tab(&location.file);
                                self.open_file_in_explorer(location, preferred);
                            }
                            Err(e) => self.error = Some(e),
                            _ => {}
                        }
                    }
                }
                Event::Favicon(ticket, result) => {
                    self.sync_favicon_selection();
                    self.favicon_view.finish(ctx, ticket, result);
                }
                Event::Lab(request, result) => self.lab.receive(request, result),
                Event::Snapshots(request, result) => self.snapshots.receive(request, result),
                Event::Biography(request, result) => self.biography.receive(request, result),
                Event::Links(request, result) => self.links.receive(request, result),
                Event::Investigation(request, result) => self.investigation.receive(request, result),
                Event::Sessions(request, result) => self.sessions.receive(request, result),
                Event::Gallery(request, result) => self.gallery.receive(request, result),
                Event::Preview { request, result }
                    if current_preview(
                        &request, self.preview_generation.load(Ordering::Acquire),
                        self.active_case.as_deref(), self.inspector_file_id(),
                        self.tab, self.inspector_tab,
                    ) && self.preview_request.as_ref() == Some(&request)
                        && self.selected_preview_matches(&request) =>
                {
                    self.preview_loading = false;
                    self.preview_error = None;
                    self.preview_texture = None;
                    self.preview_html = None;
                    self.preview_html_page = 0;
                    match result {
                        Ok(PreparedPreview::Image(image)) if prepared_image_is_bounded(&image) => {
                            // Only the bounded texture upload occurs on the GUI thread.
                            self.preview_texture = Some(ctx.load_texture(
                                format!("evidence-preview-{}-{}", request.file_id, request.generation),
                                image,
                                egui::TextureOptions::LINEAR,
                            ));
                        }
                        Ok(PreparedPreview::HtmlSource(source)) => self.preview_html = Some(source),
                        Ok(PreparedPreview::Media(clip)) => self.preview_media = Some(clip),
                        Ok(PreparedPreview::Image(_)) => self.preview_error = Some("Native preview texture dimensions were invalid".into()),
                        Err(error) => self.preview_error = Some(error),
                    }
                }
                Event::Strings { request, page }
                    if self.active_case.as_deref() == Some(request.case_id.as_str())
                        && self.inspector_file_id() == Some(request.file_id.as_str())
                        && self.inspector_tab == InspectorTab::Strings =>
                {
                    match page {
                        Ok(page) => { self.strings_view.apply_page(&request, page); }
                        Err(error) => { self.strings_view.apply_error(&request, error); }
                    }
                }
                Event::HexSearch { identity, update }
                    if current_hex_search(
                        &identity, self.hex_generation.load(Ordering::Acquire),
                        self.active_case.as_deref(), self.inspector_file_id(),
                        self.tab, self.effective_inspector(),
                    ) =>
                {
                    match update {
                        HexSearchUpdate::Progress { scanned, short_read } => {
                            self.hex_search_status = Some(if short_read {
                                format!("Short byte read; continuing from the next offset after {scanned} bytes…")
                            } else {
                                format!("Searched {scanned} bytes (at most 16 MiB per Find)…")
                            });
                        }
                        HexSearchUpdate::Found(found) => {
                            self.hex_search_loading = false;
                            let page_window = bounded_inspector_window(InspectorTab::Hex, self.max_content_bytes)
                                .unwrap_or(HEX_WINDOW_BYTES);
                            let page = match_page_offset(found, page_window);
                            self.content_history.clear();
                            let loading = self.request_content(page);
                            self.hex_search_match = Some(found);
                            self.hex_scroll_target = Some(found.start);
                            self.hex_search_status = Some(format!(
                                "Found byte pattern at 0x{:016x}–0x{:016x}; {} bounded byte page at offset {page}.{}",
                                found.start, found.end,
                                if loading { "loading" } else { "could not load" },
                                if found.end - page >= page_window { " Match extends beyond this configured page cap." } else { "" },
                            ));
                        }
                        HexSearchUpdate::NoMatch { scanned, reason, saw_short_read } => {
                            self.hex_search_loading = false;
                            let detail = match reason {
                                HexSearchStop::FileEnd => "before the end of the file",
                                HexSearchStop::Bounded => "within the 16 MiB search limit; remaining file bytes were not searched",
                                HexSearchStop::OffsetCeiling => "before the u64 offset limit; remaining bytes cannot be addressed",
                                HexSearchStop::EarlyEmptyRead => "before an unexpectedly empty read; file-end was not established",
                            };
                            self.hex_search_status = Some(format!(
                                "No match in {scanned} searched bytes {detail}.{}",
                                if saw_short_read { " One or more short reads were continued." } else { "" },
                            ));
                        }
                        HexSearchUpdate::Error(error) => {
                            self.hex_search_loading = false;
                            self.hex_search_status = Some(format!("Byte search stopped: {error}"));
                        }
                    }
                }
                _ => {} // Results from a case/file that is no longer selected are discarded.
            }
        }
        if disconnected && self.deletion_pending.take().is_some() {
            self.deletion_target = None;
            self.deletion_confirmation.clear();
            self.online = false;
            self.worker_failed = true;
            self.forget_active_case();
            self.cases.clear();
            self.error = Some("The native worker stopped before confirming deletion. Cleanup state is unknown; restart the application to resume pending cleanup. Do not assume rollback.".into());
        }
    }

    fn database_icon(color: Color32) -> egui::Atom<'static> {
        egui::Atom::paint([14.0, 14.0], move |ui, args| {
            let center = args.rect.center();
            let stroke = egui::Stroke::new(1.1, color);
            for x in [-5.0, 5.0] {
                ui.painter().line_segment(
                    [center + egui::vec2(x, -4.0), center + egui::vec2(x, 4.0)],
                    stroke,
                );
            }
            for y in [-4.0, 0.0, 4.0] {
                let row = center + egui::vec2(0.0, y);
                ui.painter().add(egui::Shape::ellipse_stroke(
                    row,
                    egui::vec2(5.0, 2.0),
                    stroke,
                ));
            }
        })
    }

    fn toolbar_brand(ui: &mut egui::Ui, icon_only: bool) {
        let id = egui::Id::unique("martyrdom-brand-icon");
        let logo = ui
            .ctx()
            .data(|d| d.get_temp::<egui::TextureHandle>(id))
            .or_else(|| {
                let png = include_bytes!("../assets/martyrdom-icon.png");
                let pixels = image::load_from_memory(png).ok()?.to_rgba8();
                let size = [pixels.width() as usize, pixels.height() as usize];
                let image = egui::ColorImage::from_rgba_unmultiplied(size, &pixels);
                let texture =
                    ui.ctx()
                        .load_texture("Martyrdom", image, egui::TextureOptions::LINEAR);
                ui.ctx().data_mut(|d| d.insert_temp(id, texture.clone()));
                Some(texture)
            });
        if let Some(logo) = logo {
            ui.add(egui::Image::new((logo.id(), egui::Vec2::splat(28.0))).corner_radius(3));
        }
        if !icon_only {
            ui.label(RichText::new("Martyrdom").size(14.0).strong());
        }
    }

    fn toolbar_cases(&mut self, ui: &mut egui::Ui, compact: bool) {
        let active = self
            .cases
            .iter()
            .find(|case| Some(&case.id) == self.active_case.as_ref());
        let title = active.map(case_name).unwrap_or_else(|| {
            match self.case_list_state() {
                CaseListState::Loading => "Loading cases…",
                CaseListState::Failed => "Cases unavailable",
                CaseListState::Ready => "Select case",
            }
            .to_owned()
        });
        let mut selected = self.active_id();
        ui.add_enabled_ui(self.online && !self.cases.is_empty(), |ui| {
            let width = if single_pane(ui.ctx().content_rect().width()) {
                84.
            } else if ui.ctx().content_rect().width() < 620. {
                105.
            } else if compact {
                140.0
            } else {
                218.0
            };
            ui.set_max_width(width);
            egui::ComboBox::from_id_salt("toolbar-case")
                .width(width)
                .truncate()
                .selected_text(RichText::new(&title).size(12.0).strong())
                .show_ui(ui, |ui| {
                    ui.set_width(if compact { 320.0 } else { 400.0 });
                    ui.spacing_mut().item_spacing.y = 2.;
                    for case in &self.cases {
                        let text = case_name(case);
                        let current = selected.as_ref() == Some(&case.id);
                        if ui
                            .add(
                                egui::Button::selectable(current, &text)
                                    .right_text(
                                        RichText::new(&case.status).small().color(theme::SECONDARY),
                                    )
                                    .min_size(egui::vec2(ui.available_width(), 30.))
                                    .truncate(),
                            )
                            .on_hover_text(&text)
                            .clicked()
                        {
                            selected = Some(case.id.clone());
                            ui.close();
                        }
                    }
                })
                .response
                .on_hover_text(&title);
        });
        if selected != self.active_case
            && let Some(id) = selected
        {
            self.open_case(id);
        }
        ui.menu_button("More", |ui| {
            ui.set_width(222.);
            let available = (ui.ctx().content_rect().height() - 76.).max(96.);
            ui.spacing_mut().scroll.dormant_handle_opacity = 0.85;
            egui::ScrollArea::vertical()
                .id_salt("case-tool-menu")
                .max_height(available)
                .show(ui, |ui| self.case_tool_menu(ui));
        });
    }

    fn case_tool_menu(&mut self, ui: &mut egui::Ui) {
        if ui.button("Software updates…").clicked() {
            self.updates.open = true;
            ui.close();
        }
        if ui
            .add_enabled(self.online, egui::Button::new("ABI session"))
            .clicked()
        {
            self.abi_session.open = true;
            ui.close();
        }
        ui.separator();
        ui.spacing_mut().item_spacing.y = 2.;
        ui.spacing_mut().interact_size.y = 28.;
        let has_case = self.online && self.active_case.is_some();
        ui.label(
            RichText::new("Case tools")
                .small()
                .strong()
                .color(theme::ACCENT),
        );
        if ui
            .add_enabled(has_case, egui::Button::new("Memory explorer"))
            .clicked()
        {
            self.memory_explorer.open = true;
            if let Some(source) = &self.source_filter {
                self.memory_explorer.source.clone_from(source);
            }
            ui.close();
        }
        for (title, mode) in [("Browser downloads", evidence_links::Mode::Downloads), ("Cross-device correlation", evidence_links::Mode::Devices)] {
            if ui.add_enabled(has_case, egui::Button::new(title)).clicked() {
                self.links.mode = Some(mode);
                ui.close();
            }
        }
        if ui.add_enabled(has_case, egui::Button::new("Investigation techniques")).clicked() {
            self.investigation.open = true;
            ui.close();
        }
        if ui.add_enabled(has_case, egui::Button::new("Activity sessions")).clicked() {
            self.sessions.open = true;
            ui.close();
        }
        if ui
            .add_enabled(has_case, egui::Button::new("Advanced media gallery"))
            .clicked()
        {
            ui.close();
            self.gallery.open = true;
        }
        if ui
            .add_enabled(has_case, egui::Button::new("Snapshot comparison"))
            .clicked()
        {
            ui.close();
            self.snapshots.open = true;
        }
        if ui
            .add_enabled(has_case, egui::Button::new("Evidence coverage"))
            .clicked()
        {
            ui.close();
            self.coverage.open = true;
        }
        ui.separator();
        ui.label(
            RichText::new("Manage cases")
                .small()
                .strong()
                .color(theme::ACCENT),
        );
        if ui.ctx().content_rect().width() < 490.
            && ui
                .add_enabled(self.online, egui::Button::new("New case…"))
                .clicked()
        {
            ui.close();
            self.new_case = true;
        }
        if ui
            .add_enabled(has_case, egui::Button::new("Edit case…"))
            .clicked()
        {
            ui.close();
            self.edit_case = self
                .active_case
                .as_ref()
                .and_then(|id| self.cases.iter().find(|case| &case.id == id))
                .cloned();
            if self.edit_case.is_none() {
                self.error =
                    Some("Case metadata has not loaded; refresh the case list first".into());
            }
        }
        if ui
            .add_enabled(self.online, egui::Button::new("Import case…"))
            .clicked()
        {
            ui.close();
            self.import_dialog = true;
        }
        if ui
            .add_enabled(has_case, egui::Button::new("Export case…"))
            .clicked()
        {
            ui.close();
            self.export_dialog = true;
        }
        if ui
            .add_enabled(self.online, egui::Button::new("Refresh"))
            .clicked()
        {
            ui.close();
            self.dispatch(Command::ListCases);
            if let Some(id) = self.active_id() {
                self.dispatch(Command::OpenCase(id));
            }
            self.file_history.clear();
            self.artifact_history.clear();
            self.invalidate_preview();
            self.refresh_files(None);
            self.refresh_artifacts(None);
            self.refresh_artifact_facets();
            if self.tab == ResultsTab::Accounts {
                self.refresh_os_accounts();
            }
            if self.tab == ResultsTab::Browser || self.web_artifact_tree_view.scope().is_some() {
                self.refresh_web_artifact_tree();
            }
            self.refresh_visible_strings();
            if let Some(source_id) = self.summary_source.clone()
                && self.source_filter.as_deref() == Some(&source_id)
            {
                self.request_source_summary(source_id);
            }
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        let unlocked = self.deletion_pending.is_none() && self.deletion_target.is_none();
        egui::Panel::top("toolbar")
            .exact_size(48.0)
            .frame(
                egui::Frame::new()
                    .fill(theme::SURFACE)
                    .inner_margin(egui::Margin::symmetric(10, 0)),
            )
            .show(ui, |ui| {
                if !unlocked {
                    ui.disable();
                }
                let compact = ui.available_width() < 995.0;
                let narrow = ui.available_width() < 740.;
                let tiny = ui.available_width() < 600.;
                ui.spacing_mut().item_spacing.x = if compact { 6.0 } else { 10.0 };
                ui.spacing_mut().interact_size.y = 30.0;
                ui.horizontal_centered(|ui| {
                    if single_pane(ui.ctx().content_rect().width()) && self.active_case.is_some() {
                        if ui
                            .add(egui::Button::selectable(self.compact_explorer, "Explorer"))
                            .on_hover_text("Toggle Case Explorer")
                            .clicked()
                        {
                            self.compact_explorer = !self.compact_explorer;
                        }
                    } else if ui.ctx().content_rect().width() >= 395. {
                        Self::toolbar_brand(ui, narrow);
                    }
                    if !compact {
                        ui.separator();
                        ui.label(
                            RichText::new("CASE")
                                .size(10.0)
                                .strong()
                                .color(theme::MUTED),
                        );
                    }
                    self.toolbar_cases(ui, compact);
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        let has_case = self.online && self.active_case.is_some();
                        let add_source = egui::Button::new((
                            Self::database_icon(Color32::WHITE),
                            RichText::new(if narrow {
                                "Add source"
                            } else {
                                "Add data source"
                            })
                            .strong()
                            .color(Color32::WHITE),
                        ))
                        .fill(theme::PRIMARY)
                        .min_size(egui::vec2(if narrow { 100. } else { 144. }, 32.0));
                        if ui
                            .add_enabled(has_case, add_source)
                            .on_hover_text("Add data source")
                            .clicked()
                        {
                            self.new_source = true;
                        }
                        let new_case = egui::Button::new(
                            RichText::new(if narrow { "New case" } else { "+  New case" }).strong(),
                        )
                        .min_size(egui::vec2(if narrow { 75. } else { 104. }, 32.0));
                        if ui.ctx().content_rect().width() >= 490.
                            && ui.add_enabled(self.online, new_case).clicked()
                        {
                            self.new_case = true;
                        }
                        let (state, dot) = if self.online {
                            ("Live", Color32::from_rgb(114, 189, 145))
                        } else if self.worker_failed {
                            ("Offline", Color32::from_rgb(224, 128, 134))
                        } else {
                            ("Opening…", Color32::from_rgb(219, 172, 100))
                        };
                        egui::Frame::new()
                            .fill(theme::SUBTLE)
                            .stroke((1.0, theme::BORDER))
                            .corner_radius(3)
                            .inner_margin(egui::Margin::symmetric(7, 5))
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if !tiny {
                                    ui.label(RichText::new(state).size(11.0).strong());
                                }
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::Vec2::splat(7.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(rect.center(), 3.5, dot);
                            })
                            .response
                            .on_hover_text(state);
                        let lens = egui::Atom::paint([14.0, 14.0], |ui, args| {
                            let center = args.rect.center() - egui::vec2(1.5, 1.5);
                            let stroke = egui::Stroke::new(1.3, theme::TEXT);
                            ui.painter().circle_stroke(center, 4.5, stroke);
                            ui.painter().line_segment(
                                [center + egui::Vec2::splat(3.0), args.rect.right_bottom()],
                                stroke,
                            );
                        });
                        let shortcut = if cfg!(target_os = "macos") {
                            "Cmd K"
                        } else {
                            "Ctrl K"
                        };
                        let mut search = if tiny {
                            egui::Button::new(lens).min_size(egui::vec2(32., 32.))
                        } else {
                            egui::Button::new((lens, RichText::new("Search").strong()))
                                .min_size(egui::vec2(if compact { 76.0 } else { 190.0 }, 32.0))
                        };
                        if !compact {
                            let mut hint = egui::text::LayoutJob::default();
                            hint.append(
                                shortcut,
                                0.,
                                egui::TextFormat::simple(
                                    egui::FontId::monospace(10.),
                                    theme::SECONDARY,
                                ),
                            );
                            search = search.right_text(hint);
                        }
                        if ui
                            .add_enabled(has_case, search)
                            .on_hover_ui(|ui| {
                                ui.label(format!(
                                    "Search all indexed files and artifacts in this case ({shortcut})"
                                ));
                            })
                            .clicked()
                        {
                            self.quick_open = true;
                            self.quick_just_opened = true;
                        }
                    });
                });
            });
        self.status_bar(ui, unlocked);
        self.analysis_dock(ui, unlocked);
    }

    fn analysis_dock(&mut self, ui: &mut egui::Ui, unlocked: bool) {
        let Some(case) = self.active_id() else {
            return;
        };
        if !self.online || !self.sources_verified || self.deletion_pending.is_some() {
            self.progress_view.clear();
            return;
        }
        let can_retry = self
            .cases
            .iter()
            .any(|c| c.id == case && c.status == "open");
        let can_delete_source = self.online && self.deletion_capabilities.delete_data_sources;
        let (request, action) = self.progress_view.dock(
            ui,
            &case,
            self.source_filter.as_deref(),
            &self.sources,
            &self.techniques,
            &self.jobs,
            self.latest_techniques.as_deref(),
            unlocked && !self.analysis_busy,
            can_retry,
            can_delete_source,
        );
        if let Some(request) = request
            && !self.dispatch(Command::Progress(request.clone()))
        {
            self.progress_view.apply(
                request,
                Err("Progress query not queued. Retry with Refresh.".into()),
            );
            ui.ctx().request_repaint();
        }
        if let Some(dock_action) = action {
            match dock_action {
                progress_view::DockAction::Command(command) => {
                    self.analysis_busy = self.dispatch(command);
                }
                progress_view::DockAction::DeleteSource {
                    case_id,
                    source_id,
                    name,
                } => {
                    self.ask_delete(DeletionTarget::Source {
                        case_id,
                        source_id,
                        name,
                    });
                }
            }
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui, unlocked: bool) {
        let entries = self
            .sources
            .iter()
            .map(|source| source.file_count)
            .sum::<u64>();
        let reset = egui::Panel::bottom("status-bar")
            .exact_size(26.0)
            .frame(egui::Frame::new().fill(theme::SUBTLE).inner_margin(egui::Margin::symmetric(8, 0)))
            .show(ui, |ui| {
                ui.spacing_mut().interact_size.y = 22.0;
                ui.spacing_mut().button_padding.y = 2.0;
                ui.horizontal_centered(|ui| {
                    ui.add(egui::Button::new((Self::database_icon(Color32::from_rgb(114, 189, 145)),
                        RichText::new(format!("{} in case", count_label(entries, "indexed entry"))).size(12.0).color(theme::MUTED)))
                        .sense(egui::Sense::hover()).frame(false));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled(unlocked && self.online && self.active_case.is_some()
                            && self.sources_verified && !self.preferences_loading,
                            egui::Button::new(RichText::new("Reset workspace").size(11.0).strong()))
                            .on_hover_text("Reset layout, filters, selections and navigation for this case. Evidence is unchanged.")
                            .clicked()
                    }).inner
                }).inner
            }).inner;
        if reset && let Some(case_id) = self.active_id() {
            // Panel dimensions are cached independently from the saved case options.
            for salt in [
                egui::Id::unique(("case-explorer", &self.active_case, false)),
                egui::Id::unique(("case-explorer", &self.active_case, true)),
                egui::Id::unique(("inspector", &self.active_case)),
                egui::Id::unique(("inspector-constrained", &self.active_case)),
            ] {
                let id = ui.make_persistent_id(salt);
                ui.ctx()
                    .data_mut(|data| data.remove::<egui::containers::panel::PanelState>(id));
            }
            self.options = WorkspaceOptions::default();
            self.restore_case_view(CaseViewState::default());
            self.compact_explorer = false;
            self.inspector_tab = InspectorTab::Preview;
            self.case_search.clear();
            self.case_status = "all".into();
            self.pending_source_scope = None;
            self.pending_explorer_source = None;
            self.pending_file = None;
            self.pending_artifact = None;
            self.browser_file_scope = None;
            self.browser_artifact_scope = None;
            self.geo_navigation = None;
            self.registry_file_only = false;
            self.registry_view.clear();
            self.web_artifact_tree_view.clear();
            self.deleted_files_view.clear();
            self.geolocation_view.clear();
            self.os_accounts_view.clear();
            self.cypher_view.reset_for_scope();
            self.compare_view.reset_for_case();
            self.active_source_group = None;
            self.source_groups.clear();
            self.artifact_split = ArtifactSplitMode::Combined;
            self.artifact_facets_view.clear();
            self.clear_source_summary();
            self.explorer.reset_for_case(case_id);
            self.quick_open = false;
            self.quick_results = None;
            self.quick_loading = false;
            self.quick_error = None;
            self.invalidate_hex_search();
            self.hex_search_value.clear();
            self.invalidate_content();
            self.file_page_size = 100;
            self.files.clear();
            self.artifacts.clear();
            self.file_next = None;
            self.artifact_next = None;
            self.refresh_files(None);
            self.refresh_artifacts(None);
            self.refresh_artifact_facets();
        }
    }

    // The tab strip and Case Explorer must retire the same in-flight work.
    fn open_file_in_explorer(
        &mut self,
        location: ExplorerFileLocation,
        preferred_tab: InspectorTab,
    ) {
        self.compact_explorer = false;
        self.invalidate_content();
        self.invalidate_hex_search();
        self.invalidate_preview();
        self.pending_deleted_file = None;
        self.pending_file = None;
        if self.registry_file_only {
            self.registry_file_only = false;
            self.refresh_files(None);
        }
        if self
            .source_filter
            .as_deref()
            .is_some_and(|scope| scope != location.file.data_source_id)
        {
            self.source_filter = Some(location.file.data_source_id.clone());
        }
        let file_id = location.file.id.clone();
        let opened = self.explorer.open_at_location(
            location.file.data_source_id,
            location.breadcrumbs,
            location.history,
            location.page,
        );
        if opened {
            self.selected_file = Some(file_id);
            self.inspector_tab = preferred_tab;
            self.tab = ResultsTab::Explorer;
            if matches!(self.inspector_tab, InspectorTab::Text | InspectorTab::Hex) {
                self.request_content(0);
            }
        } else {
            self.error = Some("Could not open source file in Source explorer".into());
        }
    }

    fn explorer_tab(&mut self, target: ResultsTab) {
        self.compact_explorer = false;
        if target == self.tab {
            return;
        }
        if self.tab == ResultsTab::Geolocation {
            self.geo_navigation = None;
        }
        self.tab = target;
        if target != ResultsTab::Files && self.registry_file_only {
            self.refresh_files(None);
        }
        self.invalidate_hex_search();
        self.invalidate_content();
        match target {
            ResultsTab::Artifacts => self.sync_artifact_facets_scope(),
            ResultsTab::Accounts => self.refresh_os_accounts(),
            ResultsTab::Browser => self.sync_web_artifact_tree_scope(),
            ResultsTab::DeletedFiles => self.sync_deleted_files_scope(),
            ResultsTab::Geolocation => self.sync_geolocation_scope(),
            ResultsTab::Summary => {
                if let Some(source_id) = self.source_filter.clone() {
                    self.request_source_summary(source_id);
                }
            }
            _ => {}
        }
    }

    fn explorer_tree(&mut self, ui: &mut egui::Ui) {
        use ResultsTab::*;
        // Draw small outline icons instead of relying on platform emoji fonts.
        fn row(
            ui: &mut egui::Ui,
            tab: ResultsTab,
            label: &str,
            active: bool,
            count: Option<u64>,
        ) -> bool {
            let icon = egui::Atom::paint([14.0, 14.0], move |ui, args| {
                let painter = ui.painter();
                let color = match label {
                    "Notable" => theme::ACCENT,
                    "Sensitive" => Color32::from_rgb(219, 172, 100),
                    _ if active => theme::ACCENT,
                    _ if tab == DeletedFiles => ui.visuals().error_fg_color,
                    _ => theme::MUTED,
                };
                let stroke = egui::Stroke::new(1.2, color);
                let p = |x, y| args.rect.min + egui::vec2(x, y);
                let path = |points: &[(f32, f32)]| {
                    painter.add(egui::Shape::line(
                        points.iter().map(|&(x, y)| p(x, y)).collect(),
                        stroke,
                    ));
                };
                match tab {
                    Files if matches!(label, "Notable" | "Sensitive") => {
                        path(&[(2., 2.), (7., 2.), (13., 8.), (8., 13.), (2., 7.), (2., 2.)]);
                        painter.circle_filled(p(5., 5.), 1., color);
                    }
                    Files if label == "Documents" => {
                        path(&[
                            (2., 1.),
                            (9., 1.),
                            (12., 4.),
                            (12., 13.),
                            (2., 13.),
                            (2., 1.),
                        ]);
                        path(&[(9., 1.), (9., 4.), (12., 4.)]);
                        for y in [7., 10.] {
                            path(&[(4., y), (10., y)]);
                        }
                    }
                    Files if label == "Videos" => {
                        path(&[(1., 2.), (13., 2.), (13., 12.), (1., 12.), (1., 2.)]);
                        painter.add(egui::Shape::convex_polygon(
                            vec![p(5., 4.), p(10., 7.), p(5., 10.)],
                            color,
                            egui::Stroke::NONE,
                        ));
                    }
                    Files if label == "Images" => {
                        path(&[(1., 2.), (13., 2.), (13., 12.), (1., 12.), (1., 2.)]);
                        painter.circle_filled(p(4., 5.), 1.2, color);
                        path(&[(1., 11.), (5., 8.), (7., 10.), (10., 6.), (13., 10.)]);
                    }
                    Files if label == "Audio" => {
                        path(&[(5., 11.), (5., 3.), (12., 1.), (12., 9.)]);
                        for (x, y) in [(3.5, 11.), (10.5, 9.)] {
                            painter.circle_filled(p(x, y), 2., color);
                        }
                    }
                    Files if label == "Archives" => {
                        path(&[(1., 2.), (13., 2.), (13., 5.), (1., 5.), (1., 2.)]);
                        path(&[(2., 5.), (2., 12.), (12., 12.), (12., 5.)]);
                        path(&[(5., 8.), (9., 8.)]);
                    }
                    Files if label == "Executables" => {
                        path(&[(1., 2.), (13., 2.), (13., 12.), (1., 12.), (1., 2.)]);
                        path(&[(3., 5.), (5.5, 7.), (3., 9.)]);
                        path(&[(7., 9.), (11., 9.)]);
                    }
                    Files if label == "Databases" => {
                        path(&[
                            (2., 3.),
                            (4., 1.5),
                            (10., 1.5),
                            (12., 3.),
                            (10., 4.5),
                            (4., 4.5),
                            (2., 3.),
                            (2., 11.),
                            (4., 12.5),
                            (10., 12.5),
                            (12., 11.),
                            (12., 3.),
                        ]);
                        path(&[(2., 7.), (4., 8.5), (10., 8.5), (12., 7.)]);
                    }
                    Files if label == "Fonts" => {
                        path(&[(1., 12.), (5.5, 2.), (10., 12.)]);
                        path(&[(2.5, 9.), (8.5, 9.)]);
                        path(&[(12., 5.), (12., 12.)]);
                        path(&[(10., 5.), (14., 5.)]);
                    }
                    Files if label == "Models" => {
                        path(&[
                            (7., 1.),
                            (13., 4.),
                            (13., 10.),
                            (7., 13.),
                            (1., 10.),
                            (1., 4.),
                            (7., 1.),
                        ]);
                        path(&[(1., 4.), (7., 7.), (13., 4.)]);
                        path(&[(7., 7.), (7., 13.)]);
                    }
                    Files if label == "Messages" => {
                        path(&[
                            (1., 2.5),
                            (13., 2.5),
                            (13., 11.5),
                            (1., 11.5),
                            (1., 2.5),
                            (7., 7.5),
                            (13., 2.5),
                        ]);
                    }
                    Files if label == "Other" => {
                        for x in [3., 7., 11.] {
                            painter.circle_filled(p(x, 7.), 1.3, color);
                        }
                    }
                    Files | DeletedFiles => {
                        path(&[
                            (3., 1.),
                            (8., 1.),
                            (11., 4.),
                            (11., 13.),
                            (3., 13.),
                            (3., 1.),
                        ]);
                        path(&[(8., 1.), (8., 4.), (11., 4.)]);
                    }
                    Explorer | Browser => path(&[
                        (1., 3.),
                        (5., 3.),
                        (7., 5.),
                        (13., 5.),
                        (13., 12.),
                        (1., 12.),
                        (1., 3.),
                    ]),
                    Geolocation => {
                        painter.circle_stroke(p(7., 7.), 5., stroke);
                        painter.circle_filled(p(7., 7.), 1.8, color);
                    }
                    Registry => theme::paint_hive(ui, args.rect, color),
                    Accounts => {
                        painter.circle_stroke(p(7., 4.), 2.6, stroke);
                        path(&[
                            (2., 13.),
                            (2., 11.),
                            (4., 9.),
                            (10., 9.),
                            (12., 11.),
                            (12., 13.),
                        ]);
                    }
                    _ => {
                        for y in [3., 7., 11.] {
                            path(&[(2., y), (12., y)]);
                        }
                    }
                }
            });
            let text = RichText::new(label).color(if active { theme::ACCENT } else { theme::TEXT });
            let mut count_buf = [0u8; 26];
            let count_text = count
                .map(|n| grouped_digits(n, &mut count_buf))
                .unwrap_or("");
            let mut button = egui::Button::selectable(active, (icon, text))
                .min_size(egui::vec2(ui.available_width(), 29.0))
                .truncate()
                .right_text(
                    RichText::new(count_text)
                        .small()
                        .color(theme::MUTED),
                );
            if active {
                button = button.fill(theme::SELECTED).stroke((1.0, theme::PRIMARY));
            }
            ui.add(button)
                .on_hover_ui(|ui| {
                    ui.label(label);
                })
                .clicked()
        }

        let section = |label: &str| {
            egui::CollapsingHeader::new((
                group_icons::icon(label, false),
                RichText::new(label).size(12.0).strong(),
            ))
            .default_open(true)
        };
        let files = self.tab == Files && !self.registry_file_only;
        if self.navigation.pending() {
            ui.spinner();
            return;
        }
        if let Some(message) = &self.navigation.failure {
            ui.label("Could not load available views")
                .on_hover_text(message);
            if ui.button("Retry").clicked() {
                self.navigation.invalidate();
                ui.ctx().request_repaint();
            }
            return;
        }
        if self.navigation.visible(Files) || self.navigation.visible(Artifacts) {
            section("File Views").show(ui, |ui| {
                let active = files && self.options.file_tag.is_none();
                let groups = self.navigation.file_types();
                let mut selection = None;
                if !groups.is_empty() {
                    let scope = (self.active_case.as_deref(), self.source_filter.as_deref());
                    let total = groups.iter().map(|g| g.count).sum();
                    section(&branch_caption("Type", total))
                        .id_salt((scope, "file-types"))
                        .show(ui, |ui| {
                            for group in groups {
                                let id = ui.make_persistent_id((scope, &group.filter));
                                let state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false);
                                state.show_header(ui, |ui| {
                                    let selected = active && self.applied_mime_type.is_empty()
                                        && self.mime_family_filter.as_ref() == Some(&group.filter);
                                    if row(ui, Files, group.label, selected, Some(group.count)) {
                                        selection = Some((Some(group.filter.clone()), String::new()));
                                    }
                                }).body(|ui| {
                                    for (mime, count) in &group.types {
                                        if row(ui, Files, mime, active && self.applied_mime_type == *mime, Some(*count)) {
                                            selection = Some((None, mime.clone()));
                                        }
                                    }
                                });
                            }
                        });
                }
                if let Some((family, exact)) = selection {
                    self.open_file_type(family, exact);
                }
                let active = active && self.mime_family_filter.is_none() && self.applied_mime_type.is_empty();
                if self.navigation.visible(Files)
                    && row(
                        ui,
                        Files,
                        "Recently edited",
                        active && self.file_sort_by=="recent",
                        (active && self.file_sort_by=="recent" && !self.files_loading).then_some(self.file_total),
                    )
                {
                    self.explorer_tab(Files);
                    self.mime_family_filter = None;
                    self.mime_type_input.clear();
                    self.applied_mime_type.clear();
                    self.options.file_tag=None;self.file_kind_filter=Some("file".into());self.browser_file_scope=None;
                    self.file_sort_by="recent".into();self.file_desc=true;self.file_history.clear();self.refresh_files(None);
                }
                for (target, label) in [
                    (DeletedFiles, "Deleted files"),
                    (Explorer, "Source explorer"),
                    (Summary, "Source summary"),

                ] {
                    if self.navigation.visible(target) {
                        if row(ui, target, label, self.tab == target, None) { self.explorer_tab(target); }
                    } else {
                        ui.add_enabled(false, egui::Button::selectable(false, format!("{label} · unavailable")))
                            .on_disabled_hover_text(self.navigation.reason(target));
                    }
                }
            });
        }
        if self.navigation.visible(Browser) {
            ui.add_space(6.0);
            section("Web Artifacts").default_open(false).show(ui, |ui| {
                self.sync_web_artifact_tree_scope();
                if ui.small_button("Open full tree").clicked() {
                    self.explorer_tab(Browser);
                }
                let outcome = self.web_artifact_tree_view.sidebar(ui, &self.sources);
                if let Some(request) = outcome.request {
                    self.dispatch_web_artifact_tree(request);
                }
                if let Some(selection) = outcome.selected {
                    self.open_web_category(selection);
                }
            });
        }
        if self.navigation.visible(Artifacts) {
            ui.add_space(6.0);
            section("Artifact catalog").show(ui, |ui| {
                let active = self.tab == Artifacts && self.applied_artifact_type.is_empty();
                if row(
                    ui,
                    Artifacts,
                    "All artifacts",
                    active,
                    (active && !self.artifacts_loading).then_some(self.artifact_total),
                ) {
                    self.explorer_tab(Artifacts);
                    if !self.applied_artifact_type.is_empty() {
                        self.artifact_type_input.clear();
                        self.applied_artifact_type.clear();
                        self.browser_artifact_scope = None;
                        self.web_artifact_tree_view.clear_selection();
                        self.artifact_facets_view.clear_selection();
                        self.options.high_entropy = false;
                        self.artifact_history.clear();
                        self.refresh_artifacts(None);
                    }
                }
                if row(
                    ui,
                    Artifacts,
                    "Grouped artifact catalog",
                    self.tab == Artifacts && (!active || self.catalog_open),
                    None,
                ) {
                    self.explorer_tab(Artifacts);
                    self.catalog_open = true;
                }
            });
        }
        let scope = self
            .active_case
            .as_deref()
            .map(|id| (id, self.source_filter.as_deref()));
        let facets = &self.artifact_facets_view;
        let tree = facets
            .tree()
            .filter(|_| self.navigation.visible(Artifacts) && facets.scope() == scope);
        let mut chosen = None;
        let mut destination = None;
        let mut web_outcome = None;
        for (title, branch) in [
            ("Data Artifacts", tree.map(|t| &t.data)),
            ("Analysis Results", tree.map(|t| &t.results)),
            ("OS Accounts", None),
            ("Reports", tree.map(|t| &t.reports)),
        ] {
            if title == "Reports" && branch.is_none_or(|b| b.count == 0) {
                continue;
            }
            ui.add_space(4.);
            let caption =
                branch.map_or_else(|| title.to_owned(), |b| branch_caption(title, b.count));
            section(&caption).id_salt((scope, title)).show(ui, |ui| {
                let links: &[(ResultsTab, &str)] = match title {
                    "Data Artifacts" if self.navigation.visible(Registry) => {
                        &[(Registry, "Registry hives"), (Geolocation, "Geolocation")]
                    }
                    "Data Artifacts" => &[(Geolocation, "Geolocation")],
                    "OS Accounts" => &[(Accounts, "OS accounts")],
                    _ => &[],
                };
                for &(tab, label) in links {
                    if self.navigation.visible(tab) {
                        if row(ui, tab, label, self.tab == tab, None) {
                            destination = Some(tab);
                        }
                    } else {
                        ui.add_enabled(
                            false,
                            egui::Button::selectable(false, format!("{label} · unavailable")),
                        )
                        .on_disabled_hover_text(self.navigation.reason(tab));
                    }
                }
                if title == "OS Accounts" {
                    return;
                }
                if title == "Analysis Results" && ui.button("Evidence coverage").clicked() {
                    self.coverage.open = true;
                }
                let Some(branch) = branch else {
                    if !self.navigation.visible(Artifacts) {
                        ui.weak("No indexed artifacts");
                    } else if let Some(error) = facets.error() {
                        ui.weak("Catalog unavailable").on_hover_text(error);
                    } else {
                        ui.weak("Loading categories…");
                    }
                    return;
                };
                if branch.count == 0 {
                    ui.weak("No indexed entries");
                }
                let header = |name: &str, count, active: bool| {
                    let mut label = RichText::new(branch_caption(name, count));
                    if active {
                        label = label.color(theme::ACCENT);
                    }
                    egui::CollapsingHeader::new((group_icons::icon(name, active), label))
                        .id_salt((scope, title, name))
                };
                let subtrees = branch
                    .subtrees
                    .iter()
                    .map(|(&name, child)| (Some(name), child));
                for (parent, node) in std::iter::once((None, branch)).chain(subtrees) {
                    let mut categories = |ui: &mut egui::Ui| {
                        for (category, leaves) in &node.categories {
                            let count = leaves.iter().map(|leaf| leaf.count).sum();
                            let account_view = self.navigation.visible(Accounts);
                            let active = leaves.iter().any(|leaf| match self.tab {
                                Accounts => leaf.kind == "os.account",
                                Artifacts => leaf.kind == self.applied_artifact_type,
                                _ => false,
                            });
                            let mut group = header(category, count, active);
                            if *category == "Memory explorer" {
                                group = group.default_open(true);
                            }
                            if let Some(platform) = parent {
                                group = group.id_salt((scope, title, platform, category));
                            }
                            group.show(ui, |ui| {
                                let mut all_types = |ui: &mut egui::Ui| {
                                    for leaf in leaves {
                                        let accounts = account_view && leaf.kind == "os.account";
                                        let selected = (accounts && self.tab == Accounts)
                                            || (self.tab == Artifacts
                                                && active
                                                && self.browser_artifact_scope.is_none()
                                                && leaf.kind == self.applied_artifact_type);
                                        let mut count_buf = [0u8; 26];
                                        let button = egui::Button::selectable(selected, &leaf.name)
                                            .min_size(egui::vec2(ui.available_width(), 23.))
                                            .truncate()
                                            .right_text(grouped_digits(leaf.count, &mut count_buf));
                                        let response = ui
                                            .add(button)
                                            .on_hover_ui(|ui| {
                                                ui.label(format!("{}\n{}", leaf.name, leaf.kind));
                                            });
                                        if accounts {
                                            if response.clicked() {
                                                destination = Some(Accounts);
                                            }
                                            response.context_menu(|ui| {
                                                if ui.button("Show account artifacts").clicked() {
                                                    chosen = Some(leaf.kind.clone());
                                                    ui.close();
                                                }
                                            });
                                        } else if response.clicked() {
                                            chosen = Some(leaf.kind.clone());
                                        }
                                    }
                                };
                                if *category == "Web activity" && self.navigation.visible(Browser) {
                                    egui::CollapsingHeader::new((
                                        group_icons::icon("All profiles", active),
                                        "All profiles",
                                    ))
                                    .show(ui, &mut all_types);
                                    if self.web_artifact_tree_view.scope() == scope {
                                        web_outcome = Some(
                                            self.web_artifact_tree_view.sidebar(ui, &self.sources),
                                        );
                                    } else {
                                        ui.spinner();
                                        web_outcome = Some(Default::default());
                                    }
                                } else {
                                    all_types(ui);
                                }
                            });
                        }
                    };
                    if let Some(name) = parent {
                        let active = self.tab == Artifacts
                            && node
                                .categories
                                .values()
                                .flatten()
                                .any(|leaf| leaf.kind == self.applied_artifact_type);
                        header(name, node.count, active).show(ui, categories);
                    } else {
                        categories(ui);
                    }
                }
            });
        }
        if let Some(outcome) = web_outcome {
            self.sync_web_artifact_tree_scope();
            if let Some(request) = outcome.request {
                self.dispatch_web_artifact_tree(request);
            }
            if let Some(selection) = outcome.selected {
                self.open_web_category(selection);
            }
        }
        if let Some(tab) = destination {
            self.explorer_tab(tab);
        }
        if let Some(kind) = chosen
            && let Some(selection) = self.artifact_facets_view.select_type(&kind)
        {
            self.explorer_tab(Artifacts);
            self.open_artifact_facet(selection);
        }
        if !WorkspaceOptions::TAGS
            .iter()
            .any(|tag| self.navigation.tag(tag))
        {
            return;
        }
        ui.add_space(6.0);
        section("Tags").show(ui, |ui| {
            for tag in WorkspaceOptions::TAGS {
                if !self.navigation.tag(tag) {
                    continue;
                }
                let selected = self.options.file_tag.as_deref() == Some(tag);
                if row(ui, Files, tag, files && selected, None) {
                    self.explorer_tab(Files);
                    self.options.file_tag = (!(selected && files)).then(|| tag.to_owned());
                    self.file_history.clear();
                    self.refresh_files(None);
                }
            }
        });
    }

    fn case_list_state(&self) -> CaseListState {
        if self.worker_failed && self.case_list != CaseListState::Ready {
            CaseListState::Failed
        } else {
            self.case_list
        }
    }

    fn select_scope(&mut self, source: Option<String>) {
        self.compact_explorer = false;
        if self.source_filter == source {
            return;
        }
        self.source_filter = source;
        self.active_source_group = None;
        self.clear_scoped_pages();
        self.pending_deleted_file = None;
        self.web_artifact_tree_view.clear();
        self.browser_file_scope = None;
        self.browser_artifact_scope = None;
        self.os_accounts_view.clear();
        self.cypher_view.reset_for_scope();
        self.clear_source_summary();
        self.file_history.clear();
        self.artifact_history.clear();
        self.refresh_files(None);
        self.refresh_artifacts(None);
        self.sync_artifact_facets_scope();
        self.sync_navigation();
        match self.tab {
            ResultsTab::Geolocation => self.sync_geolocation_scope(),
            ResultsTab::Browser => self.sync_web_artifact_tree_scope(),
            ResultsTab::Summary => {
                if let Some(id) = self.source_filter.clone() {
                    self.request_source_summary(id);
                } else {
                    self.explorer_tab(ResultsTab::Files);
                }
            }
            _ => {}
        }
    }

    fn retry_workspace_bootstrap(&mut self, ctx: &egui::Context) {
        if let Some(notice) = &mut self.workspace_in_use {
            if notice.retrying {
                return;
            }
            notice.retrying = true;
        }
        let (commands, rx) = mpsc::sync_channel(64);
        let (inspector_tx, inspector_rx) = mpsc::sync_channel(16);
        let (control_tx, control_rx) = mpsc::sync_channel(32);
        let (navigation_tx, navigation_rx) = mpsc::sync_channel(8);
        let (tx, events) = mpsc::channel();
        let worker_hex_generation = Arc::clone(&self.hex_generation);
        let worker_preview_generation = Arc::clone(&self.preview_generation);
        let worker_core_handle = Arc::clone(&self.core_handle);
        let worker_ctx = ctx.clone();
        if thread::Builder::new()
            .name("martyrdom-core".into())
            .spawn(move || {
                run_core(
                    inspector_rx,
                    control_rx,
                    navigation_rx,
                    rx,
                    tx,
                    worker_ctx,
                    worker_hex_generation,
                    worker_preview_generation,
                    worker_core_handle,
                )
            })
            .is_ok()
        {
            self.commands = commands;
            self.events = events;
            self.inspector_tx = inspector_tx;
            self.control_tx = control_tx;
            self.navigation_tx = navigation_tx;
            self.worker_failed = false;
            self.error = None;
            self.case_list = CaseListState::Loading;
            ctx.request_repaint();
        }
    }

    fn workspace_in_use_panel(&mut self, ui: &mut egui::Ui) {
        let mut retry_clicked = false;
        let mut close_clicked = false;
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(24.0))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let avail_w = ui.available_width();
                    let avail_h = ui.available_height();
                    let card_w = (avail_w - 16.0).clamp(280.0, 500.0);
                    let top_pad = ((avail_h - 320.0) * 0.35).max(16.0);
                    ui.add_space(top_pad);
                    ui.vertical_centered(|ui| {
                        egui::Frame::new()
                            .fill(theme::SURFACE)
                            .stroke((1.0, theme::BORDER))
                            .corner_radius(8)
                            .inner_margin(egui::Margin::symmetric(24, 22))
                            .show(ui, |ui| {
                                ui.set_width(card_w - 48.0);
                                ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                                    let Some(notice) = &mut self.workspace_in_use else {
                                        return;
                                    };
                                    egui::Frame::new()
                                        .fill(Color32::from_rgb(56, 46, 26))
                                        .stroke((1.0, Color32::from_rgb(138, 108, 48)))
                                        .corner_radius(4)
                                        .inner_margin(egui::Margin::symmetric(8, 3))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new("Workspace in use")
                                                    .size(11.5)
                                                    .strong()
                                                    .color(Color32::from_rgb(238, 200, 114)),
                                            );
                                        });
                                    ui.add_space(12.0);
                                    ui.label(
                                        egui::RichText::new("Martyrdom is already open")
                                            .size(19.0)
                                            .strong()
                                            .color(theme::TEXT),
                                    );
                                    ui.add_space(8.0);
                                    ui.label(
                                        egui::RichText::new(
                                            "Another Martyrdom window is already using this case workspace. Only one instance can open the same workspace at a time so databases and running analyses stay safe.",
                                        )
                                        .size(13.0)
                                        .color(theme::SECONDARY),
                                    );
                                    if !notice.data_dir.as_os_str().is_empty() {
                                        ui.add_space(12.0);
                                        egui::Frame::new()
                                            .fill(theme::INSET)
                                            .stroke((1.0, theme::BORDER))
                                            .corner_radius(4)
                                            .inner_margin(egui::Margin::symmetric(10, 7))
                                            .show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                ui.label(
                                                    egui::RichText::new(
                                                        notice.data_dir.display().to_string(),
                                                    )
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(theme::MUTED),
                                                );
                                            });
                                    }
                                    ui.add_space(12.0);
                                    if notice.retrying {
                                        ui.label(
                                            egui::RichText::new(
                                                "Checking whether the workspace is available...",
                                            )
                                            .size(12.5)
                                            .color(theme::ACCENT),
                                        );
                                    } else if notice.retry_count > 0 {
                                        ui.label(
                                            egui::RichText::new(
                                                "Still open in another Martyrdom window. Switch to the existing window, or close it first and click Retry.",
                                            )
                                            .size(12.5)
                                            .color(Color32::from_rgb(238, 200, 114)),
                                        );
                                    } else {
                                        ui.label(
                                            egui::RichText::new(
                                                "Switch to your existing window, or close it and click Retry to open it here.",
                                            )
                                            .size(12.5)
                                            .color(theme::MUTED),
                                        );
                                    }
                                    ui.add_space(16.0);
                                    ui.horizontal(|ui| {
                                        let retry_btn = egui::Button::new(
                                            egui::RichText::new(if notice.retrying {
                                                "Retrying..."
                                            } else {
                                                "Retry"
                                            })
                                            .strong()
                                            .color(theme::TEXT),
                                        )
                                        .fill(theme::PRIMARY)
                                        .min_size(egui::vec2(92.0, 30.0));
                                        if ui.add_enabled(!notice.retrying, retry_btn).clicked() {
                                            retry_clicked = true;
                                        }
                                        let close_btn = egui::Button::new(
                                            egui::RichText::new("Close Window")
                                                .color(theme::SECONDARY),
                                        )
                                        .fill(theme::SUBTLE)
                                        .stroke((1.0, theme::BORDER))
                                        .min_size(egui::vec2(110.0, 30.0));
                                        if ui.add(close_btn).clicked() {
                                            close_clicked = true;
                                        }
                                    });
                                    ui.add_space(12.0);
                                    let toggle_label = if notice.show_details {
                                        "Hide technical details"
                                    } else {
                                        "Technical details"
                                    };
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new(toggle_label)
                                                    .size(11.5)
                                                    .color(theme::MUTED),
                                            )
                                            .frame(false),
                                        )
                                        .clicked()
                                    {
                                        notice.show_details = !notice.show_details;
                                    }
                                    if notice.show_details {
                                        ui.add_space(4.0);
                                        ui.label(
                                            egui::RichText::new(&notice.detail)
                                                .monospace()
                                                .size(11.0)
                                                .color(theme::MUTED),
                                        );
                                    }
                                });
                            });
                    });
                });
            });
        if retry_clicked {
            self.retry_workspace_bootstrap(ui.ctx());
        }
        if close_clicked {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn workspace(&mut self, ui: &mut egui::Ui) {
        if self.workspace_in_use.is_some() {
            self.workspace_in_use_panel(ui);
            return;
        }
        let case = self
            .active_id()
            .filter(|_| !self.preferences_loading && self.sources_verified);
        if single_pane(ui.ctx().content_rect().width()) {
            if self.compact_explorer || self.active_case.is_none() {
                egui::CentralPanel::default()
                    .frame(theme::panel())
                    .show(ui, |ui| {
                        ui.spacing_mut().scroll.dormant_handle_opacity = 0.85;
                        self.explorer_contents(ui, case);
                    });
                return;
            }
        } else {
            self.compact_explorer = false;
            self.sidebar(ui, case);
        }
        let dock_accounts = self.tab == ResultsTab::Accounts
            && self.active_case.is_some()
            && self.sources_verified
            && self.navigation.visible(ResultsTab::Accounts)
            && ui.available_width() >= 672.
            && ui.available_height() >= 380.;
        let inline_inspector = if dock_accounts {
            self.sync_os_accounts_scope();
            let max_height = (ui.available_height() - 260.).min(550.);
            let requests =
                egui::Panel::bottom(egui::Id::unique(("account-inspector", &self.active_case)))
                    .resizable(true)
                    .frame(theme::panel())
                    .default_size(self.options.inspector_height.into())
                    .min_size(100.)
                    .max_size(max_height)
                    .show(ui, |ui| self.os_accounts_view.inspector(ui))
                    .inner;
            self.dispatch_os_accounts(requests);
            None
        } else {
            self.inspector(ui)
        };
        self.results(ui, inline_inspector, dock_accounts);
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, case: Option<String>) {
        // At high zoom a saved splitter width can consume almost the whole
        // viewport. Leave room for the result columns and a single-line pager.
        // Keep the normal panel's size intact across temporary constraints.
        let max_width = explorer_width_limit(ui.available_width());
        let constrained = f32::from(self.options.sidebar_width) > max_width;
        let panel = egui::Panel::left(egui::Id::unique(("case-explorer", &case, constrained)))
            .resizable(true)
            .frame(theme::panel())
            .default_size(self.options.sidebar_width.into())
            .min_size(175.0)
            .max_size(max_width)
            .show(ui, |ui| self.explorer_contents(ui, case.clone()));
        if case.is_some() && self.active_case == case && !constrained {
            self.options.sidebar_width =
                (panel.response.rect.width().round() as u16).clamp(175, 440);
        }
    }

    fn explorer_contents(&mut self, ui: &mut egui::Ui, case: Option<String>) {
        // Disclosure and scroll state belong to the case, not the
        // normal/constrained splitter. Preserve them across zoom.
        let mut tree =
            egui::UiBuilder::new().scope_id(egui::Id::unique(("case-tree-contents", &case)));
        if self.deletion_pending.is_some() || self.deletion_target.is_some() {
            tree = tree.disabled();
        }
        ui.scope_builder(tree, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.spacing_mut().indent = 14.0;
                ui.horizontal(|ui| {
                    ui.set_min_height(32.0);
                    self.menu_controls(ui);
                    ui.label(RichText::new("Case Explorer").strong().size(14.0));
                    if self.case_list_state() == CaseListState::Ready {
                        ui.label(RichText::new(self.cases.len().to_string()).small().color(theme::MUTED));
                    }
                    if self.compact_explorer && self.active_case.is_some() {
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Back to results").clicked() {
                                self.compact_explorer = false;
                            }
                        });
                    }
                });
                ui.separator();
                match self.case_list_state() {
                    CaseListState::Loading => {
                        ui.horizontal(|ui| { ui.spinner(); ui.label("Loading cases…"); });
                        return;
                    }
                    CaseListState::Failed => {
                        ui.label("Case list unavailable");
                        if self.online && ui.button("Retry").clicked() { self.dispatch(Command::ListCases); }
                        return;
                    }
                    CaseListState::Ready => {}
                }
                let footer = if case.is_some() && ui.available_height() >= 160. { 56.0 } else { 0.0 };
                egui::ScrollArea::vertical().id_salt(("case-navigation", &case))
                    .auto_shrink([false, false])
                    .min_scrolled_height(0.)
                    .max_height((ui.available_height() - footer).max(0.)).show(ui, |ui| {
                    egui::CollapsingHeader::new((group_icons::icon("Cases", false), "Cases"))
                        .id_salt(("case-list", &self.active_case))
                        .open(self.active_case.is_none().then_some(true))
                        .show_unindented(ui, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.case_search).hint_text("Find case…"),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.selectable_value(&mut self.case_status, "all".into(), "All");
                        ui.selectable_value(&mut self.case_status, "open".into(), "Open");
                        ui.selectable_value(&mut self.case_status, "closed".into(), "Closed");
                    });
                    let query = self.case_search.trim();
                    let needle_non_ascii =
                        (!query.is_empty() && !query.is_ascii()).then(|| query.to_lowercase());
                    let matches_case = |text: &str| -> bool {
                        if query.is_empty() {
                            true
                        } else if let Some(lower) = &needle_non_ascii {
                            text.to_lowercase().contains(lower)
                        } else {
                            text.as_bytes()
                                .windows(query.len())
                                .any(|w| w.eq_ignore_ascii_case(query.as_bytes()))
                        }
                    };
                    let mut no_matches = true;
                    let mut open_case_id: Option<String> = None;
                    for case in &self.cases {
                        if self.case_status != "all" && case.status != self.case_status {
                            continue;
                        }
                        if !query.is_empty()
                            && !matches_case(&case.name)
                            && !matches_case(&case.number)
                            && !matches_case(&case.examiner)
                        {
                            continue;
                        }
                        no_matches = false;
                        let numbered;
                        let label = if case.number.is_empty() {
                            case.name.as_str()
                        } else {
                            numbered = format!("{} · {}", case.name, case.number);
                            numbered.as_str()
                        };
                        if ui
                            .add(egui::Button::selectable(self.active_case.as_ref() == Some(&case.id), label).truncate())
                            .on_hover_text(label)
                            .clicked()
                        {
                            open_case_id = Some(case.id.clone());
                        }
                    }
                    if let Some(id) = open_case_id {
                        self.open_case(id);
                    }
                    if let Some(record) = self
                        .active_case
                        .as_ref()
                        .and_then(|id| self.cases.iter().find(|record| &record.id == id))
                    {
                        if ui
                            .add_enabled(
                                self.online && self.deletion_capabilities.delete_cases,
                                egui::Button::new("Delete selected case…"),
                            )
                            .on_hover_text("Irreversibly remove application-owned case workspace data; original evidence is untouched")
                            .clicked()
                        {
                            self.ask_delete(DeletionTarget::Case {
                                case_id: record.id.clone(),
                                name: if record.name.is_empty() {
                                    record.id.clone()
                                } else {
                                    record.name.clone()
                                },
                            });
                        }
                    }
                    if self.cases.is_empty() {
                        ui.label("No cases yet. Create a case to begin.");
                    } else if no_matches {
                        ui.label("No cases match those filters.");
                    }
                    });
                    if case.is_none() || self.active_case != case {
                        return;
                    }
                    let case_is_open = self.active_case.as_ref().is_some_and(|case_id| {
                        self.cases.iter().any(|case| &case.id == case_id && case.status == "open")
                    });
                    if !self.sources.is_empty() {
                    let failed_count = self.sources.iter().filter(|s| s.status == "failed").count();
                    let heading_text = if failed_count > 0 {
                        format!("Data sources  {} · {} failed", self.sources.len(), failed_count)
                    } else {
                        format!("Data sources  {}", self.sources.len())
                    };
                    let heading = RichText::new(heading_text).size(12.).strong();
                    let can_delete_sources = self.online && self.deletion_capabilities.delete_data_sources;
                    egui::CollapsingHeader::new((
                        group_icons::icon("Data sources", self.source_filter.is_some()),
                        if self.source_filter.is_some() {
                            heading.color(theme::ACCENT)
                        } else if failed_count > 0 {
                            heading.color(ui.visuals().error_fg_color)
                        } else {
                            heading
                        },
                    ))
                        .id_salt(("source-selector", &case))
                        .default_open(failed_count > 0)
                        .show(ui, |ui| {
                    let all = self.source_filter.is_none() && self.active_source_group.is_none();
                    let icon = Self::database_icon(if all { theme::ACCENT } else { theme::MUTED });
                if ui
                    .add(
                        egui::Button::selectable(all, (icon, "All data sources"))
                            .min_size(egui::vec2(ui.available_width(), 29.))
                            .truncate(),
                    )
                    .clicked()
                {
                    self.select_scope(None);
                }
                let ready_ids: Vec<String> = self
                    .sources
                    .iter()
                    .filter(|s| s.status == "ready")
                    .map(|s| s.id.clone())
                    .collect();
                if self.sources.len() >= 2 {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.;
                        if ui
                            .add(egui::Button::new(RichText::new("+ Group").small()))
                            .on_hover_text("Group multiple images together (for example Initial vs Final drives)")
                            .clicked()
                        {
                            self.group_editor_open = true;
                            self.group_editor_editing_id = None;
                            self.group_editor_name.clear();
                            self.group_editor_ids.clear();
                        }
                        if ui
                            .add(egui::Button::new(RichText::new("Compare").small()))
                            .on_hover_text("Compare files and artifacts across images or source groups")
                            .clicked()
                        {
                            self.explorer_tab(ResultsTab::Compare);
                        }
                        if ready_ids.len() >= 2
                            && ui
                                .add_enabled(
                                    case_is_open && !self.analysis_busy,
                                    egui::Button::new(RichText::new("Analyse all").small()),
                                )
                                .on_hover_text("Run analysis techniques across multiple ready images at once")
                                .clicked()
                        {
                            self.open_multi_analysis(ready_ids.clone());
                        }
                    });
                }
                if !self.source_groups.is_empty() {
                    let groups_snapshot = self.source_groups.clone();
                    let mut group_to_select: Option<String> = None;
                    let mut group_to_edit: Option<SourceGroup> = None;
                    let mut group_to_delete: Option<String> = None;
                    let mut group_to_compare: Option<Vec<String>> = None;
                    for grp in &groups_snapshot {
                        let active = self.active_source_group.as_deref() == Some(grp.id.as_str());
                        let label = format!("{} ({})", grp.name, grp.source_ids.len());
                        let text = RichText::new(&label).color(if active {
                            theme::ACCENT
                        } else {
                            theme::TEXT
                        });
                        let resp = ui
                            .add(
                                egui::Button::selectable(active, text)
                                    .min_size(egui::vec2(ui.available_width(), 26.))
                                    .truncate(),
                            )
                            .on_hover_ui(|ui| {
                                ui.strong(&grp.name);
                                for sid in &grp.source_ids {
                                    let sname = self
                                        .sources
                                        .iter()
                                        .find(|s| &s.id == sid)
                                        .map(|s| s.name.as_str())
                                        .unwrap_or(sid.as_str());
                                    ui.small(sname);
                                }
                            });
                        if resp.clicked() {
                            group_to_select = Some(grp.id.clone());
                        }
                        resp.context_menu(|ui| {
                            if ui.button("Edit group").clicked() {
                                group_to_edit = Some(grp.clone());
                                ui.close();
                            }
                            if ui.button("Use as Compare baseline").clicked() {
                                group_to_compare = Some(grp.source_ids.clone());
                                ui.close();
                            }
                            if ready_ids.iter().any(|id| grp.source_ids.contains(id))
                                && ui
                                    .add_enabled(
                                        case_is_open && !self.analysis_busy,
                                        egui::Button::new("Analyse group"),
                                    )
                                    .clicked()
                            {
                                let targets: Vec<String> = grp
                                    .source_ids
                                    .iter()
                                    .filter(|id| ready_ids.contains(id))
                                    .cloned()
                                    .collect();
                                self.open_multi_analysis(targets);
                                ui.close();
                            }
                            ui.separator();
                            if ui.button("Delete group").clicked() {
                                group_to_delete = Some(grp.id.clone());
                                ui.close();
                            }
                        });
                    }
                    if let Some(gid) = group_to_select {
                        self.select_source_group(Some(gid));
                    }
                    if let Some(grp) = group_to_edit {
                        self.group_editor_open = true;
                        self.group_editor_editing_id = Some(grp.id);
                        self.group_editor_name = grp.name;
                        self.group_editor_ids = grp.source_ids;
                    }
                    if let Some(baseline) = group_to_compare {
                        let target: Vec<String> = self
                            .sources
                            .iter()
                            .filter(|s| !baseline.contains(&s.id))
                            .map(|s| s.id.clone())
                            .collect();
                        self.compare_view.set_sides(baseline, target);
                        self.explorer_tab(ResultsTab::Compare);
                        let q = self.compare_view.build_query();
                        if !q.baseline_source_ids.is_empty() && !q.target_source_ids.is_empty() {
                            self.run_compare(q);
                        }
                    }
                    if let Some(gid) = group_to_delete {
                        if self.active_source_group.as_deref() == Some(gid.as_str()) {
                            self.select_source_group(None);
                        }
                        self.source_groups.retain(|g| g.id != gid);
                    }
                    ui.separator();
                }
                    // Keep the current catalog stable while row actions mutate the app.
                    let catalog = Arc::clone(&self.sources);
                    for source in catalog.iter() {
                        let snapshot = memory_snapshot::is_snapshot(source);
                        let DataSourceRecord { id,name,status,file_count,artifact_count,kind,path,error,.. } = source;
                        let (file_count, artifact_count) = (*file_count, *artifact_count);
                        let active_job_msg = matches!(status.as_str(), "ingesting" | "queued")
                            .then(|| {
                                self.jobs
                                    .iter()
                                    .rev()
                                    .find(|j| j.data_source_id == *id && j.parent_job_id.is_none() && matches!(j.status.as_str(), "running" | "queued"))
                                    .map(|j| j.message.clone())
                            })
                            .flatten();
                        ui.push_id(id, |ui| {
                            let selected = self.source_filter.as_deref() == Some(id);
                            let display = if name.trim().is_empty() { path } else { name };
                            let info = if kind == "disk-image" { "Disk image" } else if kind == "memory-dump" { "Memory dump" } else { "Directory" };
                            let color = match status.as_str() { "ready" => Color32::from_rgb(114,189,145), "failed" => ui.visuals().error_fg_color, _ => ui.visuals().warn_fg_color };
                            let key = ui.make_persistent_id(("source-details", &case, &id));
                            let state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), key, false);
                            let header = state.show_header(ui, |ui| {
                                let display_line = artifact_display::single_line_cow(display);
                                let text = RichText::new(display_line.as_ref()).color(if selected { theme::ACCENT } else { theme::TEXT });
                                let show_inline_delete = status == "failed" && can_delete_sources;
                                let button_width = if show_inline_delete {
                                    (ui.available_width() - 56.).max(40.)
                                } else {
                                    ui.available_width()
                                };
                                let button = egui::Button::selectable(selected, (group_icons::icon("Source", selected), text))
                                    .right_text("   ")
                                    .min_size(egui::vec2(button_width, 29.)).truncate();
                                let response = ui.add(button).on_hover_ui(|ui| {
                                    let counts = format!("{} · {}", count_label(file_count, "indexed entry"), count_label(artifact_count, "artifact"));
                                    ui.label(format!("{display}\n{info} · {status}\n{counts}\n{path}"));
                                    if let Some(progress) = active_job_msg.as_deref().filter(|m| !m.is_empty()) {
                                        ui.label(RichText::new(progress).color(theme::ACCENT));
                                    }
                                    if let Some(err) = error.as_deref().filter(|e| !e.is_empty()) {
                                        ui.colored_label(ui.visuals().error_fg_color, err);
                                    }
                                });
                                ui.painter().circle_filled(response.rect.right_center() - egui::vec2(11., 0.), 3., color);
                                if response.clicked() {
                                    self.select_scope(Some(id.clone()));
                                }
                                if show_inline_delete
                                    && ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("Delete").small().color(Color32::WHITE),
                                            )
                                            .fill(Color32::from_rgb(147, 56, 61)),
                                        )
                                        .on_hover_text("Delete failed data source workspace data; original evidence is untouched")
                                        .clicked()
                                    && let Some(case_id) = self.active_id()
                                {
                                    self.ask_delete(DeletionTarget::Source {
                                        case_id,
                                        source_id: id.clone(),
                                        name: if name.is_empty() { id.clone() } else { name.clone() },
                                    });
                                }
                            response.context_menu(|ui| {
                            ui.set_max_width(265.);
                            ui.spacing_mut().item_spacing.y = 4.;
                            ui.label(RichText::new(display).color(theme::TEXT));
                            ui.label(RichText::new(format!("{info} · {status}")).size(11.).color(color));
                            let counts = format!("{} · {}", count_label(file_count, "indexed entry"), count_label(artifact_count, "artifact"));
                            ui.label(RichText::new(counts).size(11.).color(theme::SECONDARY));
                            if let Some(message) = error.as_deref().filter(|e| !e.is_empty()) {
                                ui.add(egui::Label::new(RichText::new(message).color(ui.visuals().error_fg_color)).truncate()).on_hover_text(message);
                            }
                            ui.separator();
                            ui.spacing_mut().button_padding = egui::vec2(6., 4.);
                            ui.spacing_mut().interact_size.y = 26.;
                            if (snapshot || kind == "memory-dump") && ui.button("Memory explorer").clicked() {
                                self.memory_explorer.open = true;
                                self.memory_explorer.source.clone_from(&id);
                                ui.close();
                            }
                            if kind == "memory-dump" && ui.add_enabled(case_is_open && status == "ready" && !self.snapshot_busy,
                                egui::Button::new("Create memory snapshot…"))
                                .on_hover_text("Save system and process metadata as a new folder, then choose normal directory techniques. No raw memory is exported.").clicked() {
                                ui.close();
                                if let Some(parent) = rfd::FileDialog::new().set_title("Save memory metadata folder in").pick_folder()
                                    && let Some(case) = self.active_id() {
                                    self.snapshot_busy = self.dispatch(Command::MemorySnapshot(case, id.clone(), parent));
                                    if self.snapshot_busy { self.notice = Some("Creating memory metadata snapshot…".into()); }
                                }
                            }
                            if file_count > 0 && ui.button("Explore").clicked() {
                                ui.close();
                                self.explorer_tab(ResultsTab::Explorer);
                                self.select_scope(Some(id.clone()));
                                if let Some(request) = self.explorer.select_source(id.clone()) {
                                    self.invalidate_hex_search();
                                    self.invalidate_content();
                                    self.selected_file = None;
                                    self.dispatch_explorer(request);
                                }
                            }
                            if ui
                                .add_enabled(
                                    case_is_open && status == "ready" && !self.analysis_busy,
                                    egui::Button::new("Analyse"),
                                )
                                .clicked()
                            {
                                ui.close();
                                self.analysis_source = Some(id.clone());
                                self.analysis_sources = vec![id.clone()];
                                self.analysis_picker = Default::default();
                                self.analysis_selection.clear();
                                self.analysis_custom = false;
                                self.analysis_decrypt_logins = false;
                                self.analysis_decrypt_chromium = false;
                                self.analysis_decrypt_electron = false;
                                self.analysis_decrypt_zoom = false;
                                self.analysis_decrypt_dropbox = false;
                                self.analysis_telegram_recover_auth_keys = false;
                                self.analysis_decrypt_whatsapp = false;
                                self.analysis_defender_extract_sample = false;
                                self.analysis_ai_ide_capture_secret_env = false;
                                self.clear_analysis_secrets();
                                #[cfg(debug_assertions)]
                                if std::env::var_os("MARTYRDOM_GUI_UAT_RECOVERY_CONTROLS")
                                    .as_deref()
                                    == Some(std::ffi::OsStr::new("1"))
                                {
                                    self.analysis_decrypt_chromium = true;
                                    self.analysis_chromium_platform.zeroize();
                                    self.analysis_chromium_platform.push_str("linux");
                                    self.analysis_decrypt_electron = true;
                                    self.analysis_electron_platform.zeroize();
                                    self.analysis_electron_platform.push_str("linux");
                                }
                                self.analysis_open = true;
                                if let Some(case_id) = self.active_id() {
                                    self.request_analysis_keychain_candidates(case_id, id.clone());
                                }
                            }
                            if ui
                                .add_enabled(
                                    self.online && self.deletion_capabilities.delete_data_sources,
                                    egui::Button::new("Delete"),
                                )
                                .on_hover_text("Delete this source's application-owned workspace data; original evidence is untouched")
                                .clicked()
                            {
                                if let Some(case_id) = self.active_id() {
                                    ui.close();
                                    self.ask_delete(DeletionTarget::Source {
                                        case_id,
                                        source_id: id.clone(),
                                        name: if name.is_empty() { id.clone() } else { name.clone() },
                                    });
                                }
                            }
                            });
                            });
                            header.body(|ui| self.directory_tree(ui,&id,None));
                        });
                    }
                    });
                    }
                    self.sync_navigation();
                    self.explorer_tree(ui);
                });
                if footer > 0. && let Some(record) = self.cases.iter().find(|record| Some(&record.id) == case.as_ref()) {
                    ui.separator();
                    for (key, value) in [("Examiner", record.examiner.as_str()), ("Created", record.created_at.split('T').next().unwrap_or_default())] {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(key).small().color(theme::MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let value = if value.trim().is_empty() { "Not set" } else { value };
                                ui.add(egui::Label::new(RichText::new(value).small()).truncate()).on_hover_text(value);
                            });
                        });
                    }
                }
                    },
                );
    }

    fn find_hex_next(&mut self, file: &FileRecord) {
        let selected_end = self.hex_search_match.map(|found| found.end);
        self.invalidate_hex_search();
        if bounded_inspector_window(InspectorTab::Hex, self.max_content_bytes).is_none() {
            self.hex_search_status = Some("Native evidence byte reads are unavailable: the configured range cap is zero or unknown.".into());
            return;
        }
        let pattern = match parse_search_pattern(&self.hex_search_value) {
            Ok(pattern) => pattern,
            Err(error) => {
                self.hex_search_status = Some(error.to_string());
                return;
            }
        };
        let Some(start) = start_after_selection(selected_end, self.content_offset) else {
            self.hex_search_status =
                Some("The search is already at the last representable byte offset.".into());
            return;
        };
        let file_size = self.content.as_ref().map(|range| range.total).or(file.size);
        if file_size.is_some_and(|size| start >= size) {
            self.hex_search_status = Some("The search is already at the end of the file.".into());
            return;
        }
        let (Some(case_id), Some(file_id)) = (
            self.active_id(),
            self.inspector_file_id().map(str::to_owned),
        ) else {
            return;
        };
        let identity = HexSearchIdentity {
            generation: self.hex_generation.load(Ordering::Acquire),
            case_id,
            file_id,
        };
        self.hex_search_loading = self.dispatch(Command::SearchHex(HexSearchRequest {
            identity,
            pattern,
            start,
            file_size,
        }));
        self.hex_search_status = Some(if self.hex_search_loading {
            format!("Searching from 0x{start:016x}; at most 16 MiB of this file…")
        } else {
            "The case worker is unavailable or busy; no byte search started.".into()
        });
    }

    fn effective_inspector(&self) -> InspectorTab {
        if self.inspector_tab != InspectorTab::Preview
            || self
                .direct_artifact()
                .and_then(autorun_preview::offset)
                .is_some()
        {
            return self.inspector_tab;
        }
        if let Some(file) = self.inspector_file()
            && file.kind == "file"
            && binary_preview(&file.name, &file.mime_type)
        {
            return InspectorTab::Hex;
        }
        self.inspector_tab
    }

    fn request_content(&mut self, offset: u64) -> bool {
        self.invalidate_hex_search();
        let Some(length) =
            bounded_inspector_window(self.effective_inspector(), self.max_content_bytes)
        else {
            self.content_error = Some("Native evidence byte reads are unavailable: the configured range cap is zero or unknown.".into());
            return false;
        };
        let (Some(case_id), Some(file_id)) = (
            self.active_id(),
            self.inspector_file_id().map(str::to_owned),
        ) else {
            return false;
        };
        self.content_request_id = self.content_request_id.wrapping_add(1);
        self.content_offset = offset;
        self.document = None;
        self.content_requested_length = length;
        self.content_loading = true;
        self.content = None;
        self.content_text = None;
        self.content_error = None;
        if self.dispatch(Command::ReadRange {
            case_id,
            file_id,
            request_id: self.content_request_id,
            offset,
            length,
        }) {
            true
        } else {
            self.content_loading = false;
            self.content_error =
                Some("The case worker is unavailable or busy; no byte range was loaded.".into());
            false
        }
    }

    fn refresh_visible_strings(&mut self) {
        if self.inspector_tab != InspectorTab::Strings || self.strings_view.is_loading() {
            return;
        }
        let (Some(case_id), Some(file_id)) =
            (self.active_case.as_deref(), self.inspector_file_id())
        else {
            return;
        };
        if self.strings_view.scope() == Some((case_id, file_id))
            && let Some(request) = self.strings_view.refresh()
        {
            self.dispatch_strings(request);
        }
    }

    fn dispatch_strings(&mut self, request: StringsRequest) {
        if !self.dispatch(Command::Strings(request.clone())) {
            self.strings_view.apply_error(
                &request,
                "The native case worker is unavailable or busy; no strings window was read.",
            );
        }
    }

    fn request_preview(&mut self, file: &FileRecord) {
        if let Err(reason) = preview_preflight_for_file(
            &file.kind,
            file.size,
            &file.mime_type,
            &file.name,
            self.max_content_bytes,
        ) {
            self.preview_error = Some(reason.into());
            return;
        }
        self.invalidate_preview();
        let request = PreviewRequest {
            case_id: file.case_id.clone(),
            file_id: file.id.clone(),
            generation: self.preview_generation.load(Ordering::Acquire),
            indexed_size: file.size,
            mime: file.mime_type.clone(),
            name: file.name.clone(),
            kind: file.kind.clone(),
            inspector_tab: self.inspector_tab,
        };
        self.preview_loading = self.dispatch(Command::Preview(request.clone()));
        if self.preview_loading {
            self.preview_request = Some(request);
        } else {
            self.preview_error =
                Some("The native worker is busy or unavailable; Retry preview when ready.".into());
        }
    }

    fn preview_ui(&mut self, ui: &mut egui::Ui) {
        if self.inspector_tab == InspectorTab::Preview
            && let Some(artifact) = self.direct_artifact()
            && artifact.artifact_type == "network.wifi"
            && self
                .inspector_file()
                .is_some_and(|file| file.name.eq_ignore_ascii_case("WifiConfigStore.xml"))
        {
            if self.document.is_none() && !self.content_loading {
                let target = wifi_preview::Target::from_row(artifact);
                if let Some(file) = self.inspector_file().cloned() {
                    let cmd = Command::Wifi(
                        Box::new(file),
                        self.max_content_bytes.unwrap_or(0),
                        self.content_request_id,
                        target,
                    );
                    self.content_loading = self.dispatch(cmd);
                    if !self.content_loading {
                        self.document = Some(Err("Preview reader unavailable".into()));
                    }
                }
            }
            match &self.document {
                Some(Ok(doc)) => doc.show(ui),
                Some(Err(message)) => {
                    ui.weak(message);
                }
                None => {
                    ui.spinner();
                }
            }
            return;
        }
        if self.inspector_tab == InspectorTab::Preview
            && let Some(offset) = self.direct_artifact().and_then(autorun_preview::offset)
        {
            if let Some(content) = &self.content
                && let Some(artifact) = self.direct_artifact()
                && let Some(file) = self.inspector_file()
            {
                autorun_preview::show(ui, artifact, file, content);
            } else if let Some(error) = &self.content_error {
                ui.weak(error);
            } else {
                if !self.content_loading {
                    self.request_content(offset.saturating_sub(512));
                }
                ui.spinner();
            }
            return;
        }
        let Some(file) = self.inspector_file() else {
            return;
        };
        let media = application_dispatch::media_format(&file.mime_type, &file.name).is_some();
        if media && self.inspector_tab != InspectorTab::Application {
            ui.label("Open Application for local audio or video playback.");
            return;
        }
        let is_regular = file.kind == "file";
        let is_structured = is_regular && structured::supports(&file.name, &file.mime_type);
        let doc_format = is_regular
            .then(|| document::format(&file.name, &file.mime_type))
            .flatten();
        let is_empty = file.size == Some(0);
        let preflight = preview_preflight_for_file(
            &file.kind,
            file.size,
            &file.mime_type,
            &file.name,
            self.max_content_bytes,
        );
        if self.inspector_tab == InspectorTab::Preview && is_regular {
            if structured::kind(&file.name, &file.mime_type)
                == Some(structured::StructuredKind::Sqlite)
            {
                let file_owned = file.clone();
                let mut lab = std::mem::take(&mut self.lab);
                let (lab_request, open_hex) = lab.sqlite_explorer_ui(ui, &file_owned);
                self.lab = lab;
                if let Some(request) = lab_request
                    && !self.dispatch(Command::Lab(request.clone()))
                {
                    self.lab.receive(request, Err("Case worker unavailable".into()));
                }
                if open_hex {
                    self.inspector_tab = InspectorTab::Hex;
                    self.invalidate_content();
                }
                return;
            }
            if is_structured {
                if self.document.is_none() && !self.content_loading {
                    if let Some(file) = self.inspector_file().cloned() {
                        self.content_request_id = self.content_request_id.wrapping_add(1);
                        self.content_loading = self.dispatch(Command::Structured(
                            Box::new(file),
                            self.max_content_bytes.unwrap_or(0),
                            self.content_request_id,
                        ));
                        if !self.content_loading {
                            self.document = Some(Err("Case worker unavailable".into()));
                        }
                    }
                }
                let mut open_hex = false;
                if let Some(file_id) = self.inspector_file_id() {
                    ui.push_id(file_id, |ui| match &self.document {
                        Some(Ok(doc)) => doc.show(ui),
                        Some(Err(e)) => {
                            ui.weak(e);
                            if ui.button("Open Hex").clicked() {
                                open_hex = true;
                            }
                        }
                        None => {
                            ui.spinner();
                        }
                    });
                }
                if open_hex {
                    self.inspector_tab = InspectorTab::Hex;
                    self.invalidate_content();
                }
                return;
            }
            if let Some(kind) = doc_format {
                if is_empty {
                    ui.weak("Empty file");
                    return;
                }
                if !self.content_loading && self.content.is_none() && self.content_error.is_none() {
                    self.request_content(0);
                }
                if let Some(e) = &self.content_error {
                    ui.weak(e);
                    if ui.button("Retry").clicked() {
                        self.request_content(self.content_offset);
                    }
                    return;
                }
                if let Some((partial, bytes_len)) = self.content.as_ref().map(|content| {
                    (
                        content.offset != 0 || content.bytes.len() as u64 != content.total,
                        content.bytes.len(),
                    )
                }) {
                    if partial || (kind == document::Format::Code && bytes_len > 4096) {
                        ui.weak("Partial preview · use Text to browse the full file");
                    }
                    if kind == document::Format::Code || (partial && kind != document::Format::Html)
                    {
                        if let Some(content) = &self.content
                            && let Some(file) = self.inspector_file()
                        {
                            let text = source_preview_prefix(&content.bytes);
                            document::source(ui, &file.name, &file.mime_type, &text);
                        }
                    } else {
                        if self.document.is_none() && !self.content_loading {
                            if let Some(file_id) = self.inspector_file_id().map(str::to_owned)
                                && let Some(content) = &self.content
                            {
                                let text = String::from_utf8_lossy(&content.bytes).into_owned();
                                self.content_loading = self.dispatch(Command::ParseDocument(
                                    file_id,
                                    self.content_request_id,
                                    kind,
                                    text,
                                ));
                                if !self.content_loading {
                                    self.document = Some(Err("Preview reader unavailable".into()));
                                }
                            }
                        }
                        if let Some(file_id) = self.inspector_file_id() {
                            ui.push_id(file_id, |ui| match &self.document {
                                Some(Ok(doc)) => doc.show(ui),
                                Some(Err(err)) => {
                                    ui.weak(format!(
                                        "Cannot render document: {err} · open Text to inspect source"
                                    ));
                                }
                                None => {
                                    ui.spinner();
                                }
                            });
                        }
                    }
                } else {
                    ui.spinner();
                }
                return;
            }
        }
        let compact_preview = ui.available_width() < 600.;
        if media {
            ui.label("Load a complete local file (up to 4 MiB), then choose Play. Uses ffplay via stdin only; video opens in a separate window. Playback stops after 30 minutes.");
        } else if compact_preview {
            ui.weak("Read-only preview · no external resources");
        } else if self.inspector_tab == InspectorTab::Application {
            ui.label("Use Preview for property lists, SQLite, Finder metadata and inert HTML.");
        } else {
            ui.label("Read-only preview · local evidence only");
        }
        if self.inspector_tab == InspectorTab::Preview
            && preflight.is_ok()
            && self.preview_request.is_none()
            && !self.preview_loading
            && self.preview_error.is_none()
            && self.preview_texture.is_none()
            && self.preview_html.is_none()
            && let Some(file) = self.inspector_file().cloned()
        {
            self.request_preview(&file);
        }
        let reload_image = self
            .preview_texture
            .as_ref()
            .map(|texture| self.preview_image_controls.show(ui, texture));
        if let Some(reload) = reload_image {
            if reload && let Some(file) = self.inspector_file().cloned() {
                self.request_preview(&file);
            }
            return;
        }
        let label = if self.preview_error.is_some() {
            "Retry preview"
        } else if self.preview_texture.is_some()
            || self.preview_html.is_some()
            || self.preview_media.is_some()
        {
            "Reload preview"
        } else {
            "Load preview"
        };
        if ui
            .add_enabled(
                !self.preview_loading && preflight.is_ok(),
                egui::Button::new(label),
            )
            .clicked()
            && let Some(file) = self.inspector_file().cloned()
        {
            self.request_preview(&file);
        }
        if let Err(reason) = preflight {
            ui.label(reason);
        }
        if self.preview_loading {
            ui.spinner();
            ui.label("Reading and decoding on the native worker…");
        }
        if let Some(error) = &self.preview_error {
            ui.colored_label(Color32::LIGHT_RED, error);
        }
        if media && let Some(clip) = &self.preview_media {
            if self.preview_player.busy() {
                if ui.button("Stop playback").clicked() {
                    self.preview_player.stop();
                }
            } else if ui.button(clip.play_label()).clicked() {
                self.preview_player.start(clip.clone());
            }
            if let Some(error) = self.preview_player.error {
                ui.colored_label(Color32::LIGHT_RED, error);
            }
        }
        if let Some(source) = &self.preview_html {
            // Never pass the HTML to a renderer or URL loader. Paginate raw
            // UTF-8 to bound egui text layout per frame, including long files.
            const PAGE_BYTES: usize = 16 * 1024;
            let text = &source.text;
            let total_pages = text.len().div_ceil(PAGE_BYTES).max(1);
            self.preview_html_page = self.preview_html_page.min(total_pages - 1);
            ui.label(format!(
                "Literal UTF-8 HTML source only · {} / {} original bytes{} · page {} / {}",
                source.byte_length,
                source.total_length,
                if source.truncated {
                    " · truncated at 1 MiB"
                } else {
                    ""
                },
                self.preview_html_page + 1,
                total_pages
            ));
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.preview_html_page > 0,
                        egui::Button::new("Previous source page"),
                    )
                    .clicked()
                {
                    self.preview_html_page -= 1;
                }
                if ui
                    .add_enabled(
                        self.preview_html_page + 1 < total_pages,
                        egui::Button::new("Next source page"),
                    )
                    .clicked()
                {
                    self.preview_html_page += 1;
                }
            });
            let mut start = (self.preview_html_page * PAGE_BYTES).min(text.len());
            while start > 0 && !text.is_char_boundary(start) {
                start -= 1;
            }
            let mut end = ((self.preview_html_page + 1) * PAGE_BYTES).min(text.len());
            while end > start && !text.is_char_boundary(end) {
                end -= 1;
            }
            ui.code(&text[start..end]);
        }
        if !self.preview_loading
            && self.preview_error.is_none()
            && self.preview_texture.is_none()
            && self.preview_html.is_none()
            && self.preview_media.is_none()
            && preflight.is_ok()
        {
            ui.weak("No preview available.");
        }
    }

    fn sync_favicon_selection(&mut self) {
        if self.tab != ResultsTab::Artifacts || !self.sources_verified {
            self.favicon_view.clear();
        } else {
            self.favicon_view.retain_selection(
                self.active_case.as_deref(),
                self.selected_artifact.as_deref(),
                &self.artifacts,
            );
        }
    }

    // Return the modal's identity when the trigger belongs in the tab strip.
    fn inspector(&mut self, ui: &mut egui::Ui) -> Option<egui::Id> {
        let modal_key = egui::Id::unique("open-compact-inspector");
        if self.active_case.is_none()
            || matches!(
                self.tab,
                ResultsTab::Summary
                    | ResultsTab::Cypher
                    | ResultsTab::Compare
                    | ResultsTab::Accounts
                    | ResultsTab::Browser
                    | ResultsTab::DeletedFiles
                    | ResultsTab::Geolocation
                    | ResultsTab::Registry
            )
            || self.preferences_loading
            || !self.sources_verified
            || self.sources.is_empty()
        {
            ui.data_mut(|data| data.remove::<egui::Id>(modal_key));
            return None;
        }
        // A temporary height constraint (small viewport or open progress drawer)
        // must not overwrite the user's normal splitter position.
        let max_height = (ui.available_height() - 248.).clamp(100., 550.);
        if ui.available_height() < 348. {
            let selected = match self.tab {
                ResultsTab::Artifacts => self.selected_artifact.as_deref(),
                _ => self.selected_file.as_deref(),
            };
            if let Some(selected) = selected {
                let id = egui::Id::unique((
                    "compact-inspector",
                    &self.active_case,
                    self.tab as u8,
                    selected,
                ));
                // At maximum zoom the bottom trigger would hide the only
                // visible row when the progress bar is present.
                if ui.available_height() < 200.
                    && single_pane(ui.available_width())
                    && (self.navigation.visible(ResultsTab::Files)
                        || self.navigation.visible(ResultsTab::Artifacts))
                {
                    return Some(id);
                }
                let clicked = egui::Panel::bottom("compact-inspector-trigger")
                    .exact_size(32.)
                    .show(ui, |ui| ui.button("Open Inspector").clicked())
                    .inner;
                self.inspector_modal(ui.ctx(), id, clicked);
                return None;
            }
            ui.data_mut(|data| data.remove::<egui::Id>(modal_key));
            return None;
        }
        ui.data_mut(|data| data.remove::<egui::Id>(modal_key));
        let constrained = max_height < f32::from(self.options.inspector_height);
        let panel_key = if constrained {
            "inspector-constrained"
        } else {
            "inspector"
        };
        let salt = egui::Id::unique((panel_key, &self.active_case));
        if constrained {
            restore_inspector_on_growth(ui, salt, max_height);
        }
        let panel = egui::Panel::bottom(salt)
            .resizable(true)
            .frame(theme::panel())
            .default_size(self.options.inspector_height.into())
            .min_size(100.0)
            .max_size(max_height)
            .show(ui, |ui| self.inspector_contents(ui));
        if !constrained {
            self.options.inspector_height =
                (panel.response.rect.height().round() as u16).clamp(100, 550);
        }
        None
    }

    fn inspector_modal(&mut self, ctx: &egui::Context, id: egui::Id, clicked: bool) {
        let key = egui::Id::unique("open-compact-inspector");
        let was_open = ctx.data_mut(|data| {
            let previous = data.get_temp::<egui::Id>(key);
            data.remove::<egui::Id>(key);
            previous == Some(id)
        });
        if !clicked && !was_open {
            return;
        }
        let modal = egui::Modal::new(id).show(ctx, |ui| {
            let size = ctx.content_rect().size() - egui::vec2(52., 52.);
            ui.set_width(size.x.min(760.));
            let close = ui.button("Close").clicked();
            ui.allocate_ui(
                egui::vec2(ui.available_width(), (size.y - 38.).max(90.)),
                |ui| {
                    self.inspector_contents(ui);
                },
            );
            close
        });
        if !modal.inner && !modal.should_close() {
            ctx.data_mut(|data| data.insert_temp(key, id));
        }
    }

    // Identical names and paths can occur in unrelated sources. Keep the
    // selected item's origin visible without scrolling through provenance.
    fn inspector_origin(&self, ui: &mut egui::Ui, source_id: &str, item: &str) {
        if self.source_filter.is_some() || self.sources.len() < 2 {
            return;
        }
        let source = self
            .sources
            .iter()
            .find(|s| s.id == source_id && Some(&s.case_id) == self.active_case.as_ref())
            .map(|s| s.name.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(source_id);
        let label = format!("{source}  ·  {item}").replace(['\n', '\r'], " ");
        ui.add(egui::Label::new(RichText::new(label).color(theme::ACCENT)).truncate())
            .on_hover_ui(|ui| {
                ui.label(format!("{source} · {source_id}\n{item}"));
            });
    }

    fn navigate_byte_page(&mut self, offset: u64, target: u64) {
        let from = self.content_offset;
        if !self.request_content(offset) {
            return;
        }
        if offset > from {
            self.content_history.push_back(from);
            if self.content_history.len() > MAX_CONTENT_HISTORY {
                self.content_history.pop_front();
            }
        } else if self.content_history.back() == Some(&offset) {
            self.content_history.pop_back();
        }
        if self.effective_inspector() == InspectorTab::Hex {
            self.hex_scroll_target = Some(target);
        }
    }

    fn inspector_contents(&mut self, ui: &mut egui::Ui) {
        self.sync_artifact_reveal_selection();
        self.prepare_inline_file();
        let inline = self.tab == ResultsTab::Artifacts && self.inspector_file().is_some();
        let files = inline || matches!(self.tab, ResultsTab::Files | ResultsTab::Explorer);
        let has_selection = if self.tab == ResultsTab::Explorer {
            self.explorer
                .entries()
                .iter()
                .any(|file| Some(&file.id) == self.selected_file.as_ref())
        } else if files {
            inline || self.selected_file.is_some()
        } else {
            self.selected_artifact.is_some()
        };
        // Auxiliary windows paint below a modal. Hand off focus rather than
        // leaving the newly opened tool hidden behind the compact Inspector.
        let show_tool = |ui: &egui::Ui| {
            if ui.stack().contained_in(egui::UiKind::Modal) {
                ui.close_kind(egui::UiKind::Modal);
            }
        };
        let previous = self.inspector_tab;
        let compact = ui.available_width() < 610.;
        let use_picker = ui.available_width() < 488.;
        theme::strip(ui, |ui| {
            if !files
                && let Some(row) = self
                    .artifacts
                    .iter()
                    .find(|row| Some(&row.id) == self.selected_artifact.as_ref())
            {
                ui.spacing_mut().item_spacing.x = 10.;
                let kind = artifact_display::human(&row.artifact_type);
                let item = artifact_display::cells(row, false)[0];
                if !item.is_empty()
                    && item != row.artifact_type
                    && row.artifact_type != "web.favicon"
                {
                    ui.add(egui::Label::new(RichText::new(item).strong().size(16.)).truncate())
                        .on_hover_text(item);
                }
                ui.weak(kind);
                if self.source_filter.is_none()
                    && self.sources.len() > 1
                    && let Some(source) = self.sources.iter().find(|s| s.id == row.data_source_id)
                {
                    ui.weak(&source.name);
                }
                if let Some(time) = artifact_header_time(row) {
                    ui.weak(time);
                }
                return;
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.;
                ui.strong("Inspector");
                ui.weak(if !has_selection {
                    "No selection"
                } else if files {
                    "Indexed file"
                } else {
                    "Artifact"
                });
            });
            if compact {
                ui.spacing_mut().button_padding.x = 3.;
            } else {
                ui.add_space(18.);
            }
            if files {
                ui.add_enabled_ui(has_selection, |ui| {
                    let mut tabs = vec![
                        (InspectorTab::Preview, "Preview"),
                        (InspectorTab::Text, "Text"),
                        (InspectorTab::Hex, "Hex"),
                        (InspectorTab::Strings, "Strings"),
                        (InspectorTab::Application, "Application"),
                        (InspectorTab::Metadata, "Metadata"),
                        (InspectorTab::Artifacts, "Artifacts"),
                    ];
                    if inline {
                        tabs.insert(1, (InspectorTab::Parsed, "Parsed"));
                    } else if self.inspector_tab == InspectorTab::Parsed {
                        self.inspector_tab = InspectorTab::Preview;
                    }
                    let current = if has_selection {
                        self.inspector_tab
                    } else {
                        InspectorTab::Preview
                    };
                    if use_picker {
                        let title = tabs
                            .iter()
                            .find(|(tab, _)| *tab == current)
                            .map_or("Inspect", |(_, label)| *label);
                        let layer = ui.layer_id();
                        egui::ComboBox::from_id_salt("inspector-compact-tab")
                            .width(135.)
                            .height(260.)
                            .selected_text(title)
                            .show_ui(ui, |ui| {
                                theme::popup_above_modal(layer, ui);
                                for (tab, name) in tabs {
                                    ui.selectable_value(&mut self.inspector_tab, tab, name);
                                }
                            });
                        return;
                    }
                    ui.horizontal_wrapped(|ui| {
                        for (tab, name) in tabs {
                            let response = ui.selectable_label(current == tab, name);
                            if response.clicked() {
                                self.inspector_tab = tab;
                            }
                            if current == tab {
                                ui.painter().hline(
                                    response.rect.x_range(),
                                    response.rect.bottom(),
                                    egui::Stroke::new(1.5, theme::ACCENT),
                                );
                            }
                        }
                    });
                });
            }
        });
        if previous != self.inspector_tab {
            self.invalidate_hex_search();
            self.invalidate_content();
        }
        if !has_selection {
            if ui.available_height() < 96. {
                ui.weak("Select a result to inspect it.");
            } else {
                theme::placeholder(
                    ui,
                    "Select a result",
                    "Preview content, metadata, and linked artifacts.",
                    false,
                    0.,
                );
            }
            ui.take_available_space();
            return;
        }
        // Don't darken pixels at the edge of scrolled evidence previews.
        ui.spacing_mut().scroll.fade.strength = 0.;
        let selection = if files && !inline {
            &self.selected_file
        } else {
            &self.selected_artifact
        };
        let scroll_id = egui::Id::unique((
            "inspector-body",
            self.tab as u8,
            self.inspector_tab as u8,
            &self.active_case,
            selection,
        ));
        let hex = files && self.effective_inspector() == InspectorTab::Hex;
        let own_scroll = files
            && self.inspector_tab == InspectorTab::Preview
            && (self.preview_texture.is_some()
                || matches!(self.document.as_ref(), Some(Ok(doc)) if doc.manages_scroll()));
        let body = |ui: &mut egui::Ui| {
            if files {
                if self.inspector_file().is_none() {
                    ui.label("Select a file to inspect its indexed metadata.");
                    return;
                }
                if self
                    .inspector_file()
                    .is_some_and(|file| matches!(file.allocation.as_str(), "deleted" | "unallocated"))
                {
                    ui.weak("Recovered bytes may be incomplete or overwritten.");
                }
                if self.inspector_tab == InspectorTab::Parsed {
                    let mut reveal = std::mem::take(&mut self.artifact_reveal);
                    let mut reveal_request = None;
                    if let Some(row) = self.direct_artifact() {
                        ui.strong(artifact_display::human(&row.artifact_type));
                        artifact_display::source_line(ui, row, false);
                        reveal_request = artifact_display::details(ui, row, &mut reveal);
                    }
                    self.artifact_reveal = reveal;
                    self.dispatch_artifact_reveal(reveal_request);
                } else if self.inspector_tab == InspectorTab::Metadata {
                    let mut open_registry = false;
                    let mut add_gallery: Option<bool> = None;
                    let mut open_history = false;
                    if let Some(file) = self.inspector_file() {
                        self.inspector_origin(
                            ui,
                            &file.data_source_id,
                            display_file_name(&file.name),
                        );
                        ui.horizontal_wrapped(|ui| {
                            if file.kind == "file"
                                && matches!(file.allocation.as_str(), "allocated" | "derived")
                            {
                                open_registry = ui.button("Open as Registry hive").clicked();
                            }
                            if file.mime_type.starts_with("image/")
                                || file.mime_type.starts_with("video/")
                            {
                                let plain = ui.button("Add to media gallery").clicked();
                                let ocr = file.mime_type.starts_with("image/")
                                    && ui.button("Add to gallery with OCR").clicked();
                                if plain || ocr {
                                    add_gallery = Some(ocr);
                                }
                            }
                            if ui.button("View file history & evidence graph").clicked() {
                                open_history = true;
                            }
                        });
                    }
                    if let Some(ocr) = add_gallery
                        && let Some(file) = self.inspector_file().cloned()
                    {
                        show_tool(ui);
                        if let Some(request) = self.gallery.add(file, ocr)
                            && !self.dispatch(Command::Gallery(request.clone()))
                        {
                            self.gallery
                                .receive(request, Err("Worker unavailable".into()));
                        }
                    }
                    if open_history
                        && let Some(file) = self.inspector_file().cloned()
                    {
                        show_tool(ui);
                        self.open_history(file);
                    }
                    if open_registry
                        && let Some(file) = self.inspector_file().cloned()
                    {
                        self.open_registry_file(&file);
                        return;
                    }
                    if inline
                        && let Some(row) = self
                            .artifacts
                            .iter()
                            .find(|row| Some(&row.id) == self.selected_artifact.as_ref())
                    {
                        ui.separator();
                        ui.strong(format!(
                            "Artifact metadata · {}",
                            artifact_display::human(&row.artifact_type)
                        ));
                        let request =
                            artifact_display::details(ui, row, &mut self.artifact_reveal);
                        self.dispatch_artifact_reveal(request);
                        ui.separator();
                    }
                    let mut lab = std::mem::take(&mut self.lab);
                    let lab_request = self.inspector_file().and_then(|file| {
                        (file.kind == "file" && self.active_case.as_ref() == Some(&file.case_id))
                            .then(|| lab.ui(ui, file))
                            .flatten()
                    });
                    self.lab = lab;
                    if let Some(request) = lab_request
                        && !self.dispatch(Command::Lab(request))
                    {
                        self.lab.clear();
                    }
                    let Some(file) = self.inspector_file() else {
                        return;
                    };
                    fn reported(value: Option<&str>) -> std::borrow::Cow<'_, str> {
                        std::borrow::Cow::Borrowed(
                            value
                                .filter(|value| !value.is_empty())
                                .unwrap_or("Not reported"),
                        )
                    }
                    let source = self
                        .sources
                        .iter()
                        .find(|source| source.id == file.data_source_id);
                    ui.separator();
                    ui.weak("Indexed metadata · read-only").on_hover_text("Source geometry, file-system addresses, extents, alternate streams, slack, and istat are not available in this record.");
                    let mut count_buf = [0u8; 26];
                    let artifact_count_text = grouped_digits(file.artifact_count, &mut count_buf);
                    egui::Grid::new(("file-inspector", &file.id))
                        .num_columns(2)
                        .max_col_width((ui.available_width() - 160.).max(85.))
                        .spacing([16.0, 5.0])
                        .show(ui, |ui| {
                            use std::borrow::Cow;
                            for (label, value) in [
                                ("Name", Cow::Borrowed(file.name.as_str())),
                                ("Indexed path", artifact_display::path_cow(&file.path)),
                                ("Kind", Cow::Borrowed(file.kind.as_str())),
                                ("Extension", reported(Some(&file.extension))),
                                (
                                    "Size",
                                    file.size
                                        .map(|size| Cow::Owned(count_label(size, "byte")))
                                        .unwrap_or(Cow::Borrowed("Not reported")),
                                ),
                                ("Allocation", Cow::Borrowed(file.allocation.as_str())),
                                ("Owner", reported(file.owner.as_deref())),
                                ("Permissions", reported(file.permissions.as_deref())),
                                ("Effective MIME", reported(Some(&file.mime_type))),
                                (
                                    "Acquisition MIME",
                                    reported(Some(&file.acquisition_mime_type)),
                                ),
                                (
                                    "Detected MIME",
                                    reported(file.detected_mime_type.as_deref()),
                                ),
                                ("SHA-256", reported(file.hash.as_deref())),
                                ("Created", reported(file.created_at.as_deref())),
                                ("Modified", reported(file.modified_at.as_deref())),
                                ("Accessed", reported(file.accessed_at.as_deref())),
                                ("Artifact count", Cow::Borrowed(artifact_count_text)),
                                (
                                    "Source",
                                    Cow::Borrowed(
                                        source
                                            .map(|source| source.name.as_str())
                                            .unwrap_or(file.data_source_id.as_str()),
                                    ),
                                ),
                                ("Source ID", Cow::Borrowed(file.data_source_id.as_str())),
                                ("Parent ID", reported(file.parent_id.as_deref())),
                                ("File ID", Cow::Borrowed(file.id.as_str())),
                                (
                                    "Tags",
                                    if file.tags.is_empty() {
                                        Cow::Borrowed("None indexed")
                                    } else {
                                        Cow::Owned(file.tags.join(", "))
                                    },
                                ),
                            ] {
                                ui.strong(label);
                                ui.label(value.as_ref());
                                ui.end_row();
                            }
                        });
                    egui::CollapsingHeader::new("Detection and provenance").show(ui, |ui| {
                        ui.label(format!(
                            "Detected MIME confidence: {}",
                            file.detected_mime_confidence
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "Not reported".into())
                        ));
                        ui.label(format!(
                            "Detector: {} · version: {}",
                            reported(file.detected_mime_parser.as_deref()),
                            reported(file.detected_mime_version.as_deref())
                        ));
                        ui.label(format!(
                            "Case: {} · source: {} · file: {}",
                            self.active_case.as_deref().unwrap_or("Not reported"),
                            file.data_source_id,
                            file.id
                        ));
                        ui.label("Only values present in the indexed record are shown. Original evidence paths and unindexed geometry are not inferred.");
                    });
                    if let Some(preview) = &file.preview_text {
                        ui.separator();
                        ui.label("Indexed text preview (not a complete content read)");
                        ui.label(preview);
                    }
                } else if self.inspector_tab == InspectorTab::Artifacts {
                    let mut clicked_id = None;
                    {
                        let associated: Vec<&ArtifactRecord> = self
                            .inspector_file()
                            .map(|file| linked_artifacts_on_page(&self.artifacts, &file.id).collect())
                            .unwrap_or_default();
                        ui.label(format!(
                            "Linked artifacts on this loaded artifact page: {}",
                            associated.len()
                        ));
                        ui.label("This is not a complete list for the file. Artifact filters and result pagination can hide other matches; select another artifact page to inspect its links.");
                        if associated.is_empty() {
                            ui.label("No linked artifacts on this page.");
                        }
                        let mut render_linked = |ui: &mut egui::Ui, artifact: &ArtifactRecord| {
                            let title = artifact_display::table_title(artifact);
                            if ui
                                .button(format!(
                                    "{} · {} · {}",
                                    artifact.artifact_type,
                                    title,
                                    linked_artifact_source_label(artifact),
                                ))
                                .clicked()
                            {
                                clicked_id = Some(artifact.id.clone());
                            }
                        };
                        if associated.len() > 32 {
                            let row_height = ui.spacing().interact_size.y;
                            egui::ScrollArea::vertical()
                                .id_salt("inspector-linked-artifacts")
                                .auto_shrink([false, true])
                                .show_rows(ui, row_height, associated.len(), |ui, range| {
                                    for artifact in &associated[range] {
                                        render_linked(ui, artifact);
                                    }
                                });
                        } else {
                            for artifact in &associated {
                                render_linked(ui, artifact);
                            }
                        }
                    }
                    if let Some(id) = clicked_id {
                        self.invalidate_hex_search();
                        self.invalidate_content();
                        self.selected_artifact = Some(id);
                        self.selected_file = None;
                        self.tab = ResultsTab::Artifacts;
                    }
                } else if !hex
                    && matches!(
                        self.inspector_tab,
                        InspectorTab::Preview | InspectorTab::Application
                    )
                {
                    self.preview_ui(ui);
                } else if self
                    .inspector_file()
                    .is_some_and(|file| file.kind != "file")
                {
                    ui.label("Byte content is available only for indexed regular files.");
                } else if self.inspector_tab == InspectorTab::Strings {
                    let select_args = self.active_case.as_deref().and_then(|case_id| {
                        let file_id = self.inspector_file_id()?;
                        (self.strings_view.scope() != Some((case_id, file_id)))
                            .then(|| (case_id.to_owned(), file_id.to_owned()))
                    });
                    if let Some((case_id, file_id)) = select_args
                        && let Some(request) = self.strings_view.select_file(case_id, file_id)
                    {
                        self.dispatch_strings(request);
                    }
                    let outcome = self.strings_view.ui(ui);
                    if let Some(request) = outcome.request {
                        self.dispatch_strings(request);
                    }
                    if let Some(csv) = outcome.export_csv {
                        ui.ctx().copy_text(csv);
                        self.notice = Some("Copied CSV for this strings page to the clipboard; this is not a whole-file export.".into());
                    }
                } else {
                    let Some((file_size, file_salt)) = self
                        .inspector_file()
                        .map(|file| (file.size, egui::Id::unique(file.id.as_str())))
                    else {
                        return;
                    };
                    let read_window = bounded_inspector_window(
                        self.effective_inspector(),
                        self.max_content_bytes,
                    );
                    if file_size == Some(0) {
                        ui.weak("Empty file");
                        return;
                    }
                    if self.content.is_none()
                        && !self.content_loading
                        && self.content_error.is_none()
                    {
                        self.request_content(0);
                    }
                    let total = self
                        .content
                        .as_ref()
                        .map(|content| content.total)
                        .or(file_size)
                        .unwrap_or(0);
                    let previous = (self.content_offset > 0).then(|| {
                        self.content_history.back().copied().unwrap_or_else(|| {
                            self.content_offset.saturating_sub(read_window.unwrap_or(1))
                        })
                    });
                    let next = self.content.as_ref().and_then(|content| {
                        next_content_offset(content.offset, content.bytes.len(), content.total)
                    });
                    let mut do_find_hex = false;
                    let mut controls = |ui: &mut egui::Ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Byte offset");
                            let jump = ui.add(
                                egui::TextEdit::singleline(&mut self.byte_jump)
                                    .desired_width(122.)
                                    .hint_text("1024 or 0x400"),
                            );
                            if ui.button("Go").clicked()
                                || (jump.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                            {
                                let s = self.byte_jump.trim();
                                let parsed = s
                                    .strip_prefix("0x")
                                    .or_else(|| s.strip_prefix("0X"))
                                    .map_or_else(
                                        || s.parse::<u64>(),
                                        |v| u64::from_str_radix(v, 16),
                                    );
                                match parsed {
                                    Ok(target) if target < total => {
                                        self.content_history.clear();
                                        if self.request_content(target) && hex {
                                            self.hex_scroll_target = Some(target);
                                        }
                                    }
                                    _ => {
                                        self.content_error = Some(format!(
                                            "Enter a byte offset from 0 to {}",
                                            total.saturating_sub(1)
                                        ))
                                    }
                                }
                            }
                            if self.content_error.is_some() && ui.button("Retry").clicked() {
                                self.request_content(self.content_offset);
                            }
                            if ui
                                .add_enabled(
                                    !self.content_loading
                                        && read_window.is_some()
                                        && previous.is_some(),
                                    egui::Button::new("Previous page"),
                                )
                                .clicked()
                                && let Some(previous_offset) = previous
                            {
                                self.navigate_byte_page(previous_offset, previous_offset);
                            }
                            if ui
                                .add_enabled(
                                    !self.content_loading
                                        && read_window.is_some()
                                        && next.is_some(),
                                    egui::Button::new("Next page"),
                                )
                                .clicked()
                                && let Some(next_offset) = next
                            {
                                self.navigate_byte_page(next_offset, next_offset);
                            }
                            ui.label(format!(
                                "offset {} / {} bytes",
                                self.content_offset, total
                            ));
                        });
                        if hex {
                            let field_width = ui.available_width().clamp(0., 210.);
                            ui.horizontal_wrapped(|ui| {
                                ui.label("Find bytes");
                                let response = ui.add(
                                    egui::TextEdit::singleline(&mut self.hex_search_value)
                                        .desired_width(field_width)
                                        .hint_text("hex: 4d 5a or text: MZ"),
                                );
                                let submit = (response.lost_focus()
                                    && ui.input(|input| input.key_pressed(egui::Key::Enter)))
                                    || ui
                                        .add_enabled(
                                            !self.hex_search_loading,
                                            egui::Button::new("Find next"),
                                        )
                                        .on_hover_text(
                                            "Search up to 16 MiB from the current offset or previous match",
                                        )
                                        .clicked();
                                if submit && !self.hex_search_loading {
                                    do_find_hex = true;
                                }
                                if self.hex_search_loading && ui.button("Cancel search").clicked() {
                                    self.invalidate_hex_search();
                                    self.hex_search_status = Some(
                                        "Byte search cancelled; queued results will be ignored."
                                            .into(),
                                    );
                                }
                            });
                            if self.hex_search_loading {
                                ui.spinner();
                            }
                            if let Some(status) = &self.hex_search_status {
                                ui.label(status);
                            }
                            ui.separator();
                        }
                        if self.content_loading {
                            ui.spinner();
                            ui.label("Reading bounded evidence range…");
                        }
                        if let Some(error) = &self.content_error {
                            ui.colored_label(Color32::LIGHT_RED, error);
                        }
                    };
                    if hex {
                        let height = ui.available_height().max(0.);
                        let reserve = 3.
                            * (ui.text_style_height(&egui::TextStyle::Monospace)
                                + ui.spacing().item_spacing.y);
                        egui::ScrollArea::vertical()
                            .id_salt("hex-controls")
                            .min_scrolled_height(0.)
                            .max_height((height - reserve).max(height * 0.45))
                            .show(ui, controls);
                    } else {
                        controls(ui);
                    }
                    if do_find_hex && let Some(file) = self.inspector_file().cloned() {
                        self.find_hex_next(&file);
                    }
                    if !hex
                        && self.content_text.is_none()
                        && let Some(content) = &self.content
                    {
                        self.content_text = Some(ContentTextCache::from_bytes(&content.bytes));
                    }
                    if let Some(content) = &self.content {
                        if content.bytes.is_empty() {
                            ui.label("Empty file");
                        } else if hex {
                            let rows = content.bytes.len().div_ceil(16);
                            let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
                            let stride = row_height + ui.spacing().item_spacing.y;
                            if ui.available_height() < row_height {
                                return;
                            }
                            let page = egui::ScrollArea::horizontal()
                                .min_scrolled_width(0.)
                                .id_salt(("hex-columns", file_salt))
                                .show(ui, |ui| {
                                    if ui.available_height() >= stride + row_height {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("Offset            00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  | ASCII")
                                                    .monospace()
                                                    .color(theme::SECONDARY),
                                            )
                                            .extend(),
                                        );
                                    }
                                    let mut area = egui::ScrollArea::vertical()
                                        .id_salt(("hex-rows", file_salt, content.offset))
                                        .auto_shrink([false, false])
                                        .min_scrolled_height(0.)
                                        .max_height(ui.available_height().max(0.));
                                    if let Some(target) = self.hex_scroll_target.take()
                                        && target >= content.offset
                                        && target - content.offset < content.bytes.len() as u64
                                    {
                                        area = area.vertical_scroll_offset(
                                            ((target - content.offset) / 16) as f32 * stride,
                                        );
                                    }
                                    let scrolled = area.show_rows(ui, row_height, rows, |ui, visible| {
                                        hex_selection::interact(
                                            ui,
                                            &mut self.hex_selection,
                                            &content.bytes,
                                            content.offset,
                                            visible.clone(),
                                            stride,
                                        );
                                        for row in visible {
                                            let start = row * 16;
                                            let end = (start + 16).min(content.bytes.len());
                                            let Some(offset) = content.offset.checked_add(start as u64)
                                            else {
                                                continue;
                                            };
                                            let chunk = &content.bytes[start..end];
                                            let job = highlighted_hex_row(
                                                ui,
                                                chunk,
                                                offset,
                                                self.hex_search_match,
                                                self.hex_selection,
                                                start,
                                            );
                                            ui.add(egui::Label::new(job).extend().selectable(false));
                                        }
                                    });
                                    if ui.rect_contains_pointer(scrolled.inner_rect)
                                        && !self.content_loading
                                    {
                                        let dy = ui.input(|i| i.smooth_scroll_delta.y);
                                        let y = scrolled.state.clamped_offset().y;
                                        if dy < 0.
                                            && y + scrolled.inner_rect.height()
                                                >= scrolled.content_size.y - 1.
                                        {
                                            return next.map(|offset| (offset, offset));
                                        } else if dy > 0. && y <= 0. {
                                            return previous
                                                .map(|offset| (offset, self.content_offset - 1));
                                        }
                                    }
                                    None
                                })
                                .inner;
                            if let Some((offset, target)) = page {
                                ui.input_mut(|i| i.smooth_scroll_delta.y = 0.);
                                self.navigate_byte_page(offset, target);
                            }
                        } else if let Some(cached) = &self.content_text
                            && let Some(file) = self.inspector_file()
                        {
                            if cached.had_invalid_utf8 {
                                ui.label("This window contains non-UTF-8 bytes; replacements are shown. Use Hex for exact bytes.");
                            }
                            let line = self
                                .line_starts
                                .iter()
                                .rev()
                                .find(|p| p.0 == content.offset);
                            if content.offset != 0 && line.is_none() {
                                ui.weak("Line numbers relative to this byte window");
                            }
                            document::source_at(
                                ui,
                                &file.name,
                                &file.mime_type,
                                &cached.text,
                                line.map_or(1, |p| p.1),
                            );
                        }
                    }
                }
            } else if let Some(artifact) = self
                .artifacts
                .iter()
                .find(|artifact| Some(&artifact.id) == self.selected_artifact.as_ref())
            {
                if let Some(state) = &self.inline_file {
                    match &state.result {
                        None => {
                            ui.spinner();
                            ui.weak("Loading indexed file…");
                        }
                        Some(Err(error)) => {
                            ui.weak(error);
                        }
                        Some(Ok(_)) => {}
                    }
                }
                let favicon = artifact.artifact_type == "web.favicon";
                let mut ticket = None;
                if favicon {
                    let [url, browser, profile, _] = artifact_display::cells(artifact, false);
                    ui.horizontal(|ui| {
                        if self.tab == ResultsTab::Artifacts
                            && self.sources_verified
                            && !self.artifacts_loading
                            && self.active_case.as_deref() == Some(artifact.case_id.as_str())
                        {
                            ticket = self.favicon_view.show(ui, artifact);
                        }
                        ui.vertical(|ui| {
                            ui.add(egui::Label::new(RichText::new(url).strong()).truncate())
                                .on_hover_text(url);
                            ui.add(egui::Label::new(format!("{browser}  ·  {profile}")).truncate());
                        });
                    });
                    ui.horizontal_wrapped(|ui| {
                        if let Some(size) = artifact.details["attributes"]["data_size"].as_u64() {
                            ui.weak(grouped_label(size, " bytes"));
                        }
                        if let Some(t) = artifact.details["attributes"]["expires_at"].as_str() {
                            ui.weak(format!("Expires {t}"));
                        }
                        if ui.small_button("Copy URL").clicked() {
                            ui.ctx().copy_text(url.to_owned());
                        }
                    });
                }
                let linked = self.sources_verified
                    && !self.artifacts_loading
                    && self.active_case.as_ref() == Some(&artifact.case_id);
                let open = artifact_display::source_line(ui, artifact, linked);
                let mail = matches!(
                    artifact.artifact_type.as_str(),
                    "email.message" | "email.attachment"
                ) && self.sources_verified
                    && !self.artifacts_loading
                    && self.reader.show(ui, artifact, self.artifact_request_id);
                let mut reveal_request = None;
                if favicon {
                    ui.collapsing("Record details and provenance", |ui| {
                        reveal_request =
                            artifact_display::details(ui, artifact, &mut self.artifact_reveal);
                    });
                } else {
                    reveal_request =
                        artifact_display::details(ui, artifact, &mut self.artifact_reveal);
                }
                let source = (open && artifact_allows_source_navigation(artifact)).then(|| {
                    Command::SourceFile(
                        self.artifact_request_id,
                        artifact.case_id.clone(),
                        artifact.data_source_id.clone(),
                        artifact.id.clone(),
                    )
                });
                if mail
                    && !self.dispatch(Command::Mail(
                        self.artifact_request_id,
                        Box::new(artifact.clone()),
                    ))
                {
                    self.reader.result = Some(Err("Reader busy".into()));
                }
                if let Some(cmd) = source {
                    self.dispatch(cmd);
                }
                if let Some(ticket) = ticket
                    && !self.dispatch(Command::Favicon(ticket.clone()))
                {
                    self.favicon_view.finish(
                        ui.ctx(),
                        ticket,
                        Err("Favicon worker busy or unavailable.".into()),
                    );
                }
                self.dispatch_artifact_reveal(reveal_request);
            } else {
                ui.label("Select an artifact to inspect its details and provenance.");
            }
        };
        if hex || own_scroll {
            // The grid and controls have separate viewports, not a scrolling parent.
            ui.push_id(scroll_id, body);
        } else {
            egui::ScrollArea::vertical()
                .id_salt(scroll_id)
                .min_scrolled_height(0.)
                .show(ui, body);
        }
        // A resizable egui Panel must consume its available height. Otherwise
        // short metadata content shrinks the panel to its minimum and persists
        // that height, clipping the Preview/Strings controls below the window.
        ui.take_available_space();
    }

    fn results(
        &mut self,
        ui: &mut egui::Ui,
        inline_inspector: Option<egui::Id>,
        dock_accounts: bool,
    ) {
        egui::CentralPanel::default()
            .frame(theme::panel())
            .show(ui, |ui| {
                if self.active_case.is_none() {
                    match self.case_list_state() {
                        CaseListState::Loading => {
                            ui.vertical_centered(|ui| {
                                ui.add_space((ui.available_height() * 0.5 - 30.).max(0.));
                                ui.add(egui::Spinner::new().size(24.).color(theme::ACCENT));
                                ui.label("Loading cases…");
                            });
                        }
                        CaseListState::Failed => theme::placeholder(
                            ui,
                            "Could not load cases",
                            "Check the workspace error before continuing.",
                            false,
                            0.,
                        ),
                        CaseListState::Ready => theme::placeholder(
                            ui,
                            "Open a forensic case",
                            "Select a case in the explorer, or create a new case.",
                            false,
                            0.,
                        ),
                    }
                    return;
                }
                if let Some(err) = self.sources_error.clone() {
                    ui.vertical_centered(|ui| {
                        ui.add_space((ui.available_height() * 0.4 - 40.).max(0.));
                        ui.heading("Could not load case workspace");
                        ui.add_space(6.);
                        ui.label(RichText::new(err).color(theme::MUTED));
                        ui.add_space(10.);
                        if self.online
                            && let Some(case_id) = self.active_case.clone()
                            && ui.button("Retry").clicked()
                        {
                            self.sources_error = None;
                            if !self.dispatch(Command::OpenCase(case_id.clone())) {
                                self.pending_open_case_retry = Some(case_id);
                            }
                        }
                    });
                    return;
                }
                if self.preferences_loading || !self.sources_verified {
                    ui.spinner();
                    ui.label("Loading saved case workspace and current source index…");
                    return;
                }
                if self.sources.is_empty() {
                    // A new case has nothing to search yet. Do not suggest that
                    // changing a filter will produce evidence or show a second
                    // blank Inspector below the empty state.
                    let editable = self.cases.iter().any(|case| {
                        Some(&case.id) == self.active_case.as_ref() && case.status == "open"
                    });
                    ui.vertical_centered(|ui| {
                        ui.add_space((ui.available_height() * 0.5 - 54.).max(0.));
                        ui.heading("No data sources");
                        if editable {
                            ui.weak("Add a directory or disk image to this case.");
                            ui.add_space(8.);
                            let add = egui::Button::new((
                                Self::database_icon(Color32::WHITE),
                                RichText::new("Add data source").color(Color32::WHITE),
                            ))
                            .fill(theme::PRIMARY)
                            .min_size(egui::vec2(144., 32.));
                            if ui
                                .add_enabled(
                                    self.online
                                        && self.deletion_pending.is_none()
                                        && self.deletion_target.is_none(),
                                    add,
                                )
                                .clicked()
                            {
                                self.new_source = true;
                            }
                        } else {
                            ui.weak("Open an editable case to add a data source.");
                        }
                    });
                    return;
                }
                let mut target = self.tab;
                let mut inspect = false;
                if self.navigation.visible(ResultsTab::Files)
                    || self.navigation.visible(ResultsTab::Artifacts)
                {
                    theme::strip(ui, |ui| {
                        let tabs = [
                            (ResultsTab::Files, "Files"),
                            (ResultsTab::Artifacts, "Artifacts"),
                            (ResultsTab::Cypher, "Query"),
                            (ResultsTab::Compare, "Compare"),
                            (ResultsTab::Accounts, "OS Accounts"),
                            (ResultsTab::Summary, "Source summary"),
                            (ResultsTab::Explorer, "Source explorer"),
                            (ResultsTab::Browser, "Web Artifacts"),
                            (ResultsTab::Geolocation, "Geolocation"),
                            (ResultsTab::DeletedFiles, "Deleted files"),
                            (ResultsTab::Registry, "Registry"),
                        ];
                        let tab_button =
                            |ui: &mut egui::Ui, target: &mut ResultsTab, tab, name: &str| {
                                if self.navigation.visible(tab) {
                                    ui.selectable_value(target, tab, name);
                                } else {
                                    ui.add_enabled(false, egui::Button::selectable(false, name))
                                        .on_disabled_hover_text(self.navigation.reason(tab));
                                }
                            };
                        let width = ui.available_width();
                        let visible = if width < 415. || inline_inspector.is_some() {
                            2.min(tabs.len())
                        } else if width < 760. {
                            3.min(tabs.len())
                        } else if width < 965. {
                            6.min(tabs.len())
                        } else {
                            tabs.len()
                        };
                        for &(tab, name) in &tabs[..visible] {
                            tab_button(ui, &mut target, tab, name);
                        }
                        if visible < tabs.len() {
                            let others = &tabs[visible..];
                            let title = others
                                .iter()
                                .find(|(tab, _)| *tab == target)
                                .map(|(_, name)| *name)
                                .unwrap_or("More views");
                            egui::ComboBox::from_id_salt("compact-views")
                                .selected_text(title)
                                .show_ui(ui, |ui| {
                                    for &(tab, name) in others {
                                        tab_button(ui, &mut target, tab, name);
                                    }
                                });
                        }
                        if inline_inspector.is_some() {
                            inspect = ui
                                .button("Inspector")
                                .on_hover_text("Open Inspector")
                                .clicked();
                        }
                    });
                }
                if self.tab != target {
                    self.explorer_tab(target);
                } else if let Some(id) = inline_inspector {
                    self.inspector_modal(ui.ctx(), id, inspect);
                }
                if self.tab == ResultsTab::Registry {
                    self.registry_panel(ui);
                    return;
                }
                if self.registry_view.scope().is_some() {
                    self.registry_view.clear();
                }
                if self.tab == ResultsTab::Files && self.registry_file_only {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong("Linked source file");
                        if ui.button("Return to filtered files").clicked() {
                            self.refresh_files(None);
                        }
                    });
                    if let Some(file) = self.files.first() {
                        let path = artifact_display::path_cow(&file.path);
                        let title = artifact_display::single_line_cow(path.as_ref());
                        ui.add(egui::Label::new(RichText::new(title.as_ref()).monospace()).truncate())
                            .on_hover_ui(|ui| {
                                ui.label(path.as_ref());
                            });
                    }
                    ui.weak("File filters are suspended for this selection.");
                    return;
                }
                if self.tab == ResultsTab::Geolocation {
                    self.sync_geolocation_scope();
                    let outcome = self.geolocation_view.ui(ui);
                    if let Some(request) = outcome.request {
                        self.geo_navigation = None;
                        self.dispatch_geolocation(request);
                    }
                    if let Some(selection) = outcome.navigate {
                        self.open_geolocation_artifact(selection);
                    }
                    if self.geo_navigation.is_some() {
                        ui.spinner();
                        ui.label("Locating the exact artifact in at most 5,000 indexed rows…");
                    }
                    return;
                }
                if self.tab == ResultsTab::DeletedFiles {
                    self.sync_deleted_files_scope();
                    let keys = self.table_keys_available(ui);
                    let outcome = self.deleted_files_view.ui(ui, keys);
                    if let Some(request) = outcome.request {
                        self.dispatch_deleted_files(request);
                    }
                    if let Some(selection) = outcome.open_in_files {
                        self.open_deleted_in_files(selection);
                    }
                    return;
                }
                if self.tab == ResultsTab::Browser {
                    self.sync_web_artifact_tree_scope();
                    let outcome = self.web_artifact_tree_view.ui(ui);
                    if let Some(request) = outcome.request {
                        self.dispatch_web_artifact_tree(request);
                    }
                    if let Some(selection) = outcome.selected {
                        self.open_web_category(selection);
                    }
                    return;
                }
                if self.tab == ResultsTab::Accounts {
                    self.sync_os_accounts_scope();
                    let source_name = self
                        .source_filter
                        .as_deref()
                        .and_then(|id| self.sources.iter().find(|s| s.id == id))
                        .map(|s| s.name.as_str());
                    let requests = self.os_accounts_view.show(ui, source_name, dock_accounts);
                    self.dispatch_os_accounts(requests);
                    return;
                }
                if self.tab == ResultsTab::Cypher {
                    let source_name = self
                        .source_filter
                        .as_deref()
                        .and_then(|id| self.sources.iter().find(|s| s.id == id))
                        .map(|s| s.name.as_str());
                    let outcome = self.cypher_view.ui(ui, source_name);
                    if let Some(query) = outcome.run_query {
                        self.run_cypher_query(query);
                    }
                    if let Some((source_id, file_id)) = outcome.open_source {
                        if let Some(case_id) = self.active_id() {
                            self.content_request_id = self.content_request_id.wrapping_add(1);
                            let g = self.content_request_id;
                            self.dispatch(Command::SourceFile(g, case_id, source_id, file_id));
                        }
                    }
                    return;
                }
                if self.tab == ResultsTab::Compare {
                    let outcome = self.compare_view.ui(ui, &self.sources, &self.source_groups);
                    if let Some(query) = outcome.run {
                        self.run_compare(query);
                    }
                    if let Some((source_id, file_id)) = outcome.open_source {
                        if let Some(case_id) = self.active_id() {
                            self.content_request_id = self.content_request_id.wrapping_add(1);
                            let g = self.content_request_id;
                            self.dispatch(Command::SourceFile(g, case_id, source_id, file_id));
                        }
                    }
                    return;
                }
                if self.tab == ResultsTab::Summary {
                    self.source_summary_panel(ui);
                    return;
                }
                if self.tab == ResultsTab::Explorer {
                    self.explorer_table(ui);
                    return;
                }
                // Only scroll the entire pane if the toolbar, table header, one
                // full row and pager cannot fit. At 800×520 with the Inspector
                // docked we have ~185 points; keep the ordinary pager pinned.
                let scoped = match self.tab {
                    ResultsTab::Files => self.browser_file_scope.is_some(),
                    ResultsTab::Artifacts => self.browser_artifact_scope.is_some(),
                    _ => false,
                };
                let encryption = self.tab == ResultsTab::Artifacts
                    && self.applied_artifact_type == WorkspaceOptions::ENCRYPTION;
                let event_log = self.tab == ResultsTab::Artifacts
                    && self.applied_artifact_type.contains("event_log");
                let required = if encryption {
                    268.
                } else if event_log {
                    216.
                } else if scoped {
                    207.
                } else {
                    176.
                };
                if ui.available_height() < required {
                    ui.spacing_mut().scroll.dormant_handle_opacity = 0.85;
                    egui::ScrollArea::vertical()
                        .id_salt(("short-results", &self.active_case, self.tab as u8))
                        .min_scrolled_height(0.)
                        .show(ui, |ui| {
                            ui.allocate_ui(egui::vec2(ui.available_width(), 285.), |ui| {
                                self.result_rows(ui)
                            });
                        });
                } else {
                    self.result_rows(ui);
                }
            });
    }

    fn file_filter_button(&mut self, ui: &mut egui::Ui, filtered: bool, inline: bool) {
        let title = if filtered && !inline {
            "File filters · active"
        } else {
            "File filters"
        };
        if ui
            .add(egui::Button::selectable(filtered, title))
            .on_hover_text(if filtered {
                "Edit active file filters"
            } else {
                "Filter indexed files"
            })
            .clicked()
        {
            self.filters_open = true;
        }
    }

    fn artifact_type_controls(&mut self, ui: &mut egui::Ui, narrow: bool) -> bool {
        let input = ui
            .add(
                egui::TextEdit::singleline(&mut self.artifact_type_input)
                    .desired_width(
                        (ui.available_width() - if narrow { 121. } else { 282. }).clamp(95., 280.),
                    )
                    .hint_text(if narrow {
                        "e.g. web.history"
                    } else {
                        "Exact type, e.g. browser.history"
                    }),
            )
            .on_hover_text("Match an exact artifact type within the current text search.");
        let apply = ui
            .button(if narrow { "Filter" } else { "Filter type" })
            .clicked()
            || (input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        let clear = !self.applied_artifact_type.is_empty()
            && ui
                .button(if narrow { "Clear" } else { "Clear type" })
                .clicked();
        if !apply && !clear {
            return false;
        }
        if clear {
            self.artifact_type_input.clear();
        }
        self.options.high_entropy = false;
        self.applied_artifact_type = self.artifact_type_input.trim().to_owned();
        self.browser_artifact_scope = None;
        self.artifact_facets_view.clear_selection();
        self.artifact_history.clear();
        self.refresh_artifacts(None);
        true
    }

    fn active_group_source_ids(&self) -> Option<Vec<String>> {
        let gid = self.active_source_group.as_deref()?;
        self.source_groups
            .iter()
            .find(|g| g.id == gid)
            .map(|g| g.source_ids.clone())
    }

    fn select_source_group(&mut self, group_id: Option<String>) {
        self.source_filter = None;
        self.active_source_group = group_id;
        self.clear_scoped_pages();
        self.file_history.clear();
        self.artifact_history.clear();
        self.refresh_files(None);
        self.refresh_artifacts(None);
        self.sync_navigation();
    }

    fn run_compare(&mut self, query: martyrdom_api::compare::SourceComparisonQuery) {
        let Some(case_id) = self.active_id() else {
            return;
        };
        self.compare_request_id = self.compare_request_id.wrapping_add(1);
        let request_id = self.compare_request_id;
        self.compare_view.begin_request(request_id);
        if !self.dispatch(Command::Compare {
            case_id,
            request_id,
            query,
        }) {
            self.compare_view
                .apply_result(request_id, Err("Compare worker unavailable.".into()));
        }
    }

    fn open_multi_analysis(&mut self, source_ids: Vec<String>) {
        let Some(first) = source_ids.first().cloned() else {
            return;
        };
        self.analysis_source = Some(first);
        self.analysis_sources = source_ids;
        self.analysis_picker = Default::default();
        self.analysis_selection.clear();
        self.analysis_custom = false;
        self.analysis_decrypt_logins = false;
        self.analysis_decrypt_chromium = false;
        self.analysis_decrypt_electron = false;
        self.analysis_decrypt_zoom = false;
        self.analysis_decrypt_dropbox = false;
        self.analysis_telegram_recover_auth_keys = false;
        self.analysis_decrypt_whatsapp = false;
        self.analysis_defender_extract_sample = false;
        self.analysis_ai_ide_capture_secret_env = false;
        self.clear_analysis_secrets();
        self.analysis_open = true;
    }

    fn run_cypher_query(&mut self, query: String) {
        let Some(case_id) = self.active_id() else {
            return;
        };
        self.cypher_request_id = self.cypher_request_id.wrapping_add(1);
        let request_id = self.cypher_request_id;
        self.cypher_view.begin_request(request_id);
        let source_id = self.source_filter.clone();
        if !self.dispatch(Command::Cypher {
            case_id,
            source_id,
            request_id,
            query,
        }) {
            self.cypher_view
                .apply_result(request_id, Err("Cypher worker unavailable.".into()));
        }
    }

    fn active_event_id_filters(&self) -> Vec<String> {
        let mut out = Vec::new();
        for tok in self.search_text.split_whitespace() {
            if let Some((k, v)) = tok.split_once(':')
                && matches!(k.to_ascii_lowercase().as_str(), "event_id" | "eventid" | "eid")
            {
                for id in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !out.iter().any(|existing: &String| existing == id) {
                        out.push(id.to_owned());
                    }
                }
            }
        }
        out
    }

    fn toggle_event_id_filter(&mut self, event_id: &str) {
        let mut ids = self.active_event_id_filters();
        if let Some(pos) = ids.iter().position(|id| id == event_id) {
            ids.remove(pos);
        } else {
            ids.push(event_id.to_owned());
        }
        let mut other_tokens: Vec<&str> = self
            .search_text
            .split_whitespace()
            .filter(|tok| {
                tok.split_once(':').map_or(true, |(k, _)| {
                    !matches!(k.to_ascii_lowercase().as_str(), "event_id" | "eventid" | "eid")
                })
            })
            .collect();
        let eid_token = if ids.is_empty() {
            None
        } else {
            Some(format!("event_id:{}", ids.join(",")))
        };
        if let Some(ref t) = eid_token {
            other_tokens.insert(0, t.as_str());
        }
        self.search_text = other_tokens.join(" ");
        self.apply_search();
    }

    fn open_event_log_in_cypher(&mut self) {
        let ids = self.active_event_id_filters();
        let query = if ids.len() == 1 {
            format!(
                "MATCH (e:EventLog)\nWHERE e.event_id = {}\nRETURN e.timestamp, e.event_id, e.channel, e.computer, e.title\nORDER BY e.timestamp DESC\nLIMIT 200",
                ids[0]
            )
        } else if !ids.is_empty() {
            format!(
                "MATCH (e:EventLog)\nWHERE e.event_id IN [{}]\nRETURN e.timestamp, e.event_id, e.channel, e.computer, e.title\nORDER BY e.timestamp DESC\nLIMIT 200",
                ids.join(", ")
            )
        } else {
            "MATCH (e:EventLog)\nRETURN e.event_id, COUNT(e) AS count\nORDER BY count DESC\nLIMIT 50"
                .into()
        };
        self.cypher_view.query_text = query.clone();
        self.cypher_view.mode = cypher_view::CypherViewMode::Table;
        self.explorer_tab(ResultsTab::Cypher);
        self.run_cypher_query(query);
    }

    fn result_rows(&mut self, ui: &mut egui::Ui) {
        // A two-line toolbar can displace every row when the progress dock
        // is visible at 200% zoom. Keep the whole search on one line here.
        let inline_filters =
            self.tab == ResultsTab::Files && single_pane(ui.ctx().content_rect().width());
        let inline_artifacts = self.tab == ResultsTab::Artifacts && ui.clip_rect().height() < 126.;
        let mut filtered = false;
        if self.tab == ResultsTab::Artifacts {
            if let Some(scope) = &self.browser_artifact_scope {
                let label = format!(
                    "Browser profile: {} · {}",
                    scope.source_id, scope.profile_path
                );
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [(ui.available_width() - 145.).max(40.), 24.],
                        egui::Label::new(&label).truncate(),
                    )
                    .on_hover_text(&label);
                    if ui.button("Clear browser profile").clicked() {
                        self.browser_artifact_scope = None;
                        self.artifact_history.clear();
                        self.refresh_artifacts(None);
                    }
                });
            }
            if !inline_artifacts {
                if let Some(gid) = self.active_source_group.clone()
                    && let Some(grp) = self.source_groups.iter().find(|g| g.id == gid).cloned()
                {
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            theme::ACCENT,
                            format!("Group: {} ({} sources)", grp.name, grp.source_ids.len()),
                        );
                        if ui.small_button("Clear group").clicked() {
                            self.select_source_group(None);
                        }
                    });
                }
                let narrow = ui.available_width() < 392.;
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(if narrow { "Groups" } else { "Artifact groups" })
                        .on_hover_text("Browse artifact groups")
                        .clicked()
                    {
                        self.catalog_open = true;
                    }
                    self.artifact_type_controls(ui, narrow);
                    if self.sources.len() >= 2 && self.source_filter.is_none() {
                        ui.separator();
                        ui.selectable_value(
                            &mut self.artifact_split,
                            ArtifactSplitMode::Combined,
                            "Combined",
                        );
                        ui.selectable_value(
                            &mut self.artifact_split,
                            ArtifactSplitMode::BySource,
                            "Split by image",
                        );
                        if !self.source_groups.is_empty() {
                            ui.selectable_value(
                                &mut self.artifact_split,
                                ArtifactSplitMode::ByGroup,
                                "Split by group",
                            );
                        } else if self.artifact_split == ArtifactSplitMode::ByGroup {
                            self.artifact_split = ArtifactSplitMode::Combined;
                        }
                    }
                });
            }
            if self.applied_artifact_type == WorkspaceOptions::ENCRYPTION {
                if ui
                    .checkbox(&mut self.options.high_entropy, "High entropy only")
                    .changed()
                {
                    self.artifact_history.clear();
                    self.refresh_artifacts(None);
                }
                ui.label("High entropy alone does not establish encryption. Compressed data can look similar.");
            }
            if !inline_artifacts && self.applied_artifact_type.contains("event_log") {
                const EVENT_ID_PRESETS: &[(&str, &str)] = &[
                    ("4624", "4624 Logon"),
                    ("4625", "4625 Failed"),
                    ("4672", "4672 Priv"),
                    ("4688", "4688 Process"),
                    ("4720", "4720 UserAdd"),
                    ("7045", "7045 Service"),
                    ("1102", "1102 Cleared"),
                ];
                let active_ids = self.active_event_id_filters();
                let mut toggle_id: Option<&'static str> = None;
                let mut open_cypher = false;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.;
                    ui.weak("Event IDs:");
                    for &(eid, label) in EVENT_ID_PRESETS {
                        let active = active_ids.iter().any(|id| id == eid);
                        if ui
                            .add(egui::Button::selectable(active, egui::RichText::new(label).small()))
                            .on_hover_text(format!("Toggle event_id:{eid} filter"))
                            .clicked()
                        {
                            toggle_id = Some(eid);
                        }
                    }
                    if ui
                        .add(egui::Button::new(egui::RichText::new("Query in Cypher").small()))
                        .on_hover_text("Open these Event Log filters in the BloodHound/Cypher Query workbench")
                        .clicked()
                    {
                        open_cypher = true;
                    }
                });
                if let Some(eid) = toggle_id {
                    self.toggle_event_id_filter(eid);
                }
                if open_cypher {
                    self.open_event_log_in_cypher();
                    return;
                }
            }
            self.sync_artifact_facets_scope();
            if self.catalog_open {
                let ctx = ui.ctx().clone();
                let modal =
                    egui::Modal::new(egui::Id::unique("artifact-catalog")).show(&ctx, |ui| {
                        ui.set_width((ctx.content_rect().width() - 66.).min(680.));
                        let reserve = if ctx.content_rect().height() < 370. {
                            style_scrollable_form(ui);
                            83.
                        } else {
                            116.
                        };
                        let outcome = egui::ScrollArea::vertical()
                            .id_salt("catalog-body")
                            .max_height((ctx.content_rect().height() - reserve).max(100.))
                            .show(ui, |ui| self.artifact_facets_view.ui(ui))
                            .inner;
                        ui.separator();
                        if ui.button("Close").clicked() {
                            self.catalog_open = false;
                        }
                        outcome
                    });
                if modal.should_close() {
                    self.catalog_open = false;
                }
                if let Some(request) = modal.inner.request {
                    self.dispatch_artifact_facets(request);
                }
                if let Some(selection) = modal.inner.selected {
                    self.catalog_open = false;
                    self.open_artifact_facet(selection);
                }
            }
        }
        if self.tab == ResultsTab::Files {
            if let Some(scope) = &self.browser_file_scope {
                let label = format!(
                    "Browser evidence: {} · {} · {}",
                    scope.source_id, scope.profile_path, scope.web_category
                );
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [(ui.available_width() - 165.).max(40.), 24.],
                        egui::Label::new(&label).truncate(),
                    )
                    .on_hover_text(&label);
                    if ui.button("Clear browser category").clicked() {
                        self.browser_file_scope = None;
                        self.file_history.clear();
                        self.refresh_files(None);
                    }
                });
            }
            filtered = self.file_kind_filter.is_some()
                || self.file_allocation_filter.is_some()
                || self.file_derived_filter.is_some()
                || self.options.file_tag.is_some()
                || self.mime_family_filter.is_some()
                || !self.applied_mime_type.is_empty();
            if !inline_filters {
                self.file_filter_button(ui, filtered, false);
            }
            // egui keeps only one memory-backed popup open. Using a modal for
            // the form lets each nested ComboBox own its own popup safely.
            if self.filters_open {
                let ctx = ui.ctx().clone();
                let modal = egui::Modal::new(egui::Id::unique("file-filters-modal"))
                    .show(&ctx, |ui| {
                let width = (ctx.content_rect().width() - 42.).min(476.);
                let stacked = width < 426.;
                ui.set_width(width);
                ui.horizontal(|ui| {
                    ui.strong("Filter indexed files");
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Done").clicked() { self.filters_open = false; }
                        if ui.add_enabled(filtered, egui::Button::new("Clear filters")).clicked() {
                            self.file_kind_filter = None;
                            self.file_allocation_filter = None;
                            self.file_derived_filter = None;
                            self.options.file_tag = None;
                            self.mime_family_filter = None;
                            self.mime_type_input.clear();
                            self.applied_mime_type.clear();
                            self.browser_file_scope = None;
                            self.file_history.clear();
                            self.refresh_files(None);
                        }
                    });
                });
                ui.separator();
                let previous_kind = self.file_kind_filter.clone();
                let previous_allocation = self.file_allocation_filter.clone();
                let previous_derived = self.file_derived_filter;
                let previous_family = self.mime_family_filter.clone();
                let mut exact_mime_changed = false;
                let previous_tag = self.options.file_tag.clone();
                // Both Modal and ComboBox use Order::Foreground. Reopening the
                // modal can otherwise put a previously used popup behind it.
                let form_layer = ui.layer_id();
                let above_form = |popup: &egui::Ui| theme::popup_above_modal(form_layer, popup);
                if stacked { style_scrollable_form(ui); }
                egui::ScrollArea::vertical().id_salt("file-filter-scroll")
                    .max_height((ctx.content_rect().height() - 88.).max(100.))
                    .show(ui, |ui| {
                egui::Grid::new(("file-filter-fields", stacked)).num_columns(if stacked { 2 } else { 4 }).spacing([8.,6.]).show(ui, |ui| {
                    ui.label("File kind");
                    egui::ComboBox::from_id_salt("file-kind-filter").width(117.)
                        .selected_text(self.file_kind_filter.as_deref().unwrap_or("All"))
                        .show_ui(ui, |ui| {
                            above_form(ui);
                            ui.selectable_value(&mut self.file_kind_filter, None, "All");
                            ui.selectable_value(
                                &mut self.file_kind_filter,
                                Some("file".into()),
                                "Files",
                            );
                            ui.selectable_value(
                                &mut self.file_kind_filter,
                                Some("directory".into()),
                                "Directories",
                            );
                        });
                    if stacked { ui.end_row(); }
                    ui.label("Ancestry");
                    egui::ComboBox::from_id_salt("file-derived-filter").width(125.)
                        .selected_text(match self.file_derived_filter {
                            None => "All",
                            Some(true) => "Derived",
                            Some(false) => "Original",
                        })
                        .show_ui(ui, |ui| {
                            above_form(ui);
                            ui.selectable_value(&mut self.file_derived_filter, None, "All");
                            ui.selectable_value(&mut self.file_derived_filter, Some(true), "Derived");
                            ui.selectable_value(&mut self.file_derived_filter, Some(false), "Original");
                        });
                    ui.end_row();
                    ui.label("Allocation");
                    egui::ComboBox::from_id_salt("file-allocation-filter").width(117.)
                        .selected_text(self.file_allocation_filter.as_deref().unwrap_or("All"))
                        .show_ui(ui, |ui| {
                            above_form(ui);
                            ui.selectable_value(&mut self.file_allocation_filter, None, "All");
                            ui.selectable_value(
                                &mut self.file_allocation_filter,
                                Some("allocated".into()),
                                "Allocated",
                            );
                            ui.selectable_value(
                                &mut self.file_allocation_filter,
                                Some("deleted".into()),
                                "Deleted",
                            );
                            ui.selectable_value(
                                &mut self.file_allocation_filter,
                                Some("derived".into()),
                                "Derived",
                            );
                        });
                    if stacked { ui.end_row(); }
                    ui.label("Tag");
                    let mut tags = WorkspaceOptions::TAGS.into_iter().filter(|tag| self.navigation.tag(tag)).peekable();
                    if tags.peek().is_some() || self.options.file_tag.is_some() {
                        egui::ComboBox::from_id_salt("file-tag-filter").width(125.).truncate()
                            .selected_text(self.options.file_tag.as_deref().unwrap_or("All"))
                            .show_ui(ui, |ui| {
                                above_form(ui);
                                ui.selectable_value(&mut self.options.file_tag, None, "All");
                                for tag in tags {
                                    ui.selectable_value(&mut self.options.file_tag, Some(tag.into()), tag);
                                }
                            });
                    } else {
                        ui.weak(if self.navigation.pending() { "Checking tags…" }
                            else if self.navigation.failure.is_some() { "Tags unavailable" }
                            else { "No tags in scope" });
                    }
                    ui.end_row();
                    ui.label("Type / family");
                    // The default 200-point popup cuts off Font and Model.
                    egui::ComboBox::from_id_salt("detected-mime-family-filter").width(117.)
                        .height(256.)
                        .selected_text(self.mime_family_filter.as_deref().map(|s| s.strip_prefix("type:").unwrap_or(s)).unwrap_or("All"))
                        .show_ui(ui, |ui| {
                            above_form(ui);
                            if ctx.content_rect().height() < 400. {
                                ui.spacing_mut().interact_size.y = 22.;
                                ui.spacing_mut().item_spacing.y = 2.;
                            }
                            ui.selectable_value(&mut self.mime_family_filter, None, "All");
                            for group in self.navigation.file_types() {
                                ui.selectable_value(&mut self.mime_family_filter, Some(group.filter.clone()), group.label);
                            }
                            ui.separator();
                            for family in ["application", "image", "audio", "video", "text", "font", "model"] {
                                ui.selectable_value(&mut self.mime_family_filter, Some(family.into()), family);
                            }
                        });
                    if stacked { ui.end_row(); }
                    ui.label("Exact MIME");
                    let input = ui.add(egui::TextEdit::singleline(&mut self.mime_type_input)
                        .desired_width(125.0).hint_text("e.g. image/png"));
                    ui.end_row();
                    if input.gained_focus() { input.scroll_to_me(None); }
                    let enter = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if !self.mime_type_input.is_empty() { input.on_hover_text(&self.mime_type_input); }
                    if !stacked { ui.label(""); ui.label(""); }
                    if ui.button("Apply MIME").clicked() || enter
                    {
                        let next = self.mime_type_input.trim().to_ascii_lowercase();
                        if next != self.applied_mime_type {
                            self.applied_mime_type = next;
                            exact_mime_changed = true;
                        }
                    }
                    if !self.applied_mime_type.is_empty() && ui.button("Clear MIME").clicked() {
                        self.mime_type_input.clear();
                        self.applied_mime_type.clear();
                        exact_mime_changed = true;
                    }
                });
                ui.weak("MIME filters use detected types, not extensions. Files without a recognized signature may be excluded.");
                });
                if self.options.file_tag != previous_tag
                    || self.file_kind_filter != previous_kind
                    || self.file_allocation_filter != previous_allocation
                    || self.file_derived_filter != previous_derived
                    || self.mime_family_filter != previous_family
                    || exact_mime_changed
                {
                    // Changing an ordinary file facet exits the specialized
                    // browser evidence view rather than creating invalid
                    // directory+web-category or misleading counts.
                    self.browser_file_scope = None;
                    self.file_history.clear();
                    self.refresh_files(None);
                }
                });
                if modal.should_close() {
                    self.filters_open = false;
                }
            }
        }
        let compact = ui.available_width() < 580.;
        let search_width = if inline_artifacts {
            let reserve = if self.applied_search.is_empty() {
                287.
            } else {
                323.
            };
            (ui.available_width() - reserve).clamp(52., 240.)
        } else if inline_filters {
            let reserve = if self.applied_search.is_empty() {
                265.
            } else {
                310.
            };
            (ui.available_width() - reserve).clamp(65., 260.)
        } else {
            (ui.available_width() - if compact { 255. } else { 335. }).clamp(90., 315.)
        };
        let loading = if self.tab == ResultsTab::Files {
            self.files_loading
        } else {
            self.artifacts_loading
        };
        ui.horizontal_wrapped(|ui| {
            if inline_filters || inline_artifacts {
                ui.spacing_mut().item_spacing.x = 4.;
                ui.spacing_mut().button_padding.x = 5.;
            }
            if inline_filters {
                self.file_filter_button(ui, filtered, true);
            } else if inline_artifacts {
                if ui
                    .button("Groups")
                    .on_hover_text("Browse artifact groups")
                    .clicked()
                {
                    self.catalog_open = true;
                }
                let active = !self.applied_artifact_type.is_empty();
                let type_button = ui
                    .add(egui::Button::new("Type").selected(active))
                    .on_hover_text(if active {
                        self.applied_artifact_type.as_str()
                    } else {
                        "Filter by exact artifact type"
                    });
                egui::Popup::from_toggle_button_response(&type_button)
                    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                    .show(|ui| {
                        // A default popup width can shrink back to the minimum
                        // field width on subsequent frames. Reserve both actions.
                        ui.set_width((ui.ctx().content_rect().width() - 36.).min(278.));
                        ui.strong("Exact artifact type");
                        ui.horizontal(|ui| {
                            if self.artifact_type_controls(ui, true) {
                                ui.close();
                            }
                        });
                    });
            }
            let files = self.tab == ResultsTab::Files;
            let total = if files {
                self.file_total
            } else {
                self.artifact_total
            };
            if !compact {
                ui.strong(if files {
                    "Indexed files"
                } else {
                    "Indexed artifacts"
                });
            }
            if loading {
                ui.add(egui::Spinner::new().size(14.));
                ui.weak("Loading…");
            } else {
                ui.weak(count_label(total, "result"));
            }
            let is_event_log = !files && self.applied_artifact_type.contains("event_log");
            let response = ui
                .add(
                    egui::TextEdit::singleline(&mut self.search_text)
                        .desired_width(search_width)
                        .hint_text(if inline_artifacts {
                            "event_id:4624 or text"
                        } else if inline_filters {
                            "Name or path"
                        } else if files {
                            "Search names and paths"
                        } else if is_event_log {
                            "event_id:4624,4625 channel:Security user:alice"
                        } else {
                            "Search or filter: event_id:4624 channel:Security"
                        }),
                )
                .on_hover_text(if files {
                    "Filter indexed files by name or path."
                } else {
                    "Supports structured filters: event_id:4624,4625 channel:Security provider:Sysmon computer:DC01 level:Error user:alice sid:S-1-5-... after:2026-01-01 before:2026-12-31 attr.<key>:val -exclude"
                });
            if (response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                || ui.button("Search").clicked()
            {
                self.apply_search();
            }
            if !self.applied_search.is_empty() && ui.button("Clear").clicked() {
                self.search_text.clear();
                self.apply_search();
            }
        });
        if !inline_filters && !inline_artifacts {
            ui.separator();
        }
        if (self.tab == ResultsTab::Files && self.files.is_empty())
            || (self.tab == ResultsTab::Artifacts && self.artifacts.is_empty())
        {
            if loading {
                return;
            }
            let help = if filtered {
                "Clear File filters or change the search."
            } else if self.tab == ResultsTab::Artifacts && !self.applied_artifact_type.is_empty() {
                if inline_artifacts {
                    "Open Type and choose Clear, or change the search."
                } else {
                    "Clear the type filter or change the search."
                }
            } else {
                "Adjust the search or broaden the Explorer view."
            };
            if ui.clip_rect().height() < 176. {
                ui.strong("No matching results");
                ui.weak(help);
                return;
            }
            theme::placeholder(ui, "No matching results", help, true, 32.);
            ui.separator();
            ui.weak("0 entries loaded");
            return;
        }
        match self.tab {
            ResultsTab::Files => self.files_table(ui),
            ResultsTab::Artifacts => self.artifacts_table(ui),
            ResultsTab::Cypher
            | ResultsTab::Compare
            | ResultsTab::Explorer
            | ResultsTab::Summary
            | ResultsTab::Accounts
            | ResultsTab::Browser
            | ResultsTab::DeletedFiles
            | ResultsTab::Geolocation
            | ResultsTab::Registry => unreachable!("handled above"),
        }
    }

    fn navigate_from_summary(&mut self, destination: SummaryDestination) {
        if destination == SummaryDestination::Accounts {
            // Account totals cover the entire selected source. Discard a prior
            // account search/cursor before opening the scoped native browser.
            self.os_accounts_view.clear();
            self.tab = ResultsTab::Accounts;
            self.sync_os_accounts_scope();
            return;
        }
        // Summary counts represent the entire selected source. A prior search,
        // MIME, kind, allocation or artifact-type filter must not silently
        // narrow the destination, making the count link appear inconsistent.
        self.search_text.clear();
        self.applied_search.clear();
        self.options.file_tag = None;
        self.options.high_entropy = false;
        self.file_kind_filter = (destination == SummaryDestination::Files).then(|| "file".into());
        self.file_derived_filter =
            (destination == SummaryDestination::DerivedFiles).then_some(true);
        self.file_allocation_filter = match destination {
            SummaryDestination::DeletedFiles => Some("deleted".into()),
            _ => None,
        };
        self.mime_family_filter = None;
        self.mime_type_input.clear();
        self.applied_mime_type.clear();
        self.artifact_type_input.clear();
        self.applied_artifact_type.clear();
        self.browser_file_scope = None;
        self.browser_artifact_scope = None;
        self.artifact_facets_view.clear_selection();
        self.file_history.clear();
        self.artifact_history.clear();
        self.selected_file = None;
        self.selected_artifact = None;
        self.invalidate_hex_search();
        self.invalidate_content();
        self.tab = match destination {
            SummaryDestination::Artifacts => ResultsTab::Artifacts,
            SummaryDestination::ArtifactType(kind) => {
                self.artifact_type_input = kind.clone();
                self.applied_artifact_type = kind;
                ResultsTab::Artifacts
            }
            SummaryDestination::Accounts => unreachable!("handled above"),
            _ => ResultsTab::Files,
        };
        // Both hidden and visible result pages must agree with the cleared
        // filters when the examiner subsequently switches tabs.
        self.refresh_files(None);
        self.refresh_artifacts(None);
    }

    fn source_summary_panel(&mut self, ui: &mut egui::Ui) {
        let Some(case_id) = self.active_id() else {
            ui.label("Select a case to view its source summary.");
            return;
        };
        let Some(source_id) = self.source_filter.clone() else {
            ui.label("Choose one data source in the case explorer to view its summary.");
            return;
        };
        if self.summary_source.as_deref() != Some(&source_id) {
            self.request_source_summary(source_id.clone());
        }
        if let Some(source) = self
            .sources
            .iter()
            .find(|source| source.id == source_id)
            .cloned()
        {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Current source status: {}", source.status));
                if source.status == "failed"
                    && self.online
                    && self.deletion_capabilities.delete_data_sources
                    && ui
                        .add(
                            egui::Button::new(
                                RichText::new("Delete failed source").color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(147, 56, 61)),
                        )
                        .on_hover_text(
                            "Delete this failed source's workspace records and working files; original evidence is untouched",
                        )
                        .clicked()
                {
                    self.ask_delete(DeletionTarget::Source {
                        case_id: case_id.clone(),
                        source_id: source.id.clone(),
                        name: if source.name.is_empty() {
                            source.id.clone()
                        } else {
                            source.name.clone()
                        },
                    });
                }
            });
            if source.status == "failed"
                && let Some(err) = source.error.as_deref().filter(|e| !e.is_empty())
            {
                ui.colored_label(ui.visuals().error_fg_color, err);
            }
        }
        let status = match (
            &self.summary_snapshot,
            self.summary_loading,
            self.summary_error.as_deref(),
        ) {
            (Some(snapshot), true, _) => SummaryStatus::Refreshing(snapshot),
            (Some(snapshot), false, Some(error)) => SummaryStatus::RefreshError { snapshot, error },
            (Some(snapshot), false, None) => SummaryStatus::Ready(snapshot),
            (None, true, _) => SummaryStatus::Loading,
            (None, false, Some(error)) => SummaryStatus::Error(error),
            (None, false, None) => SummaryStatus::Missing,
        };
        // The renderer owns a source-keyed scroll area; a second unkeyed outer
        // area would retain the previous source's scroll position.
        let mut pending_navigation = Vec::new();
        let refresh = self.summary_view.show(
            ui,
            &case_id,
            &source_id,
            status,
            Some(&mut |target| pending_navigation.push(target.clone())),
        );
        if refresh {
            self.request_source_summary(source_id.clone());
        }
        for target in pending_navigation {
            if let Some(destination) = summary_destination(
                &source_id,
                &target.data_source_id,
                &target.kind,
                target.object_id.as_deref(),
                &target.filter,
            ) {
                self.navigate_from_summary(destination);
            } else {
                self.notice = Some(
                    "This source-summary link is not available in the native workbench.".into(),
                );
            }
        }
    }

    fn entry_menu(&mut self, response: &egui::Response, entry: &FileRecord) {
        response.context_menu(|ui| {
            if self.extract_button(ui, entry) {
                self.extraction.pending = Some(entry.clone());
            }
            let host = self
                .sources
                .iter()
                .find(|s| s.id == entry.data_source_id && s.kind == "directory")
                .filter(|_| {
                    entry.allocation == "allocated"
                        && Path::new(&entry.path).components().all(|c| {
                            matches!(
                                c,
                                std::path::Component::Normal(_) | std::path::Component::CurDir
                            )
                        })
                })
                .map(|s| Path::new(&s.path).join(&entry.path).display().to_string());
            let project_path = artifact_display::path_cow(&entry.path);
            for (label, value) in [
                ("Copy name", Some(entry.name.as_str())),
                ("Copy project path", Some(project_path.as_ref())),
                ("Copy host path", host.as_deref()),
            ] {
                if ui
                    .add_enabled(value.is_some(), egui::Button::new(label))
                    .on_disabled_hover_text("No direct host path for this entry")
                    .clicked()
                    && let Some(value) = value
                {
                    ui.ctx().copy_text(value.to_owned());
                    ui.close();
                }
            }
            if entry.kind == "file" {
                ui.separator();
                ui.menu_button("Open read-only copy in…", |ui| {
                    for (label, program) in [("VSCodium", "codium"), ("Visual Studio Code", "code")]
                    {
                        if ui.button(label).clicked() {
                            ui.close();
                            if !self.dispatch(Command::OpenEditor(Box::new(entry.clone()), program))
                            {
                                self.error = Some("Editor request unavailable".into());
                            }
                        }
                    }
                });
            }
        });
    }

    fn table_keys_available(&self, ui: &egui::Ui) -> bool {
        let ctx = ui.ctx();
        ui.is_enabled()
            && !ctx.egui_wants_keyboard_input()
            && !egui::Popup::is_any_open(ctx)
            && !ctx.any_popup_open()
            && ctx.memory(|m| m.top_modal_layer().is_none())
            // Forms and floating windows may be drawn after the results panel.
            && !self.quick_open
            && !self.new_case
            && self.edit_case.is_none()
            && !self.new_source
            && !self.analysis_open
            && !self.import_dialog
            && !self.export_dialog
            && self.deletion_target.is_none()
            && !self.filters_open
            && !self.catalog_open
            && !self.gallery.open
            && !self.biography.open
            && !self.snapshots.open
            && !self.coverage.open
    }

    // Resolve against this page only. A missing selection stays untouched until
    // an arrow is pressed, including while a requested row is still loading.
    fn table_row<T>(
        &self,
        ui: &egui::Ui,
        rows: &[T],
        selected: Option<&str>,
        id: impl Fn(&T) -> &str,
        loading: bool,
    ) -> Option<usize> {
        let last = rows.len().checked_sub(1)?;
        let mut index = selected.and_then(|s| rows.iter().position(|row| id(row) == s));
        if !loading && self.table_keys_available(ui) {
            ui.input_mut(|input| {
                input.events.retain(|event| {
                    let egui::Event::Key {
                        key,
                        pressed: true,
                        modifiers,
                        ..
                    } = event
                    else {
                        return true;
                    };
                    if modifiers.any() {
                        return true;
                    }
                    index = Some(match key {
                        egui::Key::ArrowDown => index.map_or(0, |i| (i + 1).min(last)),
                        egui::Key::ArrowUp => index.map_or(last, |i| i.saturating_sub(1)),
                        _ => return true,
                    });
                    false
                });
            });
        }
        index
    }

    fn select_files_row(&mut self, id: String) {
        if self.selected_file.as_ref() != Some(&id) {
            self.invalidate_hex_search();
            self.invalidate_content();
            self.selected_file = Some(id);
            self.inspector_tab = self
                .inspector_file()
                .map_or(InspectorTab::Preview, file_tab);
        }
    }

    fn explorer_table(&mut self, ui: &mut egui::Ui) {
        let mut source = self.explorer.source_id().map(str::to_owned);
        if let Some(scope) = &self.source_filter {
            source = Some(scope.clone());
        }
        fn label(s: &DataSourceRecord) -> &str {
            if s.name.trim().is_empty() {
                &s.path
            } else {
                &s.name
            }
        }
        ui.horizontal(|ui| {
            let source_label = self
                .sources
                .iter()
                .find(|s| Some(&s.id) == source.as_ref())
                .map(label)
                .unwrap_or("Choose a data source");
            ui.strong("Source");
            // ComboBox::width is a minimum, not a cap. Constrain the parent
            // as well, so a long source name cannot push Refresh off screen.
            let width = (ui.available_width() - 80.).clamp(90., 430.);
            ui.allocate_ui(egui::vec2(width, 26.), |ui| {
                let selected_source = artifact_display::single_line_cow(source_label);
                egui::ComboBox::from_id_salt("tree-source")
                    .width(width)
                    .truncate()
                    .selected_text(selected_source.as_ref())
                    .show_ui(ui, |ui| {
                        for s in self.sources.iter().filter(|s| {
                            s.file_count > 0
                                && self.source_filter.as_ref().is_none_or(|id| id == &s.id)
                        }) {
                            let title = label(s);
                            let title_line = artifact_display::single_line_cow(title);
                            let item = egui::Button::selectable(
                                source.as_ref() == Some(&s.id),
                                title_line.as_ref(),
                            )
                            .wrap();
                            if ui
                                .add(item)
                                .on_hover_ui(|ui| {
                                    ui.label(&s.path);
                                })
                                .clicked()
                            {
                                source = Some(s.id.clone());
                                ui.close();
                            }
                        }
                    })
                    .response
                    .on_hover_ui(|ui| {
                        ui.label(source_label);
                    });
            });
            if source.is_some()
                && ui.button("Refresh").clicked()
                && let Some(request) = self.explorer.refresh()
            {
                self.invalidate_hex_search();
                self.invalidate_content();
                self.selected_file = None;
                self.dispatch_explorer(request);
            }
        });
        let Some(id) = source else {
            theme::placeholder(
                ui,
                "Choose a data source",
                "Browse indexed files and folders in the selected source.",
                false,
                0.,
            );
            return;
        };
        if self.explorer.source_id() != Some(&id)
            && let Some(request) = self.explorer.select_source(id)
        {
            self.invalidate_hex_search();
            self.invalidate_content();
            self.selected_file = None;
            self.dispatch_explorer(request);
        }
        let depth_before_navigation = self.explorer.breadcrumbs().len();
        let mut navigate = None;
        let mut reset_root = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.explorer.can_go_up(),
                    egui::Button::new(egui::Atom::paint([16., 16.], |ui, args| {
                        let c = args.rect.center();
                        let stroke = egui::Stroke::new(1.6, theme::TEXT);
                        ui.painter()
                            .line_segment([c + egui::vec2(0., 6.), c - egui::vec2(0., 6.)], stroke);
                        for dx in [-5., 5.] {
                            ui.painter().line_segment(
                                [c + egui::vec2(dx, -1.), c - egui::vec2(0., 6.)],
                                stroke,
                            );
                        }
                    }))
                    .frame_when_inactive(false),
                )
                .on_hover_text("Up one directory")
                .clicked()
            {
                navigate = Some(depth_before_navigation.saturating_sub(1));
            }
            if ui
                .add(egui::Button::new("Root").frame_when_inactive(false))
                .clicked()
            {
                reset_root = true;
            }
            egui::ScrollArea::horizontal()
                .id_salt("explorer-crumbs")
                .stick_to_right(true)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        for (index, (_, label)) in self.explorer.breadcrumbs().enumerate() {
                            ui.weak("/");
                            let label = display_file_name(label);
                            if index + 1 == depth_before_navigation {
                                ui.strong(label);
                            } else if ui
                                .add(egui::Button::new(label).frame_when_inactive(false))
                                .clicked()
                            {
                                navigate = Some(index + 1);
                            }
                        }
                    });
                });
        });
        // A failed dispatch or retry can leave the table visible in this frame.
        // Keep its original breadcrumb salt even if navigation changes the path.
        let previous_crumb = if reset_root || navigate.is_some() || self.explorer.error().is_some()
        {
            self.explorer
                .breadcrumbs()
                .next_back()
                .map(|(id, name)| (id.to_owned(), name.to_owned()))
        } else {
            None
        };
        let mut request = None;
        if reset_root {
            request = self.explorer.root();
        } else if let Some(depth) = navigate {
            for _ in depth..depth_before_navigation {
                request = self.explorer.go_up();
            }
        }
        if let Some(request) = request {
            self.invalidate_hex_search();
            self.invalidate_content();
            self.selected_file = None;
            self.dispatch_explorer(request);
        }
        ui.separator();
        if self.explorer.is_loading() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading folder…");
            });
            return;
        }
        if let Some(error) = self.explorer.error().map(str::to_owned) {
            ui.colored_label(Color32::LIGHT_RED, error);
            if ui.button("Retry from root").clicked() {
                if let Some(request) = self.explorer.root() {
                    self.invalidate_hex_search();
                    self.invalidate_content();
                    self.selected_file = None;
                    self.dispatch_explorer(request);
                }
            }
        }
        let entries = self.explorer.page_snapshot();
        let index = self.table_row(
            ui,
            &entries,
            self.selected_file.as_deref(),
            |e| &e.id,
            false,
        );
        let mut enter = None;
        if let Some(i) = index {
            let entry = &entries[i];
            if self.selected_file.as_ref() != Some(&entry.id) {
                self.invalidate_hex_search();
                self.invalidate_content();
                self.inspector_tab = file_tab(entry);
                self.selected_file = Some(entry.id.clone());
            }
            if entry.kind == "directory"
                && self.table_keys_available(ui)
                && ui.input_mut(|input| {
                    !input.modifiers.any()
                        && input.consume_key(egui::Modifiers::NONE, egui::Key::Enter)
                })
            {
                enter = Some(entry.clone());
            }
        }
        let reveal = Self::reveal_row(ui, "explorer", index.map(|i| (entries[i].id.as_str(), i)));
        // Reserve the table header as well as the pagination row above the inspector.
        let available_height = (ui.available_height() - 66.0).max(0.0);
        let width = (ui.available_width() - 56.).max(250.);
        let mut table = TableBuilder::new(ui);
        if let Some(i) = reveal {
            table = table.scroll_to_row(i, None);
        }
        table
            .id_salt((
                "directory-entries",
                self.explorer.source_id(),
                previous_crumb
                    .as_ref()
                    .map(|(id, name)| (id.as_str(), name.as_str()))
                    .or_else(|| self.explorer.breadcrumbs().next_back()),
                self.explorer.metadata().map(|m| m.page),
            ))
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .max_scroll_height(available_height)
            .min_scrolled_height(0.)
            .column(Column::initial(width * 0.27).clip(true))
            .column(Column::initial(width * 0.24).clip(true))
            .column(Column::initial(width * 0.18).clip(true))
            .column(Column::initial(width * 0.12).clip(true))
            .column(Column::remainder().clip(true))
            .header(26., |mut row| {
                for label in ["Name", "Path", "MIME", "Size", "Modified"] {
                    row.col(|ui| {
                        ui.strong(label);
                    });
                }
            })
            .body(|body| {
                body.rows(27., entries.len(), |mut row| {
                    let entry = &entries[row.index()];
                    let dir = entry.kind == "directory";
                    row.set_selected(self.selected_file.as_ref() == Some(&entry.id));
                    row.col(|ui| {
                        let name = display_file_name(&entry.name);
                        if dir {
                            ui.horizontal_centered(|ui| {
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(16., 14.),
                                    egui::Sense::hover(),
                                );
                                let p = rect.min;
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_size(p, egui::vec2(7., 5.)),
                                    1.5,
                                    theme::ACCENT,
                                );
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_max(p + egui::vec2(0., 2.), rect.max),
                                    2.,
                                    theme::ACCENT,
                                );
                                ui.add(
                                    egui::Label::new(RichText::new(name).color(theme::ACCENT))
                                        .truncate(),
                                )
                                .on_hover_text(&entry.path);
                            });
                        } else {
                            ui.add(egui::Label::new(name).truncate())
                                .on_hover_text(&entry.path);
                        }
                    });
                    let mut size_buf = [0u8; 32];
                    let size = entry
                        .size
                        .map(|n| grouped_digits_suffix(n, b" B", &mut size_buf))
                        .unwrap_or("");
                    let display_path = artifact_display::path_cow(&entry.path);
                    for value in [
                        display_path.as_ref(),
                        if dir {
                            "Folder"
                        } else {
                            entry.mime_type.as_str()
                        },
                        size,
                        entry.modified_at.as_deref().unwrap_or(""),
                    ] {
                        row.col(|ui| {
                            ui.add(egui::Label::new(value).truncate())
                                .on_hover_ui(|ui| {
                                    ui.label(value);
                                });
                        });
                    }
                    self.entry_menu(&row.response(), entry);
                    if row.response().clicked() {
                        if dir {
                            enter = Some(entry.clone());
                        } else {
                            self.invalidate_hex_search();
                            self.invalidate_content();
                            self.inspector_tab = file_tab(entry);
                            self.selected_file = Some(entry.id.clone());
                        }
                    }
                })
            });
        if let Some(directory) = enter {
            match self.explorer.enter_directory(&directory) {
                Ok(request) => {
                    self.invalidate_hex_search();
                    self.invalidate_content();
                    self.selected_file = None;
                    self.dispatch_explorer(request);
                }
                Err(error) => self.error = Some(format!("Cannot open that directory: {error:?}")),
            }
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.explorer.can_previous_page(),
                    egui::Button::new("Previous"),
                )
                .clicked()
            {
                if let Some(request) = self.explorer.previous_page() {
                    self.invalidate_hex_search();
                    self.invalidate_content();
                    self.selected_file = None;
                    self.dispatch_explorer(request);
                }
            }
            if let Some(meta) = self.explorer.metadata() {
                ui.label(format!(
                    "Page {} · {} of {}",
                    meta.page,
                    self.explorer.entries().len(),
                    count_label(meta.total, "entry")
                ))
                .on_hover_ui(|ui| {
                    ui.label(format!("Index watermark {}", meta.as_of_watermark));
                });
            }
            if ui
                .add_enabled(self.explorer.can_next_page(), egui::Button::new("Next"))
                .clicked()
            {
                if let Some(request) = self.explorer.next_page() {
                    self.invalidate_hex_search();
                    self.invalidate_content();
                    self.selected_file = None;
                    self.dispatch_explorer(request);
                }
            }
        });
    }

    fn open_history(&mut self, file: FileRecord) {
        if self.active_case.as_ref() != Some(&file.case_id) {
            return;
        }
        let request = self.biography.start(file);
        if !self.dispatch(Command::Biography(request.clone())) {
            self.biography
                .receive(request, Err("Worker unavailable".into()));
        }
    }

    fn column_heading(ui: &mut egui::Ui, name: &str, active: bool, descending: bool) -> bool {
        ui.spacing_mut().button_padding.x = 3.;
        let button = if active {
            let arrow = egui::Atom::paint([9., 8.], move |ui, args| {
                let c = args.rect.center();
                let dy = if descending { 2.5 } else { -2.5 };
                ui.painter().add(egui::Shape::convex_polygon(
                    vec![
                        c + egui::vec2(-4., -dy),
                        c + egui::vec2(4., -dy),
                        c + egui::vec2(0., dy),
                    ],
                    theme::ACCENT,
                    egui::Stroke::NONE,
                ));
            });
            egui::Button::new((RichText::new(name).color(theme::ACCENT).strong(), arrow))
        } else {
            egui::Button::new(RichText::new(name).strong())
        };
        let order = if active && !descending {
            "descending"
        } else {
            "ascending"
        };
        ui.add(button.frame(false).truncate())
            .on_hover_ui(|ui| {
                ui.label(format!("Sort by {name} · {order}"));
            })
            .clicked()
    }

    // Record the last rendered selection, not the requested ID. A request may
    // arrive before its page does. Reveal it once, without fighting user scroll.
    fn reveal_row(ui: &egui::Ui, table: &str, selected: Option<(&str, usize)>) -> Option<usize> {
        let key = ui.make_persistent_id((table, "revealed"));
        ui.data_mut(|data| {
            let Some((id, row)) = selected else {
                data.remove::<(String, usize)>(key);
                return None;
            };
            if data
                .get_temp::<(String, usize)>(key)
                .is_some_and(|(prev, index)| prev == id && index == row)
            {
                return None;
            }
            data.insert_temp(key, (id.to_owned(), row));
            Some(row)
        })
    }

    // In the smallest split layout the body has 48 points. Keep two rows
    // readable at either end of the scroll range, including the cell margins.
    fn result_row_height(ui: &egui::Ui, body_height: f32) -> f32 {
        let table = &ui.visuals().table;
        let available = (body_height - table.row_stroke.width) / 2.0 - table.cell_margin.sum().y;
        available.floor().clamp(19.0, 24.0)
    }

    fn files_table(&mut self, ui: &mut egui::Ui) {
        let mut extraction = None;
        let mut history = None;
        let mut selected = None;
        let mut requested_sort = None;
        let table_height = (ui.available_height() - 66.0).max(36.0);
        let row_height = Self::result_row_height(ui, table_height);
        // Omit an empty optional column only when the whole result is here.
        // Paging must not move the columns or remove a possible sort key.
        let recent = self.file_sort_by == "recent";
        let show_modified = recent
            || self.file_sort_by == "modifiedAt"
            || self.file_total > self.files.len() as u64
            || self.files.iter().any(|f| {
                f.modified_at
                    .as_deref()
                    .is_some_and(|v| !v.trim().is_empty())
            });
        let unit = (ui.available_width() - 55.).clamp(285., 1500.);
        let index = self.table_row(
            ui,
            &self.files,
            self.selected_file.as_deref(),
            |f| &f.id,
            self.files_loading,
        );
        if let Some(i) = index
            && self.selected_file.as_ref() != Some(&self.files[i].id)
        {
            self.select_files_row(self.files[i].id.clone());
        }
        let target = index.map(|i| (self.files[i].id.as_str(), i));
        let reveal = Self::reveal_row(ui, "files", target);
        let mut table = TableBuilder::new(ui);
        if let Some(index) = reveal {
            table = table.scroll_to_row(index, None);
        }
        let mut table = table
            .id_salt(("files-table", (unit / 64.) as u32, show_modified))
            .sense(egui::Sense::click())
            .min_scrolled_height(0.)
            .max_scroll_height(table_height)
            .striped(true)
            .resizable(true)
            .vscroll(true)
            .column(Column::initial(unit * if show_modified { 0.23 } else { 0.29 }).clip(true))
            .column(Column::initial(unit * if show_modified { 0.26 } else { 0.36 }).clip(true))
            .column(Column::initial(unit * if show_modified { 0.14 } else { 0.19 }).clip(true));
        if show_modified {
            table = table.column(Column::initial(unit * 0.12).clip(true));
        }
        table
            .column(Column::remainder().clip(true))
            .header(24.0, |mut header| {
                for (name, key) in [
                    ("Name", "name"),
                    ("Path", "path"),
                    ("Type", "mimeType"),
                    ("Size", "size"),
                    if recent {
                        ("Last change", "recent")
                    } else {
                        ("Modified", "modifiedAt")
                    },
                ] {
                    if !show_modified && key == "modifiedAt" {
                        continue;
                    }
                    header.col(|ui| {
                        if Self::column_heading(ui, name, self.file_sort_by == key, self.file_desc)
                        {
                            requested_sort = Some(key);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(row_height, self.files.len(), |mut row| {
                    let file = &self.files[row.index()];
                    let is_selected = self.selected_file.as_deref() == Some(&file.id);
                    row.set_selected(is_selected);
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(display_file_name(&file.name))
                                .selectable(false)
                                .truncate(),
                        )
                        .on_hover_ui(|ui| {
                            ui.label(&file.name);
                        });
                    });
                    row.col(|ui| {
                        let path = artifact_display::path_cow(&file.path);
                        ui.add(
                            egui::Label::new(path.as_ref())
                                .selectable(false)
                                .truncate(),
                        );
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(&file.mime_type)
                                .selectable(false)
                                .truncate(),
                        );
                    });
                    row.col(|ui| {
                        let mut buf = [0u8; 26];
                        let size_text = file
                            .size
                            .map(|n| grouped_digits(n, &mut buf))
                            .unwrap_or("");
                        ui.add(
                            egui::Label::new(size_text)
                                .selectable(false)
                                .truncate(),
                        );
                    });
                    if show_modified {
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(
                                    if recent {
                                        file.modified_at.as_deref().max(file.created_at.as_deref())
                                    } else {
                                        file.modified_at.as_deref()
                                    }
                                    .unwrap_or(""),
                                )
                                .selectable(false)
                                .truncate(),
                            );
                        });
                    }
                    let response = row.response();
                    response.context_menu(|ui| {
                        if self.extract_button(ui, file) {
                            extraction = Some(file.clone());
                        }
                        if ui.button("View file history").clicked() {
                            history = Some(file.clone());
                            ui.close();
                        }
                    });
                    if response.clicked() {
                        selected = Some(file.id.clone());
                    }
                });
            });
        if extraction.is_some() {
            self.extraction.pending = extraction;
        }
        if let Some(file) = history {
            self.open_history(file);
        }
        if let Some(key) = requested_sort {
            self.sort_files(key);
        }
        if let Some(id) = selected {
            self.select_files_row(id);
        }
        let prev = !self.files_loading && !self.file_history.is_empty();
        let next = !self.files_loading && self.file_next.is_some();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(prev, egui::Button::new("Previous"))
                .clicked()
            {
                let cursor = self.file_history.pop().unwrap_or(None);
                self.file_page = self.file_page.saturating_sub(1).max(1);
                self.refresh_files(cursor);
            }
            ui.label(page_caption(
                self.file_page,
                self.files.len(),
                self.files_loading,
            ));
            if ui.add_enabled(next, egui::Button::new("Next")).clicked() {
                self.file_history.push(self.file_cursor.clone());
                self.file_page = self.file_page.saturating_add(1);
                self.refresh_files(self.file_next.clone());
            }
        });
    }

    fn artifacts_split_view(&mut self, ui: &mut egui::Ui) {
        let mut buckets: Vec<(String, String, Option<String>, Option<String>, Vec<usize>)> =
            Vec::new();
        if self.artifact_split == ArtifactSplitMode::ByGroup && !self.source_groups.is_empty() {
            let mut assigned = std::collections::HashSet::new();
            for grp in &self.source_groups {
                let mut indices = Vec::new();
                for (i, art) in self.artifacts.iter().enumerate() {
                    if grp.source_ids.contains(&art.data_source_id) {
                        indices.push(i);
                        assigned.insert(i);
                    }
                }
                let subtitle = format!("{} images", grp.source_ids.len());
                buckets.push((
                    format!("grp:{}", grp.id),
                    format!("{} ({subtitle})", grp.name),
                    None,
                    Some(grp.id.clone()),
                    indices,
                ));
            }
            let ungrouped: Vec<usize> = (0..self.artifacts.len())
                .filter(|i| !assigned.contains(i))
                .collect();
            if !ungrouped.is_empty() {
                buckets.push((
                    "grp:ungrouped".into(),
                    "Ungrouped sources".into(),
                    None,
                    None,
                    ungrouped,
                ));
            }
        } else {
            for src in self.sources.iter() {
                let indices: Vec<usize> = self
                    .artifacts
                    .iter()
                    .enumerate()
                    .filter(|(_, art)| art.data_source_id == src.id)
                    .map(|(i, _)| i)
                    .collect();
                if indices.is_empty() && self.sources.len() > 8 {
                    continue;
                }
                let title = if src.name.trim().is_empty() {
                    src.path.clone()
                } else {
                    src.name.clone()
                };
                buckets.push((
                    format!("src:{}", src.id),
                    title,
                    Some(src.id.clone()),
                    None,
                    indices,
                ));
            }
        }

        let mut focus_source: Option<String> = None;
        let mut focus_group: Option<String> = None;
        let mut selected: Option<String> = None;
        let mut open_source: Option<(String, String)> = None;
        let mixed = self.applied_artifact_type.is_empty();

        let scroll_h = (ui.available_height() - 32.0).max(80.0);
        egui::ScrollArea::vertical()
            .id_salt(("artifacts-split-scroll", self.artifact_split as u8))
            .max_height(scroll_h)
            .show(ui, |ui| {
                for (key, title, sid, gid, indices) in &buckets {
                    theme::panel().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        let header = format!(
                            "{title} · {}",
                            count_label(indices.len() as u64, "artifact")
                        );
                        ui.horizontal(|ui| {
                            egui::CollapsingHeader::new(RichText::new(&header).strong())
                                .id_salt(("art-split-bucket", key))
                                .default_open(!indices.is_empty())
                                .show(ui, |ui| {
                                    if indices.is_empty() {
                                        ui.weak("No matching artifacts on this page.");
                                        return;
                                    }
                                    for &idx in indices {
                                        let art = &self.artifacts[idx];
                                        let is_sel =
                                            self.selected_artifact.as_deref() == Some(&art.id);
                                        let cells = artifact_display::cells(art, mixed);
                                        let line = if mixed {
                                            format!(
                                                "[{}] {} · {} · {}",
                                                artifact_display::human(cells[0]),
                                                artifact_display::single_line_cow(cells[1]),
                                                artifact_display::single_line_cow(cells[2]),
                                                cells[3]
                                            )
                                        } else {
                                            format!(
                                                "{} · {} · {} · {}",
                                                artifact_display::single_line_cow(cells[0]),
                                                artifact_display::single_line_cow(cells[1]),
                                                artifact_display::single_line_cow(cells[2]),
                                                cells[3]
                                            )
                                        };
                                        let resp = ui.add(
                                            egui::Button::selectable(is_sel, &line)
                                                .truncate()
                                                .min_size(egui::vec2(ui.available_width(), 24.)),
                                        );
                                        if resp.clicked() {
                                            selected = Some(art.id.clone());
                                        }
                                        if resp.double_clicked()
                                            && let Some(fid) = &art.file_id
                                        {
                                            selected = Some(art.id.clone());
                                            open_source =
                                                Some((art.data_source_id.clone(), fid.clone()));
                                        }
                                    }
                                });
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if let Some(s) = sid
                                    && ui.small_button("Focus").clicked()
                                {
                                    focus_source = Some(s.clone());
                                } else if let Some(g) = gid
                                    && ui.small_button("Focus").clicked()
                                {
                                    focus_group = Some(g.clone());
                                }
                            });
                        });
                    });
                }
            });

        if let Some(aid) = selected {
            self.selected_artifact = Some(aid);
            self.invalidate_content();
        }
        if let Some((sid, fid)) = open_source
            && let Some(case_id) = self.active_id()
        {
            self.content_request_id = self.content_request_id.wrapping_add(1);
            let g = self.content_request_id;
            self.dispatch(Command::SourceFile(g, case_id, sid, fid));
        }
        if let Some(sid) = focus_source {
            self.select_scope(Some(sid));
        } else if let Some(gid) = focus_group {
            self.select_source_group(Some(gid));
        }
    }

    fn artifacts_table(&mut self, ui: &mut egui::Ui) {
        if self.artifacts_loading && self.applied_artifact_type.is_empty() {
            ui.spinner();
            return;
        }
        if self.source_filter.is_none()
            && self.sources.len() >= 2
            && self.artifact_split != ArtifactSplitMode::Combined
        {
            self.artifacts_split_view(ui);
            return;
        }
        let mut selected = None;
        use artifact_columns::Field::Display;
        let table_height = (ui.available_height() - 66.0).max(36.0);
        let row_height = Self::result_row_height(ui, table_height);
        let index = self.table_row(
            ui,
            &self.artifacts,
            self.selected_artifact.as_deref(),
            |a| &a.id,
            self.artifacts_loading,
        );
        if let Some(i) = index
            && self.selected_artifact.as_ref() != Some(&self.artifacts[i].id)
        {
            self.selected_artifact = Some(self.artifacts[i].id.clone());
        }
        let target = index.map(|i| (self.artifacts[i].id.as_str(), i));
        let reveal = Self::reveal_row(ui, "artifacts", target);
        let mixed = self.applied_artifact_type.is_empty();
        let mut preview = None;
        let mut source = None;
        let requested_sort = artifact_columns::table(
            ui,
            &self.applied_artifact_type,
            (&self.artifact_sort_by, self.artifact_desc),
            table_height,
            reveal,
            &self.artifacts,
            |body, fields, schema| {
                body.rows(row_height, self.artifacts.len(), |mut row| {
                    let artifact = &self.artifacts[row.index()];
                    let is_selected = self.selected_artifact.as_deref() == Some(&artifact.id);
                    row.set_selected(is_selected);
                    let cells = artifact_display::cells(artifact, mixed);
                    for &field in fields {
                        let raw = field.value(artifact, &cells);
                        let rooted = field
                            .is_path(schema)
                            .then(|| artifact_display::path_cow(raw));
                        row.col(|ui| {
                            if field == Display(usize::from(mixed))
                                && artifact.artifact_type == "web.favicon"
                                && self.sources_verified
                                && !self.artifacts_loading
                                && self.active_case.as_ref() == Some(&artifact.case_id)
                                && let Some(ticket) = self.favicon_view.thumbnail(ui, artifact)
                            {
                                preview = Some(ticket);
                            }
                            let value = rooted.as_deref().unwrap_or(raw);
                            let text: std::borrow::Cow<'_, str> = if !mixed
                                && field == Display(1)
                                && artifact.artifact_type == "geo.location"
                            {
                                let attrs = &artifact.details["attributes"];
                                let lat = attrs
                                    .get("latitude")
                                    .or_else(|| attrs.get("lat"))
                                    .and_then(|v| v.as_f64().or_else(|| v.as_str()?.trim().parse().ok()));
                                let lon = attrs
                                    .get("longitude")
                                    .or_else(|| attrs.get("lon"))
                                    .or_else(|| attrs.get("lng"))
                                    .and_then(|v| v.as_f64().or_else(|| v.as_str()?.trim().parse().ok()));
                                match (lat, lon) {
                                    (Some(la), Some(lo)) if la.is_finite() && lo.is_finite() => {
                                        std::borrow::Cow::Owned(format!("{la:.5}, {lo:.5}"))
                                    }
                                    _ => artifact_display::single_line_cow(value),
                                }
                            } else if !mixed
                                && field == Display(1)
                                && artifact.artifact_type == "web.preference"
                                && matches!(
                                    artifact.details["attributes"]["value"],
                                    serde_json::Value::Number(_) | serde_json::Value::Bool(_)
                                ) {
                                std::borrow::Cow::Owned(
                                    artifact.details["attributes"]["value"].to_string(),
                                )
                            } else if mixed && field == Display(0) {
                                std::borrow::Cow::Owned(artifact_display::human(value))
                            } else {
                                artifact_display::single_line_cow(value)
                            };
                            let installed_source_hint = !mixed
                                && field == Display(3)
                                && artifact.artifact_type == "os.installed_application";
                            ui.add(egui::Label::new(text.as_ref()).selectable(false).truncate())
                                .on_hover_ui(|ui| {
                                    if installed_source_hint {
                                        ui.label(
                                            artifact_display::path_cow(&artifact.source).as_ref(),
                                        );
                                    } else {
                                        ui.label(value);
                                    }
                                });
                        });
                    }
                    let response = row.response();
                    if response.clicked() || response.secondary_clicked() {
                        selected = Some(artifact.id.clone());
                    }
                    if artifact.file_id.is_some() && artifact_allows_source_navigation(artifact) {
                        let mut open = response.double_clicked();
                        response.context_menu(|ui| {
                            if ui.button("Go to source file · Read verbatim").clicked() {
                                open = true;
                                ui.close();
                            }
                        });
                        if open {
                            selected = Some(artifact.id.clone());
                            source = Some(Command::SourceFile(
                                self.artifact_request_id,
                                artifact.case_id.clone(),
                                artifact.data_source_id.clone(),
                                artifact.id.clone(),
                            ));
                        }
                    }
                });
            },
        );
        if let Some(cmd) = source {
            self.dispatch(cmd);
        }
        if let Some(ticket) = preview
            && !self.dispatch(Command::Favicon(ticket.clone()))
        {
            self.favicon_view
                .finish(ui.ctx(), ticket, Err("Preview unavailable".into()));
        }
        if let Some(key) = requested_sort {
            self.sort_artifacts(key);
        }
        if let Some(id) = selected {
            self.selected_artifact = Some(id);
        }
        let prev = !self.artifacts_loading && !self.artifact_history.is_empty();
        let next = !self.artifacts_loading && self.artifact_next.is_some();
        let narrow = ui.available_width() < 392.;
        ui.horizontal(|ui| {
            let before = self.options.artifact_rows;
            egui::ComboBox::from_id_salt("artifact-page-size")
                .width(if narrow { 62. } else { 88. })
                .selected_text(if narrow {
                    before.to_string()
                } else {
                    format!("{before} / page")
                })
                .show_ui(ui, |ui| {
                    for count in WorkspaceOptions::ROW_COUNTS {
                        ui.selectable_value(
                            &mut self.options.artifact_rows,
                            count,
                            count.to_string(),
                        );
                    }
                })
                .response
                .on_hover_text("Rows per page");
            if before != self.options.artifact_rows {
                self.artifact_history.clear();
                self.refresh_artifacts(None);
                return;
            }
            if ui
                .add_enabled(prev, egui::Button::new("Previous"))
                .clicked()
            {
                let cursor = self.artifact_history.pop().unwrap_or(None);
                self.refresh_artifacts(cursor);
            }
            let page = self.artifact_history.len() as u64 + 1;
            let caption = page_caption(page, self.artifacts.len(), self.artifacts_loading);
            if narrow && !self.artifacts_loading {
                ui.label(format!("Page {page}")).on_hover_text(caption);
            } else {
                ui.label(caption);
            }
            if ui.add_enabled(next, egui::Button::new("Next")).clicked() {
                self.artifact_history.push(self.artifact_cursor.clone());
                self.refresh_artifacts(self.artifact_next.clone());
            }
        });
    }

    fn is_ad1(path: &str) -> bool {
        Path::new(path.trim())
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("ad1"))
    }

    fn is_vmdk(path: &str) -> bool {
        Path::new(path.trim())
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("vmdk"))
    }

    fn is_zip(path: &str) -> bool {
        Path::new(path.trim())
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
    }

    // Only route paths here. The coordinator validates file type, layout and conversion limits.
    fn dropped_vmdk<'a>(mut paths: impl Iterator<Item = &'a Path>) -> Result<String> {
        let Some(path) = paths.next().filter(|_| paths.next().is_none()) else {
            return Err("Drop one image at a time.".into());
        };
        let Some(text) = path.to_str() else {
            return Err(
                "The dropped path cannot be represented by the current case path format.".into(),
            );
        };
        if !path.is_absolute()
            || text.trim() != text
            || !(Self::is_vmdk(text) || Self::is_ad1(text) || Self::is_zip(text))
        {
            return Err(
                "Drop a local .vmdk, .ad1, or .zip file, or use Add data source for other formats."
                    .into(),
            );
        }
        Ok(text.to_owned())
    }

    fn source_drop(&mut self, ctx: &egui::Context) {
        let files = ctx.input_mut(|input| std::mem::take(&mut input.raw.dropped_files));
        if files.is_empty() {
            return;
        }
        if !self.online
            || !self.sources_verified
            || self.deletion_pending.is_some()
            || self.deletion_target.is_some()
            || !self
                .cases
                .iter()
                .any(|case| Some(&case.id) == self.active_case.as_ref() && case.status == "open")
        {
            self.notice = Some("Open an editable case before dropping an image.".into());
            return;
        }
        if files.len() > 1 {
            let mut valid = Vec::new();
            for file in &files {
                let path = file.path();
                if let Some(text) = path.to_str()
                    && martyrdom_api::image::image_type_for_path(path).is_some()
                    && !valid.iter().any(|existing: &String| existing == text)
                {
                    valid.push(text.to_owned());
                }
            }
            if !valid.is_empty() {
                self.source_path = valid[0].clone();
                self.source_paths = valid;
                self.source_name.clear();
                self.source_kind = "disk-image".into();
                self.source_picker.expanded = false;
                self.source_picker.sync_for_kind(
                    &self.source_kind,
                    &self.techniques,
                    &mut self.custom_techniques,
                    &mut self.selected_techniques,
                );
                self.clear_source_bitlocker();
                self.new_source = true;
                return;
            }
        }
        match Self::dropped_vmdk(files.iter().map(|file| file.path())) {
            Ok(path) => {
                self.source_path = path;
                self.source_name.clear();
                self.source_kind = "disk-image".into();
                self.source_picker.expanded = false;
                self.source_picker.sync_for_kind(
                    &self.source_kind,
                    &self.techniques,
                    &mut self.custom_techniques,
                    &mut self.selected_techniques,
                );
                self.new_source = true;
            }
            Err(message) => self.notice = Some(message),
        }
    }

    fn source_dialog(&mut self, ctx: &egui::Context) {
        #[cfg(target_os = "linux")]
        if !self.new_source || self.source_kind != "firmware" {
            self.firmware = Default::default();
        }
        if !self.new_source {
            return;
        }
        let Some(case_id) = self.active_id() else {
            self.new_source = false;
            self.source_picker.reset();
            self.clear_source_bitlocker();
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("add-source-modal"))
            .frame(
                egui::Frame::window(&ctx.global_style())
                    .fill(theme::SUBTLE)
                    .inner_margin(15),
            )
            .show(ctx, |ui| {
                let expanded = self.source_picker.expanded && self.source_kind != "firmware";
                ui.set_width(
                    (ctx.content_rect().width() - 66.).min(if expanded { 1060. } else { 680. }),
                );
                ui.heading("Add read-only data source");
                let case = self.cases.iter().find(|case| case.id == case_id);
                let editable = case.is_some_and(|case| case.status == "open");
                let name = case.map_or(case_id.as_str(), |c| c.name.as_str());
                ui.add(
                    egui::Label::new(format!(
                        "Case: {}",
                        artifact_display::single_line_cow(name)
                    ))
                    .truncate(),
                )
                .on_hover_text(name);
                ui.separator();

                let memory_needed = self.source_kind == "memory-dump"
                    && (!self.custom_techniques
                        || self.techniques.iter().any(|t| {
                            t.id == analysis_picker::module::MEMORY
                                && t.supported_source_kinds
                                    .iter()
                                    .any(|k| k == &self.source_kind)
                                && self.selected_techniques.iter().any(|id| id == &t.id)
                        }));
                let memory_invalid = memory_needed && !self.memory_options.valid();

                // Keep the actions visible and use one scroll target for the entire form.
                egui::ScrollArea::vertical()
                    .id_salt(("add-source-form", &case_id, expanded))
                    .max_height((ctx.content_rect().height() - 170.).clamp(100., 680.))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if !editable {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "Open an editable case to add a source.",
                            );
                        }
                        if expanded {
                            let panel = self.source_picker.show_workbench(
                                ui,
                                &self.source_kind,
                                &self.source_path,
                                &self.techniques,
                                &mut self.selected_techniques,
                                memory_invalid,
                            );
                            if let Some(rect) = panel {
                                let focus = self.source_picker.focus.clone();
                                let mut editor = ui.new_child(
                                    egui::UiBuilder::new()
                                        .max_rect(rect)
                                        .id_salt(("source-module", focus.as_str())),
                                );
                                editor.set_clip_rect(editor.clip_rect().intersect(rect));
                                egui::ScrollArea::vertical()
                                    .id_salt("source-module-options")
                                    .auto_shrink([false, false])
                                    .show(&mut editor, |ui| {
                                        self.source_picker.details(
                                            ui,
                                            &self.techniques,
                                            &mut self.selected_techniques,
                                            memory_invalid,
                                        );
                                        if focus == analysis_picker::module::MEMORY
                                            && self.source_kind == "memory-dump"
                                        {
                                            ui.separator();
                                            self.memory_options.ui(ui);
                                        }
                                    });
                            }
                            return;
                        }

                        ui.weak("Source evidence stays read-only. Plans, catalogs and results stay in this case.");
                        ui.add_space(4.);
                        if self.source_picker.show_source_types(ui, &mut self.source_kind) {
                            if self.source_kind == "directory" {
                                self.clear_source_bitlocker();
                                if Self::is_vmdk(&self.source_path)
                                    || Self::is_ad1(&self.source_path)
                                    || Self::is_zip(&self.source_path)
                                {
                                    self.source_path.clear();
                                }
                            } else if self.source_kind == "disk-image" {
                                self.invalidate_source_bitlocker_probe();
                            } else {
                                self.clear_source_bitlocker();
                            }
                            self.source_picker.sync_for_kind(
                                &self.source_kind,
                                &self.techniques,
                                &mut self.custom_techniques,
                                &mut self.selected_techniques,
                            );
                        }

                        ui.add_space(6.);
                        egui::Frame::new()
                            .inner_margin(10)
                            .corner_radius(5)
                            .fill(theme::SURFACE)
                            .stroke((1., theme::BORDER))
                            .show(ui, |ui| {
                                ui.set_width((ui.available_width()).max(160.));
                                let path_label = ui.strong("Absolute local path");
                                ui.horizontal(|ui| {
                                    let path = ui
                                        .add(
                                            egui::TextEdit::singleline(&mut self.source_path)
                                                .hint_text(match self.source_kind.as_str() {
                                                    "directory" => "Select or paste a local folder path",
                                                    "disk-image" => "Select, paste, or drop a local disk image or .zip",
                                                    "memory-dump" => "Select or paste a local memory dump path",
                                                    _ => "Select or paste a local firmware image path",
                                                })
                                                .desired_width((ui.available_width() - 92.).max(60.)),
                                        )
                                        .labelled_by(path_label.id);
                                    if path.gained_focus() {
                                        path.scroll_to_me(None);
                                    }
                                    if path.changed() {
                                        self.invalidate_source_bitlocker_probe();
                                    }
                                    if ui
                                        .add_sized([80., 26.], egui::Button::new("Browse…"))
                                        .on_hover_text(
                                            if self.source_kind == "disk-image" {
                                                "Select one or more disk images at once"
                                            } else {
                                                "Open the operating system's native file or folder picker"
                                            },
                                        )
                                        .clicked()
                                    {
                                        if self.source_kind == "disk-image" {
                                            if let Some(paths) = rfd::FileDialog::new()
                                                .add_filter(
                                                    "Disk images",
                                                    &[
                                                        "raw", "img", "dd", "001", "e01", "E01",
                                                        "ex01", "Ex01", "iso", "aff", "afd", "afm",
                                                        "vhd", "vmdk", "VMDK", "ad1", "AD1", "zip",
                                                        "ZIP",
                                                    ],
                                                )
                                                .add_filter("All files", &["*"])
                                                .pick_files()
                                            {
                                                let mut valid = Vec::new();
                                                for p in paths {
                                                    if let Ok(s) = p.into_os_string().into_string()
                                                        && !valid.contains(&s)
                                                    {
                                                        valid.push(s);
                                                    }
                                                }
                                                if valid.len() == 1 && self.source_paths.is_empty() {
                                                    self.source_path = valid.remove(0);
                                                    self.invalidate_source_bitlocker_probe();
                                                } else if !valid.is_empty() {
                                                    if !self.source_path.trim().is_empty()
                                                        && !self.source_paths.contains(&self.source_path)
                                                    {
                                                        self.source_paths.push(self.source_path.trim().to_owned());
                                                    }
                                                    for s in valid {
                                                        if !self.source_paths.contains(&s) {
                                                            self.source_paths.push(s);
                                                        }
                                                    }
                                                    if let Some(first) = self.source_paths.first() {
                                                        self.source_path = first.clone();
                                                    }
                                                    self.clear_source_bitlocker();
                                                }
                                            }
                                        } else {
                                            let picked = if self.source_kind == "directory" {
                                                rfd::FileDialog::new().pick_folder()
                                            } else if self.source_kind == "firmware" {
                                                rfd::FileDialog::new()
                                                    .add_filter(
                                                        "Firmware",
                                                        &["bin", "img", "rom", "hsqs", "squashfs", "trx"],
                                                    )
                                                    .add_filter("All files", &["*"])
                                                    .pick_file()
                                            } else {
                                                rfd::FileDialog::new()
                                                    .add_filter(
                                                        "Memory dumps",
                                                        &[
                                                            "raw", "vmem", "vmsn", "vmss", "sav", "mem",
                                                            "dmp", "mdmp", "dump", "lime", "core", "bin",
                                                            "img", "aff4", "e01", "E01",
                                                        ],
                                                    )
                                                    .add_filter("All files", &["*"])
                                                    .pick_file()
                                            };
                                            if let Some(path) = picked {
                                                match path.into_os_string().into_string() {
                                                    Ok(path) => {
                                                        self.source_path = path;
                                                        self.invalidate_source_bitlocker_probe();
                                                    }
                                                    Err(_) => {
                                                        self.error = Some(
                                                            "Selected path cannot be represented by the current case path format; no source was added"
                                                                .into(),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                });
                                if self.source_kind == "disk-image" {
                                    ui.add_space(4.);
                                    ui.horizontal_wrapped(|ui| {
                                        if ui
                                            .small_button("+ Add more images...")
                                            .on_hover_text("Queue additional disk images to import together")
                                            .clicked()
                                            && let Some(paths) = rfd::FileDialog::new()
                                                .add_filter(
                                                    "Disk images",
                                                    &[
                                                        "raw", "img", "dd", "001", "e01", "E01",
                                                        "ex01", "Ex01", "iso", "aff", "afd", "afm",
                                                        "vhd", "vmdk", "VMDK", "ad1", "AD1", "zip",
                                                        "ZIP",
                                                    ],
                                                )
                                                .add_filter("All files", &["*"])
                                                .pick_files()
                                        {
                                            if !self.source_path.trim().is_empty()
                                                && !self.source_paths.contains(&self.source_path)
                                            {
                                                self.source_paths.push(self.source_path.trim().to_owned());
                                            }
                                            for p in paths {
                                                if let Ok(s) = p.into_os_string().into_string()
                                                    && !self.source_paths.contains(&s)
                                                {
                                                    self.source_paths.push(s);
                                                }
                                            }
                                            if let Some(first) = self.source_paths.first() {
                                                self.source_path = first.clone();
                                            }
                                            self.clear_source_bitlocker();
                                        }
                                        if self.source_paths.len() > 1 {
                                            ui.colored_label(
                                                theme::ACCENT,
                                                format!("{} disk images queued", self.source_paths.len()),
                                            );
                                            if ui.small_button("Clear list").clicked() {
                                                self.source_paths.clear();
                                            }
                                        }
                                    });
                                    if self.source_paths.len() > 1 {
                                        let mut remove_idx: Option<usize> = None;
                                        for (i, p) in self.source_paths.iter().enumerate() {
                                            ui.horizontal(|ui| {
                                                let fname = std::path::Path::new(p)
                                                    .file_name()
                                                    .and_then(|n| n.to_str())
                                                    .unwrap_or(p.as_str());
                                                if ui.small_button("x").clicked() {
                                                    remove_idx = Some(i);
                                                }
                                                ui.add(egui::Label::new(fname).truncate())
                                                    .on_hover_text(p);
                                            });
                                        }
                                        if let Some(idx) = remove_idx {
                                            self.source_paths.remove(idx);
                                            if self.source_paths.len() == 1 {
                                                self.source_path = self.source_paths.remove(0);
                                            }
                                        }
                                    }
                                }

                                let vmdk = Self::is_vmdk(&self.source_path);
                                let ad1 = Self::is_ad1(&self.source_path);
                                let zip = Self::is_zip(&self.source_path);
                                if (vmdk || ad1 || zip) && self.source_kind == "directory" {
                                    self.source_kind = "disk-image".into();
                                    self.invalidate_source_bitlocker_probe();
                                    self.source_picker.sync_for_kind(
                                        &self.source_kind,
                                        &self.techniques,
                                        &mut self.custom_techniques,
                                        &mut self.selected_techniques,
                                    );
                                    ctx.request_repaint();
                                }

                                if self.source_kind == "disk-image" {
                                    ui.add_space(4.);
                                    if zip {
                                        ui.small(
                                            "ZIP container detected: logical file collections are indexed directly without full extraction; single wrapped disk images (raw, E01, AD1, ISO, VHD) are unpacked into the case workspace.",
                                        );
                                    } else if vmdk {
                                        ui.small(
                                            "VMDK detected: standalone flat or supported streamOptimized VMDK. Sparse images require space for a derived RAW copy in the case workspace; external descriptor chains are unsupported.",
                                        );
                                    } else if ad1 {
                                        ui.small(
                                            "AD1 logical image detected: cataloged directly without full extraction.",
                                        );
                                    } else {
                                        ui.small(format!(
                                            "Supported formats: {}. Drag and drop supported for .vmdk, .ad1, and .zip.",
                                            martyrdom_api::image::supported_image_extensions()
                                        ));
                                    }
                                    ui.small(egui::RichText::new(&self.image_tools).weak());
                                }

                                if self.source_kind != "firmware" {
                                    ui.add_space(6.);
                                    let name_label = ui.strong("Display name (optional)");
                                    let field = ui
                                        .add(
                                            egui::TextEdit::singleline(&mut self.source_name)
                                                .id_salt("source-display-name")
                                                .hint_text("Defaults to the file or folder name")
                                                .desired_width(f32::INFINITY),
                                        )
                                        .labelled_by(name_label.id);
                                    if field.gained_focus() {
                                        field.scroll_to_me(None);
                                    }
                                }
                            });

                        let is_logical_hint =
                            Self::is_ad1(&self.source_path) || Self::is_zip(&self.source_path);
                        let bitlocker_active = self.source_bitlocker_loading
                            || self.source_bitlocker_probe.is_some()
                            || self.source_bitlocker_error.is_some()
                            || !self.source_bitlocker_password.is_empty();
                        if self.source_kind == "disk-image"
                            && (!is_logical_hint || bitlocker_active)
                        {
                            if bitlocker_active {
                                self.source_picker.bitlocker_open = true;
                            }
                            ui.add_space(6.);
                            egui::Frame::new()
                                .inner_margin(10)
                                .corner_radius(5)
                                .fill(theme::SURFACE)
                                .stroke((
                                    1.,
                                    if bitlocker_active {
                                        theme::ACCENT
                                    } else {
                                        theme::BORDER
                                    },
                                ))
                                .show(ui, |ui| {
                                    ui.set_width((ui.available_width()).max(160.));
                                    ui.horizontal(|ui| {
                                        let label = if self.source_picker.bitlocker_open {
                                            "v  BitLocker recovery-password unlock (optional)"
                                        } else {
                                            ">  BitLocker recovery-password unlock (optional)"
                                        };
                                        if ui
                                            .add(egui::Button::selectable(
                                                self.source_picker.bitlocker_open,
                                                egui::RichText::new(label).strong(),
                                            ))
                                            .clicked()
                                        {
                                            self.source_picker.bitlocker_open =
                                                !self.source_picker.bitlocker_open;
                                        }
                                        if !self.source_bitlocker_password.is_empty() {
                                            ui.colored_label(theme::ACCENT, "Password entered");
                                        }
                                    });
                                    if self.source_picker.bitlocker_open {
                                        ui.small("Probe the image, select one current root volume, then enter its 48-digit numerical recovery password. Unlocking stays inside the read-only random-access image bridge; no plaintext image is written.");
                                        ui.horizontal_wrapped(|ui| {
                                            let can_probe = self.online
                                                && !self.source_bitlocker_loading
                                                && !self.source_path.trim().is_empty();
                                            if ui
                                                .add_enabled(
                                                    can_probe,
                                                    egui::Button::new("Probe BitLocker volumes"),
                                                )
                                                .clicked()
                                            {
                                                let path = self.source_path.trim().to_owned();
                                                self.invalidate_source_bitlocker_probe();
                                                #[cfg(debug_assertions)]
                                                if let Some(probe) = bitlocker_gui_uat_probe(&path)
                                                {
                                                    self.source_bitlocker_probe_path = path;
                                                    self.source_bitlocker_selected_volume = probe
                                                        .volumes
                                                        .first()
                                                        .map(|volume| volume.object_id.clone());
                                                    self.source_bitlocker_probe = Some(probe);
                                                } else {
                                                    self.source_bitlocker_loading = self.dispatch(
                                                        Command::ProbeBitlockerSource { path },
                                                    );
                                                    if !self.source_bitlocker_loading {
                                                        self.source_bitlocker_error = Some(
                                                            "The BitLocker probe could not be queued."
                                                                .into(),
                                                        );
                                                    }
                                                }
                                                #[cfg(not(debug_assertions))]
                                                {
                                                    self.source_bitlocker_loading = self.dispatch(
                                                        Command::ProbeBitlockerSource { path },
                                                    );
                                                    if !self.source_bitlocker_loading {
                                                        self.source_bitlocker_error = Some(
                                                            "The BitLocker probe could not be queued."
                                                                .into(),
                                                        );
                                                    }
                                                }
                                            }
                                            if self.source_bitlocker_loading {
                                                ui.spinner();
                                            }
                                            if !self.source_bitlocker_password.is_empty()
                                                && ui.button("Clear unlock").clicked()
                                            {
                                                self.clear_source_bitlocker();
                                            }
                                        });
                                        if let Some(error) = &self.source_bitlocker_error {
                                            ui.colored_label(ui.visuals().warn_fg_color, error);
                                        }
                                        if let Some(probe) = &self.source_bitlocker_probe {
                                            ui.small(format!(
                                                "Bridge: {} · format: {} · {} root volume(s)",
                                                if probe.available {
                                                    "recovery-password capable"
                                                } else {
                                                    "unlock unavailable"
                                                },
                                                probe.detected_format,
                                                probe.volumes.len()
                                            ));
                                            if !probe.volumes.is_empty() {
                                                ui.label("BitLocker root volume");
                                                let selected_text = self
                                                    .source_bitlocker_selected_volume
                                                    .as_deref()
                                                    .and_then(|id| {
                                                        probe
                                                            .volumes
                                                            .iter()
                                                            .find(|volume| volume.object_id == id)
                                                    })
                                                    .map(|volume| {
                                                        format!(
                                                            "{} · {} bytes",
                                                            volume.description, volume.length
                                                        )
                                                    })
                                                    .unwrap_or_else(|| "Select a volume".into());
                                                let field_w = (ui.available_width() - 8.).min(540.).max(160.);
                                                egui::ComboBox::from_id_salt("source-bitlocker-volume")
                                                    .selected_text(selected_text)
                                                    .width(field_w)
                                                    .show_ui(ui, |ui| {
                                                        for volume in &probe.volumes {
                                                            ui.selectable_value(
                                                                &mut self
                                                                    .source_bitlocker_selected_volume,
                                                                Some(volume.object_id.clone()),
                                                                format!(
                                                                    "{} · {} bytes · {}",
                                                                    volume.description,
                                                                    volume.length,
                                                                    if volume.allocated {
                                                                        "allocated"
                                                                    } else {
                                                                        "unallocated"
                                                                    }
                                                                ),
                                                            );
                                                        }
                                                    });
                                                ui.label("48-digit BitLocker numerical recovery password (ephemeral)");
                                                let password_id = ui.make_persistent_id(
                                                    "source-bitlocker-recovery-password",
                                                );
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut self.source_bitlocker_password,
                                                    )
                                                    .id(password_id)
                                                    .password(true)
                                                    .desired_width(field_w)
                                                    .hint_text(
                                                        "000000-000000-000000-000000-000000-000000-000000-000000",
                                                    ),
                                                );
                                                if let Some(mut state) =
                                                    egui::TextEdit::load_state(ui.ctx(), password_id)
                                                {
                                                    state.clear_undoer();
                                                    egui::TextEdit::store_state(
                                                        ui.ctx(),
                                                        password_id,
                                                        state,
                                                    );
                                                }
                                                if !self.source_bitlocker_password.is_empty()
                                                    && !valid_bitlocker_recovery_password(
                                                        &self.source_bitlocker_password,
                                                    )
                                                {
                                                    ui.colored_label(
                                                        ui.visuals().warn_fg_color,
                                                        "Enter eight six-digit groups. Each group must be a valid BitLocker recovery-password value.",
                                                    );
                                                }
                                            } else {
                                                ui.small("No root volume objects were reported. The image cannot be submitted for BitLocker unlock.");
                                            }
                                        }
                                    }
                                });
                        } else if self.source_kind == "memory-dump" {
                            ui.add_space(6.);
                            egui::Frame::new()
                                .inner_margin(10)
                                .corner_radius(5)
                                .fill(theme::SURFACE)
                                .stroke((
                                    1.,
                                    if memory_invalid {
                                        ui.visuals().warn_fg_color
                                    } else {
                                        theme::BORDER
                                    },
                                ))
                                .show(ui, |ui| {
                                    ui.set_width((ui.available_width()).max(160.));
                                    self.memory_options.ui(ui);
                                });
                        }
                        #[cfg(target_os = "linux")]
                        if self.source_kind == "firmware" {
                            ui.add_space(6.);
                            let imported = egui::Frame::new()
                                .inner_margin(10)
                                .corner_radius(5)
                                .fill(theme::SURFACE)
                                .stroke((1., theme::BORDER))
                                .show(ui, |ui| {
                                    ui.set_width((ui.available_width()).max(160.));
                                    self.firmware.ui(ui, self.source_path.trim())
                                })
                                .inner;
                            if let Some((root, name)) = imported {
                                self.source_kind = "directory".into();
                                self.source_path = root;
                                self.source_name = name;
                                self.custom_techniques = true;
                                self.source_picker.set_custom_mode();
                                self.selected_techniques = self
                                    .techniques
                                    .iter()
                                    .filter(|t| {
                                        matches!(
                                            t.id.as_str(),
                                            "org.martyrdom.linux.openwrt"
                                                | "org.martyrdom.linux.system"
                                                | "org.martyrdom.linux.logs"
                                        ) && t.supported_source_kinds.contains(&self.source_kind)
                                    })
                                    .map(|t| t.id.clone())
                                    .collect();
                                ctx.request_repaint();
                            }
                            return;
                        }

                        ui.add_space(8.);
                        self.source_picker.show_presets(
                            ui,
                            &self.source_kind,
                            &self.techniques,
                            &mut self.custom_techniques,
                            &mut self.selected_techniques,
                        );
                        if self.custom_techniques {
                            technique_selection::review(
                                ui,
                                &self.techniques,
                                &self.source_kind,
                                &mut self.selected_techniques,
                            );
                        }
                    });

                ui.separator();
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 28.),
                    egui::Layout::right_to_left(Align::Center),
                    |ui| {
                        let count = if self.custom_techniques {
                            technique_selection::runnable_count(
                                &self.techniques,
                                &self.source_kind,
                                &self.selected_techniques,
                            )
                        } else {
                            self.techniques
                                .iter()
                                .filter(|t| {
                                    t.enabled_by_default
                                        && t.supported_source_kinds
                                            .iter()
                                            .any(|k| k == &self.source_kind)
                                })
                                .count()
                        };
                        let bitlocker_requested = !self.source_bitlocker_password.is_empty();
                        let bitlocker_ready = !bitlocker_requested
                            || (self.source_kind == "disk-image"
                                && valid_bitlocker_recovery_password(
                                    &self.source_bitlocker_password,
                                )
                                && self.source_bitlocker_probe_path == self.source_path.trim()
                                && self.source_bitlocker_probe.as_ref().is_some_and(|probe| {
                                    probe.available
                                        && probe.random_access_only
                                        && self.source_bitlocker_selected_volume.as_ref().is_some_and(
                                            |id| {
                                                probe
                                                    .volumes
                                                    .iter()
                                                    .any(|volume| &volume.object_id == id)
                                            },
                                        )
                                }));
                        let batch_mode =
                            self.source_kind == "disk-image" && self.source_paths.len() > 1;
                        let ready = self.source_kind != "firmware"
                            && editable
                            && self.online
                            && self.sources_verified
                            && (batch_mode || !self.source_path.trim().is_empty())
                            && !memory_invalid
                            && (batch_mode || bitlocker_ready);
                        let add_label = if batch_mode {
                            format!("Add {} sources", self.source_paths.len())
                        } else {
                            "Add source".into()
                        };
                        if ui
                            .add_enabled(ready, egui::Button::new(add_label).fill(theme::PRIMARY))
                            .clicked()
                        {
                            let technique_ids = self.custom_techniques.then(|| {
                                technique_selection::runnable(
                                    &self.techniques,
                                    &self.source_kind,
                                    &self.selected_techniques,
                                )
                            });
                            if batch_mode {
                                let paths = std::mem::take(&mut self.source_paths);
                                for path in paths {
                                    self.dispatch(Command::CreateSource {
                                        case_id: case_id.clone(),
                                        memory_config: None,
                                        input: CreateDataSource {
                                            name: None,
                                            path,
                                            kind: self.source_kind.clone(),
                                            technique_ids: technique_ids.clone(),
                                            bitlocker_unlock: None,
                                        },
                                    });
                                }
                                self.source_path.clear();
                            } else {
                                let memory_config = self
                                    .memory_options
                                    .config(&self.source_kind, &technique_ids);
                                let bitlocker_unlock = bitlocker_requested.then(|| {
                                    BitlockerSourceUnlock {
                                        volume_object_id: self
                                            .source_bitlocker_selected_volume
                                            .take()
                                            .expect("validated BitLocker volume selection"),
                                        recovery_password: EphemeralSecret::new(std::mem::take(
                                            &mut self.source_bitlocker_password,
                                        )),
                                    }
                                });
                                self.dispatch(Command::CreateSource {
                                    case_id,
                                    memory_config,
                                    input: CreateDataSource {
                                        name: nonempty(self.source_name.trim()),
                                        path: self.source_path.trim().to_owned(),
                                        kind: self.source_kind.clone(),
                                        technique_ids,
                                        bitlocker_unlock,
                                    },
                                });
                            }
                            self.new_source = false;
                            self.source_picker.reset();
                        }
                        if ui.button("Cancel").on_hover_text("Esc").clicked() {
                            self.new_source = false;
                            self.source_paths.clear();
                            self.source_picker.reset();
                            self.clear_source_bitlocker();
                        }
                        if self.source_kind == "firmware" {
                            ui.weak("Import a SquashFS layer above to continue.");
                        } else if self.source_path.trim().is_empty() {
                            ui.weak("Choose an evidence path to enable Add source.");
                        } else if memory_invalid {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "Complete memory options to continue.",
                            );
                        } else if !bitlocker_ready {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "Probe and select a valid BitLocker volume.",
                            );
                        } else if self.custom_techniques && count == 0 {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "File catalog only · 0 parser techniques",
                            );
                        } else if self.custom_techniques {
                            ui.label(format!("Will run: {count} techniques"));
                        } else {
                            ui.weak(format!("Source defaults: {count} techniques"));
                        }
                    },
                );
            });
        if modal.should_close() {
            self.new_source = false;
            self.source_picker.reset();
            self.clear_source_bitlocker();
        }
    }

    fn analysis_dialog(&mut self, ctx: &egui::Context) {
        if !self.analysis_open {
            return;
        }
        let Some(source) = self
            .analysis_source
            .as_ref()
            .and_then(|id| self.sources.iter().find(|source| &source.id == id))
            .cloned()
        else {
            self.clear_analysis_secrets();
            self.analysis_open = false;
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("run-analysis-modal"))
            .frame(egui::Frame::window(&ctx.global_style()).fill(theme::SUBTLE).inner_margin(15))
            .show(ctx, |ui| {
                let reviewing = self.analysis_picker.reviewing;
                let expanded = self.analysis_picker.expanded && !reviewing;
                ui.set_width((ctx.content_rect().width() - 66.).min(if expanded { 1060. } else { 648. }));
                ui.heading("Start analysis");
                let ready_sources: Vec<DataSourceRecord> = self
                    .sources
                    .iter()
                    .filter(|s| s.status == "ready")
                    .cloned()
                    .collect();
                if self.analysis_sources.is_empty() {
                    self.analysis_sources.push(source.id.clone());
                }
                self.analysis_sources
                    .retain(|id| ready_sources.iter().any(|s| &s.id == id));
                if ready_sources.len() >= 2 {
                    theme::panel().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(format!(
                                "Target sources ({} of {} selected)",
                                self.analysis_sources.len(),
                                ready_sources.len()
                            ));
                            if ui.small_button("All ready").clicked() {
                                self.analysis_sources =
                                    ready_sources.iter().map(|s| s.id.clone()).collect();
                            }
                            if ui.small_button("Only current").clicked() {
                                self.analysis_sources = vec![source.id.clone()];
                            }
                            for grp in &self.source_groups {
                                if ui.small_button(&grp.name).clicked() {
                                    self.analysis_sources = grp
                                        .source_ids
                                        .iter()
                                        .filter(|id| ready_sources.iter().any(|s| &s.id == *id))
                                        .cloned()
                                        .collect();
                                }
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            for s in &ready_sources {
                                let mut checked = self.analysis_sources.contains(&s.id);
                                let sname = if s.name.trim().is_empty() {
                                    &s.path
                                } else {
                                    &s.name
                                };
                                if ui.checkbox(&mut checked, sname).changed() {
                                    if checked {
                                        if !self.analysis_sources.contains(&s.id) {
                                            self.analysis_sources.push(s.id.clone());
                                        }
                                    } else if self.analysis_sources.len() > 1 {
                                        self.analysis_sources.retain(|id| id != &s.id);
                                    }
                                }
                            }
                        });
                    });
                } else {
                    let name = if source.name.trim().is_empty() {
                        &source.path
                    } else {
                        &source.name
                    };
                    ui.add(
                        egui::Label::new(format!(
                            "Source: {}",
                            artifact_display::single_line_cow(name)
                        ))
                        .truncate(),
                    )
                    .on_hover_text(name.as_str());
                }
                ui.separator();
                struct ModalSelectionState {
                    selected_count: usize,
                    secrets_ok: bool,
                    chromium_selected: bool,
                    electron_selected: bool,
                    zoom_selected: bool,
                    dropbox_dbx_selected: bool,
                    aes_selected: bool,
                    dpapi_selected: bool,
                    wifi_recovery_selected: bool,
                    wireguard_recovery_selected: bool,
                    credential_recovery_selected: bool,
                    powershell_credential_selected: bool,
                    keepass_selected: bool,
                    keychain_selected: bool,
                    android_backup_selected: bool,
                    ios_backup_selected: bool,
                    efs_selected: bool,
                    winscp_selected: bool,
                    mremoteng_selected: bool,
                    rclone_selected: bool,
                    telegram_tdata_selected: bool,
                    whatsapp_crypt_selected: bool,
                    archive_password_selected: bool,
                    document_password_selected: bool,
                    pwsafe_selected: bool,
                    bitwarden_selected: bool,
                    onepassword_selected: bool,
                    wallet_vault_selected: bool,
                    onedrive_odl_selected: bool,
                    rdcman_selected: bool,
                    filezilla_selected: bool,
                    cli_credentials_selected: bool,
                    defender_quarantine_selected: bool,
                    pdf_password_selected: bool,
                    sevenzip_password_selected: bool,
                    db_client_credentials_selected: bool,
                    ssh_pgp_keys_selected: bool,
                    volume_headers_selected: bool,
                    apple_notes_selected: bool,
                    ai_ide_artifacts_selected: bool,
                    authenticator_backup_selected: bool,
                    password_managers_tier2_selected: bool,
                    desktop_crypto_wallets_selected: bool,
                    cloud_vault_selected: bool,
                    backup_container_selected: bool,
                    apple_dmg_selected: bool,
                    mail_credentials_selected: bool,
                    encrypted_notes_selected: bool,
                    terminal_sftp_selected: bool,
                    devops_secrets_selected: bool,
                }
                let modal_state = egui::ScrollArea::vertical()
                    .id_salt(("analysis-form", &source.id, expanded, reviewing))
                    .max_height((ctx.content_rect().height() - 170.).clamp(100., 580.))
                    .auto_shrink([false, true]).show(ui, |ui| {
                ui.weak("The source stays read-only. Plans, progress and results stay in this case.");
                let (custom, panel) = self.analysis_picker.show(ui, &source, &self.techniques,
                    self.latest_techniques.as_deref(), &mut self.analysis_selection);
                self.analysis_custom = custom;
                let focused = panel.map(|_| self.analysis_picker.focus.clone()).unwrap_or_default();
                let focus = focused.as_str();
                // Validation and deselection cleanup must also run with the editor closed.
                let rect = panel.unwrap_or_else(|| egui::Rect::from_min_size(ui.cursor().min, egui::vec2(400., 1.)));
                let mut editor = ui.new_child(egui::UiBuilder::new().max_rect(rect).id_salt(("module", focus)));
                editor.set_clip_rect(editor.clip_rect().intersect(rect));
                if panel.is_none() { editor.set_invisible(); }
                egui::ScrollArea::vertical().id_salt("module-options").auto_shrink([false, false]).show(&mut editor, |ui| {
                if panel.is_some() {
                    self.analysis_picker.details(ui, &self.techniques, &source, self.latest_techniques.as_deref(), &mut self.analysis_selection);
                }
                use analysis_picker::module::*;
                if focus == MEMORY && source.kind == "memory-dump" { self.memory_options.ui(ui); }
                let custom_selection: Option<std::collections::HashSet<&str>> = self
                    .analysis_custom
                    .then(|| self.analysis_selection.iter().map(String::as_str).collect());
                let mut default_count = 0usize;
                let mut firefox_selected = false;
                let mut chromium_selected = false;
                let mut electron_selected = false;
                let mut zoom_selected = false;
                let mut dropbox_dbx_selected = false;
                let mut aes_selected = false;
                let mut dpapi_selected = false;
                let mut wifi_recovery_selected = false;
                let mut wireguard_recovery_selected = false;
                let mut credential_recovery_selected = false;
                let mut powershell_credential_selected = false;
                let mut keepass_selected = false;
                let mut keychain_selected = false;
                let mut android_backup_selected = false;
                let mut ios_backup_selected = false;
                let mut efs_selected = false;
                let mut winscp_selected = false;
                let mut mremoteng_selected = false;
                let mut rclone_selected = false;
                let mut telegram_tdata_selected = false;
                let mut whatsapp_crypt_selected = false;
                let mut archive_password_selected = false;
                let mut document_password_selected = false;
                let mut pwsafe_selected = false;
                let mut bitwarden_selected = false;
                let mut onepassword_selected = false;
                let mut wallet_vault_selected = false;
                let mut onedrive_odl_selected = false;
                let mut rdcman_selected = false;
                let mut filezilla_selected = false;
                let mut cli_credentials_selected = false;
                let mut defender_quarantine_selected = false;
                let mut pdf_password_selected = false;
                let mut sevenzip_password_selected = false;
                let mut db_client_credentials_selected = false;
                let mut ssh_pgp_keys_selected = false;
                let mut volume_headers_selected = false;
                let mut apple_notes_selected = false;
                let mut ai_ide_artifacts_selected = false;
                let mut authenticator_backup_selected = false;
                let mut password_managers_tier2_selected = false;
                let mut desktop_crypto_wallets_selected = false;
                let mut cloud_vault_selected = false;
                let mut backup_container_selected = false;
                let mut apple_dmg_selected = false;
                let mut mail_credentials_selected = false;
                let mut encrypted_notes_selected = false;
                let mut terminal_sftp_selected = false;
                let mut devops_secrets_selected = false;
                let mut windows_account_secrets_selected = false;
                let mut memory_selected = false;
                for t in &self.techniques {
                    if !t.supported_source_kinds.iter().any(|kind| kind == &source.kind) {
                        continue;
                    }
                    if t.enabled_by_default {
                        default_count += 1;
                    }
                    let active = match &custom_selection {
                        Some(set) => set.contains(t.id.as_str()),
                        None => t.enabled_by_default,
                    };
                    if !active {
                        continue;
                    }
                    match t.id.as_str() {
                        FIREFOX => firefox_selected = true,
                        CHROMIUM => chromium_selected = true,
                        ELECTRON => electron_selected = true,
                        ZOOM => zoom_selected = true,
                        DROPBOX_DBX => dropbox_dbx_selected = true,
                        AES => aes_selected = true,
                        DPAPI => dpapi_selected = true,
                        WIFI => wifi_recovery_selected = true,
                        WIREGUARD => wireguard_recovery_selected = true,
                        CREDENTIALS => credential_recovery_selected = true,
                        POWERSHELL_CREDENTIAL_RECOVERY => powershell_credential_selected = true,
                        KEEPASS => keepass_selected = true,
                        KEYCHAIN => keychain_selected = true,
                        ANDROID => android_backup_selected = true,
                        IOS => ios_backup_selected = true,
                        EFS => efs_selected = true,
                        WINSCP_RECOVERY => winscp_selected = true,
                        MREMOTENG_RECOVERY => mremoteng_selected = true,
                        RCLONE_RECOVERY => rclone_selected = true,
                        TELEGRAM_TDATA_RECOVERY => telegram_tdata_selected = true,
                        WHATSAPP_CRYPT_RECOVERY => whatsapp_crypt_selected = true,
                        ARCHIVE_PASSWORD_RECOVERY => archive_password_selected = true,
                        DOCUMENT_PASSWORD_RECOVERY => document_password_selected = true,
                        PWSAFE_RECOVERY => pwsafe_selected = true,
                        BITWARDEN_RECOVERY => bitwarden_selected = true,
                        ONEPASSWORD_RECOVERY => onepassword_selected = true,
                        WALLET_VAULT_RECOVERY => wallet_vault_selected = true,
                        ONEDRIVE_ODL_RECOVERY => onedrive_odl_selected = true,
                        RDCMAN_RECOVERY => rdcman_selected = true,
                        FILEZILLA_RECOVERY => filezilla_selected = true,
                        CLI_CREDENTIALS_RECOVERY => cli_credentials_selected = true,
                        DEFENDER_QUARANTINE => defender_quarantine_selected = true,
                        PDF_PASSWORD_RECOVERY => pdf_password_selected = true,
                        SEVENZIP_PASSWORD_RECOVERY => sevenzip_password_selected = true,
                        DB_CLIENT_CREDENTIALS => db_client_credentials_selected = true,
                        SSH_PGP_KEYS => ssh_pgp_keys_selected = true,
                        VOLUME_HEADERS => volume_headers_selected = true,
                        APPLE_NOTES_RECOVERY => apple_notes_selected = true,
                        AI_IDE_ARTIFACTS => ai_ide_artifacts_selected = true,
                        AUTHENTICATOR_BACKUP_RECOVERY => authenticator_backup_selected = true,
                        PASSWORD_MANAGERS_TIER2_RECOVERY => password_managers_tier2_selected = true,
                        DESKTOP_CRYPTO_WALLETS => desktop_crypto_wallets_selected = true,
                        CLOUD_VAULT_RECOVERY => cloud_vault_selected = true,
                        BACKUP_CONTAINER_RECOVERY => backup_container_selected = true,
                        APPLE_DMG_RECOVERY => apple_dmg_selected = true,
                        MAIL_CREDENTIALS_RECOVERY => mail_credentials_selected = true,
                        ENCRYPTED_NOTES_RECOVERY => encrypted_notes_selected = true,
                        TERMINAL_SFTP_RECOVERY => terminal_sftp_selected = true,
                        DEVOPS_SECRETS_RECOVERY => devops_secrets_selected = true,
                        ACCOUNTS => windows_account_secrets_selected = true,
                        MEMORY => memory_selected = true,
                        _ => {}
                    }
                }
                drop(custom_selection);
                let selected_count = if self.analysis_custom {
                    technique_selection::runnable_count(
                        &self.techniques,
                        &source.kind,
                        &self.analysis_selection,
                    )
                } else {
                    default_count
                };
                if !keychain_selected {
                    self.analysis_chromium_use_recovered_keychain_secret = false;
                    self.analysis_electron_use_recovered_keychain_secret = false;
                }
                if (chromium_selected && focus == CHROMIUM) || (electron_selected && focus == ELECTRON) {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Recovered macOS Safe Storage references");
                        if ui
                            .add_enabled(
                                !self.analysis_keychain_candidates_loading,
                                egui::Button::new("Refresh"),
                            )
                            .on_hover_text("Refresh redacted legacy Keychain candidates from this source. Plaintext is never loaded into the desktop process.")
                            .clicked()
                            && let Some(case_id) = self.active_id()
                        {
                            self.request_analysis_keychain_candidates(case_id, source.id.clone());
                        }
                    });
                    if self.analysis_keychain_candidates_loading {
                        ui.weak("Loading redacted Keychain candidates…");
                    } else if let Some(error) = &self.analysis_keychain_candidates_error {
                        ui.colored_label(ui.visuals().warn_fg_color, error);
                    } else if self.analysis_keychain_candidates.is_empty() {
                        ui.weak("No eligible recovered legacy Keychain Safe Storage items are available for this source.");
                    } else {
                        ui.small("Choose a service/account reference below. Only the artifact ID is retained; the API resolves the classified field directly into transient worker memory.");
                    }
                }
                if windows_account_secrets_selected && focus == ACCOUNTS {
                    ui.separator();
                    ui.colored_label(
                        Color32::LIGHT_RED,
                        "Windows Account Secrets is an explicit recovery action. Recovered hashes, security answers and recognized LSA values become persistent secret case evidence; intermediate boot/SAM/LSA keys remain transient.",
                    );
                    ui.small("Account-scoped values are associated by canonical SID. Machine-wide or identity-ambiguous values are kept separate rather than guessed onto an interactive user.");
                }
                if aes_selected && focus == AES {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "AES recovery publishes decrypted plaintext as restricted derived case content.");
                    ui.small("AES key and IV are not required to start analysis. Leave both blank to let this technique report a configuration failure for encrypted inputs.");
                    if !self.analysis_aes_key.is_empty() || !self.analysis_aes_iv.is_empty() {
                        ui.weak("AES unlock values supplied for this run");
                    }
                    ui.collapsing("Optional AES key and IV", |ui| {
                        ui.label("Optional AES key (32, 48, or 64 hexadecimal characters)");
                        let key_id = ui.make_persistent_id("aes-analysis-key");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_aes_key)
                            .id(key_id).password(true).desired_width(420.0)
                            .hint_text("AES-128, AES-192, or AES-256 key"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), key_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), key_id, state);
                        }
                        ui.label("Optional AES-CBC IV (32 hexadecimal characters)");
                        let iv_id = ui.make_persistent_id("aes-analysis-iv");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_aes_iv)
                            .id(iv_id).password(true).desired_width(420.0)
                            .hint_text("16-byte initialization vector"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), iv_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), iv_id, state);
                        }
                    });
                } else if !aes_selected {
                    self.analysis_aes_key.zeroize();
                    self.analysis_aes_iv.zeroize();
                }
                if zoom_selected && focus == ZOOM {
                    ui.separator();
                    if ui.checkbox(&mut self.analysis_decrypt_zoom, "Recover Zoom Windows native databases (experimental)").changed()
                        && !self.analysis_decrypt_zoom {
                        self.analysis_zoom_passphrase.zeroize();
                    }
                    ui.small("Only zoomus.enc.db and zoommeeting.enc.db are eligible. Requires matching Zoom.us.ini and the version-specific CrewCrow 4000-iteration/1024-byte-page SQLCipher profile. Native *.encks.db and macOS are unsupported. Verified plaintext becomes restricted case evidence.");
                    ui.small("For offline Windows DPAPI recovery, provide either the login password or one already-derived 20-byte prekey. NT hashes and DPAPI_SYSTEM values are not supported by this Zoom technique.");
                    if self.analysis_decrypt_zoom {
                        ui.label("Recovered Zoom database passphrase (44 Base64 ASCII characters; alternative to Windows DPAPI recovery)");
                        let password_id = ui.make_persistent_id("zoom-native-analysis-passphrase");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_zoom_passphrase)
                            .id(password_id).password(true).desired_width(420.0)
                            .hint_text("Exact Base64 ASCII plaintext unwrapped from win_osencrypt_key"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), password_id, state);
                        }
                    }
                } else if !zoom_selected {
                    self.analysis_decrypt_zoom = false;
                    self.analysis_zoom_passphrase.zeroize();
                }
                if dropbox_dbx_selected && focus == DROPBOX_DBX {
                    ui.separator();
                    if ui.checkbox(&mut self.analysis_decrypt_dropbox, "Recover Dropbox encrypted databases (.dbx)").changed()
                        && !self.analysis_decrypt_dropbox {
                        self.analysis_dropbox_dbx_key.zeroize();
                    }
                    ui.small("Supports Windows Dropbox .dbx SQLite databases (filecache.dbx, config.dbx, aggregation.dbx, deleted.dbx, sigstore.dbx). Without recovery opt-in, only metadata inventory is recorded. Verified plaintext becomes restricted case evidence.");
                    ui.small("Supply either a 64-hex raw SQLCipher key below or at least one shared User DPAPI factor (Windows login password, NT hash, or 20-byte prekey). Do not combine both.");
                    if self.analysis_decrypt_dropbox {
                        ui.label("Dropbox DBX raw key (64 hex)");
                        let key_id = ui.make_persistent_id("dropbox-dbx-analysis-key");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_dropbox_dbx_key)
                            .id(key_id).password(true).desired_width(420.0)
                            .hint_text("Optional 32-byte raw SQLCipher key; alternative to shared DPAPI"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), key_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), key_id, state);
                        }
                    }
                } else if !dropbox_dbx_selected {
                    self.analysis_decrypt_dropbox = false;
                    self.analysis_dropbox_dbx_key.zeroize();
                }
                let chromium_dpapi_target = chromium_selected
                    && self.analysis_decrypt_chromium
                    && matches!(self.analysis_chromium_platform.as_str(), "auto" | "windows");
                let electron_dpapi_target = electron_selected
                    && self.analysis_decrypt_electron
                    && matches!(self.analysis_electron_platform.as_str(), "auto" | "windows");
                let zoom_dpapi_target = zoom_selected && self.analysis_decrypt_zoom
                    && self.analysis_zoom_passphrase.is_empty();
                let dropbox_dpapi_target = dropbox_dbx_selected && self.analysis_decrypt_dropbox
                    && self.analysis_dropbox_dbx_key.is_empty();
                let shared_targets = [(DPAPI, dpapi_selected), (WIFI, wifi_recovery_selected),
                    (WIREGUARD, wireguard_recovery_selected),
                    (CREDENTIALS, credential_recovery_selected),
                    (POWERSHELL_CREDENTIAL_RECOVERY, powershell_credential_selected),
                    (RDCMAN_RECOVERY, rdcman_selected),
                    (CLI_CREDENTIALS_RECOVERY, cli_credentials_selected),
                    (MAIL_CREDENTIALS_RECOVERY, mail_credentials_selected),
                    (TERMINAL_SFTP_RECOVERY, terminal_sftp_selected),
                    (DEVOPS_SECRETS_RECOVERY, devops_secrets_selected),
                    (CHROMIUM, chromium_dpapi_target),
                    (ELECTRON, electron_dpapi_target), (ZOOM, zoom_dpapi_target),
                    (DROPBOX_DBX, dropbox_dpapi_target)];
                let show_shared = shared_targets.contains(&(focus, true));
                if show_shared {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "DPAPI-backed recovery is an explicit offline credential-recovery action.");
                    ui.small("Recovery values are optional for starting analysis. Wi-Fi and WireGuard recovery can derive LocalSystem keys from a uniquely matched SYSTEM/SECURITY hive pair in the same image; otherwise a missing unlock value cannot decrypt. Successful recovery persists restricted evidence; raw master keys are never persisted or displayed.");
                    for (label, id, value, hint) in [
                        ("Windows login password", "dpapi-analysis-password", &mut self.analysis_dpapi_password, "Current profile password"),
                        ("NT hash (32 hexadecimal characters)", "dpapi-analysis-nt-hash", &mut self.analysis_dpapi_nt_hash, "16-byte NT hash"),
                        ("Already-derived prekey (40 hexadecimal characters)", "dpapi-analysis-prekey", &mut self.analysis_dpapi_prekey, "20-byte DPAPI prekey"),
                        ("DPAPI_SYSTEM machine key (40 hexadecimal characters)", "dpapi-analysis-machine-key", &mut self.analysis_dpapi_system_machine_key, "20-byte machine key"),
                        ("DPAPI_SYSTEM user key (40 hexadecimal characters)", "dpapi-analysis-user-key", &mut self.analysis_dpapi_system_user_key, "20-byte user key"),
                    ] {
                        ui.label(label);
                        let text_id = ui.make_persistent_id(id);
                        ui.add(egui::TextEdit::singleline(value)
                            .id(text_id).password(true).desired_width(420.0).hint_text(hint));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), text_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), text_id, state);
                        }
                    }
                } else if !shared_targets.iter().any(|&(_, active)| active) {
                    self.analysis_dpapi_password.zeroize();
                    self.analysis_dpapi_nt_hash.zeroize();
                    self.analysis_dpapi_prekey.zeroize();
                    self.analysis_dpapi_system_machine_key.zeroize();
                    self.analysis_dpapi_system_user_key.zeroize();
                }
                if keepass_selected && focus == KEEPASS {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "KeePass recovery persists recovered entry secrets as restricted case evidence.");
                    ui.small("Runs only on eligible KeePass files in the selected source. No password is required to start; encrypted files without a password or matching keyfile report MISSING_CREDENTIAL. An optional password is ephemeral and never saved.");
                    ui.label("Optional KeePass database password (or use a staged keyfile)");
                    let password_id = ui.make_persistent_id("keepass-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_keepass_password)
                        .id(password_id).password(true).desired_width(420.0));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), password_id, state);
                    }
                } else if !keepass_selected {
                    self.analysis_keepass_password.zeroize();
                }
                if keychain_selected && focus == KEYCHAIN {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "macOS Keychain recovery persists recovered passwords as highly sensitive case evidence.");
                    ui.small("Supply at most one ephemeral legacy-keychain unlock value. If both are blank, a legacy keychain reports KEYCHAIN_LOCKED; modern Data Protection keychains remain metadata-only.");
                    ui.label("Legacy keychain password (use this or the master key)");
                    let password_id = ui.make_persistent_id("keychain-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_keychain_password)
                        .id(password_id).password(true).desired_width(420.0));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), password_id, state);
                    }
                    ui.label("Derived keychain master key (optional; 48 hexadecimal characters)");
                    let key_id = ui.make_persistent_id("keychain-analysis-master-key");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_keychain_master_key)
                        .id(key_id).password(true).desired_width(420.0));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), key_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), key_id, state);
                    }
                } else if !keychain_selected {
                    self.analysis_keychain_password.zeroize();
                    self.analysis_keychain_master_key.zeroize();
                }
                if android_backup_selected && focus == ANDROID {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Android ADB backup recovery publishes a restricted derived TAR for downstream analysis.");
                    ui.small("The password is optional for unencrypted backups and ephemeral when supplied.");
                    ui.label("Android backup password (optional)");
                    let password_id = ui.make_persistent_id("android-backup-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_android_backup_password)
                        .id(password_id).password(true).desired_width(420.0));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), password_id, state);
                    }
                } else if !android_backup_selected {
                    self.analysis_android_backup_password.zeroize();
                }
                if ios_backup_selected && focus == IOS {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Encrypted iTunes/Finder backup recovery publishes a restricted logical TAR for downstream iLEAPP analysis.");
                    ui.small("The backup password is optional for starting the run, ephemeral, and never stored in the case. An encrypted backup cannot decrypt without it. The input must be a backup-directory ZIP with a .iosbackup.zip or .itunes-backup.zip suffix.");
                    ui.label("iTunes/Finder backup password");
                    let password_id = ui.make_persistent_id("ios-backup-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_ios_backup_password)
                        .id(password_id).password(true).desired_width(420.0));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), password_id, state);
                    }
                } else if !ios_backup_selected {
                    self.analysis_ios_backup_password.zeroize();
                }
                if efs_selected && focus == EFS {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Windows EFS recovery publishes decrypted plaintext as restricted derived case content.");
                    ui.small("Optionally supply an authorized PKCS#8 PEM private key (unencrypted or password-protected), or enable PFX mode for a staged EFS.pfx certificate archive. Supplied keys and passwords exist only for this run and are never saved in the plan.");
                    if ui.checkbox(&mut self.analysis_efs_use_pfx, "Use staged EFS.pfx certificate archive").changed() {
                        if self.analysis_efs_use_pfx {
                            self.analysis_efs_private_key_pem.zeroize();
                            self.analysis_efs_private_key_password.zeroize();
                        } else {
                            self.analysis_efs_pfx_password.zeroize();
                        }
                    }
                    if self.analysis_efs_use_pfx {
                        ui.label("EFS PFX password (leave blank for passwordless PFX)");
                        let pfx_id = ui.make_persistent_id("efs-analysis-pfx-password");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_efs_pfx_password)
                            .id(pfx_id).password(true).desired_width(420.0)
                            .hint_text("Optional PKCS#12/PFX passphrase"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pfx_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), pfx_id, state);
                        }
                    } else {
                        ui.label("EFS PKCS#8 private key (PEM; maximum 64 KiB)");
                        let key_id = ui.make_persistent_id("efs-analysis-private-key-pem");
                        ui.add(egui::TextEdit::multiline(&mut self.analysis_efs_private_key_pem)
                            .id(key_id).password(true).desired_width(420.0).desired_rows(4));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), key_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), key_id, state);
                        }
                        ui.label("Encrypted PKCS#8 PEM password (optional)");
                        let pem_pw_id = ui.make_persistent_id("efs-analysis-private-key-password");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_efs_private_key_password)
                            .id(pem_pw_id).password(true).desired_width(420.0)
                            .hint_text("Leave blank for unencrypted PKCS#8 PEM"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pem_pw_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), pem_pw_id, state);
                        }
                    }
                } else if !efs_selected {
                    self.analysis_efs_private_key_pem.zeroize();
                    self.analysis_efs_private_key_password.zeroize();
                    self.analysis_efs_use_pfx = false;
                    self.analysis_efs_pfx_password.zeroize();
                }
                if archive_password_selected && focus == ARCHIVE_PASSWORD_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Encrypted ZIP recovery publishes authenticated WinZip AES members as restricted derived case content.");
                    ui.small("No password is required to start; leaving this blank lets the worker report a configuration error on encrypted ZIP files. Supplied passwords exist only for this run and are never saved in the case.");
                    ui.label("Encrypted ZIP password (optional)");
                    let pw_id = ui.make_persistent_id("archive-password-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_archive_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Exact WinZip AES archive password"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !archive_password_selected {
                    self.analysis_archive_password.zeroize();
                }
                if document_password_selected && focus == DOCUMENT_PASSWORD_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Authenticated OOXML password recovery publishes verified decrypted documents as restricted derived case content.");
                    ui.small("Supports ECMA-376 Agile encrypted .docx, .xlsx, .pptx, .docm, .xlsm, .pptm, and .xlsb files. No password is required to start; leaving this blank lets the worker report a configuration error. Supplied passwords are never saved in the case.");
                    ui.label("OOXML document password (optional)");
                    let pw_id = ui.make_persistent_id("document-password-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_document_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Exact Office Agile document password"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !document_password_selected {
                    self.analysis_document_password.zeroize();
                }
                if pwsafe_selected && focus == PWSAFE_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Password Safe V3 recovery persists recovered vault entries as restricted case evidence.");
                    ui.small("Leave blank for metadata-only vault inspection. Supply an optional ephemeral passphrase to authenticate and decrypt .psafe3 entries. Supplied values are never saved in the case.");
                    ui.label("Password Safe V3 passphrase (optional)");
                    let pw_id = ui.make_persistent_id("pwsafe-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_pwsafe_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only inspection"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !pwsafe_selected {
                    self.analysis_pwsafe_password.zeroize();
                }
                if bitwarden_selected && focus == BITWARDEN_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Bitwarden vault recovery persists recovered vault entries as restricted case evidence.");
                    ui.small("Supports Bitwarden Desktop data.json vaults and encrypted JSON exports. Leave the password blank for metadata-only inspection or unencrypted JSON exports. Supplied values are never saved in the case.");
                    ui.label("Bitwarden master password (optional)");
                    let pw_id = ui.make_persistent_id("bitwarden-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_bitwarden_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only inspection"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                    ui.label("Bitwarden account email override (optional)");
                    let email_id = ui.make_persistent_id("bitwarden-analysis-email");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_bitwarden_email)
                        .id(email_id).desired_width(420.0)
                        .hint_text("Optional email salt override when missing from data.json"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), email_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), email_id, state);
                    }
                } else if !bitwarden_selected {
                    self.analysis_bitwarden_password.zeroize();
                    self.analysis_bitwarden_email.zeroize();
                }
                if onepassword_selected && focus == ONEPASSWORD_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "1Password recovery persists recovered vault entries as restricted case evidence.");
                    ui.small("Supports 1Password OPVault stores (profile.js with band_*.js and optional folders.js) and unencrypted .1pux exports. Leave blank for OPVault metadata inspection or .1pux parsing. Supplied values are never saved in the case.");
                    ui.label("1Password OPVault master password (optional)");
                    let pw_id = ui.make_persistent_id("onepassword-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_onepassword_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only inspection or .1pux exports"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !onepassword_selected {
                    self.analysis_onepassword_password.zeroize();
                }
                if wallet_vault_selected && focus == WALLET_VAULT_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Crypto wallet vault recovery persists recovered seed phrases and private keys as restricted case evidence.");
                    ui.small("Extracts public addresses, networks, contacts, and dApp origins from MetaMask, Phantom, Rabby, and Coinbase Wallet stores without a password. Supply an optional ephemeral wallet password to authenticate and decrypt the vault keyring. Supplied values are never saved in the case.");
                    ui.label("Crypto wallet vault password (optional)");
                    let pw_id = ui.make_persistent_id("wallet-vault-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_wallet_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for passwordless metadata extraction"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !wallet_vault_selected {
                    self.analysis_wallet_password.zeroize();
                }
                if winscp_selected && focus == WINSCP_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "WinSCP recovery persists recovered session credentials as restricted case evidence.");
                    ui.small("Classic WinSCP obfuscation needs no password. Supply an optional ephemeral master password only when WinSCP master-password protection is enabled. Supplied values are never saved in the case.");
                    ui.label("WinSCP master password (optional)");
                    let password_id = ui.make_persistent_id("winscp-analysis-master-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_winscp_master_password)
                        .id(password_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for classic obfuscation or metadata-only recovery"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), password_id, state);
                    }
                } else if !winscp_selected {
                    self.analysis_winscp_master_password.zeroize();
                }
                if mremoteng_selected && focus == MREMOTENG_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "mRemoteNG recovery persists recovered connection credentials as restricted case evidence.");
                    ui.small("The default mRemoteNG encryption key is tried automatically without a password. Supply an optional ephemeral master password only when a custom master password is set. Supplied values are never saved in the case.");
                    ui.label("mRemoteNG master password (optional)");
                    let password_id = ui.make_persistent_id("mremoteng-analysis-master-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_mremoteng_master_password)
                        .id(password_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank to try the default mRemoteNG key"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), password_id, state);
                    }
                } else if !mremoteng_selected {
                    self.analysis_mremoteng_master_password.zeroize();
                }
                if rclone_selected && focus == RCLONE_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Rclone recovery persists recovered remote credentials as restricted case evidence.");
                    ui.small("Plaintext and obscured rclone.conf files need no password. Supply an optional ephemeral config password only for encrypted Rclone configurations. Supplied values are never saved in the case.");
                    ui.label("Rclone config password (optional)");
                    let password_id = ui.make_persistent_id("rclone-analysis-config-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_rclone_config_password)
                        .id(password_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for unencrypted rclone.conf files"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), password_id, state);
                    }
                } else if !rclone_selected {
                    self.analysis_rclone_config_password.zeroize();
                }
                if onedrive_odl_selected && focus == ONEDRIVE_ODL_RECOVERY {
                    ui.separator();
                    ui.small("OneDrive ODL logs are parsed offline even without a keystore. A same-directory general.keystore companion is staged automatically when present. Supply an optional ephemeral 32-hex (AES-128) or 64-hex (AES-256) key to de-obfuscate strings when the keystore is unavailable.");
                    ui.label("OneDrive keystore hex key (optional; 32 or 64 hex)");
                    let key_id = ui.make_persistent_id("onedrive-odl-analysis-key-hex");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_onedrive_key_hex)
                        .id(key_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank to use staged general.keystore or parse unobfuscated events"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), key_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), key_id, state);
                    }
                } else if !onedrive_odl_selected {
                    self.analysis_onedrive_key_hex.zeroize();
                }
                if filezilla_selected && focus == FILEZILLA_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "FileZilla recovery persists recovered session credentials as restricted case evidence.");
                    ui.small("Plaintext, base64, and transfer queue records need no password. Supply an optional ephemeral master password only for master-password encrypted entries. Supplied values are never saved in the case.");
                    ui.label("FileZilla master password (optional)");
                    let password_id = ui.make_persistent_id("filezilla-analysis-master-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_filezilla_master_password)
                        .id(password_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for plaintext, base64, queue, or metadata-only recovery"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), password_id, state);
                    }
                } else if !filezilla_selected {
                    self.analysis_filezilla_master_password.zeroize();
                }
                if cli_credentials_selected && focus == CLI_CREDENTIALS_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Cloud, CLI, and MobaXterm recovery persists recovered credentials as restricted case evidence.");
                    ui.small("AWS, Kubernetes, Git, and plaintext MSAL caches need no secret input. Use the shared DPAPI fields above for DPAPI-protected MSAL caches, and optional MobaXterm fields below for encrypted MobaXterm credentials. Supplied values are never saved in the case.");
                    ui.label("MobaXterm master password (optional)");
                    let master_id = ui.make_persistent_id("cli-credentials-mobaxterm-master-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_mobaxterm_master_password)
                        .id(master_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank if MobaXterm master password is not used"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), master_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), master_id, state);
                    }
                    ui.label("MobaXterm SessionP key (optional)");
                    let sessionp_id = ui.make_persistent_id("cli-credentials-mobaxterm-session-p");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_mobaxterm_session_p)
                        .id(sessionp_id).password(true).desired_width(420.0)
                        .hint_text("Optional MobaXterm SessionP value for rolling keystream decryption"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), sessionp_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), sessionp_id, state);
                    }
                } else if !cli_credentials_selected {
                    self.analysis_mobaxterm_master_password.zeroize();
                    self.analysis_mobaxterm_session_p.zeroize();
                }
                if telegram_tdata_selected && focus == TELEGRAM_TDATA_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Telegram tdata recovery persists recovered account metadata as restricted case evidence.");
                    ui.small("The default empty passcode is tried automatically. Supply an optional ephemeral passcode only when the tdata directory is passcode-protected. Raw MTProto session auth keys remain withheld unless opted in below. Supplied values are never saved in the case.");
                    ui.label("Telegram tdata passcode (optional)");
                    let passcode_id = ui.make_persistent_id("telegram-tdata-analysis-passcode");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_telegram_passcode)
                        .id(passcode_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank to try the default empty passcode"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), passcode_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), passcode_id, state);
                    }
                    ui.checkbox(&mut self.analysis_telegram_recover_auth_keys, "Recover Telegram MTProto session auth keys");
                } else if !telegram_tdata_selected {
                    self.analysis_telegram_passcode.zeroize();
                    self.analysis_telegram_recover_auth_keys = false;
                }
                if whatsapp_crypt_selected && focus == WHATSAPP_CRYPT_RECOVERY {
                    ui.separator();
                    if ui.checkbox(&mut self.analysis_decrypt_whatsapp, "Recover WhatsApp encrypted backups (crypt14/crypt15)").changed()
                        && !self.analysis_decrypt_whatsapp {
                        self.analysis_whatsapp_e2ee_key.zeroize();
                        self.analysis_whatsapp_key.zeroize();
                    }
                    ui.small("Without recovery opt-in, only backup header metadata is recorded. When opted in, supply either a 64-hex crypt15 E2EE key, a 64-hex raw AES key, or leave both blank to use a staged Android keyfile companion (key or encrypted_backup.key). Verified plaintext databases become restricted derived case evidence.");
                    if self.analysis_decrypt_whatsapp {
                        ui.label("WhatsApp crypt15 E2EE key (64 hex)");
                        let e2ee_id = ui.make_persistent_id("whatsapp-crypt-analysis-e2ee-key");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_whatsapp_e2ee_key)
                            .id(e2ee_id).password(true).desired_width(420.0)
                            .hint_text("Optional 32-byte E2EE root key for crypt15 backups"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), e2ee_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), e2ee_id, state);
                        }
                        ui.label("WhatsApp raw AES key (64 hex)");
                        let raw_id = ui.make_persistent_id("whatsapp-crypt-analysis-raw-key");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_whatsapp_key)
                            .id(raw_id).password(true).desired_width(420.0)
                            .hint_text("Optional 32-byte raw AES-256 key for crypt14 or pre-derived crypt15"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), raw_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), raw_id, state);
                        }
                    }
                } else if !whatsapp_crypt_selected {
                    self.analysis_decrypt_whatsapp = false;
                    self.analysis_whatsapp_e2ee_key.zeroize();
                    self.analysis_whatsapp_key.zeroize();
                }
                if defender_quarantine_selected && focus == DEFENDER_QUARANTINE {
                    ui.separator();
                    ui.checkbox(
                        &mut self.analysis_defender_extract_sample,
                        "Extract quarantined Defender samples (.quarantined, restricted)",
                    );
                    ui.small("Default is metadata and hashes only. Enabling this option writes decrypted quarantined payloads as restricted read-only .quarantined files inside the case. Extracted samples may be malicious.");
                } else if !defender_quarantine_selected {
                    self.analysis_defender_extract_sample = false;
                }
                if pdf_password_selected && focus == PDF_PASSWORD_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "PDF password recovery publishes verified decrypted PDFs as restricted derived case content.");
                    ui.small("Supports Standard Security Handler R2 through R6 (RC4 and AES-128/AES-256). Leave blank to auto-unlock permissions-only PDFs (empty user password) and inventory password-locked PDFs. Supplied passwords are never saved in the case.");
                    ui.label("PDF password (optional)");
                    let pw_id = ui.make_persistent_id("pdf-password-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_pdf_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for empty user password or metadata inspection"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !pdf_password_selected {
                    self.analysis_pdf_password.zeroize();
                }
                if sevenzip_password_selected && focus == SEVENZIP_PASSWORD_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Encrypted 7-Zip recovery publishes CRC32-verified members as restricted derived case content.");
                    ui.small("Supports 7zAES encrypted .7z archives (including encrypted headers). Leave blank for metadata-only encryption inspection. Supplied passwords are never saved in the case.");
                    ui.label("7-Zip archive password (optional)");
                    let pw_id = ui.make_persistent_id("sevenzip-password-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_sevenzip_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only inspection"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !sevenzip_password_selected {
                    self.analysis_sevenzip_password.zeroize();
                }
                if db_client_credentials_selected && focus == DB_CLIENT_CREDENTIALS {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Database client credential recovery persists recovered connection passwords as restricted secret case evidence.");
                    ui.small("DBeaver, Navicat, and HeidiSQL require no password. Supply an optional ephemeral pgAdmin 4 master password to decrypt saved pgadmin4.db server passwords. Supplied values are never saved in the case.");
                    ui.label("pgAdmin 4 master password (optional)");
                    let pw_id = ui.make_persistent_id("db-client-analysis-pgadmin-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_pgadmin_master_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Optional pgAdmin 4 master password"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !db_client_credentials_selected {
                    self.analysis_pgadmin_master_password.zeroize();
                }
                if ssh_pgp_keys_selected && focus == SSH_PGP_KEYS {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "SSH and PGP key audit inventories key metadata and optionally verifies a passphrase without emitting raw private key material.");
                    ui.small("Leave blank for metadata-only inventory of OpenSSH, PuTTY PPK, PEM, and OpenPGP secret keys. Supply an optional ephemeral passphrase to verify encrypted OpenSSH or PuTTY keys offline. Supplied values are never saved in the case.");
                    ui.label("Key passphrase (optional)");
                    let pw_id = ui.make_persistent_id("ssh-pgp-analysis-passphrase");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_ssh_pgp_passphrase)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only inventory"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !ssh_pgp_keys_selected {
                    self.analysis_ssh_pgp_passphrase.zeroize();
                }
                if volume_headers_selected && focus == VOLUME_HEADERS {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Volume encryption header analysis inspects LUKS1, LUKS2, VeraCrypt, and TrueCrypt headers offline without mounting or persisting key material.");
                    ui.small("Leave passphrase blank for LUKS metadata inspection and VeraCrypt/TrueCrypt candidate detection. Supply an optional ephemeral passphrase (and optional VeraCrypt PIM) to verify headers offline. Supplied values are never saved in the case.");
                    ui.horizontal(|ui| {
                        ui.label("Volume format:");
                        egui::ComboBox::from_id_salt("volume-headers-format")
                            .selected_text(match self.analysis_volume_format.as_str() {
                                "luks" => "LUKS (1/2)",
                                "veracrypt" => "VeraCrypt",
                                "truecrypt" => "TrueCrypt",
                                _ => "Auto-detect",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.analysis_volume_format, "auto".into(), "Auto-detect");
                                ui.selectable_value(&mut self.analysis_volume_format, "luks".into(), "LUKS (1/2)");
                                ui.selectable_value(&mut self.analysis_volume_format, "veracrypt".into(), "VeraCrypt");
                                ui.selectable_value(&mut self.analysis_volume_format, "truecrypt".into(), "TrueCrypt");
                            });
                    });
                    if matches!(self.analysis_volume_format.as_str(), "luks" | "truecrypt") {
                        self.analysis_volume_veracrypt_pim.zeroize();
                    }
                    ui.label("Volume passphrase (optional)");
                    let pw_id = ui.make_persistent_id("volume-headers-analysis-passphrase");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_volume_passphrase)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only header inspection"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                    if matches!(self.analysis_volume_format.as_str(), "auto" | "veracrypt") {
                        ui.label("VeraCrypt PIM (optional, 1 to 5000)");
                        let pim_id = ui.make_persistent_id("volume-headers-analysis-pim");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_volume_veracrypt_pim)
                            .id(pim_id).desired_width(180.0)
                            .hint_text("Default PIM if blank"));
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pim_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), pim_id, state);
                        }
                    }
                } else if !volume_headers_selected {
                    self.analysis_volume_passphrase.zeroize();
                    self.analysis_volume_format = "auto".into();
                    self.analysis_volume_veracrypt_pim.zeroize();
                }
                if apple_notes_selected && focus == APPLE_NOTES_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Apple Notes recovery persists decrypted locked-note text as restricted secret case evidence.");
                    ui.small("Unlocked notes in NoteStore.sqlite are parsed without a password. Supply an optional ephemeral password to authenticate and decrypt password-locked notes. Supplied values are never saved in the case.");
                    ui.label("Apple Notes locked-note password (optional)");
                    let pw_id = ui.make_persistent_id("apple-notes-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_apple_notes_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for unlocked notes and locked metadata only"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !apple_notes_selected {
                    self.analysis_apple_notes_password.zeroize();
                }
                if ai_ide_artifacts_selected && focus == AI_IDE_ARTIFACTS {
                    ui.separator();
                    ui.checkbox(
                        &mut self.analysis_ai_ide_capture_secret_env,
                        "Capture secret MCP environment values (redacted at rest)",
                    );
                    ui.small("Default redacts sensitive MCP environment variables and HTTP headers to key names only. Enabling this option stores captured values as secret case evidence that remains redacted until explicitly revealed.");
                } else if !ai_ide_artifacts_selected {
                    self.analysis_ai_ide_capture_secret_env = false;
                }
                if authenticator_backup_selected && focus == AUTHENTICATOR_BACKUP_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Authenticator backup recovery persists decrypted TOTP/HOTP secrets as restricted secret case evidence.");
                    ui.small("Leave blank for metadata-only inspection of encrypted backups and plaintext export parsing. Supply an optional ephemeral backup password to decrypt Aegis, 2FAS, andOTP, or Ente Auth backups offline. Supplied values are never saved in the case.");
                    ui.label("Authenticator backup password (optional)");
                    let pw_id = ui.make_persistent_id("authenticator-backup-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_authenticator_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only or plaintext exports"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !authenticator_backup_selected {
                    self.analysis_authenticator_password.zeroize();
                }
                if password_managers_tier2_selected && focus == PASSWORD_MANAGERS_TIER2_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Tier-2 password manager recovery persists decrypted vault credentials as restricted secret case evidence.");
                    ui.small("Supports KeePass 1.x (.kdb), LastPass local vaults, Dashlane containers, and Enpass vaults. Supplied passwords, emails, and keyfile bytes are ephemeral and never saved in the case.");
                    ui.label("Vault master password (optional)");
                    let pw_id = ui.make_persistent_id("tier2-pwmgr-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_tier2_vault_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for locked metadata inventory only"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                    ui.label("Account email override (optional, for LastPass KDF salt)");
                    let email_id = ui.make_persistent_id("tier2-pwmgr-analysis-email");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_tier2_vault_email)
                        .id(email_id).desired_width(360.0)
                        .hint_text("alice@example.com"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), email_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), email_id, state);
                    }
                    ui.label("LastPass PBKDF2 iterations override (optional, 1 to 2000000)");
                    let iter_id = ui.make_persistent_id("tier2-pwmgr-analysis-iterations");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_tier2_lastpass_iterations)
                        .id(iter_id).desired_width(200.0)
                        .hint_text("Use vault ITER value if blank"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), iter_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), iter_id, state);
                    }
                    ui.label("KeePass 1.x keyfile hex bytes (optional)");
                    let kf_id = ui.make_persistent_id("tier2-pwmgr-analysis-keyfile-hex");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_tier2_keyfile_hex)
                        .id(kf_id).password(true).desired_width(420.0)
                        .hint_text("Optional hex-encoded keyfile bytes"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), kf_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), kf_id, state);
                    }
                } else if !password_managers_tier2_selected {
                    self.analysis_tier2_vault_password.zeroize();
                    self.analysis_tier2_vault_email.zeroize();
                    self.analysis_tier2_lastpass_iterations.zeroize();
                    self.analysis_tier2_keyfile_hex.zeroize();
                }
                if desktop_crypto_wallets_selected && focus == DESKTOP_CRYPTO_WALLETS {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Desktop crypto wallet recovery persists decrypted seed phrases, private keys, and master keys as restricted secret case evidence.");
                    ui.small("Supports Ethereum Keystore V3, Electrum, Exodus SECO, and Bitcoin Core wallet.dat files. Leave blank for public address and KDF metadata inventory only. Supplied passwords are never saved in the case.");
                    ui.label("Wallet password (optional)");
                    let pw_id = ui.make_persistent_id("desktop-crypto-wallets-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_desktop_wallet_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata and public addresses only"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !desktop_crypto_wallets_selected {
                    self.analysis_desktop_wallet_password.zeroize();
                }
                if cloud_vault_selected && focus == CLOUD_VAULT_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Cloud vault recovery writes decrypted Cryptomator files as restricted derived evidence for downstream analysis.");
                    ui.small("Supports Cryptomator Format 6/7/8 and EncFS v6 vaults offline. Leave blank for locked vault metadata inspection only. Supplied passwords are never saved in the case.");
                    ui.label("Cloud vault password (optional)");
                    let pw_id = ui.make_persistent_id("cloud-vault-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_cloud_vault_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only inspection"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !cloud_vault_selected {
                    self.analysis_cloud_vault_password.zeroize();
                }
                if backup_container_selected && focus == BACKUP_CONTAINER_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Encrypted backup container recovery writes decrypted RAR5 members, Age payloads, and AESCrypt files as restricted derived evidence.");
                    ui.small("Supports RAR5, Age, AESCrypt v2, Restic keys, and BorgBackup keys offline. Leave blank for locked container metadata inspection only. Supplied passwords are never saved in the case.");
                    ui.label("Backup container password (optional)");
                    let pw_id = ui.make_persistent_id("backup-container-analysis-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_backup_container_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for metadata-only inspection"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !backup_container_selected {
                    self.analysis_backup_container_password.zeroize();
                }
                if apple_dmg_selected && focus == APPLE_DMG_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Apple DMG recovery inspects encrypted encrcdsa (v2) and cdsaencr (v1) headers offline without mounting or persisting key material.");
                    ui.small("Leave passphrase blank for header metadata inventory only. Supply an optional ephemeral passphrase to verify the DMG keyblob and detect the inner filesystem format. Supplied values are never saved in the case.");
                    ui.label("DMG passphrase (optional)");
                    let pw_id = ui.make_persistent_id("apple-dmg-analysis-passphrase");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_apple_dmg_passphrase)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for header metadata inventory only"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                    ui.checkbox(
                        &mut self.analysis_apple_dmg_extract_decrypted,
                        "Export bounded decrypted DMG copy for downstream analysis (opt-in)",
                    );
                    ui.small("Disabled by default. When enabled with a valid passphrase, writes a bounded decrypted copy (up to 64 MiB default) into the case derived-file store.");
                } else if !apple_dmg_selected {
                    self.analysis_apple_dmg_passphrase.zeroize();
                    self.analysis_apple_dmg_extract_decrypted = false;
                }
                if mail_credentials_selected && focus == MAIL_CREDENTIALS_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Mail client credential recovery persists recovered passwords as restricted case evidence.");
                    ui.small("Supports Thunderbird/SeaMonkey NSS stores, Outlook NTUSER.DAT hives, and eM Client accounts.dat offline. Supply an optional Thunderbird/SeaMonkey Primary Password below, or User DPAPI recovery material above for Outlook/eM Client. Supplied values are never saved in the case.");
                    ui.label("Thunderbird / SeaMonkey Primary Password (optional)");
                    let pw_id = ui.make_persistent_id("mail-credentials-primary-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_mail_primary_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank to try empty primary password or metadata inventory"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                } else if !mail_credentials_selected {
                    self.analysis_mail_primary_password.zeroize();
                }
                if encrypted_notes_selected && focus == ENCRYPTED_NOTES_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Encrypted notes recovery persists decrypted note bodies as restricted case evidence.");
                    ui.small("Supports Standard Notes 003/004 backups, Joplin E2EE databases, Session Desktop SQLCipher verification, and Outlook PST/OST mail stores offline. Leave fields blank for locked inventory or PST/OST parsing only. Supplied values are never saved in the case.");
                    ui.label("Standard Notes / Joplin master password (optional)");
                    let pw_id = ui.make_persistent_id("encrypted-notes-master-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_notes_password)
                        .id(pw_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for locked inventory or PST/OST parsing"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), pw_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), pw_id, state);
                    }
                    ui.label("Session Desktop SQLCipher key hex override (optional, 64 hex characters)");
                    let key_id = ui.make_persistent_id("encrypted-notes-session-db-key-hex");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_session_db_key_hex)
                        .id(key_id).password(true).desired_width(420.0)
                        .hint_text("64 hexadecimal characters (32-byte key)"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), key_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), key_id, state);
                    }
                } else if !encrypted_notes_selected {
                    self.analysis_notes_password.zeroize();
                    self.analysis_session_db_key_hex.zeroize();
                }
                if terminal_sftp_selected && focus == TERMINAL_SFTP_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "Terminal, SFTP, and Subversion recovery persists recovered session credentials as restricted case evidence.");
                    ui.small("Supports SecureCRT, Xshell, Xftp, Royal TS, CoreFTP, FlashFXP, SmartFTP, and Subversion offline. Use User DPAPI fields above for SmartFTP/Subversion wincrypt blobs. Supplied values are never saved in the case.");
                    ui.label("SecureCRT config passphrase (optional)");
                    let crt_id = ui.make_persistent_id("terminal-sftp-securecrt-passphrase");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_securecrt_passphrase)
                        .id(crt_id).password(true).desired_width(420.0)
                        .hint_text("Optional SecureCRT config passphrase"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), crt_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), crt_id, state);
                    }
                    ui.label("Windows username for Xshell / Xftp (optional)");
                    let user_id = ui.make_persistent_id("terminal-sftp-windows-username");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_terminal_windows_username)
                        .id(user_id).desired_width(420.0)
                        .hint_text("e.g., Alice"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), user_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), user_id, state);
                    }
                    ui.label("Windows user SID for Xshell / Xftp (optional)");
                    let sid_id = ui.make_persistent_id("terminal-sftp-windows-user-sid");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_terminal_windows_user_sid)
                        .id(sid_id).desired_width(420.0)
                        .hint_text("e.g., S-1-5-21-..."));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), sid_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), sid_id, state);
                    }
                    ui.label("Royal TS document password (optional)");
                    let rts_id = ui.make_persistent_id("terminal-sftp-royalts-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_royalts_password)
                        .id(rts_id).password(true).desired_width(420.0)
                        .hint_text("Optional Royal TS document password"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), rts_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), rts_id, state);
                    }
                } else if !terminal_sftp_selected {
                    self.analysis_securecrt_passphrase.zeroize();
                    self.analysis_terminal_windows_username.zeroize();
                    self.analysis_terminal_windows_user_sid.zeroize();
                    self.analysis_royalts_password.zeroize();
                }
                if devops_secrets_selected && focus == DEVOPS_SECRETS_RECOVERY {
                    ui.separator();
                    ui.colored_label(Color32::LIGHT_RED, "DevOps secrets recovery persists recovered credentials as restricted case evidence.");
                    ui.small("Supports Jenkins credentials.xml, Ansible Vault files, SSMS SqlStudio.bin, and Terraform state files offline. Use User DPAPI fields above for SSMS SqlStudio.bin passwords. Supplied values are never saved in the case.");
                    ui.label("Ansible Vault password (optional)");
                    let av_id = ui.make_persistent_id("devops-secrets-ansible-vault-password");
                    ui.add(egui::TextEdit::singleline(&mut self.analysis_ansible_vault_password)
                        .id(av_id).password(true).desired_width(420.0)
                        .hint_text("Leave blank for locked Ansible Vault inventory"));
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), av_id) {
                        state.clear_undoer();
                        egui::TextEdit::store_state(ui.ctx(), av_id, state);
                    }
                } else if !devops_secrets_selected {
                    self.analysis_ansible_vault_password.zeroize();
                }
                if firefox_selected && focus == FIREFOX {
                    ui.separator();
                    if ui.checkbox(&mut self.analysis_decrypt_logins, "Recover and persist Firefox saved-login values").changed()
                        && !self.analysis_decrypt_logins { self.analysis_password.zeroize(); }
                    ui.small("Opt in only when recovered usernames/passwords should become persistent secret case evidence. Values stay masked until explicitly revealed.");
                    if self.analysis_decrypt_logins {
                        ui.label("Firefox primary password (optional; never saved in the case; jobs using it cannot be retried)");
                        let password_id = ui.make_persistent_id("firefox-analysis-password");
                        ui.add(egui::TextEdit::singleline(&mut self.analysis_password)
                            .id(password_id).password(true).desired_width(340.0)
                            .hint_text("Leave blank if none"));
                        // egui normally records plaintext in its undo history;
                        // never retain that extra in-process copy between frames.
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                            state.clear_undoer();
                            egui::TextEdit::store_state(ui.ctx(), password_id, state);
                        }
                    }
                } else if !firefox_selected {
                    self.analysis_password.zeroize();
                }
                if chromium_selected && focus == CHROMIUM {
                    ui.separator();
                    if ui.checkbox(&mut self.analysis_decrypt_chromium, "Recover and persist Chromium protected values").changed()
                        && !self.analysis_decrypt_chromium {
                        self.analysis_chromium_password.zeroize();
                        self.analysis_chromium_keyring_password.zeroize();
                        self.analysis_chromium_key.zeroize();
                        self.analysis_chromium_v20_key.zeroize();
                        self.analysis_chromium_abe_key.zeroize();
                        self.analysis_chromium_platform.zeroize();
                        self.analysis_chromium_platform.push_str("auto");
                        self.analysis_chromium_secret_reference = None;
                        self.analysis_chromium_use_recovered_keychain_secret = false;
                    }
                    ui.small("Opt in only when recovered cookies, passwords, notes or payment fields should become persistent secret case evidence. Values stay masked until explicitly revealed.");
                    if self.analysis_decrypt_chromium {
                        ui.label("Chromium Safe Storage source");
                        let mut reference = self.analysis_chromium_secret_reference.clone();
                        if keychain_secret_reference_selector(
                            ui,
                            "chromium-keychain-secret-reference",
                            &self.analysis_keychain_candidates,
                            &mut reference,
                            false,
                        ) {
                            self.select_analysis_secret_reference(
                                "org.martyrdom.browser.chromium",
                                reference,
                            );
                        }
                        if keychain_selected
                            && self.analysis_chromium_platform == "macos"
                            && self.analysis_chromium_secret_reference.is_none()
                        {
                            let mut same_run = self.analysis_chromium_use_recovered_keychain_secret;
                            if ui
                                .checkbox(
                                    &mut same_run,
                                    "Use a Safe Storage secret recovered by this run's Keychain analysis",
                                )
                                .on_hover_text("No plaintext enters the desktop. The coordinator selects one exact eligible Keychain result from this run and passes it transiently to Chromium.")
                                .changed()
                            {
                                self.select_same_run_keychain_handoff(
                                    "org.martyrdom.browser.chromium",
                                    same_run,
                                );
                            }
                        }
                        if self.analysis_chromium_use_recovered_keychain_secret {
                            ui.small("Same-run Keychain handoff enabled. Chromium remains locked to macOS; manual, artifact-reference, keyring, DPAPI, and profile-key inputs are not sent for this target. Supply exactly one legacy Keychain password or master key above.");
                        } else if self.analysis_chromium_secret_reference.is_some() {
                            ui.small("Using an eligible same-source legacy Keychain artifact. Platform is locked to macOS; plaintext is resolved only inside the API coordinator.");
                        } else {
                        ui.label("Chromium profile platform");
                        let before = self.analysis_chromium_platform.clone();
                        egui::ComboBox::from_id_salt("chromium-analysis-platform")
                            .selected_text(match self.analysis_chromium_platform.as_str() {
                                "linux" => "Linux",
                                "macos" => "macOS",
                                "windows" => "Windows",
                                _ => "Auto",
                            })
                            .width(180.)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.analysis_chromium_platform, "auto".into(), "Auto");
                                ui.selectable_value(&mut self.analysis_chromium_platform, "linux".into(), "Linux");
                                ui.selectable_value(&mut self.analysis_chromium_platform, "macos".into(), "macOS");
                                ui.selectable_value(&mut self.analysis_chromium_platform, "windows".into(), "Windows");
                            });
                        if before != self.analysis_chromium_platform {
                            match self.analysis_chromium_platform.as_str() {
                                "windows" => {
                                    self.analysis_chromium_password.zeroize();
                                    self.analysis_chromium_keyring_password.zeroize();
                                }
                                "macos" => {
                                    self.analysis_chromium_key.zeroize();
                                    self.analysis_chromium_v20_key.zeroize();
                                    self.analysis_chromium_abe_key.zeroize();
                                    self.analysis_chromium_keyring_password.zeroize();
                                }
                                "linux" => {
                                    self.analysis_chromium_key.zeroize();
                                    self.analysis_chromium_v20_key.zeroize();
                                    self.analysis_chromium_abe_key.zeroize();
                                }
                                _ => {}
                            }
                        }
                        match self.analysis_chromium_platform.as_str() {
                            "linux" => ui.small("Linux v10 basic-store values need no secret. Linux v11 accepts either the exact Safe Storage value or a legacy GNOME keyring password with one strict same-user .keyring companion."),
                            "macos" => ui.small("macOS Chromium profiles require the exact Safe Storage password. Historical CBC output is not authenticated."),
                            "windows" => ui.small("Windows v10/v11 and v20 App-Bound Encryption accept already-unwrapped 32-byte AES profile keys or the authorized ephemeral DPAPI recovery values below (with matched SYSTEM/SECURITY hives for offline APPB)."),
                            _ => ui.small("Auto detects the platform from the evidence path and fails closed when it cannot. Provide only the secret appropriate to the source profile."),
                        };
                        if self.analysis_chromium_platform != "windows" {
                            ui.label(match self.analysis_chromium_platform.as_str() {
                                "linux" => "Linux Chromium Safe Storage value (optional; never saved)",
                                "macos" => "macOS Chromium Safe Storage password (optional; never saved)",
                                _ => "Linux keyring or macOS Safe Storage secret (optional; never saved)",
                            });
                            let password_id = ui.make_persistent_id("chromium-analysis-password");
                            ui.add(egui::TextEdit::singleline(&mut self.analysis_chromium_password)
                                .id(password_id).password(true).desired_width(420.0)
                                .hint_text(match self.analysis_chromium_platform.as_str() {
                                    "linux" => "Exact recovered Safe Storage value",
                                    "macos" => "Exact macOS Safe Storage password",
                                    _ => "Only for a Linux or macOS profile",
                                }));
                            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                                state.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), password_id, state);
                            }
                        }
                        if matches!(self.analysis_chromium_platform.as_str(), "auto" | "linux") {
                            ui.label("Legacy GNOME keyring password (optional alternative; never saved)");
                            let password_id = ui.make_persistent_id("chromium-analysis-keyring-password");
                            ui.add(egui::TextEdit::singleline(&mut self.analysis_chromium_keyring_password)
                                .id(password_id).password(true).desired_width(420.0)
                                .hint_text("Unlock one same-user .keyring companion"));
                            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                                state.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), password_id, state);
                            }
                        }
                        if matches!(self.analysis_chromium_platform.as_str(), "auto" | "windows") {
                            ui.label("Unwrapped Windows Chromium profile key (optional; 64 hexadecimal characters)");
                            let key_id = ui.make_persistent_id("chromium-analysis-master-key");
                            ui.add(egui::TextEdit::singleline(&mut self.analysis_chromium_key)
                                .id(key_id).password(true).desired_width(420.0)
                                .hint_text("32-byte AES key after offline DPAPI unwrapping"));
                            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), key_id) {
                                state.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), key_id, state);
                            }
                            ui.label("Windows v20 profile key (optional; 64 hexadecimal characters)");
                            let v20_id = ui.make_persistent_id("chromium-analysis-v20-key");
                            ui.add(egui::TextEdit::singleline(&mut self.analysis_chromium_v20_key)
                                .id(v20_id).password(true).desired_width(420.0)
                                .hint_text("Unwrapped 32-byte v20 AES key (overrides APPB unwrapping)"));
                            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), v20_id) {
                                state.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), v20_id, state);
                            }
                            ui.label("Custom ABE Elevation Service key (optional; 64 hexadecimal characters)");
                            let abe_id = ui.make_persistent_id("chromium-analysis-abe-key");
                            ui.add(egui::TextEdit::singleline(&mut self.analysis_chromium_abe_key)
                                .id(abe_id).password(true).desired_width(420.0)
                                .hint_text("Optional 32-byte key for Edge, Brave, or custom Chromium ABE"));
                            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), abe_id) {
                                state.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), abe_id, state);
                            }
                        }
                        }
                    }
                } else if !chromium_selected {
                    self.analysis_chromium_use_recovered_keychain_secret = false;
                    self.analysis_chromium_secret_reference = None;
                    self.analysis_chromium_password.zeroize();
                    self.analysis_chromium_keyring_password.zeroize();
                    self.analysis_chromium_key.zeroize();
                    self.analysis_chromium_v20_key.zeroize();
                    self.analysis_chromium_abe_key.zeroize();
                    self.analysis_chromium_platform.zeroize();
                    self.analysis_chromium_platform.push_str("auto");
                }
                if electron_selected && focus == ELECTRON {
                    ui.separator();
                    if ui.checkbox(&mut self.analysis_decrypt_electron, "Recover and persist Chromium-compatible Electron chat secrets").changed()
                        && !self.analysis_decrypt_electron {
                        self.analysis_electron_password.zeroize();
                        self.analysis_electron_keyring_password.zeroize();
                        self.analysis_electron_key.zeroize();
                        self.analysis_electron_platform.zeroize();
                        self.analysis_electron_platform.push_str("auto");
                        self.analysis_electron_secret_reference = None;
                        self.analysis_electron_use_recovered_keychain_secret = false;
                    }
                    ui.small("Opt in only when recovered Electron cookies, logins, tokens, sessions and supported Signal database keys should become persistent secret case evidence. Values stay masked until explicitly revealed.");
                    ui.small("Examiner-supplied key material is kept only for this run and makes the run non-retryable. Native Zoom .encks.db is not selected or decrypted.");
                    if self.analysis_decrypt_electron {
                        ui.label("Electron Safe Storage source");
                        let mut reference = self.analysis_electron_secret_reference.clone();
                        if keychain_secret_reference_selector(
                            ui,
                            "electron-keychain-secret-reference",
                            &self.analysis_keychain_candidates,
                            &mut reference,
                            true,
                        ) {
                            self.select_analysis_secret_reference(
                                "org.martyrdom.chat.electron-secrets",
                                reference,
                            );
                        }
                        if keychain_selected
                            && self.analysis_electron_platform == "macos"
                            && self.analysis_electron_secret_reference.is_none()
                        {
                            let mut same_run = self.analysis_electron_use_recovered_keychain_secret;
                            if ui
                                .checkbox(
                                    &mut same_run,
                                    "Use a Safe Storage secret recovered by this run's Keychain analysis",
                                )
                                .on_hover_text("No plaintext enters the desktop. The coordinator selects one exact eligible Keychain result from this run and passes it transiently to Electron.")
                                .changed()
                            {
                                self.select_same_run_keychain_handoff(
                                    "org.martyrdom.chat.electron-secrets",
                                    same_run,
                                );
                            }
                        }
                        if self.analysis_electron_use_recovered_keychain_secret {
                            ui.small("Same-run Keychain handoff enabled. Electron remains locked to macOS; manual, artifact-reference, keyring, DPAPI, and profile-key inputs are not sent for this target. Supply exactly one legacy Keychain password or master key above.");
                        } else if self.analysis_electron_secret_reference.is_some() {
                            ui.small("Using an eligible same-source legacy Keychain artifact. Platform is locked to macOS; plaintext is resolved only inside the API coordinator.");
                        } else {
                        ui.label("Electron app profile platform");
                        let before = self.analysis_electron_platform.clone();
                        egui::ComboBox::from_id_salt("electron-analysis-platform")
                            .selected_text(match self.analysis_electron_platform.as_str() {
                                "linux" => "Linux",
                                "macos" => "macOS",
                                "windows" => "Windows",
                                _ => "Auto",
                            })
                            .width(180.)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.analysis_electron_platform, "auto".into(), "Auto");
                                ui.selectable_value(&mut self.analysis_electron_platform, "linux".into(), "Linux");
                                ui.selectable_value(&mut self.analysis_electron_platform, "macos".into(), "macOS");
                                ui.selectable_value(&mut self.analysis_electron_platform, "windows".into(), "Windows");
                            });
                        if before != self.analysis_electron_platform {
                            clear_inapplicable_platform_secret(
                                &self.analysis_electron_platform,
                                &mut self.analysis_electron_password,
                                &mut self.analysis_electron_key,
                            );
                            if self.analysis_electron_platform != "linux" {
                                self.analysis_electron_keyring_password.zeroize();
                            }
                        }
                        match self.analysis_electron_platform.as_str() {
                            "linux" => ui.small("Linux v10 needs no secret. Linux v11 accepts either the exact app Safe Storage value or a legacy GNOME keyring password with one strict same-user .keyring companion."),
                            "macos" => ui.small("macOS Electron profiles require the exact app Safe Storage password. Historical CBC output is not authenticated."),
                            "windows" => ui.small("Windows v10/v11 and supported Discord token envelopes accept either an already-unwrapped 32-byte AES profile key or the authorized ephemeral DPAPI recovery values below. App-bound v20 remains unsupported."),
                            _ => ui.small("Auto detects one trusted evidence platform and fails closed when it cannot. Provide only the secret appropriate to the source app profile."),
                        };
                        if self.analysis_electron_platform != "windows" {
                            ui.label(match self.analysis_electron_platform.as_str() {
                                "linux" => "Linux Electron Safe Storage value (optional; never saved)",
                                "macos" => "macOS Electron Safe Storage password (optional; never saved)",
                                _ => "Linux keyring or macOS Electron Safe Storage secret (optional; never saved)",
                            });
                            let password_id = ui.make_persistent_id("electron-analysis-password");
                            ui.add(egui::TextEdit::singleline(&mut self.analysis_electron_password)
                                .id(password_id).password(true).desired_width(420.0)
                                .hint_text(match self.analysis_electron_platform.as_str() {
                                    "linux" => "Exact recovered app Safe Storage value",
                                    "macos" => "Exact app Safe Storage password",
                                    _ => "Only for a Linux or macOS Electron profile",
                                }));
                            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                                state.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), password_id, state);
                            }
                        }
                        if matches!(self.analysis_electron_platform.as_str(), "auto" | "linux") {
                            ui.label("Legacy GNOME keyring password (optional alternative; never saved)");
                            let password_id = ui.make_persistent_id("electron-analysis-keyring-password");
                            ui.add(egui::TextEdit::singleline(&mut self.analysis_electron_keyring_password)
                                .id(password_id).password(true).desired_width(420.0)
                                .hint_text("Unlock one same-user .keyring companion"));
                            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), password_id) {
                                state.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), password_id, state);
                            }
                        }
                        if matches!(self.analysis_electron_platform.as_str(), "auto" | "windows") {
                            ui.label("Unwrapped Windows Electron profile key (optional; 64 hexadecimal characters)");
                            let key_id = ui.make_persistent_id("electron-analysis-master-key");
                            ui.add(egui::TextEdit::singleline(&mut self.analysis_electron_key)
                                .id(key_id).password(true).desired_width(420.0)
                                .hint_text("32-byte AES key after offline DPAPI unwrapping"));
                            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), key_id) {
                                state.clear_undoer();
                                egui::TextEdit::store_state(ui.ctx(), key_id, state);
                            }
                        }
                        }
                    }
                } else if !electron_selected {
                    self.analysis_electron_use_recovered_keychain_secret = false;
                    self.analysis_electron_secret_reference = None;
                    self.analysis_decrypt_electron = false;
                    self.analysis_electron_password.zeroize();
                    self.analysis_electron_keyring_password.zeroize();
                    self.analysis_electron_key.zeroize();
                    self.analysis_electron_platform.zeroize();
                    self.analysis_electron_platform.push_str("auto");
                }
                let firefox_ok = self.analysis_password.len() <= 1_024 && !self.analysis_password.contains('\0');
                let chromium_password_ok = self.analysis_chromium_password.len() <= 1_024
                    && !self.analysis_chromium_password.contains('\0');
                let chromium_keyring_password_ok = analysis_secret_text_valid(
                    &self.analysis_chromium_keyring_password,
                );
                let chromium_linux_secrets_exclusive = self.analysis_chromium_password.is_empty()
                    || self.analysis_chromium_keyring_password.is_empty();
                let chromium_key_ok = self.analysis_chromium_key.is_empty()
                    || self.analysis_chromium_key.len() == 64
                        && self.analysis_chromium_key.bytes().all(|byte| byte.is_ascii_hexdigit());
                let chromium_v20_key_ok = analysis_master_key_valid(&self.analysis_chromium_v20_key);
                let chromium_abe_key_ok = analysis_master_key_valid(&self.analysis_chromium_abe_key);
                let dpapi_values_present = !self.analysis_dpapi_password.is_empty()
                    || !self.analysis_dpapi_nt_hash.is_empty()
                    || !self.analysis_dpapi_prekey.is_empty()
                    || !self.analysis_dpapi_system_machine_key.is_empty()
                    || !self.analysis_dpapi_system_user_key.is_empty();
                let chromium_reference_ok = self.analysis_chromium_secret_reference.as_ref().is_none_or(|id| {
                    !self.analysis_chromium_use_recovered_keychain_secret
                        && self.analysis_chromium_platform == "macos"
                        && self.analysis_chromium_password.is_empty()
                        && self.analysis_chromium_keyring_password.is_empty()
                        && self.analysis_chromium_key.is_empty()
                        && self.analysis_chromium_v20_key.is_empty()
                        && self.analysis_chromium_abe_key.is_empty()
                        && !dpapi_values_present
                        && self.analysis_keychain_candidates.iter().any(|candidate| {
                            candidate.artifact_id == *id && candidate.chromium_eligible
                        })
                });
                let chromium_same_run_ok = !self.analysis_chromium_use_recovered_keychain_secret
                    || keychain_selected
                        && chromium_selected
                        && self.analysis_decrypt_chromium
                        && self.analysis_chromium_platform == "macos"
                        && self.analysis_chromium_secret_reference.is_none()
                        && (!self.analysis_keychain_password.is_empty()
                            ^ !self.analysis_keychain_master_key.is_empty())
                        && self.analysis_chromium_password.is_empty()
                        && self.analysis_chromium_keyring_password.is_empty()
                        && self.analysis_chromium_key.is_empty()
                        && self.analysis_chromium_v20_key.is_empty()
                        && self.analysis_chromium_abe_key.is_empty()
                        && !dpapi_values_present;
                let electron_password_ok = analysis_secret_text_valid(&self.analysis_electron_password);
                let electron_keyring_password_ok = analysis_secret_text_valid(
                    &self.analysis_electron_keyring_password,
                );
                let electron_linux_secrets_exclusive = self.analysis_electron_password.is_empty()
                    || self.analysis_electron_keyring_password.is_empty();
                let electron_key_ok = analysis_master_key_valid(&self.analysis_electron_key);
                let zoom_passphrase_ok = self.analysis_zoom_passphrase.is_empty()
                    || self.analysis_zoom_passphrase.len() == 44
                        && self.analysis_zoom_passphrase.ends_with('=')
                        && self.analysis_zoom_passphrase.as_bytes()[..43].iter().all(|byte|
                            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
                let zoom_dpapi_material_count = usize::from(!self.analysis_dpapi_password.is_empty())
                    + usize::from(!self.analysis_dpapi_prekey.is_empty());
                let zoom_material_ok = !zoom_selected || !self.analysis_decrypt_zoom
                    || zoom_passphrase_ok && (!self.analysis_zoom_passphrase.is_empty()
                        || zoom_dpapi_material_count == 1);
                let dropbox_dbx_key_ok = analysis_master_key_valid(&self.analysis_dropbox_dbx_key);
                let dropbox_user_dpapi_present = !self.analysis_dpapi_password.is_empty()
                    || !self.analysis_dpapi_nt_hash.is_empty()
                    || !self.analysis_dpapi_prekey.is_empty();
                let dropbox_material_exclusive = !dropbox_dbx_selected
                    || !self.analysis_decrypt_dropbox
                    || self.analysis_dropbox_dbx_key.is_empty()
                    || !dropbox_user_dpapi_present;
                let dropbox_material_ok = !dropbox_dbx_selected
                    || !self.analysis_decrypt_dropbox
                    || dropbox_dbx_key_ok
                        && dropbox_material_exclusive
                        && (!self.analysis_dropbox_dbx_key.is_empty()
                            || dropbox_user_dpapi_present);
                let electron_reference_ok = self.analysis_electron_secret_reference.as_ref().is_none_or(|id| {
                    !self.analysis_electron_use_recovered_keychain_secret
                        && self.analysis_electron_platform == "macos"
                        && self.analysis_electron_password.is_empty()
                        && self.analysis_electron_keyring_password.is_empty()
                        && self.analysis_electron_key.is_empty()
                        && !dpapi_values_present
                        && self.analysis_keychain_candidates.iter().any(|candidate| {
                            candidate.artifact_id == *id && candidate.electron_eligible
                        })
                });
                let electron_same_run_ok = !self.analysis_electron_use_recovered_keychain_secret
                    || keychain_selected
                        && electron_selected
                        && self.analysis_decrypt_electron
                        && self.analysis_electron_platform == "macos"
                        && self.analysis_electron_secret_reference.is_none()
                        && (!self.analysis_keychain_password.is_empty()
                            ^ !self.analysis_keychain_master_key.is_empty())
                        && self.analysis_electron_password.is_empty()
                        && self.analysis_electron_keyring_password.is_empty()
                        && self.analysis_electron_key.is_empty()
                        && !dpapi_values_present;
                let aes_key_ok = self.analysis_aes_key.is_empty() || matches!(self.analysis_aes_key.len(), 32 | 48 | 64)
                    && self.analysis_aes_key.bytes().all(|byte| byte.is_ascii_hexdigit());
                let aes_iv_ok = self.analysis_aes_iv.is_empty() || self.analysis_aes_iv.len() == 32
                    && self.analysis_aes_iv.bytes().all(|byte| byte.is_ascii_hexdigit());
                let aes_pair_ok = !aes_selected || self.analysis_aes_key.is_empty() == self.analysis_aes_iv.is_empty();
                let dpapi_password_ok = self.analysis_dpapi_password.len() <= 1_024
                    && !self.analysis_dpapi_password.contains('\0');
                let dpapi_nt_hash_ok = self.analysis_dpapi_nt_hash.is_empty()
                    || self.analysis_dpapi_nt_hash.len() == 32
                        && self.analysis_dpapi_nt_hash.bytes().all(|byte| byte.is_ascii_hexdigit());
                let dpapi_prekey_ok = self.analysis_dpapi_prekey.is_empty()
                    || self.analysis_dpapi_prekey.len() == 40
                        && self.analysis_dpapi_prekey.bytes().all(|byte| byte.is_ascii_hexdigit());
                let dpapi_machine_ok = self.analysis_dpapi_system_machine_key.is_empty()
                    || self.analysis_dpapi_system_machine_key.len() == 40
                        && self.analysis_dpapi_system_machine_key.bytes().all(|byte| byte.is_ascii_hexdigit());
                let dpapi_user_ok = self.analysis_dpapi_system_user_key.is_empty()
                    || self.analysis_dpapi_system_user_key.len() == 40
                        && self.analysis_dpapi_system_user_key.bytes().all(|byte| byte.is_ascii_hexdigit());
                let chromium_dpapi_exclusive = !dpapi_values_present
                    || !chromium_selected
                    || !self.analysis_decrypt_chromium
                    || matches!(self.analysis_chromium_platform.as_str(), "auto" | "windows")
                        && self.analysis_chromium_password.is_empty()
                        && self.analysis_chromium_keyring_password.is_empty()
                        && self.analysis_chromium_key.is_empty()
                        && self.analysis_chromium_secret_reference.is_none()
                        && !self.analysis_chromium_use_recovered_keychain_secret;
                let electron_dpapi_exclusive = !dpapi_values_present
                    || !electron_selected
                    || !self.analysis_decrypt_electron
                    || matches!(self.analysis_electron_platform.as_str(), "auto" | "windows")
                        && self.analysis_electron_password.is_empty()
                        && self.analysis_electron_keyring_password.is_empty()
                        && self.analysis_electron_key.is_empty()
                        && self.analysis_electron_secret_reference.is_none()
                        && !self.analysis_electron_use_recovered_keychain_secret;
                let keepass_password_ok = analysis_secret_text_valid(&self.analysis_keepass_password);
                let keychain_password_ok = analysis_secret_text_valid(&self.analysis_keychain_password);
                let keychain_key_ok = self.analysis_keychain_master_key.is_empty()
                    || self.analysis_keychain_master_key.len() == 48
                        && self.analysis_keychain_master_key.bytes().all(|byte| byte.is_ascii_hexdigit());
                let keychain_at_most_one = self.analysis_keychain_password.is_empty()
                    || self.analysis_keychain_master_key.is_empty();
                let android_password_ok = analysis_secret_text_valid(&self.analysis_android_backup_password);
                let ios_password_ok = analysis_secret_text_valid(&self.analysis_ios_backup_password);
                let efs_private_key_ok = self.analysis_efs_private_key_pem.len() <= 65_536
                    && !self.analysis_efs_private_key_pem.contains('\0');
                let efs_private_key_password_ok =
                    analysis_secret_text_valid(&self.analysis_efs_private_key_password);
                let efs_pfx_password_ok =
                    analysis_secret_text_valid(&self.analysis_efs_pfx_password);
                let efs_key_password_has_pem = self.analysis_efs_private_key_password.is_empty()
                    || !self.analysis_efs_private_key_pem.is_empty();
                let efs_mode_exclusive = !self.analysis_efs_use_pfx
                    || (self.analysis_efs_private_key_pem.is_empty()
                        && self.analysis_efs_private_key_password.is_empty());
                let archive_password_ok =
                    analysis_secret_text_valid(&self.analysis_archive_password);
                let document_password_ok =
                    analysis_secret_text_valid(&self.analysis_document_password);
                let pwsafe_password_ok =
                    analysis_secret_text_valid(&self.analysis_pwsafe_password);
                let bitwarden_password_ok =
                    analysis_secret_text_valid(&self.analysis_bitwarden_password);
                let bitwarden_email_ok = self.analysis_bitwarden_email.is_empty()
                    || (!self.analysis_bitwarden_email.trim().is_empty()
                        && self.analysis_bitwarden_email.len() <= 512
                        && !self
                            .analysis_bitwarden_email
                            .chars()
                            .any(char::is_control));
                let onepassword_password_ok =
                    analysis_secret_text_valid(&self.analysis_onepassword_password);
                let wallet_password_ok =
                    analysis_secret_text_valid(&self.analysis_wallet_password);
                let winscp_password_ok = analysis_secret_text_valid(&self.analysis_winscp_master_password);
                let mremoteng_password_ok = analysis_secret_text_valid(&self.analysis_mremoteng_master_password);
                let rclone_password_ok = analysis_secret_text_valid(&self.analysis_rclone_config_password);
                let telegram_passcode_ok = analysis_secret_text_valid(&self.analysis_telegram_passcode);
                let whatsapp_e2ee_key_ok = analysis_master_key_valid(&self.analysis_whatsapp_e2ee_key);
                let whatsapp_key_ok = analysis_master_key_valid(&self.analysis_whatsapp_key);
                let whatsapp_keys_exclusive = !whatsapp_crypt_selected
                    || !self.analysis_decrypt_whatsapp
                    || self.analysis_whatsapp_e2ee_key.is_empty()
                    || self.analysis_whatsapp_key.is_empty();
                let onedrive_key_hex_ok =
                    analysis_onedrive_key_valid(&self.analysis_onedrive_key_hex);
                let filezilla_password_ok =
                    analysis_secret_text_valid(&self.analysis_filezilla_master_password);
                let mobaxterm_master_password_ok =
                    analysis_secret_text_valid(&self.analysis_mobaxterm_master_password);
                let mobaxterm_session_p_ok =
                    analysis_secret_text_valid(&self.analysis_mobaxterm_session_p);
                let pdf_password_ok = analysis_secret_text_valid(&self.analysis_pdf_password);
                let sevenzip_password_ok =
                    analysis_secret_text_valid(&self.analysis_sevenzip_password);
                let pgadmin_master_password_ok =
                    analysis_secret_text_valid(&self.analysis_pgadmin_master_password);
                let ssh_pgp_passphrase_ok =
                    analysis_secret_text_valid(&self.analysis_ssh_pgp_passphrase);
                let volume_passphrase_ok =
                    analysis_secret_text_valid(&self.analysis_volume_passphrase);
                let volume_pim_trimmed = self.analysis_volume_veracrypt_pim.trim();
                let volume_pim_ok = volume_pim_trimmed.is_empty()
                    || volume_pim_trimmed
                        .parse::<u32>()
                        .ok()
                        .is_some_and(|n| (1..=5_000).contains(&n));
                let volume_pim_compatible = volume_pim_trimmed.is_empty()
                    || !matches!(self.analysis_volume_format.as_str(), "luks" | "truecrypt");
                let apple_notes_password_ok =
                    analysis_secret_text_valid(&self.analysis_apple_notes_password);
                let authenticator_password_ok =
                    analysis_secret_text_valid(&self.analysis_authenticator_password);
                let tier2_vault_password_ok =
                    analysis_secret_text_valid(&self.analysis_tier2_vault_password);
                let tier2_vault_email_trimmed = self.analysis_tier2_vault_email.trim();
                let tier2_vault_email_ok = tier2_vault_email_trimmed.is_empty()
                    || (tier2_vault_email_trimmed.len() <= 512
                        && !tier2_vault_email_trimmed.chars().any(char::is_control));
                let tier2_lastpass_iterations_trimmed =
                    self.analysis_tier2_lastpass_iterations.trim();
                let tier2_lastpass_iterations_ok = tier2_lastpass_iterations_trimmed.is_empty()
                    || tier2_lastpass_iterations_trimmed
                        .parse::<u32>()
                        .ok()
                        .is_some_and(|n| (1..=2_000_000).contains(&n));
                let tier2_keyfile_hex_trimmed = self.analysis_tier2_keyfile_hex.trim();
                let tier2_keyfile_hex_ok = tier2_keyfile_hex_trimmed.is_empty()
                    || (tier2_keyfile_hex_trimmed.len() <= 65_536 * 2
                        && tier2_keyfile_hex_trimmed.len() % 2 == 0
                        && tier2_keyfile_hex_trimmed
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit()));
                let desktop_wallet_password_ok =
                    analysis_secret_text_valid(&self.analysis_desktop_wallet_password);
                let cloud_vault_password_ok =
                    analysis_secret_text_valid(&self.analysis_cloud_vault_password);
                let backup_container_password_ok =
                    analysis_secret_text_valid(&self.analysis_backup_container_password);
                let apple_dmg_passphrase_ok =
                    analysis_secret_text_valid(&self.analysis_apple_dmg_passphrase);
                let mail_primary_password_ok =
                    analysis_secret_text_valid(&self.analysis_mail_primary_password);
                let notes_password_ok =
                    analysis_secret_text_valid(&self.analysis_notes_password);
                let session_db_key_ok = self.analysis_session_db_key_hex.is_empty()
                    || (self.analysis_session_db_key_hex.len() == 64
                        && self
                            .analysis_session_db_key_hex
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit()));
                let securecrt_passphrase_ok =
                    analysis_secret_text_valid(&self.analysis_securecrt_passphrase);
                let terminal_username_ok = self.analysis_terminal_windows_username.is_empty()
                    || (self.analysis_terminal_windows_username.len() <= 256
                        && !self
                            .analysis_terminal_windows_username
                            .chars()
                            .any(char::is_control));
                let terminal_sid_ok = self.analysis_terminal_windows_user_sid.is_empty()
                    || {
                        let sid = self.analysis_terminal_windows_user_sid.as_str();
                        let mut parts = sid.split('-');
                        sid.len() <= 128
                            && parts.next() == Some("S")
                            && {
                                let mut count = 0usize;
                                let mut valid = true;
                                for part in parts {
                                    if part.is_empty()
                                        || !part.bytes().all(|b| b.is_ascii_digit())
                                    {
                                        valid = false;
                                        break;
                                    }
                                    count += 1;
                                }
                                valid && count >= 3
                            }
                    };
                let royalts_password_ok =
                    analysis_secret_text_valid(&self.analysis_royalts_password);
                let ansible_vault_password_ok =
                    analysis_secret_text_valid(&self.analysis_ansible_vault_password);
                let pending = &mut self.analysis_picker.pending;
                pending.clear();
                let mut check = |id: &'static str, valid: bool| {
                    if !valid && !pending.contains(&id) { pending.push(id); }
                };
                check(FIREFOX, firefox_ok);
                check(CHROMIUM, chromium_password_ok && chromium_keyring_password_ok && chromium_linux_secrets_exclusive
                    && chromium_key_ok && chromium_v20_key_ok && chromium_abe_key_ok
                    && chromium_reference_ok && chromium_same_run_ok && chromium_dpapi_exclusive);
                check(ELECTRON, electron_password_ok && electron_keyring_password_ok && electron_linux_secrets_exclusive
                    && electron_key_ok && electron_reference_ok && electron_same_run_ok && electron_dpapi_exclusive);
                check(ZOOM, zoom_passphrase_ok && zoom_material_ok);
                check(DROPBOX_DBX, dropbox_dbx_key_ok && dropbox_material_exclusive && dropbox_material_ok);
                check(AES, aes_key_ok && aes_iv_ok && aes_pair_ok);
                for (id, active) in shared_targets {
                    if active {
                        check(id, dpapi_password_ok && dpapi_nt_hash_ok && dpapi_prekey_ok && dpapi_machine_ok
                            && dpapi_user_ok);
                    }
                }
                check(KEEPASS, keepass_password_ok);
                check(KEYCHAIN, keychain_password_ok && keychain_key_ok && keychain_at_most_one);
                check(ANDROID, android_password_ok);
                check(IOS, ios_password_ok);
                check(
                    EFS,
                    efs_private_key_ok
                        && efs_private_key_password_ok
                        && efs_pfx_password_ok
                        && efs_key_password_has_pem
                        && efs_mode_exclusive,
                );
                check(ARCHIVE_PASSWORD_RECOVERY, archive_password_ok);
                check(DOCUMENT_PASSWORD_RECOVERY, document_password_ok);
                check(PWSAFE_RECOVERY, pwsafe_password_ok);
                check(
                    BITWARDEN_RECOVERY,
                    bitwarden_password_ok && bitwarden_email_ok,
                );
                check(ONEPASSWORD_RECOVERY, onepassword_password_ok);
                check(WALLET_VAULT_RECOVERY, wallet_password_ok);
                check(WINSCP_RECOVERY, winscp_password_ok);
                check(MREMOTENG_RECOVERY, mremoteng_password_ok);
                check(RCLONE_RECOVERY, rclone_password_ok);
                check(TELEGRAM_TDATA_RECOVERY, telegram_passcode_ok);
                check(
                    WHATSAPP_CRYPT_RECOVERY,
                    !self.analysis_decrypt_whatsapp
                        || (whatsapp_e2ee_key_ok && whatsapp_key_ok && whatsapp_keys_exclusive),
                );
                check(ONEDRIVE_ODL_RECOVERY, onedrive_key_hex_ok);
                check(FILEZILLA_RECOVERY, filezilla_password_ok);
                check(
                    CLI_CREDENTIALS_RECOVERY,
                    mobaxterm_master_password_ok && mobaxterm_session_p_ok,
                );
                check(PDF_PASSWORD_RECOVERY, pdf_password_ok);
                check(SEVENZIP_PASSWORD_RECOVERY, sevenzip_password_ok);
                check(DB_CLIENT_CREDENTIALS, pgadmin_master_password_ok);
                check(SSH_PGP_KEYS, ssh_pgp_passphrase_ok);
                check(
                    VOLUME_HEADERS,
                    volume_passphrase_ok && volume_pim_ok && volume_pim_compatible,
                );
                check(APPLE_NOTES_RECOVERY, apple_notes_password_ok);
                check(AUTHENTICATOR_BACKUP_RECOVERY, authenticator_password_ok);
                check(
                    PASSWORD_MANAGERS_TIER2_RECOVERY,
                    tier2_vault_password_ok
                        && tier2_vault_email_ok
                        && tier2_lastpass_iterations_ok
                        && tier2_keyfile_hex_ok,
                );
                check(DESKTOP_CRYPTO_WALLETS, desktop_wallet_password_ok);
                check(CLOUD_VAULT_RECOVERY, cloud_vault_password_ok);
                check(BACKUP_CONTAINER_RECOVERY, backup_container_password_ok);
                check(APPLE_DMG_RECOVERY, apple_dmg_passphrase_ok);
                check(MAIL_CREDENTIALS_RECOVERY, mail_primary_password_ok);
                check(ENCRYPTED_NOTES_RECOVERY, notes_password_ok && session_db_key_ok);
                check(
                    TERMINAL_SFTP_RECOVERY,
                    securecrt_passphrase_ok
                        && terminal_username_ok
                        && terminal_sid_ok
                        && royalts_password_ok,
                );
                check(DEVOPS_SECRETS_RECOVERY, ansible_vault_password_ok);
                let memory_needed = source.kind == "memory-dump"
                    && (!self.analysis_custom || memory_selected);
                check(MEMORY, !memory_needed || self.memory_options.valid());
                if focus == FIREFOX && !firefox_ok { ui.colored_label(Color32::LIGHT_RED, "Firefox password must be at most 1024 bytes with no NUL characters."); }
                if focus == CHROMIUM {
                if !chromium_password_ok { ui.colored_label(Color32::LIGHT_RED, "Chromium Safe Storage secret must be at most 1024 bytes with no NUL characters."); }
                if !chromium_keyring_password_ok { ui.colored_label(Color32::LIGHT_RED, "Chromium GNOME keyring password must be at most 1024 bytes with no NUL characters."); }
                if !chromium_linux_secrets_exclusive { ui.colored_label(Color32::LIGHT_RED, "Supply either the Chromium Safe Storage secret or the GNOME keyring password, not both."); }
                if !chromium_key_ok { ui.colored_label(Color32::LIGHT_RED, "Chromium profile key must be exactly 64 hexadecimal characters."); }
                if !chromium_v20_key_ok { ui.colored_label(Color32::LIGHT_RED, "Chromium Windows v20 profile key must be exactly 64 hexadecimal characters."); }
                if !chromium_abe_key_ok { ui.colored_label(Color32::LIGHT_RED, "Chromium custom ABE Elevation Service key must be exactly 64 hexadecimal characters."); }
                if !chromium_reference_ok { ui.colored_label(Color32::LIGHT_RED, "The selected Chromium Keychain reference is stale or conflicts with manual secret input; refresh and select it again."); }
                if !chromium_same_run_ok { ui.colored_label(Color32::LIGHT_RED, "Chromium same-run Keychain handoff requires exactly one Keychain password or master key, macOS platform, protected-value recovery, and no other Chromium secret source."); }
                }
                if focus == ELECTRON {
                if !electron_password_ok { ui.colored_label(Color32::LIGHT_RED, "Electron Safe Storage secret must be at most 1024 bytes with no NUL characters."); }
                if !electron_keyring_password_ok { ui.colored_label(Color32::LIGHT_RED, "Electron GNOME keyring password must be at most 1024 bytes with no NUL characters."); }
                if !electron_linux_secrets_exclusive { ui.colored_label(Color32::LIGHT_RED, "Supply either the Electron Safe Storage secret or the GNOME keyring password, not both."); }
                if !electron_key_ok { ui.colored_label(Color32::LIGHT_RED, "Electron profile key must be exactly 64 hexadecimal characters."); }
                if !electron_reference_ok { ui.colored_label(Color32::LIGHT_RED, "The selected Electron Keychain reference is stale or conflicts with manual secret input; refresh and select it again."); }
                if !electron_same_run_ok { ui.colored_label(Color32::LIGHT_RED, "Electron same-run Keychain handoff requires exactly one Keychain password or master key, macOS platform, protected-value recovery, and no other Electron secret source."); }
                }
                if focus == ZOOM && !zoom_passphrase_ok { ui.colored_label(Color32::LIGHT_RED, "Zoom database passphrase must be Base64 ASCII, at most 128 bytes."); }
                if focus == ZOOM && !zoom_material_ok { ui.colored_label(Color32::LIGHT_RED, "Zoom recovery requires a recovered passphrase, or exactly one Windows login password or DPAPI prekey."); }
                if focus == DROPBOX_DBX && !dropbox_dbx_key_ok { ui.colored_label(Color32::LIGHT_RED, "Dropbox DBX raw key must be exactly 64 hexadecimal characters."); }
                if focus == DROPBOX_DBX && !dropbox_material_exclusive { ui.colored_label(Color32::LIGHT_RED, "Supply either a Dropbox DBX raw key or shared DPAPI values, not both."); }
                if focus == DROPBOX_DBX && dropbox_dbx_key_ok && dropbox_material_exclusive && !dropbox_material_ok { ui.colored_label(Color32::LIGHT_RED, "Dropbox recovery requires either a 64-hex raw key or at least one shared User DPAPI factor (password, NT hash, or prekey)."); }
                if focus == AES && !aes_key_ok { ui.colored_label(Color32::LIGHT_RED, "AES key must be exactly 32, 48, or 64 hexadecimal characters."); }
                if focus == AES && !aes_iv_ok { ui.colored_label(Color32::LIGHT_RED, "AES-CBC IV must be exactly 32 hexadecimal characters."); }
                if show_shared {
                if !dpapi_password_ok { ui.colored_label(Color32::LIGHT_RED, "DPAPI password must be at most 1024 bytes with no NUL characters."); }
                if !dpapi_nt_hash_ok { ui.colored_label(Color32::LIGHT_RED, "DPAPI NT hash must be exactly 32 hexadecimal characters."); }
                if !dpapi_prekey_ok || !dpapi_machine_ok || !dpapi_user_ok { ui.colored_label(Color32::LIGHT_RED, "DPAPI prekeys and DPAPI_SYSTEM keys must be exactly 40 hexadecimal characters."); }
                }
                if focus == AES && !aes_pair_ok { ui.colored_label(Color32::LIGHT_RED, "Supply both AES key and IV, or leave both blank."); }
                if focus == CHROMIUM && !chromium_dpapi_exclusive { ui.colored_label(Color32::LIGHT_RED, "Chromium DPAPI values require platform Auto or Windows and cannot be combined with profile-key, Safe Storage, keyring, or Keychain handoff material."); }
                if focus == ELECTRON && !electron_dpapi_exclusive { ui.colored_label(Color32::LIGHT_RED, "Electron DPAPI values require platform Auto or Windows and cannot be combined with profile-key, Safe Storage, keyring, or Keychain handoff material."); }
                if focus == KEEPASS && !keepass_password_ok { ui.colored_label(Color32::LIGHT_RED, "KeePass password must be at most 1024 bytes with no NUL characters."); }
                if focus == KEYCHAIN && !keychain_password_ok { ui.colored_label(Color32::LIGHT_RED, "Keychain password must be at most 1024 bytes with no NUL characters."); }
                if focus == KEYCHAIN && !keychain_key_ok { ui.colored_label(Color32::LIGHT_RED, "Keychain master key must be exactly 48 hexadecimal characters."); }
                if focus == KEYCHAIN && !keychain_at_most_one { ui.colored_label(Color32::LIGHT_RED, "Supply either a Keychain password or master key, not both. Leave both empty for metadata-only inventory."); }
                if focus == ANDROID && !android_password_ok { ui.colored_label(Color32::LIGHT_RED, "Android backup password must be at most 1024 bytes with no NUL characters."); }
                if focus == IOS && !ios_password_ok { ui.colored_label(Color32::LIGHT_RED, "iTunes/Finder backup password must be at most 1024 bytes with no NUL characters."); }
                if focus == EFS {
                    if !efs_private_key_ok { ui.colored_label(Color32::LIGHT_RED, "EFS private key must be no larger than 64 KiB and contain no NUL characters."); }
                    if !efs_private_key_password_ok { ui.colored_label(Color32::LIGHT_RED, "EFS encrypted PKCS#8 password must be at most 1024 bytes with no NUL characters."); }
                    if !efs_pfx_password_ok { ui.colored_label(Color32::LIGHT_RED, "EFS PFX password must be at most 1024 bytes with no NUL characters."); }
                    if !efs_key_password_has_pem { ui.colored_label(Color32::LIGHT_RED, "EFS private key password requires a PKCS#8 PEM private key."); }
                    if !efs_mode_exclusive { ui.colored_label(Color32::LIGHT_RED, "Use either PFX mode or PKCS#8 PEM mode for EFS recovery, not both."); }
                }
                if focus == ARCHIVE_PASSWORD_RECOVERY && !archive_password_ok { ui.colored_label(Color32::LIGHT_RED, "Encrypted ZIP password must be at most 1024 bytes with no NUL characters."); }
                if focus == DOCUMENT_PASSWORD_RECOVERY && !document_password_ok { ui.colored_label(Color32::LIGHT_RED, "OOXML document password must be at most 1024 bytes with no NUL characters."); }
                if focus == PWSAFE_RECOVERY && !pwsafe_password_ok { ui.colored_label(Color32::LIGHT_RED, "Password Safe passphrase must be at most 1024 bytes with no NUL characters."); }
                if focus == BITWARDEN_RECOVERY {
                    if !bitwarden_password_ok { ui.colored_label(Color32::LIGHT_RED, "Bitwarden master password must be at most 1024 bytes with no NUL characters."); }
                    if !bitwarden_email_ok { ui.colored_label(Color32::LIGHT_RED, "Bitwarden email override must be non-empty, at most 512 bytes, with no control characters."); }
                }
                if focus == ONEPASSWORD_RECOVERY && !onepassword_password_ok { ui.colored_label(Color32::LIGHT_RED, "1Password master password must be at most 1024 bytes with no NUL characters."); }
                if focus == WALLET_VAULT_RECOVERY && !wallet_password_ok { ui.colored_label(Color32::LIGHT_RED, "Crypto wallet vault password must be at most 1024 bytes with no NUL characters."); }
                if focus == WINSCP_RECOVERY && !winscp_password_ok { ui.colored_label(Color32::LIGHT_RED, "WinSCP master password must be at most 1024 bytes with no NUL characters."); }
                if focus == MREMOTENG_RECOVERY && !mremoteng_password_ok { ui.colored_label(Color32::LIGHT_RED, "mRemoteNG master password must be at most 1024 bytes with no NUL characters."); }
                if focus == RCLONE_RECOVERY && !rclone_password_ok { ui.colored_label(Color32::LIGHT_RED, "Rclone config password must be at most 1024 bytes with no NUL characters."); }
                if focus == TELEGRAM_TDATA_RECOVERY && !telegram_passcode_ok { ui.colored_label(Color32::LIGHT_RED, "Telegram tdata passcode must be at most 1024 bytes with no NUL characters."); }
                if focus == WHATSAPP_CRYPT_RECOVERY && self.analysis_decrypt_whatsapp {
                    if !whatsapp_e2ee_key_ok { ui.colored_label(Color32::LIGHT_RED, "WhatsApp crypt15 E2EE key must be exactly 64 hexadecimal characters."); }
                    if !whatsapp_key_ok { ui.colored_label(Color32::LIGHT_RED, "WhatsApp raw AES key must be exactly 64 hexadecimal characters."); }
                    if !whatsapp_keys_exclusive { ui.colored_label(Color32::LIGHT_RED, "Supply either a WhatsApp crypt15 E2EE key or a raw AES key, not both."); }
                }
                if focus == ONEDRIVE_ODL_RECOVERY && !onedrive_key_hex_ok { ui.colored_label(Color32::LIGHT_RED, "OneDrive keystore key must be exactly 32 or 64 hexadecimal characters."); }
                if focus == FILEZILLA_RECOVERY && !filezilla_password_ok { ui.colored_label(Color32::LIGHT_RED, "FileZilla master password must be at most 1024 bytes with no NUL characters."); }
                if focus == CLI_CREDENTIALS_RECOVERY {
                    if !mobaxterm_master_password_ok { ui.colored_label(Color32::LIGHT_RED, "MobaXterm master password must be at most 1024 bytes with no NUL characters."); }
                    if !mobaxterm_session_p_ok { ui.colored_label(Color32::LIGHT_RED, "MobaXterm SessionP key must be at most 1024 bytes with no NUL characters."); }
                }
                if focus == PDF_PASSWORD_RECOVERY && !pdf_password_ok { ui.colored_label(Color32::LIGHT_RED, "PDF password must be at most 1024 bytes with no NUL characters."); }
                if focus == SEVENZIP_PASSWORD_RECOVERY && !sevenzip_password_ok { ui.colored_label(Color32::LIGHT_RED, "7-Zip password must be at most 1024 bytes with no NUL characters."); }
                if focus == DB_CLIENT_CREDENTIALS && !pgadmin_master_password_ok { ui.colored_label(Color32::LIGHT_RED, "pgAdmin 4 master password must be at most 1024 bytes with no NUL characters."); }
                if focus == SSH_PGP_KEYS && !ssh_pgp_passphrase_ok { ui.colored_label(Color32::LIGHT_RED, "SSH/PGP key passphrase must be at most 1024 bytes with no NUL characters."); }
                if focus == VOLUME_HEADERS {
                    if !volume_passphrase_ok { ui.colored_label(Color32::LIGHT_RED, "Volume passphrase must be at most 1024 bytes with no NUL characters."); }
                    if !volume_pim_ok { ui.colored_label(Color32::LIGHT_RED, "VeraCrypt PIM must be an integer between 1 and 5000."); }
                    if !volume_pim_compatible { ui.colored_label(Color32::LIGHT_RED, "VeraCrypt PIM cannot be combined with LUKS or TrueCrypt volume format."); }
                }
                if focus == APPLE_NOTES_RECOVERY && !apple_notes_password_ok { ui.colored_label(Color32::LIGHT_RED, "Apple Notes password must be at most 1024 bytes with no NUL characters."); }
                if focus == AUTHENTICATOR_BACKUP_RECOVERY && !authenticator_password_ok { ui.colored_label(Color32::LIGHT_RED, "Authenticator backup password must be at most 1024 bytes with no NUL characters."); }
                if focus == PASSWORD_MANAGERS_TIER2_RECOVERY {
                    if !tier2_vault_password_ok { ui.colored_label(Color32::LIGHT_RED, "Vault master password must be at most 1024 bytes with no NUL characters."); }
                    if !tier2_vault_email_ok { ui.colored_label(Color32::LIGHT_RED, "Account email override must be at most 512 bytes with no control characters."); }
                    if !tier2_lastpass_iterations_ok { ui.colored_label(Color32::LIGHT_RED, "LastPass iterations must be an integer between 1 and 2000000."); }
                    if !tier2_keyfile_hex_ok { ui.colored_label(Color32::LIGHT_RED, "Keyfile hex must be even-length hexadecimal bytes (up to 64 KiB)."); }
                }
                if focus == DESKTOP_CRYPTO_WALLETS && !desktop_wallet_password_ok { ui.colored_label(Color32::LIGHT_RED, "Desktop wallet password must be at most 1024 bytes with no NUL characters."); }
                if focus == CLOUD_VAULT_RECOVERY && !cloud_vault_password_ok { ui.colored_label(Color32::LIGHT_RED, "Cloud vault password must be at most 1024 bytes with no NUL characters."); }
                if focus == BACKUP_CONTAINER_RECOVERY && !backup_container_password_ok { ui.colored_label(Color32::LIGHT_RED, "Backup container password must be at most 1024 bytes with no NUL characters."); }
                if focus == APPLE_DMG_RECOVERY && !apple_dmg_passphrase_ok { ui.colored_label(Color32::LIGHT_RED, "Apple DMG passphrase must be at most 1024 bytes with no NUL characters."); }
                if focus == MAIL_CREDENTIALS_RECOVERY && !mail_primary_password_ok { ui.colored_label(Color32::LIGHT_RED, "Mail client primary password must be at most 1024 bytes with no NUL characters."); }
                if focus == ENCRYPTED_NOTES_RECOVERY {
                    if !notes_password_ok { ui.colored_label(Color32::LIGHT_RED, "Notes password must be at most 1024 bytes with no NUL characters."); }
                    if !session_db_key_ok { ui.colored_label(Color32::LIGHT_RED, "Session Desktop SQLCipher key must be exactly 64 hexadecimal characters."); }
                }
                if focus == TERMINAL_SFTP_RECOVERY {
                    if !securecrt_passphrase_ok { ui.colored_label(Color32::LIGHT_RED, "SecureCRT passphrase must be at most 1024 bytes with no NUL characters."); }
                    if !terminal_username_ok { ui.colored_label(Color32::LIGHT_RED, "Windows username must be at most 256 bytes with no control characters."); }
                    if !terminal_sid_ok { ui.colored_label(Color32::LIGHT_RED, "Windows user SID must be a valid SID (e.g., S-1-5-21-...)."); }
                    if !royalts_password_ok { ui.colored_label(Color32::LIGHT_RED, "Royal TS password must be at most 1024 bytes with no NUL characters."); }
                }
                if focus == DEVOPS_SECRETS_RECOVERY && !ansible_vault_password_ok { ui.colored_label(Color32::LIGHT_RED, "Ansible Vault password must be at most 1024 bytes with no NUL characters."); }
                ModalSelectionState {
                    selected_count,
                    secrets_ok: pending.is_empty(),
                    chromium_selected,
                    electron_selected,
                    zoom_selected,
                    dropbox_dbx_selected,
                    aes_selected,
                    dpapi_selected,
                    wifi_recovery_selected,
                    wireguard_recovery_selected,
                    credential_recovery_selected,
                    powershell_credential_selected,
                    keepass_selected,
                    keychain_selected,
                    android_backup_selected,
                    ios_backup_selected,
                    efs_selected,
                    winscp_selected,
                    mremoteng_selected,
                    rclone_selected,
                    telegram_tdata_selected,
                    whatsapp_crypt_selected,
                    archive_password_selected,
                    document_password_selected,
                    pwsafe_selected,
                    bitwarden_selected,
                    onepassword_selected,
                    wallet_vault_selected,
                    onedrive_odl_selected,
                    rdcman_selected,
                    filezilla_selected,
                    cli_credentials_selected,
                    defender_quarantine_selected,
                    pdf_password_selected,
                    sevenzip_password_selected,
                    db_client_credentials_selected,
                    ssh_pgp_keys_selected,
                    volume_headers_selected,
                    apple_notes_selected,
                    ai_ide_artifacts_selected,
                    authenticator_backup_selected,
                    password_managers_tier2_selected,
                    desktop_crypto_wallets_selected,
                    cloud_vault_selected,
                    backup_container_selected,
                    apple_dmg_selected,
                    mail_credentials_selected,
                    encrypted_notes_selected,
                    terminal_sftp_selected,
                    devops_secrets_selected,
                }
                }).inner
                }).inner;
                let ModalSelectionState {
                    selected_count,
                    secrets_ok,
                    chromium_selected,
                    electron_selected,
                    zoom_selected,
                    dropbox_dbx_selected,
                    aes_selected,
                    dpapi_selected,
                    wifi_recovery_selected,
                    wireguard_recovery_selected,
                    credential_recovery_selected,
                    powershell_credential_selected,
                    keepass_selected,
                    keychain_selected,
                    android_backup_selected,
                    ios_backup_selected,
                    efs_selected,
                    winscp_selected,
                    mremoteng_selected,
                    rclone_selected,
                    telegram_tdata_selected,
                    whatsapp_crypt_selected,
                    archive_password_selected,
                    document_password_selected,
                    pwsafe_selected,
                    bitwarden_selected,
                    onepassword_selected,
                    wallet_vault_selected,
                    onedrive_odl_selected,
                    rdcman_selected,
                    filezilla_selected,
                    cli_credentials_selected,
                    defender_quarantine_selected,
                    pdf_password_selected,
                    sevenzip_password_selected,
                    db_client_credentials_selected,
                    ssh_pgp_keys_selected,
                    volume_headers_selected,
                    apple_notes_selected,
                    ai_ide_artifacts_selected,
                    authenticator_backup_selected,
                    password_managers_tier2_selected,
                    desktop_crypto_wallets_selected,
                    cloud_vault_selected,
                    backup_container_selected,
                    apple_dmg_selected,
                    mail_credentials_selected,
                    encrypted_notes_selected,
                    terminal_sftp_selected,
                    devops_secrets_selected,
                } = modal_state;
                ui.separator();
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 28.), egui::Layout::right_to_left(Align::Center), |ui| {
                    let needs_setup = self.analysis_picker.pending.len();
                    let action = if reviewing && !secrets_ok { "Next required" } else { "Start analysis" };
                    let can_continue = !reviewing || secrets_ok || !self.analysis_picker.pending.contains(&self.analysis_picker.focus.as_str());
                    if ui.add_enabled(selected_count > 0 && !self.analysis_busy && can_continue,
                        egui::Button::new(action).fill(theme::PRIMARY)).clicked() {
                        if !secrets_ok {
                            self.analysis_picker.configure_next();
                            return;
                        }
                        if let Some(case_id) = self.active_id() {
                            let technique_ids = self.analysis_custom.then(|| {
                                technique_selection::runnable(
                                    &self.techniques,
                                    &source.kind,
                                    &self.analysis_selection,
                                )
                            });
                            let memory_config = self
                                .memory_options
                                .config(&source.kind, &technique_ids);
                            let firefox_primary_password = (!self.analysis_password.is_empty())
                                .then(|| EphemeralSecret::new(std::mem::take(&mut self.analysis_password)));
                            let chromium_safe_storage_password = (chromium_selected
                                && self.analysis_decrypt_chromium
                                && !self.analysis_chromium_password.is_empty())
                            .then(|| {
                                EphemeralSecret::new(std::mem::take(
                                    &mut self.analysis_chromium_password,
                                ))
                            });
                            let chromium_master_key_hex = (chromium_selected
                                && self.analysis_decrypt_chromium
                                && !self.analysis_chromium_key.is_empty())
                            .then(|| {
                                EphemeralSecret::new(std::mem::take(
                                    &mut self.analysis_chromium_key,
                                ))
                            });
                            let (
                                electron_safe_storage_password,
                                electron_master_key_hex,
                                electron_decrypt_secrets,
                                electron_platform,
                            ) = take_electron_analysis_options(
                                electron_selected,
                                self.analysis_decrypt_electron,
                                &self.analysis_electron_platform,
                                &mut self.analysis_electron_password,
                                &mut self.analysis_electron_key,
                            );
                            let mut analysis_secret_references = Vec::new();
                            if chromium_selected
                                && let Some(artifact_id) = self.analysis_chromium_secret_reference.take()
                            {
                                analysis_secret_references.push(AnalysisSecretReference {
                                    technique_id: "org.martyrdom.browser.chromium".into(),
                                    slot: "safeStoragePassword".into(),
                                    artifact_id,
                                    field_path: "/attributes/secret".into(),
                                });
                            }
                            if electron_selected
                                && let Some(artifact_id) = self.analysis_electron_secret_reference.take()
                            {
                                analysis_secret_references.push(AnalysisSecretReference {
                                    technique_id: "org.martyrdom.chat.electron-secrets".into(),
                                    slot: "safeStoragePassword".into(),
                                    artifact_id,
                                    field_path: "/attributes/secret".into(),
                                });
                            }
                            let mut analysis_secrets = Vec::new();
                            if zoom_selected && self.analysis_decrypt_zoom && !self.analysis_zoom_passphrase.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.chat.zoom-native-db".into(),
                                    slot: "passphrase".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(&mut self.analysis_zoom_passphrase)),
                                });
                            }
                            let dropbox_raw_key_supplied = dropbox_dbx_selected
                                && self.analysis_decrypt_dropbox
                                && !self.analysis_dropbox_dbx_key.is_empty();
                            if dropbox_raw_key_supplied {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.cloud.dropbox-dbx-recovery".into(),
                                    slot: "dbxKeyHex".into(),
                                    kind: AnalysisSecretKind::RawKeyHex,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_dropbox_dbx_key,
                                    )),
                                });
                            }
                            if chromium_selected
                                && self.analysis_decrypt_chromium
                                && !self.analysis_chromium_v20_key.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.browser.chromium".into(),
                                    slot: "v20MasterKeyHex".into(),
                                    kind: AnalysisSecretKind::RawKeyHex,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_chromium_v20_key,
                                    )),
                                });
                            }
                            if chromium_selected
                                && self.analysis_decrypt_chromium
                                && !self.analysis_chromium_abe_key.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.browser.chromium".into(),
                                    slot: "abeKeyHex".into(),
                                    kind: AnalysisSecretKind::RawKeyHex,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_chromium_abe_key,
                                    )),
                                });
                            }
                            if chromium_selected
                                && self.analysis_decrypt_chromium
                                && !self.analysis_chromium_keyring_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.browser.chromium".into(),
                                    slot: "linuxKeyringPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_chromium_keyring_password,
                                    )),
                                });
                            }
                            if electron_selected
                                && self.analysis_decrypt_electron
                                && !self.analysis_electron_keyring_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.chat.electron-secrets".into(),
                                    slot: "linuxKeyringPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_electron_keyring_password,
                                    )),
                                });
                            }
                            if aes_selected && !self.analysis_aes_key.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.crypto.aes-recovery".into(),
                                    slot: "keyHex".into(),
                                    kind: AnalysisSecretKind::RawKeyHex,
                                    value: EphemeralSecret::new(std::mem::take(&mut self.analysis_aes_key)),
                                });
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.crypto.aes-recovery".into(),
                                    slot: "ivHex".into(),
                                    kind: AnalysisSecretKind::RawKeyHex,
                                    value: EphemeralSecret::new(std::mem::take(&mut self.analysis_aes_iv)),
                                });
                            }
                            let chromium_dpapi_target = chromium_selected
                                && self.analysis_decrypt_chromium
                                && matches!(self.analysis_chromium_platform.as_str(), "auto" | "windows");
                            let electron_dpapi_target = electron_selected
                                && self.analysis_decrypt_electron
                                && matches!(self.analysis_electron_platform.as_str(), "auto" | "windows");
                            let zoom_dpapi_target = zoom_selected && self.analysis_decrypt_zoom
                                && self.analysis_zoom_passphrase.is_empty();
                            let dropbox_dpapi_target = dropbox_dbx_selected
                                && self.analysis_decrypt_dropbox
                                && !dropbox_raw_key_supplied;
                            if dpapi_selected || wifi_recovery_selected || wireguard_recovery_selected
                                || credential_recovery_selected || powershell_credential_selected
                                || rdcman_selected || cli_credentials_selected
                                || mail_credentials_selected || terminal_sftp_selected
                                || devops_secrets_selected
                                || chromium_dpapi_target || electron_dpapi_target
                                || zoom_dpapi_target || dropbox_dpapi_target
                            {
                                for (slot, kind, value) in [
                                    ("password", AnalysisSecretKind::Password, &mut self.analysis_dpapi_password),
                                    ("ntHashHex", AnalysisSecretKind::RawKeyHex, &mut self.analysis_dpapi_nt_hash),
                                    ("prekeyHex", AnalysisSecretKind::RawKeyHex, &mut self.analysis_dpapi_prekey),
                                    ("systemMachineKeyHex", AnalysisSecretKind::RawKeyHex, &mut self.analysis_dpapi_system_machine_key),
                                    ("systemUserKeyHex", AnalysisSecretKind::RawKeyHex, &mut self.analysis_dpapi_system_user_key),
                                ] {
                                    if !value.is_empty() {
                                        let secret = EphemeralSecret::new(std::mem::take(value));
                                        if dpapi_selected {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.windows.dpapi-masterkeys".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if wifi_recovery_selected {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.windows.wifi-recovery".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if wireguard_recovery_selected {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.windows.wireguard-recovery".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if credential_recovery_selected {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.windows.credential-recovery".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if powershell_credential_selected {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.windows.powershell-credential-recovery".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if rdcman_selected {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.remote.rdcman-recovery".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if cli_credentials_selected {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.cloud.cli-credentials".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if let Some(dpapi_slot) = match slot {
                                            "password" => Some("dpapiPassword"),
                                            "ntHashHex" => Some("dpapiNtHashHex"),
                                            "prekeyHex" => Some("dpapiPrekeyHex"),
                                            _ => None,
                                        } {
                                            if mail_credentials_selected {
                                                analysis_secrets.push(AnalysisSecretInput {
                                                    technique_id: "org.martyrdom.mail.credentials-recovery".into(),
                                                    slot: dpapi_slot.into(),
                                                    kind,
                                                    value: secret.clone(),
                                                });
                                            }
                                            if terminal_sftp_selected {
                                                analysis_secrets.push(AnalysisSecretInput {
                                                    technique_id: "org.martyrdom.remote.terminal-sftp-recovery".into(),
                                                    slot: dpapi_slot.into(),
                                                    kind,
                                                    value: secret.clone(),
                                                });
                                            }
                                            if devops_secrets_selected {
                                                analysis_secrets.push(AnalysisSecretInput {
                                                    technique_id: "org.martyrdom.dev.devops-secrets-recovery".into(),
                                                    slot: dpapi_slot.into(),
                                                    kind,
                                                    value: secret.clone(),
                                                });
                                            }
                                        }
                                        if chromium_dpapi_target {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.browser.chromium".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if zoom_dpapi_target && matches!(slot, "password" | "prekeyHex") {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.chat.zoom-native-db".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if dropbox_dpapi_target
                                            && matches!(slot, "password" | "ntHashHex" | "prekeyHex")
                                        {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.cloud.dropbox-dbx-recovery".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret.clone(),
                                            });
                                        }
                                        if electron_dpapi_target {
                                            analysis_secrets.push(AnalysisSecretInput {
                                                technique_id: "org.martyrdom.chat.electron-secrets".into(),
                                                slot: slot.into(),
                                                kind,
                                                value: secret,
                                            });
                                        }
                                    }
                                }
                            }
                            if keepass_selected && !self.analysis_keepass_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.password.keepass-recovery".into(),
                                    slot: "password".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(&mut self.analysis_keepass_password)),
                                });
                            }
                            if keychain_selected
                                && (!self.analysis_keychain_password.is_empty()
                                    || !self.analysis_keychain_master_key.is_empty())
                            {
                                let (slot, kind, value) = if self.analysis_keychain_master_key.is_empty() {
                                    ("password", AnalysisSecretKind::Password, &mut self.analysis_keychain_password)
                                } else {
                                    ("masterKeyHex", AnalysisSecretKind::RawKeyHex, &mut self.analysis_keychain_master_key)
                                };
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.macos.keychain".into(),
                                    slot: slot.into(),
                                    kind,
                                    value: EphemeralSecret::new(std::mem::take(value)),
                                });
                            }
                            self.analysis_keychain_password.zeroize();
                            self.analysis_keychain_master_key.zeroize();
                            if android_backup_selected && !self.analysis_android_backup_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.android.adb-backup-recovery".into(),
                                    slot: "password".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(&mut self.analysis_android_backup_password)),
                                });
                            }
                            if ios_backup_selected && !self.analysis_ios_backup_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.ios.backup-recovery".into(),
                                    slot: "password".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(&mut self.analysis_ios_backup_password)),
                                });
                            }
                            if efs_selected {
                                if std::mem::take(&mut self.analysis_efs_use_pfx)
                                    || !self.analysis_efs_pfx_password.is_empty()
                                {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.windows.efs-recovery".into(),
                                        slot: "pfxPassword".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_efs_pfx_password,
                                        )),
                                    });
                                } else if !self.analysis_efs_private_key_pem.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.windows.efs-recovery".into(),
                                        slot: "privateKeyPkcs8Pem".into(),
                                        kind: AnalysisSecretKind::Text,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_efs_private_key_pem,
                                        )),
                                    });
                                    if !self.analysis_efs_private_key_password.is_empty() {
                                        analysis_secrets.push(AnalysisSecretInput {
                                            technique_id: "org.martyrdom.windows.efs-recovery".into(),
                                            slot: "privateKeyPassword".into(),
                                            kind: AnalysisSecretKind::Password,
                                            value: EphemeralSecret::new(std::mem::take(
                                                &mut self.analysis_efs_private_key_password,
                                            )),
                                        });
                                    }
                                }
                            }
                            if archive_password_selected && !self.analysis_archive_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.archive.password-recovery".into(),
                                    slot: "password".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_archive_password,
                                    )),
                                });
                            }
                            if document_password_selected && !self.analysis_document_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.document.password-recovery".into(),
                                    slot: "password".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_document_password,
                                    )),
                                });
                            }
                            if pwsafe_selected && !self.analysis_pwsafe_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.password.pwsafe-recovery".into(),
                                    slot: "pwsafePassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_pwsafe_password,
                                    )),
                                });
                            }
                            if bitwarden_selected {
                                if !self.analysis_bitwarden_password.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.password.bitwarden-recovery".into(),
                                        slot: "bitwardenPassword".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_bitwarden_password,
                                        )),
                                    });
                                }
                                if !self.analysis_bitwarden_email.is_empty() {
                                    let mut email =
                                        std::mem::take(&mut self.analysis_bitwarden_email);
                                    let trimmed = email.trim().to_owned();
                                    email.zeroize();
                                    if !trimmed.is_empty() {
                                        analysis_secrets.push(AnalysisSecretInput {
                                            technique_id: "org.martyrdom.password.bitwarden-recovery".into(),
                                            slot: "bitwardenEmail".into(),
                                            kind: AnalysisSecretKind::Text,
                                            value: EphemeralSecret::new(trimmed),
                                        });
                                    }
                                }
                            }
                            if onepassword_selected && !self.analysis_onepassword_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.password.onepassword-recovery".into(),
                                    slot: "onepasswordPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_onepassword_password,
                                    )),
                                });
                            }
                            if wallet_vault_selected && !self.analysis_wallet_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.crypto.wallet-vault-recovery".into(),
                                    slot: "walletPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_wallet_password,
                                    )),
                                });
                            }
                            if winscp_selected && !self.analysis_winscp_master_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.remote.winscp-recovery".into(),
                                    slot: "winscpMasterPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_winscp_master_password,
                                    )),
                                });
                            }
                            if mremoteng_selected
                                && !self.analysis_mremoteng_master_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.remote.mremoteng-recovery".into(),
                                    slot: "mremotengMasterPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_mremoteng_master_password,
                                    )),
                                });
                            }
                            if rclone_selected && !self.analysis_rclone_config_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.cloud.rclone-recovery".into(),
                                    slot: "rcloneConfigPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_rclone_config_password,
                                    )),
                                });
                            }
                            if telegram_tdata_selected {
                                if !self.analysis_telegram_passcode.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.chat.telegram-tdata-recovery".into(),
                                        slot: "telegramPasscode".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_telegram_passcode,
                                        )),
                                    });
                                }
                                if std::mem::take(&mut self.analysis_telegram_recover_auth_keys) {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.chat.telegram-tdata-recovery".into(),
                                        slot: "telegramRecoverAuthKeys".into(),
                                        kind: AnalysisSecretKind::Text,
                                        value: EphemeralSecret::new("true".into()),
                                    });
                                }
                            }
                            if whatsapp_crypt_selected && std::mem::take(&mut self.analysis_decrypt_whatsapp) {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.chat.whatsapp-crypt-recovery".into(),
                                    slot: "whatsappDecrypt".into(),
                                    kind: AnalysisSecretKind::Text,
                                    value: EphemeralSecret::new("true".into()),
                                });
                                if !self.analysis_whatsapp_e2ee_key.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.chat.whatsapp-crypt-recovery".into(),
                                        slot: "whatsappE2eeKeyHex".into(),
                                        kind: AnalysisSecretKind::RawKeyHex,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_whatsapp_e2ee_key,
                                        )),
                                    });
                                }
                                if !self.analysis_whatsapp_key.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.chat.whatsapp-crypt-recovery".into(),
                                        slot: "whatsappKeyHex".into(),
                                        kind: AnalysisSecretKind::RawKeyHex,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_whatsapp_key,
                                        )),
                                    });
                                }
                            }
                            if defender_quarantine_selected
                                && std::mem::take(&mut self.analysis_defender_extract_sample)
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.windows.defender-quarantine"
                                        .into(),
                                    slot: "extractQuarantinedSample".into(),
                                    kind: AnalysisSecretKind::Text,
                                    value: EphemeralSecret::new("true".into()),
                                });
                            }
                            if ai_ide_artifacts_selected
                                && std::mem::take(&mut self.analysis_ai_ide_capture_secret_env)
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.ai.ide-artifacts".into(),
                                    slot: "captureSecretEnv".into(),
                                    kind: AnalysisSecretKind::Text,
                                    value: EphemeralSecret::new("true".into()),
                                });
                            }
                            if onedrive_odl_selected && !self.analysis_onedrive_key_hex.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.cloud.onedrive-odl-recovery".into(),
                                    slot: "onedriveKeyHex".into(),
                                    kind: AnalysisSecretKind::RawKeyHex,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_onedrive_key_hex,
                                    )),
                                });
                            }
                            if filezilla_selected && !self.analysis_filezilla_master_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.remote.filezilla-recovery".into(),
                                    slot: "filezillaMasterPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_filezilla_master_password,
                                    )),
                                });
                            }
                            if cli_credentials_selected {
                                if !self.analysis_mobaxterm_master_password.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.cloud.cli-credentials".into(),
                                        slot: "mobaxtermMasterPassword".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_mobaxterm_master_password,
                                        )),
                                    });
                                }
                                if !self.analysis_mobaxterm_session_p.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.cloud.cli-credentials".into(),
                                        slot: "mobaxtermSessionP".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_mobaxterm_session_p,
                                        )),
                                    });
                                }
                            }
                            if pdf_password_selected && !self.analysis_pdf_password.is_empty() {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.document.pdf-password-recovery"
                                        .into(),
                                    slot: "password".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_pdf_password,
                                    )),
                                });
                            }
                            if sevenzip_password_selected
                                && !self.analysis_sevenzip_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.archive.sevenzip-recovery".into(),
                                    slot: "password".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_sevenzip_password,
                                    )),
                                });
                            }
                            if db_client_credentials_selected
                                && !self.analysis_pgadmin_master_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.db.client-credentials".into(),
                                    slot: "pgadminMasterPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_pgadmin_master_password,
                                    )),
                                });
                            }
                            if ssh_pgp_keys_selected
                                && !self.analysis_ssh_pgp_passphrase.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.crypto.ssh-pgp-keys".into(),
                                    slot: "keyPassphrase".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_ssh_pgp_passphrase,
                                    )),
                                });
                            }
                            if volume_headers_selected {
                                if !self.analysis_volume_passphrase.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.crypto.volume-headers".into(),
                                        slot: "volumePassphrase".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_volume_passphrase,
                                        )),
                                    });
                                }
                                let fmt = std::mem::replace(
                                    &mut self.analysis_volume_format,
                                    "auto".into(),
                                );
                                if fmt != "auto" {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.crypto.volume-headers".into(),
                                        slot: "volumeFormat".into(),
                                        kind: AnalysisSecretKind::Text,
                                        value: EphemeralSecret::new(fmt),
                                    });
                                }
                                if !self.analysis_volume_veracrypt_pim.is_empty() {
                                    let mut raw_pim =
                                        std::mem::take(&mut self.analysis_volume_veracrypt_pim);
                                    let trimmed = raw_pim.trim().to_owned();
                                    raw_pim.zeroize();
                                    if !trimmed.is_empty() {
                                        analysis_secrets.push(AnalysisSecretInput {
                                            technique_id: "org.martyrdom.crypto.volume-headers"
                                                .into(),
                                            slot: "veracryptPim".into(),
                                            kind: AnalysisSecretKind::Text,
                                            value: EphemeralSecret::new(trimmed),
                                        });
                                    }
                                }
                            }
                            if apple_notes_selected
                                && !self.analysis_apple_notes_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.apple.notes-recovery".into(),
                                    slot: "appleNotesPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_apple_notes_password,
                                    )),
                                });
                            }
                            if authenticator_backup_selected
                                && !self.analysis_authenticator_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.auth.backup-recovery".into(),
                                    slot: "authenticatorPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_authenticator_password,
                                    )),
                                });
                            }
                            if password_managers_tier2_selected {
                                if !self.analysis_tier2_vault_password.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id:
                                            "org.martyrdom.password.managers-tier2-recovery".into(),
                                        slot: "vaultPassword".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_tier2_vault_password,
                                        )),
                                    });
                                }
                                if !self.analysis_tier2_vault_email.is_empty() {
                                    let mut raw_email =
                                        std::mem::take(&mut self.analysis_tier2_vault_email);
                                    let trimmed = raw_email.trim().to_owned();
                                    raw_email.zeroize();
                                    if !trimmed.is_empty() {
                                        analysis_secrets.push(AnalysisSecretInput {
                                            technique_id:
                                                "org.martyrdom.password.managers-tier2-recovery"
                                                    .into(),
                                            slot: "vaultEmail".into(),
                                            kind: AnalysisSecretKind::Text,
                                            value: EphemeralSecret::new(trimmed),
                                        });
                                    }
                                }
                                if !self.analysis_tier2_lastpass_iterations.is_empty() {
                                    let mut raw_iters = std::mem::take(
                                        &mut self.analysis_tier2_lastpass_iterations,
                                    );
                                    let trimmed = raw_iters.trim().to_owned();
                                    raw_iters.zeroize();
                                    if !trimmed.is_empty() {
                                        analysis_secrets.push(AnalysisSecretInput {
                                            technique_id:
                                                "org.martyrdom.password.managers-tier2-recovery"
                                                    .into(),
                                            slot: "lastpassIterations".into(),
                                            kind: AnalysisSecretKind::Text,
                                            value: EphemeralSecret::new(trimmed),
                                        });
                                    }
                                }
                                if !self.analysis_tier2_keyfile_hex.is_empty() {
                                    let mut raw_kf =
                                        std::mem::take(&mut self.analysis_tier2_keyfile_hex);
                                    let trimmed = raw_kf.trim().to_owned();
                                    raw_kf.zeroize();
                                    if !trimmed.is_empty() {
                                        analysis_secrets.push(AnalysisSecretInput {
                                            technique_id:
                                                "org.martyrdom.password.managers-tier2-recovery"
                                                    .into(),
                                            slot: "keyfileHex".into(),
                                            kind: AnalysisSecretKind::Password,
                                            value: EphemeralSecret::new(trimmed),
                                        });
                                    }
                                }
                            }
                            if desktop_crypto_wallets_selected
                                && !self.analysis_desktop_wallet_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.crypto.desktop-wallets".into(),
                                    slot: "walletPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_desktop_wallet_password,
                                    )),
                                });
                            }
                            if cloud_vault_selected
                                && !self.analysis_cloud_vault_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.cloud.vault-recovery".into(),
                                    slot: "vaultPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_cloud_vault_password,
                                    )),
                                });
                            }
                            if backup_container_selected
                                && !self.analysis_backup_container_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id:
                                        "org.martyrdom.archive.backup-container-recovery".into(),
                                    slot: "backupPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_backup_container_password,
                                    )),
                                });
                            }
                            if apple_dmg_selected {
                                if !self.analysis_apple_dmg_passphrase.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.apple.dmg-recovery".into(),
                                        slot: "dmgPassphrase".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_apple_dmg_passphrase,
                                        )),
                                    });
                                }
                                if std::mem::take(&mut self.analysis_apple_dmg_extract_decrypted) {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.apple.dmg-recovery".into(),
                                        slot: "extractDecryptedDmg".into(),
                                        kind: AnalysisSecretKind::Text,
                                        value: EphemeralSecret::new("true".into()),
                                    });
                                }
                            }
                            if mail_credentials_selected
                                && !self.analysis_mail_primary_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.mail.credentials-recovery".into(),
                                    slot: "primaryPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_mail_primary_password,
                                    )),
                                });
                            }
                            if encrypted_notes_selected {
                                if !self.analysis_notes_password.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.notes.encrypted-recovery".into(),
                                        slot: "notesPassword".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_notes_password,
                                        )),
                                    });
                                }
                                if !self.analysis_session_db_key_hex.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.notes.encrypted-recovery".into(),
                                        slot: "sessionDbKeyHex".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_session_db_key_hex,
                                        )),
                                    });
                                }
                            }
                            if terminal_sftp_selected {
                                if !self.analysis_securecrt_passphrase.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.remote.terminal-sftp-recovery".into(),
                                        slot: "securecrtPassphrase".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_securecrt_passphrase,
                                        )),
                                    });
                                }
                                if !self.analysis_terminal_windows_username.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.remote.terminal-sftp-recovery".into(),
                                        slot: "windowsUsername".into(),
                                        kind: AnalysisSecretKind::Text,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_terminal_windows_username,
                                        )),
                                    });
                                }
                                if !self.analysis_terminal_windows_user_sid.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.remote.terminal-sftp-recovery".into(),
                                        slot: "windowsUserSid".into(),
                                        kind: AnalysisSecretKind::Text,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_terminal_windows_user_sid,
                                        )),
                                    });
                                }
                                if !self.analysis_royalts_password.is_empty() {
                                    analysis_secrets.push(AnalysisSecretInput {
                                        technique_id: "org.martyrdom.remote.terminal-sftp-recovery".into(),
                                        slot: "royaltsPassword".into(),
                                        kind: AnalysisSecretKind::Password,
                                        value: EphemeralSecret::new(std::mem::take(
                                            &mut self.analysis_royalts_password,
                                        )),
                                    });
                                }
                            }
                            if devops_secrets_selected
                                && !self.analysis_ansible_vault_password.is_empty()
                            {
                                analysis_secrets.push(AnalysisSecretInput {
                                    technique_id: "org.martyrdom.dev.devops-secrets-recovery".into(),
                                    slot: "ansibleVaultPassword".into(),
                                    kind: AnalysisSecretKind::Password,
                                    value: EphemeralSecret::new(std::mem::take(
                                        &mut self.analysis_ansible_vault_password,
                                    )),
                                });
                            }
                            let chromium_use_recovered_keychain_secret = chromium_selected
                                && keychain_selected
                                && std::mem::take(
                                    &mut self.analysis_chromium_use_recovered_keychain_secret,
                                );
                            let electron_use_recovered_keychain_secret = electron_selected
                                && keychain_selected
                                && std::mem::take(
                                    &mut self.analysis_electron_use_recovered_keychain_secret,
                                );
                            let input = CreateAnalysisRun {
                                technique_ids,
                                analysis_secrets,
                                analysis_secret_references,
                                firefox_primary_password,
                                firefox_decrypt_logins: Some(self.analysis_decrypt_logins),
                                chromium_safe_storage_password,
                                chromium_master_key_hex,
                                chromium_decrypt_secrets: chromium_selected
                                    .then_some(self.analysis_decrypt_chromium),
                                chromium_platform: (chromium_selected && self.analysis_decrypt_chromium)
                                    .then(|| self.analysis_chromium_platform.clone()),
                                chromium_use_recovered_keychain_secret,
                                electron_safe_storage_password,
                                electron_master_key_hex,
                                electron_decrypt_secrets,
                                electron_platform,
                                electron_use_recovered_keychain_secret,
                                zoom_decrypt: zoom_selected.then_some(self.analysis_decrypt_zoom),
                            };
                            let target_ids: Vec<String> = if self.analysis_sources.is_empty() {
                                vec![source.id.clone()]
                            } else {
                                self.analysis_sources.clone()
                            };
                            if target_ids.len() == 1 {
                                self.analysis_busy = self.dispatch(Command::StartAnalysis {
                                    case_id,
                                    source_id: target_ids[0].clone(),
                                    input,
                                    memory_config,
                                });
                            } else {
                                let mut dispatched_any = false;
                                let mut primary_input = Some(input);
                                let mut primary_mem = memory_config;
                                for target_id in &target_ids {
                                    let target_kind = self
                                        .sources
                                        .iter()
                                        .find(|s| &s.id == target_id)
                                        .map(|s| s.kind.as_str())
                                        .unwrap_or(source.kind.as_str());
                                    if target_id == &source.id
                                        && let Some(first_input) = primary_input.take()
                                    {
                                        dispatched_any |= self.dispatch(Command::StartAnalysis {
                                            case_id: case_id.clone(),
                                            source_id: target_id.clone(),
                                            input: first_input,
                                            memory_config: primary_mem.take(),
                                        });
                                    } else {
                                        let per_source_tids = self.analysis_custom.then(|| {
                                            technique_selection::runnable(
                                                &self.techniques,
                                                target_kind,
                                                &self.analysis_selection,
                                            )
                                        });
                                        let per_source_input = CreateAnalysisRun {
                                            technique_ids: per_source_tids,
                                            analysis_secrets: Vec::new(),
                                            analysis_secret_references: Vec::new(),
                                            firefox_primary_password: None,
                                            firefox_decrypt_logins: Some(self.analysis_decrypt_logins),
                                            chromium_safe_storage_password: None,
                                            chromium_master_key_hex: None,
                                            chromium_decrypt_secrets: chromium_selected
                                                .then_some(self.analysis_decrypt_chromium),
                                            chromium_platform: (chromium_selected
                                                && self.analysis_decrypt_chromium)
                                                .then(|| self.analysis_chromium_platform.clone()),
                                            chromium_use_recovered_keychain_secret: false,
                                            electron_safe_storage_password: None,
                                            electron_master_key_hex: None,
                                            electron_decrypt_secrets: electron_selected
                                                .then_some(self.analysis_decrypt_electron),
                                            electron_platform: (electron_selected
                                                && self.analysis_decrypt_electron)
                                                .then(|| self.analysis_electron_platform.clone()),
                                            electron_use_recovered_keychain_secret: false,
                                            zoom_decrypt: zoom_selected
                                                .then_some(self.analysis_decrypt_zoom),
                                        };
                                        dispatched_any |= self.dispatch(Command::StartAnalysis {
                                            case_id: case_id.clone(),
                                            source_id: target_id.clone(),
                                            input: per_source_input,
                                            memory_config: None,
                                        });
                                    }
                                }
                                self.analysis_busy = dispatched_any;
                            }
                            if self.analysis_busy { self.analysis_open = false; }
                        }
                    }
                    if ui.button("Cancel").on_hover_text("Esc").clicked() { self.analysis_open = false; }
                    if selected_count == 0 {
                        ui.colored_label(ui.visuals().warn_fg_color, "Select at least one compatible technique.");
                    } else {
                        if needs_setup > 0 {
                            ui.colored_label(ui.visuals().warn_fg_color, format!("{needs_setup} require setup"));
                        }
                        ui.label(format!("Will run: {selected_count}"));
                    }
                });
            });
        if modal.should_close() {
            self.analysis_open = false;
        }
        if !self.analysis_open {
            self.clear_analysis_secrets();
        }
    }

    fn group_editor_dialog(&mut self, ctx: &egui::Context) {
        if !self.group_editor_open {
            return;
        }
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("source-group-editor-modal"))
            .frame(
                egui::Frame::window(&ctx.global_style())
                    .fill(theme::SUBTLE)
                    .inner_margin(15),
            )
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 66.).clamp(280., 460.));
                ui.heading(if self.group_editor_editing_id.is_some() {
                    "Edit source group"
                } else {
                    "New source group"
                });
                ui.weak("Group images together (for example Initial Time 0 vs Final drives) to filter, split artifacts, or compare groups.");
                ui.separator();
                ui.label("Group name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.group_editor_name)
                        .hint_text("e.g. Initial (Time 0)")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.);
                ui.label("Member data sources");
                egui::ScrollArea::vertical()
                    .max_height(240.)
                    .show(ui, |ui| {
                        for src in self.sources.iter() {
                            let mut checked = self.group_editor_ids.contains(&src.id);
                            let label = if src.name.trim().is_empty() {
                                &src.path
                            } else {
                                &src.name
                            };
                            if ui.checkbox(&mut checked, label).changed() {
                                if checked {
                                    if !self.group_editor_ids.contains(&src.id) {
                                        self.group_editor_ids.push(src.id.clone());
                                    }
                                } else {
                                    self.group_editor_ids.retain(|id| id != &src.id);
                                }
                            }
                        }
                    });
                ui.separator();
                let valid = !self.group_editor_name.trim().is_empty()
                    && !self.group_editor_ids.is_empty();
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(valid, egui::Button::new("Save group").fill(theme::PRIMARY))
                            .clicked()
                        {
                            let name = self.group_editor_name.trim().to_owned();
                            let ids = self.group_editor_ids.clone();
                            if let Some(edit_id) = self.group_editor_editing_id.take() {
                                if let Some(existing) =
                                    self.source_groups.iter_mut().find(|g| g.id == edit_id)
                                {
                                    existing.name = name;
                                    existing.source_ids = ids;
                                }
                            } else {
                                let new_id = format!(
                                    "grp-{}",
                                    std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_millis())
                                        .unwrap_or(0)
                                );
                                self.source_groups.push(SourceGroup {
                                    id: new_id,
                                    name,
                                    source_ids: ids,
                                });
                            }
                            close = true;
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                });
            });
        if close || modal.should_close() {
            self.group_editor_open = false;
            self.group_editor_editing_id = None;
        }
    }

    fn start_quick_search(&mut self) {
        let search = self.quick_query.trim().to_owned();
        if search.is_empty() {
            return;
        }
        if let Some(case_id) = self.active_id() {
            self.quick_request_id = self.quick_request_id.wrapping_add(1);
            self.quick_loading = self.dispatch(Command::QuickSearch {
                case_id,
                request_id: self.quick_request_id,
                files: FileQuery {
                    cursor: self.quick_files.cursor.clone(),
                    page: Some(self.quick_files.history.len() as u64 + 1),
                    limit: Some(self.file_page_size),
                    search: Some(search.clone()),
                    sort_by: Some("name".into()),
                    sort_direction: Some("asc".into()),
                    ..Default::default()
                },
                artifacts: ArtifactQuery {
                    cursor: self.quick_artifacts.cursor.clone(),
                    limit: Some(self.options.artifact_rows),
                    search: Some(search.clone()),
                    sort_by: Some("timestamp".into()),
                    sort_direction: Some("desc".into()),
                    ..Default::default()
                },
                search,
            });
            self.quick_results = None;
            self.quick_error = None;
        }
    }

    fn quick_search_dialog(&mut self, ctx: &egui::Context) {
        if !self.quick_open {
            return;
        }
        // A global shortcut must not steal focus from an active form.
        if self.new_case
            || self.edit_case.is_some()
            || self.new_source
            || self.analysis_open
            || self.import_dialog
            || self.export_dialog
            || self.deletion_target.is_some()
        {
            self.quick_open = false;
            return;
        }
        let mut picked = None;
        let modal = egui::Modal::new(egui::Id::unique("quick-search-modal"))
            .frame(
                egui::Frame::window(&ctx.global_style())
                    .fill(theme::SUBTLE)
                    .inner_margin(15),
            )
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 66.).min(648.));
                ui.spacing_mut().interact_size.y = 30.;
                ui.horizontal(|ui| {
                    ui.heading("Quick search");
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Close").on_hover_text("Esc").clicked() {
                            self.quick_open = false;
                        }
                    });
                });
                ui.label("All indexed files and artifacts in this case");
                ui.horizontal(|ui| {
                    let response = ui.add(
                        egui::TextEdit::singleline(&mut self.quick_query)
                            .desired_width((ui.available_width() - 92.).max(80.))
                            .hint_text("File name or artifact value"),
                    );
                    if self.quick_just_opened {
                        response.request_focus();
                        self.quick_just_opened = false;
                    }
                    if response.changed() {
                        self.quick_results = None;
                        self.quick_loading = false;
                        self.quick_error = None;
                    }
                    let ready = !self.quick_loading && !self.quick_query.trim().is_empty();
                    let search = ui.add_enabled(
                        ready,
                        egui::Button::new("Search")
                            .fill(theme::PRIMARY)
                            .min_size(egui::vec2(78., 30.)),
                    );
                    let enter =
                        response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if enter {
                        response.request_focus();
                    }
                    if ready && (enter || search.clicked()) {
                        self.quick_files = SearchPages::default();
                        self.quick_artifacts = SearchPages::default();
                        self.quick_tab = ResultsTab::Files;
                        self.start_quick_search();
                    }
                });
                if self.quick_loading {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Searching indexed results…");
                    });
                }
                let mut navigate = false;
                if let Some((files, artifacts)) = &self.quick_results {
                    ui.horizontal_wrapped(|ui| {
                        ui.selectable_value(
                            &mut self.quick_tab,
                            ResultsTab::Files,
                            format!("Files ({})", files.total),
                        );
                        ui.selectable_value(
                            &mut self.quick_tab,
                            ResultsTab::Artifacts,
                            format!("Artifacts ({})", artifacts.total),
                        );
                        let (pages, next, total, size) = if self.quick_tab == ResultsTab::Files {
                            (
                                &mut self.quick_files,
                                &files.next_cursor,
                                files.total,
                                files.page_size,
                            )
                        } else {
                            (
                                &mut self.quick_artifacts,
                                &artifacts.next_cursor,
                                artifacts.total,
                                artifacts.page_size,
                            )
                        };
                        if total > 0 {
                            ui.separator();
                            if ui
                                .add_enabled(
                                    !pages.history.is_empty(),
                                    egui::Button::new("Previous"),
                                )
                                .clicked()
                            {
                                pages.step(None);
                                navigate = true;
                            }
                            ui.label(format!(
                                "{} / {}",
                                pages.history.len() + 1,
                                total.div_ceil(size.max(1))
                            ));
                            if ui
                                .add_enabled(next.is_some(), egui::Button::new("Next"))
                                .clicked()
                            {
                                pages.step(next.clone());
                                navigate = true;
                            }
                            if ui.button("View all results").clicked() {
                                picked = Some((self.quick_tab, None));
                            }
                        }
                    });
                }
                if navigate {
                    self.start_quick_search();
                }
                if let Some(error) = &self.quick_error {
                    ui.colored_label(ui.visuals().error_fg_color, error);
                }
                // A modal retains its pre-search height. Reserve room for the
                // returned rows so the list doesn't stay one row tall.
                let list_height = (ctx.content_rect().height() - 274.).clamp(90., 445.);
                let scroll = egui::ScrollArea::vertical()
                    .id_salt((
                        "quick-results",
                        self.quick_request_id,
                        self.quick_tab == ResultsTab::Files,
                    ))
                    .max_height(list_height)
                    .min_scrolled_height(list_height);
                let row_height = 28.;
                match &self.quick_results {
                    None => {
                        scroll.show(ui, |_| {});
                    }
                    Some((files, artifacts)) => {
                        let files = &files.items;
                        let artifacts = &artifacts.items;
                        let empty = (self.quick_tab == ResultsTab::Files && files.is_empty())
                            || (self.quick_tab == ResultsTab::Artifacts && artifacts.is_empty());
                        if empty {
                            scroll.show(ui, |ui| {
                                ui.label("No matches in this category.");
                            });
                        } else {
                            ui.separator();
                            let mut lookup =
                                quick_sources(&self.sources, self.active_case.as_deref());
                            let mut row = |ui: &mut egui::Ui, source_id: &str, label: String| {
                                let source = lookup(source_id)
                                    .filter(|name| !name.is_empty())
                                    .unwrap_or(source_id);
                                let hover = format!("{source} · {source_id}\n{label}");
                                let title = quick_row_title(source, label, self.sources.len() > 1);
                                ui.add(
                                    egui::Button::selectable(false, title)
                                        .min_size(egui::vec2(ui.available_width(), row_height))
                                        .truncate(),
                                )
                                .on_hover_text(hover)
                                .clicked()
                            };
                            if self.quick_tab == ResultsTab::Files {
                                scroll.show_rows(ui, row_height, files.len(), |ui, range| {
                                    ui.spacing_mut().interact_size.y = row_height;
                                    for file in &files[range] {
                                        if row(
                                            ui,
                                            &file.data_source_id,
                                            [
                                                display_file_name(&file.name),
                                                " · ",
                                                artifact_display::path_prefix(&file.path),
                                                &file.path,
                                            ]
                                            .concat(),
                                        ) {
                                            picked =
                                                Some((ResultsTab::Files, Some(file.id.clone())));
                                        }
                                    }
                                });
                            } else if self.quick_tab == ResultsTab::Artifacts {
                                scroll.show_rows(ui, row_height, artifacts.len(), |ui, range| {
                                    ui.spacing_mut().interact_size.y = row_height;
                                    for artifact in &artifacts[range] {
                                        if row(
                                            ui,
                                            &artifact.data_source_id,
                                            format!(
                                                "{} · {}",
                                                artifact.artifact_type,
                                                artifact_display::table_title(artifact)
                                            ),
                                        ) {
                                            picked = Some((
                                                ResultsTab::Artifacts,
                                                Some(artifact.id.clone()),
                                            ));
                                        }
                                    }
                                });
                            } else {
                                scroll.show(ui, |_| {});
                            }
                        }
                    }
                }
            });
        if modal.should_close() {
            self.quick_open = false;
        }
        if let Some((tab, id)) = picked {
            self.compact_explorer = false;
            // Retire stale scoped rows, including the exact-file Registry route,
            // before assigning the new selection. Otherwise refresh_files can
            // discard it or leave an unrelated Preview open for the new file.
            self.registry_file_only = false;
            self.clear_scoped_pages();
            self.geo_navigation = None;
            self.tab = tab;
            if tab == ResultsTab::Files {
                self.inspector_tab = self
                    .quick_results
                    .as_ref()
                    .and_then(|(page, _)| page.items.iter().find(|f| Some(&f.id) == id.as_ref()))
                    .map_or(InspectorTab::Preview, file_tab);
            }
            // Quick Search is case-wide. A previous filter can otherwise hide a picked row.
            self.file_kind_filter = None;
            self.file_allocation_filter = None;
            self.file_derived_filter = None;
            self.mime_type_input.clear();
            self.applied_mime_type.clear();
            self.mime_family_filter = None;
            self.artifact_type_input.clear();
            self.applied_artifact_type.clear();
            self.options.file_tag = None;
            self.options.high_entropy = false;
            self.search_text = self.quick_query.clone();
            self.applied_search = self.quick_query.trim().to_owned();
            self.source_filter = None;
            self.web_artifact_tree_view.clear();
            self.browser_file_scope = None;
            self.browser_artifact_scope = None;
            self.artifact_facets_view.clear_selection();
            self.file_sort_by = "name".into();
            self.file_desc = false;
            self.artifact_sort_by = "timestamp".into();
            self.artifact_desc = true;
            // The selected match may be on a later page. Carry the same cursors
            // and back stacks into the main tables rather than jumping to page 1.
            self.file_history = self.quick_files.history.clone();
            self.artifact_history = self.quick_artifacts.history.clone();
            self.file_page = self.file_history.len() as u64 + 1;
            if tab == ResultsTab::Files {
                self.selected_file = id;
            } else {
                self.selected_artifact = id;
            }
            self.refresh_files(self.quick_files.cursor.clone());
            self.refresh_artifacts(self.quick_artifacts.cursor.clone());
            self.sync_artifact_facets_scope();
            self.quick_open = false;
        }
    }

    fn portability_dialogs(&mut self, ctx: &egui::Context) {
        if self.export_dialog {
            let modal = egui::Modal::new(egui::Id::unique("export-case-modal"))
                .frame(egui::Frame::window(&ctx.global_style()).fill(theme::SUBTLE).inner_margin(15))
                .show(ctx, |ui| {
                    ui.set_width((ctx.content_rect().width() - 66.).min(510.));
                    ui.spacing_mut().interact_size.y = 30.;
                    ui.heading("Export indexed case package");
                    if let Some(case) = self.cases.iter().find(|case| Some(&case.id) == self.active_case.as_ref()) {
                        ui.add(egui::Label::new(case.name.replace(['\r', '\n'], " ")).truncate()).on_hover_text(&case.name);
                    }
                    ui.separator();
                    ui.colored_label(ui.visuals().warn_fg_color, "Sensitive data included");
                    ui.label("Declared recovered account-secret fields are redacted. Other artifact values such as browser evidence may still be sensitive, so store and share the package securely. Original evidence bytes are excluded.");
                    ui.label("Choose a new file outside the evidence source. Existing files cannot be overwritten.");
                    ui.separator();
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(egui::Button::new("Choose new package file…").fill(theme::PRIMARY)).clicked() {
                            if let (Some(case_id), Some(path)) = (self.active_id(), rfd::FileDialog::new()
                                .add_filter("Martyrdom indexed case", &["martyrdom-case"])
                                .set_file_name("martyrdom-case.martyrdom-case").save_file()) {
                                self.dispatch(Command::ExportCase { case_id, path });
                                self.export_dialog = false;
                            }
                        }
                        if ui.button("Cancel").clicked() { self.export_dialog = false; }
                    });
                });
            if modal.should_close() {
                self.export_dialog = false;
            }
        }
        if self.import_dialog {
            let modal = egui::Modal::new(egui::Id::unique("import-case-modal"))
                .frame(egui::Frame::window(&ctx.global_style()).fill(theme::SUBTLE).inner_margin(15))
                .show(ctx, |ui| {
                    ui.set_width((ctx.content_rect().width() - 66.).min(510.));
                    ui.spacing_mut().interact_size.y = 30.;
                    ui.heading("Import indexed case package");
                    ui.separator();
                    ui.colored_label(ui.visuals().warn_fg_color, "May contain sensitive artifact values");
                    ui.label("The package does not include original evidence bytes. Imported sources will be detached.");
                    ui.label("Only validated packages up to 64 MiB are accepted. Existing cases will not be overwritten.");
                    ui.separator();
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(egui::Button::new("Choose package…").fill(theme::PRIMARY)).clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("Martyrdom indexed case", &["martyrdom-case"]).pick_file() {
                                self.dispatch(Command::ImportCase { path });
                                self.import_dialog = false;
                            }
                        }
                        if ui.button("Cancel").clicked() { self.import_dialog = false; }
                    });
                });
            if modal.should_close() {
                self.import_dialog = false;
            }
        }
    }

    fn edit_case_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut record) = self.edit_case.take() else {
            return;
        };
        let mut save = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique(("edit-case-modal", &record.id)))
            .frame(egui::Frame::window(&ctx.global_style()).fill(theme::SUBTLE).inner_margin(15))
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 66.).min(648.));
                ui.spacing_mut().interact_size.y = 30.;
                ui.heading("Edit case");
                ui.separator();
                style_scrollable_form(ui);
                egui::ScrollArea::vertical()
                    .id_salt("edit-case-form")
                    .max_height((ctx.content_rect().height() - 130.).max(80.))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Case name");
                            ui.label(RichText::new("REQUIRED").small().color(ui.visuals().error_fg_color));
                        });
                        let name_id = ui.make_persistent_id("case-name");
                        let opening = ctx.read_response(name_id).is_none();
                        let name = ui.add(egui::TextEdit::singleline(&mut record.name)
                            .id(name_id).desired_width(f32::INFINITY));
                        if opening { name.request_focus(); }
                        if name.gained_focus() { name.scroll_to_me(Some(Align::Center)); }
                        case_details_row(ui, &mut record.number, &mut record.examiner, "");
                        ui.label("Description");
                        reveal_case_control(ui.add(egui::TextEdit::multiline(&mut record.description)
                            .desired_width(f32::INFINITY).desired_rows(2)));
                        ui.horizontal(|ui| {
                            ui.label("Status");
                            reveal_case_control(ui.selectable_value(&mut record.status, "open".into(), "Open"));
                            reveal_case_control(ui.selectable_value(&mut record.status, "closed".into(), "Closed"));
                        });
                        if record.status == "closed" {
                            ui.colored_label(ui.visuals().warn_fg_color,
                                "Closed cases remain readable, but you cannot add sources or start analysis.");
                        }
                        ui.label(RichText::new("Saving will not overwrite another examiner’s newer changes.").small());
                    });
                ui.separator();
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 30.), egui::Layout::right_to_left(Align::Center), |ui| {
                    save = ui.add_enabled(!record.name.trim().is_empty(),
                        egui::Button::new("Save changes").fill(theme::PRIMARY)).clicked();
                    cancel = ui.button("Cancel").clicked();
                });
            });
        if save {
            let input = UpdateCase {
                updated_at: record.updated_at.clone(),
                name: Some(record.name),
                number: Some(record.number),
                examiner: Some(record.examiner),
                description: Some(record.description),
                status: Some(record.status),
            };
            self.dispatch(Command::UpdateCase {
                case_id: record.id,
                input,
            });
        } else if !cancel && (modal.backdrop_response.clicked() || !modal.should_close()) {
            // Ignore stray backdrop clicks rather than discarding unsaved edits.
            self.edit_case = Some(record);
        }
    }

    fn deletion_dialog(&mut self, ctx: &egui::Context) {
        let Some(target) = self.deletion_target.clone() else {
            return;
        };
        let busy = self.deletion_pending.is_some();
        let current = self.online
            && !self.worker_failed
            && target.is_current(
                &self.cases,
                &self.sources,
                self.active_case.as_deref(),
                &self.deletion_capabilities,
            );
        let mut cancel = false;
        let mut submit = false;
        let modal = egui::Modal::new(egui::Id::unique("delete-workspace-modal"))
            .frame(egui::Frame::window(&ctx.global_style()).fill(theme::SUBTLE).inner_margin(15))
            .show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 66.).min(540.));
            ui.spacing_mut().interact_size.y = 30.;
            if ctx.content_rect().height() < 360. {
                ui.spacing_mut().item_spacing.y = 3.;
            }
            ui.spacing_mut().scroll.dormant_handle_opacity = 0.85;
            ui.spacing_mut().scroll.fade.strength = 0.;
            let is_failed_source = matches!(
                &target,
                DeletionTarget::Source {
                    case_id,
                    source_id,
                    ..
                } if self
                    .sources
                    .iter()
                    .any(|s| &s.case_id == case_id && &s.id == source_id && s.status == "failed")
            );
            ui.heading(match &target {
                DeletionTarget::Case { .. } => "Delete case workspace data",
                DeletionTarget::Source { .. } if is_failed_source => "Delete failed data source",
                DeletionTarget::Source { .. } => "Delete data source workspace data",
            });
            ui.separator();
            ui.colored_label(ui.visuals().error_fg_color, "This action cannot be undone.");
            // Reserve space for the exact-name field and both actions, even
            // with a long name or a stale-target warning at high zoom.
            let max_body = (ctx.content_rect().height() - 164.).max(70.);
            egui::ScrollArea::vertical().id_salt("delete-details").min_scrolled_height(0.)
                .max_height(max_body).show(ui, |ui| {
                ui.label("Only indexed data and working files are removed, never original evidence. Active jobs or unsafe paths block deletion.");
                if !busy && !current {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        "The selected item, name, or deletion capability changed. Close and reopen the dialog after refreshing.",
                    );
                }
                if !busy {
                    if is_failed_source {
                        ui.label("Confirm deleting this failed data source from the case:");
                    } else {
                        ui.label("Type the exact name without the quotes:");
                    }
                }
                let quoted = format!("\"{}\"", target.name());
                ui.add(egui::Label::new(RichText::new(quoted).monospace().color(theme::TEXT)).wrap());
            });
            if busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Deleting owned data. Keep this window open until completion.");
                });
            } else {
                if !is_failed_source {
                    let field_id = ui.make_persistent_id("confirmation");
                    let opening = ctx.read_response(field_id).is_none();
                    let confirmation = ui.add_enabled(current,
                        egui::TextEdit::singleline(&mut self.deletion_confirmation)
                            .id(field_id).desired_width(f32::INFINITY));
                    if opening && current { confirmation.request_focus(); }
                }
                ui.separator();
                let confirmed = is_failed_source
                    || (!self.deletion_confirmation.is_empty()
                        && self.deletion_confirmation == target.name());
                let button_label = if is_failed_source {
                    "Delete failed data source"
                } else {
                    "Delete owned data"
                };
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 30.), egui::Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            current && confirmed,
                            egui::Button::new(RichText::new(button_label).color(Color32::WHITE))
                                .fill(Color32::from_rgb(147, 56, 61)),
                        )
                        .clicked()
                    {
                        submit = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            }
        });
        // Once admitted, cleanup cannot be dismissed or rolled back.
        if !busy && (cancel || modal.should_close()) {
            self.deletion_target = None;
            self.deletion_confirmation.clear();
        } else if submit && self.deletion_pending.is_none() && current {
            if self.dispatch(Command::Delete(target.clone())) {
                self.deletion_pending = Some(target);
                self.deletion_confirmation.clear();
                self.invalidate_evidence();
            }
        }
    }

    fn new_case_dialog(&mut self, ctx: &egui::Context) {
        if !self.new_case {
            return;
        }
        let modal = egui::Modal::new(egui::Id::unique("new-case-modal"))
            .frame(
                egui::Frame::window(&ctx.global_style())
                    .fill(theme::SUBTLE)
                    .inner_margin(15),
            )
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 66.).min(648.));
                ui.spacing_mut().interact_size.y = 32.;
                ui.horizontal(|ui| {
                    ui.heading("Create case");
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("×").on_hover_text("Close").clicked() {
                            self.new_case = false;
                        }
                    });
                });
                ui.separator();
                style_scrollable_form(ui);
                let mut submit_name = false;
                egui::ScrollArea::vertical()
                    .id_salt("new-case-form")
                    .max_height((ctx.content_rect().height() - 140.).max(80.))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Case name");
                            ui.label(
                                RichText::new("REQUIRED")
                                    .small()
                                    .color(ui.visuals().error_fg_color),
                            );
                        });
                        let name_id = ui.make_persistent_id("case-name");
                        let opening = ctx.read_response(name_id).is_none();
                        let name = ui.add(
                            egui::TextEdit::singleline(&mut self.new_name)
                                .id(name_id)
                                .desired_width(f32::INFINITY)
                                .hint_text("e.g. Northwind workstation review"),
                        );
                        if opening {
                            name.request_focus();
                        }
                        submit_name = name.lost_focus()
                            && ui.input(|input| input.key_pressed(egui::Key::Enter));
                        if submit_name && self.new_name.trim().is_empty() {
                            name.request_focus();
                        }
                        if name.gained_focus() {
                            name.scroll_to_me(Some(Align::Center));
                        }
                        case_details_row(
                            ui,
                            &mut self.new_number,
                            &mut self.new_examiner,
                            "MT-2026-0043",
                        );
                        let description = ui.collapsing("Description", |ui| {
                            reveal_case_control(
                                ui.add(
                                    egui::TextEdit::multiline(&mut self.new_description)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(2),
                                ),
                            );
                        });
                        reveal_case_control(description.header_response);
                    });
                ui.separator();
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 32.),
                    egui::Layout::right_to_left(Align::Center),
                    |ui| {
                        let valid = !self.new_name.trim().is_empty();
                        let create = ui.add_enabled(
                            valid,
                            egui::Button::new("Create case").fill(theme::PRIMARY),
                        );
                        if self.new_case && valid && (submit_name || create.clicked()) {
                            self.dispatch(Command::CreateCase(CreateCase {
                                name: self.new_name.trim().to_owned(),
                                number: self.new_number.trim().to_owned(),
                                examiner: self.new_examiner.trim().to_owned(),
                                description: self.new_description.trim().to_owned(),
                            }));
                            self.new_case = false;
                        }
                        if ui.button("Cancel").clicked() {
                            self.new_case = false;
                        }
                    },
                );
            });
        if modal.should_close() {
            self.new_case = false;
        }
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        self.registry_view.clear();
        self.clear_analysis_secrets();
    }
}

fn last_active_parent(jobs: &[JobRecord], case: &str, id: &str) -> bool {
    let mut parents = jobs.iter().filter(|job| {
        job.parent_job_id.is_none()
            && job.case_id == case
            && matches!(job.status.as_str(), "queued" | "running")
    });
    parents.next().is_some_and(|job| job.id == id) && parents.next().is_none()
}

#[test]
fn completion_wakeup_only_matches_one_active_parent_in_the_case() {
    let parent = JobRecord {
        id: "a".into(),
        case_id: "case".into(),
        data_source_id: "src".into(),
        technique_id: None,
        technique_version: None,
        parent_job_id: None,
        status: "running".into(),
        phase: String::new(),
        processed: 0,
        total: None,
        warning_count: 0,
        message: String::new(),
        error: None,
        created_at: String::new(),
        started_at: None,
        completed_at: None,
        elapsed_ms: 0,
    };
    let mut jobs = [
        parent.clone(),
        JobRecord {
            id: "b".into(),
            status: "queued".into(),
            ..parent
        },
    ];
    assert!(!last_active_parent(&jobs, "case", "a"));
    jobs[1].parent_job_id = Some("a".into());
    assert!(last_active_parent(&jobs, "case", "a"));
    assert!(!last_active_parent(&jobs, "case", "b"));
    assert!(!last_active_parent(&jobs, "other", "a"));
    jobs[0].status = "complete".into();
    assert!(!last_active_parent(&jobs, "case", "a"));
}

const LIVE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const LIVE_DUCKDB_REFRESH_INTERVAL: Duration = Duration::from_secs(12);

fn live_poll_delay(elapsed: Duration, deleting: bool) -> Duration {
    // Deletion suppresses dispatch, so never spin on an overdue deadline.
    if deleting {
        LIVE_POLL_INTERVAL
    } else {
        LIVE_POLL_INTERVAL.saturating_sub(elapsed)
    }
}

#[test]
fn live_poll_repaints_keep_the_original_deadline() {
    assert_eq!(live_poll_delay(Duration::ZERO, false), LIVE_POLL_INTERVAL);
    assert_eq!(
        live_poll_delay(Duration::from_millis(1950), false),
        Duration::from_millis(50)
    );
    assert_eq!(
        live_poll_delay(Duration::from_secs(3), false),
        Duration::ZERO
    );
    assert_eq!(
        live_poll_delay(Duration::from_secs(3), true),
        LIVE_POLL_INTERVAL
    );
    assert!(LIVE_DUCKDB_REFRESH_INTERVAL > LIVE_POLL_INTERVAL);
}

impl eframe::App for Desktop {
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        self.autoscroll.on_raw_input(ctx, raw_input);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Fence a reveal reply before draining worker events. This catches
        // row/tab/page changes made during the previous frame, including A → B
        // → A selection sequences.
        self.sync_artifact_reveal_selection();
        self.process_events(&ctx);
        if self.updates.closing() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.updates.preparing() {
            // Freeze mutating UI actions while the core FIFO barrier and saved
            // preferences establish an installation-safe handoff.
            let started = *self.update_prepare_started.get_or_insert_with(Instant::now);
            self.flush_pending_removals();
            self.save_active_preferences(true);
            if started.elapsed() > Duration::from_secs(120)
                && !self.updates.install_worker_running()
            {
                self.updates.preparation_failed(
                    "Update preparation timed out; ongoing work was not interrupted.".into(),
                );
            } else if !self.update_barrier_pending
                && !self.update_core_ready
                && !self.updates.install_worker_running()
                && self.preferences_flushed_for_exit()
                && !self.extraction.busy
                && !self.snapshot_busy
                && self.deletion_pending.is_none()
            {
                self.update_barrier_pending =
                    self.dispatch(Command::PrepareUpdate(self.update_request_id));
            }
            let saved = self.preferences_flushed_for_exit()
                && !self.extraction.busy
                && !self.snapshot_busy
                && self.deletion_pending.is_none();
            if self.update_core_ready && saved && !self.updates.install_worker_running() {
                self.updates.authorize_install(ctx.clone());
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.updates.ui(&ctx, self.update_core_ready && saved);
            ui.centered_and_justified(|ui| { ui.label("Preparing software update. Your case remains saved; no new work can start during installation handoff."); });
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        if self.update_prepare_started.take().is_some() {
            self.update_core_ready = false;
            self.update_barrier_pending = false;
            // Preparation deliberately blocks follow-up reads. Rebuild the
            // current view after cancellation/failure instead of leaving a
            // created/imported case with sources/jobs cleared and no reply.
            self.dispatch(Command::ListCases);
            if let Some(case) = self.active_case.clone() {
                self.open_case(case);
            }
        }
        if !self.snapshot_busy
            && self.sources_verified
            && !self.pending_filesystems.is_empty()
            && let Some(case) = self.active_case.clone()
            && let Some(source) = self.sources.iter().find(|s| {
                s.case_id == case
                    && s.kind == "memory-dump"
                    && s.status == "ready"
                    && self
                        .pending_filesystems
                        .contains(&(case.clone(), s.id.clone()))
                    && !self.jobs.iter().any(|j| {
                        j.data_source_id == s.id
                            && matches!(j.status.as_str(), "queued" | "running")
                    })
            })
        {
            let key = (case, source.id.clone());
            if self.dispatch(Command::AutoFilesystem(key.0.clone(), key.1.clone())) {
                self.pending_filesystems.remove(&key);
                self.snapshot_busy = true;
                self.notice = Some("Creating memory filesystem…".into());
            }
        }
        self.source_drop(&ctx);
        // Decide who owns Escape before the toolbar can dismiss its popup.
        let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape))
            && !egui::Popup::is_any_open(&ctx)
            && ctx.memory(|m| m.top_modal_layer().is_none());
        if escape
            && self.compact_explorer
            && !self.gallery.open
            && !self.biography.open
            && !self.snapshots.open
            && !self.coverage.open
        {
            self.compact_explorer = false;
        } else if escape && let Some(layer) = ctx.top_layer_id() {
            for (title, open) in [
                ("Investigation techniques", &mut self.investigation.open),
                ("Activity sessions", &mut self.sessions.open),
                ("Advanced media gallery", &mut self.gallery.open),
                ("File biography & evidence graph", &mut self.biography.open),
                ("Snapshot comparison", &mut self.snapshots.open),
                ("Evidence coverage", &mut self.coverage.open),
            ] {
                // Window::new hashes Atoms::text() (Option<Cow<str>>), not a bare str.
                if layer.id == egui::Id::unique(Some(title)) {
                    *open = false;
                }
            }
        }
        #[cfg(debug_assertions)]
        if let Some(mut check) = self.smoke.take() {
            check.advance(self, &ctx);
            self.smoke = Some(check);
        }
        if self.active_case.is_some()
            && self.deletion_pending.is_none()
            && self.deletion_target.is_none()
            && !self.filters_open
            && !self.catalog_open
            && ctx.memory(|m| m.top_modal_layer().is_none())
            && !egui::Popup::is_any_open(&ctx)
            && ui.input_mut(consume_quick_search)
        {
            self.quick_open = true;
            self.quick_just_opened = true;
        }
        if ctx.input(|input| input.viewport().close_requested()) {
            if self.extraction.busy || self.snapshot_busy {
                self.notice =
                    Some("Extraction in progress. Wait for it to finish before closing.".into());
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            } else if self.deletion_pending.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            } else if !self.allow_unflushed_exit {
                self.flush_pending_removals();
                self.save_active_preferences(true);
                if !self.preferences_flushed_for_exit() {
                    self.pending_preference_close
                        .get_or_insert_with(Instant::now);
                    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                }
            }
        }
        let active_jobs = self
            .jobs
            .iter()
            .any(|job| matches!(job.status.as_str(), "queued" | "running"));
        self.updates.ui(&ctx, false);
        if self.updates.take_install_request() {
            self.update_request_id = self.update_request_id.wrapping_add(1);
            self.update_barrier_pending = false;
            self.update_core_ready = false;
            self.update_prepare_started = Some(Instant::now());
        }
        if self.updates.preparing() || self.updates.closing() {
            ctx.request_repaint();
            return;
        }
        // A pre-completion read may still be in flight. Its reply wakes us
        // again, even if the job list has already settled. Never follow a
        // pending refresh across navigation, deletion or a changed query.
        let mut completion_due = false;
        if let Some((case, tab, generation)) = self.completion_page.take()
            && self.active_case.as_ref() == Some(&case)
            && self.tab == tab
            && self.deletion_pending.is_none()
            && self.sources_verified
            && !self.preferences_loading
            && self.pending_file.is_none()
            && self.pending_artifact.is_none()
            && self.live_page_generation() == Some(generation)
        {
            let files = tab == ResultsTab::Files;
            let ready = if files {
                self.can_poll_files()
            } else {
                self.can_poll_artifacts()
            };
            if !ready {
                self.completion_page = Some((case, tab, generation));
            } else if active_jobs {
                completion_due = true;
            } else if files {
                self.query_files(self.file_cursor.clone(), true);
            } else {
                self.query_artifacts(self.artifact_cursor.clone(), true);
            }
        }
        if active_jobs
            && self.deletion_pending.is_none()
            && (completion_due || self.last_poll.elapsed() >= LIVE_POLL_INTERVAL)
        {
            self.last_poll = Instant::now();
            // Always poll SQLite job/source status every 2s so progress bars and
            // completion detection remain responsive without touching DuckDB.
            self.poll_job_status();
            // Throttle heavy DuckDB queries (visible page, facets, web tree,
            // source summary) during active analysis to avoid starving the
            // ingestion writer and burning CPU on large cases.
            if completion_due || self.last_duckdb_poll.elapsed() >= LIVE_DUCKDB_REFRESH_INTERVAL {
                self.last_duckdb_poll = Instant::now();
                self.poll_visible_duckdb_page();
                if !self.artifact_facets_view.is_loading() {
                    self.refresh_artifact_facets();
                }
                // Refresh identities when analysis settles, not on every job poll.
                if self.tab == ResultsTab::Browser || self.web_artifact_tree_view.scope().is_some() {
                    self.refresh_web_artifact_tree();
                }
                if self.tab == ResultsTab::Summary
                    && !self.summary_loading
                    && let Some(source_id) = self.summary_source.clone()
                    && self.source_filter.as_deref() == Some(&source_id)
                {
                    self.request_source_summary(source_id);
                }
            }
        }
        // Probe an empty first page once per busy period, not on every empty poll.
        if !active_jobs {
            self.probed_empty_page = false;
        } else if !self.probed_empty_page
            && self.deletion_pending.is_none()
            && self.sources_verified
            && !self.preferences_loading
            && self.pending_file.is_none()
            && self.pending_artifact.is_none()
            && match self.tab {
                ResultsTab::Files => {
                    self.file_page == 1
                        && self.files.is_empty()
                        && self.file_cursor.is_none()
                        && self.can_poll_files()
                }
                ResultsTab::Artifacts => {
                    self.artifacts.is_empty()
                        && self.artifact_cursor.is_none()
                        && self.can_poll_artifacts()
                }
                _ => false,
            }
        {
            let delay = (LIVE_POLL_INTERVAL / 2).saturating_sub(self.last_poll.elapsed());
            if delay.is_zero() {
                self.probed_empty_page = true;
                self.poll_visible_page();
            } else {
                ctx.request_repaint_after(delay);
            }
        }
        if active_jobs {
            ctx.request_repaint_after(live_poll_delay(
                self.last_poll.elapsed(),
                self.deletion_pending.is_some(),
            ));
        }
        if !self.online && !self.worker_failed {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        self.sync_navigation();
        if self.workspace_in_use.is_none() {
            self.header(ui);
        }
        if let Some(error) = &self.error
            && message_bar(ui, "error", error, Color32::LIGHT_RED).clicked()
        {
            self.error = None;
        }
        if let Some(notice) = &self.notice
            && message_bar(ui, "notice", notice, ui.visuals().text_color()).clicked()
        {
            self.notice = None;
        }
        self.workspace(ui);
        self.remember_menu();
        self.sync_favicon_selection();
        if let Some(r) = self.links.show(&ctx, self.active_case.as_deref().filter(|_| self.sources_verified && self.deletion_pending.is_none()), self.source_filter.as_deref(), &self.sources)
            && !self.dispatch(Command::Links(r.clone())) {
            self.links.receive(r, Err("Analysis worker unavailable".into()));
        }
        if let Some(r) = self.investigation.show(&ctx, self.active_case.as_deref().filter(|_| self.sources_verified && self.deletion_pending.is_none()), &self.sources,
            if self.tab == ResultsTab::Artifacts { self.selected_artifact.as_deref() } else { self.selected_file.as_deref() })
            && !self.dispatch(Command::Investigation(r.clone())) {
            self.investigation.receive(r, Err("Analysis worker unavailable".into()));
        }
        if let Some(r) = self.sessions.show(&ctx, self.active_case.as_deref().filter(|_| self.sources_verified && self.deletion_pending.is_none()), self.source_filter.as_deref(), &self.sources)
            && !self.dispatch(Command::Sessions(r.clone())) {
            self.sessions.receive(r, Err("Analysis worker unavailable".into()));
        }
        if let Some(file) = self
            .gallery
            .show(&ctx, self.active_case.as_deref(), &self.sources)
        {
            self.open_history(file);
        }
        let deleting_active_case = matches!(&self.deletion_pending,
            Some(DeletionTarget::Case { case_id, .. }) if self.active_case.as_ref() == Some(case_id));
        if !deleting_active_case {
            self.biography
                .show(&ctx, self.active_case.as_deref(), &self.sources);
            if let Some(request) = self
                .biography
                .navigate(self.active_case.as_deref(), &self.sources)
                && !self.dispatch(Command::Biography(request.clone()))
            {
                self.biography
                    .receive(request, Err("Worker unavailable".into()));
            }
        }
        self.coverage.show(
            &ctx,
            self.active_case.as_deref(),
            &self.sources,
            &self.jobs,
            &self.techniques,
        );
        if let Some(request) = self
            .snapshots
            .show(&ctx, self.active_case.as_deref(), &self.sources)
            && !self.dispatch(Command::Snapshots(request.clone()))
        {
            self.snapshots
                .receive(request, Err("Worker unavailable".into()));
        }
        self.new_case_dialog(&ctx);
        self.edit_case_dialog(&ctx);
        self.extract_dialog(&ctx);
        self.source_dialog(&ctx);
        self.analysis_dialog(&ctx);
        self.group_editor_dialog(&ctx);
        self.abi_session_ui(&ctx);
        if self.sources_verified
            && let Some(case) = self.active_case.as_deref()
            && let Some(request) = self.memory_explorer.show(
                &ctx,
                case,
                &self.sources,
                self.latest_techniques.as_deref().unwrap_or(&self.jobs),
            )
            && !self.dispatch(Command::MemoryInventory(request))
        {
            self.memory_explorer.failed();
        }
        self.portability_dialogs(&ctx);
        self.quick_search_dialog(&ctx);
        self.deletion_dialog(&ctx);
        self.discard_stale_inline_file();
        // Navigation may hide the inspector entirely. Stop playback even when
        // preview_ui is no longer being rendered, and reap off the render thread.
        if self.preview_media.is_some()
            && !self.preview_request.as_ref().is_some_and(|request| {
                current_preview(
                    request,
                    self.preview_generation.load(Ordering::Acquire),
                    self.active_case.as_deref(),
                    self.inspector_file_id(),
                    self.tab,
                    self.inspector_tab,
                ) && self.selected_preview_matches(request)
            })
        {
            self.invalidate_preview();
        }
        if self.preview_player.busy() {
            self.preview_player.poll();
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        // Save only bounded UI preferences. Debounce while typing, flush on
        // exit/case switch, and repaint once to commit the final quiet edit.
        let mut preference_status = self.save_active_preferences(false);
        if ((!self.pending_removals.is_empty() || !self.removal_inflight.is_empty())
            && self.preference_sender.is_some())
            || self.preferences_loading
        {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if let Some(started) = self.pending_preference_close {
            self.flush_pending_removals();
            preference_status = self.save_active_preferences(true);
            if self.preferences_flushed_for_exit() {
                self.pending_preference_close = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else if started.elapsed() >= Duration::from_secs(3) {
                // Never indefinitely trap a user behind a failed disk. The
                // final view may be lost; no stale preference is applied.
                self.pending_preference_close = None;
                self.allow_unflushed_exit = true;
                self.notice = Some(
                    "UI preferences did not finish saving; the final view may reset on restart."
                        .into(),
                );
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        if preference_status == PreferenceSaveStatus::PendingWrite {
            ctx.request_repaint_after(Duration::from_millis(800));
        }
        self.autoscroll.paint_overlay(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save_active_preferences(true);
        if let Ok(guard) = self.core_handle.lock()
            && let Some(core) = guard.as_ref()
        {
            core.suspend_for_shutdown();
        }
    }
}

fn style_scrollable_form(ui: &mut egui::Ui) {
    let scroll = &mut ui.spacing_mut().scroll;
    scroll.floating = false;
    scroll.bar_width = 6.;
    scroll.fade.strength = 0.;
}

// Keyboard focus can move beyond a short form's viewport. Reveal the
// control once, without overriding subsequent manual scrolling.
fn reveal_case_control(response: egui::Response) {
    if response.gained_focus() {
        response.scroll_to_me(None);
    }
}

fn case_details_row(ui: &mut egui::Ui, number: &mut String, examiner: &mut String, hint: &str) {
    ui.columns(2, |cols| {
        cols[0].label("Case number");
        reveal_case_control(
            cols[0].add(
                egui::TextEdit::singleline(number)
                    .desired_width(f32::INFINITY)
                    .hint_text(hint),
            ),
        );
        cols[1].label("Examiner");
        reveal_case_control(
            cols[1].add(egui::TextEdit::singleline(examiner).desired_width(f32::INFINITY)),
        );
    });
}

fn case_name(case: &CaseRecord) -> String {
    if case.number.is_empty() {
        return artifact_display::single_line(&case.name);
    }
    const SEP: &str = " · ";
    let mut label = String::with_capacity(case.name.len() + SEP.len() + case.number.len());
    artifact_display::push_single_line(&mut label, &case.name);
    label.push_str(SEP);
    artifact_display::push_single_line(&mut label, &case.number);
    label
}

// Reserve the action before laying out the text: even a multi-line worker
// error must remain readable without pushing Dismiss or the results offscreen.
fn message_bar(ui: &mut egui::Ui, id: &'static str, text: &str, color: Color32) -> egui::Response {
    egui::Panel::top(id)
        .show(ui, |ui| {
            ui.with_layout(egui::Layout::right_to_left(Align::Min), |ui| {
                let dismiss = ui.button("Dismiss");
                ui.with_layout(egui::Layout::top_down(Align::Min), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt(id)
                        .max_height(54.)
                        .min_scrolled_height(22.)
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(text).color(color)).wrap());
                        });
                });
                dismiss
            })
            .inner
        })
        .inner
}

// The cursor advances before its rows arrive. Never label the still-visible
// previous page's row count as belonging to the requested page.
fn page_caption(page: u64, rows: usize, loading: bool) -> String {
    let page = grouped_count(page);
    if loading {
        format!("Loading page {page}…")
    } else {
        format!("Page {page} · {}", count_label(rows as u64, "row"))
    }
}

// egui remembers the clamped size as if it were a splitter drag. Let the
// Inspector grow back after zooming out, unless the user made it shorter.
fn restore_inspector_on_growth(ui: &egui::Ui, salt: egui::Id, limit: f32) {
    use egui::containers::panel::PanelState;
    let id = ui.make_persistent_id(salt);
    let previous_limit = id.with("last-height-limit");
    let height = PanelState::load(ui.ctx(), id).map(|state| state.size().y);
    ui.data_mut(|data| {
        if let Some(previous) = data.get_temp::<f32>(previous_limit)
            && limit > previous
            && height.is_some_and(|h| h >= previous - 1.)
        {
            data.remove::<PanelState>(id);
        }
        data.insert_temp(previous_limit, limit);
    });
}

// The modifier can be released in the same frame as K. Match its state
// on the key event, not the keyboard state at the end of the frame.
fn consume_quick_search(input: &mut egui::InputState) -> bool {
    input.consume_key(egui::Modifiers::COMMAND, egui::Key::K)
}

// Below the combined minimum widths, give each pane the entire viewport.
fn single_pane(available: f32) -> bool {
    available < 175. + 396.
}

fn explorer_width_limit(available: f32) -> f32 {
    (available - 396.).clamp(175., 440.)
}

/// Match full lossy decoding followed by truncation at the preview boundary.
fn source_preview_prefix(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    // Lossy decoding never shrinks the input. Include three lookahead bytes
    // so a four-byte scalar crossing the display limit is decoded normally.
    const LIMIT: usize = 4096;
    let mut text = String::from_utf8_lossy(&bytes[..bytes.len().min(LIMIT + 3)]);
    let end = text.floor_char_boundary(LIMIT);
    match &mut text {
        std::borrow::Cow::Borrowed(s) => *s = &s[..end],
        std::borrow::Cow::Owned(s) => s.truncate(end),
    }
    text
}

#[test]
fn source_prefix_matches_full_decode_at_multibyte_and_invalid_boundaries() {
    for len in 4089..4101 {
        for tail in [
            "🐾é€".as_bytes(),
            b"\xf0\x90\x80",
            b"\xff\x80abc",
            b"\xe2x",
            b"",
        ] {
            let mut bytes = vec![b'a'; len];
            bytes.extend_from_slice(tail);
            let full = String::from_utf8_lossy(&bytes);
            assert_eq!(
                source_preview_prefix(&bytes),
                &full[..full.floor_char_boundary(4096)]
            );
        }
    }
}

/// Reuse a match only within this repaint. A refreshed catalog may rename a source.
fn quick_sources<'a>(
    sources: &'a [DataSourceRecord],
    case: Option<&'a str>,
) -> impl FnMut(&str) -> Option<&'a str> {
    let mut last: Option<&DataSourceRecord> = None;
    move |id| {
        if !last.is_some_and(|s| s.id == id) {
            last = sources
                .iter()
                .find(|s| s.id == id && Some(s.case_id.as_str()) == case);
        }
        last.map(|s| s.name.as_str())
    }
}

/// Compact the visible caption only; the tooltip retains the full source and label.
fn quick_row_title(source: &str, label: String, multiple: bool) -> String {
    let title = if multiple {
        let (prefix, suffix) = match source.char_indices().nth(28) {
            Some((end, _)) => (&source[..end], "…  ·  "),
            None => (source, "  ·  "),
        };
        let mut title = String::with_capacity(prefix.len() + suffix.len() + label.len());
        title.push_str(prefix);
        title.push_str(suffix);
        title.push_str(&label);
        title
    } else {
        label
    };
    if title.contains(['\n', '\r']) {
        title.replace(['\n', '\r'], " ")
    } else {
        title
    }
}

#[test]
fn quick_row_titles_preserve_source_boundaries_and_line_breaks() {
    let source = "月".repeat(28);
    assert_eq!(
        quick_row_title(&source, "x".into(), true),
        format!("{source}  ·  x")
    );
    assert_eq!(
        quick_row_title(&format!("{source}λ"), "x".into(), true),
        format!("{source}…  ·  x")
    );
    assert_eq!(
        quick_row_title("a\nb", "c\r\nd".into(), true),
        "a b  ·  c  d"
    );
    assert_eq!(quick_row_title("a\nb", "c\r\nd".into(), false), "c  d");
}

/// Only for single-line labels. Keep original names in metadata and queries.
fn display_file_name(name: &str) -> &str {
    if name.is_empty() {
        "(unnamed)"
    } else if name.trim().is_empty() {
        "(whitespace only)"
    } else {
        name
    }
}

fn count_label(n: u64, noun: &str) -> String {
    let (base, ending) = if n == 1 {
        (noun, "")
    } else if let Some(prefix) = noun.strip_suffix("entry") {
        (prefix, "entries")
    } else {
        (noun, "s")
    };
    let mut buf = [0; 26];
    let digits = grouped_digits(n, &mut buf);
    let mut out = String::with_capacity(digits.len() + 1 + base.len() + ending.len());
    out.push_str(digits);
    out.push(' ');
    out.push_str(base);
    out.push_str(ending);
    out
}

fn branch_caption(name: &str, count: u64) -> String {
    const SEP: &str = "  ·  ";
    let mut buf = [0; 26];
    let digits = grouped_digits(count, &mut buf);
    let mut caption = String::with_capacity(name.len() + SEP.len() + digits.len());
    caption.push_str(name);
    caption.push_str(SEP);
    caption.push_str(digits);
    caption
}

fn grouped_count(n: u64) -> String {
    if n < 1000 {
        n.to_string()
    } else {
        grouped_label(n, "")
    }
}

fn grouped_digits(mut n: u64, buf: &mut [u8; 26]) -> &str {
    // At most 20 decimal digits and six separators. Build from the right.
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
        if (buf.len() - pos) % 4 == 3 {
            pos -= 1;
            buf[pos] = b',';
        }
    }
    std::str::from_utf8(&buf[pos..]).expect("ASCII digits and commas")
}

fn grouped_digits_suffix<'a>(n: u64, suffix: &[u8], buf: &'a mut [u8; 32]) -> &'a str {
    let mut tmp = [0u8; 26];
    let digits = grouped_digits(n, &mut tmp);
    let len = digits.len();
    buf[..len].copy_from_slice(digits.as_bytes());
    let s_len = suffix.len().min(buf.len() - len);
    buf[len..len + s_len].copy_from_slice(&suffix[..s_len]);
    std::str::from_utf8(&buf[..len + s_len]).expect("ASCII digits, commas, and suffix")
}

fn grouped_label(n: u64, suffix: &str) -> String {
    let mut buf = [0; 26];
    let digits = grouped_digits(n, &mut buf);
    let mut out = String::with_capacity(digits.len() + suffix.len());
    out.push_str(digits);
    out.push_str(suffix);
    out
}

fn analysis_secret_text_valid(value: &str) -> bool {
    value.len() <= 1_024 && !value.contains('\0')
}

fn required_analysis_secret_text_valid(selected: bool, value: &str) -> bool {
    !selected || !value.is_empty() && analysis_secret_text_valid(value)
}

fn analysis_master_key_valid(value: &str) -> bool {
    value.is_empty() || value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn analysis_onedrive_key_valid(value: &str) -> bool {
    value.is_empty()
        || (value.len() == 32 || value.len() == 64)
            && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn clear_inapplicable_platform_secret(platform: &str, password: &mut String, key: &mut String) {
    match platform {
        "windows" => password.zeroize(),
        "linux" | "macos" => key.zeroize(),
        _ => {}
    }
}

fn take_electron_analysis_options(
    selected: bool,
    decrypt: bool,
    platform: &str,
    password: &mut String,
    key: &mut String,
) -> (
    Option<EphemeralSecret>,
    Option<EphemeralSecret>,
    Option<bool>,
    Option<String>,
) {
    if !selected {
        password.zeroize();
        key.zeroize();
        return (None, None, None, None);
    }
    if !decrypt {
        password.zeroize();
        key.zeroize();
        return (None, None, Some(false), None);
    }
    clear_inapplicable_platform_secret(platform, password, key);
    let password = (!password.is_empty()).then(|| EphemeralSecret::new(std::mem::take(password)));
    let key = (!key.is_empty()).then(|| EphemeralSecret::new(std::mem::take(key)));
    (password, key, Some(true), Some(platform.to_owned()))
}

#[cfg(debug_assertions)]
fn bitlocker_gui_uat_probe(path: &str) -> Option<BitlockerProbeResponse> {
    (std::env::var_os("MARTYRDOM_GUI_UAT_BITLOCKER_PROBE").as_deref()
        == Some(std::ffi::OsStr::new("1")))
    .then(|| BitlockerProbeResponse {
        available: true,
        random_access_only: true,
        detected_format: "synthetic-uat".into(),
        source_id: format!("uat:{path}"),
        volumes: vec![BitlockerVolume {
            object_id: "volume:uat:0:1048576".into(),
            name: "Synthetic BitLocker volume".into(),
            path: "/Synthetic BitLocker volume".into(),
            offset: 0,
            length: 1_048_576,
            description: "Synthetic BitLocker volume (GUI UAT only)".into(),
            allocated: true,
        }],
    })
}

fn valid_bitlocker_recovery_password(value: &str) -> bool {
    let mut groups = value.split('-');
    for _ in 0..8 {
        let Some(group) = groups.next() else {
            return false;
        };
        if group.len() != 6 || !group.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        let Ok(number) = group.parse::<u32>() else {
            return false;
        };
        if number > 720_885 || number % 11 != 0 {
            return false;
        }
    }
    groups.next().is_none()
}

fn nonempty(text: &str) -> Option<String> {
    if text.is_empty() {
        None
    } else {
        Some(text.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::egui;

    #[test]
    fn required_analysis_secret_rejects_empty_selected_value() {
        assert!(super::required_analysis_secret_text_valid(false, ""));
        assert!(!super::required_analysis_secret_text_valid(true, ""));
        assert!(super::required_analysis_secret_text_valid(true, "password"));
        assert!(!super::required_analysis_secret_text_valid(
            true,
            "unsafe\0password"
        ));
    }

    #[test]
    fn bitlocker_recovery_password_validation_matches_bridge_contract() {
        assert!(super::valid_bitlocker_recovery_password(
            "000011-000022-000033-000044-000055-000066-000077-000088"
        ));
        assert!(!super::valid_bitlocker_recovery_password(""));
        assert!(!super::valid_bitlocker_recovery_password(
            "000011-000022-000033-000044-000055-000066-000077"
        ));
        assert!(!super::valid_bitlocker_recovery_password(
            "000011-000022-000033-000044-000055-000066-000077-000089"
        ));
        assert!(!super::valid_bitlocker_recovery_password(
            "000011-000022-000033-000044-000055-000066-000077-secret"
        ));
        assert!(super::valid_bitlocker_recovery_password(
            "720885-720885-720885-720885-720885-720885-720885-720885"
        ));
        assert!(!super::valid_bitlocker_recovery_password(
            "720896-000022-000033-000044-000055-000066-000077-000088"
        ));
    }

    fn keychain_record(service: &str) -> ArtifactRecord {
        ArtifactRecord {
            id: format!("artifact-{service}"),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: Some("file".into()),
            artifact_type: "os.keychain_item".into(),
            title: service.into(),
            value: "[REDACTED]".into(),
            source: "login.keychain-db".into(),
            timestamp: None,
            domain: None,
            details: json!({"attributes": {
                "itemClass": "generic-password",
                "account": "researcher",
                "service": service,
                "decryption_state": "decrypted",
                "decryption_method": "legacy_keychain_3des_cbc",
                "decryption_authenticated": false,
                "secretEncoding": "utf8",
                "secret_fields": ["secret"],
                "secret": "[REDACTED]"
            }}),
            parser_id: "org.martyrdom.macos.keychain".into(),
            parser_version: "1".into(),
            provenance: json!({
                "parser": "org.martyrdom.macos.keychain",
                "locator": "table=legacy-genp;record=1"
            }),
        }
    }

    #[test]
    fn same_run_keychain_handoff_clears_every_competing_target_secret_source() {
        let mut reference = Some("artifact-id".to_owned());
        let mut password = "safe-storage".to_owned();
        let mut keyring_password = "login-password".to_owned();
        let mut master_key = "a5".repeat(32);
        super::clear_same_run_target_secret_sources(
            &mut reference,
            &mut password,
            &mut keyring_password,
            &mut master_key,
        );
        assert!(reference.is_none());
        assert!(password.is_empty());
        assert!(keyring_password.is_empty());
        assert!(master_key.is_empty());

        let mut dpapi_password = "password".to_owned();
        let mut nt_hash = "ab".repeat(16);
        let mut prekey = "cd".repeat(20);
        let mut machine_key = "ef".repeat(20);
        let mut user_key = "12".repeat(20);
        super::clear_dpapi_secret_sources(
            &mut dpapi_password,
            &mut nt_hash,
            &mut prekey,
            &mut machine_key,
            &mut user_key,
        );
        assert!(dpapi_password.is_empty());
        assert!(nt_hash.is_empty());
        assert!(prekey.is_empty());
        assert!(machine_key.is_empty());
        assert!(user_key.is_empty());
    }

    #[test]
    fn keychain_secret_candidates_are_exact_and_never_accept_plaintext() {
        let chromium = super::keychain_secret_candidate(&keychain_record("Chrome Safe Storage"))
            .expect("Chromium candidate");
        assert!(chromium.chromium_eligible && !chromium.electron_eligible);
        assert_eq!(
            super::keychain_secret_candidate_label(&chromium),
            "Chrome Safe Storage · researcher"
        );

        let electron = super::keychain_secret_candidate(&keychain_record("Slack Safe Storage"))
            .expect("Electron candidate");
        assert!(electron.electron_eligible && !electron.chromium_eligible);

        assert!(
            super::keychain_secret_candidate(&keychain_record("Chrome safe storage")).is_none()
        );
        let mut plaintext = keychain_record("Chrome Safe Storage");
        plaintext.details["attributes"]["secret"] = json!("must-not-enter-desktop-state");
        assert!(super::keychain_secret_candidate(&plaintext).is_none());
        let mut modern = keychain_record("Chrome Safe Storage");
        modern.provenance["locator"] = json!("table=genp;record=1");
        assert!(super::keychain_secret_candidate(&modern).is_none());
    }

    #[test]
    fn electron_analysis_secrets_follow_api_bounds_and_platform_cleanup() {
        assert!(super::analysis_secret_text_valid("safe-storage"));
        assert!(super::analysis_secret_text_valid(&"x".repeat(1_024)));
        assert!(!super::analysis_secret_text_valid(&"x".repeat(1_025)));
        assert!(!super::analysis_secret_text_valid("unsafe\0secret"));
        assert!(super::analysis_master_key_valid(""));
        assert!(super::analysis_master_key_valid(&"a5".repeat(32)));
        assert!(!super::analysis_master_key_valid(&"a5".repeat(31)));
        assert!(!super::analysis_master_key_valid(&format!(
            "{}g",
            "a".repeat(63)
        )));
        assert!(super::analysis_onedrive_key_valid(""));
        assert!(super::analysis_onedrive_key_valid(&"a5".repeat(16)));
        assert!(super::analysis_onedrive_key_valid(&"a5".repeat(32)));
        assert!(!super::analysis_onedrive_key_valid(&"a5".repeat(24)));
        assert!(!super::analysis_onedrive_key_valid(&format!(
            "{}z",
            "a".repeat(31)
        )));

        let mut password = "password-sentinel".to_owned();
        let mut key = "a5".repeat(32);
        super::clear_inapplicable_platform_secret("windows", &mut password, &mut key);
        assert!(password.is_empty());
        assert_eq!(key.len(), 64);
        password.push_str("password-sentinel");
        super::clear_inapplicable_platform_secret("macos", &mut password, &mut key);
        assert_eq!(password, "password-sentinel");
        assert!(key.is_empty());
    }

    #[test]
    fn electron_analysis_request_is_opt_in_and_consumes_only_selected_secrets() {
        let mut password = "safe-storage-sentinel".to_owned();
        let mut key = "a5".repeat(32);
        let options =
            super::take_electron_analysis_options(true, true, "auto", &mut password, &mut key);
        assert_eq!(
            options.0.as_ref().unwrap().expose(),
            "safe-storage-sentinel"
        );
        assert_eq!(options.1.as_ref().unwrap().expose(), "a5".repeat(32));
        assert_eq!(options.2, Some(true));
        assert_eq!(options.3.as_deref(), Some("auto"));
        assert!(password.is_empty() && key.is_empty());

        password.push_str("must-clear");
        key.push_str("must-clear");
        let disabled =
            super::take_electron_analysis_options(true, false, "windows", &mut password, &mut key);
        assert!(disabled.0.is_none() && disabled.1.is_none());
        assert_eq!(disabled.2, Some(false));
        assert!(disabled.3.is_none());
        assert!(password.is_empty() && key.is_empty());

        password.push_str("must-clear");
        key.push_str("must-clear");
        let absent =
            super::take_electron_analysis_options(false, true, "linux", &mut password, &mut key);
        assert!(absent.0.is_none() && absent.1.is_none());
        assert!(absent.2.is_none() && absent.3.is_none());
        assert!(password.is_empty() && key.is_empty());

        password.push_str("must-not-reach-windows");
        key.push_str(&"a5".repeat(32));
        let windows =
            super::take_electron_analysis_options(true, true, "windows", &mut password, &mut key);
        assert!(windows.0.is_none());
        assert_eq!(windows.1.as_ref().unwrap().expose(), "a5".repeat(32));
        assert!(password.is_empty() && key.is_empty());
    }

    #[test]
    fn pending_pages_never_report_the_previous_row_count() {
        assert_eq!(super::page_caption(4, 100, true), "Loading page 4…");
        assert_eq!(super::page_caption(4, 20, false), "Page 4 · 20 rows");
        assert_eq!(super::page_caption(3, 20, true), "Loading page 3…");
        assert_eq!(super::page_caption(1, 1, false), "Page 1 · 1 row");
    }

    #[test]
    fn zoom_reset_releases_clamped_inspector_but_keeps_manual_height() {
        use egui::containers::panel::PanelState;
        egui::__run_test_ui(|ui| {
            for (height, keep) in [(100., true), (163., false)] {
                let salt = egui::Id::unique(("test-inspector", keep));
                let id = ui.make_persistent_id(salt);
                super::restore_inspector_on_growth(ui, salt, 163.);
                let outer_rect =
                    egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(500., height));
                ui.data_mut(|data| data.insert_persisted(id, PanelState { outer_rect }));
                super::restore_inspector_on_growth(ui, salt, 198.);
                assert_eq!(PanelState::load(ui.ctx(), id).is_some(), keep);
            }
        });
    }

    #[test]
    fn quick_search_pages_keep_independent_cursor_history() {
        let mut files = super::SearchPages::default();
        let mut artifacts = super::SearchPages::default();
        files.step(Some("file-101".into()));
        artifacts.step(Some("artifact-101".into()));
        files.step(Some("file-201".into()));
        assert_eq!(files.history.len(), 2);
        files.step(None);
        assert_eq!(files.cursor.as_deref(), Some("file-101"));
        files.step(None);
        assert!(files.cursor.is_none() && files.history.is_empty());
        assert_eq!(artifacts.cursor.as_deref(), Some("artifact-101"));
        assert_eq!(artifacts.history.0.as_slice(), &[None]);
    }

    #[test]
    fn quick_search_matches_the_modifier_at_key_press_only() {
        let mut input = egui::InputState::default();
        let press = |modifiers| egui::Event::Key {
            key: egui::Key::K,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        input.events.push(press(egui::Modifiers::COMMAND));
        input
            .events
            .push(egui::Event::ModifiersChanged(egui::Modifiers::NONE));
        assert!(super::consume_quick_search(&mut input));
        assert!(!super::consume_quick_search(&mut input));
        input.events.push(press(egui::Modifiers::NONE));
        input.modifiers = egui::Modifiers::COMMAND;
        assert!(!super::consume_quick_search(&mut input));
        assert!(input.key_pressed(egui::Key::K));
    }

    #[test]
    fn zoomed_explorer_keeps_room_for_results() {
        for width in [800. / 2., 800. / 1.6, 570.] {
            assert!(super::single_pane(width));
        }
        for width in [571., 800. / 1.4, 800. / 1.2, 800., 1024., 1350.] {
            assert!(!super::single_pane(width));
            let limit = super::explorer_width_limit(width);
            assert!((175.0..=440.0).contains(&limit));
            assert!(width - limit >= 396.);
        }
        assert_eq!(super::explorer_width_limit(1350.), 440.);
    }

    #[test]
    fn file_labels_distinguish_missing_and_blank_without_trimming() {
        assert_eq!(super::display_file_name(""), "(unnamed)");
        assert_eq!(super::display_file_name(" \t\n"), "(whitespace only)");
        assert_eq!(super::display_file_name(" file "), " file ");
    }

    #[test]
    fn navigation_reveals_loaded_selections_once_per_table() {
        egui::__run_test_ui(|ui| {
            let reveal = super::Desktop::reveal_row;
            assert_eq!(reveal(ui, "files", None), None);
            assert_eq!(reveal(ui, "files", Some(("selected", 18))), Some(18));
            assert_eq!(reveal(ui, "files", Some(("selected", 18))), None);
            assert_eq!(reveal(ui, "artifacts", Some(("selected", 18))), Some(18));
            assert_eq!(reveal(ui, "files", Some(("selected", 9))), Some(9));
            assert_eq!(reveal(ui, "files", None), None);
            assert_eq!(reveal(ui, "files", Some(("selected", 9))), Some(9));
        });
    }

    #[test]
    fn long_messages_leave_dismiss_and_workbench_visible() {
        let ctx = egui::Context::default();
        let text = format!("{}\n{}", "long-path/".repeat(130), "details\n".repeat(50));
        let frame = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800., 520.));
        for _ in 0..2 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(frame),
                    ..Default::default()
                },
                |ui| {
                    let start = ui.available_height();
                    for id in ["error", "notice"] {
                        let button = super::message_bar(ui, id, &text, egui::Color32::WHITE);
                        assert!(frame.contains_rect(button.rect));
                        assert!(button.rect.width() > 40.);
                        assert!(button.rect.right() > 750.);
                    }
                    assert!(start - ui.available_height() < 145.);
                },
            );
            out.textures_delta.clear();
        }
    }

    #[test]
    fn result_labels_preserve_large_counts_and_singular_nouns() {
        assert_eq!(
            super::count_label(u64::MAX, "entry"),
            "18,446,744,073,709,551,615 entries"
        );
        assert_eq!(super::count_label(0, "row"), "0 rows");
        assert_eq!(super::count_label(1, "indexed file"), "1 indexed file");
        assert_eq!(super::count_label(1, "indexed entry"), "1 indexed entry");
        assert_eq!(super::count_label(2, "indexed entry"), "2 indexed entries");
        assert_eq!(super::count_label(1_562_083, "result"), "1,562,083 results");
        assert_eq!(super::grouped_count(u64::MAX), "18,446,744,073,709,551,615");
        assert_eq!(super::branch_caption("Type", 0), "Type  ·  0");
        assert_eq!(
            super::branch_caption("λ  ·  山", 1000),
            "λ  ·  山  ·  1,000"
        );
        assert_eq!(super::grouped_label(0, " B"), "0 B");
        assert_eq!(super::grouped_label(1000, " bytes"), "1,000 bytes");
        assert_eq!(
            super::grouped_label(u64::MAX, " B"),
            "18,446,744,073,709,551,615 B"
        );
    }

    #[test]
    fn app_window_icon_decodes_rgba_pixels() {
        let icon = super::app_window_icon().expect("bundled window icon must decode");
        assert_eq!(icon.width, 256);
        assert_eq!(icon.height, 256);
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
    }

    #[test]
    fn vmdk_routing_matches_only_the_final_extension() {
        for path in [
            "guest.vmdk",
            " /case/Disk 01.VmDk ",
            r"C:\case\disk-flat.VMDK",
        ] {
            assert!(super::Desktop::is_vmdk(path));
        }
        for path in ["", "guest.vmdk.bak", "guest.vmdk/file", "disk.img", "case"] {
            assert!(!super::Desktop::is_vmdk(path));
        }
    }

    #[test]
    fn vmdk_drop_accepts_exactly_one_absolute_image_path_without_reading_it() {
        use std::path::Path;
        let logical = std::env::temp_dir().join("sample.Ad1");
        assert!(super::Desktop::dropped_vmdk([logical.as_path()].into_iter()).is_ok());
        let zipped = std::env::temp_dir().join("sample.ZIP");
        assert!(super::Desktop::dropped_vmdk([zipped.as_path()].into_iter()).is_ok());
        let image = std::env::temp_dir().join("sample image.VMDK");
        let path = image.as_path();
        assert_eq!(
            super::Desktop::dropped_vmdk([path].into_iter()).unwrap(),
            image.to_str().unwrap()
        );
        assert!(super::Desktop::dropped_vmdk([path, path].into_iter()).is_err());
        assert!(super::Desktop::dropped_vmdk([Path::new("relative.vmdk")].into_iter()).is_err());
        assert!(
            super::Desktop::dropped_vmdk([image.with_extension("txt").as_path()].into_iter())
                .is_err()
        );
    }

    use super::web_artifact_tree_view::{BrowserRoute, BrowserSelection};
    use super::{
        ArtifactTypeSelection, BrowserArtifactScope, BrowserFileScope, DeletionTarget,
        HEX_WINDOW_BYTES, HexSearchIdentity, InspectorTab, PreviewRequest, ResultsTab,
        TEXT_WINDOW_BYTES, apply_browser_artifact_scope, apply_browser_file_scope,
        bounded_inspector_window, current_browser_route, current_hex_search,
        current_preferences_load, current_preview, deleted_navigation_page_matches,
        facet_navigation_query, hex_dump, hex_row, inspector_window_bytes,
        linked_artifact_source_label, linked_artifacts_on_page, match_page_offset,
        missing_release_catalog, next_content_offset,
        packaged_technique_root, preview_metadata_matches, preview_preflight,
        preview_preflight_for_file, read_bounded_package, safe_preview, same_source_catalog,
        use_packaged_catalog, write_new_package,
    };
    use martyrdom_api::{
        Config,
        models::{ArtifactQuery, ArtifactRecord, DataSourceRecord, FileQuery, Page},
    };
    use serde_json::json;

    #[test]
    fn contextual_artifact_rows_and_automatic_favicon() {
        use super::{artifact_display::cells, egui, favicon_view};
        let mut row = geo_fixture("fixture");
        row.artifact_type = "document.metadata".into();
        row.title = row.artifact_type.clone();
        row.details = json!({"attributes":{"metadata":{"title":"Guide","author":"A"}}});
        assert_eq!(&cells(&row, false)[..3], &["Guide", "A", "location.json"]);
        row.artifact_type = "os.installed_application".into();
        row.details = json!({"attributes":{"name":"App","version":"2","publisher":"Example"}});
        assert_eq!(&cells(&row, false)[..3], &["App", "2", "Example"]);
        row.artifact_type = "os.shell_history".into();
        row.details = json!({"attributes":{"command":"pwd","shell":"bash","user_profile":"alice"}});
        assert_eq!(&cells(&row, false)[..3], &["bash", "alice", "pwd"]);
        row.artifact_type = "web.favicon".into();
        row.details = json!({"attributes":{"icon_url":"https://example.invalid/icon","browser":"Firefox","profile":"Default"}});
        assert_eq!(cells(&row, true)[1], "https://example.invalid/icon");
        egui::__run_test_ui(|ui| {
            let mut view = favicon_view::View::default();
            let ticket = view.thumbnail(ui, &row).unwrap();
            assert!(view.thumbnail(ui, &row).is_none());
            view.finish(
                ui.ctx(),
                ticket,
                Ok(egui::ColorImage::filled([16, 16], egui::Color32::RED)),
            );
            assert!(view.show(ui, &row).is_none());
            view.clear();
            assert!(view.show(ui, &row).is_some());
            assert!(view.show(ui, &row).is_none());
        });
    }

    fn geo_fixture(id: &str) -> ArtifactRecord {
        ArtifactRecord {
            id: id.into(),
            case_id: "case-a".into(),
            data_source_id: "source-a".into(),
            file_id: None,
            artifact_type: "geo.location".into(),
            title: "Location".into(),
            value: String::new(),
            source: "/evidence/location.json".into(),
            timestamp: Some("2025-03-01T10:30:00Z".into()),
            domain: None,
            details: json!({"attributes": {"latitude": 1, "longitude": 2}}),
            parser_id: "test.parser".into(),
            parser_version: "1".into(),
            provenance: json!({}),
        }
    }

    fn geo_request(target: &ArtifactRecord) -> super::GeoNavigateRequest {
        super::GeoNavigateRequest {
            generation: 7,
            selection: super::GeoSelection {
                case_id: "case-a".into(),
                source_id: "source-a".into(),
                artifact_id: target.id.clone(),
            },
            point: super::GeoPoint::from_artifact(target).unwrap(),
            catalog: vec![],
        }
    }

    #[test]
    fn exact_geo_navigation_scans_scoped_pages_and_preserves_selected_page_cursor() {
        let target = geo_fixture("target");
        let request = geo_request(&target);
        let mut calls = 0;
        let found = super::locate_geo_artifact(&request, |query| {
            calls += 1;
            assert_eq!(query.data_source_id.as_deref(), Some("source-a"));
            assert_eq!(query.artifact_type.as_deref(), Some("geo.location"));
            assert_eq!(query.sort_direction.as_deref(), Some("asc"));
            assert_eq!(query.page, Some(calls));
            assert_eq!(
                query.cursor.as_deref(),
                if calls == 1 { None } else { Some("second") }
            );
            let items = if calls == 1 {
                (0..100)
                    .map(|n| geo_fixture(&format!("fixture-{n}")))
                    .collect()
            } else {
                vec![target.clone()]
            };
            Ok(Page {
                items,
                total: 101,
                page: calls,
                page_size: 100,
                next_cursor: (calls == 1).then(|| "second".into()),
                previous_cursor: None,
                as_of_watermark: 11,
            })
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(found.cursor.as_deref(), Some("second"));
        assert_eq!(found.history, vec![None]);
        assert_eq!(found.page.items[0].id, "target");
    }

    #[test]
    fn exact_geo_navigation_rejects_stale_snapshot_and_missing_id() {
        let target = geo_fixture("target");
        let request = geo_request(&target);
        for changed in [true, false] {
            let mut calls = 0;
            let outcome = super::locate_geo_artifact(&request, |query| {
                calls += 1;
                let items = if calls == 1 {
                    (0..100)
                        .map(|n| geo_fixture(&format!("fixture-{n}")))
                        .collect()
                } else if changed {
                    let mut stale = target.clone();
                    stale.details = json!({"attributes": {"latitude": 3, "longitude": 4}});
                    vec![stale]
                } else {
                    vec![geo_fixture("another")]
                };
                Ok(Page {
                    items,
                    total: 101,
                    page: query.page.unwrap(),
                    page_size: 100,
                    next_cursor: (calls == 1).then(|| "second".into()),
                    previous_cursor: None,
                    as_of_watermark: 11,
                })
            });
            assert!(outcome.is_err());
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn exact_geo_navigation_stops_at_5000_and_rejects_repeated_cursor() {
        let request = geo_request(&geo_fixture("missing"));
        let mut calls = 0_u64;
        let outcome = super::locate_geo_artifact(&request, |query| {
            calls += 1;
            assert_eq!(query.page, Some(calls));
            Ok(Page {
                items: (0..100)
                    .map(|n| geo_fixture(&format!("{calls}-{n}")))
                    .collect(),
                total: 5100,
                page: calls,
                page_size: 100,
                next_cursor: Some(format!("next-{calls}")),
                previous_cursor: None,
                as_of_watermark: 11,
            })
        });
        assert!(outcome.is_err());
        assert_eq!(calls, 50);
        let mut calls = 0_u64;
        let outcome = super::locate_geo_artifact(&request, |query| {
            calls += 1;
            Ok(Page {
                items: (0..100)
                    .map(|n| geo_fixture(&format!("{calls}-{n}")))
                    .collect(),
                total: 300,
                page: query.page.unwrap(),
                page_size: 100,
                next_cursor: Some("same-cursor".into()),
                previous_cursor: None,
                as_of_watermark: 11,
            })
        });
        assert!(outcome.is_err());
        assert_eq!(calls, 2);
    }

    fn catalog_fixture() -> DataSourceRecord {
        DataSourceRecord {
            id: "source-a".into(),
            case_id: "case-a".into(),
            name: "fixture".into(),
            path: String::new(),
            canonical_path: String::new(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 0,
            artifact_count: 1,
            technique_ids: vec![],
            error: None,
            created_at: "old".into(),
            updated_at: "v1".into(),
        }
    }

    #[test]
    fn folder_retention_matches_revision_scan_across_thresholds() {
        for n in [31, 32] {
            let previous: Vec<_> = (0..n)
                .map(|i| DataSourceRecord {
                    id: i.to_string(),
                    ..catalog_fixture()
                })
                .collect();
            let mut current = previous.clone();
            current[0].status = "running".into();
            current[1].file_count += 1;
            current[2].artifact_count += 1;
            current[3].id = "missing".into();
            current.push(previous[1].clone());
            current.reverse();
            for count in [127, 128] {
                for span in [1, 4] {
                    let mut folders: super::HashMap<_, _> = (0..count)
                        .map(|i| {
                            let key = ((i % span).to_string(), Some(i.to_string()));
                            (key, super::SourceExplorer::new("case-a"))
                        })
                        .collect();
                    super::retain_current_folders(&mut folders, &previous, &previous);
                    assert_eq!(folders.len(), count);
                    super::retain_current_folders(&mut folders, &previous, &current);
                    for i in 0..count {
                        let key = ((i % span).to_string(), Some(i.to_string()));
                        assert_eq!(folders.contains_key(&key), matches!(i % span, 1 | 2));
                    }
                }
            }
        }
    }

    #[test]
    fn quick_search_sources_keep_case_and_first_match() {
        let mut foreign = catalog_fixture();
        foreign.case_id = "other".into();
        foreign.name = "wrong".into();
        let mut duplicate = catalog_fixture();
        duplicate.name = "later".into();
        let mut empty = catalog_fixture();
        empty.id = "empty".into();
        empty.name.clear();
        let sources = [foreign, catalog_fixture(), duplicate, empty];
        let mut lookup = super::quick_sources(&sources, Some("case-a"));
        for _ in 0..2 {
            assert_eq!(lookup("source-a"), Some("fixture"));
            assert_eq!(lookup("source-a"), Some("fixture"));
            assert_eq!(lookup("missing"), None);
            assert_eq!(lookup("empty"), Some(""));
        }
        assert_eq!(super::quick_sources(&sources, None)("source-a"), None);
    }

    #[test]
    fn geo_catalog_fences_reused_source_ids_and_revision_changes() {
        let mut source = catalog_fixture();
        let original = source.clone();
        let mut other = source.clone();
        other.id = "source-b".into();
        let pair = [original.clone(), other.clone()];
        assert!(!super::source_identities_changed(
            &pair,
            &[other, original.clone()]
        ));
        assert!(super::source_identities_changed(
            &pair,
            &[original.clone(), original.clone()]
        ));
        assert!(super::source_identities_changed(
            &pair,
            std::slice::from_ref(&original)
        ));
        let catalog = super::geo_source_catalog(&pair, "case-a");
        let matches =
            |rows: &[DataSourceRecord]| super::geo_catalog_matches(&catalog, rows, "case-a");
        let mut foreign = original.clone();
        foreign.case_id = "case-b".into();
        assert!(matches(&[pair[1].clone(), foreign, original.clone()]));
        assert!(!matches(&pair[..1]));
        assert!(!matches(&[original.clone(), original.clone()]));
        let mut changed = pair.clone();
        changed[0].artifact_count += 1;
        assert!(!matches(&changed));
        changed[0] = original.clone();
        changed[1].status = "running".into();
        assert!(!matches(&changed));
        let previous = super::geo_source_catalog(&[source.clone()], "case-a");
        source.updated_at = "v2".into();
        assert!(!super::source_identities_changed(
            &pair[..1],
            std::slice::from_ref(&source)
        ));
        assert_ne!(
            previous,
            super::geo_source_catalog(&[source.clone()], "case-a")
        );
        source.updated_at = "v1".into();
        source.created_at = "replacement".into();
        assert!(super::source_identities_changed(
            &pair[..1],
            std::slice::from_ref(&source)
        ));
        assert_ne!(previous, super::geo_source_catalog(&[source], "case-a"));
    }

    #[test]
    fn browser_query_filters_persist_across_refresh_sort_and_opaque_cursor_but_not_source_switch() {
        let file_scope = BrowserFileScope {
            source_id: "source-a".into(),
            profile_path: "User Data/Default".into(),
            web_category: "history".into(),
        };
        for (cursor, order) in [(None, "asc"), (Some("opaque-page-two".into()), "desc")] {
            let mut query = FileQuery {
                data_source_id: Some("source-a".into()),
                cursor: cursor.clone(),
                sort_by: Some("name".into()),
                sort_direction: Some(order.into()),
                ..Default::default()
            };
            apply_browser_file_scope(&mut query, Some(&file_scope));
            assert_eq!(query.data_source_id.as_deref(), Some("source-a"));
            assert_eq!(query.path_prefix.as_deref(), Some("User Data/Default"));
            assert_eq!(query.web_category.as_deref(), Some("history"));
            assert_eq!(query.kind.as_deref(), Some("file"));
            assert_eq!(query.cursor, cursor);
            assert_eq!(query.sort_direction.as_deref(), Some(order));
        }
        let artifact_scope = BrowserArtifactScope {
            source_id: "source-a".into(),
            profile_path: "User Data/Default".into(),
        };
        for cursor in [None, Some("opaque-artifact-page".into())] {
            let mut query = ArtifactQuery {
                data_source_id: Some("source-a".into()),
                artifact_type: Some("web.history".into()),
                cursor: cursor.clone(),
                sort_by: Some("timestamp".into()),
                sort_direction: Some("desc".into()),
                ..Default::default()
            };
            apply_browser_artifact_scope(&mut query, Some(&artifact_scope));
            assert_eq!(query.profile_path.as_deref(), Some("User Data/Default"));
            assert_eq!(query.artifact_type.as_deref(), Some("web.history"));
            assert_eq!(query.cursor, cursor);
            assert_eq!(query.sort_direction.as_deref(), Some("desc"));
        }
        let mut all_files = FileQuery::default();
        let mut all_artifacts = ArtifactQuery::default();
        apply_browser_file_scope(&mut all_files, Some(&file_scope));
        apply_browser_artifact_scope(&mut all_artifacts, Some(&artifact_scope));
        assert_eq!(all_files.data_source_id.as_deref(), Some("source-a"));
        assert_eq!(all_artifacts.data_source_id.as_deref(), Some("source-a"));
        let mut switched_file = FileQuery {
            data_source_id: Some("source-b".into()),
            ..Default::default()
        };
        apply_browser_file_scope(&mut switched_file, Some(&file_scope));
        assert!(switched_file.path_prefix.is_none() && switched_file.web_category.is_none());
        let mut switched_artifact = ArtifactQuery {
            data_source_id: Some("source-b".into()),
            ..Default::default()
        };
        apply_browser_artifact_scope(&mut switched_artifact, Some(&artifact_scope));
        assert!(switched_artifact.profile_path.is_none());
    }

    #[test]
    fn browser_navigation_is_fenced_to_current_verified_case_and_source() {
        let source = DataSourceRecord {
            id: "source-a".into(),
            case_id: "case-a".into(),
            name: "Browser fixture".into(),
            path: String::new(),
            canonical_path: String::new(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 2,
            artifact_count: 3,
            technique_ids: Vec::new(),
            error: None,
            created_at: String::new(),
            updated_at: String::new(),
        };
        let selection = BrowserSelection {
            case_id: "case-a".into(),
            source_id: "source-a".into(),
            profile_id: "profile-a".into(),
            category_id: "history".into(),
            route: BrowserRoute::Artifacts(ArtifactQuery {
                data_source_id: Some("source-a".into()),
                profile_path: Some("User Data/Default".into()),
                artifact_type: Some("web.history".into()),
                ..Default::default()
            }),
        };
        assert!(
            current_browser_route(&selection, Some("case-a"), None, true, &[source.clone()])
                .is_some()
        );
        assert!(
            current_browser_route(
                &selection,
                Some("case-a"),
                Some("source-a"),
                true,
                &[source.clone()]
            )
            .is_some()
        );
        assert!(
            current_browser_route(&selection, Some("case-b"), None, true, &[source.clone()])
                .is_none()
        );
        assert!(
            current_browser_route(&selection, Some("case-a"), None, false, &[source.clone()])
                .is_none()
        );
        assert!(
            current_browser_route(
                &selection,
                Some("case-a"),
                Some("source-b"),
                true,
                &[source.clone()]
            )
            .is_none()
        );
        let mut tampered = selection.clone();
        if let BrowserRoute::Artifacts(query) = &mut tampered.route {
            query.data_source_id = Some("source-b".into());
        }
        assert!(current_browser_route(&tampered, Some("case-a"), None, true, &[source]).is_none());
    }

    use martyrdom_api::models::{CaseRecord, FileRecord, HealthCapabilities};

    #[test]
    fn deleted_navigation_requires_verified_catalog_and_matching_bounded_page() {
        use super::deleted_files_view::DeletedFilesView;
        let source = |id: &str| DataSourceRecord {
            id: id.into(),
            case_id: "case-a".into(),
            name: id.into(),
            path: String::new(),
            canonical_path: String::new(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: "created".into(),
            updated_at: "revision".into(),
        };
        let sources = vec![source("source-1"), source("source-2")];
        let mut view = DeletedFilesView::new();
        let request = view
            .select_scope("case-a", None, &["source-1".into(), "source-2".into()])
            .unwrap();
        let file = FileRecord {
            id: "deleted-id".into(),
            case_id: "case-a".into(),
            data_source_id: "source-2".into(),
            parent_id: None,
            name: "file".into(),
            path: "/file".into(),
            extension: String::new(),
            mime_type: "application/octet-stream".into(),
            acquisition_mime_type: "application/octet-stream".into(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: Some(10),
            modified_at: None,
            created_at: None,
            accessed_at: None,
            hash: None,
            kind: "file".into(),
            allocation: "deleted".into(),
            artifact_count: 0,
            tags: vec![],
            owner: None,
            permissions: None,
            preview_text: None,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: vec![],
        };
        let page = Page {
            items: vec![file],
            total: 1,
            page: 1,
            page_size: 50,
            next_cursor: None,
            previous_cursor: None,
            as_of_watermark: 1,
        };
        assert!(view.apply_page(&request, page.clone()));
        let intent = view.open_in_files("deleted-id").unwrap();
        assert!(same_source_catalog(&request.source_ids, &sources, "case-a"));
        assert!(deleted_navigation_page_matches(
            &intent,
            &page,
            Some("case-a"),
            None,
            true,
            &sources
        ));
        assert_eq!(
            intent.query().data_source_id,
            None,
            "do not widen a case-wide cursor"
        );
        assert!(!deleted_navigation_page_matches(
            &intent,
            &page,
            Some("case-b"),
            None,
            true,
            &sources
        ));
        assert!(!deleted_navigation_page_matches(
            &intent,
            &page,
            Some("case-a"),
            Some("source-2"),
            true,
            &sources
        ));
        assert!(!deleted_navigation_page_matches(
            &intent,
            &page,
            Some("case-a"),
            None,
            false,
            &sources
        ));
        assert!(!deleted_navigation_page_matches(
            &intent,
            &page,
            Some("case-a"),
            None,
            true,
            &[source("source-1")]
        ));
        let mut changed_page = page.clone();
        changed_page.page_size = 100;
        assert!(!deleted_navigation_page_matches(
            &intent,
            &changed_page,
            Some("case-a"),
            None,
            true,
            &sources
        ));
        changed_page = page.clone();
        changed_page.items[0].allocation = "allocated".into();
        assert!(!deleted_navigation_page_matches(
            &intent,
            &changed_page,
            Some("case-a"),
            None,
            true,
            &sources
        ));
        changed_page.items[0].allocation = "deleted".into();
        changed_page.items[0].data_source_id = "source-1".into();
        assert!(!deleted_navigation_page_matches(
            &intent,
            &changed_page,
            Some("case-a"),
            None,
            true,
            &sources
        ));
    }

    #[test]
    fn stale_preference_load_cannot_restore_after_case_switch_or_deletion() {
        assert!(current_preferences_load(
            Some("case-a"),
            4,
            true,
            "case-a",
            4
        ));
        assert!(!current_preferences_load(
            Some("case-b"),
            4,
            true,
            "case-a",
            4
        ));
        assert!(!current_preferences_load(
            Some("case-a"),
            5,
            true,
            "case-a",
            4
        ));
        assert!(!current_preferences_load(
            Some("case-a"),
            4,
            false,
            "case-a",
            4
        ));
        assert!(!current_preferences_load(None, 4, true, "case-a", 4));
    }

    #[test]
    fn facet_selection_routes_exact_type_only_with_current_case_and_source() {
        let selected = ArtifactTypeSelection {
            case_id: "case".into(),
            source_id: Some("source".into()),
            artifact_type: "browser.history".into(),
            watermark: 27,
        };
        let query = facet_navigation_query(&selected, Some("case"), Some("source")).unwrap();
        assert_eq!(query.artifact_type.as_deref(), Some("browser.history"));
        assert_eq!(query.data_source_id.as_deref(), Some("source"));
        assert_eq!(query.search, None);
        assert!(facet_navigation_query(&selected, Some("case"), None).is_none());
        assert!(facet_navigation_query(&selected, Some("other"), Some("source")).is_none());
        let case_wide = ArtifactTypeSelection {
            source_id: None,
            ..selected.clone()
        };
        assert!(facet_navigation_query(&case_wide, Some("case"), Some("source")).is_none());
        assert_eq!(
            facet_navigation_query(&case_wide, Some("case"), None)
                .unwrap()
                .artifact_type
                .as_deref(),
            Some("browser.history")
        );
    }

    #[test]
    fn preview_preflight_blocks_unsupported_oversized_unknown_and_clamped_ranges() {
        assert_eq!(
            preview_preflight("file", Some(5), "image/png", Some(5)),
            Ok(5)
        );
        assert_eq!(
            preview_preflight("file", Some(0), "text/html", Some(1)),
            Ok(0)
        );
        assert!(preview_preflight("directory", Some(5), "image/png", Some(5)).is_err());
        assert!(preview_preflight("file", None, "image/png", Some(5)).is_err());
        assert_eq!(
            preview_preflight("file", None, "text/html", Some(1024 * 1024)),
            Ok(1024 * 1024)
        );
        assert!(preview_preflight("file", None, "text/html", Some(1024 * 1024 - 1)).is_err());
        assert!(preview_preflight("file", Some(5), "application/x-sqlite3", Some(5)).is_err());
        assert!(
            preview_preflight(
                "file",
                Some(4 * 1024 * 1024 + 1),
                "image/png",
                Some(u64::MAX)
            )
            .is_err()
        );
        assert_eq!(
            preview_preflight("file", Some(1024 * 1024 + 1), "text/html", Some(u64::MAX)),
            Ok(1024 * 1024)
        );
        assert_eq!(
            preview_preflight(
                "file",
                Some(u64::MAX),
                "application/xhtml+xml",
                Some(1024 * 1024)
            ),
            Ok(1024 * 1024)
        );
        assert!(
            preview_preflight("file", Some(u64::MAX), "text/html", Some(1024 * 1024 - 1)).is_err()
        );
        assert!(preview_preflight("file", Some(5), "image/png", Some(4)).is_err());
        assert!(preview_preflight("file", Some(5), "image/png", None).is_err());
        assert!(preview_preflight("file", Some(0), "image/png", Some(10)).is_err());
    }

    #[test]
    fn media_preflight_requires_complete_bounded_regular_files() {
        let max = super::media_playback::MAX_BYTES;
        assert_eq!(
            preview_preflight("file", Some(max), "video/mp4", Some(max)),
            Ok(max)
        );
        assert!(preview_preflight("directory", Some(max), "audio/mpeg", Some(max)).is_err());
        assert!(preview_preflight("file", Some(max + 1), "audio/mpeg", Some(max + 1)).is_err());
        assert!(preview_preflight("file", Some(max), "audio/mpeg", Some(max - 1)).is_err());
        assert!(preview_preflight("file", None, "audio/mpeg", Some(max)).is_err());
        assert!(preview_preflight("file", Some(0), "audio/mpeg", Some(max)).is_err());
        assert_eq!(
            preview_preflight_for_file("file", Some(42), "text/plain", "video.webm", Some(max)),
            Ok(42)
        );
        assert!(
            preview_preflight_for_file(
                "file",
                Some(42),
                "application/pdf",
                "video.webm",
                Some(max)
            )
            .is_err()
        );
    }

    #[test]
    fn preview_generic_mime_fallback_is_name_bound_and_still_size_bounded() {
        assert_eq!(
            preview_preflight_for_file(
                "file",
                Some(42),
                "application/octet-stream",
                "evidence.PNG",
                Some(42),
            ),
            Ok(42)
        );
        assert!(
            preview_preflight_for_file(
                "file",
                Some(42),
                "application/pdf",
                "evidence.PNG",
                Some(42),
            )
            .is_err()
        );
        assert_eq!(
            preview_preflight_for_file(
                "file",
                None,
                "text/plain",
                "evidence.html",
                Some(safe_preview::MAX_HTML_BYTES),
            ),
            Ok(safe_preview::MAX_HTML_BYTES)
        );
        assert!(
            preview_preflight_for_file(
                "file",
                Some(safe_preview::MAX_IMAGE_BYTES + 1),
                "application/octet-stream",
                "evidence.PNG",
                Some(u64::MAX),
            )
            .is_err()
        );
    }

    #[test]
    fn preview_preserves_original_html_size_across_bounded_reads() {
        let original_size = safe_preview::MAX_HTML_BYTES + 123;
        let request = PreviewRequest {
            case_id: "case".into(),
            file_id: "file".into(),
            generation: 1,
            indexed_size: Some(original_size),
            mime: "text/html".into(),
            name: "page.html".into(),
            kind: "file".into(),
            inspector_tab: InspectorTab::Preview,
        };
        assert_eq!(
            preview_preflight(
                "file",
                request.indexed_size,
                &request.mime,
                Some(original_size)
            ),
            Ok(safe_preview::MAX_HTML_BYTES)
        );
        assert!(preview_metadata_matches(
            &request,
            Some(original_size),
            "text/html",
            "file"
        ));
        assert!(!preview_metadata_matches(
            &request,
            Some(safe_preview::MAX_HTML_BYTES),
            "text/html",
            "file"
        ));
        let unknown = PreviewRequest {
            indexed_size: None,
            ..request
        };
        assert!(preview_metadata_matches(
            &unknown,
            None,
            "text/html",
            "file"
        ));
        assert!(!preview_metadata_matches(
            &unknown,
            Some(original_size),
            "text/html",
            "file"
        ));
    }

    #[test]
    fn preview_generation_rejects_case_file_and_tab_aba() {
        let request = PreviewRequest {
            case_id: "case-a".into(),
            file_id: "file-a".into(),
            generation: 7,
            indexed_size: Some(42),
            mime: "image/png".into(),
            name: "picture.png".into(),
            kind: "file".into(),
            inspector_tab: InspectorTab::Preview,
        };
        let current = |generation, case, file, results, inspector| {
            current_preview(&request, generation, case, file, results, inspector)
        };
        assert!(current(
            7,
            Some("case-a"),
            Some("file-a"),
            ResultsTab::Files,
            InspectorTab::Preview
        ));
        assert!(!current(
            8,
            Some("case-a"),
            Some("file-a"),
            ResultsTab::Files,
            InspectorTab::Preview
        ));
        assert!(!current(
            7,
            Some("case-b"),
            Some("file-a"),
            ResultsTab::Files,
            InspectorTab::Preview
        ));
        assert!(!current(
            7,
            Some("case-a"),
            Some("file-b"),
            ResultsTab::Files,
            InspectorTab::Preview
        ));
        assert!(current(
            7,
            Some("case-a"),
            Some("file-a"),
            ResultsTab::Artifacts,
            InspectorTab::Preview
        ));
        assert!(!current(
            7,
            Some("case-a"),
            None,
            ResultsTab::Artifacts,
            InspectorTab::Preview
        ));
        assert!(!current(
            7,
            Some("case-a"),
            Some("file-a"),
            ResultsTab::Files,
            InspectorTab::Application
        ));
    }

    #[test]
    fn relocated_release_requires_an_installed_or_explicit_technique_catalog() {
        assert!(missing_release_catalog(true, false, false));
        assert!(!missing_release_catalog(false, false, false));
        assert!(!missing_release_catalog(true, true, false));
        assert!(!missing_release_catalog(true, false, true));
    }

    #[test]
    fn linked_artifacts_never_claim_more_than_the_loaded_page() {
        let make = |id: &str, file_id: Option<&str>| ArtifactRecord {
            id: id.into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: file_id.map(str::to_owned),
            artifact_type: "bookmark".into(),
            title: id.into(),
            value: String::new(),
            source: "fixture".into(),
            timestamp: None,
            domain: None,
            details: Default::default(),
            parser_id: String::new(),
            parser_version: String::new(),
            provenance: Default::default(),
        };
        let loaded_page = [
            make("one", Some("file-a")),
            make("other", Some("file-b")),
            make("none", None),
            make("two", Some("file-a")),
        ];
        let ids: Vec<_> = linked_artifacts_on_page(&loaded_page, "file-a")
            .map(|record| record.id.as_str())
            .collect();
        assert_eq!(ids, ["one", "two"]);
        assert_eq!(
            linked_artifacts_on_page(&loaded_page, "not-loaded").count(),
            0
        );
        // A page with no matching links is not evidence of an empty file-wide index.
    }

    #[test]
    fn linked_artifact_buttons_hide_sensitive_profile_paths() {
        let make = |kind: &str| ArtifactRecord {
            id: "fixture".into(), case_id: "case".into(), data_source_id: "source".into(),
            file_id: Some("file".into()), artifact_type: kind.into(), title: "title".into(),
            value: String::new(), source: "Users/private-user/AppData/Roaming/secret".into(),
            timestamp: None, domain: None, details: Default::default(),
            parser_id: String::new(), parser_version: String::new(),
            provenance: Default::default(),
        };
        for kind in ["app.filezilla_server_config", "cloud.onedrive_odl_record",
            "cloud.syncthing_configured_folder", "security.keepass2_recent_vault",
            "chat.telegram_log_lifecycle", "cloud.google_drive_sync_log_event",
            "cloud.megasync_log_level", "chat.mirc_log_session",
            "chat.cline_message_structure", "app.zoom_qos_observation",
            "chat.opencode_log_event"] {
            assert_eq!(linked_artifact_source_label(&make(kind)), "[source path hidden]", "{kind}");
        }
        let mut skype = make("chat.message");
        skype.parser_id = "org.martyrdom.chat.skype-classic".into();
        assert_eq!(linked_artifact_source_label(&skype), "[source path hidden]");
        assert_eq!(linked_artifact_source_label(&make("bookmark")),
            "Users/private-user/AppData/Roaming/secret");
    }

    #[test]
    fn opencode_log_link_hides_private_source_and_validates_header_clock() {
        let id = "org.martyrdom.chat.opencode-log";
        let mut row = ArtifactRecord {
            id: "PRIVATE-ID".into(), case_id: "case".into(), data_source_id: "source".into(),
            file_id: Some("file".into()), artifact_type: "chat.opencode_log_event".into(),
            title: "PRIVATE-PROMPT".into(), value: "PRIVATE-RAW".into(),
            source: "Users/PRIVATE-PROFILE/.local/share/opencode/log/opencode.log".into(),
            timestamp: Some("2026-07-06T21:08:22.134Z".into()), domain: None,
            parser_id: id.into(), parser_version: "0.1.0".into(),
            provenance: serde_json::json!({"parser":id, "techniqueId":id,
                "source":"opencode_v1_17_14_structured_log", "lineNumber":1, "byteOffset":0}),
            details: serde_json::json!({"category":"chat", "sensitivity":"private",
                "attributes":{"level":"INFO"}}),
        };
        assert_eq!(linked_artifact_source_label(&row), "[source path hidden]");
        assert!(!super::artifact_allows_source_navigation(&row));
        assert_eq!(super::artifact_header_time(&row), Some("2026-07-06T21:08:22.134Z"));
        row.timestamp = Some("PRIVATE-FORGED-TIME".into());
        assert_eq!(super::artifact_header_time(&row), None);
        row.timestamp = Some("2026-07-06T21:08:22.134Z".into());
        row.details["attributes"]["content"] = serde_json::json!("PRIVATE-PROMPT");
        assert_eq!(super::artifact_header_time(&row), None);
    }

    #[test]
    fn zoom_qos_link_hides_meeting_filename_and_cannot_open_source_or_infer_time() {
        let row = ArtifactRecord {
            id: "PRIVATE-ARTIFACT".into(), case_id: "case".into(),
            data_source_id: "source".into(), file_id: Some("file".into()),
            artifact_type: "app.zoom_qos_observation".into(),
            title: "PRIVATE-MEETING".into(), value: "PRIVATE-LOG".into(),
            source: "Users/PRIVATE-USER/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123456789_0.log".into(),
            timestamp: Some("PRIVATE-FORGED-UTC".into()), domain: None,
            details: Default::default(), parser_id: String::new(),
            parser_version: String::new(), provenance: Default::default(),
        };
        assert_eq!(linked_artifact_source_label(&row), "[source path hidden]");
        assert!(!super::artifact_allows_source_navigation(&row));
        assert_eq!(super::artifact_header_time(&row), None);
        let mut ordinary = row;
        ordinary.artifact_type = "bookmark".into();
        assert!(super::artifact_allows_source_navigation(&ordinary));
        assert_eq!(super::artifact_header_time(&ordinary), Some("PRIVATE-FORGED-UTC"));
    }

    #[test]
    fn cline_artifacts_do_not_navigate_to_verbatim_sources_or_show_forged_header_time() {
        let row = ArtifactRecord {
            id: "cline".into(), case_id: "case".into(), data_source_id: "source".into(),
            file_id: Some("file".into()), artifact_type: "chat.cline_message_structure".into(),
            title: String::new(), value: String::new(), source: "private/path".into(),
            timestamp: Some("FORGED_PRIVATE_TIME".into()), domain: None,
            details: Default::default(), parser_id: String::new(),
            parser_version: String::new(), provenance: Default::default(),
        };
        assert!(!super::artifact_allows_source_navigation(&row));
        assert_eq!(super::artifact_header_time(&row), None);
        let mut ordinary = row.clone();
        ordinary.artifact_type = "bookmark".into();
        assert!(super::artifact_allows_source_navigation(&ordinary));
        assert_eq!(super::artifact_header_time(&ordinary), Some("FORGED_PRIVATE_TIME"));
    }

    #[test]
    fn toolbar_case_name_preserves_separator_and_each_line_break() {
        use super::case_name;

        let mut case = CaseRecord {
            id: "case".into(),
            name: "Two\r\nlines λ".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            created_at: String::new(),
            updated_at: String::new(),
            status: "open".into(),
            data_source_count: 0,
        };
        assert_eq!(case_name(&case), "Two  lines λ");
        case.number = "N\n2".into();
        assert_eq!(case_name(&case), "Two  lines λ · N 2");
        case.name.clear();
        assert_eq!(case_name(&case), " · N 2");
    }

    #[test]
    fn deletion_confirmation_requires_current_case_source_name_and_capability() {
        let mut case = CaseRecord {
            id: "case-1".into(),
            name: "Exact Case".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            created_at: String::new(),
            updated_at: String::new(),
            status: "closed".into(),
            data_source_count: 1,
        };
        let mut source = DataSourceRecord {
            id: "source-1".into(),
            case_id: case.id.clone(),
            name: "Exact Source".into(),
            path: String::new(),
            canonical_path: String::new(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: String::new(),
            updated_at: String::new(),
        };
        let capable = HealthCapabilities {
            delete_cases: true,
            delete_data_sources: true,
        };
        let case_target = DeletionTarget::Case {
            case_id: case.id.clone(),
            name: case.name.clone(),
        };
        let source_target = DeletionTarget::Source {
            case_id: case.id.clone(),
            source_id: source.id.clone(),
            name: source.name.clone(),
        };
        assert!(case_target.is_current(
            &[case.clone()],
            &[source.clone()],
            Some("case-1"),
            &capable
        ));
        assert!(source_target.is_current(
            &[case.clone()],
            &[source.clone()],
            Some("case-1"),
            &capable
        ));
        assert!(!case_target.is_current(
            &[case.clone()],
            &[source.clone()],
            Some("other"),
            &capable
        ));
        assert!(!source_target.is_current(
            &[case.clone()],
            &[source.clone()],
            Some("other"),
            &capable
        ));
        assert!(!source_target.is_current(
            &[case.clone()],
            &[source.clone()],
            Some("case-1"),
            &HealthCapabilities::default()
        ));
        case.name = "Renamed Case".into();
        source.name = "Renamed Source".into();
        assert!(!case_target.is_current(
            &[case.clone()],
            &[source.clone()],
            Some("case-1"),
            &capable
        ));
        assert!(!source_target.is_current(
            &[case.clone()],
            &[source.clone()],
            Some("case-1"),
            &capable
        ));
        case.name.clear();
        source.name.clear();
        assert!(
            DeletionTarget::Case {
                case_id: case.id.clone(),
                name: case.id.clone()
            }
            .is_current(&[case.clone()], &[source.clone()], Some("case-1"), &capable)
        );
        assert!(
            DeletionTarget::Source {
                case_id: case.id.clone(),
                source_id: source.id.clone(),
                name: source.id.clone()
            }
            .is_current(&[case], &[source], Some("case-1"), &capable)
        );
    }

    #[test]
    fn byte_search_results_require_exact_generation_case_file_and_hex_tab() {
        let identity = HexSearchIdentity {
            generation: 17,
            case_id: "case-a".into(),
            file_id: "file-a".into(),
        };
        assert!(current_hex_search(
            &identity,
            17,
            Some("case-a"),
            Some("file-a"),
            ResultsTab::Files,
            InspectorTab::Hex
        ));
        assert!(current_hex_search(
            &identity,
            17,
            Some("case-a"),
            Some("file-a"),
            ResultsTab::Explorer,
            InspectorTab::Hex
        ));
        assert!(current_hex_search(
            &identity,
            17,
            Some("case-a"),
            Some("file-a"),
            ResultsTab::Artifacts,
            InspectorTab::Hex
        ));
        for (generation, case, file, tab, inspector) in [
            (
                18,
                Some("case-a"),
                Some("file-a"),
                ResultsTab::Files,
                InspectorTab::Hex,
            ),
            (
                17,
                Some("case-b"),
                Some("file-a"),
                ResultsTab::Files,
                InspectorTab::Hex,
            ),
            (
                17,
                Some("case-a"),
                Some("file-b"),
                ResultsTab::Files,
                InspectorTab::Hex,
            ),
            (
                17,
                None,
                Some("file-a"),
                ResultsTab::Files,
                InspectorTab::Hex,
            ),
            (
                17,
                Some("case-a"),
                None,
                ResultsTab::Files,
                InspectorTab::Hex,
            ),
            (
                17,
                Some("case-a"),
                None,
                ResultsTab::Artifacts,
                InspectorTab::Hex,
            ),
            (
                17,
                Some("case-a"),
                Some("file-a"),
                ResultsTab::Summary,
                InspectorTab::Hex,
            ),
            (
                17,
                Some("case-a"),
                Some("file-a"),
                ResultsTab::Files,
                InspectorTab::Text,
            ),
        ] {
            assert!(!current_hex_search(
                &identity, generation, case, file, tab, inspector
            ));
        }
    }

    #[test]
    fn small_native_range_caps_preserve_byte_offset_continuity() {
        assert_eq!(
            bounded_inspector_window(InspectorTab::Hex, Some(8)),
            Some(8)
        );
        assert_eq!(
            bounded_inspector_window(InspectorTab::Text, Some(3)),
            Some(3)
        );
        assert_eq!(bounded_inspector_window(InspectorTab::Hex, Some(0)), None);
        assert_eq!(bounded_inspector_window(InspectorTab::Hex, None), None);
        assert_eq!(
            bounded_inspector_window(InspectorTab::Hex, Some(100_000)),
            Some(HEX_WINDOW_BYTES)
        );
        // If an 8-byte request returns 3 bytes, the next read MUST start at 3.
        assert_eq!(next_content_offset(0, 3, 20), Some(3));
        assert_eq!(next_content_offset(3, 7, 20), Some(10));
        assert_eq!(next_content_offset(10, 10, 20), None);
        assert_eq!(next_content_offset(10, 0, 20), None);
        assert_eq!(next_content_offset(u64::MAX - 2, 3, u64::MAX), None);
    }

    #[test]
    fn matched_byte_window_keeps_cross_page_pattern_visible_when_cap_allows() {
        let near_edge = super::SearchMatch {
            start: 65_535,
            end: 65_538,
        };
        assert_eq!(
            match_page_offset(
                super::SearchMatch {
                    start: 100,
                    end: 102
                },
                HEX_WINDOW_BYTES
            ),
            0
        );
        assert_eq!(match_page_offset(near_edge, HEX_WINDOW_BYTES), 65_520);
        assert_eq!(match_page_offset(near_edge, 8), 65_535);
        assert_eq!(match_page_offset(near_edge, 0), near_edge.start);
        assert_eq!(
            match_page_offset(
                super::SearchMatch {
                    start: u64::MAX - 5,
                    end: u64::MAX - 1
                },
                8
            ),
            u64::MAX - 7
        );
    }

    #[test]
    fn inspector_uses_bounded_byte_windows_and_stable_hex_offsets() {
        assert_eq!(
            inspector_window_bytes(InspectorTab::Text),
            TEXT_WINDOW_BYTES
        );
        assert_eq!(inspector_window_bytes(InspectorTab::Hex), HEX_WINDOW_BYTES);
        assert_eq!(HEX_WINDOW_BYTES, 65_536);
        assert!(hex_row(&[0, 255], 0x10000).starts_with("0000000000010000  00 ff"));
    }

    #[test]
    fn packaged_catalog_follows_binary_not_build_checkout_or_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("installed bin").join("martyrdom");
        std::fs::create_dir_all(executable.parent().unwrap().join("techniques")).unwrap();
        assert_eq!(
            packaged_technique_root(&executable),
            Some(executable.parent().unwrap().join("techniques"))
        );
        assert_eq!(
            packaged_technique_root(&dir.path().join("missing").join("martyrdom")),
            None
        );
        #[cfg(unix)]
        {
            let symlink = dir.path().join("symlinked bin");
            std::fs::create_dir_all(&symlink).unwrap();
            std::os::unix::fs::symlink(
                executable.parent().unwrap().join("techniques"),
                symlink.join("techniques"),
            )
            .unwrap();
            assert_eq!(packaged_technique_root(&symlink.join("martyrdom")), None);
        }
    }
    #[test]
    fn bundled_catalog_uses_staged_workers_without_overriding_explicit_paths() {
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("bin/martyrdom-desktop");
        let catalog = dir.path().join("share/martyrdom/techniques");
        std::fs::create_dir_all(&catalog).unwrap();
        std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
        let mut config = Config::for_data_dir(dir.path().join("data"));
        assert!(use_packaged_catalog(&mut config, &executable).unwrap());
        assert_eq!(config.technique_root.as_deref(), Some(catalog.as_path()));
        assert_eq!(config.technique_bin_dir.as_deref(), executable.parent());

        let override_bin = dir.path().join("explicit-workers");
        let mut explicit_bin = Config::for_data_dir(dir.path().join("data2"));
        explicit_bin.technique_bin_dir = Some(override_bin.clone());
        assert!(use_packaged_catalog(&mut explicit_bin, &executable).unwrap());
        assert_eq!(
            explicit_bin.technique_root.as_deref(),
            Some(catalog.as_path())
        );
        assert_eq!(explicit_bin.technique_bin_dir, Some(override_bin));

        let override_catalog = dir.path().join("explicit-catalog");
        let mut explicit_catalog = Config::for_data_dir(dir.path().join("data3"));
        explicit_catalog.technique_root = Some(override_catalog.clone());
        assert!(!use_packaged_catalog(&mut explicit_catalog, &executable).unwrap());
        assert_eq!(explicit_catalog.technique_root, Some(override_catalog));
        assert_eq!(explicit_catalog.technique_bin_dir, None);
    }
    #[test]
    fn bundled_worker_directory_matches_all_three_install_layouts() {
        let dir = tempfile::tempdir().unwrap();
        for (binary, catalog) in [
            (
                "linux/bin/martyrdom-desktop",
                "linux/share/martyrdom/techniques",
            ),
            ("windows/martyrdom-desktop.exe", "windows/techniques"),
            (
                "Martyrdom.app/Contents/MacOS/martyrdom-desktop",
                "Martyrdom.app/Contents/Resources/techniques",
            ),
        ] {
            let executable = dir.path().join(binary);
            let catalog = dir.path().join(catalog);
            std::fs::create_dir_all(&catalog).unwrap();
            std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
            let mut config = Config::for_data_dir(dir.path().join("workspace"));
            assert!(use_packaged_catalog(&mut config, &executable).unwrap());
            assert_eq!(
                config
                    .technique_root
                    .as_ref()
                    .unwrap()
                    .canonicalize()
                    .unwrap(),
                catalog.canonicalize().unwrap()
            );
            assert_eq!(config.technique_bin_dir.as_deref(), executable.parent());
        }
    }
    use martyrdom_api::portability::MAX_PACKAGE_BYTES;

    #[test]
    fn hex_dump_is_bounded_offset_aware_and_binary_safe() {
        assert_eq!(hex_dump(&[], 0), "");
        let rows = hex_dump(b"\x00Hello\xff\n1234567890abcdefgh", 0x100);
        assert!(rows.starts_with("0000000000000100  00 48 65 6c 6c 6f ff 0a"));
        assert!(rows.contains(" | .Hello..12345678"));
        assert!(rows.contains("0000000000000110"));
        assert!(!rows.contains("\u{0}"));
    }

    #[test]
    fn portable_package_io_is_bounded_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join("case.martyrdom-case");
        write_new_package(&package, b"private disposable fixture").unwrap();
        assert_eq!(
            read_bounded_package(&package).unwrap().as_slice(),
            b"private disposable fixture"
        );
        assert!(write_new_package(&package, b"second copy").is_err());
        assert_eq!(
            std::fs::read(&package).unwrap(),
            b"private disposable fixture"
        );
        let oversized = dir.path().join("oversized.martyrdom-case");
        let file = std::fs::File::create(&oversized).unwrap();
        file.set_len((MAX_PACKAGE_BYTES as u64) + 1).unwrap();
        assert!(read_bounded_package(&oversized).is_err());
    }
}

// The cross-OS CI harness starts the actual native event loop twice. Only the
// harness writes synthetic rows; the debug probe itself is read-only.
#[cfg(debug_assertions)]
struct WindowCheck {
    expected: usize,
    cases_loaded: bool,
    frames: usize,
}

#[cfg(debug_assertions)]
impl WindowCheck {
    fn requested() -> Option<Self> {
        let expected = match env::args_os().nth(1)?.to_str()? {
            "--check-empty-window" => 0,
            "--check-reopened-window" => 1,
            _ => return None,
        };
        Some(Self {
            expected,
            cases_loaded: false,
            frames: 0,
        })
    }

    fn advance(&mut self, desktop: &Desktop, ctx: &egui::Context) {
        if desktop.worker_failed || desktop.error.is_some() {
            eprintln!("Native window startup failed: {:?}", desktop.error);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if desktop.online && self.cases_loaded && !desktop.techniques.is_empty() {
            if desktop.cases.len() != self.expected
                || desktop.cases.iter().any(|case| {
                    case.id != "native-window-fixture" || case.name != "Native window fixture"
                })
            {
                eprintln!("Unexpected case list in the disposable workspace");
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            // Allow the fully loaded workbench to paint before closing.
            self.frames += 1;
            if self.frames == 3 {
                println!("MARTYRDOM_WINDOW_READY cases={}", self.expected);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
        ctx.request_repaint_after(Duration::from_millis(75));
    }
}

#[allow(dead_code)]
fn main() -> eframe::Result {
    start_desktop(env!("CARGO_PKG_VERSION"))
}

fn app_window_icon() -> Option<egui::IconData> {
    let png = include_bytes!("../assets/martyrdom-icon.png");
    let pixels = image::load_from_memory(png).ok()?.to_rgba8();
    let (width, height) = pixels.dimensions();
    Some(egui::IconData {
        rgba: pixels.into_raw(),
        width,
        height,
    })
}

fn crash_log_path() -> Option<PathBuf> {
    if let Some(dir) = env::var_os("MARTYRDOM_DATA_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir).join("desktop-crash.log"));
    }
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    let root = if cfg!(target_os = "windows") {
        env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData/Roaming"))
    } else if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"))
    };
    Some(root.join("Martyrdom").join("desktop-crash.log"))
}

fn append_crash_log(entry: &str) {
    let Some(path) = crash_log_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        use std::io::Write as _;
        let _ = writeln!(file, "{entry}");
    }
}

fn install_crash_hook(build_version: &'static str) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("<unnamed>");
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".into());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic payload>");
        let bt = std::backtrace::Backtrace::force_capture();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        append_crash_log(&format!(
            "[ts={ts}] PANIC martyrdom-desktop {build_version} thread={thread_name} at {location}: {payload}\n{bt}\n---"
        ));
        prev(info);
    }));
}

/// Also used by the version-only Linux launcher.
pub fn start_desktop(build_version: &'static str) -> eframe::Result {
    match std::env::args_os()
        .nth(1)
        .as_deref()
        .and_then(|s| s.to_str())
    {
        Some("--version") => {
            println!("martyrdom {build_version}");
            return Ok(());
        }
        Some("--abi-skill") => {
            print!("{}", abi_session_view::SKILL);
            return Ok(());
        }
        _ => {}
    }
    install_crash_hook(build_version);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Martyrdom")
        .with_inner_size([1350.0, 850.0])
        .with_min_inner_size([800.0, 520.0]);
    if let Some(icon) = app_window_icon() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    let result = eframe::run_native(
        "Martyrdom",
        options,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(Desktop::new(cc.egui_ctx.clone(), build_version)))
        }),
    );
    if let Err(ref error) = result {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        append_crash_log(&format!(
            "[ts={ts}] EFRAME_ERROR martyrdom-desktop {build_version}: {error}"
        ));
    }
    result
}
