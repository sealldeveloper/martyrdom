use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Child, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use chrono::{DateTime, SecondsFormat, Utc};
use martyrdom_deleted_file_recovery::{
    AllocationState as DeletedAllocationState, DeletedRecord, DeletedStream,
    EntryKind as DeletedEntryKind, SelectionPolicy as DeletedSelectionPolicy,
    SelectionRequest as DeletedSelectionRequest, StreamIdentity as DeletedStreamIdentity,
    StreamKind as DeletedStreamKind, plan_recovery, verify_materialized_recovery,
};
use martyrdom_evidence::{
    DirectoryEnumerationOptions, EvidenceDirectory, EvidenceError, EvidenceFile, EvidenceRoot,
    RootOptions,
};
use martyrdom_windows_dpapi::{
    parse_classic_dpapi_blob_metadata, parse_credential_file, parse_vault_policy_file,
};
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::json;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::{
    analytics::DynAnalyticsStore,
    config::Config,
    control::{DynControlStore, now},
    error::{AppError, AppResult},
    events::DynEventBus,
    image::{TskCatalogTextKind, decode_tsk_catalog_text, inspect_tsk_catalog},
    image_content::{
        DeletedFileCandidate, EfsImageGroup, ImageCompanion, ImageNamedStream,
        TskImageContentReader, UnallocatedRange,
    },
    models::{
        ArtifactBatch, ArtifactRecord, DataSourceRecord, DerivedFileBatch, DerivedImportRecord,
        DerivedRelationshipRecord, EphemeralSecret, FileBatch, FileRecord, JobRecord,
        ModuleRunRecord,
    },
    plugins::{PreparedCatalogMatcher, PreparedFileMatch, TechniqueDefinition, TechniqueMode},
};

const MAX_PROTOCOL_FRAME_BYTES: u64 = 4 * 1024 * 1024;
// Cumulative disk/output budget, not an in-memory buffering allowance. Current
// manifests declare up to 1 GiB; frames and queued batches remain independently bounded.
const MAX_PROTOCOL_OUTPUT_BYTES: u64 = 1024 * 1024 * 1024;
const PROTOCOL_QUEUE_FRAMES: usize = 256;
const MAX_ARTIFACT_BATCH_BYTES: usize = 8 * 1024 * 1024;
const LIVE_ARTIFACT_BATCH_AGE: Duration = Duration::from_millis(500);
const MAX_STDERR_BYTES: u64 = 256 * 1024;
const ANALYSIS_CANCELLED: &str = "analysis cancelled by examiner";
const FILE_TYPE_PREFIX_BYTES: u64 = 1024 * 1024;
const FILE_TYPE_BATCH_INPUTS: usize = 256;
const STREAMING_TECHNIQUE_BATCH_INPUTS: usize = 4_096;
const MAX_STAGING_PARENT_CACHE_HANDLES: usize = 64;
const EARLY_TECHNIQUE_INPUTS: usize = 1024;
const STAGING_PROGRESS_INTERVAL: Duration = Duration::from_millis(250);
mod capacity;
const EXECUTION_PARENT_LIMIT: usize = 8;
const EXECUTION_QUANTUM_BYTES: u64 = 256 * 1024 * 1024;
const LIGHT_EXECUTION_BYTES: u64 = 32 * 1024 * 1024;
const LIGHT_EXECUTION_INPUTS: usize = 16;
const LIGHT_BUDGET_CHANGED: &str = "materialization requires heavy-I/O admission";

#[derive(Debug, Default)]
struct AnalysisCancellation {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl AnalysisCancellation {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

pub(crate) mod memory;

#[derive(Debug)]
pub struct TechniqueRunConfig {
    volatility: serde_json::Map<String, serde_json::Value>,
    analysis_secrets: BTreeMap<String, EphemeralSecret>,
    firefox_primary_password: Option<EphemeralSecret>,
    firefox_decrypt_logins: bool,
    chromium_safe_storage_password: Option<EphemeralSecret>,
    chromium_master_key_hex: Option<EphemeralSecret>,
    chromium_decrypt_secrets: bool,
    chromium_platform: String,
    chromium_use_recovered_keychain_secret: bool,
    electron_safe_storage_password: Option<EphemeralSecret>,
    electron_master_key_hex: Option<EphemeralSecret>,
    electron_decrypt_secrets: bool,
    zoom_decrypt: bool,
    dropbox_decrypt: bool,
    telegram_recover_auth_keys: bool,
    whatsapp_decrypt: bool,
    electron_platform: String,
    electron_use_recovered_keychain_secret: bool,
}

impl Default for TechniqueRunConfig {
    fn default() -> Self {
        Self {
            volatility: Default::default(),
            analysis_secrets: Default::default(),
            firefox_primary_password: None,
            firefox_decrypt_logins: false,
            chromium_safe_storage_password: None,
            chromium_master_key_hex: None,
            chromium_decrypt_secrets: false,
            chromium_platform: "auto".into(),
            chromium_use_recovered_keychain_secret: false,
            electron_safe_storage_password: None,
            electron_master_key_hex: None,
            electron_decrypt_secrets: false,
            zoom_decrypt: false,
            dropbox_decrypt: false,
            telegram_recover_auth_keys: false,
            whatsapp_decrypt: false,
            electron_platform: "auto".into(),
            electron_use_recovered_keychain_secret: false,
        }
    }
}

impl Clone for TechniqueRunConfig {
    fn clone(&self) -> Self {
        // Clones are used only as persistence/status fallbacks if the owning
        // worker fails. Never duplicate an examiner-supplied secret.
        Self {
            volatility: Default::default(),
            analysis_secrets: Default::default(),
            firefox_primary_password: None,
            firefox_decrypt_logins: self.firefox_decrypt_logins,
            chromium_safe_storage_password: None,
            chromium_master_key_hex: None,
            chromium_decrypt_secrets: self.chromium_decrypt_secrets,
            chromium_platform: self.chromium_platform.clone(),
            chromium_use_recovered_keychain_secret: self.chromium_use_recovered_keychain_secret,
            electron_safe_storage_password: None,
            electron_master_key_hex: None,
            electron_decrypt_secrets: self.electron_decrypt_secrets,
            zoom_decrypt: self.zoom_decrypt,
            dropbox_decrypt: self.dropbox_decrypt,
            telegram_recover_auth_keys: self.telegram_recover_auth_keys,
            whatsapp_decrypt: self.whatsapp_decrypt,
            electron_platform: self.electron_platform.clone(),
            electron_use_recovered_keychain_secret: self.electron_use_recovered_keychain_secret,
        }
    }
}

impl TechniqueRunConfig {
    pub fn firefox(primary_password: Option<EphemeralSecret>, decrypt_logins: bool) -> Self {
        Self {
            firefox_primary_password: primary_password,
            firefox_decrypt_logins: decrypt_logins,
            ..Self::default()
        }
    }

    pub fn chromium(
        safe_storage_password: Option<EphemeralSecret>,
        master_key_hex: Option<EphemeralSecret>,
        decrypt_secrets: bool,
        platform: String,
        analysis_secrets: BTreeMap<String, EphemeralSecret>,
        use_recovered_keychain_secret: bool,
    ) -> Self {
        Self {
            analysis_secrets,
            chromium_safe_storage_password: safe_storage_password,
            chromium_master_key_hex: master_key_hex,
            chromium_decrypt_secrets: decrypt_secrets,
            chromium_platform: platform,
            chromium_use_recovered_keychain_secret: use_recovered_keychain_secret,
            ..Self::default()
        }
    }

    pub fn electron(
        safe_storage_password: Option<EphemeralSecret>,
        master_key_hex: Option<EphemeralSecret>,
        decrypt_secrets: bool,
        platform: String,
        analysis_secrets: BTreeMap<String, EphemeralSecret>,
        use_recovered_keychain_secret: bool,
    ) -> Self {
        Self {
            analysis_secrets,
            electron_safe_storage_password: safe_storage_password,
            electron_master_key_hex: master_key_hex,
            electron_decrypt_secrets: decrypt_secrets,
            electron_platform: platform,
            electron_use_recovered_keychain_secret: use_recovered_keychain_secret,
            ..Self::default()
        }
    }

    pub fn zoom(decrypt: bool, analysis_secrets: BTreeMap<String, EphemeralSecret>) -> Self {
        Self {
            analysis_secrets: if decrypt { analysis_secrets } else { BTreeMap::new() },
            zoom_decrypt: decrypt,
            ..Self::default()
        }
    }

    pub fn dropbox(decrypt: bool, analysis_secrets: BTreeMap<String, EphemeralSecret>) -> Self {
        Self {
            analysis_secrets: if decrypt {
                analysis_secrets
            } else {
                BTreeMap::new()
            },
            dropbox_decrypt: decrypt,
            ..Self::default()
        }
    }

    pub fn telegram_tdata(
        recover_auth_keys: bool,
        analysis_secrets: BTreeMap<String, EphemeralSecret>,
    ) -> Self {
        Self {
            analysis_secrets,
            telegram_recover_auth_keys: recover_auth_keys,
            ..Self::default()
        }
    }

    pub fn whatsapp_crypt(
        decrypt: bool,
        analysis_secrets: BTreeMap<String, EphemeralSecret>,
    ) -> Self {
        Self {
            analysis_secrets: if decrypt {
                analysis_secrets
            } else {
                BTreeMap::new()
            },
            whatsapp_decrypt: decrypt,
            ..Self::default()
        }
    }

    pub fn analysis_secrets(secrets: BTreeMap<String, EphemeralSecret>) -> Self {
        Self {
            analysis_secrets: secrets,
            ..Self::default()
        }
    }

    fn clear_secrets(&mut self) {
        self.analysis_secrets.clear();
        self.firefox_primary_password = None;
        self.chromium_safe_storage_password = None;
        self.chromium_master_key_hex = None;
        self.electron_safe_storage_password = None;
        self.electron_master_key_hex = None;
    }
}

#[derive(Debug, Clone)]
pub struct ScheduledTechnique {
    pub definition: TechniqueDefinition,
    pub job: JobRecord,
    pub run: ModuleRunRecord,
    pub run_config: TechniqueRunConfig,
}

#[derive(Debug, Clone)]
struct TechniqueCandidate {
    file_id: String,
    relative_path: PathBuf,
    size: u64,
    /// Coordinator-owned content backing for derived files. Original evidence
    /// candidates remain source-relative and use `None`.
    content_path: Option<PathBuf>,
    derivation_depth: u32,
    content_sha256: Option<String>,
    ancestry_hashes: Vec<String>,
}

#[derive(Debug, Default)]
struct TechniqueOutcome {
    processed: u64,
    rejected: u64,
    artifacts: u64,
    warnings: u64,
    message: String,
    derived: Vec<TechniqueCandidate>,
    completed_inputs: Vec<String>,
    successful_batches: u64,
    deferred_inputs: Vec<TechniqueCandidate>,
    retry_heavy: bool,
}

impl TechniqueOutcome {
    fn all_rejected(&self) -> bool {
        self.processed > 0 && self.processed == self.rejected
    }
}

fn execution_counter_delta(
    record: &ScheduledTechnique,
    before: (u64, u64, u64),
) -> TechniqueOutcome {
    TechniqueOutcome {
        processed: record.run.processed.saturating_sub(before.0),
        artifacts: record.run.artifact_count.saturating_sub(before.1),
        warnings: record.run.warning_count.saturating_sub(before.2),
        ..TechniqueOutcome::default()
    }
}

#[derive(Debug, Default)]
struct FileTechniqueContinuation {
    selected_inputs: HashSet<String>,
    completed_inputs: HashSet<String>,
    matched_inputs: u64,
    next_batch: usize,
    successful_worker_count: u64,
    initialized: bool,
    deferred: bool,
}

impl FileTechniqueContinuation {
    fn retain_pending(
        &mut self,
        candidates: &mut Vec<TechniqueCandidate>,
        queued: &mut HashSet<String>,
    ) {
        candidates.retain(|candidate| {
            if self.completed_inputs.contains(&candidate.file_id)
                || !queued.insert(candidate.file_id.clone())
            {
                return false;
            }
            self.selected_inputs.insert(candidate.file_id.clone());
            true
        });
        self.matched_inputs = self.selected_inputs.len() as u64;
    }

    fn omitted_inputs(&self) -> usize {
        self.selected_inputs
            .len()
            .saturating_sub(self.completed_inputs.len())
    }
}

// The compatibility adapter still accepts these phases; the execution
// coordinator now owns ordinary continuation/finalization across batches.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
enum TechniquePass {
    Early { defer_completion: bool },
    Ordinary,
    DeferredFinal,
}

#[cfg(test)]
fn partition_candidates(
    candidates: Vec<TechniqueCandidate>,
    max_inputs: usize,
    max_bytes: u64,
) -> (Vec<Vec<TechniqueCandidate>>, u64) {
    partition_candidates_by_size(candidates, max_inputs, max_bytes, |candidate| {
        candidate.size
    })
}

fn partition_candidates_by_size(
    candidates: Vec<TechniqueCandidate>,
    max_inputs: usize,
    max_bytes: u64,
    input_bytes: impl Fn(&TechniqueCandidate) -> u64,
) -> (Vec<Vec<TechniqueCandidate>>, u64) {
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0_u64;
    let mut oversized = 0_u64;
    for candidate in candidates {
        let size = input_bytes(&candidate);
        if size > max_bytes {
            oversized += 1;
            continue;
        }
        let would_overflow_bytes = current_bytes
            .checked_add(size)
            .is_none_or(|bytes| bytes > max_bytes);
        if !current.is_empty() && (current.len() >= max_inputs || would_overflow_bytes) {
            batches.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes += size;
        current.push(candidate);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    (batches, oversized)
}

fn execution_batch_input_cap(id: &str) -> usize {
    match id {
        "org.martyrdom.hash.lookup"
        | "org.martyrdom.yara.analyzer"
        | "org.martyrdom.keyword.search"
        | "org.martyrdom.interesting.files"
        | "org.martyrdom.extension.mismatch" => STREAMING_TECHNIQUE_BATCH_INPUTS,
        _ => FILE_TYPE_BATCH_INPUTS,
    }
}

// A soft scheduling quantum never becomes an input-size rejection. A valid
// larger singleton is dispatched alone; only the existing hard limit omits an
// individually unstageable input. Even an all-oversized queue is examined in
// bounded chunks so cancellation and other techniques retain scheduling turns.
#[cfg(test)]
fn take_execution_batch(
    pending: &mut VecDeque<TechniqueCandidate>,
    maximum_inputs: usize,
    hard_bytes: u64,
    prefix_bytes: Option<u64>,
) -> (Vec<TechniqueCandidate>, Vec<TechniqueCandidate>) {
    take_execution_batch_with_cap(
        pending,
        maximum_inputs,
        hard_bytes,
        prefix_bytes,
        FILE_TYPE_BATCH_INPUTS,
    )
}

fn take_execution_batch_with_cap(
    pending: &mut VecDeque<TechniqueCandidate>,
    maximum_inputs: usize,
    hard_bytes: u64,
    prefix_bytes: Option<u64>,
    examine_cap: usize,
) -> (Vec<TechniqueCandidate>, Vec<TechniqueCandidate>) {
    let mut batch = Vec::new();
    let mut oversized = Vec::new();
    let mut bytes = 0_u64;
    let mut examined = 0_usize;
    while batch.len() < maximum_inputs && examined < examine_cap {
        let Some(input) = pending.front() else {
            break;
        };
        let size = prefix_bytes.map_or(input.size, |limit| input.size.min(limit));
        if size > hard_bytes {
            oversized.push(pending.pop_front().expect("front input"));
            examined += 1;
            continue;
        }
        if !batch.is_empty()
            && bytes
                .checked_add(size)
                .is_none_or(|next| next > EXECUTION_QUANTUM_BYTES.min(hard_bytes))
        {
            break;
        }
        let input = pending.pop_front().expect("front input");
        bytes = bytes.saturating_add(size);
        batch.push(input);
        examined += 1;
    }
    (batch, oversized)
}

fn plan_unallocated_ranges(
    ranges: Vec<UnallocatedRange>,
    max_inputs: usize,
    max_bytes: u64,
) -> UnallocatedRangePlan {
    let mut selected = Vec::new();
    let mut selected_bytes = 0_u64;
    let mut input_limited = 0_u64;
    let mut byte_limited = 0_u64;
    for range in ranges {
        if selected.len() >= max_inputs {
            input_limited = input_limited.saturating_add(1);
            continue;
        }
        let Some(next_bytes) = selected_bytes.checked_add(range.length) else {
            byte_limited = byte_limited.saturating_add(1);
            continue;
        };
        if range.length == 0 || next_bytes > max_bytes {
            byte_limited = byte_limited.saturating_add(1);
            continue;
        }
        selected_bytes = next_bytes;
        selected.push(range);
    }
    UnallocatedRangePlan {
        selected,
        selected_bytes,
        input_limited,
        byte_limited,
    }
}

fn merge_outcome(target: &mut TechniqueOutcome, addition: TechniqueOutcome) {
    target.processed = target.processed.saturating_add(addition.processed);
    target.artifacts = target.artifacts.saturating_add(addition.artifacts);
    target.warnings = target.warnings.saturating_add(addition.warnings);
    if !addition.message.is_empty() {
        target.message = addition.message;
    }
    target.derived.extend(addition.derived);
}

#[derive(Debug, Clone)]
struct PendingDerivedFile {
    id: String,
    child_file_id: String,
    input: StagedInput,
    claimed_path: PathBuf,
    relative_path: String,
    name: String,
    relationship: String,
    size: u64,
    sha256: String,
    source_offset: Option<u64>,
    source_length: Option<u64>,
    metadata: serde_json::Value,
}

#[derive(Debug, Default)]
struct DerivedClaims {
    files: Vec<PendingDerivedFile>,
    paths: HashSet<PathBuf>,
    total_bytes: u64,
}

struct ImageStageOutcome {
    stage_root: PathBuf,
    staged: Vec<StagedInput>,
    warnings: u64,
    skipped_reasons: Vec<String>,
    deferred_inputs: Vec<TechniqueCandidate>,
}

#[derive(Debug)]
struct UnallocatedRangePlan {
    selected: Vec<UnallocatedRange>,
    selected_bytes: u64,
    input_limited: u64,
    byte_limited: u64,
}

#[derive(Debug, Clone)]
struct ReadyExecution {
    index: usize,
    heavy: bool,
    inputs: usize,
}

struct ReadyParent {
    id: String,
    source: (String, String),
    ready: VecDeque<ReadyExecution>,
}

#[derive(Default)]
struct GovernorState {
    active: usize,
    heavy_sources: HashSet<(String, String)>,
    parents: VecDeque<ReadyParent>,
}

#[derive(Default)]
struct ExecutionGovernor {
    slot_limit: Option<usize>,
    state: Mutex<GovernorState>,
    changed: std::sync::Condvar,
    // Source summary publication is a separate, short transaction. Never hold
    // the execution-admission mutex across control/analytics SQL or events.
    source_summaries: Mutex<()>,
}

struct ParentExecutionLease {
    governor: Arc<ExecutionGovernor>,
    id: String,
}

impl Drop for ParentExecutionLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.governor.state.lock() {
            state.parents.retain(|parent| parent.id != self.id);
            self.governor.changed.notify_all();
        }
    }
}

struct ExecutionAdmission {
    governor: Arc<ExecutionGovernor>,
    heavy_source: Option<(String, String)>,
}

impl Drop for ExecutionAdmission {
    fn drop(&mut self) {
        if let Ok(mut state) = self.governor.state.lock() {
            state.active = state.active.saturating_sub(1);
            if let Some(source) = &self.heavy_source {
                state.heavy_sources.remove(source);
            }
            self.governor.changed.notify_all();
        }
    }
}

impl ExecutionGovernor {
    fn with_slot_limit(limit: Option<std::num::NonZeroUsize>) -> Self {
        Self {
            slot_limit: limit.map(|value| value.get().min(capacity::MAX_SLOTS)),
            ..Self::default()
        }
    }

    fn register(
        self: &Arc<Self>,
        id: &str,
        source: &DataSourceRecord,
    ) -> AppResult<ParentExecutionLease> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| AppError::Unavailable("execution governor unavailable".into()))?;
        if state.parents.len() >= EXECUTION_PARENT_LIMIT
            || state.parents.iter().any(|parent| parent.id == id)
        {
            return Err(AppError::Unavailable(
                "execution coordinator admission invariant failed".into(),
            ));
        }
        state.parents.push_back(ReadyParent {
            id: id.into(),
            source: (source.case_id.clone(), source.id.clone()),
            ready: VecDeque::new(),
        });
        Ok(ParentExecutionLease {
            governor: self.clone(),
            id: id.into(),
        })
    }

    fn publish(&self, id: &str, ready: Vec<ReadyExecution>) {
        assert!(
            ready.len() <= 2,
            "only one request per I/O lane may be queued"
        );
        let mut state = self.state.lock().expect("execution governor poisoned");
        if let Some(parent) = state.parents.iter_mut().find(|parent| parent.id == id) {
            parent.ready = ready.into();
        }
        self.changed.notify_all();
    }

    fn try_admit(self: &Arc<Self>, id: &str) -> Option<(ReadyExecution, ExecutionAdmission)> {
        // Unit tests exercise two-slot fairness independently of host load.
        let limit =
            self.slot_limit
                .unwrap_or_else(|| if cfg!(test) { 2 } else { capacity::slots() });
        let mut state = self.state.lock().expect("execution governor poisoned");
        if state.active >= limit {
            return None;
        }
        let selected = state
            .parents
            .iter()
            .enumerate()
            .find_map(|(parent_index, parent)| {
                parent
                    .ready
                    .iter()
                    .position(|request| {
                        !request.heavy || !state.heavy_sources.contains(&parent.source)
                    })
                    .map(|request_index| (parent_index, request_index))
            })?;
        if state.parents[selected.0].id != id {
            return None;
        }
        let mut parent = state
            .parents
            .remove(selected.0)
            .expect("selected parent exists");
        let request = parent
            .ready
            .remove(selected.1)
            .expect("selected request exists");
        let heavy_source = request.heavy.then(|| parent.source.clone());
        if let Some(source) = &heavy_source {
            assert!(state.heavy_sources.insert(source.clone()));
        }
        state.active += 1;
        state.parents.push_back(parent);
        self.changed.notify_all();
        Some((
            request,
            ExecutionAdmission {
                governor: self.clone(),
                heavy_source,
            },
        ))
    }

    fn wait(&self) {
        if let Ok(state) = self.state.lock() {
            let _ = self.changed.wait_timeout(state, Duration::from_millis(20));
        }
    }
}

struct ScheduledExecution {
    definition: TechniqueDefinition,
    record: Option<ScheduledTechnique>,
    continuation: FileTechniqueContinuation,
    pending: VecDeque<TechniqueCandidate>,
    queued: HashSet<String>,
    attempted: HashSet<String>,
    epoch: u64,
    in_flight: bool,
    finalized: bool,
    early: bool,
    early_inputs: HashSet<String>,
    producer: bool,
    adapter: bool,
    adapter_started: bool,
    force_heavy: bool,
    selection_closed: bool,
    plan: Option<ReadyExecution>,
    light_plan: Option<LightMaterializationPlan>,
    failure: Option<String>,
    completion: Option<TechniqueCompletion>,
    keychain_handoff_pending: bool,
}

struct TechniqueCompletion {
    status: String,
    phase: String,
    message: String,
    error: Option<String>,
}

fn same_run_safe_storage_scope(
    technique_id: &str,
    candidates: &VecDeque<TechniqueCandidate>,
) -> AppResult<crate::artifact_secrets::SameRunSafeStorageScope> {
    let mut users = BTreeSet::new();
    let mut families = BTreeMap::<String, Vec<String>>::new();
    for candidate in candidates {
        let path = candidate.relative_path.to_string_lossy().replace('\\', "/");
        let user = crate::artifact_secrets::canonical_macos_user(&path).ok_or_else(|| {
            AppError::BadRequest(
                "consumer input is not under one canonical macOS user profile".into(),
            )
        })?;
        users.insert(user.to_owned());
        let (family, services): (&str, &[&str]) = match technique_id {
            "org.martyrdom.browser.chromium" => {
                chromium_safe_storage_scope(&path).ok_or_else(|| {
                    AppError::BadRequest(
                        "Chromium input has no exact supported macOS browser family".into(),
                    )
                })?
            }
            "org.martyrdom.chat.electron-secrets" => electron_safe_storage_scope(&path)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Electron input has no exact supported macOS application family".into(),
                    )
                })?,
            _ => {
                return Err(AppError::BadRequest(
                    "unsupported same-run Safe Storage consumer".into(),
                ));
            }
        };
        families
            .entry(family.into())
            .or_insert_with(|| services.iter().map(|value| (*value).into()).collect());
    }
    if candidates.is_empty() || users.len() != 1 || families.len() != 1 {
        return Err(AppError::BadRequest(
            "same-run Safe Storage recovery requires exactly one macOS user and one browser or application family".into(),
        ));
    }
    Ok(crate::artifact_secrets::SameRunSafeStorageScope {
        technique_id: technique_id.into(),
        services: families.into_values().next().expect("one family"),
        macos_user: users.into_iter().next().expect("one user"),
    })
}

fn chromium_safe_storage_scope(path: &str) -> Option<(&'static str, &'static [&'static str])> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("/library/application support/microsoft edge/") {
        Some(("edge", &["Microsoft Edge Safe Storage"]))
    } else if lower.contains("/library/application support/bravesoftware/brave-browser/") {
        Some(("brave", &["Brave Safe Storage"]))
    } else if lower.contains("/library/application support/vivaldi/") {
        Some(("vivaldi", &["Vivaldi Safe Storage"]))
    } else if lower.contains("/library/application support/com.operasoftware.opera") {
        Some(("opera", &["Opera Safe Storage"]))
    } else if lower.contains("/library/application support/chromium/") {
        Some(("chromium", &["Chromium Safe Storage"]))
    } else if lower.contains("/library/application support/google/chrome/") {
        Some(("chrome", &["Chrome Safe Storage"]))
    } else {
        None
    }
}

fn electron_safe_storage_scope(path: &str) -> Option<(&'static str, &'static [&'static str])> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("/library/application support/discordcanary/") {
        Some((
            "discord-canary",
            &["discordcanary Safe Storage", "DiscordCanary Safe Storage"],
        ))
    } else if lower.contains("/library/application support/discordptb/") {
        Some((
            "discord-ptb",
            &["discordptb Safe Storage", "DiscordPTB Safe Storage"],
        ))
    } else if lower.contains("/library/application support/discord/") {
        Some(("discord", &["discord Safe Storage", "Discord Safe Storage"]))
    } else if lower.contains("/library/application support/signal/") {
        Some(("signal", &["Signal Safe Storage"]))
    } else if lower.contains("/library/application support/slack/") {
        Some(("slack", &["Slack Safe Storage"]))
    } else if lower.contains("/library/application support/microsoft/teams/")
        || lower.contains("/library/application support/microsoft teams/")
    {
        Some((
            "teams",
            &["Microsoft Teams Safe Storage", "Teams Safe Storage"],
        ))
    } else if lower.contains("/library/application support/zoom.us/") {
        Some(("zoom", &["zoom Safe Storage", "Zoom Safe Storage"]))
    } else {
        None
    }
}

fn optional_technique_preflight(
    id: &str,
    start_config: impl FnOnce() -> AppResult<ProtocolStartConfig>,
) -> AppResult<Option<TechniqueCompletion>> {
    let reason = match id {
        "org.martyrdom.object.detection" => {
            "Object detection requires a configured local provider and model"
        }
        "org.martyrdom.interesting.files" => "Interesting Files requires configured rule sets",
        "org.martyrdom.yara.analyzer" => "YARA requires configured rules",
        _ => return Ok(None),
    };
    // The coordinator adds a selector limit even without analyst settings.
    // Leave any explicit configuration, including partial or malformed values,
    // to normal worker validation. Never infer absence from a worker error.
    if start_config()?
        .values
        .keys()
        .any(|key| key != "maxInputBytes")
    {
        return Ok(None);
    }
    Ok(Some(TechniqueCompletion {
        status: "skipped".into(),
        phase: "missing-configuration".into(),
        message: format!("Skipped: {reason}; previous findings retained"),
        error: None,
    }))
}

struct LightMaterializationPlan {
    inputs: usize,
    geometry: HashMap<String, u64>,
}

impl ScheduledExecution {
    fn enqueue(&mut self, candidates: impl IntoIterator<Item = TechniqueCandidate>) {
        if self.finalized || self.adapter {
            return;
        }
        let mut pushed = false;
        for candidate in candidates {
            self.continuation
                .selected_inputs
                .insert(candidate.file_id.clone());
            if !self
                .continuation
                .completed_inputs
                .contains(&candidate.file_id)
                && !self.attempted.contains(&candidate.file_id)
                && self.queued.insert(candidate.file_id.clone())
            {
                self.pending.push_back(candidate);
                pushed = true;
            }
        }
        if pushed {
            self.light_plan = None;
        }
        self.continuation.matched_inputs = self.continuation.selected_inputs.len() as u64;
    }
}

struct ExecutionResult {
    index: usize,
    record: ScheduledTechnique,
    outcome: TechniqueOutcome,
    panic: Option<String>,
}

struct RunningExecution<'scope> {
    handle: Option<thread::ScopedJoinHandle<'scope, ()>>,
    admission: Option<ExecutionAdmission>,
    inputs: Vec<TechniqueCandidate>,
    epoch: u64,
}

impl Drop for RunningExecution<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.admission.take();
    }
}

struct OwnedTechniqueStageCleanup {
    root: PathBuf,
}

impl Drop for OwnedTechniqueStageCleanup {
    fn drop(&mut self) {
        // Only this coordinator-owned run staging tree. Persistent imported
        // content and sibling runs are deliberately outside this path.
        if let Err(error) = fs::remove_dir_all(&self.root)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.root.display(), error = %error, "could not remove owned staging after execution task drain");
        }
    }
}

struct ExecutionDrain<'scope> {
    tasks: HashMap<usize, RunningExecution<'scope>>,
    abort: Arc<AtomicBool>,
}

impl Drop for ExecutionDrain<'_> {
    fn drop(&mut self) {
        self.abort.store(true, Ordering::Release);
        self.tasks.clear();
    }
}

#[derive(Clone)]
pub struct IngestService {
    control: DynControlStore,
    analytics: DynAnalyticsStore,
    events: DynEventBus,
    config: Arc<Config>,
    image_content: Arc<TskImageContentReader>,
    ingest_slots: Arc<tokio::sync::Semaphore>,
    execution_governor: Arc<ExecutionGovernor>,
    execution_mode: bool,
    execution_light_limit: Option<u64>,
    execution_plan: Option<Arc<HashMap<String, u64>>>,
    execution_abort: Option<Arc<AtomicBool>>,
    artifact_batch_sequence: Arc<AtomicU64>,
    analysis_cancellations: Arc<Mutex<HashMap<String, Arc<AnalysisCancellation>>>>,
    activity: Arc<crate::deletion::ActivityRegistry>,
}

fn indexing_summary(entries: u64, batches: u64, image: bool) -> String {
    let kind = if image { "image " } else { "" };
    let entry = if entries == 1 { "entry" } else { "entries" };
    let batch = if batches == 1 { "batch" } else { "batches" };
    format!("Indexed {entries} {kind}{entry} in {batches} durable {batch}")
}

// Catch unwinding inside the activity lease so ordinary failure accounting runs
// before another job can start or a source can be removed. Do not expose payloads.
fn guarded_ingest(run: impl FnOnce() -> AppResult<()>) -> AppResult<()> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).unwrap_or_else(|_| {
        Err(AppError::Internal(
            "Ingest worker panicked; this attempt failed".into(),
        ))
    })
}

impl IngestService {
    pub fn new(
        control: DynControlStore,
        analytics: DynAnalyticsStore,
        events: DynEventBus,
        config: Arc<Config>,
        image_content: Arc<TskImageContentReader>,
    ) -> Self {
        let ingest_slots = Arc::new(tokio::sync::Semaphore::new(config.max_ingest_jobs));
        let execution_governor = Arc::new(ExecutionGovernor::with_slot_limit(
            config.analysis_worker_slots,
        ));
        let artifact_batch_sequence = Arc::new(AtomicU64::new(analytics.watermark() + 1));
        let service = Self {
            control,
            analytics,
            events,
            config,
            image_content,
            ingest_slots,
            execution_governor,
            execution_mode: false,
            execution_light_limit: None,
            execution_plan: None,
            execution_abort: None,
            artifact_batch_sequence,
            analysis_cancellations: Arc::new(Mutex::new(HashMap::new())),
            activity: Arc::new(crate::deletion::ActivityRegistry::default()),
        };
        if let Err(error) = service.recover_pending_derived_imports() {
            tracing::error!(error = %error, "could not replay pending derived-file imports");
        }
        service
    }

    pub(crate) fn with_activity(
        mut self,
        activity: Arc<crate::deletion::ActivityRegistry>,
    ) -> Self {
        self.activity = activity;
        self
    }

    pub fn start_bitlocker_image(
        &self,
        source: DataSourceRecord,
        job: JobRecord,
        techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        let lease = self.activity.track(&source.case_id, Some(&source.id))?;
        let service = self.clone();
        tokio::spawn(async move {
            let _lease = lease;
            let permit = match service.ingest_slots.clone().acquire_owned().await {
                Ok(permit) => permit,
                Err(error) => {
                    tracing::error!(source_id = %source.id, job_id = %job.id, error = %error, "ingest scheduler closed");
                    crate::bitlocker::remove_lease(&source.id);
                    return;
                }
            };
            let worker = service.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _activity_lease = _lease;
                let fallback_techniques = techniques.clone();
                if let Err(error) = guarded_ingest(|| {
                    worker.run_bitlocker_image(source.clone(), job.clone(), techniques)
                }) {
                    tracing::error!(source_id = %source.id, job_id = %job.id, error = %error, "BitLocker image ingest failed");
                    worker.mark_source_techniques_blocked(
                        fallback_techniques,
                        "Unlocked source catalog failed before technique execution",
                    );
                    let source_id = source.id.clone();
                    worker.mark_failed(source, job, error);
                    crate::bitlocker::remove_lease(&source_id);
                }
            })
            .await;
            if let Err(error) = result {
                tracing::error!(error = %error, "BitLocker ingest worker terminated unexpectedly");
            }
        });
        Ok(())
    }

    pub fn start_disk_image(
        &self,
        source: DataSourceRecord,
        job: JobRecord,
        techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        let lease = self.activity.track(&source.case_id, Some(&source.id))?;
        let service = self.clone();
        tokio::spawn(async move {
            let _lease = lease;
            let permit = match service.ingest_slots.clone().acquire_owned().await {
                Ok(permit) => permit,
                Err(error) => {
                    tracing::error!(source_id = %source.id, job_id = %job.id, error = %error, "ingest scheduler closed");
                    return;
                }
            };
            let worker = service.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _activity_lease = _lease;
                let fallback_techniques = techniques.clone();
                if let Err(error) = guarded_ingest(|| {
                    worker.run_disk_image(source.clone(), job.clone(), techniques)
                }) {
                    tracing::error!(source_id = %source.id, job_id = %job.id, error = %error, "disk-image ingest failed");
                    worker.mark_source_techniques_blocked(
                        fallback_techniques,
                        "Source catalog failed before technique execution",
                    );
                    worker.mark_failed(source, job, error);
                }
            })
            .await;
            if let Err(error) = result {
                tracing::error!(error = %error, "disk-image ingest worker terminated unexpectedly");
            }
        });
        Ok(())
    }

    pub fn start_logical_source(
        &self,
        source: DataSourceRecord,
        job: JobRecord,
        techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        let lease = self.activity.track(&source.case_id, Some(&source.id))?;
        let service = self.clone();
        tokio::spawn(async move {
            let _lease = lease;
            let permit = match service.ingest_slots.clone().acquire_owned().await {
                Ok(permit) => permit,
                Err(error) => {
                    tracing::error!(source_id = %source.id, job_id = %job.id, error = %error, "ingest scheduler closed");
                    return;
                }
            };
            let worker = service.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _activity_lease = _lease;
                let fallback_techniques = techniques.clone();
                if let Err(error) = guarded_ingest(|| match source.kind.as_str() {
                    "memory-dump" => worker.run_memory_dump(source.clone(), job.clone(), techniques),
                    "directory" => worker.run_directory(source.clone(), job.clone(), techniques),
                    _ => Err(AppError::BadRequest("unsupported logical source".into())),
                }) {
                    tracing::error!(source_id = %source.id, job_id = %job.id, error = %error, "logical source ingest failed");
                    worker.mark_source_techniques_blocked(
                        fallback_techniques,
                        "Source indexing failed before technique execution",
                    );
                    worker.mark_failed(source, job, error);
                }
            })
            .await;
            if let Err(error) = result {
                tracing::error!(error = %error, "logical source ingest worker terminated unexpectedly");
            }
        });
        Ok(())
    }

    pub fn start_analysis(
        &self,
        source: DataSourceRecord,
        job: JobRecord,
        techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        let lease = self.activity.track(&source.case_id, Some(&source.id))?;
        let cancellation = Arc::new(AnalysisCancellation::default());
        if let Ok(mut active) = self.analysis_cancellations.lock() {
            active.insert(job.id.clone(), cancellation.clone());
        } else {
            tracing::error!(job_id = %job.id, "analysis cancellation registry is poisoned");
        }
        let service = self.clone();
        tokio::spawn(async move {
            let _lease = lease;
            if cancellation.is_cancelled() {
                service.mark_analysis_cancelled(
                    job.clone(),
                    techniques.clone(),
                    ANALYSIS_CANCELLED,
                );
                service.unregister_analysis(&job.id);
                return;
            }
            let permit = tokio::select! {
                permit = service.ingest_slots.clone().acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(error) => {
                        tracing::error!(source_id = %source.id, job_id = %job.id, error = %error, "analysis scheduler closed");
                        service.unregister_analysis(&job.id);
                        return;
                    }
                },
                _ = cancellation.notify.notified() => {
                    service.mark_analysis_cancelled(job.clone(), techniques.clone(), ANALYSIS_CANCELLED);
                    service.unregister_analysis(&job.id);
                    return;
                }
            };
            let worker = service.clone();
            let cleanup_job_id = job.id.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _activity_lease = _lease;
                let fallback_techniques = techniques.clone();
                if cancellation.is_cancelled() {
                    worker.mark_analysis_cancelled(job, fallback_techniques, ANALYSIS_CANCELLED);
                    return;
                }
                if let Err(error) = guarded_ingest(|| worker.run_analysis(source.clone(), job.clone(), techniques)) {
                    if cancellation.is_cancelled() {
                        worker.mark_analysis_cancelled(job, fallback_techniques, ANALYSIS_CANCELLED);
                    } else {
                        tracing::error!(source_id = %source.id, job_id = %job.id, error = %error, "analysis run failed");
                        worker.mark_analysis_failed(job, fallback_techniques, error);
                    }
                }
            })
            .await;
            service.unregister_analysis(&cleanup_job_id);
            if let Err(error) = result {
                tracing::error!(error = %error, "analysis worker terminated unexpectedly");
            }
        });
        Ok(())
    }

    pub fn request_analysis_cancel(&self, job_id: &str) -> bool {
        let cancellation = self
            .analysis_cancellations
            .lock()
            .ok()
            .and_then(|active| active.get(job_id).cloned());
        if let Some(cancellation) = cancellation {
            cancellation.cancel();
            self.execution_governor.changed.notify_all();
            true
        } else {
            false
        }
    }

    pub fn is_analysis_cancellable(&self, job_id: &str) -> bool {
        self.analysis_cancellations
            .lock()
            .ok()
            .and_then(|active| active.get(job_id).cloned())
            .is_some_and(|cancellation| !cancellation.is_cancelled())
    }

    fn unregister_analysis(&self, job_id: &str) {
        if let Ok(mut active) = self.analysis_cancellations.lock() {
            active.remove(job_id);
        }
    }

    fn analysis_cancelled(&self, job_id: &str) -> bool {
        self.analysis_cancellations
            .lock()
            .ok()
            .and_then(|active| active.get(job_id).cloned())
            .is_some_and(|cancellation| cancellation.is_cancelled())
    }

    fn technique_cancelled(&self, technique: &ScheduledTechnique) -> bool {
        if self
            .execution_abort
            .as_ref()
            .is_some_and(|abort| abort.load(Ordering::Acquire))
        {
            return true;
        }
        technique
            .job
            .parent_job_id
            .as_deref()
            .is_some_and(|job_id| self.analysis_cancelled(job_id))
    }

    fn run_analysis(
        &self,
        source: DataSourceRecord,
        mut job: JobRecord,
        mut techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        if self.analysis_cancelled(&job.id) {
            self.mark_analysis_cancelled(job, techniques, ANALYSIS_CANCELLED);
            return Ok(());
        }
        job.status = "running".into();
        job.phase = "selecting-inputs".into();
        job.message = format!(
            "Selecting indexed inputs for {} techniques",
            techniques.len()
        );
        job.started_at = Some(now());
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "job.updated", &job);

        let outcome = match source.kind.as_str() {
            "memory-dump" => self.run_memory_techniques(&source, &mut techniques)?,
            "directory" => {
                let root = PathBuf::from(&source.canonical_path);
                validate_directory_root(&root)?;
                let (mut candidates, overflow) =
                    self.collect_indexed_candidates(&source, &techniques)?;
                job.phase = "techniques".into();
                job.message = format!("Running {} selected techniques", techniques.len());
                self.control.update_job(&job)?;
                self.publish_nonfatal(&job.case_id, "job.updated", &job);
                self.run_directory_techniques(
                    &root,
                    &source,
                    &mut techniques,
                    &mut candidates,
                    &overflow,
                )
            }
            "disk-image" => {
                crate::image_representation::resolve(&self.config.data_dir, &source)?;
                if let Err(error) = self
                    .image_content
                    .ensure_companion_index(&source.case_id, &source)
                {
                    // A read-only or older derived catalog must remain usable;
                    // companion queries still work without the optional index.
                    tracing::warn!(error = %error, "could not index image companion lookups");
                }
                let (mut candidates, overflow) =
                    self.collect_indexed_candidates(&source, &techniques)?;
                job.phase = "techniques".into();
                job.message = format!(
                    "Staging image-backed inputs for {} selected techniques",
                    techniques.len()
                );
                self.control.update_job(&job)?;
                self.publish_nonfatal(&job.case_id, "job.updated", &job);
                self.run_image_techniques(&source, &mut techniques, &mut candidates, &overflow)
            }
            other => {
                return Err(AppError::BadRequest(format!(
                    "unsupported data-source kind '{other}'"
                )));
            }
        };

        self.update_analysis_source_summary(&source, &techniques, outcome.derived.len() as u64)?;

        if self.analysis_cancelled(&job.id) {
            self.mark_analysis_cancelled(job, techniques, ANALYSIS_CANCELLED);
            return Ok(());
        }

        let completed = techniques
            .iter()
            .filter(|technique| technique.run.status == "complete")
            .count();
        let skipped = techniques
            .iter()
            .filter(|technique| technique.run.status == "skipped")
            .count();
        let failed = techniques
            .iter()
            .filter(|technique| technique.run.status == "failed")
            .count();
        job.status = if failed > 0 { "failed" } else { "complete" }.into();
        job.phase = job.status.clone();
        job.processed = techniques.len() as u64;
        job.total = Some(techniques.len() as u64);
        job.warning_count = outcome.warnings;
        job.message = format!(
            "Analysis finished: {completed} complete, {skipped} skipped, {failed} failed; processed {} inputs and committed {} artifacts",
            outcome.processed, outcome.artifacts
        );
        job.error = (failed > 0).then(|| format!("{failed} selected techniques failed"));
        job.completed_at = Some(now());
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        Ok(())
    }

    fn update_analysis_source_summary(
        &self,
        admission_source: &DataSourceRecord,
        techniques: &[ScheduledTechnique],
        own_derived_delta: u64,
    ) -> AppResult<()> {
        let _summary = self
            .execution_governor
            .source_summaries
            .lock()
            .map_err(|_| AppError::Unavailable("source summary coordinator unavailable".into()))?;
        let artifact_count = self
            .analytics
            .current_artifact_count(&admission_source.case_id, &admission_source.id)?;
        let technique_ids = techniques
            .iter()
            .map(|technique| technique.definition.manifest.id.clone())
            .collect::<Vec<_>>();
        // Exactly one narrow atomic delta per parent after its tasks drain.
        // Control owns the latest-row read and historical append-if-absent
        // union. Concurrent edits to name/path/status/error are never written.
        let source = self.control.merge_analysis_source_summary(
            &admission_source.case_id,
            &admission_source.id,
            own_derived_delta,
            artifact_count,
            &technique_ids,
            &now(),
        )?;
        // Ordered with the update under this separate lock: an older snapshot
        // must not be published after a newer same-source summary.
        self.publish_nonfatal(&source.case_id, "source.updated", &source);
        Ok(())
    }

    fn collect_indexed_candidates(
        &self,
        source: &DataSourceRecord,
        techniques: &[ScheduledTechnique],
    ) -> AppResult<(
        HashMap<String, Vec<TechniqueCandidate>>,
        HashMap<String, u64>,
    )> {
        let file_techniques = techniques
            .iter()
            .filter(|technique| {
                technique.definition.uses_file_runner()
                    && technique.definition.manifest.id != "org.martyrdom.windows.efs-recovery"
            })
            .collect::<Vec<_>>();
        let matchers = file_techniques
            .iter()
            .map(|technique| technique.definition.prepared_matcher())
            .collect::<Vec<_>>();
        let catalog_matcher = PreparedCatalogMatcher::new(&matchers);
        let mut candidates = techniques
            .iter()
            .map(|technique| (technique.definition.manifest.id.clone(), Vec::new()))
            .collect::<HashMap<_, Vec<TechniqueCandidate>>>();
        let overflow = techniques
            .iter()
            .map(|technique| (technique.definition.manifest.id.clone(), 0_u64))
            .collect::<HashMap<_, u64>>();
        if !file_techniques.is_empty() {
            let canonical_root = Path::new(&source.canonical_path);
            let mut matched_indices = Vec::new();
            self.analytics
                .scan_candidate_files(&source.case_id, &source.id, &mut |file| {
                    if !matches!(file.allocation.as_str(), "allocated" | "derived") {
                        return Ok(());
                    }
                    let Some(size) = file.size else {
                        return Ok(());
                    };
                    let relative_path = PathBuf::from(&file.path);
                    let selector_path = if source.kind == "directory" {
                        canonical_root.join(&relative_path)
                    } else {
                        relative_path.clone()
                    };
                    let selector = PreparedFileMatch::new(&selector_path, &relative_path);
                    catalog_matcher.matching_indices_into(
                        &selector,
                        &file.mime_type,
                        size,
                        &mut matched_indices,
                    );
                    for &matched_index in &matched_indices {
                        let technique = file_techniques[matched_index];
                        let bucket = candidates
                            .get_mut(&technique.definition.manifest.id)
                            .expect("candidate bucket exists");
                        bucket.push(TechniqueCandidate {
                            file_id: file.id.clone(),
                            relative_path: relative_path.clone(),
                            size,
                            content_path: file.content_path.as_deref().map(PathBuf::from),
                            derivation_depth: file.derivation_depth,
                            content_sha256: file.content_sha256.clone(),
                            ancestry_hashes: file.ancestry_hashes.clone(),
                        });
                    }
                    Ok(())
                })?;
        }

        if source.kind == "disk-image" {
            if let Some(technique) = techniques.iter().find(|technique| {
                technique.definition.manifest.id == "org.martyrdom.windows.efs-recovery"
                    && technique.definition.uses_file_runner()
            }) {
                let bucket = candidates
                    .get_mut(&technique.definition.manifest.id)
                    .expect("candidate bucket exists");
                for group in self.image_content.ntfs_efs_groups(
                    &source.case_id,
                    source,
                    self.config.max_technique_inputs,
                    technique_input_byte_limit(technique, self.config.max_technique_stage_bytes),
                    self.config.max_technique_stage_bytes,
                )? {
                    bucket.push(TechniqueCandidate {
                        file_id: group.data_file_id,
                        relative_path: PathBuf::from(group.source_path),
                        size: group.ciphertext_size,
                        content_path: None,
                        derivation_depth: 0,
                        content_sha256: None,
                        ancestry_hashes: Vec::new(),
                    });
                }
            }
            if let Some(technique) = techniques.iter().find(|technique| {
                technique.definition.manifest.id == "org.martyrdom.windows.usn"
                    && technique.definition.uses_file_runner()
            }) {
                let bucket = candidates
                    .get_mut(&technique.definition.manifest.id)
                    .expect("candidate bucket exists");
                let mut known = bucket
                    .iter()
                    .map(|candidate| candidate.file_id.clone())
                    .collect::<HashSet<_>>();
                for stream in self
                    .image_content
                    .ntfs_usn_journal_streams(&source.case_id, source)?
                {
                    let relative_path = PathBuf::from(&stream.source_path);
                    if known.insert(stream.file_id.clone())
                        && technique.definition.matches_file_in_source(
                            &relative_path,
                            &relative_path,
                            "application/octet-stream",
                            stream.size,
                        )
                    {
                        bucket.push(TechniqueCandidate {
                            file_id: stream.file_id,
                            relative_path,
                            size: stream.size,
                            content_path: None,
                            derivation_depth: 0,
                            content_sha256: None,
                            ancestry_hashes: Vec::new(),
                        });
                    }
                }
            }
        }
        Ok((candidates, overflow))
    }

    // A failure can arrive after sibling workers committed results. Recover the
    // latest counters rather than writing the initial queued snapshots over them.
    fn refresh_job(&self, job: &mut JobRecord) {
        if let Ok(Some(current)) = self
            .control
            .get_job(&job.case_id, &job.data_source_id, &job.id)
        {
            *job = current;
        }
    }

    fn unfinished_techniques(
        &self,
        mut techniques: Vec<ScheduledTechnique>,
    ) -> Vec<ScheduledTechnique> {
        let Some(first) = techniques.first() else {
            return techniques;
        };
        let mut runs: HashMap<_, _> = self
            .control
            .list_module_runs(&first.run.case_id, &first.run.data_source_id)
            .unwrap_or_default()
            .into_iter()
            .map(|run| (run.id.clone(), run))
            .collect();
        techniques.retain_mut(|technique| {
            if let Some(run) = runs.remove(&technique.run.id) {
                technique.run = run;
            }
            if matches!(
                technique.run.status.as_str(),
                "complete" | "failed" | "skipped" | "cancelled"
            ) {
                return false;
            }
            self.refresh_job(&mut technique.job);
            true
        });
        techniques
    }

    fn mark_analysis_cancelled(
        &self,
        mut job: JobRecord,
        techniques: Vec<ScheduledTechnique>,
        reason: &str,
    ) {
        self.refresh_job(&mut job);
        for mut technique in self.unfinished_techniques(techniques) {
            self.finish_technique(&mut technique, "cancelled", "cancelled", reason, None);
            self.remove_technique_stage_root_by_ids(
                &technique.run.case_id,
                &technique.run.data_source_id,
                &technique.run.id,
            );
        }
        job.status = "cancelled".into();
        job.phase = "cancelled".into();
        job.error = None;
        job.message = reason.into();
        job.completed_at = Some(now());
        let _ = self.control.update_job(&job);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        self.publish_nonfatal(
            &job.case_id,
            "case.notice",
            &json!({ "level": "info", "message": reason, "jobId": job.id }),
        );
    }

    fn mark_analysis_failed(
        &self,
        mut job: JobRecord,
        techniques: Vec<ScheduledTechnique>,
        error: AppError,
    ) {
        let message = error.to_string();
        self.refresh_job(&mut job);
        for mut technique in self.unfinished_techniques(techniques) {
            self.finish_technique(
                &mut technique,
                "failed",
                "analysis-failed",
                "Analysis failed before this technique completed",
                Some(message.clone()),
            );
        }
        job.status = "failed".into();
        job.phase = "failed".into();
        job.error = Some(message.clone());
        job.message = "Analysis failed; the indexed source remains available".into();
        job.completed_at = Some(now());
        let _ = self.control.update_job(&job);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        self.publish_nonfatal(
            &job.case_id,
            "case.notice",
            &json!({ "level": "error", "message": message }),
        );
    }

    fn run_directory(
        &self,
        mut source: DataSourceRecord,
        mut job: JobRecord,
        mut techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        source.status = "ingesting".into();
        source.updated_at = now();
        job.status = "running".into();
        job.phase = "enumerating".into();
        job.message = "Indexing logical directory without following symbolic links".into();
        job.started_at = Some(now());
        self.control.update_source(&source)?;
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "source.updated", &source);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);

        let root = PathBuf::from(&source.canonical_path);
        validate_directory_root(&root)?;
        let mut rows = Vec::with_capacity(self.config.ingest_batch_rows);
        let mut candidates = techniques
            .iter()
            .map(|technique| (technique.definition.manifest.id.clone(), Vec::new()))
            .collect::<HashMap<_, Vec<TechniqueCandidate>>>();
        let matchers = techniques
            .iter()
            .map(|technique| technique.definition.prepared_matcher())
            .collect::<Vec<_>>();
        let file_matchers = techniques
            .iter()
            .zip(&matchers)
            .filter(|(technique, _)| technique.definition.uses_file_runner())
            .collect::<Vec<_>>();
        let candidate_overflow = techniques
            .iter()
            .map(|technique| (technique.definition.manifest.id.clone(), 0_u64))
            .collect::<HashMap<_, u64>>();
        let root_id = Ulid::new().to_string();
        let root_metadata = fs::metadata(&root)?;
        rows.push(file_record(
            &job.case_id,
            &source.id,
            root_id.clone(),
            None,
            &root,
            Path::new("."),
            &root_metadata,
            true,
        ));
        let mut stack = vec![(root.clone(), PathBuf::from("."), root_id)];
        let mut batch_sequence = 1_u64;
        let mut committed_batches = 0_u64;
        let mut processed = 0_u64;
        let mut warnings = 0_u64;

        while let Some((directory, relative_directory, parent_id)) = stack.pop() {
            let resolved_directory = match validate_enumeration_directory(&root, &directory) {
                Ok(path) => path,
                Err(error) => {
                    warnings += 1;
                    tracing::warn!(path = %directory.display(), error = %error, "directory failed containment validation");
                    continue;
                }
            };
            let read_dir = match fs::read_dir(&resolved_directory) {
                Ok(entries) => entries,
                Err(error) => {
                    warnings += 1;
                    tracing::warn!(path = %directory.display(), error = %error, "directory could not be enumerated");
                    continue;
                }
            };
            for entry in read_dir {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(error = %error, "directory entry could not be read");
                        continue;
                    }
                };
                if let Ok(file_type) = entry.file_type()
                    && (file_type.is_symlink() || (!file_type.is_file() && !file_type.is_dir()))
                {
                    warnings += 1;
                    continue;
                }
                let path = entry.path();
                let metadata = match fs::symlink_metadata(&path) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(path = %path.display(), error = %error, "entry metadata unavailable");
                        continue;
                    }
                };
                if metadata.file_type().is_symlink() {
                    warnings += 1;
                    continue;
                }
                if !metadata.is_file() && !metadata.is_dir() {
                    warnings += 1;
                    continue;
                }
                let relative = if relative_directory == Path::new(".") {
                    PathBuf::from(entry.file_name())
                } else {
                    relative_directory.join(entry.file_name())
                };
                let id = Ulid::new().to_string();
                let is_directory = metadata.is_dir();
                let record = file_record(
                    &job.case_id,
                    &source.id,
                    id.clone(),
                    Some(parent_id.clone()),
                    &path,
                    &relative,
                    &metadata,
                    is_directory,
                );
                if !is_directory && !file_matchers.is_empty() {
                    let selector = PreparedFileMatch::new(&path, &relative);
                    for (technique, matcher) in &file_matchers {
                        if matcher.matches(&selector, &record.mime_type, metadata.len()) {
                            let matches = candidates
                                .get_mut(&technique.definition.manifest.id)
                                .expect("candidate bucket exists");
                            matches.push(TechniqueCandidate {
                                file_id: record.id.clone(),
                                relative_path: relative.clone(),
                                size: metadata.len(),
                                content_path: None,
                                derivation_depth: 0,
                                content_sha256: None,
                                ancestry_hashes: Vec::new(),
                            });
                        }
                    }
                }
                rows.push(record);
                if is_directory {
                    stack.push((path, relative, id));
                }
                if rows.len() >= self.config.ingest_batch_rows {
                    processed += self.flush_file_batch(
                        &source,
                        &mut job,
                        &mut rows,
                        batch_sequence,
                        warnings,
                    )? as u64;
                    committed_batches += 1;
                    batch_sequence += 1;
                    source.file_count = processed;
                    source.updated_at = now();
                    self.control.update_source(&source)?;
                }
            }
        }
        if !rows.is_empty() {
            processed +=
                self.flush_file_batch(&source, &mut job, &mut rows, batch_sequence, warnings)?
                    as u64;
            committed_batches += 1;
        }

        let technique_outcome = if techniques.is_empty() {
            TechniqueOutcome::default()
        } else {
            source.status = "analyzing".into();
            source.file_count = processed;
            source.updated_at = now();
            job.phase = "techniques".into();
            job.message = format!(
                "Indexed {processed} entries; running {} selected techniques",
                techniques.len()
            );
            self.control.update_source(&source)?;
            self.control.update_job(&job)?;
            self.publish_nonfatal(&job.case_id, "source.updated", &source);
            self.publish_nonfatal(&job.case_id, "job.updated", &job);
            self.run_directory_techniques(
                &root,
                &source,
                &mut techniques,
                &mut candidates,
                &candidate_overflow,
            )
        };

        source.status = "ready".into();
        source.file_count = processed.saturating_add(technique_outcome.derived.len() as u64);
        source.artifact_count = self
            .analytics
            .current_artifact_count(&source.case_id, &source.id)?;
        source.updated_at = now();
        job.status = "complete".into();
        job.phase = "complete".into();
        job.processed = processed;
        job.total = Some(processed);
        job.warning_count = warnings + technique_outcome.warnings;
        job.message = if techniques.is_empty() {
            indexing_summary(processed, committed_batches, false)
        } else {
            format!(
                "Indexed {processed} entries and produced {} artifacts from {} selected techniques",
                technique_outcome.artifacts,
                techniques.len()
            )
        };
        job.completed_at = Some(now());
        self.control.update_source(&source)?;
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "source.updated", &source);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        Ok(())
    }

    fn run_bitlocker_image(
        &self,
        mut source: DataSourceRecord,
        mut job: JobRecord,
        mut techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        const MAX_UNLOCKED_OBJECTS: u64 = 5_000_000;
        source.status = "ingesting".into();
        source.updated_at = now();
        job.status = "running".into();
        job.phase = "cataloging-unlocked-volume".into();
        job.message =
            "Cataloging the unlocked BitLocker volume through the read-only worker lease".into();
        job.started_at = Some(now());
        self.control.update_source(&source)?;
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "source.updated", &source);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);

        let roots = crate::bitlocker::root_objects(&source.id)?;
        let mut parents = VecDeque::<String>::new();
        let mut root_ids = HashSet::<String>::new();
        let mut directory_paths = HashMap::<String, String>::new();
        for root in roots {
            let kind = root
                .metadata
                .get("kind")
                .and_then(serde_json::Value::as_str);
            if matches!(kind, Some("file_system" | "file")) {
                root_ids.insert(root.object_id.clone());
                directory_paths.insert(root.object_id.clone(), String::new());
                parents.push_back(root.object_id);
            }
        }
        if parents.is_empty() {
            return Err(AppError::Unavailable(
                "BitLocker unlock succeeded but exposed no enumerable filesystem; the bridge retained only a raw decrypted-volume projection"
                    .into(),
            ));
        }

        let mut rows = Vec::with_capacity(self.config.ingest_batch_rows);
        let mut seen_objects = HashSet::<String>::new();
        let mut enumerated_directories = HashSet::<String>::new();
        let mut processed = 0_u64;
        let mut batch_sequence = 1_u64;
        let mut committed_batches = 0_u64;
        while let Some(parent) = parents.pop_front() {
            if !enumerated_directories.insert(parent.clone()) {
                continue;
            }
            let mut cursor = None;
            loop {
                let (objects, next) =
                    crate::bitlocker::enumerate(&source.id, Some(&parent), cursor.as_deref())?;
                for mut object in objects {
                    if !seen_objects.insert(object.object_id.clone()) {
                        continue;
                    }
                    processed = processed.saturating_add(1);
                    if processed > MAX_UNLOCKED_OBJECTS {
                        return Err(AppError::PayloadTooLarge(format!(
                            "unlocked BitLocker catalog exceeds the {MAX_UNLOCKED_OBJECTS}-object safety limit"
                        )));
                    }
                    if object
                        .metadata
                        .get("kind")
                        .and_then(serde_json::Value::as_str)
                        != Some("file")
                    {
                        continue;
                    }
                    let parent_path = directory_paths
                        .get(&parent)
                        .map(String::as_str)
                        .unwrap_or("");
                    object.path = if parent_path.is_empty() {
                        object.name.clone()
                    } else {
                        format!("{}/{}", parent_path.trim_end_matches('/'), object.name)
                    };
                    let entry_type = object
                        .metadata
                        .get("entry_type")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown");
                    if entry_type == "directory" {
                        directory_paths.insert(object.object_id.clone(), object.path.clone());
                        parents.push_back(object.object_id.clone());
                    }
                    rows.push(bitlocker_file_record(
                        &job.case_id,
                        &source,
                        object,
                        &root_ids,
                    ));
                    if rows.len() >= self.config.ingest_batch_rows {
                        self.flush_file_batch(&source, &mut job, &mut rows, batch_sequence, 0)?;
                        committed_batches += 1;
                        batch_sequence += 1;
                        source.file_count = job.processed;
                        source.updated_at = now();
                        self.control.update_source(&source)?;
                    }
                }
                cursor = next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        if !rows.is_empty() {
            self.flush_file_batch(&source, &mut job, &mut rows, batch_sequence, 0)?;
            committed_batches += 1;
        }

        // The unlocked lease now backs ordinary bounded file reads. Source-time
        // automatic techniques are intentionally not launched here: several
        // image-only companion resolvers still depend on a durable TSK SQLite
        // catalog. An explicit analysis run can safely consume ordinary files
        // through the lease-backed content adapter without overstating that
        // unsupported companion coverage.
        for technique in &mut techniques {
            self.finish_technique(
                technique,
                "skipped",
                "explicit-analysis-required",
                "Unlocked BitLocker files were indexed; start an explicit analysis run for lease-backed file techniques",
                None,
            );
        }

        source.status = "ready".into();
        source.file_count = job.processed;
        source.artifact_count = self
            .analytics
            .current_artifact_count(&source.case_id, &source.id)?;
        source.updated_at = now();
        job.status = "complete".into();
        job.phase = "complete".into();
        job.total = Some(job.processed);
        job.message = indexing_summary(job.processed, committed_batches, false);
        job.completed_at = Some(now());
        self.control.update_source(&source)?;
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "source.updated", &source);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        Ok(())
    }

    fn run_disk_image(
        &self,
        mut source: DataSourceRecord,
        mut job: JobRecord,
        techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        source.status = "ingesting".into();
        source.updated_at = now();
        job.status = "running".into();
        job.phase = "preparing-image".into();
        job.message = "Preparing disk image representation".into();
        job.started_at = Some(now());
        self.control.update_source(&source)?;
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "source.updated", &source);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);

        let spec = crate::image_representation::prepare(&self.config.data_dir, &source)?;
        job.phase = "cataloging".into();
        let logical = crate::image::is_ad1(&spec.primary);
        job.message = if logical {
            "Cataloging AD1 logical image".into()
        } else {
            "Cataloging disk image with The Sleuth Kit".into()
        };
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        let workspace = self
            .config
            .data_dir
            .join("cases")
            .join(&job.case_id)
            .join("sources")
            .join(&source.id);
        fs::create_dir_all(&workspace)?;
        let catalog_path = workspace.join("tsk.sqlite");
        if catalog_path.exists() {
            fs::remove_file(&catalog_path)?;
        }

        let message = if logical {
            crate::image_content::ad1_catalog::create(&catalog_path, &source, &spec.primary)?;
            "Importing AD1 logical image catalog".into()
        } else {
            Self::catalog_tsk_image(&catalog_path, &spec)?
        };
        self.import_image_catalog(source, job, techniques, catalog_path, message)
    }

    fn catalog_tsk_image(
        catalog_path: &Path,
        spec: &crate::image::DiskImageSpec,
    ) -> AppResult<String> {
        let command_name =
            std::env::var_os("MARTYRDOM_TSK_LOADDB").unwrap_or_else(|| "tsk_loaddb".into());
        let mut catalog_command = crate::background_command(&command_name);
        if let Some(image_type) = spec.tsk_image_type {
            catalog_command.arg("-i").arg(image_type);
        }
        let mut catalog = catalog_command
            .arg("-d")
            .arg(&catalog_path)
            .args(&spec.segments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                AppError::Unavailable(format!(
                    "could not start The Sleuth Kit catalog worker '{}': {error}",
                    Path::new(&command_name).display()
                ))
            })?;
        // Drain before waiting so noisy images cannot fill the pipe or cause
        // the desktop to buffer the entire cataloger's diagnostic stream.
        let stderr = catalog
            .stderr
            .take()
            .map(read_catalog_tail)
            .unwrap_or_default();
        if !catalog.wait()?.success() {
            let detail = stderr.trim();
            let detail = if detail.chars().count() > 8_000 {
                detail
                    .chars()
                    .rev()
                    .take(8_000)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>()
            } else {
                detail.to_owned()
            };
            return Err(AppError::Unavailable(format!(
                "The Sleuth Kit could not open this {}{}{}",
                spec.format,
                if detail.is_empty() { "" } else { ": " },
                detail
            )));
        }
        if !catalog_path.is_file() {
            return Err(AppError::Internal(
                "The Sleuth Kit completed without producing a catalog".into(),
            ));
        }
        let catalog_quality = inspect_tsk_catalog(catalog_path, stderr.as_bytes())?;
        Ok(format!(
            "Importing {} catalog ({} filesystem{}, {} partition record{})",
            spec.format,
            catalog_quality.filesystem_count,
            if catalog_quality.filesystem_count == 1 {
                ""
            } else {
                "s"
            },
            catalog_quality.partition_count,
            if catalog_quality.partition_count == 1 {
                ""
            } else {
                "s"
            }
        ))
    }

    fn import_image_catalog(
        &self,
        mut source: DataSourceRecord,
        mut job: JobRecord,
        mut techniques: Vec<ScheduledTechnique>,
        catalog_path: PathBuf,
        message: String,
    ) -> AppResult<()> {
        if let Err(error) = self
            .image_content
            .ensure_companion_index(&source.case_id, &source)
        {
            tracing::warn!(error = %error, "could not index image companion lookups");
        }
        job.phase = "importing".into();
        job.message = message;
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "job.updated", &job);

        let mut warnings = 0_u64;
        // Logical AD1 collections have no raw filesystem or NTFS journal stream.
        let usn_streams = if crate::image::is_ad1(Path::new(&source.canonical_path)) {
            Vec::new()
        } else {
            self.image_content.ntfs_usn_journal_streams(&source.case_id, &source)
                .unwrap_or_else(|error| {
                    warnings += 1;
                    tracing::warn!(error = %error, "could not enrich the image catalog with an NTFS USN journal stream");
                    Vec::new()
                })
        };
        let connection = rusqlite::Connection::open(&catalog_path)?;
        let total = connection.query_row(
            "SELECT COUNT(*) FROM tsk_files \
             WHERE CAST(name AS BLOB) NOT IN (X'2E',X'2E2E')",
            [],
            |row| row.get::<_, i64>(0),
        )?;
        job.total = Some(total.max(0) as u64);
        self.control.update_job(&job)?;

        let mut statement = connection.prepare(
            "SELECT f.obj_id, CASE WHEN parent.obj_id IS NULL THEN NULL ELSE objects.par_obj_id END, \
             f.fs_obj_id, CAST(f.name AS BLOB), \
             CAST(COALESCE(f.parent_path,'') AS BLOB), \
             CAST(COALESCE(f.extension,'') AS BLOB), \
             CAST(COALESCE(f.mime_type,'') AS BLOB), f.size, f.crtime, f.mtime, f.atime, \
             COALESCE(f.dir_type,0), COALESCE(f.meta_type,0), COALESCE(f.dir_flags,0), \
             COALESCE(f.meta_flags,0), COALESCE(f.mode,0), f.uid, f.gid \
             FROM tsk_files f \
             JOIN tsk_objects objects ON objects.obj_id=f.obj_id \
             LEFT JOIN tsk_files parent ON parent.obj_id=objects.par_obj_id \
             WHERE CAST(f.name AS BLOB) NOT IN (X'2E',X'2E2E') ORDER BY f.obj_id",
        )?;
        let mut query = statement.query([])?;
        let mut rows = Vec::with_capacity(self.config.ingest_batch_rows);
        let mut batch_sequence = 1_u64;
        let mut committed_batches = 0_u64;
        let mut processed = 0_u64;
        while let Some(row) = query.next()? {
            rows.push(tsk_file_record(&job.case_id, &source, row)?);
            if rows.len() >= self.config.ingest_batch_rows {
                processed +=
                    self.flush_file_batch(&source, &mut job, &mut rows, batch_sequence, warnings)?
                        as u64;
                committed_batches += 1;
                batch_sequence += 1;
                source.file_count = processed;
                source.updated_at = now();
                self.control.update_source(&source)?;
            }
        }
        for stream in usn_streams
            .iter()
            .filter(|stream| stream.file_id.contains(":ntfs-usn:"))
        {
            rows.push(ntfs_named_stream_file_record(&job.case_id, &source, stream));
            if rows.len() >= self.config.ingest_batch_rows {
                processed +=
                    self.flush_file_batch(&source, &mut job, &mut rows, batch_sequence, warnings)?
                        as u64;
                committed_batches += 1;
                batch_sequence += 1;
            }
        }
        if !rows.is_empty() {
            processed +=
                self.flush_file_batch(&source, &mut job, &mut rows, batch_sequence, warnings)?
                    as u64;
            committed_batches += 1;
        }

        for technique in &mut techniques {
            if technique.definition.manifest.mode == TechniqueMode::DataSource {
                self.finish_technique(
                    technique,
                    "skipped",
                    "runner-unsupported",
                    "Data-source technique requires a dedicated source adapter and was not fed ordinary image files",
                    None,
                );
            } else {
                self.finish_technique(
                    technique,
                    "skipped",
                    "blocked",
                    "Image-backed file technique execution is blocked during initial ingest until source-backed staging runs through the analysis boundary",
                    None,
                );
            }
        }

        source.status = "ready".into();
        source.file_count = processed;
        source.updated_at = now();
        job.status = "complete".into();
        job.phase = "complete".into();
        job.processed = processed;
        job.total = Some(processed);
        job.warning_count = warnings + techniques.len() as u64;
        job.message = if techniques.is_empty() {
            indexing_summary(processed, committed_batches, true)
        } else {
            format!(
                "Indexed {processed} image entries; {} selected techniques were blocked because image-backed file staging is not available",
                techniques.len()
            )
        };
        job.completed_at = Some(now());
        self.control.update_source(&source)?;
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "source.updated", &source);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        Ok(())
    }

    fn run_directory_techniques(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
    ) -> TechniqueOutcome {
        self.run_selected_techniques(Some(root), source, techniques, candidates, overflow)
    }

    fn run_selected_techniques(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
    ) -> TechniqueOutcome {
        if techniques.is_empty() {
            return TechniqueOutcome::default();
        }
        let parent_id = techniques[0]
            .job
            .parent_job_id
            .clone()
            .unwrap_or_else(|| techniques[0].job.id.clone());
        let _parent = match self.execution_governor.register(&parent_id, source) {
            Ok(lease) => lease,
            Err(error) => {
                let mut outcome = TechniqueOutcome::default();
                self.fail_pending_selection(techniques, &error.to_string(), &mut outcome);
                return outcome;
            }
        };
        let has_producers = techniques
            .iter()
            .any(|item| technique_supports_derived_files(&item.definition.manifest.id));
        let classifier = techniques
            .iter()
            .position(|item| item.definition.manifest.id == "org.martyrdom.file.type");
        let mut nodes = techniques
            .iter_mut()
            .map(|item| {
                let definition = item.definition.clone();
                let id = &definition.manifest.id;
                let mut initial = candidates.remove(id).unwrap_or_default();
                if classifier.is_some()
                    && definition
                        .manifest
                        .selectors
                        .iter()
                        .any(|selector| selector.mime_type.is_some())
                {
                    // Stored MIME may describe an older classifier run. Do not
                    // retain even the path branch of a mixed-OR matcher until the
                    // first complete post-projection matcher refresh.
                    initial.clear();
                }
                let handoff_requested = match id.as_str() {
                    "org.martyrdom.browser.chromium" => {
                        item.run_config.chromium_use_recovered_keychain_secret
                    }
                    "org.martyrdom.chat.electron-secrets" => {
                        item.run_config.electron_use_recovered_keychain_secret
                    }
                    _ => false,
                };
                let early = !handoff_requested
                    && initial.len()
                        <= self.config.max_technique_inputs.min(EARLY_TECHNIQUE_INPUTS)
                    && item.run_config.firefox_primary_password.is_none()
                    && early_path_technique(&definition);
                let early_inputs = if early {
                    initial.iter().map(|input| input.file_id.clone()).collect()
                } else {
                    HashSet::new()
                };
                let producer = technique_supports_derived_files(id);
                let adapter = definition.manifest.mode != TechniqueMode::File
                    || id == "org.martyrdom.photorec.carver"
                    || (root.is_none() && id == "org.martyrdom.filesystem.deleted-recovery");
                let keychain_handoff_pending = handoff_requested;
                let record = ScheduledTechnique {
                    definition: definition.clone(),
                    job: item.job.clone(),
                    run: item.run.clone(),
                    run_config: std::mem::take(&mut item.run_config),
                };
                let mut node = ScheduledExecution {
                    definition,
                    record: Some(record),
                    continuation: FileTechniqueContinuation::default(),
                    pending: VecDeque::new(),
                    queued: HashSet::new(),
                    attempted: HashSet::new(),
                    epoch: 0,
                    in_flight: false,
                    finalized: false,
                    early,
                    early_inputs,
                    producer,
                    adapter,
                    adapter_started: false,
                    force_heavy: false,
                    selection_closed: !has_producers && early,
                    plan: None,
                    light_plan: None,
                    failure: None,
                    completion: None,
                    keychain_handoff_pending,
                };
                node.enqueue(initial);
                if let Some(record) = &mut node.record {
                    match if node.keychain_handoff_pending {
                        Ok(None)
                    } else {
                        optional_technique_preflight(&node.definition.manifest.id, || {
                            self.technique_start_config(record, None)
                        })
                    } {
                        Ok(completion) => node.completion = completion,
                        Err(error) => node.failure = Some(error.to_string()),
                    }
                    record.job.total = Some(node.continuation.matched_inputs);
                    let dropped = overflow
                        .get(&record.definition.manifest.id)
                        .copied()
                        .unwrap_or(0);
                    record.job.warning_count = record.job.warning_count.saturating_add(dropped);
                    record.run.warning_count = record.job.warning_count;
                }
                node
            })
            .collect::<Vec<_>>();
        let keychain_index = nodes
            .iter()
            .position(|node| node.definition.manifest.id == "org.martyrdom.macos.keychain");
        // These are status/selection templates only. Secrets have moved into the
        // exclusively owned records above; no ready request carries a secret.
        let templates = techniques.to_vec();
        let derived_targets = templates
            .iter()
            .enumerate()
            .filter_map(|(target, template)| {
                (Some(target) != classifier
                    && template.definition.uses_file_runner()
                    && (classifier.is_none()
                        || template
                            .definition
                            .manifest
                            .selectors
                            .iter()
                            .all(|selector| selector.mime_type.is_none())))
                .then_some(target)
            })
            .collect::<Vec<_>>();
        let derived_matchers = derived_targets
            .iter()
            .map(|&target| templates[target].definition.prepared_matcher())
            .collect::<Vec<_>>();
        let derived_catalog_matcher = PreparedCatalogMatcher::new(&derived_matchers);
        let abort = Arc::new(AtomicBool::new(false));
        let mut aggregate = TechniqueOutcome {
            warnings: overflow
                .values()
                .fold(0_u64, |total, value| total.saturating_add(*value)),
            ..TechniqueOutcome::default()
        };
        thread::scope(|scope| {
            let (sender, receiver) = mpsc::sync_channel::<ExecutionResult>(capacity::MAX_SLOTS);
            let mut drain = ExecutionDrain {
                tasks: HashMap::new(),
                abort: abort.clone(),
            };
            let mut returned = Vec::<ExecutionResult>::new();
            let mut technique_cursor = nodes.iter().position(|node| node.early).unwrap_or(0);
            let mut projection_dirty = classifier.is_some();
            let mut producer_barrier_closed = false;
            loop {
                while let Ok(result) = receiver.try_recv() {
                    returned.push(result);
                }
                let mut position = 0;
                while position < returned.len() {
                    let index = returned[position].index;
                    if !drain.tasks.get(&index).is_some_and(|task| {
                        task.handle
                            .as_ref()
                            .is_some_and(|handle| handle.is_finished())
                    }) {
                        position += 1;
                        continue;
                    }
                    let result = returned.swap_remove(position);
                    // Never join an unfinished task in the event loop. The
                    // admission remains held through process/readers cleanup.
                    let task = drain.tasks.remove(&index).expect("returned task is owned");
                    let dispatched = task.inputs.clone();
                    let task_epoch = task.epoch;
                    drop(task);
                    let node = &mut nodes[index];
                    node.in_flight = false;
                    node.plan = None;
                    node.light_plan = None;
                    node.record = Some(result.record);
                    for input in &dispatched {
                        node.queued.remove(&input.file_id);
                    }
                    node.continuation
                        .completed_inputs
                        .extend(result.outcome.completed_inputs.iter().cloned());
                    node.continuation.successful_worker_count = node
                        .continuation
                        .successful_worker_count
                        .saturating_add(result.outcome.successful_batches);
                    if let Some(message) = result.panic {
                        node.failure = Some(message);
                    }
                    let record = node.record.as_mut().expect("returned record");
                    if record.run.status == "failed" || record.run.status == "cancelled" {
                        node.completion = Some(TechniqueCompletion {
                            status: record.run.status.clone(),
                            phase: record.job.phase.clone(),
                            message: record.run.message.clone(),
                            error: record.run.error.clone(),
                        });
                    } else if node.adapter || record.job.phase == "runner-unavailable" {
                        node.completion = Some(TechniqueCompletion {
                            status: record.run.status.clone(),
                            phase: record.job.phase.clone(),
                            message: record.run.message.clone(),
                            error: record.run.error.clone(),
                        });
                    }
                    if result.outcome.retry_heavy {
                        node.force_heavy = true;
                    }
                    let mut retry = result.outcome.deferred_inputs.clone();
                    if task_epoch != node.epoch {
                        retry.extend(dispatched.into_iter().filter(|input| {
                            !node.continuation.completed_inputs.contains(&input.file_id)
                        }));
                    }
                    for input in &retry {
                        node.attempted.remove(&input.file_id);
                    }
                    node.enqueue(retry);
                    if node.completion.is_none() && node.failure.is_none() {
                        let record = node.record.as_mut().expect("returned record");
                        record.job.status = "running".into();
                        record.run.status = "running".into();
                        record.job.completed_at = None;
                        record.run.completed_at = None;
                    }
                    let children = result.outcome.derived.clone();
                    merge_outcome(&mut aggregate, result.outcome);
                    let mut derived_matches = Vec::new();
                    for child in children {
                        // The classifier keeps one nonterminal run across the
                        // producer frontier. Signature MIME projection is
                        // committed by artifact batches, before final promotion.
                        if let Some(type_index) = classifier {
                            if !nodes[type_index].finalized
                                && nodes[type_index].failure.is_none()
                                && nodes[type_index].completion.is_none()
                            {
                                nodes[type_index].enqueue([child.clone()]);
                                projection_dirty = true;
                            }
                        }
                        if !derived_targets.is_empty() {
                            let prepared_child =
                                PreparedFileMatch::new(&child.relative_path, &child.relative_path);
                            let child_mime = mime_for_candidate(&child);
                            derived_catalog_matcher.matching_indices_into(
                                &prepared_child,
                                &child_mime,
                                child.size,
                                &mut derived_matches,
                            );
                            for &matched_pos in &derived_matches {
                                let target = derived_targets[matched_pos];
                                if nodes[target].producer && target < index {
                                    continue;
                                }
                                nodes[target].enqueue([child.clone()]);
                            }
                        }
                    }
                }

                let cancelled = abort.load(Ordering::Acquire)
                    || nodes
                        .iter()
                        .filter_map(|node| node.record.as_ref())
                        .any(|record| self.technique_cancelled(record))
                    || techniques
                        .first()
                        .is_some_and(|record| self.technique_cancelled(record));
                if cancelled {
                    abort.store(true, Ordering::Release);
                }
                let type_idle = classifier.is_none_or(|index| {
                    let node = &nodes[index];
                    !node.in_flight
                        && (node.pending.is_empty()
                            || node.failure.is_some()
                            || node.completion.is_some())
                });
                if !cancelled && type_idle && projection_dirty {
                    match self.refresh_execution_selection(source, &templates, &mut nodes, false) {
                        Ok(()) => projection_dirty = false,
                        Err(error) => {
                            for node in &mut nodes {
                                if !node.finalized {
                                    node.failure = Some(error.to_string());
                                }
                            }
                            projection_dirty = false;
                        }
                    }
                }
                let producers_done = nodes
                    .iter()
                    .filter(|node| node.producer)
                    .all(|node| node.finalized);
                if !cancelled
                    && !producer_barrier_closed
                    && producers_done
                    && type_idle
                    && !projection_dirty
                {
                    if has_producers {
                        if let Err(error) =
                            self.refresh_execution_selection(source, &templates, &mut nodes, true)
                        {
                            for node in &mut nodes {
                                if !node.finalized {
                                    node.failure = Some(error.to_string());
                                }
                            }
                        }
                    }
                    producer_barrier_closed = true;
                    for node in &mut nodes {
                        if !node.producer {
                            node.selection_closed = true;
                        }
                    }
                }
                let first_producer = nodes
                    .iter()
                    .position(|node| node.producer && !node.finalized);
                for index in 0..nodes.len() {
                    if nodes[index].finalized || nodes[index].in_flight {
                        continue;
                    }
                    let ready_to_finish = cancelled
                        || nodes[index].failure.is_some()
                        || nodes[index].completion.is_some()
                        || (!nodes[index].keychain_handoff_pending
                            && nodes[index].pending.is_empty()
                            && if nodes[index].producer {
                                Some(index) == first_producer
                                    && type_idle
                                    && !projection_dirty
                                    && (!nodes[index].adapter || nodes[index].adapter_started)
                            } else {
                                // Dedicated/unsupported modes must obtain
                                // their adapter's explicit terminal decision;
                                // zero ordinary candidates is not that decision.
                                nodes[index].selection_closed
                                    && (!nodes[index].adapter || nodes[index].adapter_started)
                            });
                    if ready_to_finish {
                        aggregate.warnings = aggregate.warnings.saturating_add(
                            self.finish_scheduled_execution(&mut nodes[index], cancelled),
                        );
                    } else if nodes[index].pending.is_empty() && !nodes[index].adapter {
                        if let Some(record) = &mut nodes[index].record {
                            if record.job.phase != "waiting-upstream" {
                                record.job.status = "running".into();
                                record.run.status = "running".into();
                                record.job.phase = "waiting-upstream".into();
                                record.job.message = "Current indexed inputs processed; waiting for selected producer/classification closure before final input selection and promotion".into();
                                record.run.message = record.job.message.clone();
                                self.persist_technique(record);
                            }
                        }
                    }
                }
                if !cancelled && producer_barrier_closed && type_idle && !projection_dirty {
                    let keychain_terminal = keychain_index.and_then(|index| {
                        let node = &nodes[index];
                        node.finalized.then(|| {
                            let record = node
                                .record
                                .as_ref()
                                .expect("finalized Keychain record exists");
                            (record.run.status.clone(), record.run.id.clone())
                        })
                    });
                    if let Some((status, module_run_id)) = keychain_terminal {
                        for node in &mut nodes {
                            if !node.keychain_handoff_pending || node.finalized || node.in_flight {
                                continue;
                            }
                            node.keychain_handoff_pending = false;
                            if status != "complete" {
                                node.failure = Some("The selected Keychain recovery did not produce a promoted Safe Storage secret for this consumer".into());
                                continue;
                            }
                            let scope = same_run_safe_storage_scope(
                                &node.definition.manifest.id,
                                &node.pending,
                            );
                            let resolved = scope.and_then(|scope| {
                                self.analytics
                                    .resolve_same_run_keychain_secret(
                                        &source.case_id,
                                        &source.id,
                                        &module_run_id,
                                        &scope,
                                    )?
                                    .ok_or_else(|| AppError::BadRequest(
                                        "No exact newly recovered Keychain Safe Storage item matched this consumer".into(),
                                    ))
                            });
                            match resolved {
                                Ok(secret) => {
                                    let record = node
                                        .record
                                        .as_mut()
                                        .expect("waiting consumer record exists");
                                    match node.definition.manifest.id.as_str() {
                                        "org.martyrdom.browser.chromium" => {
                                            record.run_config.chromium_safe_storage_password =
                                                Some(secret);
                                            record
                                                .run_config
                                                .chromium_use_recovered_keychain_secret = false;
                                        }
                                        "org.martyrdom.chat.electron-secrets" => {
                                            record.run_config.electron_safe_storage_password =
                                                Some(secret);
                                            record
                                                .run_config
                                                .electron_use_recovered_keychain_secret = false;
                                        }
                                        _ => unreachable!(
                                            "only Safe Storage consumers request handoff"
                                        ),
                                    }
                                }
                                Err(_) => {
                                    node.failure = Some("No unique same-source, same-user, app-scoped Safe Storage secret was recovered by the selected Keychain run".into());
                                }
                            }
                        }
                    }
                }
                if nodes.iter().all(|node| node.finalized) && drain.tasks.is_empty() {
                    break;
                }
                if cancelled {
                    self.execution_governor.publish(&parent_id, Vec::new());
                    self.execution_governor.wait();
                    continue;
                }
                let first_producer = nodes
                    .iter()
                    .position(|node| node.producer && !node.finalized);
                let active_nodes = nodes
                    .iter()
                    .filter(|node| {
                        !node.finalized
                            && (!node.pending.is_empty() || (node.adapter && !node.adapter_started))
                    })
                    .count();
                let mut frontiers = [None, None];
                for lane in 0..2 {
                    for step in 0..nodes.len() {
                        let index = (technique_cursor + step) % nodes.len();
                        let node = &mut nodes[index];
                        if node.finalized
                            || node.in_flight
                            || node.failure.is_some()
                            || node.completion.is_some()
                        {
                            continue;
                        }
                        let eligible = if node.keychain_handoff_pending {
                            false
                        } else if Some(index) == classifier {
                            !node.pending.is_empty()
                        } else if node.producer {
                            Some(index) == first_producer && type_idle && !projection_dirty
                        } else {
                            (node.early
                                && node.pending.front().is_some_and(|input| {
                                    node.early_inputs.contains(&input.file_id)
                                }))
                                || (type_idle && !projection_dirty && producer_barrier_closed)
                        };
                        if !eligible
                            || (node.pending.is_empty() && (!node.adapter || node.adapter_started))
                        {
                            continue;
                        }
                        if node.plan.is_none() {
                            let (max_inputs, _) = worker_batch_limits(
                                &node.definition.manifest.id,
                                root.is_none(),
                                self.config.max_technique_inputs,
                                self.config.max_technique_stage_bytes,
                            );
                            let batch_cap = if active_nodes > 1 {
                                FILE_TYPE_BATCH_INPUTS
                            } else {
                                execution_batch_input_cap(&node.definition.manifest.id)
                            };
                            let maximum = max_inputs.min(batch_cap);
                            let light = if !node.force_heavy
                                && !node.adapter
                                && (early_path_technique(&node.definition)
                                    || materialization_prefix_bytes(&node.definition.manifest.id)
                                        .is_some())
                            {
                                self.light_materialization_plan(
                                    root,
                                    source,
                                    &node.definition,
                                    &node.pending,
                                    maximum,
                                )
                            } else {
                                None
                            };
                            node.plan = Some(match &light {
                                Some(plan) => ReadyExecution {
                                    index,
                                    heavy: false,
                                    inputs: plan.inputs,
                                },
                                None => ReadyExecution {
                                    index,
                                    heavy: true,
                                    inputs: maximum,
                                },
                            });
                            node.light_plan = light;
                        }
                        let request = node.plan.as_ref().expect("planned request");
                        if usize::from(!request.heavy) == lane {
                            frontiers[lane] = Some(request.clone());
                            break;
                        }
                    }
                }
                let mut ready = frontiers.into_iter().flatten().collect::<Vec<_>>();
                // A single cyclic technique cursor orders BOTH lanes. Always
                // preferring the heavy head would starve light work whenever
                // other parents occupy the remaining global slots.
                ready.sort_by_key(|request| {
                    (request.index + nodes.len() - technique_cursor) % nodes.len()
                });
                self.execution_governor.publish(&parent_id, ready);
                if let Some((request, admission)) = self.execution_governor.try_admit(&parent_id) {
                    let index = request.index;
                    let node = &mut nodes[index];
                    let light_plan = if request.heavy {
                        node.light_plan = None;
                        None
                    } else {
                        let cached = node
                            .light_plan
                            .take()
                            .filter(|plan| plan.inputs == request.inputs);
                        match cached.or_else(|| {
                            self.light_materialization_plan(
                                root,
                                source,
                                &node.definition,
                                &node.pending,
                                request.inputs,
                            )
                        }) {
                            Some(plan) => Some(plan),
                            None => {
                                node.force_heavy = true;
                                node.plan = None;
                                node.light_plan = None;
                                drop(admission);
                                continue;
                            }
                        }
                    };
                    let maximum = light_plan
                        .as_ref()
                        .map_or(request.inputs, |plan| plan.inputs);
                    let record = node.record.as_ref().expect("admitted record");
                    let prefix = materialization_prefix_bytes(&node.definition.manifest.id);
                    let (_, hard_bytes) = worker_batch_limits(
                        &node.definition.manifest.id,
                        root.is_none(),
                        self.config.max_technique_inputs,
                        technique_input_byte_limit(record, self.config.max_technique_stage_bytes),
                    );
                    let batch_cap = if active_nodes > 1 {
                        FILE_TYPE_BATCH_INPUTS
                    } else {
                        execution_batch_input_cap(&node.definition.manifest.id)
                    };
                    let (batch, oversized) = take_execution_batch_with_cap(
                        &mut node.pending,
                        maximum,
                        hard_bytes,
                        prefix,
                        batch_cap,
                    );
                    for input in oversized {
                        node.queued.remove(&input.file_id);
                        node.attempted.insert(input.file_id);
                        aggregate.warnings = aggregate.warnings.saturating_add(1);
                        if let Some(record) = &mut node.record {
                            record.job.warning_count = record.job.warning_count.saturating_add(1);
                            record.run.warning_count = record.job.warning_count;
                        }
                    }
                    node.attempted
                        .extend(batch.iter().map(|input| input.file_id.clone()));
                    node.plan = None;
                    node.light_plan = None;
                    if batch.is_empty() && !node.adapter {
                        technique_cursor = (index + 1) % nodes.len();
                        drop(admission);
                        continue;
                    }
                    let mut record = node.record.take().expect("exclusive admitted record");
                    record.job.total = Some(node.continuation.matched_inputs);
                    let ordinal = node.continuation.next_batch;
                    node.continuation.next_batch += 1;
                    let adapter = node.adapter;
                    node.adapter_started |= adapter;
                    node.in_flight = true;
                    let epoch = node.epoch;
                    let mut worker = self.clone();
                    worker.execution_mode = true;
                    worker.execution_light_limit =
                        light_plan.as_ref().map(|_| LIGHT_EXECUTION_BYTES);
                    worker.execution_plan = light_plan.map(|plan| Arc::new(plan.geometry));
                    worker.execution_abort = Some(abort.clone());
                    let inputs = batch.clone();
                    let sender = sender.clone();
                    let handle = scope.spawn(move || {
                        let stage_cleanup = OwnedTechniqueStageCleanup {
                            root: worker.technique_stage_root_by_ids(&source.case_id, &source.id, &record.run.id),
                        };
                        let counters_before = (record.run.processed, record.run.artifact_count, record.run.warning_count);
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            if adapter {
                                let mut inputs = HashMap::new();
                                inputs.insert(record.definition.manifest.id.clone(), batch);
                                worker.run_techniques_pass(root, source, std::slice::from_mut(&mut record), &mut inputs, &HashMap::new(), TechniquePass::Ordinary, &mut HashMap::new())
                            } else {
                                let mut state = FileTechniqueContinuation { next_batch: ordinal, initialized: true, ..FileTechniqueContinuation::default() };
                                worker.run_file_technique_phase(root, source, &mut record, batch, 0, &mut state, TechniquePass::Ordinary)
                            }
                        }));
                        // Unwinding has already dropped/reaped all worker and
                        // TSK reader guards. Remove owned staging BEFORE the
                        // result is sent or its admission can be released.
                        drop(stage_cleanup);
                        let (outcome, panic) = match outcome {
                            Ok(outcome) => (outcome, None),
                            Err(_) => (execution_counter_delta(&record, counters_before), Some("Technique execution task panicked; current artifacts were retained".into())),
                        };
                        let _ = sender.send(ExecutionResult { index, record, outcome, panic });
                        worker.execution_governor.changed.notify_all();
                    });
                    drain.tasks.insert(
                        index,
                        RunningExecution {
                            handle: Some(handle),
                            admission: Some(admission),
                            inputs,
                            epoch,
                        },
                    );
                    technique_cursor = (index + 1) % nodes.len();
                } else {
                    self.execution_governor.wait();
                }
            }
        });
        self.execution_governor.publish(&parent_id, Vec::new());
        for (target, node) in techniques.iter_mut().zip(nodes) {
            if let Some(record) = node.record {
                *target = record;
            }
        }
        aggregate
    }

    fn refresh_execution_selection(
        &self,
        source: &DataSourceRecord,
        templates: &[ScheduledTechnique],
        nodes: &mut [ScheduledExecution],
        final_delta: bool,
    ) -> AppResult<()> {
        let active_templates = templates
            .iter()
            .zip(nodes.iter())
            .filter(|(_, node)| {
                !node.finalized
                    && !node.adapter
                    && node.definition.manifest.id != "org.martyrdom.file.type"
                    && (final_delta
                        || node
                            .definition
                            .manifest
                            .selectors
                            .iter()
                            .any(|selector| selector.mime_type.is_some()))
            })
            .map(|(template, _)| template.clone())
            .collect::<Vec<_>>();
        if active_templates.is_empty() {
            return Ok(());
        }
        let (mut selected, _) = self.collect_indexed_candidates(source, &active_templates)?;
        for node in nodes {
            if node.finalized
                || node.adapter
                || node.definition.manifest.id == "org.martyrdom.file.type"
            {
                continue;
            }
            if !final_delta
                && !node
                    .definition
                    .manifest
                    .selectors
                    .iter()
                    .any(|selector| selector.mime_type.is_some())
            {
                continue;
            }
            if final_delta && !node.producer {
                node.epoch = node.epoch.saturating_add(1);
                node.attempted.clear();
            }
            node.plan = None;
            node.light_plan = None;
            node.enqueue(
                selected
                    .remove(&node.definition.manifest.id)
                    .unwrap_or_default(),
            );
            if let Some(record) = &mut node.record {
                record.job.total = Some(node.continuation.matched_inputs);
            }
        }
        Ok(())
    }

    fn finish_scheduled_execution(&self, node: &mut ScheduledExecution, cancelled: bool) -> u64 {
        let record = node.record.as_mut().expect("only idle tasks may finalize");
        let warnings_before = record.run.warning_count;
        record.run_config.clear_secrets();
        if !node.adapter {
            record.job.total = Some(node.continuation.matched_inputs);
        }
        if cancelled {
            self.finish_technique(record, "cancelled", "cancelled", ANALYSIS_CANCELLED, None);
        } else if let Some(message) = node.failure.take() {
            record.job.warning_count = record.job.warning_count.saturating_add(1);
            record.run.warning_count = record.job.warning_count;
            self.finish_technique(
                record,
                "failed",
                "execution-failed",
                &message,
                Some(message.clone()),
            );
        } else if let Some(completion) = node.completion.take() {
            self.finish_technique(
                record,
                &completion.status,
                &completion.phase,
                &completion.message,
                completion.error,
            );
        } else if node.continuation.successful_worker_count == 0 && record.run.processed > 0 {
            self.finish_technique(
                record,
                "skipped",
                "inputs-rejected",
                "No inputs could be parsed; previous findings retained",
                None,
            );
        } else if node.continuation.successful_worker_count == 0 {
            let message = format!(
                "No indexed matching inputs were staged and completed; omitted {} selected inputs; previous current artifacts were retained",
                node.continuation.omitted_inputs()
            );
            let phase = if node.continuation.matched_inputs == 0 {
                "no-matching-inputs"
            } else {
                "no-staged-inputs"
            };
            self.finish_technique(record, "skipped", phase, &message, None);
        } else {
            let message = format!(
                "Processed {} indexed matching inputs in {} successful worker batches and committed {} artifacts; omitted {} selected inputs that could not be staged and completed",
                record.run.processed,
                node.continuation.successful_worker_count,
                record.run.artifact_count,
                node.continuation.omitted_inputs()
            );
            self.finish_technique(record, "complete", "complete", &message, None);
        }
        let warnings_added = record.run.warning_count.saturating_sub(warnings_before);
        node.pending.clear();
        node.queued.clear();
        node.plan = None;
        node.light_plan = None;
        node.finalized = true;
        warnings_added
    }

    fn fail_pending_selection(
        &self,
        techniques: &mut [ScheduledTechnique],
        message: &str,
        aggregate: &mut TechniqueOutcome,
    ) {
        for technique in techniques
            .iter_mut()
            .filter(|technique| !technique_terminal(technique))
        {
            self.finish_technique(
                technique,
                "failed",
                "input-selection-failed",
                message,
                Some(message.into()),
            );
            aggregate.warnings += 1;
        }
    }

    fn run_techniques_pass(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        phase: TechniquePass,
        continuations: &mut HashMap<String, FileTechniqueContinuation>,
    ) -> TechniqueOutcome {
        match root {
            Some(root) => self.run_directory_techniques_pass(
                root,
                source,
                techniques,
                candidates,
                overflow,
                phase,
                continuations,
            ),
            None => self.run_image_techniques_pass(
                source,
                techniques,
                candidates,
                overflow,
                phase,
                continuations,
            ),
        }
    }

    fn should_run_technique_pass(
        &self,
        technique: &ScheduledTechnique,
        candidates: &HashMap<String, Vec<TechniqueCandidate>>,
        phase: TechniquePass,
        continuations: &HashMap<String, FileTechniqueContinuation>,
    ) -> bool {
        if technique_terminal(technique) {
            return false;
        }
        let deferred = continuations
            .get(&technique.definition.manifest.id)
            .is_some_and(|state| state.deferred);
        match phase {
            TechniquePass::Ordinary => !deferred,
            TechniquePass::DeferredFinal => deferred,
            TechniquePass::Early { .. } => {
                let count = candidates
                    .get(&technique.definition.manifest.id)
                    .map_or(0, Vec::len);
                count > 0
                    && count <= self.config.max_technique_inputs.min(EARLY_TECHNIQUE_INPUTS)
                    && technique.run_config.firefox_primary_password.is_none()
                    && early_path_technique(&technique.definition)
            }
        }
    }

    fn run_directory_techniques_pass(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        phase: TechniquePass,
        continuations: &mut HashMap<String, FileTechniqueContinuation>,
    ) -> TechniqueOutcome {
        let mut aggregate = TechniqueOutcome::default();
        let definitions = techniques
            .iter()
            .map(|technique| technique.definition.clone())
            .collect::<Vec<_>>();
        let matchers = definitions
            .iter()
            .map(TechniqueDefinition::prepared_matcher)
            .collect::<Vec<_>>();
        for (index, technique) in techniques.iter_mut().enumerate() {
            if !self.should_run_technique_pass(technique, candidates, phase, continuations) {
                continue;
            }
            let id = technique.definition.manifest.id.clone();
            if self.technique_cancelled(technique) {
                self.finish_technique(
                    technique,
                    "cancelled",
                    "cancelled",
                    ANALYSIS_CANCELLED,
                    None,
                );
                self.remove_technique_stage_root(source, technique);
                continue;
            }
            if id == "org.martyrdom.photorec.carver" {
                self.finish_technique(
                    technique, "skipped", "allocation-range-unavailable",
                    "PhotoRec requires coordinator-staged contiguous unallocated ranges; directory sources do not provide that allocation contract", None,
                );
                aggregate.warnings += 1;
                continue;
            }
            if technique.definition.manifest.mode != TechniqueMode::File {
                self.finish_technique(
                    technique, "skipped", "runner-unsupported",
                    "Technique mode requires a dedicated source adapter and was not fed ordinary indexed files", None,
                );
                aggregate.warnings += 1;
                continue;
            }
            let matched = candidates.remove(&id).unwrap_or_default();
            let dropped = overflow.get(&id).copied().unwrap_or(0);
            let outcome = self.run_file_technique_phase(
                Some(root),
                source,
                technique,
                matched,
                dropped,
                continuations.entry(id).or_default(),
                phase,
            );
            for child in &outcome.derived {
                let selector = PreparedFileMatch::new(&child.relative_path, &child.relative_path);
                let mime = mime_for_candidate(child);
                for (definition, matcher) in definitions.iter().zip(&matchers).skip(index + 1) {
                    if definition.uses_file_runner()
                        && matcher.matches(&selector, &mime, child.size)
                    {
                        candidates
                            .entry(definition.manifest.id.clone())
                            .or_default()
                            .push(child.clone());
                    }
                }
            }
            merge_outcome(&mut aggregate, outcome);
        }
        aggregate
    }

    fn run_file_technique_phase(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        mut matched: Vec<TechniqueCandidate>,
        dropped: u64,
        continuation: &mut FileTechniqueContinuation,
        phase: TechniquePass,
    ) -> TechniqueOutcome {
        let technique_id = technique.definition.manifest.id.clone();
        let processed_before = technique.run.processed;
        let artifacts_before = technique.run.artifact_count;
        let warnings_before = technique.run.warning_count;
        let first_phase = !continuation.initialized;
        let successful_before = continuation.successful_worker_count;
        let retry_candidates = self
            .execution_mode
            .then(|| matched.clone())
            .unwrap_or_default();
        continuation.initialized = true;
        let defer_completion = matches!(
            phase,
            TechniquePass::Early {
                defer_completion: true
            }
        );
        if matches!(phase, TechniquePass::Early { .. }) {
            continuation.deferred = defer_completion;
        }
        // Selection and completion are different boundaries: a file that
        // could not be staged must remain retryable in the deferred refresh.
        let mut queued_inputs = HashSet::new();
        continuation.retain_pending(&mut matched, &mut queued_inputs);
        if continuation.matched_inputs == 0 && !defer_completion {
            self.finish_technique(
                technique,
                "skipped",
                "no-matching-inputs",
                "No indexed files matched this technique's selectors",
                None,
            );
            return TechniqueOutcome {
                warnings: u64::from(dropped > 0),
                ..TechniqueOutcome::default()
            };
        }

        let executable = if matched.is_empty() {
            None
        } else {
            match self.resolve_technique_executable(&technique.definition) {
                Some(executable) => Some(executable),
                None => {
                    let program = technique
                        .definition
                        .manifest
                        .executable
                        .first()
                        .cloned()
                        .unwrap_or_default();
                    let message = format!(
                        "Technique executable '{program}' is not installed; configure MARTYRDOM_TECHNIQUE_BIN_DIR or build the bundled technique release binary"
                    );
                    self.finish_technique(
                        technique,
                        "skipped",
                        "runner-unavailable",
                        &message,
                        None,
                    );
                    return TechniqueOutcome {
                        warnings: 1,
                        ..TechniqueOutcome::default()
                    };
                }
            }
        };
        let prefix_bytes = materialization_prefix_bytes(&technique_id);
        let input_bytes = |candidate: &TechniqueCandidate| {
            prefix_bytes.map_or(candidate.size, |limit| candidate.size.min(limit))
        };
        let stage_limit = if prefix_bytes.is_some() {
            technique_input_byte_limit(technique, self.config.max_technique_stage_bytes)
        } else {
            self.config.max_technique_stage_bytes
        };
        let (max_inputs, stage_limit) = worker_batch_limits(
            &technique_id,
            root.is_none(),
            self.config.max_technique_inputs,
            stage_limit,
        );
        let (initial_batches, oversized) =
            partition_candidates_by_size(matched, max_inputs, stage_limit, input_bytes);
        let mut batches = VecDeque::from(initial_batches);
        technique.job.status = "running".into();
        technique.job.phase = "staging".into();
        if !self.execution_mode {
            technique.job.total = Some(continuation.matched_inputs);
        }
        if technique.job.started_at.is_none() {
            technique.job.started_at = Some(now());
        }
        technique.job.warning_count = technique
            .job
            .warning_count
            .saturating_add(oversized.saturating_add(if first_phase { dropped } else { 0 }));
        technique.job.message = format!(
            "Preparing {} indexed matching inputs in {} bounded worker batches",
            continuation.matched_inputs,
            batches.len(),
        );
        technique.run.status = "running".into();
        technique.run.started_at = technique.job.started_at.clone();
        technique.run.warning_count = technique.job.warning_count;
        technique.run.message = technique.job.message.clone();
        self.persist_technique(technique);

        let mut failed = None;
        let mut next_batch = continuation.next_batch;
        let mut produced_derived = Vec::new();
        let mut deferred_inputs = Vec::new();
        let mut retry_heavy = false;
        while let Some(batch) = batches.pop_front() {
            if self.technique_cancelled(technique) {
                failed = Some(ANALYSIS_CANCELLED.into());
                break;
            }
            let batch_index = next_batch;
            next_batch += 1;
            technique.job.phase = "staging".into();
            technique.job.message = format!(
                "Staging worker batch {} ({} inputs)",
                batch_index + 1,
                batch.len()
            );
            technique.run.message = technique.job.message.clone();
            self.persist_technique(technique);

            let stage_result = match root {
                Some(root) => self.stage_technique_inputs_execution(
                    root,
                    source,
                    technique,
                    &batch,
                    batch_index,
                ),
                None => self.stage_image_technique_inputs(source, technique, &batch, batch_index),
            };
            let stage = match stage_result {
                Ok(stage) => stage,
                Err(error) => {
                    if matches!(&error, AppError::Unavailable(message) if message == LIGHT_BUDGET_CHANGED)
                    {
                        retry_heavy = true;
                        deferred_inputs.extend(retry_candidates.iter().cloned());
                    } else {
                        failed = Some(format!("Could not stage worker batch: {error}"));
                    }
                    break;
                }
            };
            let ImageStageOutcome {
                stage_root,
                staged,
                warnings: staging_warnings,
                skipped_reasons,
                deferred_inputs: deferred,
            } = stage;
            deferred_inputs.extend(deferred);
            technique.job.warning_count += staging_warnings;
            technique.run.warning_count = technique.job.warning_count;
            if staged.is_empty() {
                technique.job.warning_count += 1;
                technique.run.warning_count = technique.job.warning_count;
                if !skipped_reasons.is_empty() {
                    tracing::warn!(reasons = ?skipped_reasons, "worker batch had no staged inputs");
                }
                let _ = fs::remove_dir_all(stage_root);
                continue;
            }
            if self.technique_cancelled(technique) {
                let _ = fs::remove_dir_all(stage_root);
                failed = Some(ANALYSIS_CANCELLED.into());
                break;
            }

            technique.job.phase = "parsing".into();
            technique.job.message = format!(
                "Running {} {} worker batch {}",
                technique.definition.manifest.name,
                technique.definition.manifest.version,
                batch_index + 1
            );
            technique.run.message = technique.job.message.clone();
            self.persist_technique(technique);
            let protocol_run_id = format!("{}:batch-{batch_index:06}", technique.run.id);
            let controlled_output_root =
                technique_supports_derived_files(&technique_id).then(|| stage_root.join("output"));
            match self.execute_technique(
                source,
                technique,
                executable
                    .as_ref()
                    .expect("nonempty batches have an executable"),
                &protocol_run_id,
                &staged,
                controlled_output_root,
            ) {
                Ok(mut outcome) => {
                    // execute_technique only succeeds after every staged
                    // input completed the full worker protocol contract.
                    // An all-rejected batch is not a successful empty parse:
                    // it must not replace the previous current result set.
                    if outcome.processed > 0 && !outcome.all_rejected() {
                        continuation.successful_worker_count =
                            continuation.successful_worker_count.saturating_add(1);
                    }
                    continuation
                        .completed_inputs
                        .extend(staged.iter().map(|input| input.file_id.clone()));
                    technique.job.warning_count += outcome.warnings;
                    technique.run.warning_count = technique.job.warning_count;
                    let mut recursive_candidates = Vec::new();
                    for child in outcome.derived.drain(..) {
                        if !self.execution_mode
                            && technique.definition.matches_file_in_source(
                                &child.relative_path,
                                &child.relative_path,
                                &mime_for_candidate(&child),
                                child.size,
                            )
                        {
                            recursive_candidates.push(child.clone());
                        }
                        produced_derived.push(child);
                    }
                    continuation.retain_pending(&mut recursive_candidates, &mut queued_inputs);
                    if !self.execution_mode {
                        technique.job.total = Some(continuation.matched_inputs);
                    }
                    let (recursive_batches, too_large) = partition_candidates_by_size(
                        recursive_candidates,
                        max_inputs,
                        stage_limit,
                        input_bytes,
                    );
                    technique.job.warning_count += too_large;
                    batches.extend(recursive_batches);
                }
                Err(error) => failed = Some(format!("Technique worker failed: {error}")),
            }
            if let Err(error) = fs::remove_dir_all(&stage_root) {
                tracing::warn!(path = %stage_root.display(), error = %error, "could not remove technique staging batch");
            }
            if failed.is_some() || self.execution_mode {
                break;
            }
        }

        continuation.next_batch = next_batch;
        technique.run.warning_count = technique.job.warning_count;
        self.remove_technique_stage_root(source, technique);
        if self.technique_cancelled(technique) {
            self.finish_technique(
                technique,
                "cancelled",
                "cancelled",
                ANALYSIS_CANCELLED,
                None,
            );
        } else if let Some(message) = failed {
            technique.job.warning_count = technique.job.warning_count.saturating_add(1);
            technique.run.warning_count = technique.job.warning_count;
            self.finish_technique(
                technique,
                "failed",
                "failed",
                &message,
                Some(message.clone()),
            );
        } else if retry_heavy {
            technique.job.phase = "waiting-heavy-io".into();
            technique.job.message = LIGHT_BUDGET_CHANGED.into();
            technique.run.message = technique.job.message.clone();
            self.persist_technique(technique);
        } else if defer_completion {
            technique.job.phase = "waiting-upstream".into();
            technique.job.message = format!(
                "Processed {} indexed matching inputs; {} selected inputs still pending; waiting for selected derived producers before final input selection and promotion",
                technique.run.processed,
                continuation.omitted_inputs(),
            );
            technique.run.message = technique.job.message.clone();
            self.persist_technique(technique);
        } else if continuation.successful_worker_count == 0 && technique.run.processed > 0 {
            self.finish_technique(
                technique,
                "skipped",
                "inputs-rejected",
                "No inputs could be parsed; previous findings retained",
                None,
            );
        } else if continuation.successful_worker_count == 0 {
            let message = format!(
                "No indexed matching inputs were staged and completed; omitted {} selected inputs; previous current artifacts were retained",
                continuation.omitted_inputs(),
            );
            self.finish_technique(technique, "skipped", "no-staged-inputs", &message, None);
        } else {
            let message = format!(
                "Processed {} indexed matching inputs in {} successful worker batches and committed {} artifacts; omitted {} selected inputs that could not be staged and completed",
                technique.run.processed,
                continuation.successful_worker_count,
                technique.run.artifact_count,
                continuation.omitted_inputs(),
            );
            self.finish_technique(technique, "complete", "complete", &message, None);
        }
        TechniqueOutcome {
            rejected: 0, // Only used within a worker batch, not the scheduler delta.
            processed: technique.run.processed.saturating_sub(processed_before),
            artifacts: technique
                .run
                .artifact_count
                .saturating_sub(artifacts_before),
            warnings: technique.run.warning_count.saturating_sub(warnings_before),
            derived: produced_derived,
            message: technique.run.message.clone(),
            completed_inputs: continuation.completed_inputs.iter().cloned().collect(),
            successful_batches: continuation
                .successful_worker_count
                .saturating_sub(successful_before),
            deferred_inputs,
            retry_heavy,
        }
    }

    fn run_image_techniques(
        &self,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
    ) -> TechniqueOutcome {
        self.run_selected_techniques(None, source, techniques, candidates, overflow)
    }

    fn run_image_techniques_pass(
        &self,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        phase: TechniquePass,
        continuations: &mut HashMap<String, FileTechniqueContinuation>,
    ) -> TechniqueOutcome {
        let mut aggregate = TechniqueOutcome::default();
        let ordered_definitions = techniques
            .iter()
            .map(|technique| technique.definition.clone())
            .collect::<Vec<_>>();
        let ordered_matchers = ordered_definitions
            .iter()
            .map(TechniqueDefinition::prepared_matcher)
            .collect::<Vec<_>>();
        for (technique_index, technique) in techniques.iter_mut().enumerate() {
            if !self.should_run_technique_pass(technique, candidates, phase, continuations) {
                continue;
            }
            let technique_id = technique.definition.manifest.id.clone();
            if self.technique_cancelled(technique) {
                self.finish_technique(
                    technique,
                    "cancelled",
                    "cancelled",
                    ANALYSIS_CANCELLED,
                    None,
                );
                self.remove_technique_stage_root(source, technique);
                continue;
            }
            if technique_id == "org.martyrdom.photorec.carver" {
                // PhotoRec is deliberately excluded from ordinary allocated-file
                // selection. It receives only coordinator-materialized, exact TSK
                // unallocated layout rows through the container-aware blkcat seam.
                let _ = candidates.remove(&technique_id);
                let mut outcome = self.run_photorec_image_technique(source, technique);
                for child in &outcome.derived {
                    if ordered_matchers.len() <= technique_index + 1 {
                        break;
                    }
                    let selector =
                        PreparedFileMatch::new(&child.relative_path, &child.relative_path);
                    let mime = mime_for_candidate(child);
                    for (definition, matcher) in ordered_definitions
                        .iter()
                        .zip(&ordered_matchers)
                        .skip(technique_index + 1)
                    {
                        if definition.uses_file_runner()
                            && matcher.matches(&selector, &mime, child.size)
                        {
                            candidates
                                .entry(definition.manifest.id.clone())
                                .or_default()
                                .push(child.clone());
                        }
                    }
                }
                merge_outcome(&mut aggregate, std::mem::take(&mut outcome));
                continue;
            }
            if technique_id == "org.martyrdom.filesystem.deleted-recovery" {
                // Deleted recovery is a coordinator-owned capability boundary:
                // only exact deleted regular streams selected from the TSK
                // catalog are materialized, verified and imported. The worker
                // never receives an ambient image path.
                let _ = candidates.remove(&technique_id);
                let mut outcome = self.run_deleted_recovery_image_technique(source, technique);
                for child in &outcome.derived {
                    if ordered_matchers.len() <= technique_index + 1 {
                        break;
                    }
                    let selector =
                        PreparedFileMatch::new(&child.relative_path, &child.relative_path);
                    let mime = mime_for_candidate(child);
                    for (definition, matcher) in ordered_definitions
                        .iter()
                        .zip(&ordered_matchers)
                        .skip(technique_index + 1)
                    {
                        if definition.uses_file_runner()
                            && matcher.matches(&selector, &mime, child.size)
                        {
                            candidates
                                .entry(definition.manifest.id.clone())
                                .or_default()
                                .push(child.clone());
                        }
                    }
                }
                merge_outcome(&mut aggregate, std::mem::take(&mut outcome));
                continue;
            }
            if technique.definition.manifest.mode != TechniqueMode::File {
                let mode = match technique.definition.manifest.mode {
                    TechniqueMode::DataSource => "data-source",
                    TechniqueMode::Artifact => "artifact",
                    TechniqueMode::File => unreachable!(),
                };
                let message = format!(
                    "Technique mode '{mode}' requires a dedicated source adapter and was not fed ordinary image files"
                );
                self.finish_technique(technique, "skipped", "runner-unsupported", &message, None);
                aggregate.warnings += 1;
                continue;
            }
            let matched = candidates.remove(&technique_id).unwrap_or_default();
            let dropped = overflow.get(&technique_id).copied().unwrap_or(0);
            let continuation = continuations.entry(technique_id).or_default();
            let outcome = self.run_file_technique_phase(
                None,
                source,
                technique,
                matched,
                dropped,
                continuation,
                phase,
            );
            for child in &outcome.derived {
                let selector = PreparedFileMatch::new(&child.relative_path, &child.relative_path);
                let mime = mime_for_candidate(child);
                for (definition, matcher) in ordered_definitions
                    .iter()
                    .zip(&ordered_matchers)
                    .skip(technique_index + 1)
                {
                    if definition.uses_file_runner()
                        && matcher.matches(&selector, &mime, child.size)
                    {
                        candidates
                            .entry(definition.manifest.id.clone())
                            .or_default()
                            .push(child.clone());
                    }
                }
            }
            merge_outcome(&mut aggregate, outcome);
        }
        aggregate
    }

    fn run_photorec_image_technique(
        &self,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
    ) -> TechniqueOutcome {
        let mut aggregate = TechniqueOutcome::default();
        let ranges = match self
            .image_content
            .contiguous_unallocated_ranges(&source.case_id, source)
        {
            Ok(ranges) => ranges,
            Err(error) => {
                let message = format!(
                    "Could not enumerate verified contiguous unallocated ranges: {}; PhotoRec was not executed against the whole image or deleted-file rows",
                    truncate(&error.to_string(), 1_000)
                );
                self.remove_technique_stage_root(source, technique);
                self.finish_technique(
                    technique,
                    "skipped",
                    "allocation-range-unavailable",
                    &message,
                    None,
                );
                aggregate.warnings = 1;
                aggregate.message = message;
                return aggregate;
            }
        };
        if ranges.is_empty() {
            let message = "No verified contiguous unallocated ranges were present; PhotoRec was not executed against allocated files, deleted-file rows, or the whole image".to_owned();
            self.remove_technique_stage_root(source, technique);
            self.finish_technique(
                technique,
                "skipped",
                "no-unallocated-ranges",
                &message,
                None,
            );
            aggregate.message = message;
            return aggregate;
        }

        let Some(executable) = self.resolve_technique_executable(&technique.definition) else {
            let program = technique
                .definition
                .manifest
                .executable
                .first()
                .cloned()
                .unwrap_or_default();
            let message = format!(
                "Technique executable '{program}' is not installed; configure MARTYRDOM_TECHNIQUE_BIN_DIR or build the bundled technique release binary"
            );
            self.remove_technique_stage_root(source, technique);
            self.finish_technique(technique, "skipped", "runner-unavailable", &message, None);
            aggregate.warnings = 1;
            aggregate.message = message;
            return aggregate;
        };

        let enumerated = ranges.len() as u64;
        let byte_limit =
            technique_input_byte_limit(technique, self.config.max_technique_stage_bytes);
        let plan = plan_unallocated_ranges(ranges, self.config.max_technique_inputs, byte_limit);
        let bounded_out = plan.input_limited.saturating_add(plan.byte_limited);
        technique.job.status = "running".into();
        technique.job.phase = "staging".into();
        technique.job.total = Some(plan.selected.len() as u64);
        technique.job.started_at = Some(now());
        technique.job.warning_count = bounded_out;
        technique.job.message = format!(
            "Preparing {} of {enumerated} verified unallocated ranges ({} bytes) for one bounded PhotoRec worker batch",
            plan.selected.len(),
            plan.selected_bytes
        );
        technique.run.status = "running".into();
        technique.run.started_at = technique.job.started_at.clone();
        technique.run.warning_count = technique.job.warning_count;
        technique.run.message = technique.job.message.clone();
        self.persist_technique(technique);

        if plan.selected.is_empty() {
            let message = format!(
                "No verified unallocated range fit the {byte_limit}-byte and {}-input staging limits",
                self.config.max_technique_inputs
            );
            self.remove_technique_stage_root(source, technique);
            self.finish_technique(technique, "skipped", "no-staged-inputs", &message, None);
            aggregate.warnings = bounded_out.max(1);
            aggregate.message = message;
            return aggregate;
        }

        let stage = match self.stage_photorec_unallocated_inputs(
            source,
            technique,
            &plan.selected,
            0,
            byte_limit,
        ) {
            Ok(stage) => stage,
            Err(error) => {
                let message = format!(
                    "Could not prepare verified unallocated-range staging: {}",
                    truncate(&error.to_string(), 1_000)
                );
                self.remove_technique_stage_root(source, technique);
                technique.run_config.clear_secrets();
                self.finish_technique(
                    technique,
                    "failed",
                    "image-staging-failed",
                    &message,
                    Some(message.clone()),
                );
                aggregate.warnings = bounded_out.saturating_add(1);
                aggregate.message = message;
                return aggregate;
            }
        };
        technique.job.warning_count = technique.job.warning_count.saturating_add(stage.warnings);
        technique.run.warning_count = technique.job.warning_count;
        technique.job.total = Some(stage.staged.len() as u64);
        if self.technique_cancelled(technique) {
            let _ = fs::remove_dir_all(&stage.stage_root);
            self.remove_technique_stage_root(source, technique);
            technique.run_config.clear_secrets();
            self.finish_technique(
                technique,
                "cancelled",
                "cancelled",
                ANALYSIS_CANCELLED,
                None,
            );
            aggregate.warnings = technique.job.warning_count;
            aggregate.message = ANALYSIS_CANCELLED.into();
            return aggregate;
        }
        if stage.staged.is_empty() {
            let detail = if stage.skipped_reasons.is_empty() {
                "no range could be materialized".to_owned()
            } else {
                truncate(&stage.skipped_reasons.join("; "), 1_000)
            };
            let message = format!(
                "Verified unallocated ranges were enumerated but none could be staged through blkcat: {detail}"
            );
            let _ = fs::remove_dir_all(&stage.stage_root);
            self.remove_technique_stage_root(source, technique);
            technique.run_config.clear_secrets();
            self.finish_technique(
                technique,
                "failed",
                "image-staging-failed",
                &message,
                Some(message.clone()),
            );
            aggregate.warnings = technique.job.warning_count.saturating_add(1);
            aggregate.message = message;
            return aggregate;
        }

        technique.job.phase = "parsing".into();
        technique.job.message = format!(
            "Running {} {} against {} exact unallocated ranges",
            technique.definition.manifest.name,
            technique.definition.manifest.version,
            stage.staged.len()
        );
        technique.run.message = technique.job.message.clone();
        self.persist_technique(technique);
        let artifacts_before = technique.run.artifact_count;
        let protocol_run_id = format!("{}:batch-000000", technique.run.id);
        let controlled_output_root = Some(stage.stage_root.join("output"));
        let execution = self.execute_technique(
            source,
            technique,
            &executable,
            &protocol_run_id,
            &stage.staged,
            controlled_output_root,
        );
        if let Err(error) = fs::remove_dir_all(&stage.stage_root)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %stage.stage_root.display(), error = %error, "could not remove PhotoRec staging batch");
        }

        let mut failed = None;
        match execution {
            Ok(mut outcome) => {
                technique.job.warning_count =
                    technique.job.warning_count.saturating_add(outcome.warnings);
                technique.job.processed = outcome.processed;
                technique.run.processed = outcome.processed;
                aggregate.processed = outcome.processed;
                aggregate.rejected = outcome.rejected;
                aggregate.derived.append(&mut outcome.derived);
            }
            Err(error) => failed = Some(format!("Technique worker failed: {error}")),
        }
        let committed_artifacts = technique
            .run
            .artifact_count
            .saturating_sub(artifacts_before);
        aggregate.artifacts = committed_artifacts;
        technique.run.warning_count = technique.job.warning_count;
        technique.run_config.clear_secrets();
        self.remove_technique_stage_root(source, technique);

        if self.technique_cancelled(technique) {
            self.finish_technique(
                technique,
                "cancelled",
                "cancelled",
                ANALYSIS_CANCELLED,
                None,
            );
            aggregate.warnings = technique.run.warning_count;
            aggregate.message = ANALYSIS_CANCELLED.into();
        } else if let Some(message) = failed {
            self.finish_technique(
                technique,
                "failed",
                "failed",
                &message,
                Some(message.clone()),
            );
            aggregate.warnings = technique.run.warning_count.saturating_add(1);
            aggregate.message = message;
        } else if aggregate.all_rejected() {
            let message = "No ranges could be parsed; previous findings retained";
            self.finish_technique(technique, "skipped", "inputs-rejected", message, None);
            aggregate.warnings = technique.run.warning_count;
            aggregate.message = message.into();
        } else {
            let message = format!(
                "Processed {} verified unallocated ranges in one bounded worker batch and committed {committed_artifacts} artifacts; {bounded_out} enumerated ranges were omitted by staging limits",
                technique.run.processed
            );
            self.finish_technique(technique, "complete", "complete", &message, None);
            aggregate.warnings = technique.run.warning_count;
            aggregate.message = message;
        }
        aggregate
    }

    fn stage_photorec_unallocated_inputs(
        &self,
        source: &DataSourceRecord,
        technique: &ScheduledTechnique,
        ranges: &[UnallocatedRange],
        batch_index: usize,
        byte_limit: u64,
    ) -> AppResult<ImageStageOutcome> {
        let stage_root = self
            .config
            .data_dir
            .join("cases")
            .join(&source.case_id)
            .join("sources")
            .join(&source.id)
            .join("techniques")
            .join(&technique.run.id)
            .join(format!("batch-{batch_index:06}"));
        if stage_root.exists() {
            fs::remove_dir_all(&stage_root)?;
        }
        create_private_directory(&stage_root)?;

        let mut staged = Vec::with_capacity(ranges.len());
        let mut staged_bytes = 0_u64;
        let mut warnings = 0_u64;
        let mut skipped_reasons = Vec::new();
        for (index, range) in ranges.iter().enumerate() {
            if self.technique_cancelled(technique) {
                break;
            }
            let remaining = byte_limit.saturating_sub(staged_bytes);
            if range.length == 0 || range.length > remaining {
                warnings = warnings.saturating_add(1);
                skipped_reasons.push(format!(
                    "range '{}' exceeded the remaining {remaining}-byte staging budget",
                    range.id
                ));
                continue;
            }
            let parent_file_id = match unallocated_parent_file_id(&source.id, &range.id) {
                Ok(file_id) => file_id,
                Err(error) => {
                    warnings = warnings.saturating_add(1);
                    skipped_reasons.push(format!(
                        "range '{}' had an invalid catalog identity: {error}",
                        range.id
                    ));
                    continue;
                }
            };
            let input_directory = stage_root.join(format!("input-{index:06}"));
            if let Err(error) = create_private_directory(&input_directory) {
                warnings = warnings.saturating_add(1);
                skipped_reasons.push(format!(
                    "range '{}' staging directory could not be created: {error}",
                    range.id
                ));
                continue;
            }
            let staged_path = input_directory.join("unallocated-range.bin");
            if let Err(error) = self.image_content.extract_unallocated_range(
                &source.case_id,
                source,
                range,
                remaining,
                &staged_path,
            ) {
                warnings = warnings.saturating_add(1);
                skipped_reasons.push(format!(
                    "range '{}' could not be materialized: {}",
                    range.id,
                    truncate(&error.to_string(), 240)
                ));
                let _ = fs::remove_dir_all(&input_directory);
                continue;
            }
            if let Err(error) = set_read_only(&staged_path) {
                warnings = warnings.saturating_add(1);
                skipped_reasons.push(format!(
                    "range '{}' could not be made read-only: {error}",
                    range.id
                ));
                let _ = fs::remove_dir_all(&input_directory);
                continue;
            }
            staged_bytes = staged_bytes.checked_add(range.length).ok_or_else(|| {
                AppError::BadRequest("unallocated staging byte total overflowed".into())
            })?;
            staged.push(StagedInput {
                input_id: format!("{}:batch-{batch_index:06}:{index}", technique.run.id),
                worker_run_id: format!("{}:batch-{batch_index:06}", technique.run.id),
                file_id: parent_file_id,
                source_path: unallocated_source_path(range),
                staged_path,
                companions: Vec::new(),
                metadata: unallocated_input_metadata(range),
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: Vec::new(),
            });
        }
        Ok(ImageStageOutcome {
            stage_root,
            staged,
            warnings,
            skipped_reasons,
            deferred_inputs: Vec::new(),
        })
    }

    fn run_deleted_recovery_image_technique(
        &self,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
    ) -> TechniqueOutcome {
        let mut aggregate = TechniqueOutcome::default();
        let byte_limit = technique_input_byte_limit(
            technique,
            self.config
                .max_technique_stage_bytes
                .min(self.config.max_derived_bytes),
        );
        let candidates = match self.image_content.deleted_file_candidates(
            &source.case_id,
            source,
            self.config
                .max_technique_inputs
                .min(self.config.max_derived_files),
            byte_limit,
            byte_limit,
        ) {
            Ok(candidates) => candidates,
            Err(error) => {
                let message = format!(
                    "Could not enumerate exact deleted regular-file streams: {}",
                    truncate(&error.to_string(), 1_000)
                );
                self.remove_technique_stage_root(source, technique);
                self.finish_technique(
                    technique,
                    "skipped",
                    "deleted-stream-unavailable",
                    &message,
                    None,
                );
                aggregate.warnings = 1;
                aggregate.message = message;
                return aggregate;
            }
        };
        if candidates.is_empty() {
            let message =
                "No unambiguous named deleted regular-file streams fit the bounded recovery policy"
                    .to_owned();
            self.remove_technique_stage_root(source, technique);
            self.finish_technique(technique, "skipped", "no-deleted-streams", &message, None);
            aggregate.message = message;
            return aggregate;
        }

        let stage_root = self
            .config
            .data_dir
            .join("cases")
            .join(&source.case_id)
            .join("sources")
            .join(&source.id)
            .join("techniques")
            .join(&technique.run.id)
            .join("batch-000000");
        let output_root = stage_root.join("output");
        if stage_root.exists() {
            let _ = fs::remove_dir_all(&stage_root);
        }
        if let Err(error) = create_private_directory(&output_root) {
            let message = format!("Could not create deleted recovery output root: {error}");
            self.remove_technique_stage_root(source, technique);
            self.finish_technique(
                technique,
                "failed",
                "image-staging-failed",
                &message,
                Some(message.clone()),
            );
            aggregate.warnings = 1;
            aggregate.message = message;
            return aggregate;
        }

        technique.job.status = "running".into();
        technique.job.phase = "staging".into();
        technique.job.total = Some(candidates.len() as u64);
        technique.job.started_at = Some(now());
        technique.job.message = format!(
            "Recovering {} exact deleted regular-file streams through bounded icat -r",
            candidates.len()
        );
        technique.run.status = "running".into();
        technique.run.started_at = technique.job.started_at.clone();
        technique.run.message = technique.job.message.clone();
        self.persist_technique(technique);

        let policy = DeletedSelectionPolicy {
            max_candidate_bytes: byte_limit,
            max_candidates: self.config.max_technique_inputs,
            max_total_bytes: byte_limit,
            max_path_bytes: 4_096,
            max_name_bytes: 255,
        };
        let mut artifacts = Vec::new();
        let mut pending = Vec::new();
        let mut recovered_bytes = 0_u64;
        let mut warnings = 0_u64;
        for (index, candidate) in candidates.iter().enumerate() {
            if self.technique_cancelled(technique) {
                break;
            }
            let request = deleted_selection_request(candidate);
            let plan = match plan_recovery(&request, &policy) {
                Ok(plan) => plan,
                Err(error) => {
                    warnings = warnings.saturating_add(1);
                    tracing::warn!(candidate = %candidate.id, error = %error, "deleted recovery plan was rejected");
                    continue;
                }
            };
            let remaining = byte_limit.saturating_sub(recovered_bytes);
            if plan.expected_size == 0 || plan.expected_size > remaining {
                warnings = warnings.saturating_add(1);
                continue;
            }
            let output_path = output_root.join(&plan.output_relative_path);
            if let Err(error) = self.image_content.extract_deleted_file(
                &source.case_id,
                source,
                candidate,
                remaining,
                &output_path,
            ) {
                warnings = warnings.saturating_add(1);
                tracing::warn!(candidate = %candidate.id, error = %error, "deleted stream could not be materialized");
                continue;
            }
            let recovery = match verify_materialized_recovery(
                &request,
                &plan,
                &output_root,
                &output_path,
                &policy,
            ) {
                Ok(recovery) => recovery,
                Err(error) => {
                    warnings = warnings.saturating_add(1);
                    let _ = fs::remove_file(&output_path);
                    tracing::warn!(candidate = %candidate.id, error = %error, "materialized deleted stream failed claim verification");
                    continue;
                }
            };
            if let Err(error) = set_read_only(&output_path) {
                warnings = warnings.saturating_add(1);
                let _ = fs::remove_file(&output_path);
                tracing::warn!(candidate = %candidate.id, error = %error, "recovered deleted stream could not be made read-only");
                continue;
            }
            let input = StagedInput {
                input_id: format!("{}:batch-000000:{index}", technique.run.id),
                worker_run_id: format!("{}:batch-000000", technique.run.id),
                file_id: format!("{}:tsk:{}", source.id, candidate.source_object_id),
                source_path: candidate.logical_path.clone(),
                staged_path: output_path.clone(),
                companions: Vec::new(),
                metadata: deleted_input_metadata(candidate),
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: Vec::new(),
            };
            let frame = json!({
                "type": "artifact",
                "input_id": input.input_id,
                "artifact": recovery.artifact,
            });
            if let Err(error) =
                validate_artifact_payload(&frame, &technique.definition.manifest.outputs)
            {
                warnings = warnings.saturating_add(1);
                let _ = fs::remove_file(&output_path);
                tracing::warn!(candidate = %candidate.id, error = %error, "deleted recovery artifact failed validation");
                continue;
            }
            let artifact = match normalize_artifact(source, technique, &input, &frame) {
                Ok(artifact) => artifact,
                Err(error) => {
                    warnings = warnings.saturating_add(1);
                    let _ = fs::remove_file(&output_path);
                    tracing::warn!(candidate = %candidate.id, error = %error, "deleted recovery artifact could not be normalized");
                    continue;
                }
            };
            let canonical = match output_path.canonicalize() {
                Ok(canonical) if canonical.starts_with(&output_root) => canonical,
                _ => {
                    warnings = warnings.saturating_add(1);
                    let _ = fs::remove_file(&output_path);
                    continue;
                }
            };
            let identity = stable_derived_identity(&[
                &technique.run.id,
                &source.id,
                &candidate.id,
                &recovery.derived_file.relative_path,
                &recovery.derived_file.sha256,
            ]);
            recovered_bytes = recovered_bytes.saturating_add(recovery.derived_file.size);
            artifacts.push(artifact);
            pending.push(PendingDerivedFile {
                id: format!("relationship-{identity}"),
                child_file_id: format!("derived-{identity}"),
                input,
                claimed_path: canonical,
                relative_path: recovery.derived_file.relative_path,
                name: recovery.derived_file.name,
                relationship: recovery.derived_file.relationship,
                size: recovery.derived_file.size,
                sha256: recovery.derived_file.sha256,
                source_offset: None,
                source_length: None,
                metadata: json!({
                    "relationshipMetadata": recovery.derived_file.relationship_metadata,
                    "recoveryMethod": "coordinator_tsk_icat_recover_v1",
                }),
            });
        }

        technique.job.warning_count = warnings;
        technique.run.warning_count = warnings;
        if self.technique_cancelled(technique) {
            let _ = fs::remove_dir_all(&stage_root);
            self.remove_technique_stage_root(source, technique);
            self.finish_technique(
                technique,
                "cancelled",
                "cancelled",
                ANALYSIS_CANCELLED,
                None,
            );
            aggregate.warnings = warnings;
            aggregate.message = ANALYSIS_CANCELLED.into();
            return aggregate;
        }
        if pending.is_empty() {
            let message = "Deleted records were enumerated, but no exact stream passed materialization and verification".to_owned();
            let _ = fs::remove_dir_all(&stage_root);
            self.remove_technique_stage_root(source, technique);
            self.finish_technique(
                technique,
                "failed",
                "deleted-recovery-failed",
                &message,
                Some(message.clone()),
            );
            aggregate.warnings = warnings.saturating_add(1);
            aggregate.message = message;
            return aggregate;
        }

        let artifacts_before = technique.run.artifact_count;
        if let Err(error) = self.flush_artifact_batch(source, technique, &mut artifacts) {
            let message = format!("Could not commit deleted recovery artifacts: {error}");
            let _ = fs::remove_dir_all(&stage_root);
            self.remove_technique_stage_root(source, technique);
            self.finish_technique(
                technique,
                "failed",
                "failed",
                &message,
                Some(message.clone()),
            );
            aggregate.warnings = warnings.saturating_add(1);
            aggregate.message = message;
            return aggregate;
        }
        let derived = match self.commit_derived_files(source, technique, pending) {
            Ok(derived) => derived,
            Err(error) => {
                let message = format!("Could not import recovered deleted files: {error}");
                let _ = fs::remove_dir_all(&stage_root);
                self.remove_technique_stage_root(source, technique);
                self.finish_technique(
                    technique,
                    "failed",
                    "failed",
                    &message,
                    Some(message.clone()),
                );
                aggregate.warnings = warnings.saturating_add(1);
                aggregate.message = message;
                return aggregate;
            }
        };
        let _ = fs::remove_dir_all(&stage_root);
        self.remove_technique_stage_root(source, technique);
        technique.job.processed = derived.len() as u64;
        technique.run.processed = derived.len() as u64;
        technique.run.warning_count = warnings;
        technique.run_config.clear_secrets();
        let committed_artifacts = technique
            .run
            .artifact_count
            .saturating_sub(artifacts_before);
        let message = format!(
            "Recovered and imported {} deleted files ({} bytes) and committed {committed_artifacts} artifacts",
            derived.len(),
            recovered_bytes
        );
        self.finish_technique(technique, "complete", "complete", &message, None);
        aggregate.processed = derived.len() as u64;
        aggregate.artifacts = committed_artifacts;
        aggregate.warnings = warnings;
        aggregate.message = message;
        aggregate.derived = derived;
        aggregate
    }

    fn remove_technique_stage_root(
        &self,
        source: &DataSourceRecord,
        technique: &ScheduledTechnique,
    ) {
        self.remove_technique_stage_root_by_ids(&source.case_id, &source.id, &technique.run.id);
    }

    fn technique_stage_root_by_ids(&self, case_id: &str, source_id: &str, run_id: &str) -> PathBuf {
        self.config
            .data_dir
            .join("cases")
            .join(case_id)
            .join("sources")
            .join(source_id)
            .join("techniques")
            .join(run_id)
    }

    fn remove_technique_stage_root_by_ids(&self, case_id: &str, source_id: &str, run_id: &str) {
        let root = self.technique_stage_root_by_ids(case_id, source_id, run_id);
        if let Err(error) = fs::remove_dir_all(&root)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %root.display(), error = %error, "could not remove technique staging root");
        }
    }

    fn resolve_technique_executable(&self, definition: &TechniqueDefinition) -> Option<PathBuf> {
        resolve_technique_executable(&self.config, definition)
    }

    fn verify_execution_file_geometry(&self, file: &EvidenceFile) -> AppResult<()> {
        file.verify_geometry().map_err(|error| {
            map_execution_geometry_error(error, self.execution_light_limit.is_some())
        })
    }

    fn check_execution_bytes(&self, bytes: u64) -> AppResult<()> {
        if self
            .execution_light_limit
            .is_some_and(|limit| bytes > limit)
        {
            return Err(AppError::Unavailable(LIGHT_BUDGET_CHANGED.into()));
        }
        Ok(())
    }

    fn check_execution_geometry(&self, key: &str, size: u64) -> AppResult<()> {
        if self
            .execution_plan
            .as_ref()
            .is_some_and(|plan| plan.get(key) != Some(&size))
        {
            return Err(AppError::Unavailable(LIGHT_BUDGET_CHANGED.into()));
        }
        Ok(())
    }

    fn check_execution_companions(
        &self,
        candidate: &TechniqueCandidate,
        observed: &HashSet<String>,
    ) -> AppResult<()> {
        let prefix = format!("companion:{}:", candidate.file_id);
        if self.execution_plan.as_ref().is_some_and(|plan| {
            plan.keys()
                .any(|key| key.starts_with(&prefix) && !observed.contains(key))
        }) {
            return Err(AppError::Unavailable(LIGHT_BUDGET_CHANGED.into()));
        }
        Ok(())
    }

    // Metadata only: at most sixteen primary capabilities and three exact
    // SQLite siblings per primary. Group discovery and unknown costs are heavy.
    fn light_materialization_plan(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        definition: &TechniqueDefinition,
        candidates: &VecDeque<TechniqueCandidate>,
        maximum_inputs: usize,
    ) -> Option<LightMaterializationPlan> {
        let id = &definition.manifest.id;
        if technique_supports_derived_files(id)
            || id == "org.martyrdom.file.type"
            || id == "org.martyrdom.browser.cache"
            || id == "org.martyrdom.windows.usn"
            || windows_account_secret_technique(id)
            || windows_wifi_recovery_technique(id)
            || windows_wireguard_recovery_technique(id)
            || windows_credential_recovery_technique(id)
            || chromium_dpapi_consumer_technique(id)
            || electron_secret_technique(id)
            || zoom_native_db_technique(id)
            || dropbox_dbx_recovery_technique(id)
            || telegram_tdata_recovery_technique(id)
            || whatsapp_crypt_recovery_technique(id)
            || keepass_recovery_technique(id)
        {
            return None;
        }
        let evidence = match root {
            Some(path) => Some(EvidenceRoot::open(path, RootOptions::default()).ok()?),
            None => None,
        };
        let mut plan = LightMaterializationPlan {
            inputs: 0,
            geometry: HashMap::new(),
        };
        let mut bytes = 0_u64;
        let mut parent_cache = HashMap::<PathBuf, EvidenceDirectory>::new();
        for candidate in candidates
            .iter()
            .take(maximum_inputs.min(LIGHT_EXECUTION_INPUTS))
        {
            if !skip_ordinary_companions(id)
                && (is_registry_hive_candidate(&candidate.relative_path)
                    || is_firefox_login_candidate(id, &candidate.relative_path)
                    || is_firefox_cache2_candidate(id, &candidate.relative_path)
                    || is_firefox_cache_v1_candidate(id, &candidate.relative_path))
            {
                return None;
            }
            let mut geometry = HashMap::new();
            geometry.insert(format!("primary:{}", candidate.file_id), candidate.size);
            let mut cost = materialization_prefix_bytes(id)
                .map_or(candidate.size, |limit| candidate.size.min(limit));
            if let Some(path) = &candidate.content_path {
                // Full derived copies use the same bounded owned-handle reader
                // as prefix staging. Larger/unknown materializations are heavy.
                if materialization_prefix_bytes(id).is_none()
                    && candidate.size > FILE_TYPE_PREFIX_BYTES
                {
                    return None;
                }
                let (_, metadata) =
                    validate_derived_content_path(&self.config.data_dir, source, path).ok()?;
                if metadata.len() != candidate.size {
                    return None;
                }
            } else if let Some(evidence) = &evidence {
                let parent =
                    open_staging_parent_cached(evidence, &candidate.relative_path, &mut parent_cache)
                        .ok()?;
                let basename = candidate.relative_path.file_name()?;
                let primary = open_staging_child(evidence, parent, basename).ok()?;
                primary.verify_geometry().ok()?;
                if primary.len() != candidate.size {
                    return None;
                }
                if !skip_ordinary_companions(id) {
                    for suffix in ["-wal", "-shm", "-journal"] {
                        let mut name = basename.to_os_string();
                        name.push(suffix);
                        let companion = match open_staging_child(evidence, parent, &name) {
                            Ok(file) => file,
                            Err(EvidenceError::Io { source, .. })
                                if source.kind() == std::io::ErrorKind::NotFound =>
                            {
                                continue;
                            }
                            Err(_) => return None,
                        };
                        companion.verify_geometry().ok()?;
                        cost = cost.checked_add(companion.len())?;
                        geometry.insert(
                            format!("companion:{}:{}", candidate.file_id, name.to_string_lossy()),
                            companion.len(),
                        );
                    }
                }
            } else if !skip_ordinary_companions(id) {
                let companions = self
                    .image_content
                    .sqlite_companions(&source.case_id, source, &candidate.file_id)
                    .ok()?;
                if companions.len() > 3 {
                    return None;
                }
                for companion in companions {
                    cost = cost.checked_add(companion.size)?;
                    geometry.insert(
                        format!("companion:{}:{}", candidate.file_id, companion.file_id),
                        companion.size,
                    );
                }
            }
            let next = bytes.checked_add(cost)?;
            if next > LIGHT_EXECUTION_BYTES {
                break;
            }
            bytes = next;
            plan.geometry.extend(geometry);
            plan.inputs += 1;
        }
        if let Some(evidence) = evidence {
            evidence.verify_root().ok()?;
        }
        (plan.inputs > 0).then_some(plan)
    }

    #[cfg(test)]
    fn stage_technique_inputs(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        technique: &ScheduledTechnique,
        candidates: &[TechniqueCandidate],
        batch_index: usize,
    ) -> AppResult<(PathBuf, Vec<StagedInput>, u64)> {
        let stage = self.stage_technique_inputs_execution(
            root,
            source,
            technique,
            candidates,
            batch_index,
        )?;
        Ok((stage.stage_root, stage.staged, stage.warnings))
    }

    fn stage_technique_inputs_execution(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        technique: &ScheduledTechnique,
        candidates: &[TechniqueCandidate],
        batch_index: usize,
    ) -> AppResult<ImageStageOutcome> {
        // Pin once for the whole batch. A source pathname may be replaced while
        // workers are preparing inputs; never reopen evidence by pathname.
        let evidence_root =
            EvidenceRoot::open(root, RootOptions::default()).map_err(map_staging_evidence_error)?;
        if evidence_root.path() != root {
            return Err(AppError::Conflict(
                "the evidence root changed before technique staging".into(),
            ));
        }
        let stage_root = self
            .config
            .data_dir
            .join("cases")
            .join(&source.case_id)
            .join("sources")
            .join(&source.id)
            .join("techniques")
            .join(&technique.run.id)
            .join(format!("batch-{batch_index:06}"));
        if stage_root.exists() {
            fs::remove_dir_all(&stage_root)?;
        }
        fs::create_dir_all(&stage_root)?;
        let mut staged = Vec::with_capacity(candidates.len());
        let mut staged_bytes = 0_u64;
        let mut warnings = 0_u64;
        let mut skipped_reasons = Vec::new();
        let byte_limit =
            technique_input_byte_limit(technique, self.config.max_technique_stage_bytes);
        let prefix_bytes = materialization_prefix_bytes(&technique.definition.manifest.id);
        let mut deferred_inputs = Vec::new();
        let mut parent_cache = HashMap::<PathBuf, EvidenceDirectory>::new();
        'inputs: for (index, candidate) in candidates.iter().enumerate() {
            if self.technique_cancelled(technique) {
                return Err(AppError::Unavailable(ANALYSIS_CANCELLED.into()));
            }
            let candidate_start_bytes = staged_bytes;
            let (resolved, parent, original, size) = if let Some(content_path) =
                &candidate.content_path
            {
                match validate_derived_content_path(&self.config.data_dir, source, content_path) {
                    Ok((resolved, metadata)) => (Some(resolved), None, None, metadata.len()),
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "derived content failed staging validation");
                        continue;
                    }
                }
            } else {
                let parent = match open_staging_parent_cached(
                    &evidence_root,
                    &candidate.relative_path,
                    &mut parent_cache,
                ) {
                    Ok(parent) => parent,
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "original evidence parent could not be opened");
                        continue;
                    }
                };
                let original = match open_staging_child(
                    &evidence_root,
                    parent,
                    candidate.relative_path.file_name().unwrap_or_default(),
                ) {
                    Ok(original) => original,
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "original evidence file could not be opened");
                        continue;
                    }
                };
                let size = original.len();
                (None, parent, Some(original), size)
            };
            if size != candidate.size {
                warnings += 1;
                continue;
            }
            self.check_execution_geometry(&format!("primary:{}", candidate.file_id), size)?;
            let materialized_size = prefix_bytes.map_or(size, |limit| size.min(limit));
            let next_bytes = match staged_bytes.checked_add(materialized_size) {
                Some(value)
                    if value <= byte_limit
                        && (!self.execution_mode
                            || staged.is_empty()
                            || value <= EXECUTION_QUANTUM_BYTES) =>
                {
                    value
                }
                _ if self.execution_mode && !staged.is_empty() => {
                    deferred_inputs.extend_from_slice(&candidates[index..]);
                    break;
                }
                _ => {
                    warnings += 1;
                    continue;
                }
            };
            self.check_execution_bytes(next_bytes)?;
            let input_directory = stage_root.join(format!("input-{index:06}"));
            fs::create_dir_all(&input_directory)?;
            let cache2_group = is_firefox_cache2_candidate(
                &technique.definition.manifest.id,
                &candidate.relative_path,
            );
            let cache_v1_group = is_firefox_cache_v1_candidate(
                &technique.definition.manifest.id,
                &candidate.relative_path,
            );
            let grouped_cache = cache2_group || cache_v1_group;
            let staged_path = if technique.definition.manifest.id == "org.martyrdom.windows.usn" {
                // Preserve the exact ADS source path in protocol metadata, but
                // use a portable staging name because `:` is invalid on Windows.
                input_directory.join("UsnJrnl-J.bin")
            } else if cache2_group {
                let cache_root = input_directory.join("cache2");
                fs::create_dir_all(cache_root.join("entries"))?;
                cache_root.join("index")
            } else if cache_v1_group {
                let cache_root = input_directory.join("Cache");
                fs::create_dir_all(&cache_root)?;
                cache_root.join("_CACHE_MAP_")
            } else {
                input_directory.join(safe_basename(&candidate.relative_path)?)
            };
            if let Some(original) = &original {
                if prefix_bytes.is_some() {
                    copy_staging_evidence_prefix_checked(
                        &evidence_root,
                        original,
                        candidate.size,
                        materialized_size,
                        &staged_path,
                        self.execution_light_limit.is_some(),
                    )?;
                } else {
                    self.verify_execution_file_geometry(original)?;
                    copy_staging_evidence(&evidence_root, original, &staged_path)?;
                    self.verify_execution_file_geometry(original)?;
                }
            } else if prefix_bytes.is_some() {
                stage_derived_prefix(
                    &self.config.data_dir,
                    source,
                    candidate
                        .content_path
                        .as_deref()
                        .expect("derived content path"),
                    candidate.size,
                    materialized_size,
                    &staged_path,
                )?;
            } else if self.execution_light_limit.is_some() {
                stage_derived_prefix(
                    &self.config.data_dir,
                    source,
                    candidate
                        .content_path
                        .as_deref()
                        .expect("derived content path"),
                    candidate.size,
                    candidate.size,
                    &staged_path,
                )?;
            } else {
                // Derived content has a separate coordinator-owned backing policy.
                fs::copy(
                    resolved.as_ref().expect("derived content path"),
                    &staged_path,
                )?;
            }
            set_read_only(&staged_path)?;
            staged_bytes = next_bytes;

            let mut companions = Vec::new();
            let mut observed_companions = HashSet::new();
            if !skip_ordinary_companions(&technique.definition.manifest.id)
                && !grouped_cache
                && technique.definition.manifest.id != "org.martyrdom.windows.usn"
                && original.is_some()
            {
                let basename = candidate.relative_path.file_name().ok_or_else(|| {
                    AppError::BadRequest("technique input has no basename".into())
                })?;
                for suffix in ["-wal", "-shm", "-journal"] {
                    let mut companion_name = basename.to_os_string();
                    companion_name.push(suffix);
                    let companion = match open_staging_child(
                        &evidence_root,
                        parent,
                        &companion_name,
                    ) {
                        Ok(companion) => companion,
                        Err(EvidenceError::Io { source, .. })
                            if source.kind() == std::io::ErrorKind::NotFound =>
                        {
                            continue;
                        }
                        Err(error) => {
                            warnings += 1;
                            tracing::warn!(error = %error, "SQLite companion could not be opened");
                            continue;
                        }
                    };
                    let key = format!(
                        "companion:{}:{}",
                        candidate.file_id,
                        companion_name.to_string_lossy()
                    );
                    self.check_execution_geometry(&key, companion.len())?;
                    observed_companions.insert(key);
                    let Some(next) = staged_bytes.checked_add(companion.len()) else {
                        return Err(AppError::Unavailable(LIGHT_BUDGET_CHANGED.into()));
                    };
                    if next > byte_limit
                        || (self.execution_mode
                            && !staged.is_empty()
                            && next > EXECUTION_QUANTUM_BYTES)
                    {
                        if self.execution_mode && !staged.is_empty() {
                            let _ = fs::remove_dir_all(&input_directory);
                            deferred_inputs.extend_from_slice(&candidates[index..]);
                            break 'inputs;
                        }
                        warnings += 1;
                        continue;
                    }
                    self.check_execution_bytes(next)?;
                    let companion_target = input_directory.join(&companion_name);
                    self.verify_execution_file_geometry(&companion)?;
                    copy_staging_evidence(&evidence_root, &companion, &companion_target)?;
                    self.verify_execution_file_geometry(&companion)?;
                    set_read_only(&companion_target)?;
                    staged_bytes = next;
                    companions.push(companion_target);
                }
            }
            self.check_execution_companions(candidate, &observed_companions)?;

            let mut input_metadata = base_input_metadata(candidate);
            if prefix_bytes.is_some() {
                input_metadata.insert(
                    "materialization".into(),
                    json!({
                        "kind": "prefix", "offset": 0, "length": materialized_size,
                        "logical_size": candidate.size,
                    }),
                );
            }
            if keepass_recovery_technique(&technique.definition.manifest.id)
                && candidate.content_path.is_none()
            {
                match self.stage_directory_keepass_keyfile(
                    &evidence_root,
                    parent,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok(Some((keyfile, name, source_path))) => {
                        companions.push(keyfile);
                        let mut source_paths = serde_json::Map::new();
                        source_paths.insert(name, json!(source_path));
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                    }
                    Ok(None) => {}
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "KeePass keyfile companion for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if chromium_dpapi_consumer_technique(&technique.definition.manifest.id)
                && technique
                    .run_config
                    .analysis_secrets
                    .keys()
                    .any(|key| key.starts_with("dpapi"))
                && matches!(
                    technique.run_config.chromium_platform.as_str(),
                    "auto" | "windows"
                )
            {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with a Windows Chromium DPAPI context",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_directory_chromium_dpapi_companions(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((dpapi_companions, source_paths)) => {
                        companions.extend(dpapi_companions);
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "Chromium DPAPI companions could not be staged");
                        skipped_reasons.push(format!(
                            "Chromium DPAPI companions for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if zoom_native_db_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push("Zoom native recovery requires original Windows profile evidence".into());
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_directory_zoom_native_companions(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                    technique.run_config.analysis_secrets.keys().any(|key| key.starts_with("dpapi")),
                    technique.run_config.zoom_decrypt && technique.run_config.analysis_secrets.contains_key("zoomPassphrase"),
                ) {
                    Ok((zoom_companions, paths)) => {
                        companions.extend(zoom_companions);
                        input_metadata.insert("companion_source_paths".into(), serde_json::Value::Object(paths));
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Zoom native group for {} could not be staged: {}",
                            candidate.relative_path.display(), truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if dropbox_dbx_recovery_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(
                        "Dropbox DBX recovery requires original evidence files".into(),
                    );
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_directory_dropbox_dbx_companions(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                    &technique.run_config,
                ) {
                    Ok((dbx_companions, paths)) => {
                        if !dbx_companions.is_empty() {
                            companions.extend(dbx_companions);
                            input_metadata.insert(
                                "companion_source_paths".into(),
                                serde_json::Value::Object(paths),
                            );
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Dropbox DBX companions for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if telegram_tdata_recovery_technique(&technique.definition.manifest.id)
                && candidate.content_path.is_none()
            {
                match self.stage_directory_telegram_tdata_companions(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((tg_companions, paths)) => {
                        if !tg_companions.is_empty() {
                            companions.extend(tg_companions);
                            input_metadata.insert(
                                "companion_source_paths".into(),
                                serde_json::Value::Object(paths),
                            );
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Telegram tdata companions for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if whatsapp_crypt_recovery_technique(&technique.definition.manifest.id)
                && candidate.content_path.is_none()
            {
                match self.stage_directory_whatsapp_crypt_companions(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                    &technique.run_config,
                ) {
                    Ok((wa_companions, paths)) => {
                        if !wa_companions.is_empty() {
                            companions.extend(wa_companions);
                            input_metadata.insert(
                                "companion_source_paths".into(),
                                serde_json::Value::Object(paths),
                            );
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "WhatsApp keyfile companion for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if chromium_dpapi_consumer_technique(&technique.definition.manifest.id)
                && technique
                    .run_config
                    .analysis_secrets
                    .contains_key("linuxKeyringPassword")
            {
                match self.stage_directory_linux_keyring_companion(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((keyrings, source_paths)) => {
                        companions.extend(keyrings);
                        let paths = input_metadata
                            .entry("companion_source_paths")
                            .or_insert_with(|| json!({}));
                        paths
                            .as_object_mut()
                            .expect("companion source paths object")
                            .extend(source_paths);
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Chromium Linux keyring companion for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if windows_wifi_recovery_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with an exact Windows Wi-Fi DPAPI context",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_directory_windows_wifi_companion(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((masterkey, name, source_path)) => {
                        companions.push(masterkey);
                        let mut source_paths = serde_json::Map::new();
                        source_paths.insert(name, json!(source_path));
                        match self.stage_directory_windows_wifi_hives(
                            &evidence_root,
                            &input_directory,
                            &mut staged_bytes,
                            byte_limit,
                        ) {
                            Ok((hives, paths)) => {
                                companions.extend(hives);
                                source_paths.extend(paths);
                            }
                            Err(error) => {
                                warnings += 1;
                                skipped_reasons.push(format!(
                                    "Windows Wi-Fi SYSTEM/SECURITY hives could not be staged: {}",
                                    truncate(&error.to_string(), 240)
                                ));
                                staged_bytes = candidate_start_bytes;
                                let _ = fs::remove_dir_all(&input_directory);
                                continue;
                            }
                        }
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "Windows Wi-Fi DPAPI companion could not be staged");
                        skipped_reasons.push(format!(
                            "Windows Wi-Fi DPAPI companion for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if windows_wireguard_recovery_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with an exact Windows WireGuard DPAPI context",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_directory_windows_wireguard_companions(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((wg_companions, source_paths)) => {
                        companions.extend(wg_companions);
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "Windows WireGuard DPAPI companions could not be staged");
                        skipped_reasons.push(format!(
                            "Windows WireGuard DPAPI companions for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if windows_credential_recovery_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with an exact Windows Credential Manager DPAPI context",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_directory_windows_credential_companion(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((credential_companions, source_paths)) => {
                        companions.extend(credential_companions);
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "Credential Manager DPAPI companion could not be staged");
                        skipped_reasons.push(format!(
                            "Credential Manager DPAPI companion for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if electron_secret_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with an exact Electron profile",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_directory_electron_profile_companions(
                    &evidence_root,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                    technique
                        .run_config
                        .analysis_secrets
                        .keys()
                        .any(|key| key.starts_with("dpapi"))
                        && matches!(
                            technique.run_config.electron_platform.as_str(),
                            "auto" | "windows"
                        ),
                ) {
                    Ok((profile_companions, source_paths, profile_path, app)) => {
                        companions.extend(profile_companions);
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                        input_metadata.insert("profile_path".into(), json!(profile_path));
                        input_metadata.insert("electron_app".into(), json!(app));
                        if technique
                            .run_config
                            .analysis_secrets
                            .contains_key("linuxKeyringPassword")
                        {
                            match self.stage_directory_linux_keyring_companion(
                                &evidence_root,
                                &candidate.relative_path,
                                &input_directory,
                                &mut staged_bytes,
                                byte_limit,
                            ) {
                                Ok((keyrings, source_paths)) => {
                                    companions.extend(keyrings);
                                    input_metadata
                                        .get_mut("companion_source_paths")
                                        .and_then(serde_json::Value::as_object_mut)
                                        .expect("Electron companion source paths object")
                                        .extend(source_paths);
                                }
                                Err(error) => {
                                    warnings += 1;
                                    skipped_reasons.push(format!(
                                        "Electron Linux keyring companion for {} could not be staged: {}",
                                        candidate.relative_path.display(), truncate(&error.to_string(), 240)
                                    ));
                                    staged_bytes = candidate_start_bytes;
                                    let _ = fs::remove_dir_all(&input_directory);
                                    continue;
                                }
                            }
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "Electron profile group could not be staged");
                        skipped_reasons.push(format!(
                            "Electron profile group for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if windows_account_secret_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with same-directory SAM/SYSTEM hives",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_directory_windows_account_secret_hives(
                    &evidence_root,
                    parent,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((hive_companions, source_paths)) => {
                        companions.extend(hive_companions);
                        input_metadata.insert(
                            "windows_account_secret_hive_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(
                            file_id = %candidate.file_id,
                            error = %error,
                            "Windows account-secret directory hive set could not be staged"
                        );
                        skipped_reasons.push(format!(
                            "Windows account-secret hive set for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if !skip_ordinary_companions(&technique.definition.manifest.id)
                && is_registry_hive_candidate(&candidate.relative_path)
                && candidate.content_path.is_none()
            {
                match self.stage_directory_registry_transaction_logs(
                    &evidence_root,
                    parent,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((registry_companions, source_paths)) => {
                        companions.extend(registry_companions);
                        if !source_paths.is_empty() {
                            input_metadata.insert(
                                "registry_transaction_log_source_paths".into(),
                                serde_json::Value::Object(source_paths),
                            );
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "registry transaction logs could not be staged");
                    }
                }
            }
            if is_firefox_login_candidate(
                &technique.definition.manifest.id,
                &candidate.relative_path,
            ) && candidate.content_path.is_none()
            {
                match self.stage_directory_firefox_login_companions(
                    &evidence_root,
                    parent,
                    &candidate.relative_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((login_companions, source_paths)) => {
                        companions.extend(login_companions);
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "Firefox login companions could not be staged");
                    }
                }
            }
            if cache2_group {
                match self.stage_directory_firefox_cache2_group(
                    &evidence_root,
                    parent,
                    candidate,
                    &staged_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((cache_companions, cache_group)) => {
                        companions = cache_companions;
                        input_metadata.insert("basename".into(), json!("index"));
                        input_metadata.insert("cacheGroup".into(), cache_group);
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "Firefox cache2 group could not be staged");
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if cache_v1_group {
                match self.stage_directory_firefox_cache_v1_group(
                    &evidence_root,
                    parent,
                    candidate,
                    &staged_path,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((cache_companions, cache_group)) => {
                        companions = cache_companions;
                        input_metadata.insert("basename".into(), json!("_CACHE_MAP_"));
                        input_metadata.insert("cacheGroup".into(), cache_group);
                    }
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(file_id = %candidate.file_id, error = %error, "Firefox Cache v1 group could not be staged");
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if self.execution_mode && !staged.is_empty() && staged_bytes > EXECUTION_QUANTUM_BYTES {
                let _ = fs::remove_dir_all(&input_directory);
                deferred_inputs.extend_from_slice(&candidates[index..]);
                break;
            }
            staged.push(StagedInput {
                input_id: format!("{}:batch-{batch_index:06}:{index}", technique.run.id),
                worker_run_id: format!("{}:batch-{batch_index:06}", technique.run.id),
                file_id: candidate.file_id.clone(),
                source_path: candidate.relative_path.to_string_lossy().replace('\\', "/"),
                staged_path,
                companions,
                metadata: input_metadata,
                derivation_depth: candidate.derivation_depth,
                content_sha256: candidate.content_sha256.clone(),
                ancestry_hashes: candidate.ancestry_hashes.clone(),
            });
        }
        evidence_root
            .verify_root()
            .map_err(map_staging_evidence_error)?;
        Ok(ImageStageOutcome {
            stage_root,
            staged,
            warnings,
            skipped_reasons,
            deferred_inputs,
        })
    }

    fn stage_directory_keepass_keyfile(
        &self,
        root: &EvidenceRoot,
        parent: Option<&EvidenceDirectory>,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<Option<(PathBuf, String, String)>> {
        let primary_name = primary
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| AppError::Conflict("KeePass database has no UTF-8 basename".into()))?;
        let wanted = keepass_keyfile_names(primary_name)?;
        let mut matches = staging_entries(root, parent)?
            .into_iter()
            .filter(|entry| {
                let name = entry.name().to_string_lossy();
                wanted
                    .iter()
                    .any(|candidate| name.eq_ignore_ascii_case(candidate))
            })
            .map(|entry| entry.name().to_os_string())
            .collect::<Vec<_>>();
        if matches.len() > 1 {
            return Err(AppError::Conflict(
                "KeePass database has ambiguous same-directory keyfiles".into(),
            ));
        }
        let Some(name) = matches.pop() else {
            return Ok(None);
        };
        let keyfile =
            open_staging_child(root, parent, &name).map_err(map_staging_evidence_error)?;
        if keyfile.len() > KEEPASS_KEYFILE_MAX_BYTES {
            return Err(AppError::PayloadTooLarge(format!(
                "KeePass keyfile exceeds the {KEEPASS_KEYFILE_MAX_BYTES}-byte limit"
            )));
        }
        let key = format!("keepass-keyfile:{}", evidence_path(primary));
        self.check_execution_geometry(&key, keyfile.len())?;
        let next = staged_bytes
            .checked_add(keyfile.len())
            .ok_or_else(|| AppError::Unavailable(LIGHT_BUDGET_CHANGED.into()))?;
        if next > byte_limit {
            return Err(AppError::PayloadTooLarge(format!(
                "KeePass database and keyfile exceed the {byte_limit}-byte staging limit"
            )));
        }
        self.check_execution_bytes(next)?;
        let target = input_directory.join(&name);
        self.verify_execution_file_geometry(&keyfile)?;
        copy_staging_evidence(root, &keyfile, &target)?;
        self.verify_execution_file_geometry(&keyfile)?;
        set_read_only(&target)?;
        *staged_bytes = next;
        let name = name
            .into_string()
            .map_err(|_| AppError::Conflict("KeePass keyfile basename is not UTF-8".into()))?;
        let source_path = primary
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(&name);
        Ok(Some((target, name, evidence_path(&source_path))))
    }

    fn stage_directory_zoom_native_companions(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
        include_masterkey: bool,
        allow_missing_ini: bool,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let (user, data_dir) = zoom_native_source_context(primary)?;
        let parent = open_evidence_relative_dir(root, &data_dir)?;
        let ini = unique_evidence_file(root, parent.as_ref(), "Zoom.us.ini", !allow_missing_ini)?;
        let mut selected = Vec::new();
        let guid = if let Some((ini_name, ini)) = ini {
            if ini.len() > 1024 * 1024 {
                return Err(AppError::PayloadTooLarge("Zoom.us.ini exceeds the 1 MiB staging limit".into()));
            }
            let ini_bytes = ini.read_at(0, ini.len() as usize).map_err(map_staging_evidence_error)?;
            let guid = zoom_native_envelope_guid(&ini_bytes)?;
            selected.push(("Zoom.us.ini".to_owned(), data_dir.join(ini_name), ini));
            Some(guid)
        } else { None };
        if include_masterkey {
            let guid = guid.as_ref().ok_or_else(|| AppError::Conflict("Zoom DPAPI recovery requires its same-user INI".into()))?;
            let protect = PathBuf::from(format!("Users/{user}/AppData/Roaming/Microsoft/Protect"));
            let protect_dir = open_evidence_relative_dir(root, &protect)?.ok_or_else(|| {
                AppError::Conflict("Zoom same-user Protect directory is unavailable".into())
            })?;
            let mut matches = Vec::new();
            for sid_entry in staging_entries(root, Some(&protect_dir))? {
                let sid = sid_entry.name().to_string_lossy().into_owned();
                if !zoom_native_sid(&sid) { continue; }
                let sid_dir = protect_dir.open_dir(sid_entry.name()).map_err(map_staging_evidence_error)?;
                if let Some((name, key)) = unique_evidence_file(root, Some(&sid_dir), &guid, false)? {
                    matches.push((name.to_string_lossy().into_owned(), protect.join(sid).join(name), key));
                }
            }
            if matches.len() != 1 {
                return Err(AppError::Conflict("Zoom requires exactly one same-user referenced DPAPI master key".into()));
            }
            let (name, path, key) = matches.pop().expect("unique Zoom masterkey");
            if key.len() > 1024 * 1024 {
                return Err(AppError::PayloadTooLarge("Zoom DPAPI master key exceeds the 1 MiB limit".into()));
            }
            selected.push((name, path, key));
        }
        let primary_parent = open_staging_parent(root, primary)?;
        let basename = primary.file_name().and_then(|name| name.to_str())
            .ok_or_else(|| AppError::Conflict("Zoom database name is unavailable".into()))?;
        let wal = unique_evidence_file(root, primary_parent.as_ref(), &format!("{basename}-wal"), false)?;
        let shm = unique_evidence_file(root, primary_parent.as_ref(), &format!("{basename}-shm"), false)?;
        if shm.is_some() && wal.is_none() {
            return Err(AppError::Conflict("Zoom database SHM without its matching WAL".into()));
        }
        if unique_evidence_file(root, primary_parent.as_ref(), &format!("{basename}-journal"), false)?.is_some() {
            return Err(AppError::Conflict("Zoom rollback-journal database cannot be staged as a consistent snapshot".into()));
        }
        for (name, file) in [wal, shm].into_iter().flatten() {
            selected.push((name.to_string_lossy().into_owned(), data_dir.join(&name), file));
        }
        let total = selected.iter().try_fold(*staged_bytes, |sum, (_, _, file)| sum.checked_add(file.len()))
            .ok_or_else(|| AppError::BadRequest("Zoom staging byte total overflowed".into()))?;
        if total > byte_limit {
            return Err(AppError::Unavailable("Zoom database group exceeds the staging byte limit".into()));
        }
        self.check_execution_bytes(total)?;
        let mut companions = Vec::new();
        let mut paths = serde_json::Map::new();
        let mut names = HashSet::new();
        for (name, source_path, file) in selected {
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(AppError::Conflict("Zoom companion basenames are ambiguous".into()));
            }
            let target = input_directory.join(&name);
            self.verify_execution_file_geometry(&file)?;
            copy_staging_evidence(root, &file, &target)?;
            self.verify_execution_file_geometry(&file)?;
            set_read_only(&target)?;
            paths.insert(name, json!(evidence_path(&source_path)));
            companions.push(target);
        }
        *staged_bytes = total;
        Ok((companions, paths))
    }

    fn stage_directory_chromium_dpapi_companions(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let source = primary.to_string_lossy().replace('\\', "/");
        let lower = source.to_ascii_lowercase();
        let user_name = windows_profile_user(primary)?;
        let root_prefix = windows_install_prefix_components(primary);
        let user_data_index = lower.rfind("/user data/").ok_or_else(|| {
            AppError::Conflict(
                "Windows Chromium input is outside a supported User Data tree".into(),
            )
        })?;
        let user_data = PathBuf::from(&source[..user_data_index + "/user data".len()]);
        let user_data_dir = open_evidence_relative_dir(root, &user_data)?;
        let (local_state_name, local_state) =
            unique_evidence_file(root, user_data_dir.as_ref(), "Local State", true)?
                .expect("required Chromium Local State");
        if local_state.len() > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "Chromium Local State exceeds the 1 MiB DPAPI staging limit".into(),
            ));
        }
        let local_bytes = local_state
            .read_at(0, local_state.len() as usize)
            .map_err(map_staging_evidence_error)?;
        let document: serde_json::Value = serde_json::from_slice(&local_bytes)
            .map_err(|_| AppError::Conflict("Chromium Local State is not valid JSON".into()))?;
        use base64::Engine as _;
        let v10_guid = if let Some(encoded) = document
            .pointer("/os_crypt/encrypted_key")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty() && value.len() <= 256 * 1024)
        {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| {
                    AppError::Conflict("Chromium Local State encrypted_key is not base64".into())
                })?;
            let blob = decoded.strip_prefix(b"DPAPI").ok_or_else(|| {
                AppError::Conflict(
                    "Chromium Local State key is not a classic DPAPI envelope".into(),
                )
            })?;
            let metadata = parse_classic_dpapi_blob_metadata(blob).map_err(|_| {
                AppError::Conflict("Chromium Local State DPAPI envelope is invalid".into())
            })?;
            Some(metadata.masterkey_guid)
        } else {
            None
        };
        let appb_guid = if let Some(encoded) = document
            .pointer("/os_crypt/app_bound_encrypted_key")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty() && value.len() <= 256 * 1024)
        {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| {
                    AppError::Conflict(
                        "Chromium Local State app_bound_encrypted_key is not base64".into(),
                    )
                })?;
            let blob = decoded.strip_prefix(b"APPB").ok_or_else(|| {
                AppError::Conflict(
                    "Chromium Local State app_bound_encrypted_key is not an APPB envelope".into(),
                )
            })?;
            let metadata = parse_classic_dpapi_blob_metadata(blob).map_err(|_| {
                AppError::Conflict("Chromium Local State APPB DPAPI envelope is invalid".into())
            })?;
            Some(metadata.masterkey_guid)
        } else {
            None
        };
        if v10_guid.is_none() && appb_guid.is_none() {
            return Err(AppError::Conflict(
                "Chromium Local State has no bounded encrypted_key or app_bound_encrypted_key"
                    .into(),
            ));
        }

        let mut protect = PathBuf::new();
        for comp in &root_prefix {
            protect.push(comp);
        }
        protect.push(format!("Users/{user_name}/AppData/Roaming/Microsoft/Protect"));

        let mut selected: Vec<(String, PathBuf, EvidenceFile)> = vec![(
            "Local State".into(),
            user_data.join(local_state_name),
            local_state,
        )];
        let mut seen_names: HashSet<String> = HashSet::from(["local state".into()]);

        if let Some(guid) = v10_guid.as_deref() {
            let protect_dir = open_evidence_relative_dir(root, &protect)?.ok_or_else(|| {
                AppError::Conflict("Chromium user Protect directory is unavailable".into())
            })?;
            let mut matches = Vec::new();
            for sid_entry in staging_entries(root, Some(&protect_dir))? {
                let sid_name = sid_entry.name().to_string_lossy().into_owned();
                if !sid_name.starts_with("S-") {
                    continue;
                }
                let sid_dir = protect_dir
                    .open_dir(sid_entry.name())
                    .map_err(map_staging_evidence_error)?;
                if let Some((name, file)) = unique_evidence_file(root, Some(&sid_dir), guid, false)?
                {
                    matches.push((sid_name, name, file));
                }
            }
            if matches.len() != 1 {
                return Err(AppError::Conflict(
                    "Chromium Local State requires exactly one same-user referenced DPAPI master key"
                        .into(),
                ));
            }
            let (sid, master_name, masterkey) = matches.pop().unwrap();
            let name_str = master_name.to_string_lossy().into_owned();
            seen_names.insert(name_str.to_ascii_lowercase());
            selected.push((name_str, protect.join(&sid).join(&master_name), masterkey));
        }

        let mut staged_system_mk = false;
        if let Some(system_guid) = appb_guid.as_deref() {
            let sys_mk = find_directory_system_protect_masterkey(
                root,
                &root_prefix,
                system_guid,
                v10_guid.is_none(),
                "Chromium APPB",
            )?;
            if let Some((name, source_path, file)) = sys_mk {
                if seen_names.insert(name.to_ascii_lowercase()) {
                    selected.push((name, source_path, file));
                    staged_system_mk = true;
                }
            }
            if staged_system_mk
                && let Ok(Some(protect_dir)) = open_evidence_relative_dir(root, &protect)
            {
                let mut extra_count = 0usize;
                let mut seen_extra_guids = HashSet::new();
                for sid_entry in staging_entries(root, Some(&protect_dir))? {
                    let sid_name = sid_entry.name().to_string_lossy().into_owned();
                    if !sid_name.starts_with("S-") {
                        continue;
                    }
                    let Ok(sid_dir) = protect_dir.open_dir(sid_entry.name()) else {
                        continue;
                    };
                    for entry in staging_entries(root, Some(&sid_dir))? {
                        let name_os = entry.name().to_os_string();
                        let name_str = name_os.to_string_lossy().into_owned();
                        if !normalize_guid_component(&name_str) {
                            continue;
                        }
                        let lower_name = name_str.to_ascii_lowercase();
                        if seen_names.contains(&lower_name) {
                            continue;
                        }
                        if !seen_extra_guids.insert(lower_name.clone()) {
                            return Err(AppError::Conflict(
                                "Chromium APPB user Protect directory has duplicate master key GUIDs"
                                    .into(),
                            ));
                        }
                        let file = open_staging_child(root, Some(&sid_dir), &name_os)
                            .map_err(map_staging_evidence_error)?;
                        if file.len() > 1024 * 1024 {
                            continue;
                        }
                        seen_names.insert(lower_name);
                        selected.push((name_str, protect.join(&sid_name).join(&name_os), file));
                        extra_count += 1;
                        if extra_count >= 32 {
                            break;
                        }
                    }
                    if extra_count >= 32 {
                        break;
                    }
                }
            }
        }

        let total = selected
            .iter()
            .try_fold(*staged_bytes, |sum, (_, _, file)| sum.checked_add(file.len()))
            .ok_or_else(|| {
                AppError::BadRequest("Chromium DPAPI staging byte total overflowed".into())
            })?;
        if total > byte_limit {
            return Err(AppError::Unavailable(format!(
                "Chromium DPAPI group exceeds the {byte_limit}-byte staging limit"
            )));
        }
        self.check_execution_bytes(total)?;
        let mut companions = Vec::with_capacity(selected.len());
        let mut source_paths = serde_json::Map::new();
        for (name, source_path, file) in selected {
            let target = input_directory.join(&name);
            copy_staging_evidence(root, &file, &target)?;
            set_read_only(&target)?;
            source_paths.insert(name, json!(source_path.to_string_lossy().replace('\\', "/")));
            companions.push(target);
        }
        *staged_bytes = total;
        if staged_system_mk {
            let (hives, hive_paths) = self.stage_directory_windows_system_hives_at(
                root,
                &root_prefix,
                input_directory,
                staged_bytes,
                byte_limit,
                "Chromium APPB",
            )?;
            companions.extend(hives);
            source_paths.extend(hive_paths);
        }
        Ok((companions, source_paths))
    }

    fn stage_directory_linux_keyring_companion(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let keyring_roots = linux_keyring_roots_for_profile(primary)?;
        let mut wallets = Vec::new();
        let mut salts = Vec::new();
        for keyring_root in keyring_roots {
            let absolute = root.path().join(&keyring_root);
            match fs::symlink_metadata(&absolute) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
            let keyring_dir =
                open_evidence_relative_dir(root, &keyring_root)?.ok_or_else(|| {
                    AppError::Conflict("same-user Linux keyring directory is unavailable".into())
                })?;
            let mut folded = HashSet::new();
            for entry in staging_entries(root, Some(&keyring_dir))? {
                let name = entry.name().to_os_string();
                let lower = name.to_string_lossy().to_ascii_lowercase();
                if !folded.insert(lower.clone()) {
                    return Err(AppError::Conflict(
                        "Linux keyring directory contains case-colliding members".into(),
                    ));
                }
                if lower.ends_with(".keyring")
                    && keyring_root.ends_with(Path::new(".local/share/keyrings"))
                {
                    wallets.push((keyring_root.clone(), name));
                } else if lower.ends_with(".kwl")
                    && !keyring_root.ends_with(Path::new(".local/share/keyrings"))
                {
                    wallets.push((keyring_root.clone(), name));
                } else if lower.ends_with(".salt")
                    && !keyring_root.ends_with(Path::new(".local/share/keyrings"))
                {
                    salts.push((keyring_root.clone(), name));
                }
            }
        }
        if wallets.len() != 1 {
            return Err(AppError::Conflict(
                "Linux keyring recovery requires exactly one same-user *.keyring or *.kwl file"
                    .into(),
            ));
        }
        let (wallet_root, wallet_name) = wallets.pop().expect("one Linux keyring wallet");
        let is_kwallet = wallet_name
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(".kwl");
        let wallet_stem = Path::new(&wallet_name)
            .file_stem()
            .and_then(|value| value.to_str())
            .ok_or_else(|| AppError::Conflict("Linux keyring basename is not UTF-8".into()))?
            .to_owned();
        let mut selected = vec![(wallet_root.clone(), wallet_name)];
        if is_kwallet {
            let mut matching = salts
                .into_iter()
                .filter(|(root_path, name)| {
                    root_path == &wallet_root
                        && Path::new(name).file_stem().and_then(|value| value.to_str())
                            == Some(wallet_stem.as_str())
                })
                .collect::<Vec<_>>();
            if matching.len() > 1 {
                return Err(AppError::Conflict(
                    "KWallet has ambiguous matching salt companions".into(),
                ));
            }
            if let Some(salt) = matching.pop() {
                selected.push(salt);
            }
        }
        let mut total = *staged_bytes;
        let mut staged = Vec::new();
        let mut source_paths = serde_json::Map::new();
        for (relative_root, name) in selected {
            let directory = open_evidence_relative_dir(root, &relative_root)?.ok_or_else(|| {
                AppError::Conflict("same-user Linux keyring directory is unavailable".into())
            })?;
            let file = open_staging_child(root, Some(&directory), &name)
                .map_err(map_staging_evidence_error)?;
            let lower = name.to_string_lossy().to_ascii_lowercase();
            if lower.ends_with(".salt") && file.len() != 56 {
                return Err(AppError::Conflict(
                    "KWallet PBKDF2 salt must be exactly 56 bytes".into(),
                ));
            }
            if !lower.ends_with(".salt") && file.len() > 32 * 1024 * 1024 {
                return Err(AppError::PayloadTooLarge(
                    "Linux keyring wallet exceeds 32 MiB".into(),
                ));
            }
            total = total.checked_add(file.len()).ok_or_else(|| {
                AppError::BadRequest("Linux keyring staging byte total overflowed".into())
            })?;
            if total > byte_limit {
                return Err(AppError::Unavailable(format!(
                    "Linux keyring group exceeds the {byte_limit}-byte staging limit"
                )));
            }
            self.check_execution_bytes(total)?;
            let target = input_directory.join(&name);
            let folded_name = name.to_string_lossy().to_ascii_lowercase();
            if fs::read_dir(input_directory)?.any(|entry| {
                entry.is_ok_and(|entry| {
                    entry.file_name().to_string_lossy().to_ascii_lowercase() == folded_name
                })
            }) {
                return Err(AppError::Conflict(
                    "Linux keyring basename collides with another staged companion".into(),
                ));
            }
            copy_staging_evidence(root, &file, &target)?;
            set_read_only(&target)?;
            let name = name.to_string_lossy().into_owned();
            source_paths.insert(
                name.clone(),
                json!(format!(
                    "/{}",
                    relative_root
                        .join(&name)
                        .to_string_lossy()
                        .replace('\\', "/")
                        .trim_start_matches('/')
                )),
            );
            staged.push(target);
        }
        *staged_bytes = total;
        Ok((staged, source_paths))
    }

    fn stage_directory_windows_wifi_companion(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(PathBuf, String, String)> {
        let (profile_parent_components, profile_name) = windows_wifi_profile_context(primary)?;
        let (profile_parent, _) = open_unique_evidence_directory_path(
            root,
            &profile_parent_components,
            "Windows Wi-Fi profile",
        )?;
        let (_, profile) = unique_evidence_file(root, Some(&profile_parent), profile_name, true)?
            .expect("required Windows Wi-Fi profile");
        if profile.len() > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "Windows Wi-Fi profile exceeds the 1 MiB recovery limit".into(),
            ));
        }
        self.verify_execution_file_geometry(&profile)?;
        let bytes = profile
            .read_at(0, profile.len() as usize)
            .map_err(map_staging_evidence_error)?;
        self.verify_execution_file_geometry(&profile)?;
        let guid = windows_wifi_profile_masterkey_guid(&bytes)?;

        let master_components = [
            "Windows",
            "System32",
            "Microsoft",
            "Protect",
            "S-1-5-18",
            "User",
        ];
        let (master_parent, actual_master_parent) = open_unique_evidence_directory_path(
            root,
            &master_components,
            "Windows Wi-Fi LocalSystem Protect",
        )?;
        let (master_name, masterkey) =
            unique_evidence_file(root, Some(&master_parent), &guid, true)?
                .expect("required Windows Wi-Fi DPAPI master key");
        if masterkey.len() > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "Windows Wi-Fi DPAPI master key exceeds the 1 MiB recovery limit".into(),
            ));
        }
        let source_path = actual_master_parent
            .join(&master_name)
            .to_string_lossy()
            .replace('\\', "/");
        self.check_execution_geometry(
            &format!("windows-wifi-masterkey:{source_path}"),
            masterkey.len(),
        )?;
        let total = staged_bytes.checked_add(masterkey.len()).ok_or_else(|| {
            AppError::BadRequest("Windows Wi-Fi staging byte total overflowed".into())
        })?;
        if total > byte_limit {
            return Err(AppError::Unavailable(format!(
                "Windows Wi-Fi DPAPI group exceeds the {byte_limit}-byte staging limit"
            )));
        }
        self.check_execution_bytes(total)?;
        let target = input_directory.join(&master_name);
        self.verify_execution_file_geometry(&masterkey)?;
        copy_staging_evidence(root, &masterkey, &target)?;
        self.verify_execution_file_geometry(&masterkey)?;
        set_read_only(&target)?;
        *staged_bytes = total;
        Ok((
            target,
            master_name.to_string_lossy().into_owned(),
            source_path,
        ))
    }

    fn stage_directory_windows_wifi_hives(
        &self,
        root: &EvidenceRoot,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        self.stage_directory_windows_system_hives_at(
            root,
            &[],
            input_directory,
            staged_bytes,
            byte_limit,
            "Wi-Fi",
        )
    }

    fn stage_directory_windows_system_hives_at(
        &self,
        root: &EvidenceRoot,
        root_prefix: &[String],
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
        label: &str,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let mut current = None;
        let mut actual = PathBuf::new();
        for component in root_prefix
            .iter()
            .map(String::as_str)
            .chain(["Windows", "System32", "config"])
        {
            let Some((name, directory)) =
                unique_evidence_dir(root, current.as_ref(), component, false)?
            else {
                return Ok((Vec::new(), serde_json::Map::new()));
            };
            actual.push(name);
            current = Some(directory);
        }
        let parent = current.as_ref().expect("nonempty path");
        let system = unique_evidence_file(root, Some(parent), "SYSTEM", false)?;
        let security = unique_evidence_file(root, Some(parent), "SECURITY", false)?;
        if system.is_none() && security.is_none() {
            return Ok((Vec::new(), serde_json::Map::new()));
        }
        if system.is_none() || security.is_none() {
            return Err(AppError::Conflict(format!(
                "{label} recovery requires the matching SYSTEM and SECURITY hives together"
            )));
        }
        let mut result = Vec::new();
        let mut paths = serde_json::Map::new();
        for wanted in [
            "SYSTEM",
            "SECURITY",
            "SYSTEM.LOG1",
            "SYSTEM.LOG2",
            "SECURITY.LOG1",
            "SECURITY.LOG2",
        ] {
            let member = if wanted == "SYSTEM" {
                system.as_ref()
            } else if wanted == "SECURITY" {
                security.as_ref()
            } else {
                None
            };
            let owned;
            let (name, file) = if let Some(member) = member {
                member
            } else if let Some(found) = unique_evidence_file(root, Some(parent), wanted, false)? {
                owned = found;
                &owned
            } else {
                continue;
            };
            if file.len() > 128 * 1024 * 1024 {
                return Err(AppError::PayloadTooLarge(format!(
                    "{label} hive exceeds 128 MiB"
                )));
            }
            let total = staged_bytes.checked_add(file.len()).ok_or_else(|| {
                AppError::BadRequest(format!("{label} hive staging bytes overflowed"))
            })?;
            if total > byte_limit {
                return Err(AppError::Unavailable(format!(
                    "{label} hive staging exceeds its byte limit"
                )));
            }
            self.check_execution_bytes(total)?;
            let target = input_directory.join(name);
            self.verify_execution_file_geometry(file)?;
            copy_staging_evidence(root, file, &target)?;
            self.verify_execution_file_geometry(file)?;
            set_read_only(&target)?;
            paths.insert(
                name.to_string_lossy().into_owned(),
                json!(actual.join(name).to_string_lossy().replace('\\', "/")),
            );
            result.push(target);
            *staged_bytes = total;
        }
        Ok((result, paths))
    }

    fn stage_directory_windows_wireguard_companions(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let parent = open_staging_parent(root, primary)?;
        let basename = primary
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| {
                AppError::BadRequest("Windows WireGuard input has no UTF-8 basename".into())
            })?;
        let (_, conf_file) = unique_evidence_file(root, parent.as_ref(), basename, true)?
            .expect("required Windows WireGuard primary");
        if conf_file.len() > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "Windows WireGuard configuration exceeds the 1 MiB recovery limit".into(),
            ));
        }
        self.verify_execution_file_geometry(&conf_file)?;
        let bytes = conf_file
            .read_at(0, conf_file.len() as usize)
            .map_err(map_staging_evidence_error)?;
        self.verify_execution_file_geometry(&conf_file)?;
        let guid = parse_classic_dpapi_blob_metadata(&bytes)
            .map_err(|_| {
                AppError::Conflict("Windows WireGuard DPAPI envelope is invalid".into())
            })?
            .masterkey_guid;

        let (root_prefix, user_name) = wireguard_directory_context(primary)?;
        let mut matches: Vec<(String, PathBuf, EvidenceFile, bool)> = Vec::new();
        if let Some(prefix) = root_prefix.as_deref() {
            if let Some((name, path, file)) = find_directory_system_protect_masterkey(
                root,
                prefix,
                &guid,
                false,
                "Windows WireGuard",
            )? {
                matches.push((name, path, file, true));
            }
            if let Some(user) = user_name.as_deref() {
                let mut protect = PathBuf::new();
                for comp in prefix {
                    protect.push(comp);
                }
                protect.push(format!("Users/{user}/AppData/Roaming/Microsoft/Protect"));
                if let Ok(Some(protect_dir)) = open_evidence_relative_dir(root, &protect) {
                    for sid_entry in staging_entries(root, Some(&protect_dir))? {
                        let sid_name = sid_entry.name().to_string_lossy().into_owned();
                        if !sid_name.starts_with("S-") {
                            continue;
                        }
                        if let Ok(sid_dir) = protect_dir.open_dir(sid_entry.name())
                            && let Some((name, file)) =
                                unique_evidence_file(root, Some(&sid_dir), &guid, false)?
                        {
                            matches.push((
                                name.to_string_lossy().into_owned(),
                                protect.join(&sid_name).join(&name),
                                file,
                                false,
                            ));
                        }
                    }
                }
            }
        } else {
            // Shallow triage directory: check Windows/System32/Microsoft/Protect/S-1-5-18[/User]
            // and Microsoft/Protect/<SID>[/User] beneath root.
            if let Some((name, path, file)) = find_directory_system_protect_masterkey(
                root,
                &[],
                &guid,
                false,
                "Windows WireGuard",
            )? {
                matches.push((name, path, file, true));
            }
            if let Some((ms_name, ms_dir)) = unique_evidence_dir(root, None, "Microsoft", false)?
                && let Some((prot_name, prot_dir)) =
                    unique_evidence_dir(root, Some(&ms_dir), "Protect", false)?
            {
                for sid_entry in staging_entries(root, Some(&prot_dir))? {
                    let sid_name = sid_entry.name().to_string_lossy().into_owned();
                    if !sid_name.starts_with("S-") {
                        continue;
                    }
                    let Ok(sid_dir) = prot_dir.open_dir(sid_entry.name()) else {
                        continue;
                    };
                    let is_sys = sid_name.eq_ignore_ascii_case("S-1-5-18");
                    if let Some((name, file)) =
                        unique_evidence_file(root, Some(&sid_dir), &guid, false)?
                    {
                        matches.push((
                            name.to_string_lossy().into_owned(),
                            PathBuf::from(&ms_name)
                                .join(&prot_name)
                                .join(&sid_name)
                                .join(&name),
                            file,
                            is_sys,
                        ));
                    }
                    if is_sys
                        && let Some((user_dir_name, user_dir)) =
                            unique_evidence_dir(root, Some(&sid_dir), "User", false)?
                        && let Some((name, file)) =
                            unique_evidence_file(root, Some(&user_dir), &guid, false)?
                    {
                        matches.push((
                            name.to_string_lossy().into_owned(),
                            PathBuf::from(&ms_name)
                                .join(&prot_name)
                                .join(&sid_name)
                                .join(&user_dir_name)
                                .join(&name),
                            file,
                            true,
                        ));
                    }
                }
            }
        }

        if matches.len() != 1 {
            return Err(AppError::Conflict(
                "Windows WireGuard requires exactly one referenced DPAPI master key".into(),
            ));
        }
        let (master_name, master_source_path, masterkey, is_system_sid) = matches.pop().unwrap();
        if masterkey.len() > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "Windows WireGuard DPAPI master key exceeds the 1 MiB recovery limit".into(),
            ));
        }
        let total = staged_bytes.checked_add(masterkey.len()).ok_or_else(|| {
            AppError::BadRequest("Windows WireGuard staging byte total overflowed".into())
        })?;
        if total > byte_limit {
            return Err(AppError::Unavailable(format!(
                "Windows WireGuard DPAPI group exceeds the {byte_limit}-byte staging limit"
            )));
        }
        self.check_execution_bytes(total)?;
        let target = input_directory.join(&master_name);
        self.verify_execution_file_geometry(&masterkey)?;
        copy_staging_evidence(root, &masterkey, &target)?;
        self.verify_execution_file_geometry(&masterkey)?;
        set_read_only(&target)?;
        *staged_bytes = total;
        let mut companions = vec![target];
        let mut source_paths = serde_json::Map::new();
        source_paths.insert(
            master_name,
            json!(master_source_path.to_string_lossy().replace('\\', "/")),
        );
        if is_system_sid
            && let Some(prefix) = root_prefix.as_deref()
        {
            let (hives, hive_paths) = self.stage_directory_windows_system_hives_at(
                root,
                prefix,
                input_directory,
                staged_bytes,
                byte_limit,
                "Windows WireGuard",
            )?;
            companions.extend(hives);
            source_paths.extend(hive_paths);
        }
        Ok((companions, source_paths))
    }

    fn stage_directory_dropbox_dbx_companions(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
        run_config: &TechniqueRunConfig,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let primary_parent = open_staging_parent(root, primary)?;
        let primary_dir = primary.parent().unwrap_or_else(|| Path::new(""));
        let basename = primary
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| AppError::Conflict("Dropbox database name is unavailable".into()))?;

        let mut selected: Vec<(String, PathBuf, EvidenceFile)> = Vec::new();
        let wal =
            unique_evidence_file(root, primary_parent.as_ref(), &format!("{basename}-wal"), false)?;
        let shm =
            unique_evidence_file(root, primary_parent.as_ref(), &format!("{basename}-shm"), false)?;
        if shm.is_some() && wal.is_none() {
            return Err(AppError::Conflict(
                "Dropbox database SHM without its matching WAL".into(),
            ));
        }
        for (name, file) in [wal, shm].into_iter().flatten() {
            let name_str = name.to_string_lossy().into_owned();
            selected.push((name_str.clone(), primary_dir.join(&name), file));
        }

        let dpapi_mode = run_config.dropbox_decrypt
            && !run_config.analysis_secrets.contains_key("dropboxDbxKeyHex");
        if dpapi_mode {
            let ks_blob_hex = run_config
                .analysis_secrets
                .get("dropboxKsBlobHex")
                .map(|secret| secret.expose());
            let user_context = dropbox_source_user_context(primary);
            let mut target_guid: Option<String> = None;

            if let Some(hex_str) = ks_blob_hex {
                let decoded = decode_hex_bytes(hex_str).ok_or_else(|| {
                    AppError::BadRequest("dropboxKsBlobHex must be valid hexadecimal".into())
                })?;
                target_guid = Some(dropbox_ks_envelope_guid(&decoded)?);
            } else {
                // Stage optional same-user NTUSER.DAT (+ .LOG1/.LOG2), else check same-directory raw ks companion.
                let ntuser_dir_path = user_context.as_ref().map(|(prefix, user)| {
                    let mut p = PathBuf::new();
                    for c in prefix {
                        p.push(c);
                    }
                    p.push("Users");
                    p.push(user);
                    p
                });
                let mut found_ntuser = false;
                if let Some(ref nt_dir_path) = ntuser_dir_path {
                    if let Ok(Some(nt_dir)) = open_evidence_relative_dir(root, nt_dir_path)
                        && let Some((nt_name, nt_file)) =
                            unique_evidence_file(root, Some(&nt_dir), "NTUSER.DAT", false)?
                    {
                        if nt_file.len() > 256 * 1024 * 1024 {
                            return Err(AppError::PayloadTooLarge(
                                "Dropbox NTUSER.DAT exceeds the 256 MiB limit".into(),
                            ));
                        }
                        selected.push((
                            nt_name.to_string_lossy().into_owned(),
                            nt_dir_path.join(&nt_name),
                            nt_file,
                        ));
                        for log_wanted in ["NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2"] {
                            if let Some((log_name, log_file)) =
                                unique_evidence_file(root, Some(&nt_dir), log_wanted, false)?
                            {
                                if log_file.len() > 64 * 1024 * 1024 {
                                    return Err(AppError::PayloadTooLarge(
                                        "Dropbox NTUSER.DAT log exceeds the 64 MiB limit".into(),
                                    ));
                                }
                                selected.push((
                                    log_name.to_string_lossy().into_owned(),
                                    nt_dir_path.join(&log_name),
                                    log_file,
                                ));
                            }
                        }
                        found_ntuser = true;
                    }
                } else {
                    // Shallow triage: check primary parent, then root for NTUSER.DAT.
                    for (dir_opt, dir_path) in [
                        (primary_parent.as_ref(), primary_dir.to_path_buf()),
                        (None, PathBuf::new()),
                    ] {
                        if found_ntuser {
                            break;
                        }
                        if dir_opt.is_none() && dir_path == primary_dir {
                            continue;
                        }
                        if let Some((nt_name, nt_file)) =
                            unique_evidence_file(root, dir_opt, "NTUSER.DAT", false)?
                        {
                            if nt_file.len() > 256 * 1024 * 1024 {
                                return Err(AppError::PayloadTooLarge(
                                    "Dropbox NTUSER.DAT exceeds the 256 MiB limit".into(),
                                ));
                            }
                            selected.push((
                                nt_name.to_string_lossy().into_owned(),
                                dir_path.join(&nt_name),
                                nt_file,
                            ));
                            for log_wanted in ["NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2"] {
                                if let Some((log_name, log_file)) =
                                    unique_evidence_file(root, dir_opt, log_wanted, false)?
                                {
                                    if log_file.len() > 64 * 1024 * 1024 {
                                        return Err(AppError::PayloadTooLarge(
                                            "Dropbox NTUSER.DAT log exceeds the 64 MiB limit"
                                                .into(),
                                        ));
                                    }
                                    selected.push((
                                        log_name.to_string_lossy().into_owned(),
                                        dir_path.join(&log_name),
                                        log_file,
                                    ));
                                }
                            }
                            found_ntuser = true;
                        }
                    }
                }

                if !found_ntuser {
                    let mut ks_matches = Vec::new();
                    for entry in staging_entries(root, primary_parent.as_ref())? {
                        let name_str = entry.name().to_string_lossy().into_owned();
                        if is_dropbox_ks_basename(&name_str) {
                            ks_matches.push((entry.name().to_os_string(), name_str));
                        }
                    }
                    if ks_matches.len() > 1 {
                        return Err(AppError::Conflict(
                            "Dropbox directory has ambiguous ks keystore companions".into(),
                        ));
                    }
                    if let Some((ks_os, ks_name)) = ks_matches.pop() {
                        let ks_file =
                            open_staging_child(root, primary_parent.as_ref(), &ks_os)
                                .map_err(map_staging_evidence_error)?;
                        if ks_file.len() > 64 * 1024 {
                            return Err(AppError::PayloadTooLarge(
                                "Dropbox ks companion exceeds the 64 KiB limit".into(),
                            ));
                        }
                        let ks_bytes = ks_file
                            .read_at(0, ks_file.len() as usize)
                            .map_err(map_staging_evidence_error)?;
                        target_guid = Some(dropbox_ks_envelope_guid(&ks_bytes)?);
                        selected.push((ks_name, primary_dir.join(&ks_os), ks_file));
                    }
                }
            }

            // Stage matching same-user DPAPI master key(s).
            let protect_path = if let Some((prefix, user)) = user_context {
                let mut p = PathBuf::new();
                for c in prefix {
                    p.push(c);
                }
                p.push(format!("Users/{user}/AppData/Roaming/Microsoft/Protect"));
                p
            } else {
                PathBuf::from("Microsoft/Protect")
            };
            if let Ok(Some(protect_dir)) = open_evidence_relative_dir(root, &protect_path) {
                let mut staged_masters = 0usize;
                let mut seen_guids = HashSet::new();
                for sid_entry in staging_entries(root, Some(&protect_dir))? {
                    let sid_name = sid_entry.name().to_string_lossy().into_owned();
                    if !sid_name.starts_with("S-") {
                        continue;
                    }
                    let Ok(sid_dir) = protect_dir.open_dir(sid_entry.name()) else {
                        continue;
                    };
                    if let Some(ref guid) = target_guid {
                        if let Some((mk_name, mk_file)) =
                            unique_evidence_file(root, Some(&sid_dir), guid, false)?
                        {
                            if mk_file.len() > 1024 * 1024 {
                                return Err(AppError::PayloadTooLarge(
                                    "Dropbox DPAPI master key exceeds the 1 MiB limit".into(),
                                ));
                            }
                            let lower = mk_name.to_string_lossy().to_ascii_lowercase();
                            if !seen_guids.insert(lower) {
                                return Err(AppError::Conflict(
                                    "Dropbox user Protect directory has ambiguous matching DPAPI master keys"
                                        .into(),
                                ));
                            }
                            selected.push((
                                mk_name.to_string_lossy().into_owned(),
                                protect_path.join(&sid_name).join(&mk_name),
                                mk_file,
                            ));
                        }
                    } else {
                        for entry in staging_entries(root, Some(&sid_dir))? {
                            let name_os = entry.name().to_os_string();
                            let name_str = name_os.to_string_lossy().into_owned();
                            if !normalize_guid_component(&name_str) {
                                continue;
                            }
                            let mk_file = open_staging_child(root, Some(&sid_dir), &name_os)
                                .map_err(map_staging_evidence_error)?;
                            if mk_file.len() > 1024 * 1024 {
                                continue;
                            }
                            let lower = name_str.to_ascii_lowercase();
                            if !seen_guids.insert(lower) {
                                continue;
                            }
                            selected.push((
                                name_str,
                                protect_path.join(&sid_name).join(&name_os),
                                mk_file,
                            ));
                            staged_masters += 1;
                            if staged_masters >= 64 {
                                break;
                            }
                        }
                        if staged_masters >= 64 {
                            break;
                        }
                    }
                }
            }
        }

        let total = selected
            .iter()
            .try_fold(*staged_bytes, |sum, (_, _, file)| sum.checked_add(file.len()))
            .ok_or_else(|| {
                AppError::BadRequest("Dropbox staging byte total overflowed".into())
            })?;
        if total > byte_limit {
            return Err(AppError::Unavailable(
                "Dropbox database group exceeds the staging byte limit".into(),
            ));
        }
        self.check_execution_bytes(total)?;
        let mut companions = Vec::new();
        let mut paths = serde_json::Map::new();
        let mut names = HashSet::new();
        for (name, source_path, file) in selected {
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(AppError::Conflict(
                    "Dropbox companion basenames are ambiguous".into(),
                ));
            }
            let target = input_directory.join(&name);
            self.verify_execution_file_geometry(&file)?;
            copy_staging_evidence(root, &file, &target)?;
            self.verify_execution_file_geometry(&file)?;
            set_read_only(&target)?;
            paths.insert(name, json!(evidence_path(&source_path)));
            companions.push(target);
        }
        *staged_bytes = total;
        Ok((companions, paths))
    }

    fn stage_directory_telegram_tdata_companions(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        const MAX_TDATA_COMPANIONS: usize = 256;
        const MAX_TDATA_FILE_BYTES: u64 = 16 * 1024 * 1024;
        const MAX_TDATA_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

        let primary_parent = open_staging_parent(root, primary)?;
        let primary_dir = primary.parent().unwrap_or_else(|| Path::new(""));
        let mut selected: Vec<(String, PathBuf, PathBuf, EvidenceFile)> = Vec::new();
        let mut seen = HashSet::new();

        let mut entries = staging_entries(root, primary_parent.as_ref())?;
        entries.sort_by(|a, b| a.name().cmp(b.name()));
        for entry in entries {
            if selected.len() >= MAX_TDATA_COMPANIONS {
                break;
            }
            let name_os = entry.name().to_os_string();
            let Some(name_str) = name_os.to_str() else {
                continue;
            };
            if is_telegram_tdata_direct_companion(name_str) {
                let Ok(file) = open_staging_child(root, primary_parent.as_ref(), &name_os) else {
                    continue;
                };
                if file.len() > MAX_TDATA_FILE_BYTES {
                    continue;
                }
                if seen.insert(name_str.to_ascii_lowercase()) {
                    selected.push((
                        name_str.to_owned(),
                        PathBuf::from(name_str),
                        primary_dir.join(name_str),
                        file,
                    ));
                }
            } else if is_hex16_str(name_str) {
                let Ok(sub_dir) = open_staging_dir(root, primary_parent.as_ref(), &name_os) else {
                    continue;
                };
                let mut sub_entries = staging_entries(root, Some(&sub_dir))?;
                sub_entries.sort_by(|a, b| a.name().cmp(b.name()));
                for sub_entry in sub_entries {
                    if selected.len() >= MAX_TDATA_COMPANIONS {
                        break;
                    }
                    let map_os = sub_entry.name().to_os_string();
                    let Some(map_str) = map_os.to_str() else {
                        continue;
                    };
                    if !is_telegram_tdata_map_name(map_str) {
                        continue;
                    }
                    let Ok(file) = open_staging_child(root, Some(&sub_dir), &map_os) else {
                        continue;
                    };
                    if file.len() > MAX_TDATA_FILE_BYTES {
                        continue;
                    }
                    let staged_rel = format!("{name_str}/{map_str}");
                    if seen.insert(staged_rel.to_ascii_lowercase()) {
                        selected.push((
                            staged_rel,
                            PathBuf::from(name_str).join(map_str),
                            primary_dir.join(name_str).join(map_str),
                            file,
                        ));
                    }
                }
            }
        }

        let total = selected
            .iter()
            .try_fold(*staged_bytes, |sum, (_, _, _, file)| sum.checked_add(file.len()))
            .ok_or_else(|| {
                AppError::BadRequest("Telegram tdata staging byte total overflowed".into())
            })?;
        let cap = byte_limit.min(MAX_TDATA_TOTAL_BYTES);
        if total > cap {
            return Err(AppError::Unavailable(
                "Telegram tdata companion group exceeds the staging byte limit".into(),
            ));
        }
        self.check_execution_bytes(total)?;

        let mut companions = Vec::with_capacity(selected.len());
        let mut paths = serde_json::Map::new();
        for (staged_rel, rel_path, source_path, file) in selected {
            let target = input_directory.join(&rel_path);
            if let Some(parent) = target.parent()
                && parent != input_directory
            {
                create_private_directory(parent)?;
            }
            self.verify_execution_file_geometry(&file)?;
            copy_staging_evidence(root, &file, &target)?;
            self.verify_execution_file_geometry(&file)?;
            set_read_only(&target)?;
            paths.insert(staged_rel, json!(evidence_path(&source_path)));
            companions.push(target);
        }
        *staged_bytes = total;
        Ok((companions, paths))
    }

    fn stage_directory_whatsapp_crypt_companions(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
        run_config: &TechniqueRunConfig,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        const MAX_WHATSAPP_KEYFILE_BYTES: u64 = 1024;

        if !run_config.whatsapp_decrypt
            || run_config.analysis_secrets.contains_key("whatsappE2eeKeyHex")
            || run_config.analysis_secrets.contains_key("whatsappKeyHex")
        {
            return Ok((Vec::new(), serde_json::Map::new()));
        }
        let Some(wanted) = whatsapp_expected_keyfile(primary) else {
            return Ok((Vec::new(), serde_json::Map::new()));
        };

        let primary_parent = open_staging_parent(root, primary)?;
        let primary_dir = primary.parent().unwrap_or_else(|| Path::new(""));
        let mut found: Option<(String, PathBuf, EvidenceFile)> = None;

        if let Some((name_os, file)) =
            unique_evidence_file(root, primary_parent.as_ref(), wanted, false)?
            && file.len() <= MAX_WHATSAPP_KEYFILE_BYTES
        {
            let name_str = name_os.to_string_lossy().into_owned();
            found = Some((name_str.clone(), primary_dir.join(&name_os), file));
        }

        if found.is_none() {
            let android_dir_path = whatsapp_android_data_dir(primary);
            if android_dir_path != primary_dir
                && let Ok(Some(android_dir)) = open_evidence_relative_dir(root, &android_dir_path)
                && let Some((name_os, file)) =
                    unique_evidence_file(root, Some(&android_dir), wanted, false)?
                && file.len() <= MAX_WHATSAPP_KEYFILE_BYTES
            {
                let name_str = name_os.to_string_lossy().into_owned();
                found = Some((name_str.clone(), android_dir_path.join(&name_os), file));
            }
        }

        let Some((name, source_path, file)) = found else {
            return Ok((Vec::new(), serde_json::Map::new()));
        };

        let total = staged_bytes
            .checked_add(file.len())
            .ok_or_else(|| {
                AppError::BadRequest("WhatsApp keyfile staging byte total overflowed".into())
            })?;
        if total > byte_limit {
            return Err(AppError::Unavailable(
                "WhatsApp backup group exceeds the staging byte limit".into(),
            ));
        }
        self.check_execution_bytes(total)?;

        let target = input_directory.join(&name);
        self.verify_execution_file_geometry(&file)?;
        copy_staging_evidence(root, &file, &target)?;
        self.verify_execution_file_geometry(&file)?;
        set_read_only(&target)?;
        let mut paths = serde_json::Map::new();
        paths.insert(name, json!(evidence_path(&source_path)));
        *staged_bytes = total;
        Ok((vec![target], paths))
    }

    fn stage_directory_windows_credential_companion(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let context = windows_credential_staging_context(primary)?;
        let parent = open_staging_parent(root, primary)?;
        let basename = primary
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| {
                AppError::BadRequest("Credential Manager input has no UTF-8 basename".into())
            })?;
        let (_, credential_file) = unique_evidence_file(root, parent.as_ref(), basename, true)?
            .expect("required Credential Manager primary");
        if credential_file.len() > 16 * 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "Credential Manager file exceeds the 16 MiB recovery limit".into(),
            ));
        }
        let credential_bytes = credential_file
            .read_at(0, credential_file.len() as usize)
            .map_err(map_staging_evidence_error)?;
        let blob = if context.vault_directory.is_some() {
            parse_vault_policy_file(&credential_bytes).map_err(|_| {
                AppError::Conflict(
                    "Windows Vault Policy.vpol is not supported or is malformed".into(),
                )
            })?
        } else {
            parse_credential_file(&credential_bytes).map_err(|_| {
                AppError::Conflict(
                    "Credential Manager file is not a supported DPAPI credential".into(),
                )
            })?
        };
        let metadata = parse_classic_dpapi_blob_metadata(&blob).map_err(|_| {
            AppError::Conflict("Credential Manager file contains an invalid DPAPI envelope".into())
        })?;

        let protect_dir =
            open_evidence_relative_dir(root, &context.protect_root)?.ok_or_else(|| {
                AppError::Conflict("Credential Manager Protect directory is unavailable".into())
            })?;
        let mut matches = Vec::new();
        if let Some(sid) = context.fixed_sid.as_deref() {
            let sid_dir = protect_dir
                .open_dir(std::ffi::OsStr::new(sid))
                .map_err(map_staging_evidence_error)?;
            if let Some((name, file)) =
                unique_evidence_file(root, Some(&sid_dir), &metadata.masterkey_guid, false)?
            {
                matches.push((sid.to_owned(), name, file));
            }
            if let Some((_, user_dir)) = unique_evidence_dir(root, Some(&sid_dir), "User", false)? {
                if let Some((name, file)) =
                    unique_evidence_file(root, Some(&user_dir), &metadata.masterkey_guid, false)?
                {
                    matches.push((format!("{sid}/User"), name, file));
                }
            }
        } else {
            for sid_entry in staging_entries(root, Some(&protect_dir))? {
                let sid = sid_entry.name().to_string_lossy().into_owned();
                if !sid.starts_with("S-") {
                    continue;
                }
                let sid_dir = protect_dir
                    .open_dir(sid_entry.name())
                    .map_err(map_staging_evidence_error)?;
                if let Some((name, file)) =
                    unique_evidence_file(root, Some(&sid_dir), &metadata.masterkey_guid, false)?
                {
                    matches.push((sid, name, file));
                }
            }
        }
        if matches.len() != 1 {
            return Err(AppError::Conflict(
                "Credential Manager input requires exactly one same-principal referenced DPAPI master key".into(),
            ));
        }
        let (sid, name, masterkey) = matches.pop().unwrap();
        let total = staged_bytes.checked_add(masterkey.len()).ok_or_else(|| {
            AppError::BadRequest("Credential Manager staging byte total overflowed".into())
        })?;
        if total > byte_limit {
            return Err(AppError::Unavailable(format!(
                "Credential Manager DPAPI group exceeds the {byte_limit}-byte staging limit"
            )));
        }
        self.check_execution_bytes(total)?;
        let target = input_directory.join(&name);
        copy_staging_evidence(root, &masterkey, &target)?;
        set_read_only(&target)?;
        let source = context
            .protect_root
            .join(&sid)
            .join(&name)
            .to_string_lossy()
            .replace('\\', "/");
        let mut source_paths = serde_json::Map::new();
        source_paths.insert(name.to_string_lossy().into_owned(), json!(source));
        let mut staged = vec![target];
        let mut final_total = total;
        if let Some(vault_directory) = context.vault_directory {
            let vault_dir =
                open_evidence_relative_dir(root, &vault_directory)?.ok_or_else(|| {
                    AppError::Conflict("Windows Vault directory is unavailable".into())
                })?;
            let mut records = staging_entries(root, Some(&vault_dir))?
                .into_iter()
                .filter_map(|entry| {
                    let name = entry.name().to_string_lossy().into_owned();
                    let (stem, extension) = name.rsplit_once('.')?;
                    (extension.eq_ignore_ascii_case("vcrd") && normalize_guid_component(stem))
                        .then(|| entry.name().to_os_string())
                })
                .collect::<Vec<_>>();
            records.sort_by_key(|name| name.to_string_lossy().to_ascii_lowercase());
            if records.is_empty() {
                return Err(AppError::Conflict(
                    "Windows Vault Policy.vpol has no same-directory GUID-named .vcrd records"
                        .into(),
                ));
            }
            if records.len() > 1024 {
                return Err(AppError::PayloadTooLarge(
                    "Windows Vault has more than 1024 GUID-named records".into(),
                ));
            }
            let mut record_names = HashSet::new();
            for record_name in records {
                if !record_names.insert(record_name.to_string_lossy().to_ascii_lowercase()) {
                    return Err(AppError::Conflict(
                        "Windows Vault has case-colliding GUID record names".into(),
                    ));
                }
                let record = open_staging_child(root, Some(&vault_dir), &record_name)
                    .map_err(map_staging_evidence_error)?;
                if record.len() > 16 * 1024 * 1024 {
                    return Err(AppError::PayloadTooLarge(
                        "Windows Vault record exceeds 16 MiB".into(),
                    ));
                }
                final_total = final_total.checked_add(record.len()).ok_or_else(|| {
                    AppError::BadRequest("Windows Vault staging byte total overflowed".into())
                })?;
                if final_total > byte_limit {
                    return Err(AppError::Unavailable(format!(
                        "Windows Vault group exceeds the {byte_limit}-byte staging limit"
                    )));
                }
                let record_target = input_directory.join(&record_name);
                copy_staging_evidence(root, &record, &record_target)?;
                set_read_only(&record_target)?;
                source_paths.insert(
                    record_name.to_string_lossy().into_owned(),
                    json!(
                        vault_directory
                            .join(&record_name)
                            .to_string_lossy()
                            .replace('\\', "/")
                    ),
                );
                staged.push(record_target);
            }
        }
        self.check_execution_bytes(final_total)?;
        *staged_bytes = final_total;
        Ok((staged, source_paths))
    }

    fn stage_directory_electron_profile_companions(
        &self,
        root: &EvidenceRoot,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
        include_dpapi_masterkey: bool,
    ) -> AppResult<(
        Vec<PathBuf>,
        serde_json::Map<String, serde_json::Value>,
        String,
        &'static str,
    )> {
        let spec = electron_profile_spec(primary, Some(root.path())).ok_or_else(|| {
            AppError::BadRequest(
                "Electron secret input is not a supported profile-store primary".into(),
            )
        })?;
        let profile = open_evidence_relative_dir(root, &spec.profile_root)?;
        let (local_state_name, local_state) =
            unique_evidence_file(root, profile.as_ref(), "Local State", true)?
                .expect("required Electron Local State");
        if local_state.len() > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "Electron Local State exceeds the 1 MiB staging limit".into(),
            ));
        }
        let local_state_source = spec.profile_root.join(&local_state_name);
        let local_state_bytes = if include_dpapi_masterkey {
            if local_state.len() > 1024 * 1024 {
                return Err(AppError::PayloadTooLarge(
                    "Electron Local State exceeds the 1 MiB DPAPI staging limit".into(),
                ));
            }
            Some(
                local_state
                    .read_at(0, local_state.len() as usize)
                    .map_err(map_staging_evidence_error)?,
            )
        } else {
            None
        };
        let mut selected = vec![("Local State".to_owned(), local_state_source, local_state)];

        if let Some(local_bytes) = local_state_bytes {
            let document: serde_json::Value = serde_json::from_slice(&local_bytes)
                .map_err(|_| AppError::Conflict("Electron Local State is not valid JSON".into()))?;
            let encoded = document
                .pointer("/os_crypt/encrypted_key")
                .and_then(serde_json::Value::as_str)
                .filter(|value| value.len() <= 256 * 1024)
                .ok_or_else(|| {
                    AppError::Conflict("Electron Local State has no bounded encrypted_key".into())
                })?;
            use base64::Engine as _;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| {
                    AppError::Conflict("Electron Local State encrypted_key is not base64".into())
                })?;
            let blob = decoded.strip_prefix(b"DPAPI").ok_or_else(|| {
                AppError::Conflict(
                    "Electron Local State key is not a classic DPAPI envelope".into(),
                )
            })?;
            let metadata = parse_classic_dpapi_blob_metadata(blob).map_err(|_| {
                AppError::Conflict("Electron Local State DPAPI envelope is invalid".into())
            })?;
            let user_name = windows_profile_user(&spec.profile_root)?;
            let protect = PathBuf::from(format!(
                "Users/{user_name}/AppData/Roaming/Microsoft/Protect"
            ));
            let protect_dir = open_evidence_relative_dir(root, &protect)?.ok_or_else(|| {
                AppError::Conflict("Electron user Protect directory is unavailable".into())
            })?;
            let mut matches = Vec::new();
            for sid_entry in staging_entries(root, Some(&protect_dir))? {
                let sid_name = sid_entry.name().to_string_lossy().into_owned();
                if !sid_name.starts_with("S-") {
                    continue;
                }
                let sid_dir = protect_dir
                    .open_dir(sid_entry.name())
                    .map_err(map_staging_evidence_error)?;
                if let Some((name, file)) =
                    unique_evidence_file(root, Some(&sid_dir), &metadata.masterkey_guid, false)?
                {
                    matches.push((sid_name, name, file));
                }
            }
            if matches.len() != 1 {
                return Err(AppError::Conflict(
                    "Electron Local State requires exactly one same-user referenced DPAPI master key".into(),
                ));
            }
            let (sid, name, file) = matches.pop().unwrap();
            selected.push((
                name.to_string_lossy().into_owned(),
                protect.join(sid).join(&name),
                file,
            ));
        }

        match spec.kind {
            ElectronInputKind::Cookies | ElectronInputKind::Logins => {
                let parent = open_staging_parent(root, primary)?;
                let basename = primary
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| {
                        AppError::BadRequest("Electron SQLite primary has no UTF-8 basename".into())
                    })?;
                let wal_name = format!("{basename}-wal");
                let shm_name = format!("{basename}-shm");
                let wal = unique_evidence_file(root, parent.as_ref(), &wal_name, false)?;
                let shm = unique_evidence_file(root, parent.as_ref(), &shm_name, false)?;
                if shm.is_some() && wal.is_none() {
                    return Err(AppError::Conflict(
                        "Electron SQLite profile contains SHM without its WAL".into(),
                    ));
                }
                let source_parent = primary.parent().unwrap_or(Path::new(""));
                if let Some((name, file)) = wal {
                    selected.push((
                        name.to_string_lossy().into_owned(),
                        source_parent.join(&name),
                        file,
                    ));
                }
                if let Some((name, file)) = shm {
                    selected.push((
                        name.to_string_lossy().into_owned(),
                        source_parent.join(&name),
                        file,
                    ));
                }
            }
            ElectronInputKind::LevelDb => {
                let leveldb_parent = open_staging_parent(root, primary)?;
                let entries = staging_entries(root, leveldb_parent.as_ref())?;
                let mut names = HashMap::<String, Vec<std::ffi::OsString>>::new();
                for entry in entries {
                    let name = entry.name().to_string_lossy().into_owned();
                    names
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .push(entry.name().to_os_string());
                }
                if names.values().any(|matches| matches.len() != 1) {
                    return Err(AppError::Conflict(
                        "Electron LevelDB directory contains case-colliding members".into(),
                    ));
                }
                if names.len() > 4_101 {
                    return Err(AppError::PayloadTooLarge(
                        "Electron LevelDB group exceeds its bounded member count".into(),
                    ));
                }
                let current_name = names
                    .remove("current")
                    .and_then(|mut matches| matches.pop())
                    .ok_or_else(|| {
                        AppError::Conflict(
                            "Electron LevelDB group is missing its exact CURRENT file".into(),
                        )
                    })?;
                if !current_name.to_string_lossy().eq_ignore_ascii_case(
                    &primary.file_name().unwrap_or_default().to_string_lossy(),
                ) {
                    return Err(AppError::Conflict(
                        "Electron LevelDB CURRENT identity did not match the selected primary"
                            .into(),
                    ));
                }
                let current = open_staging_child(root, leveldb_parent.as_ref(), &current_name)
                    .map_err(map_staging_evidence_error)?;
                if current.len() > 4096 {
                    return Err(AppError::PayloadTooLarge(
                        "Electron LevelDB CURRENT exceeds 4096 bytes".into(),
                    ));
                }
                let current_bytes = current
                    .read_at(0, current.len() as usize)
                    .map_err(map_staging_evidence_error)?;
                let manifest = std::str::from_utf8(&current_bytes)
                    .map_err(|_| {
                        AppError::Conflict("Electron LevelDB CURRENT is not UTF-8".into())
                    })?
                    .trim();
                if !manifest.starts_with("MANIFEST-")
                    || manifest.len() > 64
                    || !manifest[9..].bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(AppError::Conflict(
                        "Electron LevelDB CURRENT does not name a bounded MANIFEST-N".into(),
                    ));
                }
                let manifest_name = names
                    .remove(&manifest.to_ascii_lowercase())
                    .and_then(|mut matches| matches.pop())
                    .ok_or_else(|| {
                        AppError::Conflict(
                            "Electron LevelDB CURRENT manifest is missing from the profile".into(),
                        )
                    })?;
                let manifest_file =
                    open_staging_child(root, leveldb_parent.as_ref(), &manifest_name)
                        .map_err(map_staging_evidence_error)?;
                let leveldb_root = primary.parent().unwrap_or(Path::new(""));
                selected.push((
                    manifest_name.to_string_lossy().into_owned(),
                    leveldb_root.join(&manifest_name),
                    manifest_file,
                ));
                let mut data_members = 0_usize;
                let mut remaining = names.into_iter().collect::<Vec<_>>();
                remaining.sort_by(|left, right| left.0.cmp(&right.0));
                for (normalized, mut matches) in remaining {
                    let name = matches.pop().expect("one LevelDB member");
                    let allowed_control = matches!(normalized.as_str(), "log" | "log.old" | "lock");
                    let allowed_data = normalized.ends_with(".log")
                        || normalized.ends_with(".ldb")
                        || normalized.ends_with(".sst");
                    if !allowed_control && !allowed_data {
                        return Err(AppError::Conflict(format!(
                            "Electron LevelDB group contains unknown member '{}'",
                            name.to_string_lossy()
                        )));
                    }
                    let file = open_staging_child(root, leveldb_parent.as_ref(), &name)
                        .map_err(map_staging_evidence_error)?;
                    if allowed_data {
                        data_members += 1;
                    }
                    selected.push((
                        name.to_string_lossy().into_owned(),
                        leveldb_root.join(&name),
                        file,
                    ));
                }
                if data_members == 0 {
                    return Err(AppError::Conflict(
                        "Electron LevelDB group contains no .log/.ldb/.sst data members".into(),
                    ));
                }
                if data_members > 4_096 {
                    return Err(AppError::PayloadTooLarge(
                        "Electron LevelDB group exceeds the 4096-data-member limit".into(),
                    ));
                }
            }
            ElectronInputKind::SignalConfig => {
                let (sql_name, sql) = unique_evidence_dir(root, profile.as_ref(), "sql", true)?
                    .expect("required Signal sql directory");
                let (db_name, db) = unique_evidence_file(root, Some(&sql), "db.sqlite", true)?
                    .expect("required Signal database");
                let wal = unique_evidence_file(root, Some(&sql), "db.sqlite-wal", false)?;
                let shm = unique_evidence_file(root, Some(&sql), "db.sqlite-shm", false)?;
                if shm.is_some() && wal.is_none() {
                    return Err(AppError::Conflict(
                        "Signal SQLCipher profile contains SHM without its WAL".into(),
                    ));
                }
                let sql_source = spec.profile_root.join(&sql_name);
                selected.push(("db.sqlite".into(), sql_source.join(&db_name), db));
                if let Some((name, file)) = wal {
                    selected.push(("db.sqlite-wal".into(), sql_source.join(name), file));
                }
                if let Some((name, file)) = shm {
                    selected.push(("db.sqlite-shm".into(), sql_source.join(name), file));
                }
            }
        }

        let mut flattened = BTreeSet::new();
        let mut total = *staged_bytes;
        for (name, _, file) in &selected {
            if !flattened.insert(name.to_ascii_lowercase()) {
                return Err(AppError::Conflict(
                    "Electron profile companions have case-colliding flattened basenames".into(),
                ));
            }
            total = total.checked_add(file.len()).ok_or_else(|| {
                AppError::BadRequest("Electron profile staging byte total overflowed".into())
            })?;
        }
        if total > byte_limit {
            return Err(AppError::Unavailable(format!(
                "Electron profile group exceeds the {byte_limit}-byte staging limit"
            )));
        }
        self.check_execution_bytes(total)?;
        let mut companions = Vec::with_capacity(selected.len());
        let mut source_paths = serde_json::Map::new();
        for (name, source_path, file) in selected {
            let target = input_directory.join(&name);
            self.verify_execution_file_geometry(&file)?;
            copy_staging_evidence(root, &file, &target)?;
            self.verify_execution_file_geometry(&file)?;
            set_read_only(&target)?;
            source_paths.insert(
                name,
                json!(source_path.to_string_lossy().replace('\\', "/")),
            );
            companions.push(target);
        }
        *staged_bytes = total;
        Ok((
            companions,
            source_paths,
            evidence_path(&spec.profile_root),
            spec.app,
        ))
    }

    fn stage_directory_windows_account_secret_hives(
        &self,
        root: &EvidenceRoot,
        parent: Option<&EvidenceDirectory>,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let primary_name = primary
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                AppError::BadRequest(
                    "Windows account-secret SAM input has no UTF-8 basename".into(),
                )
            })?;
        let primary_key = primary_name.to_ascii_lowercase();
        let suffix = match primary_key.as_str() {
            "sam" => "",
            "sam.bak" => ".bak",
            _ => {
                return Err(AppError::BadRequest(
                    "Windows account-secret input is not SAM or SAM.bak".into(),
                ));
            }
        };
        let system_key = format!("system{suffix}");
        let security_key = format!("security{suffix}");
        let relevant = [
            primary_key.clone(),
            system_key.clone(),
            security_key.clone(),
            format!("{primary_key}.log1"),
            format!("{primary_key}.log2"),
            format!("{system_key}.log1"),
            format!("{system_key}.log2"),
            format!("{security_key}.log1"),
            format!("{security_key}.log2"),
        ];
        let mut available: HashMap<String, Vec<std::ffi::OsString>> = HashMap::new();
        for entry in staging_entries(root, parent)? {
            let Some(name) = entry.name().to_str() else {
                continue;
            };
            let normalized = name.to_ascii_lowercase();
            if relevant.contains(&normalized) {
                available
                    .entry(normalized)
                    .or_default()
                    .push(entry.name().to_os_string());
            }
        }
        let primary_matches = available.remove(&primary_key).unwrap_or_default();
        if primary_matches.len() != 1 {
            return Err(AppError::Conflict(format!(
                "Windows account-secret {primary_name} input is ambiguous in its evidence directory"
            )));
        }
        let system_matches = available.remove(&system_key).unwrap_or_default();
        if system_matches.len() != 1 {
            return Err(AppError::Conflict(format!(
                "Windows account-secret {primary_name} input requires exactly one same-directory SYSTEM{suffix} hive"
            )));
        }
        let security_matches = available.remove(&security_key).unwrap_or_default();
        if security_matches.len() > 1 {
            return Err(AppError::Conflict(format!(
                "Windows account-secret {primary_name} input has ambiguous same-directory SECURITY{suffix} hives"
            )));
        }

        let mut selected_names = vec![
            system_matches
                .into_iter()
                .next()
                .expect("one SYSTEM variant"),
        ];
        let has_security = !security_matches.is_empty();
        selected_names.extend(security_matches);
        for key in [
            format!("{primary_key}.log1"),
            format!("{primary_key}.log2"),
            format!("{system_key}.log1"),
            format!("{system_key}.log2"),
        ] {
            let matches = available.remove(&key).unwrap_or_default();
            if matches.len() > 1 {
                return Err(AppError::Conflict(format!(
                    "Windows account-secret {primary_name} input has ambiguous same-directory {key} companions"
                )));
            }
            selected_names.extend(matches);
        }
        if has_security {
            for key in [
                format!("{security_key}.log1"),
                format!("{security_key}.log2"),
            ] {
                let matches = available.remove(&key).unwrap_or_default();
                if matches.len() > 1 {
                    return Err(AppError::Conflict(format!(
                        "Windows account-secret {primary_name} input has ambiguous same-directory {key} companions"
                    )));
                }
                selected_names.extend(matches);
            }
        }

        let mut total = *staged_bytes;
        let mut selected = Vec::with_capacity(selected_names.len());
        for name in selected_names {
            let safe_name = safe_basename(Path::new(&name))?;
            let file =
                open_staging_child(root, parent, &name).map_err(map_staging_evidence_error)?;
            self.verify_execution_file_geometry(&file)?;
            total = total.checked_add(file.len()).ok_or_else(|| {
                AppError::BadRequest("Windows account-secret hive-set byte total overflowed".into())
            })?;
            selected.push((safe_name, name, file));
        }
        if total > byte_limit {
            return Err(AppError::Unavailable(format!(
                "Windows account-secret hive set exceeds the {byte_limit}-byte staging limit"
            )));
        }
        self.check_execution_bytes(total)?;

        let mut companions = Vec::with_capacity(selected.len());
        let mut source_paths = serde_json::Map::new();
        source_paths.insert(
            primary_name.to_owned(),
            json!(primary.to_string_lossy().replace('\\', "/")),
        );
        for (safe_name, source_name, file) in selected {
            let target = input_directory.join(&safe_name);
            self.verify_execution_file_geometry(&file)?;
            copy_staging_evidence(root, &file, &target)?;
            self.verify_execution_file_geometry(&file)?;
            set_read_only(&target)?;
            let relative = primary
                .parent()
                .unwrap_or(Path::new(""))
                .join(&source_name)
                .to_string_lossy()
                .replace('\\', "/");
            source_paths.insert(source_name.to_string_lossy().into_owned(), json!(relative));
            companions.push(target);
        }
        *staged_bytes = total;
        Ok((companions, source_paths))
    }

    fn stage_directory_registry_transaction_logs(
        &self,
        root: &EvidenceRoot,
        parent: Option<&EvidenceDirectory>,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let primary_name = primary
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                AppError::BadRequest("registry hive input has no UTF-8 basename".into())
            })?;
        if !is_registry_hive_basename(primary_name) {
            return Ok((Vec::new(), serde_json::Map::new()));
        }
        let mut available = HashMap::new();
        for entry in staging_entries(root, parent)? {
            available
                .entry(entry.name().to_string_lossy().to_ascii_lowercase())
                .or_insert_with(|| entry.name().to_os_string());
        }
        let mut companions = Vec::new();
        let mut source_paths = serde_json::Map::new();
        for suffix in [".log1", ".log2"] {
            let wanted = format!("{}{suffix}", primary_name.to_ascii_lowercase());
            let Some(name) = available.remove(&wanted) else {
                continue;
            };
            let file =
                open_staging_child(root, parent, &name).map_err(map_staging_evidence_error)?;
            let Some(next) = staged_bytes.checked_add(file.len()) else {
                continue;
            };
            if next > byte_limit {
                continue;
            }
            let target = input_directory.join(&name);
            copy_staging_evidence(root, &file, &target)?;
            set_read_only(&target)?;
            *staged_bytes = next;
            let relative = primary
                .parent()
                .unwrap_or(Path::new(""))
                .join(&name)
                .to_string_lossy()
                .replace('\\', "/");
            source_paths.insert(
                target.file_name().unwrap().to_string_lossy().into_owned(),
                json!(relative),
            );
            companions.push(target);
        }
        Ok((companions, source_paths))
    }

    fn stage_directory_firefox_login_companions(
        &self,
        root: &EvidenceRoot,
        parent: Option<&EvidenceDirectory>,
        primary: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let primary_parent = primary.parent().ok_or_else(|| {
            AppError::BadRequest("Firefox login input has no profile directory".into())
        })?;
        let relevant = ["key4.db", "key3.db", "key4.db-wal", "key4.db-shm"];
        let mut available: HashMap<String, Vec<std::ffi::OsString>> = HashMap::new();
        for entry in staging_entries(root, parent)? {
            let Some(name) = entry.name().to_str() else {
                continue;
            };
            let normalized = name.to_ascii_lowercase();
            if relevant.contains(&normalized.as_str()) {
                available
                    .entry(normalized)
                    .or_default()
                    .push(entry.name().to_os_string());
            }
        }
        for key_name in ["key4.db", "key3.db"] {
            if available
                .get(key_name)
                .is_some_and(|matches| matches.len() > 1)
            {
                return Err(AppError::Conflict(format!(
                    "Firefox login input has ambiguous same-profile {key_name} companions"
                )));
            }
        }
        let key_name = if available
            .get("key4.db")
            .is_some_and(|matches| matches.len() == 1)
        {
            "key4.db"
        } else if available
            .get("key3.db")
            .is_some_and(|matches| matches.len() == 1)
        {
            "key3.db"
        } else {
            return Ok((Vec::new(), serde_json::Map::new()));
        };
        let mut wanted = vec![key_name.to_owned()];
        if key_name == "key4.db" {
            for companion_name in ["key4.db-wal", "key4.db-shm"] {
                if available
                    .get(companion_name)
                    .is_some_and(|matches| matches.len() > 1)
                {
                    return Err(AppError::Conflict(format!(
                        "Firefox login input has ambiguous same-profile {companion_name} companions"
                    )));
                }
                wanted.push(companion_name.into());
            }
        }
        let mut companions = Vec::new();
        let mut source_paths = serde_json::Map::new();
        for name in wanted {
            let Some(source_name) = available
                .remove(&name)
                .and_then(|mut matches| matches.pop())
            else {
                continue;
            };
            let file = open_staging_child(root, parent, &source_name)
                .map_err(map_staging_evidence_error)?;
            let Some(next) = staged_bytes.checked_add(file.len()) else {
                return Err(AppError::BadRequest(
                    "Firefox login companion byte total overflowed".into(),
                ));
            };
            if next > byte_limit {
                return Err(AppError::Unavailable(format!(
                    "Firefox login companions exceed the {byte_limit}-byte staging limit"
                )));
            }
            let target = input_directory.join(&name);
            copy_staging_evidence(root, &file, &target)?;
            set_read_only(&target)?;
            *staged_bytes = next;
            companions.push(target);
            let relative = primary_parent
                .join(&source_name)
                .to_string_lossy()
                .replace('\\', "/");
            source_paths.insert(name, json!(relative));
        }
        Ok((companions, source_paths))
    }

    fn stage_directory_firefox_cache2_group(
        &self,
        root: &EvidenceRoot,
        parent: Option<&EvidenceDirectory>,
        candidate: &TechniqueCandidate,
        staged_index: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Value)> {
        let cache_root = candidate
            .relative_path
            .parent()
            .ok_or_else(|| AppError::BadRequest("Firefox cache2 index has no cache root".into()))?;
        let entries_relative = cache_root.join("entries");
        let entries = open_staging_dir(root, parent, "entries".as_ref())
            .map_err(map_staging_evidence_error)?;
        let entries_target = input_directory.join("cache2").join("entries");
        let direct_root = cache_root.as_os_str().is_empty();
        let source_root = if direct_root { root.path() } else { cache_root }
            .to_string_lossy()
            .replace('\\', "/");
        let source_index = if direct_root {
            root.path().join(&candidate.relative_path)
        } else {
            candidate.relative_path.clone()
        }
        .to_string_lossy()
        .replace('\\', "/");
        let mut members = vec![json!({
            "role": "index",
            "stagedPath": staged_index,
            "sourcePath": source_index,
            "size": candidate.size,
        })];
        let mut available = entries
            .entries(DirectoryEnumerationOptions::default())
            .map_err(map_staging_evidence_error)?;
        available.sort_by_key(|entry| entry.name().to_string_lossy().to_ascii_lowercase());
        let mut companions = Vec::new();
        for entry in available {
            let name = entry.name().to_string_lossy().into_owned();
            if !is_firefox_cache2_entry_name(&name) {
                continue;
            }
            if companions.len() >= self.config.max_technique_inputs {
                return Err(AppError::Unavailable(format!(
                    "Firefox cache2 group exceeded the {}-entry staging limit",
                    self.config.max_technique_inputs
                )));
            }
            let file = entries
                .open_file(entry.name())
                .map_err(map_staging_evidence_error)?;
            let Some(next) = staged_bytes.checked_add(file.len()) else {
                return Err(AppError::BadRequest(
                    "Firefox cache2 group byte total overflowed".into(),
                ));
            };
            if next > byte_limit {
                return Err(AppError::Unavailable(format!(
                    "Firefox cache2 group exceeds the {byte_limit}-byte staging limit"
                )));
            }
            let target = entries_target.join(&name);
            copy_staging_evidence(root, &file, &target)?;
            set_read_only(&target)?;
            *staged_bytes = next;
            let source_path = if direct_root {
                root.path().join("entries").join(&name)
            } else {
                entries_relative.join(&name)
            }
            .to_string_lossy()
            .replace('\\', "/");
            members.push(json!({
                "role": "entry",
                "stagedPath": target,
                "sourcePath": source_path,
                "size": file.len(),
            }));
            companions.push(target);
        }
        if companions.is_empty() {
            return Err(AppError::Unavailable(
                "Firefox cache2 index had no bounded allocated 40-hex entries".into(),
            ));
        }
        Ok((
            companions,
            json!({
                "kind": "firefox-cache2",
                "sourceRoot": source_root,
                "members": members,
            }),
        ))
    }

    fn stage_directory_firefox_cache_v1_group(
        &self,
        root: &EvidenceRoot,
        parent: Option<&EvidenceDirectory>,
        candidate: &TechniqueCandidate,
        staged_map: &Path,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Value)> {
        let cache_root = candidate
            .relative_path
            .parent()
            .ok_or_else(|| AppError::BadRequest("Firefox Cache v1 map has no Cache root".into()))?;
        let controlled_root = input_directory.join("Cache");
        let direct_root = cache_root.as_os_str().is_empty();
        let source_root = if direct_root { root.path() } else { cache_root }
            .to_string_lossy()
            .replace('\\', "/");
        let source_map = if direct_root {
            root.path().join(&candidate.relative_path)
        } else {
            candidate.relative_path.clone()
        };
        let mut members = vec![json!({
            "role": "map",
            "stagedPath": staged_map,
            "sourcePath": source_map.to_string_lossy().replace('\\', "/"),
            "relativePath": "_CACHE_MAP_",
            "size": candidate.size,
        })];
        let mut selected = Vec::<(String, EvidenceFile, &'static str)>::new();
        let available = staging_entries(root, parent)?;
        let mut root_files = HashMap::new();
        for entry in &available {
            root_files.insert(
                entry.name().to_string_lossy().to_ascii_lowercase(),
                entry.name().to_os_string(),
            );
        }
        for name in ["_CACHE_001_", "_CACHE_002_", "_CACHE_003_"] {
            let source_name = root_files
                .remove(&name.to_ascii_lowercase())
                .ok_or_else(|| {
                    AppError::Unavailable(format!(
                        "Firefox Cache v1 is missing required block file {name}"
                    ))
                })?;
            let file = open_staging_child(root, parent, &source_name)
                .map_err(map_staging_evidence_error)?;
            selected.push((name.into(), file, "block"));
        }
        for level_one in available {
            let level_one_name = level_one.name().to_string_lossy().into_owned();
            if level_one_name.len() != 1
                || !level_one_name.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                continue;
            }
            let Ok(level_one_dir) = open_staging_dir(root, parent, level_one.name()) else {
                continue;
            };
            for level_two in level_one_dir
                .entries(DirectoryEnumerationOptions::default())
                .map_err(map_staging_evidence_error)?
            {
                let level_two_name = level_two.name().to_string_lossy().into_owned();
                if level_two_name.len() != 2
                    || !level_two_name.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    continue;
                }
                let Ok(level_two_dir) = level_one_dir.open_dir(level_two.name()) else {
                    continue;
                };
                for entry in level_two_dir
                    .entries(DirectoryEnumerationOptions::default())
                    .map_err(map_staging_evidence_error)?
                {
                    let name = entry.name().to_string_lossy().into_owned();
                    let relative = format!("{level_one_name}/{level_two_name}/{name}");
                    let Some(role) = firefox_cache_v1_member_role(&relative) else {
                        continue;
                    };
                    if selected.len() >= self.config.max_technique_inputs {
                        return Err(AppError::Unavailable(format!(
                            "Firefox Cache v1 group exceeded the {}-member staging limit",
                            self.config.max_technique_inputs
                        )));
                    }
                    let Ok(file) = level_two_dir.open_file(entry.name()) else {
                        continue;
                    };
                    selected.push((relative, file, role));
                }
            }
        }
        selected.sort_by(|left, right| {
            left.0
                .to_ascii_lowercase()
                .cmp(&right.0.to_ascii_lowercase())
        });
        if selected.len() > self.config.max_technique_inputs {
            return Err(AppError::Unavailable(format!(
                "Firefox Cache v1 group exceeded the {}-member staging limit",
                self.config.max_technique_inputs
            )));
        }
        let mut companions = Vec::with_capacity(selected.len());
        for (relative, file, role) in selected {
            let Some(next) = staged_bytes.checked_add(file.len()) else {
                return Err(AppError::BadRequest(
                    "Firefox Cache v1 group byte total overflowed".into(),
                ));
            };
            if next > byte_limit {
                return Err(AppError::Unavailable(format!(
                    "Firefox Cache v1 group exceeds the {byte_limit}-byte staging limit"
                )));
            }
            let target = controlled_root.join(&relative);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            copy_staging_evidence(root, &file, &target)?;
            set_read_only(&target)?;
            *staged_bytes = next;
            members.push(json!({
                "role": role,
                "stagedPath": target,
                "sourcePath": if direct_root { root.path().join(&relative) } else { cache_root.join(&relative) }.to_string_lossy().replace('\\', "/"),
                "relativePath": relative,
                "size": file.len(),
            }));
            companions.push(target);
        }
        Ok((
            companions,
            json!({
                "kind": "firefox-cache-v1",
                "sourceRoot": source_root,
                "members": members,
            }),
        ))
    }

    fn stage_image_zoom_native_companions(
        &self,
        source: &DataSourceRecord,
        candidate: &TechniqueCandidate,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
        include_masterkey: bool,
        allow_missing_ini: bool,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let (user, data_dir) = zoom_native_source_context(&candidate.relative_path)?;
        let catalog_path = zoom_image_catalog_path(&self.config.data_dir, source)?;
        let connection = rusqlite::Connection::open_with_flags(
            &catalog_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let prefix = format!("{}:tsk:", source.id);
        let id: i64 = candidate.file_id.strip_prefix(&prefix)
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| AppError::Conflict("Zoom image source is not an ordinary catalog file".into()))?
            .parse().map_err(|_| AppError::Conflict("Zoom image catalog object ID is invalid".into()))?;
        let (fs_id, parent, name, size, file_type, meta_type, dir_type, dir_flags, meta_flags): (Option<i64>, String, String, i64, i64, i64, i64, i64, i64) =
            connection.query_row(
                "SELECT fs_obj_id,COALESCE(parent_path,''),name,COALESCE(size,0),type,COALESCE(meta_type,0),COALESCE(dir_type,0),COALESCE(dir_flags,0),COALESCE(meta_flags,0) FROM tsk_files WHERE obj_id=?1",
                [id],
                |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?,row.get(8)?)),
            )?;
        let fs_id = fs_id.ok_or_else(|| AppError::Conflict("Zoom image source is outside a filesystem".into()))?;
        if file_type != 0 || meta_type != 1 || dir_type == 3 || dir_flags & 2 != 0 || meta_flags & 2 != 0
            || u64::try_from(size).ok() != Some(candidate.size)
            || !format!("{}/{}", parent.replace('\\', "/").trim_end_matches('/'), name).trim_start_matches('/')
                .eq_ignore_ascii_case(&candidate.relative_path.to_string_lossy().replace('\\', "/"))
            || !parent.trim_start_matches('/').trim_end_matches('/').replace('\\', "/")
                .eq_ignore_ascii_case(&data_dir.to_string_lossy().replace('\\', "/"))
        {
            return Err(AppError::Conflict("Zoom image catalog context changed or is not allocated".into()));
        }
        let mut members = Vec::new();
        let ini = zoom_image_unique_member(&connection, &source.id, fs_id, &parent, "Zoom.us.ini", !allow_missing_ini)?;
        let guid = if let Some(ini) = ini {
            if ini.size > 1024 * 1024 {
                return Err(AppError::PayloadTooLarge("Zoom.us.ini exceeds the 1 MiB staging limit".into()));
            }
            let ini_bytes = self.image_content.read_range(&source.case_id, source, &ini.file_id, ini.size, 0, ini.size as usize)?;
            let guid = zoom_native_envelope_guid(&ini_bytes)?;
            members.push(ini);
            Some(guid)
        } else { None };
        if include_masterkey {
            let guid = guid.as_ref().ok_or_else(|| AppError::Conflict("Zoom DPAPI recovery requires its same-user INI".into()))?;
            let mut statement = connection.prepare(
                "SELECT obj_id,name,COALESCE(parent_path,''),COALESCE(size,0) FROM tsk_files WHERE fs_obj_id=?1 AND lower(name)=lower(?2) AND type=0 AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 LIMIT 1025",
            )?;
            let mut matches = Vec::new();
            let rows = statement.query_map(rusqlite::params![fs_id, guid], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, i64>(3)?))
            })?;
            for row in rows {
                let (object_id, name, path, size) = row?;
                let path = path.trim_matches('/').replace('\\', "/");
                let required = format!("Users/{user}/AppData/Roaming/Microsoft/Protect/");
                if !path.to_ascii_lowercase().starts_with(&required.to_ascii_lowercase()) { continue; }
                let sid = &path[required.len()..];
                if !zoom_native_sid(sid) || !normalize_guid_component(&name) { continue; }
                let size = u64::try_from(size).map_err(|_| AppError::Conflict("Zoom image master key has negative size".into()))?;
                if size > 1024 * 1024 {
                    return Err(AppError::PayloadTooLarge("Zoom image master key exceeds the 1 MiB limit".into()));
                }
                matches.push(ImageCompanion {
                    file_id: format!("{}:tsk:{object_id}", source.id),
                    source_path: format!("{path}/{name}"),
                    name, size,
                });
            }
            if matches.len() != 1 {
                return Err(AppError::Conflict("Zoom image requires exactly one same-user referenced DPAPI master key".into()));
            }
            members.push(matches.pop().expect("unique Zoom image masterkey"));
        }
        let wal = zoom_image_unique_member(&connection, &source.id, fs_id, &parent, &format!("{name}-wal"), false)?;
        let shm = zoom_image_unique_member(&connection, &source.id, fs_id, &parent, &format!("{name}-shm"), false)?;
        if shm.is_some() && wal.is_none() {
            return Err(AppError::Conflict("Zoom image database has SHM without its matching WAL".into()));
        }
        if zoom_image_unique_member(&connection, &source.id, fs_id, &parent, &format!("{name}-journal"), false)?.is_some() {
            return Err(AppError::Conflict("Zoom image rollback journal prevents a consistent snapshot".into()));
        }
        members.extend(wal);
        members.extend(shm);
        let total = members.iter().try_fold(*staged_bytes, |sum, file| sum.checked_add(file.size))
            .ok_or_else(|| AppError::BadRequest("Zoom image staging byte total overflowed".into()))?;
        if total > byte_limit {
            return Err(AppError::Unavailable("Zoom image database group exceeds the staging byte limit".into()));
        }
        let mut paths = serde_json::Map::new();
        let mut companions = Vec::new();
        let mut names = HashSet::new();
        for member in members {
            if !names.insert(member.name.to_ascii_lowercase()) {
                return Err(AppError::Conflict("Zoom image companion names are ambiguous".into()));
            }
            self.check_execution_geometry(&format!("companion:{}:{}", candidate.file_id, member.file_id), member.size)?;
            let target = input_directory.join(&member.name);
            self.image_content.extract_file(&source.case_id, source, &member.file_id, member.size, &target)?;
            set_read_only(&target)?;
            paths.insert(member.name, json!(member.source_path));
            companions.push(target);
        }
        self.check_execution_bytes(total)?;
        *staged_bytes = total;
        Ok((companions, paths))
    }

    fn stage_image_dropbox_dbx_companions(
        &self,
        source: &DataSourceRecord,
        candidate: &TechniqueCandidate,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
        run_config: &TechniqueRunConfig,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        let catalog_path = zoom_image_catalog_path(&self.config.data_dir, source)?;
        let connection = rusqlite::Connection::open_with_flags(
            &catalog_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let prefix = format!("{}:tsk:", source.id);
        let id: i64 = candidate
            .file_id
            .strip_prefix(&prefix)
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| {
                AppError::Conflict("Dropbox image source is not an ordinary catalog file".into())
            })?
            .parse()
            .map_err(|_| {
                AppError::Conflict("Dropbox image catalog object ID is invalid".into())
            })?;
        let (fs_id, parent, name, size, file_type, meta_type, dir_type, dir_flags, meta_flags): (
            Option<i64>,
            String,
            String,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = connection.query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name,COALESCE(size,0),type,COALESCE(meta_type,0),COALESCE(dir_type,0),COALESCE(dir_flags,0),COALESCE(meta_flags,0) FROM tsk_files WHERE obj_id=?1",
            [id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                ))
            },
        )?;
        let fs_id = fs_id.ok_or_else(|| {
            AppError::Conflict("Dropbox image source is outside a filesystem".into())
        })?;
        if file_type != 0
            || meta_type != 1
            || dir_type == 3
            || dir_flags & 2 != 0
            || meta_flags & 2 != 0
            || u64::try_from(size).ok() != Some(candidate.size)
        {
            return Err(AppError::Conflict(
                "Dropbox image catalog context changed or is not allocated".into(),
            ));
        }

        let mut members: Vec<ImageCompanion> = Vec::new();
        let wal = zoom_image_unique_member(
            &connection,
            &source.id,
            fs_id,
            &parent,
            &format!("{name}-wal"),
            false,
        )?;
        let shm = zoom_image_unique_member(
            &connection,
            &source.id,
            fs_id,
            &parent,
            &format!("{name}-shm"),
            false,
        )?;
        if shm.is_some() && wal.is_none() {
            return Err(AppError::Conflict(
                "Dropbox image database has SHM without its matching WAL".into(),
            ));
        }
        members.extend(wal);
        members.extend(shm);

        let dpapi_mode = run_config.dropbox_decrypt
            && !run_config.analysis_secrets.contains_key("dropboxDbxKeyHex");
        if dpapi_mode {
            let ks_blob_hex = run_config
                .analysis_secrets
                .get("dropboxKsBlobHex")
                .map(|secret| secret.expose());
            let user_context = dropbox_source_user_context(&candidate.relative_path);
            let mut target_guid: Option<String> = None;

            if let Some(hex_str) = ks_blob_hex {
                let decoded = decode_hex_bytes(hex_str).ok_or_else(|| {
                    AppError::BadRequest("dropboxKsBlobHex must be valid hexadecimal".into())
                })?;
                target_guid = Some(dropbox_ks_envelope_guid(&decoded)?);
            } else {
                let mut found_ntuser = false;
                if let Some((ref prefix_parts, ref user)) = user_context {
                    let prefix_str = if prefix_parts.is_empty() {
                        String::new()
                    } else {
                        format!("{}/", prefix_parts.join("/"))
                    };
                    let nt_parent = format!("/{prefix_str}Users/{user}/");
                    if let Some(ntuser) = zoom_image_unique_member(
                        &connection,
                        &source.id,
                        fs_id,
                        &nt_parent,
                        "NTUSER.DAT",
                        false,
                    )? {
                        if ntuser.size > 256 * 1024 * 1024 {
                            return Err(AppError::PayloadTooLarge(
                                "Dropbox image NTUSER.DAT exceeds the 256 MiB limit".into(),
                            ));
                        }
                        members.push(ntuser);
                        for log_name in ["NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2"] {
                            if let Some(log) = zoom_image_unique_member(
                                &connection,
                                &source.id,
                                fs_id,
                                &nt_parent,
                                log_name,
                                false,
                            )? {
                                if log.size > 64 * 1024 * 1024 {
                                    return Err(AppError::PayloadTooLarge(
                                        "Dropbox image NTUSER.DAT log exceeds the 64 MiB limit"
                                            .into(),
                                    ));
                                }
                                members.push(log);
                            }
                        }
                        found_ntuser = true;
                    }
                }
                if !found_ntuser {
                    let mut ks_matches = Vec::new();
                    for ks_name in ["ks", "ks_Client", "ks.bin", "dropbox_ks.bin", "Client"] {
                        if let Some(ks) = zoom_image_unique_member(
                            &connection,
                            &source.id,
                            fs_id,
                            &parent,
                            ks_name,
                            false,
                        )? {
                            ks_matches.push(ks);
                        }
                    }
                    if ks_matches.len() > 1 {
                        return Err(AppError::Conflict(
                            "Dropbox image directory has ambiguous ks keystore companions".into(),
                        ));
                    }
                    if let Some(ks) = ks_matches.pop() {
                        if ks.size > 64 * 1024 {
                            return Err(AppError::PayloadTooLarge(
                                "Dropbox image ks companion exceeds the 64 KiB limit".into(),
                            ));
                        }
                        let ks_bytes = self.image_content.read_range(
                            &source.case_id,
                            source,
                            &ks.file_id,
                            ks.size,
                            0,
                            ks.size as usize,
                        )?;
                        target_guid = Some(dropbox_ks_envelope_guid(&ks_bytes)?);
                        members.push(ks);
                    }
                }
            }

            let protect_prefix = if let Some((ref prefix_parts, ref user)) = user_context {
                let prefix_str = if prefix_parts.is_empty() {
                    String::new()
                } else {
                    format!("{}/", prefix_parts.join("/"))
                };
                format!("{prefix_str}Users/{user}/AppData/Roaming/Microsoft/Protect/")
            } else {
                "Microsoft/Protect/".into()
            };
            let protect_prefix_lower = protect_prefix.to_ascii_lowercase();
            let mut statement = connection.prepare(
                "SELECT obj_id,name,COALESCE(parent_path,''),COALESCE(size,0) FROM tsk_files \
                 WHERE fs_obj_id=?1 AND type=0 AND COALESCE(meta_type,0)=1 \
                   AND COALESCE(dir_type,0)<>3 AND (COALESCE(dir_flags,0)&2)=0 \
                   AND (COALESCE(meta_flags,0)&2)=0 \
                 ORDER BY obj_id",
            )?;
            let rows = statement.query_map(rusqlite::params![fs_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?;
            let mut seen_guids = HashSet::new();
            let mut staged_masters = 0usize;
            for row in rows {
                let (object_id, mk_name, mk_parent_raw, mk_size) = row?;
                if !normalize_guid_component(&mk_name) {
                    continue;
                }
                if let Some(ref guid) = target_guid
                    && !mk_name.eq_ignore_ascii_case(guid)
                {
                    continue;
                }
                let mk_parent = mk_parent_raw.trim_matches('/').replace('\\', "/");
                let mk_parent_lower = mk_parent.to_ascii_lowercase();
                if !mk_parent_lower.starts_with(&protect_prefix_lower) {
                    continue;
                }
                let sid = &mk_parent[protect_prefix.len()..];
                if !sid.starts_with("S-") || sid.contains('/') {
                    continue;
                }
                let mk_size = u64::try_from(mk_size).map_err(|_| {
                    AppError::Conflict("Dropbox image master key has negative size".into())
                })?;
                if mk_size > 1024 * 1024 {
                    continue;
                }
                if !seen_guids.insert(mk_name.to_ascii_lowercase()) {
                    if target_guid.is_some() {
                        return Err(AppError::Conflict(
                            "Dropbox image has ambiguous matching DPAPI master keys".into(),
                        ));
                    }
                    continue;
                }
                members.push(ImageCompanion {
                    file_id: format!("{}:tsk:{object_id}", source.id),
                    source_path: format!("{mk_parent}/{mk_name}"),
                    name: mk_name,
                    size: mk_size,
                });
                staged_masters += 1;
                if staged_masters >= 64 {
                    break;
                }
            }
        }

        let total = members
            .iter()
            .try_fold(*staged_bytes, |sum, file| sum.checked_add(file.size))
            .ok_or_else(|| {
                AppError::BadRequest("Dropbox image staging byte total overflowed".into())
            })?;
        if total > byte_limit {
            return Err(AppError::Unavailable(
                "Dropbox image database group exceeds the staging byte limit".into(),
            ));
        }
        let mut paths = serde_json::Map::new();
        let mut companions = Vec::new();
        let mut names = HashSet::new();
        for member in members {
            if !names.insert(member.name.to_ascii_lowercase()) {
                return Err(AppError::Conflict(
                    "Dropbox image companion names are ambiguous".into(),
                ));
            }
            self.check_execution_geometry(
                &format!("companion:{}:{}", candidate.file_id, member.file_id),
                member.size,
            )?;
            let target = input_directory.join(&member.name);
            self.image_content.extract_file(
                &source.case_id,
                source,
                &member.file_id,
                member.size,
                &target,
            )?;
            set_read_only(&target)?;
            paths.insert(member.name, json!(member.source_path));
            companions.push(target);
        }
        self.check_execution_bytes(total)?;
        *staged_bytes = total;
        Ok((companions, paths))
    }

    fn stage_image_telegram_tdata_companions(
        &self,
        source: &DataSourceRecord,
        candidate: &TechniqueCandidate,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        const MAX_TDATA_COMPANIONS: usize = 256;
        const MAX_TDATA_FILE_BYTES: u64 = 16 * 1024 * 1024;
        const MAX_TDATA_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

        let catalog_path = zoom_image_catalog_path(&self.config.data_dir, source)?;
        let connection = rusqlite::Connection::open_with_flags(
            &catalog_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let prefix = format!("{}:tsk:", source.id);
        let id: i64 = candidate
            .file_id
            .strip_prefix(&prefix)
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| {
                AppError::Conflict(
                    "Telegram tdata image source is not an ordinary catalog file".into(),
                )
            })?
            .parse()
            .map_err(|_| {
                AppError::Conflict("Telegram tdata image catalog object ID is invalid".into())
            })?;
        let (fs_id, parent, size, file_type, meta_type, dir_type, dir_flags, meta_flags): (
            Option<i64>,
            String,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = connection.query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),COALESCE(size,0),type,COALESCE(meta_type,0),COALESCE(dir_type,0),COALESCE(dir_flags,0),COALESCE(meta_flags,0) FROM tsk_files WHERE obj_id=?1",
            [id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )?;
        let fs_id = fs_id.ok_or_else(|| {
            AppError::Conflict("Telegram tdata image source is outside a filesystem".into())
        })?;
        if file_type != 0
            || meta_type != 1
            || dir_type == 3
            || dir_flags & 2 != 0
            || meta_flags & 2 != 0
            || u64::try_from(size).ok() != Some(candidate.size)
        {
            return Err(AppError::Conflict(
                "Telegram tdata image catalog context changed or is not allocated".into(),
            ));
        }

        let parent_norm = parent.replace('\\', "/");
        let parent_trimmed = parent_norm.trim_matches('/');
        let parent_prefix_lower = if parent_trimmed.is_empty() {
            String::new()
        } else {
            format!("{}/", parent_trimmed.to_ascii_lowercase())
        };

        let mut members: Vec<(String, PathBuf, ImageCompanion)> = Vec::new();
        let mut seen = HashSet::new();

        // Direct children of tdata (settings* and <16hex>[s01]).
        {
            let mut stmt = connection.prepare(
                "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
                 WHERE fs_obj_id=?1 \
                   AND lower(replace(COALESCE(parent_path,''),char(92),'/'))=lower(?2) \
                   AND type=0 AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
                   AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
                 ORDER BY name ASC",
            )?;
            let rows = stmt.query_map(rusqlite::params![fs_id, &parent_norm], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                if members.len() >= MAX_TDATA_COMPANIONS {
                    break;
                }
                let (obj_id, name, fsize) = row?;
                if !is_telegram_tdata_direct_companion(&name) {
                    continue;
                }
                let Ok(fsize) = u64::try_from(fsize) else {
                    continue;
                };
                if fsize > MAX_TDATA_FILE_BYTES || !seen.insert(name.to_ascii_lowercase()) {
                    continue;
                }
                let source_path = if parent_trimmed.is_empty() {
                    name.clone()
                } else {
                    format!("{parent_trimmed}/{name}")
                };
                members.push((
                    name.clone(),
                    PathBuf::from(&name),
                    ImageCompanion {
                        file_id: format!("{}:tsk:{obj_id}", source.id),
                        source_path,
                        name,
                        size: fsize,
                    },
                ));
            }
        }

        // Account map files under immediate <16hex> subdirectories of tdata.
        {
            let mut stmt = connection.prepare(
                "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
                 WHERE fs_obj_id=?1 \
                   AND lower(name) IN ('map0','map1','maps') \
                   AND type=0 AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
                   AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
                 ORDER BY parent_path ASC, name ASC",
            )?;
            let rows = stmt.query_map([fs_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?;
            for row in rows {
                if members.len() >= MAX_TDATA_COMPANIONS {
                    break;
                }
                let (obj_id, child_parent_raw, name, fsize) = row?;
                let child_parent = child_parent_raw.replace('\\', "/");
                let child_trimmed = child_parent.trim_matches('/');
                let child_lower = child_trimmed.to_ascii_lowercase();
                let Some(sub_seg) = child_lower
                    .strip_prefix(&parent_prefix_lower)
                    .map(|_| &child_trimmed[parent_prefix_lower.len()..])
                else {
                    continue;
                };
                if sub_seg.contains('/') || !is_hex16_str(sub_seg) {
                    continue;
                }
                let Ok(fsize) = u64::try_from(fsize) else {
                    continue;
                };
                if fsize > MAX_TDATA_FILE_BYTES {
                    continue;
                }
                let staged_rel = format!("{sub_seg}/{name}");
                if !seen.insert(staged_rel.to_ascii_lowercase()) {
                    continue;
                }
                let source_path = if parent_trimmed.is_empty() {
                    staged_rel.clone()
                } else {
                    format!("{parent_trimmed}/{staged_rel}")
                };
                members.push((
                    staged_rel,
                    PathBuf::from(sub_seg).join(&name),
                    ImageCompanion {
                        file_id: format!("{}:tsk:{obj_id}", source.id),
                        source_path,
                        name,
                        size: fsize,
                    },
                ));
            }
        }

        let total = members
            .iter()
            .try_fold(*staged_bytes, |sum, (_, _, file)| sum.checked_add(file.size))
            .ok_or_else(|| {
                AppError::BadRequest("Telegram tdata image staging byte total overflowed".into())
            })?;
        let cap = byte_limit.min(MAX_TDATA_TOTAL_BYTES);
        if total > cap {
            return Err(AppError::Unavailable(
                "Telegram tdata image companion group exceeds the staging byte limit".into(),
            ));
        }

        let mut paths = serde_json::Map::new();
        let mut companions = Vec::with_capacity(members.len());
        for (staged_rel, rel_path, member) in members {
            self.check_execution_geometry(
                &format!("companion:{}:{}", candidate.file_id, member.file_id),
                member.size,
            )?;
            let target = input_directory.join(&rel_path);
            if let Some(parent_dir) = target.parent()
                && parent_dir != input_directory
            {
                create_private_directory(parent_dir)?;
            }
            self.image_content.extract_file(
                &source.case_id,
                source,
                &member.file_id,
                member.size,
                &target,
            )?;
            set_read_only(&target)?;
            paths.insert(staged_rel, json!(member.source_path));
            companions.push(target);
        }
        self.check_execution_bytes(total)?;
        *staged_bytes = total;
        Ok((companions, paths))
    }

    fn stage_image_whatsapp_crypt_companions(
        &self,
        source: &DataSourceRecord,
        candidate: &TechniqueCandidate,
        input_directory: &Path,
        staged_bytes: &mut u64,
        byte_limit: u64,
        run_config: &TechniqueRunConfig,
    ) -> AppResult<(Vec<PathBuf>, serde_json::Map<String, serde_json::Value>)> {
        const MAX_WHATSAPP_KEYFILE_BYTES: u64 = 1024;

        if !run_config.whatsapp_decrypt
            || run_config.analysis_secrets.contains_key("whatsappE2eeKeyHex")
            || run_config.analysis_secrets.contains_key("whatsappKeyHex")
        {
            return Ok((Vec::new(), serde_json::Map::new()));
        }
        let Some(wanted) = whatsapp_expected_keyfile(&candidate.relative_path) else {
            return Ok((Vec::new(), serde_json::Map::new()));
        };

        let catalog_path = zoom_image_catalog_path(&self.config.data_dir, source)?;
        let connection = rusqlite::Connection::open_with_flags(
            &catalog_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let prefix = format!("{}:tsk:", source.id);
        let id: i64 = candidate
            .file_id
            .strip_prefix(&prefix)
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| {
                AppError::Conflict("WhatsApp image source is not an ordinary catalog file".into())
            })?
            .parse()
            .map_err(|_| {
                AppError::Conflict("WhatsApp image catalog object ID is invalid".into())
            })?;
        let (fs_id, parent, size, file_type, meta_type, dir_type, dir_flags, meta_flags): (
            Option<i64>,
            String,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = connection.query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),COALESCE(size,0),type,COALESCE(meta_type,0),COALESCE(dir_type,0),COALESCE(dir_flags,0),COALESCE(meta_flags,0) FROM tsk_files WHERE obj_id=?1",
            [id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )?;
        let fs_id = fs_id.ok_or_else(|| {
            AppError::Conflict("WhatsApp image source is outside a filesystem".into())
        })?;
        if file_type != 0
            || meta_type != 1
            || dir_type == 3
            || dir_flags & 2 != 0
            || meta_flags & 2 != 0
            || u64::try_from(size).ok() != Some(candidate.size)
        {
            return Err(AppError::Conflict(
                "WhatsApp image catalog context changed or is not allocated".into(),
            ));
        }

        let mut candidate_dirs = vec![parent.replace('\\', "/")];
        let android_rel = whatsapp_android_data_dir(&candidate.relative_path);
        let android_dir = format!("/{}/", android_rel.to_string_lossy().trim_matches('/'));
        if !candidate_dirs.iter().any(|d| d.eq_ignore_ascii_case(&android_dir)) {
            candidate_dirs.push(android_dir);
        }
        // On a standalone Android userdata partition, /data/data/... is mounted at /data/...
        let userdata_dir = "/data/com.whatsapp/files/".to_owned();
        if !candidate_dirs.iter().any(|d| d.eq_ignore_ascii_case(&userdata_dir)) {
            candidate_dirs.push(userdata_dir);
        }

        let mut found: Option<ImageCompanion> = None;
        for dir in candidate_dirs {
            if let Some(member) =
                zoom_image_unique_member(&connection, &source.id, fs_id, &dir, wanted, false)?
                && member.size <= MAX_WHATSAPP_KEYFILE_BYTES
            {
                found = Some(member);
                break;
            }
        }

        let Some(member) = found else {
            return Ok((Vec::new(), serde_json::Map::new()));
        };

        let total = staged_bytes.checked_add(member.size).ok_or_else(|| {
            AppError::BadRequest("WhatsApp image staging byte total overflowed".into())
        })?;
        if total > byte_limit {
            return Err(AppError::Unavailable(
                "WhatsApp image backup group exceeds the staging byte limit".into(),
            ));
        }
        self.check_execution_geometry(
            &format!("companion:{}:{}", candidate.file_id, member.file_id),
            member.size,
        )?;
        let target = input_directory.join(&member.name);
        self.image_content.extract_file(
            &source.case_id,
            source,
            &member.file_id,
            member.size,
            &target,
        )?;
        set_read_only(&target)?;
        let mut paths = serde_json::Map::new();
        paths.insert(member.name, json!(member.source_path));
        self.check_execution_bytes(total)?;
        *staged_bytes = total;
        Ok((vec![target], paths))
    }

    fn stage_image_technique_inputs(
        &self,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        candidates: &[TechniqueCandidate],
        batch_index: usize,
    ) -> AppResult<ImageStageOutcome> {
        let stage_root = self
            .config
            .data_dir
            .join("cases")
            .join(&source.case_id)
            .join("sources")
            .join(&source.id)
            .join("techniques")
            .join(&technique.run.id)
            .join(format!("batch-{batch_index:06}"));
        if stage_root.exists() {
            fs::remove_dir_all(&stage_root)?;
        }
        fs::create_dir_all(&stage_root)?;
        let mut staged = Vec::with_capacity(candidates.len());
        let mut staged_bytes = 0_u64;
        let mut warnings = 0_u64;
        let mut skipped_reasons = Vec::new();
        let mut deferred_inputs = Vec::new();
        let byte_limit =
            technique_input_byte_limit(technique, self.config.max_technique_stage_bytes);
        let prefix_bytes = materialization_prefix_bytes(&technique.definition.manifest.id);
        let mut last_progress = Instant::now();

        let efs_groups: Option<Result<HashMap<String, EfsImageGroup>, String>> =
            if technique.definition.manifest.id == "org.martyrdom.windows.efs-recovery" {
                Some(
                    self.image_content
                        .ntfs_efs_groups(
                            &source.case_id,
                            source,
                            self.config.max_technique_inputs,
                            byte_limit,
                            byte_limit,
                        )
                        .map(|groups| {
                            groups
                                .into_iter()
                                .map(|group| (group.data_file_id.clone(), group))
                                .collect()
                        })
                        .map_err(|error| error.to_string()),
                )
            } else {
                None
            };

        'inputs: for (index, candidate) in candidates.iter().enumerate() {
            if self.technique_cancelled(technique) {
                return Err(AppError::Unavailable(ANALYSIS_CANCELLED.into()));
            }
            if last_progress.elapsed() >= STAGING_PROGRESS_INTERVAL {
                technique.job.message = format!(
                    "Staging image batch {}: examined {} of {} inputs; staged {} inputs ({} bytes), not yet parsed",
                    batch_index + 1,
                    index,
                    candidates.len(),
                    staged.len(),
                    staged_bytes,
                );
                technique.run.message = technique.job.message.clone();
                self.persist_technique(technique);
                last_progress = Instant::now();
            }
            let materialized_size =
                prefix_bytes.map_or(candidate.size, |limit| candidate.size.min(limit));
            let efs_group = match &efs_groups {
                Some(Ok(groups)) => match groups.get(&candidate.file_id) {
                    Some(group) => Some(group.clone()),
                    None => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "{} EFS group could not be revalidated: {}",
                            candidate.relative_path.display(),
                            truncate("indexed EFS group changed before staging", 240)
                        ));
                        continue;
                    }
                },
                Some(Err(message)) => {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} EFS group could not be revalidated: {}",
                        candidate.relative_path.display(),
                        truncate(message, 240)
                    ));
                    continue;
                }
                None => None,
            };
            let staged_materialized_size = materialized_size
                .checked_add(efs_group.as_ref().map_or(0, |group| group.efs_size))
                .ok_or_else(|| AppError::BadRequest("EFS staging byte total overflowed".into()))?;
            let candidate_start_bytes = staged_bytes;
            let Some(next_bytes) = staged_bytes.checked_add(staged_materialized_size) else {
                warnings += 1;
                skipped_reasons.push(format!(
                    "{} exceeded the staging byte counter",
                    candidate.relative_path.display()
                ));
                continue;
            };
            if next_bytes > byte_limit
                || (self.execution_mode
                    && !staged.is_empty()
                    && next_bytes > EXECUTION_QUANTUM_BYTES)
            {
                if self.execution_mode && !staged.is_empty() {
                    deferred_inputs.extend_from_slice(&candidates[index..]);
                    break;
                }
                warnings += 1;
                skipped_reasons.push(format!(
                    "{} would exceed the {byte_limit}-byte staging limit",
                    candidate.relative_path.display()
                ));
                continue;
            }
            self.check_execution_geometry(
                &format!("primary:{}", candidate.file_id),
                candidate.size,
            )?;
            self.check_execution_bytes(next_bytes)?;
            let input_directory = stage_root.join(format!("input-{index:06}"));
            if let Err(error) = fs::create_dir_all(&input_directory) {
                warnings += 1;
                skipped_reasons.push(format!(
                    "{} staging directory could not be created: {error}",
                    candidate.relative_path.display()
                ));
                continue;
            }
            let cache2_group = is_firefox_cache2_candidate(
                &technique.definition.manifest.id,
                &candidate.relative_path,
            );
            let cache_v1_group = is_firefox_cache_v1_candidate(
                &technique.definition.manifest.id,
                &candidate.relative_path,
            );
            let grouped_cache = cache2_group || cache_v1_group;
            let staged_path = if technique.definition.manifest.id == "org.martyrdom.windows.usn" {
                // Preserve the exact ADS source path in protocol metadata, but
                // use a portable staging name because `:` is invalid on Windows.
                input_directory.join("UsnJrnl-J.bin")
            } else if cache2_group {
                let cache_root = input_directory.join("cache2");
                if let Err(error) = fs::create_dir_all(cache_root.join("entries")) {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "cache2 staging layout could not be created: {error}"
                    ));
                    continue;
                }
                cache_root.join("index")
            } else if cache_v1_group {
                let cache_root = input_directory.join("Cache");
                if let Err(error) = fs::create_dir_all(&cache_root) {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Cache v1 staging layout could not be created: {error}"
                    ));
                    continue;
                }
                cache_root.join("_CACHE_MAP_")
            } else {
                match safe_basename(&candidate.relative_path) {
                    Ok(name) => input_directory.join(name),
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "{} has an unsafe basename: {error}",
                            candidate.relative_path.display()
                        ));
                        continue;
                    }
                }
            };
            let efs_target = efs_group.as_ref().map(|_| input_directory.join("$EFS"));
            let stage_result = if let (Some(group), Some(efs_target)) =
                (efs_group.as_ref(), efs_target.as_ref())
            {
                self.image_content.extract_ntfs_efs_group(
                    &source.case_id,
                    source,
                    group,
                    byte_limit,
                    &staged_path,
                    efs_target,
                )
            } else if let Some(content_path) = &candidate.content_path {
                if prefix_bytes.is_some() || self.execution_light_limit.is_some() {
                    stage_derived_prefix(
                        &self.config.data_dir,
                        source,
                        content_path,
                        candidate.size,
                        materialized_size,
                        &staged_path,
                    )
                } else {
                    validate_derived_content_path(&self.config.data_dir, source, content_path)
                        .and_then(|(resolved, metadata)| {
                            if metadata.len() != candidate.size {
                                return Err(AppError::Conflict(
                                    "derived content size changed before staging".into(),
                                ));
                            }
                            fs::copy(resolved, &staged_path)?;
                            Ok(())
                        })
                }
            } else if prefix_bytes.is_some() {
                self.image_content.extract_file_prefix(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                    candidate.size,
                    materialized_size as usize,
                    &staged_path,
                )
            } else {
                self.image_content.extract_file(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                    candidate.size,
                    &staged_path,
                )
            };
            if let Err(error) = stage_result {
                warnings += 1;
                skipped_reasons.push(format!(
                    "{} could not be extracted: {}",
                    candidate.relative_path.display(),
                    truncate(&error.to_string(), 240)
                ));
                let _ = fs::remove_dir_all(&input_directory);
                continue;
            }
            if let Err(error) = set_read_only(&staged_path) {
                warnings += 1;
                skipped_reasons.push(format!(
                    "{} could not be made read-only: {error}",
                    candidate.relative_path.display()
                ));
                let _ = fs::remove_dir_all(&input_directory);
                continue;
            }
            staged_bytes = next_bytes;

            let mut companions = Vec::new();
            let mut observed_companions = HashSet::new();
            let mut input_metadata = base_input_metadata(candidate);
            if let (Some(group), Some(efs_target)) = (efs_group.as_ref(), efs_target) {
                set_read_only(&efs_target)?;
                companions.push(efs_target);
                input_metadata.insert("logical_size".into(), json!(group.logical_size));
                input_metadata.insert(
                    "companion_source_paths".into(),
                    json!({
                        "$EFS": format!("{}:$EFS", group.source_path)
                    }),
                );
            }
            if prefix_bytes.is_some() {
                input_metadata.insert(
                    "materialization".into(),
                    json!({
                        "kind": "prefix", "offset": 0, "length": materialized_size,
                        "logical_size": candidate.size,
                    }),
                );
            }
            if keepass_recovery_technique(&technique.definition.manifest.id)
                && candidate.content_path.is_none()
            {
                match self.image_content.keepass_keyfile_companion(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(Some(member)) => {
                        let next = match staged_bytes.checked_add(member.size) {
                            Some(next) => next,
                            None => {
                                warnings += 1;
                                skipped_reasons
                                    .push("KeePass image keyfile byte total overflowed".into());
                                staged_bytes = candidate_start_bytes;
                                let _ = fs::remove_dir_all(&input_directory);
                                continue;
                            }
                        };
                        if next > byte_limit {
                            warnings += 1;
                            skipped_reasons.push(format!(
                                "KeePass image database and keyfile exceed the {byte_limit}-byte staging limit"
                            ));
                            staged_bytes = candidate_start_bytes;
                            let _ = fs::remove_dir_all(&input_directory);
                            continue;
                        }
                        if let Err(error) = self.check_execution_geometry(
                            &format!("companion:{}:{}", candidate.file_id, member.file_id),
                            member.size,
                        ) {
                            warnings += 1;
                            skipped_reasons.push(format!(
                                "KeePass image keyfile could not be staged: {}",
                                truncate(&error.to_string(), 240)
                            ));
                            staged_bytes = candidate_start_bytes;
                            let _ = fs::remove_dir_all(&input_directory);
                            continue;
                        }
                        let target = input_directory.join(&member.name);
                        if let Err(error) = self
                            .image_content
                            .extract_file(
                                &source.case_id,
                                source,
                                &member.file_id,
                                member.size,
                                &target,
                            )
                            .and_then(|_| set_read_only(&target))
                        {
                            warnings += 1;
                            skipped_reasons.push(format!(
                                "KeePass image keyfile could not be staged: {}",
                                truncate(&error.to_string(), 240)
                            ));
                            staged_bytes = candidate_start_bytes;
                            let _ = fs::remove_dir_all(&input_directory);
                            continue;
                        }
                        self.check_execution_bytes(next)?;
                        staged_bytes = next;
                        let mut source_paths = serde_json::Map::new();
                        source_paths.insert(member.name.clone(), json!(member.source_path));
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                        companions.push(target);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "KeePass image keyfile for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if chromium_dpapi_consumer_technique(&technique.definition.manifest.id)
                && technique
                    .run_config
                    .analysis_secrets
                    .keys()
                    .any(|key| key.starts_with("dpapi"))
                && matches!(
                    technique.run_config.chromium_platform.as_str(),
                    "auto" | "windows"
                )
            {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with a Windows Chromium image DPAPI context",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let group = match self.image_content.chromium_dpapi_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(group) => group,
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Chromium image DPAPI companions for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                };
                let Some(group_bytes) = group
                    .companions
                    .iter()
                    .try_fold(staged_bytes, |total, member| total.checked_add(member.size))
                else {
                    warnings += 1;
                    skipped_reasons
                        .push("Chromium image DPAPI companion byte total overflowed".into());
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                };
                if group_bytes > byte_limit {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Chromium image DPAPI group exceeds the {byte_limit}-byte staging limit"
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let mut source_paths = serde_json::Map::new();
                let mut failed = None;
                for member in group.companions {
                    let target = input_directory.join(&member.name);
                    if let Err(error) = self
                        .image_content
                        .extract_file(
                            &source.case_id,
                            source,
                            &member.file_id,
                            member.size,
                            &target,
                        )
                        .and_then(|_| set_read_only(&target))
                    {
                        failed = Some(error.to_string());
                        break;
                    }
                    source_paths.insert(member.name.clone(), json!(member.source_path));
                    companions.push(target);
                }
                if let Some(reason) = failed {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Chromium image DPAPI companions could not be staged: {}",
                        truncate(&reason, 240)
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                self.check_execution_bytes(group_bytes)?;
                staged_bytes = group_bytes;
                input_metadata.insert(
                    "companion_source_paths".into(),
                    serde_json::Value::Object(source_paths),
                );
            }
            if chromium_dpapi_consumer_technique(&technique.definition.manifest.id)
                && technique
                    .run_config
                    .analysis_secrets
                    .contains_key("linuxKeyringPassword")
            {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with a Linux keyring image context",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let members = match self.image_content.chromium_linux_keyring_companion(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(members) => members,
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Chromium image Linux keyring companion for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                };
                let Some(group_bytes) = members
                    .iter()
                    .try_fold(staged_bytes, |total, member| total.checked_add(member.size))
                else {
                    warnings += 1;
                    skipped_reasons
                        .push("Chromium image Linux keyring byte total overflowed".into());
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                };
                if group_bytes > byte_limit {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Chromium image Linux keyring group exceeds the {byte_limit}-byte staging limit"
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let mut staged_keyrings = Vec::new();
                let mut keyring_paths = serde_json::Map::new();
                let mut keyring_failed = None;
                for member in members {
                    if let Err(error) = self.check_execution_geometry(
                        &format!("companion:{}:{}", candidate.file_id, member.file_id),
                        member.size,
                    ) {
                        keyring_failed = Some(error.to_string());
                        break;
                    }
                    let target = input_directory.join(&member.name);
                    let normalized_name = member.name.to_ascii_lowercase();
                    if companions.iter().chain(staged_keyrings.iter()).any(|path| {
                        path.file_name().is_some_and(|name| {
                            name.to_string_lossy().to_ascii_lowercase() == normalized_name
                        })
                    }) || target.exists()
                    {
                        keyring_failed =
                            Some("Linux keyring basename collides with another companion".into());
                        break;
                    }
                    if let Err(error) = self
                        .image_content
                        .extract_file(
                            &source.case_id,
                            source,
                            &member.file_id,
                            member.size,
                            &target,
                        )
                        .and_then(|_| set_read_only(&target))
                    {
                        keyring_failed = Some(error.to_string());
                        break;
                    }
                    keyring_paths.insert(member.name, json!(member.source_path));
                    staged_keyrings.push(target);
                }
                if let Some(error) = keyring_failed {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Chromium image Linux keyring companion could not be staged: {}",
                        truncate(&error, 240)
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                self.check_execution_bytes(group_bytes)?;
                staged_bytes = group_bytes;
                input_metadata
                    .entry("companion_source_paths")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .expect("companion source paths object")
                    .extend(keyring_paths);
                companions.extend(staged_keyrings);
            }
            if technique.definition.manifest.id == "org.martyrdom.windows.wifi-recovery" {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!("{} is derived evidence and cannot be paired with a Windows Wi-Fi image DPAPI context", candidate.relative_path.display()));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let group = match self.image_content.windows_wifi_dpapi_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(group) => group,
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Windows Wi-Fi image DPAPI companions for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                };
                let Some(group_bytes) = group
                    .companions
                    .iter()
                    .try_fold(staged_bytes, |total, member| total.checked_add(member.size))
                else {
                    warnings += 1;
                    skipped_reasons
                        .push("Windows Wi-Fi image DPAPI companion byte total overflowed".into());
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                };
                if group_bytes > byte_limit {
                    warnings += 1;
                    skipped_reasons.push(format!("Windows Wi-Fi image DPAPI group exceeds the {byte_limit}-byte staging limit"));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let mut source_paths = serde_json::Map::new();
                let mut failed = None;
                for member in group.companions {
                    let target = input_directory.join(&member.name);
                    if let Err(error) = self
                        .image_content
                        .extract_file(
                            &source.case_id,
                            source,
                            &member.file_id,
                            member.size,
                            &target,
                        )
                        .and_then(|_| set_read_only(&target))
                    {
                        failed = Some(error.to_string());
                        break;
                    }
                    source_paths.insert(member.name.clone(), json!(member.source_path));
                    companions.push(target);
                }
                if let Some(reason) = failed {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Windows Wi-Fi image DPAPI companions could not be staged: {}",
                        truncate(&reason, 240)
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                self.check_execution_bytes(group_bytes)?;
                staged_bytes = group_bytes;
                input_metadata.insert(
                    "companion_source_paths".into(),
                    serde_json::Value::Object(source_paths),
                );
            }
            if technique.definition.manifest.id == "org.martyrdom.windows.wireguard-recovery" {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with a Windows WireGuard image DPAPI context",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let group = match self.image_content.windows_wireguard_dpapi_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(group) => group,
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Windows WireGuard image DPAPI companions for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                };
                let Some(group_bytes) = group
                    .companions
                    .iter()
                    .try_fold(staged_bytes, |total, member| total.checked_add(member.size))
                else {
                    warnings += 1;
                    skipped_reasons.push(
                        "Windows WireGuard image DPAPI companion byte total overflowed".into(),
                    );
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                };
                if group_bytes > byte_limit {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Windows WireGuard image DPAPI group exceeds the {byte_limit}-byte staging limit"
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let mut source_paths = serde_json::Map::new();
                let mut failed = None;
                for member in group.companions {
                    let target = input_directory.join(&member.name);
                    if let Err(error) = self
                        .image_content
                        .extract_file(
                            &source.case_id,
                            source,
                            &member.file_id,
                            member.size,
                            &target,
                        )
                        .and_then(|_| set_read_only(&target))
                    {
                        failed = Some(error.to_string());
                        break;
                    }
                    source_paths.insert(member.name.clone(), json!(member.source_path));
                    companions.push(target);
                }
                if let Some(reason) = failed {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Windows WireGuard image DPAPI companions could not be staged: {}",
                        truncate(&reason, 240)
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                self.check_execution_bytes(group_bytes)?;
                staged_bytes = group_bytes;
                input_metadata.insert(
                    "companion_source_paths".into(),
                    serde_json::Value::Object(source_paths),
                );
            }
            if zoom_native_db_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push("Zoom image native recovery requires original Windows profile evidence".into());
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_image_zoom_native_companions(
                    source,
                    candidate,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                    technique.run_config.analysis_secrets.keys().any(|key| key.starts_with("dpapi")),
                    technique.run_config.zoom_decrypt && technique.run_config.analysis_secrets.contains_key("zoomPassphrase"),
                ) {
                    Ok((zoom_companions, paths)) => {
                        companions.extend(zoom_companions);
                        input_metadata.insert("companion_source_paths".into(), serde_json::Value::Object(paths));
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Zoom image native group for {} could not be staged: {}",
                            candidate.relative_path.display(), truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if dropbox_dbx_recovery_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(
                        "Dropbox DBX image recovery requires original evidence files".into(),
                    );
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                match self.stage_image_dropbox_dbx_companions(
                    source,
                    candidate,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                    &technique.run_config,
                ) {
                    Ok((dbx_companions, paths)) => {
                        if !dbx_companions.is_empty() {
                            companions.extend(dbx_companions);
                            input_metadata.insert(
                                "companion_source_paths".into(),
                                serde_json::Value::Object(paths),
                            );
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Dropbox DBX image group for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if telegram_tdata_recovery_technique(&technique.definition.manifest.id)
                && candidate.content_path.is_none()
            {
                match self.stage_image_telegram_tdata_companions(
                    source,
                    candidate,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                ) {
                    Ok((tg_companions, paths)) => {
                        if !tg_companions.is_empty() {
                            companions.extend(tg_companions);
                            input_metadata.insert(
                                "companion_source_paths".into(),
                                serde_json::Value::Object(paths),
                            );
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Telegram tdata image group for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if whatsapp_crypt_recovery_technique(&technique.definition.manifest.id)
                && candidate.content_path.is_none()
            {
                match self.stage_image_whatsapp_crypt_companions(
                    source,
                    candidate,
                    &input_directory,
                    &mut staged_bytes,
                    byte_limit,
                    &technique.run_config,
                ) {
                    Ok((wa_companions, paths)) => {
                        if !wa_companions.is_empty() {
                            companions.extend(wa_companions);
                            input_metadata.insert(
                                "companion_source_paths".into(),
                                serde_json::Value::Object(paths),
                            );
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "WhatsApp image keyfile companion for {} could not be staged: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if electron_secret_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with an exact Electron image profile",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let leveldb_manifest = if candidate
                    .relative_path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case("CURRENT"))
                {
                    match read_leveldb_manifest(&staged_path) {
                        Ok(manifest) => Some(manifest),
                        Err(error) => {
                            warnings += 1;
                            skipped_reasons.push(format!(
                                "Electron CURRENT for {} was invalid: {}",
                                candidate.relative_path.display(),
                                truncate(&error.to_string(), 240)
                            ));
                            staged_bytes = candidate_start_bytes;
                            let _ = fs::remove_dir_all(&input_directory);
                            continue;
                        }
                    }
                } else {
                    None
                };
                let mut group = match self.image_content.electron_profile_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                    leveldb_manifest.as_deref(),
                ) {
                    Ok(group) => group,
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Electron image profile group for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                };
                if technique
                    .run_config
                    .analysis_secrets
                    .contains_key("linuxKeyringPassword")
                {
                    match self.image_content.electron_linux_keyring_companion(
                        &source.case_id,
                        source,
                        &candidate.file_id,
                    ) {
                        Ok(members) => group.companions.extend(members),
                        Err(error) => {
                            warnings += 1;
                            skipped_reasons.push(format!(
                                "Electron image Linux keyring companion for {} could not be resolved: {}",
                                candidate.relative_path.display(),
                                truncate(&error.to_string(), 240)
                            ));
                            staged_bytes = candidate_start_bytes;
                            let _ = fs::remove_dir_all(&input_directory);
                            continue;
                        }
                    }
                }
                let group_bytes = group
                    .companions
                    .iter()
                    .try_fold(staged_bytes, |total, member| total.checked_add(member.size));
                let Some(group_bytes) = group_bytes else {
                    warnings += 1;
                    skipped_reasons.push("Electron image profile byte total overflowed".into());
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                };
                if group_bytes > byte_limit {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Electron image profile group exceeds the {byte_limit}-byte staging limit"
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let mut flattened = HashSet::new();
                let mut source_paths = serde_json::Map::new();
                let mut group_failed = None;
                for member in group.companions {
                    if !flattened.insert(member.name.to_ascii_lowercase()) {
                        group_failed = Some(
                            "Electron image companions have case-colliding flattened basenames"
                                .into(),
                        );
                        break;
                    }
                    if let Err(error) = self.check_execution_geometry(
                        &format!("companion:{}:{}", candidate.file_id, member.file_id),
                        member.size,
                    ) {
                        group_failed = Some(error.to_string());
                        break;
                    }
                    let target = input_directory.join(&member.name);
                    if let Err(error) = self
                        .image_content
                        .extract_file(
                            &source.case_id,
                            source,
                            &member.file_id,
                            member.size,
                            &target,
                        )
                        .and_then(|_| set_read_only(&target))
                    {
                        group_failed = Some(error.to_string());
                        break;
                    }
                    source_paths.insert(member.name.clone(), json!(member.source_path));
                    companions.push(target);
                }
                if let Some(reason) = group_failed {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Electron image profile group for {} could not be staged: {}",
                        candidate.relative_path.display(),
                        truncate(&reason, 240)
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                self.check_execution_bytes(group_bytes)?;
                staged_bytes = group_bytes;
                input_metadata.insert(
                    "companion_source_paths".into(),
                    serde_json::Value::Object(source_paths),
                );
                input_metadata.insert("profile_path".into(), json!(group.profile_path));
                input_metadata.insert("electron_app".into(), json!(group.app));
            }
            if windows_credential_recovery_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!("{} is derived evidence and cannot be paired with a Windows credential image DPAPI context", candidate.relative_path.display()));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let group = match self.image_content.windows_credential_dpapi_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(group) => group,
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Windows credential image companions for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                };
                let Some(group_bytes) = group
                    .companions
                    .iter()
                    .try_fold(staged_bytes, |total, member| total.checked_add(member.size))
                else {
                    warnings += 1;
                    skipped_reasons
                        .push("Windows credential image companion byte total overflowed".into());
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                };
                if group_bytes > byte_limit {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Windows credential image group exceeds the {byte_limit}-byte staging limit"
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let mut source_paths = serde_json::Map::new();
                let mut flattened = HashSet::new();
                let mut failed = None;
                for member in group.companions {
                    if !flattened.insert(member.name.to_ascii_lowercase()) {
                        failed = Some(
                            "Windows credential companions have case-colliding flattened basenames"
                                .into(),
                        );
                        break;
                    }
                    let target = input_directory.join(&member.name);
                    if let Err(error) = self
                        .image_content
                        .extract_file(
                            &source.case_id,
                            source,
                            &member.file_id,
                            member.size,
                            &target,
                        )
                        .and_then(|_| set_read_only(&target))
                    {
                        failed = Some(error.to_string());
                        break;
                    }
                    source_paths.insert(member.name.clone(), json!(member.source_path));
                    companions.push(target);
                }
                if let Some(reason) = failed {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Windows credential image companions could not be staged: {}",
                        truncate(&reason, 240)
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                self.check_execution_bytes(group_bytes)?;
                staged_bytes = group_bytes;
                input_metadata.insert(
                    "companion_source_paths".into(),
                    serde_json::Value::Object(source_paths),
                );
            }
            if windows_account_secret_technique(&technique.definition.manifest.id) {
                if candidate.content_path.is_some() {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "{} is derived evidence and cannot be paired with same-directory SAM/SYSTEM hives",
                        candidate.relative_path.display()
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let available = match self.image_content.windows_account_secret_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(available) => available,
                    Err(error) => {
                        warnings += 1;
                        tracing::warn!(
                            file_id = %candidate.file_id,
                            error = %error,
                            "Windows account-secret image hive set could not be resolved"
                        );
                        skipped_reasons.push(format!(
                            "Windows account-secret hive set for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                };
                let group_bytes = available.iter().try_fold(staged_bytes, |total, companion| {
                    total.checked_add(companion.size)
                });
                let Some(group_bytes) = group_bytes else {
                    warnings += 1;
                    skipped_reasons
                        .push("Windows account-secret hive-set byte total overflowed".into());
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                };
                if group_bytes > byte_limit {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Windows account-secret hive set exceeds the {byte_limit}-byte staging limit"
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                let mut source_paths = serde_json::Map::new();
                source_paths.insert(
                    candidate
                        .relative_path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    json!(candidate.relative_path.to_string_lossy().replace('\\', "/")),
                );
                let mut group_failed = None;
                for companion in available {
                    if let Err(error) = self.check_execution_geometry(
                        &format!("companion:{}:{}", candidate.file_id, companion.file_id),
                        companion.size,
                    ) {
                        group_failed = Some(error.to_string());
                        break;
                    }
                    let companion_name = match safe_basename(Path::new(&companion.name)) {
                        Ok(name) => name,
                        Err(error) => {
                            group_failed = Some(error.to_string());
                            break;
                        }
                    };
                    let target = input_directory.join(companion_name);
                    if let Err(error) = self
                        .image_content
                        .extract_file(
                            &source.case_id,
                            source,
                            &companion.file_id,
                            companion.size,
                            &target,
                        )
                        .and_then(|_| set_read_only(&target))
                    {
                        group_failed = Some(error.to_string());
                        break;
                    }
                    source_paths.insert(companion.name.clone(), json!(companion.source_path));
                    companions.push(target);
                }
                if let Some(reason) = group_failed {
                    warnings += 1;
                    skipped_reasons.push(format!(
                        "Windows account-secret hive set for {} could not be staged: {}",
                        candidate.relative_path.display(),
                        truncate(&reason, 240)
                    ));
                    staged_bytes = candidate_start_bytes;
                    let _ = fs::remove_dir_all(&input_directory);
                    continue;
                }
                self.check_execution_bytes(group_bytes)?;
                staged_bytes = group_bytes;
                input_metadata.insert(
                    "windows_account_secret_hive_source_paths".into(),
                    serde_json::Value::Object(source_paths),
                );
            }
            if !skip_ordinary_companions(&technique.definition.manifest.id)
                && candidate.content_path.is_none()
                && !grouped_cache
                && technique.definition.manifest.id != "org.martyrdom.windows.usn"
            {
                match self.image_content.sqlite_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(available) => {
                        for companion in available {
                            let key =
                                format!("companion:{}:{}", candidate.file_id, companion.file_id);
                            self.check_execution_geometry(&key, companion.size)?;
                            observed_companions.insert(key);
                            let Some(next) = staged_bytes.checked_add(companion.size) else {
                                return Err(AppError::Unavailable(LIGHT_BUDGET_CHANGED.into()));
                            };
                            if next > byte_limit
                                || (self.execution_mode
                                    && !staged.is_empty()
                                    && next > EXECUTION_QUANTUM_BYTES)
                            {
                                if self.execution_mode && !staged.is_empty() {
                                    let _ = fs::remove_dir_all(&input_directory);
                                    staged_bytes = candidate_start_bytes;
                                    deferred_inputs.extend_from_slice(&candidates[index..]);
                                    break 'inputs;
                                }
                                warnings += 1;
                                continue;
                            }
                            self.check_execution_bytes(next)?;
                            let companion_name = match safe_basename(Path::new(&companion.name)) {
                                Ok(name) => name,
                                Err(_) => {
                                    warnings += 1;
                                    continue;
                                }
                            };
                            let companion_target = input_directory.join(companion_name);
                            if self
                                .image_content
                                .extract_file(
                                    &source.case_id,
                                    source,
                                    &companion.file_id,
                                    companion.size,
                                    &companion_target,
                                )
                                .is_ok()
                                && set_read_only(&companion_target).is_ok()
                            {
                                staged_bytes = next;
                                companions.push(companion_target);
                            } else {
                                warnings += 1;
                                let _ = fs::remove_file(&companion_target);
                            }
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "companions for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                    }
                }
            }

            self.check_execution_companions(candidate, &observed_companions)?;
            if !skip_ordinary_companions(&technique.definition.manifest.id)
                && candidate.content_path.is_none()
                && is_registry_hive_candidate(&candidate.relative_path)
            {
                match self.image_content.registry_transaction_log_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(available) => {
                        let mut source_paths = serde_json::Map::new();
                        for companion in available {
                            let Some(next) = staged_bytes.checked_add(companion.size) else {
                                warnings += 1;
                                continue;
                            };
                            if next > byte_limit {
                                warnings += 1;
                                continue;
                            }
                            let companion_name = match safe_basename(Path::new(&companion.name)) {
                                Ok(name) => name,
                                Err(_) => {
                                    warnings += 1;
                                    continue;
                                }
                            };
                            let target = input_directory.join(companion_name);
                            match self.image_content.extract_file(
                                &source.case_id,
                                source,
                                &companion.file_id,
                                companion.size,
                                &target,
                            ) {
                                Ok(()) if set_read_only(&target).is_ok() => {
                                    staged_bytes = next;
                                    source_paths.insert(
                                        companion.name.clone(),
                                        json!(companion.source_path),
                                    );
                                    companions.push(target);
                                }
                                _ => {
                                    warnings += 1;
                                    let _ = fs::remove_file(&target);
                                }
                            }
                        }
                        if !source_paths.is_empty() {
                            input_metadata.insert(
                                "registry_transaction_log_source_paths".into(),
                                serde_json::Value::Object(source_paths),
                            );
                        }
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "registry transaction logs for {} could not be resolved: {}",
                            candidate.relative_path.display(),
                            truncate(&error.to_string(), 240)
                        ));
                    }
                }
            }

            if candidate.content_path.is_none()
                && is_firefox_login_candidate(
                    &technique.definition.manifest.id,
                    &candidate.relative_path,
                )
            {
                match self.image_content.firefox_login_companions(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                ) {
                    Ok(available) => {
                        let mut source_paths = serde_json::Map::new();
                        for companion in available {
                            let Some(next) = staged_bytes.checked_add(companion.size) else {
                                warnings += 1;
                                continue;
                            };
                            if next > byte_limit {
                                warnings += 1;
                                continue;
                            }
                            let target = input_directory.join(&companion.name);
                            match self.image_content.extract_file(
                                &source.case_id,
                                source,
                                &companion.file_id,
                                companion.size,
                                &target,
                            ) {
                                Ok(()) if set_read_only(&target).is_ok() => {
                                    staged_bytes = next;
                                    source_paths.insert(
                                        companion.name.clone(),
                                        json!(companion.source_path),
                                    );
                                    companions.push(target);
                                }
                                _ => {
                                    warnings += 1;
                                    let _ = fs::remove_file(&target);
                                }
                            }
                        }
                        input_metadata.insert(
                            "companion_source_paths".into(),
                            serde_json::Value::Object(source_paths),
                        );
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Firefox login companions could not be resolved: {}",
                            truncate(&error.to_string(), 240)
                        ));
                    }
                }
            }

            if cache2_group {
                match self.image_content.firefox_cache2_members(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                    self.config.max_technique_inputs,
                ) {
                    Ok(available) if !available.is_empty() => {
                        let source_root = candidate
                            .relative_path
                            .parent()
                            .map(|path| path.to_string_lossy().replace('\\', "/"))
                            .unwrap_or_default();
                        let mut members = vec![json!({
                            "role": "index",
                            "stagedPath": staged_path,
                            "sourcePath": candidate.relative_path.to_string_lossy().replace('\\', "/"),
                            "size": candidate.size,
                        })];
                        let entries_target = input_directory.join("cache2").join("entries");
                        let mut group_failed = None;
                        for companion in available {
                            let Some(next) = staged_bytes.checked_add(companion.size) else {
                                group_failed =
                                    Some("Firefox cache2 group byte total overflowed".to_owned());
                                break;
                            };
                            if next > byte_limit {
                                group_failed = Some(format!(
                                    "Firefox cache2 group exceeds the {byte_limit}-byte staging limit"
                                ));
                                break;
                            }
                            let target = entries_target.join(&companion.name);
                            if let Err(error) = self
                                .image_content
                                .extract_file(
                                    &source.case_id,
                                    source,
                                    &companion.file_id,
                                    companion.size,
                                    &target,
                                )
                                .and_then(|_| set_read_only(&target))
                            {
                                group_failed = Some(format!(
                                    "Firefox cache2 member could not be staged: {error}"
                                ));
                                break;
                            }
                            staged_bytes = next;
                            members.push(json!({
                                "role": "entry",
                                "stagedPath": target,
                                "sourcePath": companion.source_path,
                                "size": companion.size,
                            }));
                            companions.push(target);
                        }
                        if let Some(reason) = group_failed {
                            warnings += 1;
                            skipped_reasons.push(reason);
                            staged_bytes = candidate_start_bytes;
                            let _ = fs::remove_dir_all(&input_directory);
                            continue;
                        }
                        input_metadata.insert("basename".into(), json!("index"));
                        input_metadata.insert(
                            "cacheGroup".into(),
                            json!({
                                "kind": "firefox-cache2",
                                "sourceRoot": source_root,
                                "members": members,
                            }),
                        );
                    }
                    Ok(_) => {
                        warnings += 1;
                        skipped_reasons.push(
                            "Firefox cache2 index had no bounded allocated 40-hex entries".into(),
                        );
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Firefox cache2 group could not be resolved: {}",
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }

            if cache_v1_group {
                match self.image_content.firefox_cache_v1_members(
                    &source.case_id,
                    source,
                    &candidate.file_id,
                    self.config.max_technique_inputs,
                ) {
                    Ok(available) => {
                        let source_root = candidate
                            .relative_path
                            .parent()
                            .map(|path| path.to_string_lossy().replace('\\', "/"))
                            .unwrap_or_default();
                        let mut members = vec![json!({
                            "role": "map",
                            "stagedPath": staged_path,
                            "sourcePath": candidate.relative_path.to_string_lossy().replace('\\', "/"),
                            "relativePath": "_CACHE_MAP_",
                            "size": candidate.size,
                        })];
                        let controlled_root = input_directory.join("Cache");
                        let mut block_roles = HashSet::new();
                        let mut group_failed = None;
                        for companion in available {
                            let Some(role) = firefox_cache_v1_member_role(&companion.name) else {
                                group_failed = Some(
                                    "Firefox Cache v1 catalog returned an invalid member path"
                                        .to_owned(),
                                );
                                break;
                            };
                            let Some(next) = staged_bytes.checked_add(companion.size) else {
                                group_failed =
                                    Some("Firefox Cache v1 group byte total overflowed".to_owned());
                                break;
                            };
                            if next > byte_limit {
                                group_failed = Some(format!(
                                    "Firefox Cache v1 group exceeds the {byte_limit}-byte staging limit"
                                ));
                                break;
                            }
                            let target = controlled_root.join(&companion.name);
                            if let Some(parent) = target.parent()
                                && let Err(error) = fs::create_dir_all(parent)
                            {
                                group_failed = Some(format!(
                                    "Firefox Cache v1 member directory could not be created: {error}"
                                ));
                                break;
                            }
                            if let Err(error) = self
                                .image_content
                                .extract_file(
                                    &source.case_id,
                                    source,
                                    &companion.file_id,
                                    companion.size,
                                    &target,
                                )
                                .and_then(|_| set_read_only(&target))
                            {
                                group_failed = Some(format!(
                                    "Firefox Cache v1 member could not be staged: {error}"
                                ));
                                break;
                            }
                            staged_bytes = next;
                            if role == "block" {
                                block_roles.insert(companion.name.to_ascii_uppercase());
                            }
                            members.push(json!({
                                "role": role,
                                "stagedPath": target,
                                "sourcePath": companion.source_path,
                                "relativePath": companion.name,
                                "size": companion.size,
                            }));
                            companions.push(target);
                        }
                        if group_failed.is_none()
                            && block_roles
                                != HashSet::from([
                                    "_CACHE_001_".to_owned(),
                                    "_CACHE_002_".to_owned(),
                                    "_CACHE_003_".to_owned(),
                                ])
                        {
                            group_failed = Some(
                                "Firefox Cache v1 is missing one or more required block files"
                                    .into(),
                            );
                        }
                        if let Some(reason) = group_failed {
                            warnings += 1;
                            skipped_reasons.push(reason);
                            staged_bytes = candidate_start_bytes;
                            let _ = fs::remove_dir_all(&input_directory);
                            continue;
                        }
                        input_metadata.insert("basename".into(), json!("_CACHE_MAP_"));
                        input_metadata.insert(
                            "cacheGroup".into(),
                            json!({
                                "kind": "firefox-cache-v1",
                                "sourceRoot": source_root,
                                "members": members,
                            }),
                        );
                    }
                    Err(error) => {
                        warnings += 1;
                        skipped_reasons.push(format!(
                            "Firefox Cache v1 group could not be resolved: {}",
                            truncate(&error.to_string(), 240)
                        ));
                        staged_bytes = candidate_start_bytes;
                        let _ = fs::remove_dir_all(&input_directory);
                        continue;
                    }
                }
            }
            if self.execution_mode && !staged.is_empty() && staged_bytes > EXECUTION_QUANTUM_BYTES {
                let _ = fs::remove_dir_all(&input_directory);
                staged_bytes = candidate_start_bytes;
                deferred_inputs.extend_from_slice(&candidates[index..]);
                break;
            }

            staged.push(StagedInput {
                input_id: format!("{}:batch-{batch_index:06}:{index}", technique.run.id),
                worker_run_id: format!("{}:batch-{batch_index:06}", technique.run.id),
                file_id: candidate.file_id.clone(),
                source_path: candidate.relative_path.to_string_lossy().replace('\\', "/"),
                staged_path,
                companions,
                metadata: input_metadata,
                derivation_depth: candidate.derivation_depth,
                content_sha256: candidate.content_sha256.clone(),
                ancestry_hashes: candidate.ancestry_hashes.clone(),
            });
        }
        technique.job.message = format!(
            "Staged {} of {} image batch {} inputs ({} bytes), not yet parsed",
            staged.len(),
            candidates.len(),
            batch_index + 1,
            staged_bytes,
        );
        technique.run.message = technique.job.message.clone();
        self.persist_technique(technique);
        Ok(ImageStageOutcome {
            stage_root,
            staged,
            warnings,
            skipped_reasons,
            deferred_inputs,
        })
    }

    fn technique_start_config(
        &self,
        technique: &mut ScheduledTechnique,
        controlled_output_root: Option<&Path>,
    ) -> AppResult<ProtocolStartConfig> {
        let definition = &technique.definition;
        let mut config = technique.run_config.volatility.clone();
        if definition.manifest.id != "org.martyrdom.remote.winscp-recovery"
            && let Some(maximum) = definition
                .manifest
                .selectors
                .iter()
                .filter_map(|selector| selector.maximum_bytes)
                .max()
        {
            config.insert("maxInputBytes".into(), json!(maximum));
        }
        if technique_supports_derived_files(&definition.manifest.id) {
            let root = controlled_output_root.ok_or_else(|| {
                AppError::Internal("derived-file technique has no controlled output root".into())
            })?;
            config.insert("outputDirectory".into(), json!(root));
        }
        if definition.manifest.id == "org.martyrdom.browser.firefox" {
            config.insert(
                "firefoxDecryptLogins".into(),
                json!(technique.run_config.firefox_decrypt_logins),
            );
        }
        if definition.manifest.id == "org.martyrdom.browser.chromium" {
            config.insert(
                "chromiumDecryptSecrets".into(),
                json!(technique.run_config.chromium_decrypt_secrets),
            );
            config.insert(
                "chromiumPlatform".into(),
                json!(technique.run_config.chromium_platform.as_str()),
            );
        }
        if definition.manifest.id == "org.martyrdom.chat.electron-secrets" {
            config.insert(
                "electronDecryptSecrets".into(),
                json!(technique.run_config.electron_decrypt_secrets),
            );
            config.insert(
                "electronPlatform".into(),
                json!(technique.run_config.electron_platform.as_str()),
            );
        }
        if zoom_native_db_technique(&definition.manifest.id) {
            config.insert("zoomDecrypt".into(), json!(technique.run_config.zoom_decrypt));
            if technique.run_config.zoom_decrypt {
                config.insert(
                    "zoomFormatProfile".into(),
                    json!("crewcrow-legacy-4000-1024"),
                );
            }
        }
        if dropbox_dbx_recovery_technique(&definition.manifest.id) {
            config.insert(
                "dropboxDecrypt".into(),
                json!(technique.run_config.dropbox_decrypt),
            );
        }
        if telegram_tdata_recovery_technique(&definition.manifest.id) {
            config.insert(
                "telegramRecoverAuthKeys".into(),
                json!(technique.run_config.telegram_recover_auth_keys),
            );
        }
        if whatsapp_crypt_recovery_technique(&definition.manifest.id) {
            config.insert(
                "whatsappDecrypt".into(),
                json!(technique.run_config.whatsapp_decrypt),
            );
        }
        if definition.manifest.id != "org.martyrdom.hash.lookup" {
            return Ok(ProtocolStartConfig {
                values: config,
                analysis_secrets: technique.run_config.analysis_secrets.clone(),
                // The run config remains the single long-lived owner. Each worker
                // receives a short-lived zeroizing copy so sequential batches can
                // all decrypt without persisting or logging the secret.
                firefox_primary_password: technique
                    .run_config
                    .firefox_primary_password
                    .as_ref()
                    .cloned(),
                chromium_safe_storage_password: technique
                    .run_config
                    .chromium_safe_storage_password
                    .as_ref()
                    .cloned(),
                chromium_master_key_hex: technique
                    .run_config
                    .chromium_master_key_hex
                    .as_ref()
                    .cloned(),
                electron_safe_storage_password: technique
                    .run_config
                    .electron_safe_storage_password
                    .as_ref()
                    .cloned(),
                electron_master_key_hex: technique
                    .run_config
                    .electron_master_key_hex
                    .as_ref()
                    .cloned(),
            });
        }

        let resource_root = self
            .config
            .technique_resource_dir
            .canonicalize()
            .map_err(|error| {
                AppError::Internal(format!(
                    "technique resource root '{}' is unavailable: {error}",
                    self.config.technique_resource_dir.display()
                ))
            })?;
        let configured = self.config.hash_lookup_config.clone().or_else(|| {
            let default = resource_root.join("hash-lookup").join("config.json");
            default.is_file().then_some(default)
        });
        let Some(config_path) = configured else {
            return Ok(ProtocolStartConfig {
                values: config,
                analysis_secrets: BTreeMap::new(),
                firefox_primary_password: None,
                chromium_safe_storage_password: None,
                chromium_master_key_hex: None,
                electron_safe_storage_password: None,
                electron_master_key_hex: None,
            });
        };
        let metadata = fs::symlink_metadata(&config_path).map_err(|error| {
            AppError::BadRequest(format!(
                "hash lookup configuration '{}' is unavailable: {error}",
                config_path.display()
            ))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 1024 * 1024
        {
            return Err(AppError::BadRequest(
                "hash lookup configuration must be a regular non-symlink JSON file no larger than 1 MiB".into(),
            ));
        }
        let canonical_config = config_path.canonicalize()?;
        if !canonical_config.starts_with(&resource_root) {
            return Err(AppError::BadRequest(format!(
                "hash lookup configuration must be beneath coordinator resource root '{}'",
                resource_root.display()
            )));
        }
        let mut requested: serde_json::Value =
            serde_json::from_slice(&fs::read(canonical_config)?)?;
        let requested_object = requested.as_object_mut().ok_or_else(|| {
            AppError::BadRequest("hash lookup configuration must be a JSON object".into())
        })?;
        if let Some(hash_sets) = requested_object.get_mut("hashSets") {
            let hash_sets = hash_sets
                .as_array_mut()
                .ok_or_else(|| AppError::BadRequest("hashSets must be a JSON array".into()))?;
            for set in hash_sets {
                let set = set.as_object_mut().ok_or_else(|| {
                    AppError::BadRequest("each hashSets entry must be an object".into())
                })?;
                let supplied = set
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        AppError::BadRequest("each hashSets entry requires a path".into())
                    })?;
                let supplied = PathBuf::from(supplied);
                let candidate = if supplied.is_absolute() {
                    supplied
                } else {
                    resource_root.join(supplied)
                };
                let metadata = fs::symlink_metadata(&candidate).map_err(|error| {
                    AppError::BadRequest(format!(
                        "hash-set resource '{}' is unavailable: {error}",
                        candidate.display()
                    ))
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(AppError::BadRequest(format!(
                        "hash-set resource '{}' must be a regular non-symlink file",
                        candidate.display()
                    )));
                }
                let canonical = candidate.canonicalize()?;
                if !canonical.starts_with(&resource_root) {
                    return Err(AppError::BadRequest(format!(
                        "hash-set resource '{}' escapes coordinator resource root",
                        candidate.display()
                    )));
                }
                set.insert("path".into(), json!(canonical));
            }
        }
        for (key, value) in requested_object.iter() {
            config.insert(key.clone(), value.clone());
        }
        Ok(ProtocolStartConfig {
            values: config,
            analysis_secrets: BTreeMap::new(),
            firefox_primary_password: None,
            chromium_safe_storage_password: None,
            chromium_master_key_hex: None,
            electron_safe_storage_password: None,
            electron_master_key_hex: None,
        })
    }

    fn execute_technique(
        &self,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        executable: &Path,
        protocol_run_id: &str,
        inputs: &[StagedInput],
        controlled_output_root: Option<PathBuf>,
    ) -> AppResult<TechniqueOutcome> {
        if let Some(root) = &controlled_output_root {
            prepare_controlled_output_root(root)?;
        }
        let start_config =
            self.technique_start_config(technique, controlled_output_root.as_deref())?;
        // All filesystem/configuration preflight must finish before a worker exists.
        let canonical_output_root = controlled_output_root
            .as_deref()
            .map(Path::canonicalize)
            .transpose()?;
        let timeout = Duration::from_secs(
            technique
                .definition
                .manifest
                .limits
                .timeout_seconds
                .clamp(1, 3_600),
        );
        let started = Instant::now();
        let deadline = started + timeout;
        let mut command = crate::background_command(executable);
        command
            .args(technique.definition.manifest.executable.iter().skip(1))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("LANG", "C.UTF-8")
            .env("LC_ALL", "C.UTF-8");
        if technique.definition.manifest.id == "org.martyrdom.audio.transcription"
            && let Some(model) = std::env::var_os("MARTYRDOM_WHISPER_MODEL")
        {
            command.env("MARTYRDOM_WHISPER_MODEL", model);
        }
        #[cfg(windows)]
        for name in ["SystemRoot", "WINDIR"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let process = command.spawn().map_err(|error| {
            AppError::Unavailable(format!(
                "could not start technique executable '{}': {error}",
                executable.display()
            ))
        })?;
        // Own every post-spawn resource immediately, including partially-created
        // pipe tasks. Any subsequent `?` takes the same terminate/join/reap path.
        let mut child = WorkerExecution::new(process, deadline);
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| AppError::Internal("technique stdin was not piped".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal("technique stdout was not piped".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| AppError::Internal("technique stderr was not piped".into()))?;

        let stdin = worker_pipe(stdin, child.io.clone())?;
        let stdout = worker_pipe(stdout, child.io.clone())?;
        let stderr = worker_pipe(stderr, child.io.clone())?;
        let definition = technique.definition.clone();
        let run_id = protocol_run_id.to_owned();
        let outbound = inputs.to_vec();
        child.writer = Some(
            thread::Builder::new()
                .name("technique-stdin".into())
                .spawn(move || {
                    write_protocol(stdin, &definition, &run_id, &start_config, &outbound)
                })?,
        );
        let output_limit = technique
            .definition
            .manifest
            .limits
            .max_output_mb
            .saturating_mul(1024 * 1024)
            .min(MAX_PROTOCOL_OUTPUT_BYTES);
        let (sender, receiver) = mpsc::sync_channel(PROTOCOL_QUEUE_FRAMES);
        child.receiver = Some(receiver);
        child.reader = Some(
            thread::Builder::new()
                .name("technique-stdout".into())
                .spawn(move || read_protocol(stdout, output_limit, sender))?,
        );
        child.stderr_reader = Some(
            thread::Builder::new()
                .name("technique-stderr".into())
                .spawn(move || read_bounded_stderr(stderr))?,
        );

        let input_map = inputs
            .iter()
            .map(|input| (input.input_id.clone(), input.clone()))
            .collect::<HashMap<_, _>>();
        let mut ready = false;
        let mut stdout_done = false;
        let mut outcome = TechniqueOutcome::default();
        let mut artifacts = PendingArtifacts::default();
        let mut completed_inputs = HashSet::new();
        let mut derived_claims = DerivedClaims::default();
        let mut fatal_error = None;

        while !stdout_done {
            if self.technique_cancelled(technique) {
                let _ = child.kill();
                fatal_error = Some(ANALYSIS_CANCELLED.into());
                break;
            }
            if started.elapsed() > timeout {
                let _ = child.kill();
                fatal_error = Some(format!(
                    "worker exceeded its {} second timeout",
                    timeout.as_secs()
                ));
                break;
            }
            // Check on both busy and idle pipes, even before the first input
            // completes. Never postpone the oldest row for newer frames.
            if artifacts.due(Instant::now()) {
                if let Err(error) = artifacts.flush(self, source, technique) {
                    fatal_error = Some(error.to_string());
                    let _ = child.kill();
                    break;
                }
                continue;
            }
            match child
                .receiver
                .as_ref()
                .expect("protocol receiver exists")
                .recv_timeout(Duration::from_millis(50))
            {
                Ok(ProtocolRead::Frame(frame)) => {
                    if let Err(error) = self.handle_protocol_frame(
                        source,
                        technique,
                        &input_map,
                        frame,
                        &mut ready,
                        &mut outcome,
                        &mut artifacts,
                        &mut completed_inputs,
                        canonical_output_root.as_deref(),
                        &mut derived_claims,
                    ) {
                        fatal_error = Some(error.to_string());
                        let _ = child.kill();
                        break;
                    }
                }
                Ok(ProtocolRead::Fatal(message)) => {
                    fatal_error = Some(message);
                    let _ = child.kill();
                    break;
                }
                Ok(ProtocolRead::End) => stdout_done = true,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => stdout_done = true,
            }
        }
        // A bounded reader may be blocked in send() when processing fails or is
        // cancelled. Disconnect before joining it; killing the child alone does
        // not unblock a full protocol queue.
        child.receiver.take();
        if fatal_error.is_none() && !self.technique_cancelled(technique) {
            if let Err(error) = artifacts.flush(self, source, technique) {
                fatal_error = Some(error.to_string());
                let _ = child.kill();
            }
        }
        let status =
            wait_after_protocol(&mut child, deadline, || self.technique_cancelled(technique));
        // EOF on stdout does not imply EOF on stderr, or that a descendant
        // stopped holding stdin. Interrupt all pipe tasks before their joins.
        child.stop_io();
        let writer_result = child
            .writer
            .take()
            .expect("writer exists")
            .join()
            .map_err(|_| AppError::Task("technique protocol writer panicked".into()))?;
        let reader_result = child
            .reader
            .take()
            .expect("reader exists")
            .join()
            .map_err(|_| AppError::Task("technique protocol reader panicked".into()))?;
        let stderr_text = child
            .stderr_reader
            .take()
            .expect("stderr reader exists")
            .join()
            .map_err(|_| AppError::Task("technique stderr reader panicked".into()))?;
        if let Some(message) = fatal_error {
            return Err(AppError::Unavailable(
                message
                    .trim_start_matches("feature unavailable: ")
                    .to_owned(),
            ));
        }
        let status = status?;
        writer_result?;
        reader_result?;
        if !status.success() {
            return Err(AppError::Unavailable(format!(
                "worker exited with {status}{}{}",
                if stderr_text.trim().is_empty() {
                    ""
                } else {
                    ": "
                },
                stderr_text.trim()
            )));
        }
        if !ready {
            return Err(AppError::Unavailable(
                "worker exited without a compatible ready frame".into(),
            ));
        }
        if completed_inputs.len() != inputs.len() {
            return Err(AppError::Unavailable(format!(
                "worker exited after completing {} of {} inputs",
                completed_inputs.len(),
                inputs.len()
            )));
        }
        if !derived_claims.files.is_empty() {
            outcome.derived = self.commit_derived_files(source, technique, derived_claims.files)?;
        }
        if let Some(root) = controlled_output_root {
            if let Err(error) = fs::remove_dir_all(&root)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(AppError::Io(error));
            }
        }
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_protocol_frame(
        &self,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        inputs: &HashMap<String, StagedInput>,
        frame: serde_json::Value,
        ready: &mut bool,
        outcome: &mut TechniqueOutcome,
        artifacts: &mut PendingArtifacts,
        completed_inputs: &mut HashSet<String>,
        controlled_output_root: Option<&Path>,
        derived_claims: &mut DerivedClaims,
    ) -> AppResult<()> {
        let frame_type = frame
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AppError::BadRequest("technique emitted a frame without a type".into())
            })?;
        match frame_type {
            "ready" => {
                let version = frame
                    .get("plugin_version")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if version != technique.definition.manifest.version {
                    return Err(AppError::Conflict(format!(
                        "worker version '{version}' does not match selected manifest version '{}'",
                        technique.definition.manifest.version
                    )));
                }
                *ready = true;
            }
            "progress" => {
                if !*ready {
                    return Err(AppError::BadRequest(
                        "technique emitted progress before ready".into(),
                    ));
                }
            }
            "artifact" => {
                if !*ready {
                    return Err(AppError::BadRequest(
                        "technique emitted an artifact before ready".into(),
                    ));
                }
                let input_id = frame
                    .get("input_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| AppError::BadRequest("artifact has no input_id".into()))?;
                let input = inputs.get(input_id).ok_or_else(|| {
                    AppError::BadRequest(format!("artifact references unknown input '{input_id}'"))
                })?;
                validate_artifact_payload(&frame, &technique.definition.manifest.outputs)?;
                let artifact = normalize_artifact(source, technique, input, &frame)?;
                let mut counter = CountingWriter(0);
                serde_json::to_writer(&mut counter, &artifact)?;
                let bytes = counter.0;
                if artifacts.bytes.saturating_add(bytes) > MAX_ARTIFACT_BATCH_BYTES {
                    artifacts.flush(self, source, technique)?;
                }
                if artifacts.rows.is_empty()
                    && technique.definition.manifest.mode == TechniqueMode::File
                {
                    artifacts.deadline = Some(Instant::now() + LIVE_ARTIFACT_BATCH_AGE);
                }
                artifacts.rows.push(artifact);
                artifacts.bytes = artifacts.bytes.saturating_add(bytes);
                if artifacts.rows.len() >= self.config.ingest_batch_rows
                    || artifacts.bytes >= MAX_ARTIFACT_BATCH_BYTES
                {
                    artifacts.flush(self, source, technique)?;
                }
                outcome.artifacts = technique.run.artifact_count + artifacts.rows.len() as u64;
            }
            "warning" => {
                outcome.warnings += 1;
                if technique.definition.manifest.id == "org.martyrdom.volatility" {
                    let reason = if frame["code"] == "VOLATILITY_SYMBOLS_UNAVAILABLE" {
                        "Volatility could not resolve the kernel symbols or address translation. Check the dump format and matching ISF."
                    } else {
                        "Volatility reported incomplete inventory coverage."
                    };
                    if !outcome.message.contains(reason) {
                        if !outcome.message.is_empty() {
                            outcome.message.push(' ');
                        }
                        outcome.message.push_str(reason);
                    }
                }
            }
            "error" => {
                let recoverable = frame
                    .get("recoverable")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let message = frame
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("technique error");
                if recoverable {
                    // Some workers report a rejected input instead of sending complete.
                    // Never let a batch-level warning account for a missing response.
                    if let Some(id) = frame.get("input_id").and_then(serde_json::Value::as_str) {
                        if !*ready || !inputs.contains_key(id) || frame["code"] == "CANCELLED" {
                            return Err(AppError::Unavailable(truncate(message, 2_000)));
                        }
                        if completed_inputs.insert(id.to_owned()) {
                            outcome.rejected += 1;
                            outcome.processed += 1;
                            technique.job.processed = technique.job.processed.saturating_add(1);
                            technique.run.processed = technique.job.processed;
                        }
                    }
                    outcome.warnings += 1;
                    outcome.message = truncate(message, 2_000);
                } else {
                    return Err(AppError::Unavailable(truncate(message, 2_000)));
                }
            }
            "complete" => {
                let input_id = frame
                    .get("input_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| AppError::BadRequest("complete has no input_id".into()))?;
                if !inputs.contains_key(input_id) {
                    return Err(AppError::BadRequest(format!(
                        "complete references unknown input '{input_id}'"
                    )));
                }
                if !completed_inputs.insert(input_id.to_owned()) {
                    outcome.warnings += 1;
                    return Ok(());
                }
                outcome.processed += 1;
                technique.job.processed = technique.job.processed.saturating_add(1);
                technique.run.processed = technique.job.processed;
                if outcome.processed % 100 == 0 || outcome.processed == inputs.len() as u64 {
                    technique.job.message = format!(
                        "Processed {} of {} technique inputs",
                        outcome.processed,
                        inputs.len()
                    );
                    technique.run.message = technique.job.message.clone();
                    self.persist_technique(technique);
                }
            }
            "derived_file" => {
                if !*ready {
                    return Err(AppError::BadRequest(
                        "technique emitted a derived file before ready".into(),
                    ));
                }
                let root = controlled_output_root.ok_or_else(|| {
                    AppError::BadRequest(
                        "technique emitted derived_file without a coordinator output root".into(),
                    )
                })?;
                let pending = validate_derived_file_frame(
                    &frame,
                    inputs,
                    root,
                    technique,
                    derived_claims,
                    &self.config,
                )?;
                derived_claims.total_bytes = derived_claims
                    .total_bytes
                    .checked_add(pending.size)
                    .ok_or_else(|| {
                    AppError::BadRequest("derived byte total overflowed".into())
                })?;
                derived_claims.paths.insert(pending.claimed_path.clone());
                derived_claims.files.push(pending);
            }
            "arrow_batch" => {
                return Err(AppError::Unavailable(
                    "technique frame type 'arrow_batch' is not supported by this coordinator build"
                        .into(),
                ));
            }
            unknown => {
                outcome.warnings += {
                    tracing::warn!(technique_id = %technique.definition.manifest.id, frame_type = unknown, "ignored unknown technique frame");
                    1
                }
            }
        }
        Ok(())
    }

    fn commit_derived_files(
        &self,
        source: &DataSourceRecord,
        technique: &ScheduledTechnique,
        pending: Vec<PendingDerivedFile>,
    ) -> AppResult<Vec<TechniqueCandidate>> {
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        let store_root = derived_store_root(&self.config.data_dir, source);
        create_private_directory(&store_root)?;
        let timestamp = now();
        let mut imports = Vec::with_capacity(pending.len());
        let mut files = Vec::with_capacity(pending.len());
        let mut relationships = Vec::with_capacity(pending.len());

        for item in &pending {
            let depth = item.input.derivation_depth.checked_add(1).ok_or_else(|| {
                AppError::BadRequest("derived-file nesting depth overflowed".into())
            })?;
            if depth > self.config.max_derived_depth {
                return Err(AppError::BadRequest(format!(
                    "derived file exceeded the maximum nesting depth of {}",
                    self.config.max_derived_depth
                )));
            }
            let child_directory = store_root.join(&item.child_file_id);
            create_private_directory(&child_directory)?;
            let final_path = child_directory.join(safe_basename(Path::new(&item.name))?);
            let logical_path = format!("$Derived/{}/{}", item.child_file_id, item.name);
            let mut ancestry_hashes = item.input.ancestry_hashes.clone();
            if let Some(parent_hash) = item.input.content_sha256.as_ref()
                && !ancestry_hashes.iter().any(|hash| hash == parent_hash)
            {
                ancestry_hashes.push(parent_hash.clone());
            }
            let metadata = json!({
                "parserId": technique.definition.manifest.id,
                "parserVersion": technique.definition.manifest.version,
                "moduleRunId": technique.run.id,
                "workerRunId": item.input.worker_run_id,
                "inputId": item.input.input_id,
                "claimedRelativePath": item.relative_path,
                "sourceOffset": item.source_offset,
                "sourceLength": item.source_length,
                "frame": item.metadata,
            });
            imports.push(DerivedImportRecord {
                id: item.id.clone(),
                case_id: source.case_id.clone(),
                data_source_id: source.id.clone(),
                parent_file_id: item.input.file_id.clone(),
                child_file_id: item.child_file_id.clone(),
                module_run_id: technique.run.id.clone(),
                worker_run_id: item.input.worker_run_id.clone(),
                input_id: item.input.input_id.clone(),
                relationship: item.relationship.clone(),
                original_name: item.name.clone(),
                relative_path: item.relative_path.clone(),
                source_path: item.claimed_path.to_string_lossy().into_owned(),
                final_path: final_path.to_string_lossy().into_owned(),
                size: item.size,
                sha256: item.sha256.clone(),
                source_offset: item.source_offset,
                source_length: item.source_length,
                depth,
                ancestry_hashes: ancestry_hashes.clone(),
                status: "pending".into(),
                metadata: metadata.clone(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
                error: None,
            });
            files.push(derived_file_record(
                source,
                &item.input.file_id,
                &item.child_file_id,
                &logical_path,
                &final_path,
                item.size,
                depth,
                &item.sha256,
                &item.relationship,
                ancestry_hashes,
            ));
            relationships.push(DerivedRelationshipRecord {
                id: item.id.clone(),
                case_id: source.case_id.clone(),
                data_source_id: source.id.clone(),
                parent_file_id: item.input.file_id.clone(),
                child_file_id: item.child_file_id.clone(),
                relationship: item.relationship.clone(),
                original_name: item.name.clone(),
                relative_path: item.relative_path.clone(),
                parser_id: technique.definition.manifest.id.clone(),
                parser_version: technique.definition.manifest.version.clone(),
                module_run_id: technique.run.id.clone(),
                worker_run_id: item.input.worker_run_id.clone(),
                input_id: item.input.input_id.clone(),
                source_offset: item.source_offset,
                source_length: item.source_length,
                metadata,
            });
        }

        self.control.reserve_derived_imports(&imports)?;
        let import_ids = imports
            .iter()
            .map(|record| record.id.clone())
            .collect::<Vec<_>>();
        let mut newly_materialized = Vec::new();
        let copy_result = (|| -> AppResult<()> {
            for (item, record) in pending.iter().zip(&imports) {
                let final_path = Path::new(&record.final_path);
                let existed = final_path.exists();
                materialize_verified_derived(
                    &item.claimed_path,
                    final_path,
                    item.size,
                    &item.sha256,
                )?;
                if !existed {
                    newly_materialized.push(final_path.to_path_buf());
                }
            }
            Ok(())
        })();
        if let Err(error) = copy_result {
            let _ = self
                .control
                .fail_derived_imports(&import_ids, &error.to_string());
            for path in newly_materialized {
                let _ = fs::remove_file(path);
            }
            return Err(error);
        }

        let commit = self.analytics.import_derived_batch(&DerivedFileBatch {
            case_id: source.case_id.clone(),
            source_id: source.id.clone(),
            files: files.clone(),
            relationships,
        })?;
        self.control.complete_derived_imports(&import_ids)?;
        for item in pending {
            let _ = fs::remove_file(item.claimed_path);
        }
        self.publish_nonfatal(
            &source.case_id,
            "ingest.batchCommitted",
            &json!({
                "jobId": technique.job.id,
                "moduleRunId": technique.run.id,
                "techniqueId": technique.run.technique_id,
                "dataSourceId": source.id,
                "kind": "derived-files",
                "rows": commit.rows,
                "watermark": commit.watermark,
            }),
        );
        Ok(files
            .into_iter()
            .map(|file| TechniqueCandidate {
                file_id: file.id,
                relative_path: PathBuf::from(file.path),
                size: file.size.unwrap_or(0),
                content_path: file.content_path.map(PathBuf::from),
                derivation_depth: file.derivation_depth,
                content_sha256: file.content_sha256,
                ancestry_hashes: file.ancestry_hashes,
            })
            .collect())
    }

    fn recover_pending_derived_imports(&self) -> AppResult<()> {
        for record in self.control.pending_derived_imports()? {
            let Some(source) = self
                .control
                .get_source(&record.case_id, &record.data_source_id)?
            else {
                self.control.fail_derived_imports(
                    std::slice::from_ref(&record.id),
                    "data source no longer exists",
                )?;
                continue;
            };
            let final_path = PathBuf::from(&record.final_path);
            let source_path = PathBuf::from(&record.source_path);
            if let Err(error) =
                validate_derived_destination(&self.config.data_dir, &source, &final_path)
            {
                self.control.fail_derived_imports(
                    std::slice::from_ref(&record.id),
                    &format!("invalid replay destination: {error}"),
                )?;
                continue;
            }
            let materialized = if final_path.is_file() {
                verify_file_identity(&final_path, record.size, &record.sha256).is_ok()
            } else if source_path.is_file() {
                materialize_verified_derived(&source_path, &final_path, record.size, &record.sha256)
                    .is_ok()
            } else {
                false
            };
            if !materialized {
                self.control.fail_derived_imports(
                    std::slice::from_ref(&record.id),
                    "neither verified final nor claimed output exists for replay",
                )?;
                continue;
            }
            let logical_path =
                format!("$Derived/{}/{}", record.child_file_id, record.original_name);
            let file = derived_file_record(
                &source,
                &record.parent_file_id,
                &record.child_file_id,
                &logical_path,
                &final_path,
                record.size,
                record.depth,
                &record.sha256,
                &record.relationship,
                record.ancestry_hashes.clone(),
            );
            let parser_id = record
                .metadata
                .get("parserId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("org.martyrdom.unknown")
                .to_owned();
            let parser_version = record
                .metadata
                .get("parserVersion")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let relationship = DerivedRelationshipRecord {
                id: record.id.clone(),
                case_id: record.case_id.clone(),
                data_source_id: record.data_source_id.clone(),
                parent_file_id: record.parent_file_id.clone(),
                child_file_id: record.child_file_id.clone(),
                relationship: record.relationship.clone(),
                original_name: record.original_name.clone(),
                relative_path: record.relative_path.clone(),
                parser_id,
                parser_version,
                module_run_id: record.module_run_id.clone(),
                worker_run_id: record.worker_run_id.clone(),
                input_id: record.input_id.clone(),
                source_offset: record.source_offset,
                source_length: record.source_length,
                metadata: record.metadata.clone(),
            };
            self.analytics.import_derived_batch(&DerivedFileBatch {
                case_id: record.case_id.clone(),
                source_id: record.data_source_id.clone(),
                files: vec![file],
                relationships: vec![relationship],
            })?;
            self.control
                .complete_derived_imports(std::slice::from_ref(&record.id))?;
            let _ = fs::remove_file(source_path);
        }
        Ok(())
    }

    fn flush_artifact_batch(
        &self,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        rows: &mut Vec<ArtifactRecord>,
    ) -> AppResult<()> {
        let batch_rows = std::mem::take(rows);
        let sequence = self.artifact_batch_sequence.fetch_add(1, Ordering::AcqRel);
        let commit = self.analytics.append_artifact_batch(&ArtifactBatch {
            case_id: source.case_id.clone(),
            source_id: source.id.clone(),
            rows: batch_rows,
            batch_sequence: sequence,
            module_run_id: Some(technique.run.id.clone()),
            technique_id: Some(technique.run.technique_id.clone()),
        })?;
        technique.run.artifact_count += commit.rows as u64;
        if commit.rows > 0
            && technique.definition.manifest.mode == TechniqueMode::File
            && technique.run.status == "running"
            && !self.technique_cancelled(technique)
        {
            self.analytics.set_live_run(&technique.run, true);
        }
        self.publish_nonfatal(
            &source.case_id,
            "ingest.batchCommitted",
            &json!({
                "jobId": technique.job.id,
                "moduleRunId": technique.run.id,
                "techniqueId": technique.run.technique_id,
                "dataSourceId": source.id,
                "kind": "artifacts",
                "rows": commit.rows,
                "watermark": commit.watermark,
                "batchSequence": sequence,
            }),
        );
        Ok(())
    }

    fn persist_technique(&self, technique: &ScheduledTechnique) {
        if let Err(error) = self
            .events
            .persist_technique_progress(&technique.job, &technique.run)
        {
            tracing::warn!(
                job_id = %technique.job.id,
                run_id = %technique.run.id,
                error = %error,
                "could not persist technique progress and durable events"
            );
        }
    }

    fn finish_technique(
        &self,
        technique: &mut ScheduledTechnique,
        status: &str,
        phase: &str,
        message: &str,
        error: Option<String>,
    ) {
        // Terminal state is the lifetime boundary for examiner-supplied browser
        // and Electron secrets. Deferred passes and sequential worker batches retain the one
        // zeroizing owner until they can no longer schedule more work.
        technique.run_config.clear_secrets();
        if self.execution_mode {
            // Terminal publication and promotion belong to the coordinator,
            // after the owning execution handle has been joined.
            technique.job.status = status.into();
            technique.job.phase = phase.into();
            technique.job.message = message.into();
            technique.job.error = error.clone();
            technique.job.completed_at = None;
            technique.run.status = status.into();
            technique.run.message = message.into();
            technique.run.error = error;
            technique.run.completed_at = None;
            return;
        }
        let mut final_status = status.to_owned();
        let mut final_phase = phase.to_owned();
        let mut final_message = message.to_owned();
        let mut final_error = error;
        if status == "complete" {
            let promotion = self.analytics.promote_artifact_run(
                &technique.run.case_id,
                &technique.run.data_source_id,
                &technique.run.technique_id,
                &technique.run.technique_version,
                &technique.run.id,
            );
            self.analytics.set_live_run(&technique.run, false);
            match promotion {
                Ok(commit) => self.publish_nonfatal(
                    &technique.run.case_id,
                    "ingest.batchCommitted",
                    &json!({
                        "jobId": technique.job.id,
                        "moduleRunId": technique.run.id,
                        "techniqueId": technique.run.technique_id,
                        "dataSourceId": technique.run.data_source_id,
                        "kind": "artifacts",
                        "rows": commit.rows,
                        "watermark": commit.watermark,
                        "currentSet": true,
                    }),
                ),
                Err(promotion_error) => {
                    final_status = "failed".into();
                    final_phase = "artifact-promotion-failed".into();
                    final_message = "Analysis output was retained for audit but could not become the current result set".into();
                    final_error = Some(promotion_error.to_string());
                }
            }
        } else {
            self.analytics.set_live_run(&technique.run, false);
        }
        technique.job.status = final_status.clone();
        technique.job.phase = final_phase;
        technique.job.message = final_message.clone();
        technique.job.error = final_error.clone();
        technique.job.completed_at = Some(now());
        technique.run.status = final_status;
        technique.run.message = final_message;
        technique.run.error = final_error;
        technique.run.completed_at = technique.job.completed_at.clone();
        self.persist_technique(technique);
    }

    fn flush_file_batch(
        &self,
        source: &DataSourceRecord,
        job: &mut JobRecord,
        rows: &mut Vec<FileRecord>,
        batch_sequence: u64,
        warnings: u64,
    ) -> AppResult<usize> {
        let mut batch = FileBatch {
            case_id: job.case_id.clone(),
            source_id: source.id.clone(),
            rows: std::mem::take(rows),
            batch_sequence,
        };
        let result = self.analytics.append_file_batch_for_job(&batch, &job.id);
        batch.rows.clear();
        *rows = batch.rows;
        let commit = result?;
        let receipt = commit.receipt.as_ref().ok_or_else(|| {
            AppError::Internal(
                "file-batch analytics commit did not return a durable receipt".into(),
            )
        })?;
        job.warning_count = warnings;
        let applied = self.control.apply_file_batch_receipt(receipt, job)?;
        job.processed = applied.checkpoint.processed_rows;
        job.message = format!(
            "Committed {} entries (watermark {})",
            job.processed, applied.checkpoint.analytics_watermark
        );
        // The event already exists durably. Broadcasting is idempotent and a
        // crash here is recovered by the startup/outbox drain and SSE replay.
        self.events.dispatch_outbox(1_000)?;
        Ok(commit.rows)
    }

    fn publish_nonfatal<T: serde::Serialize>(&self, case_id: &str, event_type: &str, payload: &T) {
        if let Err(error) = self.events.publish(case_id, event_type, payload) {
            tracing::warn!(case_id, event_type, error = %error, "durable state changed but live event publication failed");
        }
    }

    fn mark_source_techniques_blocked(&self, techniques: Vec<ScheduledTechnique>, reason: &str) {
        for mut technique in self.unfinished_techniques(techniques) {
            self.finish_technique(&mut technique, "skipped", "source-failed", reason, None);
        }
    }

    fn mark_failed(&self, mut source: DataSourceRecord, mut job: JobRecord, error: AppError) {
        let message = error.to_string();
        self.refresh_job(&mut job);
        if let Ok(Some(current)) = self.control.get_source(&source.case_id, &source.id) {
            source = current;
        }
        source.status = "failed".into();
        source.error = Some(message.clone());
        source.updated_at = now();
        job.status = "failed".into();
        job.phase = "failed".into();
        job.error = Some(message.clone());
        job.message = "Ingest failed; committed batches remain queryable".into();
        job.completed_at = Some(now());
        let _ = self.control.update_source(&source);
        let _ = self.control.update_job(&job);
        let _ = self.events.publish(&job.case_id, "source.updated", &source);
        let _ = self.events.publish(&job.case_id, "job.updated", &job);
        let _ = self.events.publish(
            &job.case_id,
            "case.notice",
            &json!({ "level": "error", "message": message }),
        );
    }
}

fn technique_terminal(technique: &ScheduledTechnique) -> bool {
    matches!(
        technique.run.status.as_str(),
        "complete" | "failed" | "skipped" | "cancelled"
    )
}

fn early_path_technique(definition: &TechniqueDefinition) -> bool {
    definition.uses_file_runner()
        && definition.manifest.id != "org.martyrdom.file.type"
        && !technique_supports_derived_files(&definition.manifest.id)
        && definition
            .manifest
            .selectors
            .iter()
            .all(|selector| selector.mime_type.is_none())
        && definition.manifest.selectors.iter().any(|selector| {
            selector.basename.is_some()
                || selector.basename_prefix.is_some()
                || selector.extension.is_some()
                || selector.path_suffix.is_some()
                || selector
                    .path_contains
                    .as_deref()
                    .is_some_and(|value| value != "/" && value != "\\")
                || selector
                    .path_contains_any
                    .iter()
                    .any(|value| value != "/" && value != "\\")
        })
}

/// Prefix materialization is an exact coordinator policy, never a manifest opt-in.
fn materialization_prefix_bytes(id: &str) -> Option<u64> {
    match id {
        "org.martyrdom.file.type" | "org.martyrdom.extension.mismatch" => {
            Some(FILE_TYPE_PREFIX_BYTES)
        }
        "org.martyrdom.password.vault-inventory" => Some(64 * 1024),
        _ => None,
    }
}

fn chat_metadata_technique(id: &str) -> bool {
    matches!(
        id,
        "org.martyrdom.chat.slack"
            | "org.martyrdom.chat.signal"
            | "org.martyrdom.chat.telegram"
            | "org.martyrdom.chat.discord"
            | "org.martyrdom.chat.teams"
    )
}

fn windows_account_secret_technique(id: &str) -> bool {
    id == "org.martyrdom.windows.account-secrets"
}

fn keepass_recovery_technique(id: &str) -> bool {
    id == "org.martyrdom.password.keepass-recovery"
}

const KEEPASS_KEYFILE_MAX_BYTES: u64 = 1024 * 1024;

fn keepass_keyfile_names(primary_name: &str) -> AppResult<[String; 2]> {
    let path = Path::new(primary_name);
    let extension = path.extension().and_then(|value| value.to_str());
    if !extension.is_some_and(|value| value.eq_ignore_ascii_case("kdbx")) {
        return Err(AppError::Conflict(
            "KeePass keyfile pairing requires a .kdbx primary".into(),
        ));
    }
    let stem = path
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Conflict("KeePass database has no bounded UTF-8 stem".into()))?;
    Ok([format!("{stem}.keyx"), format!("{stem}.key")])
}

fn chromium_dpapi_consumer_technique(id: &str) -> bool {
    id == "org.martyrdom.browser.chromium"
}

fn windows_profile_user(path: &Path) -> AppResult<&str> {
    let mut components = path.components();
    let users = components
        .next()
        .and_then(|component| component.as_os_str().to_str())
        .filter(|component| component.eq_ignore_ascii_case("Users"))
        .ok_or_else(|| {
            AppError::Conflict("Windows input has no canonical Users profile context".into())
        })?;
    debug_assert!(users.eq_ignore_ascii_case("Users"));
    components
        .next()
        .and_then(|component| component.as_os_str().to_str())
        .filter(|user| {
            !user.is_empty() && *user != "." && *user != ".." && !user.chars().any(char::is_control)
        })
        .ok_or_else(|| AppError::Conflict("Windows input has no safe user profile name".into()))
}

fn electron_secret_technique(id: &str) -> bool {
    id == "org.martyrdom.chat.electron-secrets"
}

fn zoom_native_db_technique(id: &str) -> bool {
    id == "org.martyrdom.chat.zoom-native-db"
}

fn dropbox_dbx_recovery_technique(id: &str) -> bool {
    id == "org.martyrdom.cloud.dropbox-dbx-recovery"
}

fn telegram_tdata_recovery_technique(id: &str) -> bool {
    id == "org.martyrdom.chat.telegram-tdata-recovery"
}

fn whatsapp_crypt_recovery_technique(id: &str) -> bool {
    id == "org.martyrdom.chat.whatsapp-crypt-recovery"
}

fn is_hex16_str(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_telegram_tdata_direct_companion(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "settingss" | "settings1" | "settings0" | "settings"
    ) {
        return true;
    }
    if name.len() == 17 {
        let (hex_part, suffix) = name.split_at(16);
        return is_hex16_str(hex_part)
            && matches!(suffix.to_ascii_lowercase().as_str(), "s" | "0" | "1");
    }
    false
}

fn is_telegram_tdata_map_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "map0" | "map1" | "maps"
    )
}

fn whatsapp_expected_keyfile(primary: &Path) -> Option<&'static str> {
    let lower = primary.file_name()?.to_str()?.to_ascii_lowercase();
    if lower.ends_with(".crypt14") {
        Some("key")
    } else if lower.ends_with(".crypt15") {
        Some("encrypted_backup.key")
    } else {
        None
    }
}

fn whatsapp_android_data_dir(primary: &Path) -> PathBuf {
    let components = primary
        .iter()
        .filter_map(|c| c.to_str())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let mut path = PathBuf::new();
    if let Some(pos) = components.iter().position(|segment| {
        segment.eq_ignore_ascii_case("sdcard")
            || segment.eq_ignore_ascii_case("storage")
            || segment.eq_ignore_ascii_case("data")
            || segment.eq_ignore_ascii_case("Android")
            || segment.eq_ignore_ascii_case("WhatsApp")
    }) {
        for segment in &components[..pos] {
            path.push(segment);
        }
    }
    path.push("data");
    path.push("data");
    path.push("com.whatsapp");
    path.push("files");
    path
}

fn zoom_image_catalog_path(data_dir: &Path, source: &DataSourceRecord) -> AppResult<PathBuf> {
    for id in [&source.case_id, &source.id] {
        if id.is_empty() || !id.bytes().all(|value| value.is_ascii_alphanumeric() || matches!(value, b'-' | b'_')) {
            return Err(AppError::BadRequest("Zoom image catalog identifier is unsafe".into()));
        }
    }
    let path = data_dir.join("cases").join(&source.case_id).join("sources").join(&source.id).join("tsk.sqlite");
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AppError::Conflict("Zoom image catalog is not a regular file".into()));
    }
    Ok(path)
}

fn zoom_image_unique_member(
    connection: &rusqlite::Connection,
    source_id: &str,
    fs_id: i64,
    parent: &str,
    wanted: &str,
    required: bool,
) -> AppResult<Option<ImageCompanion>> {
    let mut statement = connection.prepare(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files WHERE fs_obj_id=?1 AND lower(replace(COALESCE(parent_path,''),char(92),'/'))=lower(?2) AND lower(name)=lower(?3) AND type=0 AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 LIMIT 2",
    )?;
    let mut rows = statement.query(rusqlite::params![fs_id, parent.replace('\\', "/"), wanted])?;
    let first = if let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let name: String = row.get(1)?;
        let size: i64 = row.get(2)?;
        Some(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            source_path: format!("{}/{}", parent.replace('\\', "/").trim_end_matches('/'), name).trim_start_matches('/').to_owned(),
            name,
            size: u64::try_from(size).map_err(|_| AppError::Conflict("Zoom image companion has negative size".into()))?,
        })
    } else { None };
    if rows.next()?.is_some() {
        return Err(AppError::Conflict("Zoom image companion has ambiguous case-colliding names".into()));
    }
    if first.is_none() && required {
        return Err(AppError::Conflict("Zoom image is missing its exact key envelope".into()));
    }
    Ok(first)
}

// First verified legacy format only; do not infer that .encks.db or other Zoom
// stores use the same encryption. Require the exact original Windows profile.
fn zoom_native_source_context(primary: &Path) -> AppResult<(String, PathBuf)> {
    let components = primary.iter().map(|value| value.to_str()).collect::<Option<Vec<_>>>()
        .ok_or_else(|| AppError::Conflict("Zoom source path is not UTF-8".into()))?;
    if components.len() != 7
        || primary.to_string_lossy() != components.join("/")
        || components.iter().any(|component| component.contains('\\'))
        || !components[0].eq_ignore_ascii_case("Users")
        || components[1].is_empty()
        || matches!(components[1], "." | "..")
        || components[1].chars().any(char::is_control)
        || !components[2].eq_ignore_ascii_case("AppData")
        || !components[3].eq_ignore_ascii_case("Roaming")
        || !components[4].eq_ignore_ascii_case("Zoom")
        || !components[5].eq_ignore_ascii_case("data")
        || !matches!(components[6].to_ascii_lowercase().as_str(), "zoomus.enc.db" | "zoommeeting.enc.db")
    {
        return Err(AppError::Conflict("Zoom database is outside a supported Windows Zoom data directory".into()));
    }
    let data_dir = primary.parent().ok_or_else(|| AppError::Conflict("Zoom data directory is unavailable".into()))?;
    Ok((components[1].to_owned(), data_dir.to_path_buf()))
}

fn zoom_native_sid(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("S-1-5-21-") else { return false };
    let fields = rest.split('-').collect::<Vec<_>>();
    fields.len() == 4 && fields.iter().all(|field| !field.is_empty() && field.len() <= 10 && field.bytes().all(|byte| byte.is_ascii_digit()))
}

fn zoom_native_envelope_guid(ini: &[u8]) -> AppResult<String> {
    let text = std::str::from_utf8(ini).map_err(|_| AppError::Conflict("Zoom.us.ini is not valid UTF-8".into()))?;
    let mut zoom_chat = false;
    let mut envelope = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            zoom_chat = line.eq_ignore_ascii_case("[ZoomChat]");
        } else if zoom_chat && !line.starts_with(';') && !line.starts_with('#') {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("win_osencrypt_key") {
                    if envelope.replace(value.trim()).is_some() {
                        return Err(AppError::Conflict("Zoom.us.ini has duplicate key envelopes".into()));
                    }
                }
            }
        }
    }
    let encoded = envelope.and_then(|value| value.strip_prefix("ZWOSKEY"))
        .filter(|value| !value.is_empty() && value.len() <= 256 * 1024)
        .ok_or_else(|| AppError::Conflict("Zoom.us.ini has no bounded ZWOSKEY envelope".into()))?;
    use base64::Engine as _;
    let blob = base64::engine::general_purpose::STANDARD.decode(encoded)
        .map_err(|_| AppError::Conflict("Zoom.us.ini has invalid key encoding".into()))?;
    let metadata = parse_classic_dpapi_blob_metadata(&blob)
        .map_err(|_| AppError::Conflict("Zoom.us.ini DPAPI envelope is invalid".into()))?;
    if !normalize_guid_component(&metadata.masterkey_guid) {
        return Err(AppError::Conflict("Zoom.us.ini references an invalid DPAPI masterkey".into()));
    }
    Ok(metadata.masterkey_guid)
}

fn windows_wifi_recovery_technique(id: &str) -> bool {
    id == "org.martyrdom.windows.wifi-recovery"
}

fn windows_wireguard_recovery_technique(id: &str) -> bool {
    id == "org.martyrdom.windows.wireguard-recovery"
}

fn windows_install_prefix_components(path: &Path) -> Vec<String> {
    let parts = path
        .iter()
        .filter_map(|c| c.to_str())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    if let Some(pos) = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Users"))
    {
        return parts[..pos].iter().map(|s| (*s).to_owned()).collect();
    }
    Vec::new()
}

fn find_directory_system_protect_masterkey(
    root: &EvidenceRoot,
    root_prefix: &[String],
    guid: &str,
    required: bool,
    label: &str,
) -> AppResult<Option<(String, PathBuf, EvidenceFile)>> {
    let mut current = None;
    let mut actual = PathBuf::new();
    for component in root_prefix.iter().map(String::as_str).chain([
        "Windows",
        "System32",
        "Microsoft",
        "Protect",
        "S-1-5-18",
    ]) {
        let Some((name, dir)) = unique_evidence_dir(root, current.as_ref(), component, false)?
        else {
            if required {
                return Err(AppError::Conflict(format!(
                    "{label} is missing its LocalSystem Protect directory"
                )));
            }
            return Ok(None);
        };
        actual.push(name);
        current = Some(dir);
    }
    let sys_dir = current.as_ref().expect("nonempty S-1-5-18 path");
    let mut matches = Vec::new();
    if let Some((name, file)) = unique_evidence_file(root, Some(sys_dir), guid, false)? {
        matches.push((name.to_string_lossy().into_owned(), actual.join(&name), file));
    }
    if let Some((user_name, user_dir)) = unique_evidence_dir(root, Some(sys_dir), "User", false)?
        && let Some((name, file)) = unique_evidence_file(root, Some(&user_dir), guid, false)?
    {
        matches.push((
            name.to_string_lossy().into_owned(),
            actual.join(&user_name).join(&name),
            file,
        ));
    }
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "{label} requires a unique referenced S-1-5-18 DPAPI master key"
        )));
    }
    if matches.is_empty() && required {
        return Err(AppError::Conflict(format!(
            "{label} is missing its referenced S-1-5-18 DPAPI master key"
        )));
    }
    if let Some((_, _, file)) = matches.first()
        && file.len() > 1024 * 1024
    {
        return Err(AppError::PayloadTooLarge(format!(
            "{label} DPAPI master key exceeds the 1 MiB staging limit"
        )));
    }
    Ok(matches.pop())
}

fn wireguard_directory_context(primary: &Path) -> AppResult<(Option<Vec<String>>, Option<String>)> {
    let source = primary.to_string_lossy().replace('\\', "/");
    let trimmed = source.trim_start_matches('/');
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|p| *p == "." || *p == "..") {
        return Err(AppError::Conflict(
            "Windows WireGuard source path is invalid".into(),
        ));
    }
    let filename = *parts.last().unwrap();
    if !filename.to_ascii_lowercase().ends_with(".conf.dpapi") {
        return Err(AppError::Conflict(
            "Windows WireGuard input must end with .conf.dpapi".into(),
        ));
    }
    let parent_parts = &parts[..parts.len() - 1];
    let parent_lower = parent_parts
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("/");
    for marker in [
        "program files/wireguard/data/configurations",
        "program files (x86)/wireguard/data/configurations",
        "programdata/wireguard/data/configurations",
    ] {
        if parent_lower == marker {
            return Ok((Some(Vec::new()), None));
        }
        let slashed = format!("/{marker}");
        if let Some(pos) = parent_lower.strip_suffix(&slashed).map(|head| head.len()) {
            let prefix_len = parent_lower[..pos]
                .split('/')
                .filter(|p| !p.is_empty())
                .count();
            return Ok((
                Some(parent_parts[..prefix_len].iter().map(|s| (*s).to_owned()).collect()),
                None,
            ));
        }
    }
    let user_suffix = "/appdata/local/wireguard/data/configurations";
    if let Some(before) = parent_lower.strip_suffix(user_suffix) {
        let before_parts: Vec<&str> = before.split('/').filter(|p| !p.is_empty()).collect();
        if before_parts.len() >= 2
            && before_parts[before_parts.len() - 2].eq_ignore_ascii_case("users")
        {
            let prefix_len = before_parts.len() - 2;
            let user = parent_parts[before_parts.len() - 1].to_owned();
            return Ok((
                Some(parent_parts[..prefix_len].iter().map(|s| (*s).to_owned()).collect()),
                Some(user),
            ));
        }
    }
    if parts.len() <= 2 {
        return Ok((None, None));
    }
    Err(AppError::Conflict(
        "Windows WireGuard configuration is outside a supported WireGuard directory".into(),
    ))
}

fn dropbox_source_user_context(primary: &Path) -> Option<(Vec<String>, String)> {
    let parts = primary
        .iter()
        .filter_map(|c| c.to_str())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let pos = parts.iter().position(|p| p.eq_ignore_ascii_case("Users"))?;
    let user = *parts.get(pos + 1)?;
    if user.is_empty() || user == "." || user == ".." || user.chars().any(char::is_control) {
        return None;
    }
    Some((
        parts[..pos].iter().map(|s| (*s).to_owned()).collect(),
        user.to_owned(),
    ))
}

fn is_dropbox_ks_basename(name: &str) -> bool {
    name.eq_ignore_ascii_case("ks")
        || name.eq_ignore_ascii_case("ks_client")
        || name.eq_ignore_ascii_case("ks.bin")
        || name.eq_ignore_ascii_case("dropbox_ks.bin")
        || name.eq_ignore_ascii_case("client")
}

fn decode_hex_bytes(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

fn dropbox_ks_envelope_guid(bytes: &[u8]) -> AppResult<String> {
    const DPAPI_BLOB_HEADER: [u8; 20] = [
        0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00,
        0xC0, 0x4F, 0xC2, 0x97, 0xEB,
    ];
    if bytes.len() < DPAPI_BLOB_HEADER.len() || bytes.len() > 64 * 1024 {
        return Err(AppError::Conflict(
            "Dropbox ks keystore blob size is invalid".into(),
        ));
    }
    let dpapi_blob = if matches!(bytes[0], 0x0A | 0x0B) {
        if bytes.len() >= 5 + DPAPI_BLOB_HEADER.len()
            && 5usize
                .checked_add(u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize)
                == Some(bytes.len())
            && bytes[5..].starts_with(&DPAPI_BLOB_HEADER)
        {
            &bytes[5..]
        } else if bytes.len() >= 1 + DPAPI_BLOB_HEADER.len()
            && bytes[1..].starts_with(&DPAPI_BLOB_HEADER)
        {
            &bytes[1..]
        } else {
            return Err(AppError::Conflict(
                "Dropbox ks keystore blob layout is unsupported".into(),
            ));
        }
    } else if bytes.starts_with(&DPAPI_BLOB_HEADER) {
        bytes
    } else {
        return Err(AppError::Conflict(
            "Dropbox ks keystore blob is not a classic DPAPI envelope".into(),
        ));
    };
    let metadata = parse_classic_dpapi_blob_metadata(dpapi_blob).map_err(|_| {
        AppError::Conflict("Dropbox ks keystore DPAPI envelope is invalid".into())
    })?;
    if !normalize_guid_component(&metadata.masterkey_guid) {
        return Err(AppError::Conflict(
            "Dropbox ks keystore references an invalid DPAPI masterkey".into(),
        ));
    }
    Ok(metadata.masterkey_guid)
}

fn windows_credential_recovery_technique(id: &str) -> bool {
    id == "org.martyrdom.windows.credential-recovery"
}

fn linux_keyring_roots_for_profile(path: &Path) -> AppResult<[PathBuf; 4]> {
    let source = path.to_string_lossy().replace('\\', "/");
    let parts = source
        .split('/')
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    let home = parts
        .iter()
        .position(|part| *part == "home")
        .filter(|index| *index == 0)
        .ok_or_else(|| {
            AppError::Conflict(
                "Linux keyring recovery requires a canonical /home/<user> profile path".into(),
            )
        })?;
    let user = parts
        .get(home + 1)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AppError::Conflict("Linux keyring recovery source has no home user".into())
        })?;
    if user.chars().any(char::is_control) || *user == "." || *user == ".." {
        return Err(AppError::Conflict(
            "Linux keyring recovery source user is unsafe".into(),
        ));
    }
    Ok([
        PathBuf::from(format!("home/{user}/.local/share/keyrings")),
        PathBuf::from(format!("home/{user}/.local/share/kwalletd")),
        PathBuf::from(format!("home/{user}/.kde/share/apps/kwallet")),
        PathBuf::from(format!("home/{user}/.kde4/share/apps/kwalletd")),
    ])
}

struct WindowsCredentialStagingContext {
    protect_root: PathBuf,
    fixed_sid: Option<String>,
    vault_directory: Option<PathBuf>,
}

fn normalize_guid_component(value: &str) -> bool {
    let value = value.trim_matches(|character| character == '{' || character == '}');
    let groups = value.split('-').collect::<Vec<_>>();
    groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn windows_credential_staging_context(path: &Path) -> AppResult<WindowsCredentialStagingContext> {
    let source = path.to_string_lossy().replace('\\', "/");
    let parts = source
        .split('/')
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    if parts
        .iter()
        .any(|value| *value == ".." || value.chars().any(char::is_control))
    {
        return Err(AppError::Conflict(
            "Credential Manager source path is unsafe".into(),
        ));
    }
    let lower = source.to_ascii_lowercase();
    if let Some(users) = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Users"))
    {
        let user = parts
            .get(users + 1)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                AppError::Conflict("Credential Manager source has no user profile name".into())
            })?;
        let credentials = (lower.contains("/appdata/local/microsoft/credentials/")
            || lower.contains("/appdata/roaming/microsoft/credentials/"))
            && parts
                .get(parts.len().saturating_sub(2))
                .is_some_and(|value| value.eq_ignore_ascii_case("Credentials"));
        let vault = parts.len() >= 3
            && parts
                .last()
                .is_some_and(|value| value.eq_ignore_ascii_case("Policy.vpol"))
            && parts[parts.len() - 3].eq_ignore_ascii_case("Vault")
            && normalize_guid_component(parts[parts.len() - 2]);
        if !credentials && !vault {
            return Err(AppError::Conflict(
                "Credential recovery source is outside a supported Credentials or Vault directory"
                    .into(),
            ));
        }
        return Ok(WindowsCredentialStagingContext {
            protect_root: PathBuf::from(format!("Users/{user}/AppData/Roaming/Microsoft/Protect")),
            fixed_sid: None,
            vault_directory: vault.then(|| PathBuf::from(parts[..parts.len() - 1].join("/"))),
        });
    }
    let normalized = format!("/{lower}");
    if normalized.contains("/windows/system32/config/systemprofile/")
        && normalized.contains("/appdata/local/microsoft/credentials/")
        && parts
            .get(parts.len().saturating_sub(2))
            .is_some_and(|value| value.eq_ignore_ascii_case("Credentials"))
    {
        return Ok(WindowsCredentialStagingContext {
            protect_root: PathBuf::from("Windows/System32/Microsoft/Protect"),
            fixed_sid: Some("S-1-5-18".into()),
            vault_directory: None,
        });
    }
    Err(AppError::Conflict(
        "Credential Manager source has no supported principal context".into(),
    ))
}

fn skip_ordinary_companions(id: &str) -> bool {
    materialization_prefix_bytes(id).is_some()
        || chat_metadata_technique(id)
        || windows_account_secret_technique(id)
        || windows_wifi_recovery_technique(id)
        || windows_wireguard_recovery_technique(id)
        || windows_credential_recovery_technique(id)
        || keepass_recovery_technique(id)
        || electron_secret_technique(id)
        || zoom_native_db_technique(id)
        || dropbox_dbx_recovery_technique(id)
        || telegram_tdata_recovery_technique(id)
        || whatsapp_crypt_recovery_technique(id)
        || matches!(
            id,
            "org.martyrdom.hash.lookup"
                | "org.martyrdom.extension.mismatch"
                | "org.martyrdom.keyword.search"
                | "org.martyrdom.interesting.files"
                | "org.martyrdom.encryption.detection"
                | "org.martyrdom.picture.analyzer"
                | "org.martyrdom.image.perceptual"
                | "org.martyrdom.document.metadata"
                | "org.martyrdom.windows.prefetch"
                | "org.martyrdom.windows.mft"
                | "org.martyrdom.windows.event-logs"
                | "org.martyrdom.windows.logfile"
                | "org.martyrdom.pdf.revisions"
                | "org.martyrdom.yara.analyzer"
                | "org.martyrdom.malware.scanner"
                | "org.martyrdom.steganography"
                | "org.martyrdom.remote.mremoteng-recovery"
                | "org.martyrdom.cloud.rclone-recovery"
        )
}

fn worker_batch_limits(id: &str, _image: bool, inputs: usize, bytes: u64) -> (usize, u64) {
    if chat_metadata_technique(id) {
        (inputs.min(16), bytes.min(32 * 1024 * 1024))
    } else if materialization_prefix_bytes(id).is_some() {
        (inputs.min(execution_batch_input_cap(id)), bytes)
    } else {
        (inputs, bytes)
    }
}

#[cfg(test)]
mod zoom_native_staging_tests {
    use super::*;
    use crate::AppState;
    use tempfile::tempdir;

    // Synthetic DPAPI envelope independently checked by the shared DPAPI
    // module's known-answer fixtures. The test does not assert Zoom cipher parity.
    const ENVELOPE: &str = "RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6wEAAAAz8Z9e40C+SoouK05ivQzGAAAAAAIAAAAAABBmAAAAAQAAIAAAAAARIjNEVWZ3iJmqu8zd7v8AESIzRFVmd4iZqrvM3e7/AAAAAA6AAAAAAgAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAA+t/5261X1EPXoNd8+fv91ognzpGyym/1M78vdGfOMphl2Zzre4QfJx4U0fUIzjosQAAAAP5yd3Yln699MQCEn7TqSfxp/Ba+vR7Ji1pSJ7TPr7zimD/5Slev0vK6H5r6Mq46ohSMEPLzAWzKvD5xxvJt1sA=";
    const GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
    const PRIMARY: &str = "Users/alice/AppData/Roaming/Zoom/data/zoomus.enc.db";
    fn ini() -> String {
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::STANDARD.decode(ENVELOPE).unwrap();
        format!("[ZoomChat]\nwin_osencrypt_key=ZWOSKEY{}\n", base64::engine::general_purpose::STANDARD.encode(decoded.strip_prefix(b"DPAPI").unwrap()))
    }

    #[test]
    fn zoom_native_profile_and_envelope_are_exact() {
        assert_eq!(zoom_native_source_context(Path::new(PRIMARY)).unwrap().0, "alice");
        for bad in [
            "Users/alice/AppData/Roaming/Zoom/data/chat.encks.db",
            "Users/alice/AppData/Roaming/Zoom/data/account/zoomus.enc.db",
            "Users/alice/AppData/Roaming/Discord/data/zoomus.enc.db",
            "Users/../AppData/Roaming/Zoom/data/zoomus.enc.db",
            "Users/alice\\bob/AppData/Roaming/Zoom/data/zoomus.enc.db",
            "Users//alice/AppData/Roaming/Zoom/data/zoomus.enc.db",
        ] {
            assert!(zoom_native_source_context(Path::new(bad)).is_err(), "{bad}");
        }
        assert_eq!(zoom_native_envelope_guid(ini().as_bytes()).unwrap(), GUID);
        for bad in [
            "[ZoomChat]\nwin_osencrypt_key=ZWOSKEYbroken\n",
            "[other]\nwin_osencrypt_key=ZWOSKEYbroken\n",
            "[ZoomChat]\nwin_osencrypt_key=ZWOSKEYbroken\nwin_osencrypt_key=ZWOSKEYbroken\n",
        ] {
            assert!(zoom_native_envelope_guid(bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn zoom_native_directory_group_is_same_user_bounded_and_atomic() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let data = evidence.join("Users/alice/AppData/Roaming/Zoom/data");
        let protect = evidence.join("Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&protect).unwrap();
        fs::write(data.join("Zoom.us.ini"), ini()).unwrap();
        fs::write(data.join("zoomus.enc.db"), b"ciphertext").unwrap();
        fs::write(data.join("zoomus.enc.db-wal"), b"wal").unwrap();
        fs::write(protect.join(GUID), b"masterkey").unwrap();
        let foreign = evidence.join("Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001");
        fs::create_dir_all(&foreign).unwrap();
        fs::write(foreign.join(GUID), b"foreign").unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let mut bytes = 10;
        let (files, paths) = state.ingest.stage_directory_zoom_native_companions(
            &root, Path::new(PRIMARY), &stage, &mut bytes, 1024 * 1024, true, false,
        ).unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(bytes, 10 + ini().len() as u64 + 3 + 9);
        assert_eq!(paths[GUID], json!(format!("Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/{GUID}")));
        assert_eq!(fs::read(stage.join(GUID)).unwrap(), b"masterkey");
        fs::write(data.join("zoomus.enc.db-shm"), b"shm").unwrap();
        fs::remove_file(data.join("zoomus.enc.db-wal")).unwrap();
        let rejected = temp.path().join("rejected");
        fs::create_dir_all(&rejected).unwrap();
        let mut rejected_bytes = 10;
        assert!(state.ingest.stage_directory_zoom_native_companions(
            &root, Path::new(PRIMARY), &rejected, &mut rejected_bytes, 1024 * 1024, false, false,
        ).is_err());
        assert_eq!(rejected_bytes, 10);
        assert_eq!(fs::read_dir(&rejected).unwrap().count(), 0);
    }

    #[test]
    fn zoom_direct_key_can_stage_partial_image_without_ini_but_never_ignores_present_malformed_ini() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let data = evidence.join("Users/alice/AppData/Roaming/Zoom/data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("zoomus.enc.db"), b"encrypted sample").unwrap();
        let stage = temp.path().join("direct-stage");
        fs::create_dir(&stage).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let mut bytes = 10;
        let (files, paths) = state.ingest.stage_directory_zoom_native_companions(
            &root, Path::new(PRIMARY), &stage, &mut bytes, 1024 * 1024, false, true,
        ).unwrap();
        assert!(files.is_empty());
        assert!(paths.is_empty());
        assert_eq!(bytes, 10);
        assert!(state.ingest.stage_directory_zoom_native_companions(
            &root, Path::new(PRIMARY), &stage, &mut bytes, 1024 * 1024, false, false,
        ).is_err());
        fs::write(data.join("Zoom.us.ini"), b"[ZoomChat]\nwin_osencrypt_key=broken\n").unwrap();
        assert!(state.ingest.stage_directory_zoom_native_companions(
            &root, Path::new(PRIMARY), &stage, &mut bytes, 1024 * 1024, false, true,
        ).is_err());
        assert!(fs::read_dir(&stage).unwrap().next().is_none());
    }

    #[test]
    fn zoom_image_catalog_member_requires_exact_allocated_parent_and_unique_name() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(
            "CREATE TABLE tsk_files (obj_id INTEGER, fs_obj_id INTEGER, parent_path TEXT, name TEXT, size INTEGER, type INTEGER, meta_type INTEGER, dir_type INTEGER, dir_flags INTEGER, meta_flags INTEGER);",
        ).unwrap();
        let parent = "/Users/alice/AppData/Roaming/Zoom/data/";
        let insert = |id: i64, parent: &str, name: &str, flags: i64| {
            connection.execute(
                "INSERT INTO tsk_files VALUES (?1,7,?2,?3,4,0,1,1,?4,0)",
                rusqlite::params![id, parent, name, flags],
            ).unwrap();
        };
        insert(1, parent, "Zoom.us.ini", 0);
        insert(2, "/Users/bob/AppData/Roaming/Zoom/data/", "Zoom.us.ini", 0);
        insert(3, parent, "zoomus.enc.db-wal", 2);
        let ini = zoom_image_unique_member(&connection, "source", 7, parent, "Zoom.us.ini", true).unwrap().unwrap();
        assert_eq!(ini.file_id, "source:tsk:1");
        assert_eq!(ini.source_path, "Users/alice/AppData/Roaming/Zoom/data/Zoom.us.ini");
        assert!(zoom_image_unique_member(&connection, "source", 7, parent, "zoomus.enc.db-wal", false).unwrap().is_none());
        insert(4, parent, "ZOOM.US.INI", 0);
        assert!(zoom_image_unique_member(&connection, "source", 7, parent, "Zoom.us.ini", true).is_err());
    }
}

#[cfg(test)]
mod windows_credential_staging_tests {
    use super::*;

    #[test]
    fn windows_profile_context_accepts_only_rooted_users_tree() {
        assert_eq!(
            windows_profile_user(Path::new(
                "Users/Alice/AppData/Local/Google/Chrome/User Data/Default/Login Data"
            ))
            .unwrap(),
            "Alice"
        );
        assert!(
            windows_profile_user(Path::new(
                "mnt/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/Login Data"
            ))
            .is_err()
        );
        assert!(windows_profile_user(Path::new("Users/../Login Data")).is_err());
    }

    #[test]
    fn linux_keyring_context_is_exactly_same_home_user() {
        assert_eq!(
            linux_keyring_roots_for_profile(Path::new(
                "home/alice/.config/google-chrome/Default/Cookies"
            ))
            .unwrap(),
            [
                PathBuf::from("home/alice/.local/share/keyrings"),
                PathBuf::from("home/alice/.local/share/kwalletd"),
                PathBuf::from("home/alice/.kde/share/apps/kwallet"),
                PathBuf::from("home/alice/.kde4/share/apps/kwalletd"),
            ]
        );
        assert!(
            linux_keyring_roots_for_profile(Path::new("Users/alice/.config/Slack/Login Data"))
                .is_err()
        );
        assert!(
            linux_keyring_roots_for_profile(Path::new("mnt/home/alice/.config/Slack/Login Data"))
                .is_err()
        );
        assert!(
            linux_keyring_roots_for_profile(Path::new("home/../.config/Slack/Login Data")).is_err()
        );
    }

    #[test]
    fn user_credential_context_selects_same_profile_protect_tree() {
        let context = windows_credential_staging_context(Path::new(
            "Users/Alice/AppData/Local/Microsoft/Credentials/ABCDEF",
        ))
        .unwrap();
        assert_eq!(
            context.protect_root,
            PathBuf::from("Users/Alice/AppData/Roaming/Microsoft/Protect")
        );
        assert!(context.fixed_sid.is_none());
        assert!(context.vault_directory.is_none());
    }

    #[test]
    fn system_credential_context_is_fixed_to_local_system() {
        let context = windows_credential_staging_context(Path::new(
            "Windows/System32/config/systemprofile/AppData/Local/Microsoft/Credentials/ABCDEF",
        ))
        .unwrap();
        assert_eq!(
            context.protect_root,
            PathBuf::from("Windows/System32/Microsoft/Protect")
        );
        assert_eq!(context.fixed_sid.as_deref(), Some("S-1-5-18"));
        assert!(context.vault_directory.is_none());
    }

    #[test]
    fn vault_policy_context_selects_same_user_and_exact_guid_directory() {
        let context = windows_credential_staging_context(Path::new(
            "Users/Alice/AppData/Local/Microsoft/Vault/01234567-89ab-cdef-0123-456789abcdef/Policy.vpol",
        )).unwrap();
        assert_eq!(
            context.protect_root,
            PathBuf::from("Users/Alice/AppData/Roaming/Microsoft/Protect")
        );
        assert_eq!(
            context.vault_directory,
            Some(PathBuf::from(
                "Users/Alice/AppData/Local/Microsoft/Vault/01234567-89ab-cdef-0123-456789abcdef"
            ))
        );
        assert!(
            windows_credential_staging_context(Path::new(
                "Users/Alice/AppData/Local/Microsoft/Vault/not-a-guid/Policy.vpol",
            ))
            .is_err()
        );
    }

    #[test]
    fn unsupported_or_nested_credential_paths_fail_closed() {
        assert!(
            windows_credential_staging_context(Path::new(
                "Users/Alice/AppData/Local/Microsoft/Vault/ABCDEF",
            ))
            .is_err()
        );
        assert!(
            windows_credential_staging_context(Path::new(
                "Users/Alice/AppData/Local/Microsoft/Credentials/nested/ABCDEF",
            ))
            .is_err()
        );
        assert!(
            windows_credential_staging_context(Path::new(
                "Users/Alice/../Bob/AppData/Local/Microsoft/Credentials/ABCDEF",
            ))
            .is_err()
        );
    }

    #[test]
    fn credential_recovery_skips_heuristic_sqlite_companions() {
        assert!(skip_ordinary_companions(
            "org.martyrdom.windows.credential-recovery"
        ));
        assert!(skip_ordinary_companions(
            "org.martyrdom.password.keepass-recovery"
        ));
    }
}

#[cfg(test)]
mod performance_policy_tests {
    use super::*;

    fn candidate(index: usize, size: u64) -> TechniqueCandidate {
        TechniqueCandidate {
            file_id: format!("file-{index}"),
            relative_path: PathBuf::from(format!("file-{index}")),
            size,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        }
    }

    #[test]
    fn exact_chat_budgets_partition_every_input_without_companions() {
        for id in [
            "org.martyrdom.chat.slack",
            "org.martyrdom.chat.signal",
            "org.martyrdom.chat.telegram",
            "org.martyrdom.chat.discord",
            "org.martyrdom.chat.teams",
        ] {
            assert!(skip_ordinary_companions(id));
            for image in [false, true] {
                let (inputs, bytes) =
                    worker_batch_limits(id, image, 10_000, 8 * 1024 * 1024 * 1024);
                assert_eq!((inputs, bytes), (16, 32 * 1024 * 1024));
                let (batches, oversized) = partition_candidates(
                    (0..17).map(|index| candidate(index, 1)).collect(),
                    inputs,
                    bytes,
                );
                assert_eq!(oversized, 0);
                assert_eq!(
                    batches.iter().map(Vec::len).collect::<Vec<_>>(),
                    vec![16, 1]
                );
                let (batches, oversized) = partition_candidates(
                    (0..3)
                        .map(|index| candidate(index, 20 * 1024 * 1024))
                        .collect(),
                    inputs,
                    bytes,
                );
                assert_eq!(oversized, 0);
                assert_eq!(
                    batches.iter().map(Vec::len).collect::<Vec<_>>(),
                    vec![1, 1, 1]
                );
            }
        }
        assert_eq!(
            worker_batch_limits("org.martyrdom.chat.custom", true, 10_000, 99),
            (10_000, 99)
        );
        assert!(!skip_ordinary_companions("org.martyrdom.chat.custom"));
    }

    #[test]
    fn pending_selection_retries_unstaged_ids_without_duplicate_totals_or_queued_children() {
        let mut state = FileTechniqueContinuation::default();
        let mut original = vec![candidate(0, 1), candidate(1, 1), candidate(1, 1)];
        let mut queued = HashSet::new();
        state.retain_pending(&mut original, &mut queued);
        assert_eq!(original.len(), 2);
        assert_eq!(state.matched_inputs, 2);
        assert_eq!(state.omitted_inputs(), 2);
        state.completed_inputs.insert("file-0".into());
        let mut children = vec![candidate(1, 1), candidate(2, 1), candidate(2, 1)];
        state.retain_pending(&mut children, &mut queued);
        assert_eq!(
            children
                .iter()
                .map(|candidate| candidate.file_id.as_str())
                .collect::<Vec<_>>(),
            vec!["file-2"]
        );
        assert_eq!(state.matched_inputs, 3);
        assert_eq!(state.omitted_inputs(), 2);
        let mut refreshed = vec![
            candidate(0, 1),
            candidate(1, 1),
            candidate(2, 1),
            candidate(2, 1),
        ];
        state.retain_pending(&mut refreshed, &mut HashSet::new());
        assert_eq!(
            refreshed
                .iter()
                .map(|candidate| candidate.file_id.as_str())
                .collect::<Vec<_>>(),
            vec!["file-1", "file-2"]
        );
        assert_eq!(state.matched_inputs, 3);
        state
            .completed_inputs
            .extend(refreshed.into_iter().map(|candidate| candidate.file_id));
        assert_eq!(state.omitted_inputs(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directory_prefix_rejects_geometry_changes_after_the_capability_was_opened() {
        for changed_size in [64, 256] {
            let temp = tempfile::tempdir().unwrap();
            let evidence = temp.path().join("evidence");
            fs::create_dir(&evidence).unwrap();
            let original = evidence.join("source.bin");
            fs::write(&original, vec![0x5a; 128]).unwrap();
            let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
            let pinned = root.open_file("source.bin").unwrap();
            assert_eq!(pinned.len(), 128);
            OpenOptions::new()
                .write(true)
                .open(&original)
                .unwrap()
                .set_len(changed_size)
                .unwrap();
            assert_eq!(pinned.len(), 128, "open-time geometry remains cached");
            assert!(
                changed_size >= 8,
                "a prefix-only read would otherwise still fit"
            );
            let destination = temp.path().join("prefix.bin");
            let error =
                copy_staging_evidence_prefix(&root, &pinned, 128, 8, &destination).unwrap_err();
            assert!(matches!(error, AppError::Conflict(_)), "{error}");
            assert!(
                !destination.exists(),
                "changed geometry must not publish a prefix"
            );
            assert_eq!(fs::metadata(&original).unwrap().len(), changed_size);

            let foreign = temp.path().join("foreign.bin");
            fs::write(&foreign, b"foreign target must survive").unwrap();
            assert!(copy_staging_evidence_prefix(&root, &pinned, 128, 8, &foreign).is_err());
            assert_eq!(fs::read(&foreign).unwrap(), b"foreign target must survive");
            root.verify_root().unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directory_prefix_never_overwrites_or_removes_existing_or_symlink_targets() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir(&evidence).unwrap();
        fs::write(evidence.join("source.bin"), vec![0x5a; 128]).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let pinned = root.open_file("source.bin").unwrap();
        let foreign = temp.path().join("foreign.bin");
        fs::write(&foreign, b"foreign target must survive").unwrap();
        assert!(copy_staging_evidence_prefix(&root, &pinned, 128, 8, &foreign).is_err());
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign target must survive");
        let alias = temp.path().join("prefix-link.bin");
        std::os::unix::fs::symlink(&foreign, &alias).unwrap();
        assert!(copy_staging_evidence_prefix(&root, &pinned, 128, 8, &alias).is_err());
        assert!(
            fs::symlink_metadata(&alias)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign target must survive");
        let destination = temp.path().join("valid-prefix.bin");
        copy_staging_evidence_prefix(&root, &pinned, 128, 8, &destination).unwrap();
        assert_eq!(fs::read(destination).unwrap(), vec![0x5a; 8]);
        root.verify_root().unwrap();
    }

    #[test]
    fn prefix_partition_accounts_materialized_bytes_not_logical_size() {
        for (id, prefix) in [
            ("org.martyrdom.file.type", FILE_TYPE_PREFIX_BYTES),
            ("org.martyrdom.password.vault-inventory", 64 * 1024),
        ] {
            assert_eq!(materialization_prefix_bytes(id), Some(prefix));
            assert_eq!(
                worker_batch_limits(id, false, 10_000, prefix),
                (256, prefix)
            );
            let (inputs, bytes) = worker_batch_limits(id, true, 10_000, prefix);
            assert_eq!(inputs, 256);
            let (batches, oversized) = partition_candidates_by_size(
                vec![
                    candidate(0, 8 * 1024 * 1024 * 1024),
                    candidate(1, 8 * 1024 * 1024 * 1024),
                ],
                inputs,
                bytes,
                |candidate| candidate.size.min(prefix),
            );
            assert_eq!(oversized, 0);
            assert_eq!(batches.iter().map(Vec::len).collect::<Vec<_>>(), vec![1, 1]);
            assert_eq!(batches[0][0].size, 8 * 1024 * 1024 * 1024);
        }
        assert_eq!(
            materialization_prefix_bytes("org.martyrdom.test.header"),
            None
        );
    }
}

fn technique_supports_derived_files(id: &str) -> bool {
    matches!(
        id,
        "org.martyrdom.embedded.extraction"
            | "org.martyrdom.photorec.carver"
            | "org.martyrdom.filesystem.deleted-recovery"
            | "org.martyrdom.ntfs.resident-recovery"
            | "org.martyrdom.crypto.aes-recovery"
            | "org.martyrdom.chat.electron-secrets"
            | "org.martyrdom.chat.zoom-native-db"
            | "org.martyrdom.chat.whatsapp-crypt-recovery"
            | "org.martyrdom.cloud.dropbox-dbx-recovery"
            | "org.martyrdom.android.adb-backup-recovery"
            | "org.martyrdom.ios.backup-recovery"
            | "org.martyrdom.windows.efs-recovery"
    )
}

fn prepare_controlled_output_root(path: &Path) -> AppResult<()> {
    if path.exists() {
        return Err(AppError::Conflict(format!(
            "controlled output root '{}' already exists",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| AppError::Internal("controlled output root has no parent".into()))?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        return Err(AppError::Conflict(
            "controlled output parent is not a real directory".into(),
        ));
    }
    create_private_directory(path)
}

fn create_private_directory(path: &Path) -> AppResult<()> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(AppError::Conflict(format!(
                "'{}' is not a real directory",
                path.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn validate_derived_file_frame(
    frame: &serde_json::Value,
    inputs: &HashMap<String, StagedInput>,
    output_root: &Path,
    technique: &ScheduledTechnique,
    claims: &DerivedClaims,
    config: &Config,
) -> AppResult<PendingDerivedFile> {
    if claims.files.len() >= config.max_derived_files {
        return Err(AppError::BadRequest(format!(
            "worker exceeded the {} derived-file limit",
            config.max_derived_files
        )));
    }
    let input_id = bounded_frame_string(frame, "input_id", 512)?;
    let input = inputs.get(input_id).ok_or_else(|| {
        AppError::BadRequest(format!(
            "derived_file references unknown input '{input_id}'"
        ))
    })?;
    if input.derivation_depth >= config.max_derived_depth {
        return Err(AppError::BadRequest(format!(
            "input '{}' is already at maximum derivation depth {}",
            input.input_id, config.max_derived_depth
        )));
    }
    let claimed = PathBuf::from(bounded_frame_string(frame, "path", 8_192)?);
    if !claimed.is_absolute() {
        return Err(AppError::BadRequest(
            "derived_file path must be absolute".into(),
        ));
    }
    let raw_relative = claimed.strip_prefix(output_root).map_err(|_| {
        AppError::BadRequest("derived_file path is outside its controlled output root".into())
    })?;
    validate_safe_relative_path(raw_relative, "derived_file path")?;
    let metadata = fs::symlink_metadata(&claimed).map_err(|error| {
        AppError::BadRequest(format!("derived_file path is unavailable: {error}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AppError::BadRequest(
            "derived_file path must be a regular non-symlink file".into(),
        ));
    }
    reject_symlink_components(output_root, raw_relative)?;
    let canonical = claimed.canonicalize()?;
    if !canonical.starts_with(output_root) || canonical == output_root {
        return Err(AppError::BadRequest(
            "derived_file canonical path escaped its controlled root".into(),
        ));
    }
    if claims.paths.contains(&canonical) {
        return Err(AppError::BadRequest(
            "worker claimed the same derived path more than once".into(),
        ));
    }
    let relative_path = bounded_frame_string(frame, "relative_path", 4_096)?.to_owned();
    validate_safe_relative_path(Path::new(&relative_path), "relative_path")?;
    let name = bounded_frame_string(frame, "name", 255)?.to_owned();
    let _ = safe_basename(Path::new(&name))?;
    if name.contains(['/', '\\']) || name.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "derived_file name contains separators or control characters".into(),
        ));
    }
    let relationship = bounded_frame_string(frame, "relationship", 64)?.to_owned();
    let relationship_allowed = matches!(
        relationship.as_str(),
        "archive_member" | "carved_from_unallocated"
    ) || (relationship == "recovered_deleted_file"
        && technique.definition.manifest.id == "org.martyrdom.filesystem.deleted-recovery")
        || (relationship == "recovered_resident_file"
            && technique.definition.manifest.id == "org.martyrdom.ntfs.resident-recovery")
        || (relationship == "decrypted_copy"
            && matches!(
                technique.definition.manifest.id.as_str(),
                "org.martyrdom.crypto.aes-recovery"
                    | "org.martyrdom.chat.electron-secrets"
                    | "org.martyrdom.chat.zoom-native-db"
                    | "org.martyrdom.chat.whatsapp-crypt-recovery"
                    | "org.martyrdom.cloud.dropbox-dbx-recovery"
                    | "org.martyrdom.windows.efs-recovery"
            ))
        || (relationship == "android_backup_tar"
            && technique.definition.manifest.id == "org.martyrdom.android.adb-backup-recovery")
        || (relationship == "ios_logical_backup_tar"
            && technique.definition.manifest.id == "org.martyrdom.ios.backup-recovery");
    if !relationship_allowed {
        return Err(AppError::BadRequest(format!(
            "unsupported derived relationship '{relationship}' for technique '{}'",
            technique.definition.manifest.id
        )));
    }
    let size = frame
        .get("size")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| AppError::BadRequest("derived_file size must be a u64".into()))?;
    if metadata.len() != size {
        return Err(AppError::Conflict(
            "derived_file declared size does not match its file".into(),
        ));
    }
    let projected = claims
        .total_bytes
        .checked_add(size)
        .ok_or_else(|| AppError::BadRequest("derived byte total overflowed".into()))?;
    if projected > config.max_derived_bytes {
        return Err(AppError::BadRequest(format!(
            "worker exceeded the {}-byte derived output limit",
            config.max_derived_bytes
        )));
    }
    let sha256 = bounded_frame_string(frame, "sha256", 64)?.to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AppError::BadRequest(
            "derived_file sha256 must be 64 hexadecimal characters".into(),
        ));
    }
    verify_file_identity(&canonical, size, &sha256)?;
    if input.content_sha256.as_deref() == Some(&sha256)
        || input.ancestry_hashes.iter().any(|hash| hash == &sha256)
    {
        return Err(AppError::Conflict(
            "derived content repeats an ancestor hash and would create an extraction loop".into(),
        ));
    }
    let source_offset = optional_u64(frame, "source_offset")?;
    let source_length = optional_u64(frame, "source_length")?;
    if let (Some(offset), Some(length)) = (source_offset, source_length) {
        offset
            .checked_add(length)
            .ok_or_else(|| AppError::BadRequest("derived source range overflows u64".into()))?;
    }
    let identity = stable_derived_identity(&[
        &technique.run.id,
        &input.worker_run_id,
        &input.input_id,
        &relative_path,
        &sha256,
    ]);
    Ok(PendingDerivedFile {
        id: format!("relationship-{identity}"),
        child_file_id: format!("derived-{identity}"),
        input: input.clone(),
        claimed_path: canonical,
        relative_path,
        name,
        relationship,
        size,
        sha256,
        source_offset,
        source_length,
        metadata: json!({
            "parentContainer": frame.get("parent_container").cloned(),
            "sourceOffset": source_offset,
            "sourceLength": source_length,
        }),
    })
}

fn bounded_frame_string<'a>(
    frame: &'a serde_json::Value,
    field: &str,
    maximum: usize,
) -> AppResult<&'a str> {
    let value = frame
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AppError::BadRequest(format!("derived_file {field} must be a string")))?;
    if value.is_empty() || value.len() > maximum || value.chars().any(|ch| ch == '\0') {
        return Err(AppError::BadRequest(format!(
            "derived_file {field} is empty or exceeds its bound"
        )));
    }
    Ok(value)
}

fn optional_u64(frame: &serde_json::Value, field: &str) -> AppResult<Option<u64>> {
    match frame.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            AppError::BadRequest(format!("derived_file {field} must be a u64 or null"))
        }),
    }
}

fn validate_safe_relative_path(path: &Path, label: &str) -> AppResult<()> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(AppError::BadRequest(format!("{label} must be relative")));
    }
    let portable = path.as_os_str().to_string_lossy();
    if portable.split(['/', '\\']).any(|component| {
        component.is_empty()
            || component == "."
            || component == ".."
            || component.chars().any(char::is_control)
    }) {
        return Err(AppError::BadRequest(format!(
            "{label} contains traversal, empty, or control-bearing components"
        )));
    }
    for component in path.components() {
        match component {
            Component::Normal(value)
                if !value.is_empty() && !value.to_string_lossy().chars().any(char::is_control) => {}
            _ => {
                return Err(AppError::BadRequest(format!(
                    "{label} contains traversal or a non-normal component"
                )));
            }
        }
    }
    Ok(())
}

fn reject_symlink_components(root: &Path, relative: &Path) -> AppResult<()> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(value) = component else {
            return Err(AppError::BadRequest(
                "derived path contains a non-normal component".into(),
            ));
        };
        current.push(value);
        if fs::symlink_metadata(&current)?.file_type().is_symlink() {
            return Err(AppError::BadRequest(
                "derived path contains a symbolic link".into(),
            ));
        }
    }
    Ok(())
}

fn stable_derived_identity(parts: &[&str; 5]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    hex_digest(hasher.finalize().as_slice())
}

fn verify_file_identity(path: &Path, expected_size: u64, expected_sha256: &str) -> AppResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != expected_size {
        return Err(AppError::Conflict(
            "derived file changed before import".into(),
        ));
    }
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut read_total = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        read_total = read_total
            .checked_add(read as u64)
            .ok_or_else(|| AppError::Conflict("derived file length overflowed".into()))?;
        if read_total > expected_size {
            return Err(AppError::Conflict(
                "derived file grew while being verified".into(),
            ));
        }
        hasher.update(&buffer[..read]);
    }
    let actual = hex_digest(hasher.finalize().as_slice());
    if read_total != expected_size || actual != expected_sha256 {
        return Err(AppError::Conflict(
            "derived file SHA-256 or size does not match its frame".into(),
        ));
    }
    Ok(())
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn materialize_verified_derived(
    source: &Path,
    destination: &Path,
    size: u64,
    sha256: &str,
) -> AppResult<()> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != size {
        return Err(AppError::Conflict(
            "derived file changed before import".into(),
        ));
    }
    if destination.exists() {
        verify_file_identity(source, size, sha256)?;
        return verify_file_identity(destination, size, sha256);
    }
    let parent = destination
        .parent()
        .ok_or_else(|| AppError::Internal("derived destination has no parent".into()))?;
    create_private_directory(parent)?;
    let temporary = parent.join(format!(
        ".{}.partial-{}",
        destination
            .file_name()
            .map(|value| value.to_string_lossy())
            .unwrap_or_default(),
        Ulid::new()
    ));
    let result = (|| -> AppResult<()> {
        let mut input = fs::File::open(source)?;
        if input.metadata()?.len() != size {
            return Err(AppError::Conflict(
                "derived file changed before import".into(),
            ));
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        // Verify the exact bytes being copied rather than reading the source
        // once for verification and again for the copy. Retain the separate
        // post-sync and post-rename checks for durable backing-file integrity.
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        let mut copied = 0_u64;
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            copied = copied
                .checked_add(read as u64)
                .ok_or_else(|| AppError::Conflict("derived file length overflowed".into()))?;
            if copied > size {
                return Err(AppError::Conflict(
                    "derived file grew while being verified".into(),
                ));
            }
            hasher.update(&buffer[..read]);
            output.write_all(&buffer[..read])?;
        }
        if copied != size || hex_digest(hasher.finalize().as_slice()) != sha256 {
            return Err(AppError::Conflict(
                "derived file SHA-256 or size does not match its frame".into(),
            ));
        }
        output.sync_all()?;
        let temporary_meta = output.metadata()?;
        drop(output);
        set_read_only(&temporary)?;
        fs::rename(&temporary, destination)?;
        let destination_meta = fs::symlink_metadata(destination)?;
        if destination_meta.file_type().is_symlink()
            || !destination_meta.is_file()
            || destination_meta.len() != size
        {
            return Err(AppError::Conflict(
                "derived file changed after materialization".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if destination_meta.dev() != temporary_meta.dev()
                || destination_meta.ino() != temporary_meta.ino()
            {
                return Err(AppError::Conflict(
                    "derived file identity changed after rename".into(),
                ));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = temporary_meta;
            verify_file_identity(destination, size, sha256)
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn derived_store_root(data_dir: &Path, source: &DataSourceRecord) -> PathBuf {
    data_dir
        .join("cases")
        .join(&source.case_id)
        .join("sources")
        .join(&source.id)
        .join("derived")
}

fn validate_derived_destination(
    data_dir: &Path,
    source: &DataSourceRecord,
    path: &Path,
) -> AppResult<()> {
    let root = derived_store_root(data_dir, source);
    let relative = path
        .strip_prefix(&root)
        .map_err(|_| AppError::Conflict("derived destination escaped the source store".into()))?;
    validate_safe_relative_path(relative, "derived destination")?;
    Ok(())
}

fn validate_derived_content_path(
    data_dir: &Path,
    source: &DataSourceRecord,
    path: &Path,
) -> AppResult<(PathBuf, fs::Metadata)> {
    let root = derived_store_root(data_dir, source);
    let raw_relative = path
        .strip_prefix(&root)
        .map_err(|_| AppError::Conflict("derived backing path escaped the source store".into()))?;
    validate_safe_relative_path(raw_relative, "derived backing path")?;
    let root = root.canonicalize()?;
    reject_symlink_components(&root, raw_relative)?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AppError::Conflict(
            "derived backing path is not a regular file".into(),
        ));
    }
    let canonical = path.canonicalize()?;
    if !canonical.starts_with(&root) {
        return Err(AppError::Conflict(
            "derived backing path escaped after canonicalization".into(),
        ));
    }
    Ok((canonical, metadata))
}

fn stage_derived_prefix(
    data_dir: &Path,
    source: &DataSourceRecord,
    content_path: &Path,
    expected_logical_size: u64,
    prefix_length: u64,
    target: &Path,
) -> AppResult<()> {
    let (resolved, before) = validate_derived_content_path(data_dir, source, content_path)?;
    if before.len() != expected_logical_size
        || prefix_length > expected_logical_size
        || prefix_length > FILE_TYPE_PREFIX_BYTES
    {
        return Err(AppError::Conflict(
            "derived content size changed before prefix staging".into(),
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut input = options.open(resolved)?;
    let opened = input.metadata()?;
    if !opened.is_file() || opened.len() != expected_logical_size {
        return Err(AppError::Conflict(
            "derived content handle changed before prefix staging".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(AppError::Conflict(
                "derived content identity changed before prefix staging".into(),
            ));
        }
    }
    let mut bytes = Vec::with_capacity(prefix_length as usize);
    Read::by_ref(&mut input)
        .take(prefix_length)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != prefix_length || input.metadata()?.len() != expected_logical_size {
        return Err(AppError::Conflict(
            "derived prefix or logical size changed while staging".into(),
        ));
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut output = options.open(target)?;
    output.write_all(&bytes)?;
    output.flush()?;
    if output.metadata()?.len() != prefix_length {
        return Err(AppError::Conflict(
            "derived prefix output size mismatch".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn derived_file_record(
    source: &DataSourceRecord,
    parent_file_id: &str,
    child_file_id: &str,
    logical_path: &str,
    final_path: &Path,
    size: u64,
    depth: u32,
    sha256: &str,
    relationship: &str,
    ancestry_hashes: Vec<String>,
) -> FileRecord {
    let name = Path::new(logical_path)
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "derived.bin".into());
    let extension = Path::new(&name)
        .extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mime_type = if extension.is_empty() {
        "application/octet-stream".to_owned()
    } else {
        mime_guess::from_ext(&extension)
            .first_or_octet_stream()
            .essence_str()
            .to_owned()
    };
    FileRecord {
        id: child_file_id.into(),
        case_id: source.case_id.clone(),
        data_source_id: source.id.clone(),
        parent_id: Some(parent_file_id.into()),
        name,
        path: logical_path.into(),
        extension,
        mime_type: mime_type.clone(),
        acquisition_mime_type: mime_type,
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: Some(size),
        modified_at: None,
        created_at: None,
        accessed_at: None,
        hash: Some(sha256.into()),
        kind: "file".into(),
        allocation: "derived".into(),
        artifact_count: 0,
        tags: if matches!(
            relationship,
            "decrypted_copy" | "android_backup_tar" | "ios_logical_backup_tar"
        ) {
            vec![
                "Derived file".into(),
                "Decrypted".into(),
                "Restricted".into(),
            ]
        } else {
            vec!["Derived file".into()]
        },
        owner: None,
        permissions: None,
        preview_text: None,
        content_path: Some(final_path.to_string_lossy().into_owned()),
        derivation_depth: depth,
        content_sha256: Some(sha256.into()),
        ancestry_hashes,
    }
}

fn mime_for_candidate(candidate: &TechniqueCandidate) -> String {
    mime_guess::from_path(&candidate.relative_path)
        .first_or_octet_stream()
        .essence_str()
        .to_owned()
}

fn unallocated_parent_file_id(source_id: &str, range_id: &str) -> AppResult<String> {
    let remainder = range_id
        .strip_prefix("tsk-unallocated:")
        .ok_or_else(|| AppError::BadRequest("unallocated range ID has an invalid prefix".into()))?;
    let mut components = remainder.split(':');
    let object_id = components
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::BadRequest("unallocated range ID has no object ID".into()))?;
    let sequence = components
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::BadRequest("unallocated range ID has no sequence".into()))?;
    if components.next().is_some()
        || object_id.parse::<u64>().is_err()
        || sequence.parse::<u64>().is_err()
    {
        return Err(AppError::BadRequest(
            "unallocated range ID is not a canonical TSK layout identity".into(),
        ));
    }
    Ok(format!("{source_id}:tsk:{object_id}"))
}

fn unallocated_source_path(range: &UnallocatedRange) -> String {
    format!(
        "$Unalloc/{:016x}-{}.unalloc",
        range.source_offset, range.length
    )
}

fn unallocated_input_metadata(
    range: &UnallocatedRange,
) -> serde_json::Map<String, serde_json::Value> {
    serde_json::Map::from_iter([
        ("source_path".into(), json!(unallocated_source_path(range))),
        ("size".into(), json!(range.length)),
        ("allocation_status".into(), json!("unallocated")),
        ("is_unallocated".into(), json!(true)),
        ("source_offset".into(), json!(range.source_offset)),
        ("source_length".into(), json!(range.length)),
        ("unallocated_range_id".into(), json!(range.id)),
    ])
}

fn deleted_selection_request(candidate: &DeletedFileCandidate) -> DeletedSelectionRequest {
    let identity = DeletedStreamIdentity {
        name: None,
        attribute_type: candidate.attribute_type,
        attribute_id: candidate.attribute_id,
    };
    DeletedSelectionRequest {
        record: DeletedRecord {
            source_object_id: json!(candidate.source_object_id),
            filesystem_id: candidate.filesystem_id.clone(),
            filesystem_offset_sectors: candidate.filesystem_offset_sectors,
            metadata_address: candidate.metadata_address,
            metadata_sequence: candidate.metadata_sequence,
            parent_metadata_address: None,
            logical_path: candidate.logical_path.clone(),
            name: candidate.name.clone(),
            allocation: DeletedAllocationState::Deleted,
            kind: DeletedEntryKind::RegularFile,
            logical_size: candidate.size,
            streams: vec![DeletedStream {
                kind: DeletedStreamKind::Data,
                identity: identity.clone(),
                logical_size: candidate.size,
                resident: None,
            }],
        },
        stream: Some(identity),
    }
}

fn deleted_input_metadata(
    candidate: &DeletedFileCandidate,
) -> serde_json::Map<String, serde_json::Value> {
    serde_json::Map::from_iter([
        ("source_path".into(), json!(candidate.logical_path)),
        ("size".into(), json!(candidate.size)),
        ("allocation_status".into(), json!("deleted")),
        ("is_deleted".into(), json!(true)),
        ("deleted_candidate_id".into(), json!(candidate.id)),
        ("filesystem_id".into(), json!(candidate.filesystem_id)),
        (
            "filesystem_offset_sectors".into(),
            json!(candidate.filesystem_offset_sectors),
        ),
        ("metadata_address".into(), json!(candidate.metadata_address)),
        (
            "metadata_sequence".into(),
            json!(candidate.metadata_sequence),
        ),
        ("attribute_type".into(), json!(candidate.attribute_type)),
        ("attribute_id".into(), json!(candidate.attribute_id)),
    ])
}

fn base_input_metadata(
    candidate: &TechniqueCandidate,
) -> serde_json::Map<String, serde_json::Value> {
    let source_path = candidate.relative_path.to_string_lossy().replace('\\', "/");
    let mut metadata = serde_json::Map::from_iter([
        ("source_path".into(), json!(source_path)),
        ("size".into(), json!(candidate.size)),
    ]);
    if let Some((profile_name, profile_path)) = firefox_profile_context(&candidate.relative_path) {
        metadata.insert("browser".into(), json!("Mozilla Firefox"));
        metadata.insert("profile".into(), json!(profile_name));
        metadata.insert("profile_name".into(), json!(profile_name));
        metadata.insert("profile_path".into(), json!(profile_path));
    }
    metadata
}

fn firefox_profile_context(path: &Path) -> Option<(String, String)> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let components = normalized
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect::<Vec<_>>();
    let lower = components
        .iter()
        .map(|component| component.to_ascii_lowercase())
        .collect::<Vec<_>>();
    let profile_index = lower
        .iter()
        .enumerate()
        .find_map(|(index, component)| {
            (component == "profiles"
                && index > 0
                && lower[..index]
                    .iter()
                    .any(|value| value == "firefox" || value == "mozilla"))
            .then_some(index + 1)
        })
        .or_else(|| {
            lower
                .windows(2)
                .position(|window| window == [".mozilla", "firefox"])
                .map(|index| index + 2)
        })
        .or_else(|| {
            lower
                .windows(3)
                .position(|window| window == [".cache", "mozilla", "firefox"])
                .map(|index| index + 3)
        })?;
    let profile_name = components.get(profile_index)?.to_string();
    let profile_path = components[..=profile_index].join("/");
    Some((profile_name, profile_path))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ElectronInputKind {
    Cookies,
    Logins,
    LevelDb,
    SignalConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ElectronProfileSpec {
    profile_root: PathBuf,
    kind: ElectronInputKind,
    app: &'static str,
}

fn electron_profile_spec(
    primary: &Path,
    directory_root: Option<&Path>,
) -> Option<ElectronProfileSpec> {
    let basename = primary.file_name()?.to_str()?;
    let parent = primary.parent().unwrap_or(Path::new(""));
    let (profile_root, kind) = if basename.eq_ignore_ascii_case("CURRENT")
        && parent
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("leveldb"))
        && parent
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("Local Storage"))
    {
        (
            parent
                .parent()?
                .parent()
                .unwrap_or(Path::new(""))
                .to_path_buf(),
            ElectronInputKind::LevelDb,
        )
    } else if basename.eq_ignore_ascii_case("config.json") {
        (parent.to_path_buf(), ElectronInputKind::SignalConfig)
    } else if basename.eq_ignore_ascii_case("Login Data") {
        (parent.to_path_buf(), ElectronInputKind::Logins)
    } else if basename.eq_ignore_ascii_case("Cookies")
        || basename.eq_ignore_ascii_case("Network Cookies")
    {
        let profile = if parent
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("Network"))
        {
            parent.parent().unwrap_or(Path::new(""))
        } else {
            parent
        };
        (profile.to_path_buf(), ElectronInputKind::Cookies)
    } else {
        return None;
    };
    let context = directory_root
        .map(|root| root.join(&profile_root))
        .unwrap_or_else(|| profile_root.clone());
    let normalized = format!(
        "/{}/",
        context
            .to_string_lossy()
            .replace('\\', "/")
            .trim_matches('/')
    )
    .to_ascii_lowercase();
    let app = if normalized.contains("/discord/")
        || normalized.contains("/discordcanary/")
        || normalized.contains("/discordptb/")
    {
        "discord"
    } else if normalized.contains("/signal/") {
        "signal"
    } else if normalized.contains("/slack/") {
        "slack"
    } else if normalized.contains("/microsoft/teams/") || normalized.contains("/microsoft teams/") {
        "teams"
    } else if normalized.contains("/zoom/") || normalized.contains("/zoom.us/") {
        "zoom"
    } else {
        return None;
    };
    if kind == ElectronInputKind::SignalConfig && app != "signal" {
        return None;
    }
    Some(ElectronProfileSpec {
        profile_root,
        kind,
        app,
    })
}

fn evidence_path(path: &Path) -> String {
    let value = path.to_string_lossy().replace('\\', "/");
    if value.is_empty() { ".".into() } else { value }
}

fn read_leveldb_manifest(path: &Path) -> AppResult<String> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 4096 {
        return Err(AppError::Conflict(
            "Electron LevelDB CURRENT must be a regular file no larger than 4096 bytes".into(),
        ));
    }
    let bytes = fs::read(path)?;
    let manifest = std::str::from_utf8(&bytes)
        .map_err(|_| AppError::Conflict("Electron LevelDB CURRENT is not UTF-8".into()))?
        .trim();
    if !manifest.starts_with("MANIFEST-")
        || manifest.len() > 64
        || !manifest[9..].bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(AppError::Conflict(
            "Electron LevelDB CURRENT does not name a bounded MANIFEST-N".into(),
        ));
    }
    Ok(manifest.to_owned())
}

fn windows_wifi_profile_context(path: &Path) -> AppResult<(Vec<&str>, &str)> {
    if path.is_absolute() {
        return Err(AppError::Conflict(
            "Windows Wi-Fi profile path must be evidence-root relative".into(),
        ));
    }
    let components = path
        .components()
        .map(|component| match component {
            Component::Normal(value) => value.to_str().ok_or_else(|| {
                AppError::Conflict("Windows Wi-Fi profile path is not UTF-8".into())
            }),
            _ => Err(AppError::Conflict(
                "Windows Wi-Fi profile path contains a non-canonical component".into(),
            )),
        })
        .collect::<AppResult<Vec<_>>>()?;
    let expected = [
        "ProgramData",
        "Microsoft",
        "Wlansvc",
        "Profiles",
        "Interfaces",
    ];
    if components.len() != 7
        || !components[..expected.len()]
            .iter()
            .zip(expected)
            .all(|(actual, wanted)| actual.eq_ignore_ascii_case(wanted))
        || components[5].is_empty()
        || !components[6].to_ascii_lowercase().ends_with(".xml")
    {
        return Err(AppError::Conflict(
            "Windows Wi-Fi profile must be exactly ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/<interface>/<profile>.xml".into(),
        ));
    }
    Ok((components[..6].to_vec(), components[6]))
}

fn windows_wifi_profile_masterkey_guid(bytes: &[u8]) -> AppResult<String> {
    let text = decode_windows_wifi_profile_text(bytes)?;
    let protected = bounded_xml_text_values(&text, "protected")?;
    if protected.len() != 1 || !protected[0].eq_ignore_ascii_case("true") {
        return Err(AppError::Conflict(
            "Windows Wi-Fi profile requires exactly one protected=true element".into(),
        ));
    }
    let values = bounded_xml_text_values(&text, "keyMaterial")?;
    if values.len() != 1 {
        return Err(AppError::Conflict(
            "Windows Wi-Fi profile requires exactly one keyMaterial element".into(),
        ));
    }
    let encoded = values[0];
    if encoded.is_empty() || encoded.len() > 2 * 1024 * 1024 || encoded.len() % 2 != 0 {
        return Err(AppError::Conflict(
            "Windows Wi-Fi keyMaterial is not bounded hexadecimal".into(),
        ));
    }
    let mut blob = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16).ok_or_else(|| {
            AppError::Conflict("Windows Wi-Fi keyMaterial is not hexadecimal".into())
        })?;
        let low = (pair[1] as char).to_digit(16).ok_or_else(|| {
            AppError::Conflict("Windows Wi-Fi keyMaterial is not hexadecimal".into())
        })?;
        blob.push(((high << 4) | low) as u8);
    }
    parse_classic_dpapi_blob_metadata(&blob)
        .map(|metadata| metadata.masterkey_guid)
        .map_err(|_| AppError::Conflict("Windows Wi-Fi DPAPI envelope is invalid".into()))
}

fn decode_windows_wifi_profile_text(bytes: &[u8]) -> AppResult<String> {
    if bytes.starts_with(&[0xff, 0xfe]) {
        if (bytes.len() - 2) % 2 != 0 {
            return Err(AppError::Conflict(
                "Windows Wi-Fi profile has odd UTF-16 length".into(),
            ));
        }
        let units = bytes[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        String::from_utf16(&units)
            .map_err(|_| AppError::Conflict("Windows Wi-Fi profile is invalid UTF-16".into()))
    } else {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| AppError::Conflict("Windows Wi-Fi profile is invalid UTF-8".into()))
    }
}

fn bounded_xml_text_values<'a>(text: &'a str, element: &str) -> AppResult<Vec<&'a str>> {
    let start = format!("<{element}>");
    let end = format!("</{element}>");
    let mut values = Vec::new();
    let mut remainder = text;
    while let Some(index) = remainder.find(&start) {
        let after = &remainder[index + start.len()..];
        let finish = after.find(&end).ok_or_else(|| {
            AppError::Conflict(format!("Windows Wi-Fi {element} element is malformed"))
        })?;
        values.push(after[..finish].trim());
        remainder = &after[finish + end.len()..];
        if values.len() > 1 {
            break;
        }
    }
    Ok(values)
}

fn open_unique_evidence_directory_path(
    root: &EvidenceRoot,
    components: &[&str],
    context: &str,
) -> AppResult<(EvidenceDirectory, PathBuf)> {
    let mut current = None;
    let mut actual = PathBuf::new();
    for wanted in components {
        let mut matches = staging_entries(root, current.as_ref())?
            .into_iter()
            .filter(|entry| entry.name().to_string_lossy().eq_ignore_ascii_case(wanted))
            .map(|entry| entry.name().to_os_string())
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(AppError::Conflict(format!(
                "{context} requires exactly one {wanted} directory component"
            )));
        }
        let name = matches.pop().unwrap();
        let directory =
            open_staging_dir(root, current.as_ref(), &name).map_err(map_staging_evidence_error)?;
        actual.push(&name);
        current = Some(directory);
    }
    current
        .map(|directory| (directory, actual))
        .ok_or_else(|| AppError::Internal("empty evidence directory traversal".into()))
}

fn open_evidence_relative_dir(
    root: &EvidenceRoot,
    relative: &Path,
) -> AppResult<Option<EvidenceDirectory>> {
    if relative.as_os_str().is_empty() || relative == Path::new(".") {
        root.verify_root().map_err(map_staging_evidence_error)?;
        Ok(None)
    } else {
        root.open_dir(relative)
            .map(Some)
            .map_err(map_staging_evidence_error)
    }
}

fn unique_evidence_file(
    root: &EvidenceRoot,
    parent: Option<&EvidenceDirectory>,
    wanted: &str,
    required: bool,
) -> AppResult<Option<(std::ffi::OsString, EvidenceFile)>> {
    let mut matches = staging_entries(root, parent)?
        .into_iter()
        .filter(|entry| entry.name().to_string_lossy().eq_ignore_ascii_case(wanted))
        .map(|entry| entry.name().to_os_string())
        .collect::<Vec<_>>();
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "Electron profile has ambiguous case-colliding {wanted} entries"
        )));
    }
    let Some(name) = matches.pop() else {
        if required {
            return Err(AppError::Conflict(format!(
                "Electron profile is missing required {wanted}"
            )));
        }
        return Ok(None);
    };
    let file = open_staging_child(root, parent, &name).map_err(map_staging_evidence_error)?;
    Ok(Some((name, file)))
}

fn unique_evidence_dir(
    root: &EvidenceRoot,
    parent: Option<&EvidenceDirectory>,
    wanted: &str,
    required: bool,
) -> AppResult<Option<(std::ffi::OsString, EvidenceDirectory)>> {
    let mut matches = staging_entries(root, parent)?
        .into_iter()
        .filter(|entry| entry.name().to_string_lossy().eq_ignore_ascii_case(wanted))
        .map(|entry| entry.name().to_os_string())
        .collect::<Vec<_>>();
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "Electron profile has ambiguous case-colliding {wanted} directories"
        )));
    }
    let Some(name) = matches.pop() else {
        if required {
            return Err(AppError::Conflict(format!(
                "Electron profile is missing required {wanted} directory"
            )));
        }
        return Ok(None);
    };
    let directory = open_staging_dir(root, parent, &name).map_err(map_staging_evidence_error)?;
    Ok(Some((name, directory)))
}

use crate::registry_catalog::is_registry_hive_basename;

fn is_registry_hive_candidate(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(is_registry_hive_basename)
}

fn is_firefox_login_candidate(technique_id: &str, path: &Path) -> bool {
    technique_id == "org.martyrdom.browser.firefox"
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.eq_ignore_ascii_case("logins.json")
                    || name.eq_ignore_ascii_case("logins-backup.json")
                    || name.eq_ignore_ascii_case("signons.sqlite")
            })
}

fn is_firefox_cache2_candidate(technique_id: &str, path: &Path) -> bool {
    if technique_id != "org.martyrdom.browser.cache"
        || !path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("index"))
    {
        return false;
    }
    path.parent().is_some_and(|parent| {
        parent.as_os_str().is_empty()
            || parent
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("cache2"))
    })
}

fn is_firefox_cache2_entry_name(name: &str) -> bool {
    name.len() == 40 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_firefox_cache_v1_candidate(technique_id: &str, path: &Path) -> bool {
    technique_id == "org.martyrdom.browser.cache"
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("_CACHE_MAP_"))
        && path.parent().is_some_and(|parent| {
            parent.as_os_str().is_empty()
                || parent
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case("Cache"))
        })
}

fn firefox_cache_v1_member_role(path: &str) -> Option<&'static str> {
    if matches!(
        path.to_ascii_uppercase().as_str(),
        "_CACHE_001_" | "_CACHE_002_" | "_CACHE_003_"
    ) {
        return Some("block");
    }
    let components = path.split('/').collect::<Vec<_>>();
    if components.len() != 3
        || components[0].len() != 1
        || components[1].len() != 2
        || !components[0].bytes().all(|byte| byte.is_ascii_hexdigit())
        || !components[1].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let name = components[2].as_bytes();
    if name.len() != 8
        || !name[..5].iter().all(u8::is_ascii_hexdigit)
        || !name[6..].iter().all(u8::is_ascii_hexdigit)
    {
        return None;
    }
    match name[5].to_ascii_lowercase() {
        b'd' => Some("data"),
        b'm' => Some("metadata"),
        _ => None,
    }
}

fn technique_input_byte_limit(technique: &ScheduledTechnique, coordinator_limit: u64) -> u64 {
    technique
        .definition
        .manifest
        .selectors
        .iter()
        .filter_map(|selector| selector.maximum_bytes)
        .max()
        .unwrap_or(coordinator_limit)
        .min(coordinator_limit)
}

#[derive(Default)]
struct PendingArtifacts {
    rows: Vec<ArtifactRecord>,
    bytes: usize,
    deadline: Option<Instant>,
}

impl PendingArtifacts {
    fn due(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|deadline| now >= deadline)
    }

    fn flush(
        &mut self,
        service: &IngestService,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
    ) -> AppResult<()> {
        if self.rows.is_empty() {
            return Ok(());
        }
        self.bytes = 0;
        self.deadline = None;
        service.flush_artifact_batch(source, technique, &mut self.rows)
    }
}

#[derive(Debug, Clone)]
struct StagedInput {
    input_id: String,
    worker_run_id: String,
    file_id: String,
    source_path: String,
    staged_path: PathBuf,
    companions: Vec<PathBuf>,
    metadata: serde_json::Map<String, serde_json::Value>,
    derivation_depth: u32,
    content_sha256: Option<String>,
    ancestry_hashes: Vec<String>,
}

#[derive(Debug, Clone)]
struct ProtocolStartConfig {
    values: serde_json::Map<String, serde_json::Value>,
    analysis_secrets: BTreeMap<String, EphemeralSecret>,
    firefox_primary_password: Option<EphemeralSecret>,
    chromium_safe_storage_password: Option<EphemeralSecret>,
    chromium_master_key_hex: Option<EphemeralSecret>,
    electron_safe_storage_password: Option<EphemeralSecret>,
    electron_master_key_hex: Option<EphemeralSecret>,
}

impl Serialize for ProtocolStartConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(
            self.values.len()
                + self.analysis_secrets.len()
                + usize::from(self.firefox_primary_password.is_some())
                + usize::from(self.chromium_safe_storage_password.is_some())
                + usize::from(self.chromium_master_key_hex.is_some())
                + usize::from(self.electron_safe_storage_password.is_some())
                + usize::from(self.electron_master_key_hex.is_some()),
        ))?;
        for (key, value) in &self.values {
            map.serialize_entry(key, value)?;
        }
        for (key, secret) in &self.analysis_secrets {
            map.serialize_entry(key, secret.expose())?;
        }
        if let Some(secret) = &self.firefox_primary_password {
            map.serialize_entry("firefoxPrimaryPassword", secret.expose())?;
        }
        if let Some(secret) = &self.chromium_safe_storage_password {
            map.serialize_entry("chromiumSafeStoragePassword", secret.expose())?;
        }
        if let Some(secret) = &self.chromium_master_key_hex {
            map.serialize_entry("chromiumMasterKeyHex", secret.expose())?;
        }
        if let Some(secret) = &self.electron_safe_storage_password {
            map.serialize_entry("electronSafeStoragePassword", secret.expose())?;
        }
        if let Some(secret) = &self.electron_master_key_hex {
            map.serialize_entry("electronMasterKeyHex", secret.expose())?;
        }
        map.end()
    }
}

#[derive(Serialize)]
struct StartFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    protocol: &'a str,
    run_id: &'a str,
    config: &'a ProtocolStartConfig,
}

enum ProtocolRead {
    Frame(serde_json::Value),
    Fatal(String),
    End,
}

struct WorkerIoControl {
    stopped: AtomicBool,
    deadline: Instant,
}

impl WorkerIoControl {
    fn check(&self) -> std::io::Result<()> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "worker I/O stopped",
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "worker I/O deadline exceeded",
            ));
        }
        Ok(())
    }
}

struct WorkerPipe<T> {
    inner: T,
    control: Arc<WorkerIoControl>,
    #[cfg(unix)]
    fd: libc::c_int,
}

impl<T> WorkerPipe<T> {
    fn wait_ready(&self, writing: bool) -> std::io::Result<()> {
        self.control.check()?;
        #[cfg(unix)]
        {
            let mut pollfd = libc::pollfd {
                fd: self.fd,
                events: if writing { libc::POLLOUT } else { libc::POLLIN },
                revents: 0,
            };
            // SAFETY: fd is borrowed from inner, owned by this pipe task. The
            // short poll interval bounds cancellation latency without busy IO.
            let result = unsafe { libc::poll(&mut pollfd, 1, 10) };
            if result < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = writing;
            thread::sleep(Duration::from_millis(5));
        }
        self.control.check()
    }
}

// Unix pipes are nonblocking so an escaped descendant retaining a descriptor
// cannot pin a reader/writer join. Other platforms retain their existing direct
// child behavior; equivalent inherited-handle guarantees need platform-specific
// cancellable pipe I/O / Job Objects and are not claimed by this Unix hardening.
#[cfg(unix)]
fn worker_pipe<T: std::os::fd::AsRawFd>(
    inner: T,
    control: Arc<WorkerIoControl>,
) -> std::io::Result<WorkerPipe<T>> {
    let fd = inner.as_raw_fd();
    // SAFETY: the owned pipe remains live throughout these calls. Existing flags
    // are preserved; only this coordinator's pipe descriptor is modified.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(WorkerPipe { inner, control, fd })
}

#[cfg(not(unix))]
fn worker_pipe<T>(inner: T, control: Arc<WorkerIoControl>) -> std::io::Result<WorkerPipe<T>> {
    Ok(WorkerPipe { inner, control })
}

impl<T: Read> Read for WorkerPipe<T> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            self.control.check()?;
            match self.inner.read(buffer) {
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    self.wait_ready(false)?;
                }
                result => return result,
            }
        }
    }
}

impl<T: Write> Write for WorkerPipe<T> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            self.control.check()?;
            match self.inner.write(buffer) {
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    self.wait_ready(true)?;
                }
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // These are unbuffered OS pipes: all pending bytes are submitted by
        // write(). In particular, the final finish frame may have reached a
        // successful child before its writer resumes here after stop_io().
        // Do not turn that harmless raw flush into a false cancellation error.
        self.inner.flush()
    }
}

struct WorkerExecution {
    child: Child,
    #[cfg(unix)]
    group_signalled: bool,
    io: Arc<WorkerIoControl>,
    receiver: Option<mpsc::Receiver<ProtocolRead>>,
    writer: Option<thread::JoinHandle<AppResult<()>>>,
    reader: Option<thread::JoinHandle<AppResult<()>>>,
    stderr_reader: Option<thread::JoinHandle<String>>,
}

impl WorkerExecution {
    fn new(child: Child, deadline: Instant) -> Self {
        Self {
            child,
            #[cfg(unix)]
            group_signalled: false,
            io: Arc::new(WorkerIoControl {
                stopped: AtomicBool::new(false),
                deadline,
            }),
            receiver: None,
            writer: None,
            reader: None,
            stderr_reader: None,
        }
    }

    fn stop_io(&mut self) {
        self.io.stopped.store(true, Ordering::Release);
        self.receiver.take();
    }

    #[cfg(unix)]
    fn kill_group(&mut self) {
        if !self.group_signalled {
            // SAFETY: execute_technique starts this child with process_group(0).
            // Signal only that private group, while its leader PID is unreaped.
            // Never repeat after reaping, when a numeric PGID could be reused.
            unsafe {
                libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL);
            }
            self.group_signalled = true;
        }
    }

    fn kill(&mut self) -> std::io::Result<()> {
        #[cfg(unix)]
        self.kill_group();
        // Also cover a direct child that changed its own session/process group.
        self.child.kill()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        #[cfg(unix)]
        {
            // Observe exit without reaping first: retaining the leader's PID
            // prevents signalling an unrelated reused group during cleanup.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.child.id() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if info.si_signo == 0 {
                return Ok(None);
            }
            self.kill_group();
        }
        self.child.try_wait()
    }
}

impl std::ops::Deref for WorkerExecution {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.child
    }
}

impl std::ops::DerefMut for WorkerExecution {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for WorkerExecution {
    fn drop(&mut self) {
        self.stop_io();
        let _ = self.kill();
        if let Some(task) = self.writer.take() {
            let _ = task.join();
        }
        if let Some(task) = self.reader.take() {
            let _ = task.join();
        }
        if let Some(task) = self.stderr_reader.take() {
            let _ = task.join();
        }
        let _ = self.child.wait();
    }
}

fn write_protocol(
    mut stdin: impl Write,
    definition: &TechniqueDefinition,
    run_id: &str,
    config: &ProtocolStartConfig,
    inputs: &[StagedInput],
) -> AppResult<()> {
    // Send the secret-bearing start frame without a reusable userspace buffer.
    // Ownership was removed from the scheduled run before this thread started;
    // the Zeroizing value is dropped immediately after this writer returns.
    serde_json::to_writer(
        &mut stdin,
        &StartFrame {
            frame_type: "start",
            protocol: &definition.manifest.protocol,
            run_id,
            config,
        },
    )?;
    stdin.write_all(b"\n")?;
    stdin.flush()?;
    let mut writer = BufWriter::with_capacity(64 * 1024, stdin);
    for input in inputs {
        write_frame(
            &mut writer,
            &InputFrame {
                frame_type: "input",
                input_id: &input.input_id,
                object_id: &input.file_id,
                staged_path: &input.staged_path,
                companions: &input.companions,
                metadata: &input.metadata,
            },
        )?;
    }
    write_frame(&mut writer, &FinishFrame { frame_type: "finish" })?;
    writer.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct InputFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    object_id: &'a str,
    staged_path: &'a Path,
    companions: &'a [PathBuf],
    metadata: &'a serde_json::Map<String, serde_json::Value>,
}

#[derive(Serialize)]
struct FinishFrame {
    #[serde(rename = "type")]
    frame_type: &'static str,
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn write_frame<T: Serialize>(writer: &mut impl Write, value: &T) -> AppResult<()> {
    serde_json::to_writer(&mut *writer, value)?;
    writer.write_all(b"\n")?;
    Ok(())
}

fn read_protocol(
    stdout: impl Read,
    output_limit: u64,
    sender: mpsc::SyncSender<ProtocolRead>,
) -> AppResult<()> {
    const MAX_RETAINED_FRAME_CAPACITY: usize = 64 * 1024;
    let mut reader = BufReader::with_capacity(64 * 1024, stdout);
    let mut total = 0_u64;
    let mut frame = Vec::new();
    loop {
        if frame.capacity() > MAX_RETAINED_FRAME_CAPACITY {
            frame = Vec::new();
        } else {
            frame.clear();
        }
        let read = reader
            .by_ref()
            .take(MAX_PROTOCOL_FRAME_BYTES + 1)
            .read_until(b'\n', &mut frame)?;
        if read == 0 {
            let _ = sender.send(ProtocolRead::End);
            return Ok(());
        }
        total = total.saturating_add(read as u64);
        if read as u64 > MAX_PROTOCOL_FRAME_BYTES || !frame.ends_with(b"\n") {
            let _ = sender.send(ProtocolRead::Fatal(format!(
                "technique emitted a protocol frame larger than {} bytes",
                MAX_PROTOCOL_FRAME_BYTES
            )));
            return Ok(());
        }
        if total > output_limit {
            let _ = sender.send(ProtocolRead::Fatal(format!(
                "technique exceeded the coordinator output limit of {output_limit} bytes"
            )));
            return Ok(());
        }
        frame.pop();
        if frame.ends_with(b"\r") {
            frame.pop();
        }
        if frame.is_empty() {
            continue;
        }
        match serde_json::from_slice(&frame) {
            Ok(value) => {
                if sender.send(ProtocolRead::Frame(value)).is_err() {
                    return Ok(());
                }
            }
            Err(error) => {
                let _ = sender.send(ProtocolRead::Fatal(format!(
                    "technique emitted invalid JSON: {error}"
                )));
                return Ok(());
            }
        }
    }
}

fn read_catalog_tail(mut stream: impl Read) -> String {
    const LIMIT: usize = 8_000 * 4; // up to four bytes per diagnostic character
    let mut tail = VecDeque::with_capacity(LIMIT);
    let mut buffer = [0u8; 8192];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                tail.drain(..(tail.len() + n).saturating_sub(LIMIT));
                tail.extend(&buffer[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(tail.make_contiguous()).into_owned()
}

fn read_bounded_stderr(mut stderr: impl Read) -> String {
    let mut bytes = Vec::new();
    let _ = stderr
        .by_ref()
        .take(MAX_STDERR_BYTES + 1)
        .read_to_end(&mut bytes);
    if bytes.len() as u64 > MAX_STDERR_BYTES {
        bytes.truncate(MAX_STDERR_BYTES as usize);
        bytes.extend_from_slice(b"\n[stderr truncated]");
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn wait_after_protocol(
    child: &mut WorkerExecution,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> AppResult<std::process::ExitStatus> {
    const BACKOFF_MICROS: &[u64] = &[250, 500, 1_000, 2_000, 5_000, 10_000];
    let mut attempt = 0_usize;
    loop {
        if cancelled() {
            let _ = child.kill();
            return Err(AppError::Unavailable(ANALYSIS_CANCELLED.into()));
        }
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            return Err(AppError::Unavailable(
                "worker exceeded its execution deadline while awaiting exit".into(),
            ));
        }
        let sleep_for = Duration::from_micros(
            BACKOFF_MICROS[attempt.min(BACKOFF_MICROS.len() - 1)],
        )
        .min(deadline.saturating_duration_since(now));
        attempt = attempt.saturating_add(1);
        thread::sleep(sleep_for);
    }
}

fn resolve_technique_executable(
    config: &Config,
    definition: &TechniqueDefinition,
) -> Option<PathBuf> {
    let program = definition.manifest.executable.first()?;
    let program_path = PathBuf::from(program);
    if program_path.is_absolute() && regular_nonsymlink_file(&program_path) {
        return Some(program_path);
    }
    if let Some(directory) = &config.technique_bin_dir {
        let mut candidate = directory.join(program);
        if cfg!(windows) {
            candidate.set_extension("exe");
        }
        return regular_nonsymlink_file(&candidate).then_some(candidate);
    }
    let mut beside_manifest = definition.package_directory.join(program);
    if cfg!(windows) {
        beside_manifest.set_extension("exe");
    }
    if regular_nonsymlink_file(&beside_manifest) {
        return Some(beside_manifest);
    }
    // Source-tree development runs should prefer the freshly built debug worker.
    // Packaged releases use `technique_bin_dir` or a binary beside the manifest,
    // so this order cannot weaken release determinism. Preferring `release` here
    // silently selected stale local artifacts after a successful debug rebuild.
    for profile in ["debug", "release"] {
        let mut candidate = definition
            .package_directory
            .join("target")
            .join(profile)
            .join(program);
        if cfg!(windows) {
            candidate.set_extension("exe");
        }
        if regular_nonsymlink_file(&candidate) {
            return Some(candidate);
        }
    }
    find_in_path(program)
}

fn regular_nonsymlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
}

fn find_in_path(program: &str) -> Option<PathBuf> {
    if program.contains(std::path::MAIN_SEPARATOR) {
        return PathBuf::from(program)
            .is_file()
            .then(|| PathBuf::from(program));
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path).find_map(|directory| {
            let mut candidate = directory.join(program);
            if cfg!(windows) {
                candidate.set_extension("exe");
            }
            candidate.is_file().then_some(candidate)
        })
    })
}

fn safe_basename(path: &Path) -> AppResult<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| AppError::BadRequest("path has no basename".into()))?;
    let candidate = Path::new(name);
    let mut components = candidate.components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return Err(AppError::BadRequest(
            "basename is not a normal path component".into(),
        ));
    }
    Ok(PathBuf::from(name))
}

fn set_read_only(path: &Path) -> AppResult<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

fn validate_artifact_payload(
    frame: &serde_json::Value,
    declared_outputs: &[String],
) -> AppResult<()> {
    let artifact = frame
        .get("artifact")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| AppError::BadRequest("artifact frame has no artifact object".into()))?;
    let artifact_type = artifact
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AppError::BadRequest("artifact has no string type".into()))?;
    if !declared_outputs
        .iter()
        .any(|output| output == artifact_type)
    {
        return Err(AppError::BadRequest(format!(
            "artifact type '{artifact_type}' is not declared by the selected manifest"
        )));
    }
    if !artifact
        .get("attributes")
        .is_some_and(serde_json::Value::is_object)
    {
        return Err(AppError::BadRequest(format!(
            "artifact type '{artifact_type}' has no attributes object"
        )));
    }
    for field in ["category", "sensitivity"] {
        if !artifact
            .get(field)
            .is_some_and(serde_json::Value::is_string)
        {
            return Err(AppError::BadRequest(format!(
                "artifact type '{artifact_type}' field '{field}' must be a string"
            )));
        }
    }
    if artifact
        .get("timestamp")
        .is_some_and(|value| !value.is_null() && !value.is_string())
    {
        return Err(AppError::BadRequest(format!(
            "artifact type '{artifact_type}' timestamp must be a string or null"
        )));
    }
    if !artifact
        .get("provenance")
        .is_some_and(serde_json::Value::is_object)
    {
        return Err(AppError::BadRequest(format!(
            "artifact type '{artifact_type}' provenance must be an object"
        )));
    }
    Ok(())
}

fn normalize_artifact(
    source: &DataSourceRecord,
    technique: &ScheduledTechnique,
    input: &StagedInput,
    frame: &serde_json::Value,
) -> AppResult<ArtifactRecord> {
    let artifact = frame
        .get("artifact")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| AppError::BadRequest("artifact frame has no artifact object".into()))?;
    let artifact_type = artifact
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AppError::BadRequest("artifact has no type".into()))?
        .to_owned();
    let mut attributes = artifact
        .get("attributes")
        .and_then(serde_json::Value::as_object)
        .cloned()
        .unwrap_or_default();
    if artifact_type.starts_with("web.") {
        normalize_browser_timestamp_attributes(&mut attributes)?;
    }
    if artifact_type == "os.installed_application" {
        normalize_installed_application_paths(&mut attributes, &input.source_path);
    }
    let (title, value) =
        if let Some(display) = browser_secret_safe_display(&artifact_type, &attributes) {
            display
        } else if artifact_type == "password.vault_entry" {
            // Every current KeePass entry field is produced only after
            // authenticated vault decryption and classified by secret_fields.
            // Do not duplicate a classified (or empty classified) value into
            // the ordinary summary columns, which generic reads expose before
            // an explicit one-field reveal.
            ("[REDACTED]".into(), "[REDACTED]".into())
        } else if artifact_type == "os.system_info" {
            system_info_display(&attributes)
        } else if artifact_type.starts_with("os.")
            || matches!(artifact_type.as_str(), "fs.mft_record" | "fs.usn_record")
            || matches!(
                artifact_type.as_str(),
                "network.wifi"
                    | "network.vpn_config"
                    | "network.interface"
                    | "network.share"
                    | "media.thumbnail_cache_entry"
                    | "analysis.security_finding"
                    | "remote.saved_session"
                    | "cloud.rclone_remote"
                    | "chat.telegram_tdata"
            )
        {
            windows_artifact_display(&artifact_type, &attributes)
        } else {
            let title = first_string(
                &attributes,
                &[
                    "title",
                    "subject",
                    "display_name",
                    "address",
                    "client_name",
                    "profile_name",
                    "folder_name",
                    "name",
                    "query",
                    "url",
                ],
            )
            .unwrap_or_else(|| artifact_type.clone());
            let value = first_string(
                &attributes,
                &[
                    "url",
                    "value",
                    "query",
                    "target_path",
                    "installation_path",
                    "executable_path",
                    "address",
                    "subject",
                    "title",
                    "display_name",
                    "name",
                ],
            )
            .unwrap_or_else(|| title.clone());
            (title, value)
        };
    let domain = first_string(&attributes, &["domain", "host", "hostname"])
        .or_else(|| infer_domain(attributes.get("url").and_then(serde_json::Value::as_str)))
        .or_else(|| {
            (artifact_type == "os.download_origin")
                .then(|| nested_string(&attributes, &["hostUrl", "host"]))
                .flatten()
        });
    let mut provenance = artifact
        .get("provenance")
        .and_then(serde_json::Value::as_object)
        .cloned()
        .unwrap_or_default();
    provenance.insert("moduleRunId".into(), json!(technique.run.id));
    provenance.insert("inputId".into(), json!(input.input_id));
    provenance.insert("workerRunId".into(), json!(input.worker_run_id));
    // Preserve an artifact-specific parser path (for example a cache entry
    // member) while still recording the coordinator input that produced it.
    provenance
        .entry("sourcePath")
        .or_insert_with(|| json!(input.source_path));
    provenance.insert("inputSourcePath".into(), json!(input.source_path));
    provenance.insert("sourceFileId".into(), json!(input.file_id));
    provenance.insert(
        "techniqueId".into(),
        json!(technique.definition.manifest.id),
    );
    provenance.insert(
        "techniqueVersion".into(),
        json!(technique.definition.manifest.version),
    );
    if let Some(transaction_logs) = input.metadata.get("registry_transaction_log_source_paths") {
        // The paths are evidence-relative and let an examiner determine which
        // replay logs influenced a registry-derived artifact.
        provenance.insert(
            "registryTransactionLogSourcePaths".into(),
            transaction_logs.clone(),
        );
    }
    if let Some(hive_paths) = input
        .metadata
        .get("windows_account_secret_hive_source_paths")
    {
        provenance.insert(
            "windowsAccountSecretHiveSourcePaths".into(),
            hive_paths.clone(),
        );
    }
    if technique.definition.manifest.id == "org.martyrdom.chat.electron-secrets" {
        if let Some(paths) = input.metadata.get("companion_source_paths") {
            provenance.insert("electronCompanionSourcePaths".into(), paths.clone());
        }
        if let Some(profile) = input.metadata.get("profile_path") {
            provenance.insert("electronProfilePath".into(), profile.clone());
        }
        if let Some(app) = input.metadata.get("electron_app") {
            provenance.insert("electronApp".into(), app.clone());
        }
    }
    let source_name = input.source_path.clone();
    Ok(ArtifactRecord {
        id: Ulid::new().to_string(),
        case_id: source.case_id.clone(),
        data_source_id: source.id.clone(),
        file_id: Some(input.file_id.clone()),
        artifact_type,
        title: truncate(&title, 2_000),
        value: truncate(&value, 16_000),
        source: truncate(&source_name, 4_000),
        timestamp: artifact
            .get("timestamp")
            .and_then(serde_json::Value::as_str)
            .map(|value| truncate(value, 128)),
        domain: domain.map(|value| truncate(&value, 1_000)),
        details: json!({
            "category": artifact.get("category").cloned().unwrap_or_else(|| json!("data")),
            "sensitivity": artifact.get("sensitivity").cloned().unwrap_or_else(|| json!("normal")),
            "attributes": attributes,
        }),
        parser_id: technique.definition.manifest.id.clone(),
        parser_version: technique.definition.manifest.version.clone(),
        provenance: serde_json::Value::Object(provenance),
    })
}

fn normalize_installed_application_paths(
    attributes: &mut serde_json::Map<String, serde_json::Value>,
    evidence_source_path: &str,
) {
    let installation_paths = collect_normalized_paths(
        attributes,
        &[
            "installation_paths",
            "installed_paths",
            "install_paths",
            "installation_path",
            "install_path",
            "bundle_path",
        ],
    );
    let executable_paths =
        collect_normalized_paths(attributes, &["executable_paths", "executable_path"]);
    let mut source_paths = collect_normalized_paths(
        attributes,
        &[
            "source_paths",
            "source_path",
            "evidence_path",
            "receipt_path",
            "formula_source_path",
        ],
    );
    let evidence_source_path = evidence_source_path.trim();
    if !evidence_source_path.is_empty()
        && !source_paths.iter().any(|path| path == evidence_source_path)
    {
        source_paths.push(evidence_source_path.to_owned());
        source_paths.sort();
        source_paths.dedup();
    }
    if let Some(first) = installation_paths.first().cloned() {
        attributes.insert("installation_paths".into(), json!(installation_paths));
        attributes
            .entry("installation_path")
            .or_insert_with(|| json!(first));
    }
    if let Some(first) = executable_paths.first().cloned() {
        attributes.insert("executable_paths".into(), json!(executable_paths));
        attributes
            .entry("executable_path")
            .or_insert_with(|| json!(first));
    }
    if let Some(first) = source_paths.first().cloned() {
        attributes.insert("source_paths".into(), json!(source_paths));
        attributes
            .entry("source_path")
            .or_insert_with(|| json!(first));
    }
}

fn collect_normalized_paths(
    attributes: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Vec<String> {
    let mut paths = Vec::new();
    for key in keys {
        match attributes.get(*key) {
            Some(serde_json::Value::String(value)) if !value.trim().is_empty() => {
                paths.push(value.trim().to_owned());
            }
            Some(serde_json::Value::Array(values)) => paths.extend(
                values
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(ToOwned::to_owned),
            ),
            _ => {}
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn normalize_browser_timestamp_attributes(
    attributes: &mut serde_json::Map<String, serde_json::Value>,
) -> AppResult<()> {
    for (key, value) in attributes.iter_mut() {
        if key.starts_with("raw_") {
            normalize_lossless_integer_string(value, key)?;
        }
    }
    let Some(timestamps) = attributes.get_mut("timestamps") else {
        return Ok(());
    };
    let timestamps = timestamps.as_object_mut().ok_or_else(|| {
        AppError::BadRequest("browser artifact attributes.timestamps must be an object".into())
    })?;
    for (semantic, timestamp) in timestamps {
        let timestamp = timestamp.as_object_mut().ok_or_else(|| {
            AppError::BadRequest(format!("browser timestamp '{semantic}' must be an object"))
        })?;
        let raw = timestamp.get_mut("raw").ok_or_else(|| {
            AppError::BadRequest(format!(
                "browser timestamp '{semantic}' has no exact raw value"
            ))
        })?;
        normalize_lossless_integer_string(raw, &format!("timestamps.{semantic}.raw"))?;
        for field in ["sourceField", "epoch", "unit", "precision", "timezone"] {
            if !timestamp
                .get(field)
                .is_some_and(serde_json::Value::is_string)
            {
                return Err(AppError::BadRequest(format!(
                    "browser timestamp '{semantic}' field '{field}' must be a string"
                )));
            }
        }
        if timestamp
            .get("normalizedUtc")
            .is_some_and(|value| !value.is_string())
        {
            return Err(AppError::BadRequest(format!(
                "browser timestamp '{semantic}' normalizedUtc must be a string when present"
            )));
        }
    }
    Ok(())
}

fn normalize_lossless_integer_string(value: &mut serde_json::Value, field: &str) -> AppResult<()> {
    match value {
        serde_json::Value::String(_) => Ok(()),
        serde_json::Value::Number(number) if number.is_i64() || number.is_u64() => {
            *value = json!(number.to_string());
            Ok(())
        }
        _ => Err(AppError::BadRequest(format!(
            "browser timestamp field '{field}' must be a lossless integer string"
        ))),
    }
}

fn browser_secret_safe_display(
    artifact_type: &str,
    attributes: &serde_json::Map<String, serde_json::Value>,
) -> Option<(String, String)> {
    match artifact_type {
        "web.cookie" => {
            let host = first_string(attributes, &["host", "domain", "hostname"])
                .unwrap_or_else(|| "Unknown host".into());
            let name =
                first_string(attributes, &["name"]).unwrap_or_else(|| "Unnamed cookie".into());
            let title = format!("{name} · {host}");
            let value = [
                first_string(attributes, &["cookie_store"])
                    .map(|store| format!("{} store", humanize_identifier(&store))),
                first_string(attributes, &["path"]).map(|path| format!("path {path}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            Some((title.clone(), if value.is_empty() { title } else { value }))
        }
        "web.login"
        | "web.password_note"
        | "web.password-note"
        | "web.login_password_note"
        | "web.login.password_note" => {
            let record_kind =
                first_string(attributes, &["record_kind"]).unwrap_or_else(|| "login".into());
            let title = first_string(
                attributes,
                &["origin_url", "url", "signon_realm", "action_url"],
            )
            .unwrap_or_else(|| humanize_identifier(&record_kind));
            let username_is_secret = attributes
                .get("secret_fields")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|fields| {
                    fields.iter().any(|field| {
                        field.as_str().is_some_and(|field| {
                            field == "username" || field.starts_with("username.")
                        })
                    })
                });
            let value = [
                (!username_is_secret)
                    .then(|| first_string(attributes, &["username"]))
                    .flatten(),
                (record_kind != "login").then(|| humanize_identifier(&record_kind)),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            Some((title.clone(), if value.is_empty() { title } else { value }))
        }
        "web.autofill" if sensitive_autofill_summary(attributes) => {
            let record_kind = first_string(attributes, &["record_kind"])
                .unwrap_or_else(|| "protected autofill value".into());
            let title = humanize_identifier(&record_kind);
            let value = [
                first_string(attributes, &["nickname", "label"]),
                first_string(attributes, &["network", "card_network"]),
                first_string(attributes, &["last_four", "last_four_digits"])
                    .map(|last_four| format!("ending {last_four}")),
                first_string(attributes, &["instrument_id", "server_id"])
                    .map(|id| format!("instrument {id}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            Some((title.clone(), if value.is_empty() { title } else { value }))
        }
        "app.credential" => {
            let app = first_string(attributes, &["app"])
                .map(|value| humanize_identifier(&value))
                .unwrap_or_else(|| "Application".into());
            let kind = first_string(attributes, &["credential_kind"])
                .map(|value| humanize_identifier(&value))
                .unwrap_or_else(|| "credential".into());
            let title = format!("{app} · {kind}");
            let value = [
                first_string(attributes, &["state"]).map(|value| humanize_identifier(&value)),
                first_string(attributes, &["source_store"])
                    .map(|value| humanize_identifier(&value)),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            Some((title.clone(), if value.is_empty() { title } else { value }))
        }
        _ => None,
    }
}

fn sensitive_autofill_summary(attributes: &serde_json::Map<String, serde_json::Value>) -> bool {
    let kind = first_string(attributes, &["record_kind"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    [
        "card",
        "iban",
        "cvc",
        "token",
        "payment",
        "instrument",
        "autofill_ai",
        "ai_attribute",
    ]
    .iter()
    .any(|marker| kind.contains(marker))
        || [
            "card_number",
            "card_number_decrypted",
            "iban",
            "iban_value",
            "cvc",
            "encrypted_token",
            "decrypted_token",
            "serialized_value_decrypted",
            "autofill_ai_value",
        ]
        .iter()
        .any(|key| attributes.contains_key(*key))
}

fn system_info_display(
    attributes: &serde_json::Map<String, serde_json::Value>,
) -> (String, String) {
    let title = first_string(
        attributes,
        &[
            "pretty_name",
            "product_name",
            "os_name",
            "name",
            "distribution",
        ],
    )
    .or_else(|| {
        first_string(attributes, &["platform"]).map(|platform| match platform.as_str() {
            "windows" => "Windows".into(),
            "macos" => "macOS".into(),
            "linux" => "Linux".into(),
            _ => platform,
        })
    })
    .unwrap_or_else(|| "Operating system".into());
    let mut parts = vec![title.clone()];
    if let Some(service_pack) = first_string(attributes, &["service_pack", "csd_version"])
        .filter(|value| !value.trim().is_empty())
    {
        push_unique_system_info_part(&mut parts, service_pack);
    }
    if let Some(version) = first_string(
        attributes,
        &["display_version", "version", "version_id", "release_id"],
    )
    .filter(|value| !value.trim().is_empty())
    {
        if !title
            .to_ascii_lowercase()
            .contains(&version.to_ascii_lowercase())
        {
            push_unique_system_info_part(&mut parts, format!("version {version}"));
        }
    }
    if let Some(build) = first_string(attributes, &["build", "current_build_number", "build_id"]) {
        let build = match first_string(attributes, &["ubr"]) {
            Some(revision) if !build.ends_with(&format!(".{revision}")) => {
                format!("{build}.{revision}")
            }
            _ => build,
        };
        push_unique_system_info_part(&mut parts, format!("build {build}"));
    }
    if let Some(architecture) =
        first_string(attributes, &["architecture", "processor_architecture"])
    {
        push_unique_system_info_part(&mut parts, architecture);
    }
    if let Some(hostname) = first_string(attributes, &["hostname", "computer_name"]) {
        push_unique_system_info_part(&mut parts, format!("host {hostname}"));
    }
    (title, parts.join(" · "))
}

fn windows_artifact_display(
    artifact_type: &str,
    attributes: &serde_json::Map<String, serde_json::Value>,
) -> (String, String) {
    let action = first_string(attributes, &["action", "event_kind"]);
    let account = first_string(
        attributes,
        &[
            "username",
            "target_user_name",
            "account_name",
            "user_name",
            "name",
        ],
    );
    let sid = first_string(
        attributes,
        &[
            "sid",
            "target_user_sid",
            "account_sid",
            "user_sid",
            "subject_user_sid",
        ],
    );
    match artifact_type {
        "os.licensing_installation" => {
            let title = first_string(attributes, &["productName"])
                .unwrap_or_else(|| "Windows licensing installation".into());
            let mut parts = Vec::new();
            if let Some(edition) = first_string(attributes, &["editionId"]) {
                parts.push(edition);
            }
            if let Some(build) = first_string(attributes, &["buildNumber"]) {
                parts.push(format!("build {build}"));
            }
            parts.push("activation not assessed".into());
            (title, parts.join(" · "))
        }
        "os.software_license" => {
            let recovered = attributes
                .get("recovered")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let title = if recovered {
                "Recovered configured product key"
            } else {
                "Licensing key not recovered"
            };
            let method = first_string(attributes, &["recoveryMethod"])
                .map(|value| humanize_identifier(&value))
                .unwrap_or_else(|| "Windows licensing evidence".into());
            // Full keys belong only in the explicit reveal-gated metadata field,
            // not in these table-title/summary display projections.
            (title.into(), format!("{method} · activation not assessed"))
        }
        "os.installed_application" => {
            let title = first_string(
                attributes,
                &[
                    "display_name",
                    "product_name",
                    "package_name",
                    "name",
                    "identifier",
                ],
            )
            .unwrap_or_else(|| "Installed application".into());
            let version = first_string(attributes, &["display_version", "version", "build"])
                .map(|value| format!("version {value}"));
            let path = first_string(
                attributes,
                &[
                    "installation_path",
                    "install_path",
                    "bundle_path",
                    "executable_path",
                ],
            );
            let source = first_string(attributes, &["source_path", "receipt_path"])
                .map(|value| format!("evidence {value}"));
            let value = [version, path, source]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.download_origin" => {
            let parent = nested_string(attributes, &["parentEvidence", "path"])
                .or_else(|| nested_string(attributes, &["parentEvidence", "objectId"]));
            let parent_name = parent
                .as_deref()
                .and_then(|value| value.rsplit(['/', '\\']).next())
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            let title = parent_name
                .map(|name| format!("Download origin · {name}"))
                .unwrap_or_else(|| "Windows download origin".into());
            let zone = first_scalar(attributes, &["zoneName"])
                .map(|value| format!("{} zone", humanize_identifier(&value)))
                .or_else(|| {
                    first_scalar(attributes, &["zoneId"]).map(|value| format!("Zone {value}"))
                });
            let host = nested_string(attributes, &["hostUrl", "origin"])
                .or_else(|| nested_string(attributes, &["hostUrl", "safeDisplay"]))
                .or_else(|| nested_string(attributes, &["hostUrl", "host"]));
            let referrer = nested_string(attributes, &["referrerUrl", "origin"])
                .or_else(|| nested_string(attributes, &["referrerUrl", "safeDisplay"]))
                .or_else(|| nested_string(attributes, &["referrerUrl", "host"]))
                .map(|value| format!("referrer {value}"));
            let value = [zone, host, referrer, parent]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.application_usage" | "os.resource_usage" | "os.network_usage" => {
            let application = first_string(attributes, &["application_id"])
                .map(|value| application_display_name(&value))
                .unwrap_or_else(|| "Unresolved application".into());
            let kind = match artifact_type {
                "os.resource_usage" => "Resource usage",
                "os.network_usage" => "Network usage",
                _ => "Application usage",
            };
            let title = format!("{kind} · {application}");
            let mut parts = Vec::new();
            if artifact_type == "os.network_usage" {
                push_labeled_scalar(&mut parts, attributes, "sent", &["bytes_sent"]);
                push_labeled_scalar(&mut parts, attributes, "received", &["bytes_received"]);
                push_labeled_scalar(&mut parts, attributes, "connected", &["connected_time"]);
            } else if artifact_type == "os.resource_usage" {
                push_labeled_scalar(
                    &mut parts,
                    attributes,
                    "foreground cycles",
                    &["foreground_cycle_time", "cpu_cycle_count"],
                );
                push_labeled_scalar(
                    &mut parts,
                    attributes,
                    "background cycles",
                    &["background_cycle_time"],
                );
                push_labeled_scalar(
                    &mut parts,
                    attributes,
                    "energy",
                    &["energy_usage", "energy"],
                );
            }
            if parts.is_empty() {
                if let Some(table) = first_string(attributes, &["source_table"]) {
                    parts.push(table);
                }
                if let Some(user) = first_string(attributes, &["user_sid"]) {
                    parts.push(user);
                }
            }
            let value = parts.join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "fs.mft_record" => {
            let names = attributes.get("fileNames").and_then(|v| v.as_array());
            let title = names
                .into_iter()
                .flatten()
                .filter_map(|n| n["filename"].as_str())
                .collect::<Vec<_>>()
                .join(" · ");
            let index = first_scalar(attributes, &["recordIndex"]).unwrap_or_default();
            let state = match attributes.get("inUse").and_then(|v| v.as_bool()) {
                Some(true) => "Allocated",
                Some(false) => "Unallocated",
                None => "Unknown",
            };
            (
                if title.is_empty() {
                    "NTFS record".into()
                } else {
                    title
                },
                format!("MFT {index} · {state}"),
            )
        }
        "fs.usn_record" => {
            let name = first_string(attributes, &["filename", "name"])
                .unwrap_or_else(|| "USN record".into());
            let usn = first_scalar(attributes, &["usn"]).unwrap_or_default();
            let reasons = attributes
                .get("reason")
                .and_then(|v| v["flags"].as_array())
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            (name, format!("USN {usn} · {reasons}"))
        }
        "os.program_presence" => {
            let title = first_string(
                attributes,
                &["name", "program", "path", "original_file_name"],
            )
            .unwrap_or_else(|| "Program inventory".into());
            let value = [
                first_string(attributes, &["evidence_kind"]),
                first_string(attributes, &["path"]),
                first_string(attributes, &["publisher"]),
                first_string(attributes, &["version"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title, value)
        }
        "os.user_access_logging" => {
            let row = first_scalar(attributes, &["source_row_id"]).unwrap_or_default();
            let count = first_scalar(attributes, &["total_accesses"])
                .map(|n| format!("{n} accesses"))
                .unwrap_or_else(|| "Access timestamp".into());
            (format!("SUM · Client row {row}"), count)
        }
        "os.timeline_activity" => {
            let application = first_string(attributes, &["application_id"])
                .map(|value| application_display_name(&value))
                .or_else(|| first_string(attributes, &["activity_id"]))
                .unwrap_or_else(|| "Windows Timeline activity".into());
            let title = format!("Timeline · {application}");
            let value = [
                first_scalar(attributes, &["activity_type"]).map(|value| format!("type {value}")),
                first_scalar(attributes, &["activity_status"])
                    .map(|value| format!("status {value}")),
                first_string(attributes, &["tag", "group"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "media.thumbnail_cache_entry" | "os.thumbnail_cache" => {
            let identifier = first_string(attributes, &["identifier", "entry_id"])
                .unwrap_or_else(|| "unknown entry".into());
            let title = format!("Thumbnail cache · {identifier}");
            let dimensions = match (
                first_scalar(attributes, &["width", "stored_width"]),
                first_scalar(attributes, &["height", "stored_height"]),
            ) {
                (Some(width), Some(height)) => Some(format!("{width}×{height}")),
                _ => None,
            };
            let value = [
                first_string(attributes, &["cache_type", "cache_file"]),
                first_string(attributes, &["detected_mime"]),
                dimensions,
                first_scalar(attributes, &["data_size"]).map(|value| format!("{value} bytes")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.event_log_record" => {
            let provider = first_string(attributes, &["provider", "provider_name"])
                .unwrap_or_else(|| "Windows event".into());
            let event_id = first_string(attributes, &["event_id"])
                .map(|value| format!("Event {value}"))
                .unwrap_or_else(|| "event".into());
            let title = format!("{provider} · {event_id}");
            let value = [
                action,
                first_string(attributes, &["channel"]),
                first_string(attributes, &["event_record_id"])
                    .map(|value| format!("record {value}")),
                first_string(attributes, &["computer"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.account_credential" => {
            let username = first_string(
                attributes,
                &["username", "target_user_name", "account_name", "user_name"],
            );
            let kind = first_string(attributes, &["credential_kind"])
                .map(|value| humanize_identifier(&value));
            let title = username
                .clone()
                .or_else(|| kind.clone())
                .unwrap_or_else(|| "Account credential".into());
            let value = [
                sid,
                kind,
                first_string(attributes, &["state"]).map(|value| humanize_identifier(&value)),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.system_secret" => {
            let title = first_string(attributes, &["secret_name"])
                .or_else(|| {
                    first_string(attributes, &["credential_kind"])
                        .map(|value| humanize_identifier(&value))
                })
                .unwrap_or_else(|| "System secret".into());
            let value = [
                first_string(
                    attributes,
                    &["username", "target_user_name", "account_name", "user_name"],
                ),
                sid,
                first_string(attributes, &["credential_kind"])
                    .map(|value| humanize_identifier(&value)),
                first_string(attributes, &["state"]).map(|value| humanize_identifier(&value)),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.account" => {
            let title = account.unwrap_or_else(|| "Windows account".into());
            let value = [sid, first_string(attributes, &["full_name"]), action]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.logon_event" | "os.rdp_session" => {
            let action = action.unwrap_or_else(|| {
                if artifact_type == "os.rdp_session" {
                    "Remote session"
                } else {
                    "Logon"
                }
                .into()
            });
            let title = account
                .as_ref()
                .map(|account| format!("{action} · {account}"))
                .unwrap_or_else(|| action.clone());
            let value = [
                first_string(attributes, &["target_domain_name", "account_domain"]),
                account,
                first_string(attributes, &["source_ip"]),
                first_string(attributes, &["logon_type"])
                    .map(|value| format!("logon type {value}")),
                first_string(attributes, &["session_id"]).map(|value| format!("session {value}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.service" => {
            let name = first_string(attributes, &["service_name", "display_name", "name"])
                .unwrap_or_else(|| "Windows service".into());
            let title = action
                .map(|action| format!("{name} · {action}"))
                .unwrap_or_else(|| name.clone());
            let value = first_string(attributes, &["service_path", "image_path", "command_line"])
                .unwrap_or_else(|| title.clone());
            (title, value)
        }
        "os.program_execution" | "os.prefetch_execution" => {
            let path = first_string(
                attributes,
                &[
                    "process_path",
                    "executable_path",
                    "executablePath",
                    "path",
                    "target_path",
                    "name",
                ],
            );
            let name = path
                .as_deref()
                .and_then(|value| value.rsplit(['/', '\\']).next())
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .or_else(|| first_string(attributes, &["executable_name", "executableName"]))
                .unwrap_or_else(|| "Program execution".into());
            let title = action
                .map(|action| format!("{name} · {action}"))
                .unwrap_or_else(|| name.clone());
            let value = first_string(attributes, &["command_line"])
                .or(path)
                .unwrap_or_else(|| title.clone());
            (title, value)
        }
        "os.usb_device" => {
            let name = first_string(
                attributes,
                &[
                    "friendly_name",
                    "device_description",
                    "product",
                    "device_instance_id",
                ],
            )
            .unwrap_or_else(|| "USB storage device".into());
            let value = [
                first_string(attributes, &["vendor"]),
                first_string(attributes, &["product"]),
                first_string(attributes, &["revision"]).map(|value| format!("rev {value}")),
                first_string(attributes, &["device_instance_id"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (name.clone(), if value.is_empty() { name } else { value })
        }
        "os.device" => {
            let name = first_string(attributes, &["name", "device_name", "device_type"])
                .map(|value| humanize_identifier(&value))
                .unwrap_or_else(|| "Windows device".into());
            let value = [
                first_string(attributes, &["address"]),
                first_string(attributes, &["device_id"]),
                first_string(attributes, &["evidence_kind"])
                    .map(|value| humanize_identifier(&value)),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (name.clone(), if value.is_empty() { name } else { value })
        }
        "os.device_connection" => {
            let kind = first_string(attributes, &["connection_kind", "action"])
                .map(|value| humanize_identifier(&value));
            let name = first_string(
                attributes,
                &[
                    "device_description",
                    "device_name",
                    "device_instance_id",
                    "related_device_id",
                    "device_interface_path",
                    "device_id",
                ],
            )
            .unwrap_or_else(|| "Windows device connection".into());
            let title = kind
                .as_ref()
                .map(|kind| format!("{name} · {kind}"))
                .unwrap_or_else(|| name.clone());
            let value = first_string(
                attributes,
                &[
                    "device_instance_id",
                    "device_interface_path",
                    "related_device_id",
                    "device_id",
                ],
            )
            .unwrap_or_else(|| title.clone());
            (title, value)
        }
        "os.volume_mount" => {
            let title = first_string(attributes, &["mount_point", "mount_name"])
                .map(|value| format!("Volume mount · {value}"))
                .unwrap_or_else(|| "Windows volume mount".into());
            let value = first_string(
                attributes,
                &[
                    "target_raw",
                    "target_volume_guid",
                    "volume_guid",
                    "disk_signature_hex",
                ],
            )
            .or_else(|| {
                first_string(attributes, &["partition_offset_bytes"])
                    .map(|value| format!("partition offset {value} bytes"))
            })
            .unwrap_or_else(|| title.clone());
            (title, value)
        }
        "network.wifi" => {
            let name = first_string(attributes, &["ssid", "profile_name", "ssid_hex"])
                .unwrap_or_else(|| "Windows Wi-Fi profile".into());
            let value = [
                first_string(attributes, &["authentication"]),
                first_string(attributes, &["encryption"]),
                first_string(attributes, &["connection_mode"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (name.clone(), if value.is_empty() { name } else { value })
        }
        "network.vpn_config" => {
            let name = first_string(attributes, &["tunnel_name", "vpn_client"])
                .unwrap_or_else(|| "VPN configuration".into());
            let mut parts = Vec::new();
            if let Some(client) = first_string(attributes, &["vpn_client"]) {
                parts.push(client);
            }
            if let Some(peers) = attributes.get("peer_count").and_then(serde_json::Value::as_u64) {
                parts.push(format!("{peers} peer(s)"));
            }
            let value = parts.join(" · ");
            (name.clone(), if value.is_empty() { name } else { value })
        }
        "remote.saved_session" => {
            let title = first_string(
                attributes,
                &["session_name", "name", "host_name", "hostname"],
            )
            .unwrap_or_else(|| "Saved remote session".into());
            let mut parts = Vec::new();
            if let Some(client) = first_string(attributes, &["application", "client"]) {
                parts.push(client);
            }
            if let Some(protocol) = first_string(attributes, &["fs_protocol", "protocol"]) {
                parts.push(protocol);
            }
            let port = attributes
                .get("port_number")
                .or_else(|| attributes.get("port"))
                .and_then(|value| {
                    value
                        .as_u64()
                        .map(|n| n.to_string())
                        .or_else(|| value.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned))
                });
            if let Some(host) = first_string(attributes, &["host_name", "hostname"]) {
                match port {
                    Some(port) => parts.push(format!("{host}:{port}")),
                    None => parts.push(host),
                }
            } else if let Some(port) = port {
                parts.push(format!("port {port}"));
            }
            if let Some(username) = first_string(attributes, &["user_name", "username"]) {
                parts.push(username);
            }
            if let Some(state) = first_string(attributes, &["decryption_state"]) {
                parts.push(state);
            }
            let value = parts.join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "cloud.rclone_remote" => {
            let encrypted = attributes
                .get("config_encrypted")
                .and_then(serde_json::Value::as_bool);
            let title = first_string(attributes, &["remote_name"]).unwrap_or_else(|| {
                if encrypted == Some(true) {
                    "Encrypted Rclone config".into()
                } else {
                    "Rclone remote".into()
                }
            });
            let mut parts = Vec::new();
            if let Some(remote_type) = first_string(attributes, &["remote_type"]) {
                parts.push(remote_type);
            }
            if let Some(target) = first_string(
                attributes,
                &["endpoint", "host", "bucket", "provider", "remote"],
            ) {
                parts.push(target);
            }
            if let Some(is_encrypted) = encrypted {
                parts.push(if is_encrypted {
                    "encrypted config".into()
                } else {
                    "plaintext config".into()
                });
            }
            if let Some(state) = first_string(attributes, &["decryption_state"]) {
                parts.push(state);
            }
            let value = parts.join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "chat.telegram_tdata" => {
            let accounts = attributes
                .get("accounts")
                .and_then(serde_json::Value::as_array);
            let account_count = attributes
                .get("account_count")
                .and_then(serde_json::Value::as_u64)
                .or_else(|| accounts.map(|arr| arr.len() as u64));
            let user_ids: Vec<String> = accounts
                .into_iter()
                .flatten()
                .filter_map(|acc| acc.get("user_id").and_then(serde_json::Value::as_i64))
                .take(3)
                .map(|id| id.to_string())
                .collect();
            let title = match (account_count, user_ids.as_slice()) {
                (Some(1), [uid]) => format!("1 account (user {uid})"),
                (Some(n), []) => {
                    if n == 1 {
                        "1 account".into()
                    } else {
                        format!("{n} accounts")
                    }
                }
                (Some(n), ids) => {
                    let joined = ids.join(", ");
                    if n == 1 {
                        format!("1 account (user {joined})")
                    } else {
                        format!("{n} accounts (users {joined})")
                    }
                }
                (None, _) => first_string(attributes, &["tdata_root"])
                    .unwrap_or_else(|| "Telegram Desktop tdata".into()),
            };
            let mut parts = Vec::new();
            if let Some(state) = first_string(attributes, &["decryption_state"]) {
                parts.push(state);
            }
            if let Some(main_dc) = accounts
                .and_then(|arr| arr.first())
                .and_then(|acc| acc.get("main_dc_id"))
                .and_then(serde_json::Value::as_i64)
            {
                parts.push(format!("DC {main_dc}"));
            }
            if let Some(settings_count) = attributes
                .get("settings")
                .and_then(|s| s.get("parsed_setting_ids"))
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
            {
                if settings_count == 1 {
                    parts.push("1 setting".into());
                } else {
                    parts.push(format!("{settings_count} settings"));
                }
            }
            if let Some(version) = attributes
                .get("tdf_version")
                .and_then(serde_json::Value::as_u64)
                && parts.len() < 2
            {
                parts.push(format!("TDF v{version}"));
            }
            let value = parts.join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "network.interface" => {
            let name = first_string(
                attributes,
                &["name", "description", "device_name", "interface_guid"],
            )
            .unwrap_or_else(|| "Windows network interface".into());
            let value = [
                first_string(attributes, &["dhcp_ip_address"]),
                first_string(attributes, &["domain", "dhcp_domain"]),
                first_string(attributes, &["service_name"]),
                first_string(attributes, &["interface_guid"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (name.clone(), if value.is_empty() { name } else { value })
        }
        "network.share" => {
            let remote = first_string(attributes, &["remote_path"])
                .unwrap_or_else(|| "Windows network share".into());
            let title = first_string(attributes, &["drive_letter"])
                .map(|drive| format!("{drive}: · {remote}"))
                .unwrap_or_else(|| remote.clone());
            let value = [
                first_string(attributes, &["username"]),
                first_string(attributes, &["provider_name"]),
                first_string(attributes, &["profile_name", "profile_sid"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.system_time_change" => {
            let title = action.unwrap_or_else(|| "System time changed".into());
            let value = [
                first_string(attributes, &["previous_time", "old_time"]),
                first_string(attributes, &["new_time", "current_time"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" → ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.security_product" => {
            let title = first_string(
                attributes,
                &[
                    "product_name",
                    "display_name",
                    "provider_kind",
                    "service_name",
                ],
            )
            .unwrap_or_else(|| "Windows security product".into());
            let value = [
                first_string(attributes, &["record_kind"]).map(|value| humanize_identifier(&value)),
                first_string(attributes, &["exclusion_kind"])
                    .map(|value| format!("{} exclusion", humanize_identifier(&value))),
                first_string(attributes, &["exclusion_target"]),
                first_string(attributes, &["service_name"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.firewall_rule" => {
            let title = nested_string(attributes, &["rule_fields", "fields", "name"])
                .or_else(|| first_string(attributes, &["profile", "rule_id"]))
                .map(|value| format!("Firewall · {value}"))
                .unwrap_or_else(|| "Windows Firewall rule".into());
            let value = [
                nested_string(attributes, &["rule_fields", "fields", "action"]),
                nested_string(attributes, &["rule_fields", "fields", "direction"]),
                nested_string(attributes, &["rule_fields", "fields", "protocol"]),
                nested_string(attributes, &["rule_fields", "fields", "application"]),
                first_string(attributes, &["record_kind"]).map(|value| humanize_identifier(&value)),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.audit_policy" => {
            let title = first_string(attributes, &["subcategory", "record_kind", "policy_kind"])
                .map(|value| humanize_identifier(&value))
                .unwrap_or_else(|| "Windows audit policy".into());
            let value = [
                first_string(attributes, &["inclusion_setting"]),
                first_string(attributes, &["exclusion_setting"]),
                first_string(attributes, &["setting_value_raw"]),
                first_string(attributes, &["policy_scope"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        "os.volume_encryption" => {
            let scheme =
                first_string(attributes, &["scheme"]).unwrap_or_else(|| "Volume encryption".into());
            let title = first_string(attributes, &["record_kind"])
                .map(|value| format!("{scheme} · {}", humanize_identifier(&value)))
                .unwrap_or_else(|| scheme.clone());
            let value = [
                first_string(attributes, &["scope"]).map(|value| humanize_identifier(&value)),
                Some("configuration evidence; protection state not inferred".into()),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title, value)
        }
        "os.credential_protection" => {
            let title = first_string(attributes, &["protection_kind", "record_kind"])
                .map(|value| humanize_identifier(&value))
                .unwrap_or_else(|| "Windows credential protection".into());
            let value = first_string(
                attributes,
                &[
                    "metadata_id",
                    "secret_id",
                    "source_path",
                    "registry_key",
                    "interpretation",
                ],
            )
            .unwrap_or_else(|| title.clone());
            (title, value)
        }
        "analysis.security_finding" => {
            let title = first_string(attributes, &["title"])
                .unwrap_or_else(|| "Windows security finding".into());
            let value = [
                first_string(attributes, &["severity"])
                    .map(|value| format!("{} severity", humanize_identifier(&value))),
                first_string(attributes, &["confidence"])
                    .map(|value| format!("{} confidence", humanize_identifier(&value))),
                first_string(attributes, &["setting"]),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            (title.clone(), if value.is_empty() { title } else { value })
        }
        _ => {
            let title = first_string(
                attributes,
                &[
                    "title",
                    "name",
                    "username",
                    "executable_name",
                    "application_name",
                    "target_path",
                    "path",
                    "device_description",
                    "service_name",
                ],
            )
            .unwrap_or_else(|| {
                artifact_type
                    .split('.')
                    .next_back()
                    .unwrap_or(artifact_type)
                    .replace('_', " ")
            });
            let value = first_string(
                attributes,
                &[
                    "value",
                    "summary",
                    "command_line",
                    "target_path",
                    "path",
                    "sid",
                    "device_instance_id",
                    "name",
                    "title",
                ],
            )
            .unwrap_or_else(|| title.clone());
            (title, value)
        }
    }
}

fn push_unique_system_info_part(parts: &mut Vec<String>, candidate: String) {
    let normalized = candidate.to_ascii_lowercase();
    if candidate.trim().is_empty()
        || parts
            .iter()
            .any(|existing| existing.to_ascii_lowercase().contains(&normalized))
    {
        return;
    }
    parts.push(candidate);
}

fn first_string(
    attributes: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<String> {
    keys.iter()
        .find_map(|key| attributes.get(*key).and_then(serde_json::Value::as_str))
        .map(ToOwned::to_owned)
}

fn first_scalar(
    attributes: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<String> {
    keys.iter()
        .find_map(|key| attributes.get(*key).and_then(display_scalar))
}

fn nested_string(
    attributes: &serde_json::Map<String, serde_json::Value>,
    path: &[&str],
) -> Option<String> {
    let (first, remaining) = path.split_first()?;
    let mut value = attributes.get(*first)?;
    for component in remaining {
        value = value.as_object()?.get(*component)?;
    }
    display_scalar(value)
}

fn display_scalar(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(value) if !value.trim().is_empty() => Some(value.clone()),
        serde_json::Value::Number(value) => Some(value.to_string()),
        serde_json::Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn humanize_identifier(value: &str) -> String {
    let words = value.replace(['_', '-'], " ");
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut characters = words.chars();
    match characters.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), characters.as_str()),
        None => value.to_owned(),
    }
}

fn application_display_name(value: &str) -> String {
    value
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(value)
        .to_owned()
}

fn push_labeled_scalar(
    parts: &mut Vec<String>,
    attributes: &serde_json::Map<String, serde_json::Value>,
    label: &str,
    keys: &[&str],
) {
    if let Some(value) = first_scalar(attributes, keys) {
        parts.push(format!("{label} {value}"));
    }
}

fn infer_domain(url: Option<&str>) -> Option<String> {
    let url = url?;
    let remainder = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = remainder.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    (!host.is_empty()).then(|| host.to_owned())
}

fn truncate(value: &str, max_chars: usize) -> String {
    if value.len() <= max_chars {
        return value.to_owned();
    }
    value.chars().take(max_chars).collect()
}

fn ntfs_named_stream_file_record(
    case_id: &str,
    source: &DataSourceRecord,
    stream: &ImageNamedStream,
) -> FileRecord {
    FileRecord {
        id: stream.file_id.clone(),
        case_id: case_id.into(),
        data_source_id: source.id.clone(),
        parent_id: stream.parent_file_id.clone(),
        name: stream.name.clone(),
        path: stream.source_path.clone(),
        extension: String::new(),
        mime_type: "application/octet-stream".into(),
        acquisition_mime_type: "application/octet-stream".into(),
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: Some(stream.size),
        modified_at: None,
        created_at: None,
        accessed_at: None,
        hash: None,
        kind: "file".into(),
        allocation: "allocated".into(),
        artifact_count: 0,
        tags: vec![],
        owner: None,
        permissions: None,
        preview_text: None,
        content_path: None,
        derivation_depth: 0,
        content_sha256: None,
        ancestry_hashes: Vec::new(),
    }
}

fn bitlocker_file_record(
    case_id: &str,
    source: &DataSourceRecord,
    object: crate::bitlocker::BitlockerObject,
    root_ids: &HashSet<String>,
) -> FileRecord {
    let entry_type = object
        .metadata
        .get("entry_type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let is_directory = entry_type == "directory";
    let extension = (!is_directory)
        .then(|| {
            Path::new(&object.name)
                .extension()
                .map(|value| value.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let mime_type = if is_directory {
        "inode/directory".to_owned()
    } else {
        mime_guess::from_path(&object.name)
            .first_or_octet_stream()
            .essence_str()
            .to_owned()
    };
    let timestamps = object.metadata.get("timestamps");
    let time = |field: &str| {
        let nanoseconds = timestamps?.get(field)?.as_i64()?;
        let seconds = nanoseconds.div_euclid(1_000_000_000);
        let nanos = nanoseconds.rem_euclid(1_000_000_000) as u32;
        DateTime::<Utc>::from_timestamp(seconds, nanos)
            .map(|value| value.to_rfc3339_opts(SecondsFormat::Millis, true))
    };
    let uid = object
        .metadata
        .get("uid")
        .and_then(serde_json::Value::as_u64);
    let gid = object
        .metadata
        .get("gid")
        .and_then(serde_json::Value::as_u64);
    let owner = match (uid, gid) {
        (None, None) => None,
        (uid, gid) => Some(format!(
            "{}:{}",
            uid.map(|value| value.to_string())
                .unwrap_or_else(|| "-".into()),
            gid.map(|value| value.to_string())
                .unwrap_or_else(|| "-".into())
        )),
    };
    let mode = object
        .metadata
        .get("mode")
        .and_then(serde_json::Value::as_u64);
    FileRecord {
        id: crate::bitlocker::encoded_file_id(&source.id, &object.object_id),
        case_id: case_id.to_owned(),
        data_source_id: source.id.clone(),
        parent_id: object.parent_id.as_deref().and_then(|parent| {
            (!root_ids.contains(parent))
                .then(|| crate::bitlocker::encoded_file_id(&source.id, parent))
        }),
        name: object.name,
        path: object.path.trim_start_matches('/').to_owned(),
        extension,
        mime_type: mime_type.clone(),
        acquisition_mime_type: mime_type,
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: object
            .metadata
            .get("size")
            .and_then(serde_json::Value::as_u64),
        modified_at: time("modified_unix_ns"),
        created_at: time("created_unix_ns"),
        accessed_at: time("accessed_unix_ns"),
        hash: None,
        kind: if is_directory {
            "directory".into()
        } else {
            "file".into()
        },
        allocation: if object.allocation == "allocated" {
            "allocated".into()
        } else {
            "deleted".into()
        },
        artifact_count: 0,
        tags: vec![],
        owner,
        permissions: mode.map(|mode| format!("{:04o}", mode & 0o7777)),
        preview_text: None,
        content_path: None,
        derivation_depth: 0,
        content_sha256: None,
        ancestry_hashes: Vec::new(),
    }
}

fn row_blob<'a>(row: &'a rusqlite::Row<'_>, col: usize) -> rusqlite::Result<&'a [u8]> {
    let value = row.get_ref(col)?;
    value.as_blob().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(col, value.data_type(), Box::new(error))
    })
}

fn tsk_file_record(
    case_id: &str,
    source: &DataSourceRecord,
    row: &rusqlite::Row<'_>,
) -> AppResult<FileRecord> {
    let object_id: i64 = row.get(0)?;
    let parent_object_id: Option<i64> = row.get(1)?;
    let fs_object_id: Option<i64> = row.get(2)?;
    let stored_name = decode_tsk_catalog_text(row_blob(row, 3)?, TskCatalogTextKind::Component);
    let parent_path = decode_tsk_catalog_text(row_blob(row, 4)?, TskCatalogTextKind::Path);
    let stored_extension = decode_tsk_catalog_text(row_blob(row, 5)?, TskCatalogTextKind::Component);
    let stored_mime = decode_tsk_catalog_text(row_blob(row, 6)?, TskCatalogTextKind::Component);
    let stored_size: Option<i64> = row.get(7)?;
    let created: Option<i64> = row.get(8)?;
    let modified: Option<i64> = row.get(9)?;
    let accessed: Option<i64> = row.get(10)?;
    let directory_type: i64 = row.get(11)?;
    let metadata_type: i64 = row.get(12)?;
    let directory_flags: i64 = row.get(13)?;
    let metadata_flags: i64 = row.get(14)?;
    let mode: i64 = row.get(15)?;
    let uid: Option<i64> = row.get(16)?;
    let gid: Option<i64> = row.get(17)?;

    let is_directory = metadata_type == 2 || matches!(directory_type, 3 | 11);
    let name = if stored_name.is_empty() {
        format!("Filesystem {}", fs_object_id.unwrap_or(object_id))
    } else {
        stored_name
    };
    let path = if parent_path.is_empty() {
        name.clone()
    } else if name.starts_with('/') {
        name.clone()
    } else {
        format!("{}/{}", parent_path.trim_end_matches('/'), name)
            .trim_start_matches('/')
            .to_owned()
    };
    let extension = if is_directory {
        String::new()
    } else if stored_extension.is_empty() {
        Path::new(&name)
            .extension()
            .map(|value| value.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default()
    } else {
        stored_extension.to_ascii_lowercase()
    };
    let mime_type = if is_directory {
        "inode/directory".into()
    } else if stored_mime.is_empty() {
        mime_guess::from_path(&name)
            .first_or_octet_stream()
            .essence_str()
            .to_owned()
    } else {
        stored_mime
    };
    let unallocated = directory_flags & 2 != 0 || metadata_flags & 2 != 0;
    let owner = match (uid, gid) {
        (None, None) => None,
        (uid, gid) => Some(format!(
            "{}:{}",
            uid.map(|value| value.to_string())
                .unwrap_or_else(|| "-".into()),
            gid.map(|value| value.to_string())
                .unwrap_or_else(|| "-".into())
        )),
    };

    Ok(FileRecord {
        id: format!("{}:tsk:{object_id}", source.id),
        case_id: case_id.into(),
        data_source_id: source.id.clone(),
        parent_id: parent_object_id.map(|id| format!("{}:tsk:{id}", source.id)),
        name,
        path,
        extension,
        mime_type: mime_type.clone(),
        acquisition_mime_type: mime_type,
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: (!is_directory).then(|| stored_size.unwrap_or(0).max(0) as u64),
        modified_at: tsk_time(modified),
        created_at: tsk_time(created),
        accessed_at: tsk_time(accessed),
        hash: None,
        kind: if is_directory {
            "directory".into()
        } else {
            "file".into()
        },
        allocation: if unallocated {
            "deleted".into()
        } else {
            "allocated".into()
        },
        artifact_count: 0,
        tags: vec![],
        owner,
        permissions: (mode > 0).then(|| format!("{:04o}", mode & 0o7777)),
        preview_text: None,
        content_path: None,
        derivation_depth: 0,
        content_sha256: None,
        ancestry_hashes: Vec::new(),
    })
}

fn tsk_time(value: Option<i64>) -> Option<String> {
    let seconds = value.filter(|value| *value > 0)?;
    DateTime::<Utc>::from_timestamp(seconds, 0)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Millis, true))
}

// Only original directory evidence uses these handles. Derived backing and
// image extraction have separate staging policies and remain unchanged.
fn map_execution_geometry_error(error: EvidenceError, light: bool) -> AppError {
    if light && matches!(error, EvidenceError::SourceChanged) {
        AppError::Unavailable(LIGHT_BUDGET_CHANGED.into())
    } else {
        map_staging_evidence_error(error)
    }
}

fn map_staging_evidence_error(error: EvidenceError) -> AppError {
    match error {
        EvidenceError::DirectoryEntryLimitExceeded { .. }
        | EvidenceError::DirectoryEntryNameTooLong { .. }
        | EvidenceError::DirectoryNameBytesExceeded { .. }
        | EvidenceError::ReadTooLarge { .. } => AppError::PayloadTooLarge(error.to_string()),
        EvidenceError::CapabilityUnavailable(_) => AppError::Unavailable(error.to_string()),
        _ => AppError::Conflict(format!("original evidence access failed: {error}")),
    }
}

fn open_staging_parent(
    root: &EvidenceRoot,
    relative: &Path,
) -> AppResult<Option<EvidenceDirectory>> {
    // No basename means an indexed path is not a regular-file candidate.
    if relative.file_name().is_none() {
        return Err(AppError::BadRequest(
            "original evidence has no basename".into(),
        ));
    }
    let parent = relative.parent().unwrap_or(Path::new(""));
    if parent.as_os_str().is_empty() {
        root.verify_root().map_err(map_staging_evidence_error)?;
        Ok(None)
    } else {
        root.open_dir(parent)
            .map(Some)
            .map_err(map_staging_evidence_error)
    }
}

fn open_staging_parent_cached<'a>(
    root: &EvidenceRoot,
    relative: &Path,
    cache: &'a mut HashMap<PathBuf, EvidenceDirectory>,
) -> AppResult<Option<&'a EvidenceDirectory>> {
    // No basename means an indexed path is not a regular-file candidate.
    if relative.file_name().is_none() {
        return Err(AppError::BadRequest(
            "original evidence has no basename".into(),
        ));
    }
    let parent = relative.parent().unwrap_or(Path::new(""));
    if parent.as_os_str().is_empty() {
        root.verify_root().map_err(map_staging_evidence_error)?;
        return Ok(None);
    }
    if !cache.contains_key(parent) {
        if cache.len() >= MAX_STAGING_PARENT_CACHE_HANDLES {
            cache.clear();
        }
        let dir = root.open_dir(parent).map_err(map_staging_evidence_error)?;
        cache.insert(parent.to_path_buf(), dir);
    }
    Ok(cache.get(parent))
}

fn open_staging_child(
    root: &EvidenceRoot,
    parent: Option<&EvidenceDirectory>,
    name: &std::ffi::OsStr,
) -> Result<EvidenceFile, EvidenceError> {
    match parent {
        Some(parent) => parent.open_file(name),
        None => root.open_file(name),
    }
}

fn open_staging_dir(
    root: &EvidenceRoot,
    parent: Option<&EvidenceDirectory>,
    name: &std::ffi::OsStr,
) -> Result<EvidenceDirectory, EvidenceError> {
    match parent {
        Some(parent) => parent.open_dir(name),
        None => root.open_dir(name),
    }
}

fn staging_entries(
    root: &EvidenceRoot,
    parent: Option<&EvidenceDirectory>,
) -> AppResult<Vec<martyrdom_evidence::EvidenceDirectoryEntry>> {
    let options = DirectoryEnumerationOptions::default();
    match parent {
        Some(parent) => parent.entries(options),
        None => root.entries(options),
    }
    .map_err(map_staging_evidence_error)
}

#[cfg(test)]
fn copy_staging_evidence_prefix(
    root: &EvidenceRoot,
    file: &EvidenceFile,
    expected_logical_size: u64,
    prefix_length: u64,
    destination: &Path,
) -> AppResult<()> {
    copy_staging_evidence_prefix_checked(
        root,
        file,
        expected_logical_size,
        prefix_length,
        destination,
        false,
    )
}

fn copy_staging_evidence_prefix_checked(
    root: &EvidenceRoot,
    file: &EvidenceFile,
    expected_logical_size: u64,
    prefix_length: u64,
    destination: &Path,
    light: bool,
) -> AppResult<()> {
    root.verify_root().map_err(map_staging_evidence_error)?;
    if file.len() != expected_logical_size
        || prefix_length > expected_logical_size
        || prefix_length > FILE_TYPE_PREFIX_BYTES
    {
        return Err(AppError::Conflict(
            "original evidence geometry changed before prefix staging".into(),
        ));
    }
    // Only the already-open evidence capability can supply original bytes.
    // These are point-in-time geometry checks, not an immutable content
    // snapshot: same-size writes and resize-then-restore can go undetected.
    // No pathname fallback or full-file read is permitted for a prefix.
    file.verify_geometry()
        .map_err(|error| map_execution_geometry_error(error, light))?;
    let bytes = file
        .read_at(0, prefix_length as usize)
        .map_err(map_staging_evidence_error)?;
    file.verify_geometry()
        .map_err(|error| map_execution_geometry_error(error, light))?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut output = options.open(destination)?;
    output.write_all(&bytes)?;
    output.flush()?;
    if output.metadata()?.len() != prefix_length || file.len() != expected_logical_size {
        return Err(AppError::Conflict(
            "original evidence prefix or geometry changed while staging".into(),
        ));
    }
    root.verify_root().map_err(map_staging_evidence_error)?;
    Ok(())
}

fn copy_staging_evidence(
    root: &EvidenceRoot,
    file: &EvidenceFile,
    destination: &Path,
) -> AppResult<()> {
    const CHUNK: usize = 1024 * 1024;
    root.verify_root().map_err(map_staging_evidence_error)?;
    let mut writer = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)?,
    );
    let mut offset = 0_u64;
    while offset < file.len() {
        let length = (file.len() - offset).min(CHUNK as u64) as usize;
        let bytes = file
            .read_at(offset, length)
            .map_err(map_staging_evidence_error)?;
        writer.write_all(&bytes)?;
        offset += length as u64;
    }
    writer.flush()?;
    root.verify_root().map_err(map_staging_evidence_error)?;
    Ok(())
}

fn validate_enumeration_directory(root: &Path, path: &Path) -> AppResult<PathBuf> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AppError::BadRequest(
            "enumeration path is not a real directory".into(),
        ));
    }
    let resolved = path.canonicalize()?;
    if !resolved.starts_with(root) {
        return Err(AppError::BadRequest(
            "enumeration path escaped the evidence root".into(),
        ));
    }
    Ok(resolved)
}

pub fn validate_directory_root(path: &Path) -> AppResult<PathBuf> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| AppError::BadRequest(format!("data source is not accessible: {error}")))?;
    if metadata.file_type().is_symlink() {
        return Err(AppError::BadRequest(
            "data-source root may not be a symbolic link".into(),
        ));
    }
    if !metadata.is_dir() {
        return Err(AppError::BadRequest(
            "directory source must point to a directory".into(),
        ));
    }
    path.canonicalize().map_err(|error| {
        AppError::BadRequest(format!("could not canonicalize data source: {error}"))
    })
}

fn file_record(
    case_id: &str,
    source_id: &str,
    id: String,
    parent_id: Option<String>,
    absolute: &Path,
    relative: &Path,
    metadata: &fs::Metadata,
    is_directory: bool,
) -> FileRecord {
    let name = if relative == Path::new(".") {
        absolute
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| absolute.display().to_string())
    } else {
        relative
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let extension = if is_directory {
        String::new()
    } else {
        absolute
            .extension()
            .map(|value| value.to_string_lossy().to_lowercase())
            .unwrap_or_default()
    };
    let mime_type = if is_directory {
        "inode/directory".into()
    } else if extension.is_empty() {
        "application/octet-stream".into()
    } else {
        mime_guess::from_ext(&extension)
            .first_or_octet_stream()
            .essence_str()
            .to_owned()
    };
    FileRecord {
        id,
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        parent_id,
        name,
        path: relative.to_string_lossy().replace('\\', "/"),
        extension,
        mime_type: mime_type.clone(),
        acquisition_mime_type: mime_type,
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: (!is_directory).then_some(metadata.len()),
        modified_at: metadata.modified().ok().map(system_time),
        created_at: metadata.created().ok().map(system_time),
        accessed_at: metadata.accessed().ok().map(system_time),
        hash: None,
        kind: if is_directory {
            "directory".into()
        } else {
            "file".into()
        },
        allocation: "allocated".into(),
        artifact_count: 0,
        tags: vec![],
        owner: None,
        permissions: permissions(metadata),
        preview_text: None,
        content_path: None,
        derivation_depth: 0,
        content_sha256: None,
        ancestry_hashes: Vec::new(),
    }
}

fn system_time(value: SystemTime) -> String {
    DateTime::<Utc>::from(value).to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[cfg(unix)]
fn permissions(metadata: &fs::Metadata) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    Some(format!("{:04o}", metadata.permissions().mode() & 0o7777))
}

#[cfg(not(unix))]
fn permissions(_: &fs::Metadata) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppState, plugins::TechniqueCatalog};
    use tempfile::tempdir;

    fn handoff_candidate(id: &str, path: &str) -> TechniqueCandidate {
        TechniqueCandidate {
            file_id: id.into(),
            relative_path: PathBuf::from(path),
            size: 1,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        }
    }

    #[test]
    fn same_run_keychain_scope_is_exact_user_and_application() {
        let chrome = VecDeque::from([
            handoff_candidate(
                "a",
                "Users/alice/Library/Application Support/Google/Chrome/Default/Login Data",
            ),
            handoff_candidate(
                "b",
                "Users/alice/Library/Application Support/Google/Chrome/Profile 1/Cookies",
            ),
        ]);
        let scope = same_run_safe_storage_scope("org.martyrdom.browser.chromium", &chrome).unwrap();
        assert_eq!(scope.macos_user, "alice");
        assert_eq!(scope.services, vec!["Chrome Safe Storage"]);

        let mixed_users = VecDeque::from([
            handoff_candidate(
                "a",
                "Users/alice/Library/Application Support/Slack/Login Data",
            ),
            handoff_candidate("b", "Users/bob/Library/Application Support/Slack/Cookies"),
        ]);
        assert!(
            same_run_safe_storage_scope("org.martyrdom.chat.electron-secrets", &mixed_users)
                .is_err()
        );

        let mixed_apps = VecDeque::from([
            handoff_candidate(
                "a",
                "Users/alice/Library/Application Support/Slack/Login Data",
            ),
            handoff_candidate(
                "b",
                "Users/alice/Library/Application Support/Signal/Cookies",
            ),
        ]);
        assert!(
            same_run_safe_storage_scope("org.martyrdom.chat.electron-secrets", &mixed_apps)
                .is_err()
        );
    }

    #[test]
    fn optional_workers_skip_only_absent_configuration() {
        for (id, reason, explicit) in [
            (
                "org.martyrdom.object.detection",
                "provider",
                json!({"enabled": true}),
            ),
            (
                "org.martyrdom.interesting.files",
                "rule sets",
                json!({"ruleSets": null}),
            ),
            (
                "org.martyrdom.yara.analyzer",
                "rules",
                json!({"rules": false}),
            ),
        ] {
            let check = |config: serde_json::Value| {
                optional_technique_preflight(id, || {
                    Ok(ProtocolStartConfig {
                        values: config.as_object().unwrap().clone(),
                        analysis_secrets: BTreeMap::new(),
                        firefox_primary_password: None,
                        chromium_safe_storage_password: None,
                        chromium_master_key_hex: None,
                        electron_safe_storage_password: None,
                        electron_master_key_hex: None,
                    })
                })
                .unwrap()
            };
            for config in [json!({}), json!({"maxInputBytes": 1024})] {
                let result = check(config).unwrap();
                assert_eq!(result.status, "skipped");
                assert_eq!(result.phase, "missing-configuration");
                assert!(result.message.contains(reason));
                assert!(result.error.is_none());
            }
            assert!(check(explicit).is_none());
        }
    }

    #[test]
    fn optional_preflight_propagates_errors_and_leaves_other_workers_alone() {
        let result = optional_technique_preflight("org.martyrdom.interesting.files", || {
            Err(AppError::BadRequest("invalid configuration".into()))
        });
        assert!(matches!(result, Err(AppError::BadRequest(_))));
        assert!(
            optional_technique_preflight("org.martyrdom.hash.lookup", || unreachable!())
                .unwrap()
                .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    struct TestDescendant {
        handle: Option<std::os::fd::OwnedFd>,
        marker: PathBuf,
    }

    #[cfg(target_os = "linux")]
    impl TestDescendant {
        fn open(pid: u32, marker: PathBuf) -> std::io::Result<Self> {
            use std::os::fd::FromRawFd;
            let mut retained = Self {
                handle: None,
                marker,
            };
            // The fixture waits for an acknowledgement before it may exit.
            // Retain kernel identity before releasing it; never signal by PID.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            retained.handle = Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as libc::c_int) });
            Ok(retained)
        }

        fn exited(&self) -> bool {
            use std::os::fd::AsRawFd;
            let mut fd = libc::pollfd {
                fd: self.handle.as_ref().unwrap().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            unsafe { libc::poll(&mut fd, 1, 0) > 0 && fd.revents & libc::POLLIN != 0 }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for TestDescendant {
        fn drop(&mut self) {
            use std::os::fd::AsRawFd;
            // On pidfd setup failure, ask only our fixture to exit/release its
            // parent through private files. No stale numeric-PID fallback.
            let _ = fs::write(self.marker.with_extension("stop"), b"stop");
            let _ = fs::write(self.marker.with_extension("ack"), b"release");
            if let Some(handle) = &self.handle {
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        handle.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                }
                let mut fd = libc::pollfd {
                    fd: handle.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                unsafe {
                    libc::poll(&mut fd, 1, 1_000);
                }
            }
        }
    }

    fn source_for_test() -> DataSourceRecord {
        DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "image.img".into(),
            path: "/evidence/image.img".into(),
            canonical_path: "/evidence/image.img".into(),
            kind: "disk-image".into(),
            status: "ingesting".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: now(),
            updated_at: now(),
        }
    }

    #[test]
    fn tsk_name_filter_excludes_only_exact_dot_entries() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE tsk_files(name TEXT); \
                 INSERT INTO tsk_files VALUES('.'),('..'),(CAST(X'2E' AS BLOB)), \
                    (CAST(X'2E2E' AS BLOB)),(CAST(X'FF' AS TEXT));",
            )
            .unwrap();
        let count = connection
            .query_row(
                "SELECT COUNT(*) FROM tsk_files \
                 WHERE CAST(name AS BLOB) NOT IN (X'2E',X'2E2E')",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn imports_tsk_rows_with_non_utf8_names_without_loss() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let mut statement = connection
            .prepare(
                "WITH sample(name,parent_path,extension,mime_type) AS (VALUES( \
                    CAST(X'41ff00' AS TEXT), \
                    CAST(X'2f6c6f73742b666f756e642fff2f' AS TEXT), \
                    CAST(X'ff' AS TEXT),'')) \
                 SELECT 7,NULL,1,CAST(name AS BLOB),CAST(parent_path AS BLOB), \
                    CAST(extension AS BLOB),CAST(mime_type AS BLOB), \
                    12,NULL,NULL,NULL,5,1,1,1,420,1000,1001 FROM sample",
            )
            .unwrap();
        let mut rows = statement.query([]).unwrap();
        let row = rows.next().unwrap().unwrap();
        let record = tsk_file_record("case", &source_for_test(), row).unwrap();

        assert_eq!(record.name, "__tsk_raw_hex_41ff00__");
        assert_eq!(
            record.path,
            "lost+found/__tsk_raw_hex_ff__/__tsk_raw_hex_41ff00__"
        );
        assert_eq!(record.extension, "__tsk_raw_hex_ff__");
        assert_eq!(record.size, Some(12));
        assert_eq!(record.owner.as_deref(), Some("1000:1001"));
    }

    fn candidate(index: usize, size: u64) -> TechniqueCandidate {
        TechniqueCandidate {
            file_id: format!("file-{index}"),
            relative_path: PathBuf::from(format!("file-{index}.bin")),
            size,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        }
    }

    fn scheduled_for_test(definition: TechniqueDefinition) -> ScheduledTechnique {
        let technique_id = definition.manifest.id.clone();
        let technique_version = definition.manifest.version.clone();
        ScheduledTechnique {
            definition,
            job: JobRecord {
                id: "job".into(),
                case_id: "case".into(),
                data_source_id: "source".into(),
                technique_id: Some(technique_id.clone()),
                technique_version: Some(technique_version.clone()),
                parent_job_id: None,
                status: "running".into(),
                phase: "parsing".into(),
                processed: 0,
                total: Some(1),
                warning_count: 0,
                message: String::new(),
                error: None,
                created_at: now(),
                started_at: Some(now()),
                completed_at: None,
            },
            run: ModuleRunRecord {
                id: "module-run".into(),
                case_id: "case".into(),
                data_source_id: "source".into(),
                job_id: "job".into(),
                technique_id,
                technique_version,
                status: "running".into(),
                processed: 0,
                artifact_count: 0,
                warning_count: 0,
                message: String::new(),
                error: None,
                created_at: now(),
                started_at: Some(now()),
                completed_at: None,
            },
            run_config: TechniqueRunConfig::default(),
        }
    }

    fn scheduled_embedded() -> ScheduledTechnique {
        let definition = TechniqueCatalog::bundled()
            .unwrap()
            .resolve_selection(
                Some(&["org.martyrdom.embedded.extraction".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        scheduled_for_test(definition)
    }

    fn scheduled_deleted_recovery() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.filesystem.deleted-recovery".into();
        technique.definition.manifest.outputs = vec!["file.deleted_recovery".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_windows_account_secrets() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.windows.account-secrets".into();
        technique.definition.manifest.outputs =
            vec!["os.account_credential".into(), "os.system_secret".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    const WINDOWS_WIFI_TEST_GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
    const WINDOWS_WIFI_TEST_KEY_MATERIAL: &str = "01000000D08C9DDF0115D1118C7A00C04FC297EB0100000033F19F5EE340BE4A8A2E2B4E62BD0CC600000000020000000000106600000001000020000000DEADBEEFCAFEBABE0011223344556677DEADBEEFCAFEBABE0011223344556677000000000E8000000002000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000051E2C9E20723EF48230A95FCEBBA31AF8BC567EDABBBD958F6E42E4CCE9236C240000000538815E34921B886D09A9CEAD4024E596A73C9C3B53E37A4481D05D7097751049323C613F78C8BD0D8A3AAAB8BF9FBC966E87526245734D0C781DFE0214B1D70";

    fn windows_wifi_test_profile() -> Vec<u8> {
        format!(
            "<WLANProfile><MSM><security><sharedKey><protected>true</protected><keyMaterial>{WINDOWS_WIFI_TEST_KEY_MATERIAL}</keyMaterial></sharedKey></security></MSM></WLANProfile>"
        )
        .into_bytes()
    }

    fn scheduled_windows_wifi_recovery() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.windows.wifi-recovery".into();
        technique.definition.manifest.outputs = vec!["network.wifi".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_windows_credential_recovery() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.windows.credential-recovery".into();
        technique.definition.manifest.outputs = vec!["os.account_credential".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_chromium() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.browser.chromium".into();
        technique.definition.manifest.outputs = vec!["web.login".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_keepass_recovery() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.password.keepass-recovery".into();
        technique.definition.manifest.outputs = vec!["password.vault_entry".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_aes_recovery() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.crypto.aes-recovery".into();
        technique.definition.manifest.outputs = vec!["file.decrypted".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_electron_secrets() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.chat.electron-secrets".into();
        technique.definition.manifest.outputs = vec!["file.decrypted".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_zoom_native() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.chat.zoom-native-db".into();
        technique.definition.manifest.outputs = vec!["file.decrypted".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_android_backup_recovery() -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = "org.martyrdom.android.adb-backup-recovery".into();
        technique.definition.manifest.outputs = vec!["mobile.backup_recovery".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn scheduled_derived_recovery(id: &str) -> ScheduledTechnique {
        let mut technique = scheduled_embedded();
        technique.definition.manifest.id = id.into();
        technique.definition.manifest.outputs = vec!["file.decrypted".into()];
        technique.run.technique_id = technique.definition.manifest.id.clone();
        technique
    }

    fn derived_frame_fixture(
        temp: &tempfile::TempDir,
    ) -> (PathBuf, HashMap<String, StagedInput>, serde_json::Value) {
        let output = temp.path().join("output");
        create_private_directory(&output).unwrap();
        let child_dir = output.join("input");
        create_private_directory(&child_dir).unwrap();
        let child = child_dir.join("child.txt");
        fs::write(&child, b"child").unwrap();
        let digest = {
            let mut hasher = Sha256::new();
            hasher.update(b"child");
            hex_digest(hasher.finalize().as_slice())
        };
        let input = StagedInput {
            input_id: "input-1".into(),
            worker_run_id: "worker-1".into(),
            file_id: "parent".into(),
            source_path: "archive.zip".into(),
            staged_path: temp.path().join("archive.zip"),
            companions: Vec::new(),
            metadata: serde_json::Map::from_iter([
                ("source_path".into(), json!("archive.zip")),
                ("size".into(), json!(1)),
            ]),
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        };
        let frame = json!({
            "type":"derived_file",
            "input_id":"input-1",
            "path":child,
            "relative_path":"folder/child.txt",
            "name":"child.txt",
            "relationship":"archive_member",
            "size":5,
            "sha256":digest,
        });
        (
            output.canonicalize().unwrap(),
            HashMap::from([(input.input_id.clone(), input)]),
            frame,
        )
    }

    #[test]
    fn live_single_input_batch_expires_before_complete_and_drains_once() {
        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let source = source_for_test();
        let mut technique = scheduled_embedded();
        let (_, inputs, _) = derived_frame_fixture(&temp);
        let mut pending = PendingArtifacts::default();
        let mut ready = true;
        let mut outcome = TechniqueOutcome::default();
        let mut completed = HashSet::new();
        let mut claims = DerivedClaims::default();
        let kind = technique.definition.manifest.outputs[0].clone();
        let mut deadline = None;
        for title in ["first", "second"] {
            let frame = json!({"type":"artifact", "input_id":"input-1", "artifact":{
                "type":kind, "category":"data", "attributes":{"title":title},
                "provenance":{}, "sensitivity":"normal"
            }});
            state
                .ingest
                .handle_protocol_frame(
                    &source,
                    &mut technique,
                    &inputs,
                    frame,
                    &mut ready,
                    &mut outcome,
                    &mut pending,
                    &mut completed,
                    None,
                    &mut claims,
                )
                .unwrap();
            let first = *deadline.get_or_insert(pending.deadline.unwrap());
            assert_eq!(pending.deadline, Some(first));
            assert!(!pending.due(first - Duration::from_millis(1)));
            assert!(pending.due(first));
        }
        assert_eq!(technique.run.artifact_count, 0);
        let sequence = state.ingest.artifact_batch_sequence.load(Ordering::Acquire);
        pending
            .flush(&state.ingest, &source, &mut technique)
            .unwrap();
        assert!(completed.is_empty());
        assert!(pending.rows.is_empty() && pending.deadline.is_none());
        assert_eq!(pending.bytes, 0);
        pending
            .flush(&state.ingest, &source, &mut technique)
            .unwrap();
        assert_eq!(technique.run.artifact_count, 2);
        assert_eq!(
            state.ingest.artifact_batch_sequence.load(Ordering::Acquire),
            sequence + 1
        );
    }

    #[test]
    fn derived_frame_rejects_traversal_hash_mismatch_and_oversize() {
        let temp = tempdir().unwrap();
        let (output, inputs, valid) = derived_frame_fixture(&temp);
        let technique = scheduled_embedded();
        let mut config = Config::for_data_dir(temp.path().join("state"));
        let claims = DerivedClaims::default();
        assert!(
            validate_derived_file_frame(&valid, &inputs, &output, &technique, &claims, &config,)
                .is_ok()
        );

        let mut traversal = valid.clone();
        traversal["relative_path"] = json!("../escape.txt");
        assert!(
            validate_derived_file_frame(
                &traversal,
                &inputs,
                &output,
                &technique,
                &claims,
                &config,
            )
            .is_err()
        );

        let mut portable_traversal = valid.clone();
        portable_traversal["relative_path"] = json!("..\\escape.txt");
        assert!(
            validate_derived_file_frame(
                &portable_traversal,
                &inputs,
                &output,
                &technique,
                &claims,
                &config,
            )
            .is_err()
        );

        let mut mismatch = valid.clone();
        mismatch["sha256"] = json!("0".repeat(64));
        assert!(
            validate_derived_file_frame(&mismatch, &inputs, &output, &technique, &claims, &config,)
                .is_err()
        );

        config.max_derived_bytes = 4;
        assert!(
            validate_derived_file_frame(&valid, &inputs, &output, &technique, &claims, &config,)
                .is_err()
        );
    }

    #[test]
    fn recovered_deleted_relationship_is_scoped_to_deleted_recovery() {
        let temp = tempdir().unwrap();
        let (output, inputs, mut frame) = derived_frame_fixture(&temp);
        frame["relationship"] = json!("recovered_deleted_file");
        let config = Config::for_data_dir(temp.path().join("state"));
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_deleted_recovery(),
                &DerivedClaims::default(),
                &config,
            )
            .is_ok()
        );
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &config,
            )
            .is_err()
        );
    }

    #[test]
    fn decrypted_copy_relationship_is_scoped_to_aes_recovery() {
        let temp = tempdir().unwrap();
        let (output, inputs, mut frame) = derived_frame_fixture(&temp);
        frame["relationship"] = json!("decrypted_copy");
        let config = Config::for_data_dir(temp.path().join("state"));
        let aes = scheduled_aes_recovery();
        let electron = scheduled_electron_secrets();
        let zoom = scheduled_zoom_native();
        let mut dropbox = scheduled_zoom_native();
        dropbox.definition.manifest.id = "org.martyrdom.cloud.dropbox-dbx-recovery".into();
        let mut whatsapp = scheduled_zoom_native();
        whatsapp.definition.manifest.id = "org.martyrdom.chat.whatsapp-crypt-recovery".into();
        assert!(technique_supports_derived_files(
            &aes.definition.manifest.id
        ));
        assert!(technique_supports_derived_files(
            &electron.definition.manifest.id
        ));
        assert!(technique_supports_derived_files(
            &dropbox.definition.manifest.id
        ));
        assert!(technique_supports_derived_files(
            &whatsapp.definition.manifest.id
        ));
        for producer in [&aes, &electron, &zoom, &dropbox, &whatsapp] {
            assert!(
                validate_derived_file_frame(
                    &frame,
                    &inputs,
                    &output,
                    producer,
                    &DerivedClaims::default(),
                    &config,
                )
                .is_ok()
            );
        }
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &config,
            )
            .is_err()
        );
    }

    #[test]
    fn dropbox_dbx_start_config_and_directory_companion_staging() {
        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut technique = scheduled_zoom_native();
        technique.definition.manifest.id = "org.martyrdom.cloud.dropbox-dbx-recovery".into();
        let output = temp.path().join("output");
        let inactive = state
            .ingest
            .technique_start_config(&mut technique, Some(&output))
            .unwrap();
        assert_eq!(inactive.values["dropboxDecrypt"], json!(false));

        technique.run_config = TechniqueRunConfig::dropbox(
            true,
            BTreeMap::from([(
                "dpapiPassword".into(),
                EphemeralSecret::new("user-secret".into()),
            )]),
        );
        let active = state
            .ingest
            .technique_start_config(&mut technique, Some(&output))
            .unwrap();
        assert_eq!(active.values["dropboxDecrypt"], json!(true));
        assert_eq!(active.values["outputDirectory"], json!(output));
        assert!(serde_json::to_string(&active).unwrap().contains("user-secret"));

        // Directory companion staging: DPAPI mode stages -wal, NTUSER.DAT (+ LOG1), and Protect/<SID>/<GUID>.
        let evidence = temp.path().join("evidence");
        let dbx_dir = evidence.join("Users/alice/AppData/Local/Dropbox/instance1");
        let nt_dir = evidence.join("Users/alice");
        let protect_dir =
            evidence.join("Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001");
        fs::create_dir_all(&dbx_dir).unwrap();
        fs::create_dir_all(&protect_dir).unwrap();
        fs::write(dbx_dir.join("filecache.dbx"), b"encrypted-dbx").unwrap();
        fs::write(dbx_dir.join("filecache.dbx-wal"), b"wal-bytes").unwrap();
        fs::write(nt_dir.join("NTUSER.DAT"), b"regf-bytes").unwrap();
        fs::write(nt_dir.join("NTUSER.DAT.LOG1"), b"log1-bytes").unwrap();
        let guid = "33445566-7788-99aa-bbcc-ddeeff001122";
        fs::write(protect_dir.join(guid), b"masterkey-bytes").unwrap();

        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let stage_dpapi = temp.path().join("stage-dpapi");
        fs::create_dir_all(&stage_dpapi).unwrap();
        let mut bytes = 0u64;
        let (companions, paths) = state
            .ingest
            .stage_directory_dropbox_dbx_companions(
                &root,
                Path::new("Users/alice/AppData/Local/Dropbox/instance1/filecache.dbx"),
                &stage_dpapi,
                &mut bytes,
                64 * 1024 * 1024,
                &technique.run_config,
            )
            .unwrap();
        assert_eq!(companions.len(), 4);
        assert!(paths.contains_key("filecache.dbx-wal"));
        assert!(paths.contains_key("NTUSER.DAT"));
        assert!(paths.contains_key("NTUSER.DAT.LOG1"));
        assert!(paths.contains_key(guid));

        // Direct raw key mode must NOT stage NTUSER.DAT or DPAPI master keys.
        let direct_cfg = TechniqueRunConfig::dropbox(
            true,
            BTreeMap::from([(
                "dropboxDbxKeyHex".into(),
                EphemeralSecret::new("11".repeat(32)),
            )]),
        );
        let stage_direct = temp.path().join("stage-direct");
        fs::create_dir_all(&stage_direct).unwrap();
        let mut direct_bytes = 0u64;
        let (direct_companions, direct_paths) = state
            .ingest
            .stage_directory_dropbox_dbx_companions(
                &root,
                Path::new("Users/alice/AppData/Local/Dropbox/instance1/filecache.dbx"),
                &stage_direct,
                &mut direct_bytes,
                64 * 1024 * 1024,
                &direct_cfg,
            )
            .unwrap();
        assert_eq!(direct_companions.len(), 1);
        assert!(direct_paths.contains_key("filecache.dbx-wal"));
        assert!(!direct_paths.contains_key("NTUSER.DAT"));
        assert!(!direct_paths.contains_key(guid));
    }

    #[test]
    fn wireguard_and_chromium_appb_directory_companion_staging() {
        fn synth_dpapi_blob(guid_bytes_le: [u8; 16]) -> Vec<u8> {
            let mut blob = Vec::new();
            blob.extend_from_slice(&1u32.to_le_bytes()); // version
            // DPAPI provider GUID {df9d8cd0-1501-11d1-8c7a-00c04fc297eb}
            blob.extend_from_slice(&[
                0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2,
                0x97, 0xeb,
            ]);
            blob.extend_from_slice(&1u32.to_le_bytes()); // masterkey version
            blob.extend_from_slice(&guid_bytes_le);
            blob.extend_from_slice(&0u32.to_le_bytes()); // flags
            blob.extend_from_slice(&0u32.to_le_bytes()); // description len
            blob.extend_from_slice(&0x6610u32.to_le_bytes()); // alg_crypt (AES-256)
            blob.extend_from_slice(&256u32.to_le_bytes()); // alg_crypt_len
            blob.extend_from_slice(&16u32.to_le_bytes()); // salt_len
            blob.extend_from_slice(&[0x11u8; 16]); // salt
            blob.extend_from_slice(&0u32.to_le_bytes()); // hmac_key_len
            blob.extend_from_slice(&0x800eu32.to_le_bytes()); // alg_hash (SHA-512)
            blob.extend_from_slice(&512u32.to_le_bytes()); // alg_hash_len
            blob.extend_from_slice(&0u32.to_le_bytes()); // hmac2_len
            blob.extend_from_slice(&16u32.to_le_bytes()); // data_len
            blob.extend_from_slice(&[0x22u8; 16]); // ciphertext
            blob.extend_from_slice(&64u32.to_le_bytes()); // sign_len
            blob.extend_from_slice(&[0x33u8; 64]); // signature
            blob
        }

        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let evidence = temp.path().join("evidence");

        // WireGuard directory staging: .conf.dpapi -> S-1-5-18/User/<guid> + SYSTEM + SECURITY + SYSTEM.LOG1
        let sys_blob = synth_dpapi_blob([
            0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ]);
        let sys_guid = parse_classic_dpapi_blob_metadata(&sys_blob)
            .unwrap()
            .masterkey_guid;
        let wg_dir = evidence.join("ProgramData/WireGuard/Data/Configurations");
        let sys_protect = evidence.join("Windows/System32/Microsoft/Protect/S-1-5-18/User");
        let config_dir = evidence.join("Windows/System32/config");
        fs::create_dir_all(&wg_dir).unwrap();
        fs::create_dir_all(&sys_protect).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(wg_dir.join("corp0.conf.dpapi"), &sys_blob).unwrap();
        fs::write(sys_protect.join(&sys_guid), b"sys-mk").unwrap();
        fs::write(config_dir.join("SYSTEM"), b"regf-sys").unwrap();
        fs::write(config_dir.join("SECURITY"), b"regf-sec").unwrap();
        fs::write(config_dir.join("SYSTEM.LOG1"), b"sys-log1").unwrap();

        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let wg_stage = temp.path().join("wg-stage");
        fs::create_dir_all(&wg_stage).unwrap();
        let mut wg_bytes = 0u64;
        let (wg_companions, wg_paths) = state
            .ingest
            .stage_directory_windows_wireguard_companions(
                &root,
                Path::new("ProgramData/WireGuard/Data/Configurations/corp0.conf.dpapi"),
                &wg_stage,
                &mut wg_bytes,
                64 * 1024 * 1024,
            )
            .unwrap();
        assert_eq!(wg_companions.len(), 4);
        assert!(wg_paths.contains_key(&sys_guid));
        assert!(wg_paths.contains_key("SYSTEM"));
        assert!(wg_paths.contains_key("SECURITY"));
        assert!(wg_paths.contains_key("SYSTEM.LOG1"));

        // Chromium APPB directory staging: Local State with both encrypted_key (DPAPI) and app_bound_encrypted_key (APPB).
        let user_blob = synth_dpapi_blob([
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        let user_guid = parse_classic_dpapi_blob_metadata(&user_blob)
            .unwrap()
            .masterkey_guid;
        use base64::Engine as _;
        let mut dpapi_prefixed = b"DPAPI".to_vec();
        dpapi_prefixed.extend_from_slice(&user_blob);
        let mut appb_prefixed = b"APPB".to_vec();
        appb_prefixed.extend_from_slice(&sys_blob);
        let local_state_json = json!({
            "os_crypt": {
                "encrypted_key": base64::engine::general_purpose::STANDARD.encode(dpapi_prefixed),
                "app_bound_encrypted_key": base64::engine::general_purpose::STANDARD.encode(appb_prefixed),
            }
        });
        let chrome_ud = evidence.join("Users/alice/AppData/Local/Google/Chrome/User Data");
        let chrome_profile = chrome_ud.join("Default");
        let user_protect =
            evidence.join("Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001");
        fs::create_dir_all(&chrome_profile).unwrap();
        fs::create_dir_all(&user_protect).unwrap();
        fs::write(chrome_ud.join("Local State"), local_state_json.to_string()).unwrap();
        fs::write(chrome_profile.join("Cookies"), b"sqlite").unwrap();
        fs::write(user_protect.join(&user_guid), b"user-mk").unwrap();

        let chrome_stage = temp.path().join("chrome-stage");
        fs::create_dir_all(&chrome_stage).unwrap();
        let mut chrome_bytes = 0u64;
        let (chrome_companions, chrome_paths) = state
            .ingest
            .stage_directory_chromium_dpapi_companions(
                &root,
                Path::new("Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cookies"),
                &chrome_stage,
                &mut chrome_bytes,
                64 * 1024 * 1024,
            )
            .unwrap();
        assert_eq!(chrome_companions.len(), 6);
        assert!(chrome_paths.contains_key("Local State"));
        assert!(chrome_paths.contains_key(&user_guid));
        assert!(chrome_paths.contains_key(&sys_guid));
        assert!(chrome_paths.contains_key("SYSTEM"));
        assert!(chrome_paths.contains_key("SECURITY"));
        assert!(chrome_paths.contains_key("SYSTEM.LOG1"));
    }

    #[test]
    fn zoom_native_start_requires_explicit_format_opt_in_and_ephemeral_secret() {
        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut technique = scheduled_zoom_native();
        let output = temp.path().join("output");
        let inactive = state.ingest.technique_start_config(&mut technique, Some(&output)).unwrap();
        assert_eq!(inactive.values["zoomDecrypt"], json!(false));
        assert!(!inactive.values.contains_key("zoomFormatProfile"));
        technique.run_config = TechniqueRunConfig::zoom(true, BTreeMap::from([
            ("zoomPassphrase".into(), EphemeralSecret::new("examiner-only-secret".into())),
        ]));
        let fallback = technique.run_config.clone();
        assert!(fallback.analysis_secrets.is_empty());
        for _ in 0..2 {
            let active = state.ingest.technique_start_config(&mut technique, Some(&output)).unwrap();
            assert_eq!(active.values["zoomDecrypt"], json!(true));
            assert_eq!(active.values["zoomFormatProfile"], json!("crewcrow-legacy-4000-1024"));
            assert_eq!(active.values["outputDirectory"], json!(output));
            let wire = serde_json::to_string(&active).unwrap();
            assert!(wire.contains("examiner-only-secret"));
            assert!(!format!("{active:?}").contains("examiner-only-secret"));
        }
    }

    #[test]
    fn decrypted_recovery_relationships_are_restricted_in_catalog() {
        let source = source_for_test();
        let final_path = Path::new("/state/derived/child.tar");
        for relationship in [
            "decrypted_copy",
            "android_backup_tar",
            "ios_logical_backup_tar",
        ] {
            let file = derived_file_record(
                &source,
                "child",
                "parent",
                "derived/child.tar",
                final_path,
                5,
                1,
                "00",
                relationship,
                Vec::new(),
            );
            assert_eq!(
                file.tags,
                vec!["Derived file", "Decrypted", "Restricted"],
                "relationship {relationship} must retain decrypted-backup sensitivity"
            );
        }
        let archive = derived_file_record(
            &source,
            "archive-child",
            "parent",
            "derived/member.tar",
            final_path,
            5,
            1,
            "00",
            "archive_member",
            Vec::new(),
        );
        assert_eq!(archive.tags, vec!["Derived file"]);
    }

    #[test]
    fn android_backup_tar_relationship_is_scoped_to_adb_recovery() {
        let temp = tempdir().unwrap();
        let (output, inputs, mut frame) = derived_frame_fixture(&temp);
        frame["relationship"] = json!("android_backup_tar");
        let config = Config::for_data_dir(temp.path().join("state"));
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_android_backup_recovery(),
                &DerivedClaims::default(),
                &config,
            )
            .is_ok()
        );
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &config,
            )
            .is_err()
        );
    }

    #[test]
    fn ios_backup_tar_relationship_is_scoped_to_ios_recovery() {
        let temp = tempdir().unwrap();
        let (output, inputs, mut frame) = derived_frame_fixture(&temp);
        frame["relationship"] = json!("ios_logical_backup_tar");
        let config = Config::for_data_dir(temp.path().join("state"));
        let ios = scheduled_derived_recovery("org.martyrdom.ios.backup-recovery");
        assert!(technique_supports_derived_files(
            &ios.definition.manifest.id
        ));
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &ios,
                &DerivedClaims::default(),
                &config
            )
            .is_ok()
        );
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &config
            )
            .is_err()
        );
    }

    #[test]
    fn efs_decrypted_copy_relationship_is_scoped_to_efs_recovery() {
        let temp = tempdir().unwrap();
        let (output, inputs, mut frame) = derived_frame_fixture(&temp);
        frame["relationship"] = json!("decrypted_copy");
        let config = Config::for_data_dir(temp.path().join("state"));
        let efs = scheduled_derived_recovery("org.martyrdom.windows.efs-recovery");
        assert!(technique_supports_derived_files(
            &efs.definition.manifest.id
        ));
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &efs,
                &DerivedClaims::default(),
                &config
            )
            .is_ok()
        );
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &config
            )
            .is_err()
        );
    }

    #[test]
    fn recovered_resident_relationship_is_scoped_to_resident_recovery() {
        let temp = tempdir().unwrap();
        let (output, inputs, mut frame) = derived_frame_fixture(&temp);
        frame["relationship"] = json!("recovered_resident_file");
        let config = Config::for_data_dir(temp.path().join("state"));
        let mut resident = scheduled_embedded();
        resident.definition.manifest.id = "org.martyrdom.ntfs.resident-recovery".into();
        assert!(technique_supports_derived_files(
            &resident.definition.manifest.id
        ));
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &resident,
                &DerivedClaims::default(),
                &config,
            )
            .is_ok()
        );
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &config,
            )
            .is_err()
        );
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_deleted_recovery(),
                &DerivedClaims::default(),
                &config,
            )
            .is_err()
        );
    }

    #[test]
    fn deleted_catalog_candidate_maps_to_digest_bound_core_request() {
        let candidate = DeletedFileCandidate {
            id: "tsk-deleted:60:7:58:128:3".into(),
            source_object_id: 60,
            filesystem_id: "tsk-fs:7".into(),
            filesystem_offset_sectors: 2048,
            sector_size: 512,
            metadata_address: 58,
            metadata_sequence: Some(4),
            attribute_type: Some(128),
            attribute_id: Some(3),
            logical_path: "/Users/Alice/deleted.txt".into(),
            name: "deleted.txt".into(),
            size: 12,
        };
        let request = deleted_selection_request(&candidate);
        let plan = plan_recovery(&request, &DeletedSelectionPolicy::default()).unwrap();
        assert_eq!(plan.expected_size, 12);
        assert_eq!(plan.metadata_address, 58);
        assert_eq!(plan.stream.attribute_type, Some(128));
        assert_eq!(plan.stream.attribute_id, Some(3));
        assert_eq!(plan.relationship, "recovered_deleted_file");
        assert_eq!(
            deleted_input_metadata(&candidate)["allocation_status"],
            "deleted"
        );
    }

    #[cfg(unix)]
    #[test]
    fn derived_frame_rejects_symlink_claims() {
        use std::os::unix::fs::symlink;
        let temp = tempdir().unwrap();
        let (output, inputs, mut frame) = derived_frame_fixture(&temp);
        let target = temp.path().join("target");
        fs::write(&target, b"child").unwrap();
        let link = output.join("link.txt");
        symlink(&target, &link).unwrap();
        frame["path"] = json!(link);
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &Config::for_data_dir(temp.path().join("state")),
            )
            .is_err()
        );
    }

    #[test]
    fn derived_frame_rejects_ancestor_hash_cycles_and_depth_overflow() {
        let temp = tempdir().unwrap();
        let (output, mut inputs, frame) = derived_frame_fixture(&temp);
        let digest = frame["sha256"].as_str().unwrap().to_owned();
        inputs.get_mut("input-1").unwrap().ancestry_hashes = vec![digest];
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &Config::for_data_dir(temp.path().join("state")),
            )
            .is_err()
        );
        inputs.get_mut("input-1").unwrap().ancestry_hashes.clear();
        inputs.get_mut("input-1").unwrap().derivation_depth = 4;
        assert!(
            validate_derived_file_frame(
                &frame,
                &inputs,
                &output,
                &scheduled_embedded(),
                &DerivedClaims::default(),
                &Config::for_data_dir(temp.path().join("state")),
            )
            .is_err()
        );
    }

    #[test]
    fn pending_derived_import_replays_after_a_coordinator_crash_boundary() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let state = AppState::bootstrap(Config::for_data_dir(state_dir.clone())).unwrap();
        let timestamp = now();
        state
            .control
            .create_case(&crate::models::CaseRecord {
                id: "case".into(),
                name: "Case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
                status: "open".into(),
                data_source_count: 0,
            })
            .unwrap();
        let source = DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Source".into(),
            path: temp.path().display().to_string(),
            canonical_path: temp.path().canonicalize().unwrap().display().to_string(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        state.control.create_source(&source).unwrap();
        let final_directory = derived_store_root(&state_dir, &source).join("derived-child");
        create_private_directory(&final_directory).unwrap();
        let final_path = final_directory.join("child.txt");
        fs::write(&final_path, b"child").unwrap();
        let sha256 = {
            let mut hasher = Sha256::new();
            hasher.update(b"child");
            hex_digest(hasher.finalize().as_slice())
        };
        let record = DerivedImportRecord {
            id: "relationship-crash".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            parent_file_id: "parent".into(),
            child_file_id: "derived-child".into(),
            module_run_id: "run".into(),
            worker_run_id: "worker".into(),
            input_id: "input".into(),
            relationship: "archive_member".into(),
            original_name: "child.txt".into(),
            relative_path: "child.txt".into(),
            source_path: temp.path().join("gone").display().to_string(),
            final_path: final_path.display().to_string(),
            size: 5,
            sha256,
            source_offset: None,
            source_length: None,
            depth: 1,
            ancestry_hashes: Vec::new(),
            status: "pending".into(),
            metadata: json!({
                "parserId":"org.martyrdom.embedded.extraction",
                "parserVersion":"0.1.0"
            }),
            created_at: timestamp.clone(),
            updated_at: timestamp,
            error: None,
        };
        state
            .control
            .reserve_derived_imports(std::slice::from_ref(&record))
            .unwrap();
        state.ingest.recover_pending_derived_imports().unwrap();
        let child = state
            .analytics
            .get_file("case", "derived-child")
            .unwrap()
            .unwrap();
        assert_eq!(child.parent_id.as_deref(), Some("parent"));
        assert!(state.control.pending_derived_imports().unwrap().is_empty());
    }

    #[test]
    fn derived_archive_candidates_are_eligible_for_recursive_and_downstream_ingest() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let embedded = catalog
            .resolve_selection(
                Some(&["org.martyrdom.embedded.extraction".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        let child = TechniqueCandidate {
            file_id: "child".into(),
            relative_path: "$Derived/child/nested.zip".into(),
            size: 10,
            content_path: Some("/controlled/child".into()),
            derivation_depth: 1,
            content_sha256: Some("a".repeat(64)),
            ancestry_hashes: vec!["b".repeat(64)],
        };
        assert!(embedded.matches_file_in_source(
            &child.relative_path,
            &child.relative_path,
            &mime_for_candidate(&child),
            child.size,
        ));
    }

    #[test]
    fn catalog_diagnostics_drain_large_streams_and_keep_final_error() {
        let mut bytes = vec![b'x'; 2_000_000];
        bytes.extend_from_slice(b"\xffinvalid image");
        let mut input = std::io::Cursor::new(bytes);
        let tail = read_catalog_tail(&mut input);
        assert_eq!(input.position(), input.get_ref().len() as u64);
        assert!(tail.ends_with("�invalid image"));
        assert_eq!(tail.chars().count(), 32_000);
    }

    #[test]
    fn rejected_range_batches_are_distinct_from_empty_and_partial_success() {
        let mut batch = TechniqueOutcome::default();
        assert!(!batch.all_rejected());
        batch.processed = 2;
        assert!(!batch.all_rejected());
        batch.rejected = 1;
        assert!(!batch.all_rejected());
        batch.rejected = 2;
        assert!(batch.all_rejected());
    }

    #[test]
    fn photorec_range_plan_enforces_one_input_and_byte_budget_before_staging() {
        let ranges = vec![
            UnallocatedRange {
                id: "tsk-unallocated:50:0".into(),
                source_offset: 0,
                length: 6,
            },
            UnallocatedRange {
                id: "tsk-unallocated:50:1".into(),
                source_offset: 6,
                length: 11,
            },
            UnallocatedRange {
                id: "tsk-unallocated:50:2".into(),
                source_offset: 17,
                length: 4,
            },
            UnallocatedRange {
                id: "tsk-unallocated:50:3".into(),
                source_offset: 21,
                length: 3,
            },
        ];
        let plan = plan_unallocated_ranges(ranges, 2, 10);
        assert_eq!(
            plan.selected
                .iter()
                .map(|range| range.id.as_str())
                .collect::<Vec<_>>(),
            ["tsk-unallocated:50:0", "tsk-unallocated:50:2"]
        );
        assert_eq!(plan.selected_bytes, 10);
        assert_eq!(plan.byte_limited, 1);
        assert_eq!(plan.input_limited, 1);
    }

    #[test]
    fn photorec_range_plan_rejects_zero_and_overflowing_totals() {
        let plan = plan_unallocated_ranges(
            vec![
                UnallocatedRange {
                    id: "tsk-unallocated:1:0".into(),
                    source_offset: 0,
                    length: 0,
                },
                UnallocatedRange {
                    id: "tsk-unallocated:1:1".into(),
                    source_offset: 0,
                    length: u64::MAX,
                },
                UnallocatedRange {
                    id: "tsk-unallocated:1:2".into(),
                    source_offset: u64::MAX,
                    length: 1,
                },
            ],
            10,
            u64::MAX,
        );
        assert_eq!(plan.selected.len(), 1);
        assert_eq!(plan.selected[0].id, "tsk-unallocated:1:1");
        assert_eq!(plan.selected_bytes, u64::MAX);
        assert_eq!(plan.byte_limited, 2);
    }

    #[test]
    fn photorec_inputs_preserve_exact_unallocated_provenance_and_parent_identity() {
        let range = UnallocatedRange {
            id: "tsk-unallocated:50:7".into(),
            source_offset: 73_728,
            length: 8_192,
        };
        assert_eq!(
            unallocated_parent_file_id("source", &range.id).unwrap(),
            "source:tsk:50"
        );
        assert_eq!(
            unallocated_source_path(&range),
            "$Unalloc/0000000000012000-8192.unalloc"
        );
        let metadata = unallocated_input_metadata(&range);
        assert_eq!(metadata["allocation_status"], json!("unallocated"));
        assert_eq!(metadata["is_unallocated"], json!(true));
        assert_eq!(metadata["source_offset"], json!(73_728));
        assert_eq!(metadata["source_length"], json!(8_192));
        assert_eq!(metadata["size"], json!(8_192));
        assert_eq!(metadata["unallocated_range_id"], json!(range.id));

        for invalid in [
            "source:tsk:50",
            "tsk-unallocated:",
            "tsk-unallocated:50",
            "tsk-unallocated:x:0",
            "tsk-unallocated:50:0:extra",
        ] {
            assert!(unallocated_parent_file_id("source", invalid).is_err());
        }
    }

    #[test]
    fn execution_quantum_preserves_large_valid_singletons_and_all_remaining_inputs() {
        let large = EXECUTION_QUANTUM_BYTES + 1;
        let mut pending =
            VecDeque::from(vec![candidate(0, large), candidate(1, 1), candidate(2, 1)]);
        let (first, omitted) = take_execution_batch(&mut pending, 256, large + 10, None);
        assert!(omitted.is_empty());
        assert_eq!(
            first
                .iter()
                .map(|input| input.file_id.as_str())
                .collect::<Vec<_>>(),
            ["file-0"]
        );
        assert_eq!(first[0].size, large);
        let (rest, omitted) = take_execution_batch(&mut pending, 256, large + 10, None);
        assert!(omitted.is_empty());
        assert!(pending.is_empty());
        assert_eq!(
            rest.iter()
                .map(|input| input.file_id.as_str())
                .collect::<Vec<_>>(),
            ["file-1", "file-2"]
        );

        let mut pending = (0..300)
            .map(|index| candidate(index, 1))
            .collect::<VecDeque<_>>();
        let (first, omitted) = take_execution_batch(&mut pending, 10000, u64::MAX, None);
        assert_eq!(first.len(), 256);
        assert!(omitted.is_empty());
        let (last, omitted) = take_execution_batch(&mut pending, 10000, u64::MAX, None);
        assert_eq!(last.len(), 44);
        assert!(omitted.is_empty());
        assert!(pending.is_empty());
        assert_eq!(
            first
                .into_iter()
                .chain(last)
                .map(|input| input.file_id)
                .collect::<HashSet<_>>()
                .len(),
            300
        );

        let mut pending = (0..300)
            .map(|index| candidate(index, 11))
            .collect::<VecDeque<_>>();
        let (none, omitted) = take_execution_batch(&mut pending, 256, 10, None);
        assert!(none.is_empty());
        assert_eq!(omitted.len(), 256);
        assert_eq!(pending.len(), 44);
        let (none, omitted) = take_execution_batch(&mut pending, 256, 10, None);
        assert!(none.is_empty());
        assert_eq!(omitted.len(), 44);
        assert!(pending.is_empty());

        let (count, bytes) =
            worker_batch_limits("org.martyrdom.chat.slack", false, 10000, u64::MAX);
        let mut pending = VecDeque::from(vec![
            candidate(0, 20 * 1024 * 1024),
            candidate(1, 20 * 1024 * 1024),
        ]);
        let (first, omitted) = take_execution_batch(&mut pending, count, bytes, None);
        assert_eq!(first.len(), 1);
        assert_eq!(pending.len(), 1);
        assert!(omitted.is_empty());
    }

    #[test]
    fn explicit_worker_capacity_is_bounded_and_opt_in() {
        assert!(
            Config::for_data_dir(PathBuf::from("unused"))
                .analysis_worker_slots
                .is_none()
        );
        assert!(
            ExecutionGovernor::with_slot_limit(None)
                .slot_limit
                .is_none()
        );
        assert_eq!(
            ExecutionGovernor::with_slot_limit(std::num::NonZeroUsize::new(usize::MAX)).slot_limit,
            Some(capacity::MAX_SLOTS)
        );
        let governor = Arc::new(ExecutionGovernor::with_slot_limit(
            std::num::NonZeroUsize::new(1),
        ));
        let _parent = governor.register("fixture", &source_for_test()).unwrap();
        let light = |index| ReadyExecution {
            index,
            heavy: false,
            inputs: 1,
        };
        governor.publish("fixture", vec![light(0)]);
        let (_, first) = governor.try_admit("fixture").unwrap();
        governor.publish("fixture", vec![light(1)]);
        assert!(governor.try_admit("fixture").is_none());
        drop(first);
        let (request, second) = governor.try_admit("fixture").unwrap();
        assert_eq!(request.index, 1);
        drop(second);
    }

    #[test]
    fn execution_governor_atomically_skips_blocked_heavy_frontier_and_rotates_parents() {
        let governor = Arc::new(ExecutionGovernor::default());
        let source = source_for_test();
        let mut other = source.clone();
        other.id = "other".into();
        let parent_a = governor.register("a", &source).unwrap();
        let parent_b = governor.register("b", &other).unwrap();
        governor.publish(
            "a",
            vec![ReadyExecution {
                index: 0,
                heavy: true,
                inputs: 1,
            }],
        );
        let (_, a_heavy) = governor.try_admit("a").unwrap();
        governor.publish(
            "a",
            vec![
                ReadyExecution {
                    index: 1,
                    heavy: true,
                    inputs: 1,
                },
                ReadyExecution {
                    index: 2,
                    heavy: false,
                    inputs: 1,
                },
            ],
        );
        let (request, a_light) = governor.try_admit("a").unwrap();
        assert_eq!(request.index, 2, "a waiting heavy request must own no slot");
        governor.publish(
            "b",
            vec![ReadyExecution {
                index: 0,
                heavy: true,
                inputs: 1,
            }],
        );
        assert!(governor.try_admit("b").is_none());
        drop(a_light);
        assert!(
            governor.try_admit("a").is_none(),
            "the blocked source must not hide another runnable parent"
        );
        let (_, b_heavy) = governor.try_admit("b").unwrap();
        assert_eq!(governor.state.lock().unwrap().active, 2);
        drop(a_heavy);
        drop(b_heavy);
        let (request, next) = governor.try_admit("a").unwrap();
        assert_eq!(request.index, 1);
        drop(next);
        drop(parent_a);
        drop(parent_b);
        let state = governor.state.lock().unwrap();
        assert_eq!(state.active, 0);
        assert!(state.heavy_sources.is_empty());
        assert!(state.parents.is_empty());
    }

    #[test]
    fn execution_governor_ready_parent_rotates_before_another_parent_repeats() {
        let governor = Arc::new(ExecutionGovernor::default());
        let source = source_for_test();
        let _a = governor.register("a", &source).unwrap();
        let _b = governor.register("b", &source).unwrap();
        let light = |index| ReadyExecution {
            index,
            heavy: false,
            inputs: 1,
        };
        governor.publish("a", vec![light(0)]);
        governor.publish("b", vec![light(0)]);
        let (_, first) = governor.try_admit("a").unwrap();
        governor.publish("a", vec![light(1)]);
        assert!(governor.try_admit("a").is_none());
        let (_, second) = governor.try_admit("b").unwrap();
        governor.publish("b", vec![light(1)]);
        drop(first);
        assert!(governor.try_admit("b").is_none());
        let (request, third) = governor.try_admit("a").unwrap();
        assert_eq!(request.index, 1);
        drop(second);
        drop(third);
        assert_eq!(governor.state.lock().unwrap().active, 0);
    }

    #[test]
    fn ingest_unwind_is_terminal_without_poisoning_the_next_attempt() {
        let err = guarded_ingest(|| panic!("synthetic input")).unwrap_err();
        assert!(
            matches!(err, AppError::Internal(ref message) if message.contains("panicked") && !message.contains("synthetic input"))
        );
        assert!(matches!(
            guarded_ingest(|| Err(AppError::BadRequest("invalid".into()))),
            Err(AppError::BadRequest(_))
        ));
        guarded_ingest(|| Ok(())).unwrap();
    }

    #[test]
    fn execution_panic_delta_keeps_only_new_counts_and_never_claims_batch_success() {
        let mut record = scheduled_embedded();
        record.run.processed = 9;
        record.run.artifact_count = 7;
        record.run.warning_count = 5;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            record.run.processed += 2;
            record.run.artifact_count += 3;
            record.run.warning_count += 1;
            panic!("controlled task panic");
        }));
        assert!(result.is_err());
        let delta = execution_counter_delta(&record, (9, 7, 5));
        assert_eq!(
            (delta.processed, delta.artifacts, delta.warnings),
            (2, 3, 1)
        );
        assert_eq!(delta.successful_batches, 0);
        assert!(delta.completed_inputs.is_empty());
    }

    #[test]
    fn keepass_keyfile_discovery_uses_heavy_materialization() {
        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let source = source_for_test();
        let technique = scheduled_keepass_recovery();
        let pending = VecDeque::from(vec![TechniqueCandidate {
            relative_path: "vault.kdbx".into(),
            ..candidate(0, 1)
        }]);

        assert!(
            state
                .ingest
                .light_materialization_plan(
                    None,
                    &source,
                    &technique.definition,
                    &pending,
                    LIGHT_EXECUTION_INPUTS,
                )
                .is_none(),
            "exact keyfile discovery must run in the heavy lane"
        );
    }

    #[test]
    fn recovery_companion_discovery_uses_heavy_materialization() {
        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let source = source_for_test();
        for technique in [
            scheduled_windows_wifi_recovery(),
            scheduled_windows_credential_recovery(),
            scheduled_chromium(),
        ] {
            let pending = VecDeque::from(vec![TechniqueCandidate {
                relative_path: "candidate".into(),
                ..candidate(0, 1)
            }]);
            assert!(
                state
                    .ingest
                    .light_materialization_plan(
                        None,
                        &source,
                        &technique.definition,
                        &pending,
                        LIGHT_EXECUTION_INPUTS,
                    )
                    .is_none(),
                "{} exact DPAPI companion discovery must run in the heavy lane",
                technique.definition.manifest.id
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn execution_light_plan_companion_growth_requeues_without_exceeding_budget_or_completing_inputs()
     {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir(&evidence).unwrap();
        fs::write(evidence.join("sample.db"), b"x").unwrap();
        let companion = evidence.join("sample.db-wal");
        fs::write(&companion, b"w").unwrap();
        let bins = temp.path().join("bin");
        fs::create_dir(&bins).unwrap();
        let marker = temp.path().join("worker-starts");
        let mut config = Config::for_data_dir(temp.path().join("state"));
        config.technique_bin_dir = Some(bins.clone());
        config.max_technique_stage_bytes = 64 * 1024 * 1024;
        let state = AppState::bootstrap(config).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        source.path = source.canonical_path.clone();
        let mut record = scheduled_embedded();
        record.definition.manifest.id = "org.martyrdom.test.bounded-reader".into();
        record.definition.manifest.executable = vec!["bounded-reader".into()];
        let program = bins.join("bounded-reader");
        fs::write(&program, format!(
            "#!/usr/bin/python3\nimport json,sys\nfrom pathlib import Path\nmarker=Path({})\nversion={}\nfor line in sys.stdin:\n frame=json.loads(line)\n if frame['type']=='start':\n  with marker.open('a') as out: out.write(frame['run_id']+'\\n')\n  print(json.dumps(dict(type='ready',plugin_version=version)),flush=True)\n elif frame['type']=='input': print(json.dumps(dict(type='complete',input_id=frame['input_id'],stats={{}})),flush=True)\n elif frame['type']=='finish': break\n",
            json!(marker.to_string_lossy()), json!(record.definition.manifest.version),
        )).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let input = TechniqueCandidate {
            relative_path: "sample.db".into(),
            ..candidate(0, 1)
        };
        let pending = VecDeque::from(vec![input.clone()]);
        let plan = state
            .ingest
            .light_materialization_plan(Some(&evidence), &source, &record.definition, &pending, 16)
            .unwrap();
        assert_eq!(plan.inputs, 1);
        assert_eq!(
            plan.geometry.get("companion:file-0:sample.db-wal"),
            Some(&1)
        );
        // Mutate AFTER the bounded metadata plan, before the staging opens.
        OpenOptions::new()
            .write(true)
            .open(&companion)
            .unwrap()
            .set_len(LIGHT_EXECUTION_BYTES + 1)
            .unwrap();
        let mut worker = state.ingest.clone();
        worker.execution_mode = true;
        worker.execution_light_limit = Some(LIGHT_EXECUTION_BYTES);
        worker.execution_plan = Some(Arc::new(plan.geometry));
        let mut continuation = FileTechniqueContinuation::default();
        let outcome = worker.run_file_technique_phase(
            Some(&evidence),
            &source,
            &mut record,
            vec![input],
            0,
            &mut continuation,
            TechniquePass::Ordinary,
        );
        assert!(outcome.retry_heavy);
        assert_eq!(outcome.processed, 0);
        assert_eq!(outcome.successful_batches, 0);
        assert!(outcome.completed_inputs.is_empty());
        assert_eq!(outcome.deferred_inputs.len(), 1);
        assert_eq!(continuation.selected_inputs.len(), 1);
        assert!(continuation.completed_inputs.is_empty());
        assert_eq!(continuation.next_batch, 1);
        assert!(!marker.exists());
        let staging = state
            .config
            .data_dir
            .join("cases/case/sources/source/techniques/module-run");
        assert!(
            !staging.exists(),
            "the rejected attempt must remove only its owned staging tree"
        );
        assert_eq!(fs::read(evidence.join("sample.db")).unwrap(), b"x");
        assert_eq!(
            fs::metadata(&companion).unwrap().len(),
            LIGHT_EXECUTION_BYTES + 1
        );
        assert!(
            worker
                .light_materialization_plan(
                    Some(&evidence),
                    &source,
                    &record.definition,
                    &pending,
                    16
                )
                .is_none()
        );
        // The heavy retry is conservative even if the companion later shrinks.
        fs::write(&companion, b"w").unwrap();
        worker.execution_light_limit = None;
        worker.execution_plan = None;
        let retry = worker.run_file_technique_phase(
            Some(&evidence),
            &source,
            &mut record,
            outcome.deferred_inputs,
            0,
            &mut continuation,
            TechniquePass::Ordinary,
        );
        assert!(!retry.retry_heavy);
        assert_eq!(retry.processed, 1);
        assert_eq!(retry.successful_batches, 1);
        assert_eq!(continuation.selected_inputs.len(), 1);
        assert_eq!(continuation.completed_inputs.len(), 1);
        let starts = fs::read_to_string(marker).unwrap();
        assert_eq!(starts.lines().count(), 1);
        assert!(starts.trim().ends_with("batch-000001"));
        assert!(!staging.exists());
    }

    #[test]
    fn execution_after_open_source_change_requeues_only_light_geometry_failures() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir(&evidence).unwrap();
        let primary_path = evidence.join("sample.db");
        let wal_path = evidence.join("sample.db-wal");
        fs::write(&primary_path, b"x").unwrap();
        fs::write(&wal_path, b"w").unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let primary = root.open_file("sample.db").unwrap();
        let wal = root.open_file("sample.db-wal").unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut light = state.ingest.clone();
        light.execution_light_limit = Some(LIGHT_EXECUTION_BYTES);
        // AFTER the actual staging capabilities opened: cached logical length
        // still equals one, but current handle geometry no longer does.
        OpenOptions::new()
            .write(true)
            .open(&primary_path)
            .unwrap()
            .set_len(2)
            .unwrap();
        OpenOptions::new()
            .write(true)
            .open(&wal_path)
            .unwrap()
            .set_len(LIGHT_EXECUTION_BYTES + 1)
            .unwrap();
        for file in [&primary, &wal] {
            assert_eq!(file.len(), 1);
            assert!(
                matches!(light.verify_execution_file_geometry(file), Err(AppError::Unavailable(message)) if message == LIGHT_BUDGET_CHANGED)
            );
            assert!(
                matches!(
                    state.ingest.verify_execution_file_geometry(file),
                    Err(AppError::Conflict(_))
                ),
                "heavy retries must retain strict integrity rejection"
            );
        }
        let target = temp.path().join("prefix");
        assert!(
            matches!(copy_staging_evidence_prefix_checked(&root, &primary, 1, 1, &target, true), Err(AppError::Unavailable(message)) if message == LIGHT_BUDGET_CHANGED)
        );
        assert!(!target.exists());
        assert!(matches!(
            copy_staging_evidence_prefix_checked(&root, &primary, 1, 1, &target, false),
            Err(AppError::Conflict(_))
        ));
        assert!(!target.exists());
        for error in [
            EvidenceError::LinkRejected {
                path: primary_path.clone(),
            },
            EvidenceError::NotRegularFile {
                path: primary_path.clone(),
            },
            EvidenceError::InvalidRelativePath,
            EvidenceError::RootSubstituted {
                expected: root.metadata().identity.clone(),
                observed: None,
            },
        ] {
            assert!(
                !matches!(map_execution_geometry_error(error, true), AppError::Unavailable(message) if message == LIGHT_BUDGET_CHANGED)
            );
        }
        assert_eq!(fs::metadata(&primary_path).unwrap().len(), 2);
        assert_eq!(
            fs::metadata(&wal_path).unwrap().len(),
            LIGHT_EXECUTION_BYTES + 1
        );
    }

    #[test]
    fn execution_caught_panic_after_real_staging_cleans_owned_run_before_releasing_its_slot() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir(&evidence).unwrap();
        let primary_path = evidence.join("sample.zip");
        fs::write(&primary_path, b"x").unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.status = "ready".into();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        source.path = source.canonical_path.clone();
        state
            .control
            .create_case(&crate::models::CaseRecord {
                id: source.case_id.clone(),
                name: "Panic cleanup fixture".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                status: "open".into(),
                created_at: now(),
                updated_at: now(),
                data_source_count: 0,
            })
            .unwrap();
        state.control.create_source(&source).unwrap();
        let input = TechniqueCandidate {
            relative_path: "sample.zip".into(),
            ..candidate(0, 1)
        };
        state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: source.case_id.clone(),
                source_id: source.id.clone(),
                batch_sequence: 1,
                rows: vec![file_record(
                    &source.case_id,
                    &source.id,
                    input.file_id.clone(),
                    None,
                    &primary_path,
                    &input.relative_path,
                    &fs::metadata(&primary_path).unwrap(),
                    false,
                )],
            })
            .unwrap();
        let mut prior = scheduled_embedded();
        prior.run.id = "prior-cleanup".into();
        let stage = state
            .ingest
            .stage_technique_inputs_execution(
                &evidence,
                &source,
                &prior,
                std::slice::from_ref(&input),
                0,
            )
            .unwrap();
        let kind = prior.definition.manifest.outputs[0].clone();
        let row = normalize_artifact(&source, &prior, &stage.staged[0], &json!({"artifact":{"type":kind,"category":"data","attributes":{"title":"prior current"},"provenance":{},"sensitivity":"normal"}})).unwrap();
        state
            .ingest
            .flush_artifact_batch(&source, &mut prior, &mut vec![row])
            .unwrap();
        state
            .analytics
            .promote_artifact_run(
                &source.case_id,
                &source.id,
                &prior.run.technique_id,
                &prior.run.technique_version,
                &prior.run.id,
            )
            .unwrap();
        state.ingest.remove_technique_stage_root(&source, &prior);
        let workspace = state.config.data_dir.join("cases/case/sources/source");
        let persistent = [
            workspace.join("derived/verified/keep"),
            workspace.join("recovered/keep"),
            workspace.join("techniques/sibling-run/keep"),
        ];
        for path in &persistent {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"retained").unwrap();
        }
        let mut record = scheduled_embedded();
        record.run.id = "panic-owned-stage".into();
        let owned_root =
            state
                .ingest
                .technique_stage_root_by_ids(&source.case_id, &source.id, &record.run.id);
        let governor = state.ingest.execution_governor.clone();
        let _parent = governor.register("cleanup-parent", &source).unwrap();
        governor.publish(
            "cleanup-parent",
            vec![ReadyExecution {
                index: 0,
                heavy: true,
                inputs: 1,
            }],
        );
        let (_, admission) = governor.try_admit("cleanup-parent").unwrap();
        let (reached, stage_reached) = mpsc::channel();
        thread::scope(|scope| {
            let service = state.ingest.clone();
            let root = owned_root.clone();
            let source = &source;
            let evidence = &evidence;
            let handle = scope.spawn(move || {
                let cleanup = OwnedTechniqueStageCleanup { root: root.clone() };
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let stage = service
                        .stage_technique_inputs_execution(evidence, source, &record, &[input], 0)
                        .unwrap();
                    assert_eq!(stage.staged.len(), 1);
                    assert_eq!(fs::read(&stage.staged[0].staged_path).unwrap(), b"x");
                    assert!(root.exists());
                    reached.send(()).unwrap();
                    panic!("controlled panic after actual staging");
                }));
                // Same production task ordering: nested readers/workers have
                // unwound, then owned staging is removed, then a result/slot.
                drop(cleanup);
                assert!(caught.is_err());
                assert!(!root.exists());
            });
            let task = RunningExecution {
                handle: Some(handle),
                admission: Some(admission),
                inputs: Vec::new(),
                epoch: 0,
            };
            stage_reached.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(governor.state.lock().unwrap().active, 1);
            drop(task);
        });
        assert!(!owned_root.exists());
        assert_eq!(governor.state.lock().unwrap().active, 0);
        governor.publish(
            "cleanup-parent",
            vec![ReadyExecution {
                index: 1,
                heavy: true,
                inputs: 1,
            }],
        );
        let (_, available) = governor.try_admit("cleanup-parent").unwrap();
        drop(available);
        assert_eq!(
            state
                .analytics
                .current_artifact_count(&source.case_id, &source.id)
                .unwrap(),
            1
        );
        let query = serde_json::from_value(json!({})).unwrap();
        let current = state
            .analytics
            .list_artifacts(&source.case_id, &query)
            .unwrap();
        assert_eq!(current.items.len(), 1);
        assert_eq!(current.items[0].provenance["moduleRunId"], "prior-cleanup");
        for path in persistent {
            assert_eq!(fs::read(path).unwrap(), b"retained");
        }
        assert_eq!(fs::read(primary_path).unwrap(), b"x");
    }

    #[test]
    fn universal_candidates_are_split_without_input_truncation() {
        let input = (0..7).map(|index| candidate(index, 4)).collect();
        let (batches, oversized) = partition_candidates(input, 3, 10);
        assert_eq!(oversized, 0);
        assert_eq!(batches.iter().map(Vec::len).sum::<usize>(), 7);
        assert_eq!(
            batches.iter().map(Vec::len).collect::<Vec<_>>(),
            [2, 2, 2, 1]
        );
        assert!(
            batches
                .iter()
                .all(|batch| batch.iter().map(|item| item.size).sum::<u64>() <= 10)
        );
    }

    #[test]
    fn derived_copy_checks_claimed_bytes_and_cleans_failed_import() {
        let workspace = tempdir().unwrap();
        let source = workspace.path().join("source");
        let destination = workspace.path().join("stored").join("derived");
        let bytes = b"verified derived content";
        fs::write(&source, bytes).unwrap();
        let sha256 = hex_digest(Sha256::digest(bytes).as_slice());
        materialize_verified_derived(&source, &destination, bytes.len() as u64, &sha256).unwrap();
        verify_file_identity(&destination, bytes.len() as u64, &sha256).unwrap();
        materialize_verified_derived(&source, &destination, bytes.len() as u64, &sha256).unwrap();

        fs::remove_file(&destination).unwrap();
        let wrong_sha256 = "0".repeat(64);
        assert!(
            materialize_verified_derived(&source, &destination, bytes.len() as u64, &wrong_sha256)
                .is_err()
        );
        assert!(!destination.exists());
        assert_eq!(
            fs::read_dir(destination.parent().unwrap()).unwrap().count(),
            0
        );
        assert!(
            materialize_verified_derived(&source, &destination, bytes.len() as u64 + 1, &sha256)
                .is_err()
        );
        assert!(!destination.exists());
    }

    #[test]
    fn recursive_children_share_bounded_worker_batches_without_reordering() {
        let children = (0..3).map(|index| candidate(index, 4)).collect::<Vec<_>>();
        let expected_ids = children
            .iter()
            .map(|child| child.file_id.clone())
            .collect::<Vec<_>>();
        let (batches, oversized) = partition_candidates(children, 3, 12);
        assert_eq!(oversized, 0);
        assert_eq!(batches.len(), 1);
        assert_eq!(
            batches[0]
                .iter()
                .map(|child| child.file_id.clone())
                .collect::<Vec<_>>(),
            expected_ids
        );

        let (batches, oversized) =
            partition_candidates((0..3).map(|index| candidate(index, 4)).collect(), 2, 8);
        assert_eq!(oversized, 0);
        assert_eq!(batches.iter().map(Vec::len).collect::<Vec<_>>(), [2, 1]);
        assert_eq!(
            batches
                .into_iter()
                .flatten()
                .map(|child| child.file_id)
                .collect::<Vec<_>>(),
            expected_ids
        );
    }

    #[test]
    fn windows_metadata_search_includes_names_and_identifiers() {
        for (kind, fields, title, value) in [
            (
                "fs.mft_record",
                serde_json::json!({"fileNames":[{"filename":"demo.txt"},{"filename":"alias.txt"}], "recordIndex":0, "inUse":false}),
                "alias.txt",
                "MFT 0 · Unallocated",
            ),
            (
                "fs.usn_record",
                serde_json::json!({"filename":"demo.txt", "usn":"42", "reason":{"flags":["FILE_CREATE"]}}),
                "demo.txt",
                "FILE_CREATE",
            ),
            (
                "os.program_presence",
                serde_json::json!({"path":"BlueComet.exe", "evidence_kind":"recent_file_cache"}),
                "BlueComet.exe",
                "recent_file_cache",
            ),
            (
                "os.user_access_logging",
                serde_json::json!({"source_row_id":"7", "total_accesses":"23"}),
                "Client row 7",
                "23 accesses",
            ),
        ] {
            let (item, summary) = windows_artifact_display(kind, fields.as_object().unwrap());
            assert!(
                item.contains(title) && summary.contains(value),
                "{kind}: {item} / {summary}"
            );
        }
    }

    #[test]
    fn windows_event_display_uses_provider_action_and_identity_fields() {
        let event = serde_json::json!({
            "provider": "Microsoft-Windows-Security-Auditing",
            "event_id": "4624",
            "event_record_id": "9007199254740993",
            "channel": "Security"
        });
        let (title, value) =
            windows_artifact_display("os.event_log_record", event.as_object().unwrap());
        assert_eq!(title, "Microsoft-Windows-Security-Auditing · Event 4624");
        assert!(value.contains("record 9007199254740993"));

        let logon = serde_json::json!({
            "action": "successful_logon",
            "target_user_name": "alice",
            "source_ip": "192.0.2.4"
        });
        let (title, value) = windows_artifact_display("os.logon_event", logon.as_object().unwrap());
        assert_eq!(title, "successful_logon · alice");
        assert!(value.contains("192.0.2.4"));

        let prefetch = serde_json::json!({
            "semantic_type": "os.program_execution",
            "evidence_kind": "prefetch",
            "executableName": "CMD.EXE",
            "executablePath": "C:\\Windows\\System32\\cmd.exe"
        });
        let (title, value) =
            windows_artifact_display("os.prefetch_execution", prefetch.as_object().unwrap());
        assert_eq!(title, "cmd.exe");
        assert_eq!(value, "C:\\Windows\\System32\\cmd.exe");
    }

    #[test]
    fn licensing_display_never_inlines_recovered_product_keys() {
        let attributes = json!({"productKey":"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "recovered":true,
            "recoveryMethod":"registry_backup_product_key"});
        let (title, value) =
            windows_artifact_display("os.software_license", attributes.as_object().unwrap());
        assert_eq!(title, "Recovered configured product key");
        assert!(value.contains("activation not assessed"));
        assert!(!title.contains("AAAAA") && !value.contains("AAAAA"));
    }

    #[test]
    fn finalized_windows_artifacts_receive_useful_safe_display_values() {
        let download = serde_json::json!({
            "zoneName":"internet",
            "hostUrl":{"origin":"https://downloads.example.test","host":"downloads.example.test","safeDisplay":"https://downloads.example.test/[path redacted]"},
            "referrerUrl":{"origin":"https://referrer.example.test"},
            "parentEvidence":{"path":"Users/Alice/Downloads/payload.exe","relationship":"download_origin_of"}
        });
        let (title, value) =
            windows_artifact_display("os.download_origin", download.as_object().unwrap());
        assert_eq!(title, "Download origin · payload.exe");
        assert!(value.contains("Internet zone"));
        assert!(value.contains("https://downloads.example.test"));
        assert!(!value.contains("query"));
        assert_eq!(
            nested_string(download.as_object().unwrap(), &["hostUrl", "host"]),
            Some("downloads.example.test".into())
        );

        let usage = serde_json::json!({
            "application_id":"C:\\Program Files\\Fixture\\app.exe",
            "bytes_sent":"9007199254740993",
            "bytes_received":"42"
        });
        let (title, value) =
            windows_artifact_display("os.network_usage", usage.as_object().unwrap());
        assert_eq!(title, "Network usage · app.exe");
        assert!(value.contains("sent 9007199254740993"));
        assert!(value.contains("received 42"));

        let thumbnail = serde_json::json!({
            "entry_id":"0123456789ABCDEF",
            "cache_type":"256 px",
            "detected_mime":"image/png",
            "width":256,
            "height":144,
            "data_size":12345
        });
        let (title, value) = windows_artifact_display(
            "media.thumbnail_cache_entry",
            thumbnail.as_object().unwrap(),
        );
        assert_eq!(title, "Thumbnail cache · 0123456789ABCDEF");
        assert!(value.contains("256×144"));
        assert!(value.contains("12345 bytes"));

        let security = serde_json::json!({
            "record_kind":"defender_exclusion",
            "product_name":"Microsoft Defender Antivirus",
            "exclusion_kind":"paths",
            "exclusion_target":"C:\\Fixture"
        });
        let (title, value) =
            windows_artifact_display("os.security_product", security.as_object().unwrap());
        assert_eq!(title, "Microsoft Defender Antivirus");
        assert!(value.contains("Defender exclusion"));
        assert!(value.contains("C:\\Fixture"));

        let device = serde_json::json!({
            "friendly_name":"Fixture USB",
            "vendor":"Fixture Corp",
            "product":"Portable Disk",
            "device_instance_id":"SERIAL&0"
        });
        let (title, value) = windows_artifact_display("os.usb_device", device.as_object().unwrap());
        assert_eq!(title, "Fixture USB");
        assert!(value.contains("SERIAL&0"));

        let wifi = serde_json::json!({
            "ssid":"Fixture Wi-Fi",
            "authentication":"WPA2PSK",
            "encryption":"AES",
            "secrets_omitted":true
        });
        let (title, value) = windows_artifact_display("network.wifi", wifi.as_object().unwrap());
        assert_eq!(title, "Fixture Wi-Fi");
        assert_eq!(value, "WPA2PSK · AES");
    }

    #[test]
    fn only_individually_unstageable_candidates_are_skipped() {
        let (batches, oversized) = partition_candidates(
            vec![candidate(0, 5), candidate(1, 11), candidate(2, 5)],
            10,
            10,
        );
        assert_eq!(oversized, 1);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 2);
    }

    #[test]
    fn authoritative_binary_directory_reports_missing_worker() {
        let temp = tempdir().unwrap();
        let mut config = Config::for_data_dir(temp.path().join("state"));
        let empty_bin = temp.path().join("bin");
        fs::create_dir(&empty_bin).unwrap();
        config.technique_bin_dir = Some(empty_bin);
        let definition = TechniqueCatalog::bundled()
            .unwrap()
            .resolve_selection(
                Some(&["org.martyrdom.browser.chromium".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        assert!(resolve_technique_executable(&config, &definition).is_none());
    }

    #[test]
    fn development_worker_resolution_prefers_fresh_debug_binary() {
        let temp = tempdir().unwrap();
        let package = temp.path().join("package");
        let debug = package.join("target/debug");
        let release = package.join("target/release");
        fs::create_dir_all(&debug).unwrap();
        fs::create_dir_all(&release).unwrap();
        let executable = if cfg!(windows) {
            "fixture-worker.exe"
        } else {
            "fixture-worker"
        };
        fs::write(debug.join(executable), b"debug").unwrap();
        fs::write(release.join(executable), b"release").unwrap();
        let mut definition = TechniqueCatalog::bundled()
            .unwrap()
            .resolve_selection(
                Some(&["org.martyrdom.browser.chromium".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        definition.package_directory = package;
        definition.manifest.executable = vec!["fixture-worker".into()];
        let config = Config::for_data_dir(temp.path().join("state"));
        assert_eq!(
            resolve_technique_executable(&config, &definition),
            Some(debug.join(executable))
        );
    }

    #[cfg(windows)]
    #[test]
    fn authoritative_binary_directory_finds_windows_executable_suffix() {
        let temp = tempdir().unwrap();
        let mut config = Config::for_data_dir(temp.path().join("state"));
        let bin = temp.path().join("installed workers");
        fs::create_dir(&bin).unwrap();
        config.technique_bin_dir = Some(bin.clone());
        let definition = TechniqueCatalog::bundled()
            .unwrap()
            .resolve_selection(
                Some(&["org.martyrdom.browser.chromium".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        let expected = bin.join(format!("{}.exe", definition.manifest.executable[0]));
        fs::write(&expected, b"disposable fixture").unwrap();
        assert_eq!(
            resolve_technique_executable(&config, &definition),
            Some(expected)
        );
    }

    #[test]
    fn windows_registry_companion_policy_covers_active_hive_families() {
        for name in [
            "SOFTWARE",
            "SYSTEM",
            "SAM",
            "SECURITY",
            "DEFAULT",
            "NTUSER.DAT",
            "UsrClass.dat",
            "Amcache.hve",
        ] {
            assert!(is_registry_hive_basename(name), "missing {name}");
        }
        assert!(!is_registry_hive_basename("SAM.LOG1"));
        assert!(!is_registry_hive_basename("unrelated.dat"));
        assert!(is_registry_hive_basename("BCD-Template"));
        assert!(is_registry_hive_basename("custom.HVE"));
    }

    #[test]
    fn directory_original_staging_copies_pinned_primary_and_bounded_sqlite_companions() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir_all(evidence.join("Users/a")).unwrap();
        fs::write(evidence.join("Users/a/Extension Cookies"), b"database").unwrap();
        fs::write(evidence.join("Users/a/Extension Cookies-wal"), b"journal").unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.path = evidence.to_string_lossy().into_owned();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let technique = scheduled_embedded();
        let candidate = TechniqueCandidate {
            relative_path: "Users/a/Extension Cookies".into(),
            size: 8,
            ..candidate(0, 8)
        };
        let (stage, inputs, warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &technique,
                &[candidate.clone()],
                0,
            )
            .unwrap();
        assert_eq!(warnings, 0);
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].source_path, "Users/a/Extension Cookies");
        assert_eq!(fs::read(&inputs[0].staged_path).unwrap(), b"database");
        assert_eq!(fs::read(&inputs[0].companions[0]).unwrap(), b"journal");
        assert_eq!(inputs[0].companions.len(), 1);
        let (_, too_large, warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &technique,
                &[TechniqueCandidate {
                    size: 9,
                    ..candidate
                }],
                1,
            )
            .unwrap();
        assert!(too_large.is_empty());
        assert_eq!(warnings, 1);
        fs::remove_dir_all(stage).unwrap();
    }

    #[test]
    fn directory_windows_wifi_stages_exact_local_system_masterkey() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let profiles =
            evidence.join("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{interface}");
        let protect = evidence.join("Windows/System32/Microsoft/Protect/S-1-5-18/User");
        fs::create_dir_all(&profiles).unwrap();
        fs::create_dir_all(&protect).unwrap();
        let profile = windows_wifi_test_profile();
        fs::write(profiles.join("{profile}.xml"), &profile).unwrap();
        fs::write(protect.join(WINDOWS_WIFI_TEST_GUID), b"masterkey").unwrap();

        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.path = evidence.to_string_lossy().into_owned();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let relative =
            "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{interface}/{profile}.xml";
        let candidate = TechniqueCandidate {
            relative_path: relative.into(),
            size: profile.len() as u64,
            ..candidate(0, profile.len() as u64)
        };
        let (stage, inputs, warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &scheduled_windows_wifi_recovery(),
                &[candidate],
                0,
            )
            .unwrap();
        assert_eq!(warnings, 0);
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].companions.len(), 1);
        assert_eq!(fs::read(&inputs[0].companions[0]).unwrap(), b"masterkey");
        assert_eq!(
            inputs[0].metadata["companion_source_paths"][WINDOWS_WIFI_TEST_GUID],
            json!(format!(
                "Windows/System32/Microsoft/Protect/S-1-5-18/User/{WINDOWS_WIFI_TEST_GUID}"
            ))
        );
        fs::remove_dir_all(stage).unwrap();
    }

    #[test]
    fn directory_windows_wifi_stages_same_installation_hives() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let profiles = evidence.join("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i");
        let protect = evidence.join("Windows/System32/Microsoft/Protect/S-1-5-18/User");
        let config = evidence.join("Windows/System32/config");
        fs::create_dir_all(&profiles).unwrap();
        fs::create_dir_all(&protect).unwrap();
        fs::create_dir_all(&config).unwrap();
        let profile = windows_wifi_test_profile();
        fs::write(profiles.join("p.xml"), &profile).unwrap();
        fs::write(protect.join(WINDOWS_WIFI_TEST_GUID), b"masterkey").unwrap();
        fs::write(config.join("SYSTEM"), b"system hive").unwrap();
        fs::write(config.join("SECURITY"), b"security hive").unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.path = evidence.to_string_lossy().into_owned();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let candidate = TechniqueCandidate {
            relative_path: "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/p.xml".into(),
            size: profile.len() as u64,
            ..candidate(0, profile.len() as u64)
        };
        let (stage, inputs, warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &scheduled_windows_wifi_recovery(),
                &[candidate],
                0,
            )
            .unwrap();
        assert_eq!(warnings, 0);
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].companions.len(), 3);
        assert_eq!(
            inputs[0].metadata["companion_source_paths"]["SYSTEM"],
            "Windows/System32/config/SYSTEM"
        );
        assert_eq!(
            fs::read(&inputs[0].companions[2]).unwrap(),
            b"security hive"
        );
        fs::remove_dir_all(stage).unwrap();
    }

    #[test]
    fn directory_windows_wifi_rejects_noncanonical_and_cross_root_pairing() {
        assert!(
            windows_wifi_profile_context(Path::new(
                "mounted/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/p.xml"
            ))
            .is_err()
        );
        assert!(
            windows_wifi_profile_context(Path::new(
                "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/nested/p.xml"
            ))
            .is_err()
        );

        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let profiles = evidence.join("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i");
        let foreign = evidence.join("Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-18/User");
        fs::create_dir_all(&profiles).unwrap();
        fs::create_dir_all(&foreign).unwrap();
        let profile = windows_wifi_test_profile();
        fs::write(profiles.join("p.xml"), &profile).unwrap();
        fs::write(foreign.join(WINDOWS_WIFI_TEST_GUID), b"foreign").unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.path = evidence.to_string_lossy().into_owned();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let candidate = TechniqueCandidate {
            relative_path: "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/p.xml".into(),
            size: profile.len() as u64,
            ..candidate(0, profile.len() as u64)
        };
        let (stage, inputs, warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &scheduled_windows_wifi_recovery(),
                &[candidate],
                0,
            )
            .unwrap();
        assert!(inputs.is_empty());
        assert_eq!(warnings, 1);
        assert!(fs::read_dir(&stage).unwrap().next().is_none());
        fs::remove_dir_all(stage).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_windows_wifi_rejects_case_collision_symlink_and_oversize_masterkeys() {
        use std::os::unix::fs::symlink;

        for scenario in ["collision", "symlink", "oversize"] {
            let temp = tempdir().unwrap();
            let evidence = temp.path().join("evidence");
            let profiles = evidence.join("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i");
            let protect = evidence.join("Windows/System32/Microsoft/Protect/S-1-5-18/User");
            fs::create_dir_all(&profiles).unwrap();
            fs::create_dir_all(&protect).unwrap();
            let profile = windows_wifi_test_profile();
            fs::write(profiles.join("p.xml"), &profile).unwrap();
            match scenario {
                "collision" => {
                    fs::write(protect.join(WINDOWS_WIFI_TEST_GUID), b"one").unwrap();
                    fs::write(
                        protect.join(WINDOWS_WIFI_TEST_GUID.to_ascii_uppercase()),
                        b"two",
                    )
                    .unwrap();
                }
                "symlink" => {
                    let outside = temp.path().join("outside-masterkey");
                    fs::write(&outside, b"outside").unwrap();
                    symlink(outside, protect.join(WINDOWS_WIFI_TEST_GUID)).unwrap();
                }
                "oversize" => {
                    fs::File::create(protect.join(WINDOWS_WIFI_TEST_GUID))
                        .unwrap()
                        .set_len(1024 * 1024 + 1)
                        .unwrap();
                }
                _ => unreachable!(),
            }
            let state =
                AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
            let mut source = source_for_test();
            source.kind = "directory".into();
            source.path = evidence.to_string_lossy().into_owned();
            source.canonical_path = evidence
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let candidate = TechniqueCandidate {
                relative_path: "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/p.xml".into(),
                size: profile.len() as u64,
                ..candidate(0, profile.len() as u64)
            };
            let (stage, inputs, warnings) = state
                .ingest
                .stage_technique_inputs(
                    Path::new(&source.canonical_path),
                    &source,
                    &scheduled_windows_wifi_recovery(),
                    &[candidate],
                    0,
                )
                .unwrap();
            assert!(inputs.is_empty(), "scenario {scenario}");
            assert_eq!(warnings, 1, "scenario {scenario}");
            assert!(fs::read_dir(&stage).unwrap().next().is_none());
            fs::remove_dir_all(stage).unwrap();
        }
    }

    #[test]
    fn directory_keepass_stages_one_exact_same_directory_keyfile() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir_all(evidence.join("vaults")).unwrap();
        fs::write(evidence.join("vaults/work.kdbx"), b"database").unwrap();
        fs::write(evidence.join("vaults/work.keyx"), b"keyfile").unwrap();
        fs::create_dir_all(evidence.join("other")).unwrap();
        fs::write(evidence.join("other/work.key"), b"wrong").unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.path = evidence.to_string_lossy().into_owned();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let candidate = TechniqueCandidate {
            relative_path: "vaults/work.kdbx".into(),
            size: 8,
            ..candidate(0, 8)
        };
        let (stage, inputs, warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &scheduled_keepass_recovery(),
                &[candidate],
                0,
            )
            .unwrap();
        assert_eq!(warnings, 0);
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].companions.len(), 1);
        assert_eq!(fs::read(&inputs[0].companions[0]).unwrap(), b"keyfile");
        assert_eq!(
            inputs[0].metadata["companion_source_paths"]["work.keyx"],
            json!("vaults/work.keyx")
        );
        fs::remove_dir_all(stage).unwrap();
    }

    #[test]
    fn directory_kwallet_stages_wallet_and_exact_optional_salt() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let wallet_dir = evidence.join("home/alice/.local/share/kwalletd");
        fs::create_dir_all(&wallet_dir).unwrap();
        fs::write(wallet_dir.join("kdewallet.kwl"), b"wallet").unwrap();
        fs::write(wallet_dir.join("kdewallet.salt"), [7_u8; 56]).unwrap();
        fs::write(wallet_dir.join("other.salt"), [8_u8; 56]).unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut staged_bytes = 0;
        let (companions, paths) = state
            .ingest
            .stage_directory_linux_keyring_companion(
                &root,
                Path::new("home/alice/.config/chromium/Default/Login Data"),
                &stage,
                &mut staged_bytes,
                1024,
            )
            .unwrap();
        assert_eq!(companions.len(), 2);
        assert_eq!(staged_bytes, 62);
        assert_eq!(
            paths["kdewallet.kwl"],
            json!("/home/alice/.local/share/kwalletd/kdewallet.kwl")
        );
        assert_eq!(
            paths["kdewallet.salt"],
            json!("/home/alice/.local/share/kwalletd/kdewallet.salt")
        );
        assert!(!paths.contains_key("other.salt"));
    }

    #[test]
    fn directory_linux_keyring_preserves_gnome_and_rejects_mixed_wallets() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let gnome = evidence.join("home/alice/.local/share/keyrings");
        fs::create_dir_all(&gnome).unwrap();
        fs::write(gnome.join("login.keyring"), b"gnome").unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut staged_bytes = 0;
        let (companions, paths) = state
            .ingest
            .stage_directory_linux_keyring_companion(
                &root,
                Path::new("home/alice/.config/Slack/Login Data"),
                &stage,
                &mut staged_bytes,
                1024,
            )
            .unwrap();
        assert_eq!(companions.len(), 1);
        assert_eq!(
            paths["login.keyring"],
            json!("/home/alice/.local/share/keyrings/login.keyring")
        );

        let kwallet = evidence.join("home/alice/.kde/share/apps/kwallet");
        fs::create_dir_all(&kwallet).unwrap();
        fs::write(kwallet.join("kdewallet.kwl"), b"wallet").unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let second_stage = temp.path().join("second-stage");
        fs::create_dir(&second_stage).unwrap();
        let mut second_bytes = 0;
        let error = state
            .ingest
            .stage_directory_linux_keyring_companion(
                &root,
                Path::new("home/alice/.config/Slack/Login Data"),
                &second_stage,
                &mut second_bytes,
                1024,
            )
            .unwrap_err();
        assert!(error.to_string().contains("exactly one"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn directory_kwallet_rejects_case_collisions_and_symlinks() {
        use std::os::unix::fs::symlink;

        for scenario in ["case", "symlink"] {
            let temp = tempdir().unwrap();
            let evidence = temp.path().join("evidence");
            let wallet_dir = evidence.join("home/alice/.local/share/kwalletd");
            fs::create_dir_all(&wallet_dir).unwrap();
            fs::write(wallet_dir.join("kdewallet.kwl"), b"wallet").unwrap();
            if scenario == "case" {
                fs::write(wallet_dir.join("KDEWALLET.KWL"), b"collision").unwrap();
            } else {
                fs::remove_file(wallet_dir.join("kdewallet.kwl")).unwrap();
                fs::write(temp.path().join("outside.kwl"), b"outside").unwrap();
                symlink(
                    temp.path().join("outside.kwl"),
                    wallet_dir.join("kdewallet.kwl"),
                )
                .unwrap();
            }
            let stage = temp.path().join("stage");
            fs::create_dir(&stage).unwrap();
            let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
            let state =
                AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
            let mut staged_bytes = 0;
            let error = state
                .ingest
                .stage_directory_linux_keyring_companion(
                    &root,
                    Path::new("home/alice/.config/chromium/Default/Login Data"),
                    &stage,
                    &mut staged_bytes,
                    1024,
                )
                .unwrap_err();
            assert!(
                error.to_string().contains(if scenario == "case" {
                    "case-colliding"
                } else {
                    "symbolic link"
                }),
                "scenario {scenario}: {error}"
            );
            assert!(fs::read_dir(&stage).unwrap().next().is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_keepass_rejects_ambiguous_symlink_and_oversize_keyfiles() {
        use std::os::unix::fs::symlink;

        for scenario in ["ambiguous", "symlink", "oversize"] {
            let temp = tempdir().unwrap();
            let evidence = temp.path().join("evidence");
            fs::create_dir(&evidence).unwrap();
            fs::write(evidence.join("work.kdbx"), b"database").unwrap();
            match scenario {
                "ambiguous" => {
                    fs::write(evidence.join("work.keyx"), b"one").unwrap();
                    fs::write(evidence.join("WORK.KEYX"), b"two").unwrap();
                }
                "symlink" => {
                    fs::write(temp.path().join("outside.keyx"), b"outside").unwrap();
                    symlink(temp.path().join("outside.keyx"), evidence.join("work.keyx")).unwrap();
                }
                "oversize" => {
                    let file = fs::File::create(evidence.join("work.key")).unwrap();
                    file.set_len(KEEPASS_KEYFILE_MAX_BYTES + 1).unwrap();
                }
                _ => unreachable!(),
            }
            let state =
                AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
            let mut source = source_for_test();
            source.kind = "directory".into();
            source.path = evidence.to_string_lossy().into_owned();
            source.canonical_path = evidence
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let candidate = TechniqueCandidate {
                relative_path: "work.kdbx".into(),
                size: 8,
                ..candidate(0, 8)
            };
            let (stage, inputs, warnings) = state
                .ingest
                .stage_technique_inputs(
                    Path::new(&source.canonical_path),
                    &source,
                    &scheduled_keepass_recovery(),
                    &[candidate],
                    0,
                )
                .unwrap();
            assert!(inputs.is_empty(), "scenario {scenario}");
            assert_eq!(warnings, 1, "scenario {scenario}");
            assert!(fs::read_dir(&stage).unwrap().next().is_none());
            fs::remove_dir_all(stage).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn pinned_staging_rejects_symlink_companion_and_root_substitution() {
        use std::os::unix::fs::symlink;
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir(&evidence).unwrap();
        fs::write(evidence.join("primary.db"), b"original").unwrap();
        fs::write(temp.path().join("outside"), b"outsider").unwrap();
        symlink(temp.path().join("outside"), evidence.join("primary.db-wal")).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let file = root.open_file("primary.db").unwrap();
        assert!(root.open_file("primary.db-wal").is_err());
        let stage = temp.path().join("pinned-copy");
        copy_staging_evidence(&root, &file, &stage).unwrap();
        assert_eq!(fs::read(&stage).unwrap(), b"original");
        fs::rename(&evidence, temp.path().join("original-evidence")).unwrap();
        fs::create_dir(&evidence).unwrap();
        fs::write(evidence.join("primary.db"), b"replaced").unwrap();
        let err =
            copy_staging_evidence(&root, &file, &temp.path().join("must-not-copy")).unwrap_err();
        assert!(matches!(err, AppError::Conflict(_)), "{err}");
        assert!(!temp.path().join("must-not-copy").exists());
    }

    #[test]
    fn directory_windows_account_secret_staging_keeps_complete_active_and_backup_sets() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let config = evidence.join("Windows/System32/config");
        fs::create_dir_all(&config).unwrap();
        for (name, bytes) in [
            ("SAM", b"sam".as_slice()),
            ("SYSTEM", b"system".as_slice()),
            ("SECURITY", b"security".as_slice()),
            ("SAM.LOG1", b"sam-log".as_slice()),
            ("system.log2", b"system-log".as_slice()),
            ("SECURITY.LOG1", b"security-log".as_slice()),
            ("sam.bak", b"sam-backup".as_slice()),
            ("SYSTEM.bak", b"system-backup".as_slice()),
            ("SECURITY.bak", b"security-backup".as_slice()),
            ("sam.bak.LOG1", b"sam-backup-log".as_slice()),
            ("SYSTEM.bak.LOG2", b"system-backup-log".as_slice()),
        ] {
            fs::write(config.join(name), bytes).unwrap();
        }
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.path = evidence.to_string_lossy().into_owned();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let technique = scheduled_windows_account_secrets();

        let active = TechniqueCandidate {
            relative_path: "Windows/System32/config/SAM".into(),
            size: 3,
            ..candidate(0, 3)
        };
        let (active_stage, active_inputs, active_warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &technique,
                &[active],
                0,
            )
            .unwrap();
        assert_eq!(active_warnings, 0);
        assert_eq!(active_inputs.len(), 1);
        assert_eq!(
            active_inputs[0]
                .companions
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec![
                "SYSTEM",
                "SECURITY",
                "SAM.LOG1",
                "system.log2",
                "SECURITY.LOG1"
            ]
        );
        let active_paths = active_inputs[0].metadata["windows_account_secret_hive_source_paths"]
            .as_object()
            .unwrap();
        assert_eq!(active_paths["SAM"], json!("Windows/System32/config/SAM"));
        assert_eq!(
            active_paths["SYSTEM"],
            json!("Windows/System32/config/SYSTEM")
        );
        assert!(!active_paths.contains_key("SYSTEM.bak"));
        fs::remove_dir_all(active_stage).unwrap();

        let backup = TechniqueCandidate {
            relative_path: "Windows/System32/config/sam.bak".into(),
            size: 10,
            ..candidate(1, 10)
        };
        let (backup_stage, backup_inputs, backup_warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &technique,
                &[backup],
                1,
            )
            .unwrap();
        assert_eq!(backup_warnings, 0);
        assert_eq!(backup_inputs.len(), 1);
        assert_eq!(
            backup_inputs[0]
                .companions
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec![
                "SYSTEM.bak",
                "SECURITY.bak",
                "sam.bak.LOG1",
                "SYSTEM.bak.LOG2"
            ]
        );
        let backup_paths = backup_inputs[0].metadata["windows_account_secret_hive_source_paths"]
            .as_object()
            .unwrap();
        assert!(backup_paths.contains_key("SYSTEM.bak"));
        assert!(!backup_paths.contains_key("SYSTEM"));
        fs::remove_dir_all(backup_stage).unwrap();
    }

    #[test]
    fn directory_windows_account_secret_staging_fails_closed_without_system() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir_all(evidence.join("Windows/System32/config")).unwrap();
        fs::write(evidence.join("Windows/System32/config/SAM"), b"sam").unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let mut source = source_for_test();
        source.kind = "directory".into();
        source.path = evidence.to_string_lossy().into_owned();
        source.canonical_path = evidence
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let candidate = TechniqueCandidate {
            relative_path: "Windows/System32/config/SAM".into(),
            size: 3,
            ..candidate(0, 3)
        };
        let (stage, inputs, warnings) = state
            .ingest
            .stage_technique_inputs(
                Path::new(&source.canonical_path),
                &source,
                &scheduled_windows_account_secrets(),
                &[candidate],
                0,
            )
            .unwrap();
        assert!(inputs.is_empty());
        assert_eq!(warnings, 1);
        assert!(fs::read_dir(&stage).unwrap().next().is_none());
        fs::remove_dir_all(stage).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_windows_account_secret_pairing_rejects_case_ambiguous_system() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let config = evidence.join("Windows/System32/config");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("SAM"), b"sam").unwrap();
        fs::write(config.join("SYSTEM"), b"one").unwrap();
        fs::write(config.join("system"), b"two").unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let relative = Path::new("Windows/System32/config/SAM");
        let parent = open_staging_parent(&root, relative).unwrap();
        let mut staged_bytes = 3;
        let error = state
            .ingest
            .stage_directory_windows_account_secret_hives(
                &root,
                parent.as_ref(),
                relative,
                &stage,
                &mut staged_bytes,
                1024,
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exactly one same-directory SYSTEM")
        );
        assert_eq!(staged_bytes, 3);
        assert!(fs::read_dir(stage).unwrap().next().is_none());
    }

    #[test]
    fn directory_registry_logs_are_case_insensitive_same_directory_and_bounded() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let config = evidence.join("Windows/System32/config");
        fs::create_dir_all(config.join("RegBack")).unwrap();
        fs::write(config.join("SOFTWARE"), b"hive").unwrap();
        fs::write(config.join("SOFTWARE.LOG1"), b"log1").unwrap();
        fs::write(config.join("software.log2"), b"log2").unwrap();
        fs::write(config.join("RegBack/SOFTWARE.LOG1"), b"stale").unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let relative = Path::new("Windows/System32/config/SOFTWARE");
        let parent = open_staging_parent(&root, relative).unwrap();
        let mut staged_bytes = 4;
        let (companions, source_paths) = state
            .ingest
            .stage_directory_registry_transaction_logs(
                &root,
                parent.as_ref(),
                relative,
                &stage,
                &mut staged_bytes,
                12,
            )
            .unwrap();
        assert_eq!(
            companions
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy())
                .collect::<Vec<_>>(),
            vec!["SOFTWARE.LOG1", "software.log2"]
        );
        assert_eq!(staged_bytes, 12);
        assert_eq!(
            source_paths["SOFTWARE.LOG1"],
            json!("Windows/System32/config/SOFTWARE.LOG1")
        );
        assert_eq!(
            source_paths["software.log2"],
            json!("Windows/System32/config/software.log2")
        );
        assert_eq!(fs::read(stage.join("SOFTWARE.LOG1")).unwrap(), b"log1");
        assert!(!stage.join("stale").exists());

        let bounded_stage = temp.path().join("bounded-stage");
        fs::create_dir_all(&bounded_stage).unwrap();
        let mut bounded_bytes = 4;
        let (bounded, _) = state
            .ingest
            .stage_directory_registry_transaction_logs(
                &root,
                parent.as_ref(),
                relative,
                &bounded_stage,
                &mut bounded_bytes,
                7,
            )
            .unwrap();
        assert!(bounded.is_empty());
        assert_eq!(bounded_bytes, 4);
    }

    #[test]
    fn directory_firefox_login_companions_are_profile_local_and_key4_preferred() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let profile = evidence.join("Users/a/Profiles/p");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("logins.json"), b"{}").unwrap();
        fs::write(profile.join("logins-backup.json"), b"{}").unwrap();
        fs::write(profile.join("key4.db"), b"key4").unwrap();
        fs::write(profile.join("key4.db-wal"), b"wal").unwrap();
        fs::write(profile.join("key3.db"), b"key3").unwrap();
        let other_profile = evidence.join("Users/a/Profiles/other");
        fs::create_dir_all(&other_profile).unwrap();
        fs::write(other_profile.join("key4.db"), b"foreign-key4").unwrap();
        fs::write(other_profile.join("KEY4.DB"), b"foreign-collision").unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let relative = Path::new("Users/a/Profiles/p/logins.json");
        let parent = open_staging_parent(&root, relative).unwrap();
        let mut staged_bytes = 0;
        let (companions, source_paths) = state
            .ingest
            .stage_directory_firefox_login_companions(
                &root,
                parent.as_ref(),
                relative,
                &stage,
                &mut staged_bytes,
                1024,
            )
            .unwrap();
        assert_eq!(
            companions
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy())
                .collect::<Vec<_>>(),
            vec!["key4.db", "key4.db-wal"]
        );
        assert_eq!(source_paths["key4.db"], json!("Users/a/Profiles/p/key4.db"));
        assert!(!stage.join("key3.db").exists());

        assert!(is_firefox_login_candidate(
            "org.martyrdom.browser.firefox",
            Path::new("Users/a/Profiles/p/logins-backup.json")
        ));
        let backup_stage = temp.path().join("backup-stage");
        fs::create_dir_all(&backup_stage).unwrap();
        let backup_relative = Path::new("Users/a/Profiles/p/logins-backup.json");
        let backup_parent = open_staging_parent(&root, backup_relative).unwrap();
        let mut backup_bytes = 0;
        let (backup_companions, backup_paths) = state
            .ingest
            .stage_directory_firefox_login_companions(
                &root,
                backup_parent.as_ref(),
                backup_relative,
                &backup_stage,
                &mut backup_bytes,
                1024,
            )
            .unwrap();
        assert_eq!(
            backup_companions
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy())
                .collect::<Vec<_>>(),
            vec!["key4.db", "key4.db-wal"]
        );
        assert_eq!(backup_paths["key4.db"], json!("Users/a/Profiles/p/key4.db"));
    }

    #[test]
    fn directory_firefox_login_companions_reject_case_collisions() {
        let assert_ambiguous = |names: &[&str], expected: &str| {
            let temp = tempdir().unwrap();
            let evidence = temp.path().join("evidence");
            let profile = evidence.join("Users/a/Profiles/p");
            fs::create_dir_all(&profile).unwrap();
            fs::write(profile.join("logins.json"), b"{}").unwrap();
            for name in names {
                fs::write(profile.join(name), name.as_bytes()).unwrap();
            }
            let stage = temp.path().join("stage");
            fs::create_dir_all(&stage).unwrap();
            let state =
                AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
            let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
            let relative = Path::new("Users/a/Profiles/p/logins.json");
            let parent = open_staging_parent(&root, relative).unwrap();
            let mut staged_bytes = 0;
            let error = state
                .ingest
                .stage_directory_firefox_login_companions(
                    &root,
                    parent.as_ref(),
                    relative,
                    &stage,
                    &mut staged_bytes,
                    1024,
                )
                .unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "unexpected error: {error}"
            );
            assert!(fs::read_dir(&stage).unwrap().next().is_none());
        };

        assert_ambiguous(&["key4.db", "KEY4.DB"], "key4.db");
        assert_ambiguous(&["key4.db", "key3.db", "KEY3.DB"], "key3.db");
        assert_ambiguous(&["key4.db", "key4.db-wal", "KEY4.DB-WAL"], "key4.db-wal");
        assert_ambiguous(&["key4.db", "key4.db-shm", "KEY4.DB-SHM"], "key4.db-shm");
    }

    #[test]
    fn directory_firefox_cache_groups_preserve_controlled_relative_layouts() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let profile = evidence.join("Users/a/Profiles/p");
        let cache2 = profile.join("cache2");
        fs::create_dir_all(cache2.join("entries")).unwrap();
        fs::write(cache2.join("index"), b"index").unwrap();
        let cache2_name = "0123456789ABCDEF0123456789ABCDEF01234567";
        fs::write(cache2.join("entries").join(cache2_name), b"entry").unwrap();
        fs::write(cache2.join("entries").join("not-an-entry"), b"ignored").unwrap();
        let legacy = profile.join("Cache");
        fs::create_dir_all(legacy.join("0/0A")).unwrap();
        fs::write(legacy.join("_CACHE_MAP_"), b"map").unwrap();
        for name in ["_CACHE_001_", "_CACHE_002_", "_CACHE_003_"] {
            fs::write(legacy.join(name), b"block").unwrap();
        }
        fs::write(legacy.join("0/0A/ABCDEd01"), b"data").unwrap();
        fs::write(legacy.join("0/0A/ABCDEm01"), b"metadata").unwrap();
        fs::write(legacy.join("0/0A/ABCDEd01-slack"), b"ignored").unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();

        let cache2_stage = temp.path().join("cache2-stage");
        fs::create_dir_all(cache2_stage.join("cache2/entries")).unwrap();
        let cache2_staged_index = cache2_stage.join("cache2/index");
        fs::copy(cache2.join("index"), &cache2_staged_index).unwrap();
        let cache2_candidate = TechniqueCandidate {
            file_id: "cache2-index".into(),
            relative_path: PathBuf::from("Users/a/Profiles/p/cache2/index"),
            size: 5,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: vec![],
        };
        let mut cache2_bytes = 5;
        let cache2_parent = open_staging_parent(&root, &cache2_candidate.relative_path).unwrap();
        let (cache2_companions, cache2_group) = state
            .ingest
            .stage_directory_firefox_cache2_group(
                &root,
                cache2_parent.as_ref(),
                &cache2_candidate,
                &cache2_staged_index,
                &cache2_stage,
                &mut cache2_bytes,
                1024,
            )
            .unwrap();
        assert_eq!(cache2_companions.len(), 1);
        assert_eq!(cache2_group["kind"], json!("firefox-cache2"));
        assert!(
            cache2_stage
                .join("cache2/entries")
                .join(cache2_name)
                .is_file()
        );

        let legacy_stage = temp.path().join("legacy-stage");
        fs::create_dir_all(legacy_stage.join("Cache")).unwrap();
        let legacy_staged_map = legacy_stage.join("Cache/_CACHE_MAP_");
        fs::copy(legacy.join("_CACHE_MAP_"), &legacy_staged_map).unwrap();
        let legacy_candidate = TechniqueCandidate {
            file_id: "legacy-map".into(),
            relative_path: PathBuf::from("Users/a/Profiles/p/Cache/_CACHE_MAP_"),
            size: 3,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: vec![],
        };
        let mut legacy_bytes = 3;
        let legacy_parent = open_staging_parent(&root, &legacy_candidate.relative_path).unwrap();
        let (legacy_companions, legacy_group) = state
            .ingest
            .stage_directory_firefox_cache_v1_group(
                &root,
                legacy_parent.as_ref(),
                &legacy_candidate,
                &legacy_staged_map,
                &legacy_stage,
                &mut legacy_bytes,
                4096,
            )
            .unwrap();
        assert_eq!(legacy_group["kind"], json!("firefox-cache-v1"));
        assert_eq!(legacy_group["members"].as_array().unwrap().len(), 6);
        assert_eq!(legacy_companions.len(), 5);
        assert!(legacy_stage.join("Cache/0/0A/ABCDEd01").is_file());
        assert!(!legacy_stage.join("Cache/0/0A/ABCDEd01-slack").exists());
    }

    #[test]
    fn directory_electron_groups_are_profile_local_flattened_and_atomic() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let profile = evidence.join("home/alice/.config/discord");
        let network = profile.join("Network");
        fs::create_dir_all(&network).unwrap();
        fs::write(profile.join("Local State"), b"{}").unwrap();
        fs::write(network.join("Cookies"), b"sqlite").unwrap();
        fs::write(network.join("Cookies-wal"), b"wal").unwrap();
        fs::write(network.join("Cookies-shm"), b"shm").unwrap();
        let foreign = evidence.join("home/alice/.config/Slack");
        fs::create_dir_all(&foreign).unwrap();
        fs::write(foreign.join("Local State"), b"foreign").unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let primary = Path::new("home/alice/.config/discord/Network/Cookies");
        let mut bytes = 6;
        let (companions, source_paths, profile_path, app) = state
            .ingest
            .stage_directory_electron_profile_companions(
                &root, primary, &stage, &mut bytes, 1024, false,
            )
            .unwrap();
        assert_eq!(app, "discord");
        assert_eq!(profile_path, "home/alice/.config/discord");
        assert_eq!(
            companions
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["Local State", "Cookies-wal", "Cookies-shm"]
        );
        assert_eq!(
            source_paths["Local State"],
            json!("home/alice/.config/discord/Local State")
        );
        assert_eq!(
            source_paths["Cookies-wal"],
            json!("home/alice/.config/discord/Network/Cookies-wal")
        );
        assert_eq!(bytes, 6 + 2 + 3 + 3);
        assert_eq!(fs::read(stage.join("Local State")).unwrap(), b"{}");
        assert!(
            !fs::read(stage.join("Local State"))
                .unwrap()
                .starts_with(b"foreign")
        );
    }

    #[test]
    fn directory_electron_signal_requires_one_complete_same_profile_database_group() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let profile = evidence.join("Users/alice/AppData/Roaming/Signal");
        fs::create_dir_all(profile.join("sql")).unwrap();
        fs::write(profile.join("Local State"), b"{}").unwrap();
        fs::write(profile.join("config.json"), br#"{"key":"00"}"#).unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let primary = Path::new("Users/alice/AppData/Roaming/Signal/config.json");
        let mut bytes = 12;
        let error = state
            .ingest
            .stage_directory_electron_profile_companions(
                &root, primary, &stage, &mut bytes, 1024, false,
            )
            .unwrap_err();
        assert!(error.to_string().contains("db.sqlite"), "{error}");
        assert_eq!(bytes, 12);
        assert!(fs::read_dir(&stage).unwrap().next().is_none());

        fs::write(profile.join("sql/db.sqlite"), b"database").unwrap();
        fs::write(profile.join("sql/db.sqlite-wal"), b"wal").unwrap();
        let (companions, paths, profile_path, app) = state
            .ingest
            .stage_directory_electron_profile_companions(
                &root, primary, &stage, &mut bytes, 1024, false,
            )
            .unwrap();
        assert_eq!(app, "signal");
        assert_eq!(profile_path, "Users/alice/AppData/Roaming/Signal");
        assert_eq!(
            companions
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["Local State", "db.sqlite", "db.sqlite-wal"]
        );
        assert_eq!(
            paths["db.sqlite"],
            json!("Users/alice/AppData/Roaming/Signal/sql/db.sqlite")
        );
    }

    #[test]
    fn directory_electron_leveldb_requires_current_manifest_and_known_members() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let profile = evidence.join("home/alice/.config/discord");
        let leveldb = profile.join("Local Storage/leveldb");
        fs::create_dir_all(&leveldb).unwrap();
        fs::write(profile.join("Local State"), b"{}").unwrap();
        fs::write(leveldb.join("CURRENT"), b"MANIFEST-000001\n").unwrap();
        fs::write(leveldb.join("MANIFEST-000001"), b"manifest").unwrap();
        fs::write(leveldb.join("000003.log"), b"records").unwrap();
        fs::write(leveldb.join("LOG"), b"log").unwrap();
        let stage = temp.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let root = EvidenceRoot::open(&evidence, RootOptions::default()).unwrap();
        let primary = Path::new("home/alice/.config/discord/Local Storage/leveldb/CURRENT");
        let mut bytes = 16;
        let (companions, _, _, _) = state
            .ingest
            .stage_directory_electron_profile_companions(
                &root, primary, &stage, &mut bytes, 1024, false,
            )
            .unwrap();
        assert_eq!(
            companions
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["Local State", "MANIFEST-000001", "000003.log", "LOG"]
        );

        fs::write(leveldb.join("unknown.tmp"), b"unsafe").unwrap();
        let rejected = temp.path().join("rejected");
        fs::create_dir_all(&rejected).unwrap();
        let mut rejected_bytes = 16;
        let error = state
            .ingest
            .stage_directory_electron_profile_companions(
                &root,
                primary,
                &rejected,
                &mut rejected_bytes,
                1024,
                false,
            )
            .unwrap_err();
        assert!(error.to_string().contains("unknown member"), "{error}");
        assert_eq!(rejected_bytes, 16);
        assert!(fs::read_dir(rejected).unwrap().next().is_none());
    }

    #[test]
    fn browser_secrets_reach_every_sequential_start_frame_without_leaking_debug() {
        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let firefox = state
            .techniques
            .resolve_selection(Some(&["org.martyrdom.browser.firefox".into()]), "directory")
            .unwrap()
            .remove(0);
        let secret: EphemeralSecret =
            serde_json::from_value(json!("examiner-only-secret")).unwrap();
        let mut technique = scheduled_for_test(firefox);
        technique.run_config = TechniqueRunConfig::firefox(Some(secret), true);
        assert!(
            technique
                .run_config
                .clone()
                .firefox_primary_password
                .is_none()
        );
        for _ in 0..2 {
            let start = state
                .ingest
                .technique_start_config(&mut technique, None)
                .unwrap();
            assert_eq!(
                start.firefox_primary_password.as_ref().unwrap().expose(),
                "examiner-only-secret"
            );
            assert!(!format!("{start:?}").contains("examiner-only-secret"));
        }
        assert_eq!(
            technique
                .run_config
                .firefox_primary_password
                .as_ref()
                .unwrap()
                .expose(),
            "examiner-only-secret"
        );

        let chromium = state
            .techniques
            .resolve_selection(
                Some(&["org.martyrdom.browser.chromium".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        let mut technique = scheduled_for_test(chromium);
        technique.run_config = TechniqueRunConfig::chromium(
            Some(EphemeralSecret::new("safe-storage-secret".into())),
            Some(EphemeralSecret::new("11".repeat(32))),
            true,
            "linux".into(),
            BTreeMap::new(),
            false,
        );
        for _ in 0..2 {
            let start = state
                .ingest
                .technique_start_config(&mut technique, None)
                .unwrap();
            assert_eq!(start.values["chromiumPlatform"], json!("linux"));
            assert_eq!(
                start
                    .chromium_safe_storage_password
                    .as_ref()
                    .unwrap()
                    .expose(),
                "safe-storage-secret"
            );
            assert_eq!(
                start.chromium_master_key_hex.as_ref().unwrap().expose(),
                "11".repeat(32)
            );
            let debug = format!("{start:?}");
            assert!(!debug.contains("safe-storage-secret"));
            assert!(!debug.contains(&"11".repeat(32)));
        }
        assert!(
            technique
                .run_config
                .chromium_safe_storage_password
                .is_some()
        );
        assert!(technique.run_config.chromium_master_key_hex.is_some());
        state.ingest.finish_technique(
            &mut technique,
            "cancelled",
            "cancelled",
            "fixture terminal state",
            None,
        );
        assert!(
            technique
                .run_config
                .chromium_safe_storage_password
                .is_none()
        );
        assert!(technique.run_config.chromium_master_key_hex.is_none());

        let electron = state
            .techniques
            .resolve_selection(
                Some(&["org.martyrdom.chat.electron-secrets".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        let mut technique = scheduled_for_test(electron);
        technique.run_config = TechniqueRunConfig::electron(
            Some(EphemeralSecret::new("electron-safe-storage-secret".into())),
            Some(EphemeralSecret::new("22".repeat(32))),
            true,
            "windows".into(),
            BTreeMap::new(),
            false,
        );
        assert!(
            state
                .ingest
                .technique_start_config(&mut technique, None)
                .is_err()
        );
        let output = temp.path().join("electron-output");
        for _ in 0..2 {
            let start = state
                .ingest
                .technique_start_config(&mut technique, Some(&output))
                .unwrap();
            assert_eq!(start.values["outputDirectory"], json!(output));
            assert_eq!(start.values["electronDecryptSecrets"], json!(true));
            assert_eq!(start.values["electronPlatform"], json!("windows"));
            assert_eq!(
                start
                    .electron_safe_storage_password
                    .as_ref()
                    .unwrap()
                    .expose(),
                "electron-safe-storage-secret"
            );
            assert_eq!(
                start.electron_master_key_hex.as_ref().unwrap().expose(),
                "22".repeat(32)
            );
            let serialized = serde_json::to_string(&start).unwrap();
            assert!(serialized.contains("electronSafeStoragePassword"));
            assert!(serialized.contains("electronMasterKeyHex"));
            let debug = format!("{start:?}");
            assert!(!debug.contains("electron-safe-storage-secret"));
            assert!(!debug.contains(&"22".repeat(32)));
        }
        assert!(
            technique
                .run_config
                .electron_safe_storage_password
                .is_some()
        );
        assert!(technique.run_config.electron_master_key_hex.is_some());
        state.ingest.finish_technique(
            &mut technique,
            "cancelled",
            "cancelled",
            "fixture terminal state",
            None,
        );
        assert!(
            technique
                .run_config
                .electron_safe_storage_password
                .is_none()
        );
        assert!(technique.run_config.electron_master_key_hex.is_none());

        let aes = state
            .techniques
            .resolve_selection(
                Some(&["org.martyrdom.crypto.aes-recovery".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        let mut technique = scheduled_for_test(aes);
        technique.run_config = TechniqueRunConfig::analysis_secrets(BTreeMap::from([
            ("keyHex".into(), EphemeralSecret::new("33".repeat(16))),
            ("ivHex".into(), EphemeralSecret::new("44".repeat(16))),
        ]));
        assert!(technique.run_config.clone().analysis_secrets.is_empty());
        let output = temp.path().join("aes-output");
        let start = state
            .ingest
            .technique_start_config(&mut technique, Some(&output))
            .unwrap();
        let serialized = serde_json::to_string(&start).unwrap();
        assert!(serialized.contains("keyHex"));
        assert!(serialized.contains("ivHex"));
        assert!(!format!("{start:?}").contains(&"33".repeat(16)));
        state.ingest.finish_technique(
            &mut technique,
            "cancelled",
            "cancelled",
            "fixture terminal state",
            None,
        );
        assert!(technique.run_config.analysis_secrets.is_empty());

        let keepass = state
            .techniques
            .resolve_selection(
                Some(&["org.martyrdom.password.keepass-recovery".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        let mut technique = scheduled_for_test(keepass);
        technique.run_config = TechniqueRunConfig::analysis_secrets(BTreeMap::from([(
            "password".into(),
            EphemeralSecret::new("keepass-start-frame-sentinel".into()),
        )]));
        let start = state
            .ingest
            .technique_start_config(&mut technique, None)
            .unwrap();
        let serialized = serde_json::to_value(&start).unwrap();
        assert_eq!(serialized["password"], "keepass-start-frame-sentinel");
        assert!(serialized.get("keepassPassword").is_none());
        assert!(!format!("{start:?}").contains("keepass-start-frame-sentinel"));

        // Batch 2 recovery start-frame contracts.
        for (id, key, sentinel, expect_max_input_bytes) in [
            (
                "org.martyrdom.remote.winscp-recovery",
                "winscpMasterPassword",
                "winscp-start-sentinel",
                false,
            ),
            (
                "org.martyrdom.remote.mremoteng-recovery",
                "mremotengMasterPassword",
                "mremoteng-start-sentinel",
                true,
            ),
            (
                "org.martyrdom.cloud.rclone-recovery",
                "rcloneConfigPassword",
                "rclone-start-sentinel",
                true,
            ),
        ] {
            let def = state
                .techniques
                .resolve_selection(Some(&[id.into()]), "directory")
                .unwrap()
                .remove(0);
            let mut technique = scheduled_for_test(def);
            technique.run_config = TechniqueRunConfig::analysis_secrets(BTreeMap::from([(
                key.into(),
                EphemeralSecret::new(sentinel.into()),
            )]));
            let start = state
                .ingest
                .technique_start_config(&mut technique, None)
                .unwrap();
            let serialized = serde_json::to_value(&start).unwrap();
            assert_eq!(serialized[key], sentinel);
            assert_eq!(
                serialized.get("maxInputBytes").is_some(),
                expect_max_input_bytes,
                "unexpected maxInputBytes for {id}"
            );
            assert!(!format!("{start:?}").contains(sentinel));
        }

        // WinSCP retains NTUSER.DAT .LOG1/.LOG2 transaction-log staging.
        assert!(!skip_ordinary_companions(
            "org.martyrdom.remote.winscp-recovery"
        ));
        assert!(skip_ordinary_companions(
            "org.martyrdom.remote.mremoteng-recovery"
        ));
        assert!(skip_ordinary_companions(
            "org.martyrdom.cloud.rclone-recovery"
        ));

        // Non-secret summaries for remote.saved_session and cloud.rclone_remote.
        let winscp_attrs = serde_json::Map::from_iter([
            ("application".into(), json!("WinSCP")),
            ("session_name".into(), json!("prod-sftp")),
            ("fs_protocol".into(), json!("SFTP")),
            ("host_name".into(), json!("sftp.example.test")),
            ("port_number".into(), json!(22)),
            ("user_name".into(), json!("alice")),
            ("decryption_state".into(), json!("recovered")),
            ("password".into(), json!("WINSCP-PW-SENTINEL")),
            ("proxy_password".into(), json!("WINSCP-PROXY-SENTINEL")),
        ]);
        let (title, value) = windows_artifact_display("remote.saved_session", &winscp_attrs);
        assert_eq!(title, "prod-sftp");
        assert!(value.contains("SFTP"));
        assert!(value.contains("sftp.example.test:22"));
        assert!(value.contains("alice"));
        assert!(value.contains("recovered"));
        assert!(!value.contains("WINSCP-PW-SENTINEL"));
        assert!(!value.contains("WINSCP-PROXY-SENTINEL"));

        let rclone_attrs = serde_json::Map::from_iter([
            ("remote_name".into(), json!("prod-s3")),
            ("remote_type".into(), json!("s3")),
            ("endpoint".into(), json!("s3.example.test")),
            ("config_encrypted".into(), json!(true)),
            ("decryption_state".into(), json!("decrypted")),
            ("secret_access_key".into(), json!("RCLONE-SAK-SENTINEL")),
            ("pass".into(), json!("RCLONE-PASS-SENTINEL")),
        ]);
        let (title, value) = windows_artifact_display("cloud.rclone_remote", &rclone_attrs);
        assert_eq!(title, "prod-s3");
        assert!(value.contains("s3"));
        assert!(value.contains("s3.example.test"));
        assert!(value.contains("encrypted config"));
        assert!(value.contains("decrypted"));
        assert!(!value.contains("RCLONE-SAK-SENTINEL"));
        assert!(!value.contains("RCLONE-PASS-SENTINEL"));

        // Batch 3 start-frame contracts, companion staging, and non-secret summaries.
        let tg_def = state
            .techniques
            .resolve_selection(
                Some(&["org.martyrdom.chat.telegram-tdata-recovery".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        let mut tg_technique = scheduled_for_test(tg_def);
        let tg_default = state
            .ingest
            .technique_start_config(&mut tg_technique, None)
            .unwrap();
        let tg_default_json = serde_json::to_value(&tg_default).unwrap();
        assert_eq!(tg_default_json["telegramRecoverAuthKeys"], json!(false));
        assert!(tg_default_json.get("telegramPasscode").is_none());

        tg_technique.run_config = TechniqueRunConfig::telegram_tdata(
            true,
            BTreeMap::from([(
                "telegramPasscode".into(),
                EphemeralSecret::new("tg-pass-sentinel".into()),
            )]),
        );
        let tg_active = state
            .ingest
            .technique_start_config(&mut tg_technique, None)
            .unwrap();
        let tg_active_json = serde_json::to_value(&tg_active).unwrap();
        assert_eq!(tg_active_json["telegramRecoverAuthKeys"], json!(true));
        assert_eq!(tg_active_json["telegramPasscode"], "tg-pass-sentinel");
        assert!(!format!("{tg_active:?}").contains("tg-pass-sentinel"));

        let wa_def = state
            .techniques
            .resolve_selection(
                Some(&["org.martyrdom.chat.whatsapp-crypt-recovery".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        let mut wa_technique = scheduled_for_test(wa_def);
        let wa_out = temp.path().join("wa-out");
        let wa_default = state
            .ingest
            .technique_start_config(&mut wa_technique, Some(&wa_out))
            .unwrap();
        let wa_default_json = serde_json::to_value(&wa_default).unwrap();
        assert_eq!(wa_default_json["whatsappDecrypt"], json!(false));
        assert_eq!(wa_default_json["outputDirectory"], json!(wa_out));

        let wa_key_hex = "ab".repeat(32);
        wa_technique.run_config = TechniqueRunConfig::whatsapp_crypt(
            true,
            BTreeMap::from([(
                "whatsappE2eeKeyHex".into(),
                EphemeralSecret::new(wa_key_hex.clone()),
            )]),
        );
        let wa_active = state
            .ingest
            .technique_start_config(&mut wa_technique, Some(&wa_out))
            .unwrap();
        let wa_active_json = serde_json::to_value(&wa_active).unwrap();
        assert_eq!(wa_active_json["whatsappDecrypt"], json!(true));
        assert_eq!(wa_active_json["whatsappE2eeKeyHex"], wa_key_hex);
        assert!(!format!("{wa_active:?}").contains(&wa_key_hex));

        assert!(skip_ordinary_companions(
            "org.martyrdom.chat.telegram-tdata-recovery"
        ));
        assert!(skip_ordinary_companions(
            "org.martyrdom.chat.whatsapp-crypt-recovery"
        ));

        // Telegram tdata directory companion staging: stages account keys, settings, and <16hex>/map*.
        let tg_evidence = temp.path().join("tg-evidence");
        let tdata = tg_evidence.join("Users/alice/AppData/Roaming/Telegram Desktop/tdata");
        let acct_dir = tdata.join("D877F783D5D3EF8C");
        fs::create_dir_all(&acct_dir).unwrap();
        fs::write(tdata.join("key_datas"), b"TDF$key").unwrap();
        fs::write(tdata.join("D877F783D5D3EF8Cs"), b"TDF$acct").unwrap();
        fs::write(tdata.join("settings1"), b"TDF$set").unwrap();
        fs::write(acct_dir.join("map0"), b"TDF$map").unwrap();
        fs::write(tdata.join("unrelated.bin"), b"ignored").unwrap();
        let tg_root = EvidenceRoot::open(&tg_evidence, RootOptions::default()).unwrap();
        let tg_stage = temp.path().join("tg-stage");
        fs::create_dir_all(&tg_stage).unwrap();
        let mut tg_bytes = 0u64;
        let (tg_companions, tg_paths) = state
            .ingest
            .stage_directory_telegram_tdata_companions(
                &tg_root,
                Path::new("Users/alice/AppData/Roaming/Telegram Desktop/tdata/key_datas"),
                &tg_stage,
                &mut tg_bytes,
                64 * 1024 * 1024,
            )
            .unwrap();
        assert_eq!(tg_companions.len(), 3);
        assert!(tg_stage.join("D877F783D5D3EF8Cs").is_file());
        assert!(tg_stage.join("settings1").is_file());
        assert!(tg_stage.join("D877F783D5D3EF8C/map0").is_file());
        assert!(!tg_stage.join("unrelated.bin").exists());
        assert_eq!(
            tg_paths["D877F783D5D3EF8C/map0"],
            "Users/alice/AppData/Roaming/Telegram Desktop/tdata/D877F783D5D3EF8C/map0"
        );

        // WhatsApp keyfile companion staging: Android /data/data/com.whatsapp/files/key when decrypt=true & no hex key.
        let wa_evidence = temp.path().join("wa-evidence");
        let wa_db_dir = wa_evidence.join("sdcard/Android/media/com.whatsapp/WhatsApp/Databases");
        let wa_key_dir = wa_evidence.join("data/data/com.whatsapp/files");
        fs::create_dir_all(&wa_db_dir).unwrap();
        fs::create_dir_all(&wa_key_dir).unwrap();
        fs::write(wa_db_dir.join("msgstore.db.crypt14"), b"crypt14-bytes").unwrap();
        fs::write(wa_key_dir.join("key"), vec![0x42u8; 158]).unwrap();
        let wa_root = EvidenceRoot::open(&wa_evidence, RootOptions::default()).unwrap();

        // Disabled mode stages nothing.
        let wa_stage_off = temp.path().join("wa-stage-off");
        fs::create_dir_all(&wa_stage_off).unwrap();
        let mut wa_bytes = 0u64;
        let (off_comps, _) = state
            .ingest
            .stage_directory_whatsapp_crypt_companions(
                &wa_root,
                Path::new("sdcard/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt14"),
                &wa_stage_off,
                &mut wa_bytes,
                16 * 1024 * 1024,
                &TechniqueRunConfig::whatsapp_crypt(false, BTreeMap::new()),
            )
            .unwrap();
        assert!(off_comps.is_empty());

        // Explicit hex key mode stages nothing (mutually exclusive with companion keyfile).
        let (hex_comps, _) = state
            .ingest
            .stage_directory_whatsapp_crypt_companions(
                &wa_root,
                Path::new("sdcard/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt14"),
                &wa_stage_off,
                &mut wa_bytes,
                16 * 1024 * 1024,
                &wa_technique.run_config,
            )
            .unwrap();
        assert!(hex_comps.is_empty());

        // Decrypt=true with no hex key stages Android keyfile companion.
        let wa_stage_on = temp.path().join("wa-stage-on");
        fs::create_dir_all(&wa_stage_on).unwrap();
        let (on_comps, on_paths) = state
            .ingest
            .stage_directory_whatsapp_crypt_companions(
                &wa_root,
                Path::new("sdcard/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt14"),
                &wa_stage_on,
                &mut wa_bytes,
                16 * 1024 * 1024,
                &TechniqueRunConfig::whatsapp_crypt(true, BTreeMap::new()),
            )
            .unwrap();
        assert_eq!(on_comps.len(), 1);
        assert!(wa_stage_on.join("key").is_file());
        assert_eq!(on_paths["key"], "data/data/com.whatsapp/files/key");

        // Non-secret summary for chat.telegram_tdata never leaks auth_keys.
        let tg_attrs = serde_json::Map::from_iter([
            ("decryption_state".into(), json!("decrypted")),
            ("account_count".into(), json!(1)),
            (
                "accounts".into(),
                json!([{"user_id": 123456789, "main_dc_id": 2}]),
            ),
            (
                "settings".into(),
                json!({"parsed_setting_ids": ["dbiAutoStart", "dbiDownloadPath"]}),
            ),
            (
                "auth_keys".into(),
                json!([{"user_id": 123456789, "dc_id": 2, "auth_key_hex": "TG-AUTHKEY-SENTINEL"}]),
            ),
        ]);
        let (title, value) = windows_artifact_display("chat.telegram_tdata", &tg_attrs);
        assert_eq!(title, "1 account (user 123456789)");
        assert!(value.contains("decrypted"));
        assert!(value.contains("DC 2"));
        assert!(value.contains("2 settings"));
        assert!(!title.contains("TG-AUTHKEY-SENTINEL"));
        assert!(!value.contains("TG-AUTHKEY-SENTINEL"));
    }

    #[test]
    fn browser_and_electron_secret_summaries_never_project_recovered_values() {
        let cookie = serde_json::Map::from_iter([
            ("host".into(), json!("example.test")),
            ("name".into(), json!("session")),
            ("path".into(), json!("/account")),
            ("value".into(), json!("COOKIE-SECRET-SENTINEL")),
        ]);
        let login = serde_json::Map::from_iter([
            ("record_kind".into(), json!("password_note")),
            ("origin_url".into(), json!("https://login.example.test")),
            ("username".into(), json!("examiner@example.test")),
            ("password".into(), json!("PASSWORD-SECRET-SENTINEL")),
            ("value".into(), json!("NOTE-SECRET-SENTINEL")),
        ]);
        let secret_username_login = serde_json::Map::from_iter([
            ("record_kind".into(), json!("login")),
            ("origin_url".into(), json!("https://firefox.example.test")),
            ("username".into(), json!("RECOVERED-USERNAME-SENTINEL")),
            ("secret_fields".into(), json!(["username"])),
        ]);
        let autofill = serde_json::Map::from_iter([
            ("record_kind".into(), json!("local_stored_cvc")),
            ("instrument_id".into(), json!("card-1")),
            ("value".into(), json!("CVC-SECRET-SENTINEL")),
            ("cvc".into(), json!("123")),
        ]);
        let app_credential = serde_json::Map::from_iter([
            ("app".into(), json!("discord")),
            ("credential_kind".into(), json!("session_token")),
            ("state".into(), json!("recovered")),
            ("source_store".into(), json!("leveldb")),
            ("value".into(), json!("ELECTRON-TOKEN-SECRET-SENTINEL")),
            ("secret_fields".into(), json!(["value"])),
        ]);
        for (artifact_type, attributes, sentinels) in [
            ("web.cookie", cookie, vec!["COOKIE-SECRET-SENTINEL"]),
            (
                "web.login",
                login,
                vec!["PASSWORD-SECRET-SENTINEL", "NOTE-SECRET-SENTINEL"],
            ),
            (
                "web.login",
                secret_username_login,
                vec!["RECOVERED-USERNAME-SENTINEL"],
            ),
            ("web.autofill", autofill, vec!["CVC-SECRET-SENTINEL", "123"]),
            (
                "app.credential",
                app_credential,
                vec!["ELECTRON-TOKEN-SECRET-SENTINEL"],
            ),
        ] {
            let (title, value) = browser_secret_safe_display(artifact_type, &attributes).unwrap();
            for sentinel in sentinels {
                assert!(!title.contains(sentinel));
                assert!(!value.contains(sentinel));
            }
        }
        assert!(
            browser_secret_safe_display(
                "web.autofill",
                &serde_json::Map::from_iter([
                    ("record_kind".into(), json!("form_value")),
                    ("value".into(), json!("ordinary form metadata")),
                ]),
            )
            .is_none()
        );
    }

    #[test]
    fn secret_bearing_os_summaries_use_only_safe_identity_metadata() {
        let credential = serde_json::Map::from_iter([
            ("username".into(), json!("alice")),
            ("account_sid".into(), json!("S-1-5-21-1000")),
            ("credential_kind".into(), json!("security_question")),
            ("state".into(), json!("recovered")),
            ("secret".into(), json!("SECRET-SENTINEL")),
            ("hash".into(), json!("HASH-SENTINEL")),
            ("answer".into(), json!("ANSWER-SENTINEL")),
            ("token".into(), json!("TOKEN-SENTINEL")),
        ]);
        let system_secret = serde_json::Map::from_iter([
            ("secret_name".into(), json!("LSA secret metadata")),
            ("state".into(), json!("present")),
            ("name".into(), json!("UNSAFE-NAME-SENTINEL")),
            ("secret_value".into(), json!("SYSTEM-SECRET-SENTINEL")),
            ("hash".into(), json!("SYSTEM-HASH-SENTINEL")),
            ("token".into(), json!("SYSTEM-TOKEN-SENTINEL")),
        ]);
        for (artifact_type, attributes, sentinels) in [
            (
                "os.account_credential",
                credential,
                vec![
                    "SECRET-SENTINEL",
                    "HASH-SENTINEL",
                    "ANSWER-SENTINEL",
                    "TOKEN-SENTINEL",
                ],
            ),
            (
                "os.system_secret",
                system_secret,
                vec![
                    "UNSAFE-NAME-SENTINEL",
                    "SYSTEM-SECRET-SENTINEL",
                    "SYSTEM-HASH-SENTINEL",
                    "SYSTEM-TOKEN-SENTINEL",
                ],
            ),
        ] {
            let (title, value) = windows_artifact_display(artifact_type, &attributes);
            for sentinel in sentinels {
                assert!(!title.contains(sentinel));
                assert!(!value.contains(sentinel));
            }
        }
    }

    #[test]
    fn operating_system_artifacts_receive_a_useful_canonical_display() {
        let definition = TechniqueCatalog::bundled()
            .unwrap()
            .resolve_selection(Some(&["org.martyrdom.recent-activity".into()]), "directory")
            .unwrap()
            .remove(0);
        let technique = scheduled_for_test(definition);
        let source = DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Windows evidence".into(),
            path: "/evidence".into(),
            canonical_path: "/evidence".into(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: vec!["org.martyrdom.recent-activity".into()],
            error: None,
            created_at: String::new(),
            updated_at: String::new(),
        };
        let input = StagedInput {
            input_id: "input".into(),
            worker_run_id: "worker".into(),
            file_id: "software-hive".into(),
            source_path: "Windows/System32/config/SOFTWARE".into(),
            staged_path: PathBuf::from("/staged/SOFTWARE"),
            companions: Vec::new(),
            metadata: serde_json::Map::from_iter([
                (
                    "registry_transaction_log_source_paths".into(),
                    json!({"SOFTWARE.LOG1":"Windows/System32/config/SOFTWARE.LOG1"}),
                ),
                (
                    "windows_account_secret_hive_source_paths".into(),
                    json!({
                        "SAM":"Windows/System32/config/SAM",
                        "SYSTEM":"Windows/System32/config/SYSTEM"
                    }),
                ),
            ]),
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        };
        let artifact = normalize_artifact(
            &source,
            &technique,
            &input,
            &json!({
                "artifact": {
                    "type": "os.system_info",
                    "category": "data",
                    "timestamp": "2014-01-25T01:27:46Z",
                    "attributes": {
                        "platform": "windows",
                        "product_name": "Windows 7 Ultimate",
                        "service_pack": "Service Pack 1",
                        "version": "6.1",
                        "build": "7601",
                        "architecture": "AMD64",
                        "computer_name": "IACIS-HDD-2014"
                    },
                    "provenance": {"parser": "windows-registry"}
                }
            }),
        )
        .unwrap();
        assert_eq!(artifact.title, "Windows 7 Ultimate");
        assert_eq!(
            artifact.value,
            "Windows 7 Ultimate · Service Pack 1 · version 6.1 · build 7601 · AMD64 · host IACIS-HDD-2014"
        );
        assert_eq!(artifact.artifact_type, "os.system_info");
        assert_eq!(artifact.provenance["sourceFileId"], json!("software-hive"));
        assert_eq!(
            artifact.provenance["registryTransactionLogSourcePaths"]["SOFTWARE.LOG1"],
            json!("Windows/System32/config/SOFTWARE.LOG1")
        );
        assert_eq!(
            artifact.provenance["windowsAccountSecretHiveSourcePaths"]["SYSTEM"],
            json!("Windows/System32/config/SYSTEM")
        );
    }

    #[test]
    fn browser_timestamp_normalization_preserves_large_raw_integers() {
        let mut attributes = serde_json::Map::from_iter([
            ("raw_visit_time".into(), json!(9_007_199_254_740_993_u64)),
            (
                "timestamps".into(),
                json!({
                    "visit": {
                        "raw": 9_007_199_254_740_993_u64,
                        "sourceField": "visits.visit_time",
                        "epoch": "webkit-1601",
                        "unit": "microseconds",
                        "precision": "microsecond",
                        "timezone": "UTC",
                        "normalizedUtc": "2026-08-13T18:42:17.000001Z"
                    }
                }),
            ),
        ]);
        normalize_browser_timestamp_attributes(&mut attributes).unwrap();
        assert_eq!(attributes["raw_visit_time"], json!("9007199254740993"));
        assert_eq!(
            attributes["timestamps"]["visit"]["raw"],
            json!("9007199254740993")
        );
        attributes.get_mut("timestamps").unwrap()["visit"]["raw"] = json!(1.5);
        assert!(normalize_browser_timestamp_attributes(&mut attributes).is_err());
    }

    #[test]
    fn hash_lookup_resources_are_canonicalized_inside_coordinator_root() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir);
        let hash_dir = config.technique_resource_dir.join("hash-lookup");
        fs::create_dir_all(&hash_dir).unwrap();
        let set_path = hash_dir.join("known.txt");
        fs::write(&set_path, b"d41d8cd98f00b204e9800998ecf8427e").unwrap();
        let config_path = hash_dir.join("config.json");
        fs::write(
            &config_path,
            serde_json::to_vec(&json!({
                "hashSets":[{
                    "path":"hash-lookup/known.txt",
                    "name":"Known",
                    "type":"known_good"
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        config.hash_lookup_config = Some(config_path);
        let state = AppState::bootstrap(config).unwrap();
        let definition = state
            .techniques
            .resolve_selection(Some(&["org.martyrdom.hash.lookup".into()]), "directory")
            .unwrap()
            .remove(0);
        let mut technique = scheduled_for_test(definition);
        let start = state
            .ingest
            .technique_start_config(&mut technique, None)
            .unwrap();
        assert_eq!(
            start.values["hashSets"][0]["path"],
            json!(set_path.canonicalize().unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn worker_lifecycle_finish_submitted_before_stop_has_successful_raw_flush() {
        use std::os::fd::AsRawFd;
        struct FinishBarrier {
            raw: fs::File,
            captured: Arc<Mutex<Vec<u8>>>,
            submitted: mpsc::Sender<()>,
            resume: mpsc::Receiver<()>,
            finished: bool,
        }
        impl AsRawFd for FinishBarrier {
            fn as_raw_fd(&self) -> std::os::fd::RawFd {
                self.raw.as_raw_fd()
            }
        }
        impl Write for FinishBarrier {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.raw.write_all(bytes)?;
                let mut captured = self.captured.lock().unwrap();
                captured.extend_from_slice(bytes);
                if !self.finished && captured.ends_with(b"{\"type\":\"finish\"}\n") {
                    self.finished = true;
                    self.submitted
                        .send(())
                        .map_err(|error| std::io::Error::other(error.to_string()))?;
                    self.resume
                        .recv_timeout(Duration::from_secs(3))
                        .map_err(|error| std::io::Error::other(error.to_string()))?;
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.raw.flush()
            }
        }
        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let definition = state
            .techniques
            .resolve_selection(Some(&["org.martyrdom.linux.logs".into()]), "directory")
            .unwrap()
            .remove(0);
        let (submitted, receipt) = mpsc::channel();
        let (resume, gate) = mpsc::channel();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let control = Arc::new(WorkerIoControl {
            stopped: AtomicBool::new(false),
            deadline: Instant::now() + Duration::from_secs(5),
        });
        let pipe = worker_pipe(
            FinishBarrier {
                raw: OpenOptions::new().write(true).open("/dev/null").unwrap(),
                captured: captured.clone(),
                submitted,
                resume: gate,
                finished: false,
            },
            control.clone(),
        )
        .unwrap();
        let task = thread::spawn(move || {
            write_protocol(
                pipe,
                &definition,
                "flush-race",
                &ProtocolStartConfig {
                    values: serde_json::Map::new(),
                    analysis_secrets: BTreeMap::new(),
                    firefox_primary_password: None,
                    chromium_safe_storage_password: None,
                    chromium_master_key_hex: None,
                    electron_safe_storage_password: None,
                    electron_master_key_hex: None,
                },
                &[],
            )
        });
        receipt.recv_timeout(Duration::from_secs(3)).unwrap();
        // Model a child that consumed finish and exited before this final raw
        // flush resumes. No protocol bytes remain buffered at this barrier.
        control.stopped.store(true, Ordering::Release);
        resume.send(()).unwrap();
        task.join()
            .unwrap()
            .expect("successful finish must not become BrokenPipe at raw flush");
        let frames: Vec<serde_json::Value> = captured
            .lock()
            .unwrap()
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert_eq!(frames.last().unwrap()["type"], "finish");
        assert_eq!(frames.len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_lifecycle_partial_setup_failure_joins_and_reaps() {
        use std::os::unix::process::CommandExt;
        let temp = tempdir().unwrap();
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", "sleep 10"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let process = command.spawn().unwrap();
        let mut worker = WorkerExecution::new(process, Instant::now() + Duration::from_secs(5));
        let identity = TestDescendant::open(worker.id(), temp.path().join("partial")).unwrap();
        let (done, completed) = mpsc::channel();
        let began = Instant::now();
        let result: AppResult<()> = (move || {
            let stdout = worker_pipe(worker.stdout.take().unwrap(), worker.io.clone())?;
            let (sender, receiver) = mpsc::sync_channel(PROTOCOL_QUEUE_FRAMES);
            worker.receiver = Some(receiver);
            worker.reader = Some(thread::spawn(move || {
                let result = read_protocol(stdout, MAX_PROTOCOL_OUTPUT_BYTES, sender);
                done.send(()).unwrap();
                result
            }));
            Err(AppError::Unavailable(
                "synthetic failure before remaining pipe tasks start".into(),
            ))
        })();
        assert!(result.is_err());
        completed.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(
            identity.exited(),
            "partial setup did not reap/terminate the owned worker"
        );
        assert!(began.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn worker_lifecycle_preflight_rejects_before_spawning() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempdir().unwrap();
        let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let definition = state
            .techniques
            .resolve_selection(Some(&["org.martyrdom.linux.logs".into()]), "directory")
            .unwrap()
            .remove(0);
        let mut technique = scheduled_for_test(definition);
        let marker = temp.path().join("spawned");
        let executable = temp.path().join("worker");
        fs::write(
            &executable,
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let invalid_root = temp.path().join("existing-root");
        fs::create_dir(&invalid_root).unwrap();
        assert!(
            state
                .ingest
                .execute_technique(
                    &source_for_test(),
                    &mut technique,
                    &executable,
                    "preflight",
                    &[],
                    Some(invalid_root)
                )
                .is_err()
        );
        assert!(
            !marker.exists(),
            "invalid output-root preflight launched the worker"
        );
    }

    #[cfg(unix)]
    #[test]
    fn worker_lifecycle_pipe_read_deadline_does_not_require_peer_eof() {
        let (_held_peer, pipe) = std::os::unix::net::UnixStream::pair().unwrap();
        let control = Arc::new(WorkerIoControl {
            stopped: AtomicBool::new(false),
            deadline: Instant::now() + Duration::from_millis(50),
        });
        let mut pipe = worker_pipe(pipe, control).unwrap();
        let started = Instant::now();
        assert_eq!(
            pipe.read(&mut [0_u8; 1]).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_lifecycle_drop_interrupts_writer_held_by_escaped_descendant() {
        use std::os::unix::process::CommandExt;
        let temp = tempdir().unwrap();
        let marker = temp.path().join("descendant");
        let script = format!(
            "import os,time,select\nmarker={}\nowner={}\npid=os.fork()\nif pid==0:\n os.setsid()\n ownerfd=os.pidfd_open(owner)\n monitor=select.poll();monitor.register(ownerfd,select.POLLIN)\n open(marker+'.tmp','w').write(str(os.getpid()))\n os.rename(marker+'.tmp',marker)\n while not os.path.exists(marker+'.stop'):\n  if monitor.poll(5): break\n os._exit(0)\nelse:\n os._exit(0)\n",
            serde_json::to_string(&marker).unwrap(),
            std::process::id()
        );
        let mut command = std::process::Command::new("/usr/bin/python3");
        command
            .args(["-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let process = command.spawn().unwrap();
        let mut worker = WorkerExecution::new(process, Instant::now() + Duration::from_secs(5));
        let until = Instant::now() + Duration::from_secs(3);
        while !marker.exists() {
            assert!(Instant::now() < until, "descendant failed to start");
            thread::sleep(Duration::from_millis(5));
        }
        let descendant = TestDescendant::open(
            fs::read_to_string(&marker).unwrap().parse().unwrap(),
            marker.clone(),
        )
        .unwrap();
        fs::write(marker.with_extension("ack"), b"retained").unwrap();
        let mut stdin = worker_pipe(worker.stdin.take().unwrap(), worker.io.clone()).unwrap();
        let (entered, started) = mpsc::channel();
        let (done, completed) = mpsc::channel();
        worker.writer = Some(thread::spawn(move || {
            stdin.write_all(b"x").map_err(AppError::Io)?;
            entered.send(()).unwrap();
            let result = stdin
                .write_all(&vec![b'x'; 16 * 1024 * 1024])
                .map_err(AppError::Io);
            done.send(()).unwrap();
            result
        }));
        started.recv_timeout(Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_millis(50));
        assert!(matches!(
            completed.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        let began = Instant::now();
        drop(worker);
        completed.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "writer join waited for inherited stdin EOF"
        );
        drop(descendant);
    }

    #[test]
    fn protocol_output_rejects_cumulative_overflow_and_malformed_frames() {
        for (bytes, limit, message) in [
            (b"{}\n{}\n".to_vec(), 5, "coordinator output limit"),
            (b"not-json\n".to_vec(), 100, "invalid JSON"),
            (
                vec![b'x'; MAX_PROTOCOL_FRAME_BYTES as usize + 1],
                MAX_PROTOCOL_OUTPUT_BYTES,
                "protocol frame larger",
            ),
        ] {
            let (sender, receiver) = mpsc::sync_channel(PROTOCOL_QUEUE_FRAMES);
            let reader =
                thread::spawn(move || read_protocol(std::io::Cursor::new(bytes), limit, sender));
            let fatal = loop {
                match receiver.recv_timeout(Duration::from_secs(5)).unwrap() {
                    ProtocolRead::Fatal(message) => break message,
                    ProtocolRead::Frame(_) => {}
                    ProtocolRead::End => panic!("invalid stream was accepted"),
                }
            };
            assert!(fatal.contains(message), "{fatal}");
            drop(receiver);
            reader.join().unwrap().unwrap();
        }
    }

    #[test]
    fn protocol_output_bounded_reader_unblocks_when_consumer_cancels() {
        let (sender, receiver) = mpsc::sync_channel(PROTOCOL_QUEUE_FRAMES);
        let (done, completion) = mpsc::channel();
        let reader = thread::spawn(move || {
            let result = read_protocol(
                std::io::Cursor::new(b"{}\n".repeat(1_000)),
                MAX_PROTOCOL_OUTPUT_BYTES,
                sender,
            );
            done.send(result).unwrap();
        });
        assert!(matches!(
            receiver.recv_timeout(Duration::from_secs(5)).unwrap(),
            ProtocolRead::Frame(_)
        ));
        // The reader cannot finish while its bounded queue has no consumer.
        assert!(matches!(
            completion.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        drop(receiver);
        completion
            .recv_timeout(Duration::from_secs(5))
            .expect("reader remained blocked after cancellation")
            .unwrap();
        reader.join().unwrap();
    }

    #[test]
    fn artifact_validation_is_manifest_output_driven() {
        let valid = json!({
            "artifact": {
                "type":"file.type",
                "category":"data",
                "attributes":{},
                "provenance":{},
                "sensitivity":"normal"
            }
        });
        assert!(validate_artifact_payload(&valid, &["file.type".into()]).is_ok());
        assert!(validate_artifact_payload(&valid, &["web.history".into()]).is_err());
    }
}
