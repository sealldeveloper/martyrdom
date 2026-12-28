use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use martyrdom_evidence::{
    DirectoryEnumerationOptions, EvidenceDirectory, EvidenceError, EvidenceRoot, MAX_READ_LENGTH,
    NoAtimePolicy, RootOptions,
};
use sha2::{Digest, Sha256};

use martyrdom_registry_view::{
    BinaryRegistryStore, CancellationToken, DecimalU64, EvidenceAllocation, EvidenceBlob,
    EvidenceIdentity, HiveEvidence, HiveLocator, IndexedRegistryHive, ProviderError, RegistryError,
    RegistryEvidenceProvider, RegistryHiveStore, RegistryLimits, RegistryViewerService,
};

use crate::{
    analytics::DynAnalyticsStore,
    control::DynControlStore,
    error::{AppError, AppResult},
    image_content::{ImageCompanion, TskImageContentReader},
    models::{DataSourceRecord, FileRecord},
};

const MAX_HIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TRANSACTION_LOG_BYTES: u64 = 256 * 1024 * 1024;
const REGISTRY_READ_CHUNK: usize = 8 * 1024 * 1024;

/// Holds the same root and parent-directory capabilities while opening a hive
/// and its transaction logs. Re-opening a pathname for a companion could
/// otherwise cross to a replacement directory after the primary was read.
struct DirectoryHiveContext {
    root: EvidenceRoot,
    parent: Option<EvidenceDirectory>,
}

impl DirectoryHiveContext {
    fn open(source: &DataSourceRecord, file: &FileRecord) -> AppResult<Self> {
        let root = EvidenceRoot::open(
            &source.canonical_path,
            RootOptions::default()
                .with_max_read_len(MAX_READ_LENGTH)
                .with_no_atime(registry_no_atime()),
        )
        .map_err(map_registry_evidence_error)?;
        let trimmed_path = file.path.trim_start_matches(['/', '\\']);
        let parent_path = Path::new(trimmed_path)
            .parent()
            .ok_or_else(|| AppError::BadRequest("registry hive path has no parent".into()))?;
        let parent = if parent_path.as_os_str().is_empty() {
            None
        } else {
            Some(
                root.open_dir(parent_path)
                    .map_err(map_registry_evidence_error)?,
            )
        };
        Ok(Self { root, parent })
    }

    fn open_file(&self, name: &std::ffi::OsStr) -> AppResult<martyrdom_evidence::EvidenceFile> {
        match &self.parent {
            Some(parent) => parent.open_file(name),
            None => self.root.open_file(name),
        }
        .map_err(map_registry_evidence_error)
    }

    fn entries(&self) -> AppResult<Vec<martyrdom_evidence::EvidenceDirectoryEntry>> {
        let options = DirectoryEnumerationOptions::default();
        match &self.parent {
            Some(parent) => parent.entries(options),
            None => self.root.entries(options),
        }
        .map_err(map_registry_evidence_error)
    }

    fn read_file(
        &self,
        name: &std::ffi::OsStr,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
        maximum: u64,
    ) -> AppResult<(u64, Vec<u8>)> {
        let handle = self.open_file(name)?;
        let size = handle.len();
        if let Some(expected) = expected_size
            && expected != size
        {
            return Err(AppError::Conflict(
                "registry evidence size changed after indexing".into(),
            ));
        }
        if size > maximum {
            return Err(AppError::PayloadTooLarge(format!(
                "registry evidence exceeds the configured {maximum}-byte limit"
            )));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        let mut hasher = Sha256::new();
        let mut offset = 0;
        while offset < size {
            let length = (size - offset).min(REGISTRY_READ_CHUNK as u64) as usize;
            let chunk = handle
                .read_at(offset, length)
                .map_err(map_registry_evidence_error)?;
            hasher.update(&chunk);
            bytes.extend_from_slice(&chunk);
            offset += length as u64;
        }
        self.root
            .verify_root()
            .map_err(map_registry_evidence_error)?;
        if let Some(expected) = expected_sha256
            && is_sha256(expected)
            && !expected.eq_ignore_ascii_case(&format!("{:x}", hasher.finalize()))
        {
            return Err(AppError::Conflict(
                "registry evidence SHA-256 changed after indexing".into(),
            ));
        }
        Ok((size, bytes))
    }
}

const fn registry_no_atime() -> NoAtimePolicy {
    #[cfg(target_os = "linux")]
    {
        NoAtimePolicy::Required
    }
    #[cfg(not(target_os = "linux"))]
    {
        NoAtimePolicy::Disabled
    }
}

fn map_registry_evidence_error(error: EvidenceError) -> AppError {
    match error {
        EvidenceError::CapabilityUnavailable(_) => AppError::Unavailable(
            "secure registry evidence access is unavailable on this platform".into(),
        ),
        EvidenceError::Io { source, .. }
            if registry_no_atime() == NoAtimePolicy::Required
                && source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            AppError::Unavailable(
                "safe registry browsing requires ownership, CAP_FOWNER, or a read-only/noatime evidence mount"
                    .into(),
            )
        }
        EvidenceError::InvalidRelativePath
        | EvidenceError::LinkRejected { .. }
        | EvidenceError::NotDirectory { .. }
        | EvidenceError::NotRegularFile { .. } => AppError::BadRequest(
            "registry evidence path is invalid, linked, or not a regular file".into(),
        ),
        EvidenceError::ReadTooLarge { .. }
        | EvidenceError::DirectoryEntryLimitExceeded { .. }
        | EvidenceError::DirectoryEntryNameTooLong { .. }
        | EvidenceError::DirectoryNameBytesExceeded { .. } => AppError::PayloadTooLarge(
            "registry evidence exceeds a secure read or enumeration limit".into(),
        ),
        _ => AppError::Conflict(
            "registry evidence changed or could not be accessed through pinned handles".into(),
        ),
    }
}

#[derive(Clone)]
pub struct RegistryApiEvidenceProvider {
    analytics: DynAnalyticsStore,
    control: DynControlStore,
    image_content: Arc<TskImageContentReader>,
    data_dir: PathBuf,
}

impl RegistryApiEvidenceProvider {
    pub fn new(
        analytics: DynAnalyticsStore,
        control: DynControlStore,
        image_content: Arc<TskImageContentReader>,
        data_dir: PathBuf,
    ) -> Self {
        Self {
            analytics,
            control,
            image_content,
            data_dir,
        }
    }

    fn load_primary(
        &self,
        locator: &HiveLocator,
        cancellation: &CancellationToken,
    ) -> AppResult<
        Option<(
            DataSourceRecord,
            FileRecord,
            EvidenceBlob,
            Option<DirectoryHiveContext>,
        )>,
    > {
        cancellation
            .check()
            .map_err(|_| AppError::Unavailable("registry request was cancelled".into()))?;
        let Some(source) = self
            .control
            .get_source(&locator.case_id, &locator.data_source_id)?
        else {
            return Ok(None);
        };
        let Some(file) = self
            .analytics
            .get_file(&locator.case_id, &locator.file_id)?
        else {
            return Ok(None);
        };
        if file.data_source_id != source.id || file.kind != "file" {
            return Ok(None);
        }
        if source.status == "detached" && file.allocation != "derived" {
            return Err(AppError::Conflict(
                "portable source has no original registry evidence bytes".into(),
            ));
        }
        if !matches!(file.allocation.as_str(), "allocated" | "derived") {
            return Ok(None);
        }
        let expected_size = file.size.ok_or_else(|| {
            AppError::BadRequest("registry hive has no indexed byte length".into())
        })?;
        if expected_size > MAX_HIVE_BYTES {
            return Err(AppError::PayloadTooLarge(
                "registry hive exceeds the configured 512 MiB limit".into(),
            ));
        }
        let directory = if file.allocation == "allocated" && source.kind == "directory" {
            Some(DirectoryHiveContext::open(&source, &file)?)
        } else {
            None
        };
        let bytes = if let Some(directory) = &directory {
            let name = Path::new(&file.path)
                .file_name()
                .ok_or_else(|| AppError::BadRequest("registry hive name is missing".into()))?;
            directory
                .read_file(
                    name,
                    Some(expected_size),
                    expected_file_sha256(&file),
                    MAX_HIVE_BYTES,
                )?
                .1
        } else {
            self.read_file(&locator.case_id, &source, &file, MAX_HIVE_BYTES)?
        };
        cancellation
            .check()
            .map_err(|_| AppError::Unavailable("registry request was cancelled".into()))?;
        let identity = evidence_identity(locator.clone(), &file, expected_size);
        let blob =
            EvidenceBlob::new(identity, Arc::<[u8]>::from(bytes)).map_err(map_registry_error)?;
        Ok(Some((source, file, blob, directory)))
    }

    fn read_file(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file: &FileRecord,
        maximum: u64,
    ) -> AppResult<Vec<u8>> {
        let size = file
            .size
            .ok_or_else(|| AppError::BadRequest("evidence file has no indexed size".into()))?;
        if size > maximum {
            return Err(AppError::PayloadTooLarge(format!(
                "evidence file exceeds the configured {maximum}-byte limit"
            )));
        }
        match file.allocation.as_str() {
            "derived" => read_derived_bytes(&self.data_dir, source, file, maximum),
            "allocated" if source.kind == "directory" => Err(AppError::Internal(
                "directory registry reads require a pinned hive context".into(),
            )),
            "allocated" if source.kind == "disk-image" => {
                let length = usize::try_from(size).map_err(|_| {
                    AppError::PayloadTooLarge("evidence file is too large to materialize".into())
                })?;
                self.image_content
                    .read_range(case_id, source, &file.id, size, 0, length)
            }
            _ => Err(AppError::BadRequest(
                "registry browsing supports allocated or derived regular files only".into(),
            )),
        }
    }

    fn directory_companions(
        &self,
        source: &DataSourceRecord,
        primary: &FileRecord,
        directory: &DirectoryHiveContext,
    ) -> AppResult<Vec<(FileRecord, Vec<u8>)>> {
        let primary_path = Path::new(&primary.path);
        let parent_path = primary_path.parent().ok_or_else(|| {
            AppError::BadRequest("registry hive has no containing evidence directory".into())
        })?;
        let primary_name = primary_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| AppError::BadRequest("registry hive name is not UTF-8".into()))?;
        let wanted = [
            format!("{primary_name}.LOG1").to_ascii_lowercase(),
            format!("{primary_name}.LOG2").to_ascii_lowercase(),
        ];
        let mut seen = [false; 2];
        let mut total = 0_u64;
        let mut matches = Vec::new();
        for entry in directory.entries()? {
            let Some(name) = entry.name().to_str() else {
                continue;
            };
            let Some(index) = wanted
                .iter()
                .position(|wanted| *wanted == name.to_ascii_lowercase())
            else {
                continue;
            };
            if seen[index] {
                return Err(AppError::Conflict(
                    "ambiguous registry transaction log names in evidence directory".into(),
                ));
            }
            seen[index] = true;
            let relative = parent_path.join(name).to_string_lossy().replace('\\', "/");
            let indexed =
                self.analytics
                    .get_file_by_source_path(&primary.case_id, &source.id, &relative)?;
            if let Some(record) = &indexed {
                if record.case_id != primary.case_id
                    || record.data_source_id != source.id
                    || record.path != relative
                    || record.name != name
                    || record.kind != "file"
                    || record.allocation != "allocated"
                    || record.size.is_none()
                {
                    return Err(AppError::Conflict(
                        "indexed registry transaction log does not belong to this source".into(),
                    ));
                }
            }
            let remaining = MAX_TRANSACTION_LOG_BYTES.saturating_sub(total);
            let (size, bytes) = directory.read_file(
                entry.name(),
                indexed.as_ref().and_then(|record| record.size),
                indexed.as_ref().and_then(expected_file_sha256),
                remaining,
            )?;
            total = total.checked_add(size).ok_or_else(|| {
                AppError::PayloadTooLarge("registry transaction logs exceed their limit".into())
            })?;
            let record = indexed.unwrap_or_else(|| FileRecord {
                id: format!("{}:registry-log:{}", primary.id, name.to_ascii_lowercase()),
                case_id: primary.case_id.clone(),
                data_source_id: source.id.clone(),
                parent_id: primary.parent_id.clone(),
                name: name.to_owned(),
                path: relative,
                extension: name
                    .rsplit_once('.')
                    .map(|(_, ext)| ext.to_ascii_lowercase())
                    .unwrap_or_default(),
                mime_type: "application/octet-stream".into(),
                acquisition_mime_type: "application/octet-stream".into(),
                detected_mime_type: None,
                detected_mime_confidence: None,
                detected_mime_parser: None,
                detected_mime_version: None,
                size: Some(size),
                modified_at: None,
                created_at: None,
                accessed_at: None,
                hash: None,
                kind: "file".into(),
                allocation: "allocated".into(),
                artifact_count: 0,
                tags: Vec::new(),
                owner: None,
                permissions: None,
                preview_text: None,
                content_path: None,
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: Vec::new(),
            });
            matches.push((record, bytes));
        }
        matches.sort_by(|left, right| left.0.name.cmp(&right.0.name));
        Ok(matches)
    }

    fn image_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        primary: &FileRecord,
    ) -> AppResult<Vec<(FileRecord, Vec<u8>)>> {
        let companions =
            self.image_content
                .registry_transaction_log_companions(case_id, source, &primary.id)?;
        let mut output = Vec::new();
        for companion in companions {
            let indexed = self
                .analytics
                .get_file(case_id, &companion.file_id)?
                .unwrap_or_else(|| image_companion_record(primary, source, &companion));
            let bytes = self.read_file(case_id, source, &indexed, MAX_TRANSACTION_LOG_BYTES)?;
            output.push((indexed, bytes));
        }
        output.sort_by(|left, right| left.0.name.cmp(&right.0.name));
        Ok(output)
    }
}

impl RegistryEvidenceProvider for RegistryApiEvidenceProvider {
    fn load_hive(
        &self,
        locator: &HiveLocator,
        cancellation: &CancellationToken,
    ) -> Result<Option<HiveEvidence>, ProviderError> {
        let loaded = self
            .load_primary(locator, cancellation)
            .map_err(provider_error)?;
        let Some((source, primary_file, primary, directory)) = loaded else {
            return Ok(None);
        };
        let companions = match source.kind.as_str() {
            // Derived content belongs to coordinator storage. Original-source
            // LOG1/LOG2 files must never be paired with a derived hive, even
            // when its source was originally a directory or disk image.
            _ if primary_file.allocation == "derived" => Ok(Vec::new()),
            "directory" => self.directory_companions(
                &source,
                &primary_file,
                directory
                    .as_ref()
                    .ok_or_else(|| {
                        AppError::Conflict("registry hive lost its pinned evidence context".into())
                    })
                    .map_err(provider_error)?,
            ),
            "disk-image" => self.image_companions(&locator.case_id, &source, &primary_file),
            _ => Ok(Vec::new()),
        }
        .map_err(provider_error)?;
        let total = companions.iter().try_fold(0_u64, |total, (_, bytes)| {
            total
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| ProviderError::new("registry-transaction-log-size-overflow"))
        })?;
        if total > MAX_TRANSACTION_LOG_BYTES {
            return Err(ProviderError::new("registry-transaction-log-limit"));
        }
        let mut log1 = None;
        let mut log2 = None;
        for (file, bytes) in companions {
            cancellation
                .check()
                .map_err(|_| ProviderError::new("cancelled"))?;
            let blob = EvidenceBlob::new(
                evidence_identity(
                    HiveLocator::new(&locator.case_id, &locator.data_source_id, &file.id),
                    &file,
                    bytes.len() as u64,
                ),
                Arc::<[u8]>::from(bytes),
            )
            .map_err(|_| ProviderError::new("invalid-registry-transaction-log"))?;
            let name = file.name.to_ascii_lowercase();
            if name.ends_with(".log1") {
                log1 = Some(blob);
            } else if name.ends_with(".log2") {
                log2 = Some(blob);
            }
        }
        if let Some(directory) = &directory {
            directory
                .root
                .verify_root()
                .map_err(map_registry_evidence_error)
                .map_err(provider_error)?;
        }
        Ok(Some(HiveEvidence {
            primary,
            log1,
            log2,
        }))
    }
}

const REGISTRY_CACHE_CAPACITY: usize = 2;

#[derive(Clone, PartialEq, Eq)]
struct RegistryCacheKey {
    locator: HiveLocator,
    verified_snapshot_token: [u8; 32],
    limits: RegistryLimits,
}

struct SingleEvidenceProvider {
    evidence: Mutex<Option<HiveEvidence>>,
}

impl SingleEvidenceProvider {
    fn new(evidence: Option<HiveEvidence>) -> Self {
        Self {
            evidence: Mutex::new(evidence),
        }
    }
}

impl RegistryEvidenceProvider for SingleEvidenceProvider {
    fn load_hive(
        &self,
        _locator: &HiveLocator,
        cancellation: &CancellationToken,
    ) -> Result<Option<HiveEvidence>, ProviderError> {
        if cancellation.is_cancelled() {
            return Err(ProviderError::new("cancelled"));
        }
        Ok(self
            .evidence
            .lock()
            .map_err(|_| ProviderError::new("registry-single-evidence-poisoned"))?
            .take())
    }
}

fn verified_snapshot_token(evidence: &HiveEvidence) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut hash_blob = |tag: &[u8], blob: &EvidenceBlob| {
        hasher.update(tag);
        let id = &blob.identity;
        for field in [
            id.locator.case_id.as_str(),
            id.locator.data_source_id.as_str(),
            id.locator.file_id.as_str(),
            id.object_id.as_deref().unwrap_or(""),
            match id.allocation {
                EvidenceAllocation::Allocated => "allocated",
                EvidenceAllocation::Derived => "derived",
            },
            id.display_name.as_str(),
            id.source_path.as_str(),
            id.sha256.as_deref().unwrap_or(""),
        ] {
            hasher.update((field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
        }
        hasher.update(id.byte_length.0.to_le_bytes());
        hasher.update((blob.bytes.len() as u64).to_le_bytes());
        hasher.update(&blob.bytes);
    };
    hash_blob(b"primary", &evidence.primary);
    if let Some(log1) = &evidence.log1 {
        hash_blob(b"log1", log1);
    }
    if let Some(log2) = &evidence.log2 {
        hash_blob(b"log2", log2);
    }
    hasher.finalize().into()
}

/// Bounded verified-snapshot LRU cache of parsed registry hives. Every request
/// still verifies source ownership, pinned handles, symlinks, root integrity,
/// and primary + companion identities/bytes via `RegistryApiEvidenceProvider`
/// before checking the cache, so stale or tampered evidence is never served.
#[derive(Clone)]
pub struct RegistryCacheStore {
    provider: RegistryApiEvidenceProvider,
    cache: Arc<Mutex<Vec<(RegistryCacheKey, Arc<IndexedRegistryHive>)>>>,
}

impl RegistryCacheStore {
    pub fn new(provider: RegistryApiEvidenceProvider) -> Self {
        Self {
            provider,
            cache: Arc::new(Mutex::new(Vec::with_capacity(REGISTRY_CACHE_CAPACITY))),
        }
    }
}

impl RegistryHiveStore for RegistryCacheStore {
    fn open_hive(
        &self,
        locator: &HiveLocator,
        limits: &RegistryLimits,
        cancellation: &CancellationToken,
    ) -> martyrdom_registry_view::Result<Option<Arc<IndexedRegistryHive>>> {
        cancellation.check()?;
        let evidence = self
            .provider
            .load_hive(locator, cancellation)
            .map_err(|error| {
                if error.code == "cancelled" {
                    RegistryError::Cancelled
                } else {
                    RegistryError::Provider { code: error.code }
                }
            })?;
        let Some(evidence) = evidence else {
            // Preserve BinaryRegistryStore locator/limit validation errors.
            return BinaryRegistryStore::new(SingleEvidenceProvider::new(None)).open_hive(
                locator,
                limits,
                cancellation,
            );
        };
        cancellation.check()?;
        let key = RegistryCacheKey {
            locator: locator.clone(),
            verified_snapshot_token: verified_snapshot_token(&evidence),
            limits: limits.clone(),
        };
        if let Ok(mut entries) = self.cache.lock()
            && let Some(position) = entries.iter().position(|(cached_key, _)| *cached_key == key)
        {
            let entry = entries.remove(position);
            let hive = Arc::clone(&entry.1);
            entries.push(entry);
            return Ok(Some(hive));
        }
        let parsed = BinaryRegistryStore::new(SingleEvidenceProvider::new(Some(evidence)))
            .open_hive(locator, limits, cancellation)?;
        if let Some(hive) = &parsed
            && let Ok(mut entries) = self.cache.lock()
        {
            if let Some(position) = entries.iter().position(|(cached_key, _)| *cached_key == key) {
                entries.remove(position);
            } else if entries.len() >= REGISTRY_CACHE_CAPACITY {
                entries.remove(0);
            }
            entries.push((key, Arc::clone(hive)));
        }
        Ok(parsed)
    }
}

pub type RegistryApiService = RegistryViewerService<RegistryCacheStore>;

pub fn build_registry_service(
    analytics: DynAnalyticsStore,
    control: DynControlStore,
    image_content: Arc<TskImageContentReader>,
    data_dir: &Path,
) -> AppResult<RegistryApiService> {
    let key = load_or_create_cursor_key(data_dir)?;
    let provider =
        RegistryApiEvidenceProvider::new(analytics, control, image_content, data_dir.to_owned());
    RegistryViewerService::new(
        RegistryCacheStore::new(provider),
        key,
        RegistryLimits::default(),
    )
    .map_err(map_registry_error)
}

pub fn map_registry_error(error: RegistryError) -> AppError {
    match error {
        RegistryError::NotFound | RegistryError::KeyNotFound => {
            AppError::NotFound("registry hive or key".into())
        }
        RegistryError::InvalidRequest(field) => {
            AppError::BadRequest(format!("invalid registry request field: {field}"))
        }
        RegistryError::InvalidCursor => AppError::BadRequest("invalid registry cursor".into()),
        RegistryError::InvalidHive => {
            AppError::BadRequest("registry hive is invalid or unsupported".into())
        }
        RegistryError::ResourceLimit(limit) => {
            AppError::PayloadTooLarge(format!("registry resource limit exceeded: {limit}"))
        }
        RegistryError::OutputLimit => {
            AppError::PayloadTooLarge("registry response exceeded its output limit".into())
        }
        RegistryError::Cancelled => AppError::Unavailable("registry request was cancelled".into()),
        RegistryError::Provider { .. } => {
            AppError::Unavailable("registry evidence could not be loaded safely".into())
        }
        RegistryError::InvalidFixture(_) => AppError::Internal("invalid registry fixture".into()),
    }
}

fn evidence_identity(
    locator: HiveLocator,
    file: &FileRecord,
    byte_length: u64,
) -> EvidenceIdentity {
    EvidenceIdentity {
        locator,
        object_id: Some(file.id.clone()),
        allocation: if file.allocation == "derived" {
            EvidenceAllocation::Derived
        } else {
            EvidenceAllocation::Allocated
        },
        display_name: file.name.clone(),
        source_path: file.path.clone(),
        byte_length: DecimalU64(byte_length),
        sha256: file.content_sha256.clone().or_else(|| {
            file.hash
                .as_deref()
                .filter(|hash| is_sha256(hash))
                .map(str::to_owned)
        }),
    }
}

fn image_companion_record(
    primary: &FileRecord,
    source: &DataSourceRecord,
    companion: &ImageCompanion,
) -> FileRecord {
    FileRecord {
        id: companion.file_id.clone(),
        case_id: primary.case_id.clone(),
        data_source_id: source.id.clone(),
        parent_id: primary.parent_id.clone(),
        name: companion.name.clone(),
        path: companion.source_path.clone(),
        extension: companion
            .name
            .rsplit_once('.')
            .map(|(_, extension)| extension.to_ascii_lowercase())
            .unwrap_or_default(),
        mime_type: "application/octet-stream".into(),
        acquisition_mime_type: "application/octet-stream".into(),
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: Some(companion.size),
        modified_at: None,
        created_at: None,
        accessed_at: None,
        hash: None,
        kind: "file".into(),
        allocation: "allocated".into(),
        artifact_count: 0,
        tags: Vec::new(),
        owner: None,
        permissions: None,
        preview_text: None,
        content_path: None,
        derivation_depth: 0,
        content_sha256: None,
        ancestry_hashes: Vec::new(),
    }
}

fn read_derived_bytes(
    data_dir: &Path,
    source: &DataSourceRecord,
    file: &FileRecord,
    maximum: u64,
) -> AppResult<Vec<u8>> {
    let path = file
        .content_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| {
            AppError::Conflict("derived registry evidence has no backing file".into())
        })?;
    let root = data_dir
        .join("cases")
        .join(&source.case_id)
        .join("sources")
        .join(&source.id)
        .join("derived")
        .canonicalize()?;
    let resolved = path.canonicalize()?;
    if !resolved.starts_with(&root) {
        return Err(AppError::Conflict(
            "derived registry evidence escaped coordinator storage".into(),
        ));
    }
    let metadata = std::fs::symlink_metadata(&resolved)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || file.size != Some(metadata.len())
    {
        return Err(AppError::Conflict(
            "derived registry evidence changed after import".into(),
        ));
    }
    read_path_bytes(&resolved, metadata.len(), maximum)
}

fn read_path_bytes(path: &Path, expected_size: u64, maximum: u64) -> AppResult<Vec<u8>> {
    if expected_size > maximum {
        return Err(AppError::PayloadTooLarge(format!(
            "evidence file exceeds the configured {maximum}-byte limit"
        )));
    }
    let mut file = open_evidence_file(path)?;
    let mut bytes = Vec::with_capacity(usize::try_from(expected_size).unwrap_or(0));
    std::io::Read::by_ref(&mut file)
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != expected_size {
        return Err(AppError::Conflict(
            "evidence file changed while it was being read".into(),
        ));
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn open_evidence_file(path: &Path) -> AppResult<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW);
    options.open(path).map_err(|error| {
        if error.raw_os_error() == Some(libc::EPERM) {
            AppError::Unavailable(
                "safe registry browsing requires ownership, CAP_FOWNER, or a read-only/noatime evidence mount"
                    .into(),
            )
        } else {
            AppError::Io(error)
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn open_evidence_file(path: &Path) -> AppResult<File> {
    Ok(OpenOptions::new().read(true).open(path)?)
}

fn load_or_create_cursor_key(data_dir: &Path) -> AppResult<[u8; 32]> {
    let path = data_dir.join("registry-cursor.key");
    if path.exists() {
        return read_cursor_key(&path);
    }
    let mut key = [0_u8; 32];
    getrandom::fill(&mut key).map_err(|error| {
        AppError::Internal(format!("could not generate registry cursor key: {error}"))
    })?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    match options.open(&path) {
        Ok(mut file) => {
            file.write_all(&key)?;
            file.sync_all()?;
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => read_cursor_key(&path),
        Err(error) => Err(error.into()),
    }
}

fn read_cursor_key(path: &Path) -> AppResult<[u8; 32]> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != 32 {
        return Err(AppError::Conflict(
            "registry cursor key is missing, unsafe, or malformed".into(),
        ));
    }
    let mut file = open_cursor_key(path)?;
    let mut key = [0_u8; 32];
    file.read_exact(&mut key)?;
    Ok(key)
}

#[cfg(unix)]
fn open_cursor_key(path: &Path) -> AppResult<File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?)
}

#[cfg(not(unix))]
fn open_cursor_key(path: &Path) -> AppResult<File> {
    Ok(OpenOptions::new().read(true).open(path)?)
}

fn provider_error(error: AppError) -> ProviderError {
    let code = match error {
        AppError::NotFound(_) => "registry-evidence-not-found",
        AppError::BadRequest(_) => "registry-evidence-invalid",
        AppError::Conflict(_) => "registry-evidence-conflict",
        AppError::PayloadTooLarge(_) => "registry-evidence-limit",
        AppError::Unavailable(_) => "registry-evidence-unavailable",
        _ => "registry-evidence-provider-error",
    };
    ProviderError::new(code)
}

fn expected_file_sha256(file: &FileRecord) -> Option<&str> {
    file.content_sha256
        .as_deref()
        .filter(|hash| is_sha256(hash))
        .or_else(|| file.hash.as_deref().filter(|hash| is_sha256(hash)))
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        AppState, Config,
        models::{CaseRecord, FileBatch},
    };
    use std::{fs, os::unix::fs::symlink};
    use tempfile::tempdir;

    fn source(root: &Path) -> DataSourceRecord {
        DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "synthetic source".into(),
            path: root.display().to_string(),
            canonical_path: root.display().to_string(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    fn hive(path: &str, size: u64) -> FileRecord {
        FileRecord {
            id: "sam".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            parent_id: None,
            name: "SAM".into(),
            path: path.into(),
            extension: String::new(),
            mime_type: "application/octet-stream".into(),
            acquisition_mime_type: "application/octet-stream".into(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: Some(size),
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
            ancestry_hashes: vec![],
        }
    }

    #[test]
    fn pinned_directory_keeps_original_logs_after_parent_path_replaced() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("source");
        fs::create_dir_all(root.join("Config")).unwrap();
        fs::write(root.join("Config/SAM"), b"original").unwrap();
        fs::write(root.join("Config/SAM.LOG1"), b"original-log").unwrap();
        let context = DirectoryHiveContext::open(&source(&root), &hive("Config/SAM", 8)).unwrap();
        assert_eq!(
            context
                .read_file("SAM".as_ref(), Some(8), None, 16)
                .unwrap()
                .1,
            b"original"
        );
        fs::rename(root.join("Config"), root.join("Config-old")).unwrap();
        fs::create_dir(root.join("Config")).unwrap();
        fs::write(root.join("Config/SAM.LOG1"), b"attacker-log").unwrap();
        let names = context
            .entries()
            .unwrap()
            .into_iter()
            .filter_map(|entry| entry.name().to_str().map(str::to_owned))
            .collect::<Vec<_>>();
        assert!(names.contains(&"SAM.LOG1".to_owned()));
        assert_eq!(
            context
                .read_file("SAM.LOG1".as_ref(), None, None, 16)
                .unwrap()
                .1,
            b"original-log"
        );
    }

    #[test]
    fn substituted_root_or_linked_companion_is_refused() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("source");
        fs::create_dir_all(root.join("Config")).unwrap();
        fs::write(root.join("Config/SAM"), b"original").unwrap();
        symlink("SAM", root.join("Config/SAM.LOG1")).unwrap();
        let context = DirectoryHiveContext::open(&source(&root), &hive("Config/SAM", 8)).unwrap();
        assert!(context.open_file("SAM.LOG1".as_ref()).is_err());
        fs::rename(&root, temp.path().join("source-old")).unwrap();
        fs::create_dir_all(root.join("Config")).unwrap();
        fs::write(root.join("Config/SAM"), b"replaced").unwrap();
        assert!(
            context
                .read_file("SAM".as_ref(), Some(8), None, 16)
                .is_err()
        );
    }

    #[test]
    fn companion_lookup_binds_indexed_hash_and_unindexed_log_to_pinned_parent() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("source");
        fs::create_dir_all(root.join("Config")).unwrap();
        fs::write(root.join("Config/SAM"), b"original").unwrap();
        fs::write(root.join("Config/SAM.LOG1"), b"first-log").unwrap();
        fs::write(root.join("Config/SAM.LOG2"), b"second-log").unwrap();
        let catalog = temp.path().join("catalog");
        fs::create_dir(&catalog).unwrap();
        let mut config = Config::for_data_dir(temp.path().join("workspace"));
        config.technique_root = Some(catalog);
        config.technique_dev_root = None;
        let state = AppState::bootstrap(config).unwrap();
        state
            .control
            .create_case(&CaseRecord {
                id: "case".into(),
                name: "fixture".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                status: "open".into(),
                created_at: String::new(),
                updated_at: String::new(),
                data_source_count: 1,
            })
            .unwrap();
        let source = source(&root);
        state.control.create_source(&source).unwrap();
        let mut indexed = hive("Config/SAM.LOG1", 9);
        indexed.id = "log-one".into();
        indexed.name = "SAM.LOG1".into();
        indexed.hash = Some(format!("{:x}", Sha256::digest(b"first-log")));
        state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![indexed],
                batch_sequence: 1,
            })
            .unwrap();
        let primary = hive("Config/SAM", 8);
        let context = DirectoryHiveContext::open(&source, &primary).unwrap();
        let provider = RegistryApiEvidenceProvider::new(
            state.analytics.clone(),
            state.control.clone(),
            state.image_content.clone(),
            state.config.data_dir.clone(),
        );
        let companions = provider
            .directory_companions(&source, &primary, &context)
            .unwrap();
        assert_eq!(companions.len(), 2);
        assert_eq!(companions[0].0.id, "log-one");
        assert_eq!(companions[0].1, b"first-log");
        assert_eq!(companions[1].0.path, "Config/SAM.LOG2");
        assert_eq!(companions[1].1, b"second-log");

        // A derived hive from this same directory source is read from
        // coordinator storage; its virtual path has no original-source parent
        // and must not acquire this source's unrelated original LOG1/LOG2.
        let derived_root = state
            .config
            .data_dir
            .join("cases/case/sources/source/derived");
        fs::create_dir_all(&derived_root).unwrap();
        let derived_path = derived_root.join("derived-sam");
        fs::write(&derived_path, b"derived!").unwrap();
        let mut derived = hive("virtual/SAM", 8);
        derived.id = "derived-sam".into();
        derived.allocation = "derived".into();
        derived.content_path = Some(derived_path.display().to_string());
        state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![derived],
                batch_sequence: 2,
            })
            .unwrap();
        let loaded = provider
            .load_hive(
                &HiveLocator::new("case", "source", "derived-sam"),
                &CancellationToken::new(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(&*loaded.primary.bytes, b"derived!");
        assert!(loaded.log1.is_none() && loaded.log2.is_none());

        fs::write(root.join("Config/SAM.LOG1"), b"other-log").unwrap();
        assert!(
            provider
                .directory_companions(&source, &primary, &context)
                .is_err()
        );
        fs::remove_file(root.join("Config/SAM.LOG1")).unwrap();
        symlink("SAM", root.join("Config/SAM.LOG1")).unwrap();
        assert!(
            provider
                .directory_companions(&source, &primary, &context)
                .is_err()
        );
    }

    #[test]
    fn indexed_size_digest_and_read_limits_are_checked_on_open_handle() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("source");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("SAM"), b"original").unwrap();
        let context = DirectoryHiveContext::open(&source(&root), &hive("SAM", 8)).unwrap();
        let digest = format!("{:x}", Sha256::digest(b"original"));
        assert!(
            context
                .read_file("SAM".as_ref(), Some(8), Some(&digest), 8)
                .is_ok()
        );
        assert!(context.read_file("SAM".as_ref(), Some(7), None, 8).is_err());
        assert!(context.read_file("SAM".as_ref(), Some(8), None, 7).is_err());
        fs::write(root.join("SAM"), b"altered!").unwrap();
        assert!(
            context
                .read_file("SAM".as_ref(), Some(8), Some(&digest), 8)
                .is_err()
        );
    }
}
