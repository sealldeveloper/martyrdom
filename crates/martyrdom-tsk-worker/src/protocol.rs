use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::Value;
use zeroize::Zeroizing;

pub const PROTOCOL_VERSION: &str = "martyrdom.tsk-worker/v1";
pub const NATIVE_BRIDGE_ABI_VERSION: u32 = 1;
pub const DEFAULT_ENUMERATE_LIMIT: u32 = 1_000;
pub const MAX_ENUMERATE_LIMIT: u32 = 10_000;
pub const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;

/// An ephemeral BitLocker numerical recovery password.
///
/// Serialization is deliberately redacted so logs, diagnostics, bridge JSON,
/// and protocol-frame snapshots cannot reproduce the credential. The native
/// boundary passes the bytes through a separate ABI argument and zeroizes every
/// owned copy on drop.
#[derive(Clone)]
pub struct BitlockerRecoveryPassword(Zeroizing<String>);

impl BitlockerRecoveryPassword {
    pub fn parse(value: String) -> Result<Self, String> {
        validate_bitlocker_recovery_password(&value)?;
        Ok(Self(Zeroizing::new(value)))
    }

    #[cfg(feature = "native-tsk")]
    pub(crate) fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for BitlockerRecoveryPassword {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BitlockerRecoveryPassword([REDACTED])")
    }
}

impl PartialEq for BitlockerRecoveryPassword {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for BitlockerRecoveryPassword {}

impl Serialize for BitlockerRecoveryPassword {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for BitlockerRecoveryPassword {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(de::Error::custom)
    }
}

fn validate_bitlocker_recovery_password(value: &str) -> Result<(), String> {
    let groups = value.split('-').collect::<Vec<_>>();
    if groups.len() != 8 {
        return Err("BitLocker recovery password must contain eight groups".into());
    }
    for group in groups {
        if group.len() != 6 || !group.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("each BitLocker recovery-password group must contain six digits".into());
        }
        let numeric = group
            .parse::<u32>()
            .map_err(|_| "BitLocker recovery-password group is invalid")?;
        if numeric > 720_885 || numeric % 11 != 0 {
            return Err(
                "each BitLocker recovery-password group must encode a valid 16-bit multiple of 11"
                    .into(),
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerCommand {
    Hello {
        request_id: String,
        protocol: String,
        #[serde(default)]
        coordinator_version: Option<String>,
    },
    Capabilities {
        request_id: String,
    },
    Probe {
        request_id: String,
        source: SourceSpec,
    },
    Open {
        request_id: String,
        source: SourceSpec,
    },
    UnlockBitlocker {
        request_id: String,
        handle: String,
        volume_object_id: String,
        recovery_password: BitlockerRecoveryPassword,
    },
    Enumerate {
        request_id: String,
        handle: String,
        #[serde(default)]
        parent_id: Option<String>,
        #[serde(default)]
        cursor: Option<String>,
        #[serde(default = "default_enumerate_limit")]
        limit: u32,
        #[serde(default = "default_true")]
        include_deleted: bool,
        #[serde(default)]
        include_unallocated: bool,
    },
    Read {
        request_id: String,
        handle: String,
        target: ReadTarget,
        offset: u64,
        length: u64,
    },
    Close {
        request_id: String,
        handle: String,
    },
    Cancel {
        request_id: String,
        target_request_id: String,
    },
    Shutdown {
        request_id: String,
    },
}

impl WorkerCommand {
    pub fn request_id(&self) -> &str {
        match self {
            Self::Hello { request_id, .. }
            | Self::Capabilities { request_id }
            | Self::Probe { request_id, .. }
            | Self::Open { request_id, .. }
            | Self::UnlockBitlocker { request_id, .. }
            | Self::Enumerate { request_id, .. }
            | Self::Read { request_id, .. }
            | Self::Close { request_id, .. }
            | Self::Cancel { request_id, .. }
            | Self::Shutdown { request_id } => request_id,
        }
    }

    pub fn into_operation(self) -> Option<BackendOperation> {
        match self {
            Self::Capabilities { .. } => Some(BackendOperation::Capabilities),
            Self::Probe { source, .. } => Some(BackendOperation::Probe { source }),
            Self::Open { source, .. } => Some(BackendOperation::Open { source }),
            Self::UnlockBitlocker {
                handle,
                volume_object_id,
                recovery_password,
                ..
            } => Some(BackendOperation::UnlockBitlocker {
                handle,
                volume_object_id,
                recovery_password,
            }),
            Self::Enumerate {
                handle,
                parent_id,
                cursor,
                limit,
                include_deleted,
                include_unallocated,
                ..
            } => Some(BackendOperation::Enumerate {
                handle,
                parent_id,
                cursor,
                limit,
                include_deleted,
                include_unallocated,
            }),
            Self::Read {
                handle,
                target,
                offset,
                length,
                ..
            } => Some(BackendOperation::Read {
                handle,
                target,
                offset,
                length,
            }),
            Self::Close { handle, .. } => Some(BackendOperation::Close { handle }),
            Self::Hello { .. } | Self::Cancel { .. } | Self::Shutdown { .. } => None,
        }
    }
}

fn default_enumerate_limit() -> u32 {
    DEFAULT_ENUMERATE_LIMIT
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum BackendOperation {
    Capabilities,
    Probe {
        source: SourceSpec,
    },
    Open {
        source: SourceSpec,
    },
    UnlockBitlocker {
        handle: String,
        volume_object_id: String,
        recovery_password: BitlockerRecoveryPassword,
    },
    Enumerate {
        handle: String,
        #[serde(default)]
        parent_id: Option<String>,
        #[serde(default)]
        cursor: Option<String>,
        limit: u32,
        #[serde(default)]
        include_deleted: bool,
        #[serde(default)]
        include_unallocated: bool,
    },
    Read {
        handle: String,
        target: ReadTarget,
        offset: u64,
        length: u64,
    },
    Close {
        handle: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceSpec {
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default = "default_source_kind")]
    pub kind: SourceKind,
    pub segments: Vec<SourceSegment>,
    #[serde(default)]
    pub format_hint: Option<ImageFormat>,
    #[serde(default)]
    pub sector_size_hint: Option<u32>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

fn default_source_kind() -> SourceKind {
    SourceKind::ImageFiles
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    ImageFiles,
    Device,
    Fixture,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceSegment {
    pub path: PathBuf,
    #[serde(default)]
    pub expected_size: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    Raw,
    SplitRaw,
    EwfE01,
    Aff,
    Vmdk,
    Vhd,
    Vhdx,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceIdentity {
    pub source_id: String,
    pub strength: IdentityStrength,
    pub format: ImageFormat,
    pub total_size: u64,
    pub sector_size: u32,
    pub segments: Vec<SegmentIdentity>,
    #[serde(default)]
    pub acquisition_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStrength {
    MetadataOnly,
    CoordinatorAsserted,
    ContentVerified,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SegmentIdentity {
    pub ordinal: u32,
    pub canonical_path: PathBuf,
    pub size: u64,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkerCapabilities {
    pub protocol: String,
    pub worker_version: String,
    pub backend: String,
    pub backend_available: bool,
    #[serde(default)]
    pub native_tsk_version: Option<String>,
    pub formats: Vec<FormatCapability>,
    pub supports_volume_systems: bool,
    pub supports_filesystems: bool,
    pub supports_deleted_entries: bool,
    pub supports_unallocated_ranges: bool,
    pub supports_device_sources: bool,
    #[serde(default)]
    pub supports_bitlocker_recovery_password: bool,
    #[serde(default)]
    pub bitlocker_random_access_only: bool,
    pub max_read_bytes: u64,
    pub max_enumerate_rows: u32,
    pub read_only: ReadOnlyGuarantees,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FormatCapability {
    pub format: ImageFormat,
    pub probe: bool,
    pub open: bool,
    pub enumerate: bool,
    pub read: bool,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReadOnlyGuarantees {
    pub worker_never_requests_write_access: bool,
    pub no_evidence_output_paths: bool,
    pub source_identity_rechecked_on_open: bool,
    pub source_identity_rechecked_on_read: bool,
    pub native_bridge_must_open_read_only: bool,
    #[serde(default)]
    pub decrypted_volume_is_never_materialized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProbeResult {
    pub detected_format: ImageFormat,
    pub confidence: ProbeConfidence,
    pub identity: SourceIdentity,
    pub open_supported: bool,
    #[serde(default)]
    pub required_segments: Vec<PathBuf>,
    #[serde(default)]
    pub warnings: Vec<WorkerWarning>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProbeConfidence {
    ExplicitHint,
    NativeSignature,
    ExtensionOnly,
    Fixture,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpenResult {
    pub handle: String,
    pub identity: SourceIdentity,
    pub root_objects: Vec<ObjectRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnlockResult {
    pub handle: String,
    pub scheme: String,
    pub read_only: bool,
    pub random_access: bool,
    pub root_objects: Vec<ObjectRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnumerateResult {
    pub objects: Vec<ObjectRecord>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    pub scanned: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ObjectRecord {
    pub object_id: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    pub native_key: String,
    pub name: String,
    pub path: String,
    pub allocation: AllocationState,
    #[serde(flatten)]
    pub metadata: ObjectMetadata,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AllocationState {
    Allocated,
    Unallocated,
    Mixed,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObjectMetadata {
    Image {
        format: ImageFormat,
        total_size: u64,
        sector_size: u32,
        segments: u32,
    },
    VolumeSystem {
        scheme: String,
        offset: u64,
        length: u64,
        block_size: u32,
    },
    Volume {
        index: u32,
        offset: u64,
        length: u64,
        description: String,
        allocated: bool,
    },
    FileSystem {
        fs_type: String,
        offset: u64,
        length: u64,
        block_size: u32,
        #[serde(default)]
        root_inode: Option<u64>,
    },
    File {
        entry_type: FileEntryType,
        size: u64,
        #[serde(default)]
        inode: Option<u64>,
        #[serde(default)]
        mode: Option<u32>,
        #[serde(default)]
        uid: Option<u64>,
        #[serde(default)]
        gid: Option<u64>,
        #[serde(default)]
        meta_addr: Option<u64>,
        #[serde(default)]
        name_addr: Option<u64>,
        deleted: bool,
        #[serde(default)]
        timestamps: FileTimestamps,
    },
    UnallocatedRange {
        offset: u64,
        length: u64,
        unit: RangeUnit,
        source: String,
    },
}

impl ObjectMetadata {
    pub fn is_deleted_file(&self) -> bool {
        matches!(self, Self::File { deleted: true, .. })
    }

    pub fn is_unallocated_range(&self) -> bool {
        matches!(self, Self::UnallocatedRange { .. })
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileEntryType {
    File,
    Directory,
    Symlink,
    Special,
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FileTimestamps {
    #[serde(default)]
    pub modified_unix_ns: Option<i64>,
    #[serde(default)]
    pub accessed_unix_ns: Option<i64>,
    #[serde(default)]
    pub changed_unix_ns: Option<i64>,
    #[serde(default)]
    pub created_unix_ns: Option<i64>,
    #[serde(default)]
    pub raw: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RangeUnit {
    Bytes,
    Sectors,
    Blocks,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum ReadTarget {
    Source,
    Object { object_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReadResult {
    pub target: ReadTarget,
    pub offset: u64,
    pub requested_length: u64,
    pub returned_length: u64,
    pub eof: bool,
    pub data_base64: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProgressUpdate {
    pub phase: String,
    pub completed: u64,
    #[serde(default)]
    pub total: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkerWarning {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "result", content = "payload", rename_all = "snake_case")]
pub enum BackendResult {
    Capabilities(WorkerCapabilities),
    Probe(ProbeResult),
    Open(OpenResult),
    Unlocked(UnlockResult),
    Enumerate(EnumerateResult),
    Read(ReadResult),
    Closed { handle: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerFrame {
    Ready {
        request_id: String,
        protocol: String,
        worker_version: String,
    },
    Capabilities {
        request_id: String,
        capabilities: WorkerCapabilities,
    },
    ProbeResult {
        request_id: String,
        probe: ProbeResult,
    },
    Opened {
        request_id: String,
        opened: OpenResult,
    },
    Unlocked {
        request_id: String,
        unlocked: UnlockResult,
    },
    Objects {
        request_id: String,
        page: EnumerateResult,
    },
    Bytes {
        request_id: String,
        read: ReadResult,
    },
    Closed {
        request_id: String,
        handle: String,
    },
    Progress {
        request_id: String,
        progress: ProgressUpdate,
    },
    Warning {
        request_id: String,
        warning: WorkerWarning,
    },
    CancelAccepted {
        request_id: String,
        target_request_id: String,
    },
    Error {
        request_id: String,
        code: String,
        message: String,
        recoverable: bool,
        #[serde(default)]
        details: Value,
    },
    Complete {
        request_id: String,
        status: CompletionStatus,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompletionStatus {
    Ok,
    Failed,
    Canceled,
}

pub fn frame_for_result(request_id: String, result: BackendResult) -> WorkerFrame {
    match result {
        BackendResult::Capabilities(capabilities) => WorkerFrame::Capabilities {
            request_id,
            capabilities,
        },
        BackendResult::Probe(probe) => WorkerFrame::ProbeResult { request_id, probe },
        BackendResult::Open(opened) => WorkerFrame::Opened { request_id, opened },
        BackendResult::Unlocked(unlocked) => WorkerFrame::Unlocked {
            request_id,
            unlocked,
        },
        BackendResult::Enumerate(page) => WorkerFrame::Objects { request_id, page },
        BackendResult::Read(read) => WorkerFrame::Bytes { request_id, read },
        BackendResult::Closed { handle } => WorkerFrame::Closed { request_id, handle },
    }
}
