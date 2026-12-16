use std::collections::{BTreeMap, HashMap};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    backend::{BackendError, OperationContext, SourceBackend},
    protocol::{
        AllocationState, BackendOperation, BackendResult, EnumerateResult, FormatCapability,
        IdentityStrength, ImageFormat, MAX_ENUMERATE_LIMIT, MAX_READ_BYTES, ObjectMetadata,
        ObjectRecord, OpenResult, ProbeConfidence, ProbeResult, ProgressUpdate, ReadOnlyGuarantees,
        ReadResult, ReadTarget, SegmentIdentity, SourceIdentity, SourceKind, SourceSpec,
        WorkerCapabilities, WorkerWarning,
    },
    source::stable_object_id,
};

const FIXTURE_PROTOCOL: &str = "martyrdom.tsk-fixture/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureDocument {
    pub protocol: String,
    pub fixture_id: String,
    pub format: ImageFormat,
    pub total_size: u64,
    #[serde(default = "default_sector_size")]
    pub sector_size: u32,
    #[serde(default)]
    pub source_data_base64: Option<String>,
    pub objects: Vec<FixtureObject>,
}

fn default_sector_size() -> u32 {
    512
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureObject {
    pub native_key: String,
    #[serde(default)]
    pub parent_native_key: Option<String>,
    pub name: String,
    pub path: String,
    pub allocation: AllocationState,
    #[serde(flatten)]
    pub metadata: ObjectMetadata,
    #[serde(default)]
    pub data_base64: Option<String>,
}

struct OpenFixture {
    source: SourceSpec,
    identity: SourceIdentity,
    records: Vec<ObjectRecord>,
    object_data: HashMap<String, Vec<u8>>,
    source_data: Vec<u8>,
}

pub struct FixtureBackend {
    next_handle: u64,
    handles: HashMap<String, OpenFixture>,
}

impl Default for FixtureBackend {
    fn default() -> Self {
        Self {
            next_handle: 1,
            handles: HashMap::new(),
        }
    }
}

impl FixtureBackend {
    fn load(source: &SourceSpec) -> Result<(FixtureDocument, SourceIdentity), BackendError> {
        if source.kind != SourceKind::Fixture {
            return Err(BackendError::invalid(
                "fixture backend requires source kind 'fixture'",
            ));
        }
        if source.segments.len() != 1 {
            return Err(BackendError::invalid(
                "fixture sources require exactly one JSON fixture path",
            ));
        }
        let path = &source.segments[0].path;
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|error| BackendError::io("fixture metadata could not be read", error))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(BackendError::invalid(
                "fixture path must be a non-symlink regular file",
            ));
        }
        let bytes = std::fs::read(path)
            .map_err(|error| BackendError::io("fixture could not be read", error))?;
        let document: FixtureDocument = serde_json::from_slice(&bytes).map_err(|error| {
            BackendError::new(
                "INVALID_FIXTURE",
                format!("fixture JSON is invalid: {error}"),
            )
            .recoverable(true)
        })?;
        if document.protocol != FIXTURE_PROTOCOL {
            return Err(BackendError::new(
                "UNSUPPORTED_FIXTURE_PROTOCOL",
                format!(
                    "fixture protocol must be {FIXTURE_PROTOCOL}, got {}",
                    document.protocol
                ),
            ));
        }
        validate_fixture(&document)?;
        let canonical_path = path
            .canonicalize()
            .map_err(|error| BackendError::io("fixture path could not be canonicalized", error))?;
        let source_id = fixture_source_id(&document.fixture_id);
        let identity = SourceIdentity {
            source_id,
            strength: IdentityStrength::ContentVerified,
            format: document.format,
            total_size: document.total_size,
            sector_size: document.sector_size,
            segments: vec![SegmentIdentity {
                ordinal: 0,
                canonical_path,
                size: document.total_size,
                sha256: Some(hex::encode(Sha256::digest(&bytes))),
            }],
            acquisition_id: Some(document.fixture_id.clone()),
        };
        Ok((document, identity))
    }

    fn probe(source: &SourceSpec) -> Result<ProbeResult, BackendError> {
        let (document, identity) = Self::load(source)?;
        Ok(ProbeResult {
            detected_format: document.format,
            confidence: ProbeConfidence::Fixture,
            identity,
            open_supported: true,
            required_segments: vec![source.segments[0].path.clone()],
            warnings: vec![WorkerWarning {
                code: "SYNTHETIC_FIXTURE".into(),
                message: "this source is a deterministic test fixture, not forensic evidence"
                    .into(),
                details: serde_json::Value::Null,
            }],
        })
    }

    fn open(
        &mut self,
        source: &SourceSpec,
        context: &OperationContext,
    ) -> Result<OpenResult, BackendError> {
        context.check_canceled()?;
        let (document, identity) = Self::load(source)?;
        context.progress(ProgressUpdate {
            phase: "fixture_open".into(),
            completed: 0,
            total: Some(document.objects.len() as u64),
            message: "Building stable fixture object identifiers".into(),
        });
        let mut key_to_id = HashMap::new();
        for object in &document.objects {
            context.check_canceled()?;
            key_to_id.insert(
                object.native_key.clone(),
                stable_object_id(&identity.source_id, &object.native_key),
            );
        }
        let mut records = Vec::with_capacity(document.objects.len());
        let mut object_data = HashMap::new();
        for (index, object) in document.objects.iter().enumerate() {
            context.check_canceled()?;
            let object_id = key_to_id[&object.native_key].clone();
            let parent_id = match object.parent_native_key.as_ref() {
                Some(key) => Some(key_to_id.get(key).cloned().ok_or_else(|| {
                    BackendError::new(
                        "INVALID_FIXTURE",
                        format!("object {} has missing parent {key}", object.native_key),
                    )
                })?),
                None => None,
            };
            if let Some(data) = &object.data_base64 {
                object_data.insert(
                    object_id.clone(),
                    BASE64.decode(data).map_err(|error| {
                        BackendError::new(
                            "INVALID_FIXTURE",
                            format!(
                                "object {} has invalid base64 data: {error}",
                                object.native_key
                            ),
                        )
                    })?,
                );
            }
            records.push(ObjectRecord {
                object_id,
                parent_id,
                native_key: object.native_key.clone(),
                name: object.name.clone(),
                path: object.path.clone(),
                allocation: object.allocation,
                metadata: object.metadata.clone(),
            });
            if index % 128 == 0 {
                context.progress(ProgressUpdate {
                    phase: "fixture_open".into(),
                    completed: (index + 1) as u64,
                    total: Some(document.objects.len() as u64),
                    message: "Building fixture object table".into(),
                });
            }
        }
        let source_data = document
            .source_data_base64
            .as_deref()
            .map(|value| BASE64.decode(value))
            .transpose()
            .map_err(|error| {
                BackendError::new(
                    "INVALID_FIXTURE",
                    format!("source_data_base64 is invalid: {error}"),
                )
            })?
            .unwrap_or_default();
        let root_objects = records
            .iter()
            .filter(|record| record.parent_id.is_none())
            .cloned()
            .collect();
        let handle = format!("fixture:{}", self.next_handle);
        self.next_handle += 1;
        self.handles.insert(
            handle.clone(),
            OpenFixture {
                source: source.clone(),
                identity: identity.clone(),
                records,
                object_data,
                source_data,
            },
        );
        Ok(OpenResult {
            handle,
            identity,
            root_objects,
        })
    }

    fn enumerate(
        &self,
        handle: &str,
        parent_id: Option<&str>,
        cursor: Option<&str>,
        limit: u32,
        include_deleted: bool,
        include_unallocated: bool,
        context: &OperationContext,
    ) -> Result<EnumerateResult, BackendError> {
        if limit == 0 || limit > MAX_ENUMERATE_LIMIT {
            return Err(BackendError::invalid(format!(
                "enumeration limit must be between 1 and {MAX_ENUMERATE_LIMIT}"
            )));
        }
        let fixture = self.handles.get(handle).ok_or_else(|| {
            BackendError::new("UNKNOWN_HANDLE", format!("unknown source handle {handle}"))
                .recoverable(true)
        })?;
        let (_, current_identity) = Self::load(&fixture.source)?;
        if current_identity != fixture.identity {
            return Err(BackendError::new(
                "SOURCE_IDENTITY_MISMATCH",
                "fixture source changed after it was opened",
            ));
        }
        let start = cursor
            .map(|value| {
                value.parse::<usize>().map_err(|_| {
                    BackendError::invalid("fixture cursor must be an unsigned decimal index")
                })
            })
            .transpose()?
            .unwrap_or(0);
        let filtered = fixture.records.iter().filter(|record| {
            record.parent_id.as_deref() == parent_id
                && (include_deleted || !record.metadata.is_deleted_file())
                && (include_unallocated || !record.metadata.is_unallocated_range())
        });
        let mut objects = Vec::with_capacity(limit as usize);
        let mut scanned = 0_u64;
        let mut has_more = false;
        for record in filtered.skip(start) {
            context.check_canceled()?;
            scanned += 1;
            if objects.len() == limit as usize {
                has_more = true;
                break;
            }
            objects.push(record.clone());
        }
        context.progress(ProgressUpdate {
            phase: "enumerate".into(),
            completed: (start + objects.len()) as u64,
            total: None,
            message: "Enumerated fixture objects".into(),
        });
        Ok(EnumerateResult {
            next_cursor: has_more.then(|| (start + objects.len()).to_string()),
            objects,
            scanned,
        })
    }

    fn read(
        &self,
        handle: &str,
        target: ReadTarget,
        offset: u64,
        length: u64,
        context: &OperationContext,
    ) -> Result<ReadResult, BackendError> {
        if length == 0 || length > MAX_READ_BYTES {
            return Err(BackendError::invalid(format!(
                "read length must be between 1 and {MAX_READ_BYTES} bytes"
            )));
        }
        let fixture = self.handles.get(handle).ok_or_else(|| {
            BackendError::new("UNKNOWN_HANDLE", format!("unknown source handle {handle}"))
                .recoverable(true)
        })?;
        context.check_canceled()?;
        let (_, current_identity) = Self::load(&fixture.source)?;
        if current_identity != fixture.identity {
            return Err(BackendError::new(
                "SOURCE_IDENTITY_MISMATCH",
                "fixture source changed after it was opened",
            ));
        }
        let data = match &target {
            ReadTarget::Source => &fixture.source_data,
            ReadTarget::Object { object_id } => {
                fixture.object_data.get(object_id).ok_or_else(|| {
                    BackendError::new(
                        "OBJECT_BYTES_UNAVAILABLE",
                        format!("fixture object {object_id} has no byte payload"),
                    )
                    .recoverable(true)
                })?
            }
        };
        let start = usize::try_from(offset)
            .ok()
            .filter(|offset| *offset <= data.len())
            .ok_or_else(|| {
                BackendError::new("RANGE_NOT_SATISFIABLE", "offset exceeds object size")
                    .recoverable(true)
            })?;
        let requested_end = offset.saturating_add(length);
        let end = usize::try_from(requested_end)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let bytes = &data[start..end];
        context.progress(ProgressUpdate {
            phase: "read".into(),
            completed: bytes.len() as u64,
            total: Some(length),
            message: "Read bounded fixture byte range".into(),
        });
        Ok(ReadResult {
            target,
            offset,
            requested_length: length,
            returned_length: bytes.len() as u64,
            eof: end == data.len(),
            data_base64: BASE64.encode(bytes),
            sha256: hex::encode(Sha256::digest(bytes)),
        })
    }
}

impl SourceBackend for FixtureBackend {
    fn execute(
        &mut self,
        operation: BackendOperation,
        context: &OperationContext,
    ) -> Result<BackendResult, BackendError> {
        match operation {
            BackendOperation::Capabilities => {
                Ok(BackendResult::Capabilities(fixture_capabilities()))
            }
            BackendOperation::Probe { source } => Ok(BackendResult::Probe(Self::probe(&source)?)),
            BackendOperation::Open { source } => {
                Ok(BackendResult::Open(self.open(&source, context)?))
            }
            BackendOperation::UnlockBitlocker { .. } => Err(BackendError::new(
                "BITLOCKER_UNAVAILABLE",
                "fixture sources do not emulate BitLocker decryption",
            )
            .recoverable(true)),
            BackendOperation::Enumerate {
                handle,
                parent_id,
                cursor,
                limit,
                include_deleted,
                include_unallocated,
            } => Ok(BackendResult::Enumerate(self.enumerate(
                &handle,
                parent_id.as_deref(),
                cursor.as_deref(),
                limit,
                include_deleted,
                include_unallocated,
                context,
            )?)),
            BackendOperation::Read {
                handle,
                target,
                offset,
                length,
            } => Ok(BackendResult::Read(
                self.read(&handle, target, offset, length, context)?,
            )),
            BackendOperation::Close { handle } => {
                if self.handles.remove(&handle).is_none() {
                    return Err(BackendError::new(
                        "UNKNOWN_HANDLE",
                        format!("unknown source handle {handle}"),
                    )
                    .recoverable(true));
                }
                Ok(BackendResult::Closed { handle })
            }
        }
    }
}

pub fn fixture_capabilities() -> WorkerCapabilities {
    WorkerCapabilities {
        protocol: crate::protocol::PROTOCOL_VERSION.into(),
        worker_version: env!("CARGO_PKG_VERSION").into(),
        backend: "fixture".into(),
        backend_available: true,
        native_tsk_version: None,
        formats: all_formats()
            .into_iter()
            .map(|format| FormatCapability {
                format,
                probe: true,
                open: true,
                enumerate: true,
                read: true,
                detail: Some("synthetic fixtures only".into()),
            })
            .collect(),
        supports_volume_systems: true,
        supports_filesystems: true,
        supports_deleted_entries: true,
        supports_unallocated_ranges: true,
        supports_device_sources: false,
        supports_bitlocker_recovery_password: false,
        bitlocker_random_access_only: true,
        max_read_bytes: MAX_READ_BYTES,
        max_enumerate_rows: MAX_ENUMERATE_LIMIT,
        read_only: ReadOnlyGuarantees {
            worker_never_requests_write_access: true,
            no_evidence_output_paths: true,
            source_identity_rechecked_on_open: true,
            source_identity_rechecked_on_read: true,
            native_bridge_must_open_read_only: true,
            decrypted_volume_is_never_materialized: true,
        },
        notes: vec!["fixture capability is for deterministic tests only".into()],
    }
}

pub fn all_formats() -> [ImageFormat; 7] {
    [
        ImageFormat::Raw,
        ImageFormat::SplitRaw,
        ImageFormat::EwfE01,
        ImageFormat::Aff,
        ImageFormat::Vmdk,
        ImageFormat::Vhd,
        ImageFormat::Vhdx,
    ]
}

fn validate_fixture(document: &FixtureDocument) -> Result<(), BackendError> {
    if document.fixture_id.trim().is_empty() {
        return Err(BackendError::new(
            "INVALID_FIXTURE",
            "fixture_id must not be empty",
        ));
    }
    if document.sector_size == 0 {
        return Err(BackendError::new(
            "INVALID_FIXTURE",
            "sector_size must be greater than zero",
        ));
    }
    let mut keys = BTreeMap::new();
    for object in &document.objects {
        if keys.insert(&object.native_key, ()).is_some() {
            return Err(BackendError::new(
                "INVALID_FIXTURE",
                format!("duplicate native_key {}", object.native_key),
            ));
        }
    }
    for object in &document.objects {
        if let Some(parent) = &object.parent_native_key
            && !keys.contains_key(parent)
        {
            return Err(BackendError::new(
                "INVALID_FIXTURE",
                format!(
                    "object {} references missing parent {parent}",
                    object.native_key
                ),
            ));
        }
    }
    Ok(())
}

fn fixture_source_id(fixture_id: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"martyrdom-fixture-source-v1\0");
    digest.update(fixture_id.as_bytes());
    format!("src_{}", &hex::encode(digest.finalize())[..32])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{OperationContext, ProgressSink};
    use std::sync::{Arc, atomic::AtomicBool};

    #[test]
    fn validates_missing_parent() {
        let document = FixtureDocument {
            protocol: FIXTURE_PROTOCOL.into(),
            fixture_id: "test".into(),
            format: ImageFormat::Raw,
            total_size: 1,
            sector_size: 512,
            source_data_base64: None,
            objects: vec![FixtureObject {
                native_key: "child".into(),
                parent_native_key: Some("missing".into()),
                name: "child".into(),
                path: "/child".into(),
                allocation: AllocationState::Allocated,
                metadata: ObjectMetadata::File {
                    entry_type: crate::protocol::FileEntryType::File,
                    size: 0,
                    inode: None,
                    mode: None,
                    uid: None,
                    gid: None,
                    meta_addr: None,
                    name_addr: None,
                    deleted: false,
                    timestamps: Default::default(),
                },
                data_base64: None,
            }],
        };
        assert_eq!(
            validate_fixture(&document).unwrap_err().code,
            "INVALID_FIXTURE"
        );
    }

    #[test]
    fn canceled_context_is_observed() {
        let canceled = Arc::new(AtomicBool::new(true));
        let sink: ProgressSink = Arc::new(|_| {});
        let context = OperationContext::new(canceled, sink);
        assert_eq!(context.check_canceled().unwrap_err().code, "CANCELED");
    }
}
