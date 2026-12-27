use std::{fs, path::Path};

use sha2::{Digest, Sha256};

use crate::{
    backend::BackendError,
    protocol::{
        IdentityStrength, ImageFormat, ProbeConfidence, SegmentIdentity, SourceIdentity,
        SourceKind, SourceSpec, WorkerWarning,
    },
};

pub fn inspect_source(
    source: &SourceSpec,
) -> Result<
    (
        SourceIdentity,
        ImageFormat,
        ProbeConfidence,
        Vec<WorkerWarning>,
    ),
    BackendError,
> {
    if source.segments.is_empty() {
        return Err(BackendError::invalid(
            "at least one source segment is required",
        ));
    }
    if source.kind == SourceKind::Device && source.segments.len() != 1 {
        return Err(BackendError::invalid(
            "device sources must contain exactly one path",
        ));
    }

    let mut segment_identities = Vec::with_capacity(source.segments.len());
    let mut total_size = 0_u64;
    for (ordinal, segment) in source.segments.iter().enumerate() {
        let symlink_metadata = fs::symlink_metadata(&segment.path)
            .map_err(|error| BackendError::io("source metadata could not be read", error))?;
        if symlink_metadata.file_type().is_symlink() {
            return Err(BackendError::new(
                "SOURCE_SYMLINK_REJECTED",
                format!(
                    "source segment is a symbolic link: {}",
                    segment.path.display()
                ),
            )
            .recoverable(true));
        }
        if source.kind != SourceKind::Device && !symlink_metadata.is_file() {
            return Err(BackendError::invalid(format!(
                "source segment is not a regular file: {}",
                segment.path.display()
            )));
        }
        let canonical_path = segment
            .path
            .canonicalize()
            .map_err(|error| BackendError::io("source path could not be canonicalized", error))?;
        let size = symlink_metadata.len();
        if let Some(expected_size) = segment.expected_size
            && expected_size != size
        {
            return Err(BackendError::new(
                "SOURCE_IDENTITY_MISMATCH",
                format!(
                    "segment {} size changed: expected {expected_size}, observed {size}",
                    segment.path.display()
                ),
            ));
        }
        total_size = total_size.checked_add(size).ok_or_else(|| {
            BackendError::new("SOURCE_TOO_LARGE", "combined source size overflowed u64")
        })?;
        segment_identities.push(SegmentIdentity {
            ordinal: ordinal as u32,
            canonical_path,
            size,
            sha256: segment.sha256.clone(),
        });
    }

    let (format, confidence) = detect_format(source);
    let strength = if source.evidence_id.is_some()
        || source
            .segments
            .iter()
            .any(|segment| segment.expected_size.is_some() || segment.sha256.is_some())
    {
        // The metadata probe records coordinator-supplied hashes but deliberately
        // does not read the entire source merely to verify them.
        IdentityStrength::CoordinatorAsserted
    } else {
        IdentityStrength::MetadataOnly
    };
    let sector_size = source.sector_size_hint.unwrap_or(512);
    let source_id = stable_source_id(
        source.evidence_id.as_deref(),
        format,
        sector_size,
        &segment_identities,
    );
    let mut warnings = Vec::new();
    if strength == IdentityStrength::MetadataOnly {
        warnings.push(WorkerWarning {
            code: "WEAK_SOURCE_IDENTITY".into(),
            message: "source identity is based on canonical paths and sizes; supply an acquisition ID and segment hashes for stronger relocation and substitution detection".into(),
            details: serde_json::Value::Null,
        });
    }
    if confidence == ProbeConfidence::ExtensionOnly {
        warnings.push(WorkerWarning {
            code: "FORMAT_NOT_SIGNATURE_VERIFIED".into(),
            message: "format was inferred from file names only because the native TSK bridge is unavailable".into(),
            details: serde_json::Value::Null,
        });
    }

    Ok((
        SourceIdentity {
            source_id,
            strength,
            format,
            total_size,
            sector_size,
            segments: segment_identities,
            acquisition_id: source.evidence_id.clone(),
        },
        format,
        confidence,
        warnings,
    ))
}

pub fn verify_identity(source: &SourceSpec, expected: &SourceIdentity) -> Result<(), BackendError> {
    let (observed, _, _, _) = inspect_source(source)?;
    if observed.source_id != expected.source_id
        || observed.total_size != expected.total_size
        || observed.segments != expected.segments
    {
        return Err(BackendError::new(
            "SOURCE_IDENTITY_MISMATCH",
            "source identity changed after probe/open",
        ));
    }
    Ok(())
}

pub fn stable_object_id(source_id: &str, native_key: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"martyrdom-object-v1\0");
    digest.update(source_id.as_bytes());
    digest.update([0]);
    digest.update(native_key.as_bytes());
    format!("obj_{}", &hex::encode(digest.finalize())[..32])
}

fn stable_source_id(
    evidence_id: Option<&str>,
    format: ImageFormat,
    sector_size: u32,
    segments: &[SegmentIdentity],
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"martyrdom-source-v1\0");
    if let Some(evidence_id) = evidence_id {
        digest.update(evidence_id.as_bytes());
    }
    digest.update([0]);
    digest.update(format!("{format:?}:{sector_size}").as_bytes());
    for segment in segments {
        digest.update(segment.ordinal.to_le_bytes());
        digest.update(
            segment
                .canonical_path
                .as_os_str()
                .to_string_lossy()
                .as_bytes(),
        );
        digest.update(segment.size.to_le_bytes());
        if let Some(hash) = &segment.sha256 {
            digest.update(hash.as_bytes());
        }
        digest.update([0]);
    }
    format!("src_{}", &hex::encode(digest.finalize())[..32])
}

fn detect_format(source: &SourceSpec) -> (ImageFormat, ProbeConfidence) {
    if source.kind == SourceKind::Fixture {
        return (
            source.format_hint.unwrap_or(ImageFormat::Unknown),
            ProbeConfidence::Fixture,
        );
    }
    if let Some(format) = source.format_hint {
        return (format, ProbeConfidence::ExplicitHint);
    }
    if source.segments.len() > 1 {
        return (ImageFormat::SplitRaw, ProbeConfidence::ExtensionOnly);
    }
    let path = &source.segments[0].path;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let extension = Path::new(&name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    let format = match extension {
        "e01" | "ex01" => ImageFormat::EwfE01,
        "aff" | "afd" | "afm" | "aff4" => ImageFormat::Aff,
        "vmdk" => ImageFormat::Vmdk,
        "vhd" => ImageFormat::Vhd,
        "vhdx" => ImageFormat::Vhdx,
        "001" | "002" | "003" | "raw" | "dd" | "img" | "ntfs" => ImageFormat::Raw,
        _ => ImageFormat::Unknown,
    };
    let confidence = if format == ImageFormat::Unknown {
        ProbeConfidence::Unknown
    } else {
        ProbeConfidence::ExtensionOnly
    };
    (format, confidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{SourceSegment, SourceSpec};
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    #[test]
    fn object_ids_are_stable_and_namespaced() {
        assert_eq!(
            stable_object_id("source-a", "inode:1"),
            stable_object_id("source-a", "inode:1")
        );
        assert_ne!(
            stable_object_id("source-a", "inode:1"),
            stable_object_id("source-b", "inode:1")
        );
    }

    #[test]
    fn detects_supported_image_families_without_reading_contents() {
        let temp = tempdir().unwrap();
        for (name, expected) in [
            ("disk.img", ImageFormat::Raw),
            ("volume.ntfs", ImageFormat::Raw),
            ("disk.E01", ImageFormat::EwfE01),
            ("disk.aff4", ImageFormat::Aff),
            ("disk.vmdk", ImageFormat::Vmdk),
            ("disk.vhd", ImageFormat::Vhd),
            ("disk.vhdx", ImageFormat::Vhdx),
        ] {
            let path = temp.path().join(name);
            std::fs::write(&path, b"not read by metadata probe").unwrap();
            let source = SourceSpec {
                evidence_id: None,
                kind: SourceKind::ImageFiles,
                segments: vec![SourceSegment {
                    path,
                    expected_size: None,
                    sha256: None,
                }],
                format_hint: None,
                sector_size_hint: None,
                metadata: BTreeMap::new(),
            };
            assert_eq!(inspect_source(&source).unwrap().1, expected);
        }

        let first = temp.path().join("split.001");
        let second = temp.path().join("split.002");
        std::fs::write(&first, b"one").unwrap();
        std::fs::write(&second, b"two").unwrap();
        let split = SourceSpec {
            evidence_id: None,
            kind: SourceKind::ImageFiles,
            segments: vec![
                SourceSegment {
                    path: first,
                    expected_size: None,
                    sha256: None,
                },
                SourceSegment {
                    path: second,
                    expected_size: None,
                    sha256: None,
                },
            ],
            format_hint: None,
            sector_size_hint: None,
            metadata: BTreeMap::new(),
        };
        assert_eq!(inspect_source(&split).unwrap().1, ImageFormat::SplitRaw);
    }

    #[test]
    fn supplied_hash_is_recorded_but_not_claimed_as_recomputed() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("disk.img");
        std::fs::write(&path, b"fixture").unwrap();
        let source = SourceSpec {
            evidence_id: Some("acquisition".into()),
            kind: SourceKind::ImageFiles,
            segments: vec![SourceSegment {
                path,
                expected_size: Some(7),
                sha256: Some("coordinator-supplied".into()),
            }],
            format_hint: None,
            sector_size_hint: None,
            metadata: BTreeMap::new(),
        };
        assert_eq!(
            inspect_source(&source).unwrap().0.strength,
            IdentityStrength::CoordinatorAsserted
        );
    }

    #[test]
    fn probe_rejects_size_changes() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("disk.E01");
        std::fs::write(&path, b"fixture").unwrap();
        let source = SourceSpec {
            evidence_id: Some("acq-1".into()),
            kind: SourceKind::ImageFiles,
            segments: vec![SourceSegment {
                path,
                expected_size: Some(99),
                sha256: None,
            }],
            format_hint: None,
            sector_size_hint: None,
            metadata: BTreeMap::new(),
        };
        let error = inspect_source(&source).unwrap_err();
        assert_eq!(error.code, "SOURCE_IDENTITY_MISMATCH");
    }
}
