//! Transport-independent projection of indexed registry *candidates*.
//!
//! Filename, extension and detector hints are not evidence that a file parses
//! as a registry hive. Opening the exact locator through the registry service
//! is the only validation boundary. In particular, a detached source may have
//! indexed original-file hints without any original evidence bytes.

use martyrdom_registry_view::{DecimalU64, EvidenceAllocation, HiveKind, HiveLocator};
use serde::Serialize;

use crate::{
    analytics::RegistryHiveCandidate,
    error::{AppError, AppResult},
};

/// Filename hints only. In particular, .dat and .man are not hive extensions.
pub(crate) fn is_registry_hive_basename(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "system",
        "software",
        "sam",
        "security",
        "default",
        "components",
        "drivers",
        "elam",
        "bbi",
        "bcd",
        "bcd-template",
        "userdiff",
        "ntuser.dat",
        "ntuser.man",
        "usrclass.dat",
        "syscache.hve",
    ];
    const SUFFIXES: &[&[u8]] = &[b".hiv", b".hive", b".regf", b".hve"];
    EXACT.iter().any(|candidate| name.eq_ignore_ascii_case(candidate))
        || SUFFIXES.iter().any(|suffix| {
            let bytes = name.as_bytes();
            bytes.len() >= suffix.len()
                && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        })
}

/// Shared native/HTTP catalog item. Known lengths are lossless decimal strings;
/// an unindexed length is `null`, never an invented zero. This is a candidate
/// hint, not a promise that the evidence can be opened or parsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryHiveReference {
    pub locator: HiveLocator,
    pub display_name: String,
    pub source_path: String,
    pub hive_kind: HiveKind,
    pub byte_length: Option<DecimalU64>,
    pub allocation: EvidenceAllocation,
    pub profile_name: Option<String>,
}

/// Map an already case-scoped candidate without parsing or opening bytes.
/// The caller must hold a scoped deletion lease throughout the whole page.
/// Never infer a profile name or last-written time from the path alone.
pub fn reference_from_candidate(
    case_id: &str,
    candidate: RegistryHiveCandidate,
) -> AppResult<RegistryHiveReference> {
    if case_id.is_empty()
        || candidate.file_id.is_empty()
        || candidate.data_source_id.is_empty()
        || candidate.display_name.is_empty()
        || candidate.source_path.is_empty()
    {
        return Err(AppError::BadRequest(
            "incomplete indexed registry candidate".into(),
        ));
    }
    // A legacy indexed row may have no size. Even known undersized or oversized
    // files are still discoverable hints; Open performs the bounded byte/format
    // validation and reports a per-hive failure, rather than hiding a catalog
    // page or claiming that its candidate has valid registry bytes.
    let allocation = match candidate.allocation.as_str() {
        "allocated" => EvidenceAllocation::Allocated,
        "derived" => EvidenceAllocation::Derived,
        _ => {
            return Err(AppError::BadRequest(
                "registry candidate is not allocated or derived".into(),
            ));
        }
    };
    let basename = candidate
        .source_path
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(&candidate.display_name);
    let hive_kind = if basename.eq_ignore_ascii_case("system") {
        HiveKind::System
    } else if basename.eq_ignore_ascii_case("software") {
        HiveKind::Software
    } else if basename.eq_ignore_ascii_case("sam") {
        HiveKind::Sam
    } else if basename.eq_ignore_ascii_case("security") {
        HiveKind::Security
    } else if basename.eq_ignore_ascii_case("ntuser.dat")
        || basename.eq_ignore_ascii_case("ntuser.man")
    {
        HiveKind::NtUser
    } else if basename.eq_ignore_ascii_case("usrclass.dat") {
        HiveKind::UsrClass
    } else if basename.eq_ignore_ascii_case("components") {
        HiveKind::Components
    } else if basename.eq_ignore_ascii_case("bcd")
        || basename.eq_ignore_ascii_case("bcd-template")
    {
        HiveKind::Bcd
    } else {
        HiveKind::Other
    };
    Ok(RegistryHiveReference {
        locator: HiveLocator::new(case_id, candidate.data_source_id, candidate.file_id),
        display_name: candidate.display_name,
        source_path: candidate.source_path,
        hive_kind,
        byte_length: candidate.byte_length.map(DecimalU64),
        allocation,
        profile_name: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(name: &str, path: &str) -> RegistryHiveCandidate {
        RegistryHiveCandidate {
            file_id: "indexed-file".into(),
            data_source_id: "source".into(),
            display_name: name.into(),
            source_path: path.into(),
            byte_length: Some(4096),
            allocation: "allocated".into(),
        }
    }

    #[test]
    fn candidate_is_only_a_hint_and_kind_follows_exact_basename() {
        let system =
            reference_from_candidate("case", candidate("renamed", "C:\\Windows\\SYSTEM")).unwrap();
        assert_eq!(system.hive_kind, HiveKind::System);
        assert_eq!(
            system.locator,
            HiveLocator::new("case", "source", "indexed-file")
        );
        assert_eq!(system.profile_name, None);
        assert_eq!(serde_json::to_value(&system).unwrap()["byteLength"], "4096");
        let arbitrary =
            reference_from_candidate("case", candidate("SYSTEM.backup", "SYSTEM.backup")).unwrap();
        assert_eq!(arbitrary.hive_kind, HiveKind::Other);
    }

    #[test]
    fn unknown_and_out_of_bounds_lengths_remain_discoverable_hints() {
        for (size, expected) in [
            (None, serde_json::Value::Null),
            (Some(0), serde_json::json!("0")),
            (Some(512 * 1024 * 1024 + 1), serde_json::json!("536870913")),
        ] {
            let mut row = candidate("SAM", "SAM");
            row.byte_length = size;
            let reference = reference_from_candidate("case", row).unwrap();
            assert_eq!(
                serde_json::to_value(reference).unwrap()["byteLength"],
                expected
            );
        }
    }

    #[test]
    fn refuses_invalid_metadata_instead_of_inventing_provenance() {
        let mut row = candidate("SAM", "SAM");
        row.allocation = "unallocated".into();
        assert!(reference_from_candidate("case", row).is_err());
        let mut row = candidate("SAM", "SAM");
        row.data_source_id.clear();
        assert!(reference_from_candidate("case", row).is_err());
    }
}
