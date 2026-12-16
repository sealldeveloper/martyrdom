#![cfg(unix)]

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    os::unix::{ffi::OsStringExt, fs::symlink},
};

use martyrdom_evidence::{
    CapabilitySupport, DirectoryEntryTypeHint, DirectoryEnumerationOptions, EvidenceError,
    EvidenceRoot, MAX_DIRECTORY_ENTRIES, MAX_READ_LENGTH, NoAtimePolicy, NoAtimeState, RootOptions,
    SourceKind, platform_capabilities,
};
use tempfile::tempdir;

fn root_with_limit(path: &std::path::Path, limit: usize) -> EvidenceRoot {
    EvidenceRoot::open(path, RootOptions::default().with_max_read_len(limit)).unwrap()
}

fn entry_map(
    root: &EvidenceRoot,
    options: DirectoryEnumerationOptions,
) -> BTreeMap<Vec<u8>, DirectoryEntryTypeHint> {
    root.entries(options)
        .unwrap()
        .into_iter()
        .map(|entry| (entry.name().as_encoded_bytes().to_vec(), entry.type_hint()))
        .collect()
}

#[test]
fn handle_relative_enumeration_returns_untrusted_names_and_type_hints() {
    use std::os::unix::net::UnixListener;

    let temp = tempdir().unwrap();
    fs::create_dir(temp.path().join("directory")).unwrap();
    fs::write(temp.path().join("regular"), b"evidence").unwrap();
    symlink("regular", temp.path().join("link")).unwrap();
    let _listener = UnixListener::bind(temp.path().join("socket")).unwrap();
    let non_utf8 = OsString::from_vec(vec![b'n', 0xff]);
    fs::write(temp.path().join(&non_utf8), b"raw name").unwrap();

    let root = root_with_limit(temp.path(), 64);
    let entries = entry_map(&root, DirectoryEnumerationOptions::default());

    assert_eq!(
        entries.get(b"directory" as &[u8]),
        Some(&DirectoryEntryTypeHint::Directory)
    );
    assert_eq!(
        entries.get(b"regular" as &[u8]),
        Some(&DirectoryEntryTypeHint::RegularFile)
    );
    assert_eq!(
        entries.get(b"link" as &[u8]),
        Some(&DirectoryEntryTypeHint::Symlink)
    );
    assert_eq!(
        entries.get(b"socket" as &[u8]),
        Some(&DirectoryEntryTypeHint::Other)
    );
    assert_eq!(
        entries.get(&vec![b'n', 0xff]),
        Some(&DirectoryEntryTypeHint::RegularFile)
    );
    assert!(!entries.contains_key(b"." as &[u8]));
    assert!(!entries.contains_key(b".." as &[u8]));

    assert!(matches!(
        root.open_file("link"),
        Err(EvidenceError::LinkRejected { .. })
    ));
    assert!(root.open_file("socket").is_err());
}

#[test]
fn enumeration_stays_attached_to_a_pinned_replaced_directory() {
    let temp = tempdir().unwrap();
    let root_path = temp.path().join("evidence");
    fs::create_dir(&root_path).unwrap();
    fs::create_dir(root_path.join("nested")).unwrap();
    fs::write(root_path.join("nested/original"), b"one").unwrap();

    let root = root_with_limit(&root_path, 64);
    let nested = root.open_dir("nested").unwrap();
    fs::rename(root_path.join("nested"), root_path.join("detached")).unwrap();
    fs::create_dir(root_path.join("nested")).unwrap();
    fs::write(root_path.join("nested/replacement"), b"two").unwrap();

    let pinned_names: Vec<_> = nested
        .entries(DirectoryEnumerationOptions::default())
        .unwrap()
        .into_iter()
        .map(|entry| entry.name().to_owned())
        .collect();
    assert_eq!(pinned_names, vec![OsString::from("original")]);

    let current = entry_map(&root, DirectoryEnumerationOptions::default());
    assert!(current.contains_key(b"nested" as &[u8]));
    let current_nested = root.open_dir("nested").unwrap();
    let current_names: Vec<_> = current_nested
        .entries(DirectoryEnumerationOptions::default())
        .unwrap()
        .into_iter()
        .map(|entry| entry.name().to_owned())
        .collect();
    assert_eq!(current_names, vec![OsString::from("replacement")]);
}

#[test]
fn enumeration_fails_closed_when_any_bound_is_exceeded() {
    let temp = tempdir().unwrap();
    for name in ["alpha", "bravo", "charlie"] {
        fs::write(temp.path().join(name), b"x").unwrap();
    }
    let root = root_with_limit(temp.path(), 64);

    assert!(matches!(
        root.entries(DirectoryEnumerationOptions::default().with_max_entries(2)),
        Err(EvidenceError::DirectoryEntryLimitExceeded { maximum: 2 })
    ));
    assert!(matches!(
        root.entries(DirectoryEnumerationOptions::default().with_max_name_bytes(4)),
        Err(EvidenceError::DirectoryEntryNameTooLong { maximum: 4, .. })
    ));
    assert!(matches!(
        root.entries(DirectoryEnumerationOptions::default().with_max_total_name_bytes(9)),
        Err(EvidenceError::DirectoryNameBytesExceeded { maximum: 9 })
    ));
    assert!(matches!(
        root.entries(DirectoryEnumerationOptions::default().with_max_entries(0)),
        Err(EvidenceError::InvalidEnumerationLimit {
            field: "max_entries",
            ..
        })
    ));
    assert!(matches!(
        root.entries(
            DirectoryEnumerationOptions::default().with_max_entries(MAX_DIRECTORY_ENTRIES + 1)
        ),
        Err(EvidenceError::InvalidEnumerationLimit {
            field: "max_entries",
            ..
        })
    ));
}

#[test]
fn root_substitution_is_detected_before_enumeration() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    fs::create_dir(&evidence).unwrap();
    fs::write(evidence.join("trusted"), b"one").unwrap();
    let root = root_with_limit(&evidence, 64);

    fs::rename(&evidence, temp.path().join("moved")).unwrap();
    fs::create_dir(&evidence).unwrap();
    fs::write(evidence.join("substitute"), b"two").unwrap();

    assert!(matches!(
        root.entries(DirectoryEnumerationOptions::default()),
        Err(EvidenceError::RootSubstituted { .. })
    ));
}

#[test]
fn positioned_reads_are_bounded_and_exact() {
    let temp = tempdir().unwrap();
    fs::write(temp.path().join("bytes.bin"), b"0123456789").unwrap();
    let root = root_with_limit(temp.path(), 4);
    let file = root.open_file("bytes.bin").unwrap();

    assert_eq!(file.read_at(2, 4).unwrap(), b"2345");
    assert_eq!(file.read_at(10, 0).unwrap(), b"");
    assert!(matches!(
        file.read_at(0, 5),
        Err(EvidenceError::ReadTooLarge { .. })
    ));
    assert!(matches!(
        file.read_at(9, 2),
        Err(EvidenceError::RangeOutOfBounds { .. })
    ));
    assert!(matches!(
        file.read_at(u64::MAX, 1),
        Err(EvidenceError::RangeOutOfBounds { .. })
    ));
    assert_eq!(file.metadata().kind, SourceKind::RegularFile);
    assert_eq!(file.metadata().geometry.logical_size, 10);
    assert!(!file.metadata().identity.volume.is_empty());
    assert!(!file.metadata().identity.object.is_empty());
}

#[test]
fn rejects_parent_absolute_and_empty_paths() {
    let temp = tempdir().unwrap();
    fs::write(temp.path().join("inside"), b"inside").unwrap();
    let root = root_with_limit(temp.path(), 64);

    for path in ["../inside", "nested/../../inside", "/etc/passwd", ""] {
        assert!(matches!(
            root.open_file(path),
            Err(EvidenceError::InvalidRelativePath)
        ));
    }
}

#[test]
fn rejects_final_and_intermediate_symlinks() {
    let temp = tempdir().unwrap();
    let outside = temp.path().join("outside");
    let evidence = temp.path().join("evidence");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(&evidence).unwrap();
    fs::write(outside.join("secret"), b"outside").unwrap();
    symlink(outside.join("secret"), evidence.join("final-link")).unwrap();
    symlink(&outside, evidence.join("directory-link")).unwrap();

    let root = root_with_limit(&evidence, 64);
    assert!(matches!(
        root.open_file("final-link"),
        Err(EvidenceError::LinkRejected { .. })
    ));
    assert!(matches!(
        root.open_file("directory-link/secret"),
        Err(EvidenceError::LinkRejected { .. })
    ));
}

#[test]
fn rejects_symlink_in_root_path_itself() {
    let temp = tempdir().unwrap();
    let actual = temp.path().join("actual");
    fs::create_dir(&actual).unwrap();
    let alias = temp.path().join("alias");
    symlink(&actual, &alias).unwrap();

    assert!(matches!(
        EvidenceRoot::open(&alias, RootOptions::default()),
        Err(EvidenceError::LinkRejected { .. })
    ));
}

#[test]
fn pinned_directory_survives_name_replacement() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    fs::create_dir(&evidence).unwrap();
    fs::create_dir(evidence.join("nested")).unwrap();
    fs::write(evidence.join("nested/value"), b"original").unwrap();

    let root = root_with_limit(&evidence, 64);
    let nested = root.open_dir("nested").unwrap();
    fs::rename(evidence.join("nested"), evidence.join("detached-original")).unwrap();
    fs::create_dir(evidence.join("nested")).unwrap();
    fs::write(evidence.join("nested/value"), b"replacement").unwrap();

    let pinned = nested.open_file("value").unwrap();
    assert_eq!(
        pinned.read_at(0, pinned.len() as usize).unwrap(),
        b"original"
    );
    let current = root.open_file("nested/value").unwrap();
    assert_eq!(
        current.read_at(0, current.len() as usize).unwrap(),
        b"replacement"
    );
}

#[test]
fn rejects_symlink_swapped_in_for_descendant_directory() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    let outside = temp.path().join("outside");
    fs::create_dir(&evidence).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::create_dir(evidence.join("nested")).unwrap();
    fs::write(outside.join("secret"), b"outside").unwrap();

    let root = root_with_limit(&evidence, 64);
    fs::rename(evidence.join("nested"), evidence.join("old-nested")).unwrap();
    symlink(&outside, evidence.join("nested")).unwrap();

    assert!(matches!(
        root.open_file("nested/secret"),
        Err(EvidenceError::LinkRejected { .. })
    ));
}

#[test]
fn detects_root_directory_replacement_before_child_open() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    let original = temp.path().join("original");
    fs::create_dir(&evidence).unwrap();
    fs::write(evidence.join("value"), b"trusted").unwrap();
    let root = root_with_limit(&evidence, 64);

    fs::rename(&evidence, &original).unwrap();
    fs::create_dir(&evidence).unwrap();
    fs::write(evidence.join("value"), b"substitute").unwrap();

    assert!(matches!(
        root.open_file("value"),
        Err(EvidenceError::RootSubstituted {
            observed: Some(_),
            ..
        })
    ));
    assert!(matches!(
        root.verify_root(),
        Err(EvidenceError::RootSubstituted { .. })
    ));
}

#[test]
fn detects_symlink_swapped_in_for_root() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    let moved = temp.path().join("moved");
    let substitute = temp.path().join("substitute");
    fs::create_dir(&evidence).unwrap();
    fs::create_dir(&substitute).unwrap();
    let root = root_with_limit(&evidence, 64);

    fs::rename(&evidence, &moved).unwrap();
    symlink(&substitute, &evidence).unwrap();

    assert!(matches!(
        root.verify_root(),
        Err(EvidenceError::RootSubstituted { observed: None, .. })
    ));
}

#[test]
fn rejects_special_files_without_blocking() {
    use std::os::unix::net::UnixListener;

    let temp = tempdir().unwrap();
    let socket_path = temp.path().join("hostile.socket");
    let _listener = UnixListener::bind(&socket_path).unwrap();
    let root = root_with_limit(temp.path(), 64);

    assert!(root.open_file("hostile.socket").is_err());

    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{CWD, Mode, mkfifoat};

        let fifo_path = temp.path().join("hostile.fifo");
        mkfifoat(CWD, &fifo_path, Mode::RUSR | Mode::WUSR).unwrap();
        // This would hang if the boundary opened the FIFO without O_NONBLOCK.
        assert!(matches!(
            root.open_file("hostile.fifo"),
            Err(EvidenceError::NotRegularFile { .. })
        ));
    }
}

#[test]
fn invalid_allocation_limits_are_rejected() {
    let temp = tempdir().unwrap();
    assert!(matches!(
        EvidenceRoot::open(temp.path(), RootOptions::default().with_max_read_len(0)),
        Err(EvidenceError::InvalidReadLimit { .. })
    ));
    assert!(matches!(
        EvidenceRoot::open(
            temp.path(),
            RootOptions::default().with_max_read_len(MAX_READ_LENGTH + 1)
        ),
        Err(EvidenceError::InvalidReadLimit { .. })
    ));
}

#[test]
fn capability_report_matches_unix_backend() {
    let capabilities = platform_capabilities();
    assert_eq!(
        capabilities.handle_relative_traversal,
        CapabilitySupport::Enforced
    );
    assert_eq!(
        capabilities.handle_relative_enumeration,
        CapabilitySupport::Enforced
    );
    assert_eq!(
        capabilities.no_follow_components,
        CapabilitySupport::Enforced
    );
    assert_eq!(capabilities.positioned_reads, CapabilitySupport::Enforced);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_required_no_atime_is_applied_to_opened_file() {
    let temp = tempdir().unwrap();
    fs::write(temp.path().join("owned"), b"evidence").unwrap();
    let root = EvidenceRoot::open(
        temp.path(),
        RootOptions::default().with_no_atime(NoAtimePolicy::Required),
    )
    .unwrap();
    let file = root.open_file("owned").unwrap();
    assert_eq!(root.metadata().no_atime, NoAtimeState::Applied);
    assert_eq!(file.metadata().no_atime, NoAtimeState::Applied);
}
