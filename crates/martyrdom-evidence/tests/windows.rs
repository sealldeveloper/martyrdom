#![cfg(windows)]

use std::{collections::BTreeMap, fs, path::Path};

use martyrdom_evidence::{
    CapabilitySupport, DirectoryEntryTypeHint, DirectoryEnumerationOptions, EvidenceError,
    EvidenceRoot, NoAtimePolicy, NoAtimeState, RootOptions, platform_capabilities,
};
use tempfile::tempdir;

fn root(path: &Path) -> EvidenceRoot {
    EvidenceRoot::open(path, RootOptions::default().with_max_read_len(8)).unwrap()
}

#[test]
fn native_handle_relative_open_enumerate_and_positioned_read() {
    let temp = tempdir().unwrap();
    fs::create_dir(temp.path().join("nested")).unwrap();
    fs::write(temp.path().join("nested/evidence.bin"), b"0123456789").unwrap();
    let root = root(temp.path());
    let nested = root.open_dir("nested").unwrap();
    let names: BTreeMap<_, _> = nested
        .entries(DirectoryEnumerationOptions::default())
        .unwrap()
        .into_iter()
        .map(|entry| (entry.name().to_owned(), entry.type_hint()))
        .collect();
    assert_eq!(
        names.get(std::ffi::OsStr::new("evidence.bin")),
        Some(&DirectoryEntryTypeHint::RegularFile)
    );
    assert_eq!(
        nested
            .open_file("evidence.bin")
            .unwrap()
            .read_at(3, 4)
            .unwrap(),
        b"3456"
    );
    let file = root.open_file("nested/evidence.bin").unwrap();
    assert_eq!(file.len(), 10);
    assert_eq!(file.read_at(10, 0).unwrap(), b"");
    assert!(matches!(
        file.read_at(0, 9),
        Err(EvidenceError::ReadTooLarge { .. })
    ));
    assert!(matches!(
        file.read_at(9, 2),
        Err(EvidenceError::RangeOutOfBounds { .. })
    ));
    assert!(!file.metadata().identity.object.is_empty());
    assert_eq!(
        file.metadata().identity.scheme,
        "windows-volume-file-id-128"
    );
}

#[test]
fn enumeration_limits_and_capabilities_are_honest() {
    let temp = tempdir().unwrap();
    fs::write(temp.path().join("alpha"), b"x").unwrap();
    fs::write(temp.path().join("bravo"), b"x").unwrap();
    let root = root(temp.path());
    assert!(matches!(
        root.entries(DirectoryEnumerationOptions::default().with_max_entries(1)),
        Err(EvidenceError::DirectoryEntryLimitExceeded { maximum: 1 })
    ));
    assert!(matches!(
        root.entries(DirectoryEnumerationOptions::default().with_max_name_bytes(4)),
        Err(EvidenceError::DirectoryEntryNameTooLong { maximum: 4, .. })
    ));
    assert!(matches!(
        root.entries(DirectoryEnumerationOptions::default().with_max_total_name_bytes(18)),
        Err(EvidenceError::DirectoryNameBytesExceeded { maximum: 18 })
    ));
    assert_eq!(
        platform_capabilities().handle_relative_traversal,
        CapabilitySupport::Enforced
    );
    assert_eq!(
        platform_capabilities().no_atime,
        CapabilitySupport::Unavailable
    );
}

#[test]
fn no_atime_required_fails_closed_and_best_effort_does_not_claim_applied() {
    let temp = tempdir().unwrap();
    fs::write(temp.path().join("file"), b"1").unwrap();
    assert!(matches!(
        EvidenceRoot::open(
            temp.path(),
            RootOptions::default().with_no_atime(NoAtimePolicy::Required)
        ),
        Err(EvidenceError::CapabilityUnavailable(_))
    ));
    let best_effort = EvidenceRoot::open(
        temp.path(),
        RootOptions::default().with_no_atime(NoAtimePolicy::BestEffort),
    )
    .unwrap();
    assert_eq!(best_effort.metadata().no_atime, NoAtimeState::FellBack);
    assert_eq!(
        best_effort.open_file("file").unwrap().metadata().no_atime,
        NoAtimeState::FellBack
    );
}

#[test]
fn traversal_rejects_parent_absolute_stream_and_empty_names() {
    let temp = tempdir().unwrap();
    let root = root(temp.path());
    for name in ["../escape", "C:\\Windows", "file:stream", ""] {
        assert!(
            matches!(
                root.open_file(name),
                Err(EvidenceError::InvalidRelativePath)
            ),
            "{name}"
        );
    }
}

#[test]
fn root_replacement_and_pinned_descendant_identity() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    fs::create_dir(&evidence).unwrap();
    fs::create_dir(evidence.join("nested")).unwrap();
    fs::write(evidence.join("nested/original"), b"old").unwrap();
    let root = root(&evidence);
    let nested = root.open_dir("nested").unwrap();
    fs::rename(evidence.join("nested"), evidence.join("moved")).unwrap();
    fs::create_dir(evidence.join("nested")).unwrap();
    fs::write(evidence.join("nested/replacement"), b"new").unwrap();
    assert_eq!(
        nested.open_file("original").unwrap().read_at(0, 3).unwrap(),
        b"old"
    );
    assert_eq!(
        root.open_file("nested/replacement")
            .unwrap()
            .read_at(0, 3)
            .unwrap(),
        b"new"
    );
    fs::rename(&evidence, temp.path().join("detached")).unwrap();
    fs::create_dir(&evidence).unwrap();
    assert!(matches!(
        root.verify_root(),
        Err(EvidenceError::RootSubstituted { .. })
    ));
    assert!(matches!(
        nested.entries(DirectoryEnumerationOptions::default()),
        Err(EvidenceError::RootSubstituted { .. })
    ));
}

#[test]
fn rejects_reparse_points_when_symlink_creation_is_permitted() {
    use std::os::windows::fs::{symlink_dir, symlink_file};
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    let outside = temp.path().join("outside");
    fs::create_dir(&evidence).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret"), b"outside").unwrap();
    // Windows restricts symlink creation without Developer Mode / privileges.
    if let Err(error) = symlink_file(outside.join("secret"), evidence.join("file-link")) {
        eprintln!("symlink test unavailable on this host: {error}");
        return;
    }
    symlink_dir(&outside, evidence.join("dir-link")).unwrap();
    let root = root(&evidence);
    assert!(matches!(
        root.open_file("file-link"),
        Err(EvidenceError::LinkRejected { .. })
    ));
    assert!(matches!(
        root.open_file("dir-link/secret"),
        Err(EvidenceError::LinkRejected { .. })
    ));
    assert!(matches!(
        EvidenceRoot::open(evidence.join("dir-link"), RootOptions::default()),
        Err(EvidenceError::LinkRejected { .. })
    ));
}

#[test]
fn accepts_canonicalized_verbatim_disk_root_paths() {
    let temp = tempdir().unwrap();
    let dir = temp.path().join("####DOWNLOADS").join("memory-liar");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("memory.raw"), b"MEMORYDUMP").unwrap();
    let canonical = fs::canonicalize(&dir).unwrap();
    // On Windows, fs::canonicalize produces a \\?\X:\... verbatim disk path.
    let root = EvidenceRoot::open(&canonical, RootOptions::default()).unwrap();
    let file = root.open_file("memory.raw").unwrap();
    assert_eq!(file.read_at(0, 10).unwrap(), b"MEMORYDUMP");
}

#[test]
fn opens_optional_host_evidence_file_across_filesystems() {
    let Ok(target) = std::env::var("MARTYRDOM_TEST_EVIDENCE_FILE") else {
        return;
    };
    let canonical = fs::canonicalize(&target).expect("canonicalize target");
    let parent = canonical.parent().expect("target parent");
    let name = canonical.file_name().expect("target file name");
    let root = EvidenceRoot::open(parent, RootOptions::default()).expect("open parent root");
    let entries = root
        .entries(DirectoryEnumerationOptions::default())
        .expect("enumerate parent root");
    assert!(entries.iter().any(|entry| entry.name() == name));
    let file = root.open_file(name).expect("open evidence file");
    file.verify_geometry().expect("verify file geometry");
    assert!(file.len() > 0);
    let head = file.read_at(0, 64.min(file.len() as usize)).expect("read file head");
    assert_eq!(head.len(), 64.min(file.len() as usize));
}
