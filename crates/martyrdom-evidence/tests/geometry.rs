#![cfg(any(unix, windows))]

use std::fs::{self, OpenOptions};

use martyrdom_evidence::{EvidenceError, EvidenceRoot, RootOptions};
use tempfile::tempdir;

#[test]
fn unchanged_handle_geometry_remains_valid_before_and_after_prefix_reads() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("evidence.bin");
    fs::write(&path, vec![0x5a; 4096]).unwrap();
    let root = EvidenceRoot::open(temp.path(), RootOptions::default()).unwrap();
    let file = root.open_file("evidence.bin").unwrap();

    file.verify_geometry().unwrap();
    assert_eq!(file.read_at(0, 1024).unwrap(), vec![0x5a; 1024]);
    file.verify_geometry().unwrap();
    assert_eq!(file.len(), 4096);
}

#[test]
fn shrink_after_open_is_detected_even_when_the_entire_prefix_remains_readable() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("evidence.bin");
    fs::write(&path, vec![0x5a; 4096]).unwrap();
    let writer = OpenOptions::new().write(true).open(&path).unwrap();
    let root = EvidenceRoot::open(temp.path(), RootOptions::default()).unwrap();
    let file = root.open_file("evidence.bin").unwrap();
    file.verify_geometry().unwrap();

    writer.set_len(2048).unwrap();
    assert_eq!(file.read_at(0, 1024).unwrap(), vec![0x5a; 1024]);
    // len() intentionally exposes the open-time length, not a fresh stat.
    assert_eq!(file.len(), 4096);
    assert!(matches!(
        file.verify_geometry(),
        Err(EvidenceError::SourceChanged)
    ));
}

#[test]
fn growth_after_open_is_detected_without_reading_the_new_tail() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("evidence.bin");
    fs::write(&path, vec![0x5a; 4096]).unwrap();
    let writer = OpenOptions::new().write(true).open(&path).unwrap();
    let root = EvidenceRoot::open(temp.path(), RootOptions::default()).unwrap();
    let file = root.open_file("evidence.bin").unwrap();
    file.verify_geometry().unwrap();

    writer.set_len(8192).unwrap();
    assert_eq!(file.read_at(0, 1024).unwrap(), vec![0x5a; 1024]);
    assert_eq!(file.len(), 4096);
    assert!(matches!(
        file.verify_geometry(),
        Err(EvidenceError::SourceChanged)
    ));
}

#[test]
fn geometry_verification_does_not_claim_same_size_content_immutability() {
    use std::io::Write;

    let temp = tempdir().unwrap();
    let path = temp.path().join("evidence.bin");
    fs::write(&path, b"before").unwrap();
    let mut writer = OpenOptions::new().write(true).open(&path).unwrap();
    let root = EvidenceRoot::open(temp.path(), RootOptions::default()).unwrap();
    let file = root.open_file("evidence.bin").unwrap();
    writer.write_all(b"after!").unwrap();
    writer.flush().unwrap();

    file.verify_geometry().unwrap();
    assert_eq!(file.read_at(0, 6).unwrap(), b"after!");
}

#[cfg(unix)]
#[test]
fn geometry_verification_uses_the_pinned_handle_not_a_replaced_child_path() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("evidence.bin");
    fs::write(&path, b"original").unwrap();
    let root = EvidenceRoot::open(temp.path(), RootOptions::default()).unwrap();
    let file = root.open_file("evidence.bin").unwrap();
    fs::rename(&path, temp.path().join("detached.bin")).unwrap();
    fs::write(&path, b"replacement is longer").unwrap();

    file.verify_geometry().unwrap();
    assert_eq!(file.read_at(0, 8).unwrap(), b"original");
    assert_eq!(file.len(), 8);
    let replacement = root.open_file("evidence.bin").unwrap();
    assert_ne!(file.metadata().identity, replacement.metadata().identity);
}
