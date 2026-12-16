mod common;
use martyrdom_ntfs_resident_recovery::{MAX_INPUT, parse_record, recover_path};
use std::sync::atomic::AtomicBool;

#[test]
fn restores_sector_fixups_inside_payload() {
    let data = common::payload();
    let raw = common::record(common::GUID, 9, false, Some(&data));
    let r = parse_record(&raw).unwrap();
    assert_eq!(r.data[0].bytes, data);
    assert_ne!(
        &raw[510..512],
        &data[510 - r.data[0].value_offset..512 - r.data[0].value_offset]
    );
}
#[test]
fn rejects_torn_records_bounds_and_malformed_usa_without_panicking() {
    let raw = common::record(common::GUID, 9, false, Some(&common::payload()));
    let mut torn = raw.clone();
    torn[510] = 0;
    assert!(parse_record(&torn).is_err());
    let mut bounds = raw.clone();
    bounds[20..22].copy_from_slice(&65535u16.to_le_bytes());
    bounds[6..8].copy_from_slice(&32767u16.to_le_bytes());
    assert!(parse_record(&bounds).is_err());
    assert!(parse_record(&raw[..100]).is_err());
    let mut attr = raw;
    attr[60..64].copy_from_slice(&0u32.to_le_bytes());
    assert!(parse_record(&attr).is_err());
}
#[test]
fn generalized_scan_recovers_validated_path_and_omits_payload_from_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("$MFT");
    std::fs::write(&path, common::mft()).unwrap();
    let r = recover_path(&path, MAX_INPUT, &AtomicBool::new(false)).unwrap();
    assert_eq!(r.records_scanned, 11);
    assert_eq!(r.files.len(), 1);
    let f = &r.files[0];
    assert_eq!(f.record_number, 10);
    assert_eq!(f.resident.bytes, common::payload());
    assert_eq!(
        f.original_path,
        format!("Microsoft/Protect/S-1-5-18/User/{}", common::GUID)
    );
    assert_eq!(f.parent_chain.len(), 6);
    assert_eq!(f.metadata()["decrypted"], false);
    assert!(!f.metadata().to_string().contains("XXXXXXXX"));
}
#[test]
fn stale_parent_sequence_and_deleted_file_are_not_recovered() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("$MFT");
    let mut bytes = common::mft();
    bytes[9 * 1024 + 16..9 * 1024 + 18].copy_from_slice(&8u16.to_le_bytes());
    std::fs::write(&path, bytes).unwrap();
    let result = recover_path(&path, MAX_INPUT, &AtomicBool::new(false)).unwrap();
    assert!(result.files.is_empty());
    assert_eq!(result.rejected_paths, 1);
    let mut bytes = common::mft();
    bytes[10 * 1024 + 22..10 * 1024 + 24].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&path, bytes).unwrap();
    assert!(
        recover_path(&path, MAX_INPUT, &AtomicBool::new(false))
            .unwrap()
            .files
            .is_empty()
    );
}
#[test]
fn cancellation_size_and_symlink_limits_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("$MFT");
    std::fs::write(&path, common::mft()).unwrap();
    assert!(recover_path(&path, 1, &AtomicBool::new(false)).is_err());
    assert!(recover_path(&path, MAX_INPUT, &AtomicBool::new(true)).is_err());
    #[cfg(unix)]
    {
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(path, &link).unwrap();
        assert!(recover_path(&link, MAX_INPUT, &AtomicBool::new(false)).is_err());
    }
}
#[test]
fn unsupported_non_protect_path_not_recovered() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("$MFT");
    let mut bytes = common::mft();
    let unrelated = common::record("Other", 6, true, None);
    bytes[7 * 1024..8 * 1024].copy_from_slice(&unrelated);
    std::fs::write(&path, bytes).unwrap();
    assert!(
        recover_path(&path, MAX_INPUT, &AtomicBool::new(false))
            .unwrap()
            .files
            .is_empty()
    );
}
