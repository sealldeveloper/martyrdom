use martyrdom_ntfs_resident_recovery::{MAX_INPUT, recover_path};
use std::{path::PathBuf, sync::atomic::AtomicBool};
#[test]
fn validates_explicit_wifight_mft_against_independent_recovery_hash() {
    let Some(path) = std::env::var_os("MARTYRDOM_NTFS_RESIDENT_MFT") else {
        eprintln!("not run: set MARTYRDOM_NTFS_RESIDENT_MFT");
        return;
    };
    let result = recover_path(&PathBuf::from(path), MAX_INPUT, &AtomicBool::new(false)).unwrap();
    let expected =
        "Windows/System32/Microsoft/Protect/S-1-5-18/User/be46ba27-1660-485f-9902-447daddd3764";
    let file = result
        .files
        .iter()
        .find(|file| file.original_path == expected)
        .expect("matching resident file");
    assert_eq!(file.record_number, 2375);
    assert_eq!(file.sequence, 79);
    assert_eq!(file.resident.bytes.len(), 468);
    assert_eq!(
        file.sha256(),
        "c348aa57d767ed5317b31f5b01e6c602b66b0f6bd843d215ae59527842cb1766"
    );
    assert_eq!(file.metadata()["decrypted"], false);
    eprintln!("validated matching resident file and independent hash; payload suppressed");
}
