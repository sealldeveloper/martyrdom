//! Disposable native evidence fixtures. No socket, browser, or real user data.
use std::{
    fs,
    time::{Duration, Instant},
};

use martyrdom_api::{
    AppError, Config, NativeCore,
    models::{CreateCase, CreateDataSource, FileQuery},
    strings::{StringEncoding, StringsQuery, WINDOW_BYTES},
};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

fn query(encoding: StringEncoding) -> StringsQuery {
    StringsQuery {
        encodings: vec![encoding],
        ..Default::default()
    }
}

fn fixture(
    bytes: &[u8],
    max_read: Option<u64>,
) -> (TempDir, NativeCore, String, String, std::path::PathBuf) {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("external-evidence");
    fs::create_dir(&evidence).unwrap();
    let sample = evidence.join("sample.bin");
    fs::write(&sample, bytes).unwrap();
    let mut config = Config::for_data_dir(temp.path().join("workspace"));
    if let Some(limit) = max_read {
        config.max_content_bytes = limit;
    }
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "Disposable strings".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();
    let source = core
        .create_source(
            &case.id,
            CreateDataSource {
                path: evidence.display().to_string(),
                name: Some("Outside workspace".into()),
                kind: "directory".into(),
                technique_ids: Some(vec![]),
                bitlocker_unlock: None,
            },
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(25);
    let file = loop {
        let status = core
            .list_sources(&case.id)
            .unwrap()
            .into_iter()
            .find(|row| row.id == source.id)
            .unwrap();
        assert_ne!(status.status, "failed", "ingest failed: {:?}", status.error);
        if status.status == "ready" {
            break core
                .list_files(&case.id, FileQuery::default())
                .unwrap()
                .items
                .into_iter()
                .find(|row| row.name == "sample.bin")
                .unwrap();
        }
        assert!(Instant::now() < deadline, "directory ingest did not finish");
        std::thread::sleep(Duration::from_millis(25));
    };
    (temp, core, case.id, file.id, sample)
}

#[test]
fn native_strings_extract_all_encodings_and_preserve_original_evidence() {
    let mut bytes = vec![0; (WINDOW_BYTES + 50) as usize];
    bytes[1..6].copy_from_slice("café".as_bytes());
    bytes[18..24].copy_from_slice(&[b'H', 0, b'i', 0, b'!', 0]);
    bytes[38..44].copy_from_slice(&[0, b'H', 0, b'i', 0, b'!']);
    let crossing = (WINDOW_BYTES - 5) as usize;
    bytes[crossing..crossing + 15].copy_from_slice(b"BOUNDARY-STRING");
    bytes[(WINDOW_BYTES + 20) as usize..(WINDOW_BYTES + 25) as usize].copy_from_slice(b"LATER");
    let original_hash = Sha256::digest(&bytes);
    let (_temp, core, case, file, original_path) = fixture(&bytes, None);

    let utf8 = core
        .read_strings_page(&case, &file, query(StringEncoding::Utf8), None)
        .unwrap();
    assert!(utf8.items.iter().any(|row| row.byte_offset == 1
        && row.text == "café"
        && row.scripts.contains(&"latin".into())));
    let mut utf16_query = query(StringEncoding::Utf16Le);
    utf16_query.minimum_length = 3;
    let utf16le = core
        .read_strings_page(&case, &file, utf16_query, None)
        .unwrap();
    assert!(
        utf16le
            .items
            .iter()
            .any(|row| row.byte_offset == 18 && row.text == "Hi!" && row.byte_length == 6)
    );
    let mut utf16_query = query(StringEncoding::Utf16Be);
    utf16_query.minimum_length = 3;
    let utf16be = core
        .read_strings_page(&case, &file, utf16_query, None)
        .unwrap();
    assert!(
        utf16be
            .items
            .iter()
            .any(|row| row.byte_offset == 38 && row.text == "Hi!" && row.byte_length == 6)
    );

    let mut crossing_query = query(StringEncoding::Latin1);
    crossing_query.search = "boundary".into();
    let first = core
        .read_strings_page(&case, &file, crossing_query.clone(), None)
        .unwrap();
    assert_eq!(
        first
            .items
            .iter()
            .filter(|row| row.byte_offset == crossing as u64 && row.text == "BOUNDARY-STRING")
            .count(),
        1
    );
    assert_eq!(first.scanned_bytes, WINDOW_BYTES);
    let second = core
        .read_strings_page(&case, &file, crossing_query, first.next_cursor.as_deref())
        .unwrap();
    assert!(
        second.items.is_empty(),
        "overlapping boundary must not duplicate a string"
    );
    assert!(second.next_cursor.is_none());

    let mut next_query = query(StringEncoding::Latin1);
    next_query.search = "later".into();
    let first = core
        .read_strings_page(&case, &file, next_query.clone(), None)
        .unwrap();
    assert!(first.items.is_empty());
    let second = core
        .read_strings_page(&case, &file, next_query, first.next_cursor.as_deref())
        .unwrap();
    assert!(
        second
            .items
            .iter()
            .any(|row| row.byte_offset == WINDOW_BYTES + 20 && row.text == "LATER")
    );
    assert_eq!(
        Sha256::digest(fs::read(original_path).unwrap()).as_slice(),
        original_hash.as_slice()
    );
}

#[test]
fn strings_cursors_are_bounded_and_case_file_query_scoped() {
    let bytes = b"\0FIRST\0SECOND\0";
    let (_temp, core, case, file, _path) = fixture(bytes, None);
    let query = StringsQuery {
        page_size: 1,
        encodings: vec![StringEncoding::Latin1],
        ..Default::default()
    };
    let first = core
        .read_strings_page(&case, &file, query.clone(), None)
        .unwrap();
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].text, "FIRST");
    let next = first.next_cursor.as_ref().unwrap();
    let page = core
        .read_strings_page(&case, &file, query.clone(), Some(next))
        .unwrap();
    assert_eq!(page.items[0].text, "SECOND");
    assert!(page.next_cursor.is_none());
    assert!(matches!(
        core.read_strings_page("other-case", &file, query.clone(), None),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        core.read_strings_page("other-case", &file, query.clone(), Some(next)),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        core.read_strings_page(&case, "other-file", query.clone(), Some(next)),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        core.read_strings_page(
            &case,
            &file,
            StringsQuery {
                search: "SECOND".into(),
                ..query.clone()
            },
            Some(next)
        ),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        core.read_strings_page(
            &case,
            &file,
            query.clone(),
            Some("range-v2:18446744073709551616:0:0:fake")
        ),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        core.read_strings_page(&case, &file, query, Some("invalid")),
        Err(AppError::BadRequest(_))
    ));
}

#[test]
fn strings_reject_shortened_evidence_reads_without_pretending_to_scan_window() {
    let bytes = vec![0; (WINDOW_BYTES + 100) as usize];
    let (_temp, core, case, file, _path) = fixture(&bytes, Some(4_096));
    assert!(matches!(
        core.read_strings_page(&case, &file, query(StringEncoding::Latin1), None),
        Err(AppError::Unavailable(_))
    ));
}

#[cfg(unix)]
#[test]
fn strings_refuse_replaced_symlink_even_when_indexed() {
    use std::os::unix::fs::symlink;
    let (_temp, core, case, file, path) = fixture(b"\0SAFE-ORIGINAL\0", None);
    let replacement = path.with_file_name("outside-secret");
    fs::write(&replacement, b"\0SHOULD-NOT-BE-READ\0").unwrap();
    let saved = path.with_file_name("saved-original");
    fs::rename(&path, &saved).unwrap();
    symlink(&replacement, &path).unwrap();
    assert!(matches!(
        core.read_strings_page(&case, &file, query(StringEncoding::Latin1), None),
        Err(AppError::BadRequest(_) | AppError::Conflict(_))
    ));
    assert_eq!(fs::read(&replacement).unwrap(), b"\0SHOULD-NOT-BE-READ\0");
    assert_eq!(fs::read(&saved).unwrap(), b"\0SAFE-ORIGINAL\0");
}
