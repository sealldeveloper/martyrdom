use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    time::{Duration, Instant},
};

use martyrdom_api::{
    Config, NativeCore,
    image::validate_disk_image,
    image_representation,
    models::{CreateCase, CreateDataSource, DataSourceRecord, FileQuery, ProbeBitlockerSource},
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn write_zip(path: &Path, entries: &[(&str, &[u8], CompressionMethod, Option<u32>)]) {
    let file = File::create(path).unwrap();
    let mut writer = ZipWriter::new(file);
    for &(name, bytes, method, unix_mode) in entries {
        let mut opts = SimpleFileOptions::default().compression_method(method);
        if let Some(mode) = unix_mode {
            opts = opts.unix_permissions(mode);
        }
        if name.ends_with('/') {
            writer.add_directory(name, opts).unwrap();
        } else {
            writer.start_file(name, opts).unwrap();
            writer.write_all(bytes).unwrap();
        }
    }
    writer.finish().unwrap();
}

#[test]
fn logical_zip_disk_image_ingests_reads_and_detects_mutation() {
    let tmp = tempfile::tempdir().unwrap();
    let zip_path = tmp.path().join("triage-logical.zip");
    let payload = b"Martyrdom ZIP logical disk-image verification payload 0123456789abcdef";
    write_zip(
        &zip_path,
        &[
            ("Users/alice/Documents/", b"", CompressionMethod::Stored, None),
            (
                "Users/alice/Documents/notes.txt",
                payload,
                CompressionMethod::Deflated,
                None,
            ),
            (
                "Users/bob/report.bin",
                b"stored-binary-contents",
                CompressionMethod::Stored,
                None,
            ),
        ],
    );

    let spec = validate_disk_image(&zip_path).unwrap();
    assert_eq!(spec.format, "ZIP logical image");
    assert!(!spec.requires_zip_extraction);
    assert!(!spec.requires_representation);

    let core = NativeCore::bootstrap(Config::for_data_dir(tmp.path().join("state"))).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "ZIP logical test".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();

    // BitLocker probe fails closed cleanly for logical ZIP containers.
    assert!(
        core.probe_bitlocker_source(ProbeBitlockerSource {
            path: zip_path.display().to_string(),
        })
        .is_err()
    );

    let source = core
        .create_source(
            &case.id,
            CreateDataSource {
                name: Some("Logical ZIP".into()),
                path: zip_path.display().to_string(),
                kind: "disk-image".into(),
                technique_ids: Some(vec![]),
                bitlocker_unlock: None,
            },
        )
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let sources = core.list_sources(&case.id).unwrap();
        let current = sources.iter().find(|s| s.id == source.id).unwrap();
        assert_ne!(current.status, "failed", "{:?}", current.error);
        if current.status == "ready"
            && !core
                .list_jobs(&case.id)
                .unwrap()
                .iter()
                .any(|j| matches!(j.status.as_str(), "queued" | "running"))
        {
            // 4 directories (Users, Users/alice, Users/alice/Documents, Users/bob) + 2 files
            assert_eq!(current.file_count, 6);
            break;
        }
        assert!(Instant::now() < deadline, "ZIP logical import timeout");
        std::thread::sleep(Duration::from_millis(50));
    }

    let files = core
        .list_files(
            &case.id,
            FileQuery {
                kind: Some("file".into()),
                data_source_id: Some(source.id.clone()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(files.total, 2);

    let notes = files
        .items
        .iter()
        .find(|f| f.name == "notes.txt")
        .expect("notes.txt indexed");
    assert_eq!(notes.extension, "txt");
    assert_eq!(notes.size, Some(payload.len() as u64));

    let slice = core.read_file_range(&case.id, &notes.id, 10, 20).unwrap();
    assert_eq!(slice.offset, 10);
    assert_eq!(slice.total, payload.len() as u64);
    assert_eq!(slice.bytes, &payload[10..30]);

    let report = files
        .items
        .iter()
        .find(|f| f.name == "report.bin")
        .expect("report.bin indexed");
    let full = core.read_file_range(&case.id, &report.id, 0, 100).unwrap();
    assert_eq!(full.bytes, b"stored-binary-contents");

    // Mutating the underlying ZIP must fail closed on subsequent reads.
    std::thread::sleep(Duration::from_millis(20));
    write_zip(
        &zip_path,
        &[(
            "Users/alice/Documents/notes.txt",
            b"tampered payload bytes!",
            CompressionMethod::Stored,
            None,
        )],
    );
    assert!(core.read_file_range(&case.id, &notes.id, 0, 10).is_err());
}

#[test]
fn wrapped_disk_image_inside_zip_prepares_and_resolves_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("state");
    fs::create_dir_all(&data_dir).unwrap();

    // Synthetic 2 KiB raw disk image with valid MBR boot signature (0x55AA).
    let mut raw_image = vec![0_u8; 2048];
    raw_image[510] = 0x55;
    raw_image[511] = 0xAA;

    let zip_path = tmp.path().join("disk-wrapped.zip");
    write_zip(
        &zip_path,
        &[
            ("evidence/disk.raw", &raw_image, CompressionMethod::Deflated, None),
            (
                "__MACOSX/evidence/._disk.raw",
                b"appledouble",
                CompressionMethod::Stored,
                None,
            ),
        ],
    );

    let spec = validate_disk_image(&zip_path).unwrap();
    assert_eq!(spec.format, "ZIP wrapped disk image");
    assert!(spec.requires_zip_extraction);

    let source = DataSourceRecord {
        id: "SRCZIP1".into(),
        case_id: "CASEZIP1".into(),
        name: "Wrapped raw".into(),
        path: zip_path.display().to_string(),
        canonical_path: zip_path.canonicalize().unwrap().display().to_string(),
        kind: "disk-image".into(),
        status: "ready".into(),
        file_count: 0,
        artifact_count: 0,
        technique_ids: vec![],
        error: None,
        created_at: String::new(),
        updated_at: String::new(),
    };

    let prepared = image_representation::prepare(&data_dir, &source).unwrap();
    assert_eq!(prepared.format, "Raw image");
    assert!(!prepared.requires_zip_extraction);
    assert!(prepared.primary.ends_with("disk.raw"));
    assert_eq!(fs::read(&prepared.primary).unwrap(), raw_image);

    // Subsequent resolve reuses the verified extracted image without re-extracting.
    let resolved = image_representation::resolve(&data_dir, &source).unwrap();
    assert_eq!(resolved.primary, prepared.primary);

    // Mutating the original ZIP invalidates resolution (fail closed).
    std::thread::sleep(Duration::from_millis(20));
    raw_image[0] = 0x90;
    write_zip(
        &zip_path,
        &[("evidence/disk.raw", &raw_image, CompressionMethod::Stored, None)],
    );
    assert!(image_representation::resolve(&data_dir, &source).is_err());
}

#[test]
fn unsafe_or_empty_zip_disk_images_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();

    // Empty ZIP
    let empty_zip = tmp.path().join("empty.zip");
    write_zip(&empty_zip, &[]);
    assert!(validate_disk_image(&empty_zip).is_err());

    // Path traversal inside ZIP
    let traversal_zip = tmp.path().join("traversal.zip");
    write_zip(
        &traversal_zip,
        &[("../escape.txt", b"bad", CompressionMethod::Stored, None)],
    );
    assert!(validate_disk_image(&traversal_zip).is_err());

    // Symlink entry inside ZIP
    let symlink_zip = tmp.path().join("symlink.zip");
    {
        let file = File::create(&symlink_zip).unwrap();
        let mut writer = ZipWriter::new(file);
        writer
            .add_symlink("link.txt", "/etc/passwd", SimpleFileOptions::default())
            .unwrap();
        writer.finish().unwrap();
    }
    assert!(validate_disk_image(&symlink_zip).is_err());
}
