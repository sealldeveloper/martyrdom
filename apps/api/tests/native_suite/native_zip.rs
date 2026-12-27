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
fn wrapped_ntfs_disk_image_inside_zip_prepares_and_resolves_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("state");
    fs::create_dir_all(&data_dir).unwrap();

    // Synthetic 4 KiB partitionless NTFS boot sector image.
    let mut ntfs_image = vec![0_u8; 4096];
    ntfs_image[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    ntfs_image[3..11].copy_from_slice(b"NTFS    ");
    ntfs_image[510] = 0x55;
    ntfs_image[511] = 0xAA;

    let zip_path = tmp.path().join("challenge.zip");
    write_zip(
        &zip_path,
        &[("challenge.ntfs", &ntfs_image, CompressionMethod::Deflated, None)],
    );

    let spec = validate_disk_image(&zip_path).unwrap();
    assert_eq!(spec.format, "ZIP wrapped disk image");
    assert!(spec.requires_zip_extraction);

    let source = DataSourceRecord {
        id: "SRCZIPNTFS1".into(),
        case_id: "CASEZIPNTFS1".into(),
        name: "Wrapped NTFS".into(),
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
    assert_eq!(prepared.format, "NTFS image");
    assert!(!prepared.requires_zip_extraction);
    assert!(prepared.primary.ends_with("challenge.ntfs"));
    assert_eq!(fs::read(&prepared.primary).unwrap(), ntfs_image);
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

fn wait_for_source_ready(core: &NativeCore, case_id: &str, source_id: &str) -> DataSourceRecord {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let source = core
            .list_sources(case_id)
            .unwrap()
            .into_iter()
            .find(|s| s.id == source_id)
            .unwrap();
        if matches!(source.status.as_str(), "ready" | "failed") {
            return source;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for source {source_id} (status={})",
            source.status
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn tar_gz_and_nested_archive_double_click_flow_works_end_to_end() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    let tmp = tempfile::tempdir().unwrap();
    let evidence_dir = tmp.path().join("evidence");
    fs::create_dir_all(&evidence_dir).unwrap();

    // Build a valid USTAR .tar.gz containing nested folders + a text file.
    let tar_gz_path = evidence_dir.join("bundle.tar.gz");
    {
        let mut tar_bytes = Vec::new();
        let append_entry = |out: &mut Vec<u8>, name: &str, data: &[u8]| {
            let mut hdr = [0u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let sz = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(sz.as_bytes());
            hdr[136..148].copy_from_slice(b"14512345670\0");
            hdr[148..156].fill(b' ');
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let ck_str = format!("{cksum:06o}\0 ");
            hdr[148..156].copy_from_slice(ck_str.as_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            out.resize(out.len() + pad, 0);
        };
        append_entry(&mut tar_bytes, "logs/flag.txt", b"TAR_GZ_INSIDE_OK");
        tar_bytes.resize(tar_bytes.len() + 1024, 0);
        let file = File::create(&tar_gz_path).unwrap();
        let mut gz = GzEncoder::new(file, Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap();
    }

    // Also place a ZIP containing a file inside the directory so we can test
    // double-click `open_nested_source` on a directory child.
    let inner_zip = evidence_dir.join("inner.zip");
    write_zip(
        &inner_zip,
        &[(
            "sub/secret.txt",
            b"NESTED_DOUBLE_CLICK_PAYLOAD",
            CompressionMethod::Deflated,
            None,
        )],
    );

    let data_dir = tmp.path().join("workspace");
    let core = NativeCore::bootstrap(Config::for_data_dir(data_dir)).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "Nested archive flow".into(),
            number: "TEST-NESTED-1".into(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();

    // 1. Add directory source, wait until ready, then double-click both inner.zip and bundle.tar.gz!
    let dir_src = core
        .create_source(
            &case.id,
            CreateDataSource {
                name: Some("Extracted folder".into()),
                path: evidence_dir.display().to_string(),
                kind: "directory".into(),
                technique_ids: Some(vec![]),
                bitlocker_unlock: None,
            },
        )
        .unwrap();
    let dir_ready = wait_for_source_ready(&core, &case.id, &dir_src.id);
    assert_eq!(dir_ready.status, "ready");

    let dir_files = core
        .list_files(
            &case.id,
            FileQuery {
                data_source_id: Some(dir_src.id.clone()),
                limit: Some(50),
                ..FileQuery::default()
            },
        )
        .unwrap();
    let zip_row = dir_files.items.iter().find(|f| f.name == "inner.zip").unwrap();
    let tgz_row = dir_files
        .items
        .iter()
        .find(|f| f.name == "bundle.tar.gz")
        .unwrap();

    // Double-click inner.zip -> opens nested source, indexes contents, reads secret.txt.
    let nested_zip = core.open_nested_source(&case.id, &zip_row.id).unwrap();
    let nested_zip = wait_for_source_ready(&core, &case.id, &nested_zip.id);
    assert_eq!(nested_zip.status, "ready", "error: {:?}", nested_zip.error);
    // Calling open_nested_source a second time reuses the existing source!
    let reused = core.open_nested_source(&case.id, &zip_row.id).unwrap();
    assert_eq!(reused.id, nested_zip.id);
    let zip_files = core
        .list_files(
            &case.id,
            FileQuery {
                data_source_id: Some(nested_zip.id.clone()),
                limit: Some(50),
                ..FileQuery::default()
            },
        )
        .unwrap();
    let secret = zip_files
        .items
        .iter()
        .find(|f| f.name == "secret.txt")
        .unwrap();
    let bytes = core
        .read_file_range(&case.id, &secret.id, 0, 64)
        .unwrap()
        .bytes;
    assert_eq!(bytes, b"NESTED_DOUBLE_CLICK_PAYLOAD");

    // Double-click bundle.tar.gz -> opens TAR.GZ archive source, reads logs/flag.txt.
    let nested_tgz = core.open_nested_source(&case.id, &tgz_row.id).unwrap();
    let nested_tgz = wait_for_source_ready(&core, &case.id, &nested_tgz.id);
    assert_eq!(nested_tgz.status, "ready", "error: {:?}", nested_tgz.error);
    let tgz_files = core
        .list_files(
            &case.id,
            FileQuery {
                data_source_id: Some(nested_tgz.id.clone()),
                limit: Some(50),
                ..FileQuery::default()
            },
        )
        .unwrap();
    let flag = tgz_files
        .items
        .iter()
        .find(|f| f.name == "flag.txt")
        .unwrap();
    let tgz_bytes = core
        .read_file_range(&case.id, &flag.id, 0, 64)
        .unwrap()
        .bytes;
    assert_eq!(tgz_bytes, b"TAR_GZ_INSIDE_OK");
}

#[test]
fn ova_with_stream_optimized_vmdk_and_pax_size_reads_end_to_end() {
    use flate2::{Compression, write::ZlibEncoder};

    let tmp = tempfile::tempdir().unwrap();
    let core = NativeCore::bootstrap(Config::for_data_dir(tmp.path().join("workspace"))).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "OVA streamOptimized VMDK".into(),
            number: "OVA-VERIFY".into(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();

    // Build a 64 KiB FAT12/16 volume inside a single zlib-compressed grain of a streamOptimized KDMV VMDK.
    let mut grain_data = vec![0u8; 65536];
    grain_data[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    grain_data[3..11].copy_from_slice(b"MSDOS5.0");
    grain_data[11..13].copy_from_slice(&512u16.to_le_bytes());
    grain_data[13] = 1;
    grain_data[14..16].copy_from_slice(&1u16.to_le_bytes());
    grain_data[16] = 1;
    grain_data[17..19].copy_from_slice(&16u16.to_le_bytes());
    grain_data[19..21].copy_from_slice(&128u16.to_le_bytes());
    grain_data[21] = 0xF8;
    grain_data[22..24].copy_from_slice(&1u16.to_le_bytes());
    grain_data[54..62].copy_from_slice(b"FAT12   ");
    grain_data[510..512].copy_from_slice(&[0x55, 0xAA]);
    // FAT at sector 1 (offset 512): cluster 2 = EOF (0xFFF)
    grain_data[512] = 0xF8;
    grain_data[513] = 0xFF;
    grain_data[514] = 0xFF;
    grain_data[515] = 0xFF;
    grain_data[516] = 0x0F;
    // Root directory at sector 2 (offset 1024): HELLO.TXT -> cluster 2
    let payload = b"hello from ova img";
    let dir = &mut grain_data[1024..1056];
    dir[0..11].copy_from_slice(b"HELLO   TXT");
    dir[11] = 0x20;
    dir[26..28].copy_from_slice(&2u16.to_le_bytes());
    dir[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    // Data cluster 2 at sector 3 (offset 1536)
    grain_data[1536..1536 + payload.len()].copy_from_slice(payload);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&grain_data).unwrap();
    let compressed_grain = enc.finish().unwrap();

    let mut vmdk = Vec::new();
    let make_kdmv_hdr = |gd_offset: u64| -> [u8; 512] {
        let mut h = [0u8; 512];
        h[0..4].copy_from_slice(b"KDMV");
        h[4..8].copy_from_slice(&3u32.to_le_bytes());
        h[8..12].copy_from_slice(&0x30001u32.to_le_bytes());
        h[12..20].copy_from_slice(&128u64.to_le_bytes());
        h[20..28].copy_from_slice(&128u64.to_le_bytes());
        h[28..36].copy_from_slice(&1u64.to_le_bytes());
        h[36..44].copy_from_slice(&1u64.to_le_bytes());
        h[44..48].copy_from_slice(&512u32.to_le_bytes());
        h[48..56].copy_from_slice(&0u64.to_le_bytes());
        h[56..64].copy_from_slice(&gd_offset.to_le_bytes());
        h[77..79].copy_from_slice(&1u16.to_le_bytes());
        h
    };
    vmdk.extend_from_slice(&make_kdmv_hdr(u64::MAX));
    let mut desc = [0u8; 512];
    let desc_txt = b"# Disk DescriptorFile\ncreateType=\"streamOptimized\"\n";
    desc[..desc_txt.len()].copy_from_slice(desc_txt);
    vmdk.extend_from_slice(&desc);
    let grain_sector = (vmdk.len() / 512) as u32;
    vmdk.extend_from_slice(&0u64.to_le_bytes());
    vmdk.extend_from_slice(&(compressed_grain.len() as u32).to_le_bytes());
    vmdk.extend_from_slice(&compressed_grain);
    let rem = vmdk.len() % 512;
    if rem != 0 {
        vmdk.resize(vmdk.len() + (512 - rem), 0);
    }
    let gt_sector = (vmdk.len() / 512) as u32;
    let mut gt = [0u8; 2048];
    gt[0..4].copy_from_slice(&grain_sector.to_le_bytes());
    vmdk.extend_from_slice(&gt);
    let gd_sector = (vmdk.len() / 512) as u64;
    let mut gd = [0u8; 512];
    gd[0..4].copy_from_slice(&gt_sector.to_le_bytes());
    vmdk.extend_from_slice(&gd);
    vmdk.extend_from_slice(&make_kdmv_hdr(gd_sector));
    vmdk.extend_from_slice(&[0u8; 512]);

    let mut tar_bytes = Vec::new();
    let append_tar = |out: &mut Vec<u8>, name: &str, typeflag: u8, body: &[u8], zero_hdr_size: bool| {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..107].copy_from_slice(b"0000644");
        let sz_val = if zero_hdr_size { 0 } else { body.len() };
        let sz = format!("{sz_val:011o}");
        hdr[124..135].copy_from_slice(sz.as_bytes());
        hdr[136..147].copy_from_slice(b"14500000000");
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let cs = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(cs.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(body);
        let pad = (512 - (body.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    };
    append_tar(&mut tar_bytes, "vm.ovf", b'0', b"<Envelope/>", false);
    let pax_rec = format!("size={}\n", vmdk.len());
    let mut pax_len = pax_rec.len() + 3;
    let mut pax_line = format!("{pax_len} {pax_rec}");
    while pax_line.len() != pax_len {
        pax_len = pax_line.len();
        pax_line = format!("{pax_len} {pax_rec}");
    }
    append_tar(&mut tar_bytes, "PaxHeader/vm-disk1.vmdk", b'x', pax_line.as_bytes(), false);
    append_tar(&mut tar_bytes, "vm-disk1.vmdk", b'0', &vmdk, true);
    append_tar(&mut tar_bytes, "vm.mf", b'0', b"SHA256(vm.ovf)= 00\n", false);
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    let ova_path = tmp.path().join("appliance.ova");
    fs::write(&ova_path, &tar_bytes).unwrap();

    let src = core
        .create_source(
            &case.id,
            CreateDataSource {
                name: Some("Test OVA".into()),
                path: ova_path.display().to_string(),
                kind: "disk-image".into(),
                technique_ids: Some(vec![]),
                bitlocker_unlock: None,
            },
        )
        .unwrap();
    let ready = wait_for_source_ready(&core, &case.id, &src.id);
    assert_eq!(ready.status, "ready", "OVA failed: {:?}", ready.error);

    let files = core
        .list_files(
            &case.id,
            FileQuery {
                data_source_id: Some(src.id.clone()),
                search: Some("HELLO.TXT".into()),
                limit: Some(10),
                ..FileQuery::default()
            },
        )
        .unwrap();
    let hello = files
        .items
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case("HELLO.TXT"))
        .expect("HELLO.TXT inside OVA VMDK must be indexed");
    let slice = core.read_file_range(&case.id, &hello.id, 0, 64).unwrap();
    assert_eq!(slice.bytes, payload);
}

#[test]
fn real_ctf_samples_ntfs_dynamic_vhd_btrfs_ext4_deleted_and_7z() {
    let Ok(ctf_dir_str) = std::env::var("MARTYRDOM_TEST_CTF_DIR") else {
        return;
    };
    let ctf_dir = std::path::PathBuf::from(ctf_dir_str);
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("workspace");
    let core = NativeCore::bootstrap(Config::for_data_dir(data_dir)).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "CTF format verification".into(),
            number: "CTF-VERIFY".into(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();

    // 1. TCP1P 2023 hide_and_split (challenge.ntfs)
    let ntfs_sample = ctf_dir.join("challenge.ntfs");
    if ntfs_sample.is_file() {
        let src = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: Some("TCP1P hide_and_split".into()),
                    path: ntfs_sample.display().to_string(),
                    kind: "disk-image".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        let ready = wait_for_source_ready(&core, &case.id, &src.id);
        assert_eq!(ready.status, "ready", "NTFS failed: {:?}", ready.error);
        let files = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(src.id.clone()),
                    search: Some("flag00.txt".into()),
                    limit: Some(20),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        let ads = files
            .items
            .iter()
            .find(|f| f.name == "flag00.txt:flag0")
            .expect("flag00.txt:flag0 ADS must be indexed");
        let ads_bytes = core
            .read_file_range(&case.id, &ads.id, 0, 128)
            .unwrap()
            .bytes;
        assert!(
            ads_bytes.starts_with(b"89504e470d0a1a0a"),
            "unexpected ADS bytes: {:?}",
            String::from_utf8_lossy(&ads_bytes)
        );
    }

    // 2. UCTF 2023 Hidden Streams (dynamic VHD)
    let vhd_sample = ctf_dir.join("stream-ctf/stream-ctf.vhd");
    if vhd_sample.is_file() {
        let src = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: Some("UCTF Hidden Streams VHD".into()),
                    path: vhd_sample.display().to_string(),
                    kind: "disk-image".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        let ready = wait_for_source_ready(&core, &case.id, &src.id);
        assert_eq!(ready.status, "ready", "Dynamic VHD failed: {:?}", ready.error);
        assert!(ready.file_count > 0, "Dynamic VHD should index files");
        let vhd_files = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(src.id.clone()),
                    limit: Some(50),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        let readable = vhd_files
            .items
            .iter()
            .find(|f| f.kind == "file" && f.allocation == "allocated" && f.size.unwrap_or(0) > 0 && !f.name.starts_with('$'))
            .expect("dynamic VHD must have readable user file");
        let slice = core
            .read_file_range(&case.id, &readable.id, 0, readable.size.unwrap().min(64))
            .unwrap();
        assert!(!slice.bytes.is_empty());
    }

    // 3. UTCTF 2025 Forgotten Footprints (BTRFS disk.img)
    if let Ok(btrfs_path) = std::env::var("MARTYRDOM_TEST_BTRFS_IMAGE") {
        let btrfs_sample = std::path::PathBuf::from(btrfs_path);
        if btrfs_sample.is_file() {
            let src = core
                .create_source(
                    &case.id,
                    CreateDataSource {
                        name: Some("UTCTF 2025 Forgotten Footprints".into()),
                        path: btrfs_sample.display().to_string(),
                        kind: "disk-image".into(),
                        technique_ids: Some(vec![]),
                        bitlocker_unlock: None,
                    },
                )
                .unwrap();
            let ready = wait_for_source_ready(&core, &case.id, &src.id);
            assert_eq!(ready.status, "ready", "BTRFS failed: {:?}", ready.error);
            assert!(ready.file_count >= 250);
            let btrfs_files = core
                .list_files(
                    &case.id,
                    FileQuery {
                        data_source_id: Some(src.id.clone()),
                        limit: Some(50),
                        ..FileQuery::default()
                    },
                )
                .unwrap();
            let first_txt = btrfs_files
                .items
                .iter()
                .find(|f| f.name.ends_with(".txt") && f.size.unwrap_or(0) > 0)
                .expect("BTRFS image must expose .txt files");
            let content = core
                .read_file_range(&case.id, &first_txt.id, 0, first_txt.size.unwrap().min(256))
                .unwrap();
            assert!(!content.bytes.is_empty());
        }
    }

    // 4. V1T CTF After Cleanup (after-cleanup.img.gz -> deleted ext4 /home/renekton/reminder.txt, 151B)
    let after_cleanup = ctf_dir.join("after-cleanup.img.gz");
    if after_cleanup.is_file() {
        let src = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: Some("V1T After Cleanup".into()),
                    path: after_cleanup.display().to_string(),
                    kind: "disk-image".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        let ready = wait_for_source_ready(&core, &case.id, &src.id);
        assert_eq!(ready.status, "ready", "After Cleanup failed: {:?}", ready.error);
        let files = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(src.id.clone()),
                    search: Some("reminder.txt".into()),
                    limit: Some(20),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        let reminder = files
            .items
            .iter()
            .find(|f| f.name == "reminder.txt")
            .unwrap_or_else(|| {
                let all = core
                    .list_files(
                        &case.id,
                        FileQuery {
                            data_source_id: Some(src.id.clone()),
                            limit: Some(50),
                            ..FileQuery::default()
                        },
                    )
                    .unwrap();
                panic!(
                    "reminder.txt not found (ready.file_count={}); search items={:?}; first 10={:?}",
                    ready.file_count,
                    files.items.iter().map(|f| (&f.path, &f.allocation, f.size)).collect::<Vec<_>>(),
                    all.items.iter().take(10).map(|f| (&f.path, &f.allocation, f.size)).collect::<Vec<_>>()
                )
            });
        assert_eq!(reminder.size, Some(151));
        assert_eq!(reminder.allocation, "deleted");
        let bytes = core
            .read_file_range(&case.id, &reminder.id, 0, 151)
            .unwrap()
            .bytes;
        assert_eq!(bytes.len(), 151);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains("Deleted files are not always gone."),
            "unexpected reminder.txt text: {text:?}"
        );
    }

    // 5. .7z wrapped disk image (if 7z CLI is installed and challenge.ntfs is present)
    if ntfs_sample.is_file() && std::process::Command::new("7z").arg("--help").status().is_ok() {
        let sevenz_path = tmp.path().join("challenge.7z");
        let st = std::process::Command::new("7z")
            .args(["a", "-y"])
            .arg(&sevenz_path)
            .arg(&ntfs_sample)
            .status()
            .unwrap();
        assert!(st.success());
        let src = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: Some("7z wrapped NTFS".into()),
                    path: sevenz_path.display().to_string(),
                    kind: "disk-image".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        let ready = wait_for_source_ready(&core, &case.id, &src.id);
        assert_eq!(ready.status, "ready", "7z wrapped NTFS failed: {:?}", ready.error);
        let files = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(src.id.clone()),
                    search: Some("flag00.txt:flag0".into()),
                    limit: Some(10),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        assert!(files.items.iter().any(|f| f.name == "flag00.txt:flag0"));
    }
}
