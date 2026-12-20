use std::{
    fs::{self, File},
    io::{Cursor, Write},
    sync::{Arc, atomic::AtomicBool},
};

use flate2::{Compression, write::GzEncoder};
use martyrdom_embedded_extraction::{
    CollectingSink, ContainerFormat, InputMessage, ParseConfig, PluginError, adapter_plan,
    parse_input,
};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn input(path: &std::path::Path, id: &str, source: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source));
    InputMessage {
        input_id: id.into(),
        object_id: Some(json!(42)),
        staged_path: path.into(),
        companions: Vec::new(),
        metadata,
    }
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, bytes) in entries {
        writer.start_file(*name, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn extracts_zip_members_to_fresh_controlled_flat_paths() {
    let temp = tempdir().unwrap();
    let archive_path = temp.path().join("evidence.zip");
    fs::write(
        &archive_path,
        zip_bytes(&[("safe/a.txt", b"alpha"), ("safe/b.txt", b"bravo")]),
    )
    .unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let mut config = ParseConfig::default();
    config.output_directory = Some(output.clone());
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(&archive_path, "zip-1", "/evidence/evidence.zip"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.derived_files, 2);
    assert_eq!(sink.derived_files.len(), 2);
    for derived in &sink.derived_files {
        assert!(derived.path.starts_with(&output));
        assert!(derived.path.is_file());
        assert!(!derived.relative_path.contains(".."));
        assert!(
            !derived.name.contains(['/', '\\']) && !derived.name.chars().any(char::is_control),
            "derived.name must be a clean basename without separators or control chars: {:?}",
            derived.name
        );
        assert_eq!(
            hex::encode(Sha256::digest(fs::read(&derived.path).unwrap())),
            derived.sha256
        );
    }
    assert_eq!(sink.derived_files[0].name, "a.txt");
    assert_eq!(sink.derived_files[1].name, "b.txt");
    assert_eq!(sink.artifacts[0].artifact_type, "file.embedded");
    assert_eq!(
        sink.artifacts[0].provenance.source,
        "/evidence/evidence.zip"
    );
    assert_eq!(sink.artifacts[0].attributes["member_path"], "safe/a.txt");
    assert_eq!(sink.artifacts[0].provenance.entry_index, 0);
    assert_eq!(sink.artifacts[1].provenance.entry_index, 1);
    assert_eq!(sink.artifacts[0].attributes["materialized"], true);
}

#[test]
fn skips_zip_symlinks_without_materializing_them() {
    let temp = tempdir().unwrap();
    let archive_path = temp.path().join("links.zip");
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    writer
        .add_symlink(
            "link",
            "../../outside",
            SimpleFileOptions::default().unix_permissions(0o777),
        )
        .unwrap();
    writer
        .start_file("../escape.txt", SimpleFileOptions::default())
        .unwrap();
    writer.write_all(b"must not escape").unwrap();
    writer
        .start_file("ok.txt", SimpleFileOptions::default())
        .unwrap();
    writer.write_all(b"safe").unwrap();
    fs::write(&archive_path, writer.finish().unwrap().into_inner()).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(&archive_path, "links", "/evidence/links.zip"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["member_path"], "ok.txt");
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "UNSAFE_MEMBER_TYPE")
    );
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "UNSAFE_MEMBER_PATH")
    );
}

#[test]
fn stops_recursive_expansion_at_the_configured_depth() {
    let temp = tempdir().unwrap();
    let inner = zip_bytes(&[("deep.txt", b"not recursed")]);
    let outer_path = temp.path().join("outer.zip");
    fs::write(&outer_path, zip_bytes(&[("inner.zip", &inner)])).unwrap();
    let mut config = ParseConfig::default();
    config.max_nesting_depth = 0;
    let mut sink = CollectingSink::default();
    parse_input(
        &input(&outer_path, "depth", "/evidence/outer.zip"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "NESTING_DEPTH_LIMIT")
    );
}

#[test]
fn applies_compression_ratio_and_member_byte_limits_before_expansion() {
    let temp = tempdir().unwrap();
    let archive_path = temp.path().join("bomb.zip");
    fs::write(
        &archive_path,
        zip_bytes(&[("zeros.bin", &vec![0_u8; 2 * 1024 * 1024])]),
    )
    .unwrap();
    let mut config = ParseConfig::default();
    config.compression_ratio_min_bytes = 1;
    config.max_compression_ratio = 10;
    let error = parse_input(
        &input(&archive_path, "bomb", "/evidence/bomb.zip"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::CompressionRatio { .. }));
}

#[test]
fn removes_gzip_output_when_post_stream_ratio_check_fails() {
    let temp = tempdir().unwrap();
    let gzip_path = temp.path().join("bomb.gz");
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&vec![0_u8; 2 * 1024 * 1024]).unwrap();
    fs::write(&gzip_path, encoder.finish().unwrap()).unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let mut config = ParseConfig::default();
    config.output_directory = Some(output.clone());
    config.compression_ratio_min_bytes = 1;
    config.max_compression_ratio = 10;
    let error = parse_input(
        &input(&gzip_path, "gzip-bomb", "/evidence/bomb.gz"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::CompressionRatio { .. }));
    let files = fs::read_dir(&output)
        .unwrap()
        .flat_map(|entry| fs::read_dir(entry.unwrap().path()).unwrap())
        .count();
    assert_eq!(files, 0);
}

#[test]
fn extracts_regular_tar_members_and_rejects_links() {
    let temp = tempdir().unwrap();
    let archive_path = temp.path().join("bundle.tar");
    let file = File::create(&archive_path).unwrap();
    let mut builder = tar::Builder::new(file);
    let mut header = tar::Header::new_gnu();
    header.set_size(5);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "folder/a.txt", Cursor::new(b"alpha"))
        .unwrap();
    let mut link = tar::Header::new_gnu();
    link.set_entry_type(tar::EntryType::Symlink);
    link.set_size(0);
    link.set_mode(0o777);
    link.set_link_name("../../outside").unwrap();
    link.set_cksum();
    builder
        .append_data(&mut link, "folder/link", Cursor::new(Vec::<u8>::new()))
        .unwrap();
    builder.finish().unwrap();

    let mut sink = CollectingSink::default();
    parse_input(
        &input(&archive_path, "tar", "/evidence/bundle.tar"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["member_path"], "folder/a.txt");
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "UNSAFE_MEMBER_TYPE")
    );
}

#[test]
fn decompresses_gzip_and_recurses_into_nested_tar() {
    let temp = tempdir().unwrap();
    let tar_path = temp.path().join("payload.tar");
    let file = File::create(&tar_path).unwrap();
    let mut builder = tar::Builder::new(file);
    let payload = fs::read("tests/fixtures/member.txt").unwrap();
    let mut header = tar::Header::new_gnu();
    header.set_size(payload.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "nested/member.txt", Cursor::new(&payload))
        .unwrap();
    builder.finish().unwrap();
    let tar_bytes = fs::read(&tar_path).unwrap();
    let gzip_path = temp.path().join("payload.tar.gz");
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes).unwrap();
    fs::write(&gzip_path, encoder.finish().unwrap()).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(&gzip_path, "gzip", "/evidence/payload.tar.gz"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.formats.get("gzip"), Some(&1));
    assert_eq!(stats.formats.get("tar"), Some(&1));
    assert!(
        sink.artifacts
            .iter()
            .any(|artifact| artifact.attributes["member_path"] == "nested/member.txt")
    );
}

#[test]
fn ooxml_extracts_embedded_payloads_not_package_markup() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("report.docx");
    let document = fs::read("tests/fixtures/document.xml").unwrap();
    let image = fs::read("tests/fixtures/image1.png").unwrap();
    fs::write(
        &path,
        zip_bytes(&[
            ("word/document.xml", &document),
            ("word/media/image1.png", &image),
        ]),
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(&path, "docx", "/evidence/report.docx"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(
        sink.artifacts[0].attributes["member_path"],
        "word/media/image1.png"
    );
    assert_eq!(sink.artifacts[0].provenance.archive_format, "ooxml");
}

#[test]
fn recursively_extracts_nested_zip_with_container_provenance() {
    let temp = tempdir().unwrap();
    let inner = zip_bytes(&[("secret.txt", b"nested")]);
    let outer_path = temp.path().join("outer.zip");
    fs::write(&outer_path, zip_bytes(&[("inner.zip", &inner)])).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(&outer_path, "nested", "/evidence/outer.zip"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 2);
    let nested = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["member_path"] == "secret.txt")
        .unwrap();
    assert_eq!(nested.provenance.container_depth, 1);
    assert_eq!(
        nested.provenance.container,
        "/evidence/outer.zip!/inner.zip"
    );
}

#[test]
fn rar_and_7z_have_explicit_sandbox_adapter_plans() {
    for format in [ContainerFormat::Rar, ContainerFormat::SevenZip] {
        let plan = adapter_plan(format);
        assert!(!plan.available);
        assert!(plan.implementation.contains("adapter-required"));
        assert!(plan.required_contract.contains("cancellation"));
    }

    let temp = tempdir().unwrap();
    let path = temp.path().join("sample.rar");
    fs::write(&path, b"Rar!\x1a\x07\x00rest").unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(&path, "rar", "/evidence/sample.rar"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert!(sink.artifacts.is_empty());
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "ADAPTER_UNAVAILABLE")
    );
}
