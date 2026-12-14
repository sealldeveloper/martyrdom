use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

fn run(inputs: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-memory-overview"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    writeln!(
        pipe,
        "{}",
        json!({"type":"start","run_id":"test","protocol":"martyrdom.plugin/v1"})
    )
    .unwrap();
    for input in inputs {
        writeln!(pipe, "{input}").unwrap();
    }
    writeln!(pipe, "{}", json!({"type":"finish"})).unwrap();
    drop(pipe);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success() && out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("PRIVATE"));
    let frames: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    frames
}

fn inspect(bytes: &[u8]) -> Value {
    named("PRIVATE", bytes)
}

fn named(name: &str, bytes: &[u8]) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    fs::write(&path, bytes).unwrap();
    let frames = run(&[
        json!({"type":"input","input_id":"1","staged_path":path,"metadata":{"source_kind":"memory-dump","label":"PRIVATE"}}),
    ]);
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[1]["artifact"]["type"], "memory.overview");
    assert_eq!(frames[2]["stats"]["artifacts"], 1);
    frames[1]["artifact"]["attributes"].clone()
}

#[test]
fn raw_bounded_and_partial() {
    let mut bytes = vec![0; 4096 * 513];
    bytes.extend_from_slice(b"PRIVATE");
    let a = inspect(&bytes);
    assert_eq!(a["format"], "raw");
    assert_eq!(a["sampled_pages"], 256);
    assert_eq!(a["sampled_bytes"], 255 * 4096 + 7);
    assert_eq!(a["zero_pages"], 255);
    assert_eq!(a["nonzero_pages"], 1);
    assert_eq!(a["sample_map"], "0".repeat(255) + "1");
    assert_eq!(inspect(&[])["sample_map"], "");
    let mut mixed = vec![0; 3 * 4096 + 1];
    mixed[17] = 1;
    mixed[12287] = 1;
    assert_eq!(inspect(&mixed)["sample_map"], "1010");
}

#[test]
fn windows_headers() {
    for (signature, offset, machine, arch) in [
        (b"PAGEDUMP", 32, 0x14cu32, "x86"),
        (b"PAGEDU64", 48, 0x8664, "x86_64"),
    ] {
        let mut h = [0; 64];
        h[..8].copy_from_slice(signature);
        h[offset..offset + 4].copy_from_slice(&machine.to_le_bytes());
        h[offset + 4] = 8;
        h[offset + 8] = 10;
        let a = inspect(&h);
        assert_eq!(a["architecture"], arch);
        assert_eq!(a["processor_count"], 8);
        assert_eq!(a["bugcheck_code"], 10);
    }
}

#[test]
fn minidump_bounds() {
    let mut h = [0; 100];
    h[..4].copy_from_slice(b"MDMP");
    for (i, v) in [
        (8, 1),
        (12, 32),
        (32, 7),
        (36, 56),
        (40, 44),
        (44, 9),
        (52, 10),
        (64, 2),
    ] {
        h[i] = v;
    }
    h[4..6].copy_from_slice(&0xa793u16.to_le_bytes());
    h[20] = 42;
    h[24] = 2;
    let a = inspect(&h);
    assert_eq!(a["container_version"], 0xa793);
    assert_eq!(a["timestamp_unix"], 42);
    assert_eq!(a["full_memory_flag"], true);
    assert_eq!(a["directory_in_bounds"], true);
    assert_eq!(a["architecture"], "x86_64");
    assert_eq!(a["platform"], "windows");
    assert_eq!(a["version_major"], 10);
    h[40..44].fill(255);
    assert_eq!(inspect(&h)["architecture"], "unknown");
    h[8..12].fill(255);
    assert_eq!(inspect(&h)["platform"], "unknown");
    assert_eq!(inspect(&h)["directory_in_bounds"], false);
}

#[test]
fn big_endian_elf() {
    let mut h = [0; 64];
    h[..8].copy_from_slice(b"\x7fELF\x02\x02\x01\x03");
    h[17] = 4;
    h[19] = 21;
    h[57] = 7;
    let a = inspect(&h);
    assert_eq!(a["program_header_count"], 7);
    assert_eq!(a["elf_type"], 4);
    assert_eq!(a["elf_machine"], 21);
    assert_eq!(a["format"], "elf-core");
    assert_eq!(a["platform"], "linux");
    assert_eq!(a["architecture"], "ppc64");
}

#[test]
fn container_signatures() {
    let examples: &[(&[u8], &str)] = &[
        (b"EMiL\x01\0\0\0", "lime"),
        (b"LiME\0\0\0\x01", "lime"),
        (b"\xd3\xbe\xd2\xbe", "vmware-state"),
        (b"\x7fVirtualBox SavedState V2.0\n", "virtualbox-state"),
        (b"KDUMP   ", "vmcore"),
        (b"DISKDUMP", "vmcore"),
        (b"EVF\x09\r\n\xff\0", "ewf"),
        (b"EVF2\r\n\x81\0", "ewf"),
    ];
    for &(header, expected) in examples {
        let a = named("PRIVATE.raw", header);
        assert_eq!(a["format"], expected);
        assert_eq!(a["format_basis"], "signature");
        assert_eq!(a["format_hint"], "raw");
    }
}

#[test]
fn names_do_not_change_identification() {
    for (name, hint) in [
        ("PRIVATE.VMEM", "vmware-memory"),
        ("vmcore", "vmcore"),
        ("PRIVATE.LiMe", "lime"),
        ("PRIVATE.E01", "ewf"),
        ("PRIVATE.sav", "virtualbox-state"),
    ] {
        let a = named(name, b"PRIVATE");
        assert_eq!(a["format"], "raw");
        assert_eq!(a["format_basis"], "fallback");
        assert_eq!(a["format_hint"], hint);
        assert_eq!(a["platform"], "unknown");
    }
}

#[test]
fn aff4_requires_zip_comment_marker() {
    let mut zip = b"PK\x03\x04".to_vec();
    zip.resize(2048, 0);
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&[0; 16]);
    zip.extend_from_slice(b"\x0e\0aff4://PRIVATE");
    assert_eq!(inspect(&zip)["format"], "aff4");
    zip.pop();
    let a = named("PRIVATE.aff4", &zip);
    assert_eq!(a["format"], "zip");
    assert_eq!(a["format_hint"], "aff4");
}

#[test]
fn sanitized_errors_and_cancellation() {
    let input = json!({"type":"input","input_id":"x","staged_path":"PRIVATE/missing"});
    let frames = run(&[input.clone()]);
    assert_eq!(frames[1]["code"], "INPUT_ERROR");
    assert_eq!(frames[2]["type"], "complete");
    let frames = run(&[json!({"type":"cancel"}), input]);
    assert_eq!(frames[2]["stats"]["cancelled"], true);
}
