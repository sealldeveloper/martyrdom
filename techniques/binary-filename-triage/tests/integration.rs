use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_binary_filename_triage::{
    CollectingSink, HEADER_READ_BYTES, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParserConfig,
    PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn make_input(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

/// Build a synthetic valid PE32+ (x64) binary with:
/// - TimeDateStamp 1715523785 (2024-05-12T14:23:05Z)
/// - GUI subsystem (2)
/// - Security DataDirectory entry (Authenticode present)
/// - Two sections: `UPX0` (RWX `0xE0000020`) and `.rdata` (`0x40000040`)
/// - Embedded RSDS CodeView PDB record
fn build_pe64_fixture(total_size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; total_size.max(1024)];
    buf[0..2].copy_from_slice(b"MZ");
    let pe_off: usize = 0x80;
    buf[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());

    // PE signature
    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
    buf[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
    buf[coff + 4..coff + 8].copy_from_slice(&1_715_523_785u32.to_le_bytes()); // 2024-05-12T14:23:05Z
    let opt_size: u16 = 240;
    buf[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // executable + LAA

    // Optional Header (PE32+)
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
    buf[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // GUI
    buf[opt + 70..opt + 72].copy_from_slice(&0x8160u16.to_le_bytes()); // DllCharacteristics
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // Security DataDirectory (index 4 at opt + 112 + 4*8)
    let sec_dir = opt + 112 + 32;
    buf[sec_dir..sec_dir + 4].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    buf[sec_dir + 4..sec_dir + 8].copy_from_slice(&0x0000_1200u32.to_le_bytes());

    // Section Table
    let sec_table = opt + (opt_size as usize);
    // Section 0: UPX0 (RWX)
    buf[sec_table..sec_table + 4].copy_from_slice(b"UPX0");
    buf[sec_table + 8..sec_table + 12].copy_from_slice(&0x4000u32.to_le_bytes());
    buf[sec_table + 12..sec_table + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec_table + 16..sec_table + 20].copy_from_slice(&0x0200u32.to_le_bytes());
    buf[sec_table + 20..sec_table + 24].copy_from_slice(&0x0400u32.to_le_bytes());
    buf[sec_table + 36..sec_table + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes());

    // Section 1: .rdata
    let s1 = sec_table + 40;
    buf[s1..s1 + 6].copy_from_slice(b".rdata");
    buf[s1 + 8..s1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[s1 + 12..s1 + 16].copy_from_slice(&0x5000u32.to_le_bytes());
    buf[s1 + 16..s1 + 20].copy_from_slice(&0x0400u32.to_le_bytes());
    buf[s1 + 20..s1 + 24].copy_from_slice(&0x0600u32.to_le_bytes());
    buf[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    // RSDS CodeView PDB entry at offset 0x300
    let rsds = 0x300;
    buf[rsds..rsds + 4].copy_from_slice(b"RSDS");
    buf[rsds + 4..rsds + 20].copy_from_slice(&[
        0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x90, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45,
        0x67,
    ]);
    buf[rsds + 20..rsds + 24].copy_from_slice(&3u32.to_le_bytes());
    let pdb = b"C:\\Users\\builder\\proj\\beacon.pdb\0";
    buf[rsds + 24..rsds + 24 + pdb.len()].copy_from_slice(pdb);

    buf
}

fn build_elf64_fixture() -> Vec<u8> {
    let mut buf = vec![0u8; 256];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // 64-bit
    buf[5] = 1; // little-endian
    buf[6] = 1; // version
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
    buf[24..32].copy_from_slice(&0x1040u64.to_le_bytes()); // e_entry
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    buf[60..62].copy_from_slice(&12u16.to_le_bytes()); // e_shnum = 12

    // Program header 0: PT_GNU_STACK with PF_R | PF_W | PF_X (7)
    buf[64..68].copy_from_slice(&0x6474_e551u32.to_le_bytes());
    buf[68..72].copy_from_slice(&7u32.to_le_bytes());
    buf
}

fn build_macho64_fixture() -> Vec<u8> {
    let mut buf = vec![0u8; 128];
    // MH_CIGAM_64 = CFFAEDFE (little-endian 64-bit Mach-O)
    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
    buf[20..24].copy_from_slice(&32u32.to_le_bytes()); // sizeofcmds = 32

    // Load command 1: LC_UUID (0x1b), size 16
    buf[32..36].copy_from_slice(&0x1bu32.to_le_bytes());
    buf[36..40].copy_from_slice(&16u32.to_le_bytes());
    // Load command 2: LC_CODE_SIGNATURE (0x1d), size 16
    buf[48..52].copy_from_slice(&0x1du32.to_le_bytes());
    buf[52..56].copy_from_slice(&16u32.to_le_bytes());
    buf
}

fn build_macho_fat_fixture() -> Vec<u8> {
    let mut buf = vec![0u8; 256];
    buf[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    buf[4..8].copy_from_slice(&2u32.to_be_bytes()); // 2 slices
    // Slice 0: x86_64 at offset 64
    buf[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    buf[16..20].copy_from_slice(&64u32.to_be_bytes());
    // Slice 1: arm64 at offset 192
    buf[28..32].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    buf[36..40].copy_from_slice(&192u32.to_be_bytes());

    let inner = build_macho64_fixture();
    buf[64..64 + 64].copy_from_slice(&inner[..64]);
    buf
}

#[test]
fn parses_pe64_with_bounded_64kib_read_and_rsds_pdb() {
    let dir = TempDir::new().unwrap();
    // Create a 200 KiB PE file to prove we strictly read only 64 KiB!
    let pe_path = dir.path().join("agent.exe");
    std::fs::write(&pe_path, build_pe64_fixture(200 * 1024)).unwrap();

    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("pe-1", pe_path, r"C:\Users\Alice\Downloads\agent.exe"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.bytes_read, HEADER_READ_BYTES);
    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "file.binary_header");
    assert_eq!(a.attributes["format"], "pe");
    assert_eq!(a.attributes["pe_kind"], "PE32+");
    assert_eq!(a.attributes["machine"], "x64");
    assert_eq!(a.attributes["subsystem"], "GUI");
    assert_eq!(a.timestamp.as_deref(), Some("2024-05-12T14:23:05Z"));
    assert_eq!(a.attributes["has_rwx_section"], true);
    assert_eq!(a.attributes["packed_sections"], json!(["UPX0"]));
    assert_eq!(a.attributes["has_authenticode_table"], true);
    assert_eq!(
        a.attributes["pdb_path"],
        r"C:\Users\builder\proj\beacon.pdb"
    );
    assert_eq!(
        a.attributes["pdb_guid"],
        "12345678-1234-5678-90ab-cdef01234567"
    );
    assert_eq!(a.attributes["pdb_age"], 3);
    assert_eq!(a.attributes["file_size"], 200 * 1024);
    assert_eq!(a.attributes["header_bytes_read"], HEADER_READ_BYTES);
}

#[test]
fn parses_elf64_and_macho_headers_and_ignores_java_class() {
    let dir = TempDir::new().unwrap();
    let cancelled = AtomicBool::new(false);

    // ELF64
    let elf_path = dir.path().join("libhook.so");
    std::fs::write(&elf_path, build_elf64_fixture()).unwrap();
    let mut elf_sink = CollectingSink::default();
    parse_input(
        &make_input("elf-1", elf_path, "/tmp/libhook.so"),
        &ParserConfig::default(),
        &cancelled,
        &mut elf_sink,
    )
    .unwrap();
    assert_eq!(elf_sink.artifacts.len(), 1);
    let e = &elf_sink.artifacts[0];
    assert_eq!(e.attributes["format"], "elf");
    assert_eq!(e.attributes["bits"], 64);
    assert_eq!(e.attributes["endianness"], "little");
    assert_eq!(e.attributes["elf_type"], "DYN");
    assert_eq!(e.attributes["machine"], "x86_64");
    assert_eq!(e.attributes["program_header_count"], 1);
    assert_eq!(e.attributes["has_executable_stack"], true);

    // Mach-O 64-bit arm64 with LC_CODE_SIGNATURE
    let macho_path = dir.path().join("helper.macho");
    std::fs::write(&macho_path, build_macho64_fixture()).unwrap();
    let mut m_sink = CollectingSink::default();
    parse_input(
        &make_input("macho-1", macho_path, "/Users/alice/bin/helper.macho"),
        &ParserConfig::default(),
        &cancelled,
        &mut m_sink,
    )
    .unwrap();
    assert_eq!(m_sink.artifacts.len(), 1);
    let m = &m_sink.artifacts[0];
    assert_eq!(m.attributes["format"], "macho");
    assert_eq!(m.attributes["arch"], "arm64");
    assert_eq!(m.attributes["file_type"], "EXECUTE");
    assert_eq!(m.attributes["load_command_count"], 2);
    assert_eq!(m.attributes["has_code_signature"], true);

    // Mach-O Fat/Universal
    let fat_path = dir.path().join("universal.dylib");
    std::fs::write(&fat_path, build_macho_fat_fixture()).unwrap();
    let mut fat_sink = CollectingSink::default();
    parse_input(
        &make_input("macho-2", fat_path, "/usr/local/lib/universal.dylib"),
        &ParserConfig::default(),
        &cancelled,
        &mut fat_sink,
    )
    .unwrap();
    assert_eq!(fat_sink.artifacts.len(), 1);
    assert_eq!(fat_sink.artifacts[0].attributes["file_type"], "FAT");
    assert_eq!(
        fat_sink.artifacts[0].attributes["architectures"],
        json!(["x86_64", "arm64"])
    );
    assert_eq!(fat_sink.artifacts[0].attributes["has_code_signature"], true);

    // Java .class file (`CAFEBABE` + minor 0 + major 55) must NOT be misclassified as Fat Mach-O.
    let class_path = dir.path().join("Demo.exe");
    std::fs::write(
        &class_path,
        [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x37, 0x00, 0x10],
    )
    .unwrap();
    let mut class_sink = CollectingSink::default();
    parse_input(
        &make_input("java-1", class_path, "/tmp/Demo.exe"),
        &ParserConfig::default(),
        &cancelled,
        &mut class_sink,
    )
    .unwrap();
    assert!(class_sink.artifacts.is_empty());
}

#[test]
fn detects_all_suspicious_filename_anomalies_without_false_positives() {
    let dir = TempDir::new().unwrap();
    let dummy_script = dir.path().join("dummy");
    std::fs::write(&dummy_script, b"echo hello\n").unwrap();
    let cancelled = AtomicBool::new(false);

    // 1. Double extension
    let mut s1 = CollectingSink::default();
    parse_input(
        &make_input(
            "fn-1",
            dummy_script.clone(),
            r"C:\Users\Alice\Downloads\invoice.pdf.exe",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut s1,
    )
    .unwrap();
    assert_eq!(s1.artifacts.len(), 1);
    assert_eq!(s1.artifacts[0].artifact_type, "analysis.suspicious_filename");
    assert_eq!(s1.artifacts[0].attributes["reason"], "double_extension");

    // 2. Unicode RLO (U+202E) spoofing
    let mut s2 = CollectingSink::default();
    parse_input(
        &make_input(
            "fn-2",
            dummy_script.clone(),
            "/Users/alice/Downloads/report_\u{202E}fdp.exe",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut s2,
    )
    .unwrap();
    assert!(s2
        .artifacts
        .iter()
        .any(|a| a.attributes["reason"] == "unicode_bidi_spoofing"));

    // 3. Trailing spaces / dots before extension (+ double extension!)
    let mut s3 = CollectingSink::default();
    parse_input(
        &make_input(
            "fn-3",
            dummy_script.clone(),
            r"C:\Users\Bob\Desktop\salary.xlsx   .scr",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut s3,
    )
    .unwrap();
    let reasons3: Vec<&str> = s3
        .artifacts
        .iter()
        .map(|a| a.attributes["reason"].as_str().unwrap())
        .collect();
    assert!(reasons3.contains(&"trailing_whitespace_spoofing"));
    assert!(reasons3.contains(&"double_extension"));

    // 4. Masqueraded Windows system binary outside System32/SysWOW64/WinSxS
    let mut s4 = CollectingSink::default();
    parse_input(
        &make_input(
            "fn-4",
            dummy_script.clone(),
            r"C:\Users\Public\svchost.exe",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut s4,
    )
    .unwrap();
    assert_eq!(s4.artifacts.len(), 1);
    assert_eq!(s4.artifacts[0].attributes["reason"], "system_binary_masquerade");

    // 5. Legitimate Windows system binary locations must NOT trigger system_binary_masquerade
    for legit in [
        r"C:\Windows\System32\svchost.exe",
        r"C:\Windows\SysWOW64\svchost.exe",
        r"C:\Windows\WinSxS\amd64_microsoft-windows-services_1234\svchost.exe",
        r"C:\Windows\explorer.exe",
    ] {
        let mut s_ok = CollectingSink::default();
        parse_input(
            &make_input("fn-ok", dummy_script.clone(), legit),
            &ParserConfig::default(),
            &cancelled,
            &mut s_ok,
        )
        .unwrap();
        assert!(
            s_ok.artifacts.is_empty(),
            "unexpected alert for legitimate path {legit}"
        );
    }
}

#[test]
fn emits_both_header_and_masquerade_over_protocol_stdio() {
    let dir = TempDir::new().unwrap();
    let pe_path = dir.path().join("lsass.exe");
    std::fs::write(&pe_path, build_pe64_fixture(4096)).unwrap();

    // Cancellation check
    let cancelled = AtomicBool::new(true);
    let err = parse_input(
        &make_input("c-1", pe_path.clone(), r"C:\Temp\lsass.exe"),
        &ParserConfig::default(),
        &cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    // Stdio protocol check
    let bin = env!("CARGO_BIN_EXE_martyrdom-binary-filename-triage");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "in-1",
                "staged_path": pe_path,
                "metadata": {"source_path": r"C:\Temp\lsass.exe"}
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["plugin_version"], PLUGIN_VERSION);
    let arts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(arts.len(), 2);
    assert_eq!(arts[0]["artifact"]["type"], "file.binary_header");
    assert_eq!(arts[1]["artifact"]["type"], "analysis.suspicious_filename");
    assert_eq!(arts[1]["artifact"]["attributes"]["reason"], "system_binary_masquerade");
    assert_eq!(arts[0]["artifact"]["provenance"]["parser"], PLUGIN_ID);
    assert_eq!(frames.last().unwrap()["type"], "complete");
}
