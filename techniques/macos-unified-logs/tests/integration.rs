use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_macos_unified_logs::{
    BV4_END_MAGIC, BV4_RAW_MAGIC, BV41_MAGIC, CHUNK_CATALOG, CHUNK_CHUNKSET, CHUNK_FIREHOSE,
    CHUNK_HEADER, CHUNK_OVERSIZE, CHUNK_SIMPLEDUMP, CollectingSink, HEADER_SUBCHUNK_GENERATION,
    HEADER_SUBCHUNK_SYSTEM_INFO, HEADER_SUBCHUNK_TIMEZONE, InputMessage, ParseConfig, PluginError,
    TIMESYNC_BOOT_SIG, TIMESYNC_SYNC_SIG, UUIDTEXT_SIGNATURE, encode_bv41_chunkset,
    format_uuid_bytes, parse_input, parse_tracev3_bytes,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

fn align8_push(buf: &mut Vec<u8>) {
    let rem = buf.len() % 8;
    if rem != 0 {
        buf.extend(std::iter::repeat_n(0u8, 8 - rem));
    }
}

fn wrap_chunk(tag: u32, subtag: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len() + 8);
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&subtag.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    align8_push(&mut out);
    out
}

fn build_header_chunk(
    numer: u32,
    denom: u32,
    continuous_time: u64,
    wall_secs: i64,
    wall_usecs: u32,
    boot_uuid: [u8; 16],
    os_build: &str,
    hw_model: &str,
    tz_path: &str,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&numer.to_le_bytes());
    payload.extend_from_slice(&denom.to_le_bytes());
    payload.extend_from_slice(&continuous_time.to_le_bytes());
    payload.extend_from_slice(&wall_secs.to_le_bytes());
    payload.extend_from_slice(&wall_usecs.to_le_bytes());
    payload.extend_from_slice(&0i32.to_le_bytes()); // tz offset
    payload.extend_from_slice(&0i32.to_le_bytes()); // dst
    payload.extend_from_slice(&0u32.to_le_bytes()); // flags

    // 0x6101 system info subchunk
    let mut sys = vec![0u8; 0x38];
    let build_bytes = os_build.as_bytes();
    sys[0x08..0x08 + build_bytes.len().min(15)]
        .copy_from_slice(&build_bytes[..build_bytes.len().min(15)]);
    let hw_bytes = hw_model.as_bytes();
    sys[0x18..0x18 + hw_bytes.len().min(31)]
        .copy_from_slice(&hw_bytes[..hw_bytes.len().min(31)]);
    payload.extend_from_slice(&HEADER_SUBCHUNK_SYSTEM_INFO.to_le_bytes());
    payload.extend_from_slice(&(sys.len() as u32).to_le_bytes());
    payload.extend_from_slice(&sys);
    align8_push(&mut payload);

    // 0x6102 generation / boot UUID subchunk
    let mut generation = vec![0u8; 24];
    generation[0..16].copy_from_slice(&boot_uuid);
    payload.extend_from_slice(&HEADER_SUBCHUNK_GENERATION.to_le_bytes());
    payload.extend_from_slice(&(generation.len() as u32).to_le_bytes());
    payload.extend_from_slice(&generation);
    align8_push(&mut payload);

    // 0x6103 timezone subchunk
    let mut tz = vec![0u8; 0x30];
    let tz_bytes = tz_path.as_bytes();
    tz[..tz_bytes.len().min(0x2F)].copy_from_slice(&tz_bytes[..tz_bytes.len().min(0x2F)]);
    payload.extend_from_slice(&HEADER_SUBCHUNK_TIMEZONE.to_le_bytes());
    payload.extend_from_slice(&(tz.len() as u32).to_le_bytes());
    payload.extend_from_slice(&tz);
    align8_push(&mut payload);

    wrap_chunk(CHUNK_HEADER, 0x0000_0011, &payload)
}

struct ProcSpec<'a> {
    proc_id_first: u64,
    pid: u32,
    euid: u32,
    main_uuid_idx: u16,
    dsc_uuid_idx: u16,
    subsystems: &'a [(u16, &'a str, &'a str)],
}

fn build_catalog_chunk(uuids: &[[u8; 16]], procs: &[ProcSpec<'_>]) -> Vec<u8> {
    let mut string_table = Vec::new();
    let mut proc_sub_offsets: Vec<Vec<(u16, u16, u16)>> = Vec::new();

    for proc in procs {
        let mut entries = Vec::new();
        for &(id, sub, cat) in proc.subsystems {
            let sub_off = string_table.len() as u16;
            string_table.extend_from_slice(sub.as_bytes());
            string_table.push(0);
            let cat_off = string_table.len() as u16;
            string_table.extend_from_slice(cat.as_bytes());
            string_table.push(0);
            entries.push((id, sub_off, cat_off));
        }
        proc_sub_offsets.push(entries);
    }
    align8_push(&mut string_table);

    let subsystem_strings_offset = (uuids.len() * 16) as u16;
    let proc_infos_offset = subsystem_strings_offset + (string_table.len() as u16);

    let mut payload = Vec::new();
    payload.extend_from_slice(&subsystem_strings_offset.to_le_bytes());
    payload.extend_from_slice(&proc_infos_offset.to_le_bytes());
    payload.extend_from_slice(&(procs.len() as u16).to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes()); // chunk_meta_offset
    payload.extend_from_slice(&0u16.to_le_bytes()); // number_of_subchunks
    payload.extend_from_slice(&[0u8; 6]); // reserved
    payload.extend_from_slice(&1_000_000u64.to_le_bytes()); // earliest_firehose_ts

    for u in uuids {
        payload.extend_from_slice(u);
    }
    payload.extend_from_slice(&string_table);

    for (idx, proc) in procs.iter().enumerate() {
        let mut p = Vec::new();
        p.extend_from_slice(&(idx as u16).to_le_bytes()); // index
        p.extend_from_slice(&0u16.to_le_bytes()); // flags
        p.extend_from_slice(&proc.main_uuid_idx.to_le_bytes());
        p.extend_from_slice(&proc.dsc_uuid_idx.to_le_bytes());
        p.extend_from_slice(&proc.proc_id_first.to_le_bytes());
        p.extend_from_slice(&proc.pid.to_le_bytes());
        p.extend_from_slice(&proc.euid.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes()); // unknown
        p.extend_from_slice(&0u32.to_le_bytes()); // extra uuids count
        let subs = &proc_sub_offsets[idx];
        p.extend_from_slice(&(subs.len() as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes()); // unknown
        for &(id, sub_off, cat_off) in subs {
            p.extend_from_slice(&id.to_le_bytes());
            p.extend_from_slice(&sub_off.to_le_bytes());
            p.extend_from_slice(&cat_off.to_le_bytes());
        }
        align8_push(&mut p);
        payload.extend_from_slice(&p);
    }

    wrap_chunk(CHUNK_CATALOG, 0x0000_0011, &payload)
}

fn build_firehose_tracepoint(
    namespace: u8,
    log_type: u8,
    flags: u16,
    fmt_loc: u32,
    thread_id: u64,
    ts_delta: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + body.len() + 8);
    out.push(namespace);
    out.push(log_type);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&fmt_loc.to_le_bytes());
    out.extend_from_slice(&thread_id.to_le_bytes());
    let delta_bytes = ts_delta.to_le_bytes();
    out.extend_from_slice(&delta_bytes[..6]);
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    align8_push(&mut out);
    out
}

fn build_item_buffer(hdr_flags: u8, items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(hdr_flags);
    out.push(items.len() as u8);
    for &(item_type, data) in items {
        out.push(item_type);
        out.push(data.len() as u8);
        out.extend_from_slice(data);
    }
    out
}

fn build_firehose_chunk(
    proc_id_first: u64,
    pid: u32,
    base_continuous_time: u64,
    public_data: &[u8],
    private_data: &[u8],
) -> Vec<u8> {
    let priv_voff: u16 = if private_data.is_empty() {
        0x1000
    } else {
        (0x1000usize - private_data.len()) as u16
    };
    let mut payload = Vec::with_capacity(0x20 + public_data.len() + private_data.len());
    payload.extend_from_slice(&proc_id_first.to_le_bytes());
    payload.extend_from_slice(&pid.to_le_bytes());
    payload.push(0); // ttl
    payload.push(0); // collapsed
    payload.extend_from_slice(&(public_data.len() as u16).to_le_bytes());
    payload.extend_from_slice(&priv_voff.to_le_bytes());
    payload.push(0); // stream_type
    payload.push(0); // flags
    payload.extend_from_slice(&0u32.to_le_bytes()); // unknown
    payload.extend_from_slice(&base_continuous_time.to_le_bytes());
    payload.extend_from_slice(public_data);
    payload.extend_from_slice(private_data);

    wrap_chunk(CHUNK_FIREHOSE, 0x0000_0011, &payload)
}

fn build_oversize_chunk(
    proc_id_first: u64,
    pid: u32,
    continuous_time: u64,
    data_ref: u32,
    public_data: &[u8],
    private_data: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(0x20 + public_data.len() + private_data.len());
    payload.extend_from_slice(&proc_id_first.to_le_bytes());
    payload.extend_from_slice(&pid.to_le_bytes());
    payload.extend_from_slice(&[0u8; 4]); // ttl + reserved
    payload.extend_from_slice(&continuous_time.to_le_bytes());
    payload.extend_from_slice(&data_ref.to_le_bytes());
    payload.extend_from_slice(&(public_data.len() as u16).to_le_bytes());
    payload.extend_from_slice(&(private_data.len() as u16).to_le_bytes());
    payload.extend_from_slice(public_data);
    payload.extend_from_slice(private_data);

    wrap_chunk(CHUNK_OVERSIZE, 0x0000_0011, &payload)
}

fn build_simpledump_chunk(
    proc_id_first: u64,
    pid: u32,
    log_type: u8,
    continuous_time: u64,
    thread_id: u64,
    sender_uuid: [u8; 16],
    subsystem: &str,
    message: &str,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&proc_id_first.to_le_bytes());
    payload.extend_from_slice(&pid.to_le_bytes());
    payload.push(0); // ttl
    payload.push(log_type);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&continuous_time.to_le_bytes());
    payload.extend_from_slice(&thread_id.to_le_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes()); // offset
    payload.extend_from_slice(&sender_uuid);
    payload.extend_from_slice(&[0u8; 16]); // dsc_uuid
    let sub_bytes = format!("{subsystem}\0");
    let msg_bytes = format!("{message}\0");
    payload.extend_from_slice(&(sub_bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(&(msg_bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(sub_bytes.as_bytes());
    payload.extend_from_slice(msg_bytes.as_bytes());

    wrap_chunk(CHUNK_SIMPLEDUMP, 0x0000_0011, &payload)
}

fn build_uuidtext_file(range_start: u32, strings: &[&str], image_path: &str) -> (Vec<u8>, Vec<u32>) {
    let mut entry_data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(range_start + entry_data.len() as u32);
        entry_data.extend_from_slice(s.as_bytes());
        entry_data.push(0);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&UUIDTEXT_SIGNATURE.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // 1 entry
    out.extend_from_slice(&range_start.to_le_bytes());
    out.extend_from_slice(&(entry_data.len() as u32).to_le_bytes());
    out.extend_from_slice(&entry_data);
    out.extend_from_slice(image_path.as_bytes());
    out.push(0);
    (out, offsets)
}

fn build_timesync_file(
    boot_uuid: [u8; 16],
    numer: u32,
    denom: u32,
    boot_wall_nanos: i64,
    sync_points: &[(u64, i64)],
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut boot = vec![0u8; 0x30];
    boot[0..2].copy_from_slice(&TIMESYNC_BOOT_SIG.to_le_bytes());
    boot[2..4].copy_from_slice(&0x30u16.to_le_bytes());
    boot[0x08..0x18].copy_from_slice(&boot_uuid);
    boot[0x18..0x1C].copy_from_slice(&numer.to_le_bytes());
    boot[0x1C..0x20].copy_from_slice(&denom.to_le_bytes());
    boot[0x20..0x28].copy_from_slice(&boot_wall_nanos.to_le_bytes());
    out.extend_from_slice(&boot);

    for &(ct, wall_ns) in sync_points {
        let mut sync = vec![0u8; 0x28];
        sync[0..2].copy_from_slice(&TIMESYNC_SYNC_SIG.to_le_bytes());
        sync[2..4].copy_from_slice(&0x28u16.to_le_bytes());
        sync[0x08..0x10].copy_from_slice(&ct.to_le_bytes());
        sync[0x10..0x18].copy_from_slice(&wall_ns.to_le_bytes());
        out.extend_from_slice(&sync);
    }
    out
}

fn run_worker(lines: &[Value]) -> Vec<Value> {
    let binary = env!("CARGO_BIN_EXE_martyrdom-macos-unified-logs");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn worker binary");

    {
        let stdin = child.stdin.as_mut().expect("worker stdin");
        for line in lines {
            writeln!(stdin, "{}", serde_json::to_string(line).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().expect("wait for worker");
    assert!(
        output.status.success(),
        "worker exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8(output.stdout)
        .expect("UTF-8 stdout")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSONL frame"))
        .collect()
}

#[test]
fn parses_full_tracev3_with_lz4_chunkset_oversize_timesync_and_uuidtext() {
    let tmp = tempfile::tempdir().unwrap();
    let persist_dir = tmp.path().join("var/db/diagnostics/Persist");
    let timesync_dir = tmp.path().join("var/db/diagnostics/timesync");
    let uuidtext_dir = tmp.path().join("var/db/uuidtext");
    fs::create_dir_all(&persist_dir).unwrap();
    fs::create_dir_all(&timesync_dir).unwrap();

    let boot_uuid = [
        0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x12,
        0x34,
    ];
    let sshd_uuid = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
        0x0C,
    ];

    // Write uuidtext companion at ../../uuidtext/DE/ADBEEF...
    let (uuidtext_bytes, fmt_offsets) = build_uuidtext_file(
        0x2000,
        &[
            "SSH login accepted for %{public}s (uid=%d, secret=%{private}s)",
            "Oversize audit record: %{public}@",
            "Signpost render %{public}s",
        ],
        "/usr/libexec/sshd",
    );
    let uuid_hex = hex::encode_upper(sshd_uuid);
    let bucket_dir = uuidtext_dir.join(&uuid_hex[0..2]);
    fs::create_dir_all(&bucket_dir).unwrap();
    fs::write(bucket_dir.join(&uuid_hex[2..32]), &uuidtext_bytes).unwrap();

    // Write timesync companion with Apple Silicon 125/3 timebase (24 MHz -> 24_000_000 ticks/sec)
    // Header claims 2024-06-15T10:00:00Z (1718445600), timesync sync point at ct=24_000_000 adjusts wall to 1718445610 (+10s)
    let ts_bytes = build_timesync_file(
        boot_uuid,
        125,
        3,
        1_718_445_600i64 * 1_000_000_000,
        &[(24_000_000, 1_718_445_610i64 * 1_000_000_000)],
    );
    fs::write(timesync_dir.join("0000000000000001.timesync"), &ts_bytes).unwrap();

    // Build .tracev3 file
    let mut trace = Vec::new();
    trace.extend_from_slice(&build_header_chunk(
        125,
        3,
        0,
        1_718_445_600,
        0,
        boot_uuid,
        "23F79",
        "MacBookPro18,3",
        "UTC",
    ));
    trace.extend_from_slice(&build_catalog_chunk(
        &[sshd_uuid],
        &[ProcSpec {
            proc_id_first: 9001,
            pid: 4242,
            euid: 0,
            main_uuid_idx: 0,
            dsc_uuid_idx: u16::MAX,
            subsystems: &[(7, "com.apple.openssh", "auth")],
        }],
    ));

    // 1. Uncompressed FirehoseChunk with log tracepoint (private buffer ref + public string + scalar)
    let priv_secret = b"hunter2\0";
    let priv_voff = (0x1000usize - priv_secret.len()) as u16;
    let mut tp1_body = Vec::new();
    tp1_body.extend_from_slice(&0xCAFE_BABEu64.to_le_bytes()); // current_aid (0x0001)
    tp1_body.extend_from_slice(&priv_voff.to_le_bytes()); // private_data_offset (0x0100)
    tp1_body.extend_from_slice(&(priv_secret.len() as u16).to_le_bytes()); // private_data_size
    tp1_body.extend_from_slice(&7u16.to_le_bytes()); // subsystem_id (0x0200)
    let mut priv_ref = Vec::new();
    priv_ref.extend_from_slice(&0u16.to_le_bytes()); // offset 0 in tracepoint's private subslice
    priv_ref.extend_from_slice(&(priv_secret.len() as u16).to_le_bytes());
    let uid_bytes = 501i32.to_le_bytes();
    tp1_body.extend_from_slice(&build_item_buffer(
        0x03, // has_private | has_non_scalar
        &[
            (0x22, b"alice\0"),
            (0x00, &uid_bytes),
            (0x21, &priv_ref), // private string reference
        ],
    ));
    let tp1 = build_firehose_tracepoint(
        0x04, // log
        0x01, // info
        0x0001 | 0x0002 | 0x0100 | 0x0200,
        fmt_offsets[0],
        0x1001,
        24_000_000, // base 24M + delta 24M = 48M -> 1s after sync point -> 1718445611Z
        &tp1_body,
    );
    trace.extend_from_slice(&build_firehose_chunk(9001, 4242, 24_000_000, &tp1, priv_secret));

    // 2. LZ4 bv41-compressed 0x600d ChunkSet containing Firehose (referencing oversize) + OversizeChunk AFTER it + SimpleDump
    let mut inner_chunks = Vec::new();

    // Firehose tracepoint referencing oversize data_ref = 0x0042 (appears BEFORE the OversizeChunk!)
    let mut tp2_body = Vec::new();
    tp2_body.extend_from_slice(&7u16.to_le_bytes()); // subsystem_id (0x0200)
    tp2_body.extend_from_slice(&0x0042u16.to_le_bytes()); // oversize_ref (0x0800)
    let tp2 = build_firehose_tracepoint(
        0x04, // log
        0x10, // error
        0x0002 | 0x0200 | 0x0800,
        fmt_offsets[1],
        0x1002,
        48_000_000, // base 24M + 48M = 72M -> 2s after sync -> 1718445612Z
        &tp2_body,
    );

    // Signpost tracepoint inside the same Firehose chunk
    let mut tp3_body = Vec::new();
    tp3_body.extend_from_slice(&7u16.to_le_bytes()); // subsystem_id (0x0200)
    tp3_body.extend_from_slice(&999u64.to_le_bytes()); // signpost_id
    tp3_body.extend_from_slice(&build_item_buffer(0x02, &[(0x22, b"frame-42\0")]));
    let tp3 = build_firehose_tracepoint(
        0x06, // signpost
        0x01,
        0x0002 | 0x0200,
        fmt_offsets[2],
        0x1003,
        72_000_000,
        &tp3_body,
    );

    let mut fh2_public = Vec::new();
    fh2_public.extend_from_slice(&tp2);
    fh2_public.extend_from_slice(&tp3);
    inner_chunks.extend_from_slice(&build_firehose_chunk(9001, 4242, 24_000_000, &fh2_public, &[]));

    // OversizeChunk (0x600b) appearing AFTER FirehoseChunk in the same ChunkSet
    let long_payload = format!("expanded-oversize-payload-{}", "X".repeat(120));
    let mut ov_str = long_payload.as_bytes().to_vec();
    ov_str.push(0);
    let ov_public = build_item_buffer(0x02, &[(0x42, &ov_str)]);
    inner_chunks.extend_from_slice(&build_oversize_chunk(
        9001,
        4242,
        72_000_000,
        0x0042,
        &ov_public,
        &[],
    ));

    // SimpleDump (0x6003) inside ChunkSet
    inner_chunks.extend_from_slice(&build_simpledump_chunk(
        9001,
        4242,
        0x11, // fault
        96_000_000,
        0x1004,
        sshd_uuid,
        "com.apple.kernel",
        "panic watchdog reset",
    ));

    let bv41 = encode_bv41_chunkset(&inner_chunks);
    trace.extend_from_slice(&wrap_chunk(CHUNK_CHUNKSET, 0x0000_0011, &bv41));

    let trace_path = persist_dir.join("0000000000000001.tracev3");
    fs::write(&trace_path, &trace).unwrap();
    let expected_sha256 = hex::encode(Sha256::digest(&trace));

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!("/private/var/db/diagnostics/Persist/0000000000000001.tracev3"),
    );

    let input = InputMessage {
        input_id: "trace-1".into(),
        object_id: None,
        staged_path: trace_path,
        companions: Vec::new(),
        metadata,
    };

    let mut sink = CollectingSink::default();
    let cancelled = AtomicBool::new(false);
    let stats = parse_input(&input, &ParseConfig::default(), &cancelled, &mut sink).unwrap();

    assert_eq!(stats.artifacts, 4);
    assert_eq!(stats.warnings, 0);
    assert_eq!(stats.timesync_files_loaded, 1);
    assert_eq!(stats.uuidtext_files_loaded, 1);
    assert!(!stats.truncated);
    assert!(!stats.cancelled);

    // Verify Artifact 0: Uncompressed Firehose log with uuidtext + timesync + private string
    let a0 = &sink.artifacts[0];
    assert_eq!(a0.artifact_type, "macos.unified_log");
    assert_eq!(a0.category, "system");
    assert_eq!(a0.sensitivity, "private");
    assert_eq!(a0.timestamp.as_deref(), Some("2024-06-15T10:00:11Z"));
    assert_eq!(a0.attributes["timestamp"], json!("2024-06-15T10:00:11Z"));
    assert_eq!(a0.attributes["continuous_time"], json!(48_000_000));
    assert_eq!(
        a0.attributes["boot_uuid"],
        json!(format_uuid_bytes(&boot_uuid))
    );
    assert_eq!(a0.attributes["process_id"], json!(4242));
    assert_eq!(a0.attributes["thread_id"], json!(0x1001));
    assert_eq!(a0.attributes["euid"], json!(0));
    assert_eq!(a0.attributes["process_image_path"], json!("/usr/libexec/sshd"));
    assert_eq!(a0.attributes["subsystem"], json!("com.apple.openssh"));
    assert_eq!(a0.attributes["category"], json!("auth"));
    assert_eq!(a0.attributes["event_type"], json!("log"));
    assert_eq!(a0.attributes["log_level"], json!("info"));
    assert_eq!(
        a0.attributes["format_string"],
        json!("SSH login accepted for %{public}s (uid=%d, secret=%{private}s)")
    );
    assert_eq!(
        a0.attributes["message"],
        json!("SSH login accepted for alice (uid=501, secret=hunter2)")
    );
    assert_eq!(
        a0.attributes["sender_uuid"],
        json!(format_uuid_bytes(&sshd_uuid))
    );
    assert_eq!(a0.attributes["chunk_tag"], json!("0x00006004"));
    assert_eq!(a0.attributes["has_private_data"], json!(true));
    assert_eq!(a0.attributes["timesync_resolved"], json!(true));
    assert_eq!(a0.provenance.sha256, expected_sha256);
    assert_eq!(a0.provenance.parser, "org.martyrdom.macos.unified-logs");
    assert_eq!(a0.provenance.input_id, "trace-1");

    // Verify Artifact 1: LZ4 ChunkSet Firehose log correlated with OversizeChunk
    let a1 = &sink.artifacts[1];
    assert_eq!(a1.attributes["log_level"], json!("error"));
    assert_eq!(a1.attributes["oversize_correlated"], json!(true));
    assert_eq!(
        a1.attributes["message"],
        json!(format!("Oversize audit record: {long_payload}"))
    );
    assert_eq!(a1.timestamp.as_deref(), Some("2024-06-15T10:00:12Z"));

    // Verify Artifact 2: Signpost inside LZ4 ChunkSet
    let a2 = &sink.artifacts[2];
    assert_eq!(a2.attributes["event_type"], json!("signpost"));
    assert_eq!(a2.attributes["log_level"], json!("signpost"));
    assert_eq!(a2.attributes["message"], json!("Signpost render frame-42"));

    // Verify Artifact 3: SimpleDump inside LZ4 ChunkSet
    let a3 = &sink.artifacts[3];
    assert_eq!(a3.attributes["event_type"], json!("simple_dump"));
    assert_eq!(a3.attributes["log_level"], json!("fault"));
    assert_eq!(a3.attributes["chunk_tag"], json!("0x00006003"));
    assert_eq!(a3.attributes["subsystem"], json!("com.apple.kernel"));
    assert_eq!(a3.attributes["message"], json!("panic watchdog reset"));
}

#[test]
fn degrades_gracefully_without_uuidtext_or_timesync_companions() {
    let boot_uuid = [0x22u8; 16];
    let sender_uuid = [0x33u8; 16];

    let mut trace = Vec::new();
    // x86_64 1/1 timebase (1 tick = 1 ns); Header wall = 2024-01-01T00:00:00Z (1704067200) at ct = 1_000_000_000
    trace.extend_from_slice(&build_header_chunk(
        1,
        1,
        1_000_000_000,
        1_704_067_200,
        500_000,
        boot_uuid,
        "23A344",
        "MacPro7,1",
        "UTC",
    ));
    trace.extend_from_slice(&build_catalog_chunk(
        &[sender_uuid],
        &[ProcSpec {
            proc_id_first: 500,
            pid: 123,
            euid: 501,
            main_uuid_idx: 0,
            dsc_uuid_idx: u16::MAX,
            subsystems: &[(1, "com.example.app", "net")],
        }],
    ));

    let mut tp_body = Vec::new();
    tp_body.extend_from_slice(&1u16.to_le_bytes()); // subsystem_id
    tp_body.extend_from_slice(&build_item_buffer(
        0x02,
        &[(0x22, b"connected\0"), (0x00, &443u32.to_le_bytes())],
    ));
    let tp = build_firehose_tracepoint(
        0x04,
        0x00, // default
        0x0002 | 0x0200,
        0x4000,
        0x88,
        500_000_000, // base 1_000_000_000 + 500_000_000 = 1_500_000_000 (+0.5s -> .500 + .500 = +1s)
        &tp_body,
    );
    trace.extend_from_slice(&build_firehose_chunk(500, 123, 1_000_000_000, &tp, &[]));

    let mut sink = CollectingSink::default();
    let cancelled = AtomicBool::new(false);
    let stats = parse_tracev3_bytes(
        &trace,
        "/tmp/standalone.tracev3",
        "standalone-1",
        &ParseConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.timesync_files_loaded, 0);
    assert_eq!(stats.uuidtext_files_loaded, 0);
    let a = &sink.artifacts[0];
    assert_eq!(a.timestamp.as_deref(), Some("2024-01-01T00:00:01Z"));
    assert_eq!(a.attributes["message"], json!("connected | 443"));
    assert_eq!(a.attributes["subsystem"], json!("com.example.app"));
    assert_eq!(a.attributes["category"], json!("net"));
    assert!(a.attributes.get("format_string").is_none());
    assert!(a.attributes.get("timesync_resolved").is_none());
}

#[test]
fn handles_bv4_uncompressed_chunkset_and_message_truncation_and_max_events() {
    let boot_uuid = [0x44u8; 16];
    let sender_uuid = [0x55u8; 16];

    let mut trace = Vec::new();
    trace.extend_from_slice(&build_header_chunk(
        1,
        1,
        0,
        1_704_067_200,
        0,
        boot_uuid,
        "23F79",
        "Mac14,2",
        "UTC",
    ));

    let long_msg = "é".repeat(200); // 400 UTF-8 bytes
    let mut inner = Vec::new();
    for i in 0..5u64 {
        inner.extend_from_slice(&build_simpledump_chunk(
            1,
            10,
            0x01,
            i * 1_000_000_000,
            i,
            sender_uuid,
            "com.test.sub",
            &long_msg,
        ));
    }

    // Wrap inner chunks in bv4- (uncompressed ChunkSet)
    let mut bv4_raw = Vec::new();
    bv4_raw.extend_from_slice(BV4_RAW_MAGIC);
    bv4_raw.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    bv4_raw.extend_from_slice(&inner);
    bv4_raw.extend_from_slice(BV4_END_MAGIC);
    trace.extend_from_slice(&wrap_chunk(CHUNK_CHUNKSET, 0x0000_0011, &bv4_raw));

    let config = ParseConfig {
        max_events: 3,
        max_message_bytes: 75, // odd byte limit to verify multi-byte UTF-8 boundary safety
        ..ParseConfig::default()
    };

    let mut sink = CollectingSink::default();
    let cancelled = AtomicBool::new(false);
    let stats = parse_tracev3_bytes(
        &trace,
        "/tmp/raw.tracev3",
        "raw-1",
        &config,
        &cancelled,
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 3);
    assert!(stats.truncated);
    assert_eq!(stats.partial_reason.as_deref(), Some("max_events"));
    assert_eq!(sink.warnings.len(), 1);
    assert_eq!(sink.warnings[0].code, "MAX_EVENTS_REACHED");

    let msg = sink.artifacts[0].attributes["message"].as_str().unwrap();
    assert!(msg.len() <= 75);
    assert_eq!(msg.len(), 74); // 37 * 2 bytes for 'é'
}

#[test]
fn resilient_against_malformed_truncated_chunks_and_lz4_decompression_bombs() {
    // 1. Completely invalid file
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let err = parse_tracev3_bytes(
        b"not a tracev3 file at all!",
        "/tmp/bad.tracev3",
        "bad-1",
        &ParseConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 2. Valid Header + decompression-bomb 0x600d ChunkSet + valid SimpleDump + truncated trailing chunk
    let boot_uuid = [0x66u8; 16];
    let sender_uuid = [0x77u8; 16];
    let mut trace = Vec::new();
    trace.extend_from_slice(&build_header_chunk(
        1,
        1,
        0,
        1_704_067_200,
        0,
        boot_uuid,
        "23F79",
        "Mac14,2",
        "UTC",
    ));

    // Bomb ChunkSet claiming 100 MiB uncompressed size against 4 KiB cap
    let mut bomb = Vec::new();
    bomb.extend_from_slice(BV41_MAGIC);
    bomb.extend_from_slice(&(100u32 * 1024 * 1024).to_le_bytes());
    bomb.extend_from_slice(&4u32.to_le_bytes());
    bomb.extend_from_slice(&[0x10, b'A', 0x01, 0x00]);
    trace.extend_from_slice(&wrap_chunk(CHUNK_CHUNKSET, 0x0000_0011, &bomb));

    // Valid SimpleDump after the bomb chunk still parses!
    trace.extend_from_slice(&build_simpledump_chunk(
        10,
        20,
        0x00,
        5_000_000_000,
        99,
        sender_uuid,
        "com.apple.recovery",
        "survived malformed chunkset",
    ));

    // Truncated trailing chunk declaring 4096 bytes with only 8 bytes present
    trace.extend_from_slice(&CHUNK_FIREHOSE.to_le_bytes());
    trace.extend_from_slice(&0x0000_0011u32.to_le_bytes());
    trace.extend_from_slice(&4096u64.to_le_bytes());
    trace.extend_from_slice(&[0xAB; 8]);

    let config = ParseConfig {
        max_decompressed_chunk_bytes: 4096,
        ..ParseConfig::default()
    };
    let mut sink2 = CollectingSink::default();
    let stats = parse_tracev3_bytes(
        &trace,
        "/tmp/mixed.tracev3",
        "mixed-1",
        &config,
        &cancelled,
        &mut sink2,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(
        sink2.artifacts[0].attributes["message"],
        json!("survived malformed chunkset")
    );
    assert!(
        sink2
            .warnings
            .iter()
            .any(|w| w.code == "CHUNKSET_DECOMPRESS_ERROR")
    );
    assert!(
        sink2
            .warnings
            .iter()
            .any(|w| w.code == "TRUNCATED_CHUNK_PAYLOAD")
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_on_primary_input_and_companions() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let persist = tmp.path().join("diagnostics/Persist");
    let timesync_dir = tmp.path().join("diagnostics/timesync");
    let uuidtext_dir = tmp.path().join("uuidtext");
    fs::create_dir_all(&persist).unwrap();
    fs::create_dir_all(&timesync_dir).unwrap();

    let boot_uuid = [0x88u8; 16];
    let sender_uuid = [0x99u8; 16];
    let mut trace = Vec::new();
    trace.extend_from_slice(&build_header_chunk(
        1,
        1,
        0,
        1_704_067_200,
        0,
        boot_uuid,
        "23F79",
        "Mac14,2",
        "UTC",
    ));
    trace.extend_from_slice(&build_simpledump_chunk(
        1,
        2,
        0x01,
        1_000_000_000,
        3,
        sender_uuid,
        "com.test",
        "hello",
    ));

    let real_trace = persist.join("real.tracev3");
    fs::write(&real_trace, &trace).unwrap();

    // 1. Primary symlink must be rejected with UnsupportedInput.
    let link_trace = persist.join("link.tracev3");
    symlink(&real_trace, &link_trace).unwrap();

    let input_symlink = InputMessage {
        input_id: "sym-1".into(),
        object_id: None,
        staged_path: link_trace,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let cancelled = AtomicBool::new(false);
    let err = parse_input(&input_symlink, &ParseConfig::default(), &cancelled, &mut sink)
        .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput(_)));

    // 2. Symlinked timesync & uuidtext companions must be skipped with warnings (never followed).
    let real_ts = tmp.path().join("outside.timesync");
    fs::write(
        &real_ts,
        build_timesync_file(boot_uuid, 1, 1, 1_704_067_200i64 * 1_000_000_000, &[]),
    )
    .unwrap();
    symlink(&real_ts, timesync_dir.join("0001.timesync")).unwrap();

    let (ut_bytes, _) = build_uuidtext_file(0, &["secret"], "/bin/secret");
    let real_ut = tmp.path().join("outside_uuidtext");
    fs::write(&real_ut, &ut_bytes).unwrap();
    let hex_u = hex::encode_upper(sender_uuid);
    let bucket = uuidtext_dir.join(&hex_u[0..2]);
    fs::create_dir_all(&bucket).unwrap();
    symlink(&real_ut, bucket.join(&hex_u[2..32])).unwrap();

    let input_real = InputMessage {
        input_id: "real-1".into(),
        object_id: None,
        staged_path: real_trace,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink2 = CollectingSink::default();
    let stats = parse_input(&input_real, &ParseConfig::default(), &cancelled, &mut sink2).unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.timesync_files_loaded, 0);
    assert_eq!(stats.uuidtext_files_loaded, 0);
    assert!(
        sink2
            .warnings
            .iter()
            .filter(|w| w.code == "COMPANION_REJECTED")
            .count()
            >= 2
    );
}

#[test]
fn cancellation_stops_parsing_cleanly() {
    let boot_uuid = [0x11u8; 16];
    let trace = build_header_chunk(1, 1, 0, 1_704_067_200, 0, boot_uuid, "23F79", "Mac14,2", "UTC");
    let cancelled = AtomicBool::new(true);
    let mut sink = CollectingSink::default();
    let err = parse_tracev3_bytes(
        &trace,
        "/tmp/cancel.tracev3",
        "cancel-1",
        &ParseConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");
}

#[test]
fn config_validation_rejects_unknown_keys_and_out_of_range_values() {
    assert!(ParseConfig::from_json(&json!(null)).is_ok());
    assert!(ParseConfig::from_json(&json!({})).is_ok());
    assert!(
        ParseConfig::from_json(&json!({
            "maxInputBytes": 1024 * 1024,
            "maxDecompressedChunkBytes": 4 * 1024 * 1024,
            "maxEvents": 500,
            "maxMessageBytes": 4096
        }))
        .is_ok()
    );

    assert!(ParseConfig::from_json(&json!({"unknownKey": 1})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxMessageBytes": 16385})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxMessageBytes": 10})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxEvents": 0})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxDecompressedChunkBytes": 100})).is_err());
    assert!(ParseConfig::from_json(&json!("not-an-object")).is_err());
}

#[test]
fn binary_protocol_jsonl_roundtrip_and_cancel() {
    let tmp = tempfile::tempdir().unwrap();
    let trace_path = tmp.path().join("0000000000000002.tracev3");

    let boot_uuid = [0x5Au8; 16];
    let sender_uuid = [0xA5u8; 16];
    let mut trace = Vec::new();
    trace.extend_from_slice(&build_header_chunk(
        1,
        1,
        0,
        1_720_000_000,
        0,
        boot_uuid,
        "23G93",
        "Mac15,3",
        "UTC",
    ));
    trace.extend_from_slice(&build_simpledump_chunk(
        777,
        888,
        0x10, // error
        2_000_000_000,
        0x44,
        sender_uuid,
        "com.apple.securityd",
        "certificate trust check failed",
    ));
    fs::write(&trace_path, &trace).unwrap();

    // 1. Full valid protocol roundtrip
    let frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-1",
            "config": {
                "maxInputBytes": 1048576,
                "maxDecompressedChunkBytes": 1048576,
                "maxEvents": 1000,
                "maxMessageBytes": 8192
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-1",
            "staged_path": trace_path,
            "metadata": {
                "source_path": "/private/var/db/diagnostics/Persist/0000000000000002.tracev3"
            }
        }),
        json!({ "type": "finish" }),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["plugin_version"], "0.1.0");
    assert_eq!(frames[0]["capabilities"]["tracev3_chunkset_lz4"], true);

    let artifact_frame = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("artifact frame");
    assert_eq!(artifact_frame["input_id"], "in-1");
    assert_eq!(artifact_frame["artifact"]["type"], "macos.unified_log");
    assert_eq!(artifact_frame["artifact"]["category"], "system");
    assert_eq!(artifact_frame["artifact"]["sensitivity"], "private");
    assert_eq!(
        artifact_frame["artifact"]["attributes"]["message"],
        "certificate trust check failed"
    );
    assert_eq!(
        artifact_frame["artifact"]["provenance"]["source"],
        "/private/var/db/diagnostics/Persist/0000000000000002.tracev3"
    );
    assert_eq!(
        artifact_frame["artifact"]["provenance"]["parser"],
        "org.martyrdom.macos.unified-logs"
    );

    let complete_frame = frames
        .iter()
        .find(|f| f["type"] == "complete")
        .expect("complete frame");
    assert_eq!(complete_frame["stats"]["artifacts"], 1);
    assert_eq!(complete_frame["stats"]["cancelled"], false);

    // 2. Protocol invalid config + cancel roundtrip
    let bad_cfg_frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-2",
            "config": { "bogus": true }
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(bad_cfg_frames[0]["type"], "error");
    assert_eq!(bad_cfg_frames[0]["code"], "INVALID_CONFIG");

    let cancel_frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-3",
            "config": {}
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "in-cancel",
            "staged_path": trace_path,
            "metadata": {}
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(cancel_frames[0]["type"], "ready");
    assert!(
        cancel_frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "CANCELLED")
    );
    assert!(
        cancel_frames
            .iter()
            .any(|f| f["type"] == "complete" && f["stats"]["cancelled"] == true)
    );
}

#[test]
fn resolves_explicit_companions_activity_tracepoint_and_deferred_top_level_oversize() {
    let tmp = tempfile::tempdir().unwrap();

    let boot_uuid = [0x12u8; 16];
    let app_uuid = [
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD,
        0xEF,
    ];

    // Place companions in unrelated directories and pass them explicitly via InputMessage.companions
    let ut_dir = tmp.path().join("explicit_ut/FE");
    fs::create_dir_all(&ut_dir).unwrap();
    let (ut_bytes, offsets) = build_uuidtext_file(
        0x5000,
        &["Launch login item activity", "Deferred oversize: %{public}s"],
        "/Applications/Example.app/Contents/MacOS/Example",
    );
    let ut_path = ut_dir.join(&hex::encode_upper(app_uuid)[2..32]);
    fs::write(&ut_path, &ut_bytes).unwrap();

    let ts_path = tmp.path().join("explicit.timesync");
    fs::write(
        &ts_path,
        build_timesync_file(
            boot_uuid,
            1,
            1,
            1_720_000_000i64 * 1_000_000_000,
            &[(1_000_000_000, 1_720_000_005i64 * 1_000_000_000)],
        ),
    )
    .unwrap();

    let mut trace = Vec::new();
    trace.extend_from_slice(&build_header_chunk(
        1,
        1,
        0,
        1_720_000_000,
        0,
        boot_uuid,
        "23G93",
        "Mac15,3",
        "UTC",
    ));
    trace.extend_from_slice(&build_catalog_chunk(
        &[app_uuid],
        &[ProcSpec {
            proc_id_first: 3000,
            pid: 300,
            euid: 501,
            main_uuid_idx: 0,
            dsc_uuid_idx: u16::MAX,
            subsystems: &[(3, "com.example.launcher", "lifecycle")],
        }],
    ));

    // Activity tracepoint (0x02) + top-level Firehose referencing deferred OversizeChunk (0x0099)
    let mut act_body = Vec::new();
    act_body.extend_from_slice(&0x1122_3344u64.to_le_bytes()); // current_aid
    act_body.extend_from_slice(&3u16.to_le_bytes()); // subsystem_id
    let tp_act = build_firehose_tracepoint(
        0x02, // activity
        0x01,
        0x0001 | 0x0002 | 0x0200,
        offsets[0],
        0x55,
        1_000_000_000, // ct = 1s -> timesync says 1720000005Z
        &act_body,
    );

    let mut ov_tp_body = Vec::new();
    ov_tp_body.extend_from_slice(&3u16.to_le_bytes()); // subsystem_id
    ov_tp_body.extend_from_slice(&0x0099u16.to_le_bytes()); // oversize_ref
    let tp_ov = build_firehose_tracepoint(
        0x04, // log
        0x02, // debug
        0x0002 | 0x0200 | 0x0800,
        offsets[1],
        0x56,
        2_000_000_000, // ct = 2s -> timesync says 1720000006Z
        &ov_tp_body,
    );

    let mut fh_pub = Vec::new();
    fh_pub.extend_from_slice(&tp_act);
    fh_pub.extend_from_slice(&tp_ov);
    trace.extend_from_slice(&build_firehose_chunk(3000, 300, 0, &fh_pub, &[]));

    // Top-level OversizeChunk (0x600b) appears AFTER the top-level FirehoseChunk!
    let ov_payload = build_item_buffer(0x02, &[(0x22, b"correlated-after-firehose\0")]);
    trace.extend_from_slice(&build_oversize_chunk(
        3000,
        300,
        2_000_000_000,
        0x0099,
        &ov_payload,
        &[],
    ));

    let trace_path = tmp.path().join("explicit.tracev3");
    fs::write(&trace_path, &trace).unwrap();

    let input = InputMessage {
        input_id: "exp-1".into(),
        object_id: None,
        staged_path: trace_path,
        companions: vec![ts_path, ut_path],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let cancelled = AtomicBool::new(false);
    let stats = parse_input(&input, &ParseConfig::default(), &cancelled, &mut sink).unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.timesync_files_loaded, 1);
    assert_eq!(stats.uuidtext_files_loaded, 1);

    assert_eq!(sink.artifacts[0].attributes["event_type"], json!("activity"));
    assert_eq!(sink.artifacts[0].attributes["log_level"], json!("activity"));
    assert_eq!(
        sink.artifacts[0].attributes["message"],
        json!("Launch login item activity")
    );
    assert_eq!(
        sink.artifacts[0].attributes["process_image_path"],
        json!("/Applications/Example.app/Contents/MacOS/Example")
    );
    assert_eq!(sink.artifacts[0].attributes["timesync_resolved"], json!(true));

    assert_eq!(sink.artifacts[1].attributes["log_level"], json!("debug"));
    assert_eq!(
        sink.artifacts[1].attributes["oversize_correlated"],
        json!(true)
    );
    assert_eq!(
        sink.artifacts[1].attributes["message"],
        json!("Deferred oversize: correlated-after-firehose")
    );
}

