use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::AtomicBool,
    },
};

use flate2::{Compression, write::ZlibEncoder};
use martyrdom_macos_spotlight::{
    BLOCK_HEADER_SIZE, BLOCK_TYPE_CATEGORY_TABLE, BLOCK_TYPE_INDEX_TABLE, BLOCK_TYPE_METADATA,
    BLOCK_TYPE_PROPERTY_TABLE, BLOCK_TYPE_STRING_TABLE, COMPRESSION_LZ4, COMPRESSION_LZFSE,
    COMPRESSION_NONE, COMPRESSION_ZLIB, CollectingSink, HEADER_SIZE, InputMessage,
    PROP_FLAG_MULTIVALUE, PROP_TYPE_BOOL, PROP_TYPE_CATEGORY_REF, PROP_TYPE_DATE, PROP_TYPE_F64,
    PROP_TYPE_INT_07, PROP_TYPE_STRING, PROP_TYPE_STRING_REF, PluginError, RECORD_FLAG_DELETED,
    SPOTLIGHT_MAGIC, SpotlightConfig, compress_apple_bv41, compress_lz4_block, parse_input,
    truncate_utf8, write_spotlight_varint,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

// Mac Absolute Time constants (seconds since 2001-01-01T00:00:00Z):
// 2024-01-01T00:00:00Z = 725_760_000.0
const TS_2024_01_01: f64 = 725_760_000.0;
const TS_2024_01_02: f64 = 725_760_000.0 + 86_400.0;
const TS_2024_01_03: f64 = 725_760_000.0 + 2.0 * 86_400.0;
const TS_2024_01_04: f64 = 725_760_000.0 + 3.0 * 86_400.0;

struct StoreBuilder {
    header: [u8; HEADER_SIZE],
    blocks: Vec<u8>,
}

impl StoreBuilder {
    fn new(block0_size: u32) -> Self {
        let mut header = [0u8; HEADER_SIZE];
        header[0..4].copy_from_slice(SPOTLIGHT_MAGIC);
        header[0x04..0x08].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // flags
        header[0x08..0x0C].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // checksum
        header[0x14..0x18].copy_from_slice(&block0_size.to_le_bytes());
        let mut blocks = Vec::new();
        if block0_size > 0 {
            let mut b0 = vec![0u8; block0_size as usize];
            b0[0..4].copy_from_slice(&0x0000_0005u32.to_le_bytes()); // block0 allocation map type
            blocks.extend_from_slice(&b0);
        }
        Self { header, blocks }
    }

    fn push_block(
        &mut self,
        block_type: u32,
        compression_type: u32,
        uncompressed_size: u32,
        payload: &[u8],
    ) -> u64 {
        let block_offset = (HEADER_SIZE + self.blocks.len()) as u64;
        let logical_size = (BLOCK_HEADER_SIZE + payload.len()) as u32;
        // Align allocated block size to 4096 bytes.
        let aligned_size = ((logical_size as usize + 4095) / 4096 * 4096) as u32;

        let mut block = vec![0u8; aligned_size as usize];
        block[0..4].copy_from_slice(&block_type.to_le_bytes());
        block[4..8].copy_from_slice(&logical_size.to_le_bytes());
        block[8..12].copy_from_slice(&aligned_size.to_le_bytes());
        block[12..16].copy_from_slice(&0u32.to_le_bytes());
        block[16..20].copy_from_slice(&compression_type.to_le_bytes());
        block[20..24].copy_from_slice(&uncompressed_size.to_le_bytes());
        block[BLOCK_HEADER_SIZE..BLOCK_HEADER_SIZE + payload.len()].copy_from_slice(payload);

        self.blocks.extend_from_slice(&block);
        block_offset
    }

    fn build(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_SIZE + self.blocks.len());
        out.extend_from_slice(&self.header);
        out.extend_from_slice(&self.blocks);
        out
    }
}

fn build_property_table_payload(defs: &[(u32, u8, u8, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(id, vtype, flags, name) in defs {
        out.extend_from_slice(&id.to_le_bytes());
        out.push(vtype);
        out.push(flags);
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out
}

fn build_string_table_payload(entries: &[(u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(id, raw) in entries {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(raw);
        out.push(0);
    }
    out
}

fn build_index_table_payload(entries: &[(u32, &[u32])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(id, ids) in entries {
        let mut body = Vec::new();
        for &cid in ids {
            write_spotlight_varint(cid as u64, &mut body);
        }
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
    }
    out
}

struct RecordBuilder {
    body: Vec<u8>,
    last_prop_id: u32,
}

impl RecordBuilder {
    fn new(inode: u64, flags: u8, parent_inode: u64, date_updated: u64) -> Self {
        let mut body = Vec::new();
        write_spotlight_varint(inode, &mut body);
        body.push(flags);
        write_spotlight_varint(parent_inode, &mut body);
        write_spotlight_varint(date_updated, &mut body);
        Self {
            body,
            last_prop_id: 0,
        }
    }

    fn new_with_item_id(
        inode: u64,
        flags: u8,
        item_id: u64,
        parent_inode: u64,
        date_updated: u64,
    ) -> Self {
        let mut body = Vec::new();
        write_spotlight_varint(inode, &mut body);
        body.push(flags);
        write_spotlight_varint(item_id, &mut body);
        write_spotlight_varint(parent_inode, &mut body);
        write_spotlight_varint(date_updated, &mut body);
        Self {
            body,
            last_prop_id: 0,
        }
    }

    fn prop_header(&mut self, prop_id: u32) {
        let delta = prop_id
            .checked_sub(self.last_prop_id)
            .expect("properties must be added in ascending prop_id order");
        write_spotlight_varint(delta as u64, &mut self.body);
        self.last_prop_id = prop_id;
    }

    fn add_string(&mut self, prop_id: u32, value: &str) {
        self.prop_header(prop_id);
        let bytes = value.as_bytes();
        write_spotlight_varint((bytes.len() + 1) as u64, &mut self.body);
        self.body.extend_from_slice(bytes);
        self.body.push(0);
    }

    fn add_string_array(&mut self, prop_id: u32, values: &[&str]) {
        self.prop_header(prop_id);
        let mut raw = Vec::new();
        for s in values {
            raw.extend_from_slice(s.as_bytes());
            raw.push(0);
        }
        write_spotlight_varint(raw.len() as u64, &mut self.body);
        self.body.extend_from_slice(&raw);
    }

    fn add_u64(&mut self, prop_id: u32, value: u64) {
        self.prop_header(prop_id);
        write_spotlight_varint(value, &mut self.body);
    }

    fn add_date(&mut self, prop_id: u32, mac_secs: f64) {
        self.prop_header(prop_id);
        self.body.extend_from_slice(&mac_secs.to_le_bytes());
    }

    fn add_date_array(&mut self, prop_id: u32, mac_secs_list: &[f64]) {
        self.prop_header(prop_id);
        write_spotlight_varint((mac_secs_list.len() * 8) as u64, &mut self.body);
        for &ts in mac_secs_list {
            self.body.extend_from_slice(&ts.to_le_bytes());
        }
    }

    fn add_ref(&mut self, prop_id: u32, ref_id: u32) {
        self.prop_header(prop_id);
        write_spotlight_varint(ref_id as u64, &mut self.body);
    }

    fn add_bool(&mut self, prop_id: u32, value: bool) {
        self.prop_header(prop_id);
        self.body.push(u8::from(value));
    }

    fn add_f64(&mut self, prop_id: u32, value: f64) {
        self.prop_header(prop_id);
        self.body.extend_from_slice(&value.to_le_bytes());
    }

    fn finish(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.body.len());
        out.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

fn standard_property_defs() -> Vec<(u32, u8, u8, &'static str)> {
    vec![
        (1, PROP_TYPE_STRING, 0, "kMDItemFSName"),
        (2, PROP_TYPE_STRING, 0, "kMDItemDisplayName"),
        (3, PROP_TYPE_CATEGORY_REF, 0, "kMDItemContentType"),
        (4, PROP_TYPE_STRING_REF, 0, "kMDItemKind"),
        (5, PROP_TYPE_INT_07, 0, "kMDItemFSSize"),
        (6, PROP_TYPE_DATE, 0, "kMDItemContentCreationDate"),
        (7, PROP_TYPE_DATE, 0, "kMDItemContentModificationDate"),
        (8, PROP_TYPE_DATE, 0, "kMDItemLastUsedDate"),
        (
            9,
            PROP_TYPE_DATE,
            PROP_FLAG_MULTIVALUE,
            "kMDItemDownloadedDate",
        ),
        (
            10,
            PROP_TYPE_STRING,
            PROP_FLAG_MULTIVALUE,
            "kMDItemWhereFroms",
        ),
        (11, PROP_TYPE_STRING, PROP_FLAG_MULTIVALUE, "kMDItemAuthors"),
        (12, PROP_TYPE_STRING, 0, "kMDItemTitle"),
        (
            13,
            PROP_TYPE_STRING,
            PROP_FLAG_MULTIVALUE,
            "kMDItemEmailAddresses",
        ),
        (14, PROP_TYPE_STRING, 0, "kMDItemCreator"),
        (
            15,
            PROP_TYPE_CATEGORY_REF,
            PROP_FLAG_MULTIVALUE,
            "kMDItemContentTypeTree",
        ),
        (16, PROP_TYPE_BOOL, 0, "kMDItemFSInvisible"),
        (17, PROP_TYPE_F64, 0, "kMDItemDurationSeconds"),
    ]
}

fn build_comprehensive_fixture() -> (Vec<u8>, u64, u64, u64, u64) {
    let mut store = StoreBuilder::new(4096);

    // Tables: 0x11 properties, 0x21 categories, 0x41 localized strings, 0x81 indexes
    let props = build_property_table_payload(&standard_property_defs());
    store.push_block(BLOCK_TYPE_PROPERTY_TABLE as u32, COMPRESSION_NONE, 0, &props);

    let cats = build_string_table_payload(&[
        (1, b"public.folder"),
        (2, b"public.pdf"),
        (3, b"public.data"),
        (4, b"public.item"),
        (5, b"public.plain-text"),
    ]);
    store.push_block(BLOCK_TYPE_CATEGORY_TABLE as u32, COMPRESSION_NONE, 0, &cats);

    let strs = build_string_table_payload(&[
        (1, b"Folder"),
        (2, b"\x16\x02PDF Document\x16\x02en"),
        (3, b"Plain Text Document"),
    ]);
    store.push_block(BLOCK_TYPE_STRING_TABLE as u32, COMPRESSION_NONE, 0, &strs);

    let idxs = build_index_table_payload(&[(10, &[2, 3, 4])]);
    store.push_block(BLOCK_TYPE_INDEX_TABLE as u32, COMPRESSION_NONE, 0, &idxs);

    // Block A: Uncompressed metadata block (directories: /Users, /Users/alice, /Users/alice/Downloads)
    let mut blk_a = Vec::new();
    let mut r_users = RecordBuilder::new(10, 0x02, 2, 725_760_000);
    r_users.add_string(1, "Users");
    r_users.add_ref(3, 1);
    r_users.add_ref(4, 1);
    blk_a.extend_from_slice(&r_users.finish());

    // Use macOS Store-V2 5-field layout (with item_id) for /Users/alice
    let mut r_alice = RecordBuilder::new_with_item_id(11, 0x02, 1, 10, 725_760_000);
    r_alice.add_string(1, "alice");
    r_alice.add_ref(3, 1);
    blk_a.extend_from_slice(&r_alice.finish());

    let mut r_dl = RecordBuilder::new(12, 0x02, 11, 725_760_000);
    r_dl.add_string(1, "Downloads");
    r_dl.add_ref(3, 1);
    blk_a.extend_from_slice(&r_dl.finish());

    let off_uncompressed =
        store.push_block(BLOCK_TYPE_METADATA as u32, COMPRESSION_NONE, 0, &blk_a);

    // Block B: Zlib-compressed metadata block (0x00001009 with 4-byte uncompressed prefix)
    let mut blk_b_raw = Vec::new();
    let mut r_pdf = RecordBuilder::new(100, 0x01, 12, 0);
    r_pdf.add_string(1, "quarterly_report.pdf");
    r_pdf.add_string(2, "Quarterly Report");
    r_pdf.add_ref(3, 2); // public.pdf
    r_pdf.add_ref(4, 2); // PDF Document (cleaned from \x16\x02)
    r_pdf.add_u64(5, 245_760);
    r_pdf.add_date(6, TS_2024_01_01);
    r_pdf.add_date(7, TS_2024_01_02);
    r_pdf.add_date(8, TS_2024_01_03);
    r_pdf.add_date_array(9, &[TS_2024_01_04]);
    r_pdf.add_string_array(
        10,
        &[
            "https://cdn.example.org/files/quarterly_report.pdf",
            "https://portal.example.org/downloads",
        ],
    );
    r_pdf.add_string_array(11, &["Alice Analyst", "Bob Reviewer"]);
    r_pdf.add_string(12, "Q4 Financial Overview");
    r_pdf.add_string_array(13, &["alice@example.org", "audit@example.org"]);
    r_pdf.add_string(14, "LibreOffice 7.6");
    r_pdf.add_ref(15, 10); // index 10 -> [public.pdf, public.data, public.item]
    r_pdf.add_bool(16, false);
    r_pdf.add_f64(17, 12.5);
    blk_b_raw.extend_from_slice(&r_pdf.finish());

    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&blk_b_raw).unwrap();
    let zbytes = zenc.finish().unwrap();
    let mut blk_b_payload = Vec::with_capacity(4 + zbytes.len());
    blk_b_payload.extend_from_slice(&(blk_b_raw.len() as u32).to_le_bytes());
    blk_b_payload.extend_from_slice(&zbytes);
    let off_zlib = store.push_block(
        0x0000_1009,
        COMPRESSION_ZLIB,
        blk_b_raw.len() as u32,
        &blk_b_payload,
    );

    // Block C: Unsupported LZFSE (`bvx2`) block -> must warn & continue without aborting!
    let lzfse_payload = b"bvx2\x10\x00\x00\x00synthetic-lzfse-stream-bytesbvx$";
    store.push_block(0x0000_2009, COMPRESSION_LZFSE, 64, lzfse_payload);

    // Block D: Unsupported LZVN (`bvxn`) block -> must warn & continue!
    let lzvn_payload = b"bvxn\x10\x00\x00\x00synthetic-lzvn-stream-bytesbvx$";
    store.push_block(0x0000_2009, 0, 64, lzvn_payload);

    // Block E: Apple `bv41` LZ4 compressed metadata block
    let mut blk_e_raw = Vec::new();
    let mut r_notes = RecordBuilder::new(101, 0x01, 11, 725_760_000_500_000);
    r_notes.add_string(1, "notes.txt");
    r_notes.add_ref(3, 5); // public.plain-text
    r_notes.add_ref(4, 3); // Plain Text Document
    r_notes.add_u64(5, 1024);
    blk_e_raw.extend_from_slice(&r_notes.finish());

    let bv41_payload = compress_apple_bv41(&blk_e_raw);
    let off_bv41 = store.push_block(
        0x0000_2009,
        COMPRESSION_LZ4,
        blk_e_raw.len() as u32,
        &bv41_payload,
    );

    // Block F: Raw LZ4 compressed metadata block with an orphan and a deleted record
    let mut blk_f_raw = Vec::new();
    let mut r_orphan = RecordBuilder::new(200, 0x01, 9999, 725_760_000);
    r_orphan.add_string(1, "unlinked.bin");
    blk_f_raw.extend_from_slice(&r_orphan.finish());

    let mut r_deleted = RecordBuilder::new(201, RECORD_FLAG_DELETED, 12, 725_760_000);
    r_deleted.add_string(1, "wiped.doc");
    blk_f_raw.extend_from_slice(&r_deleted.finish());

    let raw_lz4 = compress_lz4_block(&blk_f_raw);
    let off_raw_lz4 = store.push_block(
        BLOCK_TYPE_METADATA as u32,
        COMPRESSION_LZ4,
        blk_f_raw.len() as u32,
        &raw_lz4,
    );

    (
        store.build(),
        off_uncompressed,
        off_zlib,
        off_bv41,
        off_raw_lz4,
    )
}

#[test]
fn parses_full_spotlight_store_across_compressions_and_tables() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("store.db");
    let (bytes, off_uncomp, off_zlib, off_bv41, off_raw_lz4) = build_comprehensive_fixture();
    std::fs::write(&path, &bytes).unwrap();

    let mut meta = Map::new();
    meta.insert(
        "source_path".into(),
        Value::String("/.Spotlight-V100/Store-V2/1111-2222/store.db".into()),
    );
    let input = InputMessage {
        input_id: "inp-spotlight-1".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: meta,
    };

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &SpotlightConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse fixture");

    // 2 unsupported blocks (LZFSE + LZVN) warned and skipped gracefully, 7 records decoded!
    assert_eq!(stats.skipped_blocks, 2);
    assert_eq!(
        sink.warnings
            .iter()
            .filter(|w| w.code == "UNSUPPORTED_COMPRESSION")
            .count(),
        2
    );
    assert_eq!(stats.artifacts, 7);
    assert_eq!(sink.artifacts.len(), 7);

    // Verify Users directory (uncompressed block)
    let users = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["inode"] == json!(10))
        .expect("Users record");
    assert_eq!(users.artifact_type, "macos.spotlight_entry");
    assert_eq!(users.category, "filesystem");
    assert_eq!(users.sensitivity, "private");
    assert_eq!(users.attributes["reconstructed_path"], json!("/Users"));
    assert_eq!(users.attributes["is_deleted_or_orphan"], json!(false));
    assert_eq!(users.provenance.block_offset, off_uncomp);
    assert_eq!(users.provenance.input_id, "inp-spotlight-1");
    assert_eq!(
        users.provenance.source,
        "/.Spotlight-V100/Store-V2/1111-2222/store.db"
    );
    assert_eq!(users.provenance.sha256.len(), 64);

    // Verify 5-field macOS record (/Users/alice)
    let alice = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["inode"] == json!(11))
        .expect("alice record");
    assert_eq!(
        alice.attributes["reconstructed_path"],
        json!("/Users/alice")
    );
    assert_eq!(alice.attributes["is_deleted_or_orphan"], json!(false));

    // Verify zlib-compressed PDF with full metadata, where_froms, authors, emails, dates, extra_properties
    let pdf = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["inode"] == json!(100))
        .expect("PDF record");
    assert_eq!(pdf.provenance.block_offset, off_zlib);
    assert_eq!(pdf.attributes["file_name"], json!("quarterly_report.pdf"));
    assert_eq!(
        pdf.attributes["reconstructed_path"],
        json!("/Users/alice/Downloads/quarterly_report.pdf")
    );
    assert_eq!(pdf.attributes["display_name"], json!("Quarterly Report"));
    assert_eq!(pdf.attributes["content_type"], json!("public.pdf"));
    assert_eq!(pdf.attributes["kind"], json!("PDF Document"));
    assert_eq!(pdf.attributes["file_size"], json!(245_760));
    assert_eq!(
        pdf.attributes["created_at"],
        json!("2024-01-01T00:00:00Z")
    );
    assert_eq!(
        pdf.attributes["modified_at"],
        json!("2024-01-02T00:00:00Z")
    );
    assert_eq!(
        pdf.attributes["last_used_at"],
        json!("2024-01-03T00:00:00Z")
    );
    assert_eq!(
        pdf.attributes["downloaded_at"],
        json!("2024-01-04T00:00:00Z")
    );
    assert_eq!(pdf.timestamp.as_deref(), Some("2024-01-02T00:00:00Z"));
    assert_eq!(pdf.attributes["timestamp"], json!("2024-01-02T00:00:00Z"));
    assert_eq!(
        pdf.attributes["where_froms"],
        json!([
            "https://cdn.example.org/files/quarterly_report.pdf",
            "https://portal.example.org/downloads"
        ])
    );
    assert_eq!(
        pdf.attributes["authors"],
        json!(["Alice Analyst", "Bob Reviewer"])
    );
    assert_eq!(pdf.attributes["title"], json!("Q4 Financial Overview"));
    assert_eq!(
        pdf.attributes["email_addresses"],
        json!(["alice@example.org", "audit@example.org"])
    );
    assert_eq!(pdf.attributes["is_deleted_or_orphan"], json!(false));
    let extras = pdf.attributes["extra_properties"].as_object().unwrap();
    assert_eq!(extras["kMDItemCreator"], json!("LibreOffice 7.6"));
    assert_eq!(
        extras["kMDItemContentTypeTree"],
        json!(["public.pdf", "public.data", "public.item"])
    );
    assert_eq!(extras["kMDItemFSInvisible"], json!(false));
    assert_eq!(extras["kMDItemDurationSeconds"], json!(12.5));

    // Verify Apple bv41 LZ4 record (/Users/alice/notes.txt)
    let notes = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["inode"] == json!(101))
        .expect("notes record");
    assert_eq!(notes.provenance.block_offset, off_bv41);
    assert_eq!(
        notes.attributes["reconstructed_path"],
        json!("/Users/alice/notes.txt")
    );
    assert_eq!(notes.attributes["content_type"], json!("public.plain-text"));
    assert_eq!(notes.attributes["kind"], json!("Plain Text Document"));
    assert_eq!(notes.timestamp.as_deref(), Some("2024-01-01T00:00:00.5Z"));

    // Verify raw LZ4 orphan & deleted records
    let orphan = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["inode"] == json!(200))
        .expect("orphan record");
    assert_eq!(orphan.provenance.block_offset, off_raw_lz4);
    assert_eq!(orphan.attributes["is_deleted_or_orphan"], json!(true));
    assert_eq!(
        orphan.attributes["reconstructed_path"],
        json!("<orphan:9999>/unlinked.bin")
    );

    let deleted = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["inode"] == json!(201))
        .expect("deleted record");
    assert_eq!(deleted.attributes["is_deleted_or_orphan"], json!(true));
}

#[test]
fn path_reconstruction_handles_cycles_and_depth_cap() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("cycles.store.db");

    let mut store = StoreBuilder::new(0);
    let props = build_property_table_payload(&[(1, PROP_TYPE_STRING, 0, "kMDItemFSName")]);
    store.push_block(BLOCK_TYPE_PROPERTY_TABLE as u32, COMPRESSION_NONE, 0, &props);

    let mut meta_raw = Vec::new();
    // Mutual cycle: 500 -> 501 -> 500
    let mut c1 = RecordBuilder::new(500, 0, 501, 0);
    c1.add_string(1, "loop_a");
    meta_raw.extend_from_slice(&c1.finish());

    let mut c2 = RecordBuilder::new(501, 0, 500, 0);
    c2.add_string(1, "loop_b");
    meta_raw.extend_from_slice(&c2.finish());

    // Deep chain of 150 directories (> MAX_PATH_DEPTH = 128)
    for depth in 0u64..150 {
        let inode = 1000 + depth;
        let parent = if depth == 0 { 2 } else { inode - 1 };
        let mut r = RecordBuilder::new(inode, 0, parent, 0);
        r.add_string(1, &format!("d{depth}"));
        meta_raw.extend_from_slice(&r.finish());
    }

    store.push_block(BLOCK_TYPE_METADATA as u32, COMPRESSION_NONE, 0, &meta_raw);
    std::fs::write(&path, store.build()).unwrap();

    let input = InputMessage {
        input_id: "inp-cycles".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        &SpotlightConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("cycle store parses safely");

    let loop_a = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["inode"] == json!(500))
        .unwrap();
    assert_eq!(loop_a.attributes["is_deleted_or_orphan"], json!(true));
    assert!(
        loop_a.attributes["reconstructed_path"]
            .as_str()
            .unwrap()
            .starts_with("<cycle:")
    );

    let deepest = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["inode"] == json!(1149))
        .unwrap();
    // Depth capped at <= 128 ancestors -> marked orphan because root wasn't reached within 128 hops
    assert_eq!(deepest.attributes["is_deleted_or_orphan"], json!(true));
    let segs: Vec<&str> = deepest.attributes["reconstructed_path"]
        .as_str()
        .unwrap()
        .split('/')
        .collect();
    assert!(segs.len() <= 130);
}

#[test]
fn decompression_bombs_are_blocked_gracefully() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("bomb.store.db");

    let mut store = StoreBuilder::new(0);
    let props = build_property_table_payload(&[(1, PROP_TYPE_STRING, 0, "kMDItemFSName")]);
    store.push_block(BLOCK_TYPE_PROPERTY_TABLE as u32, COMPRESSION_NONE, 0, &props);

    // 1. Zlib bomb: 128 KiB zeroes compressed to ~200 bytes
    let bomb_raw = vec![0u8; 128 * 1024];
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::best());
    zenc.write_all(&bomb_raw).unwrap();
    let z_bomb = zenc.finish().unwrap();
    store.push_block(0x0000_1009, COMPRESSION_ZLIB, 0, &z_bomb);

    // 2. LZ4 bv41 bomb
    let bv41_bomb = compress_apple_bv41(&bomb_raw);
    store.push_block(0x0000_2009, COMPRESSION_LZ4, 0, &bv41_bomb);

    // 3. Valid uncompressed block after bombs -> must still be decoded!
    let mut valid = RecordBuilder::new(42, 0, 2, 725_760_000);
    valid.add_string(1, "survivor.txt");
    store.push_block(
        BLOCK_TYPE_METADATA as u32,
        COMPRESSION_NONE,
        0,
        &valid.finish(),
    );

    std::fs::write(&path, store.build()).unwrap();

    let cfg = SpotlightConfig {
        max_decompressed_block_bytes: 8192,
        ..SpotlightConfig::default()
    };
    let input = InputMessage {
        input_id: "inp-bomb".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink)
        .expect("parse survives bombs");

    assert_eq!(stats.skipped_blocks, 2);
    assert_eq!(
        sink.warnings
            .iter()
            .filter(|w| w.code == "DECOMPRESSION_LIMIT_EXCEEDED")
            .count(),
        2
    );
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["file_name"], json!("survivor.txt"));
}

#[test]
fn rejects_symlinks_directories_bad_magic_and_cancellation() {
    let dir = TempDir::new().unwrap();

    // 1. Directory rejected
    let dir_input = InputMessage {
        input_id: "inp-dir".into(),
        object_id: None,
        staged_path: dir.path().to_path_buf(),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &dir_input,
        &SpotlightConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput(_)));

    // 2. Symlink rejected (Unix)
    #[cfg(unix)]
    {
        let target = dir.path().join("real.store.db");
        let (bytes, ..) = build_comprehensive_fixture();
        std::fs::write(&target, bytes).unwrap();
        let link = dir.path().join("link.store.db");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let link_input = InputMessage {
            input_id: "inp-link".into(),
            object_id: None,
            staged_path: link,
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let err = parse_input(
            &link_input,
            &SpotlightConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::UnsupportedInput(_)));
    }

    // 3. Invalid magic rejected
    let bad_magic = dir.path().join("bad.store.db");
    std::fs::write(&bad_magic, vec![0x41u8; HEADER_SIZE]).unwrap();
    let err = parse_input(
        &InputMessage {
            input_id: "inp-bad".into(),
            object_id: None,
            staged_path: bad_magic.clone(),
            companions: Vec::new(),
            metadata: Map::new(),
        },
        &SpotlightConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 4. Truncated header rejected
    let short = dir.path().join("short.store.db");
    std::fs::write(&short, b"8tsdshort").unwrap();
    let err = parse_input(
        &InputMessage {
            input_id: "inp-short".into(),
            object_id: None,
            staged_path: short,
            companions: Vec::new(),
            metadata: Map::new(),
        },
        &SpotlightConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 5. Cancellation respected immediately
    let err = parse_input(
        &InputMessage {
            input_id: "inp-cancel".into(),
            object_id: None,
            staged_path: bad_magic,
            companions: Vec::new(),
            metadata: Map::new(),
        },
        &SpotlightConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
}

#[test]
fn config_allowlist_and_utf8_truncation() {
    assert!(SpotlightConfig::from_json(&Value::Null).is_ok());
    assert!(SpotlightConfig::from_json(&json!({"maxRecords": 500})).is_ok());
    assert!(SpotlightConfig::from_json(&json!({"unknownKey": true})).is_err());
    assert!(SpotlightConfig::from_json(&json!({"maxRecords": 0})).is_err());
    assert!(SpotlightConfig::from_json(&json!({"maxRecords": 100_001})).is_err());
    assert!(SpotlightConfig::from_json(&json!("not-an-object")).is_err());

    // Multi-byte UTF-8 truncation never panics
    let text = "日本語のファイル名🚀テスト";
    for limit in 0..=text.len() {
        let truncated = truncate_utf8(text, limit);
        assert!(truncated.len() <= limit);
        assert!(text.starts_with(&truncated));
    }
}

#[test]
fn enforces_max_records_limit_with_warning() {
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().join("store.db");
    let (bytes, ..) = build_comprehensive_fixture();
    std::fs::write(&store_path, bytes).unwrap();

    let cfg = SpotlightConfig {
        max_records: 2,
        ..SpotlightConfig::default()
    };
    let input = InputMessage {
        input_id: "inp-limit".into(),
        object_id: None,
        staged_path: store_path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink)
        .expect("parse with maxRecords=2");

    assert_eq!(stats.artifacts, 2);
    assert_eq!(sink.artifacts.len(), 2);
    assert!(
        sink.warnings
            .iter()
            .any(|w| w.code == "RECORD_LIMIT_REACHED")
    );
}

#[test]
fn protocol_roundtrip_via_binary_subprocess() {
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().join(".store.db");
    let (bytes, ..) = build_comprehensive_fixture();
    std::fs::write(&store_path, bytes).unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-macos-spotlight");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut frames: Vec<Value> = Vec::new();

    let mut read_next = |frames: &mut Vec<Value>| -> Value {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).expect("read protocol frame");
        assert!(n > 0, "unexpected EOF on plugin stdout");
        let val: Value = serde_json::from_str(line.trim()).expect("valid jsonl frame");
        frames.push(val.clone());
        val
    };

    // 1. Invalid config should produce an INVALID_CONFIG error frame
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad",
            "config": { "evilOption": 123 }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let err_frame = read_next(&mut frames);
    assert_eq!(err_frame["type"], "error");
    assert_eq!(err_frame["code"], "INVALID_CONFIG");
    assert_eq!(err_frame["recoverable"], false);

    // 2. Valid start -> ready
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-good",
            "config": { "maxRecords": 100 }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let ready_frame = read_next(&mut frames);
    assert_eq!(ready_frame["type"], "ready");
    assert_eq!(ready_frame["plugin_version"], "0.1.0");

    // 3. Valid input -> read frames until complete for inp-proto-1
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "inp-proto-1",
            "staged_path": store_path.to_string_lossy(),
            "metadata": {
                "source_path": "/Volumes/Macintosh HD/.Spotlight-V100/Store-V2/UUID/.store.db"
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    loop {
        let frame = read_next(&mut frames);
        if frame["type"] == "complete" && frame["input_id"] == "inp-proto-1" {
            break;
        }
    }

    // 4. Cancel then another input -> CANCELLED error + complete(cancelled=true)
    writeln!(stdin, "{}", json!({ "type": "cancel" })).unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "inp-proto-2",
            "staged_path": store_path.to_string_lossy(),
            "metadata": {}
        })
    )
    .unwrap();
    // 5. Finish
    writeln!(stdin, "{}", json!({ "type": "finish" })).unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    for line in stdout.lines() {
        let line = line.expect("read trailing stdout line");
        if !line.trim().is_empty() {
            frames.push(serde_json::from_str::<Value>(&line).expect("valid jsonl frame"));
        }
    }

    let status = child.wait().expect("wait plugin binary");
    assert!(status.success(), "plugin exited with {status}");

    // Artifacts emitted for inp-proto-1
    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "inp-proto-1")
        .collect();
    assert_eq!(artifacts.len(), 7);
    assert!(artifacts.iter().any(|f| {
        f["artifact"]["type"] == "macos.spotlight_entry"
            && f["artifact"]["attributes"]["reconstructed_path"]
                == "/Users/alice/Downloads/quarterly_report.pdf"
    }));

    // Complete frame for inp-proto-1
    let complete1 = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "inp-proto-1")
        .expect("complete frame for inp-proto-1");
    assert_eq!(complete1["stats"]["artifacts"], 7);
    assert_eq!(complete1["stats"]["skipped_blocks"], 2);
    assert_eq!(complete1["stats"]["cancelled"], false);

    // Cancelled frame for inp-proto-2
    let cancel_err = frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "inp-proto-2")
        .expect("cancel error frame");
    assert_eq!(cancel_err["code"], "CANCELLED");

    let complete2 = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "inp-proto-2")
        .expect("complete frame for inp-proto-2");
    assert_eq!(complete2["stats"]["cancelled"], true);
}
