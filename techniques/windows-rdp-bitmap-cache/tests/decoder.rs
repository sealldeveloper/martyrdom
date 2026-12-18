use std::{
    fs,
    io::Cursor,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use martyrdom_windows_rdp_bitmap_cache::{
    CacheFormat, CollectingSink, DecodeConfig, InputMessage, PluginError, decode_input,
    decode_interleaved_rle, raw_to_rgba8888,
};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};

fn decode_png_file(path: &Path) -> (u32, u32, Vec<u8>) {
    let bytes = fs::read(path).expect("read exported PNG");
    let decoder = png::Decoder::new(Cursor::new(bytes));
    let mut reader = decoder.read_info().expect("valid PNG header");
    let mut buf = vec![0u8; reader.output_buffer_size().expect("PNG buffer size")];
    let info = reader.next_frame(&mut buf).expect("decode PNG frame");
    assert_eq!(info.color_type, png::ColorType::Rgba);
    assert_eq!(info.bit_depth, png::BitDepth::Eight);
    buf.truncate(info.buffer_size());
    (info.width, info.height, buf)
}

fn build_rdp8_cache(version: u32, tiles: &[(u64, u16, u16, Vec<u8>)], trailing_zeros: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"RDP8bmp\0");
    out.extend_from_slice(&version.to_le_bytes());
    for (key, w, h, pixels) in tiles {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&w.to_le_bytes());
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(pixels);
    }
    if trailing_zeros {
        out.extend_from_slice(&[0u8; 24]);
    }
    out
}

fn build_bmc_cell(key: u64, w: u16, h: u16, size_field: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&w.to_le_bytes());
    out.extend_from_slice(&h.to_le_bytes());
    out.extend_from_slice(&size_field.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn make_input(id: &str, staged_path: std::path::PathBuf, source_path: &str) -> InputMessage {
    InputMessage {
        input_id: id.into(),
        object_id: Some(json!("obj-1")),
        staged_path,
        companions: Vec::new(),
        metadata: Map::from_iter([("source_path".into(), json!(source_path))]),
    }
}

#[test]
fn rdp8_multi_tile_decoding_exports_verified_pngs_with_exact_pixels() {
    let tmp = tempfile::tempdir().unwrap();
    let output_root = tmp.path().join("out");
    fs::create_dir(&output_root).unwrap();

    // Tile 0: 2x2 BGRX32 (alpha == 0x00 everywhere -> must become opaque 0xFF)
    // Top-left: Red (R=255, G=0, B=0) -> BGRX [0, 0, 255, 0]
    // Top-right: Green (R=0, G=200, B=0) -> BGRX [0, 200, 0, 0]
    // Bottom-left: Blue (R=0, G=0, B=180) -> BGRX [180, 0, 0, 0]
    // Bottom-right: Yellow (R=250, G=240, B=10) -> BGRX [10, 240, 250, 0]
    let tile0_bgrx = vec![
        0, 0, 255, 0, 0, 200, 0, 0, // row 0
        180, 0, 0, 0, 10, 240, 250, 0, // row 1
    ];

    // Tile 1: 64x64 BGRA32 with explicit non-zero alpha (0x80)
    let mut tile1_bgra = Vec::with_capacity(64 * 64 * 4);
    for y in 0..64u8 {
        for x in 0..64u8 {
            tile1_bgra.extend_from_slice(&[x * 4, y * 4, 0xCC, 0x80]);
        }
    }

    let cache_bytes = build_rdp8_cache(
        0x0001_0000,
        &[
            (0x0102_0304_0506_0708, 2, 2, tile0_bgrx),
            (0xFEED_FACE_CAFE_BABE, 64, 64, tile1_bgra),
        ],
        true,
    );
    let cache_path = tmp.path().join("Cache0000.bin");
    fs::write(&cache_path, &cache_bytes).unwrap();

    let config = DecodeConfig {
        output_directory: Some(output_root.clone()),
        ..DecodeConfig::default()
    };
    let input = make_input(
        "rdp8-input-1",
        cache_path,
        "Users/Alice/AppData/Local/Microsoft/Terminal Server Client/Cache/Cache0000.bin",
    );
    let mut sink = CollectingSink::default();
    let stats = decode_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink)
        .expect("decode RDP8 cache");

    assert_eq!(stats.cache_format, Some(CacheFormat::Rdp8PersistentCache));
    assert_eq!(stats.tiles_decoded, 2);
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.derived_files, 2);
    assert_eq!(stats.empty_tiles, 1); // trailing zero sentinel
    assert!(!stats.truncated);
    assert_eq!(sink.artifacts.len(), 2);
    assert_eq!(sink.derived_files.len(), 2);

    // Verify Tile 0 PNG & metadata
    let d0 = &sink.derived_files[0];
    assert_eq!(d0.relationship, "rdp_cache_tile");
    assert_eq!(d0.mime_type, "image/png");
    assert_eq!(d0.name, "tile-000000-0102030405060708.png");
    assert!(d0.path.starts_with(&output_root));
    let disk_bytes0 = fs::read(&d0.path).unwrap();
    assert_eq!(disk_bytes0.len() as u64, d0.size);
    assert_eq!(hex::encode(Sha256::digest(&disk_bytes0)), d0.sha256);

    let (w0, h0, rgba0) = decode_png_file(&d0.path);
    assert_eq!((w0, h0), (2, 2));
    assert_eq!(
        rgba0,
        vec![
            255, 0, 0, 255, 0, 200, 0, 255, // top row
            0, 0, 180, 255, 250, 240, 10, 255, // bottom row
        ]
    );

    let a0 = &sink.artifacts[0];
    assert_eq!(a0.artifact_type, "windows.rdp_bitmap_tile");
    assert_eq!(a0.category, "remote-access");
    assert_eq!(a0.sensitivity, "private");
    assert_eq!(a0.attributes["cache_format"], "rdp8_persistent_cache");
    assert_eq!(a0.attributes["tile_index"], 0);
    assert_eq!(a0.attributes["tile_key_hex"], "0102030405060708");
    assert_eq!(a0.attributes["width"], 2);
    assert_eq!(a0.attributes["height"], 2);
    assert_eq!(a0.attributes["bpp"], 32);
    assert_eq!(a0.attributes["pixel_format"], "bgrx32");
    assert_eq!(a0.attributes["compressed"], false);
    assert_eq!(a0.attributes["sha256"], d0.sha256);
    assert_eq!(a0.attributes["derived_relative_path"], d0.relative_path);
    assert_eq!(a0.attributes["materialized"], true);
    assert_eq!(a0.provenance.byte_offset, 12);
    assert_eq!(a0.provenance.data_byte_offset, 24);
    assert_eq!(a0.provenance.data_byte_length, 16);

    // Verify Tile 1 PNG & preserved alpha
    let d1 = &sink.derived_files[1];
    assert_eq!(d1.name, "tile-000001-feedfacecafebabe.png");
    let (w1, h1, rgba1) = decode_png_file(&d1.path);
    assert_eq!((w1, h1), (64, 64));
    assert_eq!(&rgba1[0..4], &[0xCC, 0, 0, 0x80]); // x=0, y=0
    let last_px = (64 * 64 - 1) * 4;
    assert_eq!(&rgba1[last_px..last_px + 4], &[0xCC, 63 * 4, 63 * 4, 0x80]);
    assert_eq!(sink.artifacts[1].attributes["pixel_format"], "bgra32");

    // Verify private permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(d0.path.parent().unwrap()).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&d0.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }
}

#[test]
fn classic_bmc_decodes_rgb565_bgr24_bgrx32_and_flips_bottom_up_scanlines() {
    let tmp = tempfile::tempdir().unwrap();
    let output_root = tmp.path().join("out");
    fs::create_dir(&output_root).unwrap();

    // 16-bit RGB565 (2x2), stored bottom-up:
    // bottom row (src_y=0): pure Red (0xF800), pure Green (0x07E0)
    // top row (src_y=1): pure Blue (0x001F), White (0xFFFF)
    let mut rgb565_payload = Vec::new();
    for px in [0xF800u16, 0x07E0u16, 0x001Fu16, 0xFFFFu16] {
        rgb565_payload.extend_from_slice(&px.to_le_bytes());
    }

    // 24-bit BGR24 (2x2), stored bottom-up:
    // bottom row: [10, 20, 30], [40, 50, 60]
    // top row: [70, 80, 90], [100, 110, 120]
    let bgr24_payload = vec![
        10, 20, 30, 40, 50, 60, // bottom row
        70, 80, 90, 100, 110, 120, // top row
    ];

    // 32-bit BGRX32 (2x2), stored bottom-up with alpha=0x00:
    // bottom row: [1, 2, 3, 0], [4, 5, 6, 0]
    // top row: [7, 8, 9, 0], [10, 11, 12, 0]
    let bgrx32_payload = vec![
        1, 2, 3, 0, 4, 5, 6, 0, // bottom row
        7, 8, 9, 0, 10, 11, 12, 0, // top row
    ];

    // Prefix with optional 12-byte BMC file header
    let mut bmc = Vec::new();
    bmc.extend_from_slice(b"BMC\0");
    bmc.extend_from_slice(&2u32.to_le_bytes()); // version 2
    bmc.extend_from_slice(&0u32.to_le_bytes()); // no forced bpp
    bmc.extend_from_slice(&build_bmc_cell(
        0x1111,
        2,
        2,
        rgb565_payload.len() as u32,
        &rgb565_payload,
    ));
    bmc.extend_from_slice(&build_bmc_cell(
        0x2222,
        2,
        2,
        bgr24_payload.len() as u32,
        &bgr24_payload,
    ));
    bmc.extend_from_slice(&build_bmc_cell(
        0x3333,
        2,
        2,
        bgrx32_payload.len() as u32,
        &bgrx32_payload,
    ));

    let path = tmp.path().join("bcache24.bmc");
    fs::write(&path, &bmc).unwrap();

    let config = DecodeConfig {
        output_directory: Some(output_root),
        ..DecodeConfig::default()
    };
    let input = make_input("bmc-raw", path, "bcache24.bmc");
    let mut sink = CollectingSink::default();
    let stats = decode_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink)
        .expect("decode classic BMC");

    assert_eq!(stats.cache_format, Some(CacheFormat::ClassicBmc));
    assert_eq!(stats.tiles_decoded, 3);
    assert_eq!(sink.derived_files.len(), 3);

    // Tile 0: RGB565 flipped to top-down -> top row Blue, White; bottom row Red, Green
    let (_, _, rgba0) = decode_png_file(&sink.derived_files[0].path);
    assert_eq!(
        rgba0,
        vec![
            0, 0, 255, 255, 255, 255, 255, 255, // top row
            255, 0, 0, 255, 0, 255, 0, 255, // bottom row
        ]
    );
    assert_eq!(sink.artifacts[0].attributes["bpp"], 16);
    assert_eq!(sink.artifacts[0].attributes["pixel_format"], "rgb565");
    assert_eq!(sink.artifacts[0].attributes["compressed"], false);

    // Tile 1: BGR24 flipped to top-down
    let (_, _, rgba1) = decode_png_file(&sink.derived_files[1].path);
    assert_eq!(
        rgba1,
        vec![
            90, 80, 70, 255, 120, 110, 100, 255, // top row
            30, 20, 10, 255, 60, 50, 40, 255, // bottom row
        ]
    );
    assert_eq!(sink.artifacts[1].attributes["bpp"], 24);
    assert_eq!(sink.artifacts[1].attributes["pixel_format"], "bgr24");

    // Tile 2: BGRX32 flipped to top-down with opaque alpha 0xFF
    let (_, _, rgba2) = decode_png_file(&sink.derived_files[2].path);
    assert_eq!(
        rgba2,
        vec![
            9, 8, 7, 255, 12, 11, 10, 255, // top row
            3, 2, 1, 255, 6, 5, 4, 255, // bottom row
        ]
    );
    assert_eq!(sink.artifacts[2].attributes["bpp"], 32);
    assert_eq!(sink.artifacts[2].attributes["pixel_format"], "bgrx32");
}

#[test]
fn classic_bmc_interleaved_rle_decodes_16bit_24bit_and_32bit_opcodes() {
    let tmp = tempfile::tempdir().unwrap();
    let output_root = tmp.path().join("out");
    fs::create_dir(&output_root).unwrap();

    // 1) 16-bit RLE tile (8x2 = 16 pixels, bottom-up):
    // Row 0 (bottom, 8 px):
    //   REGULAR_COLOR_RUN len=4 color=Red(0xF800) -> 0x64, 0x00, 0xF8
    //   LITE_DITHERED_RUN pairs=2 pelA=Green(0x07E0), pelB=Blue(0x001F) -> 0xE2, 0xE0, 0x07, 0x1F, 0x00
    // Row 1 (top, 8 px):
    //   LITE_SET_FG_FGBG_IMAGE len=8(1 byte mask) fg=0xFFFF mask=0b0000_0101 -> 0xD1, 0xFF, 0xFF, 0x05
    //     bit 0=1 -> prev(Red=0xF800) ^ 0xFFFF = Cyan(0x07FF)
    //     bit 1=0 -> prev(Red=0xF800) = Red
    //     bit 2=1 -> prev(Red=0xF800) ^ 0xFFFF = Cyan(0x07FF)
    //     bit 3=0 -> prev(Red=0xF800) = Red
    //     bit 4=0 -> prev(Green=0x07E0) = Green
    //     bit 5=0 -> prev(Blue=0x001F) = Blue
    //     bit 6=0 -> prev(Green=0x07E0) = Green
    //     bit 7=0 -> prev(Blue=0x001F) = Blue
    let rle_16 = vec![
        0x64, 0x00, 0xF8, // REGULAR_COLOR_RUN 4x Red
        0xE2, 0xE0, 0x07, 0x1F, 0x00, // LITE_DITHERED_RUN 2 pairs (Green, Blue)
        0xD1, 0xFF, 0xFF, 0x05, // LITE_SET_FG_FGBG_IMAGE 8px
    ];
    assert!(rle_16.len() < 8 * 2 * 2);

    // 2) 24-bit RLE tile (4x2 = 8 pixels, bottom-up):
    //   Row 0 (bottom): REGULAR_BG_RUN 2 (2 black px), REGULAR_BG_RUN 2 (insert_fg_pel -> 1 white px, 1 black px)
    //   Row 1 (top): MEGA_MEGA_COLOR_RUN 4 color=[0x10, 0x20, 0x30]
    let rle_24 = vec![
        0x02, // REGULAR_BG_RUN 2 (black, black)
        0x02, // REGULAR_BG_RUN 2 with insert_fg_pel=true (white, black)
        0xF3, 0x04, 0x00, 0x10, 0x20, 0x30, // MEGA_MEGA_COLOR_RUN 4
    ];
    assert!(rle_24.len() < 4 * 2 * 3);

    // 3) 32-bit RLE tile (4x2 = 8 pixels, bottom-up) with high-byte flags (0x80 | 32):
    //   Row 0 (bottom): SPECIAL_WHITE, SPECIAL_BLACK, REGULAR_COLOR_IMAGE 2 ([1,2,3,0], [4,5,6,0])
    //   Row 1 (top): REGULAR_FG_RUN 4 (fg=0xFFFFFFFF -> XOR with row 0!)
    let rle_32 = vec![
        0xFD, // SPECIAL_WHITE ([255,255,255,255])
        0xFE, // SPECIAL_BLACK ([0,0,0,0])
        0x82, 1, 2, 3, 0, 4, 5, 6, 0, // REGULAR_COLOR_IMAGE 2
        0x24, // REGULAR_FG_RUN 4
    ];
    assert!(rle_32.len() < 4 * 2 * 4);

    let mut bmc = Vec::new();
    // Direct cell sequence (no 12-byte BMC file header)
    // Encode tile 0 with explicit 16bpp compressed flag in high byte, tile 1 with 24bpp flag, tile 2 with 32bpp flag
    bmc.extend_from_slice(&build_bmc_cell(
        0xAAAA,
        8,
        2,
        ((0x80u32 | 16) << 24) | (rle_16.len() as u32),
        &rle_16,
    ));
    bmc.extend_from_slice(&build_bmc_cell(
        0xBBBB,
        4,
        2,
        ((0x80u32 | 24) << 24) | (rle_24.len() as u32),
        &rle_24,
    ));
    bmc.extend_from_slice(&build_bmc_cell(
        0xCCCC,
        4,
        2,
        ((0x80u32 | 32) << 24) | (rle_32.len() as u32),
        &rle_32,
    ));

    let path = tmp.path().join("bcache22.bmc");
    fs::write(&path, &bmc).unwrap();

    let config = DecodeConfig {
        output_directory: Some(output_root),
        ..DecodeConfig::default()
    };
    let input = make_input("bmc-rle", path, "bcache22.bmc");
    let mut sink = CollectingSink::default();
    let stats = decode_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink)
        .expect("decode RLE classic BMC");

    assert_eq!(stats.tiles_decoded, 3);
    for a in &sink.artifacts {
        assert_eq!(a.attributes["compressed"], true);
    }

    // Verify 16-bit RLE PNG pixels (top row is row 1 from bottom-up RLE)
    let (w0, h0, rgba0) = decode_png_file(&sink.derived_files[0].path);
    assert_eq!((w0, h0), (8, 2));
    // Top row pixel 0: Cyan (0x07FF -> R=0, G=255, B=255, A=255)
    assert_eq!(&rgba0[0..4], &[0, 255, 255, 255]);
    // Top row pixel 1: Red (255, 0, 0, 255)
    assert_eq!(&rgba0[4..8], &[255, 0, 0, 255]);
    // Top row pixel 2: Cyan
    assert_eq!(&rgba0[8..12], &[0, 255, 255, 255]);
    // Top row pixel 4: Green
    assert_eq!(&rgba0[16..20], &[0, 255, 0, 255]);
    // Top row pixel 5: Blue
    assert_eq!(&rgba0[20..24], &[0, 0, 255, 255]);
    // Bottom row pixel 0: Red
    assert_eq!(&rgba0[32..36], &[255, 0, 0, 255]);

    // Verify 24-bit RLE PNG pixels
    let (_, _, rgba1) = decode_png_file(&sink.derived_files[1].path);
    // Top row: 4x [0x30, 0x20, 0x10, 0xFF]
    assert_eq!(&rgba1[0..4], &[0x30, 0x20, 0x10, 0xFF]);
    // Bottom row: black, black, white, black (testing consecutive BG_RUN insert_fg_pel!)
    assert_eq!(&rgba1[16..20], &[0, 0, 0, 255]);
    assert_eq!(&rgba1[20..24], &[0, 0, 0, 255]);
    assert_eq!(&rgba1[24..28], &[255, 255, 255, 255]);
    assert_eq!(&rgba1[28..32], &[0, 0, 0, 255]);

    // Verify 32-bit RLE PNG pixels
    let (_, _, rgba2) = decode_png_file(&sink.derived_files[2].path);
    // Top row pixel 0: SPECIAL_WHITE ^ 0xFFFFFFFF = [0, 0, 0, 0]
    assert_eq!(&rgba2[0..4], &[0, 0, 0, 0]);
    // Top row pixel 1: SPECIAL_BLACK ^ 0xFFFFFFFF = [255, 255, 255, 255]
    assert_eq!(&rgba2[4..8], &[255, 255, 255, 255]);
    // Bottom row pixel 2: BGR=[1,2,3,0] -> RGBA=[3,2,1,0]
    assert_eq!(&rgba2[24..28], &[3, 2, 1, 0]);
}

#[test]
fn classic_bmc_rle_infers_bpp_without_high_flags_using_filename_hint() {
    let tmp = tempfile::tempdir().unwrap();
    // 64x64 solid blue RGB565 (0x001F) encoded with a single MEGA_MEGA_COLOR_RUN (only 5 bytes!)
    let rle = vec![0xF3, 0x00, 0x10, 0x1F, 0x00]; // 4096 pixels of 0x001F
    let bmc = build_bmc_cell(0x9999, 64, 64, rle.len() as u32, &rle);
    let path = tmp.path().join("bcache22.bmc");
    fs::write(&path, &bmc).unwrap();

    let config = DecodeConfig::default(); // metadata-only
    let input = make_input("bmc-rle-infer", path, "Terminal Server Client/Cache/bcache22.bmc");
    let mut sink = CollectingSink::default();
    let stats = decode_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink)
        .expect("infer 16bpp RLE from bcache22.bmc");

    assert_eq!(stats.tiles_decoded, 1);
    assert_eq!(sink.artifacts[0].attributes["bpp"], 16);
    assert_eq!(sink.artifacts[0].attributes["compressed"], true);
    assert_eq!(sink.artifacts[0].attributes["materialized"], false);
}

#[test]
fn metadata_only_mode_emits_no_derived_files_and_writes_no_pngs() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_bytes = build_rdp8_cache(1, &[(0x42, 4, 4, vec![0x55u8; 4 * 4 * 4])], false);
    let cache_path = tmp.path().join("Cache0001.bin");
    fs::write(&cache_path, &cache_bytes).unwrap();

    let config = DecodeConfig {
        output_directory: None,
        ..DecodeConfig::default()
    };
    let input = make_input("meta-only", cache_path, "Cache0001.bin");
    let mut sink = CollectingSink::default();
    let stats = decode_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink)
        .expect("metadata-only decode");

    assert_eq!(stats.tiles_decoded, 1);
    assert_eq!(stats.derived_files, 0);
    assert_eq!(stats.derived_bytes, 0);
    assert!(sink.derived_files.is_empty());
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["materialized"], false);
    assert!(sink.artifacts[0].attributes.get("derived_relative_path").is_none());
    assert_eq!(
        sink.artifacts[0].attributes["sha256"].as_str().unwrap().len(),
        64
    );
}

#[test]
fn rejects_invalid_magic_oversized_tiles_and_malformed_rle() {
    let tmp = tempfile::tempdir().unwrap();

    // 1) Invalid magic in Cache0000.bin
    let bad_magic = tmp.path().join("Cache0000.bin");
    fs::write(&bad_magic, b"NOTRDP8!\x01\x00\x00\x00hello world").unwrap();
    let mut sink = CollectingSink::default();
    let err = decode_input(
        &make_input("bad-magic", bad_magic, "Cache0000.bin"),
        &DecodeConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "MALFORMED_RDP_CACHE");

    // 2) Oversized tile dimensions in RDP8 (257x64 > 256)
    let oversized_rdp8 = build_rdp8_cache(1, &[(1, 257, 64, vec![0u8; 16])], false);
    let oversized_path = tmp.path().join("Cache0002.bin");
    fs::write(&oversized_path, &oversized_rdp8).unwrap();
    let err = decode_input(
        &make_input("oversized-rdp8", oversized_path, "Cache0002.bin"),
        &DecodeConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "MALFORMED_RDP_CACHE");

    // 3) Oversized tile dimensions in classic .bmc (300x64)
    let oversized_bmc = build_bmc_cell(1, 300, 64, 16, &[0u8; 16]);
    let oversized_bmc_path = tmp.path().join("bcache24.bmc");
    fs::write(&oversized_bmc_path, &oversized_bmc).unwrap();
    let err = decode_input(
        &make_input("oversized-bmc", oversized_bmc_path, "bcache24.bmc"),
        &DecodeConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "MALFORMED_RDP_CACHE");

    // 4) Malformed RLE inputs (never panic!)
    assert!(decode_interleaved_rle(&[], 8, 8, 2).is_err());
    assert!(decode_interleaved_rle(&[0xFF], 8, 8, 2).is_err()); // invalid opcode
    assert!(decode_interleaved_rle(&[0xF3, 0x00, 0x00, 0x00, 0x00], 8, 8, 2).is_err()); // zero mega run
    assert!(decode_interleaved_rle(&[0xF3, 0xFF, 0x00, 0x11, 0x22], 8, 8, 2).is_err()); // overflow 255 > 64
    assert!(decode_interleaved_rle(&[0xF3, 0x40, 0x00, 0x11, 0x22, 0xAA], 8, 8, 2).is_err()); // trailing garbage
    assert!(decode_interleaved_rle(&[0x64, 0x00], 8, 8, 2).is_err()); // truncated color
    assert!(raw_to_rgba8888(&[0u8; 16], 0, 2, 4, false).is_err());
    assert!(raw_to_rgba8888(&[0u8; 16], 257, 2, 4, false).is_err());
}

#[test]
fn enforces_max_tiles_and_max_input_bytes_and_cancellation() {
    let tmp = tempfile::tempdir().unwrap();
    let mut tiles = Vec::new();
    for i in 0..5u64 {
        tiles.push((i + 1, 2, 2, vec![0xAAu8; 16]));
    }
    let cache_bytes = build_rdp8_cache(1, &tiles, false);
    let path = tmp.path().join("Cache0003.bin");
    fs::write(&path, &cache_bytes).unwrap();

    // maxTiles = 3 -> emits 3 tiles + TILE_LIMIT_REACHED warning
    let config = DecodeConfig {
        max_tiles: 3,
        ..DecodeConfig::default()
    };
    let mut sink = CollectingSink::default();
    let stats = decode_input(
        &make_input("max-tiles", path.clone(), "Cache0003.bin"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("bounded decode");
    assert_eq!(stats.tiles_decoded, 3);
    assert!(stats.truncated);
    assert_eq!(sink.warnings.len(), 1);
    assert_eq!(sink.warnings[0].code, "TILE_LIMIT_REACHED");

    // maxInputBytes smaller than file
    let small_config = DecodeConfig {
        max_input_bytes: 32,
        ..DecodeConfig::default()
    };
    let err = decode_input(
        &make_input("too-large", path.clone(), "Cache0003.bin"),
        &small_config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "INPUT_TOO_LARGE");

    // Pre-cancelled
    let cancelled = Arc::new(AtomicBool::new(true));
    let err = decode_input(
        &make_input("cancelled", path, "Cache0003.bin"),
        &DecodeConfig::default(),
        cancelled.clone(),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(cancelled.load(Ordering::Relaxed));
}

#[test]
fn rle_covers_extended_regular_lite_mega_and_special_opcodes() {
    // 16x4 tile (64 pixels) at 16bpp exercising extended runs, SPECIAL_FGBG_1/2,
    // LITE_SET_FG_FG_RUN, MEGA_MEGA_DITHERED_RUN, MEGA_MEGA_COLOR_IMAGE, MEGA_MEGA_BG_RUN.
    let mut rle = Vec::new();
    // Row 0 (16 px):
    //   LITE_SET_FG_FG_RUN len=4 fg=0x00FF -> 0xC4, 0xFF, 0x00 (4 px = 0x00FF)
    rle.extend_from_slice(&[0xC4, 0xFF, 0x00]);
    //   SPECIAL_FGBG_1 (8 px, mask 0x03 -> 2 fg=0x00FF, 6 bg=0x0000) -> 0xF9
    rle.push(0xF9);
    //   MEGA_MEGA_COLOR_IMAGE 4 px -> 0xF4, 0x04, 0x00, [4x 16-bit pixels]
    rle.extend_from_slice(&[0xF4, 0x04, 0x00, 1, 0, 2, 0, 3, 0, 4, 0]);
    // Row 1 (16 px):
    //   SPECIAL_FGBG_2 (8 px, mask 0x05 -> bits 0,2 XOR fg=0x00FF) -> 0xFA
    rle.push(0xFA);
    //   MEGA_MEGA_DITHERED_RUN 4 pairs (8 px) -> 0xF8, 0x04, 0x00, pelA=0x1111, pelB=0x2222
    rle.extend_from_slice(&[0xF8, 0x04, 0x00, 0x11, 0x11, 0x22, 0x22]);
    // Rows 2..3 (32 px):
    //   MEGA_MEGA_BG_RUN 32 -> 0xF0, 0x20, 0x00 (copies row 1 twice!)
    rle.extend_from_slice(&[0xF0, 0x20, 0x00]);

    let decoded = decode_interleaved_rle(&rle, 16, 4, 2).expect("decode extended RLE opcodes");
    assert_eq!(decoded.len(), 16 * 4 * 2);
    // Row 0 px 0..4 == 0x00FF
    assert_eq!(&decoded[0..8], &[0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00]);
    // Row 0 px 4..6 (SPECIAL_FGBG_1 bits 0,1) == 0x00FF, px 6..12 == 0x0000
    assert_eq!(&decoded[8..12], &[0xFF, 0x00, 0xFF, 0x00]);
    assert_eq!(&decoded[12..24], &[0u8; 12]);
    // Row 1 px 0: prev(0x00FF) ^ 0x00FF == 0x0000; px 1: prev(0x00FF) == 0x00FF; px 2: 0x0000
    assert_eq!(&decoded[32..38], &[0x00, 0x00, 0xFF, 0x00, 0x00, 0x00]);
    // Row 1 px 8..16: dithered 0x1111, 0x2222
    assert_eq!(&decoded[48..56], &[0x11, 0x11, 0x22, 0x22, 0x11, 0x11, 0x22, 0x22]);
    // Row 2 copies row 1 exactly
    assert_eq!(&decoded[64..96], &decoded[32..64]);
    // Row 3 copies row 2 exactly
    assert_eq!(&decoded[96..128], &decoded[32..64]);
}

#[cfg(unix)]
#[test]
fn rejects_symlink_input_and_symlink_or_relative_output_directory() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let real_file = tmp.path().join("Cache0000.bin");
    fs::write(&real_file, build_rdp8_cache(1, &[(1, 2, 2, vec![1u8; 16])], false)).unwrap();
    let link_file = tmp.path().join("link-cache.bin");
    symlink(&real_file, &link_file).unwrap();

    let mut sink = CollectingSink::default();
    let err = decode_input(
        &make_input("sym-in", link_file, "Cache0000.bin"),
        &DecodeConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "UNSUPPORTED_INPUT");

    let real_dir = tmp.path().join("real_out");
    fs::create_dir(&real_dir).unwrap();
    let link_dir = tmp.path().join("link_out");
    symlink(&real_dir, &link_dir).unwrap();

    let sym_cfg = DecodeConfig::from_json(&json!({"outputDirectory": link_dir}));
    assert!(matches!(sym_cfg, Err(PluginError::InvalidConfig(_))));

    let rel_cfg = DecodeConfig::from_json(&json!({"outputDirectory": "relative/out"}));
    assert!(matches!(rel_cfg, Err(PluginError::InvalidConfig(_))));
}
