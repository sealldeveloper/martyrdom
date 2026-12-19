use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
    sync::atomic::{AtomicBool, Ordering},
};

use serde_json::{Map, Number, Value};

use crate::model::{
    Artifact, ByteRange, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats,
    PluginError, Provenance, Warning,
};

const OVERLAP: usize = 128;

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_messages: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_messages
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CandidateKind {
    EspPartition,
    SquashFs,
    Ubi,
    Jffs2,
    Cpio,
    UImage,
}

impl CandidateKind {
    fn name(self) -> &'static str {
        match self {
            Self::EspPartition => "esp32-partition-entry",
            Self::SquashFs => "squashfs",
            Self::Ubi => "ubi",
            Self::Jffs2 => "jffs2",
            Self::Cpio => "cpio-newc",
            Self::UImage => "u-boot-uimage",
        }
    }
}

#[derive(Debug, Clone)]
struct EspPartition {
    entry_offset: u64,
    partition_type: u8,
    subtype: u8,
    offset: u64,
    size: u64,
    label: String,
    flags: u32,
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    let file_size = metadata.len();
    if file_size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: file_size,
            limit: config.max_input_bytes,
        });
    }
    let scan_limit = file_size.min(config.max_scan_bytes);
    let source = source_path(input);
    if file_size < 12 {
        return Ok(ParseStats {
            bytes_scanned: scan_limit,
            scan_complete: true,
            ..ParseStats::default()
        });
    }
    if let Some(head_len) = fast_reject_non_firmware(&input.staged_path, file_size)? {
        sink.progress(
            head_len,
            Some(head_len),
            "Skipped non-firmware file after header check",
        )?;
        return Ok(ParseStats {
            bytes_scanned: head_len,
            scan_complete: true,
            ..ParseStats::default()
        });
    }
    let (candidates, bytes_scanned, capped) = scan_candidates(
        &input.staged_path,
        file_size,
        scan_limit,
        config,
        cancelled,
        sink,
    )?;
    let scan_complete = bytes_scanned >= file_size;
    let mut stats = ParseStats {
        bytes_scanned,
        scan_complete,
        ..ParseStats::default()
    };

    if !scan_complete {
        warn(
            sink,
            &mut stats,
            "SCAN_TRUNCATED",
            format!(
                "scanned the first {bytes_scanned} of {file_size} bytes; signatures after the bounded window were not examined"
            ),
        )?;
    }
    for kind in capped {
        warn(
            sink,
            &mut stats,
            "MATCH_LIMIT",
            format!(
                "candidate collection for {} reached maxMatchesPerFormat={}",
                kind.name(),
                config.max_matches_per_format
            ),
        )?;
    }

    let mut file = File::open(&input.staged_path)?;
    let esp_partitions =
        validate_esp_partitions(&mut file, file_size, bytes_scanned, &candidates, cancelled)?;
    emit_esp_layout(
        input,
        &source,
        file_size,
        bytes_scanned,
        &esp_partitions,
        &mut file,
        config,
        cancelled,
        sink,
        &mut stats,
    )?;

    for (kind, offset) in candidates {
        check_cancelled(cancelled)?;
        if stats.artifacts as usize >= config.max_artifacts {
            break;
        }
        let required_header = match kind {
            CandidateKind::EspPartition => 32,
            CandidateKind::SquashFs => 96,
            CandidateKind::Ubi => 64,
            CandidateKind::Jffs2 => 12,
            CandidateKind::Cpio => 110,
            CandidateKind::UImage => 64,
        };
        if offset.saturating_add(required_header) > bytes_scanned {
            continue;
        }
        let artifact = match kind {
            CandidateKind::EspPartition => Ok(None),
            CandidateKind::SquashFs => {
                parse_squashfs(&mut file, offset, file_size, &source, bytes_scanned)
            }
            CandidateKind::Ubi => parse_ubi(&mut file, offset, file_size, &source, bytes_scanned),
            CandidateKind::Jffs2 => {
                parse_jffs2(&mut file, offset, file_size, &source, bytes_scanned)
            }
            CandidateKind::Cpio => parse_cpio(&mut file, offset, file_size, &source, bytes_scanned),
            CandidateKind::UImage => {
                parse_uimage(&mut file, offset, file_size, &source, bytes_scanned)
            }
        }?;
        if let Some(artifact) = artifact {
            let label = artifact
                .attributes
                .get("format")
                .or_else(|| artifact.attributes.get("filesystem"))
                .and_then(Value::as_str)
                .unwrap_or("firmware")
                .to_owned();
            sink.artifact(artifact)?;
            stats.record(&label);
        }
    }
    if stats.artifacts as usize >= config.max_artifacts {
        warn(
            sink,
            &mut stats,
            "ARTIFACT_LIMIT",
            format!(
                "artifact output reached maxArtifacts={}",
                config.max_artifacts
            ),
        )?;
    }
    if let Some(declared) =
        metadata_u64(&input.metadata, &["size", "declared_size", "declaredSize"])
    {
        if declared > file_size {
            warn(
                sink,
                &mut stats,
                "PARTIAL_INPUT",
                format!(
                    "staged input contains {file_size} bytes but coordinator metadata declares {declared} bytes"
                ),
            )?;
        }
    }
    sink.progress(
        bytes_scanned,
        Some(scan_limit),
        "Firmware layout characterization complete",
    )?;
    Ok(stats)
}

const CANDIDATE_FIRST_BYTE: [bool; 256] = {
    let mut table = [false; 256];
    table[0xaa] = true; // ESP32 partition entry (0xaa 0x50)
    table[b'h' as usize] = true; // SquashFS little-endian ("hsqs")
    table[b's' as usize] = true; // SquashFS big-endian ("sqsh")
    table[b'U' as usize] = true; // UBI ("UBI#")
    table[0x85] = true; // JFFS2 (0x85 0x19)
    table[b'0' as usize] = true; // CPIO newc ("070701" / "070702")
    table[0x27] = true; // U-Boot uImage (0x27 0x05 0x19 0x56)
    table
};

/// Inspect the first 4 KiB of the staged file. If it clearly identifies a
/// standard non-firmware format (executable, image, media, document, database,
/// registry hive, archive, VM container, or plain text), skip scanning the
/// remainder of the file immediately.
fn fast_reject_non_firmware(
    path: &std::path::Path,
    file_size: u64,
) -> Result<Option<u64>, PluginError> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 4096];
    let mut filled = 0usize;
    let target = (file_size as usize).min(buf.len());
    while filled < target {
        match file.read(&mut buf[filled..target])? {
            0 => break,
            n => filled += n,
        }
    }
    let head = &buf[..filled];
    if is_known_non_firmware_header(head) {
        Ok(Some(filled as u64))
    } else {
        Ok(None)
    }
}

fn is_known_non_firmware_header(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    // Windows PE executable (MZ + valid PE\0\0 header within first 4 KiB)
    if head.starts_with(b"MZ") && head.len() >= 0x40 {
        let pe_off = u32::from_le_bytes(head[0x3c..0x40].try_into().unwrap()) as usize;
        if pe_off.checked_add(4).is_some_and(|end| end <= head.len())
            && &head[pe_off..pe_off + 4] == b"PE\0\0"
        {
            return true;
        }
    }
    // Common desktop/OS binary formats that are never embedded flash firmware layouts
    const MAGICS: &[&[u8]] = &[
        b"\x7fELF",
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"%PDF-",
        b"SQLite format 3\0",
        b"regf",
        b"ElfFile\0",
        b"\x4c\x00\x00\x00\x01\x14\x02\x00", // Windows LNK
        b"MAM\x04",                           // Windows Prefetch (compressed)
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", // OLE2 / MSI / Office
        b"PK\x03\x04",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a\x07",
        b"MSCF\x00\x00\x00\x00",
        b"MSWIM\0\0\0",
        b"KDMV",
        b"QFI\xfb",
        b"vhdxfile",
        b"OggS",
        b"fLaC",
        b"\x1a\x45\xdf\xa3", // Matroska / WebM
        b"ID3",
        b"\x00asm\x01\x00\x00\x00", // WebAssembly
    ];
    if MAGICS.iter().any(|magic| head.starts_with(magic)) {
        return true;
    }
    // RIFF containers (WAV / AVI / WebP)
    if head.len() >= 12
        && head.starts_with(b"RIFF")
        && matches!(&head[8..12], b"WAVE" | b"AVI " | b"WEBP")
    {
        return true;
    }
    // ISO Base Media (MP4 / MOV / M4A)
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        return true;
    }
    // Windows Prefetch (uncompressed SCCA at offset 4)
    if head.len() >= 8 && &head[4..8] == b"SCCA" {
        return true;
    }
    // Plain UTF-8 text (JSON, XML, HTML, config, logs), excluding CPIO ASCII headers
    if head.len() >= 16
        && !head.contains(&0)
        && !head.starts_with(b"070701")
        && !head.starts_with(b"070702")
        && std::str::from_utf8(head).is_ok_and(|text| {
            !text.contains("070701")
                && !text.contains("070702")
                && text.bytes().all(|b| {
                    b == b'\t' || b == b'\n' || b == b'\r' || b >= 0x20
                })
        })
    {
        return true;
    }
    false
}

fn scan_candidates(
    path: &std::path::Path,
    file_size: u64,
    scan_limit: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<(BTreeSet<(CandidateKind, u64)>, u64, BTreeSet<CandidateKind>), PluginError> {
    let mut file = File::open(path)?;
    let mut candidates = BTreeSet::new();
    let mut counts = [0usize; 6];
    let mut capped = BTreeSet::new();
    let mut window = vec![0_u8; OVERLAP + config.scan_chunk_bytes];
    let mut carry_len = 0usize;
    let mut consumed = 0_u64;
    let mut next_progress = config.progress_interval_bytes;
    while consumed < scan_limit {
        check_cancelled(cancelled)?;
        let want = usize::try_from((scan_limit - consumed).min(config.scan_chunk_bytes as u64))
            .unwrap_or(config.scan_chunk_bytes);
        let read = file.read(&mut window[carry_len..carry_len + want])?;
        if read == 0 {
            break;
        }
        let total = carry_len + read;
        let base = consumed.saturating_sub(carry_len as u64);
        scan_window(
            &window[..total],
            base,
            consumed,
            file_size,
            config,
            &mut candidates,
            &mut counts,
            &mut capped,
        );
        consumed += read as u64;
        let keep = total.min(OVERLAP);
        window.copy_within(total - keep..total, 0);
        carry_len = keep;
        if consumed >= next_progress {
            sink.progress(
                consumed,
                Some(scan_limit),
                "Scanning bounded firmware signature window",
            )?;
            next_progress = next_progress.saturating_add(config.progress_interval_bytes);
        }
    }
    Ok((candidates, consumed, capped))
}

#[allow(clippy::too_many_arguments)]
fn scan_window(
    bytes: &[u8],
    base: u64,
    new_data_start: u64,
    file_size: u64,
    config: &ParseConfig,
    out: &mut BTreeSet<(CandidateKind, u64)>,
    counts: &mut [usize; 6],
    capped: &mut BTreeSet<CandidateKind>,
) {
    let min_offset = new_data_start.saturating_sub(OVERLAP as u64);
    let start_index = usize::try_from(min_offset.saturating_sub(base)).unwrap_or(bytes.len());
    for index in start_index..bytes.len() {
        let first = bytes[index];
        if !CANDIDATE_FIRST_BYTE[first as usize] {
            continue;
        }
        let rest = &bytes[index..];
        let offset = base + index as u64;
        let kind = match first {
            0xaa if rest.len() >= 32
                && rest[1] == 0x50
                && parse_esp_partition(&rest[..32], offset, file_size).is_some() =>
            {
                CandidateKind::EspPartition
            }
            b'h' if rest.len() >= 96 && rest.starts_with(b"hsqs") => {
                let block_size = u32::from_le_bytes(rest[12..16].try_into().unwrap()) as u64;
                let major = u16::from_le_bytes(rest[28..30].try_into().unwrap());
                let bytes_used = u64::from_le_bytes(rest[40..48].try_into().unwrap());
                if major == 4
                    && block_size.is_power_of_two()
                    && (4096..=1024 * 1024).contains(&block_size)
                    && bytes_used >= 96
                    && offset.checked_add(bytes_used).is_some_and(|end| end <= file_size)
                {
                    CandidateKind::SquashFs
                } else {
                    continue;
                }
            }
            b's' if rest.len() >= 96 && rest.starts_with(b"sqsh") => {
                let block_size = u32::from_be_bytes(rest[12..16].try_into().unwrap()) as u64;
                let major = u16::from_be_bytes(rest[28..30].try_into().unwrap());
                let bytes_used = u64::from_be_bytes(rest[40..48].try_into().unwrap());
                if major == 4
                    && block_size.is_power_of_two()
                    && (4096..=1024 * 1024).contains(&block_size)
                    && bytes_used >= 96
                    && offset.checked_add(bytes_used).is_some_and(|end| end <= file_size)
                {
                    CandidateKind::SquashFs
                } else {
                    continue;
                }
            }
            b'U' if rest.len() >= 64 && rest.starts_with(b"UBI#") && rest[4] == 1 => {
                let vid = u32::from_be_bytes(rest[16..20].try_into().unwrap()) as u64;
                let data = u32::from_be_bytes(rest[20..24].try_into().unwrap()) as u64;
                if vid >= 64 && data > vid && data <= 1024 * 1024 && vid % 8 == 0 && data % 8 == 0 {
                    CandidateKind::Ubi
                } else {
                    continue;
                }
            }
            0x85 if rest.len() >= 12 && rest[1] == 0x19 => {
                let total_length = u32::from_le_bytes(rest[4..8].try_into().unwrap()) as u64;
                let expected_crc = u32::from_le_bytes(rest[8..12].try_into().unwrap());
                if (12..=16 * 1024 * 1024).contains(&total_length)
                    && offset
                        .checked_add(total_length)
                        .is_some_and(|end| end <= file_size)
                    && crc32(&rest[..8]) == expected_crc
                {
                    CandidateKind::Jffs2
                } else {
                    continue;
                }
            }
            b'0' if rest.len() >= 110
                && (rest.starts_with(b"070701") || rest.starts_with(b"070702")) =>
            {
                if parse_hex_u64(&rest[94..102]).is_some_and(|n| (1..=4096).contains(&n)) {
                    CandidateKind::Cpio
                } else {
                    continue;
                }
            }
            0x27 if rest.len() >= 64 && rest.starts_with(&[0x27, 0x05, 0x19, 0x56]) => {
                let payload_size = u32::from_be_bytes(rest[12..16].try_into().unwrap()) as u64;
                if payload_size > 0
                    && offset
                        .checked_add(64 + payload_size)
                        .is_some_and(|end| end <= file_size)
                {
                    CandidateKind::UImage
                } else {
                    continue;
                }
            }
            _ => continue,
        };
        if out.contains(&(kind, offset)) {
            continue;
        }
        let count = &mut counts[kind as usize];
        if *count >= config.max_matches_per_format {
            capped.insert(kind);
            continue;
        }
        out.insert((kind, offset));
        *count += 1;
    }
}

fn validate_esp_partitions(
    file: &mut File,
    file_size: u64,
    bytes_scanned: u64,
    candidates: &BTreeSet<(CandidateKind, u64)>,
    cancelled: &AtomicBool,
) -> Result<Vec<EspPartition>, PluginError> {
    let mut partitions = Vec::new();
    for (_, offset) in candidates
        .iter()
        .filter(|(kind, _)| *kind == CandidateKind::EspPartition)
    {
        check_cancelled(cancelled)?;
        if offset.saturating_add(32) > bytes_scanned {
            continue;
        }
        let Some(header) = read_exact_array::<32>(file, *offset)? else {
            continue;
        };
        if let Some(partition) = parse_esp_partition(&header, *offset, file_size) {
            partitions.push(partition);
        }
    }
    partitions.sort_by_key(|entry| entry.entry_offset);
    Ok(partitions)
}

fn parse_esp_partition(header: &[u8], entry_offset: u64, file_size: u64) -> Option<EspPartition> {
    if header.len() < 32 || header[0..2] != [0xaa, 0x50] {
        return None;
    }
    let partition_type = header[2];
    if partition_type > 1 {
        return None;
    }
    let subtype = header[3];
    let offset = u32::from_le_bytes(header[4..8].try_into().ok()?) as u64;
    let size = u32::from_le_bytes(header[8..12].try_into().ok()?) as u64;
    if size == 0 || offset < 0x1000 || offset.checked_add(size)? > file_size {
        return None;
    }
    let label_bytes = &header[12..28];
    let end = label_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(label_bytes.len());
    if end == 0
        || !label_bytes[..end]
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return None;
    }
    let label = String::from_utf8(label_bytes[..end].to_vec()).ok()?;
    let flags = u32::from_le_bytes(header[28..32].try_into().ok()?);
    Some(EspPartition {
        entry_offset,
        partition_type,
        subtype,
        offset,
        size,
        label,
        flags,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_esp_layout(
    input: &InputMessage,
    source: &str,
    file_size: u64,
    bytes_scanned: u64,
    partitions: &[EspPartition],
    file: &mut File,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mut groups: Vec<Vec<&EspPartition>> = Vec::new();
    for partition in partitions {
        match groups.last_mut() {
            Some(group)
                if group.last().is_some_and(|previous| {
                    previous.entry_offset + 32 == partition.entry_offset
                }) =>
            {
                group.push(partition)
            }
            _ => groups.push(vec![partition]),
        }
    }
    for group in groups {
        check_cancelled(cancelled)?;
        if stats.artifacts as usize >= config.max_artifacts {
            return Ok(());
        }
        let table_offset = group[0].entry_offset;
        let terminator_offset = group.last().unwrap().entry_offset + 32;
        if terminator_offset.saturating_add(2) > bytes_scanned {
            continue;
        }
        let terminator = read_exact_array::<2>(file, terminator_offset)?
            .is_some_and(|bytes| bytes == [0xff, 0xff] || bytes == [0xeb, 0xeb]);
        if !terminator {
            continue;
        }
        let mut attrs = base_attributes(input, file_size, bytes_scanned, table_offset);
        insert_str(&mut attrs, "format", "esp32-partition-table");
        insert_u64(&mut attrs, "table_offset", table_offset);
        insert_u64(&mut attrs, "partition_count", group.len() as u64);
        insert_str(&mut attrs, "confidence", "high");
        insert_u64(&mut attrs, "confidence_score", 95);
        insert_str(
            &mut attrs,
            "reason",
            "consecutive ESP-IDF partition entries with valid bounds, labels, and table terminator",
        );
        let table_len = group.len() as u64 * 32 + 2;
        sink.artifact(make_artifact(
            "firmware.image",
            attrs,
            source,
            bytes_scanned,
            "validated ESP-IDF partition-table structure",
            table_offset,
            table_len,
        ))?;
        stats.record("esp32-partition-table");

        for (index, partition) in group.iter().enumerate() {
            if stats.artifacts as usize >= config.max_artifacts {
                return Ok(());
            }
            let mut attrs =
                base_attributes(input, file_size, bytes_scanned, partition.entry_offset);
            insert_str(&mut attrs, "scheme", "esp32-partition-table");
            insert_u64(&mut attrs, "table_offset", table_offset);
            insert_u64(&mut attrs, "entry_index", index as u64);
            insert_u64(
                &mut attrs,
                "partition_type",
                partition.partition_type as u64,
            );
            insert_str(
                &mut attrs,
                "partition_type_name",
                if partition.partition_type == 0 {
                    "application"
                } else {
                    "data"
                },
            );
            insert_u64(&mut attrs, "subtype", partition.subtype as u64);
            insert_u64(&mut attrs, "partition_offset", partition.offset);
            insert_u64(&mut attrs, "partition_size", partition.size);
            insert_str(&mut attrs, "label", &partition.label);
            insert_u64(&mut attrs, "flags", partition.flags as u64);
            attrs.insert("encrypted".into(), Value::Bool(partition.flags & 1 != 0));
            insert_str(&mut attrs, "confidence", "high");
            insert_u64(&mut attrs, "confidence_score", 95);
            insert_str(
                &mut attrs,
                "reason",
                "validated ESP-IDF partition entry within the staged image bounds",
            );
            sink.artifact(make_artifact(
                "firmware.partition",
                attrs,
                source,
                bytes_scanned,
                "validated ESP-IDF partition entry",
                partition.entry_offset,
                32,
            ))?;
            stats.record("esp32-partition");

            if partition.partition_type == 0
                && (stats.artifacts as usize) < config.max_artifacts
                && partition.offset.saturating_add(24) <= bytes_scanned
            {
                if let Some(artifact) = parse_esp_app(
                    file,
                    partition.offset,
                    partition.size,
                    file_size,
                    source,
                    bytes_scanned,
                    input,
                )? {
                    sink.artifact(artifact)?;
                    stats.record("esp32-application-image");
                }
            }
        }
    }
    if partitions.is_empty() && file_size >= 24 {
        if let Some(artifact) =
            parse_esp_app(file, 0, file_size, file_size, source, bytes_scanned, input)?
        {
            sink.artifact(artifact)?;
            stats.record("esp32-application-image");
        }
    }
    Ok(())
}

fn parse_esp_app(
    file: &mut File,
    offset: u64,
    partition_size: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
    input: &InputMessage,
) -> Result<Option<Artifact>, PluginError> {
    let Some(header) = read_exact_array::<24>(file, offset)? else {
        return Ok(None);
    };
    if header[0] != 0xe9 || !(1..=16).contains(&header[1]) {
        return Ok(None);
    }
    let entry_address = u32::from_le_bytes(header[4..8].try_into().unwrap()) as u64;
    let mut attrs = base_attributes(input, file_size, bytes_scanned, offset);
    insert_str(&mut attrs, "format", "esp32-application-image");
    insert_u64(&mut attrs, "image_offset", offset);
    insert_u64(&mut attrs, "partition_size", partition_size);
    insert_u64(&mut attrs, "segment_count", header[1] as u64);
    insert_u64(&mut attrs, "flash_mode", header[2] as u64);
    insert_u64(&mut attrs, "flash_size_frequency", header[3] as u64);
    insert_u64(&mut attrs, "entry_address", entry_address);
    insert_str(
        &mut attrs,
        "confidence",
        if offset == 0 { "medium" } else { "high" },
    );
    insert_u64(
        &mut attrs,
        "confidence_score",
        if offset == 0 { 80 } else { 95 },
    );
    insert_str(
        &mut attrs,
        "reason",
        if offset == 0 {
            "ESP image magic and plausible segment count at the start of the staged file"
        } else {
            "ESP image magic and plausible segment count at a validated application partition offset"
        },
    );
    Ok(Some(make_artifact(
        "firmware.image",
        attrs,
        source,
        bytes_scanned,
        "validated ESP application image header",
        offset,
        24,
    )))
}

fn parse_squashfs(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(h) = read_exact_array::<96>(file, offset)? else {
        return Ok(None);
    };
    let little = &h[0..4] == b"hsqs";
    let big = &h[0..4] == b"sqsh";
    if !little && !big {
        return Ok(None);
    }
    let u16_at = |start| {
        if little {
            u16::from_le_bytes(h[start..start + 2].try_into().unwrap())
        } else {
            u16::from_be_bytes(h[start..start + 2].try_into().unwrap())
        }
    };
    let u32_at = |start| {
        if little {
            u32::from_le_bytes(h[start..start + 4].try_into().unwrap())
        } else {
            u32::from_be_bytes(h[start..start + 4].try_into().unwrap())
        }
    };
    let u64_at = |start| {
        if little {
            u64::from_le_bytes(h[start..start + 8].try_into().unwrap())
        } else {
            u64::from_be_bytes(h[start..start + 8].try_into().unwrap())
        }
    };
    let block_size = u32_at(12) as u64;
    let major = u16_at(28);
    let minor = u16_at(30);
    let bytes_used = u64_at(40);
    if major != 4
        || !block_size.is_power_of_two()
        || !(4096..=1024 * 1024).contains(&block_size)
        || bytes_used < 96
        || offset
            .checked_add(bytes_used)
            .is_none_or(|end| end > file_size)
    {
        return Ok(None);
    }
    let mut attrs = base_fs_attributes(file_size, bytes_scanned, offset, "squashfs");
    insert_str(
        &mut attrs,
        "endianness",
        if little { "little" } else { "big" },
    );
    insert_u64(&mut attrs, "version_major", major as u64);
    insert_u64(&mut attrs, "version_minor", minor as u64);
    insert_u64(&mut attrs, "block_size", block_size);
    insert_u64(&mut attrs, "bytes_used", bytes_used);
    insert_u64(&mut attrs, "inode_count", u32_at(4) as u64);
    insert_u64(&mut attrs, "expected_end", offset + bytes_used);
    confidence(
        &mut attrs,
        "high",
        98,
        "SquashFS magic, version, block size, and declared image bounds are internally consistent",
    );
    Ok(Some(make_artifact(
        "storage.filesystem_signature",
        attrs,
        source,
        bytes_scanned,
        "validated SquashFS v4 superblock",
        offset,
        96,
    )))
}

fn parse_ubi(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(h) = read_exact_array::<64>(file, offset)? else {
        return Ok(None);
    };
    if &h[0..4] != b"UBI#" || h[4] != 1 {
        return Ok(None);
    }
    let vid = u32::from_be_bytes(h[16..20].try_into().unwrap()) as u64;
    let data = u32::from_be_bytes(h[20..24].try_into().unwrap()) as u64;
    if vid < 64 || data <= vid || data > 1024 * 1024 || vid % 8 != 0 || data % 8 != 0 {
        return Ok(None);
    }
    let mut attrs = base_fs_attributes(file_size, bytes_scanned, offset, "ubi");
    insert_u64(&mut attrs, "version", h[4] as u64);
    insert_u64(
        &mut attrs,
        "erase_counter",
        u64::from_be_bytes(h[8..16].try_into().unwrap()),
    );
    insert_u64(&mut attrs, "vid_header_offset", vid);
    insert_u64(&mut attrs, "data_offset", data);
    insert_u64(
        &mut attrs,
        "image_sequence",
        u32::from_be_bytes(h[24..28].try_into().unwrap()) as u64,
    );
    confidence(
        &mut attrs,
        "high",
        95,
        "UBI erase-counter header magic, version, and aligned header offsets are valid",
    );
    Ok(Some(make_artifact(
        "storage.filesystem_signature",
        attrs,
        source,
        bytes_scanned,
        "validated UBI erase-counter header",
        offset,
        64,
    )))
}

fn parse_jffs2(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(h) = read_exact_array::<12>(file, offset)? else {
        return Ok(None);
    };
    if h[0..2] != [0x85, 0x19] {
        return Ok(None);
    }
    let node_type = u16::from_le_bytes(h[2..4].try_into().unwrap());
    let total_length = u32::from_le_bytes(h[4..8].try_into().unwrap()) as u64;
    let expected_crc = u32::from_le_bytes(h[8..12].try_into().unwrap());
    if total_length < 12
        || total_length > 16 * 1024 * 1024
        || offset
            .checked_add(total_length)
            .is_none_or(|end| end > file_size)
        || crc32(&h[..8]) != expected_crc
    {
        return Ok(None);
    }
    let mut attrs = base_fs_attributes(file_size, bytes_scanned, offset, "jffs2");
    insert_str(&mut attrs, "endianness", "little");
    insert_u64(&mut attrs, "node_type", node_type as u64);
    insert_u64(&mut attrs, "node_length", total_length);
    insert_u64(&mut attrs, "expected_end", offset + total_length);
    attrs.insert("header_crc_valid".into(), Value::Bool(true));
    confidence(
        &mut attrs,
        "high",
        98,
        "JFFS2 magic, bounded node length, and header CRC are valid",
    );
    Ok(Some(make_artifact(
        "storage.filesystem_signature",
        attrs,
        source,
        bytes_scanned,
        "validated JFFS2 node header",
        offset,
        12,
    )))
}

fn parse_cpio(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(h) = read_exact_array::<110>(file, offset)? else {
        return Ok(None);
    };
    if &h[..6] != b"070701" && &h[..6] != b"070702" {
        return Ok(None);
    }
    let Some(filesize) = parse_hex_u64(&h[54..62]) else {
        return Ok(None);
    };
    let Some(namesize) = parse_hex_u64(&h[94..102]) else {
        return Ok(None);
    };
    if namesize == 0 || namesize > 4096 {
        return Ok(None);
    }
    let name_offset = offset + 110;
    if name_offset
        .checked_add(namesize)
        .is_none_or(|end| end > file_size)
    {
        return Ok(None);
    }
    let Some(name) = read_exact_at(file, name_offset, namesize as usize)? else {
        return Ok(None);
    };
    if name.last() != Some(&0)
        || !name[..name.len() - 1]
            .iter()
            .all(|b| b.is_ascii_graphic() || *b == b' ')
    {
        return Ok(None);
    }
    let data_offset = offset + align4(110 + namesize);
    let end = data_offset.checked_add(align4(filesize));
    if end.is_none_or(|end| end > file_size) {
        return Ok(None);
    }
    let mut attrs = base_fs_attributes(file_size, bytes_scanned, offset, "cpio-newc");
    insert_str(
        &mut attrs,
        "variant",
        if &h[..6] == b"070702" {
            "newc-crc"
        } else {
            "newc"
        },
    );
    insert_str(
        &mut attrs,
        "first_entry_name",
        &String::from_utf8_lossy(&name[..name.len() - 1]),
    );
    insert_u64(&mut attrs, "first_entry_size", filesize);
    insert_u64(&mut attrs, "first_entry_data_offset", data_offset);
    confidence(
        &mut attrs,
        "high",
        96,
        "CPIO newc header fields, bounded name, NUL terminator, and first entry extent are valid",
    );
    Ok(Some(make_artifact(
        "storage.filesystem_signature",
        attrs,
        source,
        bytes_scanned,
        "validated CPIO newc archive header",
        offset,
        110 + namesize,
    )))
}

fn parse_uimage(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(mut h) = read_exact_array::<64>(file, offset)? else {
        return Ok(None);
    };
    if h[0..4] != [0x27, 0x05, 0x19, 0x56] {
        return Ok(None);
    }
    let stored_crc = u32::from_be_bytes(h[4..8].try_into().unwrap());
    h[4..8].fill(0);
    let payload_size = u32::from_be_bytes(h[12..16].try_into().unwrap()) as u64;
    if crc32(&h) != stored_crc
        || payload_size == 0
        || offset
            .checked_add(64 + payload_size)
            .is_none_or(|end| end > file_size)
    {
        return Ok(None);
    }
    let name_bytes = &h[32..64];
    let end = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    let name = String::from_utf8_lossy(&name_bytes[..end]).to_string();
    let mut attrs = Map::new();
    insert_str(&mut attrs, "format", "u-boot-uimage");
    insert_u64(&mut attrs, "offset", offset);
    insert_u64(&mut attrs, "header_size", 64);
    insert_u64(&mut attrs, "payload_size", payload_size);
    insert_u64(&mut attrs, "total_size", 64 + payload_size);
    insert_u64(
        &mut attrs,
        "load_address",
        u32::from_be_bytes(h[16..20].try_into().unwrap()) as u64,
    );
    insert_u64(
        &mut attrs,
        "entry_address",
        u32::from_be_bytes(h[20..24].try_into().unwrap()) as u64,
    );
    insert_u64(&mut attrs, "os_code", h[28] as u64);
    insert_u64(&mut attrs, "architecture_code", h[29] as u64);
    insert_u64(&mut attrs, "image_type_code", h[30] as u64);
    insert_u64(&mut attrs, "compression_code", h[31] as u64);
    if !name.is_empty() {
        insert_str(&mut attrs, "name", &name);
    }
    attrs.insert("header_crc_valid".into(), Value::Bool(true));
    insert_u64(&mut attrs, "file_size", file_size);
    insert_u64(&mut attrs, "bytes_scanned", bytes_scanned);
    confidence(
        &mut attrs,
        "high",
        99,
        "U-Boot legacy image magic, header CRC, and payload bounds are valid",
    );
    Ok(Some(make_artifact(
        "firmware.image",
        attrs,
        source,
        bytes_scanned,
        "validated U-Boot legacy image header",
        offset,
        64,
    )))
}

fn make_artifact(
    artifact_type: &str,
    attributes: Map<String, Value>,
    source: &str,
    bytes_examined: u64,
    method: &str,
    offset: u64,
    length: u64,
) -> Artifact {
    Artifact {
        artifact_type: artifact_type.into(),
        category: "firmware".into(),
        attributes,
        provenance: Provenance {
            source: source.into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            detection_method: method.into(),
            bytes_examined,
            byte_ranges: vec![ByteRange { offset, length }],
        },
        sensitivity: "normal".into(),
    }
}

fn base_attributes(
    input: &InputMessage,
    file_size: u64,
    bytes_scanned: u64,
    offset: u64,
) -> Map<String, Value> {
    let mut attrs = Map::new();
    insert_u64(&mut attrs, "offset", offset);
    insert_u64(&mut attrs, "file_size", file_size);
    insert_u64(&mut attrs, "bytes_scanned", bytes_scanned);
    if let Some(id) = input.object_id.clone() {
        attrs.insert("source_object_id".into(), id);
    }
    attrs
}

fn base_fs_attributes(
    file_size: u64,
    bytes_scanned: u64,
    offset: u64,
    filesystem: &str,
) -> Map<String, Value> {
    let mut attrs = Map::new();
    insert_str(&mut attrs, "filesystem", filesystem);
    insert_u64(&mut attrs, "offset", offset);
    insert_u64(&mut attrs, "file_size", file_size);
    insert_u64(&mut attrs, "bytes_scanned", bytes_scanned);
    attrs
}

fn confidence(attrs: &mut Map<String, Value>, level: &str, score: u64, reason: &str) {
    insert_str(attrs, "confidence", level);
    insert_u64(attrs, "confidence_score", score);
    insert_str(attrs, "reason", reason);
}
fn insert_str(attrs: &mut Map<String, Value>, key: &str, value: &str) {
    attrs.insert(key.into(), Value::String(value.to_owned()));
}
fn insert_u64(attrs: &mut Map<String, Value>, key: &str, value: u64) {
    attrs.insert(key.into(), Value::Number(Number::from(value)));
}

fn read_exact_array<const N: usize>(
    file: &mut File,
    offset: u64,
) -> Result<Option<[u8; N]>, PluginError> {
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = [0u8; N];
    let mut filled = 0;
    while filled < N {
        match file.read(&mut bytes[filled..])? {
            0 => return Ok(None),
            read => filled += read,
        }
    }
    Ok(Some(bytes))
}

fn read_exact_at(
    file: &mut File,
    offset: u64,
    length: usize,
) -> Result<Option<Vec<u8>>, PluginError> {
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; length];
    let mut filled = 0;
    while filled < length {
        match file.read(&mut bytes[filled..])? {
            0 => return Ok(None),
            read => filled += read,
        }
    }
    Ok(Some(bytes))
}

fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    u64::from_str_radix(text, 16).ok()
}
fn align4(value: u64) -> u64 {
    (value + 3) & !3
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc = CRC32_TABLE[((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            input
                .staged_path
                .to_str()
                .unwrap_or("<non-utf8-staged-path>")
        })
        .to_owned()
}
fn metadata_u64(metadata: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|key| {
        metadata.get(*key).and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
        })
    })
}
fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
fn warn(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: String,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message,
    })?;
    stats.warnings += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc32_matches_standard_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
    #[test]
    fn invalid_esp_partition_is_rejected() {
        assert!(parse_esp_partition(&[0; 32], 0, 4096).is_none());
    }
}
