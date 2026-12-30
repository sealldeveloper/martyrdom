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
    Fdt,
    UefiFv,
    CramFs,
    RomFs,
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
            Self::Fdt => "u-boot-fit-fdt",
            Self::UefiFv => "uefi-fv",
            Self::CramFs => "cramfs",
            Self::RomFs => "romfs",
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
    emit_header_firmware_images(
        &mut file,
        file_size,
        bytes_scanned,
        &source,
        config,
        sink,
        &mut stats,
    )?;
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
            CandidateKind::Fdt => 40,
            CandidateKind::UefiFv => 56,
            CandidateKind::CramFs => 64,
            CandidateKind::RomFs => 32,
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
            CandidateKind::Fdt => parse_fdt(&mut file, offset, file_size, &source, bytes_scanned),
            CandidateKind::UefiFv => {
                parse_uefi_fv(&mut file, offset, file_size, &source, bytes_scanned)
            }
            CandidateKind::CramFs => {
                parse_cramfs(&mut file, offset, file_size, &source, bytes_scanned)
            }
            CandidateKind::RomFs => {
                parse_romfs(&mut file, offset, file_size, &source, bytes_scanned)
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
    table[0xd0] = true; // FDT / U-Boot FIT (0xd0 0x0d 0xfe 0xed)
    table[b'_' as usize] = true; // UEFI Firmware Volume ("_FVH" at +0x28)
    table[0x45] = true; // CramFS LE (0x45 0x3d 0xcd 0x28)
    table[0x28] = true; // CramFS BE (0x28 0xcd 0x3d 0x45)
    table[b'-' as usize] = true; // RomFS ("-rom1fs-")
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
    if is_known_non_firmware_header(head, file_size) {
        Ok(Some(filled as u64))
    } else {
        Ok(None)
    }
}

fn is_known_non_firmware_header(head: &[u8], file_size: u64) -> bool {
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
    // ELF: skip ordinary userland ELF binaries, but allow large embedded kernel ELFs
    // (e.g., OpenWrt Octeon/MIPS/ARM/PPC/RISC-V initramfs-kernel.bin) that embed CPIO/SquashFS.
    if head.starts_with(b"\x7fELF") {
        let is_embedded_kernel_elf = head.len() >= 20 && file_size >= 1024 * 1024 && {
            let le = head[5] == 1;
            let e_type = if le {
                u16::from_le_bytes([head[16], head[17]])
            } else {
                u16::from_be_bytes([head[16], head[17]])
            };
            let e_machine = if le {
                u16::from_le_bytes([head[18], head[19]])
            } else {
                u16::from_be_bytes([head[18], head[19]])
            };
            e_type == 2 && matches!(e_machine, 8 | 20 | 21 | 40 | 183 | 243)
        };
        return !is_embedded_kernel_elf;
    }
    // Common desktop/OS binary formats that are never embedded flash firmware layouts
    const MAGICS: &[&[u8]] = &[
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
    let mut counts = [0usize; 10];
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
    counts: &mut [usize; 10],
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
                let major = u16::from_le_bytes(rest[28..30].try_into().unwrap());
                let minor = u16::from_le_bytes(rest[30..32].try_into().unwrap());
                let ok = if major == 4 {
                    let block_size = u32::from_le_bytes(rest[12..16].try_into().unwrap()) as u64;
                    let bytes_used = u64::from_le_bytes(rest[40..48].try_into().unwrap());
                    block_size.is_power_of_two()
                        && (4096..=1024 * 1024).contains(&block_size)
                        && bytes_used >= 96
                        && offset.checked_add(bytes_used).is_some_and(|end| end <= file_size)
                } else if (1..=3).contains(&major) && minor <= 2 {
                    let inodes = u32::from_le_bytes(rest[4..8].try_into().unwrap());
                    let bytes_used = if major == 3 {
                        u64::from_le_bytes(rest[63..71].try_into().unwrap())
                    } else {
                        u32::from_le_bytes(rest[8..12].try_into().unwrap()) as u64
                    };
                    inodes > 0
                        && bytes_used >= 64
                        && offset.checked_add(bytes_used).is_some_and(|end| end <= file_size)
                } else {
                    false
                };
                if ok {
                    CandidateKind::SquashFs
                } else {
                    continue;
                }
            }
            b's' if rest.len() >= 96 && rest.starts_with(b"sqsh") => {
                let major = u16::from_be_bytes(rest[28..30].try_into().unwrap());
                let minor = u16::from_be_bytes(rest[30..32].try_into().unwrap());
                let ok = if major == 4 {
                    let block_size = u32::from_be_bytes(rest[12..16].try_into().unwrap()) as u64;
                    let bytes_used = u64::from_be_bytes(rest[40..48].try_into().unwrap());
                    block_size.is_power_of_two()
                        && (4096..=1024 * 1024).contains(&block_size)
                        && bytes_used >= 96
                        && offset.checked_add(bytes_used).is_some_and(|end| end <= file_size)
                } else if (1..=3).contains(&major) && minor <= 2 {
                    let inodes = u32::from_be_bytes(rest[4..8].try_into().unwrap());
                    let bytes_used = if major == 3 {
                        u64::from_be_bytes(rest[63..71].try_into().unwrap())
                    } else {
                        u32::from_be_bytes(rest[8..12].try_into().unwrap()) as u64
                    };
                    inodes > 0
                        && bytes_used >= 64
                        && offset.checked_add(bytes_used).is_some_and(|end| end <= file_size)
                } else {
                    false
                };
                if ok {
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
            0xd0 if rest.len() >= 40 && rest.starts_with(&[0xd0, 0x0d, 0xfe, 0xed]) => {
                let totalsize = u32::from_be_bytes(rest[4..8].try_into().unwrap()) as u64;
                let version = u32::from_be_bytes(rest[20..24].try_into().unwrap());
                if totalsize >= 40
                    && (16..=17).contains(&version)
                    && offset
                        .checked_add(totalsize)
                        .is_some_and(|end| end <= file_size)
                {
                    CandidateKind::Fdt
                } else {
                    continue;
                }
            }
            b'_' if offset >= 0x28 && rest.len() >= 16 && rest.starts_with(b"_FVH") => {
                let fv_off = offset - 0x28;
                let hdr_len = u16::from_le_bytes(rest[8..10].try_into().unwrap()) as u64;
                if (48..=4096).contains(&hdr_len) && fv_off % 8 == 0 {
                    // Record the start of the FV header (offset - 0x28)
                    let kind = CandidateKind::UefiFv;
                    if !out.contains(&(kind, fv_off)) {
                        let count = &mut counts[kind as usize];
                        if *count >= config.max_matches_per_format {
                            capped.insert(kind);
                        } else {
                            out.insert((kind, fv_off));
                            *count += 1;
                        }
                    }
                    continue;
                } else {
                    continue;
                }
            }
            0x45 if rest.len() >= 64 && rest.starts_with(&[0x45, 0x3d, 0xcd, 0x28]) => {
                let sz = u32::from_le_bytes(rest[4..8].try_into().unwrap()) as u64;
                if sz >= 64
                    && &rest[16..32] == b"Compressed ROMFS"
                    && offset.checked_add(sz).is_some_and(|end| end <= file_size)
                {
                    CandidateKind::CramFs
                } else {
                    continue;
                }
            }
            0x28 if rest.len() >= 64 && rest.starts_with(&[0x28, 0xcd, 0x3d, 0x45]) => {
                let sz = u32::from_be_bytes(rest[4..8].try_into().unwrap()) as u64;
                if sz >= 64
                    && &rest[16..32] == b"Compressed ROMFS"
                    && offset.checked_add(sz).is_some_and(|end| end <= file_size)
                {
                    CandidateKind::CramFs
                } else {
                    continue;
                }
            }
            b'-' if rest.len() >= 32 && rest.starts_with(b"-rom1fs-") => {
                let sz = u32::from_be_bytes(rest[8..12].try_into().unwrap()) as u64;
                if sz >= 32 && offset.checked_add(sz).is_some_and(|end| end <= file_size) {
                    CandidateKind::RomFs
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
    let major = u16_at(28);
    let minor = u16_at(30);
    let (block_size, bytes_used) = if major == 4 {
        let bs = u32_at(12) as u64;
        let bu = u64_at(40);
        if !bs.is_power_of_two() || !(4096..=1024 * 1024).contains(&bs) || bu < 96 {
            return Ok(None);
        }
        (bs, bu)
    } else if (1..=3).contains(&major) && minor <= 2 {
        let inodes = u32_at(4);
        let bu = if major == 3 {
            u64_at(63)
        } else {
            u32_at(8) as u64
        };
        let bs = if major == 3 {
            u32_at(51) as u64
        } else {
            u32_at(51) as u64
        };
        if inodes == 0 || bu < 64 {
            return Ok(None);
        }
        (bs, bu)
    } else {
        return Ok(None);
    };
    if offset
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
    if block_size > 0 {
        insert_u64(&mut attrs, "block_size", block_size);
    }
    insert_u64(&mut attrs, "bytes_used", bytes_used);
    insert_u64(&mut attrs, "inode_count", u32_at(4) as u64);
    insert_u64(&mut attrs, "expected_end", offset + bytes_used);
    confidence(
        &mut attrs,
        "high",
        98,
        "SquashFS magic, version, and declared image bounds are internally consistent",
    );
    let method = format!("validated SquashFS v{major} superblock");
    Ok(Some(make_artifact(
        "storage.filesystem_signature",
        attrs,
        source,
        bytes_scanned,
        &method,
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

#[allow(clippy::too_many_arguments)]
fn emit_header_firmware_images(
    file: &mut File,
    file_size: u64,
    bytes_scanned: u64,
    source: &str,
    config: &ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if stats.artifacts as usize >= config.max_artifacts || file_size < 32 {
        return Ok(());
    }
    let read_len = (file_size as usize).min(512);
    let mut h = vec![0u8; read_len];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut h)?;

    let mut emit = |format: &str,
                    method: &str,
                    hdr_len: u64,
                    extra: Vec<(&str, Value)>,
                    conf_msg: &str|
     -> Result<(), PluginError> {
        if stats.artifacts as usize >= config.max_artifacts {
            return Ok(());
        }
        let mut attrs = Map::new();
        insert_str(&mut attrs, "format", format);
        insert_u64(&mut attrs, "offset", 0);
        insert_u64(&mut attrs, "header_size", hdr_len);
        insert_u64(&mut attrs, "file_size", file_size);
        insert_u64(&mut attrs, "bytes_scanned", bytes_scanned);
        for (k, v) in extra {
            attrs.insert(k.to_owned(), v);
        }
        confidence(&mut attrs, "high", 96, conf_msg);
        sink.artifact(make_artifact(
            "firmware.image",
            attrs,
            source,
            bytes_scanned,
            method,
            0,
            hdr_len,
        ))?;
        stats.record(format);
        Ok(())
    };

    // 1. Microsoft UF2 firmware image (512-byte blocks: 0x0a324655, 0x9e5d5157, end 0x0ab16f30)
    if h.len() >= 512
        && file_size % 512 == 0
        && &h[0..4] == b"UF2\n"
        && u32::from_le_bytes(h[4..8].try_into().unwrap()) == 0x9e5d_5157
        && u32::from_le_bytes(h[508..512].try_into().unwrap()) == 0x0ab1_6f30
    {
        let flags = u32::from_le_bytes(h[8..12].try_into().unwrap());
        let target_addr = u32::from_le_bytes(h[12..16].try_into().unwrap()) as u64;
        let payload_sz = u32::from_le_bytes(h[16..20].try_into().unwrap()) as u64;
        let num_blocks = u32::from_le_bytes(h[24..28].try_into().unwrap()) as u64;
        let family_id = u32::from_le_bytes(h[28..32].try_into().unwrap());
        let family_name = match family_id {
            0xe48b_ff56 => "Raspberry Pi RP2040",
            0xe48b_ff57 => "Raspberry Pi RP2350 (Absolute)",
            0xe48b_ff59 => "Raspberry Pi RP2350 (ARM-S)",
            0xe48b_ff5a => "Raspberry Pi RP2350 (RISC-V)",
            0xbfdd_4eee => "ESP32-S2",
            0xc47e_5767 => "ESP32-S3",
            0x1c5f_21b0 => "ESP32",
            0x5775_5a57 => "STM32F4",
            0xada5_2840 => "Nordic nRF52840",
            0x68ed_2b88 => "Microchip SAMD21",
            0x5511_4460 => "Microchip SAMD51",
            _ => "unknown",
        };
        let mut extra = vec![
            ("target_address", Value::Number(Number::from(target_addr))),
            ("block_payload_bytes", Value::Number(Number::from(payload_sz))),
            ("block_count", Value::Number(Number::from(num_blocks))),
        ];
        if (flags & 0x2000) != 0 {
            extra.push(("family_id", Value::String(format!("{family_id:#010x}"))));
            extra.push(("family_name", Value::String(family_name.to_owned())));
        }
        emit(
            "uf2-firmware",
            "validated Microsoft UF2 firmware container",
            32,
            extra,
            "UF2 block start/second/end magics and 512-byte block alignment are valid",
        )?;
        return Ok(());
    }

    // 2. Broadcom TRX router firmware ("HDR0")
    if h.len() >= 28 && &h[0..4] == b"HDR0" {
        let trx_len = u32::from_le_bytes(h[4..8].try_into().unwrap()) as u64;
        let flags_ver = u32::from_le_bytes(h[12..16].try_into().unwrap());
        let off0 = u32::from_le_bytes(h[16..20].try_into().unwrap()) as u64;
        let off1 = u32::from_le_bytes(h[20..24].try_into().unwrap()) as u64;
        let off2 = u32::from_le_bytes(h[24..28].try_into().unwrap()) as u64;
        if trx_len >= 28 && trx_len <= file_size && off0 >= 28 && off0 <= trx_len {
            emit(
                "broadcom-trx",
                "validated Broadcom TRX firmware header",
                28,
                vec![
                    ("declared_size", Value::Number(Number::from(trx_len))),
                    ("trx_version", Value::Number(Number::from((flags_ver >> 16) as u64))),
                    ("partition_offsets", Value::Array(vec![
                        Value::Number(Number::from(off0)),
                        Value::Number(Number::from(off1)),
                        Value::Number(Number::from(off2)),
                    ])),
                ],
                "Broadcom TRX magic, bounded length, and partition offsets are valid",
            )?;
        }
    }

    // 3. Netgear CHK router firmware ("*#$^")
    if h.len() >= 40 && &h[0..4] == b"*#$^" {
        let hdr_len = u32::from_be_bytes(h[4..8].try_into().unwrap()) as u64;
        let kernel_len = u32::from_be_bytes(h[24..28].try_into().unwrap()) as u64;
        let rootfs_len = u32::from_be_bytes(h[28..32].try_into().unwrap()) as u64;
        if (40..=256).contains(&hdr_len) && hdr_len + kernel_len + rootfs_len <= file_size {
            let board_slice = &h[40..(hdr_len as usize).min(h.len())];
            let board_end = board_slice
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(board_slice.len());
            let board_id = String::from_utf8_lossy(&board_slice[..board_end]).into_owned();
            let mut extra = vec![
                ("kernel_size", Value::Number(Number::from(kernel_len))),
                ("rootfs_size", Value::Number(Number::from(rootfs_len))),
            ];
            if !board_id.is_empty() {
                extra.push(("board_id", Value::String(board_id)));
            }
            emit(
                "netgear-chk",
                "validated Netgear CHK firmware header",
                hdr_len,
                extra,
                "Netgear CHK magic, header length, and kernel/rootfs bounds are valid",
            )?;
        }
    }

    // 4. Linux ARM64 boot executable Image ("ARM\x64" at +0x38)
    if h.len() >= 64 && &h[0x38..0x3c] == b"ARMd" {
        let text_off = u64::from_le_bytes(h[8..16].try_into().unwrap());
        let image_size = u64::from_le_bytes(h[16..24].try_into().unwrap());
        if image_size > 0 && image_size <= 256 * 1024 * 1024 {
            emit(
                "linux-arm64-image",
                "validated Linux ARM64 boot image header",
                64,
                vec![
                    ("text_offset", Value::Number(Number::from(text_off))),
                    ("image_size", Value::Number(Number::from(image_size))),
                    ("architecture", Value::String("arm64".into())),
                ],
                "Linux ARM64 kernel boot magic at +0x38 and bounded image_size are valid",
            )?;
        }
    }

    // 5. Buffalo "bgn\0" router firmware container
    if h.len() >= 32 && &h[0..4] == b"bgn\0" && &h[20..25] == b"start" {
        emit(
            "buffalo-bgn",
            "validated Buffalo bgn firmware container header",
            32,
            vec![("vendor", Value::String("Buffalo".into()))],
            "Buffalo bgn firmware container magic and start tag are valid",
        )?;
    }

    // 6. Netgear DNI/Sercomm/EAX firmware header ("NETGEAR" marker inside first 256 bytes)
    if h.len() >= 256 && h[0..32].iter().take_while(|&&b| b.is_ascii_alphanumeric() || b == b'-').count() >= 4
        && h[0x80..0x100].windows(7).any(|w| w == b"NETGEAR")
    {
        let model_end = h[0..32].iter().position(|&b| b == 0).unwrap_or(0);
        let model = String::from_utf8_lossy(&h[0..model_end]).into_owned();
        if !model.is_empty() && model.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            emit(
                "netgear-firmware",
                "validated Netgear model firmware header",
                256,
                vec![("model", Value::String(model))],
                "Netgear model header and vendor marker are valid",
            )?;
        }
    }

    // 7. ARM Cortex-M bare-metal MCU vector table (SRAM initial SP + odd Thumb vectors in Flash)
    if h.len() >= 32 {
        let sp = u32::from_le_bytes(h[0..4].try_into().unwrap());
        let reset = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let nmi = u32::from_le_bytes(h[8..12].try_into().unwrap());
        let hardfault = u32::from_le_bytes(h[12..16].try_into().unwrap());
        let sp_in_sram = (0x2000_0000..=0x2010_0000).contains(&sp) && (sp & 0x3 == 0 || (sp & 0x3 == 3 && sp.wrapping_add(1) & 0x3 == 0));
        let in_flash = |v: u32| {
            (v & 1) == 1
                && (((0x0800_0000..0x0840_0000).contains(&v))
                    || ((0x0000_0040..0x0040_0000).contains(&v) && (v as u64) < file_size + 0x1000))
        };
        if sp_in_sram && in_flash(reset) && in_flash(nmi) && in_flash(hardfault) {
            let flash_base = reset & 0xFF00_0000;
            if (nmi & 0xFF00_0000) == flash_base && (hardfault & 0xFF00_0000) == flash_base {
                emit(
                    "arm-cortex-m-firmware",
                    "validated ARM Cortex-M vector table",
                    32,
                    vec![
                        ("initial_sp", Value::String(format!("{sp:#010x}"))),
                        ("reset_vector", Value::String(format!("{reset:#010x}"))),
                        ("nmi_vector", Value::String(format!("{nmi:#010x}"))),
                        ("hardfault_vector", Value::String(format!("{hardfault:#010x}"))),
                        ("architecture", Value::String("arm-cortex-m".into())),
                    ],
                    "ARM Cortex-M SRAM initial SP and Thumb Reset/NMI/HardFault vectors are valid",
                )?;
            }
        }
    }

    // 8. CSA Matter OTA Firmware Image (magic 0x1beef11e LE)
    if h.len() >= 16 && u32::from_le_bytes(h[0..4].try_into().unwrap()) == 0x1bee_f11e {
        let total_size = u64::from_le_bytes(h[4..12].try_into().unwrap());
        let header_size = u32::from_le_bytes(h[12..16].try_into().unwrap()) as u64;
        if total_size >= 16
            && total_size <= file_size
            && header_size >= 16
            && header_size <= total_size
        {
            emit(
                "matter-ota",
                "validated CSA Matter OTA firmware image header",
                16 + header_size.min(total_size - 16),
                vec![
                    ("total_size", Value::Number(Number::from(total_size))),
                    ("tlv_header_size", Value::Number(Number::from(header_size))),
                ],
                "CSA Matter OTA magic (0x1beef11e), total_size, and TLV header_size are valid",
            )?;
        }
    }

    // 9. YAFFS2 NAND Flash Filesystem (2048-byte data + 64-byte OOB spare chunks)
    if file_size >= 2112 && file_size % 2112 == 0 {
        let mut ch0 = vec![0u8; 2112];
        file.seek(SeekFrom::Start(0))?;
        if file.read_exact(&mut ch0).is_ok() {
            let obj_type = u32::from_le_bytes(ch0[0..4].try_into().unwrap());
            let parent_id = u32::from_le_bytes(ch0[4..8].try_into().unwrap());
            let pad = u16::from_le_bytes([ch0[8], ch0[9]]);
            let name_bytes = ch0[10..266].split(|&b| b == 0).next().unwrap_or(&[]);
            let valid_name = !name_bytes.is_empty()
                && name_bytes
                    .iter()
                    .all(|&b| b.is_ascii_graphic() || b == b' ');
            let oob = &ch0[2048..2112];
            let valid_tags = [0usize, 2usize].iter().any(|&off| {
                let seq = u32::from_le_bytes(oob[off..off + 4].try_into().unwrap());
                let oid = u32::from_le_bytes(oob[off + 4..off + 8].try_into().unwrap());
                let cid = u32::from_le_bytes(oob[off + 8..off + 12].try_into().unwrap());
                seq >= 0x1000 && seq != 0xFFFF_FFFF && oid >= 1 && oid < 0x1000_0000 && cid == 0
            });
            if (1..=5).contains(&obj_type)
                && parent_id >= 1
                && pad == 0xFFFF
                && valid_name
                && valid_tags
            {
                let mut attrs = base_fs_attributes(file_size, bytes_scanned, 0, "yaffs2");
                insert_u64(&mut attrs, "chunk_size", 2048);
                insert_u64(&mut attrs, "oob_size", 64);
                insert_u64(&mut attrs, "chunk_count", file_size / 2112);
                insert_str(
                    &mut attrs,
                    "first_object_name",
                    &String::from_utf8_lossy(name_bytes),
                );
                confidence(
                    &mut attrs,
                    "high",
                    96,
                    "YAFFS2 2048+64B NAND chunk alignment, object header, and packed tags2 OOB metadata are valid",
                );
                sink.artifact(make_artifact(
                    "storage.filesystem_signature",
                    attrs,
                    source,
                    bytes_scanned,
                    "validated YAFFS2 NAND filesystem image",
                    0,
                    2112,
                ))?;
                stats.record("yaffs2");
            }
        }
    }

    Ok(())
}

fn parse_fdt(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(h) = read_exact_array::<40>(file, offset)? else {
        return Ok(None);
    };
    if h[0..4] != [0xd0, 0x0d, 0xfe, 0xed] {
        return Ok(None);
    }
    let totalsize = u32::from_be_bytes(h[4..8].try_into().unwrap()) as u64;
    let off_dt_struct = u32::from_be_bytes(h[8..12].try_into().unwrap()) as u64;
    let off_dt_strings = u32::from_be_bytes(h[12..16].try_into().unwrap()) as u64;
    let version = u32::from_be_bytes(h[20..24].try_into().unwrap());
    let size_dt_strings = u32::from_be_bytes(h[32..36].try_into().unwrap()) as u64;
    let size_dt_struct = u32::from_be_bytes(h[36..40].try_into().unwrap()) as u64;
    if !(16..=17).contains(&version)
        || totalsize < 40
        || offset.checked_add(totalsize).is_none_or(|e| e > file_size)
        || off_dt_struct < 40
        || off_dt_struct + size_dt_struct > totalsize
        || off_dt_strings + size_dt_strings > totalsize
    {
        return Ok(None);
    }
    let mut attrs = Map::new();
    insert_str(&mut attrs, "format", "u-boot-fit-fdt");
    insert_u64(&mut attrs, "offset", offset);
    insert_u64(&mut attrs, "total_size", totalsize);
    insert_u64(&mut attrs, "fdt_version", version as u64);
    insert_u64(&mut attrs, "struct_size", size_dt_struct);
    insert_u64(&mut attrs, "strings_size", size_dt_strings);
    insert_u64(&mut attrs, "file_size", file_size);
    insert_u64(&mut attrs, "bytes_scanned", bytes_scanned);
    confidence(
        &mut attrs,
        "high",
        98,
        "FDT/FIT magic, version, totalsize, and struct/strings block bounds are valid",
    );
    Ok(Some(make_artifact(
        "firmware.image",
        attrs,
        source,
        bytes_scanned,
        "validated U-Boot FIT / Flattened Device Tree header",
        offset,
        40,
    )))
}

fn parse_uefi_fv(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(h) = read_exact_array::<56>(file, offset)? else {
        return Ok(None);
    };
    if &h[0x28..0x2c] != b"_FVH" {
        return Ok(None);
    }
    let fv_len = u64::from_le_bytes(h[0x20..0x28].try_into().unwrap());
    let hdr_len = u16::from_le_bytes(h[0x30..0x32].try_into().unwrap()) as usize;
    let revision = h[0x37];
    if fv_len < 64
        || offset.checked_add(fv_len).is_none_or(|e| e > file_size)
        || !(48..=4096).contains(&hdr_len)
        || hdr_len % 2 != 0
        || offset.checked_add(hdr_len as u64).is_none_or(|e| e > file_size)
        || revision == 0
    {
        return Ok(None);
    }
    let mut full_hdr = vec![0u8; hdr_len];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut full_hdr)?;
    let sum: u16 = full_hdr
        .chunks_exact(2)
        .fold(0u16, |acc, c| acc.wrapping_add(u16::from_le_bytes([c[0], c[1]])));
    if sum != 0 {
        return Ok(None);
    }
    let g = &h[0x10..0x20];
    let guid = format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes(g[0..4].try_into().unwrap()),
        u16::from_le_bytes(g[4..6].try_into().unwrap()),
        u16::from_le_bytes(g[6..8].try_into().unwrap()),
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    );
    let mut attrs = Map::new();
    insert_str(&mut attrs, "format", "uefi-fv");
    insert_u64(&mut attrs, "offset", offset);
    insert_u64(&mut attrs, "volume_length", fv_len);
    insert_u64(&mut attrs, "header_length", hdr_len as u64);
    insert_u64(&mut attrs, "revision", revision as u64);
    insert_str(&mut attrs, "filesystem_guid", &guid);
    attrs.insert("header_checksum_valid".into(), Value::Bool(true));
    insert_u64(&mut attrs, "file_size", file_size);
    insert_u64(&mut attrs, "bytes_scanned", bytes_scanned);
    confidence(
        &mut attrs,
        "high",
        99,
        "UEFI Firmware Volume _FVH signature, length bounds, and 16-bit header checksum are valid",
    );
    Ok(Some(make_artifact(
        "firmware.image",
        attrs,
        source,
        bytes_scanned,
        "validated UEFI Firmware Volume header",
        offset,
        hdr_len as u64,
    )))
}

fn parse_cramfs(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(h) = read_exact_array::<64>(file, offset)? else {
        return Ok(None);
    };
    let (little, sz) = if h[0..4] == [0x45, 0x3d, 0xcd, 0x28] {
        (true, u32::from_le_bytes(h[4..8].try_into().unwrap()) as u64)
    } else if h[0..4] == [0x28, 0xcd, 0x3d, 0x45] {
        (false, u32::from_be_bytes(h[4..8].try_into().unwrap()) as u64)
    } else {
        return Ok(None);
    };
    if &h[16..32] != b"Compressed ROMFS" || sz < 64 || offset.checked_add(sz).is_none_or(|e| e > file_size) {
        return Ok(None);
    }
    let mut attrs = base_fs_attributes(file_size, bytes_scanned, offset, "cramfs");
    insert_str(&mut attrs, "endianness", if little { "little" } else { "big" });
    insert_u64(&mut attrs, "declared_size", sz);
    confidence(
        &mut attrs,
        "high",
        98,
        "CramFS magic, signature string, and declared size bounds are valid",
    );
    Ok(Some(make_artifact(
        "storage.filesystem_signature",
        attrs,
        source,
        bytes_scanned,
        "validated CramFS superblock",
        offset,
        64,
    )))
}

fn parse_romfs(
    file: &mut File,
    offset: u64,
    file_size: u64,
    source: &str,
    bytes_scanned: u64,
) -> Result<Option<Artifact>, PluginError> {
    let Some(h) = read_exact_array::<32>(file, offset)? else {
        return Ok(None);
    };
    if &h[0..8] != b"-rom1fs-" {
        return Ok(None);
    }
    let sz = u32::from_be_bytes(h[8..12].try_into().unwrap()) as u64;
    if sz < 32 || offset.checked_add(sz).is_none_or(|e| e > file_size) {
        return Ok(None);
    }
    let vol_end = h[16..32].iter().position(|&b| b == 0).unwrap_or(16);
    let vol_name = String::from_utf8_lossy(&h[16..16 + vol_end]).into_owned();
    let mut attrs = base_fs_attributes(file_size, bytes_scanned, offset, "romfs");
    insert_u64(&mut attrs, "declared_size", sz);
    if !vol_name.is_empty() {
        insert_str(&mut attrs, "volume_name", &vol_name);
    }
    confidence(
        &mut attrs,
        "high",
        97,
        "RomFS magic and declared size bounds are valid",
    );
    Ok(Some(make_artifact(
        "storage.filesystem_signature",
        attrs,
        source,
        bytes_scanned,
        "validated RomFS superblock",
        offset,
        32,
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
    #[test]
    fn detects_matter_ota_and_squashfs_v2_be() {
        let tmp = tempfile::tempdir().unwrap();
        // 1. Matter OTA (96 bytes)
        let mut m = vec![0u8; 96];
        m[0..4].copy_from_slice(&0x1bee_f11eu32.to_le_bytes());
        m[4..12].copy_from_slice(&96u64.to_le_bytes());
        m[12..16].copy_from_slice(&72u32.to_le_bytes());
        let mp = tmp.path().join("matter.ota");
        std::fs::write(&mp, &m).unwrap();
        let mut sink = CollectingSink::default();
        let input = InputMessage {
            input_id: "1".into(),
            object_id: None,
            staged_path: mp,
            metadata: Map::new(),
            companions: Vec::new(),
        };
        let stats = parse_input(&input, &ParseConfig::default(), &AtomicBool::new(false), &mut sink).unwrap();
        assert_eq!(stats.artifacts, 1);
        assert_eq!(sink.artifacts[0].attributes.get("format").and_then(Value::as_str), Some("matter-ota"));

        // 2. SquashFS v2 BE (128 bytes)
        let mut sq = vec![0u8; 128];
        sq[0..4].copy_from_slice(b"sqsh");
        sq[4..8].copy_from_slice(&12u32.to_be_bytes()); // inodes
        sq[8..12].copy_from_slice(&128u32.to_be_bytes()); // bytes_used
        sq[28..30].copy_from_slice(&2u16.to_be_bytes()); // major=2
        sq[30..32].copy_from_slice(&0u16.to_be_bytes()); // minor=0
        let sp = tmp.path().join("sq2.bin");
        std::fs::write(&sp, &sq).unwrap();
        let mut sink2 = CollectingSink::default();
        let input2 = InputMessage {
            input_id: "2".into(),
            object_id: None,
            staged_path: sp,
            metadata: Map::new(),
            companions: Vec::new(),
        };
        let stats2 = parse_input(&input2, &ParseConfig::default(), &AtomicBool::new(false), &mut sink2).unwrap();
        assert_eq!(stats2.artifacts, 1);
        assert_eq!(sink2.artifacts[0].attributes.get("filesystem").and_then(Value::as_str), Some("squashfs"));
        assert_eq!(sink2.artifacts[0].attributes.get("version_major").and_then(Value::as_u64), Some(2));
    }
}
