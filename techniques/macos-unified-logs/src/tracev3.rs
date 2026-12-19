//! macOS Unified Log (`.tracev3`) binary chunk stream parser.
//!
//! Supports:
//! - `0x00001000` HeaderChunk (Mach timebase, wall clock, boot UUID, OS/hardware metadata)
//! - `0x00006001` CatalogChunk (UUID table, subsystem/category string table, process info entries)
//! - `0x00006003` SimpleDump (standalone log record)
//! - `0x00006004` FirehoseChunk (log/activity/signpost/trace/loss tracepoints + inline items)
//! - `0x0000600b` OversizeChunk (oversized payload correlation by data reference)
//! - `0x0000600d` ChunkSet (LZ4 `bv41`/`bv4-` compressed sub-chunk container)

use std::{
    collections::HashMap,
    sync::atomic::AtomicBool,
};

use serde_json::{Map, json};

use crate::{
    lz4::decompress_chunkset,
    model::{
        Artifact, ArtifactSink, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
        Provenance, Warning, check_cancelled, format_uuid_bytes, truncate_utf8,
    },
    time::{HeaderClock, MachTimebase, TimesyncStore},
    uuidtext::{ItemValue, TracepointItem, UuidTextStore, format_os_log_message},
};

pub const CHUNK_HEADER: u32 = 0x0000_1000;
pub const CHUNK_CATALOG: u32 = 0x0000_6001;
pub const CHUNK_CHUNKDATA: u32 = 0x0000_6002;
pub const CHUNK_SIMPLEDUMP: u32 = 0x0000_6003;
pub const CHUNK_FIREHOSE: u32 = 0x0000_6004;
pub const CHUNK_STATEDUMP: u32 = 0x0000_6005;
pub const CHUNK_OVERSIZE: u32 = 0x0000_600b;
pub const CHUNK_CHUNKSET: u32 = 0x0000_600d;

pub const HEADER_SUBCHUNK_CONTINUOUS_TIME: u32 = 0x0000_6100;
pub const HEADER_SUBCHUNK_SYSTEM_INFO: u32 = 0x0000_6101;
pub const HEADER_SUBCHUNK_GENERATION: u32 = 0x0000_6102;
pub const HEADER_SUBCHUNK_TIMEZONE: u32 = 0x0000_6103;

const MAX_CATALOG_PROC_INFOS: usize = 65_536;
const MAX_EXTRA_UUIDS: usize = 4_096;
const MAX_SUBSYSTEMS_PER_PROC: usize = 16_384;
const MAX_OVERSIZE_ENTRIES: usize = 16_384;
const MAX_PENDING_OVERSIZE: usize = 4_096;

#[derive(Debug, Clone, Default)]
pub struct TraceHeader {
    pub timebase: MachTimebase,
    pub continuous_time: u64,
    pub wall_secs: i64,
    pub wall_usecs: u32,
    pub tz_offset_minutes: i32,
    pub daylight_saving: i32,
    pub flags: u32,
    pub boot_uuid: Option<[u8; 16]>,
    pub os_build: Option<String>,
    pub hardware_model: Option<String>,
    pub timezone_path: Option<String>,
}

impl TraceHeader {
    pub fn clock(&self) -> Option<HeaderClock> {
        HeaderClock::from_header(
            self.continuous_time,
            self.wall_secs,
            self.wall_usecs,
            self.timebase,
        )
    }
}

#[derive(Debug, Clone)]
pub struct CatalogProcessInfo {
    pub proc_id_first: u64,
    pub pid: u32,
    pub euid: u32,
    pub main_uuid: Option<[u8; 16]>,
    pub dsc_uuid: Option<[u8; 16]>,
    pub extra_uuids: Vec<[u8; 16]>,
    pub subsystems: HashMap<u16, (String, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct Catalog {
    pub uuids: Vec<[u8; 16]>,
    pub proc_by_pair: HashMap<(u64, u32), CatalogProcessInfo>,
    pub proc_by_pid: HashMap<u32, CatalogProcessInfo>,
}

impl Catalog {
    fn lookup_proc(&self, proc_id_first: u64, pid: u32) -> Option<&CatalogProcessInfo> {
        self.proc_by_pair
            .get(&(proc_id_first, pid))
            .or_else(|| self.proc_by_pid.get(&pid))
    }
}

#[derive(Debug, Clone)]
struct OversizePayload {
    public_data: Vec<u8>,
    private_data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PendingOversizeEvent {
    proc_id_first: u64,
    pid: u32,
    oversize_ref: u16,
    continuous_time: u64,
    thread_id: u64,
    euid: Option<u32>,
    process_image_path: Option<String>,
    subsystem: Option<String>,
    category: Option<String>,
    event_type: &'static str,
    log_level: &'static str,
    format_string: Option<String>,
    sender_uuid: Option<[u8; 16]>,
    activity_id: Option<u64>,
    has_private_data: bool,
    fallback_items: Vec<TracepointItem>,
    provenance_offset: u64,
}

pub struct ParseContext<'a> {
    pub source_path: &'a str,
    pub input_id: &'a str,
    pub sha256: &'a str,
    pub config: &'a ParseConfig,
    pub cancelled: &'a AtomicBool,
    pub timesync: &'a TimesyncStore,
    pub uuidtext: &'a mut UuidTextStore,
}

struct StreamState {
    header: Option<TraceHeader>,
    catalog: Catalog,
    oversize_by_key: HashMap<(u64, u32, u16), OversizePayload>,
    oversize_by_ref: HashMap<u16, OversizePayload>,
    pending_oversize: Vec<PendingOversizeEvent>,
    stats: ParseStats,
    limit_reached: bool,
}

impl StreamState {
    fn new(bytes_read: u64, timesync_loaded: u64) -> Self {
        Self {
            header: None,
            catalog: Catalog::default(),
            oversize_by_key: HashMap::new(),
            oversize_by_ref: HashMap::new(),
            pending_oversize: Vec::new(),
            stats: ParseStats {
                bytes_read,
                timesync_files_loaded: timesync_loaded,
                ..Default::default()
            },
            limit_reached: false,
        }
    }

    fn emit_warning(
        &mut self,
        sink: &mut dyn ArtifactSink,
        code: &str,
        message: String,
    ) -> Result<(), PluginError> {
        self.stats.warnings += 1;
        sink.warning(Warning {
            code: code.to_owned(),
            message,
        })
    }

    fn flush_warnings(
        &mut self,
        sink: &mut dyn ArtifactSink,
        warnings: &mut Vec<Warning>,
    ) -> Result<(), PluginError> {
        for w in warnings.drain(..) {
            self.stats.warnings += 1;
            sink.warning(w)?;
        }
        Ok(())
    }

    fn lookup_oversize(
        &self,
        proc_id_first: u64,
        pid: u32,
        data_ref: u16,
    ) -> Option<&OversizePayload> {
        self.oversize_by_key
            .get(&(proc_id_first, pid, data_ref))
            .or_else(|| self.oversize_by_ref.get(&data_ref))
    }
}

/// Parses a complete `.tracev3` byte slice, emitting `macos.unified_log` artifacts to `sink`.
pub fn parse_tracev3_stream(
    bytes: &[u8],
    ctx: &mut ParseContext<'_>,
    sink: &mut dyn ArtifactSink,
    initial_warnings: Vec<Warning>,
) -> Result<ParseStats, PluginError> {
    check_cancelled(ctx.cancelled)?;
    if bytes.len() < 16 {
        return Err(PluginError::Malformed(
            "input is smaller than 16-byte tracev3 chunk header".into(),
        ));
    }

    let first_tag = read_u32_le(bytes, 0).unwrap_or(0);
    if !is_known_chunk_tag(first_tag) {
        return Err(PluginError::Malformed(format!(
            "unrecognized tracev3 leading chunk tag 0x{first_tag:08x}"
        )));
    }

    let mut state = StreamState::new(bytes.len() as u64, ctx.timesync.files_loaded());
    let mut pending_warnings = initial_warnings;
    state.flush_warnings(sink, &mut pending_warnings)?;

    parse_chunk_sequence(bytes, 0, false, &mut state, ctx, sink)?;

    // Flush any pending oversize events that referenced a 0x600b chunk appearing later in the file.
    flush_pending_oversize(&mut state, ctx, sink)?;

    state.stats.uuidtext_files_loaded = ctx.uuidtext.files_loaded();

    sink.progress(
        bytes.len() as u64,
        Some(bytes.len() as u64),
        "macOS Unified Log (.tracev3) parsing complete",
    )?;

    Ok(state.stats)
}

fn is_known_chunk_tag(tag: u32) -> bool {
    matches!(
        tag,
        CHUNK_HEADER
            | CHUNK_CATALOG
            | CHUNK_CHUNKDATA
            | CHUNK_SIMPLEDUMP
            | CHUNK_FIREHOSE
            | CHUNK_STATEDUMP
            | CHUNK_OVERSIZE
            | CHUNK_CHUNKSET
    )
}

fn align8(n: usize) -> Option<usize> {
    n.checked_add(7).map(|v| v & !7)
}

fn parse_chunk_sequence(
    bytes: &[u8],
    base_file_offset: u64,
    inside_chunkset: bool,
    state: &mut StreamState,
    ctx: &mut ParseContext<'_>,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    // Inside a decompressed ChunkSet, pre-scan 0x600b OversizeChunks first so
    // Firehose tracepoints correlate immediately regardless of inner chunk order.
    if inside_chunkset {
        let mut scan_pos = 0usize;
        while scan_pos + 16 <= bytes.len() {
            check_cancelled(ctx.cancelled)?;
            let tag = read_u32_le(bytes, scan_pos).unwrap_or(0);
            let data_size = read_u64_le(bytes, scan_pos + 8).unwrap_or(0);
            let Ok(data_len) = usize::try_from(data_size) else {
                break;
            };
            let Some(payload_end) = scan_pos.checked_add(16).and_then(|v| v.checked_add(data_len))
            else {
                break;
            };
            if payload_end > bytes.len() {
                break;
            }
            if tag == CHUNK_OVERSIZE {
                let payload = &bytes[scan_pos + 16..payload_end];
                parse_oversize_chunk(payload, state);
            }
            let Some(aligned) = align8(data_len) else {
                break;
            };
            let Some(next_pos) = scan_pos.checked_add(16).and_then(|v| v.checked_add(aligned))
            else {
                break;
            };
            if next_pos <= scan_pos {
                break;
            }
            scan_pos = next_pos;
        }
    }

    let mut pos = 0usize;
    while pos < bytes.len() {
        check_cancelled(ctx.cancelled)?;
        if state.limit_reached {
            break;
        }

        if bytes.len() - pos < 16 {
            if !bytes[pos..].iter().all(|&b| b == 0) {
                state.emit_warning(
                    sink,
                    "TRUNCATED_CHUNK_HEADER",
                    format!(
                        "truncated trailing chunk header ({} bytes remaining at offset {})",
                        bytes.len() - pos,
                        base_file_offset.saturating_add(pos as u64)
                    ),
                )?;
            }
            break;
        }

        let tag = read_u32_le(bytes, pos).unwrap_or(0);
        let _subtag = read_u32_le(bytes, pos + 4).unwrap_or(0);
        let data_size = read_u64_le(bytes, pos + 8).unwrap_or(0);

        if tag == 0 && data_size == 0 && bytes[pos..].iter().all(|&b| b == 0) {
            break;
        }

        let chunk_offset = if inside_chunkset {
            base_file_offset
        } else {
            base_file_offset.saturating_add(pos as u64)
        };

        let Ok(data_len) = usize::try_from(data_size) else {
            state.emit_warning(
                sink,
                "INVALID_CHUNK_SIZE",
                format!(
                    "chunk 0x{tag:08x} at offset {chunk_offset} has invalid length {data_size}"
                ),
            )?;
            break;
        };

        let Some(payload_start) = pos.checked_add(16) else {
            break;
        };
        let Some(payload_end) = payload_start.checked_add(data_len) else {
            state.emit_warning(
                sink,
                "INVALID_CHUNK_SIZE",
                format!("chunk 0x{tag:08x} at offset {chunk_offset} length overflow"),
            )?;
            break;
        };

        if payload_end > bytes.len() {
            state.emit_warning(
                sink,
                "TRUNCATED_CHUNK_PAYLOAD",
                format!(
                    "chunk 0x{tag:08x} at offset {chunk_offset} declares {data_len} bytes but only {} remain",
                    bytes.len().saturating_sub(payload_start)
                ),
            )?;
            // Attempt best-effort partial parsing only if it's a header/firehose chunk? Safer to stop cleanly on truncated chunk.
            break;
        }

        let payload = &bytes[payload_start..payload_end];
        state.stats.chunks_parsed += 1;

        match tag {
            CHUNK_HEADER => {
                if let Some(header) = parse_header_chunk(payload) {
                    state.header = Some(header);
                } else {
                    state.emit_warning(
                        sink,
                        "MALFORMED_HEADER_CHUNK",
                        format!("truncated HeaderChunk at offset {chunk_offset}"),
                    )?;
                }
            }
            CHUNK_CATALOG => {
                let (catalog, embedded_offset) = parse_catalog_chunk(payload);
                state.catalog = catalog;
                if let Some(emb) = embedded_offset
                    && emb < payload.len()
                {
                    parse_chunk_sequence(
                        &payload[emb..],
                        chunk_offset.saturating_add(16 + emb as u64),
                        false,
                        state,
                        ctx,
                        sink,
                    )?;
                }
            }
            CHUNK_OVERSIZE => {
                if !inside_chunkset {
                    parse_oversize_chunk(payload, state);
                }
            }
            CHUNK_SIMPLEDUMP => {
                parse_simpledump_chunk(payload, chunk_offset, state, ctx, sink)?;
            }
            CHUNK_FIREHOSE => {
                parse_firehose_chunk(payload, chunk_offset, state, ctx, sink)?;
            }
            CHUNK_CHUNKSET => {
                if inside_chunkset {
                    state.emit_warning(
                        sink,
                        "NESTED_CHUNKSET_SKIPPED",
                        format!("skipped nested 0x600d ChunkSet at offset {chunk_offset}"),
                    )?;
                } else {
                    match decompress_chunkset(payload, ctx.config.max_decompressed_chunk_bytes) {
                        Ok(decompressed) => {
                            parse_chunk_sequence(
                                &decompressed,
                                chunk_offset,
                                true,
                                state,
                                ctx,
                                sink,
                            )?;
                        }
                        Err(err) => {
                            state.emit_warning(
                                sink,
                                "CHUNKSET_DECOMPRESS_ERROR",
                                format!(
                                    "failed to decompress 0x600d ChunkSet at offset {chunk_offset}: {err}"
                                ),
                            )?;
                        }
                    }
                }
            }
            CHUNK_CHUNKDATA => {
                if !inside_chunkset && payload.len() >= 16 {
                    let inner_tag = read_u32_le(payload, 0).unwrap_or(0);
                    if is_known_chunk_tag(inner_tag) {
                        parse_chunk_sequence(
                            payload,
                            chunk_offset.saturating_add(16),
                            true,
                            state,
                            ctx,
                            sink,
                        )?;
                    }
                }
            }
            CHUNK_STATEDUMP => {
                // Statedump chunks are non-log state snapshots; skip cleanly.
            }
            _ => {
                // Unknown chunk tag: skip using its declared aligned data length.
            }
        }

        let Some(aligned) = align8(data_len) else {
            break;
        };
        let Some(next_pos) = payload_start.checked_add(aligned) else {
            break;
        };
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    Ok(())
}

/// Parses a `0x00001000` HeaderChunk payload.
pub fn parse_header_chunk(payload: &[u8]) -> Option<TraceHeader> {
    if payload.len() < 0x28 {
        return None;
    }
    let numer = read_u32_le(payload, 0x00)?;
    let denom = read_u32_le(payload, 0x04)?;
    let mut continuous_time = read_u64_le(payload, 0x08)?;
    let wall_secs = read_i64_le(payload, 0x10)?;
    let wall_usecs = read_u32_le(payload, 0x18)?;
    let tz_offset_minutes = read_i32_le(payload, 0x1C)?;
    let daylight_saving = read_i32_le(payload, 0x20)?;
    let flags = read_u32_le(payload, 0x24)?;

    let mut boot_uuid = None;
    let mut os_build = None;
    let mut hardware_model = None;
    let mut timezone_path = None;

    let mut pos = 0x28usize;
    while pos + 8 <= payload.len() {
        let sub_tag = read_u32_le(payload, pos).unwrap_or(0);
        let sub_size = read_u32_le(payload, pos + 4).unwrap_or(0) as usize;
        let Some(sub_start) = pos.checked_add(8) else {
            break;
        };
        let Some(sub_end) = sub_start.checked_add(sub_size) else {
            break;
        };
        if sub_end > payload.len() {
            break;
        }
        let sub = &payload[sub_start..sub_end];
        match sub_tag {
            HEADER_SUBCHUNK_CONTINUOUS_TIME => {
                if let Some(ct) = read_u64_le(sub, 0)
                    && continuous_time == 0
                {
                    continuous_time = ct;
                }
            }
            HEADER_SUBCHUNK_SYSTEM_INFO => {
                if sub.len() >= 0x18 {
                    let b = extract_nul_string(&sub[0x08..0x18]);
                    if !b.is_empty() {
                        os_build = Some(b);
                    }
                }
                if sub.len() >= 0x38 {
                    let m = extract_nul_string(&sub[0x18..0x38]);
                    if !m.is_empty() {
                        hardware_model = Some(m);
                    }
                }
            }
            HEADER_SUBCHUNK_GENERATION => {
                if sub.len() >= 16 {
                    let mut u = [0u8; 16];
                    u.copy_from_slice(&sub[0..16]);
                    boot_uuid = Some(u);
                }
            }
            HEADER_SUBCHUNK_TIMEZONE => {
                let tz = extract_nul_string(&sub[..sub.len().min(0x30)]);
                if !tz.is_empty() {
                    timezone_path = Some(tz);
                }
            }
            _ => {}
        }

        let Some(aligned) = align8(sub_size) else {
            break;
        };
        let Some(next) = sub_start.checked_add(aligned) else {
            break;
        };
        if next <= pos {
            break;
        }
        pos = next;
    }

    Some(TraceHeader {
        timebase: MachTimebase::normalized(numer, denom),
        continuous_time,
        wall_secs,
        wall_usecs,
        tz_offset_minutes,
        daylight_saving,
        flags,
        boot_uuid,
        os_build,
        hardware_model,
        timezone_path,
    })
}

/// Parses a `0x00006001` CatalogChunk payload.
/// Returns the parsed `Catalog` and an optional byte offset within `payload` if
/// embedded sub-chunks follow the catalog tables.
pub fn parse_catalog_chunk(payload: &[u8]) -> (Catalog, Option<usize>) {
    let mut catalog = Catalog::default();
    if payload.len() < 0x18 {
        return (catalog, None);
    }

    let subsystem_strings_offset = read_u16_le(payload, 0x00).unwrap_or(0) as usize;
    let proc_infos_offset = read_u16_le(payload, 0x02).unwrap_or(0) as usize;
    let number_of_proc_infos =
        (read_u16_le(payload, 0x04).unwrap_or(0) as usize).min(MAX_CATALOG_PROC_INFOS);
    let _chunk_meta_offset = read_u16_le(payload, 0x06).unwrap_or(0) as usize;
    let number_of_subchunks = read_u16_le(payload, 0x08).unwrap_or(0) as usize;

    let base = 0x18usize;
    let uuid_end = base
        .saturating_add(subsystem_strings_offset)
        .min(payload.len());

    let mut pos = base;
    while pos + 16 <= uuid_end {
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&payload[pos..pos + 16]);
        catalog.uuids.push(uuid);
        pos += 16;
    }

    let strings_start = uuid_end;
    let strings_end = base
        .saturating_add(proc_infos_offset)
        .clamp(strings_start, payload.len());
    let string_table = &payload[strings_start..strings_end];

    let mut proc_cursor = strings_end;
    for _ in 0..number_of_proc_infos {
        if proc_cursor + 0x20 > payload.len() {
            break;
        }
        let main_uuid_idx = read_u16_le(payload, proc_cursor + 0x04).unwrap_or(u16::MAX) as usize;
        let dsc_uuid_idx = read_u16_le(payload, proc_cursor + 0x06).unwrap_or(u16::MAX) as usize;
        let proc_id_first = read_u64_le(payload, proc_cursor + 0x08).unwrap_or(0);
        let pid = read_u32_le(payload, proc_cursor + 0x10).unwrap_or(0);
        let euid = read_u32_le(payload, proc_cursor + 0x14).unwrap_or(0);
        let num_extra_uuids =
            (read_u32_le(payload, proc_cursor + 0x1C).unwrap_or(0) as usize).min(MAX_EXTRA_UUIDS);

        let mut cursor = proc_cursor + 0x20;
        let mut extra_uuids = Vec::new();
        for _ in 0..num_extra_uuids {
            if cursor + 8 > payload.len() {
                break;
            }
            let uuid_idx = read_u16_le(payload, cursor + 6).unwrap_or(u16::MAX) as usize;
            if let Some(&u) = catalog.uuids.get(uuid_idx) {
                extra_uuids.push(u);
            }
            cursor += 8;
        }

        let mut subsystems = HashMap::new();
        if cursor + 8 <= payload.len() {
            let num_subsystems =
                (read_u32_le(payload, cursor).unwrap_or(0) as usize).min(MAX_SUBSYSTEMS_PER_PROC);
            cursor += 8;
            for _ in 0..num_subsystems {
                if cursor + 6 > payload.len() {
                    break;
                }
                let sub_id = read_u16_le(payload, cursor).unwrap_or(0);
                let sub_off = read_u16_le(payload, cursor + 2).unwrap_or(0) as usize;
                let cat_off = read_u16_le(payload, cursor + 4).unwrap_or(0) as usize;
                let sub_str = string_table
                    .get(sub_off..)
                    .map(extract_nul_string)
                    .unwrap_or_default();
                let cat_str = string_table
                    .get(cat_off..)
                    .map(extract_nul_string)
                    .unwrap_or_default();
                subsystems.insert(sub_id, (sub_str, cat_str));
                cursor += 6;
            }
        }

        let entry = CatalogProcessInfo {
            proc_id_first,
            pid,
            euid,
            main_uuid: catalog.uuids.get(main_uuid_idx).copied(),
            dsc_uuid: catalog.uuids.get(dsc_uuid_idx).copied(),
            extra_uuids,
            subsystems,
        };
        catalog
            .proc_by_pair
            .insert((proc_id_first, pid), entry.clone());
        catalog.proc_by_pid.insert(pid, entry);

        // Advance to next 8-byte boundary.
        let Some(aligned) = align8(cursor) else {
            break;
        };
        if aligned <= proc_cursor {
            break;
        }
        proc_cursor = aligned;
    }

    // Check if embedded sub-chunks directly follow proc_infos when subchunk metadata is absent.
    let embedded_offset = if number_of_subchunks == 0 && proc_cursor + 16 <= payload.len() {
        let candidate_tag = read_u32_le(payload, proc_cursor).unwrap_or(0);
        if matches!(
            candidate_tag,
            CHUNK_SIMPLEDUMP | CHUNK_FIREHOSE | CHUNK_OVERSIZE | CHUNK_CHUNKSET
        ) {
            Some(proc_cursor)
        } else {
            None
        }
    } else {
        None
    };

    (catalog, embedded_offset)
}

fn parse_oversize_chunk(payload: &[u8], state: &mut StreamState) {
    if payload.len() < 0x20 || state.oversize_by_key.len() >= MAX_OVERSIZE_ENTRIES {
        return;
    }
    let proc_id_first = read_u64_le(payload, 0x00).unwrap_or(0);
    let proc_id_second = read_u32_le(payload, 0x08).unwrap_or(0);
    let data_ref = (read_u32_le(payload, 0x18).unwrap_or(0) & 0xFFFF) as u16;
    let public_size = read_u16_le(payload, 0x1C).unwrap_or(0) as usize;
    let private_size = read_u16_le(payload, 0x1E).unwrap_or(0) as usize;

    let pub_start = 0x20usize;
    let pub_end = pub_start.saturating_add(public_size).min(payload.len());
    let priv_end = pub_end.saturating_add(private_size).min(payload.len());

    let entry = OversizePayload {
        public_data: payload[pub_start..pub_end].to_vec(),
        private_data: payload[pub_end..priv_end].to_vec(),
    };
    state
        .oversize_by_key
        .insert((proc_id_first, proc_id_second, data_ref), entry.clone());
    state.oversize_by_ref.insert(data_ref, entry);
}

fn parse_simpledump_chunk(
    payload: &[u8],
    chunk_offset: u64,
    state: &mut StreamState,
    ctx: &mut ParseContext<'_>,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    check_cancelled(ctx.cancelled)?;
    if payload.len() < 0x50 {
        state.emit_warning(
            sink,
            "MALFORMED_SIMPLEDUMP",
            format!("truncated SimpleDump chunk at offset {chunk_offset}"),
        )?;
        return Ok(());
    }

    let proc_id_first = read_u64_le(payload, 0x00).unwrap_or(0);
    let pid = read_u32_le(payload, 0x08).unwrap_or(0);
    let log_type = payload[0x0D];
    let continuous_time = read_u64_le(payload, 0x10).unwrap_or(0);
    let thread_id = read_u64_le(payload, 0x18).unwrap_or(0);
    let mut sender_uuid_bytes = [0u8; 16];
    sender_uuid_bytes.copy_from_slice(&payload[0x28..0x38]);
    let sender_uuid = if sender_uuid_bytes.iter().any(|&b| b != 0) {
        Some(sender_uuid_bytes)
    } else {
        None
    };

    let sub_size = read_u32_le(payload, 0x48).unwrap_or(0) as usize;
    let msg_size = read_u32_le(payload, 0x4C).unwrap_or(0) as usize;

    let sub_start = 0x50usize;
    let sub_end = sub_start.saturating_add(sub_size).min(payload.len());
    let msg_end = sub_end.saturating_add(msg_size).min(payload.len());

    let subsystem = {
        let s = extract_nul_string(&payload[sub_start..sub_end]);
        if s.is_empty() { None } else { Some(s) }
    };
    let raw_message = extract_nul_string(&payload[sub_end..msg_end]);
    let message = truncate_utf8(&raw_message, ctx.config.max_message_bytes);

    let proc_info = state.catalog.lookup_proc(proc_id_first, pid).cloned();
    let euid = proc_info.as_ref().map(|p| p.euid);

    let mut companion_warnings = Vec::new();
    let process_image_path = proc_info
        .as_ref()
        .and_then(|p| p.main_uuid)
        .and_then(|u| {
            ctx.uuidtext
                .get(&u, &mut companion_warnings)
                .and_then(|f| f.image_path().map(ToOwned::to_owned))
        })
        .or_else(|| {
            sender_uuid.and_then(|u| {
                ctx.uuidtext
                    .get(&u, &mut companion_warnings)
                    .and_then(|f| f.image_path().map(ToOwned::to_owned))
            })
        });
    state.flush_warnings(sink, &mut companion_warnings)?;

    emit_unified_log_artifact(
        UnifiedLogFields {
            continuous_time,
            pid,
            unique_pid: Some(proc_id_first),
            thread_id,
            euid,
            process_image_path,
            subsystem,
            category: None,
            event_type: "simple_dump",
            log_level: log_level_name(0x04, log_type),
            format_string: None,
            message,
            sender_uuid,
            chunk_tag: "0x00006003",
            has_private_data: false,
            activity_id: None,
            oversize_correlated: false,
            provenance_offset: chunk_offset,
        },
        state,
        ctx,
        sink,
    )
}

fn parse_firehose_chunk(
    payload: &[u8],
    chunk_offset: u64,
    state: &mut StreamState,
    ctx: &mut ParseContext<'_>,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    check_cancelled(ctx.cancelled)?;
    if payload.len() < 0x20 {
        state.emit_warning(
            sink,
            "MALFORMED_FIREHOSE",
            format!("truncated FirehoseChunk at offset {chunk_offset}"),
        )?;
        return Ok(());
    }

    let proc_id_first = read_u64_le(payload, 0x00).unwrap_or(0);
    let pid = read_u32_le(payload, 0x08).unwrap_or(0);
    let public_data_size = read_u16_le(payload, 0x0E).unwrap_or(0) as usize;
    let private_virtual_offset = read_u16_le(payload, 0x10).unwrap_or(0x1000);
    let base_continuous_time = read_u64_le(payload, 0x18).unwrap_or(0);

    let public_start = 0x20usize;
    let public_end = if public_data_size == 0 {
        payload.len()
    } else if public_start.saturating_add(public_data_size) > payload.len() {
        state.emit_warning(
            sink,
            "TRUNCATED_FIREHOSE_PUBLIC_DATA",
            format!(
                "FirehoseChunk at offset {chunk_offset} declares {public_data_size} public bytes but only {} remain",
                payload.len() - public_start
            ),
        )?;
        payload.len()
    } else {
        public_start + public_data_size
    };

    let public_slice = &payload[public_start..public_end];
    let private_slice =
        if private_virtual_offset > 0 && private_virtual_offset < 0x1000 && public_end < payload.len()
        {
            &payload[public_end..]
        } else {
            &[]
        };

    let proc_info = state.catalog.lookup_proc(proc_id_first, pid).cloned();

    let mut tp_pos = 0usize;
    while tp_pos + 24 <= public_slice.len() {
        check_cancelled(ctx.cancelled)?;
        if state.limit_reached {
            break;
        }

        let namespace = public_slice[tp_pos];
        let log_type = public_slice[tp_pos + 1];
        let flags = read_u16_le(public_slice, tp_pos + 2).unwrap_or(0);
        let fmt_loc_low = read_u32_le(public_slice, tp_pos + 4).unwrap_or(0);
        let thread_id = read_u64_le(public_slice, tp_pos + 8).unwrap_or(0);
        let ts_delta = read_u48_le(public_slice, tp_pos + 16).unwrap_or(0);
        let data_size = read_u16_le(public_slice, tp_pos + 22).unwrap_or(0) as usize;

        if namespace == 0 && log_type == 0 && flags == 0 && data_size == 0 && thread_id == 0 {
            break;
        }

        let body_start = tp_pos + 24;
        let Some(body_end) = body_start.checked_add(data_size) else {
            break;
        };
        if body_end > public_slice.len() {
            state.emit_warning(
                sink,
                "TRUNCATED_TRACEPOINT",
                format!(
                    "Firehose tracepoint at chunk offset {chunk_offset} (local +{tp_pos}) exceeds public buffer"
                ),
            )?;
            break;
        }

        let tp_body = &public_slice[body_start..body_end];
        let continuous_time = base_continuous_time.saturating_add(ts_delta);

        process_firehose_tracepoint(
            FirehoseTracepointInput {
                proc_id_first,
                pid,
                namespace,
                log_type,
                flags,
                fmt_loc_low,
                thread_id,
                continuous_time,
                tp_body,
                private_slice,
                private_virtual_offset,
                proc_info: proc_info.as_ref(),
                chunk_offset,
            },
            state,
            ctx,
            sink,
        )?;

        let Some(step) = align8(24usize.saturating_add(data_size)) else {
            break;
        };
        if step == 0 {
            break;
        }
        tp_pos = tp_pos.saturating_add(step);
    }

    Ok(())
}

struct FirehoseTracepointInput<'a> {
    proc_id_first: u64,
    pid: u32,
    namespace: u8,
    log_type: u8,
    flags: u16,
    fmt_loc_low: u32,
    thread_id: u64,
    continuous_time: u64,
    tp_body: &'a [u8],
    private_slice: &'a [u8],
    private_virtual_offset: u16,
    proc_info: Option<&'a CatalogProcessInfo>,
    chunk_offset: u64,
}

fn process_firehose_tracepoint(
    tp: FirehoseTracepointInput<'_>,
    state: &mut StreamState,
    ctx: &mut ParseContext<'_>,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut cursor = 0usize;

    // 0x0001: has_current_aid (u64)
    let mut activity_id = None;
    if tp.flags & 0x0001 != 0 && cursor + 8 <= tp.tp_body.len() {
        activity_id = read_u64_le(tp.tp_body, cursor);
        cursor += 8;
    }

    // Sender UUID / address style bits
    let mut explicit_sender_uuid: Option<[u8; 16]> = None;
    if tp.flags & 0x0008 != 0 && cursor + 16 <= tp.tp_body.len() {
        let mut u = [0u8; 16];
        u.copy_from_slice(&tp.tp_body[cursor..cursor + 16]);
        explicit_sender_uuid = Some(u);
        cursor += 16;
    } else if tp.flags & 0x0010 != 0 && cursor + 4 <= tp.tp_body.len() {
        cursor += 4;
    }

    // 0x0020: has_large_offset (u16)
    let mut fmt_location = u64::from(tp.fmt_loc_low);
    if tp.flags & 0x0020 != 0 && cursor + 2 <= tp.tp_body.len() {
        let high = u64::from(read_u16_le(tp.tp_body, cursor).unwrap_or(0));
        fmt_location |= high << 32;
        cursor += 2;
    }

    // 0x0100: has_private_data (u16 offset + u16 size)
    let mut tp_private_range: Option<(u16, u16)> = None;
    let mut has_private_data = (tp.flags & 0x0100) != 0;
    if tp.flags & 0x0100 != 0 && cursor + 4 <= tp.tp_body.len() {
        let priv_off = read_u16_le(tp.tp_body, cursor).unwrap_or(0);
        let priv_size = read_u16_le(tp.tp_body, cursor + 2).unwrap_or(0);
        tp_private_range = Some((priv_off, priv_size));
        cursor += 4;
    }

    // 0x0200: has_subsystem (u16 subsystem_id)
    let mut subsystem: Option<String> = None;
    let mut category: Option<String> = None;
    if tp.flags & 0x0200 != 0 && cursor + 2 <= tp.tp_body.len() {
        let sub_id = read_u16_le(tp.tp_body, cursor).unwrap_or(0);
        cursor += 2;
        if let Some(info) = tp.proc_info
            && let Some((sub, cat)) = info.subsystems.get(&sub_id)
        {
            if !sub.is_empty() {
                subsystem = Some(sub.clone());
            }
            if !cat.is_empty() {
                category = Some(cat.clone());
            }
        }
    }

    // 0x0800: has_oversize (u16 oversize_ref)
    let mut oversize_ref: Option<u16> = None;
    if tp.flags & 0x0800 != 0 && cursor + 2 <= tp.tp_body.len() {
        oversize_ref = read_u16_le(tp.tp_body, cursor);
        cursor += 2;
    }

    // Signpost ID (u64) for namespace 0x06 when present
    if tp.namespace == 0x06 && cursor + 8 <= tp.tp_body.len() {
        cursor += 8;
    }

    // Resolve sender UUID: explicit > main_exe > shared_cache > catalog main_uuid
    let sender_uuid = explicit_sender_uuid.or_else(|| {
        let info = tp.proc_info?;
        if tp.flags & 0x0004 != 0 {
            info.dsc_uuid.or(info.main_uuid)
        } else {
            info.main_uuid.or(info.dsc_uuid)
        }
    });

    // Resolve format string and executable image path from optional uuidtext companions.
    let mut companion_warnings = Vec::new();
    let format_string = if let Some(uuid) = sender_uuid {
        ctx.uuidtext
            .get(&uuid, &mut companion_warnings)
            .and_then(|file| file.lookup_string(fmt_location))
    } else {
        None
    };

    let process_image_path = tp
        .proc_info
        .and_then(|info| info.main_uuid)
        .and_then(|uuid| {
            ctx.uuidtext
                .get(&uuid, &mut companion_warnings)
                .and_then(|file| file.image_path().map(ToOwned::to_owned))
        })
        .or_else(|| {
            sender_uuid.and_then(|uuid| {
                ctx.uuidtext
                    .get(&uuid, &mut companion_warnings)
                    .and_then(|file| file.image_path().map(ToOwned::to_owned))
            })
        });
    state.flush_warnings(sink, &mut companion_warnings)?;

    let euid = tp.proc_info.map(|info| info.euid);
    let event_type = event_type_name(tp.namespace);
    let log_level = log_level_name(tp.namespace, tp.log_type);

    // Resolve tracepoint's slice within the FirehoseChunk private buffer.
    let resolved_private_buf = resolve_private_subslice(
        tp.private_slice,
        tp.private_virtual_offset,
        tp_private_range,
    );

    let (inline_items, inline_has_private) = parse_item_buffer(
        &tp.tp_body[cursor..],
        resolved_private_buf,
        tp.private_virtual_offset,
    );
    has_private_data |= inline_has_private;

    if let Some(ov_ref) = oversize_ref {
        if let Some(ov) = state
            .lookup_oversize(tp.proc_id_first, tp.pid, ov_ref)
            .cloned()
        {
            let (ov_items, ov_has_private) =
                parse_item_buffer(&ov.public_data, &ov.private_data, 0);
            let final_has_private = has_private_data || ov_has_private || !ov.private_data.is_empty();
            let message = format_os_log_message(
                format_string.as_deref(),
                &ov_items,
                ctx.config.max_message_bytes,
            );
            return emit_unified_log_artifact(
                UnifiedLogFields {
                    continuous_time: tp.continuous_time,
                    pid: tp.pid,
                    unique_pid: Some(tp.proc_id_first),
                    thread_id: tp.thread_id,
                    euid,
                    process_image_path,
                    subsystem,
                    category,
                    event_type,
                    log_level,
                    format_string,
                    message,
                    sender_uuid,
                    chunk_tag: "0x00006004",
                    has_private_data: final_has_private,
                    activity_id,
                    oversize_correlated: true,
                    provenance_offset: tp.chunk_offset,
                },
                state,
                ctx,
                sink,
            );
        } else if state.pending_oversize.len() < MAX_PENDING_OVERSIZE {
            // Defer until end of stream in case the matching 0x600b chunk arrives later.
            state.pending_oversize.push(PendingOversizeEvent {
                proc_id_first: tp.proc_id_first,
                pid: tp.pid,
                oversize_ref: ov_ref,
                continuous_time: tp.continuous_time,
                thread_id: tp.thread_id,
                euid,
                process_image_path,
                subsystem,
                category,
                event_type,
                log_level,
                format_string,
                sender_uuid,
                activity_id,
                has_private_data,
                fallback_items: inline_items,
                provenance_offset: tp.chunk_offset,
            });
            return Ok(());
        }
    }

    let message = format_os_log_message(
        format_string.as_deref(),
        &inline_items,
        ctx.config.max_message_bytes,
    );

    emit_unified_log_artifact(
        UnifiedLogFields {
            continuous_time: tp.continuous_time,
            pid: tp.pid,
            unique_pid: Some(tp.proc_id_first),
            thread_id: tp.thread_id,
            euid,
            process_image_path,
            subsystem,
            category,
            event_type,
            log_level,
            format_string,
            message,
            sender_uuid,
            chunk_tag: "0x00006004",
            has_private_data,
            activity_id,
            oversize_correlated: false,
            provenance_offset: tp.chunk_offset,
        },
        state,
        ctx,
        sink,
    )
}

fn flush_pending_oversize(
    state: &mut StreamState,
    ctx: &mut ParseContext<'_>,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let pending = std::mem::take(&mut state.pending_oversize);
    for ev in pending {
        check_cancelled(ctx.cancelled)?;
        if state.limit_reached {
            break;
        }
        let (items, ov_private, correlated) = if let Some(ov) = state
            .lookup_oversize(ev.proc_id_first, ev.pid, ev.oversize_ref)
            .cloned()
        {
            let (ov_items, has_priv) = parse_item_buffer(&ov.public_data, &ov.private_data, 0);
            (ov_items, has_priv || !ov.private_data.is_empty(), true)
        } else {
            (ev.fallback_items, false, false)
        };
        let message = format_os_log_message(
            ev.format_string.as_deref(),
            &items,
            ctx.config.max_message_bytes,
        );
        emit_unified_log_artifact(
            UnifiedLogFields {
                continuous_time: ev.continuous_time,
                pid: ev.pid,
                unique_pid: Some(ev.proc_id_first),
                thread_id: ev.thread_id,
                euid: ev.euid,
                process_image_path: ev.process_image_path,
                subsystem: ev.subsystem,
                category: ev.category,
                event_type: ev.event_type,
                log_level: ev.log_level,
                format_string: ev.format_string,
                message,
                sender_uuid: ev.sender_uuid,
                chunk_tag: "0x00006004",
                has_private_data: ev.has_private_data || ov_private,
                activity_id: ev.activity_id,
                oversize_correlated: correlated,
                provenance_offset: ev.provenance_offset,
            },
            state,
            ctx,
            sink,
        )?;
    }
    Ok(())
}

fn resolve_private_subslice<'a>(
    chunk_private_slice: &'a [u8],
    private_virtual_offset: u16,
    tp_range: Option<(u16, u16)>,
) -> &'a [u8] {
    if chunk_private_slice.is_empty() {
        return &[];
    }
    let Some((raw_off, raw_size)) = tp_range else {
        return chunk_private_slice;
    };
    if raw_size == 0 {
        return &[];
    }
    let rel_off = if raw_off >= private_virtual_offset {
        usize::from(raw_off - private_virtual_offset)
    } else {
        usize::from(raw_off)
    };
    let end = rel_off.saturating_add(usize::from(raw_size));
    if rel_off < chunk_private_slice.len() {
        &chunk_private_slice[rel_off..end.min(chunk_private_slice.len())]
    } else {
        chunk_private_slice
    }
}

/// Parses an Apple `os_log_fmt_hdr_s` item buffer:
/// `[hdr_flags: u8, item_count: u8, (item_type: u8, item_size: u8, item_data[item_size])...]`
fn parse_item_buffer(
    buf: &[u8],
    private_buf: &[u8],
    private_virtual_offset: u16,
) -> (Vec<TracepointItem>, bool) {
    if buf.len() < 2 {
        return (Vec::new(), false);
    }
    let hdr_flags = buf[0];
    let item_count = buf[1] as usize;
    let mut has_private = (hdr_flags & 0x01) != 0;
    let mut items = Vec::with_capacity(item_count.min(64));
    let mut pos = 2usize;

    for _ in 0..item_count {
        if pos + 2 > buf.len() {
            break;
        }
        let item_type = buf[pos];
        let item_size = buf[pos + 1] as usize;
        pos += 2;
        if pos + item_size > buf.len() {
            break;
        }
        let data = &buf[pos..pos + item_size];
        pos += item_size;

        let is_private = (item_type & 0x01) != 0;
        has_private |= is_private;
        let kind = item_type & 0xF0;

        let value = match kind {
            0x00 | 0x10 => {
                // Scalar / precision count
                if item_size == 0 && is_private {
                    ItemValue::PrivateRedacted
                } else {
                    ItemValue::Scalar(data.to_vec())
                }
            }
            0x20 | 0x40 => {
                // String / Object
                if is_private && item_size == 4 && !private_buf.is_empty() {
                    if let Some(s) = decode_private_ref_string(data, private_buf, private_virtual_offset)
                    {
                        ItemValue::String(s)
                    } else {
                        ItemValue::PrivateRedacted
                    }
                } else if is_private && item_size == 0 {
                    ItemValue::PrivateRedacted
                } else {
                    ItemValue::String(extract_nul_string(data))
                }
            }
            0x70 => {
                // Private buffer reference `(offset: u16, size: u16)` or inline string
                if item_size == 4 && !private_buf.is_empty() {
                    if let Some(s) = decode_private_ref_string(data, private_buf, private_virtual_offset)
                    {
                        ItemValue::String(s)
                    } else {
                        ItemValue::PrivateRedacted
                    }
                } else if item_size > 0 {
                    ItemValue::String(extract_nul_string(data))
                } else {
                    ItemValue::PrivateRedacted
                }
            }
            0x30 => {
                // Raw bytes / UUID / pointer payload
                if is_private && item_size == 0 {
                    ItemValue::PrivateRedacted
                } else {
                    ItemValue::Bytes(data.to_vec())
                }
            }
            _ => {
                if is_private && item_size == 0 {
                    ItemValue::PrivateRedacted
                } else if matches!(item_size, 1 | 2 | 4 | 8) {
                    ItemValue::Scalar(data.to_vec())
                } else {
                    ItemValue::Bytes(data.to_vec())
                }
            }
        };

        items.push(TracepointItem {
            item_type,
            is_private,
            value,
        });
    }

    (items, has_private)
}

fn decode_private_ref_string(
    data: &[u8],
    private_buf: &[u8],
    private_virtual_offset: u16,
) -> Option<String> {
    if data.len() < 4 || private_buf.is_empty() {
        return None;
    }
    let raw_off = u16::from_le_bytes([data[0], data[1]]);
    let raw_len = u16::from_le_bytes([data[2], data[3]]) as usize;
    if raw_len == 0 {
        return None;
    }

    // Try direct offset into tracepoint's private slice first, then virtual-page offset.
    let direct_off = usize::from(raw_off);
    if direct_off < private_buf.len() && direct_off.saturating_add(raw_len) <= private_buf.len() {
        return Some(extract_nul_string(&private_buf[direct_off..direct_off + raw_len]));
    }
    if private_virtual_offset > 0 && raw_off >= private_virtual_offset {
        let virt_off = usize::from(raw_off - private_virtual_offset);
        if virt_off < private_buf.len() && virt_off.saturating_add(raw_len) <= private_buf.len() {
            return Some(extract_nul_string(&private_buf[virt_off..virt_off + raw_len]));
        }
    }
    None
}

struct UnifiedLogFields {
    continuous_time: u64,
    pid: u32,
    unique_pid: Option<u64>,
    thread_id: u64,
    euid: Option<u32>,
    process_image_path: Option<String>,
    subsystem: Option<String>,
    category: Option<String>,
    event_type: &'static str,
    log_level: &'static str,
    format_string: Option<String>,
    message: String,
    sender_uuid: Option<[u8; 16]>,
    chunk_tag: &'static str,
    has_private_data: bool,
    activity_id: Option<u64>,
    oversize_correlated: bool,
    provenance_offset: u64,
}

fn emit_unified_log_artifact(
    fields: UnifiedLogFields,
    state: &mut StreamState,
    ctx: &ParseContext<'_>,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    check_cancelled(ctx.cancelled)?;
    if state.stats.artifacts as usize >= ctx.config.max_events {
        if !state.limit_reached {
            state.limit_reached = true;
            state.stats.truncated = true;
            state.stats.partial_reason = Some("max_events".into());
            state.emit_warning(
                sink,
                "MAX_EVENTS_REACHED",
                format!(
                    "stopped emitting unified log events at configured limit of {}",
                    ctx.config.max_events
                ),
            )?;
        }
        return Ok(());
    }

    let boot_uuid = state.header.as_ref().and_then(|h| h.boot_uuid);
    let header_clock = state.header.as_ref().and_then(TraceHeader::clock);
    let (timestamp, timesync_resolved) = ctx.timesync.resolve_timestamp(
        boot_uuid.as_ref(),
        fields.continuous_time,
        header_clock.as_ref(),
    );

    let mut attributes = Map::new();
    if let Some(ref ts) = timestamp {
        attributes.insert("timestamp".into(), json!(ts));
    }
    attributes.insert("continuous_time".into(), json!(fields.continuous_time));
    if let Some(ref u) = boot_uuid {
        attributes.insert("boot_uuid".into(), json!(format_uuid_bytes(u)));
    }
    attributes.insert("process_id".into(), json!(fields.pid));
    if let Some(up) = fields.unique_pid {
        attributes.insert("unique_pid".into(), json!(up));
    }
    attributes.insert("thread_id".into(), json!(fields.thread_id));
    if let Some(euid) = fields.euid {
        attributes.insert("euid".into(), json!(euid));
    }
    if let Some(ref path) = fields.process_image_path {
        attributes.insert("process_image_path".into(), json!(path));
    }
    if let Some(ref sub) = fields.subsystem {
        attributes.insert("subsystem".into(), json!(sub));
    }
    if let Some(ref cat) = fields.category {
        attributes.insert("category".into(), json!(cat));
    }
    attributes.insert("event_type".into(), json!(fields.event_type));
    attributes.insert("log_level".into(), json!(fields.log_level));
    if let Some(ref fmt) = fields.format_string {
        attributes.insert("format_string".into(), json!(fmt));
    }
    attributes.insert("message".into(), json!(fields.message));
    if let Some(ref su) = fields.sender_uuid {
        attributes.insert("sender_uuid".into(), json!(format_uuid_bytes(su)));
    }
    attributes.insert("chunk_tag".into(), json!(fields.chunk_tag));
    attributes.insert("has_private_data".into(), json!(fields.has_private_data));
    if let Some(aid) = fields.activity_id {
        attributes.insert("activity_id".into(), json!(aid));
    }
    if timesync_resolved {
        attributes.insert("timesync_resolved".into(), json!(true));
    }
    if fields.oversize_correlated {
        attributes.insert("oversize_correlated".into(), json!(true));
    }
    if let Some(ref hdr) = state.header {
        if let Some(ref build) = hdr.os_build {
            attributes.insert("os_build".into(), json!(build));
        }
        if let Some(ref model) = hdr.hardware_model {
            attributes.insert("hardware_model".into(), json!(model));
        }
    }

    sink.artifact(Artifact {
        artifact_type: "macos.unified_log".into(),
        category: "system".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: ctx.source_path.to_owned(),
            input_id: ctx.input_id.to_owned(),
            operation: "offline macOS Unified Log (.tracev3) parsing".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: ctx.sha256.to_owned(),
            offset: fields.provenance_offset,
        },
        sensitivity: "private".into(),
    })?;

    state.stats.record_artifact("macos.unified_log");
    Ok(())
}

fn event_type_name(namespace: u8) -> &'static str {
    match namespace {
        0x02 => "activity",
        0x03 => "trace",
        0x04 => "log",
        0x06 => "signpost",
        0x07 => "loss",
        _ => "unknown",
    }
}

fn log_level_name(namespace: u8, log_type: u8) -> &'static str {
    match namespace {
        0x04 => match log_type {
            0x00 => "default",
            0x01 => "info",
            0x02 => "debug",
            0x10 => "error",
            0x11 => "fault",
            _ => "unknown",
        },
        0x02 => "activity",
        0x06 => "signpost",
        0x03 => "trace",
        0x07 => "loss",
        _ => "unknown",
    }
}

fn extract_nul_string(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(s))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(s))
}

fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    let s: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(s))
}

fn read_u48_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 6)?;
    Some(
        u64::from(b[0])
            | (u64::from(b[1]) << 8)
            | (u64::from(b[2]) << 16)
            | (u64::from(b[3]) << 24)
            | (u64::from(b[4]) << 32)
            | (u64::from(b[5]) << 40),
    )
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(s))
}

fn read_i64_le(buf: &[u8], off: usize) -> Option<i64> {
    let s: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(i64::from_le_bytes(s))
}
