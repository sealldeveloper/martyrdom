//! Bounded Windows Registry (`SOFTWARE` and `NTUSER.DAT`) VNC artifact parser via `notatin`.
//!
//! Probes documented RealVNC, TightVNC, WinVNC3, and UltraVNC server & viewer keys.
//! Hives without VNC keys complete cleanly with zero artifacts.

use crate::{
    PluginError, check,
    text::split_host_port,
    vnc::{RawVncSession, VncPasswordSource, VncStorageFormat},
};
use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser_builder::ParserBuilder,
};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOGS: usize = 2;
const MAX_VALUE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct VncKeyTarget {
    path: &'static str,
    application: &'static str,
    inspect_subkeys: bool,
    is_viewer_history: bool,
}

const SOFTWARE_TARGETS: &[VncKeyTarget] = &[
    VncKeyTarget {
        path: r"ORL\WinVNC3",
        application: "WinVNC",
        inspect_subkeys: true,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"TightVNC\Server",
        application: "TightVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"RealVNC\vncserver",
        application: "RealVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"RealVNC\WinVNC4",
        application: "RealVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"UltraVNC",
        application: "UltraVNC",
        inspect_subkeys: true,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"Wow6432Node\ORL\WinVNC3",
        application: "WinVNC",
        inspect_subkeys: true,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"Wow6432Node\TightVNC\Server",
        application: "TightVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"Wow6432Node\RealVNC\vncserver",
        application: "RealVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"Wow6432Node\RealVNC\WinVNC4",
        application: "RealVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
];

const NTUSER_TARGETS: &[VncKeyTarget] = &[
    VncKeyTarget {
        path: r"Software\ORL\WinVNC3",
        application: "WinVNC",
        inspect_subkeys: true,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"Software\TightVNC\Server",
        application: "TightVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"Software\TightVNC\Viewer\History",
        application: "TightVNC",
        inspect_subkeys: false,
        is_viewer_history: true,
    },
    VncKeyTarget {
        path: r"Software\RealVNC\vncserver",
        application: "RealVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"Software\RealVNC\WinVNC4",
        application: "RealVNC",
        inspect_subkeys: false,
        is_viewer_history: false,
    },
    VncKeyTarget {
        path: r"Software\RealVNC\vncviewer\MRU",
        application: "RealVNC",
        inspect_subkeys: false,
        is_viewer_history: true,
    },
    VncKeyTarget {
        path: r"Software\ORL\VNCviewer\MRU",
        application: "WinVNC",
        inspect_subkeys: false,
        is_viewer_history: true,
    },
];

pub struct ParsedRegistryVnc {
    pub storage_format: VncStorageFormat,
    pub sessions: Vec<RawVncSession>,
    pub bytes_read: u64,
}

pub fn parse_vnc_hive(
    path: &Path,
    companions: &[PathBuf],
    source_basename: &str,
    max_hive_bytes: u64,
    max_artifacts: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedRegistryVnc, PluginError> {
    check(cancelled)?;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    let file_size = meta.len();
    if file_size > max_hive_bytes {
        return Err(PluginError::InputLimit);
    }
    if file_size < 4096 {
        return Err(PluginError::Malformed);
    }
    {
        let mut f = File::open(path)?;
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic)?;
        if &magic != b"regf" {
            return Err(PluginError::Malformed);
        }
    }

    let logs = collect_transaction_logs(companions)?;
    let mut builder = ParserBuilder::from_path(path.to_path_buf());
    for log in logs {
        builder.with_transaction_log(log);
    }
    builder.recover_deleted(false);
    let mut parser = builder.build().map_err(|_| PluginError::Malformed)?;

    let is_software = source_basename.eq_ignore_ascii_case("software");
    let storage_format = if is_software {
        VncStorageFormat::WindowsRegistrySoftware
    } else {
        VncStorageFormat::WindowsRegistryNtuser
    };

    let targets: &[&[VncKeyTarget]] = if is_software {
        &[SOFTWARE_TARGETS, NTUSER_TARGETS]
    } else {
        &[NTUSER_TARGETS, SOFTWARE_TARGETS]
    };

    let mut sessions = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();

    for target_group in targets {
        for target in *target_group {
            check(cancelled)?;
            let Ok(Some(mut key)) = parser.get_key(target.path, false) else {
                continue;
            };
            let pretty = key.get_pretty_path().trim_start_matches('\\').to_owned();
            if !seen_paths.insert(pretty.to_ascii_lowercase()) {
                continue;
            }

            if target.is_viewer_history {
                let history = extract_viewer_history(&key, target.application);
                for item in history {
                    if sessions.len() >= max_artifacts {
                        return Err(PluginError::ArtifactLimit(max_artifacts));
                    }
                    sessions.push(item);
                }
            } else {
                if let Some(session) = extract_vnc_server_key(&key, target.application) {
                    if sessions.len() >= max_artifacts {
                        return Err(PluginError::ArtifactLimit(max_artifacts));
                    }
                    sessions.push(session);
                }
                if target.inspect_subkeys {
                    let subkeys = key.read_sub_keys(&mut parser);
                    for subkey in subkeys {
                        check(cancelled)?;
                        let sub_pretty = subkey
                            .get_pretty_path()
                            .trim_start_matches('\\')
                            .to_owned();
                        if !seen_paths.insert(sub_pretty.to_ascii_lowercase()) {
                            continue;
                        }
                        if let Some(session) = extract_vnc_server_key(&subkey, target.application) {
                            if sessions.len() >= max_artifacts {
                                return Err(PluginError::ArtifactLimit(max_artifacts));
                            }
                            sessions.push(session);
                        }
                    }
                }
            }
        }
    }

    Ok(ParsedRegistryVnc {
        storage_format,
        sessions,
        bytes_read: file_size,
    })
}

fn extract_vnc_server_key(key: &CellKeyNode, application: &str) -> Option<RawVncSession> {
    let key_path = key.get_pretty_path().trim_start_matches('\\').to_owned();
    let timestamp = Some(
        key.last_key_written_date_and_time()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    );

    let mut session = RawVncSession {
        application: application.to_owned(),
        session_name: Some(key.key_name.clone()),
        registry_key_path: Some(key_path),
        timestamp,
        ..Default::default()
    };

    let mut has_relevant_value = false;

    for value in key.value_iter() {
        let name = value.detail.value_name();
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            continue;
        }
        let content = value.get_content().0;

        if name.eq_ignore_ascii_case("Password") {
            if let Some(src) = cell_to_password_source(&content) {
                session.password = Some(src);
                has_relevant_value = true;
            }
        } else if name.eq_ignore_ascii_case("PasswordViewOnly")
            || name.eq_ignore_ascii_case("ViewOnlyPassword")
        {
            if let Some(src) = cell_to_password_source(&content) {
                session.view_only_password = Some(src);
                has_relevant_value = true;
            }
        } else if name.eq_ignore_ascii_case("ControlPassword") {
            if let Some(src) = cell_to_password_source(&content) {
                session.control_password = Some(src);
                has_relevant_value = true;
            }
        } else if name.eq_ignore_ascii_case("PortNumber") || name.eq_ignore_ascii_case("RfbPort") {
            if let Some(p) = cell_to_u32(&content).and_then(|v| u16::try_from(v).ok()) {
                session.port_number = Some(p);
                has_relevant_value = true;
            }
        } else if name.eq_ignore_ascii_case("HTTPPortNumber")
            || name.eq_ignore_ascii_case("HttpPort")
        {
            if let Some(p) = cell_to_u32(&content).and_then(|v| u16::try_from(v).ok()) {
                session.http_port_number = Some(p);
                has_relevant_value = true;
            }
        } else if name.eq_ignore_ascii_case("Host") || name.eq_ignore_ascii_case("HostName") {
            if let Some(h) = cell_to_string(&content) {
                let (host, port) = split_host_port(&h);
                session.host_name = host;
                if session.port_number.is_none() {
                    session.port_number = port;
                }
                has_relevant_value = true;
            }
        } else if name.eq_ignore_ascii_case("UserName") {
            if let Some(u) = cell_to_string(&content) {
                session.user_name = Some(u);
                has_relevant_value = true;
            }
        } else if name.eq_ignore_ascii_case("EnableFileTransfers")
            || name.eq_ignore_ascii_case("FileTransferEnabled")
        {
            if let Some(v) = cell_to_u32(&content) {
                session.file_transfer_enabled = Some(v != 0);
                has_relevant_value = true;
            }
        } else if name.eq_ignore_ascii_case("AuthRequired")
            || name.eq_ignore_ascii_case("UseVncAuthentication")
        {
            if let Some(v) = cell_to_u32(&content) {
                session.auth_required = Some(v != 0);
                has_relevant_value = true;
            }
        }
    }

    if has_relevant_value {
        Some(session)
    } else {
        None
    }
}

fn extract_viewer_history(key: &CellKeyNode, application: &str) -> Vec<RawVncSession> {
    let key_path = key.get_pretty_path().trim_start_matches('\\').to_owned();
    let timestamp = Some(
        key.last_key_written_date_and_time()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    );
    let mut out = Vec::new();

    for value in key.value_iter() {
        let name = value.detail.value_name();
        if name.eq_ignore_ascii_case("Order") || name.eq_ignore_ascii_case("Index") {
            continue;
        }
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            continue;
        }
        let content = value.get_content().0;
        let Some(raw_target) = cell_to_string(&content) else {
            continue;
        };
        if raw_target.is_empty() {
            continue;
        }
        let (host, port) = split_host_port(&raw_target);
        if host.is_none() {
            continue;
        }
        out.push(RawVncSession {
            application: application.to_owned(),
            session_name: Some(format!("Viewer History [{name}]")),
            host_name: host,
            port_number: port,
            registry_key_path: Some(key_path.clone()),
            timestamp: timestamp.clone(),
            ..Default::default()
        });
    }

    out
}

fn collect_transaction_logs(companions: &[PathBuf]) -> Result<Vec<PathBuf>, PluginError> {
    let mut logs = Vec::new();
    for path in companions {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".log1") && !lower.ends_with(".log2") {
            continue;
        }
        if logs.len() >= MAX_LOGS {
            return Err(PluginError::InvalidContext);
        }
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(PluginError::UnsupportedInput);
        }
        if meta.len() > MAX_LOG_BYTES {
            return Err(PluginError::InputLimit);
        }
        logs.push(path.clone());
    }
    Ok(logs)
}

fn cell_to_password_source(val: &CellValue) -> Option<VncPasswordSource> {
    match val {
        CellValue::Binary(b) if !b.is_empty() => {
            Some(VncPasswordSource::Binary(Zeroizing::new(b.clone())))
        }
        CellValue::String(s) => {
            let trimmed = s.trim_end_matches('\0').trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(VncPasswordSource::Hex(Zeroizing::new(trimmed.to_owned())))
            }
        }
        _ => None,
    }
}

fn cell_to_u32(val: &CellValue) -> Option<u32> {
    match val {
        CellValue::U32(n) => Some(*n),
        CellValue::I32(n) if *n >= 0 => Some(*n as u32),
        CellValue::U64(n) => u32::try_from(*n).ok(),
        CellValue::I64(n) if *n >= 0 => u32::try_from(*n).ok(),
        CellValue::Binary(b) if b.len() == 4 => {
            Some(u32::from_le_bytes(b.as_slice().try_into().ok()?))
        }
        CellValue::String(s) => s.trim_end_matches('\0').trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn cell_to_string(val: &CellValue) -> Option<String> {
    let s = match val {
        CellValue::String(s) => s.trim_end_matches('\0').to_owned(),
        CellValue::Binary(b) => decode_utf16le(b)?,
        _ => return None,
    };
    if s.is_empty() || s.len() > MAX_VALUE_BYTES {
        None
    } else {
        Some(s)
    }
}

fn decode_utf16le(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() % 2 != 0 || bytes.len() > MAX_VALUE_BYTES {
        return None;
    }
    let units = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut out = String::new();
    for ch in char::decode_utf16(units) {
        out.push(ch.ok()?);
    }
    Some(out.trim_end_matches('\0').to_owned())
}

#[cfg(test)]
pub(crate) mod test_hive {
    //! Minimal synthetic Windows Registry hive (`regf` + single `hbin`) builder for tests.

    pub enum RegVal {
        Sz(String),
        Dword(u32),
        Binary(Vec<u8>),
    }

    pub struct KeySpec {
        pub name: String,
        pub timestamp_filetime: u64,
        pub values: Vec<(String, RegVal)>,
        pub subkeys: Vec<KeySpec>,
    }

    impl KeySpec {
        pub fn new(name: &str) -> Self {
            Self {
                name: name.to_owned(),
                // 2026-01-15T10:30:00Z in Windows FILETIME (100ns ticks since 1601-01-01)
                timestamp_filetime: 134_129_466_000_000_000,
                values: Vec::new(),
                subkeys: Vec::new(),
            }
        }
    }

    struct HiveBuilder {
        cells: Vec<u8>,
    }

    impl HiveBuilder {
        fn new() -> Self {
            Self { cells: Vec::new() }
        }

        fn alloc_cell(&mut self, payload: &[u8]) -> u32 {
            let rel_offset = (0x20 + self.cells.len()) as u32;
            let raw_size = 4 + payload.len();
            let padded_size = (raw_size + 7) & !7;
            let neg_size = -(padded_size as i32);
            self.cells.extend_from_slice(&neg_size.to_le_bytes());
            self.cells.extend_from_slice(payload);
            self.cells
                .resize(self.cells.len() + (padded_size - raw_size), 0);
            rel_offset
        }

        fn write_value(&mut self, name: &str, val: &RegVal) -> u32 {
            let (data_type, data_size_field, data_offset_field) = match val {
                RegVal::Dword(n) => (4u32, 0x8000_0004u32, *n),
                RegVal::Sz(s) => {
                    let mut utf16: Vec<u8> = s
                        .encode_utf16()
                        .chain(std::iter::once(0u16))
                        .flat_map(u16::to_le_bytes)
                        .collect();
                    if utf16.is_empty() {
                        utf16.extend_from_slice(&[0, 0]);
                    }
                    let data_off = self.alloc_cell(&utf16);
                    (1u32, utf16.len() as u32, data_off)
                }
                RegVal::Binary(b) => {
                    let data_off = self.alloc_cell(b);
                    (3u32, b.len() as u32, data_off)
                }
            };

            let name_bytes = name.as_bytes();
            let mut vk = Vec::with_capacity(20 + name_bytes.len());
            vk.extend_from_slice(b"vk");
            vk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            vk.extend_from_slice(&data_size_field.to_le_bytes());
            vk.extend_from_slice(&data_offset_field.to_le_bytes());
            vk.extend_from_slice(&data_type.to_le_bytes());
            vk.extend_from_slice(&0x0001u16.to_le_bytes());
            vk.extend_from_slice(&0u16.to_le_bytes());
            vk.extend_from_slice(name_bytes);
            self.alloc_cell(&vk)
        }

        fn write_key(&mut self, spec: &KeySpec, parent_offset: u32, is_root: bool) -> u32 {
            let name_bytes = spec.name.as_bytes();
            let flags: u16 = if is_root { 0x002C } else { 0x0020 };
            let mut nk = Vec::with_capacity(76 + name_bytes.len());
            nk.extend_from_slice(b"nk");
            nk.extend_from_slice(&flags.to_le_bytes());
            nk.extend_from_slice(&spec.timestamp_filetime.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&parent_offset.to_le_bytes());
            nk.extend_from_slice(&(spec.subkeys.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&(spec.values.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            nk.extend_from_slice(&0u16.to_le_bytes());
            nk.extend_from_slice(name_bytes);
            let my_offset = self.alloc_cell(&nk);
            let cell_payload_start = (my_offset as usize - 0x20) + 4;

            let subkey_offsets: Vec<u32> = spec
                .subkeys
                .iter()
                .map(|child| self.write_key(child, my_offset, false))
                .collect();

            if !subkey_offsets.is_empty() {
                let mut li = Vec::with_capacity(4 + subkey_offsets.len() * 4);
                li.extend_from_slice(b"li");
                li.extend_from_slice(&(subkey_offsets.len() as u16).to_le_bytes());
                for off in &subkey_offsets {
                    li.extend_from_slice(&off.to_le_bytes());
                }
                let subkey_list_offset = self.alloc_cell(&li);
                self.cells[cell_payload_start + 28..cell_payload_start + 32]
                    .copy_from_slice(&subkey_list_offset.to_le_bytes());
            }

            let value_offsets: Vec<u32> = spec
                .values
                .iter()
                .map(|(k, v)| self.write_value(k, v))
                .collect();

            if !value_offsets.is_empty() {
                let mut vl = Vec::with_capacity(value_offsets.len() * 4);
                for off in &value_offsets {
                    vl.extend_from_slice(&off.to_le_bytes());
                }
                let value_list_offset = self.alloc_cell(&vl);
                self.cells[cell_payload_start + 40..cell_payload_start + 44]
                    .copy_from_slice(&value_list_offset.to_le_bytes());
            }

            my_offset
        }

        pub fn build(root: &KeySpec) -> Vec<u8> {
            let mut builder = Self::new();
            let root_offset = builder.write_key(root, 0xFFFF_FFFF, true);

            let raw_hbin_len = 0x20 + builder.cells.len();
            let hbin_size = raw_hbin_len.div_ceil(4096) * 4096;
            let free_bytes = hbin_size - raw_hbin_len;

            let mut hbin = Vec::with_capacity(hbin_size);
            hbin.extend_from_slice(b"hbin");
            hbin.extend_from_slice(&0u32.to_le_bytes());
            hbin.extend_from_slice(&(hbin_size as u32).to_le_bytes());
            hbin.extend_from_slice(&0u32.to_le_bytes());
            hbin.extend_from_slice(&0u32.to_le_bytes());
            hbin.extend_from_slice(&root.timestamp_filetime.to_le_bytes());
            hbin.extend_from_slice(&0u32.to_le_bytes());
            hbin.extend_from_slice(&builder.cells);
            if free_bytes >= 4 {
                hbin.extend_from_slice(&(free_bytes as i32).to_le_bytes());
                hbin.resize(hbin_size, 0);
            } else {
                hbin.resize(hbin_size, 0);
            }

            let mut base = vec![0u8; 4096];
            base[0..4].copy_from_slice(b"regf");
            base[4..8].copy_from_slice(&1u32.to_le_bytes());
            base[8..12].copy_from_slice(&1u32.to_le_bytes());
            base[12..20].copy_from_slice(&root.timestamp_filetime.to_le_bytes());
            base[20..24].copy_from_slice(&1u32.to_le_bytes());
            base[24..28].copy_from_slice(&5u32.to_le_bytes());
            base[28..32].copy_from_slice(&0u32.to_le_bytes());
            base[32..36].copy_from_slice(&1u32.to_le_bytes());
            base[36..40].copy_from_slice(&(root_offset as i32).to_le_bytes());
            base[40..44].copy_from_slice(&(hbin_size as u32).to_le_bytes());
            base[44..48].copy_from_slice(&1u32.to_le_bytes());
            let mut xsum = 0u32;
            for chunk in base[..508].chunks_exact(4) {
                xsum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
            let checksum = match xsum {
                0 => 1,
                0xFFFF_FFFF => 0xFFFF_FFFE,
                v => v,
            };
            base[508..512].copy_from_slice(&checksum.to_le_bytes());

            let mut hive = Vec::with_capacity(base.len() + hbin.len());
            hive.extend_from_slice(&base);
            hive.extend_from_slice(&hbin);
            hive
        }
    }

    pub fn build_hive(root: &KeySpec) -> Vec<u8> {
        HiveBuilder::build(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vnc::build_vnc_session_artifact;
    use crate::vnc_crypto::encrypt_vnc_password_bytes;
    use serde_json::json;
    use tempfile::tempdir;
    use test_hive::{KeySpec, RegVal, build_hive};

    #[test]
    fn parses_ntuser_with_and_without_vnc_keys() {
        let dir = tempdir().unwrap();
        let cancelled = AtomicBool::new(false);

        // Hive without any VNC keys
        let mut clean_root = KeySpec::new("ROOT");
        clean_root.subkeys.push(KeySpec::new("Software"));
        let clean_path = dir.path().join("NTUSER_CLEAN.DAT");
        std::fs::write(&clean_path, build_hive(&clean_root)).unwrap();
        let parsed_clean = parse_vnc_hive(
            &clean_path,
            &[],
            "NTUSER.DAT",
            512 * 1024 * 1024,
            10_000,
            &cancelled,
        )
        .unwrap();
        assert!(parsed_clean.sessions.is_empty());

        // Hive with WinVNC3 binary password + TightVNC viewer history
        let mut root = KeySpec::new("ROOT");
        let mut software = KeySpec::new("Software");

        let mut orl = KeySpec::new("ORL");
        let mut winvnc3 = KeySpec::new("WinVNC3");
        winvnc3.values.push((
            "Password".into(),
            RegVal::Binary(encrypt_vnc_password_bytes("RegPass1")),
        ));
        winvnc3.values.push(("PortNumber".into(), RegVal::Dword(5900)));
        orl.subkeys.push(winvnc3);

        let mut tight = KeySpec::new("TightVNC");
        let mut viewer = KeySpec::new("Viewer");
        let mut history = KeySpec::new("History");
        history
            .values
            .push(("0".into(), RegVal::Sz("192.168.50.10::5901".into())));
        viewer.subkeys.push(history);
        tight.subkeys.push(viewer);

        software.subkeys.push(orl);
        software.subkeys.push(tight);
        root.subkeys.push(software);

        let vnc_path = dir.path().join("NTUSER.DAT");
        std::fs::write(&vnc_path, build_hive(&root)).unwrap();
        let parsed = parse_vnc_hive(
            &vnc_path,
            &[],
            "NTUSER.DAT",
            512 * 1024 * 1024,
            10_000,
            &cancelled,
        )
        .unwrap();
        assert_eq!(parsed.sessions.len(), 2);

        let (art0, rec0) = build_vnc_session_artifact(
            &parsed.sessions[0],
            parsed.storage_format,
            "C:/Users/bob/NTUSER.DAT",
            "i1",
            "abc",
        );
        assert!(rec0);
        assert_eq!(art0.sensitivity, "secret");
        assert_eq!(art0.attributes["password"], "RegPass1");
        assert_eq!(art0.attributes["secret_fields"], json!(["password"]));
        assert_eq!(art0.attributes["decryption_method"], "vnc_fixed_des_ecb");
        assert_eq!(art0.attributes["decryption_authenticated"], false);

        let (art1, rec1) = build_vnc_session_artifact(
            &parsed.sessions[1],
            parsed.storage_format,
            "C:/Users/bob/NTUSER.DAT",
            "i1",
            "abc",
        );
        assert!(!rec1);
        assert_eq!(art1.sensitivity, "private");
        assert_eq!(art1.attributes["host_name"], "192.168.50.10");
        assert_eq!(art1.attributes["port_number"], 5901);
    }

    #[test]
    fn parses_software_hive_tightvnc_and_realvnc() {
        let dir = tempdir().unwrap();
        let cancelled = AtomicBool::new(false);

        let mut root = KeySpec::new("ROOT");
        let mut tight = KeySpec::new("TightVNC");
        let mut server = KeySpec::new("Server");
        server.values.push((
            "Password".into(),
            RegVal::Binary(encrypt_vnc_password_bytes("Tight#7")),
        ));
        server.values.push((
            "ControlPassword".into(),
            RegVal::Binary(encrypt_vnc_password_bytes("Ctrl#99")),
        ));
        server.values.push(("RfbPort".into(), RegVal::Dword(5905)));
        tight.subkeys.push(server);

        let mut real = KeySpec::new("RealVNC");
        let mut vncserver = KeySpec::new("vncserver");
        vncserver.values.push((
            "Password".into(),
            RegVal::Binary(encrypt_vnc_password_bytes("RealVnc!")),
        ));
        real.subkeys.push(vncserver);

        root.subkeys.push(tight);
        root.subkeys.push(real);

        let sw_path = dir.path().join("SOFTWARE");
        std::fs::write(&sw_path, build_hive(&root)).unwrap();
        let parsed = parse_vnc_hive(
            &sw_path,
            &[],
            "SOFTWARE",
            512 * 1024 * 1024,
            10_000,
            &cancelled,
        )
        .unwrap();
        assert_eq!(parsed.sessions.len(), 2);
        assert_eq!(parsed.storage_format, VncStorageFormat::WindowsRegistrySoftware);

        let (art_tight, rec_tight) = build_vnc_session_artifact(
            &parsed.sessions[0],
            parsed.storage_format,
            "C:/Windows/System32/config/SOFTWARE",
            "sw1",
            "def",
        );
        assert!(rec_tight);
        assert_eq!(art_tight.attributes["password"], "Tight#7");
        assert_eq!(art_tight.attributes["control_password"], "Ctrl#99");
        assert_eq!(art_tight.attributes["port_number"], 5905);

        let (art_real, rec_real) = build_vnc_session_artifact(
            &parsed.sessions[1],
            parsed.storage_format,
            "C:/Windows/System32/config/SOFTWARE",
            "sw1",
            "def",
        );
        assert!(rec_real);
        assert_eq!(art_real.attributes["password"], "RealVnc!");
        assert_eq!(art_real.attributes["application"], "RealVNC");
    }
}
