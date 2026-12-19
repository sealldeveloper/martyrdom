//! Bounded Windows Registry (`SOFTWARE` and `NTUSER.DAT`) parser via `notatin` for
//! TeamViewer and FortiClient VPN credentials and tunnel configurations.

use crate::{PluginError, check};
use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::Parser,
    parser_builder::ParserBuilder,
};
use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOGS: usize = 2;
const MAX_VALUE_BYTES: usize = 64 * 1024;
const MAX_SUBKEY_DEPTH: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HiveKind {
    Software,
    Ntuser,
}

impl HiveKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Software => "windows_registry_software",
            Self::Ntuser => "windows_registry_ntuser",
        }
    }
}

#[derive(Default)]
pub struct RawTeamViewerRegistry {
    pub key_name: String,
    pub registry_key_path: String,
    pub timestamp: Option<String>,
    pub client_id: Option<String>,
    pub version: Option<String>,
    pub proxy_ip: Option<String>,
    pub proxy_username: Option<String>,
    pub meeting_username: Option<String>,
    pub security_password_aes: Option<Zeroizing<Vec<u8>>>,
    pub options_password_aes: Option<Zeroizing<Vec<u8>>>,
    pub server_password_aes: Option<Zeroizing<Vec<u8>>>,
    pub permanent_password_bin: Option<Zeroizing<Vec<u8>>>,
    pub permanent_password_str: Option<Zeroizing<String>>,
    pub proxy_password_aes: Option<Zeroizing<Vec<u8>>>,
}

impl RawTeamViewerRegistry {
    fn has_interesting_data(&self) -> bool {
        self.client_id.is_some()
            || self.version.is_some()
            || self.security_password_aes.is_some()
            || self.options_password_aes.is_some()
            || self.server_password_aes.is_some()
            || self.permanent_password_bin.is_some()
            || self.permanent_password_str.is_some()
            || self.proxy_password_aes.is_some()
    }
}

#[derive(Default)]
pub struct RawFortiTunnel {
    pub tunnel_name: String,
    pub tunnel_type: String,
    pub registry_key_path: Option<String>,
    pub timestamp: Option<String>,
    pub server: Option<String>,
    pub description: Option<String>,
    pub server_cert: Option<String>,
    pub user: Option<String>,
    pub data1: Option<Zeroizing<String>>,
    pub data2: Option<Zeroizing<String>>,
    pub data3: Option<Zeroizing<String>>,
    pub sso_enabled: Option<bool>,
    pub prompt_username: Option<bool>,
    pub prompt_certificate: Option<bool>,
}

impl RawFortiTunnel {
    pub fn has_interesting_data(&self) -> bool {
        self.server.is_some()
            || self.user.is_some()
            || self.data1.is_some()
            || self.data2.is_some()
            || self.data3.is_some()
            || self.description.is_some()
    }
}

pub struct ParsedRegistryHive {
    pub hive_kind: HiveKind,
    pub teamviewer: Vec<RawTeamViewerRegistry>,
    pub forticlient: Vec<RawFortiTunnel>,
    pub bytes_read: u64,
}

const FORTI_TUNNEL_PARENTS: &[(&str, &str)] = &[
    (r"Fortinet\FortiClient\Sslvpn\Tunnels", "sslvpn"),
    (r"WOW6432Node\Fortinet\FortiClient\Sslvpn\Tunnels", "sslvpn"),
    (r"Software\Fortinet\FortiClient\Sslvpn\Tunnels", "sslvpn"),
    (r"Fortinet\FortiClient\IPSec\Tunnels", "ipsec"),
    (r"WOW6432Node\Fortinet\FortiClient\IPSec\Tunnels", "ipsec"),
    (r"Software\Fortinet\FortiClient\IPSec\Tunnels", "ipsec"),
];

pub fn parse_hive(
    path: &Path,
    companions: &[PathBuf],
    source_basename: &str,
    max_hive_bytes: u64,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedRegistryHive, PluginError> {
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

    let hive_kind = if source_basename.eq_ignore_ascii_case("software") {
        HiveKind::Software
    } else {
        HiveKind::Ntuser
    };

    let mut teamviewer = Vec::new();
    let mut forticlient = Vec::new();
    let mut seen_tv_paths = HashSet::new();
    let mut seen_forti_paths = HashSet::new();

    // 1. Walk TeamViewer* under hive root, WOW6432Node, and Software (for NTUSER.DAT).
    let tv_parents: &[Option<&str>] = &[None, Some("WOW6432Node"), Some("Software")];
    for parent_path in tv_parents {
        check(cancelled)?;
        let parent_key = match parent_path {
            None => parser.get_root_key().ok().flatten(),
            Some(p) => parser.get_key(p, false).ok().flatten(),
        };
        let Some(mut parent) = parent_key else {
            continue;
        };
        let children = parent.read_sub_keys(&mut parser);
        for child in children {
            check(cancelled)?;
            if !child
                .key_name
                .to_ascii_lowercase()
                .starts_with("teamviewer")
            {
                continue;
            }
            walk_teamviewer_tree(
                child,
                &mut parser,
                0,
                max_records,
                &mut seen_tv_paths,
                &mut teamviewer,
                cancelled,
            )?;
        }
    }

    // 2. Walk FortiClient SSLVPN and IPSec tunnel keys.
    for &(parent_path, tunnel_type) in FORTI_TUNNEL_PARENTS {
        check(cancelled)?;
        let Ok(Some(mut parent)) = parser.get_key(parent_path, false) else {
            continue;
        };
        let tunnels = parent.read_sub_keys(&mut parser);
        for mut tunnel_key in tunnels {
            check(cancelled)?;
            let pretty = tunnel_key
                .get_pretty_path()
                .trim_start_matches('\\')
                .to_owned();
            if !seen_forti_paths.insert(pretty.to_ascii_lowercase()) {
                continue;
            }
            let total_so_far = teamviewer.len().saturating_add(forticlient.len());
            if total_so_far >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            let mut record = extract_forti_tunnel(&tunnel_key, tunnel_type, &pretty);
            // IPSec tunnels often store gateway/PSK values inside P1 or P2 subkeys.
            if tunnel_type == "ipsec" {
                let subkeys = tunnel_key.read_sub_keys(&mut parser);
                for sub in subkeys {
                    check(cancelled)?;
                    merge_forti_subkey(&mut record, &sub);
                }
            }
            if record.has_interesting_data() {
                forticlient.push(record);
            }
        }
    }

    Ok(ParsedRegistryHive {
        hive_kind,
        teamviewer,
        forticlient,
        bytes_read: file_size,
    })
}

fn walk_teamviewer_tree(
    mut key: CellKeyNode,
    parser: &mut Parser,
    depth: usize,
    max_records: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<RawTeamViewerRegistry>,
    cancelled: &AtomicBool,
) -> Result<(), PluginError> {
    check(cancelled)?;
    let pretty = key.get_pretty_path().trim_start_matches('\\').to_owned();
    if seen.insert(pretty.to_ascii_lowercase()) {
        let rec = extract_teamviewer_key(&key, &pretty);
        if rec.has_interesting_data() {
            if out.len() >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            out.push(rec);
        }
    }
    if depth >= MAX_SUBKEY_DEPTH {
        return Ok(());
    }
    let children = key.read_sub_keys(parser);
    for child in children {
        walk_teamviewer_tree(child, parser, depth + 1, max_records, seen, out, cancelled)?;
    }
    Ok(())
}

fn extract_teamviewer_key(key: &CellKeyNode, key_path: &str) -> RawTeamViewerRegistry {
    let timestamp = Some(
        key.last_key_written_date_and_time()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    );
    let mut rec = RawTeamViewerRegistry {
        key_name: key.key_name.clone(),
        registry_key_path: key_path.to_owned(),
        timestamp,
        ..Default::default()
    };

    for value in key.value_iter() {
        let name = value.detail.value_name();
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            continue;
        }
        let content = value.get_content().0;

        if name.eq_ignore_ascii_case("ClientID") {
            if let Some(n) = cell_to_u32(&content) {
                rec.client_id = Some(n.to_string());
            } else if let Some(s) = cell_to_string(&content) {
                rec.client_id = Some(s);
            }
        } else if name.eq_ignore_ascii_case("Version") {
            rec.version = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("ProxyIP") {
            rec.proxy_ip = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("ProxyUsername") {
            rec.proxy_username = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("Meeting_UserName") {
            rec.meeting_username = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("SecurityPasswordAES") {
            if let Some(b) = cell_to_secret_bytes(&content) {
                rec.security_password_aes = Some(b);
            }
        } else if name.eq_ignore_ascii_case("OptionsPasswordAES") {
            if let Some(b) = cell_to_secret_bytes(&content) {
                rec.options_password_aes = Some(b);
            }
        } else if name.eq_ignore_ascii_case("ServerPasswordAES") {
            if let Some(b) = cell_to_secret_bytes(&content) {
                rec.server_password_aes = Some(b);
            }
        } else if name.eq_ignore_ascii_case("ProxyPasswordAES") {
            if let Some(b) = cell_to_secret_bytes(&content) {
                rec.proxy_password_aes = Some(b);
            }
        } else if name.eq_ignore_ascii_case("PermanentPassword") {
            match &content {
                CellValue::Binary(b) if !b.is_empty() => {
                    rec.permanent_password_bin = Some(Zeroizing::new(b.clone()));
                }
                CellValue::String(s) => {
                    let t = s.trim_end_matches('\0').trim();
                    if !t.is_empty() {
                        rec.permanent_password_str = Some(Zeroizing::new(t.to_owned()));
                    }
                }
                _ => {}
            }
        }
    }

    rec
}

fn extract_forti_tunnel(key: &CellKeyNode, tunnel_type: &str, key_path: &str) -> RawFortiTunnel {
    let timestamp = Some(
        key.last_key_written_date_and_time()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    );
    let mut rec = RawFortiTunnel {
        tunnel_name: key.key_name.clone(),
        tunnel_type: tunnel_type.to_owned(),
        registry_key_path: Some(key_path.to_owned()),
        timestamp,
        ..Default::default()
    };
    merge_forti_subkey(&mut rec, key);
    rec
}

fn merge_forti_subkey(rec: &mut RawFortiTunnel, key: &CellKeyNode) {
    for value in key.value_iter() {
        let name = value.detail.value_name();
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            continue;
        }
        let content = value.get_content().0;

        if name.eq_ignore_ascii_case("Server") || name.eq_ignore_ascii_case("RemoteGW") {
            if rec.server.is_none() {
                rec.server = cell_to_string(&content);
            }
        } else if name.eq_ignore_ascii_case("Description") {
            if rec.description.is_none() {
                rec.description = cell_to_string(&content);
            }
        } else if name.eq_ignore_ascii_case("ServerCert") {
            if rec.server_cert.is_none() {
                rec.server_cert = cell_to_string(&content);
            }
        } else if name.eq_ignore_ascii_case("User") || name.eq_ignore_ascii_case("Username") {
            if rec.user.is_none() {
                rec.user = cell_to_string(&content);
            }
        } else if name.eq_ignore_ascii_case("DATA1") {
            if rec.data1.is_none() {
                rec.data1 = cell_to_secret_string(&content);
            }
        } else if name.eq_ignore_ascii_case("DATA2") {
            if rec.data2.is_none() {
                rec.data2 = cell_to_secret_string(&content);
            }
        } else if name.eq_ignore_ascii_case("DATA3") || name.eq_ignore_ascii_case("PskSecret") {
            if rec.data3.is_none() {
                rec.data3 = cell_to_secret_string(&content);
            }
        } else if name.eq_ignore_ascii_case("sso_enabled") {
            if let Some(v) = cell_to_u32(&content) {
                rec.sso_enabled = Some(v != 0);
            }
        } else if name.eq_ignore_ascii_case("promptusername") {
            if let Some(v) = cell_to_u32(&content) {
                rec.prompt_username = Some(v != 0);
            }
        } else if name.eq_ignore_ascii_case("promptcertificate") {
            if let Some(v) = cell_to_u32(&content) {
                rec.prompt_certificate = Some(v != 0);
            }
        }
    }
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

fn cell_to_secret_bytes(val: &CellValue) -> Option<Zeroizing<Vec<u8>>> {
    match val {
        CellValue::Binary(b) if !b.is_empty() => Some(Zeroizing::new(b.clone())),
        CellValue::String(s) => {
            let trimmed = s.trim_end_matches('\0').trim();
            if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
                return None;
            }
            hex::decode(trimmed).ok().map(Zeroizing::new)
        }
        _ => None,
    }
}

fn cell_to_secret_string(val: &CellValue) -> Option<Zeroizing<String>> {
    match val {
        CellValue::String(s) => {
            let t = s.trim_end_matches('\0').trim();
            if t.is_empty() || t.len() > MAX_VALUE_BYTES {
                None
            } else {
                Some(Zeroizing::new(t.to_owned()))
            }
        }
        CellValue::Binary(b) if !b.is_empty() && b.len() <= MAX_VALUE_BYTES => {
            if let Some(decoded) = decode_utf16le(b) {
                if !decoded.is_empty() {
                    return Some(Zeroizing::new(decoded));
                }
            }
            Some(Zeroizing::new(hex::encode(b)))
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
        CellValue::String(s) => s.trim_end_matches('\0').trim().to_owned(),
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
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) || bytes.len() > MAX_VALUE_BYTES {
        return None;
    }
    let units = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut out = String::new();
    for ch in char::decode_utf16(units) {
        let c = ch.ok()?;
        if c == '\0' {
            break;
        }
        out.push(c);
    }
    Some(out.trim().to_owned())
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
                // 2026-01-15T10:30:00Z in Windows FILETIME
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
