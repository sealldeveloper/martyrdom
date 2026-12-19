//! Bounded parser for Windows `NTUSER.DAT` registry hives via `notatin`.
//!
//! Extracts saved database connections from:
//! - `Software\PremiumSoft\Navicat*\Servers\...`
//! - `Software\HeidiSQL\Servers\...`
//!
//! Hives containing neither key tree complete cleanly with zero connections.

use crate::{
    DbClient, PluginError, SavedConnection, StorageFormat, check,
    crypto::{NavicatVersionHint, decrypt_navicat_password},
    heidisql::{RawHeidiSession, apply_heidi_field},
    navicat::{normalize_navicat_provider, resolve_navicat_password},
};
use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::Parser,
    parser_builder::ParserBuilder,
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
const MAX_RECURSION_DEPTH: usize = 8;
const PREMIUMSOFT_PATH: &str = r"Software\PremiumSoft";
const HEIDISQL_SERVERS_PATH: &str = r"Software\HeidiSQL\Servers";

pub fn parse_ntuser_hive(
    path: &Path,
    companions: &[PathBuf],
    max_hive_bytes: u64,
    max_connections: usize,
    cancelled: &AtomicBool,
) -> Result<(Vec<SavedConnection>, u64), PluginError> {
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

    let mut connections = Vec::new();

    // 1. Navicat: Software\PremiumSoft\Navicat*\Servers\...
    check(cancelled)?;
    if let Some(mut premiumsoft) = parser
        .get_key(PREMIUMSOFT_PATH, false)
        .map_err(|_| PluginError::Malformed)?
    {
        let product_keys = premiumsoft.read_sub_keys(&mut parser);
        for mut product_key in product_keys {
            check(cancelled)?;
            if !product_key
                .key_name
                .to_ascii_lowercase()
                .starts_with("navicat")
            {
                continue;
            }
            let inferred_provider = normalize_navicat_provider(&product_key.key_name);
            let subkeys = product_key.read_sub_keys(&mut parser);
            for mut sub in subkeys {
                if sub.key_name.eq_ignore_ascii_case("Servers") {
                    walk_navicat_servers(
                        &mut parser,
                        &mut sub,
                        &inferred_provider,
                        "",
                        0,
                        max_connections,
                        cancelled,
                        &mut connections,
                    )?;
                }
            }
        }
    }

    // 2. HeidiSQL: Software\HeidiSQL\Servers\...
    check(cancelled)?;
    if let Some(mut heidi_servers) = parser
        .get_key(HEIDISQL_SERVERS_PATH, false)
        .map_err(|_| PluginError::Malformed)?
    {
        walk_heidisql_servers(
            &mut parser,
            &mut heidi_servers,
            "",
            0,
            max_connections,
            cancelled,
            &mut connections,
        )?;
    }

    Ok((connections, file_size))
}

#[allow(clippy::too_many_arguments)]
fn walk_navicat_servers(
    parser: &mut Parser,
    parent: &mut CellKeyNode,
    inferred_provider: &str,
    prefix: &str,
    depth: usize,
    max_connections: usize,
    cancelled: &AtomicBool,
    out: &mut Vec<SavedConnection>,
) -> Result<(), PluginError> {
    if depth >= MAX_RECURSION_DEPTH {
        return Ok(());
    }
    let children = parent.read_sub_keys(parser);
    for mut child in children {
        check(cancelled)?;
        let display_name = if prefix.is_empty() {
            child.key_name.clone()
        } else {
            format!("{prefix}/{}", child.key_name)
        };

        if let Some(conn) = extract_navicat_registry_connection(&child, &display_name, inferred_provider) {
            if out.len() >= max_connections {
                return Err(PluginError::ConnectionLimit(max_connections));
            }
            out.push(conn);
        }

        walk_navicat_servers(
            parser,
            &mut child,
            inferred_provider,
            &display_name,
            depth + 1,
            max_connections,
            cancelled,
            out,
        )?;
    }
    Ok(())
}

fn extract_navicat_registry_connection(
    key: &CellKeyNode,
    display_name: &str,
    inferred_provider: &str,
) -> Option<SavedConnection> {
    let mut host = None;
    let mut port = None;
    let mut user = None;
    let mut database = None;
    let mut raw_password: Option<Zeroizing<String>> = None;
    let mut save_pwd: Option<bool> = None;
    let mut use_ssl: Option<bool> = None;
    let mut ssh_host = None;
    let mut ssh_port = None;
    let mut ssh_user = None;
    let mut raw_ssh_password: Option<Zeroizing<String>> = None;

    for value in key.value_iter() {
        let name = value.detail.value_name();
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            continue;
        }
        let content = value.get_content().0;
        if name.eq_ignore_ascii_case("Host") || name.eq_ignore_ascii_case("HostName") {
            host = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("Port") {
            port = cell_to_u32(&content).and_then(|v| u16::try_from(v).ok());
        } else if name.eq_ignore_ascii_case("UserName") || name.eq_ignore_ascii_case("Username") {
            user = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("Pwd") || name.eq_ignore_ascii_case("Password") {
            raw_password = cell_to_string(&content).map(Zeroizing::new);
        } else if name.eq_ignore_ascii_case("InitialDatabase")
            || name.eq_ignore_ascii_case("Database")
            || name.eq_ignore_ascii_case("FileName")
            || name.eq_ignore_ascii_case("ServiceName")
        {
            database = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("SavePwd") || name.eq_ignore_ascii_case("SavePassword")
        {
            save_pwd = cell_to_u32(&content).map(|v| v != 0);
        } else if name.eq_ignore_ascii_case("UseSSL") {
            use_ssl = cell_to_u32(&content).map(|v| v != 0);
        } else if name.eq_ignore_ascii_case("SSH_Host") {
            ssh_host = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("SSH_Port") {
            ssh_port = cell_to_u32(&content).and_then(|v| u16::try_from(v).ok());
        } else if name.eq_ignore_ascii_case("SSH_UserName") || name.eq_ignore_ascii_case("SSH_Username") {
            ssh_user = cell_to_string(&content);
        } else if name.eq_ignore_ascii_case("SSH_Pwd") || name.eq_ignore_ascii_case("SSH_Password")
        {
            raw_ssh_password = cell_to_string(&content).map(Zeroizing::new);
        }
    }

    if host.is_none()
        && user.is_none()
        && raw_password.is_none()
        && database.is_none()
        && port.is_none()
    {
        return None;
    }

    let has_saved_password = raw_password.is_some() || save_pwd.unwrap_or(false);
    let (password, decryption_state, decryption_method) =
        resolve_navicat_password(raw_password.as_deref().map(String::as_str), NavicatVersionHint::Auto);
    let ssh_password = raw_ssh_password
        .as_deref()
        .and_then(|ct| decrypt_navicat_password(ct, NavicatVersionHint::Auto).ok())
        .map(|(pw, _)| pw);

    let last_written = key
        .last_key_written_date_and_time()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    Some(SavedConnection {
        client: DbClient::Navicat,
        storage_format: StorageFormat::NavicatRegistryNtuser,
        connection_id: None,
        name: Some(display_name.to_owned()),
        provider: Some(inferred_provider.to_owned()),
        driver: None,
        host,
        port,
        database,
        maintenance_db: None,
        url: None,
        user,
        ssl_mode: use_ssl.map(|on| if on { "enabled" } else { "disabled" }.to_owned()),
        comment: None,
        has_saved_password,
        password,
        ssh_host,
        ssh_port,
        ssh_user,
        ssh_password,
        decryption_state,
        decryption_method,
        registry_key_path: Some(key.get_pretty_path().trim_start_matches('\\').to_owned()),
        timestamp: Some(last_written),
        companion_correlated: false,
        pgadmin_user_email: None,
        pgadmin_username: None,
        master_password_verified: None,
    })
}

fn walk_heidisql_servers(
    parser: &mut Parser,
    parent: &mut CellKeyNode,
    prefix: &str,
    depth: usize,
    max_connections: usize,
    cancelled: &AtomicBool,
    out: &mut Vec<SavedConnection>,
) -> Result<(), PluginError> {
    if depth >= MAX_RECURSION_DEPTH {
        return Ok(());
    }
    let children = parent.read_sub_keys(parser);
    for mut child in children {
        check(cancelled)?;
        let display_name = if prefix.is_empty() {
            child.key_name.clone()
        } else {
            format!("{prefix}/{}", child.key_name)
        };

        let mut session = RawHeidiSession {
            name: display_name.clone(),
            registry_key_path: Some(child.get_pretty_path().trim_start_matches('\\').to_owned()),
            registry_last_written: Some(
                child
                    .last_key_written_date_and_time()
                    .format("%Y-%m-%dT%H:%M:%SZ")
                    .to_string(),
            ),
            ..Default::default()
        };

        for value in child.value_iter() {
            let name = value.detail.value_name();
            let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
            if declared > MAX_VALUE_BYTES {
                continue;
            }
            let content = value.get_content().0;
            if let Some(val_str) = cell_to_string_or_u32(&content) {
                apply_heidi_field(&mut session, &name, &val_str);
            }
        }

        if session.has_connection_data() {
            if out.len() >= max_connections {
                return Err(PluginError::ConnectionLimit(max_connections));
            }
            out.push(session.into_saved_connection(StorageFormat::HeidiSqlRegistryNtuser));
        }

        walk_heidisql_servers(
            parser,
            &mut child,
            &display_name,
            depth + 1,
            max_connections,
            cancelled,
            out,
        )?;
    }
    Ok(())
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

fn cell_to_string_or_u32(val: &CellValue) -> Option<String> {
    cell_to_string(val).or_else(|| cell_to_u32(val).map(|n| n.to_string()))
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

            let mut hive = Vec::with_capacity(4096 + hbin.len());
            hive.extend_from_slice(&base);
            hive.extend_from_slice(&hbin);
            hive
        }
    }

    pub fn build_hive(root: &KeySpec) -> Vec<u8> {
        HiveBuilder::build(root)
    }
}
