//! Bounded parser for Windows `NTUSER.DAT` registry hives via `notatin`.
//!
//! Reads `Software\Martin Prikryl\WinSCP 2\Sessions\<name>` and
//! `Software\Martin Prikryl\WinSCP 2\Configuration\Security`.
//! Hives without a `WinSCP 2` key complete cleanly with zero sessions.

use crate::{
    ParsedWinscpStore, PluginError, RawSession, SecurityConfig, StorageFormat, check,
    ini::percent_decode,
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

const MAX_LOG_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_LOGS: usize = 2;
const MAX_VALUE_BYTES: usize = 64 * 1024;
const SECURITY_KEY_PATH: &str = r"Software\Martin Prikryl\WinSCP 2\Configuration\Security";
const SESSIONS_KEY_PATH: &str = r"Software\Martin Prikryl\WinSCP 2\Sessions";

pub fn parse_ntuser_hive(
    path: &Path,
    companions: &[PathBuf],
    max_hive_bytes: u64,
    max_sessions: usize,
    cancelled: &AtomicBool,
) -> Result<(ParsedWinscpStore, u64), PluginError> {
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

    check(cancelled)?;
    let mut security = SecurityConfig::default();
    if let Some(sec_key) = parser
        .get_key(SECURITY_KEY_PATH, false)
        .map_err(|_| PluginError::Malformed)?
    {
        if let Some(use_mp) = read_u32_value(&sec_key, "UseMasterPassword") {
            security.use_master_password = use_mp == 1;
        }
        if let Some(verifier) = read_string_value(&sec_key, "MasterPasswordVerifier") {
            if !verifier.is_empty() {
                security.master_password_verifier = Some(verifier);
            }
        }
    }

    check(cancelled)?;
    let mut sessions = Vec::new();
    if let Some(mut sessions_key) = parser
        .get_key(SESSIONS_KEY_PATH, false)
        .map_err(|_| PluginError::Malformed)?
    {
        let subkeys = sessions_key.read_sub_keys(&mut parser);
        for subkey in subkeys {
            check(cancelled)?;
            if sessions.len() >= max_sessions {
                return Err(PluginError::SessionLimit(max_sessions));
            }
            let session = extract_registry_session(&subkey);
            if !session.is_empty_default_settings() {
                sessions.push(session);
            }
        }
    }

    Ok((
        ParsedWinscpStore {
            storage_format: StorageFormat::WindowsRegistryNtuser,
            security,
            sessions,
        },
        file_size,
    ))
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

fn extract_registry_session(key: &CellKeyNode) -> RawSession {
    let mut session = RawSession {
        session_name: percent_decode(&key.key_name),
        registry_key_path: Some(key.get_pretty_path().trim_start_matches('\\').to_owned()),
        registry_last_written: Some(
            key.last_key_written_date_and_time()
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        ),
        ..Default::default()
    };

    for value in key.value_iter() {
        let name = value.detail.value_name();
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            continue;
        }
        if name.eq_ignore_ascii_case("HostName") {
            session.host_name = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("PortNumber") {
            session.port_number = cell_to_u32(&value.get_content().0).and_then(|v| u16::try_from(v).ok());
        } else if name.eq_ignore_ascii_case("UserName") {
            session.user_name = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("FSProtocol") {
            let content = value.get_content().0;
            session.fs_protocol_raw = cell_to_u32(&content)
                .map(|n| n.to_string())
                .or_else(|| cell_to_string(&content));
        } else if name.eq_ignore_ascii_case("PublicKeyFile") {
            session.public_key_file = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("ProxyHost") {
            session.proxy_host = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("ProxyPort") {
            session.proxy_port = cell_to_u32(&value.get_content().0).and_then(|v| u16::try_from(v).ok());
        } else if name.eq_ignore_ascii_case("ProxyUsername") {
            session.proxy_username = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("ProxyPassword") {
            session.proxy_password = cell_to_string(&value.get_content().0).map(Zeroizing::new);
        } else if name.eq_ignore_ascii_case("TunnelHostName") {
            session.tunnel_host_name = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("TunnelPortNumber") {
            session.tunnel_port_number =
                cell_to_u32(&value.get_content().0).and_then(|v| u16::try_from(v).ok());
        } else if name.eq_ignore_ascii_case("TunnelUserName") {
            session.tunnel_user_name = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("TunnelPassword") {
            session.tunnel_password = cell_to_string(&value.get_content().0).map(Zeroizing::new);
        } else if name.eq_ignore_ascii_case("LastUseTimestamp") || name.eq_ignore_ascii_case("LastUse") {
            session.last_use_timestamp = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("UpdateTimestamp") || name.eq_ignore_ascii_case("Updated") {
            session.update_timestamp = cell_to_string(&value.get_content().0);
        } else if name.eq_ignore_ascii_case("Password") {
            session.password_encrypted = cell_to_string(&value.get_content().0).map(Zeroizing::new);
        } else if name.eq_ignore_ascii_case("PasswordSimple") {
            session.password_simple = cell_to_string(&value.get_content().0).map(Zeroizing::new);
        } else if name.eq_ignore_ascii_case("PasswordPlain") {
            session.password_plain = cell_to_string(&value.get_content().0).map(Zeroizing::new);
        }
    }

    session
}

fn read_u32_value(key: &CellKeyNode, wanted: &str) -> Option<u32> {
    key.value_iter().find_map(|value| {
        if !value.detail.value_name().eq_ignore_ascii_case(wanted) {
            return None;
        }
        cell_to_u32(&value.get_content().0)
    })
}

fn read_string_value(key: &CellKeyNode, wanted: &str) -> Option<String> {
    key.value_iter().find_map(|value| {
        if !value.detail.value_name().eq_ignore_ascii_case(wanted) {
            return None;
        }
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            return None;
        }
        cell_to_string(&value.get_content().0)
    })
}

fn cell_to_u32(val: &CellValue) -> Option<u32> {
    match val {
        CellValue::U32(n) => Some(*n),
        CellValue::I32(n) if *n >= 0 => Some(*n as u32),
        CellValue::U64(n) => u32::try_from(*n).ok(),
        CellValue::I64(n) if *n >= 0 => u32::try_from(*n).ok(),
        CellValue::Binary(b) if b.len() == 4 => Some(u32::from_le_bytes(b.as_slice().try_into().ok()?)),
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
        /// Bytes inside the single hive bin, starting right after the 32-byte `hbin` header.
        /// Relative cell offsets are `0x20 + offset_in_cells`.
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
            self.cells.resize(self.cells.len() + (padded_size - raw_size), 0);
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
            vk.extend_from_slice(&0x0001u16.to_le_bytes()); // COMP_NAME (ASCII)
            vk.extend_from_slice(&0u16.to_le_bytes()); // spare
            vk.extend_from_slice(name_bytes);
            self.alloc_cell(&vk)
        }

        fn write_key(&mut self, spec: &KeySpec, parent_offset: u32, is_root: bool) -> u32 {
            let name_bytes = spec.name.as_bytes();
            let flags: u16 = if is_root { 0x002C } else { 0x0020 }; // KEY_COMP_NAME (+ ROOT)
            let mut nk = Vec::with_capacity(76 + name_bytes.len());
            nk.extend_from_slice(b"nk");
            nk.extend_from_slice(&flags.to_le_bytes());
            nk.extend_from_slice(&spec.timestamp_filetime.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes()); // access bits
            nk.extend_from_slice(&parent_offset.to_le_bytes());
            nk.extend_from_slice(&(spec.subkeys.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes()); // volatile subkeys
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // subkey list offset (patched)
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // volatile subkeys list
            nk.extend_from_slice(&(spec.values.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // value list offset (patched)
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // security offset
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // class name offset
            nk.extend_from_slice(&0u32.to_le_bytes()); // max subkey name
            nk.extend_from_slice(&0u32.to_le_bytes()); // max subkey class
            nk.extend_from_slice(&0u32.to_le_bytes()); // max value name
            nk.extend_from_slice(&0u32.to_le_bytes()); // max value data
            nk.extend_from_slice(&0u32.to_le_bytes()); // work var
            nk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            nk.extend_from_slice(&0u16.to_le_bytes()); // class name len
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
            let hbin_size = ((raw_hbin_len + 4095) / 4096) * 4096;
            let free_bytes = hbin_size - raw_hbin_len;

            let mut hbin = Vec::with_capacity(hbin_size);
            hbin.extend_from_slice(b"hbin");
            hbin.extend_from_slice(&0u32.to_le_bytes()); // offset from first hbin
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
            base[4..8].copy_from_slice(&1u32.to_le_bytes()); // seq1
            base[8..12].copy_from_slice(&1u32.to_le_bytes()); // seq2
            base[12..20].copy_from_slice(&root.timestamp_filetime.to_le_bytes());
            base[20..24].copy_from_slice(&1u32.to_le_bytes()); // major
            base[24..28].copy_from_slice(&5u32.to_le_bytes()); // minor
            base[28..32].copy_from_slice(&0u32.to_le_bytes()); // file_type = Primary
            base[32..36].copy_from_slice(&1u32.to_le_bytes()); // format = DirectMemoryLoad
            base[36..40].copy_from_slice(&(root_offset as i32).to_le_bytes());
            base[40..44].copy_from_slice(&(hbin_size as u32).to_le_bytes());
            base[44..48].copy_from_slice(&1u32.to_le_bytes()); // clustering factor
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

#[cfg(test)]
mod tests {
    use super::test_hive::{KeySpec, RegVal, build_hive};
    use super::*;
    use crate::crypto::test_helpers::encrypt_classic_v2;
    use tempfile::tempdir;

    #[test]
    fn ntuser_without_winscp_key_returns_zero_sessions() {
        let mut root = KeySpec::new("CsiTool-CreateHive-{00000000}");
        let mut software = KeySpec::new("Software");
        software.subkeys.push(KeySpec::new("Microsoft"));
        root.subkeys.push(software);

        let dir = tempdir().unwrap();
        let hive_path = dir.path().join("NTUSER.DAT");
        std::fs::write(&hive_path, build_hive(&root)).unwrap();

        let (parsed, bytes) =
            parse_ntuser_hive(&hive_path, &[], 512 * 1024 * 1024, 1000, &AtomicBool::new(false))
                .unwrap();
        assert!(bytes >= 8192);
        assert!(parsed.sessions.is_empty());
    }

    #[test]
    fn ntuser_with_winscp_sessions_extracts_metadata_and_passwords() {
        let pw_hex = encrypt_classic_v2("alice", "sftp.corp.test", "RegSecret!9", 0x00, &[1, 2], &[]);

        let mut session_key = KeySpec::new("Corp%2FPrimary%20SFTP");
        session_key.values.push(("HostName".into(), RegVal::Sz("sftp.corp.test".into())));
        session_key.values.push(("PortNumber".into(), RegVal::Dword(22)));
        session_key.values.push(("UserName".into(), RegVal::Sz("alice".into())));
        session_key.values.push(("FSProtocol".into(), RegVal::Dword(2)));
        session_key.values.push(("PublicKeyFile".into(), RegVal::Sz(r"C:\Users\alice\id.ppk".into())));
        session_key.values.push(("Password".into(), RegVal::Sz(pw_hex)));

        let mut sessions_root = KeySpec::new("Sessions");
        sessions_root.subkeys.push(session_key);

        let mut security_key = KeySpec::new("Security");
        security_key.values.push(("UseMasterPassword".into(), RegVal::Dword(0)));
        let mut config_key = KeySpec::new("Configuration");
        config_key.subkeys.push(security_key);

        let mut winscp2 = KeySpec::new("WinSCP 2");
        winscp2.subkeys.push(config_key);
        winscp2.subkeys.push(sessions_root);

        let mut martin = KeySpec::new("Martin Prikryl");
        martin.subkeys.push(winscp2);

        let mut software = KeySpec::new("Software");
        software.subkeys.push(martin);

        let mut root = KeySpec::new("ROOT");
        root.subkeys.push(software);

        let dir = tempdir().unwrap();
        let hive_path = dir.path().join("NTUSER.DAT");
        std::fs::write(&hive_path, build_hive(&root)).unwrap();

        let (parsed, _) =
            parse_ntuser_hive(&hive_path, &[], 512 * 1024 * 1024, 1000, &AtomicBool::new(false))
                .unwrap();
        assert!(!parsed.security.use_master_password);
        assert_eq!(parsed.sessions.len(), 1);
        let s = &parsed.sessions[0];
        assert_eq!(s.session_name, "Corp/Primary SFTP");
        assert_eq!(s.host_name.as_deref(), Some("sftp.corp.test"));
        assert_eq!(s.port_number, Some(22));
        assert_eq!(s.user_name.as_deref(), Some("alice"));
        assert_eq!(s.fs_protocol_raw.as_deref(), Some("2"));
        assert_eq!(s.public_key_file.as_deref(), Some(r"C:\Users\alice\id.ppk"));
        assert!(s.password_encrypted.is_some());
        assert!(s.registry_last_written.is_some());
    }
}
