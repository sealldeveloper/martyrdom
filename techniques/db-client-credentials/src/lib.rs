//! Opt-in offline database client connection and credential recovery for Martyrdom.
//!
//! Supports:
//! - DBeaver (`credentials-config.json` + optional `data-sources.json`)
//! - Navicat (`.ncx` XML exports and `NTUSER.DAT\Software\PremiumSoft\Navicat*`)
//! - HeidiSQL (`portable_settings.txt` and `NTUSER.DAT\Software\HeidiSQL\Servers\*`)
//! - pgAdmin 4 (`pgadmin4.db` SQLite with optional `-wal` and `pgadminMasterPassword`)

pub mod crypto;
pub mod dbeaver;
pub mod heidisql;
pub mod navicat;
pub mod pgadmin;
pub mod registry;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.db.client-credentials";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_SQLITE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_HIVE_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_CONNECTIONS: usize = 10_000;
pub const HARD_MAX_CONNECTIONS: usize = 100_000;
pub const MAX_MASTER_PASSWORD_BYTES: usize = 1024;

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub recovered: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(a);
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub struct RecoveryConfig {
    pgadmin_master_password: Option<Zeroizing<String>>,
    pub max_file_bytes: u64,
    pub max_sqlite_bytes: u64,
    pub max_hive_bytes: u64,
    pub max_connections: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            pgadmin_master_password: None,
            max_file_bytes: MAX_FILE_BYTES,
            max_sqlite_bytes: MAX_SQLITE_BYTES,
            max_hive_bytes: MAX_HIVE_BYTES,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "pgadminMasterPassword",
            "maxFileBytes",
            "maxSqliteBytes",
            "maxHiveBytes",
            "maxConnections",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let pgadmin_master_password = o
            .get("pgadminMasterPassword")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > MAX_MASTER_PASSWORD_BYTES || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;
        let max_file_bytes = o.get("maxFileBytes").map_or(Ok(MAX_FILE_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_FILE_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_sqlite_bytes = o.get("maxSqliteBytes").map_or(Ok(MAX_SQLITE_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_SQLITE_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_hive_bytes = o.get("maxHiveBytes").map_or(Ok(MAX_HIVE_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_HIVE_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_connections = o
            .get("maxConnections")
            .map_or(Ok(DEFAULT_MAX_CONNECTIONS), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_CONNECTIONS as u64)
                    .map(|n| n as usize)
                    .ok_or(PluginError::InvalidConfig)
            })?;
        Ok(Self {
            pgadmin_master_password,
            max_file_bytes,
            max_sqlite_bytes,
            max_hive_bytes,
            max_connections,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid database client credential recovery configuration")]
    InvalidConfig,
    #[error("invalid input metadata or companion context")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit")]
    InputLimit,
    #[error("connection count exceeds bounded limit ({0})")]
    ConnectionLimit(usize),
    #[error("database client input is malformed or unsupported")]
    Malformed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::ConnectionLimit(_) => "CONNECTION_LIMIT",
            Self::Malformed => "MALFORMED_INPUT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbClient {
    DBeaver,
    Navicat,
    HeidiSql,
    PgAdmin,
}

impl DbClient {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DBeaver => "DBeaver",
            Self::Navicat => "Navicat",
            Self::HeidiSql => "HeidiSQL",
            Self::PgAdmin => "pgAdmin",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageFormat {
    DbeaverCredentialsConfig,
    DbeaverDataSources,
    NavicatNcx,
    NavicatRegistryNtuser,
    HeidiSqlPortableSettings,
    HeidiSqlRegistryNtuser,
    PgAdminSqlite,
}

impl StorageFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DbeaverCredentialsConfig => "dbeaver_credentials_config",
            Self::DbeaverDataSources => "dbeaver_data_sources",
            Self::NavicatNcx => "navicat_ncx",
            Self::NavicatRegistryNtuser => "navicat_registry_ntuser",
            Self::HeidiSqlPortableSettings => "heidisql_portable_settings",
            Self::HeidiSqlRegistryNtuser => "heidisql_registry_ntuser",
            Self::PgAdminSqlite => "pgadmin_sqlite",
        }
    }

    pub fn operation(self) -> &'static str {
        match self {
            Self::DbeaverCredentialsConfig => {
                "offline DBeaver credentials-config.json connection and credential recovery"
            }
            Self::DbeaverDataSources => "offline DBeaver data-sources.json connection parsing",
            Self::NavicatNcx => "offline Navicat .ncx connection and credential recovery",
            Self::NavicatRegistryNtuser => {
                "offline NTUSER.DAT Navicat connection and credential recovery"
            }
            Self::HeidiSqlPortableSettings => {
                "offline HeidiSQL portable_settings.txt connection and credential recovery"
            }
            Self::HeidiSqlRegistryNtuser => {
                "offline NTUSER.DAT HeidiSQL connection and credential recovery"
            }
            Self::PgAdminSqlite => "offline pgAdmin 4 pgadmin4.db connection and credential recovery",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptionState {
    Recovered,
    Plaintext,
    NoPassword,
    SecretRequired,
    DecryptionFailed,
}

impl DecryptionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::Plaintext => "plaintext",
            Self::NoPassword => "no_password",
            Self::SecretRequired => "secret_required",
            Self::DecryptionFailed => "decryption_failed",
        }
    }
}

pub struct SavedConnection {
    pub client: DbClient,
    pub storage_format: StorageFormat,
    pub connection_id: Option<String>,
    pub name: Option<String>,
    pub provider: Option<String>,
    pub driver: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub maintenance_db: Option<String>,
    pub url: Option<String>,
    pub user: Option<String>,
    pub ssl_mode: Option<String>,
    pub comment: Option<String>,
    pub has_saved_password: bool,
    pub password: Option<Zeroizing<String>>,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,
    pub ssh_user: Option<String>,
    pub ssh_password: Option<Zeroizing<String>>,
    pub decryption_state: DecryptionState,
    pub decryption_method: Option<&'static str>,
    pub registry_key_path: Option<String>,
    pub timestamp: Option<String>,
    pub companion_correlated: bool,
    pub pgadmin_user_email: Option<String>,
    pub pgadmin_username: Option<String>,
    pub master_password_verified: Option<bool>,
}

pub fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut f = File::open(path)?;
    let mut out = Vec::with_capacity(meta.len().min(65536) as usize);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if (out.len() as u64).saturating_add(n as u64) > limit {
            return Err(PluginError::InputLimit);
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = resolve_source_path(input)?;
    let meta = std::fs::symlink_metadata(&input.staged_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }

    let magic = peek_magic(&input.staged_path)?;
    let is_regf = magic.starts_with(b"regf");
    let is_sqlite = magic.starts_with(b"SQLite format 3\0");
    let basename = extract_basename(&source, &input.staged_path);
    let lower = basename.to_ascii_lowercase();

    let (connections, bytes_read, precomputed_sha256) = if is_regf {
        let (conns, hive_bytes) = registry::parse_ntuser_hive(
            &input.staged_path,
            &input.companions,
            config.max_hive_bytes,
            config.max_connections,
            &cancelled,
        )?;
        (conns, hive_bytes, None)
    } else if lower == "ntuser.dat" {
        return Err(PluginError::Malformed);
    } else if is_sqlite {
        let parsed = pgadmin::parse_pgadmin_db(
            input,
            config.pgadmin_master_password.as_deref().map(String::as_str),
            config.max_sqlite_bytes,
            config.max_connections,
            &cancelled,
        )?;
        (parsed.connections, parsed.bytes_read, Some(parsed.sha256))
    } else if lower == "pgadmin4.db" {
        return Err(PluginError::Malformed);
    } else if lower == "credentials-config.json" {
        let bytes = read_bounded(&input.staged_path, config.max_file_bytes)?;
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let conns = dbeaver::parse_credentials_config(
            &bytes,
            input,
            config.max_file_bytes,
            config.max_connections,
            &cancelled,
        )?;
        (conns, len, Some(sha256))
    } else if lower == "data-sources.json" {
        let bytes = read_bounded(&input.staged_path, config.max_file_bytes)?;
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let conns = dbeaver::parse_data_sources_file(
            &bytes,
            input,
            config.max_file_bytes,
            config.max_connections,
            &cancelled,
        )?;
        (conns, len, Some(sha256))
    } else if lower.ends_with(".ncx") {
        let bytes = read_bounded(&input.staged_path, config.max_file_bytes)?;
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let conns = navicat::parse_ncx(&bytes, config.max_connections, &cancelled)?;
        (conns, len, Some(sha256))
    } else if lower == "portable_settings.txt" {
        let bytes = read_bounded(&input.staged_path, config.max_file_bytes)?;
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let conns = heidisql::parse_portable_settings(&bytes, config.max_connections, &cancelled)?;
        (conns, len, Some(sha256))
    } else {
        return Err(PluginError::UnsupportedInput);
    };

    check(&cancelled)?;
    if connections.is_empty() {
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "No database client connections found",
        )?;
        return Ok(ParseStats {
            artifacts: 0,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    }

    let sha256 = match precomputed_sha256 {
        Some(digest) => digest,
        None => hash_file_streaming(&input.staged_path, config.max_hive_bytes, &cancelled)?,
    };

    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };
    let total = connections.len() as u64;

    for (idx, conn) in connections.into_iter().enumerate() {
        check(&cancelled)?;
        let (artifact, recovered_secret) =
            build_connection_artifact(conn, &source, &input.input_id, &sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if recovered_secret {
            stats.recovered += 1;
        }
        if (idx + 1) % 64 == 0 {
            sink.progress(
                (idx + 1) as u64,
                Some(total),
                "Recovering database client connections",
            )?;
        }
    }

    sink.progress(total, Some(total), "Database client credential recovery complete")?;
    Ok(stats)
}

fn build_connection_artifact(
    conn: SavedConnection,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> (Artifact, bool) {
    let mut attributes = Map::new();
    attributes.insert("client".into(), json!(conn.client.as_str()));
    attributes.insert(
        "storage_format".into(),
        json!(conn.storage_format.as_str()),
    );
    if let Some(ref cid) = conn.connection_id {
        attributes.insert("connection_id".into(), json!(cid));
    }
    attributes.insert("name".into(), opt_str(&conn.name));
    attributes.insert("provider".into(), opt_str(&conn.provider));
    if let Some(ref driver) = conn.driver {
        attributes.insert("driver".into(), json!(driver));
    }
    attributes.insert("host".into(), opt_str(&conn.host));
    attributes.insert(
        "port".into(),
        conn.port.map(|p| json!(p)).unwrap_or(Value::Null),
    );
    attributes.insert("database".into(), opt_str(&conn.database));
    if conn.client == DbClient::PgAdmin {
        attributes.insert("maintenance_db".into(), opt_str(&conn.maintenance_db));
        attributes.insert("username".into(), opt_str(&conn.user));
        attributes.insert("ssl_mode".into(), opt_str(&conn.ssl_mode));
    } else if let Some(ref ssl) = conn.ssl_mode {
        attributes.insert("ssl_mode".into(), json!(ssl));
    }
    if let Some(ref url) = conn.url {
        attributes.insert("url".into(), json!(url));
    }
    attributes.insert("user".into(), opt_str(&conn.user));
    if let Some(ref comment) = conn.comment {
        attributes.insert("comment".into(), json!(comment));
    }
    if let Some(ref kp) = conn.registry_key_path {
        attributes.insert("registry_key_path".into(), json!(kp));
    }
    if conn.client == DbClient::DBeaver {
        attributes.insert(
            "companion_correlated".into(),
            json!(conn.companion_correlated),
        );
    }
    if let Some(ref email) = conn.pgadmin_user_email {
        attributes.insert("pgadmin_user_email".into(), json!(email));
    }
    if let Some(ref uname) = conn.pgadmin_username {
        attributes.insert("pgadmin_username".into(), json!(uname));
    }
    if let Some(verified) = conn.master_password_verified {
        attributes.insert("master_password_verified".into(), json!(verified));
    }
    if let Some(ref sh) = conn.ssh_host {
        attributes.insert("ssh_host".into(), json!(sh));
    }
    if let Some(sp) = conn.ssh_port {
        attributes.insert("ssh_port".into(), json!(sp));
    }
    if let Some(ref su) = conn.ssh_user {
        attributes.insert("ssh_user".into(), json!(su));
    }

    attributes.insert(
        "has_saved_password".into(),
        json!(conn.has_saved_password),
    );
    attributes.insert(
        "decryption_state".into(),
        json!(conn.decryption_state.as_str()),
    );
    if let Some(method) = conn.decryption_method {
        attributes.insert("decryption_method".into(), json!(method));
    }

    let mut secret_fields: Vec<&'static str> = Vec::new();
    let mut recovered_any = false;

    if let Some(password) = conn.password {
        attributes.insert("password".into(), json!(password.as_str()));
        secret_fields.push("password");
        recovered_any = true;
        drop(password);
    }

    if let Some(ssh_password) = conn.ssh_password {
        attributes.insert("ssh_password".into(), json!(ssh_password.as_str()));
        secret_fields.push("ssh_password");
        recovered_any = true;
        drop(ssh_password);
    }

    let sensitivity = if secret_fields.is_empty() {
        "private"
    } else {
        attributes.insert("secret_fields".into(), json!(secret_fields));
        "secret"
    };

    let artifact = Artifact {
        artifact_type: "db.saved_connection".into(),
        category: "credential-access".into(),
        timestamp: conn.timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: conn.storage_format.operation().into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: sensitivity.into(),
    };

    (artifact, recovered_any)
}

fn opt_str(v: &Option<String>) -> Value {
    v.as_deref().map(|s| json!(s)).unwrap_or(Value::Null)
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    for key in ["path", "source_path", "source", "original_path", "filename"] {
        if let Some(val) = input.metadata.get(key) {
            let s = val.as_str().ok_or(PluginError::InvalidContext)?;
            if s.is_empty() || s.len() > 4096 || s.chars().any(|c| c == '\0' || c.is_control()) {
                return Err(PluginError::InvalidContext);
            }
            return Ok(s.to_owned());
        }
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.contains('\0') {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn extract_basename(source: &str, staged_path: &Path) -> String {
    if let Some(name) = source
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
    {
        return name.to_owned();
    }
    staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_owned()
}

fn peek_magic(path: &Path) -> Result<Vec<u8>, PluginError> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 16];
    let n = f.read(&mut buf)?;
    Ok(buf[..n].to_vec())
}

fn hash_file_streaming(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        check(cancelled)?;
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::test_helpers::*,
        registry::test_hive::{KeySpec, RegVal, build_hive},
    };
    use tempfile::tempdir;

    fn make_input(path: PathBuf, source_meta: Option<&str>, companions: Vec<PathBuf>) -> InputMessage {
        let mut metadata = Map::new();
        if let Some(src) = source_meta {
            metadata.insert("path".into(), json!(src));
        }
        InputMessage {
            input_id: "in-1".into(),
            object_id: None,
            staged_path: path,
            companions,
            metadata,
        }
    }

    #[test]
    fn dbeaver_credentials_correlates_with_data_sources() {
        let dir = tempdir().unwrap();
        let creds_path = dir.path().join("credentials-config.json");
        let ds_path = dir.path().join("data-sources.json");

        let creds_json = r##"{
            "pg-prod-1": {
                "#connection": { "user": "pgadmin_ro", "password": "DbeaverSecret!99" },
                "#handler-ssh_tunnel": { "user": "bastion_u", "password": "SshJump#42" }
            }
        }"##;
        let ds_json = r#"{
            "connections": {
                "pg-prod-1": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "Production Warehouse",
                    "save-password": true,
                    "configuration": {
                        "host": "warehouse.corp.test",
                        "port": "5432",
                        "database": "metrics",
                        "url": "jdbc:postgresql://warehouse.corp.test:5432/metrics",
                        "handlers": {
                            "ssh_tunnel": {
                                "properties": { "host": "jump.corp.test", "port": 22 }
                            }
                        }
                    }
                }
            }
        }"#;

        std::fs::write(&creds_path, encrypt_dbeaver(creds_json, [0x2A; 16])).unwrap();
        std::fs::write(&ds_path, ds_json).unwrap();

        let input = make_input(
            creds_path,
            Some("Users/alice/AppData/Roaming/DBeaverData/workspace6/General/.dbeaver/credentials-config.json"),
            vec![ds_path],
        );
        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &input,
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 1);
        assert_eq!(stats.recovered, 1);
        let a = &sink.artifacts[0];
        assert_eq!(a.artifact_type, "db.saved_connection");
        assert_eq!(a.category, "credential-access");
        assert_eq!(a.sensitivity, "secret");
        assert_eq!(a.attributes["client"], "DBeaver");
        assert_eq!(a.attributes["name"], "Production Warehouse");
        assert_eq!(a.attributes["provider"], "postgresql");
        assert_eq!(a.attributes["host"], "warehouse.corp.test");
        assert_eq!(a.attributes["port"], 5432);
        assert_eq!(a.attributes["database"], "metrics");
        assert_eq!(a.attributes["url"], "jdbc:postgresql://warehouse.corp.test:5432/metrics");
        assert_eq!(a.attributes["user"], "pgadmin_ro");
        assert_eq!(a.attributes["password"], "DbeaverSecret!99");
        assert_eq!(a.attributes["ssh_host"], "jump.corp.test");
        assert_eq!(a.attributes["ssh_port"], 22);
        assert_eq!(a.attributes["ssh_user"], "bastion_u");
        assert_eq!(a.attributes["ssh_password"], "SshJump#42");
        assert_eq!(a.attributes["decryption_method"], "dbeaver_aes128_cbc");
        assert_eq!(a.attributes["decryption_state"], "recovered");
        assert_eq!(a.attributes["secret_fields"], json!(["password", "ssh_password"]));
        assert_eq!(a.attributes["companion_correlated"], true);
    }

    #[test]
    fn navicat_ncx_v11_and_v12_recover_credentials() {
        let dir = tempdir().unwrap();

        let v11_path = dir.path().join("legacy.ncx");
        let v11_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <Connections Ver="1.1">
              <Connection ConnectionName="Legacy MySQL" ConnType="MYSQL" Host="mysql11.test" Port="3306" UserName="legacy_u" Password="{}" SavePassword="true"/>
            </Connections>"#,
            encrypt_navicat_v11("OldNavicat!11")
        );
        std::fs::write(&v11_path, v11_xml).unwrap();

        let mut sink11 = CollectingSink::default();
        let stats11 = recover_input(
            &make_input(v11_path, None, vec![]),
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink11,
        )
        .unwrap();
        assert_eq!(stats11.artifacts, 1);
        assert_eq!(sink11.artifacts[0].sensitivity, "secret");
        assert_eq!(sink11.artifacts[0].attributes["client"], "Navicat");
        assert_eq!(sink11.artifacts[0].attributes["password"], "OldNavicat!11");
        assert_eq!(sink11.artifacts[0].attributes["decryption_method"], "navicat_v11_blowfish");

        let v12_path = dir.path().join("modern.ncx");
        let v12_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <Connections Ver="1.2">
              <Connection ConnectionName="Modern PG" ConnType="PGSQL" Host="pg12.test" Port="5432" Database="appdb" UserName="pg_u" Password="{}" SavePassword="true"/>
            </Connections>"#,
            encrypt_navicat_v12("ModernNavicat#12")
        );
        std::fs::write(&v12_path, v12_xml).unwrap();

        let mut sink12 = CollectingSink::default();
        let stats12 = recover_input(
            &make_input(v12_path, None, vec![]),
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink12,
        )
        .unwrap();
        assert_eq!(stats12.artifacts, 1);
        assert_eq!(sink12.artifacts[0].attributes["provider"], "postgresql");
        assert_eq!(sink12.artifacts[0].attributes["password"], "ModernNavicat#12");
        assert_eq!(sink12.artifacts[0].attributes["decryption_method"], "navicat_v12_aes128_cbc");
        assert_eq!(sink12.artifacts[0].attributes["secret_fields"], json!(["password"]));
    }

    #[test]
    fn heidisql_portable_settings_recovers_sessions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("portable_settings.txt");
        let pw = encrypt_heidisql("HeidiPortable$1", 6);
        let content = format!(
            "MainWinMaximized<#>3<#>0\n\
             Servers\\Prod\\PrimaryMySQL\\Host<#>1<#>mysql.corp.test\n\
             Servers\\Prod\\PrimaryMySQL\\Port<#>3<#>3306\n\
             Servers\\Prod\\PrimaryMySQL\\User<#>1<#>dba\n\
             Servers\\Prod\\PrimaryMySQL\\Password<#>1<#>{pw}\n\
             Servers\\Prod\\PrimaryMySQL\\NetType<#>3<#>0\n\
             Servers\\Prod\\PrimaryMySQL\\Databases<#>1<#>billing;audit\n\
             Servers\\Prod\\PrimaryMySQL\\LastConnect<#>1<#>2026-02-01 09:15:00\n"
        );
        std::fs::write(&path, content).unwrap();

        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &make_input(path, Some("Users/bob/HeidiSQL/portable_settings.txt"), vec![]),
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 1);
        let a = &sink.artifacts[0];
        assert_eq!(a.sensitivity, "secret");
        assert_eq!(a.attributes["client"], "HeidiSQL");
        assert_eq!(a.attributes["name"], "Prod/PrimaryMySQL");
        assert_eq!(a.attributes["provider"], "mysql");
        assert_eq!(a.attributes["host"], "mysql.corp.test");
        assert_eq!(a.attributes["port"], 3306);
        assert_eq!(a.attributes["user"], "dba");
        assert_eq!(a.attributes["database"], "billing;audit");
        assert_eq!(a.attributes["password"], "HeidiPortable$1");
        assert_eq!(a.attributes["decryption_method"], "heidisql_hex_shift");
        assert_eq!(a.attributes["secret_fields"], json!(["password"]));
        assert_eq!(a.timestamp.as_deref(), Some("2026-02-01T09:15:00Z"));
    }

    #[test]
    fn ntuser_combined_navicat_and_heidisql_and_benign_hive() {
        let dir = tempdir().unwrap();

        // 1. Benign hive -> 0 artifacts
        let mut benign_root = KeySpec::new("ROOT");
        let mut benign_sw = KeySpec::new("Software");
        benign_sw.subkeys.push(KeySpec::new("Microsoft"));
        benign_root.subkeys.push(benign_sw);

        let benign_path = dir.path().join("NTUSER.DAT");
        std::fs::write(&benign_path, build_hive(&benign_root)).unwrap();
        let mut benign_sink = CollectingSink::default();
        let benign_stats = recover_input(
            &make_input(benign_path, Some("Users/carol/NTUSER.DAT"), vec![]),
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut benign_sink,
        )
        .unwrap();
        assert_eq!(benign_stats.artifacts, 0);
        assert!(benign_sink.artifacts.is_empty());

        // 2. Combined hive with Navicat v11, Navicat v12, and HeidiSQL
        let mut nav11_conn = KeySpec::new("LegacyMySQL");
        nav11_conn.values.push(("Host".into(), RegVal::Sz("10.0.0.11".into())));
        nav11_conn.values.push(("Port".into(), RegVal::Dword(3306)));
        nav11_conn.values.push(("UserName".into(), RegVal::Sz("root".into())));
        nav11_conn.values.push(("Pwd".into(), RegVal::Sz(encrypt_navicat_v11("RegNav11!"))));

        let mut nav_servers = KeySpec::new("Servers");
        nav_servers.subkeys.push(nav11_conn);
        let mut nav_mysql = KeySpec::new("Navicat");
        nav_mysql.subkeys.push(nav_servers);

        let mut nav12_conn = KeySpec::new("ProdPG");
        nav12_conn.values.push(("Host".into(), RegVal::Sz("10.0.0.12".into())));
        nav12_conn.values.push(("Port".into(), RegVal::Dword(5432)));
        nav12_conn.values.push(("UserName".into(), RegVal::Sz("pguser".into())));
        nav12_conn.values.push(("InitialDatabase".into(), RegVal::Sz("finance".into())));
        nav12_conn.values.push(("Pwd".into(), RegVal::Sz(encrypt_navicat_v12("RegNav12#"))));

        let mut navpg_servers = KeySpec::new("Servers");
        navpg_servers.subkeys.push(nav12_conn);
        let mut nav_pg = KeySpec::new("NavicatPG");
        nav_pg.subkeys.push(navpg_servers);

        let mut premiumsoft = KeySpec::new("PremiumSoft");
        premiumsoft.subkeys.push(nav_mysql);
        premiumsoft.subkeys.push(nav_pg);

        let mut heidi_conn = KeySpec::new("RegMaria");
        heidi_conn.values.push(("Host".into(), RegVal::Sz("maria.corp.test".into())));
        heidi_conn.values.push(("Port".into(), RegVal::Sz("3307".into())));
        heidi_conn.values.push(("User".into(), RegVal::Sz("maria_u".into())));
        heidi_conn.values.push(("NetType".into(), RegVal::Dword(0)));
        heidi_conn.values.push(("Password".into(), RegVal::Sz(encrypt_heidisql("RegHeidi!7", 9))));

        let mut heidi_servers = KeySpec::new("Servers");
        heidi_servers.subkeys.push(heidi_conn);
        let mut heidi_root = KeySpec::new("HeidiSQL");
        heidi_root.subkeys.push(heidi_servers);

        let mut sw = KeySpec::new("Software");
        sw.subkeys.push(premiumsoft);
        sw.subkeys.push(heidi_root);
        let mut root = KeySpec::new("ROOT");
        root.subkeys.push(sw);

        let combined_path = dir.path().join("NTUSER_COMBINED.DAT");
        std::fs::write(&combined_path, build_hive(&root)).unwrap();

        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &make_input(combined_path, Some("Users/dave/NTUSER.DAT"), vec![]),
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 3);
        assert_eq!(stats.recovered, 3);
        let nav11 = sink.artifacts.iter().find(|a| a.attributes["name"] == "LegacyMySQL").unwrap();
        assert_eq!(nav11.attributes["client"], "Navicat");
        assert_eq!(nav11.attributes["password"], "RegNav11!");
        assert_eq!(nav11.attributes["decryption_method"], "navicat_v11_blowfish");

        let nav12 = sink.artifacts.iter().find(|a| a.attributes["name"] == "ProdPG").unwrap();
        assert_eq!(nav12.attributes["client"], "Navicat");
        assert_eq!(nav12.attributes["provider"], "postgresql");
        assert_eq!(nav12.attributes["password"], "RegNav12#");
        assert_eq!(nav12.attributes["decryption_method"], "navicat_v12_aes128_cbc");

        let heidi = sink.artifacts.iter().find(|a| a.attributes["name"] == "RegMaria").unwrap();
        assert_eq!(heidi.attributes["client"], "HeidiSQL");
        assert_eq!(heidi.attributes["password"], "RegHeidi!7");
        assert_eq!(heidi.attributes["decryption_method"], "heidisql_hex_shift");
    }

    #[test]
    fn pgadmin_sqlite_metadata_and_optional_master_password_recovery() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("pgadmin4.db");
        let mp = "PgMaster!2026";
        let master_check = encrypt_pgadmin("test", mp, [0x33; 16]);
        let enc_pw = encrypt_pgadmin("PgSecretPass#1", mp, [0x55; 16]);

        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE user (
                    id INTEGER PRIMARY KEY,
                    username TEXT,
                    email TEXT,
                    masterpass_check TEXT
                 );
                 CREATE TABLE server (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER,
                    name TEXT,
                    host TEXT,
                    port INTEGER,
                    maintenance_db TEXT,
                    username TEXT,
                    ssl_mode TEXT,
                    password TEXT,
                    save_password INTEGER
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO user (id, username, email, masterpass_check) VALUES (1, 'pgadmin4@pgadmin.org', 'pgadmin4@pgadmin.org', ?1)",
                [&master_check],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO server (id, user_id, name, host, port, maintenance_db, username, ssl_mode, password, save_password)
                 VALUES (10, 1, 'Core PG', 'pg.internal.test', 5432, 'postgres', 'dbadmin', 'require', ?1, 1)",
                [&enc_pw],
            )
            .unwrap();
        }

        // Without master password -> private metadata only, secret_required
        let mut sink_no_mp = CollectingSink::default();
        let stats_no_mp = recover_input(
            &make_input(db_path.clone(), Some("Users/eve/AppData/Roaming/pgAdmin/pgadmin4.db"), vec![]),
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink_no_mp,
        )
        .unwrap();
        assert_eq!(stats_no_mp.artifacts, 1);
        assert_eq!(stats_no_mp.recovered, 0);
        let a = &sink_no_mp.artifacts[0];
        assert_eq!(a.sensitivity, "private");
        assert_eq!(a.attributes["client"], "pgAdmin");
        assert_eq!(a.attributes["name"], "Core PG");
        assert_eq!(a.attributes["host"], "pg.internal.test");
        assert_eq!(a.attributes["port"], 5432);
        assert_eq!(a.attributes["maintenance_db"], "postgres");
        assert_eq!(a.attributes["username"], "dbadmin");
        assert_eq!(a.attributes["ssl_mode"], "require");
        assert_eq!(a.attributes["has_saved_password"], true);
        assert_eq!(a.attributes["decryption_state"], "secret_required");
        assert!(a.attributes.get("password").is_none());
        assert!(a.attributes.get("secret_fields").is_none());

        // With correct pgadminMasterPassword -> recovered secret
        let cfg = RecoveryConfig::from_json(&json!({"pgadminMasterPassword": mp})).unwrap();
        let mut sink_mp = CollectingSink::default();
        let stats_mp = recover_input(
            &make_input(db_path.clone(), None, vec![]),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink_mp,
        )
        .unwrap();
        assert_eq!(stats_mp.artifacts, 1);
        assert_eq!(stats_mp.recovered, 1);
        let b = &sink_mp.artifacts[0];
        assert_eq!(b.sensitivity, "secret");
        assert_eq!(b.attributes["password"], "PgSecretPass#1");
        assert_eq!(b.attributes["decryption_state"], "recovered");
        assert_eq!(b.attributes["decryption_method"], "pgadmin_aes256_cfb");
        assert_eq!(b.attributes["master_password_verified"], true);
        assert_eq!(b.attributes["secret_fields"], json!(["password"]));

        // With wrong pgadminMasterPassword -> decryption_failed, private
        let bad_cfg = RecoveryConfig::from_json(&json!({"pgadminMasterPassword": "WrongMaster"})).unwrap();
        let mut sink_bad = CollectingSink::default();
        let stats_bad = recover_input(
            &make_input(db_path, None, vec![]),
            &bad_cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink_bad,
        )
        .unwrap();
        assert_eq!(stats_bad.artifacts, 1);
        assert_eq!(stats_bad.recovered, 0);
        let c = &sink_bad.artifacts[0];
        assert_eq!(c.sensitivity, "private");
        assert_eq!(c.attributes["decryption_state"], "decryption_failed");
        assert_eq!(c.attributes["master_password_verified"], false);
        assert!(c.attributes.get("password").is_none());
    }
}
