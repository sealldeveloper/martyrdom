//! Offline forensic parser for decrypted plaintext Zoom SQLite databases.
//!
//! Parses plaintext `zoomus.db` / `zoommeeting.db` (including `decrypted_copy`
//! outputs produced by `org.martyrdom.chat.zoom-native-db` or plaintext Zoom
//! SQLite exports) into normalized `chat.message`, `chat.contact`,
//! `chat.conversation`, `chat.call`, and `app.setting` artifacts.

pub mod sqlite;
pub mod tables;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlite::{OpenedDatabase, list_user_tables, open_zoom_sqlite};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tables::{TableScanContext, classify_table, scan_table};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.chat.zoom-decrypted";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_SQLITE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_ROWS_PER_TABLE: usize = 50_000;
const OPERATION_LABEL: &str = "offline decrypted Zoom SQLite parsing";

#[derive(Clone, Deserialize, Debug)]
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

#[derive(Clone, Serialize, PartialEq, Debug)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Serialize, PartialEq, Eq, Debug)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    pub table_name: String,
    pub sqlite_rowid: i64,
}

#[derive(Clone, Copy, Default, Serialize, PartialEq, Eq, Debug)]
pub struct ParseStats {
    pub artifacts: u64,
    pub settings: u64,
    pub contacts: u64,
    pub conversations: u64,
    pub messages: u64,
    pub calls: u64,
    pub tables_scanned: u64,
    pub truncated_tables: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub wal_replayed: bool,
    pub skipped_encrypted: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, code: &str, message: &str) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default, Debug)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<(String, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, code: &str, message: &str) -> Result<(), PluginError> {
        self.warnings.push((code.to_owned(), message.to_owned()));
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ParserConfig {
    pub max_sqlite_bytes: u64,
    pub max_rows_per_table: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_sqlite_bytes: MAX_SQLITE_BYTES,
            max_rows_per_table: MAX_ROWS_PER_TABLE,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxSqliteBytes", "maxRowsPerTable"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let mut max_sqlite_bytes = MAX_SQLITE_BYTES;
        if let Some(v) = obj.get("maxInputBytes") {
            let n = v
                .as_u64()
                .filter(|n| *n > 0 && *n <= MAX_SQLITE_BYTES)
                .ok_or(PluginError::InvalidConfig)?;
            max_sqlite_bytes = max_sqlite_bytes.min(n);
        }
        if let Some(v) = obj.get("maxSqliteBytes") {
            let n = v
                .as_u64()
                .filter(|n| *n > 0 && *n <= MAX_SQLITE_BYTES)
                .ok_or(PluginError::InvalidConfig)?;
            max_sqlite_bytes = max_sqlite_bytes.min(n);
        }

        let max_rows_per_table = obj
            .get("maxRowsPerTable")
            .map_or(Ok(MAX_ROWS_PER_TABLE), |v| {
                v.as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n > 0 && *n <= MAX_ROWS_PER_TABLE)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            max_sqlite_bytes,
            max_rows_per_table,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid Zoom parser configuration")]
    InvalidConfig,
    #[error("invalid Zoom input context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("Zoom SQLite database is malformed or unreadable")]
    MalformedSqlite,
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
            Self::InputLimit => "INPUT_LIMIT",
            Self::MalformedSqlite => "MALFORMED_ZOOM_SQLITE",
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

pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = source_path(input)?;

    let opened = open_zoom_sqlite(input, config.max_sqlite_bytes, &cancelled)?;
    let db = match opened {
        OpenedDatabase::EncryptedInput { bytes_read } => {
            sink.warning(
                "ENCRYPTED_INPUT",
                "Input does not have a plaintext SQLite format 3 header and appears encrypted (e.g. SQLCipher); skipping without emitting artifacts. Decrypt with org.martyrdom.chat.zoom-native-db first.",
            )?;
            let stats = ParseStats {
                warnings: 1,
                bytes_read,
                skipped_encrypted: true,
                ..Default::default()
            };
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Skipped encrypted Zoom database",
            )?;
            return Ok(stats);
        }
        OpenedDatabase::Plaintext(db) => db,
    };

    check_cancelled(&cancelled)?;
    let table_names = list_user_tables(&db.conn)?;

    let ctx = TableScanContext {
        source: &source,
        input_id: &input.input_id,
        operation: OPERATION_LABEL,
        parser: PLUGIN_ID,
        parser_version: PLUGIN_VERSION,
        sha256: &db.sha256,
        max_rows_per_table: config.max_rows_per_table,
        wal_replayed: db.wal_replayed,
    };

    let mut stats = ParseStats {
        bytes_read: db.bytes_read,
        wal_replayed: db.wal_replayed,
        ..Default::default()
    };

    let mut matched_any = false;
    for table_name in &table_names {
        check_cancelled(&cancelled)?;
        let Some(kind) = classify_table(table_name) else {
            continue;
        };
        if scan_table(
            &db.conn,
            table_name,
            kind,
            &ctx,
            &cancelled,
            sink,
            &mut stats,
        )? {
            matched_any = true;
        }
    }

    if !matched_any {
        stats.warnings += 1;
        sink.warning(
            "NO_RECOGNIZED_TABLES",
            "Plaintext SQLite database contains no recognized Zoom tables",
        )?;
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "Zoom decrypted database parsing complete",
    )?;
    Ok(stats)
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = raw
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
            .ok_or(PluginError::InvalidContext)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.display().to_string();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tables::{
        TableKind, classify_table, detect_encrypted_text, format_unix_utc, is_sensitive_kv_key,
        is_sensitive_kv_value, parse_timestamp_str,
    };

    #[test]
    fn config_validation_enforces_bounds_and_rejects_unknown_keys() {
        assert!(ParserConfig::from_json(&json!({})).is_ok());
        assert!(ParserConfig::from_json(&Value::Null).is_ok());
        let cfg = ParserConfig::from_json(&json!({
            "maxInputBytes": 1024,
            "maxRowsPerTable": 250
        }))
        .unwrap();
        assert_eq!(cfg.max_sqlite_bytes, 1024);
        assert_eq!(cfg.max_rows_per_table, 250);

        assert!(ParserConfig::from_json(&json!({"unknown": 1})).is_err());
        assert!(ParserConfig::from_json(&json!({"maxRowsPerTable": 0})).is_err());
        assert!(
            ParserConfig::from_json(&json!({"maxRowsPerTable": MAX_ROWS_PER_TABLE + 1})).is_err()
        );
        assert!(
            ParserConfig::from_json(&json!({"maxInputBytes": MAX_SQLITE_BYTES + 1})).is_err()
        );
    }

    #[test]
    fn table_classification_adapts_across_zoom_versions_and_skips_fts() {
        assert_eq!(classify_table("zoom_kv"), Some(TableKind::Kv));
        assert_eq!(classify_table("zoom_conf_kv"), Some(TableKind::Kv));
        assert_eq!(classify_table("zoom_mm_buddy"), Some(TableKind::Contact));
        assert_eq!(classify_table("zoom_buddy"), Some(TableKind::Contact));
        assert_eq!(classify_table("contacts"), Some(TableKind::Contact));
        assert_eq!(classify_table("zoom_contacts"), Some(TableKind::Contact));
        assert_eq!(classify_table("zoom_mm_session"), Some(TableKind::Conversation));
        assert_eq!(classify_table("zoom_mm_channel"), Some(TableKind::Conversation));
        assert_eq!(classify_table("zoom_sessions"), Some(TableKind::Conversation));
        assert_eq!(classify_table("channels"), Some(TableKind::Conversation));
        assert_eq!(classify_table("zoom_mm_message"), Some(TableKind::Message));
        assert_eq!(
            classify_table("zoom_mm_message_8a9f21"),
            Some(TableKind::Message)
        );
        assert_eq!(
            classify_table("zoom_chat_message_v2"),
            Some(TableKind::Message)
        );
        assert_eq!(classify_table("messages"), Some(TableKind::Message));
        assert_eq!(
            classify_table("zoom_meeting_history"),
            Some(TableKind::Meeting)
        );
        assert_eq!(classify_table("meeting_history"), Some(TableKind::Meeting));
        assert_eq!(
            classify_table("zoom_call_history"),
            Some(TableKind::Meeting)
        );
        assert_eq!(classify_table("meetings"), Some(TableKind::Meeting));

        // FTS shadow tables skipped
        assert_eq!(classify_table("zoom_mm_message_fts_content"), None);
        assert_eq!(classify_table("zoom_mm_message_fts_segments"), None);
        assert_eq!(classify_table("zoom_mm_message_fts_docsize"), None);
    }

    #[test]
    fn sensitive_kv_detection_redacts_secrets_and_preserves_metadata() {
        for safe in [
            "user_id",
            "user_email",
            "user_name",
            "account_id",
            "zoom_version",
            "last_login",
            "pinned_channels",
            "language",
        ] {
            assert!(
                !is_sensitive_kv_key(Some("ZoomChat"), safe),
                "{safe} should not be redacted"
            );
        }

        for secret in [
            "access_token",
            "refresh_token",
            "session_cookie",
            "web_token",
            "password",
            "client_secret",
            "win_osencrypt_key",
            "zak",
            "jwt",
            "auth_token",
            "e2e_key",
            "oauth_credential",
        ] {
            assert!(
                is_sensitive_kv_key(Some("ZoomChat"), secret),
                "{secret} must be redacted"
            );
        }

        assert!(is_sensitive_kv_value("Bearer eyJhbGciOiJIUzI1NiJ9.aaa.bbb"));
        assert!(is_sensitive_kv_value("ZWOSKEYabcdef123456"));
        assert!(is_sensitive_kv_value(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        ));
        assert!(!is_sensitive_kv_value("5.17.11.34827"));
    }

    #[test]
    fn timestamp_formatting_and_parsing_handles_s_ms_leap_years_and_rfc3339() {
        assert_eq!(format_unix_utc(0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(951_782_400, 0), "2000-02-29T00:00:00Z");
        assert_eq!(format_unix_utc(1_715_350_953, 0), "2024-05-10T14:22:33Z");
        assert_eq!(
            format_unix_utc(1_715_350_953, 456),
            "2024-05-10T14:22:33.456Z"
        );

        assert_eq!(
            parse_timestamp_str("1715350953").0.as_deref(),
            Some("2024-05-10T14:22:33Z")
        );
        assert_eq!(
            parse_timestamp_str("1715350953456").0.as_deref(),
            Some("2024-05-10T14:22:33.456Z")
        );
        assert_eq!(
            parse_timestamp_str("2024-05-10T14:22:33Z").0.as_deref(),
            Some("2024-05-10T14:22:33Z")
        );
        assert_eq!(
            parse_timestamp_str("2024-05-10 16:22:33+02:00").0.as_deref(),
            Some("2024-05-10T14:22:33Z")
        );
    }

    #[test]
    fn field_encryption_detector_identifies_encrypted_vs_plaintext() {
        assert!(detect_encrypted_text("Hello team, see you at 3pm!").is_none());
        assert!(
            detect_encrypted_text("https://us02web.zoom.us/j/84592019283?pwd=example").is_none()
        );
        assert_eq!(
            detect_encrypted_text("ZWOSKEYAQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA"),
            Some("zoom_zwoskey_prefix")
        );
        assert_eq!(
            detect_encrypted_text("ENC:v1:ciphertextpayload"),
            Some("encrypted_prefix")
        );
        assert_eq!(
            detect_encrypted_text(r#"{"cipherText":"AbCd1234","iv":"xyz"}"#),
            Some("json_ciphertext_envelope")
        );
    }
}
