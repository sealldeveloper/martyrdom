use rusqlite::{Connection, OptionalExtension, params};

use crate::{CorrelationError, RepositoryConfig, RepositoryKey, Result};

pub(crate) const SCHEMA_VERSION: i64 = 1;

pub(crate) fn configure(connection: &Connection, busy_timeout_ms: u64) -> Result<()> {
    connection.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms))?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    Ok(())
}

pub(crate) fn initialize(connection: &mut Connection, config: &RepositoryConfig) -> Result<()> {
    let transaction = connection.transaction()?;
    transaction.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS repository_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            display_name TEXT,
            created_at TEXT NOT NULL,
            CHECK(length(case_id) BETWEEN 1 AND 256)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS data_sources (
            source_pk INTEGER PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
            data_source_id TEXT NOT NULL,
            display_name TEXT,
            UNIQUE(case_id, data_source_id),
            CHECK(length(data_source_id) BETWEEN 1 AND 256)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS properties (
            property_id INTEGER PRIMARY KEY,
            property_type TEXT NOT NULL,
            lookup_key BLOB NOT NULL,
            canonical_value TEXT,
            display_hint TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(property_type, lookup_key),
            CHECK(length(lookup_key) = 32),
            CHECK(length(display_hint) <= 512)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS occurrences (
            occurrence_id INTEGER PRIMARY KEY,
            property_id INTEGER NOT NULL REFERENCES properties(property_id) ON DELETE CASCADE,
            source_pk INTEGER NOT NULL REFERENCES data_sources(source_pk) ON DELETE CASCADE,
            external_item_id TEXT NOT NULL,
            observed_at TEXT,
            path_hint TEXT,
            context_json TEXT,
            UNIQUE(property_id, source_pk, external_item_id),
            CHECK(length(external_item_id) BETWEEN 1 AND 512),
            CHECK(path_hint IS NULL OR length(path_hint) <= 4096)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS assessments (
            property_id INTEGER PRIMARY KEY REFERENCES properties(property_id) ON DELETE CASCADE,
            known_status TEXT NOT NULL,
            score INTEGER NOT NULL,
            comment TEXT,
            provenance TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            version INTEGER NOT NULL,
            CHECK(known_status IN ('unknown', 'known', 'notable')),
            CHECK(score BETWEEN -32768 AND 32767),
            CHECK(comment IS NULL OR length(comment) <= 4096),
            CHECK(length(provenance) BETWEEN 1 AND 512),
            CHECK(length(updated_by) BETWEEN 1 AND 256),
            CHECK(version >= 1)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS assessment_history (
            history_id INTEGER PRIMARY KEY,
            property_id INTEGER NOT NULL REFERENCES properties(property_id) ON DELETE CASCADE,
            known_status TEXT NOT NULL,
            score INTEGER NOT NULL,
            comment TEXT,
            provenance TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            version INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS ingestion_batches (
            batch_id TEXT PRIMARY KEY,
            payload_digest BLOB NOT NULL,
            case_id TEXT NOT NULL,
            data_source_id TEXT NOT NULL,
            input_count INTEGER NOT NULL,
            properties_touched INTEGER NOT NULL,
            occurrences_inserted INTEGER NOT NULL,
            occurrences_existing INTEGER NOT NULL,
            applied_at TEXT NOT NULL,
            CHECK(length(payload_digest) = 32),
            CHECK(length(batch_id) BETWEEN 1 AND 256)
        ) STRICT;

        CREATE INDEX IF NOT EXISTS idx_data_sources_case
            ON data_sources(case_id, source_pk);
        CREATE INDEX IF NOT EXISTS idx_properties_type_id
            ON properties(property_type, property_id);
        CREATE INDEX IF NOT EXISTS idx_occurrences_property_source
            ON occurrences(property_id, source_pk, occurrence_id);
        CREATE INDEX IF NOT EXISTS idx_occurrences_source_property
            ON occurrences(source_pk, property_id, occurrence_id);
        CREATE INDEX IF NOT EXISTS idx_assessments_status_score
            ON assessments(known_status, score, property_id);
        CREATE INDEX IF NOT EXISTS idx_assessment_history_property
            ON assessment_history(property_id, version);
        ",
    )?;

    let found: Option<String> = transaction
        .query_row(
            "SELECT value FROM repository_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(found) = found {
        let found = found.parse::<i64>().unwrap_or(-1);
        if found != SCHEMA_VERSION {
            return Err(CorrelationError::UnsupportedSchema {
                found,
                expected: SCHEMA_VERSION,
            });
        }
    } else {
        transaction.execute(
            "INSERT INTO repository_meta(key, value) VALUES ('schema_version', ?1)",
            params![SCHEMA_VERSION.to_string()],
        )?;
    }

    let fingerprint = key_fingerprint(&config.key);
    let found: Option<String> = transaction
        .query_row(
            "SELECT value FROM repository_meta WHERE key = 'key_fingerprint'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    match found {
        Some(found) if found != fingerprint => return Err(CorrelationError::RepositoryKeyMismatch),
        Some(_) => {}
        None => {
            transaction.execute(
                "INSERT INTO repository_meta(key, value) VALUES ('key_fingerprint', ?1)",
                params![fingerprint],
            )?;
        }
    }

    let configuration_fingerprint = configuration_fingerprint(config)?;
    let found: Option<String> = transaction
        .query_row(
            "SELECT value FROM repository_meta WHERE key = 'configuration_fingerprint'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    match found {
        Some(found) if found != configuration_fingerprint => {
            return Err(CorrelationError::RepositoryConfigurationMismatch);
        }
        Some(_) => {}
        None => {
            transaction.execute(
                "INSERT INTO repository_meta(key, value) VALUES ('configuration_fingerprint', ?1)",
                params![configuration_fingerprint],
            )?;
        }
    }
    transaction.commit()?;
    Ok(())
}

fn configuration_fingerprint(config: &RepositoryConfig) -> Result<String> {
    let encoded = serde_json::to_vec(&(&config.privacy, &config.canonicalization))?;
    Ok(blake3::hash(&encoded).to_hex().to_string())
}

fn key_fingerprint(key: &RepositoryKey) -> String {
    let digest = blake3::keyed_hash(key.bytes(), b"postmortem-correlation-key-fingerprint-v1");
    digest
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
