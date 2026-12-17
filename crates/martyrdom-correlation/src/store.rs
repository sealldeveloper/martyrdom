use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
};

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::{
    Connection, OptionalExtension, Transaction, params, params_from_iter, types::Value,
};

use crate::{
    AssessmentUpdate, CaseRecord, CommonPropertyQuery, CorrelationError, DataSourceRecord,
    IngestBatch, IngestDisposition, IngestOutcome, KnownStatus, OccurrenceRecord, Page,
    PageRequest, PropertyAssessment, PropertyInput, PropertyRef, PropertySummary, PropertyType,
    RepositoryConfig, Result, StatusCounts, ValueStorage,
    canonical::{CanonicalProperty, canonicalize},
    cursor::{decode_cursor, encode_cursor},
    schema,
};

const MAX_BATCH_INPUTS: usize = 100_000;
const MAX_CONTEXT_BYTES: usize = 64 * 1024;
const MAX_PAGE_SIZE: usize = 500;

/// Thread-safe local SQLite repository. SQLite WAL permits concurrent readers,
/// while this connection is serialized to keep transaction boundaries explicit.
pub struct Repository {
    connection: Mutex<Connection>,
    config: RepositoryConfig,
}

/// Backend-neutral interface used by future API and ingest orchestration code.
/// A shared PostgreSQL implementation can implement this trait without changing
/// correlation callers or weakening the SQLite single-process boundary.
pub trait CorrelationStore: Send + Sync {
    fn register_case(&self, record: &CaseRecord) -> Result<()>;
    fn register_data_source(&self, record: &DataSourceRecord) -> Result<()>;
    fn ingest(&self, batch: &IngestBatch) -> Result<IngestOutcome>;
    fn lookup(&self, input: &PropertyInput) -> Result<Vec<PropertySummary>>;
    fn occurrences(&self, property_id: i64, page: &PageRequest) -> Result<Page<OccurrenceRecord>>;
    fn common_properties(
        &self,
        query: &CommonPropertyQuery,
        page: &PageRequest,
    ) -> Result<Page<PropertySummary>>;
    fn set_assessment(
        &self,
        property_id: i64,
        update: &AssessmentUpdate,
    ) -> Result<PropertyAssessment>;
    fn assessment(&self, property_id: i64) -> Result<Option<PropertyAssessment>>;
    fn status_counts(&self) -> Result<StatusCounts>;
}

#[derive(Debug)]
struct PreparedOccurrence {
    external_item_id: String,
    observed_at_rfc3339: Option<String>,
    path_hint: Option<String>,
    context_json: Option<String>,
    properties: Vec<PreparedProperty>,
}

#[derive(Debug, Clone)]
struct PreparedProperty {
    property_type: PropertyType,
    lookup_key: [u8; 32],
    canonical_value: Option<String>,
    display_hint: String,
    digest_value: String,
}

impl Repository {
    pub fn open(path: impl AsRef<Path>, config: RepositoryConfig) -> Result<Self> {
        let mut connection = Connection::open(path)?;
        schema::configure(&connection, config.busy_timeout_ms)?;
        schema::initialize(&mut connection, &config)?;
        Ok(Self {
            connection: Mutex::new(connection),
            config,
        })
    }

    pub fn in_memory(config: RepositoryConfig) -> Result<Self> {
        let mut connection = Connection::open_in_memory()?;
        schema::configure(&connection, config.busy_timeout_ms)?;
        schema::initialize(&mut connection, &config)?;
        Ok(Self {
            connection: Mutex::new(connection),
            config,
        })
    }

    pub fn register_case(&self, record: &CaseRecord) -> Result<()> {
        validate_identifier("case ID", &record.case_id, 256)?;
        validate_optional_text("case display name", record.display_name.as_deref(), 512)?;
        let display_name = self
            .config
            .privacy
            .retain_case_labels
            .then(|| record.display_name.clone())
            .flatten();
        self.connection.lock().execute(
            "INSERT INTO cases(case_id, display_name, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(case_id) DO UPDATE SET display_name = excluded.display_name",
            params![record.case_id, display_name, record.created_at.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn register_data_source(&self, record: &DataSourceRecord) -> Result<()> {
        validate_identifier("case ID", &record.case_id, 256)?;
        validate_identifier("data source ID", &record.data_source_id, 256)?;
        validate_optional_text(
            "data source display name",
            record.display_name.as_deref(),
            512,
        )?;
        let connection = self.connection.lock();
        ensure_case(&connection, &record.case_id)?;
        let display_name = self
            .config
            .privacy
            .retain_data_source_labels
            .then(|| record.display_name.clone())
            .flatten();
        connection.execute(
            "INSERT INTO data_sources(case_id, data_source_id, display_name) VALUES (?1, ?2, ?3)
             ON CONFLICT(case_id, data_source_id) DO UPDATE SET display_name = excluded.display_name",
            params![record.case_id, record.data_source_id, display_name],
        )?;
        Ok(())
    }

    /// Atomically records a batch. Replaying the same batch ID and semantic
    /// payload is a no-op; using that ID for different retained input fails.
    pub fn ingest(&self, batch: &IngestBatch) -> Result<IngestOutcome> {
        validate_identifier("batch ID", &batch.batch_id, 256)?;
        validate_identifier("case ID", &batch.case_id, 256)?;
        validate_identifier("data source ID", &batch.data_source_id, 256)?;
        if batch.occurrences.len() > MAX_BATCH_INPUTS {
            return Err(CorrelationError::invalid(
                "batch occurrences",
                format!("maximum is {MAX_BATCH_INPUTS}"),
            ));
        }
        let prepared = self.prepare_occurrences(&batch.occurrences)?;
        let payload_digest = batch_digest(
            &self.config,
            &batch.case_id,
            &batch.data_source_id,
            &prepared,
        );

        let mut connection = self.connection.lock();
        let transaction = connection.transaction()?;
        if let Some(outcome) = existing_batch(&transaction, &batch.batch_id, &payload_digest)? {
            transaction.commit()?;
            return Ok(outcome);
        }
        let source_pk = source_pk(&transaction, &batch.case_id, &batch.data_source_id)?;
        let now = Utc::now().to_rfc3339();
        let mut property_ids = BTreeSet::new();
        let mut property_cache: HashMap<(PropertyType, [u8; 32]), i64> = HashMap::new();
        let mut inserted = 0_usize;
        let mut existing = 0_usize;

        {
            let mut insert_property_stmt = transaction.prepare_cached(
                "INSERT INTO properties(
                    property_type, lookup_key, canonical_value, display_hint, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(property_type, lookup_key) DO NOTHING",
            )?;
            let mut select_property_stmt = transaction.prepare_cached(
                "SELECT property_id FROM properties WHERE property_type = ?1 AND lookup_key = ?2",
            )?;
            let mut insert_occurrence_stmt = transaction.prepare_cached(
                "INSERT INTO occurrences(
                    property_id, source_pk, external_item_id, observed_at, path_hint, context_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(property_id, source_pk, external_item_id) DO NOTHING",
            )?;

            for occurrence in &prepared {
                for property in &occurrence.properties {
                    let cache_key = (property.property_type, property.lookup_key);
                    let property_id = if let Some(&cached_id) = property_cache.get(&cache_key) {
                        cached_id
                    } else {
                        let insert_changed = insert_property_stmt.execute(params![
                            property.property_type.as_db(),
                            property.lookup_key.as_slice(),
                            property.canonical_value,
                            property.display_hint,
                            now.as_str(),
                        ])?;
                        let property_id = if insert_changed == 1 {
                            transaction.last_insert_rowid()
                        } else {
                            select_property_stmt.query_row(
                                params![
                                    property.property_type.as_db(),
                                    property.lookup_key.as_slice(),
                                ],
                                |row| row.get(0),
                            )?
                        };
                        property_cache.insert(cache_key, property_id);
                        property_id
                    };
                    property_ids.insert(property_id);
                    let changed = insert_occurrence_stmt.execute(params![
                        property_id,
                        source_pk,
                        occurrence.external_item_id,
                        occurrence.observed_at_rfc3339,
                        occurrence.path_hint,
                        occurrence.context_json,
                    ])?;
                    if changed == 1 {
                        inserted += 1;
                    } else {
                        existing += 1;
                    }
                }
            }
        }
        let outcome = IngestOutcome {
            disposition: IngestDisposition::Applied,
            input_count: batch.occurrences.len(),
            properties_touched: property_ids.len(),
            occurrences_inserted: inserted,
            occurrences_existing: existing,
        };
        transaction.execute(
            "INSERT INTO ingestion_batches(
                batch_id, payload_digest, case_id, data_source_id, input_count,
                properties_touched, occurrences_inserted, occurrences_existing, applied_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                batch.batch_id,
                payload_digest.as_slice(),
                batch.case_id,
                batch.data_source_id,
                outcome.input_count as i64,
                outcome.properties_touched as i64,
                outcome.occurrences_inserted as i64,
                outcome.occurrences_existing as i64,
                now.as_str(),
            ],
        )?;
        transaction.commit()?;
        Ok(outcome)
    }

    /// Resolves every key produced by an input. A file can therefore return an
    /// MD5, SHA-256, and path summary without conflating those namespaces.
    pub fn lookup(&self, input: &PropertyInput) -> Result<Vec<PropertySummary>> {
        let properties = self.prepare_property_input(input)?;
        let connection = self.connection.lock();
        let total_sources = total_sources(&connection)?;
        let mut summaries = Vec::new();
        for property in properties {
            let property_id: Option<i64> = connection
                .query_row(
                    "SELECT property_id FROM properties WHERE property_type = ?1 AND lookup_key = ?2",
                    params![property.property_type.as_db(), property.lookup_key.as_slice()],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(property_id) = property_id {
                summaries.push(property_summary(&connection, property_id, total_sources)?);
            }
        }
        Ok(summaries)
    }

    pub fn occurrences(
        &self,
        property_id: i64,
        page: &PageRequest,
    ) -> Result<Page<OccurrenceRecord>> {
        let limit = validate_page(page)?;
        let scope = format!("occurrences:{property_id}");
        let after = decode_cursor(&self.config.key, &scope, page.cursor.as_deref())?;
        let connection = self.connection.lock();
        ensure_property(&connection, property_id)?;
        let mut statement = connection.prepare(
            "SELECT o.occurrence_id, p.property_id, p.property_type, p.canonical_value,
                    p.display_hint, c.case_id, c.display_name, d.data_source_id,
                    d.display_name, o.external_item_id, o.observed_at, o.path_hint,
                    o.context_json
             FROM occurrences o
             JOIN properties p ON p.property_id = o.property_id
             JOIN data_sources d ON d.source_pk = o.source_pk
             JOIN cases c ON c.case_id = d.case_id
             WHERE o.property_id = ?1 AND o.occurrence_id > ?2
             ORDER BY o.occurrence_id
             LIMIT ?3",
        )?;
        let rows = statement.query_map(params![property_id, after, (limit + 1) as i64], |row| {
            Ok(RawOccurrence {
                occurrence_id: row.get(0)?,
                property_id: row.get(1)?,
                property_type: row.get(2)?,
                canonical_value: row.get(3)?,
                display_hint: row.get(4)?,
                case_id: row.get(5)?,
                case_name: row.get(6)?,
                data_source_id: row.get(7)?,
                data_source_name: row.get(8)?,
                external_item_id: row.get(9)?,
                observed_at: row.get(10)?,
                path_hint: row.get(11)?,
                context_json: row.get(12)?,
            })
        })?;
        let mut items = rows
            .map(|row| raw_occurrence(row?))
            .collect::<Result<Vec<_>>>()?;
        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }
        let next_cursor = if has_more {
            items
                .last()
                .map(|item| encode_cursor(&self.config.key, &scope, item.occurrence_id))
                .transpose()?
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// Lists properties present in multiple data sources, with optional case and
    /// repository-frequency constraints. Pagination is stable by property ID.
    pub fn common_properties(
        &self,
        query: &CommonPropertyQuery,
        page: &PageRequest,
    ) -> Result<Page<PropertySummary>> {
        let limit = validate_page(page)?;
        if query.minimum_data_sources < 2 {
            return Err(CorrelationError::invalid(
                "minimum data sources",
                "must be at least two",
            ));
        }
        if let Some(maximum) = query.maximum_frequency_percent
            && (!maximum.is_finite() || !(0.0..=100.0).contains(&maximum))
        {
            return Err(CorrelationError::invalid(
                "maximum frequency",
                "must be between 0 and 100",
            ));
        }
        if let Some(case_id) = query.required_case_id.as_deref() {
            validate_identifier("required case ID", case_id, 256)?;
        }
        let scope_material = serde_json::to_vec(query)?;
        let scope = format!("common:{}", blake3::hash(&scope_material).to_hex());
        let after = decode_cursor(&self.config.key, &scope, page.cursor.as_deref())?;

        let mut sql = String::from(
            "WITH stats AS (
                SELECT p.property_id, p.property_type, p.canonical_value, p.display_hint,
                       COUNT(o.occurrence_id) AS occurrence_count,
                       COUNT(DISTINCT o.source_pk) AS source_count,
                       COUNT(DISTINCT d.case_id) AS case_count
                FROM properties p
                JOIN occurrences o ON o.property_id = p.property_id
                JOIN data_sources d ON d.source_pk = o.source_pk
                WHERE p.property_id > ?",
        );
        let mut values = vec![Value::Integer(after)];
        if !query.property_types.is_empty() {
            sql.push_str(" AND p.property_type IN (");
            for (index, property_type) in query.property_types.iter().enumerate() {
                if index > 0 {
                    sql.push(',');
                }
                sql.push('?');
                values.push(Value::Text(property_type.as_db().to_owned()));
            }
            sql.push(')');
        }
        sql.push_str(
            " GROUP BY p.property_id
              HAVING COUNT(DISTINCT o.source_pk) >= ?
             ), totals AS (SELECT COUNT(*) AS source_count FROM data_sources)
             SELECT s.property_id, s.property_type, s.canonical_value, s.display_hint,
                    s.occurrence_count, s.source_count, s.case_count,
                    CASE WHEN totals.source_count = 0 THEN 0.0
                         ELSE 100.0 * s.source_count / totals.source_count END AS frequency,
                    a.known_status, a.score, a.comment, a.provenance, a.updated_by,
                    a.updated_at, a.version
             FROM stats s CROSS JOIN totals
             LEFT JOIN assessments a ON a.property_id = s.property_id
             WHERE 1 = 1",
        );
        values.push(Value::Integer(i64::from(query.minimum_data_sources)));
        if let Some(maximum) = query.maximum_frequency_percent {
            sql.push_str(
                " AND (CASE WHEN totals.source_count = 0 THEN 0.0
                       ELSE 100.0 * s.source_count / totals.source_count END) <= ?",
            );
            values.push(Value::Real(maximum));
        }
        if let Some(case_id) = query.required_case_id.as_deref() {
            sql.push_str(
                " AND EXISTS (
                    SELECT 1 FROM occurrences required_o
                    JOIN data_sources required_d ON required_d.source_pk = required_o.source_pk
                    WHERE required_o.property_id = s.property_id AND required_d.case_id = ?
                )",
            );
            values.push(Value::Text(case_id.to_owned()));
        }
        sql.push_str(" ORDER BY s.property_id LIMIT ?");
        values.push(Value::Integer((limit + 1) as i64));

        let connection = self.connection.lock();
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), raw_summary)?;
        let mut items = rows
            .map(|row| raw_property_summary(row?))
            .collect::<Result<Vec<_>>>()?;
        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }
        let next_cursor = if has_more {
            items
                .last()
                .map(|item| encode_cursor(&self.config.key, &scope, item.property.property_id))
                .transpose()?
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// Creates or changes the single repository-wide assessment for a property.
    /// Every replaced version is copied to immutable history in the same transaction.
    pub fn set_assessment(
        &self,
        property_id: i64,
        update: &AssessmentUpdate,
    ) -> Result<PropertyAssessment> {
        validate_text("assessment provenance", &update.provenance, 512)?;
        validate_text("assessment author", &update.updated_by, 256)?;
        validate_optional_text("assessment comment", update.comment.as_deref(), 4096)?;
        if update.comment.is_some() && !self.config.privacy.allow_comments {
            return Err(CorrelationError::CommentsDisabled);
        }
        let mut connection = self.connection.lock();
        let transaction = connection.transaction()?;
        ensure_property(&transaction, property_id)?;
        let current = assessment_by_property(&transaction, property_id)?;
        let current_version = current.as_ref().map(|value| value.version);
        if update.expected_version != current_version {
            return Err(CorrelationError::AssessmentConflict {
                expected: update.expected_version,
                current: current_version,
            });
        }
        if let Some(current) = &current {
            transaction.execute(
                "INSERT INTO assessment_history(
                    property_id, known_status, score, comment, provenance,
                    updated_by, updated_at, version
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    property_id,
                    current.status.as_db(),
                    current.score,
                    current.comment,
                    current.provenance,
                    current.updated_by,
                    current.updated_at.to_rfc3339(),
                    current.version as i64,
                ],
            )?;
        }
        let assessment = PropertyAssessment {
            status: update.status,
            score: update.score,
            comment: update.comment.clone(),
            provenance: update.provenance.clone(),
            updated_by: update.updated_by.clone(),
            updated_at: Utc::now(),
            version: current_version.unwrap_or(0) + 1,
        };
        transaction.execute(
            "INSERT INTO assessments(
                property_id, known_status, score, comment, provenance,
                updated_by, updated_at, version
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(property_id) DO UPDATE SET
                known_status = excluded.known_status,
                score = excluded.score,
                comment = excluded.comment,
                provenance = excluded.provenance,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at,
                version = excluded.version",
            params![
                property_id,
                assessment.status.as_db(),
                assessment.score,
                assessment.comment,
                assessment.provenance,
                assessment.updated_by,
                assessment.updated_at.to_rfc3339(),
                assessment.version as i64,
            ],
        )?;
        transaction.commit()?;
        Ok(assessment)
    }

    pub fn assessment(&self, property_id: i64) -> Result<Option<PropertyAssessment>> {
        let connection = self.connection.lock();
        ensure_property(&connection, property_id)?;
        assessment_by_property(&connection, property_id)
    }

    pub fn status_counts(&self) -> Result<StatusCounts> {
        let connection = self.connection.lock();
        let mut statement = connection.prepare(
            "SELECT COALESCE(a.known_status, 'unknown'),
                    COUNT(DISTINCT p.property_id), COUNT(o.occurrence_id)
             FROM properties p
             LEFT JOIN assessments a ON a.property_id = p.property_id
             LEFT JOIN occurrences o ON o.property_id = p.property_id
             GROUP BY COALESCE(a.known_status, 'unknown')",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)? as u64,
                row.get::<_, i64>(2)? as u64,
            ))
        })?;
        let mut counts = StatusCounts::default();
        for row in rows {
            let (status, properties, occurrences) = row?;
            match KnownStatus::from_db(&status) {
                Some(KnownStatus::Known) => {
                    counts.known_properties = properties;
                    counts.known_occurrences = occurrences;
                }
                Some(KnownStatus::Notable) => {
                    counts.notable_properties = properties;
                    counts.notable_occurrences = occurrences;
                }
                Some(KnownStatus::Unknown) => {
                    counts.unknown_properties = properties;
                    counts.unknown_occurrences = occurrences;
                }
                None => {
                    return Err(CorrelationError::invalid(
                        "known status",
                        "database contains an unknown value",
                    ));
                }
            }
        }
        Ok(counts)
    }

    fn prepare_occurrences(
        &self,
        input: &[crate::OccurrenceInput],
    ) -> Result<Vec<PreparedOccurrence>> {
        input
            .iter()
            .map(|occurrence| {
                validate_identifier("external item ID", &occurrence.external_item_id, 512)?;
                validate_optional_text("path hint", occurrence.path_hint.as_deref(), 4096)?;
                let path_hint = self
                    .config
                    .privacy
                    .retain_path_hints
                    .then(|| occurrence.path_hint.clone())
                    .flatten();
                let context_json =
                    if self.config.privacy.retain_context && !occurrence.context.is_empty() {
                        let encoded = serde_json::to_string(&occurrence.context)?;
                        if encoded.len() > MAX_CONTEXT_BYTES {
                            return Err(CorrelationError::invalid(
                                "occurrence context",
                                format!("encoded context exceeds {MAX_CONTEXT_BYTES} bytes"),
                            ));
                        }
                        Some(encoded)
                    } else {
                        None
                    };
                Ok(PreparedOccurrence {
                    external_item_id: occurrence.external_item_id.clone(),
                    observed_at_rfc3339: occurrence.observed_at.map(|value| value.to_rfc3339()),
                    path_hint,
                    context_json,
                    properties: self.prepare_property_input(&occurrence.property)?,
                })
            })
            .collect()
    }

    fn prepare_property_input(&self, input: &PropertyInput) -> Result<Vec<PreparedProperty>> {
        canonicalize(input, &self.config.canonicalization)?
            .into_iter()
            .map(|property| self.prepare_property(property))
            .collect()
    }

    fn prepare_property(&self, property: CanonicalProperty) -> Result<PreparedProperty> {
        let storage = self
            .config
            .privacy
            .storage_for(property.property_type)
            .ok_or(CorrelationError::PropertyTypeDisabled(
                property.property_type,
            ))?;
        let lookup_key = property_key(
            &self.config,
            property.property_type,
            property.value.as_bytes(),
        );
        let canonical_value =
            (storage == ValueStorage::CanonicalPlaintext).then(|| property.value.clone());
        Ok(PreparedProperty {
            property_type: property.property_type,
            lookup_key,
            canonical_value,
            display_hint: property.display_hint,
            digest_value: property.value,
        })
    }
}

fn property_key(config: &RepositoryConfig, property_type: PropertyType, value: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(config.key.bytes());
    hasher.update(b"martyrdom-correlation-property-v1\0");
    hasher.update(property_type.as_db().as_bytes());
    hasher.update(b"\0");
    hasher.update(value);
    *hasher.finalize().as_bytes()
}

fn batch_digest(
    config: &RepositoryConfig,
    case_id: &str,
    data_source_id: &str,
    input: &[PreparedOccurrence],
) -> [u8; 32] {
    let mut rows = Vec::new();
    for occurrence in input {
        for property in &occurrence.properties {
            let mut row = blake3::Hasher::new();
            row.update(b"martyrdom-correlation-batch-row-v1\0");
            hash_field(&mut row, occurrence.external_item_id.as_bytes());
            hash_field(&mut row, property.property_type.as_db().as_bytes());
            hash_field(&mut row, property.digest_value.as_bytes());
            hash_field(
                &mut row,
                occurrence
                    .observed_at_rfc3339
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            );
            hash_field(
                &mut row,
                occurrence
                    .path_hint
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            );
            hash_field(
                &mut row,
                occurrence
                    .context_json
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            );
            rows.push(*row.finalize().as_bytes());
        }
    }
    rows.sort_unstable();
    let mut hasher = blake3::Hasher::new_keyed(config.key.bytes());
    hasher.update(b"martyrdom-correlation-batch-v1\0");
    hash_field(&mut hasher, case_id.as_bytes());
    hash_field(&mut hasher, data_source_id.as_bytes());
    for row in rows {
        hasher.update(&row);
    }
    *hasher.finalize().as_bytes()
}

fn hash_field(hasher: &mut blake3::Hasher, value: &[u8]) {
    hasher.update(&(value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn existing_batch(
    transaction: &Transaction<'_>,
    batch_id: &str,
    expected_digest: &[u8; 32],
) -> Result<Option<IngestOutcome>> {
    let existing = transaction
        .query_row(
            "SELECT payload_digest, input_count, properties_touched,
                    occurrences_inserted, occurrences_existing
             FROM ingestion_batches WHERE batch_id = ?1",
            params![batch_id],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)? as usize,
                    row.get::<_, i64>(2)? as usize,
                    row.get::<_, i64>(3)? as usize,
                    row.get::<_, i64>(4)? as usize,
                ))
            },
        )
        .optional()?;
    let Some((digest, input_count, properties_touched, inserted, existing)) = existing else {
        return Ok(None);
    };
    if digest.as_slice() != expected_digest {
        return Err(CorrelationError::IdempotencyConflict {
            batch_id: batch_id.to_owned(),
        });
    }
    Ok(Some(IngestOutcome {
        disposition: IngestDisposition::AlreadyApplied,
        input_count,
        properties_touched,
        occurrences_inserted: inserted,
        occurrences_existing: existing,
    }))
}

fn property_summary(
    connection: &Connection,
    property_id: i64,
    total_sources: u64,
) -> Result<PropertySummary> {
    let raw = connection
        .query_row(
            "SELECT p.property_id, p.property_type, p.canonical_value, p.display_hint,
                    COUNT(o.occurrence_id), COUNT(DISTINCT o.source_pk),
                    COUNT(DISTINCT d.case_id),
                    CASE WHEN ?2 = 0 THEN 0.0 ELSE 100.0 * COUNT(DISTINCT o.source_pk) / ?2 END,
                    a.known_status, a.score, a.comment, a.provenance, a.updated_by,
                    a.updated_at, a.version
             FROM properties p
             LEFT JOIN occurrences o ON o.property_id = p.property_id
             LEFT JOIN data_sources d ON d.source_pk = o.source_pk
             LEFT JOIN assessments a ON a.property_id = p.property_id
             WHERE p.property_id = ?1
             GROUP BY p.property_id",
            params![property_id, total_sources as i64],
            raw_summary,
        )
        .optional()?
        .ok_or(CorrelationError::PropertyNotFound)?;
    raw_property_summary(raw)
}

#[derive(Debug)]
struct RawSummary {
    property_id: i64,
    property_type: String,
    canonical_value: Option<String>,
    display_hint: String,
    occurrence_count: i64,
    source_count: i64,
    case_count: i64,
    frequency: f64,
    status: Option<String>,
    score: Option<i16>,
    comment: Option<String>,
    provenance: Option<String>,
    updated_by: Option<String>,
    updated_at: Option<String>,
    version: Option<i64>,
}

fn raw_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawSummary> {
    Ok(RawSummary {
        property_id: row.get(0)?,
        property_type: row.get(1)?,
        canonical_value: row.get(2)?,
        display_hint: row.get(3)?,
        occurrence_count: row.get(4)?,
        source_count: row.get(5)?,
        case_count: row.get(6)?,
        frequency: row.get(7)?,
        status: row.get(8)?,
        score: row.get(9)?,
        comment: row.get(10)?,
        provenance: row.get(11)?,
        updated_by: row.get(12)?,
        updated_at: row.get(13)?,
        version: row.get(14)?,
    })
}

fn raw_property_summary(raw: RawSummary) -> Result<PropertySummary> {
    let property_type = PropertyType::from_db(&raw.property_type)
        .ok_or_else(|| CorrelationError::invalid("property type", "unknown database value"))?;
    let assessment = match raw.status {
        Some(status) => Some(PropertyAssessment {
            status: KnownStatus::from_db(&status).ok_or_else(|| {
                CorrelationError::invalid("known status", "unknown database value")
            })?,
            score: raw
                .score
                .ok_or_else(|| CorrelationError::invalid("score", "missing"))?,
            comment: raw.comment,
            provenance: raw
                .provenance
                .ok_or_else(|| CorrelationError::invalid("provenance", "missing"))?,
            updated_by: raw
                .updated_by
                .ok_or_else(|| CorrelationError::invalid("assessment author", "missing"))?,
            updated_at: parse_time(
                &raw.updated_at
                    .ok_or_else(|| CorrelationError::invalid("assessment time", "missing"))?,
            )?,
            version: raw
                .version
                .ok_or_else(|| CorrelationError::invalid("assessment version", "missing"))?
                as u64,
        }),
        None => None,
    };
    Ok(PropertySummary {
        property: PropertyRef {
            property_id: raw.property_id,
            property_type,
            canonical_value: raw.canonical_value,
            display_hint: raw.display_hint,
        },
        occurrence_count: raw.occurrence_count as u64,
        data_source_count: raw.source_count as u64,
        case_count: raw.case_count as u64,
        frequency_percent: raw.frequency,
        assessment,
    })
}

#[derive(Debug)]
struct RawOccurrence {
    occurrence_id: i64,
    property_id: i64,
    property_type: String,
    canonical_value: Option<String>,
    display_hint: String,
    case_id: String,
    case_name: Option<String>,
    data_source_id: String,
    data_source_name: Option<String>,
    external_item_id: String,
    observed_at: Option<String>,
    path_hint: Option<String>,
    context_json: Option<String>,
}

fn raw_occurrence(raw: RawOccurrence) -> Result<OccurrenceRecord> {
    let context = match raw.context_json {
        Some(value) => serde_json::from_str(&value)?,
        None => Default::default(),
    };
    Ok(OccurrenceRecord {
        occurrence_id: raw.occurrence_id,
        property: PropertyRef {
            property_id: raw.property_id,
            property_type: PropertyType::from_db(&raw.property_type).ok_or_else(|| {
                CorrelationError::invalid("property type", "unknown database value")
            })?,
            canonical_value: raw.canonical_value,
            display_hint: raw.display_hint,
        },
        case_id: raw.case_id,
        case_name: raw.case_name,
        data_source_id: raw.data_source_id,
        data_source_name: raw.data_source_name,
        external_item_id: raw.external_item_id,
        observed_at: raw.observed_at.as_deref().map(parse_time).transpose()?,
        path_hint: raw.path_hint,
        context,
    })
}

fn assessment_by_property(
    connection: &Connection,
    property_id: i64,
) -> Result<Option<PropertyAssessment>> {
    let raw = connection
        .query_row(
            "SELECT known_status, score, comment, provenance, updated_by, updated_at, version
             FROM assessments WHERE property_id = ?1",
            params![property_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i16>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()?;
    raw.map(
        |(status, score, comment, provenance, updated_by, updated_at, version)| {
            Ok(PropertyAssessment {
                status: KnownStatus::from_db(&status).ok_or_else(|| {
                    CorrelationError::invalid("known status", "unknown database value")
                })?,
                score,
                comment,
                provenance,
                updated_by,
                updated_at: parse_time(&updated_at)?,
                version: version as u64,
            })
        },
    )
    .transpose()
}

fn parse_time(value: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| CorrelationError::invalid("timestamp", "database value is not RFC 3339"))
}

fn source_pk(transaction: &Transaction<'_>, case_id: &str, data_source_id: &str) -> Result<i64> {
    transaction
        .query_row(
            "SELECT source_pk FROM data_sources WHERE case_id = ?1 AND data_source_id = ?2",
            params![case_id, data_source_id],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| CorrelationError::DataSourceNotFound {
            case_id: case_id.to_owned(),
            data_source_id: data_source_id.to_owned(),
        })
}

fn ensure_case(connection: &Connection, case_id: &str) -> Result<()> {
    let exists = connection
        .query_row(
            "SELECT 1 FROM cases WHERE case_id = ?1",
            params![case_id],
            |_| Ok(()),
        )
        .optional()?;
    exists.ok_or_else(|| CorrelationError::CaseNotFound(case_id.to_owned()))
}

fn ensure_property(connection: &Connection, property_id: i64) -> Result<()> {
    connection
        .query_row(
            "SELECT 1 FROM properties WHERE property_id = ?1",
            params![property_id],
            |_| Ok(()),
        )
        .optional()?
        .ok_or(CorrelationError::PropertyNotFound)
}

fn total_sources(connection: &Connection) -> Result<u64> {
    Ok(
        connection.query_row("SELECT COUNT(*) FROM data_sources", [], |row| {
            row.get::<_, i64>(0)
        })? as u64,
    )
}

fn validate_page(page: &PageRequest) -> Result<usize> {
    if page.limit == 0 || page.limit > MAX_PAGE_SIZE {
        return Err(CorrelationError::invalid(
            "page limit",
            format!("must be between 1 and {MAX_PAGE_SIZE}"),
        ));
    }
    Ok(page.limit)
}

fn validate_identifier(field: &'static str, value: &str, maximum: usize) -> Result<()> {
    validate_text(field, value, maximum)?;
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(CorrelationError::invalid(
            field,
            "must not have outer whitespace or control characters",
        ));
    }
    Ok(())
}

fn validate_text(field: &'static str, value: &str, maximum: usize) -> Result<()> {
    if value.is_empty() || value.len() > maximum || value.contains('\0') {
        return Err(CorrelationError::invalid(
            field,
            format!("length must be between 1 and {maximum} bytes and contain no NUL"),
        ));
    }
    Ok(())
}

fn validate_optional_text(field: &'static str, value: Option<&str>, maximum: usize) -> Result<()> {
    if let Some(value) = value {
        validate_text(field, value, maximum)?;
    }
    Ok(())
}

impl CorrelationStore for Repository {
    fn register_case(&self, record: &CaseRecord) -> Result<()> {
        Repository::register_case(self, record)
    }

    fn register_data_source(&self, record: &DataSourceRecord) -> Result<()> {
        Repository::register_data_source(self, record)
    }

    fn ingest(&self, batch: &IngestBatch) -> Result<IngestOutcome> {
        Repository::ingest(self, batch)
    }

    fn lookup(&self, input: &PropertyInput) -> Result<Vec<PropertySummary>> {
        Repository::lookup(self, input)
    }

    fn occurrences(&self, property_id: i64, page: &PageRequest) -> Result<Page<OccurrenceRecord>> {
        Repository::occurrences(self, property_id, page)
    }

    fn common_properties(
        &self,
        query: &CommonPropertyQuery,
        page: &PageRequest,
    ) -> Result<Page<PropertySummary>> {
        Repository::common_properties(self, query, page)
    }

    fn set_assessment(
        &self,
        property_id: i64,
        update: &AssessmentUpdate,
    ) -> Result<PropertyAssessment> {
        Repository::set_assessment(self, property_id, update)
    }

    fn assessment(&self, property_id: i64) -> Result<Option<PropertyAssessment>> {
        Repository::assessment(self, property_id)
    }

    fn status_counts(&self) -> Result<StatusCounts> {
        Repository::status_counts(self)
    }
}
