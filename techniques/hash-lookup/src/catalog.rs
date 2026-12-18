use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
};

use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    config::{HashAlgorithm, HashLookupConfig, HashSetFormat, HashSetKind, HashSetSpec},
    model::{PluginError, Warning, sanitize_text},
};

const MAX_LINE_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_TOTAL_COMMENT_BYTES: usize = 16 * 1024 * 1024;
const ENCASE_HEADER: &[u8; 8] = b"HASH\r\n\xff\0";
const ENCASE_RECORD_OFFSET: u64 = 0x480;
const ENCASE_RECORD_BYTES: u64 = 18;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DigestValue {
    pub algorithm: HashAlgorithm,
    bytes: [u8; 32],
}

impl DigestValue {
    pub fn from_bytes(algorithm: HashAlgorithm, value: &[u8]) -> Option<Self> {
        if value.len() != algorithm.byte_len() {
            return None;
        }
        let mut bytes = [0_u8; 32];
        bytes[..value.len()].copy_from_slice(value);
        Some(Self { algorithm, bytes })
    }

    pub fn from_hex(value: &str) -> Option<Self> {
        let value = value.trim();
        let algorithm = HashAlgorithm::from_hex_len(value.len())?;
        let mut bytes = [0_u8; 32];
        hex::decode_to_slice(value, &mut bytes[..algorithm.byte_len()]).ok()?;
        Some(Self { algorithm, bytes })
    }

    pub fn hex(&self) -> String {
        hex::encode(&self.bytes[..self.algorithm.byte_len()])
    }
}

impl Ord for DigestValue {
    fn cmp(&self, other: &Self) -> Ordering {
        self.algorithm
            .cmp(&other.algorithm)
            .then_with(|| self.bytes.cmp(&other.bytes))
    }
}

impl PartialOrd for DigestValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum EntryLocator {
    Line(u64),
    Row(i64),
    Index(u64),
}

impl EntryLocator {
    pub fn display(&self) -> String {
        match self {
            Self::Line(value) => format!("line:{value}"),
            Self::Row(value) => format!("row:{value}"),
            Self::Index(value) => format!("index:{value}"),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct HashEntry {
    pub digest: DigestValue,
    pub set_index: usize,
    pub comment: Option<String>,
    pub locator: EntryLocator,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HashSetDescriptor {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: HashSetKind,
    pub format: String,
    pub content_sha256: String,
    pub entry_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_organization: Option<String>,
}

impl HashSetDescriptor {
    pub const fn kind(&self) -> HashSetKind {
        self.kind
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HashCatalogSummary {
    pub hash_sets: usize,
    pub hash_entries: usize,
    pub catalog_sha256: String,
}

#[derive(Debug, Clone)]
pub struct HashCatalog {
    sets: Vec<HashSetDescriptor>,
    entries: Vec<HashEntry>,
    summary: HashCatalogSummary,
}

impl HashCatalog {
    pub fn empty() -> Self {
        Self {
            sets: Vec::new(),
            entries: Vec::new(),
            summary: HashCatalogSummary {
                hash_sets: 0,
                hash_entries: 0,
                catalog_sha256: hex::encode(Sha256::digest([])),
            },
        }
    }

    pub fn load(
        config: &HashLookupConfig,
        cancelled: Arc<AtomicBool>,
    ) -> Result<(Self, Vec<Warning>), PluginError> {
        let mut sets = Vec::with_capacity(config.hash_sets.len());
        let mut entries = Vec::new();
        let mut warnings = Vec::new();
        let mut total_bytes = 0_u64;

        for spec in &config.hash_sets {
            check_cancelled(&cancelled)?;
            let metadata = fs::symlink_metadata(&spec.path)?;
            if !metadata.file_type().is_file() {
                return Err(PluginError::InvalidHashSet(format!(
                    "configured resource {} is not a regular file",
                    redacted_resource_name(&spec.path)
                )));
            }
            if metadata.len() > config.max_hash_set_bytes {
                return Err(PluginError::HashSetTooLarge {
                    actual: metadata.len(),
                    limit: config.max_hash_set_bytes,
                });
            }
            total_bytes = total_bytes.checked_add(metadata.len()).ok_or(
                PluginError::TotalHashSetsTooLarge {
                    actual: u64::MAX,
                    limit: config.max_total_hash_set_bytes,
                },
            )?;
            if total_bytes > config.max_total_hash_set_bytes {
                return Err(PluginError::TotalHashSetsTooLarge {
                    actual: total_bytes,
                    limit: config.max_total_hash_set_bytes,
                });
            }

            let detected_format = detect_format(spec)?;
            let include_comments = spec.include_comments.unwrap_or(config.include_comments);
            let mut parsed = parse_set(
                spec,
                detected_format,
                metadata.len(),
                config.read_buffer_bytes,
                include_comments,
                config.max_comment_bytes,
                config.max_hash_entries.saturating_sub(entries.len()),
                cancelled.as_ref(),
            )?;
            let content_sha256 = parsed.content_sha256;
            if entries.len().saturating_add(parsed.entries.len()) > config.max_hash_entries {
                return Err(PluginError::HashEntryLimit(config.max_hash_entries));
            }

            let name = spec.name.clone();
            let set_index = sets.len();
            for entry in &mut parsed.entries {
                entry.set_index = set_index;
            }
            let descriptor = HashSetDescriptor {
                id: stable_set_id(&name, &content_sha256),
                name: sanitize_text(&name, 160),
                kind: spec.kind,
                format: detected_format.name().into(),
                content_sha256,
                entry_count: parsed.entries.len() as u64,
                version: spec.version.clone(),
                source_organization: spec.source_organization.clone(),
            };
            if parsed.invalid_records > 0 {
                warnings.push(Warning {
                    code: "HASH_SET_INVALID_RECORDS".into(),
                    message: format!(
                        "hash set {:?} skipped {} malformed records",
                        descriptor.name, parsed.invalid_records
                    ),
                });
            }
            if parsed.comments_truncated {
                warnings.push(Warning {
                    code: "HASH_SET_COMMENTS_TRUNCATED".into(),
                    message: format!(
                        "hash set {:?} exceeded the bounded comment budget; remaining comments were omitted",
                        descriptor.name
                    ),
                });
            }
            if parsed.entries.is_empty() {
                warnings.push(Warning {
                    code: "HASH_SET_EMPTY".into(),
                    message: format!(
                        "hash set {:?} contained no supported MD5, SHA-1 or SHA-256 values",
                        descriptor.name
                    ),
                });
            }
            sets.push(descriptor);
            entries.append(&mut parsed.entries);
        }

        entries.sort_by(|left, right| {
            left.digest
                .cmp(&right.digest)
                .then_with(|| left.set_index.cmp(&right.set_index))
                .then_with(|| left.locator.cmp(&right.locator))
        });
        let before_dedup = entries.len();
        entries = deduplicate_entries(entries);
        let duplicate_count = before_dedup.saturating_sub(entries.len());
        if duplicate_count > 0 {
            warnings.push(Warning {
                code: "HASH_SET_DUPLICATES".into(),
                message: format!("discarded {duplicate_count} duplicate hash-set records"),
            });
        }
        let mut entry_counts = vec![0_u64; sets.len()];
        for entry in &entries {
            entry_counts[entry.set_index] += 1;
        }
        for (descriptor, count) in sets.iter_mut().zip(entry_counts) {
            descriptor.entry_count = count;
        }

        let catalog_sha256 = catalog_digest(&sets);
        let summary = HashCatalogSummary {
            hash_sets: sets.len(),
            hash_entries: entries.len(),
            catalog_sha256,
        };
        Ok((
            Self {
                sets,
                entries,
                summary,
            },
            warnings,
        ))
    }

    pub fn summary(&self) -> &HashCatalogSummary {
        &self.summary
    }

    pub(crate) fn set(&self, index: usize) -> &HashSetDescriptor {
        &self.sets[index]
    }

    pub(crate) fn matches(&self, digest: &DigestValue) -> &[HashEntry] {
        let start = self.entries.partition_point(|entry| entry.digest < *digest);
        let end = self
            .entries
            .partition_point(|entry| entry.digest <= *digest);
        &self.entries[start..end]
    }
}

fn deduplicate_entries(entries: Vec<HashEntry>) -> Vec<HashEntry> {
    let mut output: Vec<HashEntry> = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(previous) = output.last_mut()
            && previous.digest == entry.digest
            && previous.set_index == entry.set_index
        {
            if previous.comment.is_none() {
                previous.comment = entry.comment;
            }
            continue;
        }
        output.push(entry);
    }
    output
}

fn catalog_digest(sets: &[HashSetDescriptor]) -> String {
    let mut hasher = Sha256::new();
    for set in sets {
        hasher.update(set.id.as_bytes());
        hasher.update([0]);
        hasher.update(set.kind.name().as_bytes());
        hasher.update([0]);
        hasher.update(set.format.as_bytes());
        hasher.update([0]);
        hasher.update(set.entry_count.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

fn stable_set_id(name: &str, digest: &str) -> String {
    let slug = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    format!(
        "{}-{}",
        if slug.is_empty() { "hash-set" } else { &slug },
        &digest[..16]
    )
}

fn redacted_resource_name(_path: &Path) -> String {
    "<hash-set resource>".into()
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish(mut self, cancelled: &AtomicBool) -> Result<String, PluginError> {
        let mut drain = [0_u8; 64 * 1024];
        loop {
            check_cancelled(cancelled)?;
            let read = self.inner.read(&mut drain)?;
            if read == 0 {
                break;
            }
            self.hasher.update(&drain[..read]);
        }
        Ok(hex::encode(self.hasher.finalize()))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.hasher.update(&buf[..read]);
        Ok(read)
    }
}

fn hash_resource(
    path: &Path,
    buffer_size: usize,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let mut file = File::open(path)?;
    let mut buffer = vec![0_u8; buffer_size];
    let mut hasher = Sha256::new();
    loop {
        check_cancelled(cancelled)?;
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn detect_format(spec: &HashSetSpec) -> Result<HashSetFormat, PluginError> {
    if spec.format != HashSetFormat::Auto {
        return Ok(spec.format);
    }
    let mut file = File::open(&spec.path)?;
    let mut head_buf = [0_u8; 8 * 1024];
    let read = file.read(&mut head_buf)?;
    let head = &head_buf[..read];
    if head.starts_with(b"SQLite format 3\0") {
        return Ok(HashSetFormat::Kdb);
    }
    if head.starts_with(ENCASE_HEADER) {
        return Ok(HashSetFormat::Encase);
    }
    let extension = spec
        .path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if extension == "idx" || looks_like_tsk_index(head) {
        return Ok(HashSetFormat::TskIndex);
    }
    if extension == "hsh" {
        return Ok(HashSetFormat::HashKeeper);
    }
    if extension == "kdb" {
        return Ok(HashSetFormat::Kdb);
    }
    if extension == "hash" {
        return Ok(HashSetFormat::Encase);
    }
    let header = String::from_utf8_lossy(head);
    let first_line = header.lines().next().unwrap_or_default();
    let normalized = normalize_header(first_line);
    if normalized.contains("sha1") && normalized.contains("md5") {
        return Ok(HashSetFormat::Nsrl);
    }
    if normalized.contains("fileid")
        && normalized.contains("hashsetid")
        && normalized.contains("hash")
    {
        return Ok(HashSetFormat::HashKeeper);
    }
    if extension == "csv" {
        return Ok(HashSetFormat::GenericCsv);
    }
    Ok(HashSetFormat::Text)
}

fn looks_like_tsk_index(head: &[u8]) -> bool {
    String::from_utf8_lossy(head)
        .lines()
        .next()
        .is_some_and(|line| {
            let mut fields = line.split('|');
            fields
                .next()
                .is_some_and(|value| value.len() == 41 && value.bytes().all(|byte| byte == b'0'))
                && fields.next().is_some()
        })
}

struct ParsedSet {
    entries: Vec<HashEntry>,
    invalid_records: u64,
    comments_truncated: bool,
    content_sha256: String,
}

#[allow(clippy::too_many_arguments)]
fn parse_set(
    spec: &HashSetSpec,
    format: HashSetFormat,
    file_len: u64,
    read_buffer_bytes: usize,
    include_comments: bool,
    max_comment_bytes: usize,
    remaining_entries: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedSet, PluginError> {
    match format {
        HashSetFormat::Auto => unreachable!("auto format is resolved before parsing"),
        HashSetFormat::Text => parse_text(
            &spec.path,
            include_comments,
            max_comment_bytes,
            remaining_entries,
            false,
            cancelled,
        ),
        HashSetFormat::TskIndex => parse_text(
            &spec.path,
            false,
            max_comment_bytes,
            remaining_entries,
            true,
            cancelled,
        ),
        HashSetFormat::GenericCsv | HashSetFormat::Nsrl | HashSetFormat::HashKeeper => parse_csv(
            &spec.path,
            include_comments,
            max_comment_bytes,
            remaining_entries,
            cancelled,
        ),
        HashSetFormat::Kdb => parse_kdb(
            &spec.path,
            read_buffer_bytes,
            include_comments,
            max_comment_bytes,
            remaining_entries,
            cancelled,
        ),
        HashSetFormat::Encase => parse_encase(&spec.path, file_len, remaining_entries, cancelled),
    }
}

fn parse_text(
    path: &Path,
    include_comments: bool,
    max_comment_bytes: usize,
    remaining_entries: usize,
    tsk_index: bool,
    cancelled: &AtomicBool,
) -> Result<ParsedSet, PluginError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, HashingReader::new(file));
    let mut entries = Vec::new();
    let mut invalid_records = 0_u64;
    let mut line_number = 0_u64;
    let mut comment_bytes = 0_usize;
    let mut comments_truncated = false;
    let mut line = Vec::new();
    loop {
        check_cancelled(cancelled)?;
        line.clear();
        let read = reader
            .by_ref()
            .take(MAX_LINE_BYTES + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        line_number += 1;
        if read as u64 > MAX_LINE_BYTES {
            return Err(PluginError::InvalidHashSet(format!(
                "{} contains a line larger than {MAX_LINE_BYTES} bytes",
                redacted_resource_name(path)
            )));
        }
        let value = String::from_utf8_lossy(&line);
        let value = value.trim();
        if value.is_empty() || value.starts_with('#') || value.starts_with(';') {
            continue;
        }
        if tsk_index && is_tsk_header(value) {
            continue;
        }
        let Some((digest, remainder)) = extract_hash(value) else {
            invalid_records += 1;
            continue;
        };
        if entries.len() >= remaining_entries {
            return Err(PluginError::HashEntryLimit(remaining_entries));
        }
        let comment = if include_comments {
            bounded_comment(
                remainder,
                max_comment_bytes,
                &mut comment_bytes,
                &mut comments_truncated,
            )
        } else {
            None
        };
        entries.push(HashEntry {
            digest,
            set_index: 0,
            comment,
            locator: EntryLocator::Line(line_number),
        });
    }
    let content_sha256 = reader.into_inner().finish(cancelled)?;
    Ok(ParsedSet {
        entries,
        invalid_records,
        comments_truncated,
        content_sha256,
    })
}

fn is_tsk_header(value: &str) -> bool {
    value
        .split_once('|')
        .is_some_and(|(left, _)| left.len() == 41 && left.bytes().all(|byte| byte == b'0'))
}

fn extract_hash(value: &str) -> Option<(DigestValue, &str)> {
    for (start, _) in value.char_indices() {
        let remaining = &value[start..];
        for length in [64, 40, 32] {
            let Some(candidate) = remaining.get(..length) else {
                continue;
            };
            if candidate.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                let before_ok = start == 0
                    || value.as_bytes()[start - 1].is_ascii_whitespace()
                    || b"=,|\"(".contains(&value.as_bytes()[start - 1]);
                let end = start + length;
                let after_ok = end == value.len()
                    || value.as_bytes()[end].is_ascii_whitespace()
                    || b",|*\")".contains(&value.as_bytes()[end]);
                if before_ok && after_ok {
                    return DigestValue::from_hex(candidate)
                        .map(|digest| (digest, value[end..].trim()));
                }
            }
        }
    }
    None
}

fn sanitize_comment(value: &str, max_bytes: usize) -> Option<String> {
    let value = value.trim_start_matches(|character: char| {
        character.is_ascii_whitespace() || matches!(character, ',' | '|' | '*' | '=')
    });
    let value = sanitize_text(value, max_bytes);
    (!value.is_empty()).then_some(value)
}

fn bounded_comment(
    value: &str,
    max_bytes: usize,
    used_bytes: &mut usize,
    truncated: &mut bool,
) -> Option<String> {
    let comment = sanitize_comment(value, max_bytes)?;
    if used_bytes.saturating_add(comment.len()) > MAX_TOTAL_COMMENT_BYTES {
        *truncated = true;
        return None;
    }
    *used_bytes += comment.len();
    Some(comment)
}

fn parse_csv(
    path: &Path,
    include_comments: bool,
    max_comment_bytes: usize,
    remaining_entries: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedSet, PluginError> {
    let content_sha256 = validate_single_line_csv(path, cancelled)?;
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(BufReader::with_capacity(64 * 1024, File::open(path)?));
    let headers = reader.headers()?.clone();
    let normalized = headers.iter().map(normalize_header).collect::<Vec<_>>();
    let md5 = find_header(&normalized, &["md5"]);
    let sha1 = find_header(&normalized, &["sha1"]);
    let sha256 = find_header(&normalized, &["sha256"]);
    let generic_hash = find_header(&normalized, &["hash"]);
    let comment = find_header(
        &normalized,
        &["comment", "comments", "filename", "name", "productname"],
    );
    if md5.is_none() && sha1.is_none() && sha256.is_none() && generic_hash.is_none() {
        return Err(PluginError::InvalidHashSet(format!(
            "{} has no supported hash column",
            redacted_resource_name(path)
        )));
    }

    let mut entries = Vec::new();
    let mut invalid_records = 0_u64;
    let mut comment_bytes = 0_usize;
    let mut comments_truncated = false;
    for (row_index, result) in reader.records().enumerate() {
        check_cancelled(cancelled)?;
        let record = match result {
            Ok(record) => record,
            Err(_) => {
                invalid_records += 1;
                continue;
            }
        };
        let record_comment = if include_comments {
            comment
                .and_then(|index| record.get(index))
                .and_then(|value| {
                    bounded_comment(
                        value,
                        max_comment_bytes,
                        &mut comment_bytes,
                        &mut comments_truncated,
                    )
                })
        } else {
            None
        };
        let mut found = false;
        for (index, expected) in [
            (md5, Some(HashAlgorithm::Md5)),
            (sha1, Some(HashAlgorithm::Sha1)),
            (sha256, Some(HashAlgorithm::Sha256)),
            (generic_hash, None),
        ] {
            let Some(value) = index.and_then(|index| record.get(index)) else {
                continue;
            };
            let Some(digest) = DigestValue::from_hex(value.trim()) else {
                if !value.trim().is_empty() {
                    invalid_records += 1;
                }
                continue;
            };
            if expected.is_some_and(|expected| digest.algorithm != expected) {
                invalid_records += 1;
                continue;
            }
            if entries.len() >= remaining_entries {
                return Err(PluginError::HashEntryLimit(remaining_entries));
            }
            found = true;
            entries.push(HashEntry {
                digest,
                set_index: 0,
                comment: record_comment.clone(),
                locator: EntryLocator::Line(row_index as u64 + 2),
            });
        }
        if !found {
            invalid_records += 1;
        }
    }
    Ok(ParsedSet {
        entries,
        invalid_records,
        comments_truncated,
        content_sha256,
    })
}

fn validate_single_line_csv(path: &Path, cancelled: &AtomicBool) -> Result<String, PluginError> {
    let mut reader = BufReader::with_capacity(64 * 1024, HashingReader::new(File::open(path)?));
    let mut line = Vec::new();
    loop {
        check_cancelled(cancelled)?;
        line.clear();
        let read = reader
            .by_ref()
            .take(MAX_LINE_BYTES + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return reader.into_inner().finish(cancelled);
        }
        if read as u64 > MAX_LINE_BYTES {
            return Err(PluginError::InvalidHashSet(format!(
                "{} contains a CSV record larger than {MAX_LINE_BYTES} bytes",
                redacted_resource_name(path)
            )));
        }
        let mut quoted = false;
        let mut index = 0;
        while index < line.len() {
            if line[index] == b'"' {
                if quoted && line.get(index + 1) == Some(&b'"') {
                    index += 2;
                    continue;
                }
                quoted = !quoted;
            }
            index += 1;
        }
        if quoted {
            return Err(PluginError::InvalidHashSet(
                "multi-line CSV fields are not accepted in bounded hash-set resources".into(),
            ));
        }
    }
}

fn normalize_header(value: &str) -> String {
    value
        .trim_matches(|character| character == '\u{feff}' || character == '"')
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn find_header(headers: &[String], candidates: &[&str]) -> Option<usize> {
    headers
        .iter()
        .position(|header| candidates.iter().any(|candidate| header == candidate))
}

fn parse_kdb(
    path: &Path,
    read_buffer_bytes: usize,
    include_comments: bool,
    max_comment_bytes: usize,
    remaining_entries: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedSet, PluginError> {
    let content_sha256 = hash_resource(path, read_buffer_bytes, cancelled)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.pragma_update(None, "query_only", true)?;
    let mut comments = HashMap::new();
    let mut comment_bytes = 0_usize;
    let mut comments_truncated = false;
    if include_comments && table_exists(&connection, "comments")? {
        let query = format!(
            "SELECT hash_id, substr(comment, 1, {}) FROM comments ORDER BY hash_id",
            max_comment_bytes.saturating_add(1)
        );
        let mut statement = connection.prepare(&query)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            let hash_id: i64 = row.get(0)?;
            if comments.contains_key(&hash_id) {
                continue;
            }
            let comment: String = row.get(1)?;
            if let Some(comment) = bounded_comment(
                &comment,
                max_comment_bytes,
                &mut comment_bytes,
                &mut comments_truncated,
            ) {
                comments.insert(hash_id, comment);
            }
        }
    }

    if !table_exists(&connection, "hashes")? {
        return Err(PluginError::InvalidHashSet(
            "KDB resource has no hashes table".into(),
        ));
    }
    let columns = table_columns(&connection, "hashes")?;
    if !columns.contains("id") {
        return Err(PluginError::InvalidHashSet(
            "KDB hashes table has no id column".into(),
        ));
    }
    let digest_expression = |column: &str, length: usize| {
        if columns.contains(column) {
            format!("CASE WHEN length({column})={length} THEN {column} END")
        } else {
            "NULL".into()
        }
    };
    let query = format!(
        "SELECT id, {}, {}, {} FROM hashes ORDER BY id",
        digest_expression("md5", 16),
        digest_expression("sha1", 20),
        digest_expression("sha2_256", 32)
    );
    let mut statement = connection.prepare(&query)?;
    let mut rows = statement.query([])?;
    let mut entries = Vec::new();
    let mut invalid_records = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let comment = comments.get(&id).cloned().filter(|value| !value.is_empty());
        let mut found = false;
        for (column, algorithm) in [
            (1, HashAlgorithm::Md5),
            (2, HashAlgorithm::Sha1),
            (3, HashAlgorithm::Sha256),
        ] {
            let value = row.get_ref(column)?;
            if matches!(value, ValueRef::Null) {
                continue;
            }
            let digest = match value {
                ValueRef::Blob(value) => DigestValue::from_bytes(algorithm, value),
                ValueRef::Text(value) => std::str::from_utf8(value)
                    .ok()
                    .and_then(DigestValue::from_hex)
                    .filter(|digest| digest.algorithm == algorithm),
                _ => None,
            };
            let Some(digest) = digest else {
                invalid_records += 1;
                continue;
            };
            if entries.len() >= remaining_entries {
                return Err(PluginError::HashEntryLimit(remaining_entries));
            }
            found = true;
            entries.push(HashEntry {
                digest,
                set_index: 0,
                comment: comment.clone(),
                locator: EntryLocator::Row(id),
            });
        }
        if !found {
            invalid_records += 1;
        }
    }
    Ok(ParsedSet {
        entries,
        invalid_records,
        comments_truncated,
        content_sha256,
    })
}

fn table_columns(connection: &Connection, table: &str) -> Result<HashSet<String>, PluginError> {
    let mut statement = connection.prepare("SELECT name FROM pragma_table_info(?1)")?;
    let rows = statement.query_map([table], |row| row.get::<_, String>(0))?;
    let mut columns = HashSet::new();
    for row in rows {
        columns.insert(row?.to_ascii_lowercase());
    }
    Ok(columns)
}

fn table_exists(connection: &Connection, table: &str) -> Result<bool, PluginError> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        [table],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

fn parse_encase(
    path: &Path,
    file_len: u64,
    remaining_entries: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedSet, PluginError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, HashingReader::new(file));
    let mut header = [0_u8; 0x14];
    reader.read_exact(&mut header)?;
    if !header.starts_with(ENCASE_HEADER) {
        return Err(PluginError::InvalidHashSet(format!(
            "{} does not have an EnCase HASH header",
            redacted_resource_name(path)
        )));
    }
    let count = u32::from_le_bytes(header[0x10..0x14].try_into().unwrap()) as usize;
    if count > remaining_entries {
        return Err(PluginError::HashEntryLimit(remaining_entries));
    }
    let expected = ENCASE_RECORD_OFFSET
        .checked_add((count as u64).saturating_mul(ENCASE_RECORD_BYTES))
        .ok_or_else(|| PluginError::InvalidHashSet("EnCase record count overflow".into()))?;
    if file_len < expected {
        return Err(PluginError::InvalidHashSet(format!(
            "{} is truncated",
            redacted_resource_name(path)
        )));
    }
    let mut padding = [0_u8; ENCASE_RECORD_OFFSET as usize - 0x14];
    reader.read_exact(&mut padding)?;
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        check_cancelled(cancelled)?;
        let mut record = [0_u8; ENCASE_RECORD_BYTES as usize];
        reader.read_exact(&mut record)?;
        let digest = DigestValue::from_bytes(HashAlgorithm::Md5, &record[..16])
            .expect("fixed-size MD5 record");
        entries.push(HashEntry {
            digest,
            set_index: 0,
            comment: None,
            locator: EntryLocator::Index(index as u64),
        });
    }
    let content_sha256 = reader.into_inner().finish(cancelled)?;
    Ok(ParsedSet {
        entries,
        invalid_records: 0,
        comments_truncated: false,
        content_sha256,
    })
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(AtomicOrdering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::File,
        io::{Seek, SeekFrom, Write},
        sync::{Arc, atomic::AtomicBool},
    };

    use rusqlite::Connection;
    use serde_json::json;
    use tempfile::tempdir;

    use crate::{HashLookupConfig, HashSetFormat, catalog::DigestValue};

    use super::HashCatalog;

    fn load(config: serde_json::Value) -> (HashCatalog, Vec<crate::Warning>) {
        let config = HashLookupConfig::from_json(&config).unwrap();
        HashCatalog::load(&config, Arc::new(AtomicBool::new(false))).unwrap()
    }

    #[test]
    fn imports_text_nsrl_hashkeeper_and_tsk_indexes() {
        let directory = tempdir().unwrap();
        let text = directory.path().join("good.txt");
        std::fs::write(
            &text,
            "41CBB8D07CF20159A6A4B29849C91F8E  sample.bin\ninvalid\n",
        )
        .unwrap();
        let nsrl = directory.path().join("nsrl.csv");
        std::fs::write(
            &nsrl,
            "\"SHA-1\",\"MD5\",\"FileName\"\n\"BF3FA0FA1562400BDED16F116A4159402726516B\",\"41CBB8D07CF20159A6A4B29849C91F8E\",\"sample.bin\"\n",
        )
        .unwrap();
        let hsh = directory.path().join("keeper.hsh");
        std::fs::write(
            &hsh,
            "file_id,hashset_id,file_name,directory,hash,file_size,comments\n1,1,sample.bin,,41cbb8d07cf20159a6a4b29849c91f8e,21,known\n",
        )
        .unwrap();
        let index = directory.path().join("set-md5.idx");
        std::fs::write(
            &index,
            "00000000000000000000000000000000000000000|md5sum\n00000000000000000000000000000000000000001|set\n41CBB8D07CF20159A6A4B29849C91F8E|0000000000000012\n",
        )
        .unwrap();
        let (catalog, warnings) = load(json!({
            "hashSets":[
                {"path":text,"name":"Text","type":"known_good","includeComments":true},
                {"path":nsrl,"name":"NSRL","type":"known_bad"},
                {"path":hsh,"name":"HashKeeper","type":"no_change"},
                {"path":index,"name":"Index","type":"known_good"}
            ]
        }));
        assert_eq!(catalog.summary().hash_sets, 4);
        assert_eq!(catalog.summary().hash_entries, 5);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.code == "HASH_SET_INVALID_RECORDS")
        );
        let digest = DigestValue::from_hex("41cbb8d07cf20159a6a4b29849c91f8e").unwrap();
        assert_eq!(catalog.matches(&digest).len(), 4);
    }

    #[test]
    fn imports_kdb_binary_hashes_and_comments() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("set.kdb");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE hashes(id INTEGER PRIMARY KEY, md5 BLOB, sha1 BLOB, sha2_256 BLOB);\
                 CREATE TABLE comments(comment TEXT NOT NULL, hash_id INTEGER NOT NULL);",
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO hashes(id,md5,sha1,sha2_256) VALUES(1,?1,?2,?3)",
                rusqlite::params![
                    hex::decode("41cbb8d07cf20159a6a4b29849c91f8e").unwrap(),
                    hex::decode("bf3fa0fa1562400bded16f116a4159402726516b").unwrap(),
                    hex::decode("13385a55a3e758c2c3d85f0431fa1a2a40ec689a567173000a0a320dccd7db22")
                        .unwrap()
                ],
            )
            .unwrap();
        connection
            .execute("INSERT INTO comments VALUES('curated comment',1)", [])
            .unwrap();
        drop(connection);

        let (catalog, _) = load(json!({
            "includeComments":true,
            "hashSets":[{"path":path,"name":"KDB","type":"notable","format":"kdb"}]
        }));
        assert_eq!(catalog.summary().hash_entries, 3);
        let digest = DigestValue::from_hex("41cbb8d07cf20159a6a4b29849c91f8e").unwrap();
        assert_eq!(
            catalog.matches(&digest)[0].comment.as_deref(),
            Some("curated comment")
        );
    }

    #[test]
    fn imports_documented_encase_binary_layout() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("set.hash");
        let mut file = File::create(&path).unwrap();
        file.write_all(b"HASH\r\n\xff\0").unwrap();
        file.write_all(&[0; 8]).unwrap();
        file.write_all(&1_u32.to_le_bytes()).unwrap();
        file.seek(SeekFrom::Start(0x480)).unwrap();
        file.write_all(&hex::decode("41cbb8d07cf20159a6a4b29849c91f8e").unwrap())
            .unwrap();
        file.write_all(&[0, 0]).unwrap();
        drop(file);

        let (catalog, _) = load(json!({
            "hashSets":[{"path":path,"name":"EnCase","type":"known_good","format":"encase"}]
        }));
        assert_eq!(catalog.summary().hash_entries, 1);
    }

    #[test]
    fn reports_explicit_format_names() {
        assert_eq!(HashSetFormat::TskIndex.name(), "tsk_idx");
    }
}
