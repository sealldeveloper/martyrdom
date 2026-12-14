//! Storage-neutral planning for Martyrdom's structured File Search.
//!
//! This crate validates examiner intent and produces a deterministic plan for a
//! catalog adapter. It never opens evidence, executes user regular expressions,
//! or interprets an opaque backend cursor. Adapters must compile regex through a
//! linear-time engine and pin every cursor page to the returned watermark.

use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use regex_syntax::ParserBuilder;
use serde::{Deserialize, Serialize};

pub const MAX_RULES: usize = 64;
pub const MAX_PATTERN_CHARS: usize = 512;
pub const MAX_REGEX_CHARS: usize = 256;
pub const MAX_REGEX_NESTING: u32 = 16;
pub const MAX_PAGE_SIZE: usize = 250;
pub const DEFAULT_PAGE_SIZE: usize = 100;
pub const MAX_CURSOR_BYTES: usize = 8 * 1024;
pub const MAX_CURSOR_VALUES: usize = 8;
pub const MAX_CURSOR_VALUE_CHARS: usize = 1024;
const U64_MAX_DECIMAL: &str = "18446744073709551615";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    All,
    Any,
    Exclude,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum FileField {
    Name,
    Path,
    Extension,
    Mime,
    FileType,
    Size,
    Created,
    Modified,
    Accessed,
    Changed,
    Allocation,
    Deleted,
    Hash,
    Source,
    Host,
    Owner,
    ExtensionMismatch,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Operator {
    Equals,
    Contains,
    Glob,
    Regex,
    Between,
    GreaterOrEqual,
    LessOrEqual,
    Before,
    After,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SortField {
    Name,
    Path,
    Mime,
    Size,
    Modified,
    Source,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SortDirection {
    Asc,
    Desc,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FileRule {
    pub id: String,
    pub mode: RuleMode,
    pub field: FileField,
    pub operator: Operator,
    pub value: String,
    #[serde(default)]
    pub value_to: Option<String>,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub hash_algorithm: Option<HashAlgorithm>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FileSort {
    pub field: SortField,
    pub direction: SortDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlanInput {
    pub rules: Vec<FileRule>,
    pub sort: FileSort,
    pub page_size: Option<usize>,
    pub cursor: Option<String>,
    pub watermark: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Predicate {
    pub field: FileField,
    pub operator: Operator,
    pub values: Vec<String>,
    pub case_sensitive: bool,
    pub hash_algorithm: Option<HashAlgorithm>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SortTerm {
    pub field: String,
    pub direction: SortDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FileSearchPlan {
    pub schema_version: String,
    pub all: Vec<Predicate>,
    pub any: Vec<Predicate>,
    pub none: Vec<Predicate>,
    pub sort: Vec<SortTerm>,
    pub page_size: usize,
    pub cursor: Option<String>,
    pub watermark: Option<String>,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CursorPosition {
    pub schema_version: String,
    pub plan_fingerprint: String,
    pub watermark: String,
    pub sort_values: Vec<String>,
    pub object_id: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("too many rules; maximum is {MAX_RULES}")]
    TooManyRules,
    #[error("rule ID is required")]
    MissingRuleId,
    #[error("rule IDs must be unique: {0}")]
    DuplicateRuleId(String),
    #[error("rule {id} has an unsupported operator for {field:?}")]
    UnsupportedOperator { id: String, field: FileField },
    #[error("rule {0} requires a value")]
    MissingValue(String),
    #[error("rule {0} has an unexpected upper value")]
    UnexpectedUpperValue(String),
    #[error("rule {0} requires an upper value")]
    MissingUpperValue(String),
    #[error("rule {0} has a pattern longer than the allowed bound")]
    PatternTooLong(String),
    #[error("rule {id} has an invalid glob: {message}")]
    InvalidGlob { id: String, message: String },
    #[error("rule {id} has an invalid safe regex: {message}")]
    InvalidRegex { id: String, message: String },
    #[error("rule {0} has an invalid unsigned byte value")]
    InvalidSize(String),
    #[error("rule {0} has a reversed range")]
    ReversedRange(String),
    #[error("rule {0} has an invalid timestamp")]
    InvalidTimestamp(String),
    #[error("rule {0} has an invalid hash")]
    InvalidHash(String),
    #[error("rule {0} has an invalid enumerated value")]
    InvalidEnum(String),
    #[error("rule {0} requests case sensitivity for a non-text field")]
    InvalidCasePolicy(String),
    #[error("plan serialization failed: {0}")]
    Serialization(String),
    #[error("cursor is too large")]
    CursorTooLarge,
    #[error("cursor is malformed")]
    MalformedCursor,
    #[error("cursor belongs to a different query plan")]
    CursorPlanMismatch,
    #[error("cursor belongs to a different snapshot")]
    CursorWatermarkMismatch,
}

pub type Result<T> = std::result::Result<T, PlanError>;

pub fn plan(input: PlanInput) -> Result<FileSearchPlan> {
    if input.rules.len() > MAX_RULES {
        return Err(PlanError::TooManyRules);
    }
    let mut ids = BTreeSet::new();
    let mut all = Vec::new();
    let mut any = Vec::new();
    let mut none = Vec::new();
    for rule in input.rules {
        let id = rule.id.trim().to_owned();
        if id.is_empty() {
            return Err(PlanError::MissingRuleId);
        }
        if !ids.insert(id.clone()) {
            return Err(PlanError::DuplicateRuleId(id));
        }
        let mode = rule.mode;
        let predicate = normalize_rule(FileRule { id, ..rule })?;
        match mode {
            RuleMode::All => all.push(predicate),
            RuleMode::Any => any.push(predicate),
            RuleMode::Exclude => none.push(predicate),
        }
    }
    let sort = vec![
        SortTerm {
            field: sort_name(input.sort.field).into(),
            direction: input.sort.direction,
        },
        SortTerm {
            field: "object-id".into(),
            direction: input.sort.direction,
        },
    ];
    let page_size = input
        .page_size
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_PAGE_SIZE);
    let fingerprint_payload = serde_json::to_vec(&(&all, &any, &none, &sort))
        .map_err(|error| PlanError::Serialization(error.to_string()))?;
    let fingerprint = blake3::hash(&fingerprint_payload).to_hex().to_string();
    if let (Some(cursor), Some(watermark)) = (&input.cursor, &input.watermark) {
        decode_cursor(cursor, &fingerprint, watermark)?;
    } else if input.cursor.is_some() {
        return Err(PlanError::CursorWatermarkMismatch);
    }
    Ok(FileSearchPlan {
        schema_version: "martyrdom.file-search-plan/v1".into(),
        all,
        any,
        none,
        sort,
        page_size,
        cursor: input.cursor,
        watermark: input.watermark,
        fingerprint,
    })
}

fn normalize_rule(mut rule: FileRule) -> Result<Predicate> {
    if !allowed_operators(rule.field).contains(&rule.operator) {
        return Err(PlanError::UnsupportedOperator {
            id: rule.id,
            field: rule.field,
        });
    }
    rule.value = normalize_value(rule.field, rule.operator, rule.case_sensitive, &rule.value);
    rule.value_to = rule
        .value_to
        .map(|value| normalize_value(rule.field, rule.operator, rule.case_sensitive, &value))
        .filter(|value| !value.is_empty());
    if rule.value.is_empty() {
        return Err(PlanError::MissingValue(rule.id));
    }
    if rule.operator == Operator::Between && rule.value_to.is_none() {
        return Err(PlanError::MissingUpperValue(rule.id));
    }
    if rule.operator != Operator::Between && rule.value_to.is_some() {
        return Err(PlanError::UnexpectedUpperValue(rule.id));
    }
    if rule.value.chars().count() > pattern_bound(rule.operator)
        || rule
            .value_to
            .as_ref()
            .is_some_and(|value| value.chars().count() > MAX_PATTERN_CHARS)
    {
        return Err(PlanError::PatternTooLong(rule.id));
    }
    if rule.case_sensitive && !is_text_field(rule.field) {
        return Err(PlanError::InvalidCasePolicy(rule.id));
    }
    match rule.operator {
        Operator::Glob => validate_glob(&rule.id, &rule.value)?,
        Operator::Regex => validate_regex(&rule.id, &rule.value)?,
        _ => {}
    }
    match rule.field {
        FileField::Size => {
            validate_u64(&rule.id, &rule.value)?;
            if let Some(upper) = &rule.value_to {
                validate_u64(&rule.id, upper)?;
                if decimal_cmp(&rule.value, upper).is_gt() {
                    return Err(PlanError::ReversedRange(rule.id));
                }
            }
        }
        FileField::Created | FileField::Modified | FileField::Accessed | FileField::Changed => {
            validate_timestamp(&rule.id, &rule.value)?;
            if let Some(upper) = &rule.value_to {
                validate_timestamp(&rule.id, upper)?;
                if rule.value > *upper {
                    return Err(PlanError::ReversedRange(rule.id));
                }
            }
        }
        FileField::Hash => validate_hash(
            &rule.id,
            rule.hash_algorithm.unwrap_or(HashAlgorithm::Sha256),
            &rule.value,
        )?,
        FileField::FileType => validate_enum(
            &rule.id,
            &rule.value,
            &["regular", "directory", "virtual", "slack", "other"],
        )?,
        FileField::Allocation => validate_enum(
            &rule.id,
            &rule.value,
            &["allocated", "unallocated", "unknown"],
        )?,
        FileField::Deleted => validate_enum(&rule.id, &rule.value, &["true", "false"])?,
        FileField::ExtensionMismatch => validate_enum(
            &rule.id,
            &rule.value,
            &["mismatch", "consistent", "unknown"],
        )?,
        _ => {}
    }
    let values = if let Some(upper) = rule.value_to {
        vec![rule.value, upper]
    } else {
        vec![rule.value]
    };
    Ok(Predicate {
        field: rule.field,
        operator: rule.operator,
        values,
        case_sensitive: rule.case_sensitive,
        hash_algorithm: (rule.field == FileField::Hash)
            .then_some(rule.hash_algorithm.unwrap_or(HashAlgorithm::Sha256)),
    })
}

fn normalize_value(
    field: FileField,
    operator: Operator,
    case_sensitive: bool,
    value: &str,
) -> String {
    let cleaned = value
        .replace(['\0', '\r', '\n'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if field == FileField::Hash {
        return cleaned
            .chars()
            .filter(|value| value.is_ascii_hexdigit())
            .flat_map(char::to_lowercase)
            .collect();
    }
    if field == FileField::Size {
        return cleaned.trim_start_matches('0').to_owned().pipe_empty_zero();
    }
    if !case_sensitive
        && matches!(field, FileField::Extension | FileField::Mime)
        && !matches!(operator, Operator::Regex)
    {
        return cleaned.to_lowercase();
    }
    cleaned
}

trait EmptyZero {
    fn pipe_empty_zero(self) -> String;
}
impl EmptyZero for String {
    fn pipe_empty_zero(self) -> String {
        if self.is_empty() { "0".into() } else { self }
    }
}

fn allowed_operators(field: FileField) -> &'static [Operator] {
    use Operator::*;
    match field {
        FileField::Name
        | FileField::Path
        | FileField::Extension
        | FileField::Mime
        | FileField::Source
        | FileField::Host
        | FileField::Owner => &[Equals, Contains, Glob, Regex],
        FileField::Size => &[Between, GreaterOrEqual, LessOrEqual, Equals],
        FileField::Created | FileField::Modified | FileField::Accessed | FileField::Changed => {
            &[Between, Before, After, Equals]
        }
        _ => &[Equals],
    }
}

fn is_text_field(field: FileField) -> bool {
    matches!(
        field,
        FileField::Name
            | FileField::Path
            | FileField::Extension
            | FileField::Mime
            | FileField::Source
            | FileField::Host
            | FileField::Owner
    )
}
fn pattern_bound(operator: Operator) -> usize {
    if operator == Operator::Regex {
        MAX_REGEX_CHARS
    } else {
        MAX_PATTERN_CHARS
    }
}
fn sort_name(field: SortField) -> &'static str {
    match field {
        SortField::Name => "name",
        SortField::Path => "path",
        SortField::Mime => "mime",
        SortField::Size => "size",
        SortField::Modified => "modified",
        SortField::Source => "source",
    }
}

fn validate_glob(id: &str, value: &str) -> Result<()> {
    let mut escaped = false;
    let mut bracket = false;
    let mut wildcards = 0usize;
    for character in value.chars() {
        if character.is_control() {
            return Err(PlanError::InvalidGlob {
                id: id.into(),
                message: "control characters are not allowed".into(),
            });
        }
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == '[' {
            if bracket {
                return Err(PlanError::InvalidGlob {
                    id: id.into(),
                    message: "nested character classes are not supported".into(),
                });
            }
            bracket = true;
        } else if character == ']' {
            if !bracket {
                return Err(PlanError::InvalidGlob {
                    id: id.into(),
                    message: "unmatched closing bracket".into(),
                });
            }
            bracket = false;
        } else if character == '*' || character == '?' {
            wildcards += 1;
        }
    }
    if bracket {
        return Err(PlanError::InvalidGlob {
            id: id.into(),
            message: "unclosed character class".into(),
        });
    }
    if wildcards > 32 {
        return Err(PlanError::InvalidGlob {
            id: id.into(),
            message: "more than 32 wildcards".into(),
        });
    }
    Ok(())
}

fn validate_regex(id: &str, value: &str) -> Result<()> {
    if value.contains("(?=")
        || value.contains("(?!")
        || value.contains("(?<=")
        || value.contains("(?<!")
        || contains_backreference(value)
    {
        return Err(PlanError::InvalidRegex {
            id: id.into(),
            message: "lookaround and backreferences are not supported".into(),
        });
    }
    ParserBuilder::new()
        .unicode(true)
        .nest_limit(MAX_REGEX_NESTING)
        .build()
        .parse(value)
        .map(|_| ())
        .map_err(|error| PlanError::InvalidRegex {
            id: id.into(),
            message: error.to_string(),
        })
}
fn contains_backreference(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes
        .windows(2)
        .any(|pair| pair[0] == b'\\' && pair[1].is_ascii_digit() && pair[1] != b'0')
        || value.contains("\\k<")
}
fn validate_u64(id: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || decimal_cmp(value, U64_MAX_DECIMAL).is_gt()
    {
        return Err(PlanError::InvalidSize(id.into()));
    }
    Ok(())
}
fn decimal_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    left.trim_start_matches('0')
        .len()
        .cmp(&right.trim_start_matches('0').len())
        .then_with(|| {
            left.trim_start_matches('0')
                .cmp(right.trim_start_matches('0'))
        })
}
fn validate_timestamp(id: &str, value: &str) -> Result<()> {
    let timezone = value.ends_with('Z')
        || value
            .as_bytes()
            .get(value.len().saturating_sub(6))
            .is_some_and(|value| *value == b'+' || *value == b'-');
    if value.len() < 20 || !value.contains('T') || !timezone {
        return Err(PlanError::InvalidTimestamp(id.into()));
    }
    Ok(())
}
fn validate_hash(id: &str, algorithm: HashAlgorithm, value: &str) -> Result<()> {
    let length = match algorithm {
        HashAlgorithm::Md5 => 32,
        HashAlgorithm::Sha1 => 40,
        HashAlgorithm::Sha256 => 64,
    };
    if value.len() != length || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PlanError::InvalidHash(id.into()));
    }
    Ok(())
}
fn validate_enum(id: &str, value: &str, allowed: &[&str]) -> Result<()> {
    if !allowed.contains(&value) {
        return Err(PlanError::InvalidEnum(id.into()));
    }
    Ok(())
}

pub fn encode_cursor(position: &CursorPosition) -> Result<String> {
    if position.sort_values.len() > MAX_CURSOR_VALUES
        || position
            .sort_values
            .iter()
            .any(|value| value.chars().count() > MAX_CURSOR_VALUE_CHARS)
        || position.object_id.chars().count() > MAX_CURSOR_VALUE_CHARS
    {
        return Err(PlanError::CursorTooLarge);
    }
    let bytes = serde_json::to_vec(position)
        .map_err(|error| PlanError::Serialization(error.to_string()))?;
    if bytes.len() > MAX_CURSOR_BYTES {
        return Err(PlanError::CursorTooLarge);
    }
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn decode_cursor(
    value: &str,
    expected_fingerprint: &str,
    expected_watermark: &str,
) -> Result<CursorPosition> {
    if value.len() > MAX_CURSOR_BYTES * 2 {
        return Err(PlanError::CursorTooLarge);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| PlanError::MalformedCursor)?;
    if bytes.len() > MAX_CURSOR_BYTES {
        return Err(PlanError::CursorTooLarge);
    }
    let cursor: CursorPosition =
        serde_json::from_slice(&bytes).map_err(|_| PlanError::MalformedCursor)?;
    if cursor.schema_version != "martyrdom.file-search-cursor/v1"
        || cursor.sort_values.len() > MAX_CURSOR_VALUES
        || cursor
            .sort_values
            .iter()
            .any(|value| value.chars().count() > MAX_CURSOR_VALUE_CHARS)
    {
        return Err(PlanError::MalformedCursor);
    }
    if cursor.plan_fingerprint != expected_fingerprint {
        return Err(PlanError::CursorPlanMismatch);
    }
    if cursor.watermark != expected_watermark {
        return Err(PlanError::CursorWatermarkMismatch);
    }
    Ok(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        id: &str,
        mode: RuleMode,
        field: FileField,
        operator: Operator,
        value: &str,
    ) -> FileRule {
        FileRule {
            id: id.into(),
            mode,
            field,
            operator,
            value: value.into(),
            value_to: None,
            case_sensitive: false,
            hash_algorithm: None,
        }
    }
    fn input(rules: Vec<FileRule>) -> PlanInput {
        PlanInput {
            rules,
            sort: FileSort {
                field: SortField::Modified,
                direction: SortDirection::Desc,
            },
            page_size: Some(900),
            cursor: None,
            watermark: None,
        }
    }

    #[test]
    fn separates_boolean_groups_and_adds_object_id_tie_breaker() {
        let planned = plan(input(vec![
            rule(
                "a",
                RuleMode::All,
                FileField::Extension,
                Operator::Equals,
                " PDF ",
            ),
            rule(
                "b",
                RuleMode::Any,
                FileField::Owner,
                Operator::Contains,
                "alex",
            ),
            rule(
                "c",
                RuleMode::Exclude,
                FileField::Deleted,
                Operator::Equals,
                "true",
            ),
        ]))
        .unwrap();
        assert_eq!(planned.all[0].values, ["pdf"]);
        assert_eq!(planned.any.len(), 1);
        assert_eq!(planned.none.len(), 1);
        assert_eq!(planned.sort[1].field, "object-id");
        assert_eq!(planned.page_size, MAX_PAGE_SIZE);
        assert_eq!(planned.fingerprint.len(), 64);
    }

    #[test]
    fn validates_regex_glob_ranges_hashes_and_enums() {
        assert!(matches!(
            plan(input(vec![rule(
                "r",
                RuleMode::All,
                FileField::Path,
                Operator::Regex,
                "(?=secret)"
            )])),
            Err(PlanError::InvalidRegex { .. })
        ));
        assert!(matches!(
            plan(input(vec![rule(
                "g",
                RuleMode::All,
                FileField::Name,
                Operator::Glob,
                "[abc"
            )])),
            Err(PlanError::InvalidGlob { .. })
        ));
        let mut size = rule(
            "s",
            RuleMode::All,
            FileField::Size,
            Operator::Between,
            "100",
        );
        size.value_to = Some("10".into());
        assert_eq!(
            plan(input(vec![size])).unwrap_err(),
            PlanError::ReversedRange("s".into())
        );
        let mut hash = rule("h", RuleMode::All, FileField::Hash, Operator::Equals, "abc");
        hash.hash_algorithm = Some(HashAlgorithm::Sha256);
        assert_eq!(
            plan(input(vec![hash])).unwrap_err(),
            PlanError::InvalidHash("h".into())
        );
        assert_eq!(
            plan(input(vec![rule(
                "e",
                RuleMode::All,
                FileField::Allocation,
                Operator::Equals,
                "lost"
            )]))
            .unwrap_err(),
            PlanError::InvalidEnum("e".into())
        );
    }

    #[test]
    fn cursor_is_bounded_and_bound_to_plan_and_watermark() {
        let planned = plan(input(vec![rule(
            "a",
            RuleMode::All,
            FileField::Name,
            Operator::Contains,
            "report",
        )]))
        .unwrap();
        let cursor = CursorPosition {
            schema_version: "martyrdom.file-search-cursor/v1".into(),
            plan_fingerprint: planned.fingerprint.clone(),
            watermark: "snapshot-4".into(),
            sort_values: vec!["2025-01-01T00:00:00Z".into()],
            object_id: "file-9".into(),
        };
        let encoded = encode_cursor(&cursor).unwrap();
        assert_eq!(
            decode_cursor(&encoded, &planned.fingerprint, "snapshot-4").unwrap(),
            cursor
        );
        assert_eq!(
            decode_cursor(&encoded, "different", "snapshot-4").unwrap_err(),
            PlanError::CursorPlanMismatch
        );
        assert_eq!(
            decode_cursor(&encoded, &planned.fingerprint, "snapshot-5").unwrap_err(),
            PlanError::CursorWatermarkMismatch
        );
    }

    #[test]
    fn duplicate_ids_and_case_policy_are_rejected() {
        assert_eq!(
            plan(input(vec![
                rule(
                    "same",
                    RuleMode::All,
                    FileField::Name,
                    Operator::Equals,
                    "a"
                ),
                rule(
                    "same",
                    RuleMode::Any,
                    FileField::Name,
                    Operator::Equals,
                    "b"
                )
            ]))
            .unwrap_err(),
            PlanError::DuplicateRuleId("same".into())
        );
        let mut size = rule(
            "size",
            RuleMode::All,
            FileField::Size,
            Operator::Equals,
            "1",
        );
        size.case_sensitive = true;
        assert_eq!(
            plan(input(vec![size])).unwrap_err(),
            PlanError::InvalidCasePolicy("size".into())
        );
    }
}
