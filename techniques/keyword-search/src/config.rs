use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    model::{
        HARD_MAX_ARCHIVE_MEMBER_BYTES, HARD_MAX_ARCHIVE_MEMBERS, HARD_MAX_EXPRESSIONS,
        HARD_MAX_EXTRACTED_TEXT_BYTES, HARD_MAX_HITS_PER_INPUT, HARD_MAX_INPUT_BYTES,
        HARD_MAX_LISTS, HARD_MAX_LITERAL_BYTES, HARD_MAX_REGEX_BYTES, HARD_MAX_SNIPPET_CHARS,
        HARD_MAX_TOTAL_EXPRESSION_BYTES, PluginError,
    },
    search::SearchPlan,
};

const DEFAULT_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_EXTRACTED_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
const DEFAULT_MAX_ARCHIVE_MEMBER_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_ARCHIVE_MEMBERS: usize = (isize::MAX - 1) as usize;
const DEFAULT_MAX_HITS: usize = 10_000;
const DEFAULT_SNIPPET_CHARS: usize = 240;
const DEFAULT_MIN_STRING_CHARS: usize = 4;

#[derive(Debug)]
pub struct KeywordSearchConfig {
    pub(crate) plan: SearchPlan,
    pub max_input_bytes: u64,
    pub max_extracted_text_bytes: usize,
    pub max_archive_member_bytes: u64,
    pub max_archive_members: usize,
    pub max_hits_per_input: usize,
    pub snippet_chars: usize,
    pub min_string_chars: usize,
    pub extract_utf8_strings: bool,
    pub extract_utf16_strings: bool,
    pub extract_ooxml: bool,
    pub skip_known_files: bool,
    pub plan_sha256: String,
    pub list_count: usize,
    pub expression_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawConfig {
    #[serde(default, alias = "lists")]
    keyword_lists: Vec<KeywordListSpec>,
    #[serde(default)]
    built_in_lists: Vec<BuiltInList>,
    #[serde(default = "default_max_input_bytes")]
    max_input_bytes: u64,
    #[serde(default = "default_max_extracted_text_bytes")]
    max_extracted_text_bytes: usize,
    #[serde(default = "default_max_archive_member_bytes")]
    max_archive_member_bytes: u64,
    #[serde(default = "default_max_archive_members")]
    max_archive_members: usize,
    #[serde(default = "default_max_hits")]
    max_hits_per_input: usize,
    #[serde(default = "default_snippet_chars")]
    snippet_chars: usize,
    #[serde(default = "default_min_string_chars")]
    min_string_chars: usize,
    #[serde(default = "default_true")]
    extract_utf8_strings: bool,
    #[serde(default = "default_true")]
    extract_utf16_strings: bool,
    #[serde(default = "default_true")]
    extract_ooxml: bool,
    #[serde(default)]
    skip_known_files: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeywordListSpec {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, alias = "entries")]
    pub keywords: Vec<KeywordExpressionSpec>,
    #[serde(default)]
    pub notify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeywordExpressionSpec {
    #[serde(alias = "term", alias = "pattern")]
    pub value: String,
    pub match_type: MatchType,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default = "default_fields")]
    pub fields: Vec<SearchField>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MatchType {
    Exact,
    Substring,
    Regex,
}

impl MatchType {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Substring => "substring",
            Self::Regex => "regex",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum SearchField {
    Content,
    Filename,
    Path,
}

impl SearchField {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Content => "content",
            Self::Filename => "filename",
            Self::Path => "path",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
enum BuiltInList {
    EmailAddresses,
    Ipv4Addresses,
    Urls,
    PhoneNumbers,
}

#[derive(Debug, Clone)]
pub(crate) struct PlannedExpression {
    pub index: usize,
    pub list_id: String,
    pub list_name: String,
    pub notify: bool,
    pub value: String,
    pub match_type: MatchType,
    pub case_sensitive: bool,
    pub fields: Vec<SearchField>,
}

impl KeywordSearchConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut raw: RawConfig = serde_json::from_value(value.clone()).map_err(|error| {
            PluginError::InvalidConfiguration(format!("configuration is not valid: {error}"))
        })?;
        validate_limits(&raw)?;
        append_built_ins(&mut raw.keyword_lists, &raw.built_in_lists);
        if raw.keyword_lists.len() > HARD_MAX_LISTS {
            return Err(PluginError::InvalidConfiguration(format!(
                "keyword list count exceeds {HARD_MAX_LISTS}"
            )));
        }

        let mut planned = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut total_expression_bytes = 0usize;
        for (list_index, list) in raw.keyword_lists.iter().enumerate() {
            let name = list.name.trim();
            if name.is_empty()
                || name.len() > 256
                || name.chars().any(|character| character.is_control())
            {
                return Err(PluginError::InvalidConfiguration(format!(
                    "keyword list {list_index} has an empty, overlong, or control-character name"
                )));
            }
            let list_id = list
                .id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| slug_id(name, list_index));
            if list_id.len() > 128
                || !list_id
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || "._-".contains(character))
            {
                return Err(PluginError::InvalidConfiguration(format!(
                    "keyword list {name:?} has an invalid id"
                )));
            }
            if !seen_ids.insert(list_id.clone()) {
                return Err(PluginError::InvalidConfiguration(format!(
                    "duplicate keyword list id {list_id:?}"
                )));
            }
            for keyword in &list.keywords {
                if planned.len() >= HARD_MAX_EXPRESSIONS {
                    return Err(PluginError::InvalidConfiguration(format!(
                        "keyword expression count exceeds {HARD_MAX_EXPRESSIONS}"
                    )));
                }
                let value = keyword.value.trim().to_owned();
                if value.is_empty() {
                    return Err(PluginError::InvalidConfiguration(format!(
                        "keyword list {name:?} contains an empty expression"
                    )));
                }
                let per_expression_limit = match keyword.match_type {
                    MatchType::Regex => HARD_MAX_REGEX_BYTES,
                    MatchType::Exact | MatchType::Substring => HARD_MAX_LITERAL_BYTES,
                };
                if value.len() > per_expression_limit {
                    return Err(PluginError::InvalidConfiguration(format!(
                        "expression in list {name:?} exceeds {per_expression_limit} bytes"
                    )));
                }
                if keyword.match_type == MatchType::Substring
                    && !value
                        .chars()
                        .all(|character| character.is_alphanumeric() || character == '_')
                {
                    return Err(PluginError::InvalidConfiguration(format!(
                        "substring expression {value:?} must contain only letters, numbers, or underscore; use exact or regex for spaces and punctuation"
                    )));
                }
                if keyword.fields.is_empty() {
                    return Err(PluginError::InvalidConfiguration(format!(
                        "expression {value:?} has no search fields"
                    )));
                }
                let mut fields = keyword.fields.clone();
                fields.sort_unstable();
                fields.dedup();
                total_expression_bytes = total_expression_bytes
                    .checked_add(value.len())
                    .ok_or_else(|| {
                        PluginError::InvalidConfiguration("expression bytes overflow".into())
                    })?;
                if total_expression_bytes > HARD_MAX_TOTAL_EXPRESSION_BYTES {
                    return Err(PluginError::InvalidConfiguration(format!(
                        "total expression bytes exceed {HARD_MAX_TOTAL_EXPRESSION_BYTES}"
                    )));
                }
                planned.push(PlannedExpression {
                    index: planned.len(),
                    list_id: list_id.clone(),
                    list_name: name.to_owned(),
                    notify: list.notify,
                    value,
                    match_type: keyword.match_type,
                    case_sensitive: keyword.case_sensitive,
                    fields,
                });
            }
        }

        let fingerprint_value = serde_json::to_vec(&raw)?;
        let plan_sha256 = format!("{:x}", Sha256::digest(&fingerprint_value));
        let expression_count = planned.len();
        let list_count = raw.keyword_lists.len();
        let plan = SearchPlan::compile(planned)?;
        Ok(Self {
            plan,
            max_input_bytes: raw.max_input_bytes,
            max_extracted_text_bytes: raw.max_extracted_text_bytes,
            max_archive_member_bytes: raw.max_archive_member_bytes,
            max_archive_members: raw.max_archive_members,
            max_hits_per_input: raw.max_hits_per_input,
            snippet_chars: raw.snippet_chars,
            min_string_chars: raw.min_string_chars,
            extract_utf8_strings: raw.extract_utf8_strings,
            extract_utf16_strings: raw.extract_utf16_strings,
            extract_ooxml: raw.extract_ooxml,
            skip_known_files: raw.skip_known_files,
            plan_sha256,
            list_count,
            expression_count,
        })
    }
}

fn validate_limits(raw: &RawConfig) -> Result<(), PluginError> {
    let checks = [
        (
            raw.max_input_bytes > 0 && raw.max_input_bytes <= HARD_MAX_INPUT_BYTES,
            "maxInputBytes",
            HARD_MAX_INPUT_BYTES as usize,
        ),
        (
            raw.max_extracted_text_bytes > 0
                && raw.max_extracted_text_bytes <= HARD_MAX_EXTRACTED_TEXT_BYTES,
            "maxExtractedTextBytes",
            HARD_MAX_EXTRACTED_TEXT_BYTES,
        ),
        (
            raw.max_archive_member_bytes > 0
                && raw.max_archive_member_bytes <= HARD_MAX_ARCHIVE_MEMBER_BYTES,
            "maxArchiveMemberBytes",
            HARD_MAX_ARCHIVE_MEMBER_BYTES as usize,
        ),
        (
            raw.max_archive_members > 0 && raw.max_archive_members <= HARD_MAX_ARCHIVE_MEMBERS,
            "maxArchiveMembers",
            HARD_MAX_ARCHIVE_MEMBERS,
        ),
        (
            raw.max_hits_per_input > 0 && raw.max_hits_per_input <= HARD_MAX_HITS_PER_INPUT,
            "maxHitsPerInput",
            HARD_MAX_HITS_PER_INPUT,
        ),
        (
            raw.snippet_chars >= 32 && raw.snippet_chars <= HARD_MAX_SNIPPET_CHARS,
            "snippetChars",
            HARD_MAX_SNIPPET_CHARS,
        ),
        (
            raw.min_string_chars >= 3 && raw.min_string_chars <= 1024,
            "minStringChars",
            1024,
        ),
    ];
    for (valid, name, maximum) in checks {
        if !valid {
            return Err(PluginError::InvalidConfiguration(format!(
                "{name} is outside its supported range (maximum {maximum})"
            )));
        }
    }
    if !raw.extract_utf8_strings && !raw.extract_utf16_strings {
        return Err(PluginError::InvalidConfiguration(
            "at least one binary string encoding must be enabled".into(),
        ));
    }
    Ok(())
}

fn append_built_ins(lists: &mut Vec<KeywordListSpec>, requested: &[BuiltInList]) {
    let mut seen = HashSet::new();
    for built_in in requested.iter().copied() {
        if !seen.insert(built_in) {
            continue;
        }
        let (id, name, pattern) = match built_in {
            BuiltInList::EmailAddresses => (
                "builtin-email-addresses",
                "Built-in email addresses",
                r"[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,63}",
            ),
            BuiltInList::Ipv4Addresses => (
                "builtin-ipv4-addresses",
                "Built-in IPv4 addresses",
                r"(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}",
            ),
            BuiltInList::Urls => ("builtin-urls", "Built-in URLs", r#"https?://[^\s<>"']+"#),
            BuiltInList::PhoneNumbers => (
                "builtin-phone-numbers",
                "Built-in phone numbers",
                r"\+?[0-9][0-9 ()\-]{6,}[0-9]",
            ),
        };
        lists.push(KeywordListSpec {
            id: Some(id.into()),
            name: name.into(),
            notify: false,
            keywords: vec![KeywordExpressionSpec {
                value: pattern.into(),
                match_type: MatchType::Regex,
                case_sensitive: false,
                fields: vec![SearchField::Content],
            }],
        });
    }
}

fn slug_id(name: &str, index: usize) -> String {
    let mut output = String::new();
    let mut separator = false;
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            if separator && !output.is_empty() {
                output.push('-');
            }
            output.push(character.to_ascii_lowercase());
            separator = false;
        } else {
            separator = true;
        }
        if output.len() >= 96 {
            break;
        }
    }
    if output.is_empty() {
        format!("list-{index}")
    } else {
        format!("{output}-{index}")
    }
}

fn default_fields() -> Vec<SearchField> {
    vec![SearchField::Content]
}
fn default_true() -> bool {
    true
}
fn default_max_input_bytes() -> u64 {
    DEFAULT_MAX_INPUT_BYTES
}
fn default_max_extracted_text_bytes() -> usize {
    DEFAULT_MAX_EXTRACTED_TEXT_BYTES
}
fn default_max_archive_member_bytes() -> u64 {
    DEFAULT_MAX_ARCHIVE_MEMBER_BYTES
}
fn default_max_archive_members() -> usize {
    DEFAULT_MAX_ARCHIVE_MEMBERS
}
fn default_max_hits() -> usize {
    DEFAULT_MAX_HITS
}
fn default_snippet_chars() -> usize {
    DEFAULT_SNIPPET_CHARS
}
fn default_min_string_chars() -> usize {
    DEFAULT_MIN_STRING_CHARS
}
