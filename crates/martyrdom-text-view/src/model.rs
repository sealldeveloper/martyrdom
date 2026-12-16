use std::{collections::BTreeMap, fmt};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, Visitor},
};

use crate::{Result, TextViewError};

pub const DEFAULT_PAGE_BYTES: usize = 64 * 1024;
pub const MAX_PAGE_BYTES: usize = 256 * 1024;
pub const DEFAULT_SEARCH_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SEARCH_BYTES: usize = 32 * 1024 * 1024;
pub const SEARCH_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_QUERY_CHARS: usize = 4_096;
pub const MAX_QUERY_BYTES: usize = 16 * 1024;
pub const MAX_SNIPPET_BYTES: usize = 1_024;

/// Exact JSON-safe offset. It serializes as a decimal string so JavaScript clients
/// never lose values above `Number.MAX_SAFE_INTEGER`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TextOffset(pub u64);

impl TextOffset {
    pub const ZERO: Self = Self(0);

    pub fn get(self) -> u64 {
        self.0
    }
}

impl From<u64> for TextOffset {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for TextOffset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Serialize for TextOffset {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0.to_string())
    }
}

struct OffsetVisitor;

impl<'de> Visitor<'de> for OffsetVisitor {
    type Value = TextOffset;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an unsigned 64-bit integer or exact decimal string")
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(TextOffset(value))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.is_empty() || (value.len() > 1 && value.starts_with('0')) {
            return Err(E::custom(
                "offset must use canonical unsigned decimal syntax",
            ));
        }
        value
            .parse::<u64>()
            .map(TextOffset)
            .map_err(|_| E::custom("offset is outside the unsigned 64-bit range"))
    }
}

impl<'de> Deserialize<'de> for TextOffset {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(OffsetVisitor)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum IndexedTextSource {
    File,
    Result,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct TextLocator {
    pub case_id: String,
    pub file_id: String,
    pub result_id: Option<String>,
    pub source: IndexedTextSource,
}

impl TextLocator {
    pub fn validate(&self) -> Result<()> {
        if self.case_id.trim().is_empty() || self.file_id.trim().is_empty() {
            return Err(TextViewError::InvalidInput(
                "case_id and file_id are required".into(),
            ));
        }
        match self.source {
            IndexedTextSource::File if self.result_id.is_some() => Err(
                TextViewError::InvalidInput("file text must not include a result_id".into()),
            ),
            IndexedTextSource::Result
                if self
                    .result_id
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty()) =>
            {
                Err(TextViewError::InvalidInput(
                    "result text requires a result_id".into(),
                ))
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IndexedTextProvenance {
    pub document_id: String,
    pub source: IndexedTextSource,
    pub extractor: Option<String>,
    pub extractor_version: Option<String>,
    pub index_generation: Option<TextOffset>,
    pub document_revision: Option<TextOffset>,
    pub indexed_at: Option<String>,
    pub original_path: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl IndexedTextProvenance {
    pub fn validate(&self, locator: &TextLocator) -> Result<()> {
        if self.document_id.trim().is_empty() {
            return Err(TextViewError::InvalidInput(
                "provenance document_id is required".into(),
            ));
        }
        if self.source != locator.source {
            return Err(TextViewError::InvalidInput(
                "provenance source does not match the locator".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum TextHighlightKind {
    IndexedHit,
    SearchHit,
    ResultField,
    Annotation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextRange {
    pub start_offset: TextOffset,
    pub end_offset: TextOffset,
}

impl TextRange {
    pub fn validate(&self) -> Result<()> {
        if self.end_offset <= self.start_offset {
            Err(TextViewError::InvalidInput(
                "text range end must be greater than start".into(),
            ))
        } else {
            Ok(())
        }
    }

    pub fn intersects(&self, start: u64, end: u64) -> bool {
        self.start_offset.0 < end && self.end_offset.0 > start
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextHighlight {
    #[serde(flatten)]
    pub range: TextRange,
    pub kind: TextHighlightKind,
    pub label: Option<String>,
    #[serde(default)]
    pub provenance: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextMetadata {
    pub locator: TextLocator,
    pub total_bytes: TextOffset,
    pub provenance: IndexedTextProvenance,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextChunk {
    pub text: String,
    pub start_offset: TextOffset,
    pub end_offset: TextOffset,
    pub total_bytes: TextOffset,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextPageRequest {
    pub locator: TextLocator,
    #[serde(default)]
    pub offset: TextOffset,
    pub limit_bytes: Option<usize>,
}

impl TextPageRequest {
    pub fn bounded_limit(&self) -> Result<usize> {
        let limit = self.limit_bytes.unwrap_or(DEFAULT_PAGE_BYTES);
        if limit == 0 {
            return Err(TextViewError::InvalidInput(
                "limit_bytes must be positive".into(),
            ));
        }
        Ok(limit.min(MAX_PAGE_BYTES))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextPage {
    pub text: String,
    pub start_offset: TextOffset,
    pub end_offset: TextOffset,
    pub total_bytes: TextOffset,
    pub previous_offset: Option<TextOffset>,
    pub next_offset: Option<TextOffset>,
    pub truncated: bool,
    pub highlights: Vec<TextHighlight>,
    pub provenance: IndexedTextProvenance,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextSearchRequest {
    pub locator: TextLocator,
    pub query: String,
    #[serde(default)]
    pub after_offset: TextOffset,
    #[serde(default)]
    pub case_sensitive: bool,
    pub max_scan_bytes: Option<usize>,
    pub page_bytes: Option<usize>,
}

impl TextSearchRequest {
    pub fn validate(&self) -> Result<()> {
        self.locator.validate()?;
        if self.query.is_empty() || self.query.chars().all(char::is_whitespace) {
            return Err(TextViewError::InvalidInput(
                "search query is required".into(),
            ));
        }
        if self.query.chars().count() > MAX_QUERY_CHARS || self.query.len() > MAX_QUERY_BYTES {
            return Err(TextViewError::InvalidInput(format!(
                "search query exceeds {MAX_QUERY_CHARS} characters or {MAX_QUERY_BYTES} UTF-8 bytes"
            )));
        }
        Ok(())
    }

    pub fn bounded_scan_bytes(&self) -> Result<usize> {
        let limit = self.max_scan_bytes.unwrap_or(DEFAULT_SEARCH_BYTES);
        if limit == 0 {
            return Err(TextViewError::InvalidInput(
                "max_scan_bytes must be positive".into(),
            ));
        }
        Ok(limit.min(MAX_SEARCH_BYTES))
    }

    pub fn bounded_page_bytes(&self) -> Result<usize> {
        let limit = self.page_bytes.unwrap_or(DEFAULT_PAGE_BYTES);
        if limit == 0 {
            return Err(TextViewError::InvalidInput(
                "page_bytes must be positive".into(),
            ));
        }
        Ok(limit.min(MAX_PAGE_BYTES))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextSnippet {
    pub text: String,
    pub start_offset: TextOffset,
    pub end_offset: TextOffset,
    pub highlights: Vec<TextHighlight>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextSearchResult {
    #[serde(rename = "match")]
    pub match_range: Option<TextRange>,
    pub page_offset: Option<TextOffset>,
    pub snippet: Option<TextSnippet>,
    pub scanned_bytes: TextOffset,
    pub bounded: bool,
}
