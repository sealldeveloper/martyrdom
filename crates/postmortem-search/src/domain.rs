use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const DEFAULT_PAGE_SIZE: usize = 50;
pub const MAX_PAGE_SIZE: usize = 200;
pub const MAX_CURSOR_OFFSET: usize = 20_000;
pub const MAX_DOCUMENT_TEXT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_DOCUMENT_METADATA_BYTES: usize = 1024 * 1024;
pub const MAX_STORED_TEXT_PREVIEW_BYTES: usize = 64 * 1024;
pub const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BATCH_DOCUMENTS: usize = 10_000;
pub const MAX_QUERY_CHARS: usize = 4_096;
pub const MAX_REGEX_CHARS: usize = 256;
pub const MAX_SNIPPET_CHARS: usize = 320;

#[derive(Debug, Clone, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub(crate) fn check(&self) -> crate::Result<()> {
        if self.is_cancelled() {
            Err(crate::SearchError::Cancelled)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DocumentBatch {
    pub case_id: String,
    pub batch_id: String,
    /// Monotonic watermark of the committed authoritative analytical rows.
    pub source_watermark: u64,
    pub documents: Vec<SearchDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SearchDocument {
    pub document_id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub file_id: Option<String>,
    pub kind: DocumentKind,
    pub filename: Option<String>,
    pub path: Option<String>,
    pub extracted_text: Option<String>,
    pub browser: Option<BrowserFields>,
    pub timestamp: Option<DateTime<Utc>>,
    /// Revision in the authoritative analytical projection. Higher revisions replace lower ones.
    pub revision: u64,
    #[serde(default)]
    pub provenance: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum DocumentKind {
    File,
    ExtractedText,
    BrowserArtifact,
    Artifact,
}

impl DocumentKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::ExtractedText => "extractedText",
            Self::BrowserArtifact => "browserArtifact",
            Self::Artifact => "artifact",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserFields {
    pub browser_family: Option<String>,
    pub browser_name: Option<String>,
    pub profile: Option<String>,
    pub artifact_type: Option<String>,
    pub url: Option<String>,
    pub domain: Option<String>,
    pub title: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SearchRequest {
    pub case_id: String,
    pub expression: SearchExpression,
    #[serde(default)]
    pub fields: Vec<SearchField>,
    #[serde(default)]
    pub data_source_ids: Vec<String>,
    #[serde(default)]
    pub kinds: Vec<DocumentKind>,
    pub cursor: Option<String>,
    pub page_size: Option<usize>,
    pub snippet_chars: Option<usize>,
}

impl SearchRequest {
    pub fn bounded_page_size(&self) -> usize {
        self.page_size
            .unwrap_or(DEFAULT_PAGE_SIZE)
            .clamp(1, MAX_PAGE_SIZE)
    }

    pub fn bounded_snippet_chars(&self) -> usize {
        self.snippet_chars
            .unwrap_or(220)
            .clamp(64, MAX_SNIPPET_CHARS)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SearchExpression {
    Keyword {
        terms: Vec<String>,
        #[serde(default)]
        mode: KeywordMode,
    },
    Exact {
        phrase: String,
    },
    /// Safe token-regex search. The expression is evaluated by Tantivy's finite
    /// automaton over indexed terms, not by scanning arbitrary document bytes.
    Regex {
        pattern: String,
    },
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum KeywordMode {
    #[default]
    All,
    Any,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum SearchField {
    Filename,
    Path,
    ExtractedText,
    BrowserUrl,
    BrowserDomain,
    BrowserTitle,
    BrowserValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SearchPage {
    pub items: Vec<SearchHit>,
    pub next_cursor: Option<String>,
    pub page_size: usize,
    pub index_generation: u64,
    pub indexed_watermark: u64,
    /// Tantivy's count for this bounded query. The UI must not infer that all rows are retained.
    pub total_hits: usize,
    pub query_plan: QueryPlan,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    pub document_id: String,
    pub data_source_id: String,
    pub file_id: Option<String>,
    pub kind: DocumentKind,
    pub filename: Option<String>,
    pub path: Option<String>,
    pub browser: Option<BrowserFields>,
    pub timestamp: Option<DateTime<Utc>>,
    pub document_revision: u64,
    pub score: f32,
    pub snippets: Vec<Snippet>,
    pub provenance: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Snippet {
    pub field: SearchField,
    /// Plain text. Consumers must render this as text, never `innerHTML`.
    pub text: String,
    pub highlights: Vec<TextRange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextRange {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QueryPlan {
    pub engine: String,
    pub semantics: String,
    pub fields: Vec<SearchField>,
    pub fingerprint: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IndexWriteReceipt {
    pub batch_id: String,
    pub documents_written: usize,
    pub index_generation: u64,
    pub indexed_watermark: u64,
    pub duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IndexStats {
    pub active_index: String,
    pub index_generation: u64,
    pub indexed_watermark: u64,
    pub document_count: u64,
    pub last_batch_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RebuildPlan {
    pub case_id: String,
    /// Watermark of the snapshot from which all rebuild batches were read.
    pub target_watermark: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RebuildReceipt {
    pub previous_generation: u64,
    pub index_generation: u64,
    pub indexed_watermark: u64,
    pub documents_written: usize,
    pub active_index: String,
}
