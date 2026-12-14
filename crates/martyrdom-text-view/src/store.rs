use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use crate::{
    IndexedTextProvenance, IndexedTextSource, Result, TextChunk, TextHighlight, TextLocator,
    TextMetadata, TextOffset, TextViewError,
};

/// Storage boundary for the disposable indexed-text projection.
///
/// `read_window` must return valid UTF-8. It may align `requested_offset`
/// backward to the nearest UTF-8 boundary and must never return more than
/// `limit_bytes`. If the remaining limit cannot contain the next complete UTF-8
/// scalar, it may return an empty chunk at the aligned offset.
pub trait IndexedTextStore: Send + Sync {
    fn metadata(&self, locator: &TextLocator) -> Result<Option<TextMetadata>>;
    fn read_window(
        &self,
        locator: &TextLocator,
        requested_offset: u64,
        limit_bytes: usize,
    ) -> Result<Option<TextChunk>>;
    fn highlights(
        &self,
        locator: &TextLocator,
        start_offset: u64,
        end_offset: u64,
    ) -> Result<Vec<TextHighlight>>;
}

#[derive(Debug, Clone)]
struct MemoryDocument {
    text: Arc<str>,
    metadata: TextMetadata,
    highlights: Vec<TextHighlight>,
}

/// Deterministic store for tests, demos, and small embedded deployments.
/// Production should implement [`IndexedTextStore`] over the existing text/index
/// projection so multi-gigabyte documents are not retained in process memory.
#[derive(Debug, Default)]
pub struct MemoryIndexedTextStore {
    documents: RwLock<HashMap<TextLocator, MemoryDocument>>,
}

impl MemoryIndexedTextStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &self,
        locator: TextLocator,
        text: impl Into<String>,
        provenance: IndexedTextProvenance,
        mut highlights: Vec<TextHighlight>,
    ) -> Result<()> {
        locator.validate()?;
        provenance.validate(&locator)?;
        let text = text.into();
        let total = u64::try_from(text.len()).map_err(|_| {
            TextViewError::InvalidInput("indexed text is larger than the u64 offset domain".into())
        })?;
        for highlight in &highlights {
            highlight.range.validate()?;
            if highlight.range.end_offset.0 > total {
                return Err(TextViewError::InvalidInput(
                    "highlight extends beyond indexed text".into(),
                ));
            }
            if !text.is_char_boundary(highlight.range.start_offset.0 as usize)
                || !text.is_char_boundary(highlight.range.end_offset.0 as usize)
            {
                return Err(TextViewError::InvalidInput(
                    "highlight offsets must be UTF-8 boundaries".into(),
                ));
            }
        }
        highlights.sort_by_key(|highlight| {
            (
                highlight.range.start_offset.0,
                highlight.range.end_offset.0,
            )
        });
        let metadata = TextMetadata {
            locator: locator.clone(),
            total_bytes: TextOffset(total),
            provenance,
        };
        self.documents
            .write()
            .map_err(|_| TextViewError::Store("memory text store lock was poisoned".into()))?
            .insert(
                locator,
                MemoryDocument {
                    text: Arc::<str>::from(text),
                    metadata,
                    highlights,
                },
            );
        Ok(())
    }

    pub fn insert_file(
        &self,
        case_id: impl Into<String>,
        file_id: impl Into<String>,
        text: impl Into<String>,
        document_id: impl Into<String>,
    ) -> Result<TextLocator> {
        let locator = TextLocator {
            case_id: case_id.into(),
            file_id: file_id.into(),
            result_id: None,
            source: IndexedTextSource::File,
        };
        self.insert(
            locator.clone(),
            text,
            IndexedTextProvenance {
                document_id: document_id.into(),
                source: IndexedTextSource::File,
                extractor: None,
                extractor_version: None,
                index_generation: None,
                document_revision: None,
                indexed_at: None,
                original_path: None,
                attributes: Default::default(),
            },
            Vec::new(),
        )?;
        Ok(locator)
    }
}

impl IndexedTextStore for MemoryIndexedTextStore {
    fn metadata(&self, locator: &TextLocator) -> Result<Option<TextMetadata>> {
        Ok(self
            .documents
            .read()
            .map_err(|_| TextViewError::Store("memory text store lock was poisoned".into()))?
            .get(locator)
            .map(|document| document.metadata.clone()))
    }

    fn read_window(
        &self,
        locator: &TextLocator,
        requested_offset: u64,
        limit_bytes: usize,
    ) -> Result<Option<TextChunk>> {
        let documents = self
            .documents
            .read()
            .map_err(|_| TextViewError::Store("memory text store lock was poisoned".into()))?;
        let Some(document) = documents.get(locator) else {
            return Ok(None);
        };
        let total = document.text.len();
        let requested = usize::try_from(requested_offset)
            .unwrap_or(usize::MAX)
            .min(total);
        let mut start = requested;
        while start > 0 && !document.text.is_char_boundary(start) {
            start -= 1;
        }
        if start == total {
            return Ok(Some(TextChunk {
                text: String::new(),
                start_offset: TextOffset(total as u64),
                end_offset: TextOffset(total as u64),
                total_bytes: TextOffset(total as u64),
            }));
        }

        let mut end = start.saturating_add(limit_bytes).min(total);
        while end > start && !document.text.is_char_boundary(end) {
            end -= 1;
        }
        Ok(Some(TextChunk {
            text: document.text[start..end].to_owned(),
            start_offset: TextOffset(start as u64),
            end_offset: TextOffset(end as u64),
            total_bytes: TextOffset(total as u64),
        }))
    }

    fn highlights(
        &self,
        locator: &TextLocator,
        start_offset: u64,
        end_offset: u64,
    ) -> Result<Vec<TextHighlight>> {
        Ok(self
            .documents
            .read()
            .map_err(|_| TextViewError::Store("memory text store lock was poisoned".into()))?
            .get(locator)
            .map(|document| {
                document
                    .highlights
                    .iter()
                    .filter(|highlight| highlight.range.intersects(start_offset, end_offset))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }
}
