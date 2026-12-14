use std::sync::Arc;

use regex::RegexBuilder;

use crate::{
    CancellationToken, IndexedTextStore, MAX_SNIPPET_BYTES, Result, SEARCH_CHUNK_BYTES, TextChunk,
    TextHighlight, TextHighlightKind, TextMetadata, TextOffset, TextPage, TextPageRequest,
    TextRange, TextSearchRequest, TextSearchResult, TextSnippet, TextViewError,
};

pub struct TextViewService<S: IndexedTextStore + ?Sized> {
    store: Arc<S>,
}

impl<S: IndexedTextStore + ?Sized> Clone for TextViewService<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
        }
    }
}

impl<S: IndexedTextStore + ?Sized> TextViewService<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    pub fn page(&self, request: &TextPageRequest, cancel: &CancellationToken) -> Result<TextPage> {
        cancel.check()?;
        request.locator.validate()?;
        let limit = request.bounded_limit()?.max(4);
        let metadata = self.metadata(&request.locator)?;
        let total = metadata.total_bytes.0;
        if request.offset.0 > total {
            return Err(TextViewError::InvalidInput(
                "page offset is beyond the indexed text".into(),
            ));
        }
        let chunk = self
            .store
            .read_window(&request.locator, request.offset.0, limit)?
            .ok_or(TextViewError::NotFound)?;
        cancel.check()?;
        validate_chunk(&chunk, &metadata, limit)?;
        let highlights =
            self.store
                .highlights(&request.locator, chunk.start_offset.0, chunk.end_offset.0)?;
        for highlight in &highlights {
            highlight.range.validate()?;
            if !highlight
                .range
                .intersects(chunk.start_offset.0, chunk.end_offset.0)
            {
                return Err(TextViewError::Invariant(
                    "store returned a highlight outside the requested page".into(),
                ));
            }
        }
        cancel.check()?;
        let previous_offset = (chunk.start_offset.0 > 0).then(|| {
            TextOffset(
                chunk
                    .start_offset
                    .0
                    .saturating_sub(u64::try_from(limit).unwrap_or(u64::MAX)),
            )
        });
        let next_offset = (chunk.end_offset.0 < total).then_some(chunk.end_offset);
        Ok(TextPage {
            text: chunk.text,
            start_offset: chunk.start_offset,
            end_offset: chunk.end_offset,
            total_bytes: metadata.total_bytes,
            previous_offset,
            next_offset,
            truncated: next_offset.is_some(),
            highlights,
            provenance: metadata.provenance,
        })
    }

    pub fn search(
        &self,
        request: &TextSearchRequest,
        cancel: &CancellationToken,
    ) -> Result<TextSearchResult> {
        cancel.check()?;
        request.validate()?;
        let metadata = self.metadata(&request.locator)?;
        let total = metadata.total_bytes.0;
        if request.after_offset.0 > total {
            return Err(TextViewError::InvalidInput(
                "search offset is beyond the indexed text".into(),
            ));
        }
        let scan_limit = request.bounded_scan_bytes()?;
        let page_bytes = request.bounded_page_bytes()?.max(4);
        let regex = RegexBuilder::new(&regex::escape(&request.query))
            .case_insensitive(!request.case_sensitive)
            .unicode(true)
            .build()
            .map_err(|error| {
                TextViewError::InvalidInput(format!("invalid search query: {error}"))
            })?;

        let start = request.after_offset.0;
        let scan_end =
            total.min(start.saturating_add(u64::try_from(scan_limit).unwrap_or(u64::MAX)));
        let mut cursor = start;
        let mut carry = String::new();

        while cursor < scan_end {
            cancel.check()?;
            let remaining = usize::try_from(scan_end - cursor).unwrap_or(usize::MAX);
            let read_limit = remaining.min(SEARCH_CHUNK_BYTES);
            let chunk = self
                .store
                .read_window(&request.locator, cursor, read_limit)?
                .ok_or(TextViewError::NotFound)?;
            validate_chunk(&chunk, &metadata, read_limit)?;
            if chunk.end_offset.0 <= cursor {
                // A strict scan bound can end in the middle of a multibyte scalar.
                // Stopping preserves the byte limit rather than reading past it.
                break;
            }

            let combined_start = chunk
                .start_offset
                .0
                .checked_sub(u64::try_from(carry.len()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            let mut combined = String::with_capacity(carry.len() + chunk.text.len());
            combined.push_str(&carry);
            combined.push_str(&chunk.text);

            for matched in regex.find_iter(&combined) {
                cancel.check()?;
                let absolute_start = combined_start
                    .saturating_add(u64::try_from(matched.start()).unwrap_or(u64::MAX));
                let absolute_end =
                    combined_start.saturating_add(u64::try_from(matched.end()).unwrap_or(u64::MAX));
                if absolute_start < start || absolute_end > scan_end {
                    continue;
                }
                let match_range = TextRange {
                    start_offset: TextOffset(absolute_start),
                    end_offset: TextOffset(absolute_end),
                };
                let snippet = build_snippet(
                    &combined,
                    combined_start,
                    matched.start(),
                    matched.end(),
                    &request.query,
                );
                let page_size = u64::try_from(page_bytes).unwrap_or(u64::MAX);
                let page_offset = TextOffset((absolute_start / page_size) * page_size);
                return Ok(TextSearchResult {
                    match_range: Some(match_range),
                    page_offset: Some(page_offset),
                    snippet: Some(snippet),
                    scanned_bytes: TextOffset(absolute_end.saturating_sub(start)),
                    bounded: false,
                });
            }

            cursor = chunk.end_offset.0;
            let overlap = request
                .query
                .len()
                .saturating_mul(4)
                .clamp(16, SEARCH_CHUNK_BYTES);
            carry = utf8_tail(&combined, overlap).to_owned();
        }

        Ok(TextSearchResult {
            match_range: None,
            page_offset: None,
            snippet: None,
            scanned_bytes: TextOffset(cursor.saturating_sub(start)),
            bounded: cursor < total,
        })
    }

    fn metadata(&self, locator: &crate::TextLocator) -> Result<TextMetadata> {
        let metadata = self
            .store
            .metadata(locator)?
            .ok_or(TextViewError::NotFound)?;
        if &metadata.locator != locator {
            return Err(TextViewError::Invariant(
                "store returned metadata for a different locator".into(),
            ));
        }
        metadata.provenance.validate(locator)?;
        Ok(metadata)
    }
}

fn validate_chunk(chunk: &TextChunk, metadata: &TextMetadata, limit: usize) -> Result<()> {
    if chunk.total_bytes != metadata.total_bytes
        || chunk.end_offset < chunk.start_offset
        || chunk.end_offset > metadata.total_bytes
    {
        return Err(TextViewError::Invariant(
            "store returned an invalid text range".into(),
        ));
    }
    let length = u64::try_from(chunk.text.len()).map_err(|_| {
        TextViewError::Invariant("returned text length does not fit the u64 offset domain".into())
    })?;
    if chunk.end_offset.0 - chunk.start_offset.0 != length {
        return Err(TextViewError::Invariant(
            "store offsets do not match returned UTF-8 text".into(),
        ));
    }
    if chunk.text.len() > limit {
        return Err(TextViewError::Invariant(format!(
            "store exceeded the {limit}-byte read limit"
        )));
    }
    Ok(())
}

fn utf8_tail(value: &str, maximum_bytes: usize) -> &str {
    if value.len() <= maximum_bytes {
        return value;
    }
    let mut start = value.len() - maximum_bytes;
    while start < value.len() && !value.is_char_boundary(start) {
        start += 1;
    }
    &value[start..]
}

fn build_snippet(
    combined: &str,
    combined_start: u64,
    matched_start: usize,
    matched_end: usize,
    query: &str,
) -> TextSnippet {
    let side = MAX_SNIPPET_BYTES / 2;
    let mut start = matched_start.saturating_sub(side);
    while start < matched_start && !combined.is_char_boundary(start) {
        start += 1;
    }
    let mut end = matched_end.saturating_add(side).min(combined.len());
    while end > matched_end && !combined.is_char_boundary(end) {
        end -= 1;
    }
    let absolute_start = combined_start.saturating_add(start as u64);
    let absolute_end = combined_start.saturating_add(end as u64);
    let match_start = combined_start.saturating_add(matched_start as u64);
    let match_end = combined_start.saturating_add(matched_end as u64);
    TextSnippet {
        text: combined[start..end].to_owned(),
        start_offset: TextOffset(absolute_start),
        end_offset: TextOffset(absolute_end),
        highlights: vec![TextHighlight {
            range: TextRange {
                start_offset: TextOffset(match_start),
                end_offset: TextOffset(match_end),
            },
            kind: TextHighlightKind::SearchHit,
            label: Some(query.to_owned()),
            provenance: Default::default(),
        }],
    }
}
