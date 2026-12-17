use crate::{
    BoundedText, CancellationToken, CursorPage, DecimalU64, HiveLocator, HiveOpenResponse,
    KeyPageRequest, RegistryError, RegistryHiveStore, RegistryKeySummary, RegistryLimits,
    RegistrySearchHit, RegistryValue, RegistryValueData, Result, SearchHitKind, SearchRequest,
    SearchScope, ValuePageRequest,
    cursor::CursorSigner,
    validation::{
        normalize_page, normalize_path, normalize_search, validate_limits, validate_locator,
    },
};
use serde::Serialize;
use std::{io, ops::ControlFlow, sync::Arc};

pub struct RegistryViewerService<S> {
    store: S,
    cursors: CursorSigner,
    limits: RegistryLimits,
}

impl<S> RegistryViewerService<S>
where
    S: RegistryHiveStore,
{
    /// `cursor_key` must be a deployment secret stable across API workers and
    /// restarts. Cursors are scoped to case, source, file, snapshot, operation,
    /// path/query, and page size.
    pub fn new(store: S, cursor_key: [u8; 32], limits: RegistryLimits) -> Result<Self> {
        validate_limits(&limits)?;
        Ok(Self {
            store,
            cursors: CursorSigner::new(cursor_key)?,
            limits,
        })
    }

    pub fn limits(&self) -> &RegistryLimits {
        &self.limits
    }

    pub fn open_hive(
        &self,
        locator: &HiveLocator,
        cancellation: &CancellationToken,
    ) -> Result<HiveOpenResponse> {
        let hive = self.open(locator, cancellation)?;
        let response = HiveOpenResponse {
            metadata: hive.metadata.clone(),
            root: hive.root().clone(),
        };
        self.ensure_output(&response)?;
        Ok(response)
    }

    pub fn list_subkeys(
        &self,
        request: &KeyPageRequest,
        cancellation: &CancellationToken,
    ) -> Result<CursorPage<RegistryKeySummary>> {
        validate_locator(&request.locator)?;
        let path = normalize_path(&request.parent_path, "parentPath")?;
        let (limit, cursor) = normalize_page(&request.page)?;
        let hive = self.open(&request.locator, cancellation)?;
        let items = hive.child_keys(&path).ok_or(RegistryError::KeyNotFound)?;
        let scope = query_scope(&request.locator, "subkeys", &[&path]);
        let page = self.page(items, cursor, limit, &scope, hive.snapshot_token(), false)?;
        self.ensure_output(&page)?;
        Ok(page)
    }

    pub fn list_values(
        &self,
        request: &ValuePageRequest,
        cancellation: &CancellationToken,
    ) -> Result<CursorPage<RegistryValue>> {
        validate_locator(&request.locator)?;
        let path = normalize_path(&request.key_path, "keyPath")?;
        let (limit, cursor) = normalize_page(&request.page)?;
        let hive = self.open(&request.locator, cancellation)?;
        let items = hive
            .values(&path)
            .ok_or(RegistryError::KeyNotFound)?
            .iter()
            .collect::<Vec<_>>();
        let scope = query_scope(&request.locator, "values", &[&path]);
        let page = self.page(items, cursor, limit, &scope, hive.snapshot_token(), false)?;
        self.ensure_output(&page)?;
        Ok(page)
    }

    pub fn search(
        &self,
        request: &SearchRequest,
        cancellation: &CancellationToken,
    ) -> Result<CursorPage<RegistrySearchHit>> {
        validate_locator(&request.locator)?;
        let query = normalize_search(&request.query)?;
        let query_lower = query.to_ascii_lowercase();
        let (limit, cursor) = normalize_page(&request.page)?;
        let hive = self.open(&request.locator, cancellation)?;
        let mut hits = Vec::new();
        let mut truncated = false;
        let maximum = self.limits.max_search_results.0 as usize;

        'keys: for key in hive.keys() {
            cancellation.check()?;
            if matches!(request.scope, SearchScope::Keys | SearchScope::All)
                && contains_ascii_case_insensitive(&key.summary.path, &query_lower)
                && !push_hit(
                    &mut hits,
                    maximum,
                    RegistrySearchHit {
                        kind: SearchHitKind::Key,
                        key: key.summary.clone(),
                        value: None,
                        matched_text: bounded_match(
                            &key.summary.path,
                            self.limits.max_text_bytes.0,
                        ),
                    },
                )
            {
                truncated = true;
                break 'keys;
            }
            for value in &key.values {
                cancellation.check()?;
                if matches!(request.scope, SearchScope::ValueNames | SearchScope::All)
                    && contains_ascii_case_insensitive(&value.display_name, &query_lower)
                    && !push_hit(
                        &mut hits,
                        maximum,
                        RegistrySearchHit {
                            kind: SearchHitKind::ValueName,
                            key: key.summary.clone(),
                            value: Some(value.clone()),
                            matched_text: bounded_match(
                                &value.display_name,
                                self.limits.max_text_bytes.0,
                            ),
                        },
                    )
                {
                    truncated = true;
                    break 'keys;
                }
                if matches!(request.scope, SearchScope::SafeText | SearchScope::All) {
                    let flow = visit_safe_search_text(&value.data, |text| {
                        if contains_ascii_case_insensitive(text, &query_lower)
                            && !push_hit(
                                &mut hits,
                                maximum,
                                RegistrySearchHit {
                                    kind: SearchHitKind::ValueData,
                                    key: key.summary.clone(),
                                    value: Some(value.clone()),
                                    matched_text: bounded_match(text, self.limits.max_text_bytes.0),
                                },
                            )
                        {
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        }
                    });
                    if flow.is_break() {
                        truncated = true;
                        break 'keys;
                    }
                }
            }
        }

        let scope_name = match request.scope {
            SearchScope::Keys => "keys",
            SearchScope::ValueNames => "value-names",
            SearchScope::SafeText => "safe-text",
            SearchScope::All => "all",
        };
        let scope = query_scope(&request.locator, "search", &[&query_lower, scope_name]);
        let item_refs = hits.iter().collect::<Vec<_>>();
        let page = self.page(
            item_refs,
            cursor,
            limit,
            &scope,
            hive.snapshot_token(),
            truncated,
        )?;
        self.ensure_output(&page)?;
        Ok(page)
    }

    fn open(
        &self,
        locator: &HiveLocator,
        cancellation: &CancellationToken,
    ) -> Result<Arc<crate::IndexedRegistryHive>> {
        cancellation.check()?;
        self.store
            .open_hive(locator, &self.limits, cancellation)?
            .ok_or(RegistryError::NotFound)
    }

    fn page<T: Clone>(
        &self,
        items: Vec<&T>,
        cursor: Option<&crate::OpaqueCursor>,
        limit: u16,
        scope: &str,
        snapshot: &str,
        truncated: bool,
    ) -> Result<CursorPage<T>> {
        let start = match cursor {
            Some(cursor) => self.cursors.decode(cursor, scope, snapshot, limit)?,
            None => 0,
        };
        if start > items.len() || (start == items.len() && !items.is_empty()) {
            return Err(RegistryError::InvalidCursor);
        }
        let end = start.saturating_add(usize::from(limit)).min(items.len());
        let page_items = items[start..end]
            .iter()
            .map(|item| (*item).clone())
            .collect();
        let next_cursor = (end < items.len())
            .then(|| self.cursors.encode(scope, snapshot, end, limit))
            .transpose()?;
        let previous_start = start.saturating_sub(usize::from(limit));
        let previous_cursor = (start > 0)
            .then(|| self.cursors.encode(scope, snapshot, previous_start, limit))
            .transpose()?;
        Ok(CursorPage {
            items: page_items,
            next_cursor,
            previous_cursor,
            total: DecimalU64(items.len() as u64),
            as_of: snapshot.to_owned(),
            truncated,
        })
    }

    fn ensure_output<T: Serialize>(&self, response: &T) -> Result<()> {
        let mut sink = BoundedCountingWriter {
            written: 0,
            limit: self.limits.max_output_bytes.0,
        };
        serde_json::to_writer(&mut sink, response).map_err(|_| RegistryError::OutputLimit)?;
        Ok(())
    }
}

struct BoundedCountingWriter {
    written: u64,
    limit: u64,
}

impl io::Write for BoundedCountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written = self.written.saturating_add(buf.len() as u64);
        if self.written > self.limit {
            return Err(io::Error::other("output limit exceeded"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let needle = needle_lower.as_bytes();
    if needle.is_empty() {
        return true;
    }
    let hay = haystack.as_bytes();
    if needle.len() > hay.len() {
        return false;
    }
    let first = needle[0];
    let first_upper = first.to_ascii_uppercase();
    let limit = hay.len() - needle.len();
    let mut index = 0;
    if first == first_upper {
        while index <= limit {
            if hay[index] == first && hay[index..index + needle.len()].eq_ignore_ascii_case(needle)
            {
                return true;
            }
            index += 1;
        }
    } else {
        while index <= limit {
            let byte = hay[index];
            if (byte == first || byte == first_upper)
                && hay[index..index + needle.len()].eq_ignore_ascii_case(needle)
            {
                return true;
            }
            index += 1;
        }
    }
    false
}

fn query_scope(locator: &HiveLocator, operation: &str, parts: &[&str]) -> String {
    let mut scope = vec![
        locator.case_id.as_str(),
        locator.data_source_id.as_str(),
        locator.file_id.as_str(),
        operation,
    ];
    scope.extend_from_slice(parts);
    CursorSigner::scope(&scope)
}

fn push_hit(hits: &mut Vec<RegistrySearchHit>, maximum: usize, hit: RegistrySearchHit) -> bool {
    if hits.len() >= maximum {
        false
    } else {
        hits.push(hit);
        true
    }
}

fn visit_safe_search_text<'a>(
    data: &'a RegistryValueData,
    mut visit: impl FnMut(&'a str) -> ControlFlow<()>,
) -> ControlFlow<()> {
    match data {
        RegistryValueData::String { value } | RegistryValueData::ExpandString { value, .. } => {
            visit(value.text.as_str())
        }
        RegistryValueData::MultiString { values, .. } => {
            for value in values {
                visit(value.text.as_str())?;
            }
            ControlFlow::Continue(())
        }
        RegistryValueData::Integer {
            unsigned_decimal,
            signed_decimal,
            hexadecimal,
            ..
        } => {
            visit(unsigned_decimal.as_str())?;
            visit(hexadecimal.as_str())?;
            if let Some(signed) = signed_decimal {
                visit(signed.as_str())?;
            }
            ControlFlow::Continue(())
        }
        RegistryValueData::Unset
        | RegistryValueData::Binary { .. }
        | RegistryValueData::Restricted { .. }
        | RegistryValueData::DecodeError { .. } => ControlFlow::Continue(()),
    }
}

fn bounded_match(value: &str, maximum: u64) -> BoundedText {
    let maximum = maximum as usize;
    let mut end = value.len().min(maximum);
    while !value.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    BoundedText {
        text: value[..end].to_owned(),
        byte_length: DecimalU64(value.len() as u64),
        truncated: end < value.len(),
    }
}
