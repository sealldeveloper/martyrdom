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
use std::sync::Arc;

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
                && key.summary.path.to_ascii_lowercase().contains(&query_lower)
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
                    && value
                        .display_name
                        .to_ascii_lowercase()
                        .contains(&query_lower)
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
                    for text in safe_search_text(&value.data) {
                        if text.to_ascii_lowercase().contains(&query_lower)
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
                            truncated = true;
                            break 'keys;
                        }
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
        let bytes = serde_json::to_vec(response).map_err(|_| RegistryError::OutputLimit)?;
        if bytes.len() as u64 > self.limits.max_output_bytes.0 {
            return Err(RegistryError::OutputLimit);
        }
        Ok(())
    }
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

fn safe_search_text(data: &RegistryValueData) -> Vec<&str> {
    match data {
        RegistryValueData::String { value } | RegistryValueData::ExpandString { value, .. } => {
            vec![value.text.as_str()]
        }
        RegistryValueData::MultiString { values, .. } => {
            values.iter().map(|value| value.text.as_str()).collect()
        }
        RegistryValueData::Integer {
            unsigned_decimal,
            signed_decimal,
            hexadecimal,
            ..
        } => {
            let mut values = vec![unsigned_decimal.as_str(), hexadecimal.as_str()];
            if let Some(signed) = signed_decimal {
                values.push(signed);
            }
            values
        }
        RegistryValueData::Unset
        | RegistryValueData::Binary { .. }
        | RegistryValueData::Restricted { .. }
        | RegistryValueData::DecodeError { .. } => Vec::new(),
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
