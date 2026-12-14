use crate::{
    EvidenceIdentity, HiveLocator, MAX_CURSOR_BYTES, MAX_IDENTIFIER_BYTES, MAX_PAGE_LIMIT,
    MAX_PATH_BYTES, MAX_SEARCH_BYTES, OpaqueCursor, PageQuery, RegistryError, RegistryLimits,
    Result,
};

const HARD_MAX_HIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const HARD_MAX_LOG_BYTES: u64 = 1024 * 1024 * 1024;
const HARD_MAX_KEYS: u64 = 4_000_000;
const HARD_MAX_VALUES: u64 = 16_000_000;
const HARD_MAX_DEPTH: u16 = 512;
const HARD_MAX_TEXT_BYTES: u64 = 4 * 1024 * 1024;
const HARD_MAX_PREVIEW_BYTES: u64 = 4_096;
const HARD_MAX_OUTPUT_BYTES: u64 = 32 * 1024 * 1024;

pub(crate) fn validate_locator(locator: &HiveLocator) -> Result<()> {
    validate_identifier("caseId", &locator.case_id)?;
    validate_identifier("dataSourceId", &locator.data_source_id)?;
    validate_identifier("fileId", &locator.file_id)
}

pub(crate) fn validate_evidence_identity(identity: &EvidenceIdentity) -> Result<()> {
    validate_locator(&identity.locator)?;
    if identity.display_name.trim().is_empty()
        || identity.display_name.len() > 4_096
        || identity.display_name.chars().any(char::is_control)
        || identity.source_path.trim().is_empty()
        || identity.source_path.len() > MAX_PATH_BYTES
        || identity.source_path.chars().any(char::is_control)
        || identity.byte_length.0 == 0
    {
        return Err(RegistryError::InvalidRequest("evidence.identity"));
    }
    if identity.object_id.as_ref().is_some_and(|value| {
        value.is_empty()
            || value.len() > MAX_IDENTIFIER_BYTES
            || value.chars().any(char::is_control)
    }) {
        return Err(RegistryError::InvalidRequest("evidence.objectId"));
    }
    if identity.sha256.as_ref().is_some_and(|digest| {
        digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        return Err(RegistryError::InvalidRequest("evidence.sha256"));
    }
    Ok(())
}

pub(crate) fn validate_identifier(field: &'static str, value: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.len() > MAX_IDENTIFIER_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(RegistryError::InvalidRequest(field));
    }
    Ok(())
}

pub(crate) fn normalize_path(value: &str, field: &'static str) -> Result<String> {
    if value.len() > MAX_PATH_BYTES || value.chars().any(char::is_control) {
        return Err(RegistryError::InvalidRequest(field));
    }
    let mut parts = Vec::new();
    for part in value.trim_matches(['\\', '/']).split(['\\', '/']) {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." {
            return Err(RegistryError::InvalidRequest(field));
        }
        parts.push(part);
    }
    Ok(parts.join("\\"))
}

pub(crate) fn normalize_search(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_SEARCH_BYTES || value.chars().any(char::is_control) {
        return Err(RegistryError::InvalidRequest("query"));
    }
    Ok(value.to_owned())
}

pub(crate) fn normalize_page(page: &PageQuery) -> Result<(u16, Option<&OpaqueCursor>)> {
    if let Some(cursor) = &page.cursor {
        let raw = cursor.expose();
        if raw.is_empty() || raw.len() > MAX_CURSOR_BYTES || raw.chars().any(char::is_control) {
            return Err(RegistryError::InvalidCursor);
        }
    }
    Ok((page.limit.clamp(1, MAX_PAGE_LIMIT), page.cursor.as_ref()))
}

pub(crate) fn validate_limits(limits: &RegistryLimits) -> Result<()> {
    let positive = [
        (limits.max_hive_bytes.0, "maxHiveBytes"),
        (limits.max_transaction_log_bytes.0, "maxTransactionLogBytes"),
        (limits.max_keys.0, "maxKeys"),
        (limits.max_values.0, "maxValues"),
        (limits.max_values_per_key.0, "maxValuesPerKey"),
        (limits.max_text_bytes.0, "maxTextBytes"),
        (limits.max_multi_string_items.0, "maxMultiStringItems"),
        (limits.max_binary_preview_bytes.0, "maxBinaryPreviewBytes"),
        (limits.max_search_results.0, "maxSearchResults"),
        (limits.max_output_bytes.0, "maxOutputBytes"),
    ];
    if let Some((_, field)) = positive.into_iter().find(|(value, _)| *value == 0) {
        return Err(RegistryError::InvalidRequest(field));
    }
    if limits.max_hive_bytes.0 > HARD_MAX_HIVE_BYTES {
        return Err(RegistryError::InvalidRequest("maxHiveBytes"));
    }
    if limits.max_transaction_log_bytes.0 > HARD_MAX_LOG_BYTES {
        return Err(RegistryError::InvalidRequest("maxTransactionLogBytes"));
    }
    if limits.max_keys.0 > HARD_MAX_KEYS {
        return Err(RegistryError::InvalidRequest("maxKeys"));
    }
    if limits.max_values.0 > HARD_MAX_VALUES || limits.max_values_per_key.0 > HARD_MAX_VALUES {
        return Err(RegistryError::InvalidRequest("maxValues"));
    }
    if limits.max_depth == 0 || limits.max_depth > HARD_MAX_DEPTH {
        return Err(RegistryError::InvalidRequest("maxDepth"));
    }
    if limits.max_text_bytes.0 > HARD_MAX_TEXT_BYTES {
        return Err(RegistryError::InvalidRequest("maxTextBytes"));
    }
    if limits.max_binary_preview_bytes.0 > HARD_MAX_PREVIEW_BYTES {
        return Err(RegistryError::InvalidRequest("maxBinaryPreviewBytes"));
    }
    if limits.max_output_bytes.0 > HARD_MAX_OUTPUT_BYTES {
        return Err(RegistryError::InvalidRequest("maxOutputBytes"));
    }
    Ok(())
}
