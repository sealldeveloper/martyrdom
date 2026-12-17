use crate::{
    BoundedText, ByteRange, CancellationToken, DecimalU64, DefaultExposurePolicy, EvidenceBlob,
    ExposureDecision, HiveKind, HiveLocator, HiveMetadata, IndexedRegistryHive, RecoveryState,
    RegistryError, RegistryExposurePolicy, RegistryHiveStore, RegistryKeySummary, RegistryLimits,
    RegistryProvenance, RegistryTimestamp, RegistryValue, RegistryValueData, RegistryValueKind,
    Result, TransactionLogSummary,
    provider::{HiveEvidence, RegistryEvidenceProvider},
    store::{IndexedKey, normalize_lookup_path},
    validation::{validate_evidence_identity, validate_limits, validate_locator},
};
use chrono::{SecondsFormat, TimeZone, Utc};
use notatin::{
    cell_key_value::CellKeyValueDataTypes, cell_value::CellValue, parser::ParserIterator,
    parser_builder::ParserBuilder,
};
use std::{collections::BTreeMap, io::Cursor, sync::Arc};

const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
const BASE_BLOCK_BYTES: usize = 4_096;
const HBIN_OFFSET: u64 = 4_096;

pub struct BinaryRegistryStore<P, X = DefaultExposurePolicy> {
    provider: P,
    exposure_policy: X,
}

impl<P> BinaryRegistryStore<P, DefaultExposurePolicy> {
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            exposure_policy: DefaultExposurePolicy,
        }
    }
}

impl<P, X> BinaryRegistryStore<P, X> {
    pub fn with_exposure_policy(provider: P, exposure_policy: X) -> Self {
        Self {
            provider,
            exposure_policy,
        }
    }
}

impl<P, X> RegistryHiveStore for BinaryRegistryStore<P, X>
where
    P: RegistryEvidenceProvider,
    X: RegistryExposurePolicy,
{
    fn open_hive(
        &self,
        locator: &HiveLocator,
        limits: &RegistryLimits,
        cancellation: &CancellationToken,
    ) -> Result<Option<Arc<IndexedRegistryHive>>> {
        validate_locator(locator)?;
        validate_limits(limits)?;
        cancellation.check()?;
        let evidence = self
            .provider
            .load_hive(locator, cancellation)
            .map_err(|error| {
                if error.code == "cancelled" {
                    RegistryError::Cancelled
                } else {
                    RegistryError::Provider { code: error.code }
                }
            })?;
        let Some(evidence) = evidence else {
            return Ok(None);
        };
        cancellation.check()?;
        validate_evidence(locator, &evidence, limits)?;
        let hive = materialize_hive(&evidence, limits, cancellation, &self.exposure_policy)?;
        Ok(Some(Arc::new(hive)))
    }
}

fn validate_evidence(
    locator: &HiveLocator,
    evidence: &HiveEvidence,
    limits: &RegistryLimits,
) -> Result<()> {
    if &evidence.primary.identity.locator != locator
        || evidence.primary.identity.byte_length.0 != evidence.primary.bytes.len() as u64
    {
        return Err(RegistryError::InvalidRequest("evidence.locator"));
    }
    validate_evidence_identity(&evidence.primary.identity)?;
    if evidence.primary.bytes.len() as u64 > limits.max_hive_bytes.0 {
        return Err(RegistryError::ResourceLimit("maxHiveBytes"));
    }
    let mut companion_bytes = 0u64;
    for companion in evidence.companions() {
        validate_evidence_identity(&companion.identity)?;
        if companion.identity.locator.case_id != locator.case_id
            || companion.identity.locator.data_source_id != locator.data_source_id
            || companion.identity.byte_length.0 != companion.bytes.len() as u64
        {
            return Err(RegistryError::InvalidRequest("transactionLog.locator"));
        }
        companion_bytes = companion_bytes
            .checked_add(companion.bytes.len() as u64)
            .ok_or(RegistryError::ResourceLimit("maxTransactionLogBytes"))?;
    }
    if companion_bytes > limits.max_transaction_log_bytes.0 {
        return Err(RegistryError::ResourceLimit("maxTransactionLogBytes"));
    }
    Ok(())
}

fn materialize_hive(
    evidence: &HiveEvidence,
    limits: &RegistryLimits,
    cancellation: &CancellationToken,
    exposure_policy: &dyn RegistryExposurePolicy,
) -> Result<IndexedRegistryHive> {
    let header = parse_header(&evidence.primary)?;
    let hive_kind = classify_hive(&evidence.primary.identity);
    let snapshot_token = snapshot_token(evidence);
    let dirty = header.primary_sequence_number != header.secondary_sequence_number;
    let transaction_logs = evidence
        .companions()
        .map(|log| TransactionLogSummary {
            display_name: log.identity.display_name.clone(),
            source_path: log.identity.source_path.clone(),
            byte_length: log.identity.byte_length,
            sha256: log.identity.sha256.clone(),
            supplied_to_parser: true,
        })
        .collect::<Vec<_>>();
    let recovery_state = if !dirty && header.checksum_valid {
        RecoveryState::NotRequired
    } else if transaction_logs.is_empty() {
        RecoveryState::RequiredButLogsUnavailable
    } else {
        // notatin applies only sequence-valid log entries. The public model says
        // attempted rather than claiming that every supplied entry applied.
        RecoveryState::AttemptedWithTransactionLogs
    };
    let metadata = HiveMetadata {
        schema_version: crate::REGISTRY_SCHEMA_VERSION.into(),
        identity: evidence.primary.identity.clone(),
        hive_kind,
        internal_filename: header.internal_filename,
        primary_sequence_number: DecimalU64(u64::from(header.primary_sequence_number)),
        secondary_sequence_number: DecimalU64(u64::from(header.secondary_sequence_number)),
        dirty,
        checksum_valid: header.checksum_valid,
        root_cell_offset: DecimalU64(HBIN_OFFSET + u64::from(header.root_cell_offset_relative)),
        hive_bins_data_size: DecimalU64(u64::from(header.hive_bins_data_size)),
        last_written: timestamp(header.last_written_filetime),
        recovery_state,
        transaction_logs,
        deleted_recovery_enabled: false,
        snapshot_token,
    };

    let mut builder = ParserBuilder::from_file(Cursor::new(Arc::clone(&evidence.primary.bytes)));
    if let Some(log) = &evidence.log1 {
        builder.with_transaction_log(Cursor::new(Arc::clone(&log.bytes)));
    }
    if let Some(log) = &evidence.log2 {
        builder.with_transaction_log(Cursor::new(Arc::clone(&log.bytes)));
    }
    builder.recover_deleted(false);
    let parser = builder.build().map_err(|_| RegistryError::InvalidHive)?;

    let mut keys = BTreeMap::<String, IndexedKey>::new();
    let mut total_values = 0u64;
    let mut root_path: Option<String> = None;
    let mut root_depth = u16::MAX;
    let mut parser_root_name: Option<String> = None;

    for key in ParserIterator::new(&parser) {
        cancellation.check()?;
        if keys.len() as u64 >= limits.max_keys.0 {
            return Err(RegistryError::ResourceLimit("maxKeys"));
        }
        let pretty_path = key.get_pretty_path();
        let relative_path = pretty_path.trim_matches('\\');
        if relative_path.is_empty() {
            return Err(RegistryError::InvalidHive);
        }
        let path = if pretty_path.starts_with('\\') {
            if parser_root_name.is_some() {
                return Err(RegistryError::InvalidHive);
            }
            parser_root_name = Some(relative_path.to_owned());
            relative_path.to_owned()
        } else {
            let root = parser_root_name
                .as_deref()
                .ok_or(RegistryError::InvalidHive)?;
            format!("{root}\\{relative_path}")
        };
        let depth_count = path.split('\\').count().saturating_sub(1);
        let depth =
            u16::try_from(depth_count).map_err(|_| RegistryError::ResourceLimit("maxDepth"))?;
        if depth > limits.max_depth {
            return Err(RegistryError::ResourceLimit("maxDepth"));
        }
        if depth < root_depth {
            root_depth = depth;
            root_path = Some(path.clone());
        }
        let value_count = u64::from(key.detail.number_of_key_values());
        if value_count > limits.max_values_per_key.0 {
            return Err(RegistryError::ResourceLimit("maxValuesPerKey"));
        }
        total_values = total_values
            .checked_add(value_count)
            .ok_or(RegistryError::ResourceLimit("maxValues"))?;
        if total_values > limits.max_values.0 {
            return Err(RegistryError::ResourceLimit("maxValues"));
        }

        let key_cell = ByteRange {
            offset: DecimalU64(key.file_offset_absolute as u64),
            length: DecimalU64(key.detail.size().unsigned_abs() as u64),
        };
        let base_provenance = RegistryProvenance {
            evidence: evidence.primary.identity.clone(),
            hive_kind,
            key_path: path.clone(),
            value_name: None,
            key_cell: key_cell.clone(),
            value_cell: None,
            data_ranges: Vec::new(),
        };
        let mut values = Vec::with_capacity(value_count as usize);
        let mut values_restricted = false;
        for value in key.value_iter() {
            cancellation.check()?;
            let materialized = materialize_value(
                &evidence.primary,
                hive_kind,
                &path,
                &key_cell,
                &value,
                limits,
                exposure_policy,
            );
            values_restricted |= matches!(materialized.data, RegistryValueData::Restricted { .. });
            values.push(materialized);
        }
        values.sort_by(|left, right| {
            cmp_ascii_case_insensitive(&left.display_name, &right.display_name)
                .then_with(|| left.display_name.cmp(&right.display_name))
        });
        let summary = RegistryKeySummary {
            name: key.key_name.clone(),
            path: path.clone(),
            depth,
            subkey_count: DecimalU64(u64::from(key.detail.number_of_sub_keys())),
            value_count: DecimalU64(value_count),
            last_written: timestamp(key.detail.last_key_written_date_and_time()),
            cell: key_cell,
            values_restricted,
            provenance: base_provenance,
        };
        let lookup = normalize_lookup_path(&path);
        if keys
            .insert(
                lookup,
                IndexedKey {
                    summary,
                    child_paths: Vec::new(),
                    values,
                },
            )
            .is_some()
        {
            return Err(RegistryError::InvalidHive);
        }
    }

    let root_path = root_path.ok_or(RegistryError::InvalidHive)?;
    let paths = keys
        .values()
        .map(|key| key.summary.path.clone())
        .collect::<Vec<_>>();
    for path in paths {
        if path.eq_ignore_ascii_case(&root_path) {
            continue;
        }
        let Some((parent, _)) = path.rsplit_once('\\') else {
            return Err(RegistryError::InvalidHive);
        };
        let parent_key = keys
            .get_mut(&normalize_lookup_path(parent))
            .ok_or(RegistryError::InvalidHive)?;
        parent_key.child_paths.push(path);
    }
    for key in keys.values_mut() {
        key.child_paths.sort_by(|left, right| {
            let left_name = left.rsplit('\\').next().unwrap_or(left);
            let right_name = right.rsplit('\\').next().unwrap_or(right);
            cmp_ascii_case_insensitive(left_name, right_name).then_with(|| left.cmp(right))
        });
    }

    IndexedRegistryHive::new(metadata, root_path, keys)
}

fn cmp_ascii_case_insensitive(left: &str, right: &str) -> std::cmp::Ordering {
    left.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase()))
}

fn materialize_value(
    evidence: &EvidenceBlob,
    hive_kind: HiveKind,
    key_path: &str,
    key_cell: &ByteRange,
    value: &notatin::cell_key_value::CellKeyValue,
    limits: &RegistryLimits,
    exposure_policy: &dyn RegistryExposurePolicy,
) -> RegistryValue {
    let name = value.detail.value_name();
    let display_name = if name.is_empty() {
        "(Default)".into()
    } else {
        name.clone()
    };
    let data_length = u64::from(value.detail.data_size_raw() & 0x7fff_ffff);
    let value_cell = ByteRange {
        offset: DecimalU64(value.file_offset_absolute as u64),
        length: DecimalU64(value.detail.size().unsigned_abs() as u64),
    };
    let data_ranges = if value.data_offsets_absolute.len() == 1 {
        vec![ByteRange {
            offset: DecimalU64(value.data_offsets_absolute[0] as u64),
            length: DecimalU64(data_length),
        }]
    } else {
        Vec::new()
    };
    let provenance = RegistryProvenance {
        evidence: evidence.identity.clone(),
        hive_kind,
        key_path: key_path.to_owned(),
        value_name: Some(name.clone()),
        key_cell: key_cell.clone(),
        value_cell: Some(value_cell.clone()),
        data_ranges,
    };
    let value_kind = value_kind(&value.data_type);
    let registry_type = registry_type(&value.data_type).to_owned();
    let baseline = DefaultExposurePolicy.decide(hive_kind, key_path, &name);
    let decision = match baseline {
        ExposureDecision::Restrict(_) => baseline,
        ExposureDecision::Allow => exposure_policy.decide(hive_kind, key_path, &name),
    };
    let data = match decision {
        ExposureDecision::Restrict(reason) => RegistryValueData::Restricted {
            byte_length: DecimalU64(data_length),
            reason: reason.into(),
        },
        ExposureDecision::Allow => {
            let (content, _) = value.get_content();
            materialize_content(content, &value.data_type, data_length, limits)
        }
    };
    RegistryValue {
        name,
        display_name,
        registry_type,
        value_kind,
        data,
        cell: value_cell,
        provenance,
    }
}

fn materialize_content(
    content: CellValue,
    data_type: &CellKeyValueDataTypes,
    data_length: u64,
    limits: &RegistryLimits,
) -> RegistryValueData {
    match content {
        CellValue::None => RegistryValueData::Unset,
        CellValue::String(value) => {
            let value = bounded_text(&value, data_length, limits.max_text_bytes.0 as usize);
            if matches!(data_type, CellKeyValueDataTypes::REG_EXPAND_SZ) {
                RegistryValueData::ExpandString {
                    value,
                    expanded: false,
                }
            } else {
                RegistryValueData::String { value }
            }
        }
        CellValue::MultiString(values) => {
            let original_count = values.len() as u64;
            let max_items = limits.max_multi_string_items.0 as usize;
            let mut remaining = limits.max_text_bytes.0 as usize;
            let mut output = Vec::new();
            for value in values.iter().take(max_items) {
                if remaining == 0 {
                    break;
                }
                let raw_bytes = value
                    .encode_utf16()
                    .count()
                    .saturating_add(1)
                    .saturating_mul(2) as u64;
                let text = bounded_text(value, raw_bytes, remaining);
                remaining = remaining.saturating_sub(text.text.len());
                output.push(text);
            }
            let truncated = output.len() < values.len();
            RegistryValueData::MultiString {
                values: output,
                original_count: DecimalU64(original_count),
                truncated,
            }
        }
        CellValue::U32(value) => integer_data(
            u64::from(value),
            Some(i64::from(value as i32)),
            32,
            matches!(data_type, CellKeyValueDataTypes::REG_DWORD_BIG_ENDIAN),
        ),
        CellValue::I32(value) => {
            integer_data(value as u32 as u64, Some(i64::from(value)), 32, false)
        }
        CellValue::U64(value) => integer_data(value, Some(value as i64), 64, false),
        CellValue::I64(value) => integer_data(value as u64, Some(value), 64, false),
        CellValue::Binary(bytes) => {
            let preview_len = bytes.len().min(limits.max_binary_preview_bytes.0 as usize);
            RegistryValueData::Binary {
                byte_length: DecimalU64(data_length.max(bytes.len() as u64)),
                preview_hex: (preview_len > 0).then(|| hex(&bytes[..preview_len])),
                preview_length: DecimalU64(preview_len as u64),
                truncated: preview_len < bytes.len() || (bytes.len() as u64) < data_length,
            }
        }
        CellValue::Error => RegistryValueData::DecodeError {
            byte_length: DecimalU64(data_length),
        },
    }
}

fn integer_data(
    unsigned: u64,
    signed: Option<i64>,
    bits: u8,
    big_endian: bool,
) -> RegistryValueData {
    let width = usize::from(bits / 4);
    RegistryValueData::Integer {
        unsigned_decimal: unsigned.to_string(),
        signed_decimal: signed.map(|value| value.to_string()),
        hexadecimal: format!("0x{unsigned:0width$X}"),
        bits,
        big_endian,
    }
}

fn bounded_text(value: &str, original_bytes: u64, max_bytes: usize) -> BoundedText {
    let value = value.trim_end_matches('\0');
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    BoundedText {
        text: value[..end].to_owned(),
        byte_length: DecimalU64(original_bytes),
        truncated: end < value.len(),
    }
}

fn value_kind(data_type: &CellKeyValueDataTypes) -> RegistryValueKind {
    use CellKeyValueDataTypes as T;
    match data_type {
        T::REG_NONE => RegistryValueKind::None,
        T::REG_SZ => RegistryValueKind::String,
        T::REG_EXPAND_SZ => RegistryValueKind::ExpandString,
        T::REG_MULTI_SZ => RegistryValueKind::MultiString,
        T::REG_DWORD => RegistryValueKind::Dword,
        T::REG_DWORD_BIG_ENDIAN => RegistryValueKind::DwordBigEndian,
        T::REG_QWORD => RegistryValueKind::Qword,
        T::REG_BIN => RegistryValueKind::Binary,
        T::REG_LINK => RegistryValueKind::Link,
        T::REG_RESOURCE_LIST => RegistryValueKind::ResourceList,
        T::REG_FULL_RESOURCE_DESCRIPTOR => RegistryValueKind::FullResourceDescriptor,
        T::REG_RESOURCE_REQUIREMENTS_LIST => RegistryValueKind::ResourceRequirementsList,
        T::REG_FILETIME => RegistryValueKind::Filetime,
        T::REG_UNKNOWN => RegistryValueKind::Unknown,
        _ => RegistryValueKind::Composite,
    }
}

fn registry_type(data_type: &CellKeyValueDataTypes) -> &'static str {
    use CellKeyValueDataTypes as T;
    match data_type {
        T::REG_NONE => "REG_NONE",
        T::REG_SZ => "REG_SZ",
        T::REG_EXPAND_SZ => "REG_EXPAND_SZ",
        T::REG_BIN => "REG_BINARY",
        T::REG_DWORD => "REG_DWORD",
        T::REG_DWORD_BIG_ENDIAN => "REG_DWORD_BIG_ENDIAN",
        T::REG_LINK => "REG_LINK",
        T::REG_MULTI_SZ => "REG_MULTI_SZ",
        T::REG_RESOURCE_LIST => "REG_RESOURCE_LIST",
        T::REG_FULL_RESOURCE_DESCRIPTOR => "REG_FULL_RESOURCE_DESCRIPTOR",
        T::REG_RESOURCE_REQUIREMENTS_LIST => "REG_RESOURCE_REQUIREMENTS_LIST",
        T::REG_QWORD => "REG_QWORD",
        T::REG_FILETIME => "REG_FILETIME",
        T::REG_UNKNOWN => "REG_UNKNOWN",
        _ => "REG_COMPOSITE",
    }
}

fn timestamp(raw: u64) -> RegistryTimestamp {
    RegistryTimestamp {
        raw_filetime: DecimalU64(raw),
        utc: filetime_to_rfc3339(raw),
    }
}

fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 || raw == u64::MAX {
        return None;
    }
    let unix_ticks = i128::from(raw) - FILETIME_UNIX_EPOCH;
    if unix_ticks < 0 {
        return None;
    }
    let seconds = unix_ticks / FILETIME_TICKS_PER_SECOND;
    let nanos = (unix_ticks % FILETIME_TICKS_PER_SECOND) * 100;
    let seconds = i64::try_from(seconds).ok()?;
    Utc.timestamp_opt(seconds, nanos as u32)
        .single()
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

fn classify_hive(identity: &crate::EvidenceIdentity) -> HiveKind {
    let basename = identity
        .source_path
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(&identity.display_name)
        .to_ascii_lowercase();
    match basename.as_str() {
        "system" => HiveKind::System,
        "software" => HiveKind::Software,
        "sam" => HiveKind::Sam,
        "security" => HiveKind::Security,
        "ntuser.dat" => HiveKind::NtUser,
        "usrclass.dat" => HiveKind::UsrClass,
        "components" => HiveKind::Components,
        "bcd" | "bcd-template" => HiveKind::Bcd,
        _ => HiveKind::Other,
    }
}

fn snapshot_token(evidence: &HiveEvidence) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(evidence.primary.identity.locator.case_id.as_bytes());
    hasher.update(evidence.primary.identity.locator.data_source_id.as_bytes());
    hasher.update(evidence.primary.identity.locator.file_id.as_bytes());
    hasher.update(&evidence.primary.bytes);
    for log in evidence.companions() {
        hasher.update(log.identity.file_id().as_bytes());
        hasher.update(&log.bytes);
    }
    format!("registry:v1:{}", hasher.finalize().to_hex())
}

trait EvidenceIdentityExt {
    fn file_id(&self) -> &str;
}

impl EvidenceIdentityExt for crate::EvidenceIdentity {
    fn file_id(&self) -> &str {
        &self.locator.file_id
    }
}

struct Header {
    primary_sequence_number: u32,
    secondary_sequence_number: u32,
    last_written_filetime: u64,
    root_cell_offset_relative: u32,
    hive_bins_data_size: u32,
    internal_filename: Option<String>,
    checksum_valid: bool,
}

fn parse_header(primary: &EvidenceBlob) -> Result<Header> {
    let bytes = primary.bytes.as_ref();
    if bytes.len() < BASE_BLOCK_BYTES || bytes.get(..4) != Some(b"regf") {
        return Err(RegistryError::InvalidHive);
    }
    let primary_sequence_number = le_u32(bytes, 4)?;
    let secondary_sequence_number = le_u32(bytes, 8)?;
    let last_written_filetime = le_u64(bytes, 12)?;
    let root_cell_offset_relative = le_u32(bytes, 36)?;
    let hive_bins_data_size = le_u32(bytes, 40)?;
    let stored_checksum = le_u32(bytes, 508)?;
    let calculated_checksum = calculate_checksum(&bytes[..512])?;
    let internal_filename = decode_utf16le(bytes.get(48..112).ok_or(RegistryError::InvalidHive)?)
        .filter(|value| !value.is_empty());
    let root_absolute = HBIN_OFFSET
        .checked_add(u64::from(root_cell_offset_relative))
        .ok_or(RegistryError::InvalidHive)?;
    let declared_end = HBIN_OFFSET
        .checked_add(u64::from(hive_bins_data_size))
        .ok_or(RegistryError::InvalidHive)?;
    if root_absolute >= primary.bytes.len() as u64 || declared_end > primary.bytes.len() as u64 {
        return Err(RegistryError::InvalidHive);
    }
    Ok(Header {
        primary_sequence_number,
        secondary_sequence_number,
        last_written_filetime,
        root_cell_offset_relative,
        hive_bins_data_size,
        internal_filename,
        checksum_valid: stored_checksum == calculated_checksum,
    })
}

fn calculate_checksum(bytes: &[u8]) -> Result<u32> {
    if bytes.len() < 512 {
        return Err(RegistryError::InvalidHive);
    }
    let mut checksum = 0u32;
    for offset in (0..508).step_by(4) {
        checksum ^= le_u32(bytes, offset)?;
    }
    Ok(match checksum {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        value => value,
    })
}

fn decode_utf16le(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .take_while(|unit| *unit != 0)
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&units))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or(RegistryError::InvalidHive)?;
    Ok(u32::from_le_bytes(
        value.try_into().map_err(|_| RegistryError::InvalidHive)?,
    ))
}

fn le_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let value = bytes
        .get(offset..offset + 8)
        .ok_or(RegistryError::InvalidHive)?;
    Ok(u64::from_le_bytes(
        value.try_into().map_err(|_| RegistryError::InvalidHive)?,
    ))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
