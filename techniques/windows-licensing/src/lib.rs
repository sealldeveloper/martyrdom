use notatin::{cell_key_node::CellKeyNode, cell_value::CellValue, parser_builder::ParserBuilder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub const ID: &str = "org.martyrdom.windows.licensing";
pub const MAX_BYTES: usize = (isize::MAX - 1) as usize;
const MAX_TEXT: usize = 4096;
const CURRENT: &str = r"Microsoft\Windows NT\CurrentVersion";
const SPP: &str = r"Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform";
type Result<T> = std::result::Result<T, &'static str>;
#[derive(Clone, Debug)]
pub struct RegistryValue {
    pub value: CellValue,
    pub offset: usize,
}
pub type Values = BTreeMap<String, RegistryValue>;
fn check(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        Err("cancelled")
    } else {
        Ok(())
    }
}

fn open_regular(path: &Path, limit: usize) -> Result<(File, fs::Metadata)> {
    let before = fs::symlink_metadata(path).map_err(|_| "cannot stat staged registry input")?;
    if !before.is_file() || before.file_type().is_symlink() || before.len() > limit as u64 {
        return Err("input must be a bounded regular non-symlink file");
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        // Per-open access-time suppression is Linux-specific. Other Unix hosts
        // require a read-only or no-atime evidence mount to preserve timestamps.
        #[cfg(target_os = "linux")]
        let flags = flags | libc::O_NOATIME;
        options.custom_flags(flags);
    }
    let file = options
        .open(path)
        .map_err(|_| "cannot open staged registry input read-only")?;
    let after = file
        .metadata()
        .map_err(|_| "cannot stat opened registry input")?;
    if !after.is_file() || after.len() != before.len() {
        return Err("input changed during open");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.ino() != after.ino() || before.dev() != after.dev() {
            return Err("input identity changed");
        }
    }
    Ok((file, after))
}
fn values(key: &CellKeyNode) -> Result<Values> {
    let mut result = BTreeMap::new();
    for item in key.value_iter().take(257) {
        if result.len() >= 256 {
            return Err("selected registry key exceeds value-count limit");
        }
        let name = item.detail.value_name();
        if name.len() > 1024 {
            return Err("registry value name exceeds limit");
        }
        let (value, _) = item.get_content();
        let lower = name.to_ascii_lowercase();
        if result
            .insert(
                lower,
                RegistryValue {
                    value,
                    offset: item.file_offset_absolute,
                },
            )
            .is_some()
        {
            return Err("ambiguous duplicate registry value");
        }
    }
    Ok(result)
}
fn text_lower(values: &Values, lower_name: &str) -> Result<Option<String>> {
    let Some(item) = values.get(lower_name) else {
        return Ok(None);
    };
    let value = match &item.value {
        CellValue::String(s) => s.trim_end_matches('\0').to_owned(),
        CellValue::U32(n) => n.to_string(),
        CellValue::U64(n) => n.to_string(),
        _ => return Ok(None),
    };
    if value.len() > MAX_TEXT
        || value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Err("licensing text exceeds bounds");
    }
    Ok(Some(value))
}
fn field_provenance_offset(offset: Option<usize>, name: &str, path: &str) -> Value {
    json!({"registryPath":path,"valueName":name,"valueCellOffset":offset,"offsetMeaning":"value-cell start, not exact decoded-data byte range"})
}
fn artifact(
    kind: &str,
    source: &str,
    locator: &str,
    raw_time: u64,
    fields: Value,
    sensitivity: &str,
) -> Value {
    json!({"type":kind,"category":"software","sensitivity":sensitivity,"attributes":fields,
        "provenance":{"source":source,"parser":ID,"parserVersion":"martyrdom-windows-licensing/1",
        "registryPath":locator,"registryLastWrittenFiletime":raw_time.to_string(),"format":"windows_registry_software","schemaVersion":"1"}})
}

pub fn valid_product_key(value: &str) -> bool {
    value.len() == 29
        && value.bytes().enumerate().all(|(i, b)| {
            if [5, 11, 17, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_uppercase() || b.is_ascii_digit()
            }
        })
}
/// The legacy 15-byte base-24 representation is interpreted only when the hive
/// explicitly identifies a pre-Windows-8 OS version. It is a configured key,
/// not proof of activation, a transferable license or an OEM firmware key.
pub fn decode_legacy_product_id(bytes: &[u8], version: &str) -> Option<String> {
    if !["5.0", "5.1", "5.2", "6.0", "6.1"].contains(&version)
        || bytes.len() < 67
        || bytes.len() > 64 * 1024
    {
        return None;
    }
    let raw = &bytes[52..67];
    if raw.iter().all(|b| *b == 0) {
        return None;
    }
    let mut encoded = [0u8; 16];
    encoded[..15].copy_from_slice(raw);
    let mut number = u128::from_le_bytes(encoded);
    let alphabet = b"BCDFGHJKMPQRTVWXY2346789";
    let mut key = [0u8; 25];
    for i in (0..25).rev() {
        key[i] = alphabet[(number % 24) as usize];
        number /= 24;
    }
    let text = std::str::from_utf8(&key).ok()?;
    let mut formatted = String::with_capacity(29);
    for i in 0..5 {
        if i > 0 {
            formatted.push('-');
        }
        formatted.push_str(&text[i * 5..i * 5 + 5]);
    }
    Some(formatted)
}

pub fn parse_values(
    current: &Values,
    spp: &Values,
    source: &str,
    current_time: u64,
    spp_time: u64,
    transaction_logs: &[String],
) -> Result<Vec<Value>> {
    let mut fields = serde_json::Map::new();
    let mut origins = serde_json::Map::new();
    for (name, lower_name, target) in [
        ("ProductName", "productname", "productName"),
        ("EditionID", "editionid", "editionId"),
        ("InstallationType", "installationtype", "installationType"),
        ("DisplayVersion", "displayversion", "displayVersion"),
        ("CurrentVersion", "currentversion", "currentVersion"),
        ("CurrentBuildNumber", "currentbuildnumber", "buildNumber"),
        ("BuildLabEx", "buildlabex", "buildLabEx"),
        ("ProductId", "productid", "productId"),
        ("RegisteredOwner", "registeredowner", "registeredOwner"),
        (
            "RegisteredOrganization",
            "registeredorganization",
            "registeredOrganization",
        ),
    ] {
        fields.insert(
            target.into(),
            text_lower(current, lower_name)?
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        if let Some(item) = current.get(lower_name) {
            origins.insert(
                target.into(),
                field_provenance_offset(Some(item.offset), name, CURRENT),
            );
        }
    }
    fields.insert("fieldSources".into(), Value::Object(origins));
    fields.insert("activationValidity".into(), json!("not_assessed"));
    fields.insert(
        "licenseOwnershipOrTransferability".into(),
        json!("not_assessed"),
    );
    fields.insert("transactionLogNames".into(), json!(transaction_logs));
    let mut output = vec![artifact(
        "os.licensing_installation",
        source,
        CURRENT,
        current_time,
        Value::Object(fields),
        "private",
    )];
    let mut keys = 0;
    if let Some(raw) = text_lower(spp, "backupproductkeydefault")? {
        let candidate = raw.trim().to_ascii_uppercase();
        let spp_offset = spp.get("backupproductkeydefault").map(|v| v.offset);
        if valid_product_key(&candidate) {
            output.push(artifact("os.software_license",source,SPP,spp_time,json!({"productKey":candidate,"recoveryMethod":"registry_backup_product_key","keySource":field_provenance_offset(spp_offset,"BackupProductKeyDefault",SPP),"activationValidity":"not_assessed","genericOrInstalledKey":"not_assessed","licenseOwnershipOrTransferability":"not_assessed","recovered":true}),"secret"));
            keys += 1;
        } else {
            output.push(artifact("os.software_license",source,SPP,spp_time,json!({"productKey":null,"recoveryMethod":"registry_backup_product_key","keySource":field_provenance_offset(spp_offset,"BackupProductKeyDefault",SPP),"recovered":false,"reason":"stored_value_is_not_a_supported_5x5_key","activationValidity":"not_assessed"}),"private"));
        }
    }
    if let Some(item) = current.get("digitalproductid") {
        if let CellValue::Binary(bytes) = &item.value {
            if bytes.len() > 64 * 1024 {
                return Err("DigitalProductId exceeds bound");
            }
            let version = text_lower(current, "currentversion")?.unwrap_or_default();
            let key = decode_legacy_product_id(bytes, &version);
            let recovered = key.is_some();
            if recovered {
                keys += 1;
            }
            output.push(artifact("os.software_license",source,CURRENT,current_time,json!({"productKey":key,"recoveryMethod":"legacy_digital_product_id","keySource":field_provenance_offset(Some(item.offset),"DigitalProductId",CURRENT),"digitalProductIdBytes":bytes.len(),"digitalProductIdSha256":format!("{:x}",Sha256::digest(bytes)),"recovered":recovered,"reason":if recovered{"legacy_version_gated_decode"}else{"unsupported_version_or_encoding"},"activationValidity":"not_assessed","genericOrInstalledKey":"not_assessed","licenseOwnershipOrTransferability":"not_assessed"}),if recovered{"secret"}else{"private"}));
        }
    }
    output[0]["attributes"]["recoveredKeyCount"] = json!(keys);
    Ok(output)
}

pub fn audit_file_limited(
    path: &Path,
    source: &str,
    _object: Option<&Value>,
    cancelled: &AtomicBool,
    limit: usize,
    companions: &[std::path::PathBuf],
) -> Result<Vec<Value>> {
    check(cancelled)?;
    if limit < 4096
        || limit > MAX_BYTES
        || source.len() > 4096
        || source.chars().any(char::is_control)
    {
        return Err("invalid input bound or source provenance");
    }
    let (mut file, before) = open_regular(path, limit)?;
    let mut header = [0; 4096];
    file.read_exact(&mut header)
        .map_err(|_| "short registry header")?;
    if &header[..4] != b"regf" {
        return Err("not a registry hive");
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "hive seek failed")?;
    // Preserve an independent handle to check identity/size after parser work.
    let identity = file.try_clone().map_err(|_| "cannot clone hive handle")?;
    let mut builder = ParserBuilder::from_file(file);
    builder.recover_deleted(false);
    let basename = path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("invalid hive basename")?;
    let mut total = before.len();
    let mut logs = Vec::new();
    let mut seen_logs = std::collections::BTreeSet::new();
    if companions.len() > 2 {
        return Err("only LOG1/LOG2 companions are supported");
    }
    for companion in companions {
        if companion.parent() != path.parent() {
            return Err("transaction log is not adjacent to hive");
        }
        let name = companion
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or("invalid log name")?;
        if ![format!("{basename}.LOG1"), format!("{basename}.LOG2")]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
            || !seen_logs.insert(name.to_ascii_lowercase())
        {
            return Err("unrecognized or duplicate transaction log");
        }
        let (log, log_meta) = open_regular(companion, limit)?;
        let size = log_meta.len();
        total = total.checked_add(size).ok_or("log byte overflow")?;
        if total > limit as u64 {
            return Err("hive and log aggregate exceeds input bound");
        }
        if size > 0 {
            builder.with_transaction_log(log);
            logs.push(name.to_owned());
        }
    }
    check(cancelled)?;
    let mut parser = builder
        .build()
        .map_err(|_| "registry parser rejected hive or transaction logs")?;
    let current = parser
        .get_key(CURRENT, false)
        .map_err(|_| "cannot query Windows licensing key")?
        .ok_or("Windows CurrentVersion key not present")?;
    let current_values = values(&current)?;
    let mut spp_values = Values::new();
    let mut spp_time = 0;
    if let Some(key) = parser
        .get_key(SPP, false)
        .map_err(|_| "cannot query protection platform key")?
    {
        spp_time = key.detail.last_key_written_date_and_time();
        spp_values = values(&key)?;
    }
    check(cancelled)?;
    let mut artifacts = parse_values(
        &current_values,
        &spp_values,
        source,
        current.detail.last_key_written_date_and_time(),
        spp_time,
        &logs,
    )?;
    let dirty = header[4..8] != header[8..12];
    for artifact in &mut artifacts {
        artifact["provenance"]["originalHiveDirty"] = json!(dirty);
        artifact["provenance"]["transactionLogNames"] = json!(logs);
    }
    let after = identity.metadata().map_err(|_| "cannot restat hive")?;
    if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
        return Err("hive changed during parsing");
    }
    check(cancelled)?;
    Ok(artifacts)
}
