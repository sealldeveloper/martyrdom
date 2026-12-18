//! Headless evidence-backed file biography and one-hop correlation graph engine.

use std::collections::BTreeSet;

use crate::error::WorkbenchError;
use martyrdom_api::{
    AppError, NativeCore,
    models::{ArtifactQuery, ArtifactRecord, FileQuery, FileRecord},
};
use serde::Serialize;
use serde_json::Value;

const MASKED_VALUE: &str = "••••••••";
const REDACTED_VALUE: &str = "[REDACTED]";
const RESTRICTED_ARTIFACT_RECORD: &str = "Restricted artifact metadata hidden in file biography; inspect the case artifact in its dedicated view.";
const MAX_ARTIFACT_PAGES: usize = 100;
const MAX_FILE_PAGES: usize = 100;
const MAX_ARTIFACT_LINKS: usize = 1500;
const MAX_TOTAL_LINKS: usize = 2000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BiographyLink {
    pub time: Option<String>,
    pub label: String,
    pub reference: String,
    pub inferred: bool,
    pub record: Option<String>,
    pub target: Option<Box<FileRecord>>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileBiography {
    pub links: Vec<BiographyLink>,
    pub partial: bool,
    pub scanned: [usize; 2],
    pub linked_sources: BTreeSet<String>,
}

/// Keep the original timestamp for display. Only timestamps with an explicit
/// zone can be ordered on the same absolute timeline.
pub fn time_key(raw: Option<&str>) -> (u8, i64, u32) {
    let Some(raw) = raw else { return (2, 0, 0) };
    match chrono::DateTime::parse_from_rfc3339(raw) {
        Ok(t) => (0, t.timestamp(), t.timestamp_subsec_nanos()),
        Err(_) => (1, 0, 0),
    }
}

/// Classify a one-hop structural or inferred relation between two files in the same case.
pub fn relation(file: &FileRecord, other: &FileRecord) -> Option<(&'static str, bool)> {
    if file.case_id != other.case_id || file.id == other.id {
        return None;
    }
    if file.parent_id.as_ref() == Some(&other.id) {
        return Some(("Parent", false));
    }
    if other.parent_id.as_ref() == Some(&file.id) {
        return Some(("Child", false));
    }
    if let Some((a, b)) = file.hash.as_ref().zip(other.hash.as_ref())
        && !a.is_empty()
        && a.eq_ignore_ascii_case(b)
    {
        return Some(("Matching digest", false));
    }
    if file.name == other.name && file.size.is_some() && file.size == other.size {
        return Some(("Same name and size", true));
    }
    None
}

fn short(s: &str) -> String {
    s.chars().take(1024).collect()
}

fn attributes(details: &Value) -> &Value {
    details
        .get("attributes")
        .filter(|v| v.is_object())
        .unwrap_or(details)
}

fn inferred_match(path: &str, name: &str, same_source: bool, details: &Value) -> Option<&'static str> {
    let fields = attributes(details);
    for key in [
        "original_path",
        "originalPath",
        "oldPath",
        "newPath",
        "old_path",
        "new_path",
        "target_path",
        "path",
        "local_path",
    ] {
        if let Some(raw) = fields.get(key).and_then(|v| v.as_str())
            && !path.is_empty()
        {
            if raw == path {
                return Some("Exact path attribute");
            }
            if raw.contains('\\')
                && raw
                    .replace('\\', "/")
                    .eq_ignore_ascii_case(&path.replace('\\', "/"))
            {
                return Some("Normalized Windows path");
            }
        }
    }
    if same_source && !name.is_empty() {
        if let Some(rename) = fields.get("rename")
            && rename
                .get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|n| name.eq_ignore_ascii_case(n))
        {
            return match rename.get("role").and_then(|v| v.as_str()) {
                Some("old-name") => Some("Rename old name only · unpaired"),
                Some("new-name") => Some("Rename new name only · unpaired"),
                _ => Some("Rename name only · ambiguous"),
            };
        }
        if fields
            .get("original_name")
            .and_then(|v| v.as_str())
            .is_some_and(|n| name.eq_ignore_ascii_case(n))
        {
            return Some("Original filename only · verify path");
        }
    }
    None
}

fn reference(f: &FileRecord) -> String {
    format!(
        "Source {} · file {}\n{}\nAllocation: {} · digest: {}",
        f.data_source_id,
        f.id,
        short(&f.path),
        f.allocation,
        f.hash.as_deref().unwrap_or("not reported")
    )
}

// Biography links are a separate display surface from the artifact table.
// Never derive a restricted link's title, reference or time from imported
// artifact fields: even apparently harmless fields may be forged with paths,
// account IDs or a logger's private timezone. Keep these titles static.
fn restricted_artifact_title(kind: &str) -> Option<&'static str> {
    match kind {
        "cloud.onedrive_odl_record" => Some("OneDrive log code event"),
        "cloud.google_drive_sync_log_event" => Some("Legacy Google Drive log event"),
        "cloud.megasync_log_level" => Some("MEGAsync log level marker"),
        "chat.mirc_log_session" => Some("mIRC historical session header"),
        "chat.cline_message_structure" => Some("Cline message structure (offline)"),
        "cloud.syncthing_configured_folder" => Some("Syncthing folder declaration"),
        "security.keepass2_recent_vault" => Some("KeePass 2 recent vault reference"),
        "security.keepassxc_recent_vault" => Some("Last-active KeePassXC vault"),
        "cloud.dropbox_sync_root" => Some("Dropbox sync root"),
        "cloud.dropbox_sync_event" => Some("Dropbox sync event"),
        "app.teams_desktop_config" => Some("Classic Teams desktop settings"),
        "app.zoom_qos_observation" => Some("Zoom QoS sample (experimental)"),
        "chat.opencode_log_event" => Some("OpenCode log header (experimental)"),
        "app.filezilla_server_config" => Some("FileZilla saved server setting"),
        "chat.telegram_log_lifecycle" => Some("Telegram log lifecycle"),
        _ => None,
    }
}

fn skype_classic_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "chat.message"
        && (row.parser_id == "org.martyrdom.chat.skype-classic"
            || row.provenance["techniqueId"] == "org.martyrdom.chat.skype-classic"
            || row.provenance["parser"] == "org.martyrdom.chat.skype-classic"
            || row.details["attributes"]["service"] == "skype_classic")
}

fn direct_only_restricted_row(row: &ArtifactRecord) -> bool {
    skype_classic_row(row)
        || matches!(
            row.artifact_type.as_str(),
            "app.filezilla_server_config"
                | "cloud.google_drive_sync_log_event"
                | "cloud.megasync_log_level"
                | "chat.mirc_log_session"
                | "chat.cline_message_structure"
                | "app.zoom_qos_observation"
                | "chat.opencode_log_event"
        )
}

#[derive(Clone, Copy)]
struct SensitiveContext<'a> {
    artifact_type: &'a str,
    record_kind: &'a str,
    declared_secret_fields: Option<&'a Vec<Value>>,
    attributes: &'a Value,
}

impl<'a> SensitiveContext<'a> {
    fn new(row: &'a ArtifactRecord) -> Self {
        Self {
            artifact_type: &row.artifact_type,
            record_kind: row.details["attributes"]["record_kind"]
                .as_str()
                .unwrap_or_default(),
            declared_secret_fields: row.details["attributes"]["secret_fields"].as_array(),
            attributes: &row.details["attributes"],
        }
    }

    fn declares_secret(self, path: &[&str], key: &str) -> bool {
        self.declared_secret_fields.is_some_and(|fields| {
            fields.iter().filter_map(Value::as_str).any(|field| {
                let Some(declared) = declared_path(field) else {
                    return false;
                };
                normalized_path_prefix(&declared, path, key)
                    || path.is_empty()
                        && declared
                            .last()
                            .is_some_and(|part| normalized_key(part) == normalized_key(key))
            })
        })
    }
}

fn declared_path(field: &str) -> Option<Vec<String>> {
    let field = field.trim();
    if field.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    if field.starts_with('/') {
        for raw in field.split('/').skip(1) {
            let mut decoded = String::new();
            let mut chars = raw.chars();
            while let Some(character) = chars.next() {
                if character != '~' {
                    decoded.push(character);
                } else {
                    match chars.next() {
                        Some('0') => decoded.push('~'),
                        Some('1') => decoded.push('/'),
                        _ => return None,
                    }
                }
            }
            parts.push(decoded);
        }
        if parts.first().is_some_and(|part| part == "details")
            && parts.get(1).is_some_and(|part| part == "attributes")
        {
            parts.remove(0);
        }
    } else {
        let mut current = String::new();
        for character in field.chars() {
            match character {
                '.' | '/' | '[' | ']' => {
                    if !current.is_empty() {
                        parts.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(character),
            }
        }
        if !current.is_empty() {
            parts.push(current);
        }
    }
    if parts.is_empty() {
        return None;
    }
    if !matches!(
        parts.first().map(String::as_str),
        Some("attributes" | "details" | "provenance" | "title" | "value")
    ) {
        parts.insert(0, "attributes".into());
    }
    Some(parts)
}

fn normalized_path_prefix(prefix: &[String], path: &[&str], key: &str) -> bool {
    prefix.len() <= path.len() + 1
        && prefix
            .iter()
            .zip(path.iter().copied().chain(std::iter::once(key)))
            .all(|(left, right)| compact_key(left) == compact_key(right))
}

fn compact_key(key: &str) -> String {
    key.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn normalized_key(key: &str) -> String {
    key.to_ascii_lowercase().replace(['.', '-'], "_")
}

fn is_secret_metadata_key(key: &str) -> bool {
    key.ends_with("_present")
        || key.ends_with("_bytes")
        || key.ends_with("_length")
        || key.ends_with("_length_bytes")
        || key.ends_with("_count")
        || key.ends_with("_state")
        || key.ends_with("_method")
        || key.ends_with("_authenticated")
        || key.ends_with("_omitted")
        || key.ends_with("_omission_reason")
        || key.ends_with("_limit_bytes")
        || key.ends_with("_sha256")
        || matches!(key, "password_type" | "token_type" | "confidential")
}

fn fail_closed_credential_artifact(artifact_type: &str) -> bool {
    matches!(
        artifact_type,
        "os.account_credential" | "os.system_secret" | "app.credential"
    ) || artifact_type.starts_with("app.") && artifact_type.ends_with(".credential")
}

fn credential_metadata_key(key: &str) -> bool {
    matches!(key, "secretfields" | "secretfieldsredacted" | "confidential")
        || key.ends_with("present")
        || key.ends_with("bytes")
        || key.ends_with("length")
        || key.ends_with("lengthbytes")
        || key.ends_with("count")
        || key.ends_with("state")
        || key.ends_with("method")
        || key.ends_with("authenticated")
        || key.ends_with("omitted")
        || key.ends_with("omissionreason")
        || key.ends_with("limitbytes")
        || key.ends_with("sha256")
        || matches!(
            key,
            "id" | "accountid"
                | "sid"
                | "accountsid"
                | "usersid"
                | "rid"
                | "username"
                | "user"
                | "usernamevalue"
                | "account"
                | "accountname"
                | "loginname"
                | "domain"
                | "realm"
                | "kind"
                | "credentialkind"
                | "credentialtype"
                | "recordkind"
                | "passwordtype"
                | "hashtype"
                | "tokentype"
                | "state"
                | "status"
                | "decryptionstate"
                | "decryptionmethod"
                | "decryptionauthenticated"
                | "method"
                | "version"
                | "schemaversion"
                | "algorithm"
                | "encoding"
                | "valueencoding"
                | "valuebytes"
                | "hashencoding"
                | "recoveryauthenticated"
                | "authenticated"
                | "caseid"
                | "datasourceid"
                | "artifactid"
                | "fileid"
                | "sourcefileid"
                | "inputid"
                | "modulerunid"
                | "workerrunid"
                | "techniqueid"
                | "techniqueversion"
                | "parserid"
                | "parserversion"
                | "realmid"
                | "hostid"
                | "sourcekind"
                | "servicename"
                | "secretname"
                | "sourcename"
                | "sourcepath"
                | "sourcestore"
                | "profilepath"
                | "profile"
                | "profilelabel"
                | "accountlabel"
                | "application"
                | "applicationname"
                | "app"
                | "service"
                | "provider"
                | "storagekind"
                | "recordlocator"
                | "platform"
                | "origin"
                | "url"
                | "hostname"
                | "securityquestions"
                | "downstreamunlockperformed"
                | "createdat"
                | "updatedat"
                | "observedat"
                | "expiresat"
                | "datecreated"
                | "datemodified"
        )
}

fn sensitive_record_kind(record_kind: &str) -> bool {
    let kind = normalized_key(record_kind);
    [
        "card",
        "payment",
        "iban",
        "cvc",
        "cvv",
        "token",
        "autofill_ai",
        "ai_attribute",
        "generic_instrument",
        "creation_option",
    ]
    .iter()
    .any(|part| kind.contains(part))
}

fn path_has(path: &[&str], needle: &str) -> bool {
    path.iter()
        .any(|part| normalized_key(part).contains(needle))
}

fn sensitive_field(context: SensitiveContext<'_>, path: &[&str], key: &str) -> bool {
    let key = normalized_key(key);
    if matches!(
        context.artifact_type,
        "security.keepassxc_recent_vault" | "security.keepassxc_settings"
    ) {
        if path.len() == 1 && path[0] == "attributes" {
            let value = &context.attributes[key.as_str()];
            let permitted = match (context.artifact_type, key.as_str()) {
                ("security.keepassxc_recent_vault", "slot") => {
                    value.as_str() == Some("last_active_database")
                }
                (
                    "security.keepassxc_recent_vault",
                    "vault_existence_assessed" | "vault_opened",
                ) => value.as_bool() == Some(false),
                (
                    "security.keepassxc_settings",
                    "remember_last_databases" | "open_previous_databases_on_startup",
                ) => value.is_boolean(),
                ("security.keepassxc_settings", "number_of_remembered_last_databases") => {
                    value.as_u64().is_some_and(|number| number <= 100)
                }
                _ => false,
            };
            return !permitted;
        }
        if path.is_empty() && matches!(key.as_str(), "title" | "value") {
            return true;
        }
    }
    if key != "secret_fields" && context.declares_secret(path, &key) {
        return true;
    }
    if is_secret_metadata_key(&key) && !fail_closed_credential_artifact(context.artifact_type) {
        return false;
    }
    if matches!(
        key.as_str(),
        "password"
            | "password_value"
            | "decrypted_password"
            | "password_note"
            | "unknown_fields"
            | "password_note_value"
            | "note_value"
            | "card_number"
            | "decrypted_card_number"
            | "primary_account_number"
            | "pan"
            | "cvc"
            | "cvv"
            | "security_code"
            | "iban"
            | "decrypted_iban"
            | "token"
            | "decrypted_token"
            | "encrypted_token"
            | "encrypted_value"
            | "value_encrypted"
            | "secret_value"
            | "serialized_value"
            | "serialized_value_encrypted"
            | "decrypted_serialized_value"
            | "nt_hash"
            | "lm_hash"
            | "nt_hash_history"
            | "lm_hash_history"
            | "hash_value"
            | "dcc_hash"
            | "dcc1_hash"
            | "dcc2_hash"
            | "cached_domain_credential"
            | "cached_domain_verifier"
            | "security_answer"
            | "security_answers"
            | "security_answer_verifier"
            | "answer"
            | "answers"
            | "answer_verifier"
            | "password_hint"
            | "dpapi_machine_key"
            | "dpapi_user_key"
            | "dpapi_master_key"
            | "master_key"
            | "credhist"
            | "credhist_value"
            | "nlkm_key"
            | "service_password"
            | "machine_password"
            | "machine_account_password"
            | "machine_account_password_hex"
            | "cached_credential"
            | "vault_value"
            | "credential_value"
            | "nthash"
            | "lmhash"
            | "nthashhistory"
            | "lmhashhistory"
            | "hashvalue"
            | "dcchash"
            | "dcc1hash"
            | "dcc2hash"
            | "cacheddomaincredential"
            | "cacheddomainverifier"
            | "securityanswer"
            | "securityanswers"
            | "securityanswerverifier"
            | "answerverifier"
            | "passwordhint"
            | "secretvalue"
            | "dpapimachinekey"
            | "dpapiuserkey"
            | "dpapimasterkey"
            | "masterkey"
            | "credhistvalue"
            | "nlkmkey"
            | "servicepassword"
            | "machinepassword"
            | "machineaccountpassword"
            | "machineaccountpasswordhex"
            | "cachedcredential"
            | "vaultvalue"
            | "credentialvalue"
    ) {
        return true;
    }
    if key.contains("card_number")
        || key.contains("password_note")
        || key.contains("unknown_fields")
        || key.contains("stored_cvc")
        || key.contains("stored_cvv")
        || key.contains("serialized_value")
        || key.ends_with("_token")
    {
        return true;
    }
    if fail_closed_credential_artifact(context.artifact_type) {
        let metadata_key = path
            .iter()
            .skip(1)
            .find(|part| !part.bytes().all(|byte| byte.is_ascii_digit()))
            .map(|part| compact_key(part))
            .unwrap_or_else(|| compact_key(&key));
        return !credential_metadata_key(&metadata_key);
    }
    if context.artifact_type == "web.cookie" && key == "value" {
        return true;
    }
    if matches!(
        context.artifact_type,
        "os.account_credential" | "os.system_secret"
    ) && (matches!(key.as_str(), "value" | "data" | "secret")
        || key.ends_with("_password")
        || key.ends_with("_credential")
        || key.ends_with("_answer")
        || key.ends_with("_answers")
        || key.ends_with("_key")
        || key.ends_with("_hash"))
    {
        return true;
    }
    if (context.artifact_type == "web.login" || context.artifact_type.contains("password_note"))
        && (key == "note"
            || key == "value"
                && (path_has(path, "password_note")
                    || normalized_key(context.record_kind).contains("password_note")))
    {
        return true;
    }
    if (context.artifact_type == "web.autofill" || context.artifact_type.contains("payment"))
        && sensitive_record_kind(context.record_kind)
        && matches!(key.as_str(), "value" | "decrypted_value" | "secret")
    {
        return true;
    }
    (path_has(path, "local_iban")
        || path_has(path, "stored_cvc")
        || path_has(path, "stored_cvv")
        || path_has(path, "token_service")
        || path_has(path, "autofill_ai")
        || path_has(path, "payment_instrument"))
        && matches!(key.as_str(), "value" | "decrypted_value" | "secret" | "data")
}

fn candidate_is_sensitive(row: &ArtifactRecord, candidate: &str) -> bool {
    fn contains<'a>(
        value: &'a Value,
        candidate: &str,
        context: SensitiveContext<'_>,
        path: &mut Vec<&'a str>,
    ) -> bool {
        match value {
            Value::Object(object) => object.iter().any(|(key, value)| {
                if value.as_str() == Some(candidate) && sensitive_field(context, path, key) {
                    return true;
                }
                path.push(key.as_str());
                let found = contains(value, candidate, context, path);
                path.pop();
                found
            }),
            Value::Array(array) => array
                .iter()
                .any(|value| contains(value, candidate, context, path)),
            _ => false,
        }
    }
    !candidate.is_empty()
        && contains(
            &row.details,
            candidate,
            SensitiveContext::new(row),
            &mut Vec::new(),
        )
}

fn sensitive_artifact(row: &ArtifactRecord) -> bool {
    matches!(
        row.artifact_type.as_str(),
        "web.cookie"
            | "web.login"
            | "os.account_credential"
            | "os.system_secret"
            | "app.credential"
    ) || row.artifact_type.starts_with("app.") && row.artifact_type.ends_with(".credential")
        || matches!(
            row.artifact_type.as_str(),
            "security.keepassxc_recent_vault" | "security.keepassxc_settings"
        )
        || row.artifact_type.contains("password_note")
        || row.artifact_type.contains("payment")
        || row.artifact_type == "web.autofill"
            && sensitive_record_kind(SensitiveContext::new(row).record_kind)
}

fn redacted_json<'a>(
    value: &'a Value,
    context: SensitiveContext<'_>,
    path: &mut Vec<&'a str>,
) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, value)| {
                    let value = if sensitive_field(context, path, key) && !value.is_null() {
                        Value::String(REDACTED_VALUE.into())
                    } else {
                        path.push(key.as_str());
                        let redacted = redacted_json(value, context, path);
                        path.pop();
                        redacted
                    };
                    (key.clone(), value)
                })
                .collect(),
        ),
        Value::Array(array) => Value::Array(
            array
                .iter()
                .map(|value| redacted_json(value, context, path))
                .collect(),
        ),
        _ => value.clone(),
    }
}

fn safe_title(row: &ArtifactRecord) -> &str {
    if row.artifact_type == "security.keepassxc_settings" {
        return "KeePassXC recent-vault settings";
    }
    if matches!(
        row.artifact_type.as_str(),
        "security.keepassxc_recent_vault" | "security.keepassxc_settings"
    ) || candidate_is_sensitive(row, &row.title)
    {
        MASKED_VALUE
    } else {
        &row.title
    }
}

fn safe_value(row: &ArtifactRecord) -> &str {
    if row.artifact_type == "security.keepassxc_settings" {
        return "Configuration only";
    }
    if sensitive_artifact(row) || candidate_is_sensitive(row, &row.value) {
        MASKED_VALUE
    } else {
        &row.value
    }
}

/// Format an artifact record with all secret/sensitive fields redacted and bounded at 16 KiB.
pub fn redacted_record(row: &ArtifactRecord) -> String {
    const LIMIT: usize = 16 * 1024;
    if skype_classic_row(row) || restricted_artifact_title(&row.artifact_type).is_some() {
        return RESTRICTED_ARTIFACT_RECORD.to_owned();
    }
    let context = SensitiveContext::new(row);
    let title = if matches!(
        row.artifact_type.as_str(),
        "security.keepassxc_recent_vault" | "security.keepassxc_settings"
    ) || candidate_is_sensitive(row, &row.title)
    {
        REDACTED_VALUE
    } else {
        &row.title
    };
    let value = if sensitive_artifact(row) || candidate_is_sensitive(row, &row.value) {
        REDACTED_VALUE
    } else {
        &row.value
    };
    let details = redacted_json(&row.details, context, &mut Vec::new());
    let provenance = redacted_json(&row.provenance, context, &mut vec!["provenance"]);
    let mut record = format!(
        "{}\n{}\n{}\n{details:#}\n{provenance:#}",
        row.artifact_type, title, value
    );
    if record.len() > LIMIT {
        let mut end = LIMIT;
        while !record.is_char_boundary(end) {
            end -= 1;
        }
        record.truncate(end);
        record.push_str("\n… indexed record truncated at 16 KiB");
    }
    record
}

fn artifact_link(a: &ArtifactRecord, reason: &str, direct: bool) -> BiographyLink {
    // chat.message is shared by other parsers. Restrict only the legacy Skype
    // worker/service; never interpolate its private body, identity, provenance,
    // source path, IDs or forged time into a separate file-biography link.
    let title = if skype_classic_row(a) {
        Some("Skype classic message (offline snapshot)")
    } else {
        restricted_artifact_title(&a.artifact_type)
    };
    if let Some(title) = title {
        return BiographyLink {
            target: None,
            record: Some(RESTRICTED_ARTIFACT_RECORD.into()),
            time: None,
            label: format!("{} · {title}", a.artifact_type),
            inferred: !direct,
            reference: format!(
                "{reason} · {title} · Restricted assessment; private artifact metadata hidden"
            ),
        };
    }
    let context = SensitiveContext::new(a);
    let attr_path: &[&str] = if a.details.get("attributes").is_some_and(Value::is_object) {
        &["attributes"]
    } else {
        &[]
    };
    let mut detail = String::new();
    if let Some(fields) = attributes(&a.details).as_object() {
        for key in [
            "oldPath",
            "newPath",
            "oldName",
            "newName",
            "originalPath",
            "original_path",
            "original_name",
            "original_size",
            "deletedAt",
            "deletion_time",
            "reason",
            "action",
            "event",
            "application",
            "latitude",
            "longitude",
            "deviceName",
        ] {
            if let Some(v) = fields.get(key)
                && (v.is_string() || v.is_number())
                && !sensitive_field(context, attr_path, key)
            {
                detail.push_str(&format!("\n{key}: {}", short(&v.to_string())));
            }
        }
    }
    let title = safe_title(a);
    let value = safe_value(a);
    BiographyLink {
        target: None,
        record: Some(redacted_record(a)),
        time: a.timestamp.clone(),
        label: format!("{} · {}", a.artifact_type, short(title)),
        inferred: !direct,
        reference: format!(
            "{reason} · source {} · artifact {}\n{} · {} {}\n{}{}",
            a.data_source_id,
            a.id,
            short(&a.source),
            a.parser_id,
            a.parser_version,
            short(value),
            detail
        ),
    }
}

fn find_file(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
) -> Result<FileRecord, WorkbenchError> {
    if case_id.is_empty() || file_id.is_empty() {
        return Err(WorkbenchError::invalid_arg(
            "Case ID and file ID are required",
        ));
    }
    core.get_file(case_id, file_id).map_err(|e| match e {
        AppError::NotFound(ref what) if what == "file" => {
            WorkbenchError::not_found(format!("File {file_id} not found in case {case_id}"))
        }
        other => WorkbenchError::from(other),
    })
}

pub fn run(core: &NativeCore, case_id: &str, file_id: &str) -> Result<FileBiography, String> {
    run_cancellable(core, case_id, file_id, None).map_err(|e| e.to_string())
}

pub fn run_cancellable(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    canceled: Option<&dyn Fn() -> bool>,
) -> Result<FileBiography, WorkbenchError> {
    if canceled.is_some_and(|check| check()) {
        return Err(WorkbenchError::canceled());
    }
    let file = find_file(core, case_id, file_id)?;
    run_for_file_cancellable(core, &file, canceled)
}

pub fn run_for_file(core: &NativeCore, file: &FileRecord) -> Result<FileBiography, String> {
    run_for_file_cancellable(core, file, None).map_err(|e| e.to_string())
}

pub fn run_for_file_cancellable(
    core: &NativeCore,
    file: &FileRecord,
    canceled: Option<&dyn Fn() -> bool>,
) -> Result<FileBiography, WorkbenchError> {
    if canceled.is_some_and(|check| check()) {
        return Err(WorkbenchError::canceled());
    }
    let mut history = FileBiography::default();
    for (label, stamp) in [
        ("Created", &file.created_at),
        ("Modified", &file.modified_at),
        ("Accessed", &file.accessed_at),
    ] {
        if stamp.is_some() {
            history.links.push(BiographyLink {
                time: stamp.clone(),
                label: label.into(),
                reference: reference(file),
                inferred: false,
                record: None,
                target: None,
            });
        }
    }
    let mut cursor = None;
    for page_num in 1..=(MAX_ARTIFACT_PAGES as u64) {
        if canceled.is_some_and(|check| check()) {
            return Err(WorkbenchError::canceled());
        }
        let page = core.list_artifacts(
            &file.case_id,
            ArtifactQuery {
                page: Some(page_num),
                cursor: cursor.take(),
                limit: Some(250),
                ..Default::default()
            },
        )?;
        for a in page.items {
            if a.case_id != file.case_id {
                return Err(WorkbenchError::conflict("Artifact scope changed"));
            }
            history.scanned[0] += 1;
            let direct =
                a.file_id.as_ref() == Some(&file.id) && a.data_source_id == file.data_source_id;
            // Private Skype messages, FileZilla settings, Drive and MEGAsync
            // logs, and mIRC session headers carry arbitrary paths/imported
            // fields, not correlation claims. Trust only direct file IDs.
            if !direct && direct_only_restricted_row(&a) {
                continue;
            }
            let reason = if direct {
                "Indexed file reference"
            } else if !file.path.is_empty() && (a.value == file.path || a.source == file.path) {
                "Path match only"
            } else if let Some(reason) = inferred_match(
                &file.path,
                &file.name,
                a.data_source_id == file.data_source_id,
                &a.details,
            ) {
                reason
            } else {
                continue;
            };
            if history.links.len() >= MAX_ARTIFACT_LINKS {
                history.partial = true;
                break;
            }
            history.linked_sources.insert(a.data_source_id.clone());
            history.links.push(artifact_link(&a, reason, direct));
        }
        cursor = page.next_cursor;
        if cursor.is_none() || history.partial {
            break;
        }
    }
    history.partial |= cursor.is_some();
    cursor = None;
    for page_num in 1..=(MAX_FILE_PAGES as u64) {
        if canceled.is_some_and(|check| check()) {
            return Err(WorkbenchError::canceled());
        }
        let page = core.list_files(
            &file.case_id,
            FileQuery {
                page: Some(page_num),
                cursor: cursor.take(),
                limit: Some(500),
                ..Default::default()
            },
        )?;
        for other in page.items {
            history.scanned[1] += 1;
            if let Some((reason, inferred)) = relation(file, &other) {
                if history.links.len() >= MAX_TOTAL_LINKS {
                    history.partial = true;
                    break;
                }
                history.linked_sources.insert(other.data_source_id.clone());
                history.links.push(BiographyLink {
                    time: None,
                    label: format!("{reason} · {}", short(&other.name)),
                    reference: reference(&other),
                    inferred,
                    record: None,
                    target: Some(Box::new(other)),
                });
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() || history.links.len() >= MAX_TOTAL_LINKS {
            break;
        }
    }
    history.partial |= cursor.is_some();
    history
        .links
        .sort_by_cached_key(|l| time_key(l.time.as_deref()));
    Ok(history)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn forged_restricted_artifact(kind: &str) -> ArtifactRecord {
        ArtifactRecord {
            id: "PRIVATE-ARTIFACT-ID".into(),
            case_id: "fixture".into(),
            data_source_id: "PRIVATE-SOURCE-ID".into(),
            file_id: Some("PRIVATE-FILE-ID".into()),
            artifact_type: kind.into(),
            title: "PRIVATE-TITLE /Users/person/private".into(),
            value: "PRIVATE-VALUE /Users/person/private".into(),
            source: "/Users/person/PRIVATE-SOURCE-PATH".into(),
            timestamp: Some("2026-04-03T01:02:03+09:30".into()),
            domain: Some("PRIVATE-DOMAIN".into()),
            details: json!({"attributes": {
                "oldPath": "PRIVATE-OLD-PATH", "newPath": "PRIVATE-NEW-PATH",
                "event": "PRIVATE-EVENT", "logger_timezone": "PRIVATE-LOGGER-TIMEZONE",
                "local_path": "PRIVATE-LOCAL-PATH", "folder_id": "PRIVATE-FOLDER-ID"
            }}),
            parser_id: "PRIVATE-PARSER-ID".into(),
            parser_version: "PRIVATE-PARSER-VERSION".into(),
            provenance: json!({"logger_timezone": "PRIVATE-PROVENANCE-TIMEZONE"}),
        }
    }

    #[test]
    fn restricted_artifact_links_exclude_forged_private_fields_and_time() {
        for kind in [
            "cloud.onedrive_odl_record",
            "cloud.syncthing_configured_folder",
            "security.keepass2_recent_vault",
            "security.keepassxc_recent_vault",
            "cloud.dropbox_sync_root",
            "cloud.dropbox_sync_event",
            "app.teams_desktop_config",
            "app.zoom_qos_observation",
            "chat.opencode_log_event",
            "chat.telegram_log_lifecycle",
            "app.filezilla_server_config",
            "cloud.google_drive_sync_log_event",
            "cloud.megasync_log_level",
            "chat.mirc_log_session",
            "chat.cline_message_structure",
        ] {
            let artifact = forged_restricted_artifact(kind);
            for direct in [true, false] {
                let reason = if direct {
                    "Indexed file reference"
                } else {
                    "Path match only"
                };
                let link = artifact_link(&artifact, reason, direct);
                assert_eq!(link.inferred, !direct, "{kind}");
                assert_eq!(link.time, None, "{kind}");
                assert_eq!(
                    link.label,
                    format!("{kind} · {}", restricted_artifact_title(kind).unwrap())
                );
                assert!(link.reference.starts_with(reason), "{kind}");
                assert!(link.reference.contains("Restricted assessment"), "{kind}");
                assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD), "{kind}");
                let visible = format!(
                    "{}\n{}\n{}\n{}",
                    link.label,
                    link.reference,
                    link.time.as_deref().unwrap_or(""),
                    link.record.as_deref().unwrap_or("")
                );
                for private in [
                    "PRIVATE-",
                    "/Users/person/",
                    "+09:30",
                    "2026-04-03",
                    "logger_timezone",
                    "oldPath",
                    "newPath",
                    "local_path",
                ] {
                    assert!(!visible.contains(private), "{kind} exposed {private} in link");
                }
            }
        }
    }

    #[test]
    fn skype_classic_links_hide_body_profile_ids_and_forged_time() {
        let mut row = forged_restricted_artifact("chat.message");
        row.parser_id = "org.martyrdom.chat.skype-classic".into();
        row.details["attributes"]["service"] = json!("skype_classic");
        row.details["attributes"]["body"] = json!("PRIVATE-CHAT-BODY");
        for direct in [true, false] {
            let reason = if direct {
                "Indexed file reference"
            } else {
                "Path match only"
            };
            let link = artifact_link(&row, reason, direct);
            assert_eq!(link.inferred, !direct);
            assert_eq!(link.time, None);
            assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD));
            assert_eq!(link.label, "chat.message · Skype classic message (offline snapshot)");
        }
        row.parser_id = "other-chat-worker".into();
        row.details["attributes"]["service"] = json!("other_chat");
        assert!(artifact_link(&row, "Indexed file reference", true).time.is_some());
    }

    #[test]
    fn credential_secrets_are_redacted_in_records() {
        let mut row = forged_restricted_artifact("web.login");
        row.value = "super-secret-password".into();
        row.details = json!({"attributes": {"username": "alice", "password": "super-secret-password"}});
        let link = artifact_link(&row, "Indexed file reference", true);
        let record = link.record.unwrap();
        assert!(!record.contains("super-secret-password"));
        assert!(!link.reference.contains("super-secret-password"));
        assert!(record.contains(REDACTED_VALUE));
    }

    #[test]
    fn orders_by_instant_without_guessing_a_zone() {
        let first = time_key(Some("2026-04-03T01:00:00+03:00"));
        assert_eq!(first, time_key(Some("2026-04-02T22:00:00Z")));
        assert!(first < time_key(Some("2026-04-02T22:00:00.001Z")));
        assert!(first < time_key(Some("2026-04-02T23:00:00Z")));
        assert!(first < time_key(Some("2026-01-01 01:00:00")));
        assert!(time_key(Some("unknown")) < time_key(None));
    }

    #[test]
    fn nested_recycle_metadata_and_unpaired_rename() {
        let recycle = json!({"attributes":{"original_path":"C:\\Docs\\Note.txt", "original_name":"Note.txt"}});
        assert_eq!(
            inferred_match("c:/docs/note.txt", "note.txt", true, &recycle),
            Some("Normalized Windows path")
        );
        assert_eq!(inferred_match("elsewhere", "note.txt", false, &recycle), None);
        let rename = json!({"rename":{"role":"old-name","name":"Note.txt","paired":false}});
        assert_eq!(
            inferred_match("elsewhere", "note.txt", true, &rename),
            Some("Rename old name only · unpaired")
        );
        assert_eq!(inferred_match("elsewhere", "different", true, &rename), None);
        assert_eq!(inferred_match("elsewhere", "note.txt", false, &rename), None);
    }
}
