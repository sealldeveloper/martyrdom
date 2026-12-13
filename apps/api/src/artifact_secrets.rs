use postmortem_core::models::{
    ArtifactRecord, ArtifactSecretReveal, ArtifactSecretValue,
};
use serde_json::Value;

use crate::error::{AppError, AppResult};

const REDACTED_VALUE: &str = "[REDACTED]";
const MAX_FIELD_PATH_BYTES: usize = 4 * 1024;
const MAX_FIELD_PATH_SEGMENTS: usize = 64;
const MAX_REVEALED_VALUE_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
struct SecretContext {
    artifact_type: String,
    record_kind: String,
    declared: Vec<Vec<String>>,
}

impl SecretContext {
    fn new(record: &ArtifactRecord) -> Self {
        Self {
            artifact_type: record.artifact_type.clone(),
            record_kind: record
                .details
                .get("attributes")
                .and_then(|attributes| attributes.get("record_kind"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            declared: declared_secret_paths(&record.details),
        }
    }
}

/// Apply the canonical recursive secret classifier to every generic artifact
/// response. The same classifier gates exact reveals below.
pub(crate) fn redact_artifact_for_generic_read(record: &mut ArtifactRecord) -> bool {
    let context = SecretContext::new(record);
    let mut redacted_values = Vec::new();
    let mut redacted = false;

    if let Some(details) = record.details.as_object_mut() {
        for (name, value) in details.iter_mut() {
            let mut path = if name == "attributes" {
                vec!["attributes".to_owned()]
            } else {
                vec!["details".to_owned(), name.clone()]
            };
            redacted |= redact_tree(value, &context, &mut path, &mut redacted_values);
        }
    }
    let mut provenance_path = vec!["provenance".to_owned()];
    redacted |= redact_tree(
        &mut record.provenance,
        &context,
        &mut provenance_path,
        &mut redacted_values,
    );
    if sensitive_path(&context, &["title".into()]) {
        redacted_values.push(record.title.clone());
        record.title = REDACTED_VALUE.into();
        redacted = true;
    }
    if sensitive_path(&context, &["value".into()]) {
        redacted_values.push(record.value.clone());
        record.value = REDACTED_VALUE.into();
        redacted = true;
    }

    // A producer must never duplicate a recovered value into a summary or
    // provenance label. Remove exact/embedded copies even when their key has a
    // harmless name; exact reveal remains confined to the classified field.
    redact_matching_strings(&mut record.details, &redacted_values, &mut redacted);
    redact_matching_strings(&mut record.provenance, &redacted_values, &mut redacted);
    if contains_secret(&record.title, &redacted_values) {
        record.title = REDACTED_VALUE.into();
        redacted = true;
    }
    if contains_secret(&record.value, &redacted_values) {
        record.value = REDACTED_VALUE.into();
        redacted = true;
    }
    if redacted
        && let Some(attributes) = record
            .details
            .get_mut("attributes")
            .and_then(Value::as_object_mut)
    {
        attributes.insert("secret_fields_redacted".into(), Value::Bool(true));
    }
    redacted
}

/// Reveal exactly one classified JSON field from one current artifact. The
/// account-scoped contract remains preferred for associated credentials, while
/// this one-field contract also covers orphan credentials and system secrets.
pub(crate) fn reveal_artifact_secret(
    record: &ArtifactRecord,
    requested_path: &str,
) -> AppResult<ArtifactSecretReveal> {
    let path = parse_requested_path(requested_path)?;
    let context = SecretContext::new(record);
    let value = resolve_path(record, &path)
        .filter(|value| !value.is_null())
        .ok_or_else(|| AppError::NotFound("artifact secret field".into()))?;
    if !sensitive_path(&context, &path)
        && !duplicates_classified_secret(record, &value)
    {
        return Err(AppError::BadRequest(
            "the requested artifact field is not classified as sensitive".into(),
        ));
    }
    let encoded = serde_json::to_vec(&value)?;
    if encoded.len() > MAX_REVEALED_VALUE_BYTES {
        return Err(AppError::PayloadTooLarge(
            "artifact secret field exceeds the reveal limit".into(),
        ));
    }
    Ok(ArtifactSecretReveal {
        artifact_id: record.id.clone(),
        data_source_id: record.data_source_id.clone(),
        field_path: encode_pointer(&path),
        value: ArtifactSecretValue::new(value),
    })
}

fn redact_tree(
    value: &mut Value,
    context: &SecretContext,
    path: &mut Vec<String>,
    redacted_values: &mut Vec<String>,
) -> bool {
    if path.len() > 1 && sensitive_path(context, path) {
        if value.is_null() {
            return false;
        }
        collect_scalar_strings(value, redacted_values);
        *value = Value::String(REDACTED_VALUE.into());
        return true;
    }
    match value {
        Value::Object(object) => {
            let mut redacted = false;
            for (name, child) in object.iter_mut() {
                if path.as_slice() == ["attributes"] && name == "secret_fields" {
                    continue;
                }
                path.push(name.clone());
                redacted |= redact_tree(child, context, path, redacted_values);
                path.pop();
            }
            redacted
        }
        Value::Array(array) => {
            let mut redacted = false;
            for (index, child) in array.iter_mut().enumerate() {
                path.push(index.to_string());
                redacted |= redact_tree(child, context, path, redacted_values);
                path.pop();
            }
            redacted
        }
        _ => false,
    }
}

fn sensitive_path(context: &SecretContext, path: &[String]) -> bool {
    if path.is_empty() {
        return false;
    }
    if context
        .declared
        .iter()
        .any(|declared| normalized_prefix(declared, path))
    {
        return true;
    }
    if path.len() == 1 {
        return false;
    }
    let keys = path
        .iter()
        .skip(1)
        .filter(|part| !part.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|part| compact_key(part))
        .collect::<Vec<_>>();
    if keys.iter().any(|key| known_secret_key(key)) {
        return true;
    }
    let Some(key) = keys.last().map(String::as_str) else {
        return false;
    };
    // Strict credential artifacts use an explicit safe-metadata allowlist.
    // Declared fields and known secret aliases above always override it.
    if fail_closed_credential_artifact(&context.artifact_type) {
        let metadata_key = path
            .iter()
            .skip(1)
            .find(|part| !part.bytes().all(|byte| byte.is_ascii_digit()))
            .map(|key| compact_key(key))
            .unwrap_or_default();
        return !credential_metadata_key(&metadata_key);
    }
    if secret_metadata_key(key) {
        return false;
    }
    if key.contains("cardnumber")
        || key.contains("passwordnote")
        || key.contains("unknownfields")
        || key.contains("storedcvc")
        || key.contains("storedcvv")
        || key.contains("serializedvalue")
        || key.ends_with("password")
        || key.ends_with("answer")
        || key.ends_with("answers")
        || key.ends_with("credential")
        || key.ends_with("token")
    {
        return true;
    }
    if context.artifact_type == "web.cookie" && key == "value" {
        return true;
    }
    if (context.artifact_type == "web.login"
        || compact_key(&context.record_kind).contains("passwordnote"))
        && matches!(key, "value" | "note")
    {
        return true;
    }
    if (context.artifact_type == "web.autofill"
        || context.artifact_type.contains("payment"))
        && sensitive_record_kind(&context.record_kind)
        && matches!(key, "value" | "decryptedvalue" | "secret" | "data")
    {
        return true;
    }
    false
}

fn known_secret_key(key: &str) -> bool {
    matches!(
        key,
        "password"
            | "passwordvalue"
            | "decryptedpassword"
            | "passwordnote"
            | "passwordnotevalue"
            | "notevalue"
            | "unknownfields"
            | "encryptedunknownfields"
            | "cardnumber"
            | "decryptedcardnumber"
            | "primaryaccountnumber"
            | "pan"
            | "cvc"
            | "cvv"
            | "securitycode"
            | "iban"
            | "decryptediban"
            | "token"
            | "decryptedtoken"
            | "encryptedtoken"
            | "encryptedvalue"
            | "valueencrypted"
            | "secret"
            | "secretvalue"
            | "serializedvalue"
            | "serializedvalueencrypted"
            | "decryptedserializedvalue"
            | "nthash"
            | "lmhash"
            | "nthashhistory"
            | "lmhashhistory"
            | "hashvalue"
            | "dcchash"
            | "dcc1hash"
            | "dcc2hash"
            | "cachedcredential"
            | "cacheddomaincredential"
            | "cacheddomainverifier"
            | "securityanswer"
            | "securityanswers"
            | "securityanswerverifier"
            | "answer"
            | "answers"
            | "answerverifier"
            | "passwordhint"
            | "dpapimachinekey"
            | "dpapiuserkey"
            | "dpapimasterkey"
            | "masterkey"
            | "credhist"
            | "credhistvalue"
            | "nlkmkey"
            | "servicepassword"
            | "machinepassword"
            | "machineaccountpassword"
            | "machineaccountpasswordhex"
            | "vaultvalue"
            | "credentialvalue"
            | "secretsha256"
    )
}

fn fail_closed_credential_artifact(artifact_type: &str) -> bool {
    matches!(
        artifact_type,
        "os.account_credential" | "os.system_secret" | "app.credential"
    ) || artifact_type.starts_with("app.") && artifact_type.ends_with(".credential")
}

fn sensitive_record_kind(record_kind: &str) -> bool {
    let kind = compact_key(record_kind);
    [
        "card",
        "payment",
        "iban",
        "cvc",
        "cvv",
        "token",
        "autofillai",
        "aiattribute",
        "genericinstrument",
        "creationoption",
    ]
    .iter()
    .any(|part| kind.contains(part))
}

fn credential_metadata_key(key: &str) -> bool {
    secret_metadata_key(key)
        || matches!(
            key,
            "id"
                | "accountid"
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

fn secret_metadata_key(key: &str) -> bool {
    key == "secretfields"
        || key == "secretfieldsredacted"
        || key == "confidential"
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
}

fn declared_secret_paths(details: &Value) -> Vec<Vec<String>> {
    details
        .get("attributes")
        .and_then(|attributes| attributes.get("secret_fields"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(parse_declared_path)
        .collect()
}

fn parse_declared_path(field: &str) -> Option<Vec<String>> {
    let field = field.trim();
    if field.is_empty() || field.len() > MAX_FIELD_PATH_BYTES {
        return None;
    }
    if field.starts_with('/') {
        let mut path = parse_pointer(field).ok()?;
        canonicalize_details_attributes(&mut path);
        if !root_allowed(path.first().map(String::as_str).unwrap_or_default()) {
            path.insert(0, "attributes".into());
        }
        return Some(path);
    }
    let mut parts = Vec::new();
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
    if parts.is_empty() || parts.len() > MAX_FIELD_PATH_SEGMENTS {
        return None;
    }
    if !root_allowed(parts.first().map(String::as_str).unwrap_or_default()) {
        parts.insert(0, "attributes".into());
    }
    Some(parts)
}

fn parse_requested_path(field: &str) -> AppResult<Vec<String>> {
    let field = field.trim();
    if field.is_empty() || field.len() > MAX_FIELD_PATH_BYTES || field.contains('\0') {
        return Err(AppError::BadRequest("invalid artifact secret field path".into()));
    }
    let mut path = if field.starts_with('/') {
        parse_pointer(field)?
    } else if field.contains('/') {
        return Err(AppError::BadRequest(
            "nested artifact secret fields require a JSON pointer".into(),
        ));
    } else {
        vec!["attributes".into(), field.to_owned()]
    };
    canonicalize_details_attributes(&mut path);
    let top_level_scalar = matches!(path.as_slice(), [root] if root == "title" || root == "value");
    if ((!top_level_scalar && path.len() < 2) || path.len() > MAX_FIELD_PATH_SEGMENTS)
        || !root_allowed(path.first().map(String::as_str).unwrap_or_default())
        || path.iter().any(String::is_empty)
    {
        return Err(AppError::BadRequest("invalid artifact secret field path".into()));
    }
    Ok(path)
}

fn canonicalize_details_attributes(path: &mut Vec<String>) {
    if path.first().is_some_and(|root| root == "details")
        && path.get(1).is_some_and(|part| part == "attributes")
    {
        path.remove(0);
    }
}

fn parse_pointer(pointer: &str) -> AppResult<Vec<String>> {
    if !pointer.starts_with('/') {
        return Err(AppError::BadRequest("invalid JSON pointer".into()));
    }
    pointer
        .split('/')
        .skip(1)
        .map(|part| {
            let mut decoded = String::new();
            let mut chars = part.chars();
            while let Some(character) = chars.next() {
                if character != '~' {
                    decoded.push(character);
                    continue;
                }
                match chars.next() {
                    Some('0') => decoded.push('~'),
                    Some('1') => decoded.push('/'),
                    _ => return Err(AppError::BadRequest("invalid JSON pointer escape".into())),
                }
            }
            Ok(decoded)
        })
        .collect()
}

fn encode_pointer(path: &[String]) -> String {
    path.iter().fold(String::new(), |mut pointer, part| {
        pointer.push('/');
        pointer.push_str(&part.replace('~', "~0").replace('/', "~1"));
        pointer
    })
}

fn root_allowed(root: &str) -> bool {
    matches!(root, "attributes" | "details" | "provenance" | "title" | "value")
}

fn resolve_path(record: &ArtifactRecord, path: &[String]) -> Option<Value> {
    if path.len() == 1 && path[0] == "title" {
        return Some(Value::String(record.title.clone()));
    }
    if path.len() == 1 && path[0] == "value" {
        return Some(Value::String(record.value.clone()));
    }
    let (mut value, rest) = match path.first()?.as_str() {
        "attributes" => (record.details.get("attributes")?, &path[1..]),
        "details" => (&record.details, &path[1..]),
        "provenance" => (&record.provenance, &path[1..]),
        _ => return None,
    };
    for part in rest {
        value = match value {
            Value::Object(object) => object.get(part)?,
            Value::Array(array) => array.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(value.clone())
}

fn duplicates_classified_secret(record: &ArtifactRecord, candidate: &Value) -> bool {
    let Value::String(candidate) = candidate else {
        return false;
    };
    let context = SecretContext::new(record);
    let mut secrets = Vec::new();
    if let Some(details) = record.details.as_object() {
        for (name, value) in details {
            let mut path = if name == "attributes" {
                vec!["attributes".to_owned()]
            } else {
                vec!["details".to_owned(), name.clone()]
            };
            collect_classified_strings(value, &context, &mut path, &mut secrets);
        }
    }
    let mut provenance_path = vec!["provenance".to_owned()];
    collect_classified_strings(
        &record.provenance,
        &context,
        &mut provenance_path,
        &mut secrets,
    );
    contains_secret(candidate, &secrets)
}

fn collect_classified_strings(
    value: &Value,
    context: &SecretContext,
    path: &mut Vec<String>,
    output: &mut Vec<String>,
) {
    if path.len() > 1 && sensitive_path(context, path) {
        collect_scalar_strings(value, output);
        return;
    }
    match value {
        Value::Object(object) => {
            for (name, child) in object {
                if path.as_slice() == ["attributes"] && name == "secret_fields" {
                    continue;
                }
                path.push(name.clone());
                collect_classified_strings(child, context, path, output);
                path.pop();
            }
        }
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                path.push(index.to_string());
                collect_classified_strings(child, context, path, output);
                path.pop();
            }
        }
        _ => {}
    }
}

fn normalized_prefix(prefix: &[String], path: &[String]) -> bool {
    prefix.len() <= path.len()
        && prefix.iter().zip(path).all(|(left, right)| {
            if left.bytes().all(|byte| byte.is_ascii_digit())
                || right.bytes().all(|byte| byte.is_ascii_digit())
            {
                left == right
            } else {
                compact_key(left) == compact_key(right)
            }
        })
}

fn compact_key(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn collect_scalar_strings(value: &Value, output: &mut Vec<String>) {
    match value {
        Value::String(value) if !value.is_empty() && value != REDACTED_VALUE => {
            output.push(value.clone())
        }
        Value::Array(values) => {
            for value in values {
                collect_scalar_strings(value, output);
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                collect_scalar_strings(value, output);
            }
        }
        _ => {}
    }
}

fn contains_secret(value: &str, secrets: &[String]) -> bool {
    secrets
        .iter()
        .any(|secret| !secret.is_empty() && value.contains(secret))
}

fn redact_matching_strings(value: &mut Value, secrets: &[String], redacted: &mut bool) {
    match value {
        Value::String(text) if contains_secret(text, secrets) => {
            *text = REDACTED_VALUE.into();
            *redacted = true;
        }
        Value::Array(values) => {
            for value in values {
                redact_matching_strings(value, secrets, redacted);
            }
        }
        Value::Object(values) => {
            for (name, value) in values.iter_mut() {
                if compact_key(name) == "secretfields" {
                    continue;
                }
                redact_matching_strings(value, secrets, redacted);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn artifact(artifact_type: &str, details: Value) -> ArtifactRecord {
        ArtifactRecord {
            id: "artifact".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: None,
            artifact_type: artifact_type.into(),
            title: "safe title".into(),
            value: "safe summary".into(),
            source: "evidence".into(),
            timestamp: None,
            domain: None,
            details,
            parser_id: "parser".into(),
            parser_version: "1".into(),
            provenance: json!({}),
        }
    }

    #[test]
    fn recursively_redacts_declared_known_compact_and_provenance_fields() {
        let mut row = artifact(
            "app.credential",
            json!({"attributes": {
                "secret_fields": ["future.private_blob", "/provenance/nested/session"],
                "future": {"private_blob": "DECLARED-SENTINEL"},
                "nested": [{"encryptedToken": "TOKEN-SENTINEL"}],
                "value_encrypted": "CIPHERTEXT-SENTINEL",
                "application": "Example"
            }}),
        );
        row.provenance = json!({
            "nested": {"session": "SESSION-SENTINEL"},
            "duplicated_under_safe_key": "TOKEN-SENTINEL"
        });
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        for sentinel in [
            "DECLARED-SENTINEL",
            "TOKEN-SENTINEL",
            "CIPHERTEXT-SENTINEL",
            "SESSION-SENTINEL",
        ] {
            assert!(!serialized.contains(sentinel));
        }
        assert!(serialized.contains("Example"));
        assert!(serialized.contains(REDACTED_VALUE));
    }

    #[test]
    fn exact_reveal_uses_the_same_recursive_classifier_and_one_pointer() {
        let mut row = artifact(
            "web.login",
            json!({"attributes": {
                "secret_fields": ["nested[0].future_value"],
                "nested": [{"future_value": "DECLARED-SENTINEL"}],
                "password_value": "PASSWORD-SENTINEL",
                "username": "safe-user"
            }}),
        );
        row.provenance = json!({"encrypted_value": "PROVENANCE-SENTINEL"});

        for (path, expected) in [
            ("/attributes/nested/0/future_value", "DECLARED-SENTINEL"),
            ("password_value", "PASSWORD-SENTINEL"),
            ("/provenance/encrypted_value", "PROVENANCE-SENTINEL"),
        ] {
            let reveal = reveal_artifact_secret(&row, path).unwrap();
            assert_eq!(reveal.value.expose(), &Value::String(expected.into()));
            assert!(!format!("{reveal:?}").contains(expected));
        }
        assert!(matches!(
            reveal_artifact_secret(&row, "username"),
            Err(AppError::BadRequest(_))
        ));

        redact_artifact_for_generic_read(&mut row);
        let serialized = serde_json::to_string(&row).unwrap();
        assert!(!serialized.contains("DECLARED-SENTINEL"));
        assert!(!serialized.contains("PASSWORD-SENTINEL"));
        assert!(!serialized.contains("PROVENANCE-SENTINEL"));
        assert!(serialized.contains("safe-user"));
    }

    #[test]
    fn generic_exact_reveal_supports_orphan_account_credentials() {
        let mut row = artifact(
            "os.account_credential",
            json!({"attributes": {
                "account_id": "",
                "credential_kind": "cached-domain-credential",
                "dcc2_hash": "HASH-SENTINEL",
                "future_private_material": "FUTURE-SENTINEL"
            }}),
        );
        assert_eq!(
            reveal_artifact_secret(&row, "dcc2_hash")
                .unwrap()
                .value
                .expose(),
            &Value::String("HASH-SENTINEL".into())
        );
        assert_eq!(
            reveal_artifact_secret(&row, "future_private_material")
                .unwrap()
                .value
                .expose(),
            &Value::String("FUTURE-SENTINEL".into())
        );
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        assert!(!serialized.contains("HASH-SENTINEL"));
        assert!(!serialized.contains("FUTURE-SENTINEL"));
        assert!(serialized.contains("cached-domain-credential"));
    }

    #[test]
    fn app_credential_metadata_allowlist_is_safe_and_declarations_override_it() {
        let mut row = artifact(
            "app.credential",
            json!({"attributes": {
                "secret_fields": ["service"],
                "schema_version": 1,
                "application": "Example",
                "app": "example-app",
                "application_name": "Example App",
                "source_store": "Local Storage/leveldb",
                "service": "DECLARED-SERVICE-SENTINEL",
                "credential_kind": "session-token",
                "account": "safe-account",
                "account_label": "Safe Account",
                "profile": "Default",
                "profile_label": "Default Profile",
                "origin": "https://example.invalid",
                "storage_kind": "leveldb",
                "state": "recovered",
                "value_encoding": "utf-8",
                "value_bytes": 24,
                "decryption_state": "decrypted",
                "decryption_method": "aes-gcm",
                "decryption_authenticated": true,
                "record_locator": {"file": "000001.log", "offset": 42},
                "future_private_material": "FUTURE-SENTINEL"
            }}),
        );
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        assert!(!serialized.contains("DECLARED-SERVICE-SENTINEL"));
        assert!(!serialized.contains("FUTURE-SENTINEL"));
        for safe in [
            "Example",
            "example-app",
            "Example App",
            "Local Storage/leveldb",
            "session-token",
            "safe-account",
            "Safe Account",
            "Default",
            "Default Profile",
            "https://example.invalid",
            "leveldb",
            "recovered",
            "utf-8",
            "decrypted",
            "aes-gcm",
            "000001.log",
        ] {
            assert!(serialized.contains(safe), "missing safe metadata {safe}");
        }
    }

    #[test]
    fn every_redacted_duplicate_has_an_exact_reveal_path() {
        let mut row = artifact(
            "web.login",
            json!({"attributes": {
                "password_value": "PASSWORD-SENTINEL",
                "duplicate_under_safe_name": "prefix PASSWORD-SENTINEL suffix",
                "username": "safe-user"
            }}),
        );
        row.title = "Login PASSWORD-SENTINEL".into();
        row.value = "Recovered PASSWORD-SENTINEL".into();
        let original = row.clone();
        assert!(redact_artifact_for_generic_read(&mut row));
        assert_eq!(row.title, REDACTED_VALUE);
        assert_eq!(row.value, REDACTED_VALUE);
        assert_eq!(
            row.details["attributes"]["password_value"],
            Value::String(REDACTED_VALUE.into())
        );
        assert_eq!(
            row.details["attributes"]["duplicate_under_safe_name"],
            Value::String(REDACTED_VALUE.into())
        );
        for path in [
            "password_value",
            "duplicate_under_safe_name",
            "/title",
            "/value",
        ] {
            assert!(
                reveal_artifact_secret(&original, path).is_ok(),
                "redacted field {path} did not have an exact reveal"
            );
        }
        assert!(matches!(
            reveal_artifact_secret(&original, "username"),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn fail_closed_system_secret_masks_unknown_fields_but_keeps_metadata() {
        let mut row = artifact(
            "os.system_secret",
            json!({"attributes": {
                "credential_kind": "machine-secret",
                "future_material": "FUTURE-SENTINEL",
                "algorithm": "AES"
            }}),
        );
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        assert!(!serialized.contains("FUTURE-SENTINEL"));
        assert!(serialized.contains("machine-secret"));
        assert!(serialized.contains("AES"));
        assert_eq!(
            reveal_artifact_secret(&artifact(
                "os.system_secret",
                json!({"attributes": {"future_material": "FUTURE-SENTINEL"}})
            ), "future_material")
            .unwrap()
            .value
            .expose(),
            &Value::String("FUTURE-SENTINEL".into())
        );
    }
}
