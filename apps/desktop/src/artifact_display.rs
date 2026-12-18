use super::{ArtifactRecord, egui};
use martyrdom_api::models::ArtifactSecretReveal;
use serde_json::Value;
use std::borrow::Cow;
use std::sync::Arc;

mod memory;
mod windows;

const MASKED_VALUE: &str = "••••••••";
const REDACTED_VALUE: &str = "[REDACTED]";

#[derive(Clone, PartialEq, Eq)]
struct RevealIdentity {
    case_id: String,
    data_source_id: String,
    artifact_id: String,
    artifact_type: String,
    view_generation: u128,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RevealRequest {
    pub generation: u64,
    pub case_id: String,
    pub data_source_id: String,
    pub artifact_id: String,
    pub artifact_type: String,
    pub field_path: String,
}

struct RevealedField {
    field_path: String,
    value: Value,
}

#[derive(Default)]
pub struct RevealState {
    identity: Option<RevealIdentity>,
    generation: u64,
    pending: Option<RevealRequest>,
    revealed: Option<RevealedField>,
    error: Option<String>,
}

impl RevealState {
    pub fn select(&mut self, row: Option<&ArtifactRecord>, view_generation: u128) {
        let identity = row.map(|row| RevealIdentity {
            case_id: row.case_id.clone(),
            data_source_id: row.data_source_id.clone(),
            artifact_id: row.id.clone(),
            artifact_type: row.artifact_type.clone(),
            view_generation,
        });
        if self.identity != identity {
            self.replace_identity(identity);
        }
    }

    pub fn clear(&mut self) {
        self.replace_identity(None);
    }

    fn replace_identity(&mut self, identity: Option<RevealIdentity>) {
        self.generation = self.generation.wrapping_add(1);
        self.identity = identity;
        self.pending = None;
        self.revealed = None;
        self.error = None;
    }

    fn ensure_row(&mut self, row: &ArtifactRecord) {
        let same = self.identity.as_ref().is_some_and(|identity| {
            identity.case_id == row.case_id
                && identity.data_source_id == row.data_source_id
                && identity.artifact_id == row.id
                && identity.artifact_type == row.artifact_type
        });
        if !same {
            self.select(Some(row), 0);
        }
    }

    fn request(&mut self, row: &ArtifactRecord, field_path: String) -> Option<RevealRequest> {
        self.ensure_row(row);
        if self.pending.is_some() {
            return None;
        }
        if self
            .revealed
            .as_ref()
            .is_some_and(|revealed| revealed.field_path == field_path)
        {
            self.generation = self.generation.wrapping_add(1);
            self.revealed = None;
            self.error = None;
            return None;
        }
        let identity = self.identity.as_ref()?;
        self.generation = self.generation.wrapping_add(1);
        self.revealed = None;
        self.error = None;
        let request = RevealRequest {
            generation: self.generation,
            case_id: identity.case_id.clone(),
            data_source_id: identity.data_source_id.clone(),
            artifact_id: identity.artifact_id.clone(),
            artifact_type: identity.artifact_type.clone(),
            field_path,
        };
        self.pending = Some(request.clone());
        Some(request)
    }

    pub(crate) fn apply(
        &mut self,
        request: &RevealRequest,
        result: Result<ArtifactSecretReveal, String>,
    ) -> bool {
        let current = self.identity.as_ref().is_some_and(|identity| {
            identity.case_id == request.case_id
                && identity.data_source_id == request.data_source_id
                && identity.artifact_id == request.artifact_id
                && identity.artifact_type == request.artifact_type
        });
        if !current
            || request.generation != self.generation
            || self.pending.as_ref() != Some(request)
        {
            return false;
        }
        self.pending = None;
        match result {
            Ok(reveal)
                if reveal.artifact_id == request.artifact_id
                    && reveal.data_source_id == request.data_source_id
                    && reveal.field_path == request.field_path =>
            {
                self.revealed = Some(RevealedField {
                    field_path: reveal.field_path,
                    value: reveal.value.expose().clone(),
                });
                self.error = None;
                true
            }
            Ok(_) => {
                self.revealed = None;
                self.error =
                    Some("The revealed field identity did not match the current artifact.".into());
                true
            }
            Err(error) => {
                self.revealed = None;
                self.error = Some(error);
                true
            }
        }
    }

    pub(crate) fn dispatch_failed(&mut self, request: &RevealRequest) {
        if self.pending.as_ref() == Some(request) {
            self.pending = None;
            self.revealed = None;
            self.error = Some("The artifact secret reader is unavailable.".into());
        }
    }

    fn revealed_value(&self, field_path: &str) -> Option<&Value> {
        self.revealed
            .as_ref()
            .filter(|revealed| revealed.field_path == field_path)
            .map(|revealed| &revealed.value)
    }

    fn pending(&self) -> bool {
        self.pending.is_some()
    }
}

#[derive(Clone, Copy)]
struct SensitiveContext<'a> {
    artifact_type: &'a str,
    record_kind: &'a str,
    declared_secret_fields: Option<&'a Vec<Value>>,
}

impl<'a> SensitiveContext<'a> {
    fn new(row: &'a ArtifactRecord) -> Self {
        Self {
            artifact_type: &row.artifact_type,
            record_kind: row.details["attributes"]["record_kind"]
                .as_str()
                .unwrap_or_default(),
            declared_secret_fields: row.details["attributes"]["secret_fields"].as_array(),
        }
    }

    fn declares_secret(self, path: &[&str], key: &str) -> bool {
        self.declared_secret_fields.is_some_and(|fields| {
            fields.iter().filter_map(Value::as_str).any(|field| {
                let Some(declared) = declared_path(field) else {
                    return false;
                };
                normalized_path_prefix(&declared, path, key)
                    // Preserve masking for old rows whose simple declaration
                    // was rendered before the UI tracked canonical roots.
                    || path.is_empty()
                        && declared.last().is_some_and(|part| {
                            normalized_key(part) == normalized_key(key)
                        })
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
        || matches!(
            key,
            "password_type" | "token_type" | "confidential" | "has_encrypted_password"
        )
}

fn fail_closed_credential_artifact(artifact_type: &str) -> bool {
    matches!(
        artifact_type,
        "os.account_credential" | "os.system_secret" | "app.credential"
    ) || artifact_type.starts_with("app.") && artifact_type.ends_with(".credential")
}

fn credential_metadata_key(key: &str) -> bool {
    matches!(
        key,
        "secretfields" | "secretfieldsredacted" | "confidential"
    ) || key.ends_with("present")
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
                | "host"
                | "port"
                | "scheme"
                | "path"
                | "profilename"
                | "sectionheader"
                | "region"
                | "entryname"
                | "clustername"
                | "contextname"
                | "currentcontext"
                | "iscurrentcontext"
                | "contexts"
                | "namespace"
                | "server"
                | "environment"
                | "clientid"
                | "homeaccountid"
                | "familyid"
                | "masterkeyguid"
                | "masterkeystaged"
                | "unlockmethods"
                | "target"
                | "dpapicipher"
                | "dpapihash"
                | "hassessionp"
                | "masterpasswordenabled"
                | "registrykeypath"
                | "linenumber"
                | "authprovidername"
                | "execcommand"
                | "rolearn"
                | "sourceprofile"
                | "ssosession"
                | "ssostarturl"
                | "ssoregion"
                | "ssoaccountid"
                | "ssorolename"
                | "endpointurl"
                | "expireson"
                | "cachedat"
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
            | "secret"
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
            | "private_key"
            | "preshared_key"
            | "preshared_keys"
            | "privatekey"
            | "presharedkey"
            | "presharedkeys"
            | "proxy_password"
            | "proxypassword"
            | "tunnel_password"
            | "tunnelpassword"
            | "password2"
            | "passphrase"
            | "secret_access_key"
            | "secretaccesskey"
            | "access_key_id"
            | "accesskeyid"
            | "client_secret"
            | "clientsecret"
            | "service_account_credentials"
            | "serviceaccountcredentials"
            | "sas_url"
            | "sasurl"
            | "key_file_pass"
            | "keyfilepass"
            | "crypt_pass"
            | "cryptpass"
            | "key_pass"
            | "keypass"
            | "user_pass"
            | "userpass"
            | "api_key"
            | "apikey"
            | "app_key"
            | "appkey"
            | "application_key"
            | "applicationkey"
            | "ssh_key"
            | "sshkey"
            | "key_pem"
            | "keypem"
            | "auth_keys"
            | "authkeys"
            | "auth_key_hex"
            | "authkeyhex"
            | "auth_key"
            | "authkey"
            | "totp"
            | "concealed_fields"
            | "concealedfields"
            | "card_code"
            | "cardcode"
            | "ssh_private_key"
            | "sshprivatekey"
            | "mnemonics"
            | "mnemonic"
            | "private_keys"
            | "privatekeys"
            | "seed_phrase"
            | "seedphrase"
            | "aws_secret_access_key"
            | "awssecretaccesskey"
            | "aws_session_token"
            | "awssessiontoken"
            | "aws_security_token"
            | "awssecuritytoken"
            | "client_key_data"
            | "clientkeydata"
            | "auth_provider_id_token"
            | "authprovideridtoken"
            | "auth_provider_refresh_token"
            | "authproviderrefreshtoken"
            | "auth_provider_access_token"
            | "authprovideraccesstoken"
            | "auth_provider_client_secret"
            | "authproviderclientsecret"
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
    if context.artifact_type == "remote.saved_session"
        && (matches!(key.as_str(), "pass" | "passphrase" | "password2")
            || key.ends_with("_password")
            || key.ends_with("_secret")
            || key.ends_with("_passphrase")
            || key.ends_with("_token"))
    {
        return true;
    }
    if context.artifact_type == "cloud.rclone_remote"
        && (matches!(key.as_str(), "pass" | "key" | "password2" | "passphrase")
            || key.ends_with("_secret")
            || key.ends_with("_pass")
            || key.ends_with("_password")
            || key.ends_with("_token"))
    {
        return true;
    }
    if context.artifact_type == "chat.telegram_tdata"
        && matches!(
            key.as_str(),
            "auth_keys" | "auth_key_hex" | "auth_key" | "local_key" | "passcode_key"
        )
    {
        return true;
    }
    if context.artifact_type == "vault.entry"
        && matches!(
            key.as_str(),
            "password"
                | "notes"
                | "totp"
                | "concealed_fields"
                | "card_number"
                | "card_code"
                | "ssh_private_key"
                | "custom_fields"
                | "ssn"
                | "passport_number"
                | "license_number"
        )
    {
        return true;
    }
    if context.artifact_type == "crypto.wallet_vault"
        && matches!(
            key.as_str(),
            "mnemonics" | "mnemonic" | "private_keys" | "private_key" | "seed_phrase"
        )
    {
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
        && matches!(
            key.as_str(),
            "value" | "decrypted_value" | "secret" | "data"
        )
}

fn has_sensitive_value<'a>(
    value: &'a Value,
    context: SensitiveContext<'_>,
    path: &mut Vec<&'a str>,
) -> bool {
    match value {
        Value::Object(object) => object.iter().any(|(key, value)| {
            if sensitive_field(context, path, key) && !value.is_null() {
                return value.as_str().is_none_or(|value| !value.is_empty());
            }
            path.push(key.as_str());
            let found = has_sensitive_value(value, context, path);
            path.pop();
            found
        }),
        Value::Array(array) => array
            .iter()
            .any(|value| has_sensitive_value(value, context, path)),
        _ => false,
    }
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
        || row.artifact_type.contains("password_note")
        || row.artifact_type.contains("payment")
        || row.artifact_type == "web.autofill"
            && sensitive_record_kind(SensitiveContext::new(row).record_kind)
}

fn projected_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    memory::cells(row).or_else(|| windows::cells(row))
}

pub fn table_title(row: &ArtifactRecord) -> &str {
    if let Some(values) = projected_cells(row) {
        return values[0];
    }
    if candidate_is_sensitive(row, &row.title) {
        MASKED_VALUE
    } else {
        &row.title
    }
}

pub fn table_value(row: &ArtifactRecord) -> &str {
    if let Some(values) = projected_cells(row) {
        return values[1];
    }
    if sensitive_artifact(row) || candidate_is_sensitive(row, &row.value) {
        MASKED_VALUE
    } else {
        &row.value
    }
}

pub fn human(key: &str) -> String {
    let mut text = key
        .strip_prefix("os.")
        .unwrap_or(key)
        .replace(['.', '_', '-'], " ");
    // Reuse the existing allocation unless Unicode casing can change length.
    if let Some(first) = text.get_mut(..1) {
        first.make_ascii_uppercase();
        return text;
    }
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| format!("{}{}", c.to_uppercase(), chars.as_str()))
        .unwrap_or_default()
}

#[test]
fn human_labels_preserve_separators_and_unicode_expansions() {
    assert_eq!(human("os."), "");
    assert_eq!(human("os.file_type.name-test"), "File type name test");
    assert_eq!(human("os.ß_eta"), "SS eta");
    assert_eq!(human("-ab"), " ab");
}

pub fn columns(kind: &str) -> [(&'static str, &'static str); 4] {
    if let Some(columns) = memory::columns(kind).or_else(|| windows::columns(kind)) {
        return columns;
    }
    match kind {
        "" => [
            ("Category", "type"),
            ("Item", ""),
            ("Source", "source"),
            ("Timestamp", "timestamp"),
        ],
        "document.external_reference" => schema("Target", "Format", "Document", "Source"),
        "email.message" => schema("Subject", "From", "To", "Timestamp"),
        "email.attachment" => schema("Attachment", "Content type", "Mailbox", "SHA-256"),
        "email.relationship" => schema("Relationship", "Mailbox", "Source record", "Target record"),
        "file.carved" => schema("Recovered file", "Extension", "SHA-256", "Source"),
        "file.hash" => schema("File", "Known status", "SHA-256", "Source"),
        "file.type" => schema("File", "MIME type", "Identification", "Source"),
        "network.wifi" => schema("Network", "Configuration", "Parser", "Source"),
        "network.vpn_config" => schema("Tunnel", "VPN client", "Peers", "Source"),
        "remote.saved_session" => schema("Session", "Protocol", "Host", "State"),
        "remote.file_transfer" => schema("Direction", "Host", "Local File", "Remote Path"),
        "cloud.rclone_remote" => schema("Remote", "Type", "Endpoint", "State"),
        "cloud.onedrive_odl_event" => schema("Code File", "Function", "Deobfuscated", "State"),
        "chat.telegram_tdata" => schema("Accounts", "Main DC", "Settings", "State"),
        "vault.entry" | "password.vault_entry" => schema("Entry", "Format", "Account", "State"),
        "crypto.wallet_vault" => schema("Wallet", "Format", "Addresses", "State"),
        "windows.rdp_bitmap_tile" => schema("Format", "Tile", "Size", "State"),
        "windows.bits_job" => schema("Job", "Type", "State", "URL / Command"),
        "windows.wmi_persistence" => schema("Class", "Name", "Target / Query", "Bound"),
        "os.powershell_transcript" => schema("Host", "User", "Commands", "PS Version"),
        "office.onenote_note" => schema("Title", "Author", "Revision", "Text"),
        "office.onenote_embedded" => schema("Filename", "Type", "Size", "Executable"),
        "web.extension" => schema("Extension", "Version", "Profile", "Timestamp"),
        "web.permission" => schema("Origin", "Permission", "Profile", "Timestamp"),
        "web.preference" => schema("Preference", "Setting", "Profile", "Timestamp"),
        "document.metadata" => [
            ("Document", ""),
            ("Author", ""),
            ("File", ""),
            ("Timestamp", "timestamp"),
        ],
        "linux.trash_info" => schema("Original path", "Deleted (local)", "Trash entry", "Source"),
        "linux.thumbnail" => schema("Original path", "MIME type", "Size (bytes)", "Source"),
        "linux.gtk_bookmark" => schema("Location", "Bookmark file", "Format", "Source"),
        "linux.recent_document" => schema("Document", "Added", "Modified", "Visited"),
        "linux.desktop_launcher" => schema("Launcher", "Entry type", "Desktop file", "Source"),
        "linux.mime_association" => schema("MIME type", "Association", "First handler", "Source"),
        "os.system_info" => schema("Operating system", "Version", "Kernel", "Source"),
        "os.volume_mount" => schema("Mount point", "Filesystem", "Device", "Source"),
        "os.service" => schema("Service", "Description", "Manager", "Source"),
        "os.package_transaction" | "linux.package_activity" => {
            schema("Package", "Action", "Version", "Timestamp")
        }
        "os.webkit_origin" | "os.http_storage" => {
            schema("Domain", "Application", "Database", "Source")
        }
        "os.developer_activity" => schema("Item", "Application", "Evidence", "Timestamp"),
        "os.account_membership" => schema("Member", "UID", "Group", "Membership"),
        "communications.contact" => schema("Contact", "Organization", "Record ID", "Modified"),
        "stego.indicator" => schema("File", "Indicator", "Confidence", "Source"),
        "app.slack_installation" => schema("Application", "Version", "Platform", "Source"),
        "app.log_event" => schema("Application", "Event", "Level", "Time"),
        "app.sqlite_store" => schema("Database", "Application", "State", "Source"),
        "os.application_state" => schema("Saved window", "Application ID", "Version", "Source"),
        "os.dock_item" => schema("Dock item", "Collection", "Position", "Source"),
        "os.appledouble" => schema(
            "Target file",
            "Extended attributes",
            "Resource fork",
            "Source",
        ),
        "os.extended_attribute" => schema("Attribute", "Target file", "Content", "Source"),
        "os.finder_history" => schema("Finder location", "History key", "Volume", "Timestamp"),
        "os.cryptographic_key" => {
            schema("Access group / ID", "Key class", "Size (bits)", "Timestamp")
        }
        "os.keychain_item" => schema(
            "Access group / ID",
            "Item class",
            "Protection class",
            "Timestamp",
        ),
        "os.quarantine_event" => schema("Download host", "Agent", "Origin host", "Timestamp"),
        "os.trash" => schema("Trashed item", "Trash path", "Trash scope", "Source"),
        "os.application_trace" => [
            ("Application trace", ""),
            ("Evidence kind", ""),
            ("Version", ""),
            ("Source path", "source"),
        ],
        "os.installed_application" => [
            ("Application", ""),
            ("Version", ""),
            ("Publisher / ID", ""),
            ("Source path", "source"),
        ],
        "os.ds_store_entry" => schema("Finder reference", "Record", "Value", "Source"),
        "os.shell_history" => schema("Shell", "User", "Command", "Lines"),
        "web.history" | "web.bookmark" | "web.tab" => [
            ("Page / profile", ""),
            ("Browser", ""),
            ("URL", ""),
            ("Timestamp", "timestamp"),
        ],
        "web.favicon" => [
            ("Icon URL", ""),
            ("Browser", ""),
            ("Profile", ""),
            ("Timestamp", "timestamp"),
        ],
        "web.cookie" => schema("Cookie", "Domain", "Profile", "Timestamp"),
        "web.login" => schema("Site", "Username", "Profile", "Timestamp"),
        "web.autofill" => schema("Record", "Type", "Profile", "Timestamp"),
        _ => [
            ("Item", ""),
            ("Value", ""),
            ("Source", "source"),
            ("Timestamp", "timestamp"),
        ],
    }
}

pub fn single_line_cow(value: &str) -> Cow<'_, str> {
    if !value.contains('\n') && !value.contains('\r') {
        return Cow::Borrowed(value);
    }
    // Each ASCII break is a UTF-8 boundary and takes exactly one space.
    let mut line = String::with_capacity(value.len());
    push_single_line(&mut line, value);
    Cow::Owned(line)
}

pub fn single_line(value: &str) -> String {
    single_line_cow(value).into_owned()
}

pub(super) fn push_single_line(line: &mut String, value: &str) {
    let mut start = 0;
    for (i, byte) in value.bytes().enumerate() {
        if matches!(byte, b'\n' | b'\r') {
            if start != i {
                line.push_str(&value[start..i]);
            }
            line.push(' ');
            start = i + 1;
        }
    }
    line.push_str(&value[start..]);
}

#[test]
fn single_line_preserves_each_break_and_other_whitespace() {
    for text in [
        "",
        "λ山",
        "a\r\nb",
        "\t\r\r",
        "\n\n",
        "\u{2028} x",
        "λ\r山\n\r🦀",
    ] {
        assert_eq!(single_line(text), text.replace(['\n', '\r'], " "));
    }
}

pub fn path_cow(raw: &str) -> Cow<'_, str> {
    if path_prefix(raw).is_empty() {
        Cow::Borrowed(raw)
    } else {
        let mut rooted = String::with_capacity(raw.len() + 1);
        rooted.push('/');
        rooted.push_str(raw);
        Cow::Owned(rooted)
    }
}

pub fn path(raw: &str) -> String {
    path_cow(raw).into_owned()
}

pub(super) fn path_prefix(raw: &str) -> &'static str {
    if raw.is_empty()
        || raw.starts_with(['/', '\\'])
        || raw.contains("://")
        || raw.as_bytes().get(1) == Some(&b':')
    {
        ""
    } else {
        "/"
    }
}

#[test]
fn root_evidence_paths_once() {
    assert_eq!(path("etc/passwd"), "/etc/passwd");
    assert_eq!(path("山/λ.txt"), "/山/λ.txt");
    assert!(matches!(path_cow("etc/passwd"), Cow::Owned(ref s) if s == "/etc/passwd"));
    for s in ["", "/etc/passwd", "C:/Users", "https://example.test"] {
        assert_eq!(path(s), s);
        assert!(matches!(path_cow(s), Cow::Borrowed(b) if b == s));
    }
    assert!(matches!(single_line_cow("plain"), Cow::Borrowed("plain")));
    assert!(matches!(single_line_cow("a\r\nb"), Cow::Owned(ref s) if s == "a  b"));
}

fn schema(
    first: &'static str,
    second: &'static str,
    third: &'static str,
    fourth: &'static str,
) -> [(&'static str, &'static str); 4] {
    let sort = match fourth {
        "Source" => "source",
        "Timestamp" => "timestamp",
        _ => "",
    };
    [(first, ""), (second, ""), (third, ""), (fourth, sort)]
}

fn text(value: &str) -> Option<&str> {
    let v = value.trim();
    (!v.is_empty() && !(v.starts_with(['{', '[']) && serde_json::from_str::<Value>(v).is_ok()))
        .then_some(value)
}

// Never display URL credentials, paths, signed queries or fragments.
fn web_host(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    (!host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)))
    .then_some(host)
}

// Both table and detail views use the same allowlist, not generic titles or raw values.
fn macos_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    let a = &row.details["attributes"];
    let field = |key: &str| a[key].as_str().and_then(text);
    let source = row.source.as_str();
    let file = source.rsplit('/').next().unwrap_or_default();
    let time = row.timestamp.as_deref().unwrap_or("");
    let group = || {
        field("accessGroup")
            .or(field("uuid"))
            .or(field("recordId"))
            .unwrap_or(file)
    };
    Some(match row.artifact_type.as_str() {
        "os.application_state" => [
            field("window_title").unwrap_or("Untitled window"),
            field("application_bundle_id").unwrap_or(""),
            field("application_bundle_version").unwrap_or(""),
            source,
        ],
        "os.dock_item" => [
            field("label")
                .or(field("bundle_identifier"))
                .or(field("tile_type"))
                .unwrap_or(file),
            match field("collection").unwrap_or("") {
                "persistent-apps" => "Pinned applications",
                "persistent-others" => "Other pinned items",
                "recent-apps" => "Recent applications",
                other => other,
            },
            field("position").unwrap_or(""),
            source,
        ],
        "os.appledouble" => [
            field("target_name").unwrap_or(file),
            match a["extended_attribute_count"].as_u64() {
                Some(0) => "None",
                Some(1) => "One",
                Some(_) => "Multiple",
                None => "",
            },
            if a["resource_fork"].is_object() {
                "Present"
            } else {
                ""
            },
            source,
        ],
        "os.extended_attribute" => [
            field("name").unwrap_or("Unnamed attribute"),
            field("target_name").unwrap_or(file),
            match a["value_length"].as_u64() {
                Some(0) => "Empty",
                Some(_) => "Non-empty",
                None => "",
            },
            source,
        ],
        "os.finder_history" => [
            field("path")
                .or(field("name"))
                .or(field("volume"))
                .unwrap_or(file),
            field("history_key").unwrap_or(""),
            field("volume").unwrap_or(""),
            time,
        ],
        "os.cryptographic_key" => [
            group(),
            match field("keyClass").unwrap_or("") {
                "0" => "Public key",
                "1" => "Private key",
                "2" => "Symmetric key",
                other => other,
            },
            field("keySizeBits").unwrap_or(""),
            time,
        ],
        "os.keychain_item" => [
            group(),
            match field("itemClass").unwrap_or("") {
                "generic-password" => "Generic password",
                "internet-password" => "Internet password",
                other => other,
            },
            match field("protectionClass").unwrap_or("") {
                "ak" => "When unlocked",
                "ck" => "After first unlock",
                "aku" => "When unlocked (this device)",
                "cku" => "After first unlock (this device)",
                other => other,
            },
            time,
        ],
        "os.quarantine_event" => [
            field("data_url")
                .and_then(web_host)
                .unwrap_or("Unknown host"),
            field("agent_name")
                .or(field("agent_bundle_id"))
                .unwrap_or(""),
            field("origin_url").and_then(web_host).unwrap_or(""),
            time,
        ],
        "os.trash" => [
            field("name").unwrap_or(file),
            field("path").unwrap_or(source),
            if a["trash_uid"].is_number() {
                "Volume"
            } else {
                "User"
            },
            source,
        ],
        _ => return None,
    })
}

pub fn cells<'a>(row: &'a ArtifactRecord, mixed: bool) -> [&'a str; 4] {
    if let Some(values) = projected_cells(row).or_else(|| macos_cells(row)) {
        return if mixed {
            [
                &row.artifact_type,
                values[0],
                &row.source,
                row.timestamp.as_deref().unwrap_or(""),
            ]
        } else {
            values
        };
    }
    let a = &row.details["attributes"];
    let field = |key: &str| a[key].as_str().and_then(text);
    let file = row.source.rsplit(['/', '\\']).next().unwrap_or_default();
    let kind = row.artifact_type.as_str();
    let title = || text(&row.title).filter(|s| *s != kind && !candidate_is_sensitive(row, s));
    let value = || {
        text(&row.value)
            .filter(|s| *s != kind && !sensitive_artifact(row) && !candidate_is_sensitive(row, s))
    };
    let profile = field("profile_name").or(field("profile")).unwrap_or(file);
    let address = |key: &str| {
        a[key][0]["address"]
            .as_str()
            .or(a[key][0].as_str())
            .or(field(key))
            .unwrap_or("")
    };
    let mut last = row.timestamp.as_deref().unwrap_or("");
    let (item, second, third) = match kind {
        "os.account_membership" => {
            last = match field("membership_basis") {
                Some("primary") => "Primary group",
                Some("explicit") => "Explicit member",
                other => other.unwrap_or(""),
            };
            (
                field("member_username")
                    .or(field("member_name"))
                    .or_else(title)
                    .unwrap_or(file),
                field("member_uid").unwrap_or(""),
                field("group_name").or(field("group_id")).unwrap_or(""),
            )
        }
        "os.account" => (
            field("username")
                .or(field("name"))
                .or_else(title)
                .unwrap_or(file),
            value().unwrap_or(""),
            row.source.as_str(),
        ),
        "communications.contact" => (
            field("first_name")
                .or(field("last_name"))
                .or_else(title)
                .unwrap_or(file),
            field("organization").unwrap_or(""),
            field("unique_id").unwrap_or(""),
        ),
        "stego.indicator" => {
            last = &row.source;
            (
                file,
                field("method").unwrap_or("Unresolved"),
                field("confidence").unwrap_or(""),
            )
        }
        "app.slack_installation" => {
            last = &row.source;
            (
                "Slack",
                field("version").unwrap_or(""),
                field("platform").unwrap_or(""),
            )
        }
        "app.log_event" => (
            field("app").unwrap_or(file),
            field("event").unwrap_or(""),
            field("level").unwrap_or(""),
        ),
        "app.sqlite_store" => {
            last = &row.source;
            (
                file,
                field("app").unwrap_or(""),
                field("state").unwrap_or(""),
            )
        }
        "document.external_reference" => {
            last = &row.source;
            (
                field("target").or_else(value).unwrap_or(file),
                field("format").unwrap_or(""),
                file,
            )
        }
        "email.message" => (
            field("subject").or_else(title).unwrap_or(file),
            address("from"),
            address("to"),
        ),
        "email.attachment" => {
            last = field("sha256").unwrap_or("");
            (
                field("name")
                    .or(field("filename"))
                    .unwrap_or("Unnamed attachment"),
                field("content_type").unwrap_or(""),
                file,
            )
        }
        "email.relationship" => {
            last = field("target_key").unwrap_or("");
            (
                field("relation").unwrap_or(file),
                file,
                field("source_key").unwrap_or(""),
            )
        }
        "file.carved" => {
            last = &row.source;
            (
                field("name").unwrap_or(file),
                field("extension").unwrap_or(""),
                field("sha256").unwrap_or(""),
            )
        }
        "file.hash" => {
            last = &row.source;
            (
                file,
                field("known_status").unwrap_or(""),
                field("sha256").unwrap_or(""),
            )
        }
        "file.type" => {
            last = &row.source;
            (
                field("file_name").unwrap_or(file),
                field("mime_type").unwrap_or(""),
                field("description").unwrap_or(""),
            )
        }
        "network.wifi" => {
            last = &row.source;
            (
                field("ssid").or_else(title).unwrap_or(file),
                file,
                row.parser_id.as_str(),
            )
        }
        "network.vpn_config" => {
            last = &row.source;
            (
                field("tunnel_name").or_else(title).unwrap_or(file),
                field("vpn_client").unwrap_or("vpn"),
                row.details["attributes"]["peer_count"]
                    .as_u64()
                    .map(|count| if count == 1 { "1 peer" } else { "multiple peers" })
                    .unwrap_or(""),
            )
        }
        "remote.saved_session" => {
            last = field("decryption_state").unwrap_or("");
            (
                field("session_name")
                    .or(field("name"))
                    .or(field("host_name"))
                    .or(field("hostname"))
                    .or(field("host"))
                    .or_else(title)
                    .unwrap_or(file),
                field("fs_protocol")
                    .or(field("protocol"))
                    .or(field("application"))
                    .or(field("client"))
                    .unwrap_or(""),
                field("host_name")
                    .or(field("hostname"))
                    .or(field("host"))
                    .or(field("user_name"))
                    .or(field("username"))
                    .or(field("user"))
                    .unwrap_or(""),
            )
        }
        "remote.file_transfer" => {
            last = field("remote_path").or(field("remote_file")).unwrap_or("");
            (
                field("direction").or_else(title).unwrap_or(file),
                field("host").or(field("hostname")).unwrap_or(""),
                field("local_file").unwrap_or(""),
            )
        }
        "cloud.rclone_remote" => {
            last = field("decryption_state").unwrap_or("");
            (
                field("remote_name").or_else(title).unwrap_or(file),
                field("remote_type").unwrap_or_else(|| {
                    if a["config_encrypted"].as_bool() == Some(true) {
                        "encrypted config"
                    } else {
                        ""
                    }
                }),
                field("endpoint")
                    .or(field("host"))
                    .or(field("bucket"))
                    .or(field("provider"))
                    .or(field("remote"))
                    .unwrap_or(""),
            )
        }
        "cloud.onedrive_odl_event" => {
            last = field("deobfuscation_state").unwrap_or("");
            let deobfuscated_preview = a["deobfuscated_strings"][0]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| a["extracted_paths"][0].as_str().filter(|s| !s.is_empty()))
                .or_else(|| a["extracted_urls"][0].as_str().filter(|s| !s.is_empty()))
                .or_else(|| {
                    if a["deobfuscated"].as_bool() == Some(true) {
                        Some("yes")
                    } else {
                        None
                    }
                })
                .unwrap_or("");
            (
                field("code_file").or_else(title).unwrap_or(file),
                field("code_func").unwrap_or(""),
                deobfuscated_preview,
            )
        }
        "chat.telegram_tdata" => {
            last = field("decryption_state").unwrap_or("");
            let accounts_fallback = match a["account_count"].as_u64() {
                Some(0) => "0 accounts",
                Some(1) => "1 account",
                Some(_) => "Multiple accounts",
                None => field("tdata_root").unwrap_or(file),
            };
            let main_dc = match a["accounts"][0]["main_dc_id"].as_i64() {
                Some(1) => "DC 1",
                Some(2) => "DC 2",
                Some(3) => "DC 3",
                Some(4) => "DC 4",
                Some(5) => "DC 5",
                Some(_) => "Custom DC",
                None => "",
            };
            let settings_summary = match a["settings"]["parsed_setting_ids"]
                .as_array()
                .map(Vec::len)
            {
                Some(0) => "0 settings",
                Some(1) => "1 setting",
                Some(2) => "2 settings",
                Some(3) => "3 settings",
                Some(4) => "4 settings",
                Some(5) => "5 settings",
                Some(6) => "6 settings",
                Some(7) => "7 settings",
                Some(8) => "8 settings",
                Some(_) => "Multiple settings",
                None => "",
            };
            (
                title().unwrap_or(accounts_fallback),
                main_dc,
                settings_summary,
            )
        }
        "vault.entry" | "password.vault_entry" => {
            last = field("decryption_state").unwrap_or("");
            let ctx = SensitiveContext::new(row);
            let entry_title = if ctx.declares_secret(&["attributes"], "title")
                || ctx.declares_secret(&[], "title")
                || field("title") == Some(REDACTED_VALUE)
            {
                MASKED_VALUE
            } else {
                field("title")
                    .or(field("name"))
                    .or(field("database_name"))
                    .or(field("profile_name"))
                    .or(field("vault_name"))
                    .or_else(title)
                    .unwrap_or(file)
            };
            let format = field("vault_format")
                .or(field("category_name"))
                .or(field("item_type"))
                .unwrap_or("");
            let account = if ctx.declares_secret(&["attributes"], "username")
                || field("username") == Some(REDACTED_VALUE)
            {
                MASKED_VALUE
            } else {
                field("username")
                    .or(field("email"))
                    .or(field("url"))
                    .or(field("group"))
                    .or(field("folder_name"))
                    .unwrap_or("")
            };
            (entry_title, format, account)
        }
        "crypto.wallet_vault" => {
            last = field("decryption_state").unwrap_or("");
            let wallet = field("wallet_app")
                .or(field("extension_id"))
                .or_else(title)
                .unwrap_or(file);
            let format = field("vault_format")
                .or(field("source_format"))
                .unwrap_or("");
            let addresses = match a["public_addresses"].as_array().map(Vec::len) {
                Some(0) => "0 addresses",
                Some(1) => a["public_addresses"][0].as_str().unwrap_or("1 address"),
                Some(_) => "Multiple addresses",
                None => "",
            };
            (wallet, format, addresses)
        }
        "windows.rdp_bitmap_tile" => {
            last = match a["materialized"].as_bool() {
                Some(true) => "materialized",
                Some(false) => "metadata only",
                None => "",
            };
            let size = match (a["width"].as_u64(), a["height"].as_u64()) {
                (Some(64), Some(64)) => "64x64",
                (Some(32), Some(32)) => "32x32",
                (Some(16), Some(16)) => "16x16",
                (Some(128), Some(128)) => "128x128",
                (Some(256), Some(256)) => "256x256",
                (Some(64), Some(32)) => "64x32",
                (Some(32), Some(64)) => "32x64",
                (Some(_), Some(_)) => field("pixel_format").unwrap_or("custom"),
                _ => field("pixel_format").unwrap_or(""),
            };
            (
                field("cache_format").unwrap_or(""),
                field("tile_key_hex")
                    .or(field("derived_relative_path"))
                    .or_else(title)
                    .unwrap_or(file),
                size,
            )
        }
        "windows.bits_job" => {
            last = field("notify_command")
                .or_else(|| a["remote_urls"][0].as_str().and_then(text))
                .or_else(|| a["local_paths"][0].as_str().and_then(text))
                .unwrap_or("");
            (
                field("job_name")
                    .or(field("job_id"))
                    .or_else(title)
                    .unwrap_or(file),
                field("job_type").unwrap_or(""),
                field("job_state").unwrap_or(""),
            )
        }
        "windows.wmi_persistence" => {
            last = match a["binding_resolved"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            };
            (
                field("wmi_class").unwrap_or(""),
                field("name").or_else(title).unwrap_or(file),
                field("command_line_template")
                    .or(field("executable_path"))
                    .or(field("query"))
                    .or(field("script_file_name"))
                    .or(field("script_text"))
                    .or(field("consumer_ref"))
                    .or(field("filter_ref"))
                    .unwrap_or(""),
            )
        }
        "os.powershell_transcript" => {
            last = field("ps_version").or(field("ps_edition")).unwrap_or("");
            let commands = match a["command_count"].as_u64() {
                Some(0) => "0 commands",
                Some(1) => "1 command",
                Some(_) => "Multiple commands",
                None => "",
            };
            (
                field("machine")
                    .or(field("host_name"))
                    .or_else(title)
                    .unwrap_or(file),
                field("username")
                    .or(field("user_profile"))
                    .or(field("run_as_user"))
                    .unwrap_or(""),
                commands,
            )
        }
        "office.onenote_note" => {
            last = field("text").or_else(value).unwrap_or("");
            let revision = match a["is_historical_revision"].as_bool() {
                Some(true) => "historical",
                Some(false) => "current",
                None => "",
            };
            (
                field("title").or_else(title).unwrap_or(file),
                field("author").unwrap_or(""),
                revision,
            )
        }
        "office.onenote_embedded" => {
            last = match a["is_executable_or_script"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            };
            let size = field("size")
                .or_else(|| match a["size"].as_u64() {
                    Some(0) => Some("0 B"),
                    Some(1..=1023) => Some("< 1 KiB"),
                    Some(1024..=1_048_575) => Some("< 1 MiB"),
                    Some(_) => Some(">= 1 MiB"),
                    None => None,
                })
                .unwrap_or("");
            (
                field("filename").or_else(title).unwrap_or(file),
                field("detected_type").or(field("extension")).unwrap_or(""),
                size,
            )
        }
        "web.extension" => (
            field("name").or_else(title).unwrap_or(file),
            field("version").unwrap_or(""),
            profile,
        ),
        "web.cookie" => (
            field("name").or_else(title).unwrap_or("Cookie"),
            field("domain")
                .or(field("host"))
                .or(row.domain.as_deref())
                .unwrap_or(""),
            profile,
        ),
        "web.login" => (
            field("url")
                .or(field("origin_url"))
                .or(field("signon_realm"))
                .or(row.domain.as_deref())
                .unwrap_or("Login"),
            if SensitiveContext::new(row).declares_secret(&["attributes"], "username") {
                MASKED_VALUE
            } else {
                field("username").unwrap_or("")
            },
            profile,
        ),
        "web.autofill" => (
            field("name")
                .or(field("record_kind"))
                .or_else(title)
                .unwrap_or("Autofill record"),
            field("record_kind").unwrap_or(""),
            profile,
        ),
        "web.permission" => (
            field("origin").or_else(title).unwrap_or(file),
            field("permission_type").or(field("type")).unwrap_or(""),
            profile,
        ),
        "web.preference" => (
            field("key").or(field("name")).or_else(title).unwrap_or(file),
            field("value").or_else(value).unwrap_or(""),
            field("profile_dir").unwrap_or(profile),
        ),
        "document.metadata" => (
            a["metadata"]["title"]
                .as_str()
                .and_then(text)
                .or(field("title"))
                .unwrap_or(file),
            a["metadata"]["author"]
                .as_str()
                .or(field("author"))
                .unwrap_or(""),
            file,
        ),
        "linux.recent_document" => {
            last = field("visited").unwrap_or(last);
            (
                field("path").unwrap_or(file),
                field("added").unwrap_or(""),
                field("modified").unwrap_or(""),
            )
        }
        "linux.trash_info"
        | "linux.thumbnail"
        | "linux.gtk_bookmark"
        | "linux.desktop_launcher"
        | "linux.mime_association" => {
            last = &row.source;
            match kind {
                "linux.trash_info" => (
                    field("original_path").unwrap_or(file),
                    field("deletion_date_local").unwrap_or(""),
                    file,
                ),
                "linux.thumbnail" => (
                    field("original_path").unwrap_or(file),
                    field("mime_type").unwrap_or(""),
                    field("original_size").unwrap_or(""),
                ),
                "linux.gtk_bookmark" => (field("path").unwrap_or(file), file, "GTK"),
                "linux.desktop_launcher" => (
                    field("name").unwrap_or(file),
                    field("entry_type").unwrap_or(""),
                    file,
                ),
                _ => (
                    field("mime_type").unwrap_or(""),
                    field("association").unwrap_or(""),
                    a["desktop_ids"][0].as_str().unwrap_or(""),
                ),
            }
        }
        "os.system_info" => {
            last = &row.source;
            (
                field("product_name")
                    .or(field("product_name_pretty"))
                    .or_else(title)
                    .unwrap_or(file),
                field("version")
                    .or(field("version_id"))
                    .or_else(value)
                    .unwrap_or(""),
                field("kernel_version").unwrap_or(""),
            )
        }
        "os.volume_mount" => {
            last = &row.source;
            (
                field("mount_point").or_else(title).unwrap_or(file),
                field("filesystem_type").unwrap_or(""),
                field("device").or(field("source")).unwrap_or(""),
            )
        }
        "os.service" => {
            last = &row.source;
            (
                field("name").or_else(title).unwrap_or(file),
                field("description").unwrap_or(""),
                field("manager").or(field("service_manager")).unwrap_or(""),
            )
        }
        "os.package_transaction" | "linux.package_activity" => {
            last = row
                .timestamp
                .as_deref()
                .or(field("timestamp_raw"))
                .unwrap_or("");
            (
                field("package")
                    .or(field("operation"))
                    .or_else(title)
                    .unwrap_or(file),
                field("action").or(field("mode")).unwrap_or(""),
                field("version")
                    .or(field("version_after"))
                    .filter(|v| *v != "<none>")
                    .unwrap_or(""),
            )
        }
        "os.webkit_origin" | "os.http_storage" => {
            last = &row.source;
            (
                field("domain").or_else(title).unwrap_or(""),
                field("app").unwrap_or(""),
                file,
            )
        }
        "os.developer_activity" => (
            field("item").or_else(title).unwrap_or(file),
            field("application_name").unwrap_or(""),
            field("evidence_kind").unwrap_or(""),
        ),
        "os.application_trace" => {
            last = &row.source;
            (
                field("application_name")
                    .or(field("bundle_identifier"))
                    .or_else(title)
                    .unwrap_or(file),
                field("evidence_kind").unwrap_or(""),
                field("version").unwrap_or(""),
            )
        }
        "os.installed_application" => (
            field("name")
                .or(field("package_name"))
                .or_else(title)
                .or_else(value)
                .unwrap_or(file),
            field("version").unwrap_or(""),
            field("publisher")
                .or(field("vendor"))
                .or(field("bundle_identifier"))
                .unwrap_or(""),
        ),
        "os.ds_store_entry" => {
            last = &row.source;
            (
                field("filename").or_else(title).unwrap_or(file),
                field("record_code").unwrap_or(""),
                field("display_value").or_else(value).unwrap_or(""),
            )
        }
        "os.shell_history" if !mixed && a.get("lines").is_some() => {
            last = field("lines").unwrap_or(row.value.as_str());
            (
                field("shell").unwrap_or(""),
                field("user_profile")
                    .or(field("username"))
                    .or(field("user"))
                    .unwrap_or(""),
                field("command").unwrap_or(file),
            )
        }
        "os.shell_history" => {
            last = field("lines").unwrap_or_else(|| match a["multiline"].as_bool() {
                Some(true) => "multiline",
                Some(false) => "1 line",
                None => {
                    if a.get("line_start").is_some() {
                        "1 line"
                    } else {
                        ""
                    }
                }
            });
            (
                field("shell").unwrap_or(""),
                field("user_profile")
                    .or(field("username"))
                    .or(field("user"))
                    .unwrap_or(""),
                field("command").or_else(value).or_else(title).unwrap_or(file),
            )
        }
        "web.history" | "web.bookmark" | "web.tab" => {
            let url = field("url")
                .or(field("page_url"))
                .or_else(value)
                .unwrap_or("");
            let distinct = |s: &&str| *s != url && *s != profile;
            let page = field("title")
                .filter(distinct)
                .or_else(|| field("page_title").filter(distinct))
                .or_else(|| title().filter(distinct))
                .or_else(|| row.domain.as_deref().filter(distinct))
                .unwrap_or(profile);
            (page, field("browser").unwrap_or(""), url)
        }
        "web.favicon" => (
            field("icon_url")
                .or_else(value)
                .or(field("url"))
                .unwrap_or(file)
                .trim_start_matches("fake-favicon-uri:"),
            field("browser").unwrap_or(""),
            field("profile_name")
                .or(field("profile"))
                .or_else(title)
                .unwrap_or(""),
        ),
        _ if sensitive_artifact(row) => (
            field("name")
                .or(field("record_kind"))
                .or(field("url"))
                .or(row.domain.as_deref())
                .or_else(title)
                .unwrap_or("Sensitive record"),
            field("record_kind").or(field("username")).unwrap_or(""),
            profile,
        ),
        _ => {
            let value = value();
            let item = field("title")
                .or(field("name"))
                .or_else(title)
                .or(value)
                .or(field("url"))
                .unwrap_or(file);
            (
                item,
                value
                    .filter(|v| *v != item)
                    .or(field("url").filter(|v| *v != item))
                    .unwrap_or(""),
                row.source.as_str(),
            )
        }
    };
    if mixed {
        [
            kind,
            item,
            &row.source,
            match kind {
                "os.package_transaction" | "linux.package_activity" => last,
                _ => row.timestamp.as_deref().unwrap_or(""),
            },
        ]
    } else if kind == "os.installed_application" {
        let path = row
            .source
            .rmatch_indices(['/', '\\'])
            .nth(3)
            .map_or(row.source.as_str(), |(i, _)| &row.source[i + 1..]);
        [item, second, third, path]
    } else {
        [item, second, third, last]
    }
}

#[test]
fn same_named_contacts_expose_distinct_source_record_ids() {
    let mut row = ArtifactRecord {
        id: "id".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        file_id: None,
        artifact_type: "communications.contact".into(),
        title: "Alex".into(),
        value: String::new(),
        source: "AddressBook-v22.abcddb".into(),
        timestamp: None,
        domain: None,
        parser_id: "test".into(),
        parser_version: "1".into(),
        provenance: Value::Null,
        details: serde_json::json!({"attributes":{"first_name":"Alex","unique_id":"A"}}),
    };
    assert_eq!(cells(&row, false), ["Alex", "", "A", ""]);
    row.details["attributes"]["unique_id"] = serde_json::json!("B");
    assert_eq!(cells(&row, false), ["Alex", "", "B", ""]);
}

#[test]
fn linux_membership_shows_member_and_basis() {
    let mut row = ArtifactRecord {
        id: "id".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        file_id: None,
        artifact_type: "os.account_membership".into(),
        title: "Membership".into(),
        value: String::new(),
        source: "etc/group".into(),
        timestamp: None,
        domain: None,
        parser_id: "test".into(),
        parser_version: "1".into(),
        provenance: Value::Null,
        details: serde_json::json!({"attributes":{"member_username":"alex","member_uid":"1001","group_name":"staff","membership_basis":"primary"}}),
    };
    assert_eq!(
        cells(&row, false),
        ["alex", "1001", "staff", "Primary group"]
    );
    row.details["attributes"]["membership_basis"] = serde_json::json!("explicit");
    assert_eq!(cells(&row, false)[3], "Explicit member");
}

#[test]
fn macos_metadata_columns_and_mixed_rows() {
    use serde_json::json;
    let src = "/fixture/source";
    let time = "2025-01-02T03:04:05Z";
    for (kind, attributes, expected) in [
        (
            "os.application_state",
            json!({"window_title":"Draft", "application_bundle_id":"org.editor",
            "application_bundle_version":"42"}),
            ["Draft", "org.editor", "42", src],
        ),
        (
            "os.dock_item",
            json!({"bundle_identifier":"org.editor", "collection":"recent-apps",
            "position":"0"}),
            ["org.editor", "Recent applications", "0", src],
        ),
        (
            "os.appledouble",
            json!({"target_name":"draft", "extended_attribute_count":3,
            "resource_fork":{"length":12}}),
            ["draft", "Multiple", "Present", src],
        ),
        (
            "os.extended_attribute",
            json!({"name":"com.example", "target_name":"draft",
            "value_length":9, "value":"SECRET"}),
            ["com.example", "draft", "Non-empty", src],
        ),
        (
            "os.finder_history",
            json!({"path":"/Docs", "history_key":"RecentFolders",
            "volume":"Work"}),
            ["/Docs", "RecentFolders", "Work", time],
        ),
        (
            "os.cryptographic_key",
            json!({"accessGroup":"org.editor", "keyClass":"1",
            "keySizeBits":"256", "key":"SECRET"}),
            ["org.editor", "Private key", "256", time],
        ),
        (
            "os.keychain_item",
            json!({"recordId":"7", "itemClass":"generic-password",
            "protectionClass":"ak", "encryptedPayload":{"content":"SECRET"}}),
            ["7", "Generic password", "When unlocked", time],
        ),
        (
            "os.quarantine_event",
            json!({"data_url":"https://user:SECRET@cdn.example/SECRET?q=SECRET",
            "agent_name":"Browser", "origin_url":"https://example.org#SECRET"}),
            ["cdn.example", "Browser", "example.org", time],
        ),
        (
            "os.trash",
            json!({"name":"draft", "path":"/.Trashes/501/draft", "trash_uid":501}),
            ["draft", "/.Trashes/501/draft", "Volume", src],
        ),
    ] {
        let mut row = ArtifactRecord {
            id: "id".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: None,
            artifact_type: kind.into(),
            title: "SECRET".into(),
            value: "SECRET".into(),
            source: src.into(),
            timestamp: Some(time.into()),
            domain: None,
            parser_id: "test".into(),
            parser_version: "1".into(),
            provenance: json!({"data":"SECRET"}),
            details: json!({"attributes":attributes}),
        };
        assert_ne!(columns(kind)[0].0, "Item");
        assert_eq!(
            columns(kind)[3].1,
            if expected[3] == src {
                "source"
            } else {
                "timestamp"
            }
        );
        assert_eq!(cells(&row, false), expected, "{kind}");
        assert_eq!(cells(&row, true), [kind, expected[0], src, time]);
        row.details = json!({"attributes":{"password":"SECRET", "data":"SECRET"}});
        for mixed in [false, true] {
            assert!(!cells(&row, mixed).join(" ").contains("SECRET"), "{kind}");
        }
    }
}

#[test]
fn quarantine_skips_non_web_and_malformed_urls() {
    for url in [
        "file:///private/file",
        "data:text/plain,SECRET",
        "https://",
        "https://bad host",
    ] {
        assert_eq!(web_host(url), None);
    }
}

#[test]
fn dpkg_history_preserves_removed_version_and_local_time() {
    let mut row = ArtifactRecord {
        id: "event".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        file_id: None,
        artifact_type: "os.package_transaction".into(),
        title: "Transaction".into(),
        value: String::new(),
        source: "/var/log/dpkg.log".into(),
        timestamp: None,
        domain: None,
        parser_id: "test".into(),
        parser_version: "1".into(),
        provenance: Value::Null,
        details: serde_json::json!({"attributes": {"package":"reader", "action":"remove",
            "version":"2.1", "version_after":"<none>", "timestamp_raw":"2025-01-02 10:00:00"}}),
    };
    assert_eq!(
        cells(&row, false),
        ["reader", "remove", "2.1", "2025-01-02 10:00:00"]
    );
    assert_eq!(cells(&row, true)[3], "2025-01-02 10:00:00");
    row.details["attributes"] = serde_json::json!({"operation":"configure", "mode":"packages"});
    assert_eq!(cells(&row, false), ["configure", "packages", "", ""]);
}

#[test]
fn application_trace_shows_evidence_and_falls_back_to_bundle_id() {
    let mut row = ArtifactRecord {
        id: "trace".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        file_id: None,
        artifact_type: "os.application_trace".into(),
        title: "Reference".into(),
        value: String::new(),
        source: "/fixture/example.plist".into(),
        timestamp: None,
        domain: None,
        details: serde_json::json!({"attributes": {
            "application_name": "Example",
            "bundle_identifier": "org.example.app",
            "evidence_kind": "preferences",
            "version": "1.2"
        }}),
        parser_id: "test".into(),
        parser_version: "1".into(),
        provenance: Value::Null,
    };
    assert_eq!(columns(&row.artifact_type)[0].0, "Application trace");
    assert_eq!(columns(&row.artifact_type)[3], ("Source path", "source"));
    assert_eq!(
        cells(&row, false),
        ["Example", "preferences", "1.2", "/fixture/example.plist"]
    );
    row.details["attributes"]["application_name"] = Value::Null;
    assert_eq!(cells(&row, false)[0], "org.example.app");
    assert_eq!(cells(&row, true)[1], "org.example.app");
}

const ARRAY_INDICES: [&str; 101] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99", "100",
];

fn encode_pointer(path: &[&str]) -> String {
    path.iter().fold(String::new(), |mut pointer, part| {
        pointer.push('/');
        pointer.push_str(&part.replace('~', "~0").replace('/', "~1"));
        pointer
    })
}

fn field_is_hidden(
    context: SensitiveContext<'_>,
    path: &[&str],
    key: &str,
    value: &Value,
) -> bool {
    value.as_str() == Some(REDACTED_VALUE) || sensitive_field(context, path, key)
}

fn display_value(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Bool(true) => "Yes".into(),
        Value::Bool(false) => "No".into(),
        Value::Object(_) | Value::Array(_) => {
            serde_json::to_string_pretty(value).unwrap_or_else(|_| "[unavailable]".into())
        }
        _ => value.to_string(),
    }
}

fn secret_copy_text(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        _ => serde_json::to_string(value).unwrap_or_else(|_| value.to_string()),
    }
}

/// Drawn rather than font-dependent so every masked leaf has a consistent eye
/// affordance on Linux, macOS and Windows builds.
fn eye_accessible_label(field_name: &str, visible: bool) -> String {
    format!("{} {field_name}", if visible { "Hide" } else { "Reveal" })
}

fn eye_button(ui: &mut egui::Ui, field_name: &str, visible: bool, enabled: bool) -> bool {
    let label = eye_accessible_label(field_name, visible);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24., 20.), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label.clone()));
    let visuals = ui.style().interact_selectable(&response, visible);
    if visible || response.hovered() || response.has_focus() {
        ui.painter().rect(
            rect,
            4.,
            visuals.weak_bg_fill,
            visuals.bg_stroke,
            egui::StrokeKind::Inside,
        );
    }
    let color = if enabled {
        visuals.text_color()
    } else {
        ui.visuals().weak_text_color()
    };
    let center = rect.center();
    ui.painter().add(egui::Shape::ellipse_stroke(
        center,
        egui::vec2(7., 4.5),
        egui::Stroke::new(1.3, color),
    ));
    ui.painter().circle_filled(center, 2.1, color);
    if !visible {
        ui.painter().line_segment(
            [center + egui::vec2(-6., 6.), center + egui::vec2(6., -6.)],
            egui::Stroke::new(1.4, color),
        );
    }
    response.on_hover_text(label).clicked() && enabled
}

fn field_row(
    ui: &mut egui::Ui,
    row: &ArtifactRecord,
    _context: SensitiveContext<'_>,
    name: &str,
    path: &[&str],
    stored: &Value,
    hidden: bool,
    reveal_state: &mut RevealState,
    request: &mut Option<RevealRequest>,
) {
    let pointer = encode_pointer(path);
    let revealed = hidden
        .then(|| reveal_state.revealed_value(&pointer).cloned())
        .flatten();
    let value = if let Some(value) = &revealed {
        display_value(value)
    } else if hidden {
        MASKED_VALUE.into()
    } else {
        display_value(stored)
    };
    if value.is_empty() {
        return;
    }
    let width = (ui.available_width() * 0.32).min(156.);
    ui.horizontal_top(|ui| {
        ui.add_sized(
            [width, 18.],
            egui::Label::new(egui::RichText::new(human(name)).weak())
                .truncate()
                .halign(egui::Align::Min),
        )
        .on_hover_text(name);
        if hidden {
            let clicked = eye_button(ui, name, revealed.is_some(), !reveal_state.pending());
            if clicked && request.is_none() {
                *request = reveal_state.request(row, pointer);
            }
        }
        if let Some(revealed) = &revealed
            && ui
                .small_button(format!("Copy {name}"))
                .on_hover_text(format!(
                    "Copy the revealed {name} value to the system clipboard"
                ))
                .clicked()
        {
            ui.ctx().copy_text(secret_copy_text(revealed));
        }
        // Sensitive plaintext is deliberately non-selectable. Copying it
        // requires the separate button that appears only after exact reveal.
        // The ordinary renderer remains selectable for examiner metadata.
        ui.add(egui::Label::new(value).wrap().selectable(!hidden));
    });
}

fn fields<'a>(
    ui: &mut egui::Ui,
    row: &ArtifactRecord,
    data: &'a Value,
    depth: usize,
    context: SensitiveContext<'_>,
    reveal_state: &mut RevealState,
    request: &mut Option<RevealRequest>,
    path: &mut Vec<&'a str>,
) {
    if depth > 8 {
        ui.weak("See raw record for deeper fields");
        return;
    }
    let mut entry = |display_name: &'a str, segment: &'a str, value: &'a Value| {
        if value.is_null() {
            return;
        }
        let hidden = field_is_hidden(context, path, segment, value);
        path.push(segment);
        if hidden {
            field_row(
                ui,
                row,
                context,
                display_name,
                path,
                value,
                true,
                reveal_state,
                request,
            );
        } else if value.is_object() || value.is_array() {
            let count = value
                .as_array()
                .map(Vec::len)
                .or_else(|| value.as_object().map(|object| object.len()))
                .unwrap_or(0);
            if count > 0 {
                let pointer = encode_pointer(path);
                egui::CollapsingHeader::new(format!("{} ({count})", human(display_name)))
                    .id_salt(pointer)
                    .default_open(display_name == "metadata")
                    .show(ui, |ui| {
                        fields(
                            ui,
                            row,
                            value,
                            depth + 1,
                            context,
                            reveal_state,
                            request,
                            path,
                        );
                    });
            }
        } else {
            field_row(
                ui,
                row,
                context,
                display_name,
                path,
                value,
                false,
                reveal_state,
                request,
            );
        }
        path.pop();
    };
    if let Some(object) = data.as_object() {
        if let Some(metadata) = object.get("metadata") {
            entry("metadata", "metadata", metadata);
        }
        for (key, value) in object {
            if key != "metadata" {
                entry(key.as_str(), key.as_str(), value);
            }
        }
    } else if let Some(array) = data.as_array() {
        for (index, value) in array.iter().take(100).enumerate() {
            entry(ARRAY_INDICES[index + 1], ARRAY_INDICES[index], value);
        }
        if array.len() > 100 {
            ui.weak("First 100 entries shown; see raw record for all entries.");
        }
    }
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

fn projected_summary(row: &ArtifactRecord) -> Option<Vec<String>> {
    memory::summary(row).or_else(|| windows::summary(row))
}

fn raw_record(row: &ArtifactRecord) -> String {
    if let Some(lines) = projected_summary(row) {
        return format!("{}\n{}", row.artifact_type, lines.join("\n"));
    }
    let context = SensitiveContext::new(row);
    let title = if candidate_is_sensitive(row, &row.title) {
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
    format!(
        "{}\n{}\n{}\n{details:#}\n{provenance:#}",
        row.artifact_type, title, value
    )
}

struct CachedRawRecord {
    id: String,
    case_id: String,
    data_source_id: String,
    artifact_type: String,
    title: String,
    value: String,
    source: String,
    timestamp: Option<String>,
    domain: Option<String>,
    details: Value,
    provenance: Value,
    rendered: String,
}

impl CachedRawRecord {
    fn matches(&self, row: &ArtifactRecord) -> bool {
        self.id == row.id
            && self.case_id == row.case_id
            && self.data_source_id == row.data_source_id
            && self.artifact_type == row.artifact_type
            && self.title == row.title
            && self.value == row.value
            && self.source == row.source
            && self.timestamp == row.timestamp
            && self.domain == row.domain
            && self.details == row.details
            && self.provenance == row.provenance
    }
}

fn cached_raw_record(ui: &egui::Ui, row: &ArtifactRecord) -> Arc<CachedRawRecord> {
    let cache_id = egui::Id::unique("artifact_display.raw_record");
    if let Some(cached) = ui
        .ctx()
        .data(|d| d.get_temp::<Arc<CachedRawRecord>>(cache_id))
        && cached.matches(row)
    {
        return cached;
    }
    let cached = Arc::new(CachedRawRecord {
        id: row.id.clone(),
        case_id: row.case_id.clone(),
        data_source_id: row.data_source_id.clone(),
        artifact_type: row.artifact_type.clone(),
        title: row.title.clone(),
        value: row.value.clone(),
        source: row.source.clone(),
        timestamp: row.timestamp.clone(),
        domain: row.domain.clone(),
        details: row.details.clone(),
        provenance: row.provenance.clone(),
        rendered: raw_record(row),
    });
    ui.ctx()
        .data_mut(|d| d.insert_temp(cache_id, Arc::clone(&cached)));
    cached
}

pub(crate) fn redacted_record(row: &ArtifactRecord) -> String {
    const LIMIT: usize = 16 * 1024;
    let mut record = raw_record(row);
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

fn inspector_path(raw: &str) -> Cow<'_, str> {
    let rooted = raw.strip_prefix('/').unwrap_or(raw);
    if let Some(relative) = rooted.strip_prefix("[root]/") {
        Cow::Owned(format!("/{}", relative.trim_start_matches('/')))
    } else {
        path_cow(raw)
    }
}

#[test]
fn inspector_preserves_real_paths_and_removes_only_virtual_root() {
    assert_eq!(
        inspector_path("/[root]/Windows/System32/config/SAM"),
        "/Windows/System32/config/SAM"
    );
    assert_eq!(inspector_path("[root]/Users/test"), "/Users/test");
    assert_eq!(inspector_path("Users/[root]/test"), "/Users/[root]/test");
    assert_eq!(inspector_path(""), "");
}

/// Keep navigation next to the exact source, independent of the record renderer.
pub fn source_line(ui: &mut egui::Ui, row: &ArtifactRecord, can_open: bool) -> bool {
    let source = inspector_path(&row.source);
    let linked = row.file_id.as_deref().is_some_and(|id| !id.is_empty());
    if source.is_empty() && !linked {
        return false;
    }
    let mut open = false;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 9.;
        ui.weak("Source");
        if linked && can_open {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                open = ui
                    .add_enabled(
                        can_open,
                        egui::Button::new(
                            egui::RichText::new("Open source").color(super::theme::ACCENT),
                        )
                        .frame(false),
                    )
                    .on_hover_text("Open source file in Files")
                    .clicked();
                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.add(egui::Label::new(source.as_ref()).wrap().selectable(true))
                        .on_hover_text(&row.source);
                });
            });
        } else {
            ui.add(egui::Label::new(source.as_ref()).wrap().selectable(true))
                .on_hover_text(&row.source);
        }
    });
    open
}

pub fn details(
    ui: &mut egui::Ui,
    row: &ArtifactRecord,
    reveal_state: &mut RevealState,
) -> Option<RevealRequest> {
    reveal_state.ensure_row(row);
    if let Some(lines) = projected_summary(row) {
        for line in lines {
            ui.label(line);
        }
        return None;
    }
    if let Some(values) = macos_cells(row) {
        let kind = row.artifact_type.as_str();
        for ((label, key), value) in columns(kind).into_iter().zip(values) {
            if key != "source" && !value.is_empty() && value != row.source {
                ui.label(format!("{label}: {value}"));
            }
        }
        // Numeric JSON metadata cannot be borrowed as table strings.
        let extra: &[(&str, &str)] = match kind {
            "os.appledouble" => &[
                ("Attribute count", "extended_attribute_count"),
                ("Version", "version"),
            ],
            "os.extended_attribute" => &[("Value length (bytes)", "value_length")],
            "os.trash" => &[("Size (bytes)", "size_bytes"), ("Trash UID", "trash_uid")],
            _ => &[],
        };
        for &(label, key) in extra {
            if let Some(n) = row.details["attributes"][key].as_u64() {
                ui.label(format!("{label}: {n}"));
            }
        }
        return None;
    }
    if row.artifact_type == "os.application_trace" {
        ui.strong("This trace does not confirm that the application was installed.");
    }
    let context = SensitiveContext::new(row);
    let title_hidden = row.title == REDACTED_VALUE || candidate_is_sensitive(row, &row.title);
    let value_hidden = row.value == REDACTED_VALUE || candidate_is_sensitive(row, &row.value);
    let has_sensitive = title_hidden
        || value_hidden
        || has_sensitive_value(&row.details, context, &mut Vec::new())
        || has_sensitive_value(&row.provenance, context, &mut vec!["provenance"]);
    if has_sensitive {
        ui.horizontal_wrapped(|ui| {
            if reveal_state.pending() {
                ui.spinner();
                ui.weak("Revealing one exact sensitive field…");
            } else {
                ui.weak(match row.artifact_type.as_str() {
                    "os.account_credential" => {
                        "Account credential fields are hidden. Reveal one exact field here or use the scoped Credentials view."
                    }
                    "os.system_secret" => {
                        "Machine-wide secret fields are hidden. Reveal only the exact value needed."
                    }
                    _ => "Sensitive fields are hidden. Use the eye beside one field to reveal only that value.",
                });
            }
        });
    }
    if let Some(error) = reveal_state.error.as_deref() {
        ui.colored_label(ui.visuals().error_fg_color, error);
    }

    let mut request = None;
    if title_hidden {
        field_row(
            ui,
            row,
            context,
            "title",
            &["title"],
            &Value::String(row.title.clone()),
            true,
            reveal_state,
            &mut request,
        );
    }
    if value_hidden {
        field_row(
            ui,
            row,
            context,
            "value",
            &["value"],
            &Value::String(row.value.clone()),
            true,
            reveal_state,
            &mut request,
        );
    } else {
        let item = cells(row, false)[0];
        if let Some(value) = text(&row.value).filter(|value| {
            *value != row.artifact_type
                && *value != item
                && !sensitive_artifact(row)
                && !candidate_is_sensitive(row, value)
                && (row.source.is_empty() || !value.contains(&row.source))
        }) {
            ui.label(value);
        }
    }

    ui.separator();
    ui.push_id(&row.id, |ui| {
        let (attributes, mut attribute_path) = row
            .details
            .get("attributes")
            .map(|attributes| (attributes, vec!["attributes"]))
            .unwrap_or((&row.details, vec!["details"]));
        fields(
            ui,
            row,
            attributes,
            0,
            context,
            reveal_state,
            &mut request,
            &mut attribute_path,
        );
        ui.collapsing("Provenance", |ui| {
            ui.label(format!("{} · {}", row.parser_id, row.parser_version));
            fields(
                ui,
                row,
                &row.provenance,
                0,
                context,
                reveal_state,
                &mut request,
                &mut vec!["provenance"],
            );
        });
        ui.collapsing("Raw record", |ui| {
            let raw = cached_raw_record(ui, row);
            ui.monospace(&raw.rendered);
            if reveal_state.revealed.is_some() {
                ui.weak("The raw record remains redacted after a field reveal.");
            }
        });
    });
    request
}

#[cfg(test)]
mod secret_tests {
    use super::*;
    use serde_json::json;

    fn artifact(kind: &str, value: &str, attributes: Value) -> ArtifactRecord {
        ArtifactRecord {
            id: format!("{kind}-id"),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: Some("file".into()),
            artifact_type: kind.into(),
            title: "Browser record".into(),
            value: value.into(),
            source: "Profile/Cookies".into(),
            timestamp: Some("2026-01-02T03:04:05Z".into()),
            domain: Some("example.test".into()),
            parser_id: "test".into(),
            parser_version: "1".into(),
            provenance: json!({"sourcePath":"Profile/Cookies"}),
            details: json!({"attributes": attributes}),
        }
    }

    #[test]
    fn cookie_tables_and_raw_record_never_expose_value_by_default() {
        let mut row = artifact(
            "web.cookie",
            "cookie-secret",
            json!({
                "name":"session",
                "domain":"example.test",
                "profile_name":"Default",
                "value":"cookie-secret",
                "encrypted_value_bytes":83,
                "value_decrypted":true
            }),
        );
        assert_eq!(
            cells(&row, false),
            ["session", "example.test", "Default", "2026-01-02T03:04:05Z"]
        );
        assert!(!cells(&row, false).join(" ").contains("cookie-secret"));
        assert_eq!(table_value(&row), MASKED_VALUE);
        row.title = "cookie-secret".into();
        assert_eq!(table_title(&row), MASKED_VALUE);
        let hidden = raw_record(&row);
        assert!(!hidden.contains("cookie-secret"));
        assert!(hidden.contains(REDACTED_VALUE));
        assert!(hidden.contains("encrypted_value_bytes"));
        assert!(!raw_record(&row).contains("cookie-secret"));
    }

    #[test]
    fn login_passwords_and_password_notes_are_redacted_independently() {
        let row = artifact(
            "web.login",
            "https://example.test",
            json!({
                "url":"https://example.test",
                "username":"examiner",
                "password":"password-secret",
                "password_notes":[{"key":"hint", "value":"note-secret", "confidential":true}],
                "password_value_bytes":64
            }),
        );
        assert_eq!(cells(&row, false)[0], "https://example.test");
        assert_eq!(cells(&row, false)[1], "examiner");
        let hidden = raw_record(&row);
        assert!(!hidden.contains("password-secret"));
        assert!(!hidden.contains("note-secret"));
        assert!(hidden.contains("password_value_bytes"));

        let recovered_username = artifact(
            "web.login",
            "https://example.test",
            json!({
                "url":"https://example.test",
                "username":"recovered-username-secret",
                "secret_fields":["username"]
            }),
        );
        assert_eq!(cells(&recovered_username, false)[1], MASKED_VALUE);
        assert!(
            !cells(&recovered_username, false)
                .join(" ")
                .contains("recovered-username-secret")
        );
    }

    #[test]
    fn payment_and_ai_values_are_redacted_but_recovery_metadata_remains() {
        for (record_kind, key) in [
            ("local_card", "card_number"),
            ("local_iban", "value"),
            ("local_stored_cvc", "value"),
            ("token_service", "encrypted_token"),
            ("autofill_ai_attribute", "value"),
            ("generic_payment_instrument", "serialized_value"),
        ] {
            let mut attributes = json!({
                "name":"Recovered payment metadata",
                "record_kind":record_kind,
                "decryption_state":"decrypted",
                "decrypted_value_sha256":"safe-digest",
                "encrypted_value_bytes":96
            });
            attributes[key] = json!("secret-value");
            let row = artifact("web.autofill", "secret-value", attributes);
            let hidden = raw_record(&row);
            assert!(!hidden.contains("secret-value"), "{record_kind} {key}");
            assert!(hidden.contains("safe-digest"), "{record_kind} {key}");
            assert!(!cells(&row, false).join(" ").contains("secret-value"));
        }
    }

    #[test]
    fn windows_credentials_and_system_secrets_are_redacted() {
        for (kind, key) in [
            ("os.account_credential", "nt_hash"),
            ("os.account_credential", "nt_hash_history"),
            ("os.account_credential", "dcc2_hash"),
            ("os.account_credential", "password_hint"),
            ("os.account_credential", "security_answers"),
            ("os.account_credential", "security_answer_verifier"),
            ("os.account_credential", "credhist_value"),
            ("os.account_credential", "vault_value"),
            ("os.system_secret", "dpapi_machine_key"),
            ("os.system_secret", "nlkm_key"),
            ("os.system_secret", "machine_account_password_hex"),
            ("os.system_secret", "service_password"),
            ("os.system_secret", "cached_credential"),
            ("os.system_secret", "secret_sha256"),
            ("os.account_credential", "future_private_bytes"),
            ("os.account_credential", "future_private_sha256"),
        ] {
            let mut attributes = json!({
                "name":"Credential metadata",
                "secret_value_bytes":32,
                "secret_fields":[key]
            });
            attributes[key] = json!("windows-secret");
            let row = artifact(kind, "windows-secret", attributes);
            assert_eq!(table_value(&row), MASKED_VALUE);
            assert!(!cells(&row, false).join(" ").contains("windows-secret"));
            assert!(!raw_record(&row).contains("windows-secret"));
            assert!(!raw_record(&row).contains("windows-secret"));
        }
    }

    fn reveal(request: &RevealRequest, value: Value) -> Result<ArtifactSecretReveal, String> {
        Ok(ArtifactSecretReveal {
            artifact_id: request.artifact_id.clone(),
            data_source_id: request.data_source_id.clone(),
            field_path: request.field_path.clone(),
            value: martyrdom_api::models::ArtifactSecretValue::new(value),
        })
    }

    #[test]
    fn eye_accessibility_names_the_exact_field_without_its_value() {
        assert_eq!(eye_accessible_label("nt_hash", false), "Reveal nt_hash");
        assert_eq!(eye_accessible_label("value", false), "Reveal value");
        assert_eq!(eye_accessible_label("value", true), "Hide value");
    }

    #[test]
    fn revealed_secret_copy_preserves_plaintext_and_structured_values() {
        assert_eq!(
            secret_copy_text(&json!("NT-HASH-SENTINEL")),
            "NT-HASH-SENTINEL"
        );
        assert_eq!(
            secret_copy_text(&json!(["FIRST-HASH", "SECOND-HASH"])),
            "[\"FIRST-HASH\",\"SECOND-HASH\"]"
        );
        assert_eq!(
            secret_copy_text(&json!({"answer":"SECRET", "version":1})),
            "{\"answer\":\"SECRET\",\"version\":1}"
        );
    }

    #[test]
    fn system_browser_app_and_orphan_account_secrets_have_exact_paths() {
        for (kind, attributes, expected) in [
            (
                "os.system_secret",
                json!({"credential_kind":"dpapi", "dpapi_machine_key":REDACTED_VALUE}),
                "/attributes/dpapi_machine_key",
            ),
            (
                "web.login",
                json!({"username":"safe", "password":REDACTED_VALUE}),
                "/attributes/password",
            ),
            (
                "app.credential",
                json!({"app":"signal", "secret_fields":["value"], "value":REDACTED_VALUE}),
                "/attributes/value",
            ),
            (
                "os.account_credential",
                json!({"credential_kind":"dcc2", "dcc2_hash":REDACTED_VALUE}),
                "/attributes/dcc2_hash",
            ),
        ] {
            let row = artifact(kind, REDACTED_VALUE, attributes);
            let context = SensitiveContext::new(&row);
            let key = expected.rsplit('/').next().unwrap();
            assert!(field_is_hidden(
                context,
                &["attributes"],
                key,
                &row.details["attributes"][key],
            ));
            let mut state = RevealState::default();
            state.select(Some(&row), 7);
            let request = state.request(&row, expected.into()).unwrap();
            assert_eq!(request.case_id, "case");
            assert_eq!(request.data_source_id, "source");
            assert_eq!(request.artifact_id, row.id);
            assert_eq!(request.field_path, expected);
        }
    }

    #[test]
    fn app_credentials_fail_closed_but_keep_allowlisted_metadata() {
        let row = artifact(
            "app.credential",
            "safe summary that must still be table-masked",
            json!({
                "application":"Signal",
                "source_store":"config_json",
                "credential_kind":"session",
                "state":"recovered",
                "future_material":"future-secret"
            }),
        );
        let context = SensitiveContext::new(&row);
        assert!(!field_is_hidden(
            context,
            &["attributes"],
            "application",
            &row.details["attributes"]["application"],
        ));
        assert!(!field_is_hidden(
            context,
            &["attributes"],
            "source_store",
            &row.details["attributes"]["source_store"],
        ));
        assert!(field_is_hidden(
            context,
            &["attributes"],
            "future_material",
            &row.details["attributes"]["future_material"],
        ));
        assert_eq!(table_value(&row), MASKED_VALUE);
        assert!(!raw_record(&row).contains("future-secret"));
    }

    #[test]
    fn one_field_reveal_never_exposes_a_sibling_or_raw_record() {
        let row = artifact(
            "app.credential",
            REDACTED_VALUE,
            json!({
                "app":"signal",
                "secret_fields":["token", "password"],
                "token":REDACTED_VALUE,
                "password":REDACTED_VALUE
            }),
        );
        let mut state = RevealState::default();
        state.select(Some(&row), 1);
        let token = state.request(&row, "/attributes/token".into()).unwrap();
        assert!(state.apply(&token, reveal(&token, json!("TOKEN-SENTINEL"))));
        assert_eq!(
            state.revealed_value("/attributes/token"),
            Some(&json!("TOKEN-SENTINEL"))
        );
        assert!(state.revealed_value("/attributes/password").is_none());

        let password = state.request(&row, "/attributes/password".into()).unwrap();
        assert!(state.revealed_value("/attributes/token").is_none());
        assert!(state.apply(&password, reveal(&password, json!("PASSWORD-SENTINEL")),));
        assert!(state.revealed_value("/attributes/token").is_none());
        assert_eq!(
            state.revealed_value("/attributes/password"),
            Some(&json!("PASSWORD-SENTINEL"))
        );
        let raw = raw_record(&row);
        assert!(!raw.contains("TOKEN-SENTINEL"));
        assert!(!raw.contains("PASSWORD-SENTINEL"));
    }

    #[test]
    fn stale_a_b_a_reveal_reply_is_discarded_by_generation() {
        let a = artifact(
            "os.system_secret",
            REDACTED_VALUE,
            json!({"secret_fields":["value"], "value":REDACTED_VALUE}),
        );
        let mut b = a.clone();
        b.id = "other-artifact".into();
        let mut state = RevealState::default();
        state.select(Some(&a), 10);
        let old = state.request(&a, "/attributes/value".into()).unwrap();
        state.select(Some(&b), 10);
        state.select(Some(&a), 10);
        assert!(!state.apply(&old, reveal(&old, json!("STALE-SENTINEL"))));
        assert!(state.revealed_value("/attributes/value").is_none());
    }

    #[test]
    fn wireguard_vpn_config_hides_declared_secrets_and_supports_one_field_reveal() {
        let row = artifact(
            "network.vpn_config",
            "wireguard",
            json!({
                "vpn_client": "wireguard",
                "tunnel_name": "corp0",
                "private_key": REDACTED_VALUE,
                "preshared_keys": REDACTED_VALUE,
                "peer_count": 1,
                "secret_fields": ["private_key", "preshared_keys"]
            }),
        );
        let context = SensitiveContext::new(&row);
        assert!(field_is_hidden(
            context,
            &["attributes"],
            "private_key",
            &row.details["attributes"]["private_key"],
        ));
        assert!(field_is_hidden(
            context,
            &["attributes"],
            "preshared_keys",
            &row.details["attributes"]["preshared_keys"],
        ));
        assert!(!field_is_hidden(
            context,
            &["attributes"],
            "tunnel_name",
            &row.details["attributes"]["tunnel_name"],
        ));
        let mut state = RevealState::default();
        state.select(Some(&row), 3);
        let req = state.request(&row, "/attributes/private_key".into()).unwrap();
        assert!(state.apply(&req, reveal(&req, json!("WG-PRIVATE-SENTINEL"))));
        assert_eq!(
            state.revealed_value("/attributes/private_key"),
            Some(&json!("WG-PRIVATE-SENTINEL"))
        );
        assert!(state.revealed_value("/attributes/preshared_keys").is_none());
        assert!(!raw_record(&row).contains("WG-PRIVATE-SENTINEL"));
    }

    #[test]
    fn remote_saved_session_and_rclone_remote_display_and_secret_masking() {
        let winscp = artifact(
            "remote.saved_session",
            "WinSCP · SFTP · sftp.example.test:22 · alice · recovered",
            json!({
                "application": "WinSCP",
                "session_name": "prod-sftp",
                "fs_protocol": "SFTP",
                "host_name": "sftp.example.test",
                "port_number": 22,
                "user_name": "alice",
                "decryption_state": "recovered",
                "password": REDACTED_VALUE,
                "proxy_password": REDACTED_VALUE,
                "secret_fields": ["password", "proxy_password"]
            }),
        );
        assert_eq!(
            columns("remote.saved_session").map(|(h, _)| h),
            ["Session", "Protocol", "Host", "State"]
        );
        assert_eq!(
            cells(&winscp, false),
            ["prod-sftp", "SFTP", "sftp.example.test", "recovered"]
        );
        let ctx = SensitiveContext::new(&winscp);
        assert!(field_is_hidden(
            ctx,
            &["attributes"],
            "password",
            &winscp.details["attributes"]["password"],
        ));
        assert!(field_is_hidden(
            ctx,
            &["attributes"],
            "proxy_password",
            &winscp.details["attributes"]["proxy_password"],
        ));
        assert!(!field_is_hidden(
            ctx,
            &["attributes"],
            "host_name",
            &winscp.details["attributes"]["host_name"],
        ));

        let mremoteng = artifact(
            "remote.saved_session",
            "mRemoteNG · RDP · dc01.example.test:3389 · admin · decrypted",
            json!({
                "client": "mRemoteNG",
                "name": "dc01",
                "protocol": "RDP",
                "hostname": "dc01.example.test",
                "port": 3389,
                "username": "admin",
                "has_encrypted_password": true,
                "decryption_state": "decrypted",
                "password": REDACTED_VALUE
            }),
        );
        assert_eq!(
            cells(&mremoteng, false),
            ["dc01", "RDP", "dc01.example.test", "decrypted"]
        );
        let mctx = SensitiveContext::new(&mremoteng);
        assert!(field_is_hidden(
            mctx,
            &["attributes"],
            "password",
            &mremoteng.details["attributes"]["password"],
        ));
        assert!(!field_is_hidden(
            mctx,
            &["attributes"],
            "has_encrypted_password",
            &mremoteng.details["attributes"]["has_encrypted_password"],
        ));

        let rclone = artifact(
            "cloud.rclone_remote",
            "s3 · s3.example.test · encrypted config · decrypted",
            json!({
                "remote_name": "prod-s3",
                "remote_type": "s3",
                "endpoint": "s3.example.test",
                "config_encrypted": true,
                "decryption_state": "decrypted",
                "secret_access_key": REDACTED_VALUE,
                "pass": REDACTED_VALUE,
                "sas_url": REDACTED_VALUE
            }),
        );
        assert_eq!(
            columns("cloud.rclone_remote").map(|(h, _)| h),
            ["Remote", "Type", "Endpoint", "State"]
        );
        assert_eq!(
            cells(&rclone, false),
            ["prod-s3", "s3", "s3.example.test", "decrypted"]
        );
        let rctx = SensitiveContext::new(&rclone);
        for key in ["secret_access_key", "pass", "sas_url"] {
            assert!(
                field_is_hidden(rctx, &["attributes"], key, &rclone.details["attributes"][key]),
                "{key} must be hidden"
            );
        }
        assert!(!field_is_hidden(
            rctx,
            &["attributes"],
            "endpoint",
            &rclone.details["attributes"]["endpoint"],
        ));

        let mut reveal_state = RevealState::default();
        reveal_state.select(Some(&rclone), 5);
        let req = reveal_state
            .request(&rclone, "/attributes/secret_access_key".into())
            .unwrap();
        assert!(reveal_state.apply(&req, reveal(&req, json!("RCLONE-SAK-SENTINEL"))));
        assert_eq!(
            reveal_state.revealed_value("/attributes/secret_access_key"),
            Some(&json!("RCLONE-SAK-SENTINEL"))
        );
        assert!(reveal_state.revealed_value("/attributes/pass").is_none());
        assert!(!raw_record(&rclone).contains("RCLONE-SAK-SENTINEL"));
    }

    #[test]
    fn telegram_tdata_display_and_secret_masking() {
        let mut tdata = artifact(
            "chat.telegram_tdata",
            "decrypted · DC 2 · 2 settings",
            json!({
                "decryption_state": "decrypted",
                "tdf_version": 4016000,
                "tdata_root": "Users/alice/AppData/Roaming/Telegram Desktop/tdata",
                "account_count": 1,
                "accounts": [{
                    "data_name": "D877F783D5D3EF8C",
                    "user_id": 123456789,
                    "main_dc_id": 2
                }],
                "settings": {"parsed_setting_ids": ["dbiAutoStart", "dbiDownloadPath"]},
                "auth_keys": REDACTED_VALUE,
                "secret_fields": ["auth_keys"]
            }),
        );
        tdata.title = "1 account (user 123456789)".into();
        assert_eq!(
            columns("chat.telegram_tdata").map(|(h, _)| h),
            ["Accounts", "Main DC", "Settings", "State"]
        );
        assert_eq!(
            cells(&tdata, false),
            ["1 account (user 123456789)", "DC 2", "2 settings", "decrypted"]
        );
        let ctx = SensitiveContext::new(&tdata);
        assert!(field_is_hidden(
            ctx,
            &["attributes"],
            "auth_keys",
            &tdata.details["attributes"]["auth_keys"],
        ));
        assert!(field_is_hidden(
            ctx,
            &["attributes", "auth_keys", "0"],
            "auth_key_hex",
            &json!("TG-AUTH-SENTINEL"),
        ));
        assert!(!field_is_hidden(
            ctx,
            &["attributes"],
            "decryption_state",
            &tdata.details["attributes"]["decryption_state"],
        ));
        assert!(!field_is_hidden(
            ctx,
            &["attributes"],
            "tdata_root",
            &tdata.details["attributes"]["tdata_root"],
        ));

        let mut reveal_state = RevealState::default();
        reveal_state.select(Some(&tdata), 7);
        let req = reveal_state
            .request(&tdata, "/attributes/auth_keys".into())
            .unwrap();
        assert!(reveal_state.apply(
            &req,
            reveal(&req, json!([{"dc_id": 2, "auth_key_hex": "TG-AUTH-SENTINEL"}]))
        ));
        assert_eq!(
            reveal_state.revealed_value("/attributes/auth_keys"),
            Some(&json!([{"dc_id": 2, "auth_key_hex": "TG-AUTH-SENTINEL"}]))
        );
        assert!(!raw_record(&tdata).contains("TG-AUTH-SENTINEL"));
    }

    #[test]
    fn vault_entry_and_crypto_wallet_vault_display_and_secret_masking() {
        let mut bw = artifact(
            "vault.entry",
            "bitwarden_desktop_json · alice@example.test · decrypted",
            json!({
                "vault_format": "bitwarden_desktop_json",
                "decryption_state": "decrypted",
                "title": "Corp SSO",
                "username": "alice@example.test",
                "password": REDACTED_VALUE,
                "notes": REDACTED_VALUE,
                "totp": REDACTED_VALUE,
                "concealed_fields": REDACTED_VALUE,
                "card_number": REDACTED_VALUE,
                "card_code": REDACTED_VALUE,
                "ssh_private_key": REDACTED_VALUE,
                "custom_fields": REDACTED_VALUE,
                "secret_fields": [
                    "password",
                    "notes",
                    "totp",
                    "concealed_fields",
                    "card_number",
                    "card_code",
                    "ssh_private_key",
                    "custom_fields"
                ]
            }),
        );
        bw.title = "Corp SSO".into();
        assert_eq!(
            columns("vault.entry").map(|(h, _)| h),
            ["Entry", "Format", "Account", "State"]
        );
        assert_eq!(
            cells(&bw, false),
            ["Corp SSO", "bitwarden_desktop_json", "alice@example.test", "decrypted"]
        );
        let bw_ctx = SensitiveContext::new(&bw);
        for key in [
            "password",
            "notes",
            "totp",
            "concealed_fields",
            "card_number",
            "card_code",
            "ssh_private_key",
            "custom_fields",
        ] {
            assert!(field_is_hidden(
                bw_ctx,
                &["attributes"],
                key,
                &bw.details["attributes"][key],
            ));
        }
        assert!(!field_is_hidden(
            bw_ctx,
            &["attributes"],
            "title",
            &bw.details["attributes"]["title"],
        ));
        assert!(!field_is_hidden(
            bw_ctx,
            &["attributes"],
            "username",
            &bw.details["attributes"]["username"],
        ));

        // KeePass password.vault_entry with secret title/username masks both columns.
        let kp = artifact(
            "password.vault_entry",
            REDACTED_VALUE,
            json!({
                "vault_format": "kdbx4",
                "decryption_state": "decrypted",
                "title": REDACTED_VALUE,
                "username": REDACTED_VALUE,
                "password": REDACTED_VALUE,
                "secret_fields": ["title", "username", "password"]
            }),
        );
        assert_eq!(
            cells(&kp, false),
            [MASKED_VALUE, "kdbx4", MASKED_VALUE, "decrypted"]
        );

        let mut wallet = artifact(
            "crypto.wallet_vault",
            "leveldb · 1 address · recovered",
            json!({
                "wallet_app": "metamask",
                "extension_id": "nkbihfbeogaeaoehlefnkodbefgpgknn",
                "source_format": "leveldb",
                "vault_format": "metamask_webcrypto_aes_gcm",
                "decryption_state": "recovered",
                "public_addresses": ["0x1234567890abcdef1234567890abcdef12345678"],
                "mnemonics": REDACTED_VALUE,
                "private_keys": REDACTED_VALUE,
                "secret_fields": ["mnemonics", "private_keys"]
            }),
        );
        wallet.title = "metamask".into();
        assert_eq!(
            columns("crypto.wallet_vault").map(|(h, _)| h),
            ["Wallet", "Format", "Addresses", "State"]
        );
        assert_eq!(
            cells(&wallet, false),
            [
                "metamask",
                "metamask_webcrypto_aes_gcm",
                "0x1234567890abcdef1234567890abcdef12345678",
                "recovered"
            ]
        );
        let wallet_ctx = SensitiveContext::new(&wallet);
        assert!(field_is_hidden(
            wallet_ctx,
            &["attributes"],
            "mnemonics",
            &wallet.details["attributes"]["mnemonics"],
        ));
        assert!(field_is_hidden(
            wallet_ctx,
            &["attributes"],
            "private_keys",
            &wallet.details["attributes"]["private_keys"],
        ));
        assert!(!field_is_hidden(
            wallet_ctx,
            &["attributes"],
            "wallet_app",
            &wallet.details["attributes"]["wallet_app"],
        ));

        let mut reveal_state = RevealState::default();
        reveal_state.select(Some(&wallet), 9);
        let req = reveal_state
            .request(&wallet, "/attributes/mnemonics".into())
            .unwrap();
        assert!(reveal_state.apply(
            &req,
            reveal(&req, json!(["abandon abandon abandon about"]))
        ));
        assert_eq!(
            reveal_state.revealed_value("/attributes/mnemonics"),
            Some(&json!(["abandon abandon abandon about"]))
        );
    }

    #[test]
    fn batch5_display_projections_and_secret_masking() {
        let odl = artifact(
            "cloud.onedrive_odl_event",
            "Q4-Report.xlsx · deobfuscated",
            json!({
                "code_file": "SyncEngine.cpp",
                "code_func": "UploadFile",
                "deobfuscated": true,
                "deobfuscated_strings": ["Q4-Report.xlsx"],
                "deobfuscation_state": "deobfuscated"
            }),
        );
        assert_eq!(
            columns("cloud.onedrive_odl_event").map(|(h, _)| h),
            ["Code File", "Function", "Deobfuscated", "State"]
        );
        assert_eq!(
            cells(&odl, false),
            ["SyncEngine.cpp", "UploadFile", "Q4-Report.xlsx", "deobfuscated"]
        );

        let transfer = artifact(
            "remote.file_transfer",
            "FileZilla · upload · sftp.example.test:22",
            json!({
                "client": "FileZilla",
                "direction": "upload",
                "host": "sftp.example.test",
                "local_file": "C:\\Users\\alice\\budget.xlsx",
                "remote_path": "/uploads/budget.xlsx"
            }),
        );
        assert_eq!(
            columns("remote.file_transfer").map(|(h, _)| h),
            ["Direction", "Host", "Local File", "Remote Path"]
        );
        assert_eq!(
            cells(&transfer, false),
            [
                "upload",
                "sftp.example.test",
                "C:\\Users\\alice\\budget.xlsx",
                "/uploads/budget.xlsx"
            ]
        );

        let fz_session = artifact(
            "remote.saved_session",
            "FileZilla · sftp · sftp.example.test:22 · deploy · decrypted",
            json!({
                "client": "FileZilla",
                "name": "Prod SFTP",
                "protocol": "sftp",
                "host": "sftp.example.test",
                "user": "deploy",
                "password": REDACTED_VALUE,
                "decryption_state": "decrypted",
                "secret_fields": ["password"]
            }),
        );
        assert_eq!(
            cells(&fz_session, false),
            ["Prod SFTP", "sftp", "sftp.example.test", "decrypted"]
        );

        let aws_cred = artifact(
            "app.credential",
            "Plaintext · Aws credentials ini",
            json!({
                "app": "aws_cli",
                "credential_kind": "aws_credentials_profile",
                "profile_name": "prod",
                "region": "us-east-1",
                "aws_secret_access_key": REDACTED_VALUE,
                "aws_session_token": REDACTED_VALUE,
                "secret_fields": ["aws_secret_access_key", "aws_session_token"]
            }),
        );
        let aws_ctx = SensitiveContext::new(&aws_cred);
        assert!(field_is_hidden(
            aws_ctx,
            &["attributes"],
            "aws_secret_access_key",
            &aws_cred.details["attributes"]["aws_secret_access_key"],
        ));
        assert!(field_is_hidden(
            aws_ctx,
            &["attributes"],
            "aws_session_token",
            &aws_cred.details["attributes"]["aws_session_token"],
        ));
        assert!(!field_is_hidden(
            aws_ctx,
            &["attributes"],
            "profile_name",
            &aws_cred.details["attributes"]["profile_name"],
        ));

        let kube_cred = artifact(
            "app.credential",
            "Plaintext · Kubeconfig yaml",
            json!({
                "app": "kubernetes",
                "cluster_name": "prod-cluster",
                "token": REDACTED_VALUE,
                "client_key_data": REDACTED_VALUE,
                "password": REDACTED_VALUE,
                "secret_fields": ["token", "client_key_data", "password"]
            }),
        );
        let kube_ctx = SensitiveContext::new(&kube_cred);
        for field in ["token", "client_key_data", "password"] {
            assert!(field_is_hidden(
                kube_ctx,
                &["attributes"],
                field,
                &kube_cred.details["attributes"][field],
            ));
        }
        assert!(!field_is_hidden(
            kube_ctx,
            &["attributes"],
            "cluster_name",
            &kube_cred.details["attributes"]["cluster_name"],
        ));

        let mut reveal_state = RevealState::default();
        reveal_state.select(Some(&aws_cred), 11);
        let req = reveal_state
            .request(&aws_cred, "/attributes/aws_secret_access_key".into())
            .unwrap();
        assert!(reveal_state.apply(&req, reveal(&req, json!("AWS-SAK-REVEALED"))));
        assert_eq!(
            reveal_state.revealed_value("/attributes/aws_secret_access_key"),
            Some(&json!("AWS-SAK-REVEALED"))
        );
    }

    #[test]
    fn batch6_display_schemas_and_projections() {
        let rdp = artifact(
            "windows.rdp_bitmap_tile",
            "rdp8_persistent_cache · 64x64 · 32 bpp · materialized",
            json!({
                "cache_format": "rdp8_persistent_cache",
                "tile_key_hex": "0102030405060708",
                "width": 64,
                "height": 64,
                "materialized": true
            }),
        );
        assert_eq!(
            columns("windows.rdp_bitmap_tile").map(|(h, _)| h),
            ["Format", "Tile", "Size", "State"]
        );
        assert_eq!(
            cells(&rdp, false),
            ["rdp8_persistent_cache", "0102030405060708", "64x64", "materialized"]
        );

        let bits = artifact(
            "windows.bits_job",
            "download · transferred",
            json!({
                "job_name": "Stage2",
                "job_type": "download",
                "job_state": "transferred",
                "notify_command": "C:\\Windows\\System32\\cmd.exe",
                "remote_urls": ["https://example.test/payload.bin"]
            }),
        );
        assert_eq!(
            columns("windows.bits_job").map(|(h, _)| h),
            ["Job", "Type", "State", "URL / Command"]
        );
        assert_eq!(
            cells(&bits, false),
            ["Stage2", "download", "transferred", "C:\\Windows\\System32\\cmd.exe"]
        );

        let wmi = artifact(
            "windows.wmi_persistence",
            "CommandLineEventConsumer · bound",
            json!({
                "wmi_class": "CommandLineEventConsumer",
                "name": "EvilConsumer",
                "command_line_template": "powershell.exe -nop",
                "binding_resolved": true
            }),
        );
        assert_eq!(
            columns("windows.wmi_persistence").map(|(h, _)| h),
            ["Class", "Name", "Target / Query", "Bound"]
        );
        assert_eq!(
            cells(&wmi, false),
            ["CommandLineEventConsumer", "EvilConsumer", "powershell.exe -nop", "yes"]
        );

        let history = artifact(
            "os.shell_history",
            "powershell · alice · line 4",
            json!({
                "shell": "powershell",
                "user_profile": "alice",
                "command": "Get-Process",
                "line_start": 4,
                "line_end": 4,
                "multiline": false
            }),
        );
        assert_eq!(
            columns("os.shell_history").map(|(h, _)| h),
            ["Shell", "User", "Command", "Lines"]
        );
        assert_eq!(
            cells(&history, false),
            ["powershell", "alice", "Get-Process", "1 line"]
        );

        let transcript = artifact(
            "os.powershell_transcript",
            "CORP\\alice · 3 commands · PS 7.4.1",
            json!({
                "machine": "WORKSTATION01",
                "username": "CORP\\alice",
                "command_count": 3,
                "ps_version": "7.4.1"
            }),
        );
        assert_eq!(
            columns("os.powershell_transcript").map(|(h, _)| h),
            ["Host", "User", "Commands", "PS Version"]
        );
        assert_eq!(
            cells(&transcript, false),
            ["WORKSTATION01", "CORP\\alice", "Multiple commands", "7.4.1"]
        );

        let note = artifact(
            "office.onenote_note",
            "Alice · historical revision",
            json!({
                "title": "Incident Notes",
                "author": "Alice",
                "is_historical_revision": true,
                "text": "Draft timeline details"
            }),
        );
        assert_eq!(
            columns("office.onenote_note").map(|(h, _)| h),
            ["Title", "Author", "Revision", "Text"]
        );
        assert_eq!(
            cells(&note, false),
            ["Incident Notes", "Alice", "historical", "Draft timeline details"]
        );

        let embedded = artifact(
            "office.onenote_embedded",
            "text/html · 2048 bytes · executable/script",
            json!({
                "filename": "invoice.hta",
                "detected_type": "text/html",
                "size": 2048,
                "is_executable_or_script": true
            }),
        );
        assert_eq!(
            columns("office.onenote_embedded").map(|(h, _)| h),
            ["Filename", "Type", "Size", "Executable"]
        );
        assert_eq!(
            cells(&embedded, false),
            ["invoice.hta", "text/html", "< 1 MiB", "yes"]
        );
    }
}
