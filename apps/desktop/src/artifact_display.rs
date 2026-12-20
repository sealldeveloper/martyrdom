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
    pending_copy: bool,
    revealed: Option<RevealedField>,
    pending_clipboard: Option<String>,
    last_copied: Option<(String, std::time::Instant)>,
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
        self.pending_copy = false;
        self.revealed = None;
        self.pending_clipboard = None;
        self.last_copied = None;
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
        self.pending_copy = false;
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

    fn request_copy(&mut self, row: &ArtifactRecord, field_path: String) -> Option<RevealRequest> {
        self.ensure_row(row);
        if self.pending.is_some() {
            return None;
        }
        let identity = self.identity.as_ref()?;
        self.generation = self.generation.wrapping_add(1);
        self.pending_copy = true;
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

    fn mark_copied(&mut self, field_path: String) {
        self.last_copied = Some((field_path, std::time::Instant::now()));
    }

    fn recently_copied(&self, field_path: &str, ctx: &egui::Context) -> bool {
        let Some((path, at)) = &self.last_copied else {
            return false;
        };
        if path != field_path {
            return false;
        }
        let ttl = std::time::Duration::from_millis(1200);
        let elapsed = at.elapsed();
        if elapsed < ttl {
            ctx.request_repaint_after(ttl - elapsed);
            true
        } else {
            false
        }
    }

    pub(crate) fn take_pending_clipboard(&mut self) -> Option<String> {
        self.pending_clipboard.take()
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
        let copy_only = std::mem::take(&mut self.pending_copy);
        match result {
            Ok(reveal)
                if reveal.artifact_id == request.artifact_id
                    && reveal.data_source_id == request.data_source_id
                    && reveal.field_path == request.field_path =>
            {
                if copy_only {
                    self.pending_clipboard = Some(secret_copy_text(reveal.value.expose()));
                    self.last_copied = Some((reveal.field_path, std::time::Instant::now()));
                } else {
                    self.revealed = Some(RevealedField {
                        field_path: reveal.field_path,
                        value: reveal.value.expose().clone(),
                    });
                }
                self.error = None;
                true
            }
            Ok(_) => {
                if !copy_only {
                    self.revealed = None;
                }
                self.error =
                    Some("The revealed field identity did not match the current artifact.".into());
                true
            }
            Err(error) => {
                if !copy_only {
                    self.revealed = None;
                }
                self.error = Some(error);
                true
            }
        }
    }

    pub(crate) fn dispatch_failed(&mut self, request: &RevealRequest) {
        if self.pending.as_ref() == Some(request) {
            let copy_only = std::mem::take(&mut self.pending_copy);
            self.pending = None;
            if !copy_only {
                self.revealed = None;
            }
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
    sensitivity: &'a str,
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
            sensitivity: row.details["sensitivity"].as_str().unwrap_or_default(),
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
            "password_type"
                | "token_type"
                | "confidential"
                | "has_encrypted_password"
                | "has_saved_password"
                | "hassavedpassword"
                | "has_unattended_password"
                | "hasunattendedpassword"
                | "has_plaintext_key"
                | "hasplaintextkey"
                | "has_encrypted_key"
                | "hasencryptedkey"
                | "sqlcipher_verified"
                | "sqlcipherverified"
                | "master_key_guid"
                | "masterkeyguid"
                | "is_encrypted"
                | "isencrypted"
                | "secret_truncated"
                | "secrettruncated"
                | "has_secret_env"
                | "secret_env_redacted"
                | "secret_env_keys"
                | "secret_header_keys"
                | "has_credentials"
                | "has_private_key"
                | "has_account_token"
                | "has_secret_settings"
                | "has_potential_secret"
                | "haspotentialsecret"
                | "has_secret_env_keys"
                | "hassecretenvkeys"
                | "has_private_data"
                | "hasprivatedata"
                | "has_auth_token"
                | "hasauthtoken"
                | "has_auth_header"
                | "hasauthheader"
                | "has_saved_session"
                | "hassavedsession"
                | "key_fingerprint_sha256"
                | "keyfingerprintsha256"
                | "key_type"
                | "keytype"
                | "key_options"
                | "keyoptions"
                | "env_keys"
                | "envkeys"
                | "audit_key"
                | "auditkey"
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
                | "decryptionstatus"
                | "decryptionmethod"
                | "decryptionauthenticated"
                | "passtype"
                | "credentialid"
                | "description"
                | "vaultid"
                | "vaultversion"
                | "resourceaddress"
                | "resourcetype"
                | "resourcename"
                | "attributepath"
                | "terraformversion"
                | "stateserial"
                | "statelineage"
                | "secrettruncated"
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
                | "client"
                | "service"
                | "provider"
                | "storagekind"
                | "storageformat"
                | "recordlocator"
                | "platform"
                | "origin"
                | "url"
                | "targeturl"
                | "targethost"
                | "keyname"
                | "sourceitemname"
                | "environmentname"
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
    if matches!(context.artifact_type,
        "security.keepassxc_recent_vault" | "security.keepassxc_settings")
    {
        // This new profile parser emits a small explicit schema. Future or
        // forged fields must not silently disclose arbitrary INI contents.
        if path.len() == 1 && path[0] == "attributes" {
            let value = &context.attributes[key.as_str()];
            let permitted = match (context.artifact_type, key.as_str()) {
                ("security.keepassxc_recent_vault", "slot") =>
                    value.as_str() == Some("last_active_database"),
                ("security.keepassxc_recent_vault", "vault_existence_assessed" | "vault_opened") =>
                    value.as_bool() == Some(false),
                ("security.keepassxc_settings", "remember_last_databases"
                    | "open_previous_databases_on_startup") => value.is_boolean(),
                ("security.keepassxc_settings", "number_of_remembered_last_databases") =>
                    value.as_u64().is_some_and(|number| number <= 100),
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
    if context.artifact_type == "network.dns_query"
        && key == "answers"
        && path == ["attributes"]
    {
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
            | "totp_secret"
            | "totpsecret"
            | "master_key_hex"
            | "masterkeyhex"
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
    if context.artifact_type == "auth.totp_entry"
        && matches!(key.as_str(), "secret" | "totp_secret" | "otp_uri")
    {
        return true;
    }
    if context.artifact_type == "vault.entry"
        && matches!(
            key.as_str(),
            "password"
                | "notes"
                | "totp"
                | "totp_secret"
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
            "mnemonics"
                | "mnemonic"
                | "private_keys"
                | "private_key"
                | "seed_phrase"
                | "master_key_hex"
                | "entropy"
        )
    {
        return true;
    }
    if context.artifact_type == "db.saved_connection"
        && (matches!(key.as_str(), "pass" | "passphrase" | "password" | "ssh_password")
            || key.ends_with("_password")
            || key.ends_with("_secret")
            || key.ends_with("_passphrase")
            || key.ends_with("_token"))
    {
        return true;
    }
    if context.artifact_type == "apple.note"
        && context.attributes["is_locked"].as_bool() == Some(true)
        && key == "body_text"
    {
        return true;
    }
    if context.artifact_type == "office.note_entry"
        && (context.attributes["is_encrypted"].as_bool() == Some(true)
            || context.sensitivity == "secret")
        && key == "body_text"
    {
        return true;
    }
    if context.artifact_type == "mail.credential"
        && (matches!(key.as_str(), "password" | "pass" | "passphrase" | "secret" | "token")
            || key.ends_with("_password")
            || key.ends_with("_secret")
            || key.ends_with("_token"))
    {
        return true;
    }
    if context.artifact_type == "crypto.private_key"
        && matches!(
            key.as_str(),
            "private_key"
                | "private_key_pem"
                | "key_material"
                | "raw_key"
                | "secret_key"
                | "passphrase"
                | "password"
        )
    {
        return true;
    }
    if context.artifact_type == "crypto.volume_header"
        && matches!(
            key.as_str(),
            "master_key" | "volume_key" | "key_material" | "passphrase" | "password"
        )
    {
        return true;
    }
    if context.artifact_type == "ai.mcp_config"
        && matches!(key.as_str(), "secret_env" | "secretenv")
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
        || matches!(row.artifact_type.as_str(),
            "security.keepassxc_recent_vault" | "security.keepassxc_settings")
        || row.artifact_type.contains("password_note")
        || row.artifact_type.contains("payment")
        || row.artifact_type == "web.autofill"
            && sensitive_record_kind(SensitiveContext::new(row).record_kind)
}

// OpenCode logs can contain prompts, credentials, tool output and run IDs.
// Never use the imported title/value/path/raw JSON even for a malformed row.
// A source timestamp is shown only after revalidating its canonical UTC grammar
// and Gregorian date, the worker identity and the complete attribute shape.
pub(crate) fn opencode_log_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "chat.opencode_log_event"
}

struct OpenCodeLogFields<'a> {
    timestamp: &'a str,
    level: &'static str,
    line_number: u64,
}

fn opencode_log_fields(row: &ArtifactRecord) -> Option<OpenCodeLogFields<'_>> {
    const ID: &str = "org.martyrdom.chat.opencode-log";
    if !opencode_log_row(row) || row.parser_id != ID
        || row.provenance["parser"] != ID || row.provenance["techniqueId"] != ID
        || row.provenance["source"] != "opencode_v1_17_14_structured_log"
        || row.details["category"] != "chat" || row.details["sensitivity"] != "private" {
        return None;
    }
    let attrs = row.details["attributes"].as_object()?;
    if attrs.len() != 1 { return None; }
    let level = match attrs.get("level")?.as_str()? {
        "DEBUG" => "DEBUG", "INFO" => "INFO", "WARN" => "WARN", "ERROR" => "ERROR",
        _ => return None,
    };
    let line_number = row.provenance["lineNumber"].as_u64()
        .filter(|n| (1..=60_000).contains(n))?;
    row.provenance["byteOffset"].as_u64()
        .filter(|n| *n <= 16 * 1024 * 1024)?;
    let timestamp = row.timestamp.as_deref()?.as_bytes();
    if timestamp.len() != 24 || timestamp[23] != b'Z' { return None; }
    let timestamp = row.timestamp.as_deref()?;
    use chrono::Datelike;
    let instant = chrono::DateTime::parse_from_rfc3339(timestamp).ok()?;
    if instant.year() < 1970
        || instant.to_rfc3339_opts(chrono::SecondsFormat::Millis, true) != timestamp {
        return None;
    }
    Some(OpenCodeLogFields { timestamp, level, line_number })
}

pub(crate) fn opencode_log_header_time(row: &ArtifactRecord) -> Option<&str> {
    opencode_log_fields(row).map(|fields| fields.timestamp)
}

fn opencode_log_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    opencode_log_row(row).then(|| {
        if let Some(fields) = opencode_log_fields(row) {
            ["OpenCode log header (experimental)", fields.level, "Log header only", fields.timestamp]
        } else {
            ["OpenCode log header (experimental)", "Unverified header", "", ""]
        }
    })
}

// Zoom's opt-in QoS JSONL contains a meeting number in its filename. Neither
// that identifier nor arbitrary imported JSON/provenance may enter any display
// surface. Check the entire worker output shape before showing *any* metric;
// timeStamp is a raw number of unknown units, never a timeline instant.
pub(crate) fn zoom_qos_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "app.zoom_qos_observation"
}

struct ZoomQosProjection {
    raw_time_stamp: u64,
    measurements: Vec<String>,
}

fn zoom_qos_projection(row: &ArtifactRecord) -> Option<ZoomQosProjection> {
    const ID: &str = "org.martyrdom.app.zoom-qos";
    if !zoom_qos_row(row) || row.parser_id != ID
        || row.provenance["parser"] != ID || row.provenance["techniqueId"] != ID
        || row.provenance["source"] != "zoom_autosave_qos_jsonl"
        || row.provenance["lineNumber"].as_u64().is_none_or(|n| !(1..=8000).contains(&n))
        || row.provenance["byteOffset"].as_u64().is_none_or(|n| n > 50_000_000)
        || row.details["category"] != "application"
        || row.details["sensitivity"] != "private" || row.timestamp.is_some() {
        return None;
    }
    let attrs = row.details["attributes"].as_object()?;
    if attrs.is_empty() || attrs.len() > 4 || attrs.keys().any(|key| {
        !matches!(key.as_str(), "rawTimeStamp" | "audio" | "video" | "share")
    }) { return None; }
    let raw_time_stamp = attrs.get("rawTimeStamp")?.as_u64()
        .filter(|n| *n > 0 && *n <= i64::MAX as u64)?;
    let mut measurements = Vec::new();
    let mut has_media = false;
    for media in ["audio", "video", "share"] {
        let Some(directions) = attrs.get(media) else { continue; };
        has_media = true;
        let directions = directions.as_object()?;
        if directions.is_empty() || directions.len() > 2
            || directions.keys().any(|key| !matches!(key.as_str(), "recv" | "send")) {
            return None;
        }
        for direction in ["recv", "send"] {
            let Some(metrics) = directions.get(direction) else { continue; };
            let metrics = metrics.as_object()?;
            if metrics.is_empty() || metrics.len() > 7 { return None; }
            let width = metrics.get("resolutionWidthPx");
            let height = metrics.get("resolutionHeightPx");
            if width.is_some() != height.is_some() { return None; }
            for (name, value) in metrics {
                let (label, suffix, max) = match name.as_str() {
                    "avgLossPercent" => ("average packet loss", "%", 100.0),
                    "maxLossPercent" => ("maximum packet loss", "%", 100.0),
                    "jitterMs" => ("jitter", " ms", 60_000.0),
                    "latencyMs" => ("latency", " ms", 60_000.0),
                    "fps" if media != "audio" => ("frame rate", " fps", 240.0),
                    "resolutionWidthPx" | "resolutionHeightPx" if media != "audio" => {
                        if value.as_u64().is_none_or(|n| !(1..=16_384).contains(&n)) {
                            return None;
                        }
                        // Render a pair once, after both dimensions are checked.
                        continue;
                    }
                    _ => return None,
                };
                let number = value.as_f64()?;
                if !number.is_finite() || !(0.0..=max).contains(&number) { return None; }
                measurements.push(format!("{media} {direction} {label}: {number}{suffix}"));
            }
            if let (Some(width), Some(height)) = (width, height) {
                measurements.push(format!("{media} {direction} resolution: {} × {} px",
                    width.as_u64()?, height.as_u64()?));
            }
        }
    }
    if !has_media || measurements.is_empty() { return None; }
    Some(ZoomQosProjection { raw_time_stamp, measurements })
}

fn zoom_qos_cells(row: &ArtifactRecord) -> Option<[&'static str; 4]> {
    zoom_qos_row(row).then(|| {
        if zoom_qos_projection(row).is_some() {
            ["Zoom QoS sample (experimental)", "Offline metrics", "Raw clock in inspector", "No UTC instant inferred"]
        } else {
            ["Zoom QoS sample (experimental)", "Unverified observation", "", "No time inferred"]
        }
    })
}

// An imported or forged record can carry fields the worker would never emit.
// Do not let its identity fields or arbitrary JSON become visible through a
// generic table, inspector or raw-record fallback for this settings-only type.
fn teams_setting_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    if row.artifact_type != "app.teams_desktop_config" {
        return None;
    }
    let attrs = &row.details["attributes"];
    let language = attrs["current_web_language"].as_str().filter(|s| {
        (2..=24).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }).unwrap_or("");
    let electron = attrs["last_known_electron_version"].as_str().filter(|s| {
        (3..=30).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && s.contains('.')
    }).unwrap_or("");
    Some(["Classic Teams", "Settings on disk only", language, electron])
}

// ODL is sensitive: only structural code-location evidence may be shown. Validate
// again here because imported/forged records need not have passed the worker.
// In particular, do not render function signatures with parameter text.
fn onedrive_code_filename(value: &str) -> Option<&str> {
    let code_extension = value.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty() && matches!(ext, "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" | "m" | "mm")
    });
    (code_extension && value.len() <= 256
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)))
    .then_some(value)
}

fn onedrive_code_function(value: &str) -> Option<&str> {
    let valid_segment = |part: &str| {
        let name = part.strip_prefix('~').unwrap_or(part);
        !name.is_empty() && name.len() <= 256
            && (name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0] == b'_')
    };
    // Restrict to identifier components, not C++ argument lists. Reject any
    // unsupported symbol entirely rather than displaying a partial signature.
    (value.len() <= 256 && value.split("::").all(|part| {
        valid_segment(part) && part.strip_prefix('~').unwrap_or(part).bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_'
        })
    }))
    .then_some(value)
}

fn onedrive_timestamp(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    if bytes.len() != 24
        || !bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            19 => *byte == b'.',
            23 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        }) {
        return None;
    }
    let part = |start, end| value[start..end].parse::<u32>().ok();
    (part(0, 4).is_some_and(|year| (2000..=2100).contains(&year))
        && part(5, 7).is_some_and(|month| (1..=12).contains(&month))
        && part(8, 10).is_some_and(|day| (1..=31).contains(&day))
        && part(11, 13).is_some_and(|hour| hour <= 23)
        && part(14, 16).is_some_and(|minute| minute <= 59)
        && part(17, 19).is_some_and(|second| second <= 59))
    .then_some(value)
}

fn onedrive_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    (row.artifact_type == "cloud.onedrive_odl_record").then(|| {
        let attrs = &row.details["attributes"];
        [
            "OneDrive log code event",
            attrs["code_filename"].as_str().and_then(onedrive_code_filename).unwrap_or(""),
            attrs["code_function_name"].as_str().and_then(onedrive_code_function).unwrap_or(""),
            row.timestamp.as_deref().and_then(onedrive_timestamp).unwrap_or(""),
        ]
    })
}

// Imported Cline transcript data is private. Even a forged or malformed row
// of this type must never fall through to raw fields or a source-file link.
pub(crate) fn cline_task_history_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "chat.cline_message_structure"
}

struct ClineStructure<'a> {
    ordinal: u64,
    role: &'a str,
    counts: [u64; 4],
}

fn cline_structure(row: &ArtifactRecord) -> Option<ClineStructure<'_>> {
    const ID: &str = "org.martyrdom.chat.cline-task-history";
    if !cline_task_history_row(row) || row.parser_id != ID
        || row.provenance["parser"] != ID || row.provenance["techniqueId"] != ID
        || row.details["category"] != "communications"
        || row.details["sensitivity"] != "private" || row.timestamp.is_some() {
        return None;
    }
    let attrs = row.details["attributes"].as_object()?;
    if attrs.len() != 6 { return None; }
    // Mirror the worker's per-message bounds. Do not present impossible
    // imported rows as verified structure (the whole-file 16,384 block limit
    // cannot be established from an individual artifact).
    let ordinal = attrs.get("message_ordinal")?.as_u64().filter(|n| (1..=2048).contains(n))?;
    let role = match attrs.get("role")?.as_str()? {
        "user" => "user", "assistant" => "assistant", _ => return None,
    };
    let counts = ["text_blocks", "tool_use_blocks", "tool_result_blocks", "other_blocks"]
        .map(|key| attrs.get(key).and_then(Value::as_u64))
        .into_iter().collect::<Option<Vec<_>>>()?;
    let counts: [u64; 4] = counts.try_into().ok()?;
    let total = counts.iter().try_fold(0_u64, |sum, count| sum.checked_add(*count))?;
    if total > 512 || (role == "assistant" && counts[2] != 0)
        || (role == "user" && counts[1] != 0) {
        return None;
    }
    Some(ClineStructure { ordinal, role, counts })
}

fn cline_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    cline_task_history_row(row).then(|| {
        if let Some(fields) = cline_structure(row) {
            ["Cline message structure (offline)", fields.role, "Block counts in inspector", "No content or timestamp"]
        } else {
            ["Cline message structure (offline)", "Unverified structure", "", "No content or timestamp"]
        }
    })
}

// A historical mIRC user-log header is an un-zoned wall-clock observation,
// not a chat transcript or UTC instant. Imported rows can forge message text,
// identities, source paths and timestamps: project only verified worker shape.
pub(crate) fn mirc_log_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "chat.mirc_log_session"
}

fn mirc_local_clock(raw: &str) -> Option<&str> {
    use chrono::Datelike;
    let date = chrono::NaiveDateTime::parse_from_str(raw, "%a %b %e %H:%M:%S %Y").ok()?;
    ((1970..=2100).contains(&date.year())
        && date.format("%a %b %e %H:%M:%S %Y").to_string() == raw).then_some(raw)
}

fn mirc_log_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    mirc_log_row(row).then(|| {
        const ID: &str = "org.martyrdom.chat.mirc-logs";
        if row.parser_id == ID && row.provenance["parser"] == ID
            && row.provenance["techniqueId"] == ID
            && row.details["category"] == "communications"
            && row.details["sensitivity"] == "private" && row.timestamp.is_none()
            && let Some(attrs) = row.details["attributes"].as_object()
            && attrs.len() == 3 && attrs["event_kind"] == "session_start"
            && attrs["clock_basis"] == "source_wall_clock_without_timezone"
            && let Some(clock) = attrs["local_clock"].as_str().and_then(mirc_local_clock) {
            ["mIRC historical session header", "Session start marker", clock, "Un-zoned device local"]
        } else {
            ["mIRC historical session header", "Unverified marker", "", "No UTC instant inferred"]
        }
    })
}

// The MEGAsync logger's UTC clock has no year or timezone instant. Validate
// the partial clock independently of imported fields: do not synthesize a
// timestamp, infer sync success, or copy a log message/source into any view.
pub(crate) fn megasync_log_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "cloud.megasync_log_level"
}

fn megasync_utc_clock(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    if bytes.len() != 21 || !bytes.iter().enumerate().all(|(i, b)| match i {
        2 => *b == b'/', 5 => *b == b'-', 8 | 11 => *b == b':',
        14 => *b == b'.', _ => b.is_ascii_digit(),
    }) { return None; }
    let number = |from, to| value[from..to].parse::<u8>().ok();
    let max_day = match number(0, 2)? {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 29, // No known year; do not invent leap-year status.
        _ => return None,
    };
    ((1..=max_day).contains(&number(3, 5)?) && number(6, 8)? <= 23
        && number(9, 11)? <= 59 && number(12, 14)? <= 59).then_some(value)
}

fn megasync_log_fields(row: &ArtifactRecord) -> Option<(&'static str, &str)> {
    const ID: &str = "org.martyrdom.cloud.megasync-logs";
    if !megasync_log_row(row) || row.parser_id != ID || row.provenance["parser"] != ID
        || row.provenance["techniqueId"] != ID || row.details["category"] != "cloud"
        || row.details["sensitivity"] != "sensitive" || row.timestamp.is_some() {
        return None;
    }
    let attrs = row.details["attributes"].as_object()?;
    if attrs.len() != 2 || !attrs.contains_key("level") || !attrs.contains_key("utc_clock") {
        return None;
    }
    let level = match attrs["level"].as_str()? {
        "CRIT" => "CRIT", "ERR" => "ERR", "WARN" => "WARN",
        "INFO" => "INFO", "DBG" => "DBG", "DTL" => "DTL",
        _ => return None,
    };
    Some((level, megasync_utc_clock(attrs["utc_clock"].as_str()?)?))
}

fn megasync_log_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    megasync_log_row(row).then(|| {
        if let Some((level, clock)) = megasync_log_fields(row) {
            ["MEGAsync log level marker", level, clock, "No year or sync outcome"]
        } else {
            ["MEGAsync log level marker", "", "", "Unverified log metadata"]
        }
    })
}

// The legacy Google Drive sync_log.log worker emits structural log events only.
// An imported row can forge its parser, message and provenance: require the
// worker's exact identity and attributes and independently validate every
// field we choose to show. Other fields never participate in presentation.
pub(crate) fn google_drive_sync_log_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "cloud.google_drive_sync_log_event"
}

fn google_drive_log_filename(value: &str) -> Option<&str> {
    (value.len() <= 80 && value.ends_with(".py") && !value.starts_with('.')
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))
    .then_some(value)
}

fn google_drive_log_timestamp(value: &str) -> Option<&str> {
    let parsed = chrono::DateTime::parse_from_rfc3339(value).ok()?;
    use chrono::Datelike;
    ((1970..=2100).contains(&parsed.year())
        && parsed.to_rfc3339_opts(chrono::SecondsFormat::Millis, true) == value)
    .then_some(value)
}

struct GoogleDriveLogFields<'a> {
    level: &'static str,
    filename: &'a str,
    timestamp: &'a str,
    code_line: u64,
}

fn google_drive_log_fields(row: &ArtifactRecord) -> Option<GoogleDriveLogFields<'_>> {
    const ID: &str = "org.martyrdom.cloud.google-drive-sync-log";
    if !google_drive_sync_log_row(row) || row.parser_id != ID
        || row.provenance["parser"] != ID || row.provenance["techniqueId"] != ID
        || row.details["category"] != "cloud" || row.details["sensitivity"] != "sensitive" {
        return None;
    }
    let attrs = row.details["attributes"].as_object()?;
    if attrs.len() != 3 || !attrs.contains_key("level")
        || !attrs.contains_key("code_filename") || !attrs.contains_key("code_line") {
        return None;
    }
    let level = match attrs["level"].as_str()? {
        "DEBUG" => "DEBUG", "INFO" => "INFO", "WARNING" => "WARNING",
        "WARN" => "WARN", "ERROR" => "ERROR", "FATAL" => "FATAL",
        _ => return None,
    };
    let filename = google_drive_log_filename(attrs["code_filename"].as_str()?)?;
    let code_line = attrs["code_line"].as_u64().filter(|n| (1..=1_000_000).contains(n))?;
    let timestamp = row.timestamp.as_deref().and_then(google_drive_log_timestamp)?;
    Some(GoogleDriveLogFields { level, filename, timestamp, code_line })
}

fn google_drive_log_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    google_drive_sync_log_row(row).then(|| {
        if let Some(fields) = google_drive_log_fields(row) {
            ["Legacy Google Drive log event", fields.level, fields.filename, fields.timestamp]
        } else {
            ["Legacy Google Drive log event", "", "", ""]
        }
    })
}

// Folder ID, label and path can identify people and locations. Never derive
// display text from those fields, even if an imported record forges a benign
// assessment or supplies new attributes. Only a known worker mode is shown.
fn syncthing_cells(row: &ArtifactRecord) -> Option<[&'static str; 4]> {
    (row.artifact_type == "cloud.syncthing_configured_folder").then(|| {
        let mode = match row.details["attributes"]["folder_type"].as_str() {
            Some("sendreceive") => "Send & receive",
            Some("sendonly") => "Send only",
            Some("receiveonly") => "Receive only",
            Some("receiveencrypted") => "Receive encrypted",
            _ => "Mode not specified",
        };
        ["Syncthing folder declaration", mode, "Configuration only", "Private fields hidden"]
    })
}

// FileZilla saved/recent server declarations are not connection events. The
// endpoint and source profile are sensitive; never project a title, source,
// host, port, provenance, imported unknown attribute or raw XML field. These
// fixed labels can be shown safely even for malformed/forged imported rows.
pub(crate) fn filezilla_client_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "app.filezilla_server_config"
}

fn filezilla_cells(row: &ArtifactRecord) -> Option<[&'static str; 4]> {
    filezilla_client_row(row).then(|| {
        let kind = match row.details["attributes"]["source_kind"].as_str() {
            Some("site_manager") => "Site manager entry",
            Some("recent_servers") => "Recent server entry",
            _ => "Entry source not verified",
        };
        let protocol = match row.details["attributes"]["protocol"].as_str() {
            Some("ftp") => "FTP setting",
            Some("sftp") => "SFTP setting",
            Some("http") => "HTTP setting",
            Some("ftps") => "FTPS setting",
            Some("ftpes") => "FTPES setting",
            Some("https") => "HTTPS setting",
            Some("insecure_ftp") => "Insecure FTP setting",
            _ => "Protocol not verified",
        };
        ["FileZilla saved server setting", kind, protocol, "Endpoint hidden"]
    })
}

// A KeePass 2 MRU entry is a historical path reference, not a database read.
// Never display even a purportedly benign field from imported/forged JSON:
// vault paths and unexpected attributes can carry passwords or usernames.
fn keepass2_cells(row: &ArtifactRecord) -> Option<[&'static str; 4]> {
    (row.artifact_type == "security.keepass2_recent_vault").then_some([
        "KeePass 2 recent vault reference", "Path hidden", "Historical reference only",
        "Not opened or checked",
    ])
}

// Telegram's local log clock is not a UTC instant. Imported records can
// forge extra log text, paths or timezone claims; display only known lifecycle
// kinds and a calendar-valid local clock with the worker's exact clock basis.
fn telegram_event_label(kind: &str) -> Option<&'static str> {
    match kind {
        "launch" => Some("Telegram Desktop launch marker"),
        "logs_started" => Some("Telegram logging started"),
        "logging_moved" => Some("Telegram logging moved"),
        _ => None,
    }
}

fn telegram_local_clock(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    if bytes.len() != 19 || !bytes.iter().enumerate().all(|(index, byte)| match index {
        4 | 7 => *byte == b'.',
        10 => *byte == b' ',
        13 | 16 => *byte == b':',
        _ => byte.is_ascii_digit(),
    }) {
        return None;
    }
    let part = |start, end| raw[start..end].parse::<u32>().ok();
    let year = raw[..4].parse::<i32>().ok()?;
    if !(2000..=2100).contains(&year) {
        return None;
    }
    chrono::NaiveDate::from_ymd_opt(year, part(5, 7)?, part(8, 10)?)?
        .and_hms_opt(part(11, 13)?, part(14, 16)?, part(17, 19)?)?;
    Some(raw)
}

fn telegram_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    (row.artifact_type == "chat.telegram_log_lifecycle").then(|| {
        let attrs = &row.details["attributes"];
        let known = attrs["event_kind"].as_str().and_then(telegram_event_label);
        let local_clock = if known.is_some()
            && attrs["clock_basis"].as_str() == Some("device_local_without_timezone") {
            attrs["local_clock"].as_str().and_then(telegram_local_clock).unwrap_or("")
        } else {
            ""
        };
        [known.unwrap_or("Telegram lifecycle log (unclassified)"), local_clock,
            "Un-zoned device local", "Log marker only"]
    })
}

// These records contain real private messages, unlike configuration/log markers.
// Show validated content in the dedicated case view, but never derive a fallback
// from a source path, title, value, provenance or unrecognized imported fields.
// This projection is presentation-only: the case evidence remains available to
// an authorized examiner, and no heuristic can identify every secret in prose.
pub(crate) fn skype_classic_row(row: &ArtifactRecord) -> bool {
    row.artifact_type == "chat.message"
        && (row.parser_id == "org.martyrdom.chat.skype-classic"
            || row.provenance["techniqueId"] == "org.martyrdom.chat.skype-classic"
            || row.provenance["parser"] == "org.martyrdom.chat.skype-classic"
            || row.details["attributes"]["service"] == "skype_classic")
}

fn skype_secret_like(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    ["password", "passwd", "secret", "token", "cookie", "bearer", "authorization",
        "apikey", "api_key", "access_key", "private key", "private_key", "session",
        "oauth", "jwt", "http://", "https://", "skype:", "-----begin", "ghp_", "gho_",
        "xoxb-", "sk_live_"].iter().any(|word| lower.contains(word))
        || lower.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| part.starts_with("akia") && part.len() >= 20)
        || value.split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
            .any(|part| part.len() >= 40 && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)))
}

fn skype_identity(value: &str) -> Option<&str> {
    (!value.is_empty() && value.len() <= 256
        && !value.chars().any(char::is_control) && !value.contains(['<', '>', '\\'])
        && !skype_secret_like(value)).then_some(value)
}

fn skype_body(value: &str) -> Option<&str> {
    (!value.is_empty() && value.len() <= 2048 && !value.contains(['<', '>', '&'])
        && !value.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
        && !skype_secret_like(value)).then_some(value)
}

struct SkypeFields<'a> {
    id: &'a str,
    author: &'a str,
    conversation: &'a str,
    body: &'a str,
    timestamp: &'a str,
}

fn skype_fields(row: &ArtifactRecord) -> Option<SkypeFields<'_>> {
    let attrs = &row.details["attributes"];
    if attrs["service"] != "skype_classic" || attrs["schema_version"] != "1"
        || attrs["snapshot_scope"] != "main_db_only_no_wal_or_sidecars"
        || row.details["sensitivity"] != "private" {
        return None;
    }
    let id = attrs["message_id"].as_str()?;
    let number = id.parse::<i64>().ok().filter(|n| *n > 0)?;
    if id != number.to_string() { return None; }
    let raw = attrs["timestamp_raw"].as_str()?;
    let seconds = raw.parse::<i64>().ok().filter(|n| (946684800..=4102444800).contains(n))?;
    if raw != seconds.to_string() || attrs["timestamp_format"] != "unix_seconds" { return None; }
    let expected = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0)?
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let timestamp = row.timestamp.as_deref().filter(|s| *s == expected)?;
    let author = attrs["author"].as_str().and_then(skype_identity).unwrap_or("");
    let conversation = attrs["conversation_id"].as_str().and_then(skype_identity).unwrap_or("");
    let body = if attrs["content_format"] == "plain_text" {
        attrs["body"].as_str().and_then(skype_body).unwrap_or("")
    } else { "" };
    Some(SkypeFields { id, author, conversation, body, timestamp })
}

fn skype_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    skype_classic_row(row).then(|| {
        let fields = skype_fields(row);
        ["Skype classic message (offline snapshot)", fields.as_ref().map_or("", |f| f.body),
            "", fields.as_ref().map_or("", |f| f.timestamp)]
    })
}

fn projected_cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    if let Some(cells) = opencode_log_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = zoom_qos_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = cline_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = mirc_log_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = megasync_log_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = google_drive_log_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = filezilla_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = skype_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = telegram_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = keepass2_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = onedrive_cells(row) {
        return Some(cells);
    }
    if let Some(cells) = syncthing_cells(row) {
        return Some(cells);
    }
    let source = row.source.as_str();
    match row.artifact_type.as_str() {
        "security.keepassxc_recent_vault" => Some([
            "Last-active KeePassXC vault", "Path hidden by default", "Not opened", source,
        ]),
        "security.keepassxc_settings" => Some([
            "KeePassXC recent-vault settings", "Configuration only", "No vault assessed", source,
        ]),
        _ => teams_setting_cells(row).or_else(|| memory::cells(row)).or_else(|| windows::cells(row)),
    }
}

pub fn table_title(row: &ArtifactRecord) -> &str {
    if let Some(values) = projected_cells(row) {
        return values[0];
    }
    if matches!(row.artifact_type.as_str(),
        "security.keepassxc_recent_vault" | "security.keepassxc_settings")
        || candidate_is_sensitive(row, &row.title)
    {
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
    if key == "chat.opencode_log_event" {
        return "OpenCode application log header".to_owned();
    }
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
        "mail.message" => schema("Subject", "From", "To", "Timestamp"),
        "mail.credential" => schema("Account", "Client", "Server", "State"),
        "email.attachment" => schema("Attachment", "Content type", "Mailbox", "SHA-256"),
        "email.relationship" => schema("Relationship", "Mailbox", "Source record", "Target record"),
        "file.carved" => schema("Recovered file", "Extension", "SHA-256", "Source"),
        "file.hash" => schema("File", "Known status", "SHA-256", "Source"),
        "file.type" => schema("File", "MIME type", "Identification", "Source"),
        "network.wifi" => schema("Network", "Configuration", "Parser", "Source"),
        "network.vpn_config" => schema("Tunnel", "VPN client", "Peers", "Source"),
        "network.vpn_event" => schema("Event", "VPN client", "Remote", "Protocol"),
        "remote.saved_session" => schema("Session", "Protocol", "Host", "State"),
        "remote.rmm_event" => schema("Event", "Client", "Remote / Peer", "Timestamp"),
        "remote.file_transfer" => schema("Direction", "Host", "Local File", "Remote Path"),
        "cloud.rclone_remote" => schema("Remote", "Type", "Endpoint", "State"),
        "cloud.onedrive_odl_event" => schema("Code File", "Function", "Deobfuscated", "State"),
        "chat.telegram_tdata" => schema("Accounts", "Main DC", "Settings", "State"),
        "vault.entry" | "password.vault_entry" => schema("Entry", "Format", "Account", "State"),
        "crypto.wallet_vault" => schema("Wallet", "Format", "Addresses", "State"),
        "auth.totp_entry" => schema("Account", "App", "Type", "State"),
        "crypto.cloud_vault" => schema("Vault", "Cipher", "Files", "State"),
        "crypto.backup_container" => schema("Container", "KDF", "Extracted", "State"),
        "windows.rdp_bitmap_tile" => schema("Format", "Tile", "Size", "State"),
        "windows.bits_job" => schema("Job", "Type", "State", "URL / Command"),
        "windows.wmi_persistence" => schema("Class", "Name", "Target / Query", "Bound"),
        "os.powershell_transcript" => schema("Host", "User", "Commands", "PS Version"),
        "office.onenote_note" => schema("Title", "Author", "Revision", "Text"),
        "office.onenote_embedded" => schema("Filename", "Type", "Size", "Executable"),
        "windows.defender_quarantine" => schema("Threat", "Kind", "Path / Hash", "Materialized"),
        "windows.wer_report" => schema("App", "Event", "Fault Module", "Exception"),
        "windows.notepad_tab" => schema("File / Tab", "State", "Encoding", "Preview"),
        "windows.screenshot_artifact" => schema("File", "Capture Kind", "Format", "SHA-256"),
        "remote.rdp_profile" => schema("Target", "Username", "Gateway", "Redirects"),
        "app.search_history" => schema("Query / Item", "Source", "Count", "Timestamp"),
        "windows.internet_shortcut" => schema("URL", "Icon", "NTLM Trap", "Source"),
        "os.startup_script" => schema("Script", "Type", "Scope", "Preview"),
        "editor.session_tab" => schema("File / Tab", "Editor", "State", "Preview"),
        "editor.search_history" => schema("Query", "Editor", "Kind", "Source"),
        "media.playback_history" => schema("Location", "Player", "Position", "Source"),
        "media.library_item" => schema("Item", "Player / App", "Folder", "Timestamp"),
        "vm.configuration" => schema("VM Name", "Hypervisor", "Guest OS", "Memory / Disks"),
        "network.hosts_entry" => schema("IP / Directive", "Hostnames / Values", "Sinkhole", "Source"),
        "network.firewall_event" => schema("Action", "Protocol", "Source -> Dest", "Timestamp"),
        "network.tunnel_config" => schema("Tool", "Tunnel / Format", "Auth Token", "Source"),
        "macos.spotlight_shortcut" => schema("Query", "Display Name", "URL", "Timestamp"),
        "macos.recent_item" => schema("Item", "Category", "URL / Path", "Source"),
        "macos.dock_item" => schema("App / Label", "Section", "Bundle ID", "URL"),
        "macos.homebrew_event" => schema("Formula", "Stage", "Result", "Timestamp"),
        "server.service_config" => schema("Directive / Site", "Service", "Value / Path", "Notable"),
        "os.privilege_policy" => schema("Policy Source", "Rule Kind", "Rule", "Notable"),
        "file.binary_header" => schema("File", "Format", "Arch / Kind", "Flags / PDB"),
        "analysis.suspicious_filename" => schema("File", "Reason", "Severity", "Detail"),
        "windows.cryptnet_cache" => schema("Host", "URL", "Suspicious", "Content"),
        "email.autocomplete_entry" => schema("Display Name", "Email", "Type", "Weight"),
        "db.saved_connection" => schema("Connection", "Client", "Host", "State"),
        "crypto.private_key" => schema("Key", "Format", "Fingerprint", "Passphrase"),
        "crypto.volume_header" => schema("Volume", "Format", "Cipher", "Passphrase"),
        "apple.note" => schema("Title", "Folder", "Account", "State"),
        "ai.message" => schema("Conversation", "App", "Role", "Model"),
        "ai.mcp_config" => schema("Server", "App", "Transport", "Secret Env"),
        "ai.mcp_event" => schema("Event", "Server", "Tool / Method", "Level"),
        "dev.ide_project" => schema("Project", "IDE", "Build", "Opened"),
        "dev.local_history_event" => schema("Action", "Change", "Path", "IDE"),
        "dev.api_request" => schema("Request", "Client", "Method", "Host / URL"),
        "office.note_entry" => schema("Title", "App", "Notebook / Folder", "Status"),
        "office.workspace_config" => schema("Application", "Config File", "Vault / Workspace", "Plugins"),
        "macos.unified_log" => schema("Process / Subsystem", "Level", "Category", "Message"),
        "macos.spotlight_entry" => schema("File", "Path", "Content Type", "State"),
        "linux.audit_event" => schema("Event / Syscall", "Process", "Command / Target", "Result"),
        "linux.shell_history" => schema("Command", "Shell", "User", "Flags"),
        "linux.ssh_trust" => schema("Host / Target", "Record Kind", "Key / User", "Fingerprint / Proxy"),
        "server.http_access" => schema("Request / URI", "Client IP", "Method", "Server"),
        "server.container_record" => schema("Container", "Runtime", "Image", "State"),
        "server.container_log" => schema("Container / Pod", "Stream", "Format", "Message"),
        "chat.account" => schema("Account", "App", "Workspace / Server", "State"),
        "chat.channel" => schema("Channel", "App", "Workspace / Guild", "Type"),
        "chat.message" => schema("Sender", "Channel / Chat", "Message", "Timestamp"),
        "network.dns_query" => schema("Query", "Type", "Client / Server", "Status"),
        "network.tls_handshake" => schema("SNI / Destination", "Handshake", "TLS Version", "JA3 / Cipher"),
        "network.http_session" => schema("URL / Host", "Method", "Host / Format", "Flags"),
        "network.protocol_event" => schema("Protocol", "Operation", "Target / Principal", "Destination"),
        "geo.location" => schema("Location", "Coordinates", "Kind", "Timestamp"),
        "health.activity_record" => schema("Activity / Metric", "Source App", "Record Type", "Timestamp"),
        "gaming.account" => schema("Account", "Platform", "Account ID", "Session"),
        "gaming.activity" => schema("Game / Target", "Platform", "Activity", "Timestamp"),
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
        "os.download_origin" => schema("Host URL", "Zone", "Downloaded file", "Timestamp"),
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
        "app.slack_workspace" => schema("Workspace", "Domain", "Team ID", "Source"),
        "app.signal_profile" => schema("Application", "Key fields", "Assessment", "Source"),
        "app.filezilla_server_config" => schema("Evidence", "Saved in", "Protocol", "Endpoint"),
        "app.zoom_qos_observation" => schema("Evidence", "Assessment", "Raw clock", "Time basis"),
        "chat.opencode_log_event" => schema("Evidence", "Severity", "Scope", "UTC log clock"),
        "app.teams_desktop_config" => [
            ("Application", ""),
            ("Assessment", ""),
            ("Language", ""),
            ("Electron runtime", ""),
        ],
        "cloud.onedrive_odl_record" => schema("Evidence", "Code file", "Code function", "Timestamp"),
        "cloud.google_drive_sync_log_event" => schema("Evidence", "Level", "Code file", "Timestamp"),
        "cloud.megasync_log_level" => schema("Evidence", "Level", "UTC clock (no year)", "Assessment"),
        "chat.mirc_log_session" => schema("Evidence", "Event", "Device local clock (un-zoned)", "Clock basis"),
        "chat.cline_message_structure" => schema("Evidence", "Role", "Block counts", "Assessment"),
        "cloud.syncthing_configured_folder" => schema("Evidence", "Folder mode", "Assessment", "Private fields"),
        "chat.telegram_log_lifecycle" => schema("Event", "Device local clock (un-zoned)", "Clock basis", "Assessment"),
        "cloud.dropbox_sync_root" => schema("Local sync folder", "Account type", "Assessment", "Source"),
        "cloud.dropbox_sync_event" => schema("Local path", "Event", "Direction", "Time"),
        "app.log_event" => schema("Application", "Event", "Level", "Time"),
        "app.sqlite_store" => schema("Database", "Application", "State", "Source"),
        "security.keepass2_recent_vault" => schema("Reference", "Path", "Assessment", "Vault"),
        "security.keepassxc_recent_vault" => schema("Recent vault", "Path", "Assessment", "Source"),
        "security.keepassxc_settings" => schema("Settings", "Evidence", "Assessment", "Source"),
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
    if let Some(values) = opencode_log_cells(row) {
        return if mixed { [&row.artifact_type, values[0], "", ""] } else { values };
    }
    if let Some(values) = zoom_qos_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", ""]
        } else {
            values
        };
    }
    if let Some(values) = cline_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", ""]
        } else {
            values
        };
    }
    if let Some(values) = mirc_log_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", ""]
        } else {
            values
        };
    }
    if let Some(values) = megasync_log_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", ""]
        } else {
            values
        };
    }
    if let Some(values) = google_drive_log_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", values[3]]
        } else {
            values
        };
    }
    if let Some(values) = filezilla_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", ""]
        } else {
            values
        };
    }
    if let Some(values) = skype_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", values[3]]
        } else {
            values
        };
    }
    if let Some(values) = telegram_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", ""]
        } else {
            values
        };
    }
    if let Some(values) = keepass2_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", ""]
        } else {
            values
        };
    }
    if let Some(values) = syncthing_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", ""]
        } else {
            values
        };
    }
    if let Some(values) = onedrive_cells(row) {
        return if mixed {
            [&row.artifact_type, values[0], "", values[3]]
        } else {
            values
        };
    }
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
        "app.slack_workspace" => {
            last = &row.source;
            (
                field("name").unwrap_or("Slack workspace"),
                field("domain").unwrap_or(""),
                field("id").unwrap_or(""),
            )
        }
        "app.signal_profile" => {
            last = &row.source;
            (
                "Signal Desktop",
                field("database_key_field_presence").unwrap_or("Unclassified"),
                "Presence only",
            )
        }
        "cloud.dropbox_sync_root" => {
            last = &row.source;
            (
                field("local_sync_path").unwrap_or("Reported folder"),
                field("account_type").unwrap_or(""),
                "Reported path only",
            )
        }
        "cloud.dropbox_sync_event" => (
            field("local_path").unwrap_or("Unspecified path"),
            field("event_type").unwrap_or("Unclassified event"),
            field("direction").unwrap_or(""),
        ),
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
        "mail.message" => (
            field("subject").or_else(title).unwrap_or(file),
            field("sender_email")
                .or(field("sender_name"))
                .unwrap_or_else(|| address("from")),
            field("recipients").unwrap_or_else(|| address("to")),
        ),
        "mail.credential" => {
            last = field("decryption_status")
                .or(field("decryption_state"))
                .unwrap_or("");
            (
                field("email")
                    .or(field("username"))
                    .or(field("account_name"))
                    .or(field("server_host"))
                    .or_else(title)
                    .unwrap_or(file),
                field("client").unwrap_or(""),
                field("server_host").or(field("protocol")).unwrap_or(""),
            )
        }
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
            let peers_or_endpoint = row.details["attributes"]["peer_count"]
                .as_u64()
                .or_else(|| {
                    row.details["attributes"]["peers"]
                        .as_array()
                        .filter(|arr| !arr.is_empty())
                        .map(|arr| arr.len() as u64)
                })
                .map(|count| if count == 1 { "1 peer" } else { "multiple peers" })
                .or_else(|| {
                    row.details["attributes"]["endpoints"][0]
                        .as_str()
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| field("remote_host"))
                .or_else(|| field("gateway"))
                .or_else(|| field("server"))
                .unwrap_or("");
            (
                field("tunnel_name").or_else(title).unwrap_or(file),
                field("vpn_client").unwrap_or("vpn"),
                peers_or_endpoint,
            )
        }
        "network.vpn_event" => {
            last = field("protocol")
                .or(field("log_component"))
                .unwrap_or("");
            (
                field("event_type").or_else(title).unwrap_or(file),
                field("vpn_client").unwrap_or(""),
                field("remote_host")
                    .or(field("gateway"))
                    .or(field("portal"))
                    .or(field("remote_ip"))
                    .or(field("country"))
                    .unwrap_or(""),
            )
        }
        "remote.saved_session" => {
            last = field("decryption_state")
                .or(field("decryption_status"))
                .unwrap_or("");
            (
                field("session_name")
                    .or(field("name"))
                    .or(field("alias"))
                    .or(field("client_id"))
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
        "remote.rmm_event" => (
            field("event_type").or_else(title).unwrap_or(file),
            field("rmm_client").unwrap_or(""),
            field("remote_alias")
                .or(field("remote_id"))
                .or(field("remote_host"))
                .or(field("relay_endpoint"))
                .unwrap_or(""),
        ),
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
            last = field("decryption_state")
                .or(field("decryption_status"))
                .unwrap_or("");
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
                .or(field("vault_type"))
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
                    .or(field("group_or_folder"))
                    .or(field("folder_name"))
                    .unwrap_or("")
            };
            (entry_title, format, account)
        }
        "crypto.wallet_vault" => {
            last = field("decryption_state")
                .or(field("decryption_status"))
                .unwrap_or("");
            let wallet = field("wallet_app")
                .or(field("extension_id"))
                .or_else(title)
                .unwrap_or(file);
            let format = field("vault_format")
                .or(field("source_format"))
                .or(field("kdf_summary"))
                .unwrap_or("");
            let addrs = a["public_addresses"]
                .as_array()
                .or_else(|| a["addresses"].as_array());
            let addresses = match addrs.map(Vec::len) {
                Some(0) => "0 addresses",
                Some(1) => addrs
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("1 address"),
                Some(_) => "Multiple addresses",
                None => "",
            };
            (wallet, format, addresses)
        }
        "auth.totp_entry" => {
            last = field("decryption_status").unwrap_or("");
            let account = field("issuer")
                .or(field("account_name"))
                .or_else(title)
                .unwrap_or(file);
            let app = field("app").unwrap_or("");
            let otp_type = field("otp_type").unwrap_or("");
            (account, app, otp_type)
        }
        "crypto.cloud_vault" => {
            last = field("decryption_status").unwrap_or("");
            let vault = field("vault_type")
                .or(field("vault_id"))
                .or_else(title)
                .unwrap_or(file);
            let cipher = field("cipher_combo").or(field("cipher")).unwrap_or("");
            let files = match a["decrypted_file_count"].as_u64() {
                Some(0) => "0 files",
                Some(1) => a["decrypted_file_names"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("1 file"),
                Some(_) => "Multiple files",
                None => "",
            };
            (vault, cipher, files)
        }
        "crypto.backup_container" => {
            last = field("decryption_status").unwrap_or("");
            let container = field("container_format")
                .or(field("creator_tool"))
                .or_else(title)
                .unwrap_or(file);
            let kdf = field("kdf_summary").unwrap_or("");
            let extracted = match a["extracted_count"].as_u64() {
                Some(0) => "0 extracted",
                Some(1) => a["member_names"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("1 extracted"),
                Some(_) => "Multiple extracted",
                None => "",
            };
            (container, kdf, extracted)
        }
        "db.saved_connection" => {
            last = field("decryption_state")
                .or(field("decryption_status"))
                .or(field("ide_family"))
                .or(field("secret_storage"))
                .unwrap_or("");
            let conn_name = field("name")
                .or(field("connection_id"))
                .or(field("host"))
                .or_else(title)
                .unwrap_or(file);
            let client = field("client").or(field("provider")).unwrap_or("");
            let host = field("host")
                .or(field("database"))
                .or(field("url"))
                .unwrap_or("");
            (conn_name, client, host)
        }
        "crypto.private_key" => {
            last = field("passphrase_status").unwrap_or("");
            let key_label = field("comment")
                .or(field("key_type"))
                .or_else(title)
                .unwrap_or(file);
            let format = field("key_format").unwrap_or("");
            let fingerprint = field("fingerprint_sha256")
                .or(field("pgp_key_id"))
                .or(field("pgp_fingerprint"))
                .unwrap_or("");
            (key_label, format, fingerprint)
        }
        "crypto.volume_header" => {
            last = field("passphrase_status")
                .or(field("decryption_status"))
                .unwrap_or("");
            let volume = field("label")
                .or(field("uuid"))
                .or(field("volume_uuid"))
                .or_else(title)
                .unwrap_or(file);
            let format = field("volume_format").unwrap_or("");
            let cipher = field("cipher").unwrap_or("");
            (volume, format, cipher)
        }
        "apple.note" => {
            last = field("decryption_state").unwrap_or("");
            let note_title = field("title")
                .or(field("identifier"))
                .or_else(title)
                .unwrap_or(file);
            let folder = field("folder_path").or(field("folder")).unwrap_or("");
            let account = field("account").unwrap_or("");
            (note_title, folder, account)
        }
        "ai.message" => {
            last = field("model").or(field("tool_name")).unwrap_or("");
            (
                field("conversation_title")
                    .or(field("conversation_id"))
                    .or_else(title)
                    .unwrap_or(file),
                field("app").unwrap_or(""),
                field("role").unwrap_or(""),
            )
        }
        "ai.mcp_config" => {
            last = if a["has_secret_env"].as_bool() == Some(true) {
                if a["secret_env_redacted"].as_bool() == Some(false) {
                    "captured"
                } else {
                    "redacted"
                }
            } else {
                "none"
            };
            (
                field("server_name").or_else(title).unwrap_or(file),
                field("app").unwrap_or(""),
                field("transport").unwrap_or(""),
            )
        }
        "ai.mcp_event" => {
            last = field("level").unwrap_or("");
            (
                field("event_type").or_else(title).unwrap_or(file),
                field("server_name").unwrap_or(""),
                field("tool_name").or(field("rpc_method")).unwrap_or(""),
            )
        }
        "dev.ide_project" => {
            last = field("activation_timestamp")
                .or(field("open_timestamp"))
                .unwrap_or("");
            (
                field("display_path")
                    .or(field("project_path"))
                    .or(field("frame_title"))
                    .or_else(title)
                    .unwrap_or(file),
                field("ide_family").unwrap_or(""),
                field("build").or(field("production_code")).unwrap_or(""),
            )
        }
        "dev.local_history_event" => {
            last = field("ide_family").unwrap_or("");
            (
                field("action_name")
                    .or(field("label_name"))
                    .or(field("change_type"))
                    .or_else(title)
                    .unwrap_or(file),
                field("change_type").unwrap_or(""),
                field("path").or(field("old_path")).unwrap_or(""),
            )
        }
        "dev.api_request" => {
            last = field("url_host").or(field("url")).unwrap_or("");
            (
                field("name")
                    .or(field("record_kind"))
                    .or_else(title)
                    .unwrap_or(file),
                field("client").unwrap_or(""),
                field("method").or(field("auth_type")).unwrap_or(""),
            )
        }
        "office.note_entry" => {
            last = field("decryption_status").unwrap_or_else(|| {
                if a["is_deleted"].as_bool() == Some(true) {
                    "deleted"
                } else if a["is_encrypted"].as_bool() == Some(true) {
                    "encrypted"
                } else if a["is_historical_revision"].as_bool() == Some(true) {
                    "revision"
                } else {
                    "active"
                }
            });
            (
                field("title")
                    .or(field("note_id"))
                    .or_else(title)
                    .unwrap_or(file),
                field("app").unwrap_or(""),
                field("folder_or_notebook")
                    .or(field("author"))
                    .or(field("protocol_version"))
                    .unwrap_or(""),
            )
        }
        "office.workspace_config" => {
            last = match a["installed_plugins"].as_array().map(Vec::len) {
                Some(0) => "0 plugins",
                Some(1) => "1 plugin",
                Some(_) => "multiple plugins",
                None => "",
            };
            let vault_or_ws = field("vault_path")
                .or_else(|| a["workspace_names"][0].as_str().filter(|s| !s.is_empty()))
                .unwrap_or("");
            (
                field("app").or_else(title).unwrap_or(file),
                field("config_file").unwrap_or(""),
                vault_or_ws,
            )
        }
        "macos.unified_log" => {
            last = field("message").or(field("format_string")).unwrap_or("");
            (
                field("subsystem")
                    .or(field("process_image_path"))
                    .or_else(title)
                    .unwrap_or(file),
                field("log_level").or(field("event_type")).unwrap_or(""),
                field("category").or(field("process_image_path")).unwrap_or(""),
            )
        }
        "macos.spotlight_entry" => {
            last = if a["is_deleted_or_orphan"].as_bool() == Some(true) {
                "deleted/orphan"
            } else if a["where_froms"]
                .as_array()
                .is_some_and(|urls| !urls.is_empty())
            {
                "quarantine URLs"
            } else {
                "indexed"
            };
            (
                field("file_name")
                    .or(field("display_name"))
                    .or_else(title)
                    .unwrap_or(file),
                field("reconstructed_path").unwrap_or(""),
                field("content_type").or(field("kind")).unwrap_or(""),
            )
        }
        "linux.audit_event" => {
            last = field("result").unwrap_or_else(|| match a["success"].as_bool() {
                Some(true) => "success",
                Some(false) => "failed",
                None => "",
            });
            (
                field("syscall")
                    .or(field("primary_type"))
                    .or_else(title)
                    .unwrap_or(file),
                field("comm")
                    .or(field("exe"))
                    .or(field("user_acct"))
                    .unwrap_or(""),
                field("command_line")
                    .or(field("remote_ip"))
                    .or(field("unix_socket_path"))
                    .or(field("exe"))
                    .unwrap_or(""),
            )
        }
        "linux.shell_history" => {
            last = if a["has_potential_secret"].as_bool() == Some(true) {
                "potential secret"
            } else if a["metafied"].as_bool() == Some(true) {
                "metafied"
            } else {
                field("entry_kind").unwrap_or("")
            };
            (
                field("command").or_else(title).unwrap_or(file),
                field("shell_type").unwrap_or(""),
                field("username").unwrap_or(""),
            )
        }
        "linux.ssh_trust" => {
            last = field("key_fingerprint_sha256")
                .or(field("proxy_jump"))
                .or(field("forced_command"))
                .or_else(|| {
                    (a["is_hashed_host"].as_bool() == Some(true)).then_some("hashed host")
                })
                .unwrap_or("");
            let host = a["host_patterns"][0]
                .as_str()
                .filter(|s| !s.is_empty())
                .or(field("hostname"))
                .or(field("comment"))
                .or_else(title)
                .unwrap_or(file);
            (
                host,
                field("record_kind").unwrap_or(""),
                field("key_type")
                    .or(field("ssh_user"))
                    .or(field("username"))
                    .unwrap_or(""),
            )
        }
        "server.http_access" => {
            last = field("server_type").or(field("vhost")).unwrap_or("");
            (
                field("uri").or_else(title).unwrap_or(file),
                field("client_ip").unwrap_or(""),
                field("method").or(field("proxy_action")).unwrap_or(""),
            )
        }
        "server.container_record" => {
            last = if a["privileged"].as_bool() == Some(true) {
                "privileged"
            } else if a["running"].as_bool() == Some(true) {
                "running"
            } else if a["running"].as_bool() == Some(false) {
                "stopped"
            } else if a["has_secret_env_keys"].as_bool() == Some(true) {
                "secret env keys"
            } else {
                field("record_type").unwrap_or("")
            };
            (
                field("name")
                    .or(field("container_id"))
                    .or_else(title)
                    .unwrap_or(file),
                field("runtime").or(field("record_type")).unwrap_or(""),
                field("image")
                    .or(field("namespace"))
                    .or(field("digest"))
                    .unwrap_or(""),
            )
        }
        "server.container_log" => {
            last = field("message").unwrap_or("");
            (
                field("pod_name")
                    .or(field("container_name"))
                    .or(field("container_id"))
                    .or_else(title)
                    .unwrap_or(file),
                field("stream").unwrap_or(""),
                field("log_format").or(field("pod_namespace")).unwrap_or(""),
            )
        }
        "chat.account" => {
            last = field("decryption_status").unwrap_or_else(|| {
                if a["has_auth_token"].as_bool() == Some(true) {
                    "auth token present"
                } else {
                    field("storage_format").unwrap_or("")
                }
            });
            (
                field("display_name")
                    .or(field("username"))
                    .or(field("email"))
                    .or(field("account_id"))
                    .or(field("app"))
                    .or_else(title)
                    .unwrap_or(file),
                field("app").unwrap_or(""),
                field("workspace_or_homeserver")
                    .or(field("email"))
                    .unwrap_or(""),
            )
        }
        "chat.channel" => {
            last = field("channel_type")
                .or(field("storage_format"))
                .unwrap_or("");
            (
                field("channel_name")
                    .or(field("channel_id"))
                    .or_else(title)
                    .unwrap_or(file),
                field("app").unwrap_or(""),
                field("workspace_or_guild")
                    .or(field("topic"))
                    .unwrap_or(""),
            )
        }
        "chat.message" => (
            field("sender_name")
                .or(field("author"))
                .or(field("sender"))
                .or(field("app"))
                .or_else(title)
                .unwrap_or(file),
            field("channel_name")
                .or(field("conversation_name"))
                .or(field("chat_name"))
                .or(field("channel_id"))
                .or(field("app"))
                .unwrap_or(""),
            field("body")
                .or(field("text"))
                .or(field("message"))
                .or_else(value)
                .unwrap_or(""),
        ),
        "network.dns_query" => {
            last = field("response_code").unwrap_or_else(|| match a["is_response"].as_bool() {
                Some(true) => "response",
                Some(false) => "query",
                None => "",
            });
            (
                field("query_name").or_else(title).unwrap_or(file),
                field("query_type").unwrap_or(""),
                field("src_ip").or(field("dst_ip")).unwrap_or(""),
            )
        }
        "network.tls_handshake" => {
            last = field("ja3_hash")
                .or(field("selected_cipher"))
                .unwrap_or("");
            (
                field("sni")
                    .or(field("dst_ip"))
                    .or_else(title)
                    .unwrap_or(file),
                field("handshake_type").unwrap_or(""),
                field("tls_version").unwrap_or(""),
            )
        }
        "network.http_session" => {
            last = if a["has_auth_header"].as_bool() == Some(true) {
                "auth header"
            } else {
                field("source_format")
                    .or(field("content_type"))
                    .unwrap_or("")
            };
            (
                field("url")
                    .or(field("host"))
                    .or_else(title)
                    .unwrap_or(file),
                field("method").unwrap_or(""),
                field("host")
                    .or(field("content_type"))
                    .or(field("source_format"))
                    .unwrap_or(""),
            )
        }
        "network.protocol_event" => {
            last = field("dst_ip").or(field("src_ip")).unwrap_or("");
            (
                field("protocol").or_else(title).unwrap_or(file),
                field("operation").unwrap_or(""),
                field("share_path")
                    .or(field("principal"))
                    .or(field("realm"))
                    .unwrap_or(""),
            )
        }
        "os.download_origin" => (
            a["hostUrl"]["url"]
                .as_str()
                .and_then(text)
                .or_else(|| a["hostUrl"]["safeDisplay"].as_str().and_then(text))
                .or_else(|| a["hostUrl"]["origin"].as_str().and_then(text))
                .or_else(|| a["referrerUrl"]["url"].as_str().and_then(text))
                .or_else(|| a["referrerUrl"]["safeDisplay"].as_str().and_then(text))
                .or_else(title)
                .unwrap_or(file),
            field("zoneName").or(field("zoneIdRaw")).unwrap_or(""),
            a["parentEvidence"]["path"]
                .as_str()
                .and_then(text)
                .unwrap_or(file),
        ),
        "geo.location" => {
            last = row
                .timestamp
                .as_deref()
                .or(field("timestamp_raw"))
                .unwrap_or("");
            (
                field("place_name")
                    .or(field("name"))
                    .or(field("track_name"))
                    .or(field("place_address"))
                    .or_else(title)
                    .unwrap_or(file),
                field("coordinates").unwrap_or(""),
                field("location_kind")
                    .or(field("activity_type"))
                    .or(field("source_app"))
                    .or(field("device_tag"))
                    .unwrap_or(""),
            )
        }
        "health.activity_record" => {
            last = row
                .timestamp
                .as_deref()
                .or(field("start_time"))
                .unwrap_or("");
            (
                field("activity_type")
                    .or(field("metric_type"))
                    .or(field("record_type"))
                    .or_else(title)
                    .unwrap_or(file),
                field("source_app")
                    .or(field("source_name"))
                    .unwrap_or(""),
                field("record_type")
                    .or(field("device"))
                    .or(field("unit"))
                    .unwrap_or(""),
            )
        }
        "gaming.account" => {
            last = if a["has_saved_session"].as_bool() == Some(true) {
                "saved session"
            } else if a["most_recent"].as_bool() == Some(true) {
                "most recent"
            } else {
                field("profile_type").unwrap_or("")
            };
            (
                field("display_name")
                    .or(field("username"))
                    .or(field("account_id"))
                    .or_else(title)
                    .unwrap_or(file),
                field("platform").unwrap_or(""),
                field("account_id")
                    .or(field("username"))
                    .or(field("email"))
                    .unwrap_or(""),
            )
        }
        "gaming.activity" => {
            last = row
                .timestamp
                .as_deref()
                .or(field("server_host"))
                .or(field("username"))
                .unwrap_or("");
            (
                field("app_name")
                    .or(field("server_host"))
                    .or(field("app_id"))
                    .or(field("install_path"))
                    .or_else(title)
                    .unwrap_or(file),
                field("platform").unwrap_or(""),
                field("activity_type").unwrap_or(""),
            )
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
        "windows.defender_quarantine" => {
            last = match a["materialized"].as_bool() {
                Some(true) => "materialized",
                Some(false) => "metadata only",
                None => "",
            };
            let path_or_hash = a["original_paths"][0]
                .as_str()
                .and_then(text)
                .or(field("sample_sha256"))
                .or_else(|| a["resource_sha1s"][0].as_str().and_then(text))
                .unwrap_or("");
            (
                field("threat_name")
                    .or_else(|| a["original_paths"][0].as_str().and_then(text))
                    .or(field("sample_sha256"))
                    .or_else(title)
                    .unwrap_or(file),
                field("record_kind").unwrap_or(""),
                path_or_hash,
            )
        }
        "windows.wer_report" => {
            last = field("exception_code").unwrap_or("");
            (
                field("app_name")
                    .or(field("ns_app_name"))
                    .or(field("original_filename"))
                    .or(field("app_path"))
                    .or_else(title)
                    .unwrap_or(file),
                field("event_type")
                    .or(field("friendly_event_name"))
                    .unwrap_or(""),
                field("fault_module").unwrap_or(""),
            )
        }
        "windows.notepad_tab" => {
            last = field("content_text").unwrap_or("");
            let state = match a["is_saved_file"].as_bool() {
                Some(false) => "unsaved",
                Some(true) => field("state_kind").unwrap_or("saved"),
                None => field("state_kind").unwrap_or(""),
            };
            (
                field("file_path")
                    .or(field("tab_guid"))
                    .or_else(title)
                    .unwrap_or(file),
                state,
                field("encoding").unwrap_or(""),
            )
        }
        "windows.screenshot_artifact" => {
            last = field("sha256").unwrap_or("");
            (
                field("file_name").or_else(title).unwrap_or(file),
                field("capture_kind").unwrap_or(""),
                field("format").unwrap_or(""),
            )
        }
        "remote.rdp_profile" => {
            last = field("drive_store_redirect")
                .or_else(|| match a["redirect_clipboard"].as_bool() {
                    Some(true) => Some("clipboard"),
                    _ => None,
                })
                .unwrap_or("");
            (
                field("full_address")
                    .or(field("file_name"))
                    .or_else(title)
                    .unwrap_or(file),
                field("username").unwrap_or(""),
                field("gateway_hostname").unwrap_or(""),
            )
        }
        "app.search_history" => {
            last = row.timestamp.as_deref().unwrap_or("");
            (
                field("query")
                    .or(field("filename"))
                    .or_else(title)
                    .unwrap_or(file),
                field("source_artifact").unwrap_or(""),
                field("search_count")
                    .or(field("run_count"))
                    .or_else(value)
                    .unwrap_or(""),
            )
        }
        "windows.internet_shortcut" => {
            let trap = match a["suspicious_ntlm_trap"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            };
            (
                field("url").or(field("file_name")).or_else(title).unwrap_or(file),
                field("icon_file").unwrap_or(""),
                trap,
            )
        }
        "os.startup_script" => {
            last = field("preview").unwrap_or("");
            (
                field("file_name").or_else(title).unwrap_or(file),
                field("script_type").unwrap_or(""),
                field("startup_scope").unwrap_or(""),
            )
        }
        "editor.session_tab" => {
            last = field("content").unwrap_or("");
            let state = match a["is_unsaved"]
                .as_bool()
                .or_else(|| a["is_unsaved_backup"].as_bool())
            {
                Some(true) => "unsaved",
                Some(false) => "saved",
                None => "",
            };
            (
                field("file_path")
                    .or(field("backup_filename"))
                    .or(field("folder_path"))
                    .or_else(title)
                    .unwrap_or(file),
                field("editor").unwrap_or(""),
                state,
            )
        }
        "editor.search_history" => (
            field("query").or_else(title).unwrap_or(file),
            field("editor").unwrap_or(""),
            field("entry_type").unwrap_or(""),
        ),
        "media.playback_history" => (
            field("media_path")
                .or(field("location"))
                .or(field("mrl"))
                .or(field("filename_hash"))
                .or_else(title)
                .unwrap_or(file),
            field("player").unwrap_or(""),
            field("start_seconds")
                .or(field("playback_position_ms"))
                .or_else(value)
                .unwrap_or(""),
        ),
        "media.library_item" => {
            last = row.timestamp.as_deref().unwrap_or("");
            (
                field("file_name")
                    .or(field("location"))
                    .or_else(title)
                    .unwrap_or(file),
                field("player").unwrap_or(""),
                field("folder_path").unwrap_or(""),
            )
        }
        "vm.configuration" => {
            last = field("memory_raw")
                .or(field("config_kind"))
                .or_else(value)
                .unwrap_or("");
            (
                field("vm_name")
                    .or(field("display_name"))
                    .or(field("name"))
                    .or(field("config_path"))
                    .or_else(title)
                    .unwrap_or(file),
                field("hypervisor").unwrap_or(""),
                field("guest_os").or(field("os_type")).unwrap_or(""),
            )
        }
        "network.hosts_entry" => {
            let sinkhole = match a["is_loopback_sinkhole"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            };
            (
                field("ip").or(field("directive")).or_else(title).unwrap_or(file),
                a["hostnames"][0]
                    .as_str()
                    .and_then(text)
                    .or_else(|| a["values"][0].as_str().and_then(text))
                    .or_else(value)
                    .unwrap_or(""),
                sinkhole,
            )
        }
        "network.firewall_event" => {
            last = row.timestamp.as_deref().unwrap_or("");
            (
                field("action").or_else(title).unwrap_or(file),
                field("protocol").unwrap_or(""),
                field("dst_ip").or(field("src_ip")).or_else(value).unwrap_or(""),
            )
        }
        "network.tunnel_config" => {
            let has_token = match a["has_auth_token"].as_bool() {
                Some(true) => "present",
                Some(false) => "none",
                None => "",
            };
            (
                field("tool").or_else(title).unwrap_or(file),
                field("tunnel_name")
                    .or(field("tunnel_id"))
                    .or(field("server_endpoint"))
                    .or_else(|| a["settings"]["tunnel_name"].as_str().and_then(text))
                    .or(field("config_format"))
                    .unwrap_or(""),
                has_token,
            )
        }
        "macos.spotlight_shortcut" => {
            last = row.timestamp.as_deref().unwrap_or("");
            (
                field("query").or_else(title).unwrap_or(file),
                field("display_name").unwrap_or(""),
                field("url").unwrap_or(""),
            )
        }
        "macos.recent_item" => (
            field("item_name")
                .or(field("name"))
                .or(field("url"))
                .or_else(title)
                .unwrap_or(file),
            field("list_category")
                .or(field("source_artifact"))
                .unwrap_or(""),
            field("url")
                .or(field("path"))
                .or_else(|| a["extracted_urls"][0].as_str().and_then(text))
                .unwrap_or(""),
        ),
        "macos.dock_item" => {
            last = field("url").unwrap_or("");
            (
                field("file_label")
                    .or(field("bundle_identifier"))
                    .or_else(title)
                    .unwrap_or(file),
                field("section").unwrap_or(""),
                field("bundle_identifier").unwrap_or(""),
            )
        }
        "macos.homebrew_event" => {
            last = row.timestamp.as_deref().unwrap_or("");
            (
                field("formula").or_else(title).unwrap_or(file),
                field("log_stage").unwrap_or(""),
                field("result").unwrap_or(""),
            )
        }
        "server.service_config" => {
            last = match a["security_notable"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            };
            (
                field("site_name")
                    .or(field("directive"))
                    .or(field("application_pool"))
                    .or_else(title)
                    .unwrap_or(file),
                field("service").unwrap_or(""),
                field("value")
                    .or(field("physical_path"))
                    .or(field("binding_information"))
                    .or_else(|| a["bindings"][0]["binding_information"].as_str().and_then(text))
                    .or_else(|| a["virtual_directories"][0]["physical_path"].as_str().and_then(text))
                    .or_else(value)
                    .unwrap_or(""),
            )
        }
        "os.privilege_policy" => {
            last = match a["security_notable"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            };
            (
                field("policy_source").or_else(title).unwrap_or(file),
                field("rule_kind").unwrap_or(""),
                field("raw_rule").unwrap_or(""),
            )
        }
        "file.binary_header" => {
            last = field("pdb_path")
                .or_else(|| match a["has_rwx_section"].as_bool() {
                    Some(true) => Some("RWX section"),
                    _ => None,
                })
                .unwrap_or("");
            (
                field("basename").or_else(title).unwrap_or(file),
                field("format").unwrap_or(""),
                field("machine")
                    .or(field("arch"))
                    .or(field("pe_kind"))
                    .unwrap_or(""),
            )
        }
        "analysis.suspicious_filename" => {
            last = field("detail").unwrap_or("");
            (
                field("basename")
                    .or(field("source_path"))
                    .or_else(title)
                    .unwrap_or(file),
                field("reason").unwrap_or(""),
                field("severity").unwrap_or(""),
            )
        }
        "windows.cryptnet_cache" => {
            last = match a["content_supplied"].as_bool() {
                Some(true) => field("content_type_hint").unwrap_or("present"),
                Some(false) => "metadata only",
                None => field("content_type_hint").unwrap_or(""),
            };
            let suspicious = match a["is_suspicious_payload_url"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            };
            (
                field("url_host")
                    .or(field("url_domain"))
                    .or_else(title)
                    .unwrap_or(file),
                field("url").or_else(value).unwrap_or(""),
                suspicious,
            )
        }
        "email.autocomplete_entry" => {
            last = field("weight")
                .or_else(|| match a["weight"].as_u64() {
                    Some(0) => Some("0"),
                    Some(1..=10) => Some("low"),
                    Some(11..=100) => Some("medium"),
                    Some(_) => Some("high"),
                    None => None,
                })
                .unwrap_or("");
            (
                field("display_name")
                    .or(field("dropdown_name"))
                    .or(field("smtp_address"))
                    .or(field("email_address"))
                    .or_else(title)
                    .unwrap_or(file),
                field("smtp_address")
                    .or(field("email_address"))
                    .unwrap_or(""),
                field("address_type").unwrap_or(""),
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
fn skype_classic_message_projection_preserves_valid_private_evidence_without_raw_fallback() {
    use serde_json::json;
    let mut row = ArtifactRecord {
        id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE-ID".into(),
        data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE-ID".into()),
        artifact_type: "chat.message".into(),
        title: "PRIVATE-TITLE".into(), value: "PRIVATE-FORGED-VALUE".into(),
        source: "C:/Users/PRIVATE-PROFILE/AppData/Roaming/Skype/person/main.db".into(),
        timestamp: Some("2024-01-01T00:00:00Z".into()),
        domain: Some("PRIVATE-DOMAIN".into()),
        parser_id: "org.martyrdom.chat.skype-classic".into(), parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"source":"PRIVATE-SOURCE", "api_key":"PRIVATE-API-KEY", "record_path":"PRIVATE-LOCATOR"}),
        details: json!({"sensitivity":"private", "attributes": {
            "service":"skype_classic", "schema_version":"1", "message_id":"42",
            "timestamp_raw":"1704067200", "timestamp_format":"unix_seconds",
            "snapshot_scope":"main_db_only_no_wal_or_sidecars",
            "author":"alice", "conversation_id":"group-9",
            "body":"Meet at the café at seven.", "content_format":"plain_text",
            "password":"PRIVATE-PASSWORD", "token":"PRIVATE-TOKEN", "unknown":"PRIVATE-UNKNOWN"
        }, "private":"PRIVATE-DETAILS"}),
    };
    assert!(skype_classic_row(&row));
    assert_eq!(cells(&row, false), ["Skype classic message (offline snapshot)",
        "Meet at the café at seven.", "", "2024-01-01T00:00:00Z"]);
    assert_eq!(cells(&row, true), ["chat.message", "Skype classic message (offline snapshot)",
        "", "2024-01-01T00:00:00Z"]);
    assert_eq!(table_title(&row), "Skype classic message (offline snapshot)");
    assert_eq!(table_value(&row), "Meet at the café at seven.");
    let summary = redacted_record(&row);
    for good in ["Message ID: 42", "Author: alice", "Conversation: group-9",
        "Meet at the café at seven.", "WAL, deleted rows and full conversation history were not assessed"] {
        assert!(summary.contains(good), "missing legitimate private evidence: {good}");
    }
    for forbidden in ["PRIVATE", "password", "token", "unknown", "record_path", "source"] {
        assert!(!summary.contains(forbidden), "unexpected private metadata: {forbidden}");
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();

    // Imported/corrupted metadata cannot be turned into an apparently valid
    // message or timestamp. Its arbitrary title/value/provenance remain hidden.
    row.timestamp = Some("PRIVATE-FORGED-UTC".into());
    assert_eq!(cells(&row, false), ["Skype classic message (offline snapshot)", "", "", ""]);
    assert!(!redacted_record(&row).contains("Meet at the café"));
    row.timestamp = Some("2024-01-01T00:00:00Z".into());
    row.details["attributes"]["body"] = json!("password=PRIVATE-CREDENTIAL");
    assert_eq!(cells(&row, false)[1], "");
    assert!(!redacted_record(&row).contains("PRIVATE"));
    row.details["attributes"]["service"] = json!("PRIVATE-OTHER-SERVICE");
    assert!(skype_classic_row(&row)); // parser identity alone still guards forged service.
    assert_eq!(cells(&row, false), ["Skype classic message (offline snapshot)", "", "", ""]);
    assert!(!redacted_record(&row).contains("PRIVATE"));
}

#[test]
fn telegram_lifecycle_projection_is_unzoned_and_never_falls_back_to_private_log_data() {
    use serde_json::json;
    assert_eq!(columns("chat.telegram_log_lifecycle"),
        schema("Event", "Device local clock (un-zoned)", "Clock basis", "Assessment"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
        artifact_type: "chat.telegram_log_lifecycle".into(),
        title: "PRIVATE-USERNAME".into(), value: "PRIVATE-CHAT-BODY".into(),
        source: "C:/Users/PRIVATE-USERNAME/AppData/Roaming/Telegram Desktop/log.txt".into(),
        timestamp: Some("2024-02-29T01:02:03Z".into()),
        domain: Some("PRIVATE-DOMAIN".into()), parser_id: "PRIVATE-PARSER".into(),
        parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"source":"PRIVATE-SOURCE", "record_path":"/line/PRIVATE-ID",
            "timezone":"PRIVATE-TIMEZONE"}),
        details: json!({"attributes": {
            "event_kind":"launch", "local_clock":"2024.02.29 01:02:03",
            "clock_basis":"device_local_without_timezone",
            "log_body":"PRIVATE-CHAT-BODY", "api_key":"PRIVATE-API-KEY",
            "peer_id":"PRIVATE-PEER-ID", "timezone":"PRIVATE-TIMEZONE"
        }, "unexpected":"PRIVATE-DETAILS"}),
    };
    assert_eq!(cells(&row, false), ["Telegram Desktop launch marker", "2024.02.29 01:02:03",
        "Un-zoned device local", "Log marker only"]);
    assert_eq!(cells(&row, true), ["chat.telegram_log_lifecycle",
        "Telegram Desktop launch marker", "", ""]);
    assert_eq!(table_title(&row), "Telegram Desktop launch marker");
    assert_eq!(table_value(&row), "2024.02.29 01:02:03");
    let summary = projected_summary(&row).unwrap().join("\n");
    assert!(summary.contains("Un-zoned device local clock: 2024.02.29 01:02:03"));
    assert!(summary.contains("not proof of a complete chat, login or session"));
    for forbidden in ["PRIVATE", "log_body", "peer_id", "record_path", "/line/",
        "2024-02-29T01:02:03Z"] {
        assert!(!summary.contains(forbidden), "summary included {forbidden}");
        assert!(!redacted_record(&row).contains(forbidden), "raw record included {forbidden}");
    }
    for (event, expected) in [("logs_started", "Telegram logging started"),
        ("logging_moved", "Telegram logging moved")] {
        row.details["attributes"]["event_kind"] = json!(event);
        assert_eq!(cells(&row, false)[0], expected);
    }
    for (event, clock, basis) in [
        ("PRIVATE-ID", "2024.02.29 01:02:03", "device_local_without_timezone"),
        ("launch", "2024.02.30 01:02:03", "device_local_without_timezone"),
        ("launch", "2024.02.29 01:02:03 PRIVATE-TIMEZONE", "device_local_without_timezone"),
        ("launch", "2024.02.29 01:02:03", "PRIVATE-TIMEZONE"),
    ] {
        row.details["attributes"]["event_kind"] = json!(event);
        row.details["attributes"]["local_clock"] = json!(clock);
        row.details["attributes"]["clock_basis"] = json!(basis);
        assert_eq!(cells(&row, false)[1], "");
        assert_eq!(table_value(&row), "");
        let raw = redacted_record(&row);
        assert!(!raw.contains("PRIVATE"));
        assert!(!raw.contains(clock));
        assert!(!projected_summary(&row).unwrap().join("\n").contains("PRIVATE"));
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
}

#[test]
fn cline_structure_projects_only_verified_counts_and_never_exposes_content_or_time() {
    use serde_json::json;
    const ID: &str = "org.martyrdom.chat.cline-task-history";
    assert_eq!(columns("chat.cline_message_structure"),
        schema("Evidence", "Role", "Block counts", "Assessment"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE-ID".into()),
        artifact_type: "chat.cline_message_structure".into(),
        title: "PRIVATE-TITLE".into(), value: "PRIVATE-SECRET".into(),
        source: "Users/PRIVATE-PROFILE/AppData/Roaming/Code/User/globalStorage/PRIVATE-taskHistory.json".into(),
        timestamp: None, domain: Some("PRIVATE-DOMAIN".into()),
        parser_id: ID.into(), parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"parser":ID, "techniqueId":ID, "source":"PRIVATE-PROVENANCE",
            "recordPath":"PRIVATE-RECORD", "tool_name":"PRIVATE-TOOL"}),
        details: json!({"category":"communications", "sensitivity":"private",
            "attributes":{"message_ordinal":3, "role":"assistant", "text_blocks":2,
                "tool_use_blocks":1, "tool_result_blocks":0, "other_blocks":0},
            "message":"PRIVATE-CONTENT", "raw_metadata":"PRIVATE-METADATA"}),
    };
    assert!(cline_task_history_row(&row));
    assert_eq!(cells(&row, false), ["Cline message structure (offline)", "assistant",
        "Block counts in inspector", "No content or timestamp"]);
    assert_eq!(cells(&row, true), ["chat.cline_message_structure", "Cline message structure (offline)", "", ""]);
    assert_eq!(table_title(&row), "Cline message structure (offline)");
    assert_eq!(table_value(&row), "assistant");
    let summary = projected_summary(&row).unwrap().join("\n");
    for field in ["Message ordinal (1-based): 3", "Role: assistant", "Text blocks: 2",
        "Tool-use blocks: 1", "Tool-result blocks: 0", "Other blocks: 0"] {
        assert!(summary.contains(field), "missing validated structural field {field}");
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
    for shown in [summary, redacted_record(&row)] {
        for forbidden in ["PRIVATE", "taskHistory.json", "recordPath", "raw_metadata", "2024-",
            "timestamp:", "secret", "tool_name"] {
            assert!(!shown.contains(forbidden), "Cline projection leaked {forbidden}: {shown}");
        }
    }
    let valid = row.clone();
    for (role, field, value) in [
        ("assistant", "tool_result_blocks", json!(1)),
        ("user", "tool_use_blocks", json!(1)),
        ("assistant", "text_blocks", json!(513)),
        ("assistant", "message_ordinal", json!(2049)),
    ] {
        let mut impossible = valid.clone();
        impossible.details["attributes"]["role"] = json!(role);
        impossible.details["attributes"][field] = value;
        assert_eq!(cells(&impossible, false)[1], "Unverified structure", "{field}");
    }
    row.details["attributes"]["content"] = json!("PRIVATE-INJECTED-CONTENT");
    assert_eq!(cells(&row, false)[1], "Unverified structure");
    assert!(!redacted_record(&row).contains("PRIVATE-INJECTED-CONTENT"));
    for (key, bad) in [
        ("message_ordinal", json!(0)), ("message_ordinal", json!(1.5)),
        ("message_ordinal", json!("1")), ("role", json!("system")),
        ("text_blocks", json!(-1)), ("tool_use_blocks", json!(1.5)),
        ("tool_result_blocks", json!("1")), ("other_blocks", json!(null)),
    ] {
        let mut forged = valid.clone();
        forged.details["attributes"][key] = bad;
        assert_eq!(cells(&forged, false)[1], "Unverified structure", "{key}");
        assert!(!redacted_record(&forged).contains("PRIVATE"), "{key}");
    }
    for variant in 0..6 {
        let mut forged = valid.clone();
        match variant {
            0 => forged.parser_id = "PRIVATE-FORGED-PARSER".into(),
            1 => forged.provenance["parser"] = json!("PRIVATE-FORGED-PARSER"),
            2 => forged.provenance["techniqueId"] = json!("PRIVATE-FORGED-TECHNIQUE"),
            3 => forged.details["category"] = json!("PRIVATE-FORGED-CATEGORY"),
            4 => forged.details["sensitivity"] = json!("PUBLIC"),
            _ => forged.timestamp = Some("2024-02-29T01:02:03Z".into()),
        }
        assert!(cline_task_history_row(&forged));
        assert_eq!(cells(&forged, false)[1], "Unverified structure", "variant {variant}");
        let shown = redacted_record(&forged);
        assert!(!shown.contains("PRIVATE") && !shown.contains("2024-"), "{shown}");
        assert!(!shown.contains("Message ordinal"));
    }
}

#[test]
fn mirc_historical_session_marker_suppresses_private_chat_and_forged_utc() {
    use serde_json::json;
    const ID: &str = "org.martyrdom.chat.mirc-logs";
    assert_eq!(columns("chat.mirc_log_session"),
        schema("Evidence", "Event", "Device local clock (un-zoned)", "Clock basis"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE-ID".into()),
        artifact_type: "chat.mirc_log_session".into(), title: "PRIVATE-CHAT".into(),
        value: "PRIVATE-PASSWORD".into(),
        source: "Users/PRIVATE-USER/AppData/Roaming/mIRC/logs/#PRIVATE-CHANNEL.log".into(),
        timestamp: None, domain: Some("PRIVATE-DOMAIN".into()),
        parser_id: ID.into(), parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"parser":ID, "techniqueId":ID, "source":"PRIVATE-LOG",
            "recordPath":"/line/1", "inputSourcePath":"PRIVATE-USER", "secret":"PRIVATE-TOKEN"}),
        details: json!({"category":"communications", "sensitivity":"private", "attributes": {
            "event_kind":"session_start", "local_clock":"Thu Feb 29 01:02:03 2024",
            "clock_basis":"source_wall_clock_without_timezone"
        }, "unknown":"PRIVATE-RAW"}),
    };
    assert!(mirc_log_row(&row));
    assert_eq!(cells(&row, false), ["mIRC historical session header", "Session start marker",
        "Thu Feb 29 01:02:03 2024", "Un-zoned device local"]);
    assert_eq!(cells(&row, true), ["chat.mirc_log_session", "mIRC historical session header", "", ""]);
    assert_eq!(table_title(&row), "mIRC historical session header");
    assert_eq!(table_value(&row), "Session start marker");
    for shown in [projected_summary(&row).unwrap().join("\n"), redacted_record(&row)] {
        assert!(shown.contains("no UTC instant is inferred"));
        for forbidden in ["PRIVATE", "#PRIVATE", "recordPath", "2024-02-29T", "UTC+",
            "password", "username"] {
            assert!(!shown.contains(forbidden), "mIRC projection leaked {forbidden}: {shown}");
        }
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
    for bad in ["Tue Feb 29 01:02:03 2024", "Thu Feb 30 01:02:03 2024",
        "Thu Feb 29 24:02:03 2024", "Thu Feb 29 01:02:03 2024Z",
        "Thu Feb 29 01:02:03 2024 PRIVATE"] {
        row.details["attributes"]["local_clock"] = json!(bad);
        assert_eq!(cells(&row, false), ["mIRC historical session header", "Unverified marker",
            "", "No UTC instant inferred"]);
        assert!(!redacted_record(&row).contains(bad));
    }
    row.details["attributes"]["local_clock"] = json!("Thu Feb 29 01:02:03 2024");
    row.details["attributes"]["message"] = json!("PRIVATE-TRANSCRIPT");
    assert_eq!(cells(&row, false)[2], "");
    row.details["attributes"].as_object_mut().unwrap().remove("message");
    row.timestamp = Some("2024-02-29T01:02:03Z".into());
    assert_eq!(cells(&row, false)[2], "");
    assert!(!redacted_record(&row).contains("2024-02-29T"));
}

#[test]
fn megasync_log_uses_yearless_utc_clock_without_raw_or_inferred_instant() {
    use serde_json::json;
    const ID: &str = "org.martyrdom.cloud.megasync-logs";
    assert_eq!(columns("cloud.megasync_log_level"),
        schema("Evidence", "Level", "UTC clock (no year)", "Assessment"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE-ID".into()),
        artifact_type: "cloud.megasync_log_level".into(),
        title: "PRIVATE-LOG-BODY".into(), value: "PRIVATE-TOKEN".into(),
        source: "Users/PRIVATE-USER/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log".into(),
        timestamp: None, domain: Some("PRIVATE-DOMAIN".into()),
        parser_id: ID.into(), parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"parser":ID, "techniqueId":ID, "source":"PRIVATE-PATH",
            "inputSourcePath":"PRIVATE-USER", "lineNumber":1, "byteOffset":20,
            "thread":"PRIVATE-THREAD"}),
        details: json!({"category":"cloud", "sensitivity":"sensitive", "attributes": {
            "level":"WARN", "utc_clock":"02/29-23:59:59.999999"
        }, "other":"PRIVATE-PASSWORD"}),
    };
    assert!(megasync_log_row(&row));
    assert_eq!(cells(&row, false), ["MEGAsync log level marker", "WARN",
        "02/29-23:59:59.999999", "No year or sync outcome"]);
    assert_eq!(cells(&row, true), ["cloud.megasync_log_level",
        "MEGAsync log level marker", "", ""]);
    assert_eq!(table_title(&row), "MEGAsync log level marker");
    assert_eq!(table_value(&row), "WARN");
    for shown in [projected_summary(&row).unwrap().join("\n"), redacted_record(&row)] {
        assert!(shown.contains("no year") || shown.contains("No year"));
        for forbidden in ["PRIVATE", "MEGAsync.log", "lineNumber", "byteOffset",
            "02/29/2024", "2024-02-29"] {
            assert!(!shown.contains(forbidden), "MEGAsync projection leaked {forbidden}: {shown}");
        }
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
    for level in ["CRIT", "ERR", "WARN", "INFO", "DBG", "DTL"] {
        row.details["attributes"]["level"] = json!(level);
        assert_eq!(cells(&row, false)[1], level);
    }
    for bad in ["02/30-23:59:59.999999", "13/01-12:00:00.000000",
        "02/29-24:00:00.000000", "02/29-12:60:00.000000",
        "02/29-12:00:60.000000", "02/29-12:00:00.000000 PRIVATE"] {
        row.details["attributes"]["utc_clock"] = json!(bad);
        assert_eq!(cells(&row, false), ["MEGAsync log level marker", "", "", "Unverified log metadata"]);
        assert!(!redacted_record(&row).contains(bad));
    }
    row.details["attributes"]["utc_clock"] = json!("02/29-23:59:59.999999");
    row.details["attributes"]["message"] = json!("PRIVATE-BODY");
    assert_eq!(cells(&row, false)[1], "");
    row.details["attributes"].as_object_mut().unwrap().remove("message");
    row.timestamp = Some("2024-02-29T23:59:59Z".into());
    assert_eq!(cells(&row, false)[1], "");
    assert!(!redacted_record(&row).contains("2024"));
}

#[test]
fn opencode_log_projection_shows_only_validated_header_without_private_body_or_run() {
    use serde_json::json;
    const ID: &str = "org.martyrdom.chat.opencode-log";
    const TIME: &str = "2026-07-06T21:08:22.134Z";
    assert_eq!(columns("chat.opencode_log_event"),
        schema("Evidence", "Severity", "Scope", "UTC log clock"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
        artifact_type: "chat.opencode_log_event".into(), title: "PRIVATE-PROMPT".into(),
        value: "PRIVATE-TOOL-OUTPUT".into(),
        source: "Users/PRIVATE-PROFILE/.local/share/opencode/log/opencode.log".into(),
        timestamp: Some(TIME.into()), domain: Some("PRIVATE-DOMAIN".into()),
        parser_id: ID.into(), parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"parser":ID, "techniqueId":ID,
            "source":"opencode_v1_17_14_structured_log", "lineNumber":3,
            "byteOffset":128, "run":"PRIVATE-RUN-ID", "sourcePath":"PRIVATE-PATH"}),
        details: json!({"category":"chat", "sensitivity":"private",
            "attributes":{"level":"WARN"}, "body":"PRIVATE-BODY"}),
    };
    assert!(opencode_log_row(&row));
    assert_eq!(human("chat.opencode_log_event"), "OpenCode application log header");
    assert_eq!(cells(&row, false), ["OpenCode log header (experimental)", "WARN", "Log header only", TIME]);
    assert_eq!(cells(&row, true), ["chat.opencode_log_event", "OpenCode log header (experimental)", "", ""]);
    assert_eq!(table_title(&row), "OpenCode log header (experimental)");
    assert_eq!(table_value(&row), "WARN");
    assert_eq!(opencode_log_header_time(&row), Some(TIME));
    for visible in [projected_summary(&row).unwrap().join("\n"), redacted_record(&row)] {
        assert!(visible.contains("WARN"));
        assert!(visible.contains(TIME));
        assert!(visible.contains("Log line (1-based): 3"));
        for private in ["PRIVATE", "sourcePath", "PRIVATE-RUN-ID", "BODY"] {
            assert!(!visible.contains(private), "OpenCode projection leaked {private}: {visible}");
        }
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
    let valid = row.clone();
    for invalid in ["2026-02-29T21:08:22.134Z", "2026-07-06T21:08:22.134+00:00",
        "2026-07-06T21:08:22.134Z PRIVATE", "0000-07-06T21:08:22.134Z"] {
        row.timestamp = Some(invalid.into());
        assert_eq!(opencode_log_header_time(&row), None);
        assert_eq!(table_value(&row), "Unverified header");
        assert!(!redacted_record(&row).contains(invalid));
    }
    row = valid.clone();
    row.details["attributes"]["prompt"] = json!("PRIVATE-INJECTED-PROMPT");
    assert_eq!(table_value(&row), "Unverified header");
    assert_eq!(opencode_log_header_time(&row), None);
    assert!(!redacted_record(&row).contains("PRIVATE"));
    row = valid.clone();
    row.provenance["parser"] = json!("PRIVATE-PARSER");
    assert_eq!(table_value(&row), "Unverified header");
    row = valid;
    row.provenance["byteOffset"] = json!(16_777_217);
    assert_eq!(table_value(&row), "Unverified header");
}

#[test]
fn zoom_qos_projection_preserves_only_validated_metrics_and_uninterpreted_raw_clock() {
    use serde_json::json;
    const ID: &str = "org.martyrdom.app.zoom-qos";
    assert_eq!(columns("app.zoom_qos_observation"),
        schema("Evidence", "Assessment", "Raw clock", "Time basis"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE-ID".into()),
        artifact_type: "app.zoom_qos_observation".into(), title: "PRIVATE-MEETING".into(),
        value: "PRIVATE-LOG-BODY".into(), source: "Users/PRIVATE-PROFILE/AppData/Roaming/Zoom/logs/tpstat/tp_stat_987654321_0.log".into(),
        timestamp: None, domain: Some("PRIVATE-DOMAIN".into()), parser_id: ID.into(),
        parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"parser":ID, "techniqueId":ID,
            "source":"zoom_autosave_qos_jsonl", "lineNumber":1, "byteOffset":0,
            "inputSourcePath":"PRIVATE-PATH", "meeting":"PRIVATE-MEETING"}),
        details: json!({"category":"application", "sensitivity":"private",
            "attributes":{"rawTimeStamp":1717654324777_u64,
                "audio":{"recv":{"avgLossPercent":0.0,"latencyMs":7.0}},
                "video":{"send":{"fps":27.0,"resolutionWidthPx":640,"resolutionHeightPx":360}}}}),
    };
    assert!(zoom_qos_row(&row));
    assert_eq!(cells(&row, false), ["Zoom QoS sample (experimental)", "Offline metrics",
        "Raw clock in inspector", "No UTC instant inferred"]);
    assert_eq!(cells(&row, true), ["app.zoom_qos_observation",
        "Zoom QoS sample (experimental)", "", ""]);
    assert_eq!(table_title(&row), "Zoom QoS sample (experimental)");
    assert_eq!(table_value(&row), "Offline metrics");
    let summary = projected_summary(&row).unwrap().join("\n");
    assert!(summary.contains("Raw timeStamp (unknown units): 1717654324777"));
    assert!(summary.contains("audio recv latency: 7 ms"));
    assert!(summary.contains("video send frame rate: 27 fps"));
    assert!(summary.contains("video send resolution: 640 × 360 px"));
    assert!(!summary.contains("UTC instant: 20"));
    for visible in [summary, redacted_record(&row)] {
        for private in ["PRIVATE", "987654321", "tp_stat_", "inputSourcePath"] {
            assert!(!visible.contains(private), "Zoom projection leaked {private}: {visible}");
        }
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
    let baseline = row.clone();
    row.details["attributes"]["meetingNumber"] = json!("PRIVATE-MEETING");
    assert_eq!(table_value(&row), "Unverified observation");
    assert!(!redacted_record(&row).contains("1717654324777"));
    assert!(!redacted_record(&row).contains("PRIVATE"));
    let mut forged = baseline.clone();
    forged.details["attributes"]["audio"]["recv"]["latencyMs"] = json!("PRIVATE-METRIC");
    assert_eq!(table_value(&forged), "Unverified observation");
    forged = baseline.clone();
    forged.details["attributes"]["video"]["send"]["fps"] = json!(241.0);
    assert_eq!(table_value(&forged), "Unverified observation");
    forged = baseline.clone();
    forged.provenance["parser"] = json!("PRIVATE-FORGED-PARSER");
    assert_eq!(table_value(&forged), "Unverified observation");
    forged = baseline;
    forged.timestamp = Some("2024-06-06T00:00:00Z".into());
    assert_eq!(table_value(&forged), "Unverified observation");
    assert!(!redacted_record(&forged).contains("2024-06-06"));
}

#[test]
fn legacy_drive_sync_log_shows_only_verified_structural_fields() {
    use serde_json::json;
    const ID: &str = "org.martyrdom.cloud.google-drive-sync-log";
    assert_eq!(columns("cloud.google_drive_sync_log_event"),
        schema("Evidence", "Level", "Code file", "Timestamp"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE-ID".into()),
        artifact_type: "cloud.google_drive_sync_log_event".into(),
        title: "PRIVATE-LOG-MESSAGE".into(), value: "PRIVATE-PASSWORD".into(),
        source: "Users/PRIVATE-USER/AppData/Local/Google/Drive/user_default/sync_log.log".into(),
        timestamp: Some("2018-03-01T12:48:14.224-08:00".into()),
        domain: Some("PRIVATE-DOMAIN".into()), parser_id: ID.into(),
        parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"parser":ID, "techniqueId":ID, "source":"PRIVATE-PATH",
            "inputSourcePath":"PRIVATE-PROFILE", "lineNumber":1, "secret":"PRIVATE-TOKEN"}),
        details: json!({"category":"cloud", "sensitivity":"sensitive", "attributes": {
            "level":"INFO", "code_filename":"sync_app.py", "code_line":361
        }, "unknown":"PRIVATE-RAW"}),
    };
    assert!(google_drive_sync_log_row(&row));
    assert_eq!(cells(&row, false), ["Legacy Google Drive log event", "INFO",
        "sync_app.py", "2018-03-01T12:48:14.224-08:00"]);
    assert_eq!(cells(&row, true), ["cloud.google_drive_sync_log_event",
        "Legacy Google Drive log event", "", "2018-03-01T12:48:14.224-08:00"]);
    assert_eq!(table_title(&row), "Legacy Google Drive log event");
    assert_eq!(table_value(&row), "INFO");
    let summary = projected_summary(&row).unwrap().join("\n");
    assert!(summary.contains("does not prove a completed sync"));
    assert!(summary.contains("sync_app.py:361"));
    for shown in [summary, redacted_record(&row)] {
        for forbidden in ["PRIVATE", "pid=", "MainThread", "username",
            "sync_log.log", "lineNumber", "secret"] {
            assert!(!shown.contains(forbidden), "projection leaked {forbidden}: {shown}");
        }
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
    // Importing an extra private field or false worker identity suppresses
    // *all* structural values, rather than selecting partial private text.
    row.details["attributes"]["message"] = json!("PRIVATE-LOG-BODY");
    assert_eq!(cells(&row, false), ["Legacy Google Drive log event", "", "", ""]);
    assert!(!redacted_record(&row).contains("PRIVATE"));
    row.details["attributes"].as_object_mut().unwrap().remove("message");
    row.details["attributes"]["code_filename"] = json!("../../PRIVATE-PATH.py");
    assert_eq!(cells(&row, false), ["Legacy Google Drive log event", "", "", ""]);
    row.details["attributes"]["code_filename"] = json!("sync_app.py");
    row.timestamp = Some("2018-03-01T12:48:14.224-08:00 PRIVATE-TOKEN".into());
    assert_eq!(cells(&row, false), ["Legacy Google Drive log event", "", "", ""]);
    row.timestamp = Some("2018-03-01T12:48:14.224-08:00".into());
    row.parser_id = "PRIVATE-FORGED-PARSER".into();
    assert_eq!(cells(&row, false), ["Legacy Google Drive log event", "", "", ""]);
}

#[test]
fn filezilla_saved_server_is_configuration_not_connection_and_hides_endpoint() {
    use serde_json::json;
    assert_eq!(columns("app.filezilla_server_config"),
        schema("Evidence", "Saved in", "Protocol", "Endpoint"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE-ID".into()),
        artifact_type: "app.filezilla_server_config".into(),
        title: "PRIVATE-TITLE".into(), value: "PRIVATE-PASSWORD".into(),
        source: "C:/Users/PRIVATE-USER/AppData/Roaming/FileZilla/sitemanager.xml".into(),
        timestamp: Some("PRIVATE-FORGED-TIME".into()), domain: Some("PRIVATE-DOMAIN".into()),
        parser_id: "PRIVATE-PARSER-ID".into(), parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"source":"PRIVATE-PROVENANCE", "secret":"PRIVATE-TOKEN"}),
        details: json!({"sensitivity":"sensitive", "attributes": {
            "application":"filezilla_client", "assessment":"successful_transfer_PRIVATE-LIE",
            "source_kind":"site_manager", "protocol":"sftp", "host":"private.example.test",
            "port":22, "username":"PRIVATE-USERNAME", "password":"PRIVATE-PASSWORD",
            "api_key":"PRIVATE-API-KEY", "unexpected":{"raw":"PRIVATE-RAW"}
        }, "unexpected":"PRIVATE-DETAILS"}),
    };
    assert!(filezilla_client_row(&row));
    assert_eq!(cells(&row, false), ["FileZilla saved server setting",
        "Site manager entry", "SFTP setting", "Endpoint hidden"]);
    assert_eq!(cells(&row, true), ["app.filezilla_server_config",
        "FileZilla saved server setting", "", ""]);
    assert_eq!(table_title(&row), "FileZilla saved server setting");
    assert_eq!(table_value(&row), "Site manager entry");
    let summary = projected_summary(&row).unwrap().join("\n");
    assert!(summary.contains("does not prove a connection"));
    for shown in [summary, redacted_record(&row)] {
        for forbidden in ["PRIVATE", "private.example.test", "port", "host", "api_key",
            "successful_transfer", "unexpected", "sitemanager.xml"] {
            assert!(!shown.contains(forbidden), "projection leaked {forbidden}: {shown}");
        }
    }
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
    row.details = json!({"attributes":{"source_kind":"PRIVATE-FAKE-SOURCE",
        "protocol":"sftp PRIVATE-CREDENTIAL", "host":"PRIVATE-FAKE-HOST"}});
    assert_eq!(cells(&row, false), ["FileZilla saved server setting",
        "Entry source not verified", "Protocol not verified", "Endpoint hidden"]);
    assert!(!redacted_record(&row).contains("PRIVATE"));
    row.details = json!({"attributes":{"source_kind":"recent_servers", "protocol":"ftpes"}});
    assert_eq!(cells(&row, false)[1..3], ["Recent server entry", "FTPES setting"]);
}

#[test]
fn keepass2_recent_vault_projection_hides_forged_paths_and_credentials() {
    use serde_json::json;
    assert_eq!(columns("security.keepass2_recent_vault"),
        schema("Reference", "Path", "Assessment", "Vault"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE-ID".into(),
        data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
        artifact_type: "security.keepass2_recent_vault".into(),
        title: "PRIVATE-USERNAME".into(), value: "PRIVATE-PASSWORD".into(),
        source: "C:/Users/PRIVATE-USERNAME/AppData/Roaming/KeePass/KeePass.config.xml".into(),
        timestamp: Some("PRIVATE-TIMESTAMP".into()), domain: Some("PRIVATE-DOMAIN".into()),
        parser_id: "PRIVATE-PARSER".into(), parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"source":"PRIVATE-PROVENANCE", "username":"PRIVATE-USERNAME"}),
        details: json!({"attributes": {
            "slot":"most_recently_used", "mru_index":1,
            "vault_path":"C:/Users/PRIVATE-USERNAME/Documents/PRIVATE-VAULT.kdbx",
            "vault_opened":true, "vault_existence_assessed":true,
            "username":"PRIVATE-USERNAME", "password":"PRIVATE-PASSWORD",
            "api_key":"PRIVATE-API-KEY", "unknown_fields":{"raw":"PRIVATE-TOKEN"}
        }, "unexpected":"PRIVATE-DETAILS"}),
    };
    assert_eq!(cells(&row, false), ["KeePass 2 recent vault reference", "Path hidden",
        "Historical reference only", "Not opened or checked"]);
    assert_eq!(cells(&row, true), ["security.keepass2_recent_vault",
        "KeePass 2 recent vault reference", "", ""]);
    assert_eq!(table_title(&row), "KeePass 2 recent vault reference");
    assert_eq!(table_value(&row), "Path hidden");
    let summary = projected_summary(&row).unwrap().join("\n");
    assert!(summary.contains("historical reference only"));
    assert!(summary.contains("not opened and its existence was not checked"));
    for forbidden in ["PRIVATE", "vault_path", "username", "password", "api_key",
        "unknown_fields", "unexpected", "true"] {
        assert!(!summary.contains(forbidden), "summary included {forbidden}");
        assert!(!redacted_record(&row).contains(forbidden), "raw record included {forbidden}");
    }
    row.details = json!({"attributes": {"vault_path":["PRIVATE-VAULT"],
        "unrecognized":"PRIVATE-CREDENTIAL", "mru_index":"PRIVATE-MRU"}});
    assert_eq!(cells(&row, false)[0], "KeePass 2 recent vault reference");
    assert!(!redacted_record(&row).contains("PRIVATE"));
    // The inspector's early projection and source-line suppression also apply
    // when a file link exists; no evidence path is placed in a hover label.
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(details(ui, &row, &mut RevealState::default()).is_none());
        assert!(!source_line(ui, &row, true));
    });
    output.textures_delta.clear();
}

#[test]
fn syncthing_folder_projection_never_displays_private_fields_or_raw_fallback() {
    use serde_json::json;
    assert_eq!(columns("cloud.syncthing_configured_folder"),
        schema("Evidence", "Folder mode", "Assessment", "Private fields"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
        data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
        artifact_type: "cloud.syncthing_configured_folder".into(),
        title: "PRIVATE-TITLE".into(), value: "PRIVATE-VALUE".into(),
        source: "C:/Users/PRIVATE-USERNAME/AppData/Local/Syncthing/config.xml".into(),
        timestamp: Some("PRIVATE-FORGED-TIME".into()), domain: Some("PRIVATE-DOMAIN".into()),
        parser_id: "PRIVATE-PARSER".into(), parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"source":"PRIVATE-PROVENANCE", "record_index":"PRIVATE-RECORD",
            "peer_id":"PRIVATE-PEER-ID"}),
        details: json!({"attributes": {
            "application":"PRIVATE-FORGED-APP",
            "assessment":"synced_and_exfiltrated_PRIVATE",
            "folder_id":"PRIVATE-FOLDER-ID", "label":"PRIVATE-LABEL",
            "folder_path":"C:/Users/PRIVATE-USERNAME/Documents",
            "folder_type":"sendonly", "api_key":"PRIVATE-API-KEY",
            "peer_ids":["PRIVATE-PEER-ID"], "unexpected":"PRIVATE-PARAMS"
        }, "unexpected":"PRIVATE-DETAILS"}),
    };
    assert_eq!(cells(&row, false), ["Syncthing folder declaration", "Send only",
        "Configuration only", "Private fields hidden"]);
    assert_eq!(cells(&row, true), ["cloud.syncthing_configured_folder",
        "Syncthing folder declaration", "", ""]);
    assert_eq!(table_title(&row), "Syncthing folder declaration");
    assert_eq!(table_value(&row), "Send only");
    let summary = projected_summary(&row).unwrap().join("\n");
    assert!(summary.contains("not proof of completed sync"));
    assert!(summary.contains("Folder mode: Send only"));
    let raw = redacted_record(&row);
    for forbidden in ["PRIVATE", "peer_ids", "api_key", "unexpected", "folder_path",
        "synced_and_exfiltrated"] {
        assert!(!summary.contains(forbidden), "summary included {forbidden}");
        assert!(!raw.contains(forbidden), "raw record included {forbidden}");
    }
    for (mode, expected) in [
        ("sendreceive", "Send & receive"), ("receiveonly", "Receive only"),
        ("receiveencrypted", "Receive encrypted"), ("sendonly", "Send only"),
        ("PRIVATE-FORGED-MODE", "Mode not specified"),
    ] {
        row.details["attributes"]["folder_type"] = json!(mode);
        assert_eq!(cells(&row, false)[1], expected);
        assert_eq!(table_value(&row), expected);
        assert!(!redacted_record(&row).contains("PRIVATE"));
    }
    row.details = json!({"attributes": {"folder_type": {"payload":"PRIVATE-PARAMS"},
        "folder_id":"PRIVATE-ID"}});
    assert_eq!(cells(&row, false)[1], "Mode not specified");
    assert!(!redacted_record(&row).contains("PRIVATE"));
}

#[test]
fn onedrive_odl_projection_is_code_location_and_timestamp_only() {
    use serde_json::json;
    assert_eq!(columns("cloud.onedrive_odl_record"),
        schema("Evidence", "Code file", "Code function", "Timestamp"));
    let mut row = ArtifactRecord {
        id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE-ID".into(),
        data_source_id: "PRIVATE-DATA-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE-ID".into()),
        artifact_type: "cloud.onedrive_odl_record".into(),
        title: "PRIVATE-TITLE".into(), value: "PRIVATE-RAW-PARAMETERS".into(),
        source: "Users/PRIVATE-USERNAME/AppData/Local/Microsoft/OneDrive/logs/Personal/a.odl".into(),
        timestamp: Some("2022-11-24T23:41:31.913Z".into()),
        domain: Some("PRIVATE-DOMAIN".into()), parser_id: "PRIVATE-PARSER-ID".into(),
        parser_version: "PRIVATE-VERSION".into(),
        provenance: json!({"source":"PRIVATE-PROVENANCE", "record_path":"PRIVATE-RECORD-PATH",
            "unexpected":"PRIVATE-PROVENANCE-PARAMS"}),
        details: json!({"attributes": {
            "code_filename":"Code.cpp", "code_function_name":"Code::Dispatch",
            "parameters":"PRIVATE-PARAMS", "raw_id":"PRIVATE-RAW-ID",
            "forged_field":"PRIVATE-FORGED-STRING"
        }, "unexpected":"PRIVATE-DETAILS"}),
    };
    assert_eq!(cells(&row, false), ["OneDrive log code event", "Code.cpp",
        "Code::Dispatch", "2022-11-24T23:41:31.913Z"]);
    assert_eq!(cells(&row, true), ["cloud.onedrive_odl_record", "OneDrive log code event",
        "", "2022-11-24T23:41:31.913Z"]);
    assert_eq!(table_title(&row), "OneDrive log code event");
    assert_eq!(table_value(&row), "Code.cpp");
    let summary = projected_summary(&row).unwrap().join("\n");
    assert!(summary.contains("does not prove a completed sync"));
    assert!(summary.contains("Code function: Code::Dispatch"));
    let raw = redacted_record(&row);
    for value in ["PRIVATE", "raw_id", "parameters", "forged_field", "unexpected"] {
        assert!(!raw.contains(value), "raw record included {value}");
        assert!(!summary.contains(value), "summary included {value}");
    }

    // A forged record must not turn a value, title, filename, signature or
    // provenance into a fallback display when structural metadata is invalid.
    row.details["attributes"]["code_filename"] = json!("PRIVATE-RAW-PARAMS.txt;token=1");
    row.details["attributes"]["code_function_name"] = json!("Code::Dispatch(PRIVATE-ID)");
    row.timestamp = Some("PRIVATE-TIMESTAMP".into());
    assert_eq!(cells(&row, false), ["OneDrive log code event", "", "", ""]);
    assert_eq!(cells(&row, true), ["cloud.onedrive_odl_record", "OneDrive log code event", "", ""]);
    assert_eq!(table_value(&row), "");
    assert!(!redacted_record(&row).contains("PRIVATE"));
    row.details = json!({"attributes": {"code_filename": ["PRIVATE-ARRAY"],
        "code_function_name": {"raw":"PRIVATE-OBJECT"}}});
    assert_eq!(cells(&row, false), ["OneDrive log code event", "", "", ""]);
    assert!(!redacted_record(&row).contains("PRIVATE"));
}

#[test]
fn dropbox_sync_row_uses_only_allowlisted_metadata() {
    assert_eq!(columns("cloud.dropbox_sync_root"), schema("Local sync folder", "Account type", "Assessment", "Source"));
    let row = ArtifactRecord {
        id: "id".into(), case_id: "case".into(), data_source_id: "source".into(),
        file_id: None, artifact_type: "cloud.dropbox_sync_root".into(),
        title: "Dropbox folder".into(), value: String::new(),
        source: "Dropbox/info.json".into(), timestamp: None, domain: None,
        parser_id: "test".into(), parser_version: "1".into(),
        provenance: Value::Null,
        details: serde_json::json!({"attributes": {
            "local_sync_path": "C:\\Users\\Examiner\\Dropbox",
            "account_type": "personal", "host_id": "12345",
            "token": "TEST_TOKEN_MUST_NOT_APPEAR"
        }}),
    };
    assert_eq!(cells(&row, false), ["C:\\Users\\Examiner\\Dropbox", "personal", "Reported path only", "Dropbox/info.json"]);
}

#[test]
fn dropbox_sync_event_displays_bounded_event_fields_and_time() {
    assert_eq!(columns("cloud.dropbox_sync_event"), schema("Local path", "Event", "Direction", "Time"));
    let row = ArtifactRecord {
        id: "id".into(), case_id: "case".into(), data_source_id: "source".into(),
        file_id: None, artifact_type: "cloud.dropbox_sync_event".into(),
        title: "Dropbox event".into(), value: String::new(),
        source: "Dropbox/instance1/sync_history.db".into(),
        timestamp: Some("2020-01-01T00:00:00Z".into()), domain: None,
        parser_id: "test".into(), parser_version: "1".into(),
        provenance: Value::Null,
        details: serde_json::json!({"attributes": {
            "local_path": "C:\\Users\\Example\\Dropbox\\file.txt",
            "event_type": "edit", "direction": "upload",
            "other_user": "TEST_SECRET_MUST_NOT_APPEAR"
        }}),
    };
    assert_eq!(cells(&row, false), ["C:\\Users\\Example\\Dropbox\\file.txt", "edit", "upload", "2020-01-01T00:00:00Z"]);
}

#[test]
fn signal_profile_row_never_displays_config_key_material() {
    assert_eq!(columns("app.signal_profile"), schema("Application", "Key fields", "Assessment", "Source"));
    let row = ArtifactRecord {
        id: "id".into(), case_id: "case".into(), data_source_id: "source".into(),
        file_id: None, artifact_type: "app.signal_profile".into(),
        title: "Signal profile".into(), value: String::new(),
        source: "Signal/config.json".into(), timestamp: None, domain: None,
        parser_id: "test".into(), parser_version: "1".into(),
        provenance: Value::Null,
        details: serde_json::json!({"attributes": {
            "database_key_field_presence": "encrypted_key_field_present",
            "key": "TEST_KEY_MUST_NOT_APPEAR"
        }}),
    };
    assert_eq!(cells(&row, false), ["Signal Desktop", "encrypted_key_field_present", "Presence only", "Signal/config.json"]);
}

#[test]
fn classic_teams_settings_display_is_allowlisted_and_never_implies_usage() {
    let row = ArtifactRecord {
        id: "teams-config".into(), case_id: "case".into(), data_source_id: "source".into(),
        file_id: None, artifact_type: "app.teams_desktop_config".into(),
        title: "PRIVATE-UPN".into(), value: "PRIVATE-CHAT".into(),
        source: "Users/test/AppData/Roaming/Microsoft/Teams/desktop-config.json".into(),
        timestamp: None, domain: None, parser_id: "test".into(), parser_version: "1".into(),
        provenance: serde_json::json!({"account": "PRIVATE-TOKEN"}),
        details: serde_json::json!({"attributes": {
            "application": "PRIVATE-UPN", "assessment": "logged_in_and_chatted",
            "current_web_language": "en-AU", "last_known_electron_version": "12.4.0",
            "preferences": {"open_as_hidden": false, "disable_gpu": true,
                "user_upn": "PRIVATE-UPN"},
            "user_upn": "PRIVATE-UPN", "access_token": "PRIVATE-TOKEN"
        }}),
    };
    assert_eq!(columns(&row.artifact_type)[1].0, "Assessment");
    assert_eq!(cells(&row, false), ["Classic Teams", "Settings on disk only", "en-AU", "12.4.0"]);
    assert_eq!(table_title(&row), "Classic Teams");
    assert_eq!(table_value(&row), "Settings on disk only");
    let summary = projected_summary(&row).unwrap().join("\n");
    assert!(summary.contains("does not prove execution"));
    assert!(summary.contains("Open as hidden: false"));
    assert!(summary.contains("Disable GPU: true"));
    let raw = redacted_record(&row);
    for private in ["PRIVATE-UPN", "PRIVATE-CHAT", "PRIVATE-TOKEN", "logged_in_and_chatted"] {
        assert!(!raw.contains(private));
        assert!(!summary.contains(private));
    }
    let mut invalid = row;
    invalid.details["attributes"]["current_web_language"] = serde_json::json!("PRIVATE-UPN@example.test");
    invalid.details["attributes"]["last_known_electron_version"] = serde_json::json!("PRIVATE-TOKEN");
    assert_eq!(cells(&invalid, false)[2..], ["", ""]);
    assert!(!redacted_record(&invalid).contains("PRIVATE-UPN@example.test"));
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
fn slack_workspace_row_is_metadata_not_raw_profile() {
    assert_eq!(columns("app.slack_workspace"), schema("Workspace", "Domain", "Team ID", "Source"));
    let row = ArtifactRecord {
        id: "id".into(), case_id: "case".into(), data_source_id: "source".into(),
        file_id: None, artifact_type: "app.slack_workspace".into(),
        title: "Workspace".into(), value: String::new(), source: "Slack/storage/root-state.json".into(),
        timestamp: None, domain: None, parser_id: "test".into(), parser_version: "1".into(),
        provenance: Value::Null,
        details: serde_json::json!({"attributes":{"name":"Example Workspace","domain":"example","id":"T12345678","token":"must-not-be-shown"}}),
    };
    assert_eq!(cells(&row, false), ["Example Workspace", "example", "T12345678", "Slack/storage/root-state.json"]);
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

fn copy_accessible_label(field_name: &str, copied: bool) -> String {
    format!("{} {field_name}", if copied { "Copied" } else { "Copy" })
}

fn copy_icon_button(ui: &mut egui::Ui, field_name: &str, copied: bool, enabled: bool) -> bool {
    let label = copy_accessible_label(field_name, copied);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24., 20.), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label.clone()));
    let visuals = ui.style().interact_selectable(&response, copied);
    if copied || response.hovered() || response.has_focus() {
        ui.painter().rect(
            rect,
            4.,
            visuals.weak_bg_fill,
            visuals.bg_stroke,
            egui::StrokeKind::Inside,
        );
    }
    let color = if !enabled {
        ui.visuals().weak_text_color()
    } else if copied {
        egui::Color32::from_rgb(114, 189, 145)
    } else {
        visuals.text_color()
    };
    let center = rect.center();
    if copied {
        let stroke = egui::Stroke::new(1.6, color);
        ui.painter().line_segment(
            [center + egui::vec2(-4.5, 0.5), center + egui::vec2(-1.2, 3.8)],
            stroke,
        );
        ui.painter().line_segment(
            [center + egui::vec2(-1.2, 3.8), center + egui::vec2(5.2, -3.8)],
            stroke,
        );
    } else {
        let stroke = egui::Stroke::new(1.3, color);
        let back = egui::Rect::from_min_size(center + egui::vec2(-5.0, -5.8), egui::vec2(7.5, 9.2));
        let front = egui::Rect::from_min_size(center + egui::vec2(-2.2, -3.0), egui::vec2(7.5, 9.2));
        ui.painter().rect_stroke(back, 1.5, stroke, egui::StrokeKind::Middle);
        ui.painter().rect_filled(front, 1.5, ui.visuals().panel_fill);
        ui.painter().rect_stroke(front, 1.5, stroke, egui::StrokeKind::Middle);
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
                *request = reveal_state.request(row, pointer.clone());
            }
            let copied = reveal_state.recently_copied(&pointer, ui.ctx());
            if copy_icon_button(ui, name, copied, !reveal_state.pending()) {
                if let Some(revealed_val) = &revealed {
                    ui.ctx().copy_text(secret_copy_text(revealed_val));
                    reveal_state.mark_copied(pointer);
                } else if request.is_none() {
                    *request = reveal_state.request_copy(row, pointer);
                }
            }
        }
        // Sensitive plaintext is deliberately non-selectable; copying uses the
        // dedicated copy icon button beside the eye affordance.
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
    if opencode_log_row(row) {
        let mut lines = vec![
            "Experimental OpenCode application-log header only; not a chat transcript, prompt, tool history or proof of completed activity.".to_owned(),
            "Log body, run ID, arbitrary annotations and profile path hidden; native Windows runtime not validated.".to_owned(),
        ];
        if let Some(fields) = opencode_log_fields(row) {
            lines.push(format!("UTC log timestamp: {}", fields.timestamp));
            lines.push(format!("Severity: {}", fields.level));
            lines.push(format!("Log line (1-based): {}", fields.line_number));
        } else {
            lines.push("Unverified log header; timestamp, severity and line hidden.".to_owned());
        }
        return Some(lines);
    }
    if zoom_qos_row(row) {
        let mut lines = vec![
            "Experimental Zoom Autosave QoS observation from an offline log; no complete app-authored fixture or native Windows runtime validation.".to_owned(),
            "Meeting number, source path and unknown fields hidden. Sampling does not prove a complete meeting, attendance or network outcome.".to_owned(),
            "Zoom has not documented timeStamp units or timezone; no UTC instant is inferred.".to_owned(),
        ];
        if let Some(projection) = zoom_qos_projection(row) {
            lines.push(format!("Raw timeStamp (unknown units): {}", projection.raw_time_stamp));
            lines.extend(projection.measurements);
        } else {
            lines.push("Unverified observation; raw time and metrics hidden.".to_owned());
        }
        return Some(lines);
    }
    if cline_task_history_row(row) {
        let mut lines = vec![
            "Offline Cline task-history message structure only; not a complete conversation or proof of Windows runtime activity.".to_owned(),
            "Message text, tool names, tool IDs, results, source path and raw metadata hidden. No timestamp inferred.".to_owned(),
        ];
        if let Some(fields) = cline_structure(row) {
            lines.push(format!("Message ordinal (1-based): {}", fields.ordinal));
            lines.push(format!("Role: {}", fields.role));
            for (name, count) in ["Text blocks", "Tool-use blocks", "Tool-result blocks", "Other blocks"]
                .into_iter().zip(fields.counts) {
                lines.push(format!("{name}: {count}"));
            }
        } else {
            lines.push("Unverified structural metadata; role, ordinal and counts hidden.".to_owned());
        }
        return Some(lines);
    }
    if let Some([_, event, clock, _]) = mirc_log_cells(row) {
        let mut lines = vec![
            "Historical mIRC session-header marker from an offline user log; this is not a complete chat transcript or proof of a live connection.".to_owned(),
            "Device-local wall clock has no known timezone; no UTC instant is inferred. Identity, messages and profile path hidden.".to_owned(),
            format!("Event: {event}"),
        ];
        if !clock.is_empty() { lines.push(format!("Un-zoned local clock: {clock}")); }
        return Some(lines);
    }
    if megasync_log_row(row) {
        let mut lines = vec![
            "MEGAsync structural log-level marker only; not proof of completed sync, transfer, sign-in or file activity.".to_owned(),
            "UTC device clock has no year; no timeline instant is inferred. Log body, thread, source and private fields hidden.".to_owned(),
        ];
        if let Some((level, clock)) = megasync_log_fields(row) {
            lines.push(format!("Level: {level}"));
            lines.push(format!("Yearless UTC clock: {clock}"));
        } else {
            lines.push("Unverified log metadata; clock and level hidden.".to_owned());
        }
        return Some(lines);
    }
    if google_drive_sync_log_row(row) {
        let mut lines = vec![
            "Legacy Google Drive Backup and Sync structural log event; this does not prove a completed sync, transfer or sign-in.".to_owned(),
            "Log message, continuation, PID, thread, profile and source path hidden.".to_owned(),
        ];
        if let Some(fields) = google_drive_log_fields(row) {
            lines.push(format!("Offset-aware timestamp: {}", fields.timestamp));
            lines.push(format!("Level: {}", fields.level));
            lines.push(format!("Code location: {}:{}", fields.filename, fields.code_line));
        } else {
            lines.push("Unverified structural metadata; event fields hidden.".to_owned());
        }
        return Some(lines);
    }
    if let Some([_, kind, protocol, _]) = filezilla_cells(row) {
        return Some(vec![
            "FileZilla saved server setting found offline; this does not prove a connection, sign-in, transfer or server availability.".to_owned(),
            format!("Saved in: {kind}"),
            format!("Protocol: {protocol}"),
            "Endpoint, profile path, usernames, credentials and unknown fields hidden in this view.".to_owned(),
        ]);
    }
    if skype_classic_row(row) {
        let mut lines = vec![
            "Legacy Skype message in an offline main.db snapshot; WAL, deleted rows and full conversation history were not assessed.".to_owned(),
        ];
        if let Some(fields) = skype_fields(row) {
            lines.push(format!("Message ID: {}", fields.id));
            lines.push(format!("UTC timestamp: {}", fields.timestamp));
            if !fields.author.is_empty() { lines.push(format!("Author: {}", fields.author)); }
            if !fields.conversation.is_empty() { lines.push(format!("Conversation: {}", fields.conversation)); }
            if !fields.body.is_empty() {
                lines.push(format!("Message body (private evidence): {}", fields.body));
            } else {
                lines.push("Message body unavailable or omitted from this snapshot.".to_owned());
            }
        } else {
            lines.push("Unverified message metadata; private fields hidden.".to_owned());
        }
        return Some(lines);
    }
    if let Some([event, clock, _, _]) = telegram_cells(row) {
        let mut lines = vec![
            format!("{event}; lifecycle log marker only, not proof of a complete chat, login or session."),
            "Device-local clock has no known timezone; no UTC instant is inferred.".to_owned(),
        ];
        if !clock.is_empty() {
            lines.push(format!("Un-zoned device local clock: {clock}"));
        }
        return Some(lines);
    }
    if keepass2_cells(row).is_some() {
        return Some(vec![
            "KeePass 2 recent vault reference in user-local configuration; historical reference only.".to_owned(),
            "The referenced vault was not opened and its existence was not checked. No credentials were read.".to_owned(),
            "Vault path hidden by default.".to_owned(),
        ]);
    }
    if let Some([_, mode, _, _]) = syncthing_cells(row) {
        return Some(vec![
            "Syncthing folder declared in config.xml. Configuration only; not proof of completed sync, sharing, transfer or exfiltration.".to_owned(),
            format!("Folder mode: {mode}"),
            "Folder ID, label and path hidden by default.".to_owned(),
        ]);
    }
    if let Some([_, filename, function, time]) = onedrive_cells(row) {
        let mut lines = vec![
            "OneDrive ODL code event; this log record does not prove a completed sync.".to_owned(),
        ];
        if !time.is_empty() { lines.push(format!("Timestamp: {time}")); }
        if !filename.is_empty() { lines.push(format!("Code file: {filename}")); }
        if !function.is_empty() { lines.push(format!("Code function: {function}")); }
        return Some(lines);
    }
    if let Some([_, _, language, electron]) = teams_setting_cells(row) {
        let mut lines = vec![
            "Classic Teams desktop settings found on disk; this does not prove execution, sign-in, meetings, or chat activity.".to_owned(),
        ];
        if !language.is_empty() { lines.push(format!("Web language: {language}")); }
        if !electron.is_empty() { lines.push(format!("Last known Electron runtime: {electron}")); }
        let prefs = &row.details["attributes"]["preferences"];
        for (field, label) in [
            ("open_as_hidden", "Open as hidden"),
            ("running_on_close", "Running on close"),
            ("disable_gpu", "Disable GPU"),
            ("register_as_im_provider", "Register as IM provider"),
            ("enable_media_logging_preference_key", "Media logging preference"),
        ] {
            if let Some(value) = prefs[field].as_bool() {
                lines.push(format!("{label}: {value}"));
            }
        }
        return Some(lines);
    }
    memory::summary(row).or_else(|| windows::summary(row))
}

fn raw_record(row: &ArtifactRecord) -> String {
    if let Some(lines) = projected_summary(row) {
        return format!("{}\n{}", row.artifact_type, lines.join("\n"));
    }
    let context = SensitiveContext::new(row);
    let title = if matches!(row.artifact_type.as_str(),
        "security.keepassxc_recent_vault" | "security.keepassxc_settings")
        || candidate_is_sensitive(row, &row.title)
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
    // These sensitive records omit Windows user paths, vault paths and folder
    // paths; do not put them in hover text even when a file link exists.
    if matches!(row.artifact_type.as_str(),
        "cloud.onedrive_odl_record" | "cloud.syncthing_configured_folder"
            | "security.keepass2_recent_vault" | "chat.telegram_log_lifecycle"
            | "app.filezilla_server_config" | "cloud.google_drive_sync_log_event"
            | "cloud.megasync_log_level" | "chat.mirc_log_session"
            | "chat.cline_message_structure" | "app.zoom_qos_observation"
            | "chat.opencode_log_event")
        || skype_classic_row(row) {
        return false;
    }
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
                    .on_hover_text("Open source file in Source explorer")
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

fn login_password_section(
    ui: &mut egui::Ui,
    row: &ArtifactRecord,
    context: SensitiveContext<'_>,
    reveal_state: &mut RevealState,
    request: &mut Option<RevealRequest>,
) {
    let attrs = &row.details["attributes"];
    let secret_key = ["password", "decrypted_password", "password_value", "value"]
        .into_iter()
        .find(|key| {
            let val = &attrs[*key];
            !val.is_null()
                && val.as_str().is_none_or(|s| !s.is_empty())
                && (*key != "value" || context.declares_secret(&["attributes"], key))
        });

    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if let Some(key) = secret_key {
                let path = ["attributes", key];
                let pointer = encode_pointer(&path);
                let revealed = reveal_state.revealed_value(&pointer).cloned();
                let display = revealed
                    .as_ref()
                    .map(display_value)
                    .unwrap_or_else(|| MASKED_VALUE.into());
                ui.horizontal_wrapped(|ui| {
                    ui.strong("Stored password:");
                    if eye_button(ui, "password", revealed.is_some(), !reveal_state.pending())
                        && request.is_none()
                    {
                        *request = reveal_state.request(row, pointer.clone());
                    }
                    let copied = reveal_state.recently_copied(&pointer, ui.ctx());
                    if copy_icon_button(ui, "password", copied, !reveal_state.pending()) {
                        if let Some(revealed_val) = &revealed {
                            ui.ctx().copy_text(secret_copy_text(revealed_val));
                            reveal_state.mark_copied(pointer);
                        } else if request.is_none() {
                            *request = reveal_state.request_copy(row, pointer);
                        }
                    }
                    ui.add(egui::Label::new(display).wrap().selectable(false));
                });
            } else {
                let present = attrs["password_value_present"].as_bool().unwrap_or(false)
                    || attrs["encrypted_password_present"].as_bool().unwrap_or(false)
                    || attrs["password_value_bytes"].as_u64().is_some_and(|n| n > 0)
                    || attrs["encrypted_password_length"]
                        .as_u64()
                        .is_some_and(|n| n > 0);
                let bytes = attrs["password_value_bytes"]
                    .as_u64()
                    .or_else(|| attrs["encrypted_password_length"].as_u64());
                let state = attrs["decryption_state"].as_str();
                ui.horizontal_wrapped(|ui| {
                    ui.strong("Stored password:");
                    if present {
                        let summary = match (bytes, state) {
                            (Some(n), Some(st)) => {
                                format!("Encrypted in browser store ({n} bytes, {st})")
                            }
                            (Some(n), None) => format!("Encrypted in browser store ({n} bytes)"),
                            (None, Some(st)) => format!("Encrypted in browser store ({st})"),
                            (None, None) => "Encrypted in browser store".into(),
                        };
                        ui.label(summary);
                    } else {
                        ui.weak("Not stored");
                    }
                });
                if present {
                    ui.weak(
                        "Re-run analysis with browser decryption credentials (Windows DPAPI password/key or Firefox primary password) to decrypt and view, or open the source database in Preview.",
                    );
                }
            }
        });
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
    let title_hidden = row.title == REDACTED_VALUE
        || sensitive_artifact(row) && row.artifact_type.starts_with("security.keepassxc_")
        || candidate_is_sensitive(row, &row.title);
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
                    _ => "Sensitive fields are hidden. Use the eye to reveal or copy icon to copy a value.",
                });
            }
        });
    }
    if let Some(error) = reveal_state.error.as_deref() {
        ui.colored_label(ui.visuals().error_fg_color, error);
    }

    let mut request = None;
    if row.artifact_type == "web.login" {
        login_password_section(ui, row, context, reveal_state, &mut request);
    }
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
    fn keepassxc_recent_vault_path_is_hidden_in_table_and_raw_record() {
        let mut row = artifact("security.keepassxc_recent_vault", "vault at /private/ALPHA.kdbx",
            json!({"vault_path":"/private/ALPHA.kdbx", "slot":"last_active_database",
                "vault_existence_assessed":false,"vault_opened":false,
                "unexpected_material":"UNEXPECTED-SECRET"}));
        row.title = "Vault at /private/ALPHA.kdbx".into();
        assert_eq!(table_title(&row), "Last-active KeePassXC vault");
        assert_eq!(table_value(&row), "Path hidden by default");
        let displayed = cells(&row, false).join("\n");
        assert!(!displayed.contains("ALPHA"));
        let raw = redacted_record(&row);
        assert!(!raw.contains("ALPHA"));
        assert!(!raw.contains("UNEXPECTED-SECRET"));
        assert!(raw.contains("last_active_database"));
        assert!(raw.contains("vault_existence_assessed"));
        assert!(sensitive_field(SensitiveContext::new(&row), &["attributes".into()], "vault_path"));
        assert_eq!(columns(&row.artifact_type)[0].0, "Recent vault");
    }

    #[test]
    fn keepassxc_settings_show_only_allowlisted_non_secret_configuration() {
        let row = artifact("security.keepassxc_settings", "SECRET-TITLE",
            json!({"remember_last_databases":true,
                "open_previous_databases_on_startup":false,
                "number_of_remembered_last_databases":3,
                "custom_keyfile_path":"/private/KEYFILE"}));
        let raw = redacted_record(&row);
        assert!(raw.contains("remember_last_databases"));
        assert!(raw.contains("true"));
        assert!(raw.contains("number_of_remembered_last_databases"));
        assert!(!raw.contains("SECRET-TITLE"));
        assert!(!raw.contains("KEYFILE"));
        assert_eq!(table_title(&row), "KeePassXC recent-vault settings");
        assert_eq!(table_value(&row), "Configuration only");
        let mut malformed = row.clone();
        malformed.details["attributes"]["remember_last_databases"] = json!("SECRET-AS-BOOLEAN");
        malformed.details["attributes"]["number_of_remembered_last_databases"] = json!("SECRET-AS-COUNT");
        let raw = redacted_record(&malformed);
        assert!(!raw.contains("SECRET-AS-BOOLEAN"));
        assert!(!raw.contains("SECRET-AS-COUNT"));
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

    #[test]
    fn batch7_enterprise_ir_display_schemas_and_cells() {
        let defender = artifact(
            "windows.defender_quarantine",
            "entry · C:\\Users\\alice\\Downloads\\payload.exe · metadata only",
            json!({
                "record_kind": "entry",
                "threat_name": "Trojan:Win32/TestSample!ml",
                "original_paths": ["C:\\Users\\alice\\Downloads\\payload.exe"],
                "materialized": false
            }),
        );
        assert_eq!(
            columns("windows.defender_quarantine").map(|(h, _)| h),
            ["Threat", "Kind", "Path / Hash", "Materialized"]
        );
        assert_eq!(
            cells(&defender, false),
            [
                "Trojan:Win32/TestSample!ml",
                "entry",
                "C:\\Users\\alice\\Downloads\\payload.exe",
                "metadata only",
            ]
        );

        let wer = artifact(
            "windows.wer_report",
            "APPCRASH · ntdll.dll · c0000005",
            json!({
                "app_name": "suspicious.exe",
                "event_type": "APPCRASH",
                "fault_module": "ntdll.dll",
                "exception_code": "c0000005"
            }),
        );
        assert_eq!(
            columns("windows.wer_report").map(|(h, _)| h),
            ["App", "Event", "Fault Module", "Exception"]
        );
        assert_eq!(
            cells(&wer, false),
            ["suspicious.exe", "APPCRASH", "ntdll.dll", "c0000005"]
        );

        let cryptnet = artifact(
            "windows.cryptnet_cache",
            "http://198.51.100.10/stage.exe · suspicious · content:PE",
            json!({
                "url_host": "198.51.100.10",
                "url": "http://198.51.100.10/stage.exe",
                "is_suspicious_payload_url": true,
                "content_supplied": true,
                "content_type_hint": "PE"
            }),
        );
        assert_eq!(
            columns("windows.cryptnet_cache").map(|(h, _)| h),
            ["Host", "URL", "Suspicious", "Content"]
        );
        assert_eq!(
            cells(&cryptnet, false),
            [
                "198.51.100.10",
                "http://198.51.100.10/stage.exe",
                "yes",
                "PE",
            ]
        );

        let autocomplete = artifact(
            "email.autocomplete_entry",
            "bob@corp.test · SMTP · weight 42",
            json!({
                "display_name": "Bob Analyst",
                "smtp_address": "bob@corp.test",
                "address_type": "SMTP",
                "weight": 42
            }),
        );
        assert_eq!(
            columns("email.autocomplete_entry").map(|(h, _)| h),
            ["Display Name", "Email", "Type", "Weight"]
        );
        assert_eq!(
            cells(&autocomplete, false),
            ["Bob Analyst", "bob@corp.test", "SMTP", "medium"]
        );
    }

    #[test]
    fn batch8_table_schemas_cells_and_masking() {
        let db_conn = artifact(
            "db.saved_connection",
            "DBeaver · postgresql · pg.corp.test:5432 · recovered",
            json!({
                "client": "DBeaver",
                "name": "Prod Warehouse",
                "provider": "postgresql",
                "host": "pg.corp.test",
                "port": 5432,
                "user": "analyst",
                "has_saved_password": true,
                "decryption_state": "recovered",
                "password": "[REDACTED]",
                "ssh_password": "[REDACTED]",
                "secret_fields": ["password", "ssh_password"]
            }),
        );
        assert_eq!(
            columns("db.saved_connection").map(|(h, _)| h),
            ["Connection", "Client", "Host", "State"]
        );
        assert_eq!(
            cells(&db_conn, false),
            ["Prod Warehouse", "DBeaver", "pg.corp.test", "recovered"]
        );
        let db_ctx = SensitiveContext::new(&db_conn);
        assert!(sensitive_field(db_ctx, &["attributes"], "password"));
        assert!(sensitive_field(db_ctx, &["attributes"], "ssh_password"));
        assert!(!sensitive_field(
            db_ctx,
            &["attributes"],
            "has_saved_password",
        ));

        let priv_key = artifact(
            "crypto.private_key",
            "openssh-key-v1 · ssh-ed25519 · SHA256:abc123 · verified",
            json!({
                "key_format": "openssh-key-v1",
                "key_type": "ssh-ed25519",
                "comment": "alice@host",
                "fingerprint_sha256": "SHA256:abc123",
                "passphrase_status": "verified"
            }),
        );
        assert_eq!(
            columns("crypto.private_key").map(|(h, _)| h),
            ["Key", "Format", "Fingerprint", "Passphrase"]
        );
        assert_eq!(
            cells(&priv_key, false),
            ["alice@host", "openssh-key-v1", "SHA256:abc123", "verified"]
        );

        let vol_hdr = artifact(
            "crypto.volume_header",
            "luks2 · aes-xts-plain64 · verified",
            json!({
                "volume_format": "luks2",
                "label": "BACKUP_VOL",
                "cipher": "aes-xts-plain64",
                "passphrase_status": "verified"
            }),
        );
        assert_eq!(
            columns("crypto.volume_header").map(|(h, _)| h),
            ["Volume", "Format", "Cipher", "Passphrase"]
        );
        assert_eq!(
            cells(&vol_hdr, false),
            ["BACKUP_VOL", "luks2", "aes-xts-plain64", "verified"]
        );

        let locked_note = artifact(
            "apple.note",
            "Notes/Private · iCloud · locked · decrypted",
            json!({
                "title": "Vault Recovery Notes",
                "folder_path": "Notes/Private",
                "account": "iCloud",
                "is_locked": true,
                "decryption_state": "decrypted",
                "password_hint": "[REDACTED]",
                "body_text": "[REDACTED]",
                "secret_fields": ["body_text"]
            }),
        );
        assert_eq!(
            columns("apple.note").map(|(h, _)| h),
            ["Title", "Folder", "Account", "State"]
        );
        assert_eq!(
            cells(&locked_note, false),
            ["Vault Recovery Notes", "Notes/Private", "iCloud", "decrypted"]
        );
        let note_ctx = SensitiveContext::new(&locked_note);
        assert!(sensitive_field(note_ctx, &["attributes"], "body_text"));
        assert!(sensitive_field(note_ctx, &["attributes"], "password_hint"));

        let unlocked_note = artifact(
            "apple.note",
            "Notes · iCloud · plaintext",
            json!({
                "title": "Meeting Notes",
                "folder": "Notes",
                "account": "iCloud",
                "is_locked": false,
                "decryption_state": "plaintext",
                "body_text": "Public meeting agenda",
                "secret_fields": []
            }),
        );
        let unlocked_ctx = SensitiveContext::new(&unlocked_note);
        assert!(!sensitive_field(unlocked_ctx, &["attributes"], "body_text"));
    }

    #[test]
    fn batch9_artifact_columns_cells_and_secret_classification() {
        let ai_msg = artifact(
            "ai.message",
            "Cursor · user · claude-3.7-sonnet",
            json!({
                "app": "Cursor",
                "conversation_id": "conv-1",
                "conversation_title": "Refactor auth",
                "role": "user",
                "model": "claude-3.7-sonnet"
            }),
        );
        assert_eq!(
            columns("ai.message").map(|(h, _)| h),
            ["Conversation", "App", "Role", "Model"]
        );
        assert_eq!(
            cells(&ai_msg, false),
            ["Refactor auth", "Cursor", "user", "claude-3.7-sonnet"]
        );

        let mcp_cfg = artifact(
            "ai.mcp_config",
            "Claude Desktop · stdio · npx · secret env",
            json!({
                "app": "Claude Desktop",
                "server_name": "github",
                "transport": "stdio",
                "has_secret_env": true,
                "secret_env_redacted": false,
                "secret_env": "[REDACTED]",
                "secret_fields": ["secret_env"]
            }),
        );
        assert_eq!(
            columns("ai.mcp_config").map(|(h, _)| h),
            ["Server", "App", "Transport", "Secret Env"]
        );
        assert_eq!(
            cells(&mcp_cfg, false),
            ["github", "Claude Desktop", "stdio", "captured"]
        );
        let mcp_ctx = SensitiveContext::new(&mcp_cfg);
        assert!(sensitive_field(mcp_ctx, &["attributes"], "secret_env"));
        assert!(!sensitive_field(mcp_ctx, &["attributes"], "has_secret_env"));
        assert!(!sensitive_field(mcp_ctx, &["attributes"], "secret_env_redacted"));

        let mcp_ev = artifact(
            "ai.mcp_event",
            "github · info · tool_call",
            json!({
                "server_name": "github",
                "event_type": "tool_call",
                "tool_name": "create_issue",
                "level": "info"
            }),
        );
        assert_eq!(
            columns("ai.mcp_event").map(|(h, _)| h),
            ["Event", "Server", "Tool / Method", "Level"]
        );
        assert_eq!(
            cells(&mcp_ev, false),
            ["tool_call", "github", "create_issue", "info"]
        );

        let ide_proj = artifact(
            "dev.ide_project",
            "IntelliJ IDEA · /work/app",
            json!({
                "ide_family": "IntelliJ IDEA",
                "display_path": "/work/app",
                "build": "IU-243.1234",
                "activation_timestamp": "2026-01-15T10:00:00Z"
            }),
        );
        assert_eq!(
            columns("dev.ide_project").map(|(h, _)| h),
            ["Project", "IDE", "Build", "Opened"]
        );
        assert_eq!(
            cells(&ide_proj, false),
            ["/work/app", "IntelliJ IDEA", "IU-243.1234", "2026-01-15T10:00:00Z"]
        );

        let lh_ev = artifact(
            "dev.local_history_event",
            "PyCharm · content_change · main.py",
            json!({
                "ide_family": "PyCharm",
                "action_name": "Typing",
                "change_type": "content_change",
                "path": "/work/app/main.py"
            }),
        );
        assert_eq!(
            columns("dev.local_history_event").map(|(h, _)| h),
            ["Action", "Change", "Path", "IDE"]
        );
        assert_eq!(
            cells(&lh_ev, false),
            ["Typing", "content_change", "/work/app/main.py", "PyCharm"]
        );

        let api_req = artifact(
            "dev.api_request",
            "Postman · POST · api.example.test",
            json!({
                "client": "Postman",
                "name": "Create Token",
                "method": "POST",
                "url_host": "api.example.test",
                "has_credentials": true
            }),
        );
        assert_eq!(
            columns("dev.api_request").map(|(h, _)| h),
            ["Request", "Client", "Method", "Host / URL"]
        );
        assert_eq!(
            cells(&api_req, false),
            ["Create Token", "Postman", "POST", "api.example.test"]
        );
        let req_ctx = SensitiveContext::new(&api_req);
        assert!(!sensitive_field(req_ctx, &["attributes"], "has_credentials"));

        let api_cred = artifact(
            "app.credential",
            "Postman · bearer token",
            json!({
                "secret_fields": ["secret"],
                "client": "Postman",
                "storage_format": "postman_backup",
                "credential_kind": "bearer_token",
                "target_host": "api.example.test",
                "key_name": "Authorization",
                "secret": "[REDACTED]"
            }),
        );
        let cred_ctx = SensitiveContext::new(&api_cred);
        assert!(sensitive_field(cred_ctx, &["attributes"], "secret"));
        assert!(!sensitive_field(cred_ctx, &["attributes"], "client"));
        assert!(!sensitive_field(cred_ctx, &["attributes"], "storage_format"));
        assert!(!sensitive_field(cred_ctx, &["attributes"], "target_host"));
        assert!(!sensitive_field(cred_ctx, &["attributes"], "key_name"));

        let note = artifact(
            "office.note_entry",
            "Joplin · Work",
            json!({
                "app": "Joplin",
                "title": "Incident Timeline",
                "folder_or_notebook": "Work",
                "is_deleted": false,
                "is_encrypted": false,
                "is_historical_revision": true
            }),
        );
        assert_eq!(
            columns("office.note_entry").map(|(h, _)| h),
            ["Title", "App", "Notebook / Folder", "Status"]
        );
        assert_eq!(
            cells(&note, false),
            ["Incident Timeline", "Joplin", "Work", "revision"]
        );

        let ws_cfg = artifact(
            "office.workspace_config",
            "Obsidian · workspace.json",
            json!({
                "app": "Obsidian",
                "config_file": "workspace.json",
                "vault_path": "/Users/alice/Notes",
                "installed_plugins": ["dataview", "templater"]
            }),
        );
        assert_eq!(
            columns("office.workspace_config").map(|(h, _)| h),
            ["Application", "Config File", "Vault / Workspace", "Plugins"]
        );
        assert_eq!(
            cells(&ws_cfg, false),
            ["Obsidian", "workspace.json", "/Users/alice/Notes", "multiple plugins"]
        );

        let vpn_cfg = artifact(
            "network.vpn_config",
            "mullvad · mullvad-se-sto",
            json!({
                "vpn_client": "mullvad",
                "tunnel_name": "mullvad-se-sto",
                "endpoints": ["se-sto-wg-001.relays.mullvad.net"],
                "has_private_key": true,
                "has_account_token": true
            }),
        );
        assert_eq!(
            cells(&vpn_cfg, false),
            [
                "mullvad-se-sto",
                "mullvad",
                "se-sto-wg-001.relays.mullvad.net",
                "Profile/Cookies"
            ]
        );
        let vpn_ctx = SensitiveContext::new(&vpn_cfg);
        assert!(!sensitive_field(vpn_ctx, &["attributes"], "has_private_key"));
        assert!(!sensitive_field(vpn_ctx, &["attributes"], "has_account_token"));

        let vpn_ev = artifact(
            "network.vpn_event",
            "connected · openvpn",
            json!({
                "vpn_client": "openvpn",
                "event_type": "connected",
                "remote_ip": "198.51.100.7",
                "protocol": "udp"
            }),
        );
        assert_eq!(
            columns("network.vpn_event").map(|(h, _)| h),
            ["Event", "VPN client", "Remote", "Protocol"]
        );
        assert_eq!(
            cells(&vpn_ev, false),
            ["connected", "openvpn", "198.51.100.7", "udp"]
        );
    }

    #[test]
    fn batch10_columns_cells_and_metadata_allowlists() {
        let ul = artifact(
            "macos.unified_log",
            "com.apple.securityd",
            json!({
                "subsystem": "com.apple.securityd",
                "log_level": "default",
                "category": "auth",
                "message": "Auth succeeded",
                "has_private_data": true
            }),
        );
        assert_eq!(
            columns("macos.unified_log").map(|(h, _)| h),
            ["Process / Subsystem", "Level", "Category", "Message"]
        );
        assert_eq!(
            cells(&ul, false),
            ["com.apple.securityd", "default", "auth", "Auth succeeded"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&ul),
            &["attributes"],
            "has_private_data"
        ));

        let sp = artifact(
            "macos.spotlight_entry",
            "payload.dmg",
            json!({
                "file_name": "payload.dmg",
                "reconstructed_path": "/Users/alice/Downloads/payload.dmg",
                "content_type": "com.apple.disk-image-udif",
                "is_deleted_or_orphan": true
            }),
        );
        assert_eq!(
            columns("macos.spotlight_entry").map(|(h, _)| h),
            ["File", "Path", "Content Type", "State"]
        );
        assert_eq!(
            cells(&sp, false),
            [
                "payload.dmg",
                "/Users/alice/Downloads/payload.dmg",
                "com.apple.disk-image-udif",
                "deleted/orphan"
            ]
        );

        let audit = artifact(
            "linux.audit_event",
            "execve",
            json!({
                "primary_type": "SYSCALL",
                "syscall": "execve",
                "comm": "curl",
                "command_line": "curl https://example.test/p.sh",
                "audit_key": "net_exec",
                "success": true
            }),
        );
        assert_eq!(
            columns("linux.audit_event").map(|(h, _)| h),
            ["Event / Syscall", "Process", "Command / Target", "Result"]
        );
        assert_eq!(
            cells(&audit, false),
            ["execve", "curl", "curl https://example.test/p.sh", "success"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&audit),
            &["attributes"],
            "audit_key"
        ));

        let shell = artifact(
            "linux.shell_history",
            "export TOKEN=x",
            json!({
                "shell_type": "bash",
                "username": "alice",
                "command": "export TOKEN=x",
                "has_potential_secret": true
            }),
        );
        assert_eq!(
            columns("linux.shell_history").map(|(h, _)| h),
            ["Command", "Shell", "User", "Flags"]
        );
        assert_eq!(
            cells(&shell, false),
            ["export TOKEN=x", "bash", "alice", "potential secret"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&shell),
            &["attributes"],
            "has_potential_secret"
        ));

        let ssh = artifact(
            "linux.ssh_trust",
            "bastion.example.test",
            json!({
                "record_kind": "authorized_key",
                "host_patterns": ["bastion.example.test"],
                "key_type": "ssh-ed25519",
                "key_fingerprint_sha256": "SHA256:fp1234",
                "key_options": ["no-agent-forwarding"]
            }),
        );
        assert_eq!(
            columns("linux.ssh_trust").map(|(h, _)| h),
            ["Host / Target", "Record Kind", "Key / User", "Fingerprint / Proxy"]
        );
        assert_eq!(
            cells(&ssh, false),
            [
                "bastion.example.test",
                "authorized_key",
                "ssh-ed25519",
                "SHA256:fp1234"
            ]
        );
        let ssh_ctx = SensitiveContext::new(&ssh);
        assert!(!sensitive_field(ssh_ctx, &["attributes"], "key_type"));
        assert!(!sensitive_field(ssh_ctx, &["attributes"], "key_fingerprint_sha256"));
        assert!(!sensitive_field(ssh_ctx, &["attributes"], "key_options"));

        let http = artifact(
            "server.http_access",
            "GET /admin",
            json!({
                "server_type": "nginx",
                "client_ip": "203.0.113.5",
                "method": "GET",
                "uri": "/admin"
            }),
        );
        assert_eq!(
            columns("server.http_access").map(|(h, _)| h),
            ["Request / URI", "Client IP", "Method", "Server"]
        );
        assert_eq!(
            cells(&http, false),
            ["/admin", "203.0.113.5", "GET", "nginx"]
        );

        let container = artifact(
            "server.container_record",
            "web-api",
            json!({
                "runtime": "docker",
                "record_type": "container",
                "name": "web-api",
                "image": "alpine:3.19",
                "privileged": true,
                "env_keys": ["PORT", "API_SECRET"],
                "has_secret_env_keys": true
            }),
        );
        assert_eq!(
            columns("server.container_record").map(|(h, _)| h),
            ["Container", "Runtime", "Image", "State"]
        );
        assert_eq!(
            cells(&container, false),
            ["web-api", "docker", "alpine:3.19", "privileged"]
        );
        let container_ctx = SensitiveContext::new(&container);
        assert!(!sensitive_field(
            container_ctx,
            &["attributes"],
            "has_secret_env_keys"
        ));
        assert!(!sensitive_field(container_ctx, &["attributes"], "env_keys"));

        let clog = artifact(
            "server.container_log",
            "api-pod",
            json!({
                "log_format": "kubernetes_cri",
                "stream": "stderr",
                "pod_name": "api-pod",
                "message": "panic: nil pointer"
            }),
        );
        assert_eq!(
            columns("server.container_log").map(|(h, _)| h),
            ["Container / Pod", "Stream", "Format", "Message"]
        );
        assert_eq!(
            cells(&clog, false),
            ["api-pod", "stderr", "kubernetes_cri", "panic: nil pointer"]
        );
    }

    #[test]
    fn batch11_columns_cells_and_metadata_allowlists() {
        let acct = artifact(
            "chat.account",
            "Alice",
            json!({
                "app": "Discord",
                "username": "alice",
                "display_name": "Alice",
                "workspace_or_homeserver": "discord.com",
                "has_auth_token": true
            }),
        );
        assert_eq!(
            columns("chat.account").map(|(h, _)| h),
            ["Account", "App", "Workspace / Server", "State"]
        );
        assert_eq!(
            cells(&acct, false),
            ["Alice", "Discord", "discord.com", "auth token present"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&acct),
            &["attributes"],
            "has_auth_token"
        ));

        let chan = artifact(
            "chat.channel",
            "incident-response",
            json!({
                "app": "Slack",
                "channel_name": "incident-response",
                "workspace_or_guild": "Acme Corp",
                "channel_type": "private"
            }),
        );
        assert_eq!(
            columns("chat.channel").map(|(h, _)| h),
            ["Channel", "App", "Workspace / Guild", "Type"]
        );
        assert_eq!(
            cells(&chan, false),
            ["incident-response", "Slack", "Acme Corp", "private"]
        );

        let mut msg = artifact(
            "chat.message",
            "incident-response",
            json!({
                "app": "Element",
                "sender_name": "@alice:example.test",
                "channel_name": "#ops:example.test",
                "body": "Containment complete"
            }),
        );
        msg.timestamp = Some("2025-05-01T12:00:00Z".into());
        assert_eq!(
            columns("chat.message").map(|(h, _)| h),
            ["Sender", "Channel / Chat", "Message", "Timestamp"]
        );
        assert_eq!(
            cells(&msg, false),
            [
                "@alice:example.test",
                "#ops:example.test",
                "Containment complete",
                "2025-05-01T12:00:00Z"
            ]
        );

        let dns = artifact(
            "network.dns_query",
            "c2.example.test",
            json!({
                "query_name": "c2.example.test",
                "query_type": "A",
                "src_ip": "192.0.2.10",
                "is_response": true,
                "response_code": "NOERROR",
                "answers": [{"name": "c2.example.test", "type": "A", "data": "203.0.113.42"}]
            }),
        );
        assert_eq!(
            columns("network.dns_query").map(|(h, _)| h),
            ["Query", "Type", "Client / Server", "Status"]
        );
        assert_eq!(
            cells(&dns, false),
            ["c2.example.test", "A", "192.0.2.10", "NOERROR"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&dns),
            &["attributes"],
            "answers"
        ));

        let tls = artifact(
            "network.tls_handshake",
            "api.example.test",
            json!({
                "sni": "api.example.test",
                "handshake_type": "client_hello",
                "tls_version": "TLS 1.3",
                "ja3_hash": "771abc"
            }),
        );
        assert_eq!(
            columns("network.tls_handshake").map(|(h, _)| h),
            ["SNI / Destination", "Handshake", "TLS Version", "JA3 / Cipher"]
        );
        assert_eq!(
            cells(&tls, false),
            ["api.example.test", "client_hello", "TLS 1.3", "771abc"]
        );

        let http = artifact(
            "network.http_session",
            "POST https://portal.example.test/api",
            json!({
                "source_format": "har",
                "host": "portal.example.test",
                "method": "POST",
                "url": "https://portal.example.test/api",
                "has_auth_header": true
            }),
        );
        assert_eq!(
            columns("network.http_session").map(|(h, _)| h),
            ["URL / Host", "Method", "Host / Format", "Flags"]
        );
        assert_eq!(
            cells(&http, false),
            [
                "https://portal.example.test/api",
                "POST",
                "portal.example.test",
                "auth header"
            ]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&http),
            &["attributes"],
            "has_auth_header"
        ));

        let proto = artifact(
            "network.protocol_event",
            "smb2 tree_connect",
            json!({
                "protocol": "smb2",
                "operation": "tree_connect",
                "share_path": "\\\\fileserver\\finance",
                "dst_ip": "10.0.0.20"
            }),
        );
        assert_eq!(
            columns("network.protocol_event").map(|(h, _)| h),
            ["Protocol", "Operation", "Target / Principal", "Destination"]
        );
        assert_eq!(
            cells(&proto, false),
            ["smb2", "tree_connect", "\\\\fileserver\\finance", "10.0.0.20"]
        );

        let mut geo = artifact(
            "geo.location",
            "Pier 39",
            json!({
                "latitude": 37.7749,
                "longitude": -122.4194,
                "place_name": "Pier 39",
                "location_kind": "place_visit",
                "source_app": "google_location_history"
            }),
        );
        geo.timestamp = Some("2025-05-01T15:30:00Z".into());
        assert_eq!(
            columns("geo.location").map(|(h, _)| h),
            ["Location", "Coordinates", "Kind", "Timestamp"]
        );
        assert_eq!(
            cells(&geo, false),
            [
                "Pier 39",
                "",
                "place_visit",
                "2025-05-01T15:30:00Z"
            ]
        );

        let mut health = artifact(
            "health.activity_record",
            "running",
            json!({
                "source_app": "garmin_fit",
                "record_type": "fit_session",
                "activity_type": "running"
            }),
        );
        health.timestamp = Some("2025-05-02T07:00:00Z".into());
        assert_eq!(
            columns("health.activity_record").map(|(h, _)| h),
            ["Activity / Metric", "Source App", "Record Type", "Timestamp"]
        );
        assert_eq!(
            cells(&health, false),
            ["running", "garmin_fit", "fit_session", "2025-05-02T07:00:00Z"]
        );

        let gacct = artifact(
            "gaming.account",
            "AliceG",
            json!({
                "platform": "steam",
                "account_id": "76561198000000001",
                "display_name": "AliceG",
                "has_saved_session": true
            }),
        );
        assert_eq!(
            columns("gaming.account").map(|(h, _)| h),
            ["Account", "Platform", "Account ID", "Session"]
        );
        assert_eq!(
            cells(&gacct, false),
            ["AliceG", "steam", "76561198000000001", "saved session"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&gacct),
            &["attributes"],
            "has_saved_session"
        ));

        let mut gact = artifact(
            "gaming.activity",
            "mc.example.test",
            json!({
                "platform": "minecraft",
                "activity_type": "server_connect",
                "server_host": "mc.example.test"
            }),
        );
        gact.timestamp = Some("2025-05-03T20:15:00Z".into());
        assert_eq!(
            columns("gaming.activity").map(|(h, _)| h),
            ["Game / Target", "Platform", "Activity", "Timestamp"]
        );
        assert_eq!(
            cells(&gact, false),
            [
                "mc.example.test",
                "minecraft",
                "server_connect",
                "2025-05-03T20:15:00Z"
            ]
        );
    }

    #[test]
    fn batch12_decryption_display_schemas_and_secret_masking() {
        let totp = artifact(
            "auth.totp_entry",
            "GitHub",
            json!({
                "app": "Aegis",
                "issuer": "GitHub",
                "account_name": "alice@example.test",
                "otp_type": "totp",
                "secret": "[REDACTED]",
                "decryption_status": "decrypted",
                "secret_fields": ["secret"]
            }),
        );
        assert_eq!(
            columns("auth.totp_entry").map(|(h, _)| h),
            ["Account", "App", "Type", "State"]
        );
        assert_eq!(
            cells(&totp, false),
            ["GitHub", "Aegis", "totp", "decrypted"]
        );
        assert!(sensitive_field(
            SensitiveContext::new(&totp),
            &["attributes"],
            "secret"
        ));

        let cloud = artifact(
            "crypto.cloud_vault",
            "Cryptomator",
            json!({
                "vault_type": "Cryptomator",
                "cipher_combo": "SIV_GCM",
                "decrypted_file_count": 1,
                "decrypted_file_names": ["notes.txt"],
                "decryption_status": "decrypted"
            }),
        );
        assert_eq!(
            columns("crypto.cloud_vault").map(|(h, _)| h),
            ["Vault", "Cipher", "Files", "State"]
        );
        assert_eq!(
            cells(&cloud, false),
            ["Cryptomator", "SIV_GCM", "notes.txt", "decrypted"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&cloud),
            &["attributes"],
            "decrypted_file_count"
        ));

        let backup = artifact(
            "crypto.backup_container",
            "rar5",
            json!({
                "container_format": "rar5",
                "kdf_summary": "PBKDF2-HMAC-SHA256 (32768 iterations)",
                "extracted_count": 2,
                "member_names": ["a.txt", "b.txt"],
                "decryption_status": "decrypted"
            }),
        );
        assert_eq!(
            columns("crypto.backup_container").map(|(h, _)| h),
            ["Container", "KDF", "Extracted", "State"]
        );
        assert_eq!(
            cells(&backup, false),
            [
                "rar5",
                "PBKDF2-HMAC-SHA256 (32768 iterations)",
                "Multiple extracted",
                "decrypted"
            ]
        );

        // Tier-2 vault.entry uses vault_type, group_or_folder, decryption_status, totp_secret.
        let pm = artifact(
            "vault.entry",
            "Corp SSO",
            json!({
                "vault_type": "keepass_kdb1",
                "title": "Corp SSO",
                "group_or_folder": "Work",
                "decryption_status": "decrypted",
                "password": "[REDACTED]",
                "totp_secret": "[REDACTED]",
                "secret_fields": ["password", "totp_secret"]
            }),
        );
        assert_eq!(
            cells(&pm, false),
            ["Corp SSO", "keepass_kdb1", "Work", "decrypted"]
        );
        assert!(sensitive_field(
            SensitiveContext::new(&pm),
            &["attributes"],
            "totp_secret"
        ));

        // Desktop crypto wallet uses addresses, decryption_status, kdf_summary, master_key_hex.
        let wallet = artifact(
            "crypto.wallet_vault",
            "Bitcoin Core",
            json!({
                "wallet_app": "Bitcoin Core",
                "addresses": ["bc1qexample"],
                "encrypted_key_count": 3,
                "kdf_summary": "SHA-512 (25000 iterations)",
                "decryption_status": "decrypted",
                "master_key_hex": "[REDACTED]",
                "secret_fields": ["master_key_hex"]
            }),
        );
        assert_eq!(
            cells(&wallet, false),
            [
                "Bitcoin Core",
                "SHA-512 (25000 iterations)",
                "bc1qexample",
                "decrypted"
            ]
        );
        assert!(sensitive_field(
            SensitiveContext::new(&wallet),
            &["attributes"],
            "master_key_hex"
        ));
        assert!(!sensitive_field(
            SensitiveContext::new(&wallet),
            &["attributes"],
            "encrypted_key_count"
        ));

        // Apple DMG crypto.volume_header uses volume_uuid and decryption_status.
        let dmg = artifact(
            "crypto.volume_header",
            "apple_dmg_v2",
            json!({
                "volume_format": "apple_dmg_v2",
                "volume_uuid": "11223344-5566-7788-99aa-bbccddeeff00",
                "cipher": "AES-256-CBC",
                "key_bits": 256,
                "decryption_status": "verified",
                "decrypted_copy_emitted": true
            }),
        );
        assert_eq!(
            cells(&dmg, false),
            [
                "11223344-5566-7788-99aa-bbccddeeff00",
                "apple_dmg_v2",
                "AES-256-CBC",
                "verified"
            ]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&dmg),
            &["attributes"],
            "decrypted_copy_emitted"
        ));
    }

    #[test]
    fn batch13_artifact_schemas_cells_and_secret_classification() {
        // 1. mail.credential
        assert_eq!(
            columns("mail.credential").map(|(h, _)| h),
            ["Account", "Client", "Server", "State"]
        );
        let mail_cred = artifact(
            "mail.credential",
            "Thunderbird · alice@example.test",
            json!({
                "client": "Thunderbird",
                "email": "alice@example.test",
                "server_host": "imap.example.test",
                "decryption_status": "decrypted",
                "has_saved_password": true,
                "master_key_guid": "11111111-2222-3333-4444-555555555555",
                "password": REDACTED_VALUE,
                "secret_fields": ["password"]
            }),
        );
        assert_eq!(
            cells(&mail_cred, false),
            ["alice@example.test", "Thunderbird", "imap.example.test", "decrypted"]
        );
        assert!(sensitive_field(
            SensitiveContext::new(&mail_cred),
            &["attributes"],
            "password"
        ));
        assert!(!sensitive_field(
            SensitiveContext::new(&mail_cred),
            &["attributes"],
            "has_saved_password"
        ));

        // 2. mail.message (Outlook PST/OST)
        assert_eq!(
            columns("mail.message").map(|(h, _)| h),
            ["Subject", "From", "To", "Timestamp"]
        );
        let mut mail_msg = artifact(
            "mail.message",
            "Quarterly Report",
            json!({
                "client": "Outlook PST/OST",
                "subject": "Quarterly Report",
                "sender_email": "boss@example.test",
                "recipients": "alice@example.test"
            }),
        );
        mail_msg.timestamp = Some("2026-01-15T12:00:00Z".into());
        assert_eq!(
            cells(&mail_msg, false),
            ["Quarterly Report", "boss@example.test", "alice@example.test", "2026-01-15T12:00:00Z"]
        );

        // 3. office.note_entry (Standard Notes / Joplin) + chat.account (Session Desktop)
        let enc_note = artifact(
            "office.note_entry",
            "Secret Note",
            json!({
                "app": "Standard Notes",
                "title": "Secret Note",
                "protocol_version": "004",
                "decryption_status": "decrypted",
                "is_encrypted": true,
                "body_text": REDACTED_VALUE,
                "secret_fields": ["body_text"]
            }),
        );
        assert_eq!(
            cells(&enc_note, false),
            ["Secret Note", "Standard Notes", "004", "decrypted"]
        );
        assert!(sensitive_field(
            SensitiveContext::new(&enc_note),
            &["attributes"],
            "body_text"
        ));
        assert!(!sensitive_field(
            SensitiveContext::new(&enc_note),
            &["attributes"],
            "is_encrypted"
        ));

        let session_acct = artifact(
            "chat.account",
            "Session Desktop",
            json!({
                "app": "Session Desktop",
                "decryption_status": "verified",
                "has_plaintext_key": true,
                "has_encrypted_key": false,
                "sqlcipher_verified": true
            }),
        );
        assert_eq!(
            cells(&session_acct, false),
            ["Session Desktop", "Session Desktop", "", "verified"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&session_acct),
            &["attributes"],
            "has_plaintext_key"
        ));
        assert!(!sensitive_field(
            SensitiveContext::new(&session_acct),
            &["attributes"],
            "sqlcipher_verified"
        ));

        // 4. remote.rmm_event (AnyDesk / TeamViewer) and remote.saved_session (AnyDesk / SecureCRT)
        assert_eq!(
            columns("remote.rmm_event").map(|(h, _)| h),
            ["Event", "Client", "Remote / Peer", "Timestamp"]
        );
        let mut rmm_ev = artifact(
            "remote.rmm_event",
            "incoming_session",
            json!({
                "rmm_client": "AnyDesk",
                "event_type": "incoming_session",
                "remote_alias": "support@ad"
            }),
        );
        rmm_ev.timestamp = Some("2026-02-10T08:00:00Z".into());
        assert_eq!(
            cells(&rmm_ev, false),
            ["incoming_session", "AnyDesk", "support@ad", "2026-02-10T08:00:00Z"]
        );
        let anydesk_sess = artifact(
            "remote.saved_session",
            "AnyDesk",
            json!({
                "application": "AnyDesk",
                "client_id": "123456789",
                "has_unattended_password": true,
                "password_hash_present": true,
                "decryption_state": "not_applicable_hash_only"
            }),
        );
        assert_eq!(
            cells(&anydesk_sess, false),
            ["123456789", "AnyDesk", "", "not_applicable_hash_only"]
        );
        assert!(!sensitive_field(
            SensitiveContext::new(&anydesk_sess),
            &["attributes"],
            "has_unattended_password"
        ));

        // 5. db.saved_connection (SSMS) and app.credential (DevOps / Subversion)
        let ssms = artifact(
            "db.saved_connection",
            "sql.corp.local",
            json!({
                "client": "SQL Server Management Studio",
                "host": "sql.corp.local",
                "decryption_status": "decrypted",
                "has_saved_password": true,
                "password": REDACTED_VALUE,
                "secret_fields": ["password"]
            }),
        );
        assert_eq!(
            cells(&ssms, false),
            ["sql.corp.local", "SQL Server Management Studio", "sql.corp.local", "decrypted"]
        );
        let jenkins = artifact(
            "app.credential",
            "Jenkins · username_password",
            json!({
                "client": "Jenkins",
                "decryption_status": "decrypted",
                "credential_id": "deploy-bot",
                "description": "CI secret",
                "secret": REDACTED_VALUE,
                "secret_fields": ["secret"]
            }),
        );
        let jctx = SensitiveContext::new(&jenkins);
        assert!(!sensitive_field(jctx, &["attributes"], "decryption_status"));
        assert!(!sensitive_field(jctx, &["attributes"], "credential_id"));
        assert!(!sensitive_field(jctx, &["attributes"], "description"));
        assert!(sensitive_field(jctx, &["attributes"], "secret"));
    }

    #[test]
    fn web_login_details_offers_show_password_and_explains_encrypted_store() {
        let with_secret = artifact(
            "web.login",
            "https://example.invalid",
            json!({
                "origin_url": "https://example.invalid",
                "username": "alice",
                "password": REDACTED_VALUE,
                "secret_fields": ["password"]
            }),
        );
        let mut state = RevealState::default();
        let mut out = egui::Context::default().run_ui(Default::default(), |ui| {
            let _ = details(ui, &with_secret, &mut state);
        });
        out.textures_delta.clear();
        let labels: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(labels.iter().any(|s| s == "Stored password:"), "{labels:?}");
        assert!(labels.iter().any(|s| s == MASKED_VALUE), "{labels:?}");
        // Copy icon button can copy a masked secret via authenticated fetch without revealing it on screen.
        let copy_req = state
            .request_copy(&with_secret, "/attributes/password".into())
            .expect("copy request dispatched");
        assert!(state.apply(&copy_req, reveal(&copy_req, json!("P@ss123!"))));
        assert_eq!(state.take_pending_clipboard().as_deref(), Some("P@ss123!"));
        assert!(state.revealed_value("/attributes/password").is_none());

        let encrypted_only = artifact(
            "web.login",
            "https://example.invalid",
            json!({
                "origin_url": "https://example.invalid",
                "username": "alice",
                "password_value_present": true,
                "password_value_bytes": 58
            }),
        );
        let mut state2 = RevealState::default();
        let mut out2 = egui::Context::default().run_ui(Default::default(), |ui| {
            let _ = details(ui, &encrypted_only, &mut state2);
        });
        out2.textures_delta.clear();
        let labels2: Vec<_> = out2
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(
            labels2
                .iter()
                .any(|s| s.contains("Encrypted in browser store (58 bytes)")),
            "{labels2:?}"
        );
    }

    #[test]
    fn fast_triage_artifact_schemas_and_rows_render_cleanly() {
        for (artifact_type, attrs, expected_col0) in [
            (
                "windows.notepad_tab",
                json!({"file_path": "C:/Users/alice/notes.txt", "is_saved_file": false, "encoding": "utf-8", "content_text": "draft"}),
                "C:/Users/alice/notes.txt",
            ),
            (
                "windows.screenshot_artifact",
                json!({"file_name": "snip.png", "capture_kind": "unsaved_temp_snip", "format": "png", "sha256": "abc123"}),
                "snip.png",
            ),
            (
                "remote.rdp_profile",
                json!({"full_address": "10.0.0.5:3389", "username": "CORP\\admin", "gateway_hostname": "gw.corp.local"}),
                "10.0.0.5:3389",
            ),
            (
                "app.search_history",
                json!({"query": "passwords.xlsx", "source_artifact": "everything_search_history"}),
                "passwords.xlsx",
            ),
            (
                "windows.internet_shortcut",
                json!({"url": "file://10.0.0.9/share/icon.ico", "suspicious_ntlm_trap": true}),
                "file://10.0.0.9/share/icon.ico",
            ),
            (
                "os.startup_script",
                json!({"file_name": "update.ps1", "script_type": "ps1", "startup_scope": "user", "preview": "powershell -enc ..."}),
                "update.ps1",
            ),
            (
                "editor.session_tab",
                json!({"file_path": "C:/work/scratch.sql", "editor": "notepad++", "is_unsaved": true, "content": "SELECT 1"}),
                "C:/work/scratch.sql",
            ),
            (
                "editor.search_history",
                json!({"query": "api_key", "editor": "sublime_text", "entry_type": "find"}),
                "api_key",
            ),
            (
                "media.playback_history",
                json!({"location": "E:/video.mp4", "player": "vlc"}),
                "E:/video.mp4",
            ),
            (
                "media.library_item",
                json!({"file_name": "IMG_001.jpg", "player": "windows_photos", "folder_path": "C:/Users/alice/Pictures"}),
                "IMG_001.jpg",
            ),
            (
                "vm.configuration",
                json!({"display_name": "Kali-Lab", "hypervisor": "vmware", "guest_os": "ubuntu-64"}),
                "Kali-Lab",
            ),
            (
                "network.hosts_entry",
                json!({"ip": "127.0.0.1", "hostnames": ["av.update.test"], "is_loopback_sinkhole": true}),
                "127.0.0.1",
            ),
            (
                "network.firewall_event",
                json!({"action": "DROP", "protocol": "TCP", "dst_ip": "198.51.100.1"}),
                "DROP",
            ),
            (
                "network.tunnel_config",
                json!({"tool": "cloudflared", "tunnel_name": "prod-tun", "has_auth_token": true}),
                "cloudflared",
            ),
            (
                "macos.spotlight_shortcut",
                json!({"query": "secret", "display_name": "Secret.pdf", "url": "file:///Users/alice/Secret.pdf"}),
                "secret",
            ),
            (
                "macos.recent_item",
                json!({"name": "smb://files.local/share", "list_category": "FavoriteServers"}),
                "smb://files.local/share",
            ),
            (
                "macos.dock_item",
                json!({"file_label": "Terminal", "section": "persistent-apps", "bundle_identifier": "com.apple.Terminal"}),
                "Terminal",
            ),
            (
                "macos.homebrew_event",
                json!({"formula": "nmap", "log_stage": "install", "result": "ok"}),
                "nmap",
            ),
            (
                "server.service_config",
                json!({"directive": "PermitRootLogin", "service": "sshd", "value": "yes", "security_notable": true}),
                "PermitRootLogin",
            ),
            (
                "os.privilege_policy",
                json!({"policy_source": "sudoers", "rule_kind": "user_spec", "raw_rule": "alice ALL=(ALL) NOPASSWD: ALL", "security_notable": true}),
                "sudoers",
            ),
            (
                "file.binary_header",
                json!({"basename": "payload.exe", "format": "pe", "machine": "x64", "has_rwx_section": true}),
                "payload.exe",
            ),
            (
                "analysis.suspicious_filename",
                json!({"basename": "invoice.pdf.exe", "reason": "double_extension", "severity": "high", "detail": "pdf -> exe"}),
                "invoice.pdf.exe",
            ),
        ] {
            let cols = columns(artifact_type);
            assert_eq!(cols.len(), 4, "{artifact_type} schema");
            let rec = artifact(artifact_type, expected_col0, attrs);
            let cells = cells(&rec, false);
            assert_eq!(cells[0], expected_col0, "{artifact_type} col0");
        }
    }
}
