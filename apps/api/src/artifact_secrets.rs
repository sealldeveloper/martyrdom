use martyrdom_core::models::{
    AnalysisSecretReference, ArtifactRecord, ArtifactSecretReveal, ArtifactSecretValue,
    EphemeralSecret,
};
use serde_json::Value;

use crate::error::{AppError, AppResult};

const REDACTED_VALUE: &str = "[REDACTED]";
const MAX_FIELD_PATH_BYTES: usize = 4 * 1024;
const MAX_FIELD_PATH_SEGMENTS: usize = 64;
const MAX_REVEALED_VALUE_BYTES: usize = 1024 * 1024;
const KEYCHAIN_PARSER_ID: &str = "org.martyrdom.macos.keychain";
const SAFE_STORAGE_FIELD_PATH: &str = "/attributes/secret";
const MAX_SAFE_STORAGE_SECRET_BYTES: usize = 1024;

pub(crate) const CHROMIUM_SAFE_STORAGE_SERVICES: &[&str] = &[
    "Chrome Safe Storage",
    "Chromium Safe Storage",
    "Microsoft Edge Safe Storage",
    "Brave Safe Storage",
    "Vivaldi Safe Storage",
    "Opera Safe Storage",
];
pub(crate) const ELECTRON_SAFE_STORAGE_SERVICES: &[&str] = &[
    "discord Safe Storage",
    "Discord Safe Storage",
    "discordcanary Safe Storage",
    "DiscordCanary Safe Storage",
    "discordptb Safe Storage",
    "DiscordPTB Safe Storage",
    "Signal Safe Storage",
    "Slack Safe Storage",
    "Microsoft Teams Safe Storage",
    "Teams Safe Storage",
    "zoom Safe Storage",
    "Zoom Safe Storage",
];

#[derive(Debug, Clone)]
pub struct SameRunSafeStorageScope {
    pub technique_id: String,
    pub services: Vec<String>,
    pub macos_user: String,
}

struct DeclaredSegment {
    raw: String,
    is_numeric: bool,
    compacted: String,
}

struct SecretContext<'a> {
    #[allow(dead_code)]
    artifact_type: &'a str,
    fail_closed: bool,
    is_cookie: bool,
    is_login_or_password_note: bool,
    is_sensitive_autofill_or_payment: bool,
    declared: Vec<Vec<DeclaredSegment>>,
}

impl<'a> SecretContext<'a> {
    fn new(artifact_type: &'a str, details: &Value) -> Self {
        let record_kind = details
            .get("attributes")
            .and_then(|attributes| attributes.get("record_kind"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let compact_kind = if record_kind.is_empty() {
            String::new()
        } else {
            compact_key(record_kind)
        };
        let fail_closed = fail_closed_credential_artifact(artifact_type);
        let is_cookie = artifact_type == "web.cookie";
        let is_login_or_password_note =
            artifact_type == "web.login" || compact_kind.contains("passwordnote");
        let is_sensitive_autofill_or_payment = (artifact_type == "web.autofill"
            || artifact_type.contains("payment"))
            && sensitive_compacted_record_kind(&compact_kind);
        Self {
            artifact_type,
            fail_closed,
            is_cookie,
            is_login_or_password_note,
            is_sensitive_autofill_or_payment,
            declared: declared_secret_paths(details),
        }
    }
}

struct PathCursor {
    depth: usize,
    is_attributes_root: bool,
    keys: Vec<String>,
    declared_segments: Vec<(String, bool)>,
}

impl PathCursor {
    fn root(name: &str, track_declared: bool) -> Self {
        let mut declared_segments = Vec::new();
        if track_declared {
            declared_segments.push((compact_key(name), false));
        }
        Self {
            depth: 1,
            is_attributes_root: name == "attributes",
            keys: Vec::new(),
            declared_segments,
        }
    }

    fn push_key(&mut self, name: &str, track_declared: bool) -> bool {
        self.depth += 1;
        let is_numeric = name.bytes().all(|byte| byte.is_ascii_digit());
        if is_numeric {
            if track_declared {
                self.declared_segments.push((name.to_owned(), true));
            }
            false
        } else {
            let compacted = compact_key(name);
            if track_declared {
                self.declared_segments.push((compacted.clone(), false));
            }
            self.keys.push(compacted);
            true
        }
    }

    fn pop_key(&mut self, pushed_key: bool, track_declared: bool) {
        self.depth -= 1;
        if pushed_key {
            self.keys.pop();
        }
        if track_declared {
            self.declared_segments.pop();
        }
    }

    fn push_index(&mut self, index: usize, track_declared: bool) {
        self.depth += 1;
        if track_declared {
            self.declared_segments.push((index.to_string(), true));
        }
    }

    fn pop_index(&mut self, track_declared: bool) {
        self.depth -= 1;
        if track_declared {
            self.declared_segments.pop();
        }
    }
}

/// Apply the canonical recursive secret classifier to every generic artifact
/// response. The same classifier gates exact reveals below.
pub(crate) fn redact_artifact_for_generic_read(record: &mut ArtifactRecord) -> bool {
    let context = SecretContext::new(&record.artifact_type, &record.details);
    let track_declared = !context.declared.is_empty();
    let mut redacted_values = Vec::new();
    let mut redacted = false;

    if let Some(details) = record.details.as_object_mut() {
        for (name, value) in details.iter_mut() {
            if name == "attributes" {
                let mut cursor = PathCursor::root("attributes", track_declared);
                redacted |= redact_tree(value, &context, &mut cursor, &mut redacted_values);
            } else {
                let mut cursor = PathCursor::root("details", track_declared);
                let pushed = cursor.push_key(name, track_declared);
                redacted |= redact_tree(value, &context, &mut cursor, &mut redacted_values);
                cursor.pop_key(pushed, track_declared);
            }
        }
    }
    let mut provenance_cursor = PathCursor::root("provenance", track_declared);
    redacted |= redact_tree(
        &mut record.provenance,
        &context,
        &mut provenance_cursor,
        &mut redacted_values,
    );
    if track_declared {
        if sensitive_declared_single(&context, "title") {
            redacted_values.push(record.title.clone());
            record.title = REDACTED_VALUE.into();
            redacted = true;
        }
        if sensitive_declared_single(&context, "value") {
            redacted_values.push(record.value.clone());
            record.value = REDACTED_VALUE.into();
            redacted = true;
        }
    }

    // A producer must never duplicate a recovered value into a summary or
    // provenance label. Remove exact/embedded copies even when their key has a
    // harmless name; exact reveal remains confined to the classified field.
    if !redacted_values.is_empty() {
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
    let context = SecretContext::new(&record.artifact_type, &record.details);
    let value = resolve_path(record, &path)
        .filter(|value| !value.is_null())
        .ok_or_else(|| AppError::NotFound("artifact secret field".into()))?;
    if !sensitive_path(&context, &path) && !duplicates_classified_secret(record, &value) {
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

/// Resolve one strictly scoped legacy macOS Keychain Safe Storage artifact.
/// This returns only zeroizing plaintext; no title, account, provenance, raw
/// record, or sibling field crosses this boundary.
pub(crate) fn resolve_safe_storage_reference(
    record: &ArtifactRecord,
    reference: &AnalysisSecretReference,
) -> AppResult<EphemeralSecret> {
    let services = match (reference.technique_id.as_str(), reference.slot.as_str()) {
        ("org.martyrdom.browser.chromium", "safeStoragePassword") => CHROMIUM_SAFE_STORAGE_SERVICES,
        ("org.martyrdom.chat.electron-secrets", "safeStoragePassword") => {
            ELECTRON_SAFE_STORAGE_SERVICES
        }
        _ => {
            return Err(AppError::BadRequest(
                "artifact secret references support only Chromium or Electron Safe Storage".into(),
            ));
        }
    };
    if reference.field_path != SAFE_STORAGE_FIELD_PATH {
        return Err(AppError::BadRequest(
            "Safe Storage artifact references require fieldPath '/attributes/secret'".into(),
        ));
    }
    if record.id != reference.artifact_id {
        return Err(AppError::NotFound("artifact secret reference".into()));
    }
    resolve_safe_storage_record(record, services, None)
}

pub(crate) fn resolve_same_run_safe_storage(
    record: &ArtifactRecord,
    scope: &SameRunSafeStorageScope,
) -> AppResult<EphemeralSecret> {
    let allowed = match scope.technique_id.as_str() {
        "org.martyrdom.browser.chromium" => CHROMIUM_SAFE_STORAGE_SERVICES,
        "org.martyrdom.chat.electron-secrets" => ELECTRON_SAFE_STORAGE_SERVICES,
        _ => {
            return Err(AppError::BadRequest(
                "unsupported same-run Safe Storage consumer".into(),
            ));
        }
    };
    if scope.services.is_empty()
        || scope
            .services
            .iter()
            .any(|service| !allowed.contains(&service.as_str()))
    {
        return Err(AppError::BadRequest(
            "same-run Safe Storage service scope is invalid".into(),
        ));
    }
    let services = scope
        .services
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    resolve_safe_storage_record(record, &services, Some(scope.macos_user.as_str()))
}

fn resolve_safe_storage_record(
    record: &ArtifactRecord,
    services: &[&str],
    required_user: Option<&str>,
) -> AppResult<EphemeralSecret> {
    let attributes = record
        .details
        .get("attributes")
        .and_then(Value::as_object)
        .ok_or_else(|| AppError::BadRequest("Keychain artifact attributes are missing".into()))?;
    let eligible = record.artifact_type == "os.keychain_item"
        && record.parser_id == KEYCHAIN_PARSER_ID
        && record.provenance.get("parser").and_then(Value::as_str) == Some(KEYCHAIN_PARSER_ID)
        && record
            .provenance
            .get("locator")
            .and_then(Value::as_str)
            .is_some_and(|locator| locator.starts_with("table=legacy-genp;"))
        && attributes.get("itemClass").and_then(Value::as_str) == Some("generic-password")
        && attributes.get("decryption_state").and_then(Value::as_str) == Some("decrypted")
        && attributes.get("decryption_method").and_then(Value::as_str)
            == Some("legacy_keychain_3des_cbc")
        && attributes
            .get("decryption_authenticated")
            .and_then(Value::as_bool)
            == Some(false)
        && attributes.get("secretEncoding").and_then(Value::as_str) == Some("utf8")
        && attributes.get("secret_fields")
            == Some(&Value::Array(vec![Value::String("secret".into())]))
        && attributes
            .get("service")
            .and_then(Value::as_str)
            .is_some_and(|service| services.contains(&service))
        && required_user.is_none_or(|user| canonical_macos_user(&record.source) == Some(user));
    if !eligible {
        return Err(AppError::BadRequest(
            "artifact is not an eligible legacy Keychain Safe Storage item".into(),
        ));
    }

    // Use the canonical classifier/reveal and immediately consume exactly its
    // JSON string into zeroizing memory. Do not expose or retain the envelope.
    let plaintext = match reveal_artifact_secret(record, SAFE_STORAGE_FIELD_PATH)?
        .value
        .into_value()
    {
        Value::String(value)
            if !value.is_empty()
                && value.len() <= MAX_SAFE_STORAGE_SECRET_BYTES
                && !value.as_bytes().contains(&0) =>
        {
            value
        }
        Value::String(_) => {
            return Err(AppError::BadRequest(
                "Keychain Safe Storage secret is empty, oversized, or contains NUL".into(),
            ));
        }
        _ => {
            return Err(AppError::BadRequest(
                "Keychain Safe Storage secret must be a string".into(),
            ));
        }
    };
    Ok(EphemeralSecret::new(plaintext))
}

pub(crate) fn canonical_macos_user(path: &str) -> Option<&str> {
    let normalized = path.trim_start_matches('/');
    let mut components = normalized.split('/');
    if components.next()? != "Users" {
        return None;
    }
    let user = components.next()?;
    (!user.is_empty() && user != "." && user != "..").then_some(user)
}

fn redact_tree(
    value: &mut Value,
    context: &SecretContext<'_>,
    cursor: &mut PathCursor,
    redacted_values: &mut Vec<String>,
) -> bool {
    if cursor.depth > 1 && sensitive_cursor(context, cursor) {
        if value.is_null() {
            return false;
        }
        collect_scalar_strings(value, redacted_values);
        *value = Value::String(REDACTED_VALUE.into());
        return true;
    }
    let track_declared = !context.declared.is_empty();
    match value {
        Value::Object(object) => {
            let mut redacted = false;
            for (name, child) in object.iter_mut() {
                if cursor.is_attributes_root && cursor.depth == 1 && name == "secret_fields" {
                    continue;
                }
                let pushed = cursor.push_key(name, track_declared);
                redacted |= redact_tree(child, context, cursor, redacted_values);
                cursor.pop_key(pushed, track_declared);
            }
            redacted
        }
        Value::Array(array) => {
            let mut redacted = false;
            for (index, child) in array.iter_mut().enumerate() {
                cursor.push_index(index, track_declared);
                redacted |= redact_tree(child, context, cursor, redacted_values);
                cursor.pop_index(track_declared);
            }
            redacted
        }
        _ => false,
    }
}

fn sensitive_declared_single(context: &SecretContext<'_>, segment: &str) -> bool {
    context.declared.iter().any(|declared| {
        declared.is_empty()
            || (declared.len() == 1 && !declared[0].is_numeric && declared[0].compacted == segment)
    })
}

fn sensitive_cursor(context: &SecretContext<'_>, cursor: &PathCursor) -> bool {
    if !context.declared.is_empty()
        && context
            .declared
            .iter()
            .any(|declared| normalized_prefix_cursor(declared, &cursor.declared_segments))
    {
        return true;
    }
    sensitive_keys(context, &cursor.keys)
}

fn sensitive_path(context: &SecretContext<'_>, path: &[String]) -> bool {
    if path.is_empty() {
        return false;
    }
    if !context.declared.is_empty()
        && context
            .declared
            .iter()
            .any(|declared| normalized_prefix_slice(declared, path))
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
    sensitive_keys(context, &keys)
}

fn sensitive_keys(context: &SecretContext<'_>, keys: &[String]) -> bool {
    if keys.iter().any(|key| known_secret_key(key)) {
        return true;
    }
    let Some(key) = keys.last().map(String::as_str) else {
        return false;
    };
    // Strict credential artifacts use an explicit safe-metadata allowlist.
    // Declared fields and known secret aliases above always override it.
    if context.fail_closed {
        return !credential_metadata_key(keys[0].as_str());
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
    if context.is_cookie && key == "value" {
        return true;
    }
    if context.is_login_or_password_note && matches!(key, "value" | "note") {
        return true;
    }
    if context.is_sensitive_autofill_or_payment
        && matches!(key, "value" | "decryptedvalue" | "secret" | "data")
    {
        return true;
    }
    if context.artifact_type == "remote.saved_session"
        && (matches!(key, "pass" | "passphrase" | "password2")
            || key.ends_with("password")
            || key.ends_with("secret")
            || key.ends_with("passphrase")
            || key.ends_with("token"))
    {
        return true;
    }
    if context.artifact_type == "cloud.rclone_remote"
        && (matches!(key, "pass" | "key" | "password2" | "passphrase")
            || key.ends_with("secret")
            || key.ends_with("pass")
            || key.ends_with("password")
            || key.ends_with("token"))
    {
        return true;
    }
    if context.artifact_type == "chat.telegram_tdata"
        && matches!(
            key,
            "authkeys" | "authkeyhex" | "authkey" | "localkey" | "passcodekey"
        )
    {
        return true;
    }
    if context.artifact_type == "vault.entry"
        && matches!(
            key,
            "password"
                | "notes"
                | "totp"
                | "concealedfields"
                | "cardnumber"
                | "cardcode"
                | "sshprivatekey"
                | "customfields"
                | "ssn"
                | "passportnumber"
                | "licensenumber"
        )
    {
        return true;
    }
    if context.artifact_type == "crypto.wallet_vault"
        && matches!(
            key,
            "mnemonics" | "mnemonic" | "privatekeys" | "privatekey" | "seedphrase"
        )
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
            | "privatekey"
            | "presharedkey"
            | "presharedkeys"
            | "proxypassword"
            | "tunnelpassword"
            | "password2"
            | "passphrase"
            | "secretaccesskey"
            | "accesskeyid"
            | "clientsecret"
            | "serviceaccountcredentials"
            | "sasurl"
            | "keyfilepass"
            | "cryptpass"
            | "keypass"
            | "userpass"
            | "apikey"
            | "appkey"
            | "applicationkey"
            | "sshkey"
            | "keypem"
            | "authkeys"
            | "authkeyhex"
            | "authkey"
            | "totp"
            | "concealedfields"
            | "cardcode"
            | "sshprivatekey"
            | "mnemonics"
            | "mnemonic"
            | "privatekeys"
            | "seedphrase"
            | "awssecretaccesskey"
            | "awssessiontoken"
            | "awssecuritytoken"
            | "clientkeydata"
            | "authprovideridtoken"
            | "authproviderrefreshtoken"
            | "authprovideraccesstoken"
            | "authproviderclientsecret"
    )
}

fn fail_closed_credential_artifact(artifact_type: &str) -> bool {
    matches!(
        artifact_type,
        "os.account_credential" | "os.system_secret" | "app.credential"
    ) || artifact_type.starts_with("app.") && artifact_type.ends_with(".credential")
}

fn sensitive_compacted_record_kind(kind: &str) -> bool {
    if kind.is_empty() {
        return false;
    }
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
            "id" | "type"
                | "category"
                | "sensitivity"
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
                | "target"
                | "masterkeyguid"
                | "unlockmethods"
                | "lastwrittenfiletime"
                | "source"
                | "operation"
                | "parser"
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
                | "masterkeystaged"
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

fn secret_metadata_key(key: &str) -> bool {
    key == "secretfields"
        || key == "secretfieldsredacted"
        || key == "confidential"
        || key == "hasencryptedpassword"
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

fn declared_secret_paths(details: &Value) -> Vec<Vec<DeclaredSegment>> {
    details
        .get("attributes")
        .and_then(|attributes| attributes.get("secret_fields"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(parse_declared_path)
        .map(|segments| {
            segments
                .into_iter()
                .map(|raw| {
                    let is_numeric = raw.bytes().all(|byte| byte.is_ascii_digit());
                    let compacted = if is_numeric {
                        String::new()
                    } else {
                        compact_key(&raw)
                    };
                    DeclaredSegment {
                        raw,
                        is_numeric,
                        compacted,
                    }
                })
                .collect()
        })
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
        return Err(AppError::BadRequest(
            "invalid artifact secret field path".into(),
        ));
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
        return Err(AppError::BadRequest(
            "invalid artifact secret field path".into(),
        ));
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
    matches!(
        root,
        "attributes" | "details" | "provenance" | "title" | "value"
    )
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
    let context = SecretContext::new(&record.artifact_type, &record.details);
    let track_declared = !context.declared.is_empty();
    let mut secrets = Vec::new();
    if let Some(details) = record.details.as_object() {
        for (name, value) in details {
            if name == "attributes" {
                let mut cursor = PathCursor::root("attributes", track_declared);
                collect_classified_strings(value, &context, &mut cursor, &mut secrets);
            } else {
                let mut cursor = PathCursor::root("details", track_declared);
                let pushed = cursor.push_key(name, track_declared);
                collect_classified_strings(value, &context, &mut cursor, &mut secrets);
                cursor.pop_key(pushed, track_declared);
            }
        }
    }
    let mut provenance_cursor = PathCursor::root("provenance", track_declared);
    collect_classified_strings(
        &record.provenance,
        &context,
        &mut provenance_cursor,
        &mut secrets,
    );
    contains_secret(candidate, &secrets)
}

fn collect_classified_strings(
    value: &Value,
    context: &SecretContext<'_>,
    cursor: &mut PathCursor,
    output: &mut Vec<String>,
) {
    if cursor.depth > 1 && sensitive_cursor(context, cursor) {
        collect_scalar_strings(value, output);
        return;
    }
    let track_declared = !context.declared.is_empty();
    match value {
        Value::Object(object) => {
            for (name, child) in object {
                if cursor.is_attributes_root && cursor.depth == 1 && name == "secret_fields" {
                    continue;
                }
                let pushed = cursor.push_key(name, track_declared);
                collect_classified_strings(child, context, cursor, output);
                cursor.pop_key(pushed, track_declared);
            }
        }
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                cursor.push_index(index, track_declared);
                collect_classified_strings(child, context, cursor, output);
                cursor.pop_index(track_declared);
            }
        }
        _ => {}
    }
}

fn normalized_prefix_cursor(
    prefix: &[DeclaredSegment],
    segments: &[(String, bool)],
) -> bool {
    prefix.len() <= segments.len()
        && prefix
            .iter()
            .zip(segments)
            .all(|(left, (right, right_is_numeric))| {
                if left.is_numeric && *right_is_numeric {
                    left.raw == *right
                } else if left.is_numeric || *right_is_numeric {
                    false
                } else {
                    left.compacted == *right
                }
            })
}

fn normalized_prefix_slice(prefix: &[DeclaredSegment], path: &[String]) -> bool {
    prefix.len() <= path.len()
        && prefix.iter().zip(path).all(|(left, right)| {
            let right_is_numeric = right.bytes().all(|byte| byte.is_ascii_digit());
            if left.is_numeric && right_is_numeric {
                left.raw == *right
            } else if left.is_numeric || right_is_numeric {
                false
            } else {
                left.compacted == compact_key(right)
            }
        })
}

fn compact_key(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() {
            output.push(byte.to_ascii_lowercase() as char);
        }
    }
    output
}

fn eq_compact_key(value: &str, target_lower_alnum: &str) -> bool {
    let mut target = target_lower_alnum.bytes();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() && target.next() != Some(byte.to_ascii_lowercase()) {
            return false;
        }
    }
    target.next().is_none()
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
            for (name, value) in values {
                let compacted = compact_key(name);
                if secret_metadata_key(&compacted)
                    || matches!(compacted.as_str(), "accountdataname" | "dataname")
                {
                    continue;
                }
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
                if eq_compact_key(name, "secretfields") {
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

    fn keychain_artifact(service: &str, secret: &str) -> ArtifactRecord {
        let mut row = artifact(
            "os.keychain_item",
            json!({"attributes": {
                "itemClass": "generic-password",
                "account": "display-only-account",
                "service": service,
                "decryption_state": "decrypted",
                "decryption_method": "legacy_keychain_3des_cbc",
                "decryption_authenticated": false,
                "secretEncoding": "utf8",
                "secret_fields": ["secret"],
                "secret": secret
            }}),
        );
        row.parser_id = KEYCHAIN_PARSER_ID.into();
        row.provenance = json!({
            "parser": KEYCHAIN_PARSER_ID,
            "locator": "table=legacy-genp;rowid=7"
        });
        row
    }

    fn reference(technique_id: &str) -> AnalysisSecretReference {
        AnalysisSecretReference {
            technique_id: technique_id.into(),
            slot: "safeStoragePassword".into(),
            artifact_id: "artifact".into(),
            field_path: SAFE_STORAGE_FIELD_PATH.into(),
        }
    }

    #[test]
    fn safe_storage_reference_accepts_exact_legacy_target_services() {
        let chrome = resolve_safe_storage_reference(
            &keychain_artifact("Chrome Safe Storage", "CHROME-SECRET"),
            &reference("org.martyrdom.browser.chromium"),
        )
        .unwrap();
        assert_eq!(chrome.expose(), "CHROME-SECRET");
        let slack = resolve_safe_storage_reference(
            &keychain_artifact("Slack Safe Storage", "SLACK-SECRET"),
            &reference("org.martyrdom.chat.electron-secrets"),
        )
        .unwrap();
        assert_eq!(slack.expose(), "SLACK-SECRET");
        assert!(
            resolve_safe_storage_reference(
                &keychain_artifact("Slack Safe Storage", "secret"),
                &reference("org.martyrdom.browser.chromium"),
            )
            .is_err()
        );
        assert!(
            resolve_safe_storage_reference(
                &keychain_artifact("Chrome Safe Storage", "secret"),
                &reference("org.martyrdom.chat.electron-secrets"),
            )
            .is_err()
        );
    }

    #[test]
    fn safe_storage_reference_fails_closed_on_ineligible_artifacts_and_values() {
        let chromium = reference("org.martyrdom.browser.chromium");
        let mut variants = Vec::new();
        let mut wrong = keychain_artifact("Chrome Safe Storage", "secret");
        wrong.artifact_type = "os.system_secret".into();
        variants.push(wrong);
        let mut wrong = keychain_artifact("Chrome Safe Storage", "secret");
        wrong.parser_id = "other".into();
        variants.push(wrong);
        let mut wrong = keychain_artifact("Chrome Safe Storage", "secret");
        wrong.provenance["parser"] = json!("other");
        variants.push(wrong);
        let mut wrong = keychain_artifact("Chrome Safe Storage", "secret");
        wrong.provenance["locator"] = json!("table=genp;rowid=7");
        variants.push(wrong);
        let mut wrong = keychain_artifact("Chrome Safe Storage", "secret");
        wrong.provenance["locator"] = json!("table=legacy-inet;rowid=7");
        variants.push(wrong);
        for (field, value) in [
            ("itemClass", json!("internet-password")),
            ("decryption_state", json!("requires_secret")),
            ("decryption_method", json!("modern-aes-gcm")),
            ("decryption_authenticated", json!(true)),
            ("secretEncoding", json!("base64")),
            ("secret_fields", json!(["secret", "sibling"])),
        ] {
            let mut wrong = keychain_artifact("Chrome Safe Storage", "secret");
            wrong.details["attributes"][field] = value;
            variants.push(wrong);
        }
        for row in variants {
            assert!(resolve_safe_storage_reference(&row, &chromium).is_err());
        }
        for value in [String::new(), "nul\0value".into(), "x".repeat(1025)] {
            assert!(
                resolve_safe_storage_reference(
                    &keychain_artifact("Chrome Safe Storage", &value),
                    &chromium,
                )
                .is_err()
            );
        }
        let mut wrong_path = chromium.clone();
        wrong_path.field_path = "secret".into();
        assert!(
            resolve_safe_storage_reference(
                &keychain_artifact("Chrome Safe Storage", "secret"),
                &wrong_path,
            )
            .is_err()
        );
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
            json!({
                "category": "credential-access",
                "sensitivity": "restricted",
                "attributes": {
                    "account_id": "",
                    "credential_kind": "cached-domain-credential",
                    "dcc2_hash": "HASH-SENTINEL",
                    "target": "https://portal.example.com",
                    "masterkey_guid": "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6",
                    "unlock_methods": ["supplied_prekey"],
                    "last_written_filetime": 42,
                    "future_private_material": "FUTURE-SENTINEL"
                }
            }),
        );
        row.provenance = json!({
            "source": "Policy.vpol",
            "operation": "authenticated recovery",
            "parser": "org.martyrdom.windows.credential-recovery"
        });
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
        assert!(serialized.contains("credential-access"));
        assert!(serialized.contains("restricted"));
        assert_eq!(
            row.details["attributes"]["target"],
            "https://portal.example.com"
        );
        assert_eq!(
            row.details["attributes"]["masterkey_guid"],
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
        );
        assert_eq!(
            row.details["attributes"]["unlock_methods"],
            json!(["supplied_prekey"])
        );
        assert_eq!(row.details["category"], "credential-access");
        assert_eq!(row.details["sensitivity"], "restricted");
        assert_eq!(row.provenance["source"], "Policy.vpol");
        assert_eq!(row.provenance["operation"], "authenticated recovery");
        assert_eq!(
            row.provenance["parser"],
            "org.martyrdom.windows.credential-recovery"
        );
        assert!(serialized.contains("https://portal.example.com"));
        assert!(serialized.contains("5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"));
        assert!(serialized.contains("supplied_prekey"));
        assert!(serialized.contains("Policy.vpol"));
        assert!(serialized.contains("authenticated recovery"));
        assert!(serialized.contains("org.martyrdom.windows.credential-recovery"));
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
            reveal_artifact_secret(
                &artifact(
                    "os.system_secret",
                    json!({"attributes": {"future_material": "FUTURE-SENTINEL"}})
                ),
                "future_material"
            )
            .unwrap()
            .value
            .expose(),
            &Value::String("FUTURE-SENTINEL".into())
        );
    }

    #[test]
    fn wireguard_vpn_config_redacts_declared_secrets_and_supports_one_field_reveal() {
        let mut row = artifact(
            "network.vpn_config",
            json!({"attributes": {
                "vpn_client": "wireguard",
                "tunnel_name": "corp0",
                "address": ["10.8.0.2/32"],
                "private_key": "WG-PRIVATE-KEY-SENTINEL",
                "peers": [{"public_key": "WG-PUBLIC-KEY-SAFE", "endpoint": "vpn.example.test:51820"}],
                "peer_count": 1,
                "preshared_keys": [{"peer_index": 0, "preshared_key": "WG-PSK-SENTINEL"}],
                "secret_fields": ["private_key", "preshared_keys"],
                "decryption_state": "recovered",
                "decryption_authenticated": true
            }}),
        );
        let original = row.clone();
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        assert!(!serialized.contains("WG-PRIVATE-KEY-SENTINEL"));
        assert!(!serialized.contains("WG-PSK-SENTINEL"));
        assert!(serialized.contains("corp0"));
        assert!(serialized.contains("WG-PUBLIC-KEY-SAFE"));
        assert_eq!(row.details["attributes"]["private_key"], REDACTED_VALUE);
        assert_eq!(row.details["attributes"]["preshared_keys"], REDACTED_VALUE);
        assert_eq!(row.details["attributes"]["secret_fields_redacted"], true);

        let revealed_private = reveal_artifact_secret(&original, "/attributes/private_key").unwrap();
        assert_eq!(
            revealed_private.value.expose(),
            &Value::String("WG-PRIVATE-KEY-SENTINEL".into())
        );
        let revealed_psk = reveal_artifact_secret(&original, "/attributes/preshared_keys").unwrap();
        assert_eq!(
            revealed_psk.value.expose(),
            &json!([{"peer_index": 0, "preshared_key": "WG-PSK-SENTINEL"}])
        );
        let revealed_peer_psk =
            reveal_artifact_secret(&original, "/attributes/preshared_keys/0/preshared_key")
                .unwrap();
        assert_eq!(
            revealed_peer_psk.value.expose(),
            &Value::String("WG-PSK-SENTINEL".into())
        );
        assert!(matches!(
            reveal_artifact_secret(&original, "/attributes/tunnel_name"),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn remote_saved_session_redacts_secrets_with_and_without_secret_fields_and_supports_reveal() {
        let mut winscp = artifact(
            "remote.saved_session",
            json!({"attributes": {
                "application": "WinSCP",
                "session_name": "prod-sftp",
                "host_name": "sftp.example.test",
                "port_number": 22,
                "user_name": "alice",
                "fs_protocol": "SFTP",
                "decryption_state": "recovered",
                "password": "WINSCP-PRIMARY-SENTINEL",
                "proxy_password": "WINSCP-PROXY-SENTINEL",
                "tunnel_password": "WINSCP-TUNNEL-SENTINEL",
                "secret_fields": ["password", "proxy_password", "tunnel_password"]
            }}),
        );
        let original = winscp.clone();
        assert!(redact_artifact_for_generic_read(&mut winscp));
        let serialized = serde_json::to_string(&winscp).unwrap();
        assert!(!serialized.contains("WINSCP-PRIMARY-SENTINEL"));
        assert!(!serialized.contains("WINSCP-PROXY-SENTINEL"));
        assert!(!serialized.contains("WINSCP-TUNNEL-SENTINEL"));
        assert!(serialized.contains("prod-sftp"));
        assert!(serialized.contains("sftp.example.test"));
        assert_eq!(winscp.details["attributes"]["password"], REDACTED_VALUE);
        assert_eq!(winscp.details["attributes"]["proxy_password"], REDACTED_VALUE);
        assert_eq!(winscp.details["attributes"]["tunnel_password"], REDACTED_VALUE);

        assert_eq!(
            reveal_artifact_secret(&original, "/attributes/password")
                .unwrap()
                .value
                .expose(),
            &Value::String("WINSCP-PRIMARY-SENTINEL".into())
        );
        assert_eq!(
            reveal_artifact_secret(&original, "/attributes/proxy_password")
                .unwrap()
                .value
                .expose(),
            &Value::String("WINSCP-PROXY-SENTINEL".into())
        );
        assert!(matches!(
            reveal_artifact_secret(&original, "/attributes/host_name"),
            Err(AppError::BadRequest(_))
        ));

        // Defense-in-depth without secret_fields, plus preserve boolean has_encrypted_password.
        let mut mremoteng = artifact(
            "remote.saved_session",
            json!({"attributes": {
                "client": "mRemoteNG",
                "name": "dc01",
                "hostname": "dc01.example.test",
                "port": 3389,
                "protocol": "RDP",
                "username": "admin",
                "has_encrypted_password": true,
                "decryption_state": "decrypted",
                "password": "MREMOTENG-SECRET-SENTINEL"
            }}),
        );
        let mremoteng_orig = mremoteng.clone();
        assert!(redact_artifact_for_generic_read(&mut mremoteng));
        assert_eq!(mremoteng.details["attributes"]["password"], REDACTED_VALUE);
        assert_eq!(mremoteng.details["attributes"]["has_encrypted_password"], true);
        assert_eq!(
            reveal_artifact_secret(&mremoteng_orig, "/attributes/password")
                .unwrap()
                .value
                .expose(),
            &Value::String("MREMOTENG-SECRET-SENTINEL".into())
        );
    }

    #[test]
    fn cloud_rclone_remote_redacts_all_secret_fields_and_supports_one_field_reveal() {
        let mut row = artifact(
            "cloud.rclone_remote",
            json!({"attributes": {
                "remote_name": "prod-s3",
                "remote_type": "s3",
                "endpoint": "https://s3.example.test",
                "bucket": "archive-bucket",
                "config_encrypted": true,
                "decryption_state": "decrypted",
                "pass": "RCLONE-PASS-SENTINEL",
                "password": "RCLONE-PASSWORD-SENTINEL",
                "password2": "RCLONE-PASSWORD2-SENTINEL",
                "secret_access_key": "RCLONE-SAK-SENTINEL",
                "access_key_id": "RCLONE-AKID-SENTINEL",
                "token": "RCLONE-TOKEN-SENTINEL",
                "key_file_pass": "RCLONE-KFP-SENTINEL",
                "client_secret": "RCLONE-CSEC-SENTINEL",
                "refresh_token": "RCLONE-RTOK-SENTINEL",
                "sas_url": "RCLONE-SAS-SENTINEL",
                "service_account_credentials": "RCLONE-SAC-SENTINEL"
            }}),
        );
        let original = row.clone();
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        for sentinel in [
            "RCLONE-PASS-SENTINEL",
            "RCLONE-PASSWORD-SENTINEL",
            "RCLONE-PASSWORD2-SENTINEL",
            "RCLONE-SAK-SENTINEL",
            "RCLONE-AKID-SENTINEL",
            "RCLONE-TOKEN-SENTINEL",
            "RCLONE-KFP-SENTINEL",
            "RCLONE-CSEC-SENTINEL",
            "RCLONE-RTOK-SENTINEL",
            "RCLONE-SAS-SENTINEL",
            "RCLONE-SAC-SENTINEL",
        ] {
            assert!(!serialized.contains(sentinel), "leaked {sentinel}");
        }
        assert!(serialized.contains("prod-s3"));
        assert!(serialized.contains("archive-bucket"));
        assert_eq!(row.details["attributes"]["config_encrypted"], true);
        assert_eq!(row.details["attributes"]["decryption_state"], "decrypted");

        for (field, expected) in [
            ("pass", "RCLONE-PASS-SENTINEL"),
            ("password2", "RCLONE-PASSWORD2-SENTINEL"),
            ("secret_access_key", "RCLONE-SAK-SENTINEL"),
            ("access_key_id", "RCLONE-AKID-SENTINEL"),
            ("key_file_pass", "RCLONE-KFP-SENTINEL"),
            ("client_secret", "RCLONE-CSEC-SENTINEL"),
            ("refresh_token", "RCLONE-RTOK-SENTINEL"),
            ("sas_url", "RCLONE-SAS-SENTINEL"),
            ("service_account_credentials", "RCLONE-SAC-SENTINEL"),
        ] {
            let reveal =
                reveal_artifact_secret(&original, &format!("/attributes/{field}")).unwrap();
            assert_eq!(reveal.value.expose(), &Value::String(expected.into()));
        }
        assert!(matches!(
            reveal_artifact_secret(&original, "/attributes/remote_name"),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn chat_telegram_tdata_redacts_auth_keys_and_supports_one_field_reveal() {
        let mut row = artifact(
            "chat.telegram_tdata",
            json!({"attributes": {
                "decryption_state": "decrypted",
                "tdf_version": 4016000,
                "tdata_root": "Users/alice/AppData/Roaming/Telegram Desktop/tdata",
                "passcode_required": false,
                "auth_keys_recovered": true,
                "account_count": 1,
                "accounts": [{
                    "data_name": "D877F783D5D3EF8C",
                    "user_id": 123456789,
                    "main_dc_id": 2,
                    "dc_ids": [2],
                    "dc_key_fingerprints": [{"dc_id": 2, "key_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]
                }],
                "settings": {"parsed_setting_ids": ["dbiAutoStart"]},
                "auth_keys": [{
                    "account_data_name": "D877F783D5D3EF8C",
                    "user_id": 123456789,
                    "dc_id": 2,
                    "key_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "auth_key_hex": "TG-AUTH-KEY-SENTINEL-256B"
                }],
                "secret_fields": ["auth_keys"]
            }}),
        );
        let original = row.clone();
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        assert!(!serialized.contains("TG-AUTH-KEY-SENTINEL-256B"));
        assert_eq!(row.details["attributes"]["auth_keys"], "[REDACTED]");
        assert_eq!(row.details["attributes"]["secret_fields_redacted"], true);
        assert_eq!(row.details["attributes"]["decryption_state"], "decrypted");
        assert_eq!(row.details["attributes"]["accounts"][0]["user_id"], 123456789);
        assert_eq!(
            row.details["attributes"]["accounts"][0]["dc_key_fingerprints"][0]["key_sha256"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );

        let reveal_whole = reveal_artifact_secret(&original, "/attributes/auth_keys").unwrap();
        assert_eq!(
            reveal_whole.value.expose()[0]["auth_key_hex"],
            "TG-AUTH-KEY-SENTINEL-256B"
        );
        let reveal_leaf =
            reveal_artifact_secret(&original, "/attributes/auth_keys/0/auth_key_hex").unwrap();
        assert_eq!(
            reveal_leaf.value.expose(),
            &Value::String("TG-AUTH-KEY-SENTINEL-256B".into())
        );
        assert!(matches!(
            reveal_artifact_secret(&original, "/attributes/tdata_root"),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn vault_entry_redacts_secrets_and_supports_one_field_reveal() {
        let mut row = artifact(
            "vault.entry",
            json!({"attributes": {
                "vault_format": "bitwarden_desktop_json",
                "decryption_state": "decrypted",
                "title": "Corp Portal",
                "username": "alice@example.test",
                "url": "https://portal.example.test",
                "password": "VAULT-PASSWORD-SENTINEL",
                "notes": "VAULT-NOTES-SENTINEL",
                "totp": "otpauth://totp/Corp?secret=TOTP-SENTINEL",
                "concealed_fields": [{"label": "Recovery PIN", "value": "CONCEALED-SENTINEL"}],
                "card_number": "4111-1111-1111-4242",
                "card_code": "987",
                "ssh_private_key": "SSH-KEY-SENTINEL",
                "custom_fields": [{"name": "API Key", "value": "CUSTOM-FIELD-SENTINEL"}],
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
            }}),
        );
        let original = row.clone();
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        for sentinel in [
            "VAULT-PASSWORD-SENTINEL",
            "VAULT-NOTES-SENTINEL",
            "TOTP-SENTINEL",
            "CONCEALED-SENTINEL",
            "4111-1111-1111-4242",
            "987",
            "SSH-KEY-SENTINEL",
            "CUSTOM-FIELD-SENTINEL",
        ] {
            assert!(!serialized.contains(sentinel), "leaked {sentinel}");
        }
        assert_eq!(row.details["attributes"]["title"], "Corp Portal");
        assert_eq!(row.details["attributes"]["username"], "alice@example.test");
        assert_eq!(row.details["attributes"]["secret_fields_redacted"], true);

        for (field, expected) in [
            ("password", json!("VAULT-PASSWORD-SENTINEL")),
            ("notes", json!("VAULT-NOTES-SENTINEL")),
            ("totp", json!("otpauth://totp/Corp?secret=TOTP-SENTINEL")),
            ("card_number", json!("4111-1111-1111-4242")),
            ("card_code", json!("987")),
            ("ssh_private_key", json!("SSH-KEY-SENTINEL")),
        ] {
            let reveal =
                reveal_artifact_secret(&original, &format!("/attributes/{field}")).unwrap();
            assert_eq!(reveal.value.expose(), &expected);
        }
        let revealed_concealed =
            reveal_artifact_secret(&original, "/attributes/concealed_fields").unwrap();
        assert_eq!(revealed_concealed.value.expose()[0]["value"], "CONCEALED-SENTINEL");
        let revealed_custom =
            reveal_artifact_secret(&original, "/attributes/custom_fields").unwrap();
        assert_eq!(revealed_custom.value.expose()[0]["value"], "CUSTOM-FIELD-SENTINEL");
        assert!(matches!(
            reveal_artifact_secret(&original, "/attributes/title"),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn crypto_wallet_vault_redacts_mnemonics_and_private_keys_with_reveal() {
        let mut row = artifact(
            "crypto.wallet_vault",
            json!({"attributes": {
                "wallet_app": "metamask",
                "extension_id": "nkbihfbeogaeaoehlefnkodbefgpgknn",
                "source_format": "leveldb",
                "decryption_state": "recovered",
                "public_addresses": ["0x1234567890abcdef1234567890abcdef12345678"],
                "mnemonics": ["abandon abandon abandon about"],
                "private_keys": ["0xdeadbeefcafebabe"],
                "secret_fields": ["mnemonics", "private_keys"]
            }}),
        );
        let original = row.clone();
        assert!(redact_artifact_for_generic_read(&mut row));
        let serialized = serde_json::to_string(&row).unwrap();
        assert!(!serialized.contains("abandon abandon abandon about"));
        assert!(!serialized.contains("0xdeadbeefcafebabe"));
        assert_eq!(row.details["attributes"]["mnemonics"], "[REDACTED]");
        assert_eq!(row.details["attributes"]["private_keys"], "[REDACTED]");
        assert_eq!(row.details["attributes"]["wallet_app"], "metamask");
        assert_eq!(
            row.details["attributes"]["public_addresses"][0],
            "0x1234567890abcdef1234567890abcdef12345678"
        );
        assert_eq!(row.details["attributes"]["secret_fields_redacted"], true);

        let mnemonics = reveal_artifact_secret(&original, "/attributes/mnemonics").unwrap();
        assert_eq!(mnemonics.value.expose()[0], "abandon abandon abandon about");
        let keys = reveal_artifact_secret(&original, "/attributes/private_keys").unwrap();
        assert_eq!(keys.value.expose()[0], "0xdeadbeefcafebabe");
        assert!(matches!(
            reveal_artifact_secret(&original, "/attributes/wallet_app"),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn batch5_cli_credentials_and_remote_sessions_redact_all_secrets_with_one_field_reveal() {
        // 1. Azure MSAL token cache
        let mut msal = artifact(
            "app.credential",
            json!({"attributes": {
                "app": "azure_cli",
                "credential_kind": "msal_access_token",
                "source_store": "msal_token_cache_dpapi",
                "username": "alice@contoso.test",
                "realm": "tenant-1",
                "decryption_state": "recovered",
                "secret": "MSAL-ACCESS-TOKEN-SENTINEL",
                "secret_fields": ["secret"]
            }}),
        );
        let msal_orig = msal.clone();
        assert!(redact_artifact_for_generic_read(&mut msal));
        assert!(!serde_json::to_string(&msal).unwrap().contains("MSAL-ACCESS-TOKEN-SENTINEL"));
        assert_eq!(msal.details["attributes"]["secret"], REDACTED_VALUE);
        assert_eq!(msal.details["attributes"]["username"], "alice@contoso.test");
        assert_eq!(
            reveal_artifact_secret(&msal_orig, "/attributes/secret")
                .unwrap()
                .value
                .expose(),
            "MSAL-ACCESS-TOKEN-SENTINEL"
        );
        assert!(matches!(
            reveal_artifact_secret(&msal_orig, "/attributes/username"),
            Err(AppError::BadRequest(_))
        ));

        // 2. AWS CLI credentials
        let mut aws = artifact(
            "app.credential",
            json!({"attributes": {
                "app": "aws_cli",
                "credential_kind": "aws_credentials_profile",
                "source_store": "aws_credentials_ini",
                "profile_name": "prod",
                "region": "us-east-1",
                "decryption_state": "plaintext",
                "aws_secret_access_key": "AWS-SECRET-KEY-SENTINEL",
                "aws_session_token": "AWS-SESSION-TOKEN-SENTINEL",
                "secret_fields": ["aws_secret_access_key", "aws_session_token"]
            }}),
        );
        let aws_orig = aws.clone();
        assert!(redact_artifact_for_generic_read(&mut aws));
        let aws_json = serde_json::to_string(&aws).unwrap();
        assert!(!aws_json.contains("AWS-SECRET-KEY-SENTINEL"));
        assert!(!aws_json.contains("AWS-SESSION-TOKEN-SENTINEL"));
        assert_eq!(aws.details["attributes"]["aws_secret_access_key"], REDACTED_VALUE);
        assert_eq!(aws.details["attributes"]["aws_session_token"], REDACTED_VALUE);
        assert_eq!(aws.details["attributes"]["profile_name"], "prod");
        assert_eq!(
            reveal_artifact_secret(&aws_orig, "/attributes/aws_secret_access_key")
                .unwrap()
                .value
                .expose(),
            "AWS-SECRET-KEY-SENTINEL"
        );
        assert_eq!(
            reveal_artifact_secret(&aws_orig, "/attributes/aws_session_token")
                .unwrap()
                .value
                .expose(),
            "AWS-SESSION-TOKEN-SENTINEL"
        );

        // 3. Kubernetes kubeconfig
        let mut kube = artifact(
            "app.credential",
            json!({"attributes": {
                "app": "kubernetes",
                "credential_kind": "kubeconfig_user",
                "source_store": "kubeconfig_yaml",
                "cluster_name": "prod-cluster",
                "context_name": "prod-ctx",
                "server": "https://k8s.example.test:6443",
                "token": "KUBE-TOKEN-SENTINEL",
                "client_key_data": "KUBE-CLIENT-KEY-SENTINEL",
                "password": "KUBE-PASSWORD-SENTINEL",
                "secret_fields": ["token", "client_key_data", "password"]
            }}),
        );
        let kube_orig = kube.clone();
        assert!(redact_artifact_for_generic_read(&mut kube));
        let kube_json = serde_json::to_string(&kube).unwrap();
        assert!(!kube_json.contains("KUBE-TOKEN-SENTINEL"));
        assert!(!kube_json.contains("KUBE-CLIENT-KEY-SENTINEL"));
        assert!(!kube_json.contains("KUBE-PASSWORD-SENTINEL"));
        assert_eq!(kube.details["attributes"]["cluster_name"], "prod-cluster");
        for (field, expected) in [
            ("token", "KUBE-TOKEN-SENTINEL"),
            ("client_key_data", "KUBE-CLIENT-KEY-SENTINEL"),
            ("password", "KUBE-PASSWORD-SENTINEL"),
        ] {
            assert_eq!(
                reveal_artifact_secret(&kube_orig, &format!("/attributes/{field}"))
                    .unwrap()
                    .value
                    .expose(),
                expected
            );
        }

        // 4. Git credentials & MobaXterm credentials
        let mut git = artifact(
            "app.credential",
            json!({"attributes": {
                "app": "git",
                "credential_kind": "git_credential_store",
                "source_store": "git_credentials_file",
                "scheme": "https",
                "host": "git.example.test",
                "username": "alice",
                "secret": "GIT-PAT-SENTINEL",
                "secret_fields": ["secret"]
            }}),
        );
        let git_orig = git.clone();
        assert!(redact_artifact_for_generic_read(&mut git));
        assert!(!serde_json::to_string(&git).unwrap().contains("GIT-PAT-SENTINEL"));
        assert_eq!(git.details["attributes"]["host"], "git.example.test");
        assert_eq!(
            reveal_artifact_secret(&git_orig, "/attributes/secret")
                .unwrap()
                .value
                .expose(),
            "GIT-PAT-SENTINEL"
        );

        let mut moba = artifact(
            "app.credential",
            json!({"attributes": {
                "app": "mobaxterm",
                "credential_kind": "password",
                "source_store": "mobaxterm_ini",
                "entry_name": "bastion@10.0.0.5",
                "decryption_state": "recovered",
                "secret": "MOBA-PW-SENTINEL",
                "secret_fields": ["secret"]
            }}),
        );
        let moba_orig = moba.clone();
        assert!(redact_artifact_for_generic_read(&mut moba));
        assert!(!serde_json::to_string(&moba).unwrap().contains("MOBA-PW-SENTINEL"));
        assert_eq!(moba.details["attributes"]["entry_name"], "bastion@10.0.0.5");
        assert_eq!(
            reveal_artifact_secret(&moba_orig, "/attributes/secret")
                .unwrap()
                .value
                .expose(),
            "MOBA-PW-SENTINEL"
        );

        // 5. RDCMan / FileZilla remote.saved_session
        let mut rdc = artifact(
            "remote.saved_session",
            json!({"attributes": {
                "client": "RDCMan",
                "name": "DC01",
                "hostname": "dc01.corp.local",
                "username": "admin",
                "password": "RDCMAN-PW-SENTINEL",
                "decryption_state": "decrypted",
                "secret_fields": ["password"]
            }}),
        );
        let rdc_orig = rdc.clone();
        assert!(redact_artifact_for_generic_read(&mut rdc));
        assert!(!serde_json::to_string(&rdc).unwrap().contains("RDCMAN-PW-SENTINEL"));
        assert_eq!(rdc.details["attributes"]["password"], REDACTED_VALUE);
        assert_eq!(rdc.details["attributes"]["hostname"], "dc01.corp.local");
        assert_eq!(
            reveal_artifact_secret(&rdc_orig, "/attributes/password")
                .unwrap()
                .value
                .expose(),
            "RDCMAN-PW-SENTINEL"
        );
    }
}
