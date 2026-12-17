use std::{
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use keepass::{
    DatabaseKey,
    config::DatabaseVersion,
    db::{Database, GroupRef, fields},
};

use crate::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, PluginError, Provenance, RecoveryConfig,
    RecoveryStats, SecretText, VaultEntryAttributes, preflight::validate_header,
};

pub trait ArtifactSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError>;
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<RecoveryStats, PluginError> {
    check(cancelled)?;
    if config.password.is_none() && input.companions.is_empty() {
        return Err(PluginError::MissingCredential);
    }
    if input.companions.len() > 1 {
        return Err(PluginError::MissingCredential);
    }
    let mut database = open_regular(&input.staged_path, config.max_input_bytes)?;
    let size = database.metadata()?.len();
    let mut header = vec![0u8; (size.min(1024 * 1024)) as usize];
    database.read_exact(&mut header)?;
    let version = validate_header(&header)?;
    drop(header);
    check(cancelled)?;

    let mut key = DatabaseKey::new();
    if let Some(password) = &config.password {
        key = key.with_password(password.as_str());
    }
    let mut keyfile_holder = None;
    if let Some(path) = input.companions.first() {
        let mut keyfile = open_regular(path, crate::model::HARD_MAX_KEYFILE_BYTES)?;
        key = key
            .with_keyfile(&mut keyfile)
            .map_err(|_| PluginError::AuthenticationFailed)?;
        keyfile_holder = Some(keyfile);
    }
    database.seek(SeekFrom::Start(0))?;
    let mut database_reader = BufReader::with_capacity(64 * 1024, database);
    let db = Database::open(&mut database_reader, key)
        .map_err(|_| PluginError::AuthenticationFailed)?;
    check(cancelled)?;
    let actual_version = match db.config.version {
        DatabaseVersion::KDB3(minor) => format!("3.{minor}"),
        DatabaseVersion::KDB4(minor) => format!("4.{minor}"),
        _ => return Err(PluginError::UnsupportedDatabase),
    };
    if actual_version != version {
        return Err(PluginError::UnsupportedDatabase);
    }
    let source = safe_source(input);
    let mut state = WalkState {
        config,
        cancelled,
        sink,
        input_id: &input.input_id,
        source: &source,
        version: &version,
        stats: RecoveryStats {
            bytes_read: size,
            ..Default::default()
        },
        total_field_bytes: 0,
    };
    let root = db.root();
    let mut path = Vec::new();
    if !root.name.is_empty() {
        path.push(bounded_public(&root.name, 4096)?);
    }
    walk_group(root, &mut path, 0, &mut state)?;
    drop(keyfile_holder);
    check(cancelled)?;
    Ok(state.stats)
}

struct WalkState<'a> {
    config: &'a RecoveryConfig,
    cancelled: &'a AtomicBool,
    sink: &'a mut dyn ArtifactSink,
    input_id: &'a str,
    source: &'a str,
    version: &'a str,
    stats: RecoveryStats,
    total_field_bytes: u64,
}

fn walk_group(
    group: GroupRef<'_>,
    path: &mut Vec<String>,
    depth: usize,
    state: &mut WalkState<'_>,
) -> Result<(), PluginError> {
    if depth > 128 {
        return Err(PluginError::OutputLimit);
    }
    for entry in group.entries() {
        check(state.cancelled)?;
        if state.stats.entries >= state.config.max_entries {
            return Err(PluginError::OutputLimit);
        }
        let title = secret_field(entry.get(fields::TITLE), state)?;
        let username = secret_field(entry.get(fields::USERNAME), state)?;
        let password = secret_field(entry.get(fields::PASSWORD), state)?;
        let url = secret_field(entry.get(fields::URL), state)?;
        let notes = secret_field(entry.get(fields::NOTES), state)?;
        // Every standard field below is obtained only after authenticated KDBX
        // decryption. Titles and URLs can themselves disclose account/service
        // relationships, private hosts, or recovery targets, so they must use
        // the same explicit reveal boundary as usernames and passwords.
        let mut secret_fields = Vec::new();
        if title.is_some() {
            secret_fields.push("title");
        }
        if username.is_some() {
            secret_fields.push("username");
        }
        if password.is_some() {
            secret_fields.push("password");
        }
        if url.is_some() {
            secret_fields.push("url");
        }
        if notes.is_some() {
            secret_fields.push("notes");
        }
        let tags = entry
            .tags
            .iter()
            .take(1024)
            .map(|value| bounded_public(value, 4096))
            .collect::<Result<Vec<_>, _>>()?;
        let created_at = entry.times.creation.map(|value| value.to_string());
        let modified_at = entry.times.last_modification.map(|value| value.to_string());
        let expires_at =
            (entry.times.expires == Some(true)).then(|| entry.times.expiry.to_string());
        let custom_field_count = entry
            .fields
            .keys()
            .filter(|key| !fields::KNOWN_FIELDS.contains(&key.as_str()))
            .count() as u64;
        let artifact = Artifact {
            artifact_type: "password.vault_entry",
            category: "identity",
            attributes: VaultEntryAttributes {
                state: "recovered",
                database_version: state.version.to_owned(),
                group_path: path.clone(),
                entry_uuid: entry.id().to_string(),
                title,
                username,
                password,
                url,
                notes,
                tags,
                created_at,
                modified_at,
                expires_at,
                attachment_count: entry.attachments_named().count() as u64,
                custom_field_count,
                authentication_verified: true,
                secret_fields,
            },
            provenance: Provenance {
                source: state.source.to_owned(),
                input_id: state.input_id.to_owned(),
                parser: PLUGIN_ID,
                parser_version: PLUGIN_VERSION,
                operation: "authenticated_kdbx_recovery",
            },
            sensitivity: "restricted",
        };
        state.sink.artifact(state.input_id, artifact)?;
        state.stats.entries += 1;
        state.stats.artifacts += 1;
    }
    for child in group.groups() {
        let name = bounded_public(&child.name, 4096)?;
        path.push(name);
        walk_group(child, path, depth + 1, state)?;
        path.pop();
    }
    Ok(())
}

fn secret_field(
    value: Option<&str>,
    state: &mut WalkState<'_>,
) -> Result<Option<SecretText>, PluginError> {
    let Some(value) = value else { return Ok(None) };
    if value.len() > state.config.max_field_bytes {
        return Err(PluginError::OutputLimit);
    }
    state.total_field_bytes = state
        .total_field_bytes
        .checked_add(value.len() as u64)
        .ok_or(PluginError::OutputLimit)?;
    if state.total_field_bytes > state.config.max_total_field_bytes {
        return Err(PluginError::OutputLimit);
    }
    Ok(Some(SecretText::new(value.to_owned())))
}

fn bounded_public(value: &str, max: usize) -> Result<String, PluginError> {
    if value.len() > max || value.chars().any(char::is_control) {
        Err(PluginError::OutputLimit)
    } else {
        Ok(value.to_owned())
    }
}
fn safe_source(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .and_then(serde_json::Value::as_str)
        .filter(|v| v.len() <= 4096 && !v.chars().any(char::is_control))
        .unwrap_or("staged KeePass database")
        .to_owned()
}
fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn open_regular(path: &Path, max: u64) -> Result<File, PluginError> {
    use std::os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    };
    let before = std::fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() || !before.is_file() || before.len() == 0 {
        return Err(PluginError::UnsupportedInput);
    }
    if before.len() > max {
        return Err(PluginError::InputLimit);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let after = file.metadata()?;
    if !after.is_file()
        || after.len() != before.len()
        || after.dev() != before.dev()
        || after.ino() != before.ino()
    {
        return Err(PluginError::UnsupportedInput);
    }
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(file)
}
#[cfg(not(unix))]
fn open_regular(_path: &Path, _max: u64) -> Result<File, PluginError> {
    Err(PluginError::UnsupportedInput)
}
