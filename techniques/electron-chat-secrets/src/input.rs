use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use martyrdom_linux_keyrings::MAX_KEYRING_BYTES;
use serde_json::Value;

use crate::model::{InputMessage, MAX_CONFIG_BYTES, ParseConfig, PluginError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    Discord,
    Signal,
    Slack,
    Teams,
    Zoom,
}

impl App {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discord => "discord",
            Self::Signal => "signal",
            Self::Slack => "slack",
            Self::Teams => "teams",
            Self::Zoom => "zoom",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Cookies,
    Logins,
    LevelDb,
    SignalConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    pub app: App,
    pub kind: Kind,
}

pub fn classify(input: &InputMessage) -> Option<Classification> {
    let source = source_path(input);
    let lower = source.to_ascii_lowercase();
    let basename = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| input.staged_path.file_name().and_then(|v| v.to_str()))
        .unwrap_or_default();
    let app = input
        .metadata
        .get("electron_app")
        .or_else(|| input.metadata.get("electronApp"))
        .and_then(Value::as_str)
        .and_then(app_name)
        .or_else(|| app_from_path(&lower))?;
    let kind = if basename.eq_ignore_ascii_case("Cookies")
        || basename.eq_ignore_ascii_case("Network Cookies")
    {
        Kind::Cookies
    } else if basename.eq_ignore_ascii_case("Login Data") {
        Kind::Logins
    } else if basename.eq_ignore_ascii_case("CURRENT") && lower.contains("/local storage/leveldb/")
    {
        Kind::LevelDb
    } else if app == App::Signal && basename.eq_ignore_ascii_case("config.json") {
        Kind::SignalConfig
    } else {
        return None;
    };
    Some(Classification { app, kind })
}

fn app_name(value: &str) -> Option<App> {
    match value.to_ascii_lowercase().as_str() {
        "discord" | "discordcanary" | "discordptb" => Some(App::Discord),
        "signal" => Some(App::Signal),
        "slack" => Some(App::Slack),
        "teams" | "microsoft teams" => Some(App::Teams),
        "zoom" | "zoom.us" => Some(App::Zoom),
        _ => None,
    }
}

fn app_from_path(path: &str) -> Option<App> {
    if path.contains("/discordcanary/")
        || path.contains("/discordptb/")
        || path.contains("/discord/")
    {
        Some(App::Discord)
    } else if path.contains("/signal/") {
        Some(App::Signal)
    } else if path.contains("/slack/") {
        Some(App::Slack)
    } else if path.contains("/microsoft/teams/") || path.contains("/microsoft teams/") {
        Some(App::Teams)
    } else if path.contains("/zoom.us/") || path.contains("/zoom/") {
        Some(App::Zoom)
    } else {
        None
    }
}

pub fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
        .replace('\\', "/")
}

pub fn profile_path(input: &InputMessage, app: App) -> String {
    if let Some(value) = input
        .metadata
        .get("profile_path")
        .or_else(|| input.metadata.get("profilePath"))
        .or_else(|| input.metadata.get("electron_profile_root"))
        .and_then(Value::as_str)
    {
        return value.replace('\\', "/");
    }
    let source = source_path(input);
    let lower = source.to_ascii_lowercase();
    let needles: &[&str] = match app {
        App::Discord => &["/discord/", "/discordcanary/", "/discordptb/"],
        App::Signal => &["/signal/"],
        App::Slack => &["/slack/"],
        App::Teams => &["/microsoft/teams/", "/microsoft teams/"],
        App::Zoom => &["/zoom.us/", "/zoom/"],
    };
    for needle in needles {
        if let Some(index) = lower.find(needle) {
            return source[..index + needle.len() - 1].to_owned();
        }
    }
    source
        .rsplit_once('/')
        .map(|(parent, _)| parent.to_owned())
        .unwrap_or(source)
}

pub struct ValidatedInput {
    pub classification: Classification,
    pub local_state: PathBuf,
    pub sqlite_wal: Option<PathBuf>,
    pub sqlite_shm: Option<PathBuf>,
    pub leveldb_members: Vec<PathBuf>,
    pub signal_db: Option<PathBuf>,
    pub signal_db_wal: Option<PathBuf>,
    pub signal_db_shm: Option<PathBuf>,
    pub total_bytes: u64,
}

pub fn validate(input: &InputMessage, config: ParseConfig) -> Result<ValidatedInput, PluginError> {
    let classification =
        classify(input).ok_or_else(|| PluginError::UnsupportedInput(source_path(input)))?;
    let primary_meta = fs::symlink_metadata(&input.staged_path)?;
    let primary_limit = if classification.kind == Kind::SignalConfig {
        MAX_CONFIG_BYTES.min(config.max_input_bytes)
    } else {
        config.max_input_bytes
    };
    if !primary_meta.is_file() {
        return Err(PluginError::UnsupportedInput(
            "primary is not a regular file".into(),
        ));
    }
    if primary_meta.len() > primary_limit {
        return Err(PluginError::InputTooLarge {
            actual: primary_meta.len(),
            limit: primary_limit,
        });
    }
    let parent = input
        .staged_path
        .parent()
        .ok_or_else(|| PluginError::UnsafeCompanions("primary has no staging directory".into()))?;
    let mut names = BTreeMap::<String, PathBuf>::new();
    let mut total = primary_meta.len();
    for companion in &input.companions {
        let meta = fs::symlink_metadata(companion)?;
        if !meta.file_type().is_file() {
            return Err(PluginError::UnsafeCompanions(
                "companions must be regular files".into(),
            ));
        }
        if companion.parent() != Some(parent) {
            return Err(PluginError::UnsafeCompanions(
                "all companions must share the primary staging directory".into(),
            ));
        }
        if meta.len() > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: meta.len(),
                limit: config.max_input_bytes,
            });
        }
        total = total
            .checked_add(meta.len())
            .ok_or(PluginError::InputSetTooLarge {
                actual: u64::MAX,
                limit: config.max_total_bytes,
            })?;
        if total > config.max_total_bytes {
            return Err(PluginError::InputSetTooLarge {
                actual: total,
                limit: config.max_total_bytes,
            });
        }
        let name = companion
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| {
                PluginError::UnsafeCompanions("companion filename is not UTF-8".into())
            })?;
        let key = name.to_ascii_lowercase();
        if names.insert(key, companion.clone()).is_some() {
            return Err(PluginError::UnsafeCompanions(
                "duplicate or case-colliding companion basename".into(),
            ));
        }
    }
    let local_state = take_required(&mut names, "local state")?;
    validate_local_state(&local_state)?;
    let dpapi_masterkeys = names
        .keys()
        .filter(|name| crate::dpapi::is_guid(name.trim_matches(['{', '}'])))
        .cloned()
        .collect::<Vec<_>>();
    if dpapi_masterkeys.len() > 1 {
        return Err(PluginError::UnsafeCompanions(
            "multiple DPAPI master-key companions were supplied".into(),
        ));
    }
    for name in dpapi_masterkeys {
        names.remove(&name);
    }
    let keyrings = names
        .keys()
        .filter(|name| name.ends_with(".keyring") || name.ends_with(".kwl"))
        .cloned()
        .collect::<Vec<_>>();
    let salts = names
        .keys()
        .filter(|name| name.ends_with(".salt"))
        .cloned()
        .collect::<Vec<_>>();
    if keyrings.len() > 1 || salts.len() > 1 {
        return Err(PluginError::UnsafeCompanions(
            "multiple Linux keyring wallet or salt companions were supplied".into(),
        ));
    }
    if let Some(name) = keyrings.first() {
        let path = names.remove(name).expect("known keyring companion");
        let size = fs::metadata(path)?.len();
        if size > MAX_KEYRING_BYTES as u64 {
            return Err(PluginError::InputTooLarge {
                actual: size,
                limit: MAX_KEYRING_BYTES as u64,
            });
        }
    }
    if let Some(salt_name) = salts.first() {
        let wallet_name = keyrings.first().ok_or_else(|| {
            PluginError::UnsafeCompanions("KWallet salt was supplied without a wallet".into())
        })?;
        if !wallet_name.ends_with(".kwl")
            || wallet_name.strip_suffix(".kwl") != salt_name.strip_suffix(".salt")
        {
            return Err(PluginError::UnsafeCompanions(
                "KWallet wallet and salt basenames do not match".into(),
            ));
        }
        let salt = names
            .remove(salt_name)
            .expect("known KWallet salt companion");
        let size = fs::metadata(salt)?.len();
        if size != 56 {
            return Err(PluginError::UnsafeCompanions(
                "KWallet PBKDF2 salt must be exactly 56 bytes".into(),
            ));
        }
    }
    let mut result = ValidatedInput {
        classification,
        local_state,
        sqlite_wal: None,
        sqlite_shm: None,
        leveldb_members: Vec::new(),
        signal_db: None,
        signal_db_wal: None,
        signal_db_shm: None,
        total_bytes: total,
    };
    match classification.kind {
        Kind::Cookies | Kind::Logins => validate_sqlite_companions(input, &mut names, &mut result)?,
        Kind::LevelDb => validate_leveldb_group(input, &mut names, &mut result)?,
        Kind::SignalConfig => validate_signal_group(&mut names, &mut result)?,
    }
    if !names.is_empty() {
        return Err(PluginError::UnsafeCompanions(
            "unknown companion in atomic input group".into(),
        ));
    }
    Ok(result)
}

fn take_required(
    names: &mut BTreeMap<String, PathBuf>,
    name: &str,
) -> Result<PathBuf, PluginError> {
    names.remove(name).ok_or_else(|| {
        PluginError::UnsafeCompanions(format!("required companion {name:?} is missing"))
    })
}

fn validate_local_state(path: &Path) -> Result<(), PluginError> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(PluginError::InputTooLarge {
            actual: meta.len(),
            limit: MAX_CONFIG_BYTES,
        });
    }
    let bytes = fs::read(path)?;
    if bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        != Some(b'{')
    {
        return Err(PluginError::Json);
    }
    serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).map_err(|_| PluginError::Json)?;
    Ok(())
}

fn validate_sqlite_companions(
    input: &InputMessage,
    names: &mut BTreeMap<String, PathBuf>,
    result: &mut ValidatedInput,
) -> Result<(), PluginError> {
    let basename = input
        .staged_path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(|| PluginError::UnsafeCompanions("primary filename is not UTF-8".into()))?
        .to_ascii_lowercase();
    result.sqlite_wal = names.remove(&format!("{basename}-wal"));
    result.sqlite_shm = names.remove(&format!("{basename}-shm"));
    if result.sqlite_shm.is_some() && result.sqlite_wal.is_none() {
        return Err(PluginError::UnsafeCompanions(
            "SQLite SHM was supplied without its WAL".into(),
        ));
    }
    Ok(())
}

fn validate_signal_group(
    names: &mut BTreeMap<String, PathBuf>,
    result: &mut ValidatedInput,
) -> Result<(), PluginError> {
    result.signal_db = names.remove("db.sqlite");
    result.signal_db_wal = names.remove("db.sqlite-wal");
    result.signal_db_shm = names.remove("db.sqlite-shm");
    if (result.signal_db_wal.is_some() || result.signal_db_shm.is_some())
        && result.signal_db.is_none()
    {
        return Err(PluginError::UnsafeCompanions(
            "Signal WAL/SHM was supplied without db.sqlite".into(),
        ));
    }
    if result.signal_db_shm.is_some() && result.signal_db_wal.is_none() {
        return Err(PluginError::UnsafeCompanions(
            "Signal SHM was supplied without its WAL".into(),
        ));
    }
    Ok(())
}

fn validate_leveldb_group(
    input: &InputMessage,
    names: &mut BTreeMap<String, PathBuf>,
    result: &mut ValidatedInput,
) -> Result<(), PluginError> {
    let current = fs::read(&input.staged_path)?;
    if current.len() > 4096 {
        return Err(PluginError::InputTooLarge {
            actual: current.len() as u64,
            limit: 4096,
        });
    }
    let manifest = std::str::from_utf8(&current)
        .map_err(|_| PluginError::UnsafeCompanions("LevelDB CURRENT is not UTF-8".into()))?
        .trim();
    if !manifest.starts_with("MANIFEST-")
        || manifest.len() > 64
        || !manifest[9..].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(PluginError::UnsafeCompanions(
            "LevelDB CURRENT did not name a bounded MANIFEST-N file".into(),
        ));
    }
    take_required(names, &manifest.to_ascii_lowercase())?;
    for optional in ["log", "log.old", "lock"] {
        names.remove(optional);
    }
    let member_names = names
        .keys()
        .filter(|name| name.ends_with(".log") || name.ends_with(".ldb") || name.ends_with(".sst"))
        .cloned()
        .collect::<Vec<_>>();
    for name in member_names {
        if let Some(path) = names.remove(&name) {
            result.leveldb_members.push(path);
        }
    }
    if result.leveldb_members.is_empty() {
        return Err(PluginError::UnsafeCompanions(
            "LevelDB group contained no .log/.ldb/.sst data members".into(),
        ));
    }
    result.leveldb_members.sort();
    if result.leveldb_members.len() > 4096 {
        return Err(PluginError::UnsafeCompanions(
            "LevelDB group exceeded the file-count limit".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classifies_only_app_scoped_store_primaries() {
        let input = InputMessage {
            input_id: "x".into(),
            object_id: None,
            staged_path: "CURRENT".into(),
            companions: vec![],
            metadata: serde_json::Map::from_iter([(
                "source_path".into(),
                json!("/home/a/.config/discord/Local Storage/leveldb/CURRENT"),
            )]),
        };
        assert_eq!(
            classify(&input),
            Some(Classification {
                app: App::Discord,
                kind: Kind::LevelDb
            })
        );
        let mut native = input.clone();
        native.metadata.insert(
            "source_path".into(),
            json!("/Users/a/Library/Application Support/zoom.us/data/a.encks.db"),
        );
        native.staged_path = "a.encks.db".into();
        assert!(classify(&native).is_none());
    }
}
