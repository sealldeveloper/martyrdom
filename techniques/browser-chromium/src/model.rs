use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_BOOKMARK_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_JSON_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_SESSION_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;

#[derive(Debug, Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Provenance {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rowid: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_pointer: Option<String>,
    pub parser: String,
    pub parser_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_artifacts: u64,
    pub max_input_bytes: u64,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_artifacts: (i64::MAX - 1) as u64,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            progress_interval: 1_000,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Self {
        let mut config = Self::default();
        if let Some(value) = value.get("maxArtifacts").and_then(Value::as_u64) {
            config.max_artifacts = value.clamp(1, HARD_MAX_ARTIFACTS);
        }
        if let Some(value) = value.get("maxInputBytes").and_then(Value::as_u64) {
            config.max_input_bytes = value.clamp(1, HARD_MAX_INPUT_BYTES);
        }
        if let Some(value) = value.get("progressInterval").and_then(Value::as_u64) {
            config.progress_interval = value.clamp(1, 100_000);
        }
        config
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub tables: BTreeMap<String, u64>,
}

impl ParseStats {
    pub fn record(&mut self, table: &str) {
        self.artifacts += 1;
        *self.tables.entry(table.to_owned()).or_default() += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("corrupt or unsupported SQLite database: {0}")]
    CorruptDatabase(String),
    #[error("malformed Bookmarks JSON: {0}")]
    MalformedBookmarks(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::CorruptDatabase(_) => "CORRUPT_DATABASE",
            Self::MalformedBookmarks(_) => "MALFORMED_BOOKMARKS",
            Self::Io(_) => "IO_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_))
    }
}

pub fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

pub fn browser_context(input: &InputMessage) -> Map<String, Value> {
    let source_path = metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| input.staged_path.display().to_string());
    let lower = source_path.to_ascii_lowercase();
    let browser = metadata_string(&input.metadata, &["browser", "browser_name", "browserName"])
        .unwrap_or_else(|| {
            if is_edge_path(&lower) {
                "Microsoft Edge".to_owned()
            } else if is_brave_path(&lower) {
                "Brave".to_owned()
            } else if is_vivaldi_path(&lower) {
                "Vivaldi".to_owned()
            } else if is_epic_path(&lower) {
                "Epic Privacy Browser".to_owned()
            } else if is_opera_gx_path(&lower) {
                "Opera GX".to_owned()
            } else if is_opera_path(&lower) {
                "Opera".to_owned()
            } else if is_arc_path(&lower) {
                "Arc".to_owned()
            } else if yandex_profile_path(&source_path) {
                "Yandex Browser".to_owned()
            } else if is_google_chrome_path(&lower) {
                "Google Chrome".to_owned()
            } else {
                "Chromium".to_owned()
            }
        });
    let inferred_profile = infer_profile(&source_path);
    let profile = metadata_string(&input.metadata, &["profile", "profile_name", "profileName"])
        .or_else(|| inferred_profile.clone())
        .unwrap_or_else(|| "unknown".to_owned());
    let profile_path = metadata_string(
        &input.metadata,
        &["profile_path", "profilePath", "source_root", "sourceRoot"],
    )
    .or_else(|| {
        profile_root_from_source(&source_path, inferred_profile.as_deref().or(Some(&profile)))
    });

    let mut context = Map::new();
    context.insert("browser_family".into(), Value::String("chromium".into()));
    context.insert("browser".into(), Value::String(browser));
    context.insert("profile".into(), Value::String(profile.clone()));
    context.insert("profile_name".into(), Value::String(profile));
    if let Some(profile_path) = profile_path {
        context.insert("profile_path".into(), Value::String(profile_path));
    }
    context.insert("source_path".into(), Value::String(source_path));
    context.insert(
        "staged_companion_count".into(),
        Value::from(input.companions.len() as u64),
    );
    if let Some(object_id) = &input.object_id {
        context.insert("source_object_id".into(), object_id.clone());
    }
    context
}

fn is_edge_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.contains("/microsoft/edge/")
        || normalized.contains("/microsoft edge/")
        || normalized.contains("/edge/user data/")
        || normalized.contains("/com.microsoft.emmx/")
}

fn is_brave_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.contains("/bravesoftware/brave-browser/")
        || normalized.contains("/brave-browser/")
        || normalized.contains("/brave/user data/")
        || normalized.contains("/com.brave.browser/")
}

fn is_vivaldi_path(path: &str) -> bool {
    path.replace('\\', "/").contains("/vivaldi/")
}

fn is_epic_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.contains("/appdata/local/epic privacy browser/user data/")
        || normalized.contains("/library/application support/hiddenreflex/epic/")
}

fn is_opera_gx_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.contains("/appdata/roaming/opera software/opera gx stable/")
        || normalized.contains("/library/application support/com.operasoftware.operagx/")
}

fn is_opera_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.contains("/opera software/opera stable/")
        || normalized.contains("/library/application support/com.operasoftware.opera/")
        || normalized.contains("/.config/opera/")
        || normalized.contains("/com.opera.browser/")
}

fn is_arc_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.contains("/library/application support/arc/user data/")
        || normalized.contains("/appdata/local/packages/thebrowsercompany.arc_ttt1ap7aakyb4/localcache/local/arc/user data/")
}

// The vendor roots and the immediate Default/Profile N child are both required;
// a generic User Data directory or a pathname containing "yandex" is not proof.
pub(crate) fn yandex_profile_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let roots = [
        "/appdata/local/yandex/yandexbrowser/user data/",
        "/library/application support/yandex/yandexbrowser/",
        "/.cache/yandex-browser/",
    ];
    roots.iter().any(|root| {
        let Some(index) = lower.find(root) else { return false };
        let prefix = &lower[..index];
        let Some((home, user)) = prefix.rsplit_once('/') else { return false };
        let expected_home = if *root == "/.cache/yandex-browser/" { "/home" } else { "/users" };
        if !home.ends_with(expected_home) || user.is_empty() || matches!(user, "." | "..") {
            return false;
        }
        let tail = &normalized[index + root.len()..];
        // Chromium Local State lives in the vendor root rather than a profile.
        if tail.eq_ignore_ascii_case("Local State") { return true; }
        let Some((profile, artifact)) = tail.split_once('/') else { return false };
        let valid = profile.eq_ignore_ascii_case("Default")
            || profile.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("Profile "))
                && profile[8..].parse::<u32>().is_ok();
        valid && !artifact.is_empty() && !artifact.split('/').any(|part| part == ".." || part == ".")
    })
}

fn is_google_chrome_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.contains("/google/chrome/")
        || normalized.contains("/google chrome/")
        || normalized.contains("/google-chrome/")
        || normalized.contains("/chrome/user data/")
        || normalized.contains("/com.android.chrome/")
}

fn infer_profile(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    if is_opera_gx_path(&normalized.to_ascii_lowercase()) {
        if normalized.to_ascii_lowercase().contains("/opera gx stable/") {
            return Some("Opera GX Stable".into());
        }
        // Opera GX on macOS stores the Chromium profile at the application-support root.
        return Some("com.operasoftware.OperaGX".into());
    }
    if normalized.to_ascii_lowercase().contains("/opera software/opera stable/") {
        return Some("Opera Stable".into());
    }
    if normalized.to_ascii_lowercase().contains("/library/application support/com.operasoftware.opera/") {
        return Some("com.operasoftware.Opera".into());
    }
    normalized
        .split('/')
        .rev()
        .skip(1)
        .find(|component| {
            component.eq_ignore_ascii_case("Default")
                || starts_with_ignore_ascii_case(component, "Profile ")
                || starts_with_ignore_ascii_case(component, "Guest Profile")
                || starts_with_ignore_ascii_case(component, "System Profile")
        })
        .map(ToOwned::to_owned)
}

fn profile_root_from_source(path: &str, profile: Option<&str>) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let profile = profile.filter(|value| !value.eq_ignore_ascii_case("unknown"))?;
    let components = normalized
        .split('/')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    let index = components
        .iter()
        .rposition(|component| component.eq_ignore_ascii_case(profile))?;
    let joined = components[..=index].join("/");
    if normalized.starts_with("//") {
        Some(format!("//{joined}"))
    } else if normalized.starts_with('/') {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(prefix))
}

pub fn extend_attributes(target: &mut Map<String, Value>, context: &Map<String, Value>) {
    for (key, value) in context {
        target.entry(key.clone()).or_insert_with(|| value.clone());
    }
}

pub fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

pub fn provenance(
    input: &InputMessage,
    table: Option<&str>,
    rowid: Option<Value>,
    schema_version: Option<i64>,
    json_pointer: Option<String>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        table: table.map(ToOwned::to_owned),
        rowid,
        schema_version,
        json_pointer,
        parser: "org.martyrdom.browser.chromium".into(),
        parser_version: PLUGIN_VERSION.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{InputMessage, browser_context};
    use serde_json::{Map, Value};

    fn context(source_path: &str) -> Map<String, Value> {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::String(source_path.into()));
        context_with_metadata(metadata)
    }

    fn context_with_metadata(metadata: Map<String, Value>) -> Map<String, Value> {
        browser_context(&InputMessage {
            input_id: "context-test".into(),
            object_id: None,
            staged_path: "/staging/input".into(),
            companions: Vec::new(),
            metadata,
        })
    }

    #[test]
    fn infers_known_browser_paths_conservatively() {
        assert_eq!(
            context("/evidence/Google/Chrome/User Data/Default/History")["browser"],
            "Google Chrome"
        );
        assert_eq!(
            context("C:\\Users\\u\\AppData\\Local\\Microsoft\\Edge\\User Data\\Profile 2\\History")
                ["browser"],
            "Microsoft Edge"
        );
        assert_eq!(
            context("/evidence/BraveSoftware/Brave-Browser/User Data/Default/History")["browser"],
            "Brave"
        );
        assert_eq!(
            context("/evidence/Vivaldi/User Data/Profile 3/History")["browser"],
            "Vivaldi"
        );
        assert_eq!(
            context("/Users/alice/Library/Application Support/HiddenReflex/Epic/Default/History")["browser"],
            "Epic Privacy Browser"
        );
        assert_eq!(
            context("C:\\Users\\Alice\\AppData\\Local\\Epic Privacy Browser\\User Data\\Default\\History")["browser"],
            "Epic Privacy Browser"
        );
        assert_eq!(
            context("/Dump/data/data/com.android.chrome/app_chrome/Default/History")["browser"],
            "Google Chrome"
        );
        assert_eq!(
            context("/Dump/data/data/com.opera.browser/app_opera/History")["browser"],
            "Opera"
        );
        let gx = context("C:\\Users\\u\\AppData\\Roaming\\Opera Software\\Opera GX Stable\\History");
        assert_eq!(gx["browser"], "Opera GX");
        assert_eq!(gx["profile"], "Opera GX Stable");
        assert_eq!(gx["profile_path"], "C:/Users/u/AppData/Roaming/Opera Software/Opera GX Stable");
        let mac_gx = context("/Users/u/Library/Application Support/com.operasoftware.OperaGX/History");
        assert_eq!(mac_gx["browser"], "Opera GX");
        assert_eq!(mac_gx["profile_path"], "/Users/u/Library/Application Support/com.operasoftware.OperaGX");
        assert_eq!(context("/Users/u/Library/Application Support/Arc/User Data/Default/History")["browser"], "Arc");
        assert_eq!(context("C:\\Users\\u\\AppData\\Local\\Packages\\TheBrowserCompany.Arc_ttt1ap7aakyb4\\LocalCache\\Local\\Arc\\User Data\\Default\\History")["browser"], "Arc");
        assert_eq!(context("/Users/u/Downloads/Arc/User Data/Default/History")["browser"], "Chromium");
        for path in [
            "C:/Users/u/AppData/Local/Yandex/YandexBrowser/User Data/Default/History",
            "/Users/u/Library/Application Support/Yandex/YandexBrowser/Profile 2/History",
            "/home/u/.cache/yandex-browser/Default/Network/Cookies",
            "/evidence/image/home/u/.cache/yandex-browser/Default/History",
            "D:/case/image/C/Users/u/AppData/Local/Yandex/YandexBrowser/User Data/Default/History",
        ] {
            let parsed = context(path);
            assert_eq!(parsed["browser"], "Yandex Browser", "{path}");
            assert_ne!(parsed["profile"], "unknown", "{path}");
        }
        let local_state = context("/Users/u/Library/Application Support/Yandex/YandexBrowser/Local State");
        assert_eq!(local_state["browser"], "Yandex Browser");
        assert_eq!(local_state["profile"], "unknown");
        for path in [
            "/home/u/.config/yandex-browser/Default/History",
            "/home/u/Downloads/yandex/Default/History",
            "/home/u/Downloads/.cache/yandex-browser/Default/History",
            "C:/Users/u/Downloads/AppData/Local/Yandex/YandexBrowser/User Data/Default/History",
            "/home/u/.cache/yandex-browser/places.sqlite",
            "/home/u/.cache/yandex-browser/Profile x/History",
            "/home/u/.cache/yandex-browser/Default/../History",
            "/home/u/.cache/yandex-browser-evil/Default/History",
        ] {
            assert_ne!(context(path)["browser"], "Yandex Browser", "{path}");
        }
    }

    #[test]
    fn preserves_profile_identity_and_paths_across_platforms() {
        let windows = context(
            "C:\\Users\\Analyst\\AppData\\Local\\Google\\Chrome\\User Data\\Profile 12\\History",
        );
        assert_eq!(windows["profile"], "Profile 12");
        assert_eq!(windows["profile_name"], "Profile 12");
        assert_eq!(
            windows["profile_path"],
            "C:/Users/Analyst/AppData/Local/Google/Chrome/User Data/Profile 12"
        );

        let linux = context("/home/Alice/.config/chromium/Default/Network/Cookies");
        assert_eq!(linux["profile"], "Default");
        assert_eq!(
            linux["profile_path"],
            "/home/Alice/.config/chromium/Default"
        );

        let macos = context(
            "/Users/Alice/Library/Application Support/Google/Chrome/Guest Profile/Bookmarks",
        );
        assert_eq!(macos["profile"], "Guest Profile");
        assert_eq!(
            macos["profile_path"],
            "/Users/Alice/Library/Application Support/Google/Chrome/Guest Profile"
        );
    }

    #[test]
    fn direct_profile_root_metadata_is_authoritative() {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::String("History".into()));
        metadata.insert(
            "profile_name".into(),
            Value::String("Research Profile".into()),
        );
        metadata.insert(
            "profile_path".into(),
            Value::String("/mounted/direct-profile".into()),
        );
        let direct = context_with_metadata(metadata);
        assert_eq!(direct["profile"], "Research Profile");
        assert_eq!(direct["profile_name"], "Research Profile");
        assert_eq!(direct["profile_path"], "/mounted/direct-profile");
    }

    #[test]
    fn unknown_and_electron_style_paths_default_to_chromium() {
        let electron = context("/evidence/AcmeDesktop/User Data/Profile 7/History");
        assert_eq!(electron["browser"], "Chromium");
        assert_eq!(electron["profile"], "Profile 7");

        let unknown = context("/evidence/knowledge-app/User Data/default/History");
        assert_eq!(unknown["browser"], "Chromium");
        assert_eq!(unknown["profile"], "default");
    }
}
