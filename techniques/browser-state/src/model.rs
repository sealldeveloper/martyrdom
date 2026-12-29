use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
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
            progress_interval: 500,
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
    pub records: BTreeMap<String, u64>,
}

impl ParseStats {
    pub fn record(&mut self, kind: &str) {
        self.artifacts += 1;
        *self.records.entry(kind.to_owned()).or_default() += 1;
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
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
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
            Self::Io(_) => "IO_ERROR",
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

pub fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

pub fn browser_context(input: &InputMessage) -> Map<String, Value> {
    let source_path = source_name(input);
    let normalized = format!(
        "/{}",
        source_path.replace('\\', "/").trim_start_matches('/')
    );
    let lower = normalized.to_ascii_lowercase();
    let browser = metadata_string(&input.metadata, &["browser", "browser_name", "browserName"])
        .unwrap_or_else(|| infer_browser(&lower).to_owned());
    let profile = metadata_string(&input.metadata, &["profile", "profile_name", "profileName"])
        .or_else(|| infer_profile(&normalized))
        .unwrap_or_else(|| "unknown".to_owned());

    let mut context = Map::new();
    context.insert("browser_family".into(), Value::String("chromium".into()));
    context.insert("browser".into(), Value::String(browser));
    context.insert("profile".into(), Value::String(profile));
    context.insert("source_path".into(), Value::String(source_path));
    if let Some(object_id) = &input.object_id {
        context.insert("source_object_id".into(), object_id.clone());
    }
    context
}

fn infer_browser(path: &str) -> &'static str {
    if path.contains("/microsoft/edge/")
        || path.contains("/edge/user data/")
        || path.contains("/microsoft edge/")
        || path.contains("/microsoft-edge/")
        || path.contains("/com.microsoft.emmx/")
    {
        "Microsoft Edge"
    } else if path.contains("/bravesoftware/brave-browser/")
        || path.contains("/brave-browser/")
        || path.contains("/com.brave.browser/")
    {
        "Brave"
    } else if path.contains("/vivaldi/") {
        "Vivaldi"
    } else if path.contains("/appdata/local/epic privacy browser/user data/")
        || path.contains("/library/application support/hiddenreflex/epic/")
    {
        "Epic Privacy Browser"
    } else if path.contains("/appdata/roaming/opera software/opera gx stable/")
        || path.contains("/library/application support/com.operasoftware.operagx/")
    {
        "Opera GX"
    } else if path.contains("/appdata/roaming/opera software/opera stable/")
        || path.contains("/library/application support/com.operasoftware.opera/")
        || path.contains("/.config/opera/")
        || path.contains("/com.opera.browser/")
    {
        "Opera"
    } else if path.contains("/library/application support/arc/user data/")
        || path.contains("/appdata/local/packages/thebrowsercompany.arc_ttt1ap7aakyb4/localcache/local/arc/user data/")
    {
        "Arc"
    } else if yandex_profile_path(path) {
        "Yandex Browser"
    } else if path.contains("/google/chrome/")
        || path.contains("/google-chrome/")
        || path.contains("/com.google.chrome/")
        || path.contains("/com.android.chrome/")
    {
        "Google Chrome"
    } else {
        "Chromium"
    }
}

fn yandex_profile_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    ["/appdata/local/yandex/yandexbrowser/user data/",
     "/library/application support/yandex/yandexbrowser/",
     "/.cache/yandex-browser/"]
        .iter()
        .any(|root| lower.find(root).is_some_and(|index| {
            let prefix = &lower[..index];
            let Some((home, user)) = prefix.rsplit_once('/') else { return false };
            let expected_home = if *root == "/.cache/yandex-browser/" { "/home" } else { "/users" };
            if !home.ends_with(expected_home) || user.is_empty() || matches!(user, "." | "..") { return false; }
            let tail = &lower[index + root.len()..];
            let Some((profile, rest)) = tail.split_once('/') else { return false };
            let valid = profile == "default"
                || profile.strip_prefix("profile ").is_some_and(|number| number.parse::<u32>().is_ok());
            valid && !rest.is_empty() && !rest.split('/').any(|part| part == "." || part == "..")
        }))
}

fn infer_profile(path: &str) -> Option<String> {
    let mut components = path
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if components.len() > 1 {
        components.pop();
    }
    components
        .into_iter()
        .rev()
        .find(|component| {
            component.eq_ignore_ascii_case("Default")
                || starts_with_ignore_ascii_case(component, "Profile ")
                || starts_with_ignore_ascii_case(component, "Guest Profile")
                || starts_with_ignore_ascii_case(component, "System Profile")
                || component.eq_ignore_ascii_case("Opera Stable")
                || component.eq_ignore_ascii_case("Opera GX Stable")
                || component.eq_ignore_ascii_case("com.operasoftware.OperaGX")
                || component.eq_ignore_ascii_case("com.operasoftware.Opera")
        })
        .map(ToOwned::to_owned)
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(prefix))
}

pub fn provenance(input: &InputMessage, source_kind: &str, json_pointer: String) -> Provenance {
    Provenance {
        source: source_name(input),
        table: Some(source_kind.to_owned()),
        rowid: None,
        schema_version: None,
        json_pointer: Some(json_pointer),
        parser: "org.martyrdom.browser.state".into(),
        parser_version: PLUGIN_VERSION.into(),
    }
}

pub fn escape_pointer(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

pub fn value_as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(value) => value.as_i64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{InputMessage, browser_context};
    use serde_json::{Map, Value};

    fn context(path: &str) -> Map<String, Value> {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::String(path.into()));
        browser_context(&InputMessage {
            input_id: "test".into(),
            object_id: None,
            staged_path: "/staging/input".into(),
            companions: Vec::new(),
            metadata,
        })
    }

    #[test]
    fn infers_browser_and_profile_without_overclaiming_unknown_apps() {
        let edge =
            context(r"C:\Users\u\AppData\Local\Microsoft\Edge\User Data\Profile 2\Preferences");
        assert_eq!(edge["browser"], "Microsoft Edge");
        assert_eq!(edge["profile"], "Profile 2");

        for (source, browser, profile) in [
            ("C:\\Users\\u\\AppData\\Roaming\\Opera Software\\Opera GX Stable\\Preferences", "Opera GX", "Opera GX Stable"),
            ("/Users/u/Library/Application Support/com.operasoftware.OperaGX/Preferences", "Opera GX", "com.operasoftware.OperaGX"),
            ("/Users/u/Library/Application Support/Arc/User Data/Default/Preferences", "Arc", "Default"),
            ("C:\\Users\\u\\AppData\\Local\\Packages\\TheBrowserCompany.Arc_ttt1ap7aakyb4\\LocalCache\\Local\\Arc\\User Data\\Default\\Preferences", "Arc", "Default"),
            ("/Users/u/Library/Application Support/BraveSoftware/Brave-Browser/Default/Preferences", "Brave", "Default"),
            ("/Users/u/Library/Application Support/Vivaldi/Default/Preferences", "Vivaldi", "Default"),
            ("C:/Users/u/AppData/Local/Yandex/YandexBrowser/User Data/Profile 2/Preferences", "Yandex Browser", "Profile 2"),
            ("/Users/u/Library/Application Support/Yandex/YandexBrowser/Default/Preferences", "Yandex Browser", "Default"),
            ("/home/u/.cache/yandex-browser/Default/Network Persistent State", "Yandex Browser", "Default"),
        ] {
            let parsed = context(source);
            assert_eq!(parsed["browser"], browser, "{source}");
            assert_eq!(parsed["profile"], profile, "{source}");
        }
        let wrong = context("C:/Users/u/AppData/Local/Packages/TheBrowserCompany.Arc_wrong/LocalCache/Local/Arc/User Data/Default/Preferences");
        assert_eq!(wrong["browser"], "Chromium");
        for path in ["/home/u/.config/yandex-browser/Default/Preferences", "/home/u/Downloads/yandex/Default/Preferences", "/home/u/Downloads/.cache/yandex-browser/Default/Preferences", "C:/Users/u/Downloads/AppData/Local/Yandex/YandexBrowser/User Data/Default/Preferences", "/home/u/.cache/yandex-browser/Profile xx/Preferences", "/home/u/.cache/yandex-browser/Default/../Preferences"] {
            assert_ne!(context(path)["browser"], "Yandex Browser", "{path}");
        }
        let electron = context("/evidence/Acme/User Data/Default/Preferences");
        assert_eq!(electron["browser"], "Chromium");
        assert_eq!(electron["profile"], "Default");
    }
}
