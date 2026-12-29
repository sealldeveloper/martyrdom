//! Allowlisted Chromium extension profile state. Never serialize unknown settings (which
//! commonly contain authentication, OAuth and extension-private preference material).
use std::{fmt, sync::atomic::AtomicBool};

use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use serde::{
    Deserialize, Deserializer,
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

use crate::{
    model::{
        Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, PluginError, Provenance,
        Warning,
    },
    util::{
        check_cancel, context_object_id, normalized_source_path, open_bounded_reader,
        path_components, source_name,
    },
};

const MAX_EXTENSION_RECORDS: usize = 10_000;
const MAX_PERMISSIONS: usize = 256;

struct ExtensionsSettingsOnly(Option<Map<String, Value>>);

impl<'de> Deserialize<'de> for ExtensionsSettingsOnly {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RootVisitor;
        impl<'de> Visitor<'de> for RootVisitor {
            type Value = ExtensionsSettingsOnly;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("Chromium Preferences JSON")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut settings = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "extensions" {
                        let section: ExtensionsSectionOnly = map.next_value()?;
                        settings = section.0;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(ExtensionsSettingsOnly(settings))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ExtensionsSettingsOnly(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ExtensionsSettingsOnly(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ExtensionsSettingsOnly(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ExtensionsSettingsOnly(None))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ExtensionsSettingsOnly(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ExtensionsSettingsOnly(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ExtensionsSettingsOnly(None))
            }
        }
        deserializer.deserialize_any(RootVisitor)
    }
}

struct ExtensionsSectionOnly(Option<Map<String, Value>>);

impl<'de> Deserialize<'de> for ExtensionsSectionOnly {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SectionVisitor;
        impl<'de> Visitor<'de> for SectionVisitor {
            type Value = ExtensionsSectionOnly;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("Chromium extensions section")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut settings = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "settings" {
                        let value: Value = map.next_value()?;
                        if let Value::Object(object) = value {
                            settings = Some(object);
                        }
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(ExtensionsSectionOnly(settings))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ExtensionsSectionOnly(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ExtensionsSectionOnly(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ExtensionsSectionOnly(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ExtensionsSectionOnly(None))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ExtensionsSectionOnly(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ExtensionsSectionOnly(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ExtensionsSectionOnly(None))
            }
        }
        deserializer.deserialize_any(SectionVisitor)
    }
}

pub(crate) fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(Vec<Artifact>, Vec<Warning>), PluginError> {
    let source = normalized_source_path(input);
    let (profile, profile_path, browser) = profile_location(&source)?;
    let reader = open_bounded_reader(input, config, cancelled)?;
    let parsed: ExtensionsSettingsOnly = serde_json::from_reader(reader).map_err(|error| {
        PluginError::MalformedManifest(format!("invalid Chromium profile state: {error}"))
    })?;
    check_cancel(cancelled)?;
    let Some(settings) = parsed.0 else {
        return Ok((Vec::new(), Vec::new()));
    };
    let provenance_source = source_name(input);
    let mut artifacts = Vec::new();
    let mut warnings = Vec::new();
    for (id, value) in &settings {
        check_cancel(cancelled)?;
        if !valid_id(id) {
            continue;
        }
        let Some(entry) = value.as_object() else {
            continue;
        };
        if artifacts.len() >= config.max_artifacts.min(MAX_EXTENSION_RECORDS as u64) as usize {
            warnings.push(Warning {
                code: "ARTIFACT_LIMIT".into(),
                message: "Chromium extension state reached its per-input artifact limit".into(),
            });
            break;
        }
        let mut attributes = Map::new();
        attributes.insert("extension_id".into(), Value::String(id.clone()));
        attributes.insert("browser_family".into(), Value::String("chromium".into()));
        attributes.insert("browser".into(), Value::String(browser.clone()));
        attributes.insert("profile".into(), Value::String(profile.clone()));
        attributes.insert("profile_path".into(), Value::String(profile_path.clone()));
        attributes.insert("source_path".into(), Value::String(source.clone()));
        attributes.insert(
            "record_type".into(),
            Value::String("profile_extension_state".into()),
        );
        context_object_id(input, &mut attributes);
        // Chromium extensions::ExtensionPrefs::ExtensionState, not a boolean for all values.
        if let Some(state) = entry.get("state").and_then(Value::as_i64) {
            attributes.insert("state_raw".into(), Value::from(state));
            let label = match state {
                0 => Some("disabled"),
                1 => Some("enabled"),
                _ => None,
            };
            if let Some(label) = label {
                attributes.insert("state".into(), Value::String(label.into()));
            }
            attributes.insert(
                "enabled".into(),
                match state {
                    0 => Value::Bool(false),
                    1 => Value::Bool(true),
                    _ => Value::Null,
                },
            );
            attributes.insert(
                "enabled_state_source".into(),
                Value::String("profile_extensions.settings.state".into()),
            );
        } else {
            attributes.insert("enabled".into(), Value::Null);
        }
        // Preserve numeric location without asserting an installation channel: location
        // enums and external policy distinctions vary across Chromium releases.
        if let Some(location) = entry.get("location").and_then(Value::as_i64) {
            attributes.insert("install_location_raw".into(), Value::from(location));
        }
        for (key, out) in [
            ("from_webstore", "from_webstore"),
            ("was_installed_by_default", "installed_by_default"),
            ("was_installed_by_oem", "installed_by_oem"),
        ] {
            if let Some(value) = entry.get(key).and_then(Value::as_bool) {
                attributes.insert(out.into(), Value::Bool(value));
            }
        }
        if let Some(path) = entry
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| p.len() <= 2048 && !p.contains(['\0', '\n', '\r']))
        {
            // A file path may be sensitive; only indicate its presence, not its contents.
            attributes.insert(
                "installed_path_present".into(),
                Value::Bool(!path.is_empty()),
            );
        }
        for (key, out) in [
            ("install_time", "install_time"),
            ("last_update_time", "last_update_time"),
        ] {
            if let Some(raw) = entry
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| s.len() <= 32 && s.bytes().all(|c| c.is_ascii_digit()))
            {
                attributes.insert(format!("{out}_raw"), Value::String(raw.into()));
                if let Some(normalized) = chromium_time(raw) {
                    attributes.insert(out.into(), Value::String(normalized));
                }
            }
        }
        // Explicitly do not promote an install/update time or file mtime into an
        // observed activity timestamp; they remain typed attributes only.
        for (key, prefix) in [
            ("active_permissions", "active"),
            ("granted_permissions", "granted"),
            ("withheld_permissions", "withheld"),
        ] {
            if let Some(permissions) = entry.get(key).and_then(Value::as_object) {
                for (member, out) in [
                    ("api", "api_permissions"),
                    ("explicit_host", "host_permissions"),
                    ("scriptable_host", "scriptable_host_permissions"),
                ] {
                    let values = safe_permissions(permissions.get(member), member == "api");
                    if !values.is_empty() {
                        attributes.insert(format!("{prefix}_{out}"), Value::Array(values));
                    }
                }
            }
        }
        let pointer = format!("/extensions/settings/{id}");
        artifacts.push(Artifact {
            artifact_type: "web.extension".into(),
            category: "configuration".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: provenance_source.clone(),
                format: "chromium-extension-profile-preferences-json".into(),
                json_pointer: Some(pointer),
                plist_paths: None,
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
            },
            sensitivity: "private".into(),
        });
    }
    Ok((artifacts, warnings))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| (b'a'..=b'p').contains(&c))
}

fn profile_location(source: &str) -> Result<(String, String, String), PluginError> {
    let parts = path_components(source);
    if parts.len() < 4
        || !parts.last().is_some_and(|name| {
            name.eq_ignore_ascii_case("Preferences")
                || name.eq_ignore_ascii_case("Secure Preferences")
        })
        || parts
            .iter()
            .any(|component| matches!(*component, "." | ".."))
    {
        return Err(PluginError::UnsupportedInput(
            "expected Chromium profile Preferences or Secure Preferences".into(),
        ));
    }
    let profile = parts[parts.len() - 2];
    let prefix = &parts[..parts.len() - 2];
    let lower = format!("/{}/", prefix.join("/").to_ascii_lowercase());
    let browser = if crate::chromium::yandex_profile_path(source) {
        "Yandex Browser"
    } else if lower.contains("/google/chrome/")
        || lower.contains("/google-chrome/")
        || lower.contains("/chrome/user data/")
        || lower.contains("/com.android.chrome/")
        || lower.contains("/com.google.chrome/")
    {
        "Google Chrome"
    } else if lower.contains("/microsoft/edge/")
        || lower.contains("/edge/user data/")
        || lower.contains("/microsoft edge/")
        || lower.contains("/microsoft-edge/")
        || lower.contains("/com.microsoft.emmx/")
    {
        "Microsoft Edge"
    } else if lower.contains("/bravesoftware/brave-browser/")
        || lower.contains("/brave-browser/")
        || lower.contains("/com.brave.browser/")
    {
        "Brave"
    } else if lower.contains("/vivaldi/") {
        "Vivaldi"
    } else if lower.contains("/appdata/local/epic privacy browser/user data/")
        || lower.contains("/library/application support/hiddenreflex/epic/")
    {
        "Epic Privacy Browser"
    } else if lower.contains("/appdata/roaming/opera software/opera gx stable/")
        || lower.contains("/library/application support/com.operasoftware.operagx/")
    {
        "Opera GX"
    } else if lower.contains("/appdata/roaming/opera software/opera stable/")
        || lower.contains("/library/application support/com.operasoftware.opera/")
        || lower.contains("/.config/opera/")
        || lower.contains("/com.opera.browser/")
    {
        "Opera"
    } else if lower.contains("/library/application support/arc/user data/")
        || lower.contains("/appdata/local/packages/thebrowsercompany.arc_ttt1ap7aakyb4/localcache/local/arc/user data/")
    {
        "Arc"
    } else if lower.contains("/chromium/") {
        "Chromium"
    } else {
        return Err(PluginError::UnsupportedInput(
            "Preferences not in a recognized Chromium-family profile path".into(),
        ));
    };
    if profile.is_empty() || profile == "." || profile == ".." {
        return Err(PluginError::UnsupportedInput(
            "invalid Chromium profile name".into(),
        ));
    }
    Ok((
        profile.into(),
        parts[..parts.len() - 1].join("/"),
        browser.into(),
    ))
}

fn chromium_time(raw: &str) -> Option<String> {
    let micros = raw
        .parse::<i64>()
        .ok()?
        .checked_sub(11_644_473_600_000_000)?;
    let date: DateTime<Utc> = Utc.timestamp_micros(micros).single()?;
    if !(1990..=2200).contains(&date.year()) {
        return None;
    }
    Some(date.to_rfc3339_opts(SecondsFormat::Micros, true))
}

use chrono::Datelike;

fn safe_permissions(value: Option<&Value>, api: bool) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(Value::as_str)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 512
                && s.is_ascii()
                && !s
                    .bytes()
                    .any(|c| c.is_ascii_control() || matches!(c, b'?' | b'#' | b'@' | b'\\'))
                && if api {
                    matches!(
                        *s,
                        "activeTab"
                            | "alarms"
                            | "background"
                            | "bookmarks"
                            | "browsingData"
                            | "clipboardRead"
                            | "clipboardWrite"
                            | "contentSettings"
                            | "contextMenus"
                            | "cookies"
                            | "debugger"
                            | "declarativeContent"
                            | "declarativeNetRequest"
                            | "declarativeNetRequestFeedback"
                            | "declarativeNetRequestWithHostAccess"
                            | "desktopCapture"
                            | "downloads"
                            | "downloads.open"
                            | "enterprise.deviceAttributes"
                            | "enterprise.hardwarePlatform"
                            | "enterprise.networkingAttributes"
                            | "enterprise.platformKeys"
                            | "favicon"
                            | "fileBrowserHandler"
                            | "fileSystemProvider"
                            | "fontSettings"
                            | "gcm"
                            | "geolocation"
                            | "history"
                            | "identity"
                            | "identity.email"
                            | "idle"
                            | "management"
                            | "nativeMessaging"
                            | "notifications"
                            | "offscreen"
                            | "pageCapture"
                            | "platformKeys"
                            | "power"
                            | "printerProvider"
                            | "printing"
                            | "printingMetrics"
                            | "privacy"
                            | "proxy"
                            | "scripting"
                            | "search"
                            | "sessions"
                            | "sidePanel"
                            | "storage"
                            | "system.cpu"
                            | "system.display"
                            | "system.memory"
                            | "system.storage"
                            | "tabCapture"
                            | "tabGroups"
                            | "tabs"
                            | "topSites"
                            | "tts"
                            | "ttsEngine"
                            | "unlimitedStorage"
                            | "vpnProvider"
                            | "wallpaper"
                            | "webNavigation"
                            | "webRequest"
                            | "webRequestBlocking"
                    )
                } else {
                    *s == "<all_urls>"
                        || (["http://", "https://", "*://", "file://"]
                            .iter()
                            .any(|prefix| s.starts_with(prefix))
                            && s.split_once("://")
                                .and_then(|(_, rest)| rest.split_once('/'))
                                .is_some_and(|(host, path)| !host.is_empty() && path == "*"))
                }
        })
        .take(MAX_PERMISSIONS)
        .map(|s| Value::String(s.into()))
        .collect()
}
