use std::sync::{Arc, atomic::AtomicBool};

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{HARD_MAX_JSON_BYTES, browser_context, provenance, source_name},
    parser::{check_cancelled, emit_artifact, maybe_progress},
    timestamp::{Encoding, add_json_timestamp},
};

const SCALAR_PREFS: &[(&str, &str)] = &[
    ("/homepage", "homepage"),
    ("/homepage_is_newtabpage", "homepage_is_newtabpage"),
    ("/session/restore_on_startup", "session.restore_on_startup"),
    ("/download/default_directory", "download.default_directory"),
    ("/savefile/default_directory", "savefile.default_directory"),
    ("/profile/name", "profile.name"),
    ("/profile/created_by_version", "profile.created_by_version"),
    ("/profile/exit_type", "profile.exit_type"),
    (
        "/google/services/last_username",
        "google.services.last_username",
    ),
    (
        "/google/services/last_account_id",
        "google.services.last_account_id",
    ),
    ("/intl/accept_languages", "intl.accept_languages"),
    ("/intl/selected_languages", "intl.selected_languages"),
    (
        "/extensions/last_chrome_version",
        "extensions.last_chrome_version",
    ),
    ("/credentials_enable_service", "credentials_enable_service"),
    ("/autofill/enabled", "autofill.enabled"),
    ("/safebrowsing/enabled", "safebrowsing.enabled"),
];

const TIME_PREFS: &[(&str, &str)] = &[
    ("/profile/creation_time", "profile.creation_time"),
    (
        "/browser/last_clear_browsing_data_time",
        "browser.last_clear_browsing_data_time",
    ),
];

pub(crate) fn parse_preferences(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let size = std::fs::metadata(&input.staged_path)?.len();
    if size > HARD_MAX_JSON_BYTES {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: HARD_MAX_JSON_BYTES,
        });
    }
    let bytes = std::fs::read(&input.staged_path)?;
    let root: Value = serde_json::from_slice(&bytes)?;
    let basename = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| input.staged_path.file_name().and_then(|name| name.to_str()))
        .unwrap_or("Preferences");
    if basename.eq_ignore_ascii_case("Local State") {
        parse_local_state(input, &root, config, cancelled, sink)
    } else {
        parse_profile_preferences(input, basename, &root, config, cancelled, sink)
    }
}

fn parse_profile_preferences(
    input: &InputMessage,
    basename: &str,
    root: &Value,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let context = browser_context(input);
    let mut stats = ParseStats::default();
    for (pointer, label) in SCALAR_PREFS {
        check_cancelled(cancelled)?;
        let Some(value) = root.pointer(pointer).filter(|value| is_scalar(value)) else {
            continue;
        };
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("setting".into()));
        attributes.insert("name".into(), Value::String((*label).into()));
        attributes.insert("value".into(), Value::String(scalar_string(value)));
        attributes.insert("setting_value".into(), value.clone());
        emit_preference(
            input, basename, pointer, None, attributes, config, &mut stats, sink,
        )?;
        maybe_progress(&stats, config, "Parsing Chromium preferences", sink)?;
    }
    for (pointer, label) in TIME_PREFS {
        check_cancelled(cancelled)?;
        let Some(value) = root.pointer(pointer) else {
            continue;
        };
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("setting".into()));
        attributes.insert("name".into(), Value::String((*label).into()));
        attributes.insert("value".into(), Value::String(scalar_string(value)));
        attributes.insert("setting_value".into(), value.clone());
        let timestamp = add_json_timestamp(
            &mut attributes,
            "value",
            Some(value),
            pointer,
            Encoding::WebkitMicroseconds,
            Some("raw_chromium_time"),
        );
        emit_preference(
            input, basename, pointer, timestamp, attributes, config, &mut stats, sink,
        )?;
        maybe_progress(
            &stats,
            config,
            "Parsing Chromium preference timestamps",
            sink,
        )?;
    }

    if let Some(accounts) = root.get("account_info").and_then(Value::as_array) {
        for (index, account) in accounts.iter().enumerate() {
            check_cancelled(cancelled)?;
            let mut attributes = context.clone();
            attributes.insert("record_kind".into(), Value::String("account".into()));
            attributes.insert("name".into(), Value::String("account_info".into()));
            insert_json_string(&mut attributes, "email", account.get("email"));
            insert_json_string(&mut attributes, "full_name", account.get("full_name"));
            insert_json_string(&mut attributes, "gaia_id", account.get("gaia"));
            let display = account
                .get("email")
                .and_then(Value::as_str)
                .unwrap_or("account_info");
            attributes.insert("value".into(), Value::String(display.into()));
            emit_preference(
                input,
                basename,
                &format!("/account_info/{index}"),
                None,
                attributes,
                config,
                &mut stats,
                sink,
            )?;
            maybe_progress(&stats, config, "Parsing Chromium account preferences", sink)?;
        }
    }

    if let Some(urls) = root
        .pointer("/session/startup_urls")
        .and_then(Value::as_array)
    {
        for (index, url) in urls.iter().filter_map(Value::as_str).enumerate() {
            check_cancelled(cancelled)?;
            let mut attributes = context.clone();
            attributes.insert("record_kind".into(), Value::String("startup_url".into()));
            attributes.insert("name".into(), Value::String("session.startup_urls".into()));
            attributes.insert("value".into(), Value::String(url.into()));
            attributes.insert("url".into(), Value::String(url.into()));
            emit_preference(
                input,
                basename,
                &format!("/session/startup_urls/{index}"),
                None,
                attributes,
                config,
                &mut stats,
                sink,
            )?;
            maybe_progress(&stats, config, "Parsing Chromium startup URLs", sink)?;
        }
    }
    Ok(stats)
}

fn parse_local_state(
    input: &InputMessage,
    root: &Value,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let context = browser_context(input);
    let mut stats = ParseStats::default();
    let lower_source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    let opera_gx_root = lower_source.contains("/opera gx stable/local state")
        || lower_source.contains("/com.operasoftware.operagx/local state");
    let Some(info_cache) = root
        .pointer("/profile/info_cache")
        .and_then(Value::as_object)
    else {
        return Ok(stats);
    };
    for (profile_dir, info) in info_cache {
        check_cancelled(cancelled)?;
        let pointer = format!("/profile/info_cache/{}", escape_pointer(profile_dir));
        let active_time = info.get("active_time");
        let mut attributes = context.clone();
        attributes.insert(
            "record_kind".into(),
            Value::String("profile_metadata".into()),
        );
        attributes.insert("profile".into(), Value::String(profile_dir.clone()));
        attributes.insert("profile_dir".into(), Value::String(profile_dir.clone()));
        // Opera GX uses a direct profile root. Its Local State info-cache layout is
        // not guaranteed to mirror Chrome's child-directory structure; do not
        // manufacture a child profile path from a cache key.
        if !opera_gx_root {
            attributes.insert(
                "profile_path".into(),
                Value::String(local_state_profile_path(input, profile_dir)),
            );
        }
        attributes.insert("name".into(), Value::String(profile_dir.clone()));
        insert_json_string(&mut attributes, "profile_name", info.get("name"));
        insert_json_string(&mut attributes, "user_name", info.get("user_name"));
        insert_json_value(
            &mut attributes,
            "is_using_default_name",
            info.get("is_using_default_name"),
        );
        insert_json_string(&mut attributes, "avatar_icon", info.get("avatar_icon"));
        let timestamp = add_json_timestamp(
            &mut attributes,
            "last_active",
            active_time,
            &format!("{pointer}/active_time"),
            Encoding::UnixDecimalSeconds,
            Some("raw_active_time_unix"),
        );
        let display = info
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(profile_dir);
        attributes.insert("value".into(), Value::String(display.into()));
        emit_preference(
            input,
            "Local State",
            &pointer,
            timestamp,
            attributes,
            config,
            &mut stats,
            sink,
        )?;
        maybe_progress(&stats, config, "Parsing Chromium profile metadata", sink)?;
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn emit_preference(
    input: &InputMessage,
    source_kind: &str,
    json_pointer: &str,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    emit_artifact(
        Artifact {
            artifact_type: "web.preference".into(),
            category: "configuration".into(),
            timestamp,
            attributes,
            provenance: provenance(
                input,
                Some(source_kind),
                None,
                None,
                Some(json_pointer.into()),
            ),
            sensitivity: "private".into(),
        },
        source_kind,
        config,
        stats,
        sink,
    )
}

fn local_state_profile_path(input: &InputMessage, profile_dir: &str) -> String {
    profile_path_from_local_state(&source_name(input), profile_dir)
}

fn profile_path_from_local_state(source_path: &str, profile_dir: &str) -> String {
    let normalized = normalize_path(source_path);
    let root = normalized
        .rsplit_once('/')
        .and_then(|(parent, basename)| {
            basename.eq_ignore_ascii_case("Local State").then_some(
                if parent.is_empty() && normalized.starts_with('/') {
                    "/"
                } else {
                    parent
                },
            )
        })
        .or_else(|| normalized.eq_ignore_ascii_case("Local State").then_some(""))
        .unwrap_or(&normalized);
    let profile_dir = normalize_path(profile_dir);
    match (root, profile_dir.as_str()) {
        (_, "") => root.to_owned(),
        ("" | ".", profile_dir) => profile_dir.to_owned(),
        ("/", profile_dir) => format!("/{profile_dir}"),
        (root, profile_dir) => format!("{}/{profile_dir}", root.trim_end_matches('/')),
    }
}

fn normalize_path(path: &str) -> String {
    let slashes = path.replace('\\', "/");
    let prefix = if slashes.starts_with("//") {
        "//"
    } else if slashes.starts_with('/') {
        "/"
    } else {
        ""
    };
    let joined = slashes
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect::<Vec<_>>()
        .join("/");
    if joined.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}{joined}")
    }
}

fn scalar_string(value: &Value) -> String {
    value.as_str().map_or_else(|| value.to_string(), Into::into)
}

fn is_scalar(value: &Value) -> bool {
    matches!(
        value,
        Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null
    )
}

fn insert_json_string(attributes: &mut Map<String, Value>, name: &str, value: Option<&Value>) {
    if let Some(value) = value.and_then(Value::as_str) {
        attributes.insert(name.into(), Value::String(value.into()));
    }
}

fn insert_json_value(attributes: &mut Map<String, Value>, name: &str, value: Option<&Value>) {
    if let Some(value) = value {
        attributes.insert(name.into(), value.clone());
    }
}

fn escape_pointer(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::profile_path_from_local_state;

    #[test]
    fn derives_local_state_profile_paths_across_platforms() {
        assert_eq!(
            profile_path_from_local_state(
                r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Local State",
                "Profile 2",
            ),
            "C:/Users/alice/AppData/Local/Google/Chrome/User Data/Profile 2"
        );
        assert_eq!(
            profile_path_from_local_state(
                "/Users/alice/Library/Application Support/Google/Chrome/Local State",
                "Default",
            ),
            "/Users/alice/Library/Application Support/Google/Chrome/Default"
        );
        assert_eq!(
            profile_path_from_local_state("/home/alice/.config/chromium/Local State", "Profile 1",),
            "/home/alice/.config/chromium/Profile 1"
        );
    }

    #[test]
    fn derives_local_state_profiles_for_direct_roots() {
        assert_eq!(
            profile_path_from_local_state("Local State", "Default"),
            "Default"
        );
        assert_eq!(
            profile_path_from_local_state("User Data/Local State", "Profile 3"),
            "User Data/Profile 3"
        );
        assert_eq!(
            profile_path_from_local_state("User Data", "Profile 4"),
            "User Data/Profile 4"
        );
    }
}
