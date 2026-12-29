use std::sync::atomic::AtomicBool;

use serde_json::{Map, Value};

use crate::{
    model::{
        Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParsedExtension,
        PluginError, Provenance, Warning,
    },
    util::{
        MAX_ARRAY_ITEM_CHARS, MAX_ARRAY_ITEMS, MAX_ATTRIBUTE_CHARS, bounded_strings, check_cancel,
        context_object_id, enabled_context, eq_ignore_ascii, insert_sanitized_url, insert_strings,
        metadata_string, normalized_source_path, open_bounded_reader, path_components, source_name,
        source_timestamp, truncate,
    },
};

pub(crate) fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedExtension, PluginError> {
    let source_path = normalized_source_path(input);
    let location = chromium_location(&source_path)?;
    let reader = open_bounded_reader(input, config, cancelled)?;
    let root: Value = serde_json::from_reader(reader).map_err(|error| {
        PluginError::MalformedManifest(format!("{}: {error}", source_name(input)))
    })?;
    check_cancel(cancelled)?;
    let manifest = root.as_object().ok_or_else(|| {
        PluginError::MalformedManifest("Chromium manifest root was not an object".into())
    })?;

    let name = required_string(manifest, "name")?;
    let version = required_string(manifest, "version")?;
    let mut warnings = Vec::new();
    let manifest_version = manifest.get("manifest_version").and_then(Value::as_u64);
    if !matches!(manifest_version, Some(2 | 3)) {
        warnings.push(Warning {
            code: "UNUSUAL_MANIFEST_VERSION".into(),
            message: "Chromium extension manifest_version was absent or not 2/3; metadata was preserved without assuming a schema".into(),
        });
    }

    let mut attributes = Map::new();
    attributes.insert("extension_id".into(), Value::String(location.extension_id));
    attributes.insert(
        "name".into(),
        Value::String(truncate(name, MAX_ATTRIBUTE_CHARS)),
    );
    attributes.insert("version".into(), Value::String(truncate(version, 256)));
    attributes.insert(
        "directory_version".into(),
        Value::String(truncate(&location.directory_version, 256)),
    );
    if let Some(manifest_version) = manifest_version {
        attributes.insert("manifest_version".into(), Value::from(manifest_version));
    }
    copy_string(
        manifest,
        &mut attributes,
        "version_name",
        "version_name",
        256,
    );
    copy_string(
        manifest,
        &mut attributes,
        "description",
        "description",
        MAX_ATTRIBUTE_CHARS,
    );
    copy_string(
        manifest,
        &mut attributes,
        "default_locale",
        "default_locale",
        128,
    );
    copy_string(
        manifest,
        &mut attributes,
        "minimum_chrome_version",
        "minimum_browser_version",
        128,
    );

    if let Some(key) = localized_message_key(name) {
        attributes.insert("name_localization_key".into(), Value::String(key));
        attributes.insert("name_localization_resolved".into(), Value::Bool(false));
        warnings.push(Warning {
            code: "LOCALIZED_NAME_UNRESOLVED".into(),
            message: "manifest name references a _locales message; locale companions were not staged, so the key was preserved".into(),
        });
    }

    insert_strings(
        &mut attributes,
        "permissions",
        bounded_strings(manifest.get("permissions"), "permissions", &mut warnings),
    );
    insert_strings(
        &mut attributes,
        "optional_permissions",
        bounded_strings(
            manifest.get("optional_permissions"),
            "optional_permissions",
            &mut warnings,
        ),
    );
    insert_strings(
        &mut attributes,
        "host_permissions",
        bounded_strings(
            manifest.get("host_permissions"),
            "host_permissions",
            &mut warnings,
        ),
    );
    insert_strings(
        &mut attributes,
        "optional_host_permissions",
        bounded_strings(
            manifest.get("optional_host_permissions"),
            "optional_host_permissions",
            &mut warnings,
        ),
    );
    let content_matches = content_script_matches(manifest, &mut warnings);
    insert_strings(&mut attributes, "content_script_matches", content_matches);

    insert_sanitized_url(
        &mut attributes,
        "update_url",
        manifest.get("update_url").and_then(Value::as_str),
    );
    insert_sanitized_url(
        &mut attributes,
        "homepage_url",
        manifest.get("homepage_url").and_then(Value::as_str),
    );

    if let Some(action) = manifest
        .get("action")
        .or_else(|| manifest.get("browser_action"))
        .and_then(Value::as_object)
    {
        copy_string(
            action,
            &mut attributes,
            "default_title",
            "action_title",
            1_024,
        );
    }
    if let Some(background) = manifest.get("background").and_then(Value::as_object) {
        if let Some(worker) = background.get("service_worker").and_then(Value::as_str) {
            attributes.insert(
                "background_service_worker".into(),
                Value::String(truncate(worker, 2_048)),
            );
        }
        if let Some(persistent) = background.get("persistent").and_then(Value::as_bool) {
            attributes.insert("background_persistent".into(), Value::Bool(persistent));
        }
    }

    attributes.insert("browser_family".into(), Value::String("chromium".into()));
    attributes.insert(
        "browser".into(),
        Value::String(truncate(
            &metadata_string(input, &["browser", "browser_name", "browserName"])
                .unwrap_or_else(|| infer_browser(&source_path)),
            1_024,
        )),
    );
    attributes.insert(
        "profile".into(),
        Value::String(truncate(
            &metadata_string(input, &["profile", "profile_name", "profileName"])
                .unwrap_or(location.profile),
            1_024,
        )),
    );
    attributes.insert(
        "profile_path".into(),
        Value::String(truncate(
            &metadata_string(input, &["profile_path", "profilePath"])
                .unwrap_or(location.profile_path),
            MAX_ATTRIBUTE_CHARS,
        )),
    );
    attributes.insert("source_path".into(), Value::String(source_path));
    attributes.insert(
        "install_type".into(),
        Value::String("chromium-extension-directory".into()),
    );
    attributes.insert(
        "staged_companion_count".into(),
        Value::from(input.companions.len() as u64),
    );
    context_object_id(input, &mut attributes);
    enabled_context(input, &mut attributes);
    let timestamp = source_timestamp(input, &mut attributes);

    Ok(ParsedExtension {
        artifact: Artifact {
            artifact_type: "web.extension".into(),
            category: "configuration".into(),
            timestamp,
            attributes,
            provenance: Provenance {
                source: source_name(input),
                format: "chromium-extension-manifest-json".into(),
                json_pointer: Some(String::new()),
                plist_paths: None,
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
            },
            sensitivity: "private".into(),
        },
        warnings,
        format: "chromium_manifest",
    })
}

struct ChromiumLocation {
    extension_id: String,
    directory_version: String,
    profile: String,
    profile_path: String,
}

fn chromium_location(source_path: &str) -> Result<ChromiumLocation, PluginError> {
    let components = path_components(source_path);
    let extension_index = components
        .iter()
        .rposition(|component| eq_ignore_ascii(component, "Extensions"))
        .ok_or_else(|| {
            PluginError::UnsupportedInput(
                "manifest.json was not under a Chromium Extensions directory".into(),
            )
        })?;
    if components.len() != extension_index + 4
        || !eq_ignore_ascii(components[extension_index + 3], "manifest.json")
    {
        return Err(PluginError::UnsupportedInput(
            "expected Extensions/<extension-id>/<version>/manifest.json".into(),
        ));
    }
    let extension_id = components[extension_index + 1];
    if !is_chromium_extension_id(extension_id) {
        return Err(PluginError::UnsupportedInput(format!(
            "{extension_id:?} is not a canonical 32-character Chromium extension ID"
        )));
    }
    let directory_version = components[extension_index + 2];
    if directory_version.is_empty() || directory_version.len() > 256 {
        return Err(PluginError::UnsupportedInput(
            "extension version directory was empty or unreasonably long".into(),
        ));
    }
    let profile = components
        .get(extension_index.wrapping_sub(1))
        .filter(|_| extension_index > 0)
        .map(|value| (*value).to_owned())
        .unwrap_or_else(|| "profile-root".into());
    let profile_path = if extension_index == 0 {
        ".".into()
    } else {
        components[..extension_index].join("/")
    };
    Ok(ChromiumLocation {
        extension_id: extension_id.to_ascii_lowercase(),
        directory_version: directory_version.to_owned(),
        profile,
        profile_path,
    })
}

fn is_chromium_extension_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
}

fn required_string<'a>(
    manifest: &'a Map<String, Value>,
    key: &str,
) -> Result<&'a str, PluginError> {
    manifest
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| PluginError::MalformedManifest(format!("manifest lacked non-empty {key}")))
}

fn copy_string(
    source: &Map<String, Value>,
    target: &mut Map<String, Value>,
    source_key: &str,
    target_key: &str,
    maximum: usize,
) {
    if let Some(value) = source.get(source_key).and_then(Value::as_str) {
        target.insert(target_key.into(), Value::String(truncate(value, maximum)));
    }
}

fn localized_message_key(value: &str) -> Option<String> {
    value
        .strip_prefix("__MSG_")
        .and_then(|value| value.strip_suffix("__"))
        .filter(|value| !value.is_empty())
        .map(|value| truncate(value, 256))
}

fn content_script_matches(
    manifest: &Map<String, Value>,
    warnings: &mut Vec<Warning>,
) -> Vec<Value> {
    let Some(scripts) = manifest.get("content_scripts").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut output = Vec::new();
    for script in scripts {
        let Some(script) = script.as_object() else {
            continue;
        };
        let Some(matches) = script.get("matches").and_then(Value::as_array) else {
            continue;
        };
        for value in matches {
            let Some(value) = value.as_str() else {
                continue;
            };
            if output.len() == MAX_ARRAY_ITEMS {
                warnings.push(Warning {
                    code: "ARRAY_TRUNCATED".into(),
                    message: format!(
                        "content_scripts matches exceeded the {MAX_ARRAY_ITEMS}-item output limit"
                    ),
                });
                return output;
            }
            let value = Value::String(truncate(value, MAX_ARRAY_ITEM_CHARS));
            if !output.contains(&value) {
                output.push(value);
            }
        }
    }
    output
}

fn infer_browser(source_path: &str) -> String {
    if let Some(browser) = metadata_browser_from_path(source_path) {
        return browser.into();
    }
    "Chromium".into()
}

pub(crate) fn yandex_profile_path(path: &str) -> bool {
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

fn metadata_browser_from_path(path: &str) -> Option<&'static str> {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    if lower.contains("/microsoft/edge/")
        || lower.contains("/edge/user data/")
        || lower.contains("/microsoft edge/")
        || lower.contains("/microsoft-edge/")
        || lower.contains("/com.microsoft.emmx/")
    {
        Some("Microsoft Edge")
    } else if lower.contains("/bravesoftware/brave-browser/")
        || lower.contains("/brave-browser/")
        || lower.contains("/com.brave.browser/")
    {
        Some("Brave")
    } else if lower.contains("/vivaldi/") {
        Some("Vivaldi")
    } else if lower.contains("/appdata/local/epic privacy browser/user data/")
        || lower.contains("/library/application support/hiddenreflex/epic/")
    {
        Some("Epic Privacy Browser")
    } else if lower.contains("/appdata/roaming/opera software/opera gx stable/")
        || lower.contains("/library/application support/com.operasoftware.operagx/")
    {
        Some("Opera GX")
    } else if lower.contains("/appdata/roaming/opera software/opera stable/")
        || lower.contains("/library/application support/com.operasoftware.opera/")
        || lower.contains("/.config/opera/")
        || lower.contains("/com.opera.browser/")
    {
        Some("Opera")
    } else if lower.contains("/library/application support/arc/user data/")
        || lower.contains("/appdata/local/packages/thebrowsercompany.arc_ttt1ap7aakyb4/localcache/local/arc/user data/")
    {
        Some("Arc")
    } else if yandex_profile_path(path) {
        Some("Yandex Browser")
    } else if lower.contains("/google/chrome/")
        || lower.contains("/google-chrome/")
        || lower.contains("/chrome/user data/")
        || lower.contains("/com.android.chrome/")
        || lower.contains("/com.google.chrome/")
    {
        Some("Google Chrome")
    } else if lower.contains("/chromium/") {
        Some("Chromium")
    } else {
        None
    }
}
