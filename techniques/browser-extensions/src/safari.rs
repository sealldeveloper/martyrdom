use std::{io::Cursor, sync::atomic::AtomicBool};

use plist::{Dictionary, Value as PlistValue};
use serde_json::{Map, Value};

use crate::{
    model::{
        Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParsedExtension,
        PluginError, Provenance, Warning,
    },
    util::{
        MAX_ARRAY_ITEM_CHARS, MAX_ARRAY_ITEMS, MAX_ATTRIBUTE_CHARS, check_cancel,
        context_object_id, enabled_context, insert_sanitized_url, normalized_source_path,
        path_components, read_bounded, source_name, source_timestamp, truncate,
    },
};

const SAFARI_EXTENSION_POINTS: &[&str] = &[
    "com.apple.Safari.web-extension",
    "com.apple.Safari.content-blocker",
    "com.apple.Safari.extension",
];

pub(crate) fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedExtension, PluginError> {
    let source_path = normalized_source_path(input);
    let lower_path = source_path.to_ascii_lowercase();
    let kind = if lower_path.contains(".safariextension/info.plist") {
        SafariKind::Legacy
    } else if lower_path.contains(".appex/contents/info.plist") {
        SafariKind::AppExtension
    } else {
        return Err(PluginError::UnsupportedInput(
            "Info.plist was not inside a Safari extension bundle".into(),
        ));
    };
    let bytes = read_bounded(input, config, cancelled)?;
    let root = PlistValue::from_reader(Cursor::new(bytes))
        .map_err(|error| PluginError::MalformedPlist(format!("{}: {error}", source_name(input))))?;
    check_cancel(cancelled)?;
    let dictionary = root.as_dictionary().ok_or_else(|| {
        PluginError::MalformedPlist("Safari Info.plist root was not a dictionary".into())
    })?;

    let extension_point = extension_point(dictionary);
    if matches!(kind, SafariKind::AppExtension)
        && !extension_point
            .as_deref()
            .is_some_and(|value| SAFARI_EXTENSION_POINTS.contains(&value))
    {
        return Err(PluginError::UnsupportedInput(
            "app extension Info.plist did not declare a supported Safari NSExtension point".into(),
        ));
    }

    let extension_id = plist_string(dictionary, &["CFBundleIdentifier"]).ok_or_else(|| {
        PluginError::MalformedPlist("Safari extension lacked CFBundleIdentifier".into())
    })?;
    let name = plist_string(dictionary, &["CFBundleDisplayName", "CFBundleName"])
        .unwrap_or_else(|| extension_id.clone());
    let version = plist_string(
        dictionary,
        &["CFBundleShortVersionString", "CFBundleVersion"],
    );
    let mut warnings = Vec::new();
    let mut attributes = Map::new();
    attributes.insert(
        "extension_id".into(),
        Value::String(truncate(&extension_id, 1_024)),
    );
    attributes.insert(
        "name".into(),
        Value::String(truncate(&name, MAX_ATTRIBUTE_CHARS)),
    );
    if let Some(version) = &version {
        attributes.insert("version".into(), Value::String(truncate(version, 256)));
    }
    if let Some(bundle_version) = plist_string(dictionary, &["CFBundleVersion"]) {
        attributes.insert(
            "bundle_version".into(),
            Value::String(truncate(&bundle_version, 256)),
        );
    }
    if let Some(description) = plist_string(dictionary, &["Description", "CFBundleGetInfoString"]) {
        attributes.insert(
            "description".into(),
            Value::String(truncate(&description, MAX_ATTRIBUTE_CHARS)),
        );
    }
    if let Some(author) = plist_string(dictionary, &["Author"]) {
        attributes.insert("author".into(), Value::String(truncate(&author, 2_048)));
    }
    if let Some(extension_point) = &extension_point {
        attributes.insert(
            "extension_point".into(),
            Value::String(truncate(extension_point, 512)),
        );
    }

    insert_sanitized_url(
        &mut attributes,
        "homepage_url",
        plist_string(dictionary, &["Website"]).as_deref(),
    );
    insert_sanitized_url(
        &mut attributes,
        "update_url",
        plist_string(dictionary, &["Update Manifest URL", "UpdateManifestURL"]).as_deref(),
    );

    let permission_paths = safari_permissions(dictionary, &mut attributes, &mut warnings);
    attributes.insert("browser_family".into(), Value::String("safari".into()));
    attributes.insert("browser".into(), Value::String("Safari".into()));
    attributes.insert(
        "profile".into(),
        input
            .metadata
            .get("profile")
            .or_else(|| input.metadata.get("profile_name"))
            .or_else(|| input.metadata.get("profileName"))
            .and_then(Value::as_str)
            .map(|value| Value::String(truncate(value, 1_024)))
            .unwrap_or_else(|| Value::String("Default".into())),
    );
    attributes.insert(
        "bundle_path".into(),
        Value::String(bundle_path(&source_path)),
    );
    attributes.insert("source_path".into(), Value::String(source_path));
    attributes.insert(
        "install_type".into(),
        Value::String(
            match kind {
                SafariKind::Legacy => "safari-legacy-extension",
                SafariKind::AppExtension => "safari-app-extension",
            }
            .into(),
        ),
    );
    attributes.insert(
        "staged_companion_count".into(),
        Value::from(input.companions.len() as u64),
    );
    context_object_id(input, &mut attributes);
    enabled_context(input, &mut attributes);
    let timestamp = source_timestamp(input, &mut attributes);

    let mut plist_paths = vec![
        "$.CFBundleIdentifier".into(),
        "$.CFBundleDisplayName|$.CFBundleName".into(),
    ];
    if version.is_some() {
        plist_paths.push("$.CFBundleShortVersionString|$.CFBundleVersion".into());
    }
    if extension_point.is_some() {
        plist_paths.push("$.NSExtension.NSExtensionPointIdentifier".into());
    }
    plist_paths.extend(permission_paths);

    Ok(ParsedExtension {
        artifact: Artifact {
            artifact_type: "web.extension".into(),
            category: "configuration".into(),
            timestamp,
            attributes,
            provenance: Provenance {
                source: source_name(input),
                format: match kind {
                    SafariKind::Legacy => "safari-extension-info-plist",
                    SafariKind::AppExtension => "safari-app-extension-info-plist",
                }
                .into(),
                json_pointer: None,
                plist_paths: Some(plist_paths),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
            },
            sensitivity: "private".into(),
        },
        warnings,
        format: match kind {
            SafariKind::Legacy => "safari_legacy_plist",
            SafariKind::AppExtension => "safari_appex_plist",
        },
    })
}

#[derive(Debug, Clone, Copy)]
enum SafariKind {
    Legacy,
    AppExtension,
}

fn extension_point(dictionary: &Dictionary) -> Option<String> {
    dictionary
        .get("NSExtension")
        .and_then(PlistValue::as_dictionary)
        .and_then(|value| value.get("NSExtensionPointIdentifier"))
        .and_then(PlistValue::as_string)
        .map(ToOwned::to_owned)
}

fn plist_string(dictionary: &Dictionary, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| dictionary.get(*key).and_then(PlistValue::as_string))
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned)
}

fn safari_permissions(
    dictionary: &Dictionary,
    attributes: &mut Map<String, Value>,
    warnings: &mut Vec<Warning>,
) -> Vec<String> {
    let Some(permissions) = dictionary
        .get("Permissions")
        .and_then(PlistValue::as_dictionary)
    else {
        attributes.insert("permission_scope_available".into(), Value::Bool(false));
        return Vec::new();
    };
    attributes.insert("permission_scope_available".into(), Value::Bool(true));
    let mut paths = vec!["$.Permissions".into()];
    let mut groups = permissions
        .keys()
        .take(MAX_ARRAY_ITEMS)
        .map(|value| Value::String(truncate(value, MAX_ARRAY_ITEM_CHARS)))
        .collect::<Vec<_>>();
    groups.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
    if !groups.is_empty() {
        attributes.insert("permission_groups".into(), Value::Array(groups));
    }

    let website_access = permissions
        .get("Website Access")
        .or_else(|| permissions.get("WebsiteAccess"))
        .and_then(PlistValue::as_dictionary);
    if let Some(website_access) = website_access {
        paths.push("$.Permissions.Website Access".into());
        if let Some(domains) = website_access
            .get("Allowed Domains")
            .or_else(|| website_access.get("AllowedDomains"))
            .and_then(PlistValue::as_array)
        {
            let mut host_permissions = Vec::new();
            for domain in domains {
                let Some(domain) = domain.as_string() else {
                    continue;
                };
                if host_permissions.len() == MAX_ARRAY_ITEMS {
                    warnings.push(Warning {
                        code: "ARRAY_TRUNCATED".into(),
                        message: format!(
                            "Safari allowed domains exceeded the {MAX_ARRAY_ITEMS}-item output limit"
                        ),
                    });
                    break;
                }
                host_permissions.push(Value::String(truncate(domain, MAX_ARRAY_ITEM_CHARS)));
            }
            if !host_permissions.is_empty() {
                attributes.insert("host_permissions".into(), Value::Array(host_permissions));
                paths.push("$.Permissions.Website Access.Allowed Domains".into());
            }
        }
        if let Some(include_secure) = website_access
            .get("Include Secure Pages")
            .or_else(|| website_access.get("IncludeSecurePages"))
            .and_then(PlistValue::as_boolean)
        {
            attributes.insert("include_secure_pages".into(), Value::Bool(include_secure));
            paths.push("$.Permissions.Website Access.Include Secure Pages".into());
        }
    }
    paths
}

fn bundle_path(source_path: &str) -> String {
    let components = path_components(source_path);
    let end = components
        .iter()
        .rposition(|component| {
            component.to_ascii_lowercase().ends_with(".safariextension")
                || component.to_ascii_lowercase().ends_with(".appex")
        })
        .map(|index| index + 1)
        .unwrap_or(components.len().saturating_sub(1));
    if end == 0 {
        ".".into()
    } else {
        components[..end].join("/")
    }
}
