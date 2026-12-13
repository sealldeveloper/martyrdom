use std::{collections::HashSet, sync::atomic::AtomicBool};

use plist::Value as PlistValue;
use serde_json::{Map, Value};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance},
    parser::{ArtifactSink, check_cancelled, emit_artifact, emit_warning},
    time::normalize_rfc3339,
};

pub fn parse_macos(
    input: &InputMessage,
    basename: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let root = PlistValue::from_file(&input.staged_path)?;
    check_cancelled(cancelled)?;
    let lower = basename.to_ascii_lowercase();
    if lower == "systemversion.plist" {
        parse_system_version(input, &root, config, sink)
    } else if lower == "info.plist" {
        parse_app_info(input, &root, config, sink)
    } else if lower.ends_with(".webloc") {
        parse_webloc(input, &root, config, sink)
    } else {
        parse_recent_plist(input, &root, &lower, config, cancelled, sink)
    }
}

fn dict_string<'a>(dict: &'a plist::Dictionary, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| dict.get(*key).and_then(PlistValue::as_string))
}

fn parse_system_version(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = root.as_dictionary().ok_or_else(|| {
        PluginError::Malformed("SystemVersion.plist root is not a dictionary".into())
    })?;
    let mut attributes = Map::new();
    for (keys, target) in [
        (&["ProductName"][..], "product_name"),
        (
            &["ProductUserVisibleVersion", "ProductVersion"][..],
            "version",
        ),
        (&["ProductBuildVersion"][..], "build"),
        (&["iOSSupportVersion"][..], "ios_support_version"),
    ] {
        if let Some(value) = dict_string(dict, keys) {
            attributes.insert(target.into(), Value::String(value.into()));
        }
    }
    if attributes.is_empty() {
        return Err(PluginError::Malformed(
            "SystemVersion.plist has no recognized version fields".into(),
        ));
    }
    attributes.insert("platform".into(), Value::String("macos".into()));
    let mut stats = ParseStats {
        records_seen: 1,
        ..ParseStats::default()
    };
    emit_artifact(
        Artifact {
            artifact_type: "os.system_info".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: provenance(
                input,
                "apple-property-list",
                "/",
                Some("SystemVersion.plist"),
            ),
            sensitivity: "public".into(),
        },
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_app_info(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = root
        .as_dictionary()
        .ok_or_else(|| PluginError::Malformed("Info.plist root is not a dictionary".into()))?;
    let Some(name) = dict_string(dict, &["CFBundleDisplayName", "CFBundleName"]) else {
        return Err(PluginError::UnsupportedInput(
            "Info.plist is not an application bundle metadata file".into(),
        ));
    };
    let mut attributes = Map::new();
    attributes.insert("name".into(), Value::String(name.into()));
    for (keys, target) in [
        (&["CFBundleIdentifier"][..], "bundle_identifier"),
        (&["CFBundleShortVersionString"][..], "version"),
        (&["CFBundleVersion"][..], "build"),
        (&["LSMinimumSystemVersion"][..], "minimum_system_version"),
    ] {
        if let Some(value) = dict_string(dict, keys) {
            attributes.insert(target.into(), Value::String(value.into()));
        }
    }
    attributes.insert("platform".into(), Value::String("macos".into()));
    let mut stats = ParseStats {
        records_seen: 1,
        ..ParseStats::default()
    };
    emit_artifact(
        Artifact {
            artifact_type: "os.installed_application".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: provenance(input, "apple-property-list", "/", Some("CFBundle")),
            sensitivity: "public".into(),
        },
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_webloc(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = root
        .as_dictionary()
        .ok_or_else(|| PluginError::Malformed("webloc root is not a dictionary".into()))?;
    let target = dict_string(dict, &["URL"])
        .ok_or_else(|| PluginError::Malformed("webloc has no URL".into()))?;
    let mut attributes = Map::new();
    attributes.insert("target".into(), Value::String(target.into()));
    attributes.insert("kind".into(), Value::String("internet_location".into()));
    attributes.insert("platform".into(), Value::String("macos".into()));
    let mut stats = ParseStats {
        records_seen: 1,
        ..ParseStats::default()
    };
    emit_artifact(
        Artifact {
            artifact_type: "os.recent_item".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: provenance(input, "apple-property-list", "/URL", Some("webloc")),
            sensitivity: "private".into(),
        },
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_recent_plist(
    input: &InputMessage,
    root: &PlistValue,
    basename: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut candidates = Vec::new();
    walk_plist(
        root,
        "$",
        0,
        config.max_xml_depth,
        cancelled,
        &mut candidates,
    )?;
    let mut seen = HashSet::new();
    let mut stats = ParseStats::default();
    for candidate in candidates {
        stats.records_seen += 1;
        if candidate.value.len() > config.max_text_bytes || !seen.insert(candidate.value.clone()) {
            continue;
        }
        let mut attributes = Map::new();
        attributes.insert("target".into(), Value::String(candidate.value));
        attributes.insert("platform".into(), Value::String("macos".into()));
        attributes.insert("source_list".into(), Value::String(basename.into()));
        let timestamp = candidate.raw_date.as_deref().and_then(normalize_rfc3339);
        if let Some(raw) = candidate.raw_date {
            attributes.insert("timestamp_raw".into(), Value::String(raw));
        }
        emit_artifact(
            Artifact {
                artifact_type: "os.recent_item".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    "apple-property-list",
                    candidate.path,
                    Some(
                        if basename.ends_with(".sfl")
                            || basename.ends_with(".sfl2")
                            || basename.ends_with(".sfl3")
                        {
                            "NSKeyedArchive/shared-file-list"
                        } else {
                            "recent-items-plist"
                        },
                    ),
                ),
                sensitivity: "private".into(),
            },
            config,
            &mut stats,
            sink,
        )?;
    }
    if stats.artifacts == 0 {
        emit_warning(
            "NO_DECODABLE_RECENT_ITEMS",
            "property list contained no explicit URL or path strings; bookmark blobs are intentionally not guessed",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

struct Candidate {
    path: String,
    value: String,
    raw_date: Option<String>,
}

fn walk_plist(
    value: &PlistValue,
    path: &str,
    depth: usize,
    max_depth: usize,
    cancelled: &AtomicBool,
    out: &mut Vec<Candidate>,
) -> Result<(), PluginError> {
    check_cancelled(cancelled)?;
    if depth > max_depth {
        return Err(PluginError::XmlDepthLimit(max_depth));
    }
    match value {
        PlistValue::Dictionary(dict) => {
            let raw_date = dict.values().find_map(|value| {
                if let PlistValue::Date(date) = value {
                    Some(date.to_xml_format())
                } else {
                    None
                }
            });
            for (key, child) in dict {
                let child_path = format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"));
                if let PlistValue::String(value) = child {
                    if is_recent_target(value) {
                        out.push(Candidate {
                            path: child_path.clone(),
                            value: value.clone(),
                            raw_date: raw_date.clone(),
                        });
                    }
                }
                walk_plist(child, &child_path, depth + 1, max_depth, cancelled, out)?;
            }
        }
        PlistValue::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                walk_plist(
                    child,
                    &format!("{path}/{index}"),
                    depth + 1,
                    max_depth,
                    cancelled,
                    out,
                )?;
            }
        }
        PlistValue::String(value) if is_recent_target(value) => out.push(Candidate {
            path: path.into(),
            value: value.clone(),
            raw_date: None,
        }),
        _ => {}
    }
    Ok(())
}

fn is_recent_target(value: &str) -> bool {
    let value = value.trim();
    value.starts_with("file://")
        || value.starts_with("http://")
        || value.starts_with("https://")
        || value.starts_with("smb://")
        || value.starts_with("afp://")
        || value.starts_with("/Users/")
        || value.starts_with("/Volumes/")
}
