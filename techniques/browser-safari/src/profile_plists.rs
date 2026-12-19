use std::{path::Path, sync::atomic::AtomicBool};

use anyhow::{Context, Result};
use plist::{Dictionary, Value as PlistValue};
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ParseLimits, ParseResult, Provenance, check_cancel, output_full,
    plist_scalar_to_json, timestamp::add_plist_timestamp, validate_input, warning,
};

const MAX_PLIST_DEPTH: usize = 64;
const MAX_PLIST_NODES: usize = 2_000_000;

pub(crate) fn parse_downloads(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let root = read_plist(path, limits, cancelled)?;
    let root = root
        .as_dictionary()
        .context("Safari Downloads.plist root was not a dictionary")?;
    let history = root
        .get("DownloadHistory")
        .and_then(PlistValue::as_array)
        .context("Safari Downloads.plist lacked a DownloadHistory array")?;
    let mut result = ParseResult::default();
    progress(0, Some(history.len() as u64), "Parsing Safari downloads");
    for (index, entry) in history.iter().enumerate() {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let Some(dictionary) = entry.as_dictionary() else {
            result.warnings.push(warning(
                "PARTIAL_SCHEMA",
                &format!("DownloadHistory entry {index} was not a dictionary"),
            ));
            continue;
        };
        let url = dictionary
            .get("DownloadEntryURL")
            .and_then(PlistValue::as_string)
            .map(str::to_owned);
        let target_path = dictionary
            .get("DownloadEntryPath")
            .and_then(PlistValue::as_string)
            .map(str::to_owned);
        if url.is_none() && target_path.is_none() {
            continue;
        }
        let raw_date = dictionary.get("DownloadEntryDateAddedKey");
        let mut attributes = Map::new();
        insert_string(&mut attributes, "url", url);
        insert_string(&mut attributes, "target_path", target_path);
        let timestamp = add_plist_timestamp(
            &mut attributes,
            "added",
            raw_date,
            &format!("Downloads.plist.DownloadHistory[{index}].DownloadEntryDateAddedKey"),
            Some("raw_date_added"),
        );
        for (key, value) in dictionary {
            if key != "DownloadEntryDateAddedKey" && timestamp_like_path(key) {
                add_plist_timestamp(
                    &mut attributes,
                    &normalized_key(key),
                    Some(value),
                    &format!(
                        "Downloads.plist.DownloadHistory[{index}].{}",
                        escape_path_key(key)
                    ),
                    None,
                );
            }
        }
        attributes.insert(
            "source_metadata".into(),
            Value::Object(plist_scalar_metadata(dictionary)),
        );
        copy_plist_scalar(
            dictionary,
            "DownloadEntryProgressTotalToLoad",
            "total_bytes",
            &mut attributes,
        );
        copy_plist_scalar(
            dictionary,
            "DownloadEntryProgressBytesSoFar",
            "received_bytes",
            &mut attributes,
        );
        copy_plist_scalar(
            dictionary,
            "DownloadEntryProgressBytesSoFarKey",
            "received_bytes",
            &mut attributes,
        );
        copy_plist_scalar(
            dictionary,
            "DownloadEntryIdentifier",
            "download_identifier",
            &mut attributes,
        );
        copy_plist_scalar(
            dictionary,
            "DownloadEntryShouldOpenWhenDone",
            "open_when_done",
            &mut attributes,
        );
        result.artifacts.push(Artifact {
            artifact_type: "web.download".into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: Provenance {
                table: "Downloads.plist/DownloadHistory".into(),
                rowid: json!(index as i64 + 1),
                schema_version: 0,
                columns: sorted_keys(dictionary),
            },
            sensitivity: "private".into(),
        });
        if (index + 1) % 500 == 0 {
            progress(
                (index + 1) as u64,
                Some(history.len() as u64),
                "Parsing Safari downloads",
            );
        }
    }
    progress(
        history.len() as u64,
        Some(history.len() as u64),
        "Parsed Safari downloads",
    );
    Ok(result)
}

pub(crate) fn parse_top_sites(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let root = read_plist(path, limits, cancelled)?;
    let basename = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("Safari sites plist");
    let (sites, collection_name) = if let Some(dictionary) = root.as_dictionary() {
        [
            "TopSites",
            "FrequentlyVisitedSites",
            "FrequentlyVisitedSitesCache",
        ]
        .iter()
        .find_map(|key| {
            dictionary
                .get(*key)
                .and_then(PlistValue::as_array)
                .map(|sites| (sites, *key))
        })
        .with_context(|| format!("{basename} lacked a supported sites array"))?
    } else if let Some(sites) = root.as_array() {
        (sites, "root")
    } else {
        anyhow::bail!("{basename} root was neither a dictionary nor an array")
    };
    let mut result = ParseResult::default();
    progress(0, Some(sites.len() as u64), "Parsing Safari top sites");
    for (index, site) in sites.iter().enumerate() {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let Some(dictionary) = site.as_dictionary() else {
            continue;
        };
        let Some(url) = first_string(dictionary, &["TopSiteURLString", "URLString", "URL"]) else {
            continue;
        };
        let mut attributes = Map::new();
        attributes.insert("url".into(), Value::String(url));
        insert_string(
            &mut attributes,
            "title",
            first_string(dictionary, &["TopSiteTitle", "Title"]),
        );
        for (source, destination) in [
            ("TopSiteIsPinned", "is_pinned"),
            ("TopSitePageGridPosition", "grid_position"),
            ("TopSiteScore", "score"),
            ("Score", "score"),
        ] {
            copy_plist_scalar(dictionary, source, destination, &mut attributes);
        }
        result.artifacts.push(Artifact {
            artifact_type: "web.top_site".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                table: format!("{basename}/{collection_name}"),
                rowid: json!(index as i64 + 1),
                schema_version: 0,
                columns: sorted_keys(dictionary),
            },
            sensitivity: "private".into(),
        });
    }
    progress(
        sites.len() as u64,
        Some(sites.len() as u64),
        "Parsed Safari top sites",
    );
    Ok(result)
}

pub(crate) fn parse_session_plist(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let root = read_plist(path, limits, cancelled)?;
    let mut state = PlistWalkState::default();
    let mut result = ParseResult::default();
    let container = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("Safari session plist");
    progress(0, None, "Parsing Safari session state");
    walk_session(
        &root,
        "$",
        0,
        container,
        &mut state,
        limits,
        cancelled,
        &mut result,
        &mut progress,
    )?;
    if state.node_limit_reached {
        result.warnings.push(warning(
            "INPUT_COMPLEXITY_LIMIT",
            "Safari session plist traversal stopped at the node limit",
        ));
    }
    if result.artifacts.is_empty() {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "Safari session plist contained no recognized URL-bearing tab entries",
        ));
    }
    progress(
        result.artifacts.len() as u64,
        Some(result.artifacts.len() as u64),
        "Parsed Safari session state",
    );
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn walk_session(
    value: &PlistValue,
    path: &str,
    depth: usize,
    container: &str,
    state: &mut PlistWalkState,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    check_cancel(cancelled)?;
    if output_full(result, limits) || state.nodes >= MAX_PLIST_NODES {
        state.node_limit_reached |= state.nodes >= MAX_PLIST_NODES;
        return Ok(());
    }
    if depth > MAX_PLIST_DEPTH {
        result.warnings.push(warning(
            "INPUT_COMPLEXITY_LIMIT",
            "Safari session plist exceeded the maximum nesting depth",
        ));
        return Ok(());
    }
    state.nodes += 1;
    match value {
        PlistValue::Dictionary(dictionary) => {
            if let Some(url) = first_string(
                dictionary,
                &[
                    "TabURL",
                    "URLString",
                    "URL",
                    "SessionHistoryEntryURL",
                    "WebKitTabURL",
                    "OriginalURL",
                    "LastVisitURL",
                ],
            ) {
                state.sequence += 1;
                let mut attributes = Map::new();
                attributes.insert("url".into(), Value::String(url));
                attributes.insert("plist_path".into(), Value::String(path.to_owned()));
                attributes.insert(
                    "session_container".into(),
                    Value::String(container.to_owned()),
                );
                insert_string(
                    &mut attributes,
                    "title",
                    first_string(
                        dictionary,
                        &[
                            "TabTitle",
                            "Title",
                            "SessionHistoryEntryTitle",
                            "WebKitTabTitle",
                        ],
                    ),
                );
                for (source, destination) in [
                    ("TabUUID", "tab_uuid"),
                    ("WindowUUID", "window_uuid"),
                    ("IsPrivate", "is_private"),
                    ("PrivateBrowsing", "is_private"),
                    ("Selected", "is_selected"),
                    ("Pinned", "is_pinned"),
                ] {
                    copy_plist_scalar(dictionary, source, destination, &mut attributes);
                }
                let mut timestamp = None;
                for key in [
                    "LastVisitTime",
                    "DateClosed",
                    "LastModified",
                    "Timestamp",
                    "VisitTime",
                ] {
                    let Some(value) = dictionary.get(key) else {
                        continue;
                    };
                    let normalized = add_plist_timestamp(
                        &mut attributes,
                        &normalized_key(key),
                        Some(value),
                        &format!("{path}.{}", escape_path_key(key)),
                        timestamp.is_none().then_some("raw_session_time"),
                    );
                    if timestamp.is_none() && normalized.is_some() {
                        timestamp = normalized;
                    }
                }
                attributes.insert(
                    "source_metadata".into(),
                    Value::Object(plist_scalar_metadata(dictionary)),
                );
                result.artifacts.push(Artifact {
                    artifact_type: "web.session".into(),
                    category: "data".into(),
                    timestamp,
                    attributes,
                    provenance: Provenance {
                        table: container.to_owned(),
                        rowid: json!(state.sequence),
                        schema_version: 0,
                        columns: sorted_keys(dictionary),
                    },
                    sensitivity: "private".into(),
                });
                if state.sequence % 500 == 0 {
                    progress(state.sequence as u64, None, "Parsing Safari session state");
                }
            }
            for (key, child) in dictionary {
                let child_path = format!("{path}.{}", escape_path_key(key));
                walk_session(
                    child,
                    &child_path,
                    depth + 1,
                    container,
                    state,
                    limits,
                    cancelled,
                    result,
                    progress,
                )?;
                if output_full(result, limits) || state.node_limit_reached {
                    break;
                }
            }
        }
        PlistValue::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                let child_path = format!("{path}[{index}]");
                walk_session(
                    child,
                    &child_path,
                    depth + 1,
                    container,
                    state,
                    limits,
                    cancelled,
                    result,
                    progress,
                )?;
                if output_full(result, limits) || state.node_limit_reached {
                    break;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn parse_preferences(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let root = read_plist(path, limits, cancelled)?;
    let mut result = ParseResult::default();
    let mut state = PlistWalkState::default();
    progress(0, None, "Parsing Safari preferences");
    walk_preferences(
        &root,
        "$",
        0,
        &mut state,
        limits,
        cancelled,
        &mut result,
        &mut progress,
    )?;
    if state.node_limit_reached {
        result.warnings.push(warning(
            "INPUT_COMPLEXITY_LIMIT",
            "Safari preferences traversal stopped at the node limit",
        ));
    }
    progress(
        result.artifacts.len() as u64,
        Some(result.artifacts.len() as u64),
        "Parsed Safari preferences",
    );
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn walk_preferences(
    value: &PlistValue,
    path: &str,
    depth: usize,
    state: &mut PlistWalkState,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    check_cancel(cancelled)?;
    if output_full(result, limits) || state.nodes >= MAX_PLIST_NODES {
        state.node_limit_reached |= state.nodes >= MAX_PLIST_NODES;
        return Ok(());
    }
    if depth > MAX_PLIST_DEPTH {
        return Ok(());
    }
    state.nodes += 1;
    match value {
        PlistValue::Dictionary(dictionary) => {
            for (key, child) in dictionary {
                let child_path = format!("{path}.{}", escape_path_key(key));
                walk_preferences(
                    child,
                    &child_path,
                    depth + 1,
                    state,
                    limits,
                    cancelled,
                    result,
                    progress,
                )?;
                if output_full(result, limits) || state.node_limit_reached {
                    break;
                }
            }
        }
        PlistValue::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                let child_path = format!("{path}[{index}]");
                walk_preferences(
                    child,
                    &child_path,
                    depth + 1,
                    state,
                    limits,
                    cancelled,
                    result,
                    progress,
                )?;
                if output_full(result, limits) || state.node_limit_reached {
                    break;
                }
            }
        }
        PlistValue::Data(data) => {
            emit_preference(
                path,
                Some(json!(data.len())),
                "data_length",
                true,
                None,
                state,
                result,
            );
        }
        _ => {
            if let Some(json_value) = plist_scalar_to_json(value) {
                emit_preference(
                    path,
                    Some(json_value),
                    "value",
                    false,
                    timestamp_like_path(path).then_some(value),
                    state,
                    result,
                );
            }
        }
    }
    if state.sequence % 500 == 0 && state.sequence > 0 {
        progress(state.sequence as u64, None, "Parsing Safari preferences");
    }
    Ok(())
}

fn emit_preference(
    path: &str,
    value: Option<Value>,
    value_key: &str,
    content_omitted: bool,
    timestamp_value: Option<&PlistValue>,
    state: &mut PlistWalkState,
    result: &mut ParseResult,
) {
    state.sequence += 1;
    let mut attributes = Map::new();
    attributes.insert("key_path".into(), Value::String(path.to_owned()));
    if let Some(value) = value {
        attributes.insert(value_key.into(), value);
    }
    if content_omitted {
        attributes.insert("content_omitted".into(), Value::Bool(true));
    }
    let timestamp = timestamp_value.and_then(|value| {
        add_plist_timestamp(
            &mut attributes,
            "value",
            Some(value),
            path,
            Some("raw_preference_time"),
        )
    });
    result.artifacts.push(Artifact {
        artifact_type: "web.preference".into(),
        category: "data".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            table: "com.apple.Safari.plist".into(),
            rowid: json!(state.sequence),
            schema_version: 0,
            columns: vec![path.to_owned()],
        },
        sensitivity: "private".into(),
    });
}

#[derive(Default)]
struct PlistWalkState {
    nodes: usize,
    sequence: i64,
    node_limit_reached: bool,
}

fn read_plist(path: &Path, limits: &ParseLimits, cancelled: &AtomicBool) -> Result<PlistValue> {
    validate_input(path, limits, cancelled)?;
    PlistValue::from_file(path)
        .with_context(|| format!("parse staged Safari plist {}", path.display()))
}

fn first_string(dictionary: &Dictionary, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        dictionary
            .get(*key)
            .and_then(PlistValue::as_string)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    })
}

fn normalized_key(value: &str) -> String {
    let mut output = String::new();
    for (index, character) in value.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                output.push('_');
            }
            output.push(character.to_ascii_lowercase());
        } else if character.is_ascii_alphanumeric() {
            output.push(character.to_ascii_lowercase());
        } else if !output.ends_with('_') {
            output.push('_');
        }
    }
    output.trim_matches('_').to_owned()
}

fn plist_scalar_metadata(dictionary: &Dictionary) -> Map<String, Value> {
    dictionary
        .iter()
        .filter_map(|(key, value)| plist_scalar_to_json(value).map(|value| (key.clone(), value)))
        .collect()
}

fn copy_plist_scalar(
    dictionary: &Dictionary,
    source: &str,
    destination: &str,
    attributes: &mut Map<String, Value>,
) {
    if attributes.contains_key(destination) {
        return;
    }
    if let Some(value) = dictionary.get(source).and_then(plist_scalar_to_json) {
        attributes.insert(destination.to_owned(), value);
    }
}

fn insert_string(attributes: &mut Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(value) = value {
        attributes.insert(key.to_owned(), Value::String(value));
    }
}

fn sorted_keys(dictionary: &Dictionary) -> Vec<String> {
    let mut keys = dictionary.keys().cloned().collect::<Vec<_>>();
    keys.sort();
    keys
}

fn escape_path_key(key: &str) -> String {
    key.replace('\\', "\\\\").replace('.', "\\.")
}

fn timestamp_like_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "time", "date", "modified", "created", "accessed", "closed", "visited", "expiry", "expires",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Value as PlistValue;
    use std::{collections::BTreeMap, sync::atomic::AtomicBool};
    use tempfile::tempdir;

    fn parse(path: &Path) -> ParseResult {
        crate::parse_input(
            path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap()
    }

    #[test]
    fn parses_downloads_top_sites_and_session_plists() {
        let dir = tempdir().unwrap();
        let downloads = dir.path().join("Downloads.plist");
        let download_entry = PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([
                (
                    "DownloadEntryURL".into(),
                    PlistValue::String("https://example.test/file.zip".into()),
                ),
                (
                    "DownloadEntryPath".into(),
                    PlistValue::String("/Users/a/Downloads/file.zip".into()),
                ),
                (
                    "DownloadEntryDateAddedKey".into(),
                    PlistValue::Real(700_000_000.0),
                ),
                (
                    "DownloadEntryProgressTotalToLoad".into(),
                    PlistValue::Integer(4096.into()),
                ),
            ])
            .into_iter()
            .collect(),
        );
        PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([(
                "DownloadHistory".into(),
                PlistValue::Array(vec![download_entry]),
            )])
            .into_iter()
            .collect(),
        )
        .to_file_binary(&downloads)
        .unwrap();
        let parsed = parse(&downloads);
        let expected: Value =
            serde_json::from_str(include_str!("../tests/fixtures/downloads_expected.json"))
                .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
        assert_eq!(parsed.artifacts[0].artifact_type, "web.download");

        let tops = dir.path().join("TopSites.plist");
        let site = PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([
                (
                    "TopSiteURLString".into(),
                    PlistValue::String("https://top.test/".into()),
                ),
                ("TopSiteTitle".into(), PlistValue::String("Top".into())),
            ])
            .into_iter()
            .collect(),
        );
        PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([(
                "TopSites".into(),
                PlistValue::Array(vec![site]),
            )])
            .into_iter()
            .collect(),
        )
        .to_file_xml(&tops)
        .unwrap();
        let parsed = parse(&tops);
        let expected: Value =
            serde_json::from_str(include_str!("../tests/fixtures/top_sites_expected.json"))
                .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
        assert_eq!(parsed.artifacts[0].artifact_type, "web.top_site");

        let frequently = dir.path().join("fReQuEnTlYvIsItEdSiTeS.pLiSt");
        let frequent_site = PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([
                (
                    "URL".into(),
                    PlistValue::String("https://frequent.test/".into()),
                ),
                ("Title".into(), PlistValue::String("Frequent".into())),
                ("Score".into(), PlistValue::Real(10.5)),
            ])
            .into_iter()
            .collect(),
        );
        PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([(
                "FrequentlyVisitedSitesCache".into(),
                PlistValue::Array(vec![frequent_site]),
            )])
            .into_iter()
            .collect(),
        )
        .to_file_binary(&frequently)
        .unwrap();
        let parsed = parse(&frequently);
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(parsed.artifacts[0].artifact_type, "web.top_site");
        assert_eq!(
            parsed.artifacts[0].attributes["url"],
            "https://frequent.test/"
        );
        assert_eq!(parsed.artifacts[0].attributes["score"], 10.5);
        assert_eq!(
            parsed.artifacts[0].provenance.table,
            "fReQuEnTlYvIsItEdSiTeS.pLiSt/FrequentlyVisitedSitesCache"
        );

        let session = dir.path().join("LastSession.plist");
        let tab = PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([
                (
                    "TabURL".into(),
                    PlistValue::String("https://tab.test/".into()),
                ),
                ("TabTitle".into(), PlistValue::String("Tab".into())),
                ("FormValue".into(), PlistValue::String("do-not-emit".into())),
            ])
            .into_iter()
            .collect(),
        );
        PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([(
                "Windows".into(),
                PlistValue::Array(vec![tab]),
            )])
            .into_iter()
            .collect(),
        )
        .to_file_binary(&session)
        .unwrap();
        let parsed = parse(&session);
        let expected: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/session_plist_expected.json"
        ))
        .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
        assert_eq!(parsed.artifacts[0].artifact_type, "web.session");
        assert_eq!(
            parsed.artifacts[0].attributes["source_metadata"]["FormValue"],
            "do-not-emit"
        );

        let mixed_session = dir.path().join("lAsTsEsSiOn.PlIsT");
        std::fs::copy(&session, &mixed_session).unwrap();
        let parsed = parse(&mixed_session);
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(parsed.artifacts[0].artifact_type, "web.session");
    }

    #[test]
    fn preferences_preserve_scalars_and_omit_blob_contents() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cOm.ApPlE.sAfArI.pLiSt");
        PlistValue::Dictionary(
            BTreeMap::<String, PlistValue>::from([
                (
                    "HomePage".into(),
                    PlistValue::String("https://home.test/".into()),
                ),
                (
                    "AuthToken".into(),
                    PlistValue::String("secret-value".into()),
                ),
                ("Blob".into(), PlistValue::Data(vec![1, 2, 3, 4])),
            ])
            .into_iter()
            .collect(),
        )
        .to_file_binary(&path)
        .unwrap();
        let parsed = parse(&path);
        assert_eq!(parsed.artifacts.len(), 3);
        let auth_token = parsed
            .artifacts
            .iter()
            .find(|artifact| artifact.attributes["key_path"] == "$.AuthToken")
            .unwrap();
        assert_eq!(auth_token.attributes["value"], "secret-value");
        assert!(auth_token.attributes.get("content_omitted").is_none());
        let blob = parsed
            .artifacts
            .iter()
            .find(|artifact| artifact.attributes["key_path"] == "$.Blob")
            .unwrap();
        assert_eq!(blob.attributes["data_length"], 4);
        assert_eq!(blob.attributes["content_omitted"], true);
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(serialized.contains("https://home.test/"));
        assert!(serialized.contains("secret-value"));
        assert!(!serialized.contains("AQIDBA"));
    }
}
