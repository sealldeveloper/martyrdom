//! Metadata-only parser for installed Firefox extension packages. Never executes package code.
use std::{
    fs::File,
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use zip::ZipArchive;

use crate::{Artifact, ParseLimits, ParseResult, Provenance};

const MAX_XPI_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_ITEMS: usize = 256;

/// Only package files inside a Firefox profile's `extensions` directory are supported.
/// This guard is repeated at dispatch, independent of the manifest selector.
pub fn installed_xpi_path(source_path: &str) -> bool {
    let normalized = source_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').collect();
    let Some(extension_index) = parts
        .iter()
        .rposition(|p| p.eq_ignore_ascii_case("extensions"))
    else {
        return false;
    };
    if extension_index + 2 != parts.len()
        || !parts[extension_index + 1]
            .to_ascii_lowercase()
            .ends_with(".xpi")
    {
        return false;
    }
    if parts[extension_index + 1].len() < 5 {
        return false;
    }
    let profile_index = parts.iter().enumerate().find_map(|(index, part)| {
        if part.eq_ignore_ascii_case("profiles")
            && index >= 2
            && parts[index - 1].eq_ignore_ascii_case("firefox")
            && (parts[index - 2].eq_ignore_ascii_case("mozilla")
                || parts[index - 2].eq_ignore_ascii_case("application support"))
        {
            Some(index + 1)
        } else if part.eq_ignore_ascii_case(".mozilla")
            && parts
                .get(index + 1)
                .is_some_and(|p| p.eq_ignore_ascii_case("firefox"))
        {
            Some(index + 2)
        } else {
            None
        }
    });
    profile_index.is_some_and(|index| index + 1 == extension_index && !parts[index].is_empty())
}

pub fn parse_xpi(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    if cancelled.load(Ordering::Relaxed) {
        bail!("cancelled");
    }
    let file = File::open(path).context("open staged Firefox XPI")?;
    let length = file.metadata()?.len();
    if length > MAX_XPI_BYTES || length > limits.max_input_bytes {
        bail!("Firefox XPI exceeds the configured package size limit");
    }
    let mut archive = ZipArchive::new(file).context("parse Firefox XPI ZIP")?;
    if archive.len() > MAX_ENTRIES {
        bail!("Firefox XPI has too many members");
    }
    if archive
        .file_names()
        .filter(|name| name.as_ref().is_ok_and(|name| name == "manifest.json"))
        .count()
        != 1
    {
        bail!("Firefox XPI must contain exactly one root manifest.json");
    }
    // Exact root member only: nested manifests may describe unrelated vendored packages.
    let manifest = archive
        .by_name("manifest.json")
        .context("Firefox XPI lacks a root manifest.json")?;
    if manifest.size() > MAX_MANIFEST_BYTES {
        bail!("Firefox XPI manifest exceeds size limit");
    }
    let mut bytes = Vec::new();
    manifest
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        bail!("Firefox XPI manifest exceeds decompressed size limit");
    }
    if cancelled.load(Ordering::Relaxed) {
        bail!("cancelled");
    }
    let root: Value = serde_json::from_slice(&bytes).context("parse Firefox XPI manifest JSON")?;
    let object = root
        .as_object()
        .context("Firefox XPI manifest root is not an object")?;
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .context("Firefox XPI manifest lacks name")?;
    let version = object
        .get("version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .context("Firefox XPI manifest lacks version")?;
    let mut attrs = Map::new();
    attrs.insert("name".into(), json!(bounded(name, 2048)));
    attrs.insert("version".into(), json!(bounded(version, 256)));
    attrs.insert("package_metadata_only".into(), json!(true));
    attrs.insert("installed_state_unknown".into(), json!(true));
    attrs.insert("package_bytes".into(), json!(length));
    if let Some(version) = object.get("manifest_version").and_then(Value::as_u64) {
        attrs.insert("manifest_version".into(), json!(version));
    }
    if let Some(description) = object.get("description").and_then(Value::as_str) {
        attrs.insert("description".into(), json!(bounded(description, 2048)));
    }
    let gecko = object
        .get("browser_specific_settings")
        .or_else(|| object.get("applications"))
        .and_then(|value| value.get("gecko"));
    if let Some(id) = gecko
        .and_then(|value| value.get("id"))
        .and_then(Value::as_str)
    {
        attrs.insert("addon_id".into(), json!(bounded(id, 512)));
    }
    if let Some(min) = gecko
        .and_then(|value| value.get("strict_min_version"))
        .and_then(Value::as_str)
    {
        attrs.insert("strict_min_version".into(), json!(bounded(min, 128)));
    }
    if let Some(max) = gecko
        .and_then(|value| value.get("strict_max_version"))
        .and_then(Value::as_str)
    {
        attrs.insert("strict_max_version".into(), json!(bounded(max, 128)));
    }
    for key in [
        "permissions",
        "optional_permissions",
        "host_permissions",
        "optional_host_permissions",
    ] {
        if let Some(values) = object.get(key).and_then(Value::as_array) {
            let bounded_values: Vec<Value> = values
                .iter()
                .take(MAX_ITEMS)
                .filter_map(Value::as_str)
                .map(|value| json!(bounded(value, 2048)))
                .collect();
            attrs.insert(key.into(), Value::Array(bounded_values));
            if values.len() > MAX_ITEMS {
                attrs.insert(format!("{key}_truncated"), json!(true));
            }
        }
    }
    let matches: Vec<Value> = object
        .get("content_scripts")
        .and_then(Value::as_array)
        .into_iter()
        .flat_map(|scripts| scripts.iter().take(MAX_ITEMS))
        .filter_map(|script| script.get("matches").and_then(Value::as_array))
        .flat_map(|values| values.iter().take(MAX_ITEMS))
        .filter_map(Value::as_str)
        .take(MAX_ITEMS)
        .map(|match_scope| json!(bounded(match_scope, 2048)))
        .collect();
    if !matches.is_empty() {
        attrs.insert("content_script_matches".into(), Value::Array(matches));
    }
    progress(1, Some(1), "Parsed Firefox XPI manifest");
    Ok(ParseResult {
        artifacts: vec![Artifact {
            artifact_type: "web.extension".into(),
            category: "configuration".into(),
            timestamp: None,
            attributes: attrs,
            provenance: Provenance {
                table: "manifest.json".into(),
                rowid: json!("/"),
                schema_version: 0,
                columns: [
                    "name",
                    "version",
                    "manifest_version",
                    "description",
                    "browser_specific_settings.gecko",
                    "applications.gecko",
                    "permissions",
                    "optional_permissions",
                    "host_permissions",
                    "optional_host_permissions",
                    "content_scripts.matches",
                ]
                .into_iter()
                .map(str::to_string)
                .collect(),
            },
            sensitivity: "private".into(),
        }],
        warnings: Vec::new(),
    })
}

fn bounded(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn only_installed_profile_packages() {
        assert!(installed_xpi_path(
            "Users/A/.mozilla/firefox/abc.default/extensions/addon@example.xpi"
        ));
        assert!(installed_xpi_path(
            "C:\\Users\\A\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\abc\\extensions\\id.xpi"
        ));
        assert!(!installed_xpi_path("Users/A/Downloads/addon.xpi"));
        assert!(installed_xpi_path(
            "Users/A/Library/Application Support/Firefox/Profiles/abc/extensions/id.xpi"
        ));
        assert!(!installed_xpi_path(
            "Users/A/.mozilla/firefox/abc/extensions/subdir/id.xpi"
        ));
        assert!(!installed_xpi_path(
            "Users/A/.mozilla/firefox/abc/other/extensions/id.xpi"
        ));
    }

    #[test]
    fn parses_only_root_manifest_without_leaking_arbitrary_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("addon.xpi");
        let file = File::create(&path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(br#"{"name":"Example","version":"1.0","browser_specific_settings":{"gecko":{"id":"addon@example.test"}},"permissions":["storage","https://example.test/*"],"secret":"SENTINEL"}"#).unwrap();
        zip.finish().unwrap();
        let parsed = parse_xpi(
            &path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        let artifact = &parsed.artifacts[0];
        assert_eq!(artifact.attributes["addon_id"], "addon@example.test");
        assert_eq!(artifact.attributes["permissions"][0], "storage");
        assert_eq!(artifact.attributes["installed_state_unknown"], true);
        assert!(
            !serde_json::to_string(artifact)
                .unwrap()
                .contains("SENTINEL")
        );
    }

    #[test]
    fn rejects_oversized_decompressed_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.xpi");
        let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
        zip.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(&vec![b'a'; MAX_MANIFEST_BYTES as usize + 1])
            .unwrap();
        zip.finish().unwrap();
        assert!(
            parse_xpi(
                &path,
                &ParseLimits::default(),
                &AtomicBool::new(false),
                |_, _, _| {}
            )
            .is_err()
        );
    }
}
