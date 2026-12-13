//! References only. Never follow a referenced path or inspect window/preference payloads.
use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, source_name},
    parser::{ArtifactSink, artifact, emit_artifact, looks_secret},
};
use plist::Value as Plist;
use serde_json::{Map, Value, json};

fn identifier(s: &str) -> bool {
    s.len() <= 255
        && s.split('.').count() >= 3
        && s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && !looks_secret(s)
}

fn trace(
    input: &InputMessage,
    kind: &str,
    id: Option<&str>,
    name: Option<&str>,
    version: Option<&str>,
    locator: &str,
    config: ParseConfig,
) -> Option<Artifact> {
    let source = source_name(input);
    if looks_secret(&source) || source.contains(['=', '?', '#', '@']) {
        return None;
    }
    let id = id.filter(|s| identifier(s) && s.len() <= config.max_text_bytes);
    let name = name
        .filter(|s| {
            !s.trim().is_empty()
                && s.len() <= config.max_text_bytes.min(255)
                && !looks_secret(s)
                && s.chars()
                    .all(|c| c.is_alphanumeric() || " .-_()+&'".contains(c))
        })
        .or_else(|| id?.rsplit('.').next())?;
    let mut attrs = Map::from_iter([
        ("platform".into(), json!("macos")),
        ("application_name".into(), json!(name)),
        ("evidence_kind".into(), json!(kind)),
        ("source_reference".into(), json!(source)),
        (
            "interpretation".into(),
            json!("Application reference only; not proof of installation or execution"),
        ),
    ]);
    if let Some(id) = id {
        attrs.insert("bundle_identifier".into(), json!(id));
    }
    if let Some(v) = version.filter(|v| {
        v.len() <= config.max_text_bytes.min(64)
            && v.starts_with(|c: char| c.is_ascii_digit())
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
    }) {
        attrs.insert("version".into(), json!(v));
    }
    let format = if locator == "source_path" {
        "source-path"
    } else {
        "apple-property-list"
    };
    Some(artifact(
        input,
        "os.application_trace",
        None,
        attrs,
        format,
        locator,
        "private",
        None,
    ))
}

pub fn dock(
    input: &InputMessage,
    attrs: &Map<String, Value>,
    locator: &str,
    config: ParseConfig,
) -> Option<Artifact> {
    let get = |key: &str| attrs.get(key).and_then(Value::as_str);
    if attrs.contains_key("redacted_fields")
        || !matches!(get("tile_type"), None | Some("file-tile"))
    {
        return None;
    }
    let id = get("bundle_identifier").filter(|s| identifier(s));
    let app = if let Some(url) = get("target_url") {
        let path = url
            .strip_prefix("file://")
            .unwrap_or(url)
            .trim_end_matches('/');
        if !path.starts_with('/')
            || path.contains(['?', '#'])
            || !path.to_ascii_lowercase().ends_with(".app")
        {
            return None;
        }
        Some(
            path[..path.len() - 4]
                .rsplit('/')
                .next()?
                .replace("%20", " "),
        )
    } else {
        id?;
        None
    };
    trace(
        input,
        "dock_tile",
        id,
        get("label").or(app.as_deref()),
        None,
        locator,
        config,
    )
}

pub fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &std::sync::atomic::AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<Option<ParseStats>, PluginError> {
    let source = source_name(input);
    let lower = source.to_ascii_lowercase();
    let Some((_, tail)) = lower.rsplit_once("/library/") else {
        return Ok(None);
    };
    let relative = &source[source.len() - tail.len()..];
    let file = tail.rsplit('/').next().unwrap_or_default();
    if !file.ends_with(".plist") {
        return Ok(None);
    }
    let path_trace = |kind, id| trace(input, kind, Some(id), None, None, "source_path", config);
    let result = if file.starts_with("._") {
        None
    } else if tail.starts_with("preferences/") {
        if matches!(
            file,
            "com.apple.dock.plist"
                | "com.apple.loginitems.plist"
                | "com.apple.recentitems.plist"
                | "com.apple.timezone.auto.plist"
        ) || tail == "preferences/systemconfiguration/preferences.plist"
        {
            return Ok(None);
        }
        if matches!(
            file,
            "com.apple.launchservices.secure.plist" | "com.apple.launchservices.plist"
        ) {
            let root = Plist::from_file(&input.staged_path)?;
            let mut stats = ParseStats::default();
            if let Some(handlers) = root
                .as_dictionary()
                .and_then(|d| d.get("LSHandlers"))
                .and_then(Plist::as_array)
            {
                for (index, handler) in handlers.iter().enumerate() {
                    crate::parser::check_cancelled(cancelled)?;
                    if stats.records_seen >= config.max_records {
                        return Err(PluginError::RecordLimit(config.max_records));
                    }
                    stats.records_seen += 1;
                    for key in [
                        "LSHandlerRoleAll",
                        "LSHandlerRoleViewer",
                        "LSHandlerRoleEditor",
                        "LSHandlerRoleShell",
                    ] {
                        let id = handler
                            .as_dictionary()
                            .and_then(|d| d.get(key))
                            .and_then(Plist::as_string);
                        let locator = format!("/LSHandlers/{index}/{key}");
                        if let Some(a) = trace(
                            input,
                            "launch_services_handler",
                            id,
                            None,
                            None,
                            &locator,
                            config,
                        ) {
                            emit_artifact(a, config, &mut stats, sink)?;
                        }
                    }
                }
            }
            return Ok(Some(stats));
        }
        let filename = relative.rsplit('/').next().unwrap();
        let mut domain = &filename[..filename.len() - 6];
        if tail.starts_with("preferences/byhost/")
            && let Some((base, uuid)) = domain.rsplit_once('.')
            && uuid.len() == 36
            && uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            domain = base;
        }
        path_trace("preferences_plist", domain)
    } else if tail.starts_with("saved application state/")
        && tail.ends_with(".savedstate/windows.plist")
    {
        path_trace(
            "saved_application_state",
            &relative["saved application state/".len()
                ..relative.len() - ".savedstate/windows.plist".len()],
        )
    } else if tail.starts_with("containers/")
        && file == ".com.apple.containermanagerd.metadata.plist"
        && tail.split('/').count() == 3
    {
        let root = Plist::from_file(&input.staged_path)?;
        let id = root
            .as_dictionary()
            .and_then(|d| d.get("MCMMetadataIdentifier"))
            .and_then(Plist::as_string);
        if let Some(id) = id {
            trace(
                input,
                "container_metadata",
                Some(id),
                None,
                None,
                "/MCMMetadataIdentifier",
                config,
            )
        } else {
            path_trace("container_metadata", relative.split('/').nth(1).unwrap())
        }
    } else if tail.starts_with("application support/")
        && !tail.contains(".app/contents/")
        && !tail.contains("/launchagents/")
        && !tail.contains("/launchdaemons/")
    {
        let folder = relative.split('/').nth(1).unwrap();
        if file == "info.plist" && tail.split('/').count() == 3 {
            let root = Plist::from_file(&input.staged_path)?;
            let get = |key: &str| root.as_dictionary()?.get(key)?.as_string();
            let id = get("CFBundleIdentifier").filter(|s| identifier(s));
            if id.is_some() && get("CFBundlePackageType").is_none_or(|v| v == "APPL") {
                trace(
                    input,
                    "application_support",
                    id,
                    get("CFBundleDisplayName").or_else(|| get("CFBundleName")),
                    get("CFBundleShortVersionString").or_else(|| get("CFBundleVersion")),
                    "/CFBundleIdentifier",
                    config,
                )
            } else {
                None
            }
        } else if tail.split('/').count() >= 3 {
            path_trace("application_support", folder)
        } else {
            None
        }
    } else {
        return Ok(None);
    };
    let mut stats = ParseStats {
        records_seen: 1,
        ..Default::default()
    };
    if let Some(a) = result {
        emit_artifact(a, config, &mut stats, sink)?;
    }
    Ok(Some(stats))
}
