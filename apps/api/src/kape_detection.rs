//! Fail-closed, read-only matching of pinned KapeFiles acquisition roots against
//! already indexed evidence paths. KAPE modules are never loaded or executed.
//!
//! This intentionally supports only reviewed recursive roots and exact-child
//! user-profile masks. A target hit is an acquisition candidate, NOT a parser result or proof of an
//! application, complete history, or the original Windows drive letter.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

const CLINE: &str = include_str!("../kape-targets/Cline.tkape");
const MIRC: &str = include_str!("../kape-targets/mIRC.tkape");
const TELEGRAM: &str = include_str!("../kape-targets/Telegram.tkape");
const ONEDRIVE: &str = include_str!("../kape-targets/OneDrive_Metadata.tkape");
const MEGASYNC: &str = include_str!("../kape-targets/Megasync.tkape");
const GOOGLE_DRIVE: &str = include_str!("../kape-targets/GoogleDrive_Metadata.tkape");
const KEEPASS: &str = include_str!("../kape-targets/Keepass.tkape");
const KEEPASS_XC: &str = include_str!("../kape-targets/KeepassXC.tkape");
const SYNCTHING: &str = include_str!("../kape-targets/Syncthing.tkape");
const SKYPE: &str = include_str!("../kape-targets/Skype.tkape");
const FILEZILLA_CLIENT: &str = include_str!("../kape-targets/FileZillaClient.tkape");
const MICROSOFT_TEAMS: &str = include_str!("../kape-targets/MicrosoftTeams.tkape");
const ZOOM: &str = include_str!("../kape-targets/Zoom.tkape");
const OPENCODE: &str = include_str!("../kape-targets/OpenCode.tkape");
const RCLONE: &str = include_str!("../kape-targets/RcloneConf.tkape");
const CLINE_SHA: &str = "9f07bf799b7e9f41d7f8167958c02dad2628bf561bc5841e9ed89df175f3263a";
const MIRC_SHA: &str = "7888665f1c0b63f043339dd46d2785a724d0bceb6dd73ab0a3e524940d5cf8e4";
const TELEGRAM_SHA: &str = "ab37126c2dc7d20d33a9b5d64158c9b268783d41e770fd4d3254d80d5ad57c27";
const ONEDRIVE_SHA: &str = "59b7d8742235875fbbc57d633339f46c8a82447015200e43f5f17777e406bc35";
const MEGASYNC_SHA: &str = "26d1102266e06b12ec339938188666da939349d5a04a54cd4ac2205f8be0e2d5";
const GOOGLE_DRIVE_SHA: &str = "fe16dea88aaa3073b9347bce9c07ced50e55e67bc7779e7ab1fe3dd2728ff248";
const KEEPASS_SHA: &str = "feb782b9437a61ba561070a1b50ae98c8de854fc63aa5dea6f95ba4505df4961";
const KEEPASS_XC_SHA: &str = "bbe8cd2279a75833796e999cb7f51823184b7f5a7c5f01c0710c8f8643791960";
const SYNCTHING_SHA: &str = "29de87d593b97305ee6113aa389913c38ebb80f044c8cec17553f5b4ed2e8379";
const SKYPE_SHA: &str = "aaf36fb9d50e910a3a648d52487546971f9a1ba17fc5cac33ccc695df8423e00";
const FILEZILLA_CLIENT_SHA: &str = "964138d93d9dd1facd7995878826e25193fb72a75d4a19100d6266acf487a428";
const MICROSOFT_TEAMS_SHA: &str = "779d44c2e2af5a1679b31f213bd4cccef11fda3bb86087428d18296aba3aea5d";
const ZOOM_SHA: &str = "ebca333d2a8ff6433c8c0654e0c484690a5edfee7d56cbf0d8c57a8bd2ebfecf";
const OPENCODE_SHA: &str = "1549a3b2f8428e51fa32ddfd9dbe5e15c1a3a3ec4b054b083ccd3458b88566e6";
const RCLONE_SHA: &str = "1bd2034e7807e713a692f67da96f0dff2a456f61c20126bcdff69f4a325c6ed9";

#[derive(Debug)]
enum FileScope {
    Recursive,
    DirectAny,
    DirectSuffix(String),
    DirectName(String),
    DirectXmlGlob,
}

#[derive(Debug)]
struct Root {
    components: Vec<String>,
    scope: FileScope,
}

fn pinned_rule(source: &str, hash: &str, name: &str) -> Option<Root> {
    if format!("{:x}", Sha256::digest(source.as_bytes())) != hash {
        return None;
    }
    // The pinned definitions use this simple YAML block shape. Never accept
    // arbitrary YAML, aliases, compound targets or executable module recipes.
    let mut found = None;
    for block in source.split("\n    -\n") {
        let fields = block.lines().filter_map(|line| {
            line.strip_prefix("        ").and_then(|entry| entry.split_once(": "))
        });
        let mut selected = false;
        let mut path = None;
        let mut recursive = false;
        let mut mask = false;
        for (key, value) in fields {
            match key {
                "Name" if value == name => selected = true,
                "Path" => path = Some(value),
                "Recursive" => recursive = value == "true",
                "FileMask" => mask = true,
                _ => {}
            }
        }
        if !selected {
            continue;
        }
        if found.is_some() || !recursive || mask {
            return None;
        }
        found = Some(root_from_path(path?, FileScope::Recursive)?);
    }
    found
}

// Zoom's modern logs subtarget explicitly uses FileMask: "*" plus recursive
// collection. Do not admit XP, Documents recordings, or Outlook-plugin JSON.
// The Zoom worker independently narrows this root to exact tpstat JSONL names.
fn pinned_recursive_star_rule(source: &str, hash: &str, name: &str) -> Option<Root> {
    if format!("{:x}", Sha256::digest(source.as_bytes())) != hash {
        return None;
    }
    let normalized = source.replace("\r\n", "\n");
    let mut found = None;
    for block in normalized.split("\n    -\n") {
        let fields = block.lines().filter_map(|line| {
            line.strip_prefix("        ").and_then(|entry| entry.split_once(": "))
        });
        let mut selected = false;
        let mut path = None;
        let mut mask = None;
        let mut recursive = None;
        for (key, value) in fields {
            match key {
                "Name" if value == name => selected = true,
                "Path" => path = Some(value),
                "FileMask" => mask = Some(value),
                "Recursive" => recursive = Some(value),
                _ => {}
            }
        }
        if !selected {
            continue;
        }
        if found.is_some() || recursive != Some("true") || mask != Some("\"*\"") {
            return None;
        }
        found = Some(root_from_path(path?, FileScope::Recursive)?);
    }
    found
}

fn root_from_path(path: &str, scope: FileScope) -> Option<Root> {
    let components: Vec<_> = path.trim_end_matches('\\').split('\\').collect();
    let (drive, rest) = components.split_first()?;
    if !drive.eq_ignore_ascii_case("C:") || rest.len() < 4
        || rest.iter().any(|part| part.is_empty() || *part == "." || *part == "..")
        || !rest.contains(&"%user%")
    {
        return None;
    }
    Some(Root {
        components: rest.iter().map(|part| part.to_ascii_lowercase()).collect(),
        scope,
    })
}

// The pinned KeePass definitions have CRLF and a different indentation than
// the unmasked targets. Only reviewed nonrecursive *.ini/*.xml masks are
// accepted; no Program Files wildcard, arbitrary YAML, or SQLite is parsed.
fn pinned_masked_rule(source: &str, hash: &str, name: &str, extension: &str) -> Option<Root> {
    if !matches!(extension, "ini" | "xml")
        || format!("{:x}", Sha256::digest(source.as_bytes())) != hash
    {
        return None;
    }
    let normalized = source.replace("\r\n", "\n");
    let expected_mask = format!("\"*.{extension}\"");
    let mut found = None;
    for block in normalized.split("\n   -\n") {
        let fields = block.lines().filter_map(|line| {
            line.strip_prefix("      ").and_then(|entry| entry.split_once(": "))
        });
        let mut selected = false;
        let mut path = None;
        let mut mask = None;
        let mut recursive = false;
        for (key, value) in fields {
            match key {
                "Name" if value == name => selected = true,
                "Path" => path = Some(value),
                "FileMask" => mask = Some(value),
                "Recursive" => recursive = true,
                _ => {}
            }
        }
        if !selected {
            continue;
        }
        if found.is_some() || recursive || mask != Some(expected_mask.as_str()) {
            return None;
        }
        found = Some(root_from_path(
            path?,
            FileScope::DirectSuffix(format!(".{extension}")),
        )?);
    }
    found
}

// KAPE's documented defaults for omitted FileMask and Recursive are * and
// false. This reviewed subtarget therefore selects immediate children only.
fn pinned_direct_rule(source: &str, hash: &str, name: &str) -> Option<Root> {
    if format!("{:x}", Sha256::digest(source.as_bytes())) != hash {
        return None;
    }
    let normalized = source.replace("\r\n", "\n");
    let mut found = None;
    for block in normalized.split("\n    -\n") {
        let fields = block.lines().filter_map(|line| {
            line.strip_prefix("        ").and_then(|entry| entry.split_once(": "))
        });
        let mut selected = false;
        let mut path = None;
        let mut explicit_scope = false;
        for (key, value) in fields {
            match key {
                "Name" if value == name => selected = true,
                "Path" => path = Some(value),
                "Recursive" | "FileMask" => explicit_scope = true,
                _ => {}
            }
        }
        if !selected {
            continue;
        }
        if found.is_some() || explicit_scope {
            return None;
        }
        found = Some(root_from_path(path?, FileScope::DirectAny)?);
    }
    found
}

// Only these reviewed nonrecursive exact masks are accepted. Classic Skype's
// profile wildcard must be one directory; classic Teams has no wildcard and
// is distinct from modern Store logs, Chromium caches and IndexedDB.
fn pinned_exact_masked_rule(
    source: &str,
    hash: &str,
    name: &str,
    basename: &str,
    wildcard_profile: bool,
) -> Option<Root> {
    if !matches!(
        (basename, wildcard_profile),
        ("main.db", true) | ("desktop-config.json", false)
    )
        || format!("{:x}", Sha256::digest(source.as_bytes())) != hash
    {
        return None;
    }
    let expected_mask = if wildcard_profile {
        basename.to_owned()
    } else {
        format!("\"{basename}\"")
    };
    let normalized = source.replace("\r\n", "\n");
    let mut found = None;
    for block in normalized.split("\n    -\n") {
        let fields = block.lines().filter_map(|line| {
            line.strip_prefix("        ").and_then(|entry| entry.split_once(": "))
        });
        let mut selected = false;
        let mut path = None;
        let mut mask = None;
        let mut recursive = false;
        for (key, value) in fields {
            match key {
                "Name" if value == name => selected = true,
                "Path" => path = Some(value),
                "FileMask" => mask = Some(value),
                "Recursive" => recursive = true,
                _ => {}
            }
        }
        if !selected {
            continue;
        }
        if found.is_some() || recursive || mask != Some(expected_mask.as_str()) {
            return None;
        }
        let root = root_from_path(path?, FileScope::DirectName(basename.into()))?;
        if root
            .components
            .iter()
            .filter(|component| component.as_str() == "*")
            .count()
            != usize::from(wildcard_profile)
        {
            return None;
        }
        found = Some(root);
    }
    found
}

// RcloneConf has legacy, service-profile and recursive C: rules too. Only its
// reviewed v1.56+ direct user Roaming rule can reach this worker. Pin the
// complete definition, exact rule name and single-quoted mask, with no
// Recursive attribute; the worker narrows the source and config grammar again.
fn pinned_rclone_user_rule() -> Option<Root> {
    if format!("{:x}", Sha256::digest(RCLONE.as_bytes())) != RCLONE_SHA {
        return None;
    }
    let normalized = RCLONE.replace("\r\n", "\n");
    let mut found = None;
    for block in normalized.split("\n    -\n") {
        let fields = block.lines().filter_map(|line| {
            line.strip_prefix("        ").and_then(|entry| entry.split_once(": "))
        });
        let mut selected = false;
        let mut path = None;
        let mut mask = None;
        let mut recursive = false;
        for (key, value) in fields {
            match key {
                "Name" if value == "Rclone config - User config Folder - Roaming" => selected = true,
                "Path" => path = Some(value),
                "FileMask" => mask = Some(value),
                "Recursive" => recursive = true,
                _ => {}
            }
        }
        if !selected {
            continue;
        }
        if found.is_some()
            || recursive
            || mask != Some("'rclone.conf'")
            || path != Some("C:\\Users\\%user%\\AppData\\Roaming\\rclone")
        {
            return None;
        }
        found = Some(root_from_path(path?, FileScope::DirectName("rclone.conf".into()))?);
    }
    found
}

// The FileZilla target's single-quoted '*.xml*' mask is broader than this
// worker's two exact XML basenames. The manifest intersects it after this
// direct-child KAPE rule; do not interpret the target's 'Log Files' label as
// evidence of transfers or parse its separate SQLite3 rule.
fn pinned_filezilla_xml_rule() -> Option<Root> {
    if format!("{:x}", Sha256::digest(FILEZILLA_CLIENT.as_bytes())) != FILEZILLA_CLIENT_SHA {
        return None;
    }
    let mut found = None;
    for block in FILEZILLA_CLIENT.split("\n    -\n") {
        let fields = block.lines().filter_map(|line| {
            line.strip_prefix("        ").and_then(|entry| entry.split_once(": "))
        });
        let mut selected = false;
        let mut path = None;
        let mut mask = None;
        let mut recursive = false;
        for (key, value) in fields {
            match key {
                "Name" if value == "FileZilla XML Log Files" => selected = true,
                "Path" => path = Some(value),
                "FileMask" => mask = Some(value),
                "Recursive" => recursive = true,
                _ => {}
            }
        }
        if !selected {
            continue;
        }
        if found.is_some() || recursive || mask != Some("'*.xml*'") {
            return None;
        }
        found = Some(root_from_path(path?, FileScope::DirectXmlGlob)?);
    }
    found
}

fn roots_for(technique_id: &str) -> Option<&'static [Root]> {
    static CLINE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static MIRC_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static TELEGRAM_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static ONEDRIVE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static MEGASYNC_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static GOOGLE_DRIVE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static KEEPASS_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static KEEPASS_XC_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static SYNCTHING_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static SKYPE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static FILEZILLA_CLIENT_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static MICROSOFT_TEAMS_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static ZOOM_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static OPENCODE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static RCLONE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    match technique_id {
        "org.martyrdom.chat.cline-task-history" => Some(CLINE_ROOTS.get_or_init(|| {
            pinned_rule(CLINE, CLINE_SHA, "Cline Tasks").into_iter().collect()
        })),
        "org.martyrdom.chat.mirc-logs" => Some(MIRC_ROOTS.get_or_init(|| {
            ["mIRC Chat Logs (Vista+)", "mIRC Chat Logs (2000/XP)"]
                .into_iter()
                .filter_map(|name| pinned_rule(MIRC, MIRC_SHA, name))
                .collect()
        })),
        "org.martyrdom.chat.telegram-logs" => Some(TELEGRAM_ROOTS.get_or_init(|| {
            pinned_rule(TELEGRAM, TELEGRAM_SHA, "Telegram app folder")
                .into_iter()
                .collect()
        })),
        "org.martyrdom.cloud.onedrive-odl" => Some(ONEDRIVE_ROOTS.get_or_init(|| {
            pinned_rule(ONEDRIVE, ONEDRIVE_SHA, "OneDrive User Profile")
                .into_iter()
                .collect()
        })),
        "org.martyrdom.cloud.megasync-logs" => Some(MEGASYNC_ROOTS.get_or_init(|| {
            pinned_rule(MEGASYNC, MEGASYNC_SHA, "MegaSync Folder")
                .into_iter()
                .collect()
        })),
        "org.martyrdom.cloud.google-drive-sync-log" => Some(GOOGLE_DRIVE_ROOTS.get_or_init(|| {
            pinned_rule(GOOGLE_DRIVE, GOOGLE_DRIVE_SHA, "Google Drive Backup and Sync Metadata")
                .into_iter()
                .collect()
        })),
        "org.martyrdom.password.keepass2-config" => Some(KEEPASS_ROOTS.get_or_init(|| {
            pinned_masked_rule(KEEPASS, KEEPASS_SHA, "Keepass User Config", "xml")
                .into_iter()
                .collect()
        })),
        "org.martyrdom.password.keepassxc-state" => Some(KEEPASS_XC_ROOTS.get_or_init(|| {
            ["Keepass Local Ini", "Keepass Roaming Ini"]
                .into_iter()
                .filter_map(|name| pinned_masked_rule(KEEPASS_XC, KEEPASS_XC_SHA, name, "ini"))
                .collect()
        })),
        "org.martyrdom.cloud.syncthing-config" => Some(SYNCTHING_ROOTS.get_or_init(|| {
            pinned_direct_rule(SYNCTHING, SYNCTHING_SHA, "Syncthing Configuration and Certificates")
                .into_iter()
                .collect()
        })),
        "org.martyrdom.chat.skype-classic" => Some(SKYPE_ROOTS.get_or_init(|| {
            pinned_exact_masked_rule(SKYPE, SKYPE_SHA, "main.db Win7+", "main.db", true)
                .into_iter()
                .collect()
        })),
        "org.martyrdom.transfer.filezilla-client" => Some(FILEZILLA_CLIENT_ROOTS.get_or_init(|| {
            pinned_filezilla_xml_rule().into_iter().collect()
        })),
        "org.martyrdom.chat.teams-desktop-config" => Some(MICROSOFT_TEAMS_ROOTS.get_or_init(|| {
            pinned_exact_masked_rule(
                MICROSOFT_TEAMS,
                MICROSOFT_TEAMS_SHA,
                "Microsoft Teams Config",
                "desktop-config.json",
                false,
            )
            .into_iter()
            .collect()
        })),
        "org.martyrdom.app.zoom-qos" => Some(ZOOM_ROOTS.get_or_init(|| {
            pinned_recursive_star_rule(ZOOM, ZOOM_SHA, "Zoom client logs")
                .into_iter()
                .collect()
        })),
        "org.martyrdom.chat.opencode-log" => Some(OPENCODE_ROOTS.get_or_init(|| {
            pinned_rule(OPENCODE, OPENCODE_SHA, "OpenCode Logs")
                .into_iter()
                .collect()
        })),
        "org.martyrdom.cloud.rclone-config" => Some(RCLONE_ROOTS.get_or_init(|| {
            pinned_rclone_user_rule().into_iter().collect()
        })),
        _ => None,
    }
}

fn indexed_components(path: &str) -> Option<Vec<String>> {
    // Indexed paths are source-relative. The C: in a KAPE definition is a
    // placeholder replaced with the selected volume at acquisition time.
    // Image/directory indexes often omit the drive; if present, require an
    // unambiguous one-letter DOS drive without claiming it was the original.
    let normalized = path.replace('\\', "/");
    let mut parts = normalized.trim_start_matches('/').split('/').peekable();
    if parts.peek()?.ends_with(':') {
        let drive = parts.next()?.as_bytes();
        if drive.len() != 2 || !drive[0].is_ascii_alphabetic() || drive[1] != b':' {
            return None;
        }
    }
    let components: Vec<_> = parts.map(|part| part.to_ascii_lowercase()).collect();
    if components.is_empty() || components.iter().any(|part| {
        part.is_empty() || part == "." || part == ".." || part.contains(':') || part.contains('\0')
    }) {
        return None;
    }
    Some(components)
}

fn matches_root(root: &Root, path: &[String]) -> bool {
    if match &root.scope {
        FileScope::Recursive => path.len() <= root.components.len(),
        FileScope::DirectAny => path.len() != root.components.len() + 1,
        FileScope::DirectSuffix(ext) => path.len() != root.components.len() + 1
            || !path.last().is_some_and(|name| name.len() > ext.len() && name.ends_with(ext)),
        FileScope::DirectName(name) => path.len() != root.components.len() + 1
            || !path.last().is_some_and(|actual| actual == name),
        FileScope::DirectXmlGlob => path.len() != root.components.len() + 1
            || !path.last().is_some_and(|actual| {
                actual.split_once(".xml").is_some_and(|(prefix, _)| !prefix.is_empty())
            }),
    } {
        return false;
    }
    root.components.iter().zip(path).all(|(expected, actual)| {
        if expected == "%user%" || expected == "*" {
            !actual.is_empty()
        } else {
            expected == actual
        }
    })
}

/// Intersect a worker's explicit manifest selector with its pinned acquisition
/// target. Unsupported/unmapped workers retain their existing selection.
pub(crate) fn permits(technique_id: &str, indexed_relative_path: &str) -> bool {
    let Some(roots) = roots_for(technique_id) else {
        return true;
    };
    let Some(path) = indexed_components(indexed_relative_path) else {
        return false;
    };
    !roots.is_empty() && roots.iter().any(|root| matches_root(root, &path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cline_target_is_the_actual_pinned_recursive_tasks_root() {
        let id = "org.martyrdom.chat.cline-task-history";
        let good = "Users/Alice/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/123/api_conversation_history.json";
        assert!(permits(id, good));
        assert!(permits(id, &format!("C:/{good}")));
        assert!(permits(id, &format!("D:/{good}")));
        assert!(!permits(id, &format!("ZZ:/{good}")));
        for bad in [
            "Users/Alice/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/api_conversation_history.json",
            "Users/Alice/AppData/Roaming/Code/User/globalStorage/other.claude-dev/tasks/123/api_conversation_history.json",
            "fake/Users/Alice/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/123/api_conversation_history.json",
            "Users/Alice/../Alice/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/123/api_conversation_history.json",
        ] {
            assert!(!permits(id, bad), "wrong acquisition root: {bad}");
        }
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn mirc_target_includes_vista_and_xp_but_not_icechat() {
        let id = "org.martyrdom.chat.mirc-logs";
        assert!(permits(id, "Users/a/AppData/Roaming/mIRC/logs/channel.log"));
        assert!(permits(id, "Documents and Settings/a/Application Data/mIRC/logs/channel.log"));
        assert!(!permits(id, "Users/a/AppData/Roaming/IceChat/logs/channel.log"));
        assert!(!permits(id, "Users/a/AppData/Roaming/mIRC/logsx/channel.log"));
        assert_eq!(roots_for(id).unwrap().len(), 2);
    }

    #[test]
    fn telegram_main_log_stays_under_app_folder_not_downloads() {
        let id = "org.martyrdom.chat.telegram-logs";
        assert!(permits(id, "Users/a/AppData/Roaming/Telegram Desktop/log.txt"));
        assert!(permits(id, "D:/Users/a/AppData/Roaming/Telegram Desktop/log.txt"));
        assert!(!permits(id, "Users/a/Downloads/Telegram Desktop/log.txt"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Telegram Desktop-Fake/log.txt"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Telegram Desktop/../Telegram Desktop/log.txt"));
        assert!(pinned_rule(TELEGRAM, MIRC_SHA, "Telegram app folder").is_none());
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn cloud_sync_targets_match_only_pinned_user_roots() {
        let onedrive = "org.martyrdom.cloud.onedrive-odl";
        let mega = "org.martyrdom.cloud.megasync-logs";
        assert!(permits(onedrive, "Users/a/AppData/Local/Microsoft/OneDrive/logs/Personal/x.odl"));
        assert!(!permits(onedrive, "Users/a/AppData/Local/Microsoft/OneDriveOther/logs/Personal/x.odl"));
        assert!(permits(onedrive, "D:/Users/a/AppData/Local/Microsoft/OneDrive/logs/Personal/x.odl"));
        assert!(!permits(onedrive, "0:/Users/a/AppData/Local/Microsoft/OneDrive/logs/Personal/x.odl"));
        assert!(permits(mega, "Users/a/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log"));
        assert!(!permits(mega, "Users/a/AppData/Local/Mega Limited/MEGAsync-fake/logs/MEGAsync.log"));
        assert!(!permits(mega, "Users/a/AppData/Local/Mega Limited/MEGAsync/../MEGAsync/logs/MEGAsync.log"));
        assert_eq!(roots_for(onedrive).unwrap().len(), 1);
        assert_eq!(roots_for(mega).unwrap().len(), 1);
    }

    #[test]
    fn legacy_google_drive_is_not_drivefs() {
        let id = "org.martyrdom.cloud.google-drive-sync-log";
        assert!(permits(id, "Users/a/AppData/Local/Google/Drive/user_default/sync_log.log"));
        assert!(!permits(id, "Users/a/AppData/Local/Google/DriveFS/user_default/sync_log.log"));
        assert!(!permits(id, "Users/a/AppData/Local/Google/Drive/../DriveFS/user_default/sync_log.log"));
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn password_config_masks_are_direct_children_of_pinned_user_roots() {
        let keepass = "org.martyrdom.password.keepass2-config";
        let xc = "org.martyrdom.password.keepassxc-state";
        assert!(permits(keepass, "Users/a/AppData/Roaming/KeePass/KeePass.config.xml"));
        assert!(permits(keepass, "C:/Users/a/AppData/Roaming/KeePass/KeePass.config.xml"));
        assert!(permits(keepass, "D:/Users/a/AppData/Roaming/KeePass/KeePass.config.xml"));
        assert!(!permits(keepass, "ZZ:/Users/a/AppData/Roaming/KeePass/KeePass.config.xml"));
        assert!(!permits(keepass, "Users/a/AppData/Roaming/KeePass/nested/KeePass.config.xml"));
        assert!(!permits(keepass, "Users/a/AppData/Roaming/KeePass/KeePass.config.xml-wal"));
        assert!(!permits(keepass, "Program Files/KeePass Password Safe 2/KeePass.config.xml"));
        assert!(permits(xc, "Users/a/AppData/Local/KeePassXC/keepassxc.ini"));
        assert!(permits(xc, "Users/a/AppData/Roaming/KeePassXC/keepassxc.ini"));
        assert!(!permits(xc, "Users/a/AppData/Roaming/KeePassXC/sub/keepassxc.ini"));
        assert!(!permits(xc, "Users/a/AppData/Roaming/KeePassXC/keepassxc.ini.bak"));
        assert!(!permits(xc, "Users/a/AppData/Roaming/KeePassXC-Fake/keepassxc.ini"));
        assert!(pinned_masked_rule(KEEPASS, KEEPASS_XC_SHA, "Keepass User Config", "xml").is_none());
        assert_eq!(roots_for(keepass).unwrap().len(), 1);
        assert_eq!(roots_for(xc).unwrap().len(), 2);
    }

    #[test]
    fn syncthing_unmasked_default_is_direct_only_and_not_synctrazor() {
        let id = "org.martyrdom.cloud.syncthing-config";
        assert!(permits(id, "Users/a/AppData/Local/Syncthing/config.xml"));
        assert!(permits(id, "D:/Users/a/AppData/Local/Syncthing/config.xml"));
        assert!(!permits(id, "Users/a/AppData/Local/Syncthing/nested/config.xml"));
        assert!(!permits(id, "Users/a/AppData/Local/SyncTrazor/config.xml"));
        assert!(!permits(id, "Users/a/AppData/Roaming/SyncTrazor/config.xml"));
        assert!(!permits(id, "Users/a/AppData/Local/Syncthing-copy/config.xml"));
        assert!(pinned_direct_rule(SYNCTHING, KEEPASS_SHA, "Syncthing Configuration and Certificates").is_none());
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn skype_classic_only_accepts_direct_profile_main_db() {
        let id = "org.martyrdom.chat.skype-classic";
        assert!(permits(id, "Users/a/AppData/Roaming/Skype/profile/main.db"));
        assert!(permits(id, "D:/Users/a/AppData/Roaming/Skype/profile/main.db"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Skype/main.db"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Skype/profile/nested/main.db"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Skype/profile/skype.db"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Skype/profile/main.db-wal"));
        assert!(!permits(id, "Documents and Settings/a/Application Data/Skype/profile/main.db"));
        assert!(!permits(id, "Users/a/AppData/Local/Packages/Microsoft.SkypeApp_x/LocalState/profile/main.db"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Skype-copy/profile/main.db"));
        assert!(pinned_exact_masked_rule(SKYPE, CLINE_SHA, "main.db Win7+", "main.db", true).is_none());
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn zoom_qos_only_uses_modern_recursive_logs_root() {
        let id = "org.martyrdom.app.zoom-qos";
        assert!(permits(id, "Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.log"));
        assert!(permits(id, "F:/Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_1.log"));
        // This is an acquisition-root test: the worker must further check the
        // exact tpstat source filename and contents before emitting artifacts.
        assert!(permits(id, "Users/a/AppData/Roaming/Zoom/logs/other.log"));
        assert!(!permits(id, "Users/a/Documents/Zoom/tpstat/tp_stat_123_0.log"));
        assert!(!permits(id, "Documents and Settings/a/Application Data/Zoom/tpstat/tp_stat_123_0.log"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Zoom Plugin/tpstat/tp_stat_123_0.log"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Zoom-fake/logs/tpstat/tp_stat_123_0.log"));
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn opencode_log_intersects_only_pinned_recursive_logs_root() {
        let id = "org.martyrdom.chat.opencode-log";
        let direct = "Users/a/.local/share/opencode/log/opencode.log";
        assert!(permits(id, direct));
        assert!(permits(id, &format!("Z:/{direct}")));
        // KAPE's unmasked recursive acquisition is broader than the worker's
        // exact direct-child opencode.log and must not become a parse claim.
        assert!(permits(id, "Users/a/.local/share/opencode/log/sub/trace.jsonl"));
        for bad in [
            "ZZ:/Users/a/.local/share/opencode/log/opencode.log",
            "Users/a/.local/share/opencode/opencode.db",
            "Users/a/.local/share/opencode/storage/message/m.json",
            "Users/a/.local/share/opencode/snapshot/project/file",
            "Users/a/.config/opencode/opencode.json",
            "Users/a/.local/share/opencode-fake/log/opencode.log",
            "fake/Users/a/.local/share/opencode/log/opencode.log",
            "Users/a/.local/share/opencode/log/../log/opencode.log",
        ] {
            assert!(!permits(id, bad), "outside reviewed KAPE root: {bad}");
        }
        assert!(pinned_rule(OPENCODE, CLINE_SHA, "OpenCode Logs").is_none());
        assert!(pinned_rule(OPENCODE, OPENCODE_SHA, "OpenCode File Snapshots").is_some());
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn rclone_config_intersects_only_pinned_direct_user_roaming_rule() {
        let id = "org.martyrdom.cloud.rclone-config";
        let direct = "Users/a/AppData/Roaming/rclone/rclone.conf";
        assert!(permits(id, direct));
        assert!(permits(id, &format!("D:/{direct}")));
        for bad in [
            "ZZ:/Users/a/AppData/Roaming/rclone/rclone.conf",
            "Users/a/AppData/Local/rclone/rclone.conf",
            "Users/a/.config/rclone/rclone.conf",
            "Users/a/.rclone.conf",
            "Windows/System32/config/systemprofile/AppData/Roaming/rclone/rclone.conf",
            "Users/a/AppData/Roaming/rclone/nested/rclone.conf",
            "Users/a/AppData/Roaming/rclone/rclone.conf.bak",
            "Users/a/AppData/Roaming/rclone-fake/rclone.conf",
            "fake/Users/a/AppData/Roaming/rclone/rclone.conf",
            "Users/a/AppData/Roaming/rclone/../rclone/rclone.conf",
        ] {
            assert!(!permits(id, bad), "outside reviewed direct KAPE rule: {bad}");
        }
        assert!(pinned_rclone_user_rule().is_some());
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn classic_teams_config_is_direct_and_not_a_store_or_cache() {
        let id = "org.martyrdom.chat.teams-desktop-config";
        assert!(permits(id, "Users/a/AppData/Roaming/Microsoft/Teams/desktop-config.json"));
        assert!(permits(id, "D:/Users/a/AppData/Roaming/Microsoft/Teams/desktop-config.json"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Microsoft/Teams/nested/desktop-config.json"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Microsoft/Teams/desktop-config.json.bak"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Microsoft/Teams/IndexedDB/desktop-config.json"));
        assert!(!permits(id, "Users/a/AppData/Roaming/Microsoft/Teams-fake/desktop-config.json"));
        assert!(!permits(
            id,
            "Users/a/AppData/Local/Packages/MicrosoftTeams_8wekyb3d8bbwe/LocalCache/desktop-config.json"
        ));
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn filezilla_client_xml_mask_is_direct_and_not_sqlite() {
        let id = "org.martyrdom.transfer.filezilla-client";
        assert!(permits(id, "Users/a/AppData/Roaming/FileZilla/sitemanager.xml"));
        assert!(permits(id, "D:/Users/a/AppData/Roaming/FileZilla/recentservers.xml"));
        // KAPE also collects XML backups; the worker's own exact-basename
        // selector rejects them after this broader acquisition-root gate.
        assert!(permits(id, "Users/a/AppData/Roaming/FileZilla/sitemanager.xml~"));
        assert!(!permits(id, "Users/a/AppData/Roaming/FileZilla/nested/sitemanager.xml"));
        assert!(!permits(id, "Users/a/AppData/Local/FileZilla/sitemanager.xml"));
        assert!(!permits(id, "Users/a/AppData/Roaming/FileZilla-fake/sitemanager.xml"));
        assert!(!permits(id, "Users/a/AppData/Roaming/FileZilla/file.sqlite3"));
        assert_eq!(roots_for(id).unwrap().len(), 1);
    }

    #[test]
    fn corrupted_or_unsupported_rule_never_selects() {
        assert!(pinned_rule("other bytes", CLINE_SHA, "Cline Tasks").is_none());
        assert!(pinned_rule(CLINE, CLINE_SHA, "Cline Settings").is_some());
        // A target does not imply its other distinct subtargets are parseable.
        assert!(!permits("org.martyrdom.chat.cline-task-history", "Users/a/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/x.json"));
    }
}
