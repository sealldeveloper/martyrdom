//! Fail-closed, read-only matching of pinned KapeFiles acquisition roots against
//! already indexed evidence paths. KAPE modules are never loaded or executed.
//!
//! This intentionally supports only reviewed recursive, unmasked roots. A
//! target hit is an acquisition candidate, NOT a parser result or proof of an
//! application, complete history, or the original Windows drive letter.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

const CLINE: &str = include_str!("../kape-targets/Cline.tkape");
const MIRC: &str = include_str!("../kape-targets/mIRC.tkape");
const ONEDRIVE: &str = include_str!("../kape-targets/OneDrive_Metadata.tkape");
const MEGASYNC: &str = include_str!("../kape-targets/Megasync.tkape");
const GOOGLE_DRIVE: &str = include_str!("../kape-targets/GoogleDrive_Metadata.tkape");
const CLINE_SHA: &str = "9f07bf799b7e9f41d7f8167958c02dad2628bf561bc5841e9ed89df175f3263a";
const MIRC_SHA: &str = "7888665f1c0b63f043339dd46d2785a724d0bceb6dd73ab0a3e524940d5cf8e4";
const ONEDRIVE_SHA: &str = "59b7d8742235875fbbc57d633339f46c8a82447015200e43f5f17777e406bc35";
const MEGASYNC_SHA: &str = "26d1102266e06b12ec339938188666da939349d5a04a54cd4ac2205f8be0e2d5";
const GOOGLE_DRIVE_SHA: &str = "fe16dea88aaa3073b9347bce9c07ced50e55e67bc7779e7ab1fe3dd2728ff248";

#[derive(Debug)]
struct Root {
    drive: String,
    components: Vec<String>,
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
        let components: Vec<_> = path?.trim_end_matches('\\').split('\\').collect();
        let (drive, rest) = components.split_first()?;
        if !drive.eq_ignore_ascii_case("C:") || rest.len() < 4
            || rest.iter().any(|part| part.is_empty() || *part == "." || *part == "..")
            || !rest.contains(&"%user%")
        {
            return None;
        }
        found = Some(Root {
            drive: drive.to_ascii_lowercase(),
            components: rest.iter().map(|part| part.to_ascii_lowercase()).collect(),
        });
    }
    found
}

fn roots_for(technique_id: &str) -> Option<&'static [Root]> {
    static CLINE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static MIRC_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static ONEDRIVE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static MEGASYNC_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    static GOOGLE_DRIVE_ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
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
        _ => None,
    }
}

fn indexed_components(path: &str) -> Option<(Option<String>, Vec<String>)> {
    // Indexed paths are source-relative. For a directory representing a single
    // Windows volume the drive is not recorded; an explicit *other* drive is
    // rejected instead of being silently interpreted as C:.
    let normalized = path.replace('\\', "/");
    let mut parts = normalized.trim_start_matches('/').split('/').peekable();
    let drive = if parts.peek()?.ends_with(':') {
        Some(parts.next()?.to_ascii_lowercase())
    } else {
        None
    };
    let components: Vec<_> = parts.map(|part| part.to_ascii_lowercase()).collect();
    if components.is_empty() || components.iter().any(|part| {
        part.is_empty() || part == "." || part == ".." || part.contains(':') || part.contains('\0')
    }) {
        return None;
    }
    Some((drive, components))
}

fn matches_root(root: &Root, path: &(Option<String>, Vec<String>)) -> bool {
    if path.0.as_deref().is_some_and(|drive| drive != root.drive)
        || path.1.len() <= root.components.len()
    {
        return false;
    }
    root.components.iter().zip(&path.1).all(|(expected, actual)| {
        if expected == "%user%" {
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
        assert!(!permits(id, &format!("D:/{good}")));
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
    fn cloud_sync_targets_match_only_pinned_user_roots() {
        let onedrive = "org.martyrdom.cloud.onedrive-odl";
        let mega = "org.martyrdom.cloud.megasync-logs";
        assert!(permits(onedrive, "Users/a/AppData/Local/Microsoft/OneDrive/logs/Personal/x.odl"));
        assert!(!permits(onedrive, "Users/a/AppData/Local/Microsoft/OneDriveOther/logs/Personal/x.odl"));
        assert!(!permits(onedrive, "D:/Users/a/AppData/Local/Microsoft/OneDrive/logs/Personal/x.odl"));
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
    fn corrupted_or_unsupported_rule_never_selects() {
        assert!(pinned_rule("other bytes", CLINE_SHA, "Cline Tasks").is_none());
        assert!(pinned_rule(CLINE, CLINE_SHA, "Cline Settings").is_some());
        // A target does not imply its other distinct subtargets are parseable.
        assert!(!permits("org.martyrdom.chat.cline-task-history", "Users/a/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/x.json"));
    }
}
