//! Presentation taxonomy mirrored from web/features/results/artifact-groups/model.ts
//! and App.tsx's windowsArtifactGroups. Categories are never query predicates.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use super::ObservedType;
use martyrdom_api::models::ArtifactDeclarationFacet;

const OS: &str = "Operating systems";
const APPLICATIONS: &str = "Applications";
const BROWSER: &str = "Browser";
const MAIL: &str = "Email & communications";
const MEDIA: &str = "Media & location";
const NETWORK: &str = "Network";
const FILES: &str = "Files & file systems";
const MOBILE: &str = "Mobile";
const VM: &str = "Virtualization & memory";
pub(super) const ANALYSIS: &str = "Analysis results";
const TIMELINE: &str = "Timeline & reports";
const OTHER: &str = "Other";
const ROOTS: &[&str] = &[
    OS,
    APPLICATIONS,
    BROWSER,
    MAIL,
    MEDIA,
    NETWORK,
    FILES,
    MOBILE,
    VM,
    ANALYSIS,
    TIMELINE,
    OTHER,
];

pub(super) const WINDOWS: &str = "Windows result types";

// A second index of exact types, not a platform filter. Several of these types
// also occur on non-Windows sources. Do not add this subtotal to the roots.
const WINDOWS_SECTIONS: &[(&str, &[&str])] = &[
    (
        "System & identities",
        &[
            "os.system_info",
            "os.account",
            "os.user_profile",
            "os.account_membership",
            "os.account_realm",
            "os.host_identity",
        ],
    ),
    (
        "Installed software",
        &["os.installed_application", "os.application_mru"],
    ),
    (
        "Program execution",
        &[
            "os.program_execution",
            "os.program_presence",
            "os.prefetch_execution",
        ],
    ),
    (
        "User activity & downloads",
        &[
            "os.recent_document",
            "os.recent_item",
            "os.shell_history",
            "os.shortcut",
            "os.jump_list",
            "os.folder_access",
            "os.download_origin",
        ],
    ),
    (
        "Services & persistence",
        &["os.service", "os.scheduled_task", "os.autorun_entry"],
    ),
    (
        "Event logs",
        &[
            "os.event_log_record",
            "os.logon_event",
            "os.rdp_session",
            "os.system_time_change",
        ],
    ),
    (
        "Usage & timeline",
        &[
            "os.resource_usage",
            "os.application_usage",
            "os.network_usage",
            "os.timeline_activity",
            "os.user_access_logging",
        ],
    ),
    ("File system activity", &["fs.mft_record", "fs.usn_record"]),
    (
        "Networking & devices",
        &[
            "os.network_profile",
            "network.wifi",
            "network.interface",
            "network.share",
            "os.usb_device",
            "os.device",
            "os.device_connection",
            "os.volume_mount",
        ],
    ),
    (
        "Security",
        &[
            "os.security_product",
            "os.firewall_rule",
            "os.audit_policy",
            "os.volume_encryption",
            "os.credential_protection",
        ],
    ),
    (
        "Recovery & caches",
        &["os.deleted_item", "media.thumbnail_cache_entry"],
    ),
];

// Counts are per type, not per platform. Never infer exclusivity from a
// technique name, display label, or a declaration that also lists another OS.
pub(super) fn platform_category(
    kind: &str,
    platforms: &[String],
) -> Option<(&'static str, &'static str)> {
    if platforms.iter().all(|p| p == "windows")
        && (!platforms.is_empty()
            || matches!(
                kind,
                "fs.mft_record"
                    | "fs.usn_record"
                    | "os.user_access_logging"
                    | "os.timeline_activity"
                    | "os.event_log_record"
                    | "os.prefetch_execution"
            ))
    {
        let category = WINDOWS_SECTIONS
            .iter()
            .find(|(_, kinds)| kinds.contains(&kind))
            .map_or("Other Windows artifacts", |(section, _)| *section);
        return Some(("Windows", category));
    }
    if (kind.starts_with("linux.") || !platforms.is_empty())
        && platforms.iter().all(|platform| platform == "linux")
    {
        let category = match kind {
            "linux.package_activity" | "os.package_transaction" => "Package history",
            "software.package" | "os.installed_application" => "Installed software",
            "linux.trash_info"
            | "linux.xdg_trash"
            | "linux.xdg_trash_entry"
            | "linux.trash"
            | "linux.trash_entry"
            | "linux.thumbnail"
            | "linux.xdg_thumbnail" => "Trash & thumbnails",
            "linux.recent_document"
            | "linux.recent_file"
            | "linux.xdg_recent_file"
            | "linux.gtk_bookmark"
            | "linux.xdg_gtk_bookmark" => "Recent files & bookmarks",
            "linux.mime_association"
            | "linux.xdg_mime_association"
            | "linux.desktop_launcher"
            | "linux.xdg_launcher"
            | "linux.launcher" => "Launchers & MIME associations",
            "os.audit_event" | "os.system_log_event" | "os.service_event" => "System logs",
            "os.authentication_event" | "os.login_session" => "Authentication & sessions",
            "os.service" | "os.scheduled_task" | "os.autorun_entry" => "Services & startup",
            "os.account"
            | "os.account_membership"
            | "os.account_realm"
            | "os.user_profile"
            | "os.system_info"
            | "os.host_identity" => "System & identities",
            "os.shell_history" => "Shell history",
            _ => "Other Linux artifacts",
        };
        return Some(("Linux", category));
    }
    macos_category(kind, platforms).map(|category| ("macOS", category))
}

fn macos_category(kind: &str, platforms: &[String]) -> Option<&'static str> {
    if platforms.iter().any(|platform| platform != "macos") {
        return None;
    }
    Some(match kind {
        "os.ds_store_entry" | "os.finder_history" | "os.quicklook" | "os.trash" => "Finder",
        "os.appledouble" | "os.extended_attribute" | "os.fsevent" | "os.spotlight" => {
            "Filesystem activity"
        }
        "os.application_trace" | "os.mac_usage" => "Applications & usage",
        "os.webkit_origin" | "os.http_storage" | "os.mac_network" | "macos.airdrop_quarantine" => {
            "Network activity"
        }
        "os.mac_cloud" => "Cloud services",
        "os.developer_activity" => "Developer tools",
        "os.mac_log" => "System logs",
        "macos.message" | "macos.facetime_call" | "macos.mail_message" => "Communications",
        "macos.note" | "macos.reminder" => "Notes & reminders",
        "macos.photo_asset" | "macos.voice_memo" | "macos.maps_history" => MEDIA,
        _ if platforms.is_empty() && !kind.starts_with("macos.") => return None,
        "os.keychain_item"
        | "os.certificate"
        | "os.cryptographic_key"
        | "os.privacy_consent"
        | "os.quarantine_event" => "Security & privacy",
        "os.application_state" | "os.installed_application" | "os.dock_item" => {
            "Applications & usage"
        }
        "os.account" | "os.user_profile" | "os.system_info" => "System & identities",
        _ => "Other macOS artifacts",
    })
}

fn os_section(kind: &str, platforms: &[String]) -> &'static str {
    // A generic declaration does not contradict an explicit platform in the catalog.
    let mut concrete = platforms.iter().map(String::as_str).filter(|p| *p != "any");
    if let Some(first) = concrete.next() {
        if concrete.any(|p| p != first) {
            return "Cross-platform";
        }
        match first {
            "linux" => return "Linux",
            "macos" => return "macOS",
            "windows" => return "Windows",
            _ => {}
        }
    }
    if let Some((platform, _)) = platform_category(kind, platforms) {
        return platform;
    }
    match kind {
        "os.application_mru"
        | "os.audit_policy"
        | "os.credential_protection"
        | "os.deleted_item"
        | "os.download_origin"
        | "os.event_log_record"
        | "os.firewall_rule"
        | "os.folder_access"
        | "os.jump_list"
        | "os.logon_event"
        | "os.network_profile"
        | "os.network_usage"
        | "os.prefetch_execution"
        | "os.program_presence"
        | "os.rdp_session"
        | "os.recent_document"
        | "os.resource_usage"
        | "os.security_product"
        | "os.shortcut"
        | "os.system_time_change"
        | "os.thumbnail_cache"
        | "os.timeline_activity"
        | "os.user_access_logging"
        | "fs.mft_record"
        | "fs.usn_record"
        | "os.usb_device"
        | "os.volume_encryption"
        | "os.wmi_subscription" => "Windows",
        _ => "Cross-platform",
    }
}

pub(super) fn classify(kind: &str, platforms: &[String]) -> (&'static str, &'static str) {
    match kind {
        "software.package" => (OS, "Cross-platform"),
        "app.credential" => (APPLICATIONS, "Accounts & sessions"),
        "web.server_request" => (NETWORK, "Server requests"),
        "web.history" | "web.search" | "web.download" | "web.bookmark" | "web.top_site"
        | "web.shortcut" | "web.media_history" => (BROWSER, "Activity"),
        "web.login" | "web.cookie" | "web.autofill" | "web.extension" | "web.addon" => {
            (BROWSER, "Identity & form data")
        }
        "web.cache" | "web.storage" | "web.favicon" => (BROWSER, "Cache & storage"),
        "email.client" | "email.profile" | "email.account" | "email.identity" | "email.folder" => {
            (MAIL, "Clients & identities")
        }
        "email.message_headers" => (MAIL, "Headers-only metadata"),
        // ODL code events are log observations, not confirmed sync operations.
        "cloud.onedrive_odl_record" | "cloud.google_drive_sync_log_event"
        | "cloud.megasync_log_level" =>
            (FILES, "Cloud storage log events"),
        "cloud.syncthing_configured_folder" => (FILES, "Cloud storage configuration"),
        "app.filezilla_server_config" => (APPLICATIONS, "Stored transfer settings"),
        "app.zoom_qos_observation" => (MAIL, "Experimental QoS observations"),
        "chat.telegram_log_lifecycle" => (MAIL, "Application lifecycle logs"),
        "chat.mirc_log_session" => (MAIL, "Historical session headers"),
        "chat.cline_message_structure" => (MAIL, "Offline message structures"),
        "chat.opencode_log_event" => (MAIL, "Experimental application log headers"),
        "cloud.dropbox_sync_root" => (FILES, "Cloud sync folders"),
        "cloud.dropbox_sync_event" => (FILES, "Cloud sync events"),
        "chat.message" | "chat.conversation" | "chat.contact" | "chat.attachment"
        | "chat.store" => (MAIL, "Calls, messages & contacts"),
        "file.type" => (FILES, "File types"),
        "document.metadata"
        | "document.external_reference"
        | "firmware.image"
        | "firmware.partition"
        | "storage.filesystem_signature" => (FILES, "Files & hashes"),
        "security.password_store"
        | "security.keepass2_recent_vault"
        | "security.keepassxc_recent_vault"
        | "security.keepassxc_settings"
        | "analysis.security_finding"
        | "analysis.unusual_startup_location" => (ANALYSIS, "Security posture"),
        "analysis.keyword_hit" | "analysis.interesting_file" => (ANALYSIS, "Search & review"),
        _ => match kind.split_once('.').map(|(prefix, _)| prefix) {
            Some("os" | "macos" | "linux") => (OS, os_section(kind, platforms)),
            Some("web") => (BROWSER, "Sessions & policy"),
            Some("email") => (MAIL, "Messages & attachments"),
            Some("communication") if kind.starts_with("communication.email") => {
                (MAIL, "Messages & attachments")
            }
            Some("stego") => (ANALYSIS, "Steganography"),
            Some("app") if kind == "app.slack_installation" => (MAIL, "Slack installations"),
            Some("app") if kind == "app.slack_workspace" => (MAIL, "Slack workspaces"),
            Some("app") if kind == "app.signal_profile" => (MAIL, "Signal profiles"),
            Some("app") if kind == "app.teams_desktop_config" => (MAIL, "Desktop chat settings"),
            Some("app") if matches!(kind, "app.log_event" | "app.sqlite_store") => {
                (MAIL, "Application logs & databases")
            }
            Some("communication" | "communications") => (MAIL, "Calls, messages & contacts"),
            Some("media") => (MEDIA, "Images & thumbnails"),
            Some("geo" | "gps") => (MEDIA, "Locations & GPS"),
            Some("drone") => (MEDIA, "Drone evidence"),
            Some("network") if kind.contains("usage") || kind.contains("connection") => {
                (NETWORK, "Activity & usage")
            }
            Some("network") => (NETWORK, "Configuration"),
            Some("file") => (FILES, "Files & hashes"),
            Some("fs") => (FILES, "File-system activity"),
            Some("data_source") => (FILES, "Data source integrity"),
            Some("mobile") if kind.ends_with(".artifact") => (MOBILE, "Platform reports"),
            Some("mobile") => (MOBILE, "Mobile records"),
            Some("vm") => (VM, "Virtual machines"),
            Some("memory") => (VM, "Memory analysis"),
            Some("analysis") => (ANALYSIS, "Detections"),
            Some("timeline" | "calendar") => (TIMELINE, "Timeline events"),
            Some("report") => (TIMELINE, "Generated reports"),
            _ => (OTHER, "Unclassified types"),
        },
    }
}

#[derive(Debug)]
pub(super) struct Group {
    pub name: &'static str,
    pub count: u64,
    rows: Range<usize>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Row {
    Heading(&'static str, &'static str, u64),
    /// Index into the checked positive observations, never a label or prefix.
    Type(usize),
}

#[derive(Debug, Default)]
pub(super) struct Groups {
    pub choices: Vec<Group>,
    rows: Vec<Row>,
    all_end: usize,
    // Avoid rebuilding a catalog map each frame. Index by observation.
    pub declarations: Vec<Option<usize>>,
}

impl Groups {
    /// Every section is a subset of the checked total, including the separate
    /// Windows index. No sums depend on the currently loaded artifact page.
    #[cfg(test)]
    pub fn new(observed: &[ObservedType], declared: &[ArtifactDeclarationFacet]) -> Self {
        let catalog: HashMap<_, _> = declared
            .iter()
            .enumerate()
            .map(|(i, row)| (row.artifact_type.as_str(), i))
            .collect();
        Self::from_catalog(observed, declared, &catalog)
    }

    pub(super) fn from_catalog(
        observed: &[ObservedType],
        declared: &[ArtifactDeclarationFacet],
        catalog: &HashMap<&str, usize>,
    ) -> Self {
        let mut groups = Self::default();
        groups.declarations.reserve(observed.len());
        groups.rows.reserve(observed.len());
        let mut sections = BTreeMap::<_, Vec<usize>>::new();
        let mut by_type = HashMap::with_capacity(observed.len());
        for (i, row) in observed.iter().enumerate() {
            let kind = row.artifact_type.as_str();
            by_type.insert(kind, i);
            let declaration = catalog.get(kind).copied();
            groups.declarations.push(declaration);
            let platforms = declaration.map_or(&[][..], |j| declared[j].platforms.as_slice());
            sections
                .entry(classify(kind, platforms))
                .or_default()
                .push(i);
        }
        for &root in ROOTS {
            let start = groups.rows.len();
            let mut count = 0;
            for (&(owner, section), indices) in &mut sections {
                if owner == root {
                    indices.sort_unstable_by_key(|&i| &observed[i].artifact_type);
                    count += groups.append(root, section, indices, observed);
                }
            }
            groups.finish(root, start, count);
        }
        groups.all_end = groups.rows.len();
        let mut count = 0;
        let mut indices = Vec::new();
        for &(section, kinds) in WINDOWS_SECTIONS {
            indices.clear();
            indices.extend(kinds.iter().filter_map(|kind| by_type.get(kind).copied()));
            count += groups.append(WINDOWS, section, &indices, observed);
        }
        groups.finish(WINDOWS, groups.all_end, count);
        groups
    }

    fn append(
        &mut self,
        root: &'static str,
        section: &'static str,
        indices: &[usize],
        observed: &[ObservedType],
    ) -> u64 {
        let count = indices.iter().map(|&i| observed[i].count).sum();
        if count > 0 {
            self.rows.push(Row::Heading(root, section, count));
            self.rows.extend(indices.iter().copied().map(Row::Type));
        }
        count
    }

    fn finish(&mut self, name: &'static str, start: usize, count: u64) {
        if count > 0 {
            self.choices.push(Group {
                name,
                count,
                rows: start..self.rows.len(),
            });
        }
    }

    pub fn rows(&self, name: Option<&str>) -> &[Row] {
        match name {
            None => &self.rows[..self.all_end],
            Some(name) => self
                .choices
                .iter()
                .find(|group| group.name == name)
                .map_or(&[], |group| &self.rows[group.rows.clone()]),
        }
    }
}

#[test]
fn telegram_lifecycle_logs_are_communications_not_messages() {
    assert_eq!(classify("chat.telegram_log_lifecycle", &["windows".into()]),
        (MAIL, "Application lifecycle logs"));
    assert_ne!(classify("chat.telegram_log_lifecycle", &[]), classify("chat.message", &[]));
    assert_ne!(classify("chat.telegram_log_lifecycle", &[]), classify("cloud.onedrive_odl_record", &[]));
}

#[test]
fn syncthing_folders_are_cloud_configuration_not_sync_or_communications() {
    assert_eq!(classify("cloud.syncthing_configured_folder", &["windows".into()]),
        (FILES, "Cloud storage configuration"));
    for kind in ["cloud.onedrive_odl_record", "cloud.dropbox_sync_event", "chat.message"] {
        assert_ne!(classify("cloud.syncthing_configured_folder", &[]), classify(kind, &[]));
    }
}

#[test]
fn onedrive_code_events_are_cloud_storage_logs_not_completed_sync() {
    assert_eq!(classify("cloud.onedrive_odl_record", &["windows".into()]),
        (FILES, "Cloud storage log events"));
    assert_eq!(classify("cloud.dropbox_sync_event", &[]), (FILES, "Cloud sync events"));
    assert_ne!(classify("cloud.onedrive_odl_record", &[]), classify("cloud.dropbox_sync_event", &[]));
    assert_ne!(classify("cloud.onedrive_odl_record", &[]), classify("chat.message", &[]));
}

#[test]
fn cline_structural_messages_are_not_chat_transcripts_or_runtime_events() {
    assert_eq!(classify("chat.cline_message_structure", &["windows".into()]),
        (MAIL, "Offline message structures"));
    assert_ne!(classify("chat.cline_message_structure", &[]), classify("chat.message", &[]));
    assert_ne!(classify("chat.cline_message_structure", &[]),
        classify("chat.telegram_log_lifecycle", &[]));
}

#[test]
fn mirc_log_is_a_historical_session_marker_not_chat_messages() {
    assert_eq!(classify("chat.mirc_log_session", &["windows".into()]),
        (MAIL, "Historical session headers"));
    assert_ne!(classify("chat.mirc_log_session", &[]), classify("chat.message", &[]));
    assert_ne!(classify("chat.mirc_log_session", &[]),
        classify("chat.telegram_log_lifecycle", &[]));
}

#[test]
fn megasync_log_levels_are_not_completed_sync_or_timeline_events() {
    assert_eq!(classify("cloud.megasync_log_level", &["windows".into()]),
        (FILES, "Cloud storage log events"));
    assert_ne!(classify("cloud.megasync_log_level", &[]),
        classify("cloud.dropbox_sync_event", &[]));
}

#[test]
fn legacy_google_drive_log_is_structural_event_not_completed_sync() {
    assert_eq!(classify("cloud.google_drive_sync_log_event", &["windows".into()]),
        (FILES, "Cloud storage log events"));
    assert_ne!(classify("cloud.google_drive_sync_log_event", &[]),
        classify("cloud.dropbox_sync_event", &[]));
}

#[test]
fn filezilla_saved_servers_are_configuration_not_network_activity() {
    assert_eq!(classify("app.filezilla_server_config", &["windows".into()]),
        (APPLICATIONS, "Stored transfer settings"));
    for kind in ["network.connection", "cloud.dropbox_sync_event", "chat.message"] {
        assert_ne!(classify("app.filezilla_server_config", &[]), classify(kind, &[]));
    }
}

#[test]
fn opencode_log_header_is_not_a_chat_transcript() {
    assert_eq!(classify("chat.opencode_log_event", &["windows".into()]),
        (MAIL, "Experimental application log headers"));
    assert_ne!(classify("chat.opencode_log_event", &[]), classify("chat.message", &[]));
}

#[test]
fn classic_teams_settings_are_not_classified_as_messages_or_execution() {
    assert_eq!(classify("app.zoom_qos_observation", &["windows".into()]),
        (MAIL, "Experimental QoS observations"));
    assert_ne!(classify("app.zoom_qos_observation", &[]),
        classify("chat.message", &[]));
    assert_eq!(classify("app.teams_desktop_config", &["windows".into()]),
        (MAIL, "Desktop chat settings"));
    assert_ne!(classify("app.teams_desktop_config", &[]),
        classify("chat.message", &[]));
}

#[cfg(test)]
mod keepassxc_tests {
    use super::{classify, ANALYSIS};

    #[test]
    fn recent_vault_and_settings_are_security_posture_not_recovered_credentials() {
        for kind in ["security.keepass2_recent_vault", "security.keepassxc_recent_vault", "security.keepassxc_settings"] {
            assert_eq!(classify(kind, &[]), (ANALYSIS, "Security posture"));
        }
    }
}
