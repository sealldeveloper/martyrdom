//! Presentation taxonomy mirrored from web/features/results/artifact-groups/model.ts
//! and App.tsx's windowsArtifactGroups. Categories are never query predicates.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use super::ObservedType;
use martyrdom_api::models::ArtifactDeclarationFacet;
pub(super) use martyrdom_workbench::artifact_taxonomy::{
    ANALYSIS, WINDOWS, classify, platform_category,
};

const OS: &str = "Operating systems";
const APPLICATIONS: &str = "Applications";
const BROWSER: &str = "Browser";
const MAIL: &str = "Email & communications";
const MEDIA: &str = "Media & location";
const NETWORK: &str = "Network";
const FILES: &str = "Files & file systems";
const MOBILE: &str = "Mobile";
const VM: &str = "Virtualization & memory";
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
