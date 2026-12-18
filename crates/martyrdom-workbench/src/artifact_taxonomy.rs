//! Presentation taxonomy and Autopsy-style classification engine (`Data Artifacts`,
//! `Analysis Results`, `Reports`) shared by Martyrdom Desktop and `martyrdom-ffi`.
//!
//! Categories and groups are strictly navigation/presentation indexes, never
//! query predicates. Every leaf retains its exact indexed artifact type.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use martyrdom_core::models::{ArtifactDeclarationFacet, ArtifactFacetsResponse};
use serde::{Deserialize, Serialize};

const OS: &str = "Operating systems";
const APPLICATIONS: &str = "Applications";
const BROWSER: &str = "Browser";
const MAIL: &str = "Email & communications";
const MEDIA: &str = "Media & location";
const NETWORK: &str = "Network";
const FILES: &str = "Files & file systems";
const MOBILE: &str = "Mobile";
const VM: &str = "Virtualization & memory";
pub const ANALYSIS: &str = "Analysis results";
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

/// Alternate index of Windows-relevant exact types (not a platform filter).
/// Do not add this subtotal to the root groups.
pub const WINDOWS: &str = "Windows result types";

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

/// A single positively observed artifact type and its exact indexed count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedType {
    pub artifact_type: String,
    pub count: u64,
}

/// Top-level presentation group spanning a contiguous slice of `Groups` rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub name: String,
    pub count: u64,
    pub rows: Range<usize>,
}

/// Flattened presentation row inside `Groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Row {
    Heading(String, String, u64),
    /// Index into the checked positive observations, never a label or prefix.
    Type(usize),
}

/// Flattened group index over positively observed artifact types.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Groups {
    pub choices: Vec<Group>,
    rows: Vec<Row>,
    all_end: usize,
    /// Declaration index per observed artifact type.
    pub declarations: Vec<Option<usize>>,
}

/// One navigable leaf node in the Autopsy-style artifact tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Leaf {
    pub kind: String,
    pub name: String,
    pub count: u64,
}

/// A branch of the artifact taxonomy tree (e.g., Data Artifacts, Analysis Results, Reports,
/// or a platform subtree like Windows, Linux, or macOS).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Branch {
    pub count: u64,
    pub categories: BTreeMap<String, Vec<Leaf>>,
    pub subtrees: BTreeMap<String, Branch>,
}

/// Autopsy-style three-root taxonomy tree: Data Artifacts, Analysis Results, and Reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tree {
    pub data: Branch,
    pub results: Branch,
    pub reports: Branch,
}

/// One section within a presentation group summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupSectionSummary {
    pub name: String,
    pub count: u64,
    pub types: Vec<ObservedType>,
}

/// Self-contained group summary suitable for JSON/FFI clients and desktop views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupSummary {
    pub name: String,
    pub count: u64,
    pub is_alternate_index: bool,
    pub sections: Vec<GroupSectionSummary>,
}

/// Complete taxonomy projection built from an `ArtifactFacetsResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactTaxonomyReport {
    pub tree: Tree,
    pub groups: Vec<GroupSummary>,
    pub total_observed: u64,
    pub declared_count: usize,
}

/// Counts are per type, not per platform. Never infer exclusivity from a
/// technique name, display label, or a declaration that also lists another OS.
pub fn platform_category(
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

/// Classify an exact artifact type into `(root_group, section)`.
pub fn classify(kind: &str, platforms: &[String]) -> (&'static str, &'static str) {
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
        "cloud.onedrive_odl_record"
        | "cloud.google_drive_sync_log_event"
        | "cloud.megasync_log_level" => (FILES, "Cloud storage log events"),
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

impl Groups {
    /// Build a presentation group index from observed types and declared facets.
    /// Every section is a subset of the checked total, including the separate
    /// Windows index. No sums depend on the currently loaded artifact page.
    pub fn new(observed: &[ObservedType], declared: &[ArtifactDeclarationFacet]) -> Self {
        let catalog: HashMap<_, _> = declared
            .iter()
            .enumerate()
            .map(|(i, row)| (row.artifact_type.as_str(), i))
            .collect();
        Self::from_catalog(observed, declared, &catalog)
    }

    pub fn from_catalog(
        observed: &[ObservedType],
        declared: &[ArtifactDeclarationFacet],
        catalog: &HashMap<&str, usize>,
    ) -> Self {
        let mut groups = Self::default();
        groups.declarations.reserve(observed.len());
        groups.rows.reserve(observed.len());
        let mut sections = BTreeMap::<(&'static str, &'static str), Vec<usize>>::new();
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
        let count: u64 = indices.iter().map(|&i| observed[i].count).sum();
        if count > 0 {
            self.rows
                .push(Row::Heading(root.to_owned(), section.to_owned(), count));
            self.rows.extend(indices.iter().copied().map(Row::Type));
        }
        count
    }

    fn finish(&mut self, name: &'static str, start: usize, count: u64) {
        if count > 0 {
            self.choices.push(Group {
                name: name.to_owned(),
                count,
                rows: start..self.rows.len(),
            });
        }
    }

    /// Return flattened rows for all root groups (`None`) or a specific group name.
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

impl Tree {
    /// Build the three-root Autopsy-style navigation tree (`data`, `results`, `reports`).
    pub fn new(
        observed: &[ObservedType],
        declared: &[ArtifactDeclarationFacet],
        index: &Groups,
    ) -> Self {
        let mut tree = Tree::default();
        for (i, item) in observed.iter().enumerate() {
            let kind = item.artifact_type.as_str();
            let declaration = index
                .declarations
                .get(i)
                .copied()
                .flatten()
                .and_then(|n| declared.get(n));
            let platforms = declaration.map_or(&[][..], |d| d.platforms.as_slice());
            let (root, section) = classify(kind, platforms);
            let (branch, category) = if kind.starts_with("report.") {
                (&mut tree.reports, "Generated reports")
            } else if root == ANALYSIS {
                let category = match kind {
                    "analysis.keyword_hit" => "Keyword hits",
                    "analysis.hash_set_hit" => "Hash set hits",
                    "analysis.interesting_file" | "analysis.extension_mismatch" => {
                        "Interesting files"
                    }
                    "analysis.encryption_detected"
                    | "analysis.encryption_suspected"
                    | "analysis.archive_protection" => "Encryption indicators",
                    "analysis.malware_finding"
                    | "analysis.malware_scan"
                    | "analysis.yara_match" => "Malware & rule matches",
                    _ => section,
                };
                (&mut tree.results, category)
            } else if kind.starts_with("memory.") {
                (&mut tree.data, "Memory explorer")
            } else if let Some((platform, category)) = platform_category(kind, platforms) {
                tree.data.count += item.count;
                (
                    tree.data.subtrees.entry(platform.to_owned()).or_default(),
                    category,
                )
            } else {
                let category = match kind.split_once('.').map(|p| p.0) {
                    Some("document") => "Documents",
                    Some("email") => "Email",
                    Some("chat") => "Chats & contacts",
                    Some("gps" | "geo") => "Geolocation",
                    Some("web") if root == BROWSER => "Web activity",
                    _ => root,
                };
                (&mut tree.data, category)
            };
            let name = declaration
                .and_then(|d| d.label.as_deref())
                .map(str::trim)
                .filter(|label| !label.is_empty() && *label != kind)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    let mut text = kind
                        .split_once('.')
                        .map_or(kind, |(_, suffix)| suffix)
                        .replace(['_', '.'], " ");
                    if let Some(first) = text.get_mut(..1) {
                        first.make_ascii_uppercase();
                    }
                    text
                });
            branch.count += item.count;
            branch
                .categories
                .entry(category.to_owned())
                .or_default()
                .push(Leaf {
                    kind: kind.into(),
                    name: match kind {
                        "memory.overview" => "Dump overview".into(),
                        "memory.process" => "Processes".into(),
                        "memory.module" => "Modules".into(),
                        "memory.network" => "Network connections".into(),
                        "memory.hive" => "Registry hives".into(),
                        "memory.service" => "Services".into(),
                        "memory.filesystem_entry" => "Filesystem entries".into(),
                        "memory.map" => "Page samples".into(),
                        "os.application_trace" => "Application traces".into(),
                        "os.ds_store_entry" => "Finder · .DS_Store".into(),
                        _ => name,
                    },
                    count: item.count,
                });
        }
        for branch in [&mut tree.data, &mut tree.results, &mut tree.reports] {
            for leaves in branch.categories.values_mut().chain(
                branch
                    .subtrees
                    .values_mut()
                    .flat_map(|child| child.categories.values_mut()),
            ) {
                leaves.sort_by(|a, b| a.name.cmp(&b.name).then(a.kind.cmp(&b.kind)));
                for same in leaves.chunk_by_mut(|a, b| a.name == b.name) {
                    if same.len() > 1 {
                        for leaf in same {
                            leaf.name.clone_from(&leaf.kind);
                        }
                    }
                }
            }
        }
        tree
    }
}

fn parse_decimal_u64(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// Build the complete Autopsy-style taxonomy tree and presentation group summaries
/// from an `ArtifactFacetsResponse`.
pub fn build_taxonomy(facets: &ArtifactFacetsResponse) -> ArtifactTaxonomyReport {
    let mut seen_observed = HashSet::with_capacity(facets.observed.len());
    let mut observed = Vec::with_capacity(facets.observed.len());
    let mut total_observed = 0u64;

    for row in &facets.observed {
        if row.artifact_type.is_empty() || !seen_observed.insert(row.artifact_type.as_str()) {
            continue;
        }
        let Some(count) = parse_decimal_u64(&row.count) else {
            continue;
        };
        if count == 0 {
            continue;
        }
        total_observed = total_observed.saturating_add(count);
        observed.push(ObservedType {
            artifact_type: row.artifact_type.clone(),
            count,
        });
    }

    let mut catalog = HashMap::with_capacity(facets.declared.len());
    for (index, decl) in facets.declared.iter().enumerate() {
        if !decl.artifact_type.is_empty() {
            catalog.entry(decl.artifact_type.as_str()).or_insert(index);
        }
    }

    let groups_index = Groups::from_catalog(&observed, &facets.declared, &catalog);
    let tree = Tree::new(&observed, &facets.declared, &groups_index);

    let mut groups = Vec::with_capacity(groups_index.choices.len());
    for choice in &groups_index.choices {
        let mut sections: Vec<GroupSectionSummary> = Vec::new();
        for row in groups_index.rows(Some(&choice.name)) {
            match row {
                Row::Heading(_, section_name, section_count) => {
                    sections.push(GroupSectionSummary {
                        name: section_name.clone(),
                        count: *section_count,
                        types: Vec::new(),
                    });
                }
                Row::Type(idx) => {
                    if let (Some(current), Some(item)) = (sections.last_mut(), observed.get(*idx)) {
                        current.types.push(item.clone());
                    }
                }
            }
        }
        groups.push(GroupSummary {
            name: choice.name.clone(),
            count: choice.count,
            is_alternate_index: choice.name == WINDOWS,
            sections,
        });
    }

    ArtifactTaxonomyReport {
        tree,
        groups,
        total_observed,
        declared_count: facets.declared.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use martyrdom_core::models::ArtifactObservedFacet;

    #[test]
    fn telegram_lifecycle_logs_are_communications_not_messages() {
        assert_eq!(
            classify("chat.telegram_log_lifecycle", &["windows".into()]),
            (MAIL, "Application lifecycle logs")
        );
        assert_ne!(
            classify("chat.telegram_log_lifecycle", &[]),
            classify("chat.message", &[])
        );
        assert_ne!(
            classify("chat.telegram_log_lifecycle", &[]),
            classify("cloud.onedrive_odl_record", &[])
        );
    }

    #[test]
    fn syncthing_folders_are_cloud_configuration_not_sync_or_communications() {
        assert_eq!(
            classify("cloud.syncthing_configured_folder", &["windows".into()]),
            (FILES, "Cloud storage configuration")
        );
        for kind in [
            "cloud.onedrive_odl_record",
            "cloud.dropbox_sync_event",
            "chat.message",
        ] {
            assert_ne!(
                classify("cloud.syncthing_configured_folder", &[]),
                classify(kind, &[])
            );
        }
    }

    #[test]
    fn onedrive_code_events_are_cloud_storage_logs_not_completed_sync() {
        assert_eq!(
            classify("cloud.onedrive_odl_record", &["windows".into()]),
            (FILES, "Cloud storage log events")
        );
        assert_eq!(
            classify("cloud.dropbox_sync_event", &[]),
            (FILES, "Cloud sync events")
        );
        assert_ne!(
            classify("cloud.onedrive_odl_record", &[]),
            classify("cloud.dropbox_sync_event", &[])
        );
        assert_ne!(
            classify("cloud.onedrive_odl_record", &[]),
            classify("chat.message", &[])
        );
    }

    #[test]
    fn keepass_recent_vault_and_settings_are_security_posture() {
        for kind in [
            "security.keepass2_recent_vault",
            "security.keepassxc_recent_vault",
            "security.keepassxc_settings",
        ] {
            assert_eq!(classify(kind, &[]), (ANALYSIS, "Security posture"));
        }
    }

    #[test]
    fn application_credentials_route_to_accounts_and_sessions() {
        let rows = [ObservedType {
            artifact_type: "app.credential".into(),
            count: 3,
        }];
        assert_eq!(
            classify("app.credential", &[]),
            ("Applications", "Accounts & sessions")
        );
        let index = Groups::new(&rows, &[]);
        assert!(index.choices.iter().any(|group| group.name == "Applications"));
        assert_eq!(
            index.rows(Some("Applications")),
            [
                Row::Heading("Applications".into(), "Accounts & sessions".into(), 3),
                Row::Type(0)
            ]
        );
        let tree = Tree::new(&rows, &[], &index);
        let leaf = &tree.data.categories["Applications"][0];
        assert_eq!(leaf.kind, "app.credential");
        assert_eq!(leaf.count, 3);
    }

    #[test]
    fn macos_subtree_partitions_exact_types_and_exclusive_declarations() {
        let declared = [
            ("os.dock_item", vec!["macos"]),
            ("os.account", vec!["macos", "windows"]),
            ("os.mac_log", vec!["macos", "ios"]),
        ]
        .map(|(kind, platforms)| ArtifactDeclarationFacet {
            artifact_type: kind.into(),
            label: None,
            description: None,
            technique_ids: vec![],
            platforms: platforms.into_iter().map(String::from).collect(),
        });
        let rows = [
            "os.dock_item",
            "os.account",
            "os.mac_log",
            "macos.message",
            "macos.future",
            "os.fsevent",
            "os.mac_network",
            "os.mac_network_extra",
            "web.history",
        ]
        .map(|kind| ObservedType {
            artifact_type: kind.into(),
            count: 2,
        });
        let tree = Tree::new(&rows, &declared, &Groups::new(&rows, &declared));
        let mac = &tree.data.subtrees["macOS"];
        assert_eq!((tree.data.count, mac.count), (18, 10));
        assert_eq!(
            mac.categories["Applications & usage"][0].kind,
            "os.dock_item"
        );
        assert_eq!(mac.categories["Communications"][0].kind, "macos.message");
        assert_eq!(mac.categories["Filesystem activity"][0].kind, "os.fsevent");
        assert_eq!(mac.categories["Network activity"][0].kind, "os.mac_network");
        assert_eq!(
            mac.categories["Other macOS artifacts"][0].kind,
            "macos.future"
        );
        assert_eq!(tree.data.categories["Operating systems"].len(), 3);
        assert_eq!(tree.data.categories["Web activity"][0].kind, "web.history");
        assert_eq!(
            classify("os.mac_log", &declared[2].platforms).1,
            "Cross-platform"
        );
    }

    #[test]
    fn linux_subtree_keeps_shared_types_outside_package_and_desktop_activity() {
        let declared = [
            ("os.system_log_event", vec!["linux"]),
            ("os.package_transaction", vec!["linux"]),
            ("software.package", vec!["linux", "macos"]),
        ]
        .map(|(kind, platforms)| ArtifactDeclarationFacet {
            artifact_type: kind.into(),
            label: None,
            description: None,
            technique_ids: vec![],
            platforms: platforms.into_iter().map(String::from).collect(),
        });
        let rows = [
            "linux.package_activity",
            "os.package_transaction",
            "linux.trash_info",
            "linux.thumbnail",
            "linux.recent_document",
            "linux.gtk_bookmark",
            "linux.mime_association",
            "linux.desktop_launcher",
            "os.system_log_event",
            "software.package",
            "os.account",
        ]
        .map(|kind| ObservedType {
            artifact_type: kind.into(),
            count: 1,
        });
        let tree = Tree::new(&rows, &declared, &Groups::new(&rows, &declared));
        let linux = &tree.data.subtrees["Linux"];
        assert_eq!((tree.data.count, linux.count), (11, 9));
        let packages = &linux.categories["Package history"];
        assert_eq!(packages.len(), 2);
        for kind in ["linux.package_activity", "os.package_transaction"] {
            assert!(packages.iter().any(|entry| entry.kind == kind));
        }
        assert_eq!(
            linux.categories["System logs"][0].kind,
            "os.system_log_event"
        );
        assert_eq!(tree.data.categories["Operating systems"].len(), 2);
    }

    #[test]
    fn build_taxonomy_partitions_data_results_reports_and_roundtrips_json() {
        let facets = ArtifactFacetsResponse {
            schema_version: "1".into(),
            watermark: "42".into(),
            declared: vec![
                ArtifactDeclarationFacet {
                    artifact_type: "os.event_log_record".into(),
                    label: Some("Windows Event Log".into()),
                    description: None,
                    technique_ids: vec!["win-evtx".into()],
                    platforms: vec!["windows".into()],
                },
                ArtifactDeclarationFacet {
                    artifact_type: "email.message".into(),
                    label: None,
                    description: None,
                    technique_ids: vec![],
                    platforms: vec![],
                },
            ],
            observed: vec![
                ArtifactObservedFacet {
                    artifact_type: "os.event_log_record".into(),
                    count: "3".into(),
                },
                ArtifactObservedFacet {
                    artifact_type: "web.bookmark".into(),
                    count: "3".into(),
                },
                ArtifactObservedFacet {
                    artifact_type: "email.message".into(),
                    count: "3".into(),
                },
                ArtifactObservedFacet {
                    artifact_type: "file.hash".into(),
                    count: "3".into(),
                },
                ArtifactObservedFacet {
                    artifact_type: "analysis.hash_set_hit".into(),
                    count: "3".into(),
                },
                ArtifactObservedFacet {
                    artifact_type: "analysis.keyword_hit".into(),
                    count: "3".into(),
                },
                ArtifactObservedFacet {
                    artifact_type: "report.ileapp".into(),
                    count: "3".into(),
                },
                ArtifactObservedFacet {
                    artifact_type: "custom.new_type".into(),
                    count: "3".into(),
                },
                ArtifactObservedFacet {
                    artifact_type: "os.usb_device".into(),
                    count: "0".into(),
                },
            ],
            total: "24".into(),
        };

        let report = build_taxonomy(&facets);
        assert_eq!(report.total_observed, 24);
        assert_eq!(report.declared_count, 2);
        assert_eq!(
            (
                report.tree.data.count,
                report.tree.results.count,
                report.tree.reports.count
            ),
            (15, 6, 3)
        );
        assert_eq!(report.tree.data.subtrees["Windows"].count, 3);
        assert_eq!(
            report.tree.data.subtrees["Windows"].categories["Event logs"][0].name,
            "Windows Event Log"
        );
        assert_eq!(
            report.tree.results.categories["Hash set hits"][0].kind,
            "analysis.hash_set_hit"
        );
        assert_eq!(
            report.tree.data.categories["Web activity"][0].kind,
            "web.bookmark"
        );
        assert_eq!(report.tree.data.categories["Other"][0].name, "New type");

        // Primary root groups sum to total_observed; alternate Windows index is flagged separately.
        let primary_sum: u64 = report
            .groups
            .iter()
            .filter(|g| !g.is_alternate_index)
            .map(|g| g.count)
            .sum();
        assert_eq!(primary_sum, 24);
        let windows_group = report
            .groups
            .iter()
            .find(|g| g.is_alternate_index)
            .expect("windows alternate group present");
        assert_eq!(windows_group.name, WINDOWS);
        assert_eq!(windows_group.count, 3);

        // Verify camelCase JSON serialization and roundtrip deserialization.
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["totalObserved"], 24);
        assert_eq!(json["declaredCount"], 2);
        assert!(json["tree"]["data"]["subtrees"]["Windows"].is_object());
        let roundtrip: ArtifactTaxonomyReport = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip, report);
    }
}
