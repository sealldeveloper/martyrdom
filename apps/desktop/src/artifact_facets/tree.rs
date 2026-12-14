//! Navigation only: every leaf retains its exact indexed type, not a display label.
use super::{ObservedType, groups};
use martyrdom_api::models::ArtifactDeclarationFacet;
use std::collections::BTreeMap;

#[derive(Debug)]
pub(crate) struct Leaf {
    pub kind: String,
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Branch {
    pub count: u64,
    pub categories: BTreeMap<&'static str, Vec<Leaf>>,
    pub subtrees: BTreeMap<&'static str, Branch>,
}

#[derive(Debug, Default)]
pub(crate) struct Tree {
    pub data: Branch,
    pub results: Branch,
    pub reports: Branch,
}

impl Tree {
    pub(super) fn new(
        observed: &[ObservedType],
        declared: &[ArtifactDeclarationFacet],
        index: &groups::Groups,
    ) -> Self {
        let mut tree = Tree::default();
        for (i, item) in observed.iter().enumerate() {
            let kind = item.artifact_type.as_str();
            let declaration = index.declarations[i].map(|n| &declared[n]);
            let platforms = declaration.map_or(&[][..], |d| d.platforms.as_slice());
            let (root, section) = groups::classify(kind, platforms);
            let (branch, category) = if kind.starts_with("report.") {
                (&mut tree.reports, "Generated reports")
            } else if root == groups::ANALYSIS {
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
            } else if let Some((platform, category)) = groups::platform_category(kind, platforms) {
                tree.data.count += item.count;
                (tree.data.subtrees.entry(platform).or_default(), category)
            } else {
                let category = match kind.split_once('.').map(|p| p.0) {
                    Some("document") => "Documents",
                    Some("email") => "Email",
                    Some("chat") => "Chats & contacts",
                    Some("gps" | "geo") => "Geolocation",
                    Some("web") if root == "Browser" => "Web activity",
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
            branch.categories.entry(category).or_default().push(Leaf {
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

#[test]
fn application_credentials_route_to_accounts_and_sessions() {
    let rows = [ObservedType {
        artifact_type: "app.credential".into(),
        count: 3,
    }];
    assert_eq!(
        groups::classify("app.credential", &[]),
        ("Applications", "Accounts & sessions")
    );
    let index = groups::Groups::new(&rows, &[]);
    assert!(
        index
            .choices
            .iter()
            .any(|group| group.name == "Applications")
    );
    assert!(matches!(
        index.rows(Some("Applications")),
        [
            groups::Row::Heading("Applications", "Accounts & sessions", 3),
            groups::Row::Type(0)
        ]
    ));
    let tree = Tree::new(&rows, &[], &index);
    let leaf = &tree.data.categories["Applications"][0];
    assert_eq!(leaf.kind, "app.credential");
    assert_eq!(leaf.count, 3);
}

#[test]
fn application_traces_have_a_distinct_os_leaf() {
    let rows = [ObservedType {
        artifact_type: "os.application_trace".into(),
        count: 2,
    }];
    let tree = Tree::new(&rows, &[], &groups::Groups::new(&rows, &[]));
    let leaf = &tree.data.subtrees["macOS"].categories["Applications & usage"][0];
    assert_eq!(leaf.kind, "os.application_trace");
    assert_eq!(leaf.name, "Application traces");
    assert_eq!(leaf.count, 2);
}

#[test]
fn finder_metadata_routes_to_exact_os_type() {
    let rows = [ObservedType {
        artifact_type: "os.ds_store_entry".into(),
        count: 4,
    }];
    let tree = Tree::new(&rows, &[], &groups::Groups::new(&rows, &[]));
    let leaf = &tree.data.subtrees["macOS"].categories["Finder"][0];
    assert_eq!(leaf.kind, "os.ds_store_entry");
    assert_eq!(leaf.name, "Finder · .DS_Store");
    assert_eq!(leaf.count, 4);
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
    let tree = Tree::new(&rows, &declared, &groups::Groups::new(&rows, &declared));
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
        groups::classify("os.mac_log", &declared[2].platforms).1,
        "Cross-platform"
    );
}

#[test]
fn windows_activity_is_grouped_once() {
    let rows = [
        "fs.mft_record",
        "fs.usn_record",
        "os.user_access_logging",
        "os.timeline_activity",
        "os.event_log_record",
    ]
    .map(|kind| ObservedType {
        artifact_type: kind.into(),
        count: 1,
    });
    let tree = Tree::new(&rows, &[], &groups::Groups::new(&rows, &[]));
    let windows = &tree.data.subtrees["Windows"];
    assert_eq!((tree.data.count, windows.count), (5, 5));
    assert_eq!(windows.categories["File system activity"].len(), 2);
    assert_eq!(windows.categories["Usage & timeline"].len(), 2);
    assert_eq!(windows.categories["Event logs"].len(), 1);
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
    let tree = Tree::new(&rows, &declared, &groups::Groups::new(&rows, &declared));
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
    assert_eq!(linux.categories["Trash & thumbnails"].len(), 2);
    assert_eq!(linux.categories["Recent files & bookmarks"].len(), 2);
    assert_eq!(linux.categories["Launchers & MIME associations"].len(), 2);
    assert_eq!(tree.data.categories["Operating systems"].len(), 2);
}

#[test]
fn tree_partitions_observations_without_counting_windows_shortcuts_twice() {
    let rows: Vec<_> = [
        "os.event_log_record",
        "web.bookmark",
        "email.message",
        "file.hash",
        "analysis.hash_set_hit",
        "analysis.keyword_hit",
        "report.ileapp",
        "custom.new_type",
    ]
    .into_iter()
    .map(|kind| ObservedType {
        artifact_type: kind.into(),
        count: 3,
    })
    .collect();
    let tree = Tree::new(&rows, &[], &groups::Groups::new(&rows, &[]));
    assert_eq!(tree.data.subtrees.len(), 1);
    assert_eq!(tree.data.subtrees["Windows"].count, 3);
    assert_eq!(
        tree.data.subtrees["Windows"].categories["Event logs"][0].kind,
        "os.event_log_record"
    );
    assert_eq!(
        (tree.data.count, tree.results.count, tree.reports.count),
        (15, 6, 3)
    );
    assert_eq!(
        tree.results.categories["Hash set hits"][0].kind,
        "analysis.hash_set_hit"
    );
    assert_eq!(tree.data.categories["Web activity"][0].kind, "web.bookmark");
    assert_eq!(tree.data.categories["Other"][0].name, "New type");
}
