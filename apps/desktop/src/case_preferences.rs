//! Small, versioned UI-only preferences. Never serialize result rows, forensic
//! content, credentials, modal state, or snapshot-dependent pagination cursors.
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

const VERSION: u32 = 2;
const MAX_FILE: u64 = 16 * 1024;
const MAX_QUERY: usize = 256;
const MAX_ID: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceRef {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    pub id: String,
    pub source: SourceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceGroup {
    pub id: String,
    pub name: String,
    pub source_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preferences {
    #[serde(default)]
    pub options: WorkspaceOptions,
    pub version: u32,
    pub case_id: String,
    pub tab: String,
    pub inspector_tab: String,
    pub search_text: String,
    pub applied_search: String,
    pub source_filter: Option<SourceRef>,
    #[serde(default)]
    pub source_groups: Vec<SourceGroup>,
    pub explorer_source: Option<SourceRef>,
    pub file_kind_filter: Option<String>,
    pub file_allocation_filter: Option<String>,
    pub file_derived_filter: Option<bool>,
    pub mime_family_filter: Option<String>,
    pub mime_type_input: String,
    pub applied_mime_type: String,
    pub artifact_type_input: String,
    pub applied_artifact_type: String,
    pub file_sort_by: String,
    pub file_desc: bool,
    pub artifact_sort_by: String,
    pub artifact_desc: bool,
    pub selected_file: Option<Selection>,
    pub selected_artifact: Option<Selection>,
}

/// Additive settings: a pre-migration v2 preference file still opens with defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct WorkspaceOptions {
    pub file_tag: Option<String>,
    pub artifact_rows: u64,
    pub high_entropy: bool,
    pub sidebar_width: u16,
    pub inspector_height: u16,
}

impl Default for WorkspaceOptions {
    fn default() -> Self {
        Self {
            file_tag: None,
            artifact_rows: 100,
            high_entropy: false,
            sidebar_width: 270,
            inspector_height: 310,
        }
    }
}

impl WorkspaceOptions {
    pub const TAGS: [&'static str; 3] = ["Notable", "Sensitive", "Browser data"];
    pub const ROW_COUNTS: [u64; 4] = [50, 100, 250, 500];
    pub const ENCRYPTION: &'static str = "analysis.encryption_suspected";

    fn valid(&self, artifact_type: &str) -> bool {
        valid_option(&self.file_tag, &Self::TAGS)
            && Self::ROW_COUNTS.contains(&self.artifact_rows)
            && (!self.high_entropy || artifact_type == Self::ENCRYPTION)
            && (175..=440).contains(&self.sidebar_width)
            && (100..=550).contains(&self.inspector_height)
    }
}

impl Preferences {
    pub(crate) fn new(case_id: String) -> Self {
        Self {
            options: WorkspaceOptions::default(),
            version: VERSION,
            case_id,
            tab: "files".into(),
            inspector_tab: "metadata".into(),
            search_text: String::new(),
            applied_search: String::new(),
            source_filter: None,
            source_groups: Vec::new(),
            explorer_source: None,
            file_kind_filter: None,
            file_allocation_filter: None,
            file_derived_filter: None,
            mime_family_filter: None,
            mime_type_input: String::new(),
            applied_mime_type: String::new(),
            artifact_type_input: String::new(),
            applied_artifact_type: String::new(),
            file_sort_by: "name".into(),
            file_desc: false,
            artifact_sort_by: "timestamp".into(),
            artifact_desc: true,
            selected_file: None,
            selected_artifact: None,
        }
    }

    fn valid(&self, case_id: &str) -> bool {
        self.version == VERSION
            && self.case_id == case_id
            && valid_id(case_id)
            && self.options.valid(&self.applied_artifact_type)
            && matches!(
                self.tab.as_str(),
                "files"
                    | "artifacts"
                    | "cypher"
                    | "query"
                    | "compare"
                    | "explorer"
                    | "summary"
                    | "accounts"
                    | "browser"
                    | "deleted"
                    | "geo"
                    | "registry"
            )
            && self.source_groups.len() <= 32
            && self.source_groups.iter().all(|g| {
                !g.id.is_empty()
                    && g.id.len() <= 64
                    && !g.name.trim().is_empty()
                    && g.name.len() <= 128
                    && g.source_ids.len() <= 64
            })
            && matches!(
                self.inspector_tab.as_str(),
                "metadata" | "text" | "hex" | "strings" | "artifacts" | "preview" | "application"
            )
            && [
                &self.search_text,
                &self.applied_search,
                &self.mime_type_input,
                &self.applied_mime_type,
                &self.artifact_type_input,
                &self.applied_artifact_type,
            ]
            .iter()
            .all(|text| valid_text(text))
            && valid_option(&self.file_kind_filter, &["file", "directory"])
            && valid_option(
                &self.file_allocation_filter,
                &["allocated", "deleted", "derived"],
            )
            && self.mime_family_filter.as_deref().is_none_or(|filter| {
                matches!(
                    filter,
                    "application" | "image" | "audio" | "video" | "text" | "font" | "model"
                ) || martyrdom_api::native::FileTypeGroup::valid_filter(filter)
            })
            && matches!(
                self.file_sort_by.as_str(),
                "name" | "path" | "mimeType" | "size" | "modifiedAt" | "recent"
            )
            && matches!(
                self.artifact_sort_by.as_str(),
                "type" | "title" | "source" | "timestamp"
            )
            && self.source_filter.as_ref().is_none_or(valid_source)
            && self.explorer_source.as_ref().is_none_or(valid_source)
            && self.selected_file.as_ref().is_none_or(valid_selection)
            && self.selected_artifact.as_ref().is_none_or(valid_selection)
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
fn valid_text(value: &str) -> bool {
    value.len() <= MAX_QUERY && !value.chars().any(char::is_control)
}
fn valid_option(value: &Option<String>, allowed: &[&str]) -> bool {
    value
        .as_ref()
        .is_none_or(|value| allowed.contains(&value.as_str()))
}
fn valid_source(value: &SourceRef) -> bool {
    valid_id(&value.id)
        && !value.created_at.is_empty()
        && value.created_at.len() <= 64
        && !value.created_at.chars().any(char::is_control)
        && !value.updated_at.is_empty()
        && value.updated_at.len() <= 64
        && !value.updated_at.chars().any(char::is_control)
}
pub(crate) fn valid_selection(value: &Selection) -> bool {
    // Disk-image rows can have scoped identifiers such as SOURCE:tsk:42.
    !value.id.is_empty()
        && value.id.len() <= 192
        && value
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
        && valid_source(&value.source)
}

/// Invalid or long free-form input is not written at all (not truncated into
/// a misleading changed query). The live UI retains the full in-memory value.
pub(crate) fn bounded_text(value: &str) -> String {
    if valid_text(value) {
        value.to_owned()
    } else {
        String::new()
    }
}

/// Catalog identity uses creation time to reject an ID reused for a newly
/// attached source. A selection additionally needs an actual current page row;
/// source/catalog membership alone cannot authorize opening evidence.
pub(crate) fn source_is_current<'a>(
    reference: &SourceRef,
    case_id: &str,
    sources: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
) -> bool {
    sources.into_iter().any(|(row_case, id, created_at)| {
        row_case == case_id && id == reference.id && created_at == reference.created_at
    })
}

pub(crate) fn selection_is_current<'a>(
    selection: &Selection,
    case_id: &str,
    source_filter: Option<&str>,
    sources: impl IntoIterator<Item = (&'a str, &'a str, &'a str, &'a str)>,
    current_page: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
) -> bool {
    sources
        .into_iter()
        .any(|(row_case, id, created_at, updated_at)| {
            row_case == case_id
                && id == selection.source.id
                && created_at == selection.source.created_at
                && updated_at == selection.source.updated_at
        })
        && source_filter.is_none_or(|scope| scope == selection.source.id)
        && current_page.into_iter().any(|(row_case, source, id)| {
            row_case == case_id && source == selection.source.id && id == selection.id
        })
}

fn path(data_dir: &Path, case_id: &str) -> Option<PathBuf> {
    if !valid_id(case_id) {
        return None;
    }
    Some(
        data_dir
            .join("ui-preferences")
            .join(format!("case-{case_id}.json")),
    )
}

fn safe_directory(data_dir: &Path, create: bool) -> Option<PathBuf> {
    let dir = data_dir.join("ui-preferences");
    if create {
        fs::create_dir_all(&dir).ok()?;
    }
    if fs::symlink_metadata(&dir).ok()?.file_type().is_dir() {
        Some(dir)
    } else {
        None
    }
}

/// Missing, malformed, oversized and incompatible state all fall back to the
/// default UI. No partial state is applied to an active case.
pub(crate) fn load(data_dir: &Path, case_id: &str) -> Option<Preferences> {
    safe_directory(data_dir, false)?;
    let target = path(data_dir, case_id)?;
    let metadata = fs::symlink_metadata(&target).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_FILE {
        return None;
    }
    let mut content = Vec::new();
    fs::File::open(target)
        .ok()?
        .take(MAX_FILE + 1)
        .read_to_end(&mut content)
        .ok()?;
    if content.len() as u64 > MAX_FILE {
        return None;
    }
    let preferences: Preferences = serde_json::from_slice(&content).ok()?;
    preferences.valid(case_id).then_some(preferences)
}

/// Exclusive temporary file in the application-owned directory, fsync, then
/// atomic replacement of only this known preferences filename. Renaming over
/// an existing symlink does not follow its destination. Never write to a path
/// derived from an evidence file, display name, or unsanitized case identifier.
pub(crate) fn save(data_dir: &Path, preferences: &Preferences) -> std::io::Result<()> {
    if !preferences.valid(&preferences.case_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid UI preferences",
        ));
    }
    let dir = safe_directory(data_dir, true)
        .ok_or_else(|| std::io::Error::other("unsafe UI preferences directory"))?;
    let target = path(data_dir, &preferences.case_id)
        .ok_or_else(|| std::io::Error::other("invalid case identifier"))?;
    if let Ok(metadata) = fs::symlink_metadata(&target) {
        if !metadata.file_type().is_file() && !metadata.file_type().is_symlink() {
            return Err(std::io::Error::other(
                "UI preferences destination is not a file",
            ));
        }
    }
    let content = serde_json::to_vec(preferences).map_err(std::io::Error::other)?;
    if content.len() as u64 > MAX_FILE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UI preferences too large",
        ));
    }
    let mut temporary = tempfile::NamedTempFile::new_in(&dir)?;
    temporary.write_all(&content)?;
    temporary.as_file().sync_all()?;
    temporary.persist(&target).map_err(|error| error.error)?;
    // Best-effort metadata durability; content is already synced above.
    if let Ok(directory) = fs::File::open(&dir) {
        let _ = directory.sync_all();
    }
    Ok(())
}

pub(crate) fn remove(data_dir: &Path, case_id: &str) -> std::io::Result<()> {
    let Some(target) = path(data_dir, case_id) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid case identifier",
        ));
    };
    let directory = data_dir.join("ui-preferences");
    match fs::symlink_metadata(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(std::io::Error::other("unsafe UI preferences directory"));
        }
        Ok(_) => {}
    }
    match fs::remove_file(target) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_bounded_backward_compatible_and_scoped() {
        let mut state = Preferences::new("case1".into());
        let mut old = serde_json::to_value(&state).unwrap();
        old.as_object_mut().unwrap().remove("options");
        assert_eq!(serde_json::from_value::<Preferences>(old).unwrap(), state);
        for tab in ["cypher", "compare", "browser", "deleted", "geo", "registry"] {
            state.tab = tab.into();
            for tag in WorkspaceOptions::TAGS {
                state.options.file_tag = Some(tag.into());
                for rows in WorkspaceOptions::ROW_COUNTS {
                    state.options.artifact_rows = rows;
                    assert!(state.valid("case1"));
                }
            }
        }
        state.options.artifact_rows = 501;
        assert!(!state.valid("case1"));
        state.options.artifact_rows = 100;
        state.options.high_entropy = true;
        assert!(!state.valid("case1"));
        state.applied_artifact_type = WorkspaceOptions::ENCRYPTION.into();
        assert!(state.valid("case1"));
        state.options.file_tag = Some("%".into());
        assert!(!state.valid("case1"));
        state.options.file_tag = None;
        state.options.sidebar_width = u16::MAX;
        assert!(!state.valid("case1"));
    }

    #[test]
    fn file_type_preferences_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = Preferences::new("case-a".into());
        for filter in ["image", "type:Images", "type:Other"] {
            state.mime_family_filter = Some(filter.into());
            save(dir.path(), &state).unwrap();
            assert_eq!(load(dir.path(), "case-a").as_ref(), Some(&state));
        }
        state.mime_family_filter = Some("type:Unknown".into());
        assert!(save(dir.path(), &state).is_err());
    }

    #[test]
    fn restart_and_case_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = Preferences::new("case-a".into());
        state.tab = "artifacts".into();
        state.applied_search = "needle".into();
        state.source_filter = Some(SourceRef {
            id: "source-1".into(),
            created_at: "2026-01-01".into(),
            updated_at: "2026-01-01".into(),
        });
        save(dir.path(), &state).unwrap();
        assert_eq!(load(dir.path(), "case-a"), Some(state));
        assert_eq!(load(dir.path(), "case-b"), None);
        remove(dir.path(), "case-a").unwrap();
        assert_eq!(load(dir.path(), "case-a"), None);
    }

    #[test]
    fn corrupt_oversize_and_incompatible_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let file = path(dir.path(), "case-a").unwrap();
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"{corrupt").unwrap();
        assert_eq!(load(dir.path(), "case-a"), None);
        fs::write(&file, vec![b'x'; MAX_FILE as usize + 1]).unwrap();
        assert_eq!(load(dir.path(), "case-a"), None);
        let mut old = Preferences::new("case-a".into());
        old.version = 0;
        fs::write(&file, serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(load(dir.path(), "case-a"), None);
        old.version = VERSION;
        old.case_id = "case-b".into();
        fs::write(&file, serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(load(dir.path(), "case-a"), None);
        assert!(path(dir.path(), "../../evidence").is_none());
    }

    #[test]
    fn selection_needs_case_source_generation_scope_and_current_page() {
        let selection = Selection {
            id: "source-1:tsk:42".into(),
            source: SourceRef {
                id: "source-1".into(),
                created_at: "generation-1".into(),
                updated_at: "revision-1".into(),
            },
        };
        let sources = [("case-a", "source-1", "generation-1", "revision-1")];
        assert!(source_is_current(
            &selection.source,
            "case-a",
            [("case-a", "source-1", "generation-1")]
        ));
        assert!(!source_is_current(
            &selection.source,
            "case-b",
            [("case-a", "source-1", "generation-1")]
        ));
        let page = [("case-a", "source-1", "source-1:tsk:42")];
        assert!(selection_is_current(
            &selection,
            "case-a",
            Some("source-1"),
            sources,
            page
        ));
        assert!(!selection_is_current(
            &selection, "case-b", None, sources, page
        ));
        assert!(!selection_is_current(
            &selection,
            "case-a",
            Some("source-2"),
            sources,
            page
        ));
        assert!(!selection_is_current(
            &selection,
            "case-a",
            None,
            [("case-a", "source-1", "generation-2", "revision-1")],
            page
        ));
        assert!(!selection_is_current(
            &selection,
            "case-a",
            None,
            [("case-a", "source-1", "generation-1", "revision-2")],
            page
        ));
        assert!(!selection_is_current(
            &selection,
            "case-a",
            None,
            sources,
            [("case-a", "source-1", "file-2")]
        ));
        assert!(!selection_is_current(
            &selection,
            "case-a",
            None,
            sources,
            [("case-b", "source-1", "source-1:tsk:42")]
        ));
        assert!(!selection_is_current(
            &selection,
            "case-a",
            None,
            sources,
            [("case-a", "source-2", "source-1:tsk:42")]
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_does_not_clobber_unrelated_file() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let target = path(dir.path(), "case-a").unwrap();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let unrelated = dir.path().join("original-evidence");
        fs::write(&unrelated, "do not change").unwrap();
        symlink(&unrelated, &target).unwrap();
        assert_eq!(load(dir.path(), "case-a"), None);
        save(dir.path(), &Preferences::new("case-a".into())).unwrap();
        assert_eq!(fs::read_to_string(&unrelated).unwrap(), "do not change");
        assert_eq!(
            load(dir.path(), "case-a"),
            Some(Preferences::new("case-a".into()))
        );
    }

    #[test]
    fn rejects_unbounded_queries_and_has_no_raw_evidence_fields() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = Preferences::new("case-a".into());
        state.applied_search = "password".repeat(80);
        assert!(save(dir.path(), &state).is_err());
        state.applied_search = bounded_text(&state.applied_search);
        state.selected_file = Some(Selection {
            id: "file-1".into(),
            source: SourceRef {
                id: "source-1".into(),
                created_at: "now".into(),
                updated_at: "now".into(),
            },
        });
        save(dir.path(), &state).unwrap();
        let serialized = fs::read_to_string(path(dir.path(), "case-a").unwrap()).unwrap();
        for forbidden in [
            "content",
            "bytes",
            "password",
            "cursor",
            "previewHtml",
            "quickQuery",
            "sourcePath",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "unexpected persisted {forbidden}"
            );
        }
        assert_eq!(load(dir.path(), "case-a"), Some(state));
    }
}
