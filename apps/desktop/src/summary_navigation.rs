//! Strict, case-local routing of source-summary count links into native results.
//!
//! The view supplies a NavigationTarget, but an untrusted or future target
//! must not silently drop filters or route to a different evidence source.
//! Only the target shapes backed by today's native file/artifact/account queries
//! are accepted. The caller is responsible for checking the active case, clearing
//! unrelated previous search/MIME/type filters, selecting the destination tab,
//! and issuing a fresh generation-fenced query.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SummaryDestination {
    Files,
    DeletedFiles,
    DerivedFiles,
    Artifacts,
    ArtifactType(String),
    Accounts,
}

/// Zero-allocation check matching [`destination`] without cloning an artifact type.
pub fn is_routable(
    source_id: &str,
    target_source: &str,
    kind: &str,
    object_id: Option<&str>,
    filters: &[(String, String)],
) -> bool {
    if source_id.is_empty() || source_id != target_source || object_id.is_some() {
        return false;
    }
    match (kind, filters) {
        ("files" | "artifacts" | "accounts", []) => true,
        ("artifacts", [filter]) => {
            filter.0 == "artifactType"
                && !filter.1.is_empty()
                && filter.1.len() <= 256
                && filter
                    .1
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        }
        ("files", [filter]) => {
            (filter.0 == "allocation" && filter.1 == "deleted")
                || (filter.0 == "derived" && filter.1 == "true")
        }
        _ => false,
    }
}

/// Validate a source-summary navigation target without relying on its display
/// label. `source_id` must be the currently selected source in the active case.
pub fn destination(
    source_id: &str,
    target_source: &str,
    kind: &str,
    object_id: Option<&str>,
    filters: &[(String, String)],
) -> Option<SummaryDestination> {
    if source_id.is_empty() || source_id != target_source || object_id.is_some() {
        return None;
    }
    match (kind, filters) {
        ("files", []) => Some(SummaryDestination::Files),
        ("artifacts", []) => Some(SummaryDestination::Artifacts),
        ("artifacts", [filter])
            if filter.0 == "artifactType"
                && !filter.1.is_empty()
                && filter.1.len() <= 256
                && filter
                    .1
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) =>
        {
            Some(SummaryDestination::ArtifactType(filter.1.clone()))
        }
        ("accounts", []) => Some(SummaryDestination::Accounts),
        ("files", [filter]) if filter.0 == "allocation" && filter.1 == "deleted" => {
            Some(SummaryDestination::DeletedFiles)
        }
        ("files", [filter]) if filter.0 == "derived" && filter.1 == "true" => {
            Some(SummaryDestination::DerivedFiles)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_supported_source_count_links_are_routable() {
        assert_eq!(
            destination("A", "A", "files", None, &[]),
            Some(SummaryDestination::Files)
        );
        assert_eq!(
            destination("A", "A", "artifacts", None, &[]),
            Some(SummaryDestination::Artifacts)
        );
        assert_eq!(
            destination("A", "A", "accounts", None, &[]),
            Some(SummaryDestination::Accounts)
        );
        assert_eq!(
            destination(
                "A",
                "A",
                "files",
                None,
                &[("allocation".into(), "deleted".into())]
            ),
            Some(SummaryDestination::DeletedFiles)
        );
        assert_eq!(
            destination(
                "A",
                "A",
                "files",
                None,
                &[("derived".into(), "true".into())]
            ),
            Some(SummaryDestination::DerivedFiles)
        );
    }

    #[test]
    fn activity_targets_require_an_exact_type_in_the_current_source() {
        let filter = |name: &str| ("artifactType".to_owned(), name.to_owned());
        let valid = filter("os.system_info");
        assert_eq!(
            destination("A", "A", "artifacts", None, std::slice::from_ref(&valid)),
            Some(SummaryDestination::ArtifactType(valid.1.clone()))
        );
        for value in ["", "*", "os.%", "os.extra ", "a\nb", &"a".repeat(257)] {
            assert_eq!(
                destination("A", "A", "artifacts", None, &[filter(value)]),
                None
            );
        }
        for (source, kind) in [
            ("B", "artifacts"),
            ("A", "analysis-results"),
            ("A", "web-artifacts"),
        ] {
            assert_eq!(
                destination("A", source, kind, None, std::slice::from_ref(&valid)),
                None
            );
        }
        assert_eq!(
            destination("A", "A", "artifacts", None, &[valid.clone(), valid]),
            None
        );
    }

    #[test]
    fn refuses_cross_source_unknown_object_and_dropped_filters() {
        assert_eq!(destination("A", "B", "files", None, &[]), None);
        assert_eq!(destination("", "", "files", None, &[]), None);
        assert_eq!(destination("A", "A", "files", Some("file-1"), &[]), None);
        assert_eq!(
            destination(
                "A",
                "A",
                "artifacts",
                None,
                &[("allocation".into(), "deleted".into())]
            ),
            None
        );
        assert_eq!(
            destination(
                "A",
                "A",
                "files",
                None,
                &[("allocation".into(), "allocated".into())]
            ),
            None
        );
        assert_eq!(
            destination(
                "A",
                "A",
                "files",
                None,
                &[("allocation".into(), "derived".into())]
            ),
            None,
            "allocation is not the summary's derived-depth predicate"
        );
        assert_eq!(
            destination(
                "A",
                "A",
                "files",
                None,
                &[
                    ("allocation".into(), "derived".into()),
                    ("sort".into(), "size".into())
                ]
            ),
            None
        );
        assert_eq!(
            destination("A", "A", "accounts", Some("account-a"), &[]),
            None
        );
        assert_eq!(destination("A", "B", "accounts", None, &[]), None);
        assert_eq!(
            destination(
                "A",
                "A",
                "accounts",
                None,
                &[("search".into(), "alice".into())]
            ),
            None
        );
        assert_eq!(destination("A", "A", "sources", None, &[]), None);
    }

    #[test]
    fn is_routable_matches_destination() {
        let cases: &[(&str, &str, &str, Option<&str>, Vec<(String, String)>)] = &[
            ("A", "A", "files", None, vec![]),
            ("A", "A", "artifacts", None, vec![]),
            ("A", "A", "accounts", None, vec![]),
            (
                "A",
                "A",
                "artifacts",
                None,
                vec![("artifactType".into(), "os.system_info".into())],
            ),
            (
                "A",
                "A",
                "artifacts",
                None,
                vec![("artifactType".into(), "bad type".into())],
            ),
            (
                "A",
                "A",
                "files",
                None,
                vec![("allocation".into(), "deleted".into())],
            ),
            (
                "A",
                "A",
                "files",
                None,
                vec![("derived".into(), "true".into())],
            ),
            ("A", "B", "files", None, vec![]),
            ("A", "A", "files", Some("obj"), vec![]),
            ("A", "A", "sources", None, vec![]),
        ];
        for (source, target, kind, obj, filters) in cases {
            assert_eq!(
                is_routable(source, target, kind, *obj, filters),
                destination(source, target, kind, *obj, filters).is_some()
            );
        }
    }
}
