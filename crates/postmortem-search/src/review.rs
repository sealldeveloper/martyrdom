use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Result, SearchError};

pub const MAX_BULK_OPERATIONS: usize = 100;
pub const MAX_BULK_TARGETS: usize = 1_000;
pub const MAX_NOTE_BYTES: usize = 256 * 1024;
pub const MAX_REVIEW_PAGE_SIZE: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ReviewTarget {
    File { id: String },
    Artifact { id: String },
    SearchDocument { id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TagDefinition {
    pub id: String,
    pub case_id: String,
    pub name: String,
    pub color: String,
    pub description: String,
    pub revision: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReviewNote {
    pub id: String,
    pub case_id: String,
    pub target: ReviewTarget,
    pub body: String,
    pub author_id: String,
    pub revision: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Bookmark {
    pub id: String,
    pub case_id: String,
    pub target: ReviewTarget,
    pub label: String,
    pub created_by: String,
    pub revision: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ReviewStatus {
    #[default]
    Unreviewed,
    InReview,
    Reviewed,
    NeedsFollowup,
    Excluded,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Relevance {
    #[default]
    Unknown,
    Relevant,
    NotRelevant,
    Privileged,
    Duplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReviewState {
    pub case_id: String,
    pub target: ReviewTarget,
    pub status: ReviewStatus,
    pub relevance: Relevance,
    pub tag_ids: BTreeSet<String>,
    pub revision: u64,
    pub reviewed_by: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditActor {
    pub id: String,
    pub display_name: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BulkReviewMutation {
    pub mutation_id: String,
    pub case_id: String,
    pub actor: AuditActor,
    pub reason: String,
    pub requested_at: DateTime<Utc>,
    pub operations: Vec<ReviewOperation>,
}

impl BulkReviewMutation {
    pub fn validate(&self) -> Result<()> {
        if self.mutation_id.trim().is_empty() || self.case_id.trim().is_empty() {
            return Err(SearchError::InvalidInput(
                "mutation_id and case_id are required".into(),
            ));
        }
        if self.actor.id.trim().is_empty()
            || self.actor.session_id.trim().is_empty()
            || self.reason.trim().is_empty()
            || self.reason.len() > 1_024
        {
            return Err(SearchError::InvalidInput(
                "actor id, session id, and a reason of at most 1024 bytes are required".into(),
            ));
        }
        if self.operations.is_empty() || self.operations.len() > MAX_BULK_OPERATIONS {
            return Err(SearchError::InvalidInput(format!(
                "bulk mutation must contain 1..={MAX_BULK_OPERATIONS} operations"
            )));
        }
        let targets = self
            .operations
            .iter()
            .map(ReviewOperation::target_count)
            .sum::<usize>();
        if targets > MAX_BULK_TARGETS {
            return Err(SearchError::InvalidInput(format!(
                "bulk mutation exceeds {MAX_BULK_TARGETS} targets"
            )));
        }
        for operation in &self.operations {
            operation.validate(&self.case_id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ReviewOperation {
    DefineTag {
        tag: TagDefinition,
    },
    DeleteTag {
        tag_id: String,
        expected_revision: u64,
    },
    ApplyTags {
        targets: Vec<VersionedTarget>,
        tag_ids: Vec<String>,
    },
    RemoveTags {
        targets: Vec<VersionedTarget>,
        tag_ids: Vec<String>,
    },
    SetReviewState {
        targets: Vec<VersionedTarget>,
        status: ReviewStatus,
        relevance: Relevance,
    },
    AddNote {
        note: ReviewNote,
    },
    UpdateNote {
        note: ReviewNote,
        expected_revision: u64,
    },
    DeleteNote {
        note_id: String,
        expected_revision: u64,
    },
    SetBookmark {
        bookmark: Bookmark,
    },
    DeleteBookmark {
        bookmark_id: String,
        expected_revision: u64,
    },
}

impl ReviewOperation {
    fn target_count(&self) -> usize {
        match self {
            Self::ApplyTags { targets, .. }
            | Self::RemoveTags { targets, .. }
            | Self::SetReviewState { targets, .. } => targets.len(),
            Self::AddNote { .. }
            | Self::UpdateNote { .. }
            | Self::SetBookmark { .. }
            | Self::DefineTag { .. }
            | Self::DeleteTag { .. }
            | Self::DeleteNote { .. }
            | Self::DeleteBookmark { .. } => 1,
        }
    }

    fn validate(&self, case_id: &str) -> Result<()> {
        match self {
            Self::DefineTag { tag } => {
                ensure_case(case_id, &tag.case_id)?;
                if tag.name.trim().is_empty() || tag.name.chars().count() > 128 {
                    return Err(SearchError::InvalidInput(
                        "tag names must contain 1..=128 characters".into(),
                    ));
                }
                if !is_hex_color(&tag.color) {
                    return Err(SearchError::InvalidInput(
                        "tag color must use #RRGGBB syntax".into(),
                    ));
                }
            }
            Self::ApplyTags { targets, tag_ids } | Self::RemoveTags { targets, tag_ids } => {
                ensure_targets(targets)?;
                if tag_ids.is_empty() || tag_ids.len() > 100 {
                    return Err(SearchError::InvalidInput(
                        "tag operation requires 1..=100 tag ids".into(),
                    ));
                }
            }
            Self::SetReviewState { targets, .. } => ensure_targets(targets)?,
            Self::AddNote { note } | Self::UpdateNote { note, .. } => {
                ensure_case(case_id, &note.case_id)?;
                validate_target(&note.target)?;
                if note.author_id.trim().is_empty()
                    || note.body.trim().is_empty()
                    || note.body.len() > MAX_NOTE_BYTES
                {
                    return Err(SearchError::InvalidInput(format!(
                        "note author and body of 1..={MAX_NOTE_BYTES} bytes are required"
                    )));
                }
            }
            Self::SetBookmark { bookmark } => {
                ensure_case(case_id, &bookmark.case_id)?;
                validate_target(&bookmark.target)?;
                if bookmark.created_by.trim().is_empty() || bookmark.label.chars().count() > 256 {
                    return Err(SearchError::InvalidInput(
                        "bookmark creator is required and label is limited to 256 characters"
                            .into(),
                    ));
                }
            }
            Self::DeleteTag { tag_id, .. } => ensure_id("tag_id", tag_id)?,
            Self::DeleteNote { note_id, .. } => ensure_id("note_id", note_id)?,
            Self::DeleteBookmark { bookmark_id, .. } => ensure_id("bookmark_id", bookmark_id)?,
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VersionedTarget {
    pub target: ReviewTarget,
    /// Optimistic concurrency token from the control store.
    pub expected_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReviewMutationReceipt {
    pub mutation_id: String,
    pub committed_at: DateTime<Utc>,
    pub affected_targets: usize,
    pub audit_sequence_start: u64,
    pub audit_sequence_end: u64,
    pub revisions: Vec<RevisionUpdate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RevisionUpdate {
    pub target: ReviewTarget,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReviewAuditEvent {
    pub sequence: u64,
    pub mutation_id: String,
    pub case_id: String,
    pub actor: AuditActor,
    pub action: String,
    pub target: Option<ReviewTarget>,
    pub before_revision: Option<u64>,
    pub after_revision: Option<u64>,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReviewPageRequest {
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

impl ReviewPageRequest {
    pub fn bounded_limit(&self) -> usize {
        self.limit.unwrap_or(50).clamp(1, MAX_REVIEW_PAGE_SIZE)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReviewPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Authoritative review state boundary. Implementations must apply each bulk
/// mutation and its audit events in one control-store transaction, enforce
/// optimistic revisions, and deduplicate `mutation_id`.
pub trait ReviewStore: Send + Sync {
    fn apply_bulk(&self, mutation: &BulkReviewMutation) -> Result<ReviewMutationReceipt>;
    fn get_state(&self, case_id: &str, target: &ReviewTarget) -> Result<Option<ReviewState>>;
    fn list_tags(&self, case_id: &str) -> Result<Vec<TagDefinition>>;
    fn list_notes(
        &self,
        case_id: &str,
        target: &ReviewTarget,
        page: &ReviewPageRequest,
    ) -> Result<ReviewPage<ReviewNote>>;
    fn list_bookmarks(
        &self,
        case_id: &str,
        page: &ReviewPageRequest,
    ) -> Result<ReviewPage<Bookmark>>;
    fn audit_events(
        &self,
        case_id: &str,
        after_sequence: u64,
        page: &ReviewPageRequest,
    ) -> Result<Vec<ReviewAuditEvent>>;
}

fn ensure_case(expected: &str, actual: &str) -> Result<()> {
    if expected != actual {
        return Err(SearchError::InvalidInput(
            "review object belongs to a different case".into(),
        ));
    }
    Ok(())
}

fn ensure_targets(targets: &[VersionedTarget]) -> Result<()> {
    if targets.is_empty() || targets.len() > MAX_BULK_TARGETS {
        return Err(SearchError::InvalidInput(format!(
            "operation requires 1..={MAX_BULK_TARGETS} targets"
        )));
    }
    for target in targets {
        validate_target(&target.target)?;
    }
    let unique = targets
        .iter()
        .map(|target| &target.target)
        .collect::<BTreeSet<_>>();
    if unique.len() != targets.len() {
        return Err(SearchError::InvalidInput(
            "operation contains duplicate targets".into(),
        ));
    }
    Ok(())
}

fn validate_target(target: &ReviewTarget) -> Result<()> {
    let id = match target {
        ReviewTarget::File { id }
        | ReviewTarget::Artifact { id }
        | ReviewTarget::SearchDocument { id } => id,
    };
    ensure_id("review target id", id)
}

fn is_hex_color(value: &str) -> bool {
    value.len() == 7
        && value.starts_with('#')
        && value[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn ensure_id(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        Err(SearchError::InvalidInput(format!("{name} is required")))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_bulk_targets() {
        let target = VersionedTarget {
            target: ReviewTarget::File { id: "f1".into() },
            expected_revision: 1,
        };
        let mutation = BulkReviewMutation {
            mutation_id: "m1".into(),
            case_id: "c1".into(),
            actor: AuditActor {
                id: "examiner".into(),
                display_name: "Examiner".into(),
                session_id: "s1".into(),
            },
            reason: "triage".into(),
            requested_at: Utc::now(),
            operations: vec![ReviewOperation::SetReviewState {
                targets: vec![target.clone(), target],
                status: ReviewStatus::Reviewed,
                relevance: Relevance::Relevant,
            }],
        };
        assert!(matches!(
            mutation.validate(),
            Err(SearchError::InvalidInput(_))
        ));
    }

    #[test]
    fn review_pages_are_hard_bounded() {
        assert_eq!(
            ReviewPageRequest {
                cursor: None,
                limit: Some(usize::MAX),
            }
            .bounded_limit(),
            MAX_REVIEW_PAGE_SIZE
        );
    }

    #[test]
    fn review_types_round_trip_without_losing_revisions() {
        let state = ReviewState {
            case_id: "case".into(),
            target: ReviewTarget::Artifact { id: "a1".into() },
            status: ReviewStatus::NeedsFollowup,
            relevance: Relevance::Relevant,
            tag_ids: BTreeSet::from(["tag-1".into()]),
            revision: 42,
            reviewed_by: Some("examiner".into()),
            updated_at: Utc::now(),
        };
        let encoded = serde_json::to_vec(&state).unwrap();
        let decoded: ReviewState = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, state);
    }
}
