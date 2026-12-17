//! Storage-neutral identity primitives for Martyrdom's Personas workspace.
//!
//! Candidate clustering is deliberately advisory: it never creates or merges a
//! [`Person`]. Only explicit merge/split operations change confirmed people,
//! and each operation appends an immutable before/after audit event.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_PAGE_SIZE: usize = 200;
pub const MAX_QUERY_BYTES: usize = 512;
pub const MAX_FILTER_VALUES: usize = 100;
pub const MAX_CANDIDATE_SUBJECTS: usize = 10_000;
pub const MAX_SIGNALS: usize = 100_000;
pub const MAX_PERSON_MEMBERS: usize = 100_000;
pub const MAX_REASON_BYTES: usize = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Public,
    Internal,
    Unknown,
    Sensitive,
    Restricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Identifier,
    Account,
    Alias,
    Device,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntityRef {
    pub kind: EntityKind,
    pub id: String,
}

impl EntityRef {
    fn validate(&self) -> Result<(), PersonaError> {
        if self.id.is_empty() || self.id.len() > 512 {
            return Err(PersonaError::InvalidRecord(
                "entity id is empty or too long",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub artifact_id: Option<String>,
    pub object_id: Option<String>,
    pub file_id: Option<String>,
    pub data_source_id: String,
    pub data_source_name: String,
    pub evidence_path: String,
    pub source_table: Option<String>,
    pub source_record: Option<String>,
    pub source_field: Option<String>,
    pub parser: String,
    pub parser_version: Option<String>,
    pub run_id: Option<String>,
    pub observed_at_micros: Option<i64>,
}

impl Provenance {
    fn validate(&self) -> Result<(), PersonaError> {
        if self.data_source_id.is_empty()
            || self.evidence_path.is_empty()
            || self.parser.is_empty()
            || self.evidence_path.len() > 16_384
        {
            return Err(PersonaError::InvalidRecord(
                "provenance is incomplete or too long",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSubject {
    pub id: String,
    pub label: String,
    pub entity: EntityRef,
    pub existing_person_id: Option<String>,
    pub sensitivity: Sensitivity,
    pub source_ids: BTreeSet<String>,
}

impl CandidateSubject {
    fn validate(&self) -> Result<(), PersonaError> {
        self.entity.validate()?;
        if self.id.is_empty()
            || self.label.is_empty()
            || self.id.len() > 512
            || self.label.len() > 4_096
        {
            return Err(PersonaError::InvalidRecord(
                "candidate subject is incomplete or too long",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceSignal {
    pub id: String,
    pub left_subject_id: String,
    pub right_subject_id: String,
    /// Inclusive 0..=10,000 basis points.
    pub confidence_basis_points: u16,
    pub reasons: Vec<String>,
    pub provenance: Vec<Provenance>,
}

impl EvidenceSignal {
    fn validate(&self) -> Result<(), PersonaError> {
        if self.id.is_empty()
            || self.left_subject_id.is_empty()
            || self.right_subject_id.is_empty()
            || self.left_subject_id == self.right_subject_id
            || self.confidence_basis_points > 10_000
            || self.reasons.len() > 64
            || self.provenance.len() > 256
        {
            return Err(PersonaError::InvalidSignal);
        }
        for provenance in &self.provenance {
            provenance.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstraintKind {
    ConfirmedSame,
    ConfirmedDifferent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalystConstraint {
    pub left_subject_id: String,
    pub right_subject_id: String,
    pub kind: ConstraintKind,
    pub override_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityCandidate {
    pub id: String,
    pub subject_ids: Vec<String>,
    pub signal_ids: Vec<String>,
    pub matched_person_ids: Vec<String>,
    pub confidence_basis_points: u16,
    pub reasons: Vec<String>,
    pub blocked_union_count: u64,
    /// Always true: a candidate is never a confirmed person.
    pub requires_analyst_decision: bool,
}

#[derive(Debug)]
struct DisjointSet {
    parent: BTreeMap<String, String>,
    members: BTreeMap<String, BTreeSet<String>>,
}

impl DisjointSet {
    fn new(ids: impl IntoIterator<Item = String>) -> Self {
        let mut parent = BTreeMap::new();
        let mut members = BTreeMap::new();
        for id in ids {
            parent.insert(id.clone(), id.clone());
            members.insert(id.clone(), BTreeSet::from([id]));
        }
        Self { parent, members }
    }

    fn find(&mut self, id: &str) -> Result<String, PersonaError> {
        let parent = self
            .parent
            .get(id)
            .cloned()
            .ok_or(PersonaError::UnknownSubject)?;
        if parent == id {
            return Ok(parent);
        }
        let root = self.find(&parent)?;
        self.parent.insert(id.to_owned(), root.clone());
        Ok(root)
    }

    fn group_members(&self, root: &str) -> Option<&BTreeSet<String>> {
        self.members.get(root)
    }

    fn union(&mut self, left: &str, right: &str) -> Result<(), PersonaError> {
        let mut left_root = self.find(left)?;
        let mut right_root = self.find(right)?;
        if left_root == right_root {
            return Ok(());
        }
        if right_root < left_root {
            std::mem::swap(&mut left_root, &mut right_root);
        }
        let right_members = self.members.remove(&right_root).unwrap_or_default();
        let left_members = self.members.entry(left_root.clone()).or_default();
        for member in right_members {
            self.parent.insert(member.clone(), left_root.clone());
            left_members.insert(member);
        }
        self.parent.insert(right_root, left_root);
        Ok(())
    }

    fn into_groups(self) -> impl Iterator<Item = (String, BTreeSet<String>)> {
        self.members.into_iter()
    }
}

fn ordered_pair<'a>(left: &'a str, right: &'a str) -> (&'a str, &'a str) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

/// Produces deterministic advisory candidates without mutating confirmed people.
pub fn cluster_candidates(
    subjects: &[CandidateSubject],
    signals: &[EvidenceSignal],
    constraints: &[AnalystConstraint],
    minimum_confidence_basis_points: u16,
) -> Result<Vec<IdentityCandidate>, PersonaError> {
    if subjects.len() > MAX_CANDIDATE_SUBJECTS
        || signals.len() > MAX_SIGNALS
        || minimum_confidence_basis_points > 10_000
    {
        return Err(PersonaError::LimitExceeded);
    }
    let mut by_id = BTreeMap::new();
    for subject in subjects {
        subject.validate()?;
        if by_id.insert(subject.id.clone(), subject).is_some() {
            return Err(PersonaError::DuplicateSubject);
        }
    }
    let mut signal_ids = BTreeSet::new();
    for signal in signals {
        signal.validate()?;
        if !signal_ids.insert(signal.id.clone()) {
            return Err(PersonaError::DuplicateSignal);
        }
        if !by_id.contains_key(&signal.left_subject_id)
            || !by_id.contains_key(&signal.right_subject_id)
        {
            return Err(PersonaError::UnknownSubject);
        }
    }
    let mut blocked: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut forced = Vec::new();
    for constraint in constraints {
        if !by_id.contains_key(&constraint.left_subject_id)
            || !by_id.contains_key(&constraint.right_subject_id)
            || constraint.left_subject_id == constraint.right_subject_id
            || constraint.override_id.is_empty()
        {
            return Err(PersonaError::InvalidConstraint);
        }
        match constraint.kind {
            ConstraintKind::ConfirmedDifferent => {
                blocked.insert(ordered_pair(
                    &constraint.left_subject_id,
                    &constraint.right_subject_id,
                ));
            }
            ConstraintKind::ConfirmedSame => forced.push(constraint),
        }
    }
    forced.sort_by_key(|item| ordered_pair(&item.left_subject_id, &item.right_subject_id));
    let mut set = DisjointSet::new(by_id.keys().cloned());
    let groups_conflict =
        |set: &mut DisjointSet, left: &str, right: &str| -> Result<bool, PersonaError> {
            if blocked.is_empty() {
                return Ok(false);
            }
            let left_root = set.find(left)?;
            let right_root = set.find(right)?;
            let Some(left_group) = set.group_members(&left_root) else {
                return Ok(false);
            };
            let Some(right_group) = set.group_members(&right_root) else {
                return Ok(false);
            };
            Ok(left_group.iter().any(|a| {
                right_group
                    .iter()
                    .any(|b| blocked.contains(&ordered_pair(a.as_str(), b.as_str())))
            }))
        };
    for constraint in forced {
        if !groups_conflict(
            &mut set,
            &constraint.left_subject_id,
            &constraint.right_subject_id,
        )? {
            set.union(&constraint.left_subject_id, &constraint.right_subject_id)?;
        }
    }
    let mut ordered_signals: Vec<&EvidenceSignal> = signals
        .iter()
        .filter(|signal| signal.confidence_basis_points >= minimum_confidence_basis_points)
        .collect();
    ordered_signals.sort_by(|left, right| {
        right
            .confidence_basis_points
            .cmp(&left.confidence_basis_points)
            .then_with(|| left.id.cmp(&right.id))
    });
    let mut blocked_unions: Vec<(&str, &str)> = Vec::new();
    for signal in ordered_signals {
        if set.find(&signal.left_subject_id)? == set.find(&signal.right_subject_id)? {
            continue;
        }
        if groups_conflict(&mut set, &signal.left_subject_id, &signal.right_subject_id)? {
            blocked_unions.push((
                signal.left_subject_id.as_str(),
                signal.right_subject_id.as_str(),
            ));
            continue;
        }
        set.union(&signal.left_subject_id, &signal.right_subject_id)?;
    }

    let mut signals_by_root: BTreeMap<String, Vec<&EvidenceSignal>> = BTreeMap::new();
    for signal in signals {
        let left_root = set.find(&signal.left_subject_id)?;
        let right_root = set.find(&signal.right_subject_id)?;
        if left_root == right_root {
            signals_by_root.entry(left_root).or_default().push(signal);
        }
    }
    let mut blocked_counts_by_root: BTreeMap<String, u64> = BTreeMap::new();
    for &(left, right) in &blocked_unions {
        let left_root = set.find(left)?;
        let right_root = set.find(right)?;
        *blocked_counts_by_root.entry(left_root.clone()).or_insert(0) += 1;
        if right_root != left_root {
            *blocked_counts_by_root.entry(right_root).or_insert(0) += 1;
        }
    }

    let mut output = Vec::new();
    for (root, group) in set.into_groups().filter(|(_, group)| group.len() > 1) {
        let mut relevant = signals_by_root.remove(&root).unwrap_or_default();
        relevant.sort_by(|left, right| left.id.cmp(&right.id));
        let confidence = if relevant.is_empty() {
            10_000
        } else {
            relevant
                .iter()
                .map(|signal| u64::from(signal.confidence_basis_points))
                .sum::<u64>()
                / relevant.len() as u64
        };
        let matched_person_ids = group
            .iter()
            .filter_map(|id| {
                by_id
                    .get(id)
                    .and_then(|subject| subject.existing_person_id.clone())
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let reasons = relevant
            .iter()
            .flat_map(|signal| signal.reasons.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let blocked_union_count = blocked_counts_by_root.get(&root).copied().unwrap_or(0);
        let subject_ids: Vec<String> = group.into_iter().collect();
        let signal_ids: Vec<String> = relevant.iter().map(|signal| signal.id.clone()).collect();
        let mut hasher = blake3::Hasher::new();
        for value in subject_ids.iter().chain(signal_ids.iter()) {
            hasher.update(value.as_bytes());
            hasher.update(&[0]);
        }
        output.push(IdentityCandidate {
            id: format!("candidate-{}", &hasher.finalize().to_hex()[..16]),
            subject_ids,
            signal_ids,
            matched_person_ids,
            confidence_basis_points: confidence.min(10_000) as u16,
            reasons,
            blocked_union_count,
            requires_analyst_decision: true,
        });
    }
    output.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(output)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonStatus {
    Active,
    Merged,
    Split,
    Archived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub id: String,
    pub canonical_label: String,
    pub aliases: BTreeSet<String>,
    pub members: BTreeSet<EntityRef>,
    pub source_ids: BTreeSet<String>,
    pub sensitivity: Sensitivity,
    pub revision: u64,
    pub status: PersonStatus,
    pub successor_ids: BTreeSet<String>,
}

impl Person {
    pub fn validate(&self) -> Result<(), PersonaError> {
        if self.id.is_empty()
            || self.canonical_label.is_empty()
            || self.id.len() > 512
            || self.canonical_label.len() > 4_096
            || self.members.len() > MAX_PERSON_MEMBERS
        {
            return Err(PersonaError::InvalidRecord(
                "person is incomplete or exceeds bounds",
            ));
        }
        for member in &self.members {
            member.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSnapshot {
    pub person_id: String,
    pub label: String,
    pub revision: u64,
    pub members: BTreeSet<EntityRef>,
}

impl From<&Person> for AuditSnapshot {
    fn from(value: &Person) -> Self {
        Self {
            person_id: value.id.clone(),
            label: value.canonical_label.clone(),
            revision: value.revision,
            members: value.members.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    PeopleMerged,
    PersonSplit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub transaction_id: String,
    pub kind: AuditKind,
    pub actor_id: String,
    pub actor_display: String,
    pub reason: String,
    pub occurred_at_micros: i64,
    pub watermark_before: u64,
    pub watermark_after: u64,
    pub before: Vec<AuditSnapshot>,
    pub after: Vec<AuditSnapshot>,
    /// Audit rows are append-only by contract.
    pub immutable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitGroup {
    pub id: String,
    pub canonical_label: String,
    pub members: BTreeSet<EntityRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PersonFilter {
    pub query: String,
    pub source_ids: BTreeSet<String>,
    pub sensitivities: BTreeSet<Sensitivity>,
    pub active_only: bool,
}

impl PersonFilter {
    fn validate(&self) -> Result<(), PersonaError> {
        if self.query.len() > MAX_QUERY_BYTES
            || self.source_ids.len() > MAX_FILTER_VALUES
            || self.sensitivities.len() > MAX_FILTER_VALUES
        {
            return Err(PersonaError::InvalidQuery);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonSort {
    Label,
    RecentlyChanged,
    EvidenceDescending,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonPageRequest {
    pub filter: PersonFilter,
    pub sort: PersonSort,
    pub cursor: Option<String>,
    pub expected_watermark: u64,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonPage {
    pub items: Vec<Person>,
    pub next_cursor: Option<String>,
    pub total: u64,
    pub watermark: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CursorEnvelope {
    watermark: u64,
    fingerprint: String,
    offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPageRequest {
    pub cursor: Option<String>,
    pub expected_watermark: u64,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    pub items: Vec<AuditEvent>,
    pub next_cursor: Option<String>,
    pub total: u64,
    pub watermark: u64,
}

#[derive(Debug, Default)]
pub struct PersonaIndex {
    watermark: u64,
    people: BTreeMap<String, Person>,
    audit: Vec<AuditEvent>,
}

impl PersonaIndex {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn watermark(&self) -> u64 {
        self.watermark
    }
    pub fn audit(&self) -> &[AuditEvent] {
        &self.audit
    }
    pub fn get(&self, id: &str) -> Option<&Person> {
        self.people.get(id)
    }

    pub fn upsert_people(
        &mut self,
        people: impl IntoIterator<Item = Person>,
    ) -> Result<u64, PersonaError> {
        let staged: Vec<Person> = people
            .into_iter()
            .map(|person| {
                person.validate()?;
                Ok(person)
            })
            .collect::<Result<_, PersonaError>>()?;
        let mut changed = false;
        for person in staged {
            if self.people.get(&person.id) != Some(&person) {
                self.people.insert(person.id.clone(), person);
                changed = true;
            }
        }
        if changed {
            self.watermark = self.watermark.saturating_add(1);
        }
        Ok(self.watermark)
    }

    pub fn list_people(&self, request: PersonPageRequest) -> Result<PersonPage, PersonaError> {
        request.filter.validate()?;
        self.check_watermark(request.expected_watermark)?;
        let limit = request.limit.clamp(1, MAX_PAGE_SIZE);
        let fingerprint = query_fingerprint(&request.filter, request.sort)?;
        let offset = if let Some(cursor) = request.cursor.as_deref() {
            let envelope = decode_cursor(cursor)?;
            if envelope.watermark != self.watermark {
                return Err(PersonaError::SnapshotMismatch {
                    expected: envelope.watermark,
                    actual: self.watermark,
                });
            }
            if envelope.fingerprint != fingerprint {
                return Err(PersonaError::CursorQueryMismatch);
            }
            envelope.offset
        } else {
            0
        };
        let query = request.filter.query.trim().to_lowercase();
        let mut people: Vec<&Person> = self
            .people
            .values()
            .filter(|person| matches_filter(person, &request.filter, &query))
            .collect();
        sort_people(&mut people, request.sort);
        let total = people.len();
        let items = people
            .iter()
            .skip(offset)
            .take(limit)
            .map(|person| (*person).clone())
            .collect();
        let next_offset = offset.saturating_add(limit);
        let next_cursor = (next_offset < total)
            .then(|| {
                encode_cursor(&CursorEnvelope {
                    watermark: self.watermark,
                    fingerprint,
                    offset: next_offset,
                })
            })
            .transpose()?;
        Ok(PersonPage {
            items,
            next_cursor,
            total: total as u64,
            watermark: self.watermark,
        })
    }

    /// Lists immutable audit events newest-first using a watermark-bound cursor.
    pub fn list_audit(&self, request: AuditPageRequest) -> Result<AuditPage, PersonaError> {
        self.check_watermark(request.expected_watermark)?;
        let limit = request.limit.clamp(1, MAX_PAGE_SIZE);
        let fingerprint = "identity-audit-desc-v1".to_owned();
        let offset = if let Some(cursor) = request.cursor.as_deref() {
            let envelope = decode_cursor(cursor)?;
            if envelope.watermark != self.watermark {
                return Err(PersonaError::SnapshotMismatch {
                    expected: envelope.watermark,
                    actual: self.watermark,
                });
            }
            if envelope.fingerprint != fingerprint {
                return Err(PersonaError::CursorQueryMismatch);
            }
            envelope.offset
        } else {
            0
        };
        let total = self.audit.len();
        let items = self
            .audit
            .iter()
            .rev()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect();
        let next_offset = offset.saturating_add(limit);
        let next_cursor = (next_offset < total)
            .then(|| {
                encode_cursor(&CursorEnvelope {
                    watermark: self.watermark,
                    fingerprint,
                    offset: next_offset,
                })
            })
            .transpose()?;
        Ok(AuditPage {
            items,
            next_cursor,
            total: total as u64,
            watermark: self.watermark,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn merge_people(
        &mut self,
        person_ids: &[String],
        new_person_id: String,
        canonical_label: String,
        actor_id: String,
        actor_display: String,
        reason: String,
        occurred_at_micros: i64,
        expected_watermark: u64,
    ) -> Result<&AuditEvent, PersonaError> {
        self.check_watermark(expected_watermark)?;
        validate_change_metadata(&actor_id, &actor_display, &reason)?;
        if person_ids.len() < 2
            || self.people.contains_key(&new_person_id)
            || new_person_id.is_empty()
            || canonical_label.is_empty()
        {
            return Err(PersonaError::InvalidMerge);
        }
        let ids: BTreeSet<String> = person_ids.iter().cloned().collect();
        if ids.len() != person_ids.len() {
            return Err(PersonaError::InvalidMerge);
        }
        let before_people: Vec<Person> = ids
            .iter()
            .map(|id| {
                self.people
                    .get(id)
                    .cloned()
                    .ok_or(PersonaError::UnknownPerson)
            })
            .collect::<Result<_, _>>()?;
        if before_people
            .iter()
            .any(|person| person.status != PersonStatus::Active)
        {
            return Err(PersonaError::InvalidMerge);
        }
        let mut merged = Person {
            id: new_person_id.clone(),
            canonical_label,
            aliases: BTreeSet::new(),
            members: BTreeSet::new(),
            source_ids: BTreeSet::new(),
            sensitivity: Sensitivity::Public,
            revision: 1,
            status: PersonStatus::Active,
            successor_ids: BTreeSet::new(),
        };
        for person in &before_people {
            merged.aliases.extend(person.aliases.clone());
            merged.aliases.insert(person.canonical_label.clone());
            merged.members.extend(person.members.clone());
            merged.source_ids.extend(person.source_ids.clone());
            merged.sensitivity = merged.sensitivity.max(person.sensitivity);
        }
        merged.validate()?;
        let watermark_before = self.watermark;
        for id in &ids {
            let person = self.people.get_mut(id).ok_or(PersonaError::UnknownPerson)?;
            person.status = PersonStatus::Merged;
            person.revision = person.revision.saturating_add(1);
            person.successor_ids.insert(new_person_id.clone());
        }
        self.people.insert(new_person_id, merged.clone());
        self.watermark = self.watermark.saturating_add(1);
        let event = make_audit_event(
            AuditKind::PeopleMerged,
            actor_id,
            actor_display,
            reason,
            occurred_at_micros,
            watermark_before,
            self.watermark,
            before_people.iter().map(AuditSnapshot::from).collect(),
            vec![AuditSnapshot::from(&merged)],
        );
        self.audit.push(event);
        Ok(self.audit.last().expect("event was just appended"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn split_person(
        &mut self,
        person_id: &str,
        groups: Vec<SplitGroup>,
        actor_id: String,
        actor_display: String,
        reason: String,
        occurred_at_micros: i64,
        expected_watermark: u64,
    ) -> Result<&AuditEvent, PersonaError> {
        self.check_watermark(expected_watermark)?;
        validate_change_metadata(&actor_id, &actor_display, &reason)?;
        let original = self
            .people
            .get(person_id)
            .cloned()
            .ok_or(PersonaError::UnknownPerson)?;
        if original.status != PersonStatus::Active || groups.len() < 2 {
            return Err(PersonaError::InvalidSplit);
        }
        let mut seen_ids = BTreeSet::new();
        let mut combined = BTreeSet::new();
        for group in &groups {
            if group.id.is_empty()
                || group.canonical_label.is_empty()
                || group.members.is_empty()
                || !seen_ids.insert(group.id.clone())
                || self.people.contains_key(&group.id)
            {
                return Err(PersonaError::InvalidSplit);
            }
            for member in &group.members {
                if !combined.insert(member.clone()) {
                    return Err(PersonaError::InvalidSplit);
                }
            }
        }
        if combined != original.members {
            return Err(PersonaError::InvalidSplit);
        }
        let after_people: Vec<Person> = groups
            .into_iter()
            .map(|group| Person {
                id: group.id,
                canonical_label: group.canonical_label,
                aliases: BTreeSet::new(),
                members: group.members,
                source_ids: original.source_ids.clone(),
                sensitivity: original.sensitivity,
                revision: 1,
                status: PersonStatus::Active,
                successor_ids: BTreeSet::new(),
            })
            .collect();
        for person in &after_people {
            person.validate()?;
        }
        let watermark_before = self.watermark;
        {
            let source = self
                .people
                .get_mut(person_id)
                .ok_or(PersonaError::UnknownPerson)?;
            source.status = PersonStatus::Split;
            source.revision = source.revision.saturating_add(1);
            source.successor_ids = after_people
                .iter()
                .map(|person| person.id.clone())
                .collect();
        }
        for person in &after_people {
            self.people.insert(person.id.clone(), person.clone());
        }
        self.watermark = self.watermark.saturating_add(1);
        let event = make_audit_event(
            AuditKind::PersonSplit,
            actor_id,
            actor_display,
            reason,
            occurred_at_micros,
            watermark_before,
            self.watermark,
            vec![AuditSnapshot::from(&original)],
            after_people.iter().map(AuditSnapshot::from).collect(),
        );
        self.audit.push(event);
        Ok(self.audit.last().expect("event was just appended"))
    }

    fn check_watermark(&self, expected: u64) -> Result<(), PersonaError> {
        if expected != self.watermark {
            Err(PersonaError::SnapshotMismatch {
                expected,
                actual: self.watermark,
            })
        } else {
            Ok(())
        }
    }
}

fn validate_change_metadata(
    actor_id: &str,
    actor_display: &str,
    reason: &str,
) -> Result<(), PersonaError> {
    if actor_id.trim().is_empty()
        || actor_display.trim().is_empty()
        || reason.trim().is_empty()
        || reason.len() > MAX_REASON_BYTES
    {
        Err(PersonaError::InvalidAuditMetadata)
    } else {
        Ok(())
    }
}

fn make_audit_event(
    kind: AuditKind,
    actor_id: String,
    actor_display: String,
    reason: String,
    occurred_at_micros: i64,
    watermark_before: u64,
    watermark_after: u64,
    before: Vec<AuditSnapshot>,
    after: Vec<AuditSnapshot>,
) -> AuditEvent {
    let transaction_id = format!("identity-txn-{watermark_after:016x}");
    AuditEvent {
        id: format!("audit-{watermark_after:016x}"),
        transaction_id,
        kind,
        actor_id,
        actor_display,
        reason,
        occurred_at_micros,
        watermark_before,
        watermark_after,
        before,
        after,
        immutable: true,
    }
}

fn matches_filter(person: &Person, filter: &PersonFilter, query: &str) -> bool {
    if filter.active_only && person.status != PersonStatus::Active {
        return false;
    }
    if !filter.source_ids.is_empty() && person.source_ids.is_disjoint(&filter.source_ids) {
        return false;
    }
    if !filter.sensitivities.is_empty() && !filter.sensitivities.contains(&person.sensitivity) {
        return false;
    }
    query.is_empty()
        || person.canonical_label.to_lowercase().contains(query)
        || person
            .aliases
            .iter()
            .any(|alias| alias.to_lowercase().contains(query))
        || person
            .members
            .iter()
            .any(|member| member.id.to_lowercase().contains(query))
}

fn sort_people<'a>(people: &mut [&'a Person], sort: PersonSort) {
    match sort {
        PersonSort::Label => {
            people.sort_by_cached_key(|person| {
                (person.canonical_label.to_lowercase(), person.id.as_str())
            });
        }
        PersonSort::RecentlyChanged => {
            people.sort_by(|left, right| {
                right
                    .revision
                    .cmp(&left.revision)
                    .then_with(|| left.id.cmp(&right.id))
            });
        }
        PersonSort::EvidenceDescending => {
            people.sort_by(|left, right| {
                right
                    .members
                    .len()
                    .cmp(&left.members.len())
                    .then_with(|| left.id.cmp(&right.id))
            });
        }
    }
}

fn query_fingerprint(filter: &PersonFilter, sort: PersonSort) -> Result<String, PersonaError> {
    let bytes = serde_json::to_vec(&(filter, format!("{sort:?}")))
        .map_err(|_| PersonaError::InvalidQuery)?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

fn encode_cursor(cursor: &CursorEnvelope) -> Result<String, PersonaError> {
    Ok(
        URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(cursor).map_err(|_| PersonaError::InvalidCursor)?),
    )
}

fn decode_cursor(cursor: &str) -> Result<CursorEnvelope, PersonaError> {
    if cursor.len() > 2_048 {
        return Err(PersonaError::InvalidCursor);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| PersonaError::InvalidCursor)?;
    serde_json::from_slice(&bytes).map_err(|_| PersonaError::InvalidCursor)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PersonaError {
    #[error("invalid identity record: {0}")]
    InvalidRecord(&'static str),
    #[error("identity signal is invalid")]
    InvalidSignal,
    #[error("identity constraint is invalid")]
    InvalidConstraint,
    #[error("candidate input exceeds a hard resource limit")]
    LimitExceeded,
    #[error("candidate subject id is duplicated")]
    DuplicateSubject,
    #[error("identity signal id is duplicated")]
    DuplicateSignal,
    #[error("identity subject does not exist")]
    UnknownSubject,
    #[error("person does not exist")]
    UnknownPerson,
    #[error("personas query is invalid")]
    InvalidQuery,
    #[error("personas cursor is invalid")]
    InvalidCursor,
    #[error("cursor belongs to a different personas query")]
    CursorQueryMismatch,
    #[error("personas snapshot changed; expected {expected}, current {actual}")]
    SnapshotMismatch { expected: u64, actual: u64 },
    #[error("merge request is invalid")]
    InvalidMerge,
    #[error("split request is invalid or does not exactly partition membership")]
    InvalidSplit,
    #[error("audit actor and reason are required and bounded")]
    InvalidAuditMetadata,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entity(kind: EntityKind, id: &str) -> EntityRef {
        EntityRef {
            kind,
            id: id.into(),
        }
    }
    fn subject(id: &str, person: Option<&str>) -> CandidateSubject {
        CandidateSubject {
            id: id.into(),
            label: format!("Subject {id}"),
            entity: entity(EntityKind::Account, &format!("account-{id}")),
            existing_person_id: person.map(str::to_owned),
            sensitivity: Sensitivity::Internal,
            source_ids: BTreeSet::from(["source-a".into()]),
        }
    }
    fn signal(id: &str, left: &str, right: &str, confidence: u16) -> EvidenceSignal {
        EvidenceSignal {
            id: id.into(),
            left_subject_id: left.into(),
            right_subject_id: right.into(),
            confidence_basis_points: confidence,
            reasons: vec![format!("reason-{id}")],
            provenance: vec![],
        }
    }
    fn person(id: &str, members: &[&str]) -> Person {
        Person {
            id: id.into(),
            canonical_label: format!("Person {id}"),
            aliases: BTreeSet::from([format!("Alias {id}")]),
            members: members
                .iter()
                .map(|value| entity(EntityKind::Account, value))
                .collect(),
            source_ids: BTreeSet::from(["source-a".into()]),
            sensitivity: Sensitivity::Internal,
            revision: 1,
            status: PersonStatus::Active,
            successor_ids: BTreeSet::new(),
        }
    }

    #[test]
    fn candidates_are_deterministic_and_advisory() {
        let subjects = vec![
            subject("a", Some("person-a")),
            subject("b", None),
            subject("c", Some("person-c")),
        ];
        let signals = vec![signal("bc", "b", "c", 9_200), signal("ab", "a", "b", 9_600)];
        let first = cluster_candidates(&subjects, &signals, &[], 5_500).unwrap();
        let mut reversed_subjects = subjects.clone();
        reversed_subjects.reverse();
        let mut reversed_signals = signals.clone();
        reversed_signals.reverse();
        let second = cluster_candidates(&reversed_subjects, &reversed_signals, &[], 5_500).unwrap();
        assert_eq!(first, second);
        assert_eq!(first[0].subject_ids, vec!["a", "b", "c"]);
        assert_eq!(first[0].matched_person_ids, vec!["person-a", "person-c"]);
        assert!(first[0].requires_analyst_decision);
    }

    #[test]
    fn duplicate_signal_ids_fail_closed() {
        let subjects = vec![subject("a", None), subject("b", None)];
        let signals = vec![
            signal("duplicate", "a", "b", 9_000),
            signal("duplicate", "a", "b", 8_000),
        ];
        assert_eq!(
            cluster_candidates(&subjects, &signals, &[], 5_500),
            Err(PersonaError::DuplicateSignal)
        );
    }

    #[test]
    fn confirmed_different_blocks_transitive_union() {
        let subjects = vec![subject("a", None), subject("b", None), subject("c", None)];
        let signals = vec![signal("ab", "a", "b", 9_900), signal("bc", "b", "c", 9_800)];
        let constraints = vec![AnalystConstraint {
            left_subject_id: "a".into(),
            right_subject_id: "c".into(),
            kind: ConstraintKind::ConfirmedDifferent,
            override_id: "override-1".into(),
        }];
        let candidates = cluster_candidates(&subjects, &signals, &constraints, 5_500).unwrap();
        assert_eq!(candidates[0].subject_ids, vec!["a", "b"]);
        assert_eq!(candidates[0].blocked_union_count, 1);
    }

    #[test]
    fn weak_signals_do_not_cluster_but_confirmed_same_does() {
        let subjects = vec![subject("a", None), subject("b", None)];
        assert!(
            cluster_candidates(&subjects, &[signal("weak", "a", "b", 2_000)], &[], 5_500)
                .unwrap()
                .is_empty()
        );
        let constraints = vec![AnalystConstraint {
            left_subject_id: "a".into(),
            right_subject_id: "b".into(),
            kind: ConstraintKind::ConfirmedSame,
            override_id: "override-2".into(),
        }];
        assert_eq!(
            cluster_candidates(&subjects, &[], &constraints, 5_500).unwrap()[0]
                .subject_ids
                .len(),
            2
        );
    }

    #[test]
    fn pages_are_watermark_and_query_bound() {
        let mut index = PersonaIndex::new();
        index
            .upsert_people(
                (0..12)
                    .map(|value| person(&format!("p-{value:02}"), &[&format!("account-{value}")])),
            )
            .unwrap();
        let request = PersonPageRequest {
            filter: PersonFilter::default(),
            sort: PersonSort::Label,
            cursor: None,
            expected_watermark: 1,
            limit: 5,
        };
        let first = index.list_people(request.clone()).unwrap();
        assert_eq!(first.items.len(), 5);
        let second = index
            .list_people(PersonPageRequest {
                cursor: first.next_cursor,
                ..request.clone()
            })
            .unwrap();
        assert_eq!(second.items.len(), 5);
        let cursor = index.list_people(request.clone()).unwrap().next_cursor;
        assert_eq!(
            index.list_people(PersonPageRequest {
                filter: PersonFilter {
                    query: "other".into(),
                    ..PersonFilter::default()
                },
                cursor,
                ..request
            }),
            Err(PersonaError::CursorQueryMismatch)
        );
    }

    #[test]
    fn merge_is_explicit_and_appends_before_after_audit() {
        let mut index = PersonaIndex::new();
        index
            .upsert_people([person("p-a", &["a"]), person("p-b", &["b"])])
            .unwrap();
        let event = index
            .merge_people(
                &["p-a".into(), "p-b".into()],
                "p-merged".into(),
                "Merged person".into(),
                "examiner-1".into(),
                "Examiner A".into(),
                "Controlled account evidence".into(),
                42,
                1,
            )
            .unwrap()
            .clone();
        assert_eq!(event.kind, AuditKind::PeopleMerged);
        assert_eq!(event.before.len(), 2);
        assert_eq!(event.after.len(), 1);
        assert!(event.immutable);
        assert_eq!(index.get("p-a").unwrap().status, PersonStatus::Merged);
        assert_eq!(index.get("p-merged").unwrap().members.len(), 2);
    }

    #[test]
    fn split_requires_an_exact_non_overlapping_partition() {
        let mut index = PersonaIndex::new();
        index
            .upsert_people([person("p-a", &["a", "b", "c"])])
            .unwrap();
        let invalid = index.split_person(
            "p-a",
            vec![
                SplitGroup {
                    id: "p-1".into(),
                    canonical_label: "One".into(),
                    members: BTreeSet::from([entity(EntityKind::Account, "a")]),
                },
                SplitGroup {
                    id: "p-2".into(),
                    canonical_label: "Two".into(),
                    members: BTreeSet::from([entity(EntityKind::Account, "b")]),
                },
            ],
            "examiner-1".into(),
            "Examiner A".into(),
            "Separate people".into(),
            42,
            1,
        );
        assert_eq!(invalid, Err(PersonaError::InvalidSplit));
        let event = index
            .split_person(
                "p-a",
                vec![
                    SplitGroup {
                        id: "p-1".into(),
                        canonical_label: "One".into(),
                        members: BTreeSet::from([entity(EntityKind::Account, "a")]),
                    },
                    SplitGroup {
                        id: "p-2".into(),
                        canonical_label: "Two".into(),
                        members: BTreeSet::from([
                            entity(EntityKind::Account, "b"),
                            entity(EntityKind::Account, "c"),
                        ]),
                    },
                ],
                "examiner-1".into(),
                "Examiner A".into(),
                "Separate people".into(),
                42,
                1,
            )
            .unwrap();
        assert_eq!(event.kind, AuditKind::PersonSplit);
        assert_eq!(event.after.len(), 2);
        assert_eq!(index.get("p-a").unwrap().status, PersonStatus::Split);
    }

    #[test]
    fn audit_pages_are_newest_first_and_watermark_bound() {
        let mut index = PersonaIndex::new();
        index
            .upsert_people([
                person("p-a", &["a"]),
                person("p-b", &["b"]),
                person("p-c", &["c"]),
                person("p-d", &["d"]),
            ])
            .unwrap();
        index
            .merge_people(
                &["p-a".into(), "p-b".into()],
                "p-ab".into(),
                "Merged AB".into(),
                "actor".into(),
                "Actor".into(),
                "First reviewed merge".into(),
                1,
                1,
            )
            .unwrap();
        index
            .merge_people(
                &["p-c".into(), "p-d".into()],
                "p-cd".into(),
                "Merged CD".into(),
                "actor".into(),
                "Actor".into(),
                "Second reviewed merge".into(),
                2,
                2,
            )
            .unwrap();
        let first = index
            .list_audit(AuditPageRequest {
                cursor: None,
                expected_watermark: 3,
                limit: 1,
            })
            .unwrap();
        assert_eq!(first.items[0].reason, "Second reviewed merge");
        let second = index
            .list_audit(AuditPageRequest {
                cursor: first.next_cursor,
                expected_watermark: 3,
                limit: 1,
            })
            .unwrap();
        assert_eq!(second.items[0].reason, "First reviewed merge");
        assert_eq!(second.total, 2);
        assert_eq!(
            index.list_audit(AuditPageRequest {
                cursor: None,
                expected_watermark: 2,
                limit: 1
            }),
            Err(PersonaError::SnapshotMismatch {
                expected: 2,
                actual: 3
            })
        );
    }

    #[test]
    fn stale_expected_watermarks_fail_closed() {
        let mut index = PersonaIndex::new();
        index
            .upsert_people([person("p-a", &["a"]), person("p-b", &["b"])])
            .unwrap();
        assert_eq!(
            index.merge_people(
                &["p-a".into(), "p-b".into()],
                "p-c".into(),
                "Merged".into(),
                "actor".into(),
                "Actor".into(),
                "Reason".into(),
                1,
                0
            ),
            Err(PersonaError::SnapshotMismatch {
                expected: 0,
                actual: 1
            })
        );
    }

    #[test]
    fn list_people_case_insensitive_filter_and_sort_modes() {
        let mut index = PersonaIndex::new();
        let mut alpha = person("p-2", &["acc-1", "acc-2"]);
        alpha.canonical_label = "alpha".into();
        alpha.revision = 5;
        let mut beta = person("p-1", &["acc-3"]);
        beta.canonical_label = "BETA".into();
        beta.revision = 10;
        let mut alpha_upper = person("p-0", &["acc-4", "acc-5", "acc-6"]);
        alpha_upper.canonical_label = "Alpha".into();
        alpha_upper.revision = 2;
        index.upsert_people([alpha, beta, alpha_upper]).unwrap();

        let by_label = index
            .list_people(PersonPageRequest {
                filter: PersonFilter {
                    query: "  ALPHA ".into(),
                    ..PersonFilter::default()
                },
                sort: PersonSort::Label,
                cursor: None,
                expected_watermark: 1,
                limit: 10,
            })
            .unwrap();
        let label_ids: Vec<&str> = by_label.items.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(label_ids, vec!["p-0", "p-2"]);

        let by_recent = index
            .list_people(PersonPageRequest {
                filter: PersonFilter::default(),
                sort: PersonSort::RecentlyChanged,
                cursor: None,
                expected_watermark: 1,
                limit: 10,
            })
            .unwrap();
        let recent_ids: Vec<&str> = by_recent.items.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(recent_ids, vec!["p-1", "p-2", "p-0"]);

        let by_evidence = index
            .list_people(PersonPageRequest {
                filter: PersonFilter::default(),
                sort: PersonSort::EvidenceDescending,
                cursor: None,
                expected_watermark: 1,
                limit: 10,
            })
            .unwrap();
        let evidence_ids: Vec<&str> = by_evidence.items.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(evidence_ids, vec!["p-0", "p-2", "p-1"]);
    }
}
