//! Coordinator-facing, fail-closed deleted-file recovery contracts.
//!
//! This crate deliberately does not open disk images or invoke `icat`. The
//! coordinator owns the evidence handle, filesystem catalog, tool capability,
//! controlled output directory, and final handle-native import checks. This
//! package validates a deleted regular-file catalog record, binds an exact data
//! stream to a digest-checked recovery plan, and validates the resulting
//! derived-file claim before it crosses the worker boundary.

mod model;
mod planner;

pub use model::{
    AllocationState, Artifact, DeletedRecord, DeletedStream, DerivedFileClaim, EntryKind,
    HARD_MAX_CANDIDATE_BYTES, HARD_MAX_CANDIDATES, HARD_MAX_LABEL_BYTES, HARD_MAX_NAME_BYTES,
    HARD_MAX_PATH_BYTES, HARD_MAX_STREAMS, HARD_MAX_TOTAL_BYTES, Provenance, RECOVERY_METHOD,
    RELATIONSHIP, RecoveryError, RecoveryOutcome, RecoveryPlan, SelectionPolicy, SelectionRequest,
    StreamIdentity, StreamKind, TECHNIQUE_ID, TECHNIQUE_VERSION,
};
pub use planner::{plan_recovery, plan_recovery_batch, verify_materialized_recovery};
