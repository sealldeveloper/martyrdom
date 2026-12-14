use std::sync::Arc;

use crate::{
    AnalyticsBatch, AnalyticsReceipt, AnalyticsStore, Checkpoint, CommitResult, ControlStore,
    CrashPoint, OutboxError, Result, RunConsistency, RunRecoveryState,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub inspected: usize,
    pub applied: usize,
    pub duplicates: usize,
    pub checkpoint: Option<Checkpoint>,
    pub caught_up: bool,
}

/// Implements the analytics-first commit boundary.
///
/// There is intentionally no attempt to hold a transaction across the analytics and control
/// stores. A crash after the analytics commit leaves a receipt which `reconcile_run` can apply.
#[derive(Clone)]
pub struct CommitCoordinator {
    analytics: Arc<dyn AnalyticsStore>,
    control: ControlStore,
}

impl CommitCoordinator {
    pub fn new(analytics: Arc<dyn AnalyticsStore>, control: ControlStore) -> Self {
        Self { analytics, control }
    }

    pub fn analytics(&self) -> &Arc<dyn AnalyticsStore> {
        &self.analytics
    }

    pub fn control(&self) -> &ControlStore {
        &self.control
    }

    pub fn commit(
        &self,
        batch: &AnalyticsBatch,
        now_ms: i64,
        crash: Option<CrashPoint>,
    ) -> Result<CommitResult> {
        if crash == Some(CrashPoint::BeforeAnalyticsCommit) {
            return Err(OutboxError::SimulatedCrash(
                CrashPoint::BeforeAnalyticsCommit,
            ));
        }
        let analytics = self.analytics.commit_batch(batch)?;
        if crash == Some(CrashPoint::AfterAnalyticsCommit) {
            return Err(OutboxError::SimulatedCrash(
                CrashPoint::AfterAnalyticsCommit,
            ));
        }
        let control = self.control.apply_receipt(&analytics.receipt, now_ms)?;
        if crash == Some(CrashPoint::AfterControlCommit) {
            return Err(OutboxError::SimulatedCrash(CrashPoint::AfterControlCommit));
        }
        Ok(CommitResult {
            receipt: analytics.receipt,
            checkpoint: control.checkpoint,
            event_id: control.event_id,
            analytics_duplicate: analytics.duplicate,
            control_duplicate: control.duplicate,
        })
    }

    /// Applies analytical receipts that are ahead of SQLite's checkpoint, in sequence order.
    pub fn reconcile_run(
        &self,
        run_id: &str,
        now_ms: i64,
        limit: usize,
    ) -> Result<ReconcileReport> {
        if limit == 0 {
            return Ok(ReconcileReport {
                inspected: 0,
                applied: 0,
                duplicates: 0,
                checkpoint: self.control.checkpoint(run_id)?,
                caught_up: self
                    .analytics
                    .latest_receipt(run_id)?
                    .map(|receipt| receipt.id.sequence)
                    .unwrap_or(0)
                    <= self
                        .control
                        .checkpoint(run_id)?
                        .map(|checkpoint| checkpoint.last_sequence)
                        .unwrap_or(0),
            });
        }
        let before = self.control.checkpoint(run_id)?;
        let after_sequence = before
            .as_ref()
            .map_or(0, |checkpoint| checkpoint.last_sequence);
        let receipts = self
            .analytics
            .receipts_after(run_id, after_sequence, limit)?;
        let mut expected = after_sequence.saturating_add(1);
        let mut applied = 0;
        let mut duplicates = 0;
        for receipt in &receipts {
            if receipt.id.sequence != expected {
                return Err(OutboxError::SequenceGap {
                    expected,
                    actual: receipt.id.sequence,
                });
            }
            let result = self.control.apply_receipt(receipt, now_ms)?;
            if result.duplicate {
                duplicates += 1;
            } else {
                applied += 1;
            }
            expected = expected.saturating_add(1);
        }
        let checkpoint = self.control.checkpoint(run_id)?;
        let control_sequence = checkpoint
            .as_ref()
            .map(|item| item.last_sequence)
            .unwrap_or(0);
        let analytics_sequence = self
            .analytics
            .latest_receipt(run_id)?
            .map(|item| item.id.sequence)
            .unwrap_or(0);
        Ok(ReconcileReport {
            inspected: receipts.len(),
            applied,
            duplicates,
            checkpoint,
            caught_up: control_sequence >= analytics_sequence,
        })
    }

    /// Reconciles bounded pages and stops rather than looping without a caller-defined ceiling.
    pub fn reconcile_until_caught_up(
        &self,
        run_id: &str,
        now_ms: i64,
        page_size: usize,
        max_pages: usize,
    ) -> Result<ReconcileReport> {
        if page_size == 0 || max_pages == 0 {
            return Err(OutboxError::Invalid(
                "reconciliation page size and max pages must be positive".into(),
            ));
        }
        let mut total = ReconcileReport {
            inspected: 0,
            applied: 0,
            duplicates: 0,
            checkpoint: self.control.checkpoint(run_id)?,
            caught_up: false,
        };
        for _ in 0..max_pages {
            let page = self.reconcile_run(run_id, now_ms, page_size)?;
            total.inspected = total.inspected.saturating_add(page.inspected);
            total.applied = total.applied.saturating_add(page.applied);
            total.duplicates = total.duplicates.saturating_add(page.duplicates);
            total.checkpoint = page.checkpoint;
            total.caught_up = page.caught_up;
            if total.caught_up || page.inspected == 0 {
                break;
            }
        }
        Ok(total)
    }

    /// Compares the authoritative SQLite logical checkpoint with the current rebuildable
    /// analytical projection. A missing or changed projection is reported, never auto-rewound.
    pub fn inspect_run(&self, run_id: &str) -> Result<RunRecoveryState> {
        let checkpoint = self.control.checkpoint(run_id)?;
        let analytics_receipt = self.analytics.latest_receipt(run_id)?;
        self.inspect_with_receipt(run_id, checkpoint, analytics_receipt)
    }

    /// Use a latest receipt already loaded for this run. The checkpoint and
    /// boundary checks remain identical to `inspect_run`.
    pub fn inspect_run_with_latest(
        &self,
        run_id: &str,
        analytics_receipt: Option<AnalyticsReceipt>,
    ) -> Result<RunRecoveryState> {
        let checkpoint = self.control.checkpoint(run_id)?;
        self.inspect_with_receipt(run_id, checkpoint, analytics_receipt)
    }

    fn inspect_with_receipt(
        &self,
        run_id: &str,
        checkpoint: Option<Checkpoint>,
        analytics_receipt: Option<AnalyticsReceipt>,
    ) -> Result<RunRecoveryState> {
        let control_receipt = match checkpoint.as_ref() {
            Some(item) => self.control.receipt(run_id, item.last_sequence)?,
            None => None,
        };
        let consistency = match (&checkpoint, &analytics_receipt, &control_receipt) {
            (None, None, None) => RunConsistency::Empty,
            (None, Some(_), None) => RunConsistency::AnalyticsAhead,
            (Some(_), None, Some(_)) => RunConsistency::AnalyticsMissing,
            (Some(checkpoint), Some(analytics), Some(control)) => {
                if analytics.analytics_generation != checkpoint.analytics_generation {
                    RunConsistency::ProjectionGenerationChanged
                } else if analytics.id.sequence < checkpoint.last_sequence {
                    RunConsistency::AnalyticsMissing
                } else {
                    let boundary = if analytics.id.sequence == checkpoint.last_sequence {
                        Some(analytics.clone())
                    } else {
                        self.analytics.receipt(run_id, checkpoint.last_sequence)?
                    };
                    match boundary {
                        Some(boundary)
                            if boundary.analytics_generation != checkpoint.analytics_generation =>
                        {
                            RunConsistency::ProjectionGenerationChanged
                        }
                        Some(boundary) if !boundary.same_logical_commit(control) => {
                            RunConsistency::Diverged
                        }
                        Some(_) if analytics.id.sequence > checkpoint.last_sequence => {
                            RunConsistency::AnalyticsAhead
                        }
                        Some(_) => RunConsistency::InSync,
                        None => RunConsistency::AnalyticsMissing,
                    }
                }
            }
            _ => RunConsistency::Diverged,
        };
        Ok(RunRecoveryState {
            run_id: run_id.to_owned(),
            consistency,
            checkpoint,
            analytics_receipt,
            control_receipt,
        })
    }
}
