use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use serde_json::Value;
use tokio::sync::broadcast;

use crate::{
    control::DynControlStore,
    error::{AppError, AppResult},
    models::{CaseEvent, JobRecord, ModuleRunRecord},
};

#[derive(Debug, Clone)]
pub struct PublishedEvent {
    pub case_id: String,
    pub event: CaseEvent,
}

#[derive(Clone)]
pub struct EventBus {
    control: DynControlStore,
    sender: broadcast::Sender<PublishedEvent>,
    parent_completions: broadcast::Sender<(String, String)>,
    // Keep broadcast order consistent with committed journal sequence across
    // concurrent publishers, including the two-event technique transaction.
    publish_lock: Arc<Mutex<()>>,
    outbox: martyrdom_outbox::ControlStore,
    dispatch_lock: Arc<Mutex<()>>,
}

impl EventBus {
    pub fn new(
        control: DynControlStore,
        control_path: impl AsRef<Path>,
        capacity: usize,
    ) -> AppResult<Self> {
        let (sender, _) = broadcast::channel(capacity);
        let outbox = martyrdom_outbox::ControlStore::new(control_path.as_ref());
        outbox
            .initialize()
            .map_err(|error| AppError::Internal(format!("transactional outbox: {error}")))?;
        let bus = Self {
            control,
            sender,
            parent_completions: broadcast::channel(32).0,
            publish_lock: Arc::new(Mutex::new(())),
            outbox,
            dispatch_lock: Arc::new(Mutex::new(())),
        };
        // A previous process may have committed SQLite state and exited before
        // broadcasting it. Durable SSE replay already sees these rows; draining
        // here restores best-effort live invalidation and clears expired leases.
        bus.dispatch_outbox(10_000)?;
        Ok(bus)
    }

    pub fn publish<T: Serialize>(
        &self,
        case_id: &str,
        event_type: &str,
        payload: &T,
    ) -> AppResult<CaseEvent> {
        let _guard = self
            .publish_lock
            .lock()
            .map_err(|_| AppError::Internal("event publisher lock poisoned".into()))?;
        let value: Value = serde_json::to_value(payload)?;
        let event = self.control.append_event(case_id, event_type, &value)?;
        let _ = self.sender.send(PublishedEvent {
            case_id: case_id.to_owned(),
            event: event.clone(),
        });
        // A native wakeup needs only committed parent IDs. Avoid cloning every
        // progress payload into a second consumer just to discard it there.
        if event_type == "job.updated"
            && event.payload.get("status").and_then(Value::as_str) == Some("complete")
            && event.payload.get("parentJobId").is_some_and(Value::is_null)
            && let Some(id) = event.payload.get("id").and_then(Value::as_str)
        {
            let _ = self
                .parent_completions
                .send((case_id.to_owned(), id.to_owned()));
        }
        Ok(event)
    }

    pub(crate) fn parent_completions(&self) -> broadcast::Receiver<(String, String)> {
        self.parent_completions.subscribe()
    }

    pub fn persist_technique_progress(
        &self,
        job: &JobRecord,
        run: &ModuleRunRecord,
    ) -> AppResult<()> {
        let _guard = self
            .publish_lock
            .lock()
            .map_err(|_| AppError::Internal("event publisher lock poisoned".into()))?;
        let (job_event, run_event) = self.control.persist_technique_progress(job, run)?;
        for event in [job_event, run_event] {
            let _ = self.sender.send(PublishedEvent {
                case_id: job.case_id.clone(),
                event,
            });
        }
        Ok(())
    }

    /// Leases and broadcasts committed outbox rows. The durable journal is
    /// written in the same transaction as job progress, so a missing receiver
    /// is still a successful delivery: clients reconnect and replay by SSE ID.
    pub fn dispatch_outbox(&self, limit: usize) -> AppResult<usize> {
        let _dispatch = self
            .dispatch_lock
            .lock()
            .map_err(|_| AppError::Internal("outbox dispatcher lock poisoned".into()))?;
        let _publish = self
            .publish_lock
            .lock()
            .map_err(|_| AppError::Internal("event publisher lock poisoned".into()))?;
        let mut delivered = 0;
        while delivered < limit {
            let now_ms = unix_time_ms();
            let Some(leased) = self
                .outbox
                .lease_next("api-event-bus", now_ms, 30_000)
                .map_err(|error| AppError::Internal(format!("transactional outbox: {error}")))?
            else {
                break;
            };
            let event = leased.event;
            let durable = self
                .control
                .events_after(&event.stream_key, event.id.saturating_sub(1), 1)?
                .into_iter()
                .find(|item| item.sequence == event.id);
            let Some(durable) = durable else {
                let _ = self.outbox.fail_lease(
                    event.id,
                    "api-event-bus",
                    now_ms,
                    250,
                    8,
                    "matching durable event_journal row is missing",
                );
                return Err(AppError::Internal(format!(
                    "outbox event {} has no matching durable SSE journal row",
                    event.id
                )));
            };
            let _ = self.sender.send(PublishedEvent {
                case_id: event.stream_key,
                event: durable,
            });
            self.outbox
                .mark_delivered(event.id, "api-event-bus", now_ms)
                .map_err(|error| AppError::Internal(format!("transactional outbox: {error}")))?;
            delivered += 1;
        }
        Ok(delivered)
    }

    /// Deletion lock order is dispatch -> publish -> SQLite. The caller must
    /// finish its analytics transaction before entering this fence.
    pub(crate) fn finish_deletion(
        &self,
        case_id: &str,
        operation: impl FnOnce() -> AppResult<Option<CaseEvent>>,
    ) -> AppResult<()> {
        let _dispatch = self
            .dispatch_lock
            .lock()
            .map_err(|_| AppError::Internal("event dispatcher lock poisoned".into()))?;
        let _publish = self
            .publish_lock
            .lock()
            .map_err(|_| AppError::Internal("event publisher lock poisoned".into()))?;
        if let Some(event) = operation()? {
            let _ = self.sender.send(PublishedEvent {
                case_id: case_id.to_owned(),
                event,
            });
        }
        Ok(())
    }

    pub fn subscribe(&self) -> broadcast::Receiver<PublishedEvent> {
        self.sender.subscribe()
    }

    pub fn backlog(&self, case_id: &str, after: u64, limit: usize) -> AppResult<Vec<CaseEvent>> {
        self.control.events_after(case_id, after, limit)
    }

    pub fn recent(&self, case_id: &str, limit: usize) -> AppResult<Vec<CaseEvent>> {
        self.control.recent_events(case_id, limit)
    }
}

pub type DynEventBus = Arc<EventBus>;

fn unix_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        control::{ControlStore, SqliteControlStore},
        models::{CaseRecord, DataSourceRecord},
    };
    use tempfile::tempdir;

    #[test]
    fn technique_progress_broadcasts_only_ordered_committed_payloads() {
        let temp = tempdir().unwrap();
        let store = Arc::new(SqliteControlStore::new(temp.path().join("control.sqlite")));
        store.initialize().unwrap();
        let timestamp = "2026-01-01T00:00:00Z".to_owned();
        store
            .create_case(&CaseRecord {
                id: "case".into(),
                name: "Case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
                status: "open".into(),
                data_source_count: 0,
            })
            .unwrap();
        let source = DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Source".into(),
            path: "/evidence".into(),
            canonical_path: "/evidence".into(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        let parent = JobRecord {
            id: "parent".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            technique_id: None,
            technique_version: None,
            parent_job_id: None,
            status: "complete".into(),
            phase: "complete".into(),
            processed: 0,
            total: None,
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let mut job = JobRecord {
            id: "job".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            technique_id: Some("technique".into()),
            technique_version: Some("1".into()),
            parent_job_id: Some(parent.id.clone()),
            status: "queued".into(),
            phase: "queued".into(),
            processed: 0,
            total: Some(5),
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let mut run = ModuleRunRecord {
            id: "run".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            job_id: job.id.clone(),
            technique_id: "technique".into(),
            technique_version: "1".into(),
            status: "queued".into(),
            processed: 0,
            artifact_count: 0,
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: timestamp,
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        store
            .create_source_with_plan(&source, &parent, &[job.clone()], &[run.clone()])
            .unwrap();
        let bus = EventBus::new(store.clone(), temp.path().join("control.sqlite"), 16).unwrap();
        let mut subscriber = bus.subscribe();
        let mut completions = bus.parent_completions();
        let mut missing_run = run.clone();
        missing_run.id = "missing".into();
        assert!(bus.persist_technique_progress(&job, &missing_run).is_err());
        assert!(subscriber.try_recv().is_err());
        assert!(bus.backlog("case", 0, 10).unwrap().is_empty());

        job.status = "running".into();
        job.processed = 5;
        run.status = "running".into();
        run.processed = 5;
        bus.persist_technique_progress(&job, &run).unwrap();
        let first = subscriber.try_recv().unwrap();
        let second = subscriber.try_recv().unwrap();
        assert!(subscriber.try_recv().is_err());
        assert_eq!(first.case_id, "case");
        assert_eq!(second.case_id, "case");
        assert_eq!(first.event.event_type, "job.updated");
        assert_eq!(second.event.event_type, "technique.updated");
        assert_eq!(second.event.sequence, first.event.sequence + 1);
        assert_eq!(first.event.payload, serde_json::to_value(&job).unwrap());
        assert_eq!(second.event.payload, serde_json::to_value(&run).unwrap());
        let durable = bus.backlog("case", 0, 10).unwrap();
        assert_eq!(durable.len(), 2);
        assert_eq!(
            serde_json::to_value(&first.event).unwrap(),
            serde_json::to_value(&durable[0]).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&second.event).unwrap(),
            serde_json::to_value(&durable[1]).unwrap()
        );
        job.status = "complete".into();
        bus.publish("case", "job.updated", &job).unwrap();
        let mut running = parent.clone();
        running.status = "running".into();
        running.phase = "running".into();
        bus.publish("case", "job.updated", &running).unwrap();
        assert!(matches!(
            completions.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        bus.publish("case", "job.updated", &parent).unwrap();
        assert_eq!(completions.try_recv().unwrap(), ("case".into(), parent.id));
        assert!(completions.try_recv().is_err());
    }

    #[test]
    fn concurrent_publishers_broadcast_in_journal_sequence() {
        let temp = tempdir().unwrap();
        let store = Arc::new(SqliteControlStore::new(temp.path().join("control.sqlite")));
        store.initialize().unwrap();
        store
            .create_case(&CaseRecord {
                id: "case".into(),
                name: "Case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                created_at: "2026-01-01".into(),
                updated_at: "2026-01-01".into(),
                status: "open".into(),
                data_source_count: 0,
            })
            .unwrap();
        let bus = EventBus::new(store, temp.path().join("control.sqlite"), 128).unwrap();
        let mut subscriber = bus.subscribe();
        std::thread::scope(|scope| {
            for worker in 0..4 {
                let bus = bus.clone();
                scope.spawn(move || {
                    for index in 0..16 {
                        bus.publish(
                            "case",
                            "case.notice",
                            &serde_json::json!({"worker":worker,"index":index}),
                        )
                        .unwrap();
                    }
                });
            }
        });
        let delivered = (0..64)
            .map(|_| subscriber.try_recv().unwrap().event.sequence)
            .collect::<Vec<_>>();
        let durable = bus.backlog("case", 0, 100).unwrap();
        assert_eq!(
            delivered,
            durable
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>()
        );
        assert_eq!(delivered, (1..=64).collect::<Vec<_>>());
    }
}
