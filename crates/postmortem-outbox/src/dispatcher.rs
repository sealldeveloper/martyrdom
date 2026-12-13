use crate::{ControlStore, FailureDisposition, OutboxError, OutboxEvent, Result};

pub trait EventSink {
    /// Deliver with at-least-once semantics. Consumers must deduplicate by `event.id` / SSE ID.
    fn send(&mut self, event: &OutboxEvent) -> std::result::Result<(), String>;
}

impl<F> EventSink for F
where
    F: FnMut(&OutboxEvent) -> std::result::Result<(), String>,
{
    fn send(&mut self, event: &OutboxEvent) -> std::result::Result<(), String> {
        self(event)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatcherConfig {
    pub lease_for_ms: i64,
    pub max_attempts: u32,
    pub base_retry_ms: i64,
    pub max_retry_ms: i64,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            lease_for_ms: 30_000,
            max_attempts: 8,
            base_retry_ms: 250,
            max_retry_ms: 30_000,
        }
    }
}

impl DispatcherConfig {
    fn validate(&self) -> Result<()> {
        if self.lease_for_ms <= 0
            || self.max_attempts == 0
            || self.base_retry_ms < 0
            || self.max_retry_ms < self.base_retry_ms
        {
            return Err(OutboxError::Invalid(
                "invalid dispatcher lease, attempt, or retry configuration".into(),
            ));
        }
        Ok(())
    }

    fn retry_delay(&self, attempt: u32) -> i64 {
        let shift = attempt.saturating_sub(1).min(20);
        self.base_retry_ms
            .saturating_mul(1_i64 << shift)
            .min(self.max_retry_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchOutcome {
    Idle,
    Delivered {
        event_id: u64,
        attempt: u32,
    },
    RetryScheduled {
        event_id: u64,
        attempt: u32,
        available_at_ms: i64,
    },
    DeadLettered {
        event_id: u64,
        attempts: u32,
    },
}

pub struct Dispatcher<S> {
    control: ControlStore,
    worker_id: String,
    sink: S,
    config: DispatcherConfig,
}

impl<S: EventSink> Dispatcher<S> {
    pub fn new(
        control: ControlStore,
        worker_id: impl Into<String>,
        sink: S,
        config: DispatcherConfig,
    ) -> Self {
        Self {
            control,
            worker_id: worker_id.into(),
            sink,
            config,
        }
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    pub fn into_sink(self) -> S {
        self.sink
    }

    pub fn dispatch_once(&mut self, now_ms: i64) -> Result<DispatchOutcome> {
        self.config.validate()?;
        let Some(leased) =
            self.control
                .lease_next(&self.worker_id, now_ms, self.config.lease_for_ms)?
        else {
            return Ok(DispatchOutcome::Idle);
        };
        let event = leased.event;
        match self.sink.send(&event) {
            Ok(()) => {
                self.control
                    .mark_delivered(event.id, &self.worker_id, now_ms)?;
                Ok(DispatchOutcome::Delivered {
                    event_id: event.id,
                    attempt: event.attempts,
                })
            }
            Err(error) => {
                let retry_delay = self.config.retry_delay(event.attempts);
                let disposition = self.control.fail_lease(
                    event.id,
                    &self.worker_id,
                    now_ms,
                    retry_delay,
                    self.config.max_attempts,
                    &error,
                )?;
                match disposition {
                    FailureDisposition::Retry => Ok(DispatchOutcome::RetryScheduled {
                        event_id: event.id,
                        attempt: event.attempts,
                        available_at_ms: now_ms.saturating_add(retry_delay),
                    }),
                    FailureDisposition::DeadLetter => Ok(DispatchOutcome::DeadLettered {
                        event_id: event.id,
                        attempts: event.attempts,
                    }),
                }
            }
        }
    }
}
