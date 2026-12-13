use std::{
    io::{self, BufRead, Write},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use crossbeam_channel::{Receiver, Sender, select, unbounded};
use serde_json::{Value, json};

use crate::{
    backend::{BackendError, OperationContext, ProgressSink, SourceBackend},
    protocol::{CompletionStatus, PROTOCOL_VERSION, WorkerCommand, WorkerFrame, frame_for_result},
};

enum InputEvent {
    Command(WorkerCommand),
    ParseError { request_id: String, message: String },
    Eof,
}

enum OperationEvent {
    Frame(WorkerFrame),
    Done,
}

struct ActiveOperation {
    request_id: String,
    canceled: Arc<AtomicBool>,
}

pub fn run_stdio(backend: Box<dyn SourceBackend>) -> io::Result<()> {
    let (input_tx, input_rx) = unbounded();
    thread::Builder::new()
        .name("postmortem-tsk-stdin".into())
        .spawn(move || read_stdin(input_tx))?;

    let stdout = io::stdout();
    let mut output = stdout.lock();
    run_event_loop(backend, input_rx, &mut output)
}

fn read_stdin(sender: Sender<InputEvent>) {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                let _ = sender.send(InputEvent::ParseError {
                    request_id: "invalid".into(),
                    message: format!("stdin read failed: {error}"),
                });
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                let _ = sender.send(InputEvent::ParseError {
                    request_id: "invalid".into(),
                    message: format!("invalid JSON command: {error}"),
                });
                continue;
            }
        };
        let request_id = value
            .get("request_id")
            .and_then(Value::as_str)
            .unwrap_or("invalid")
            .to_owned();
        match serde_json::from_value(value) {
            Ok(command) => {
                if sender.send(InputEvent::Command(command)).is_err() {
                    return;
                }
            }
            Err(error) => {
                let _ = sender.send(InputEvent::ParseError {
                    request_id,
                    message: format!("invalid command: {error}"),
                });
            }
        }
    }
    let _ = sender.send(InputEvent::Eof);
}

fn run_event_loop(
    backend: Box<dyn SourceBackend>,
    input_rx: Receiver<InputEvent>,
    output: &mut dyn Write,
) -> io::Result<()> {
    let backend = Arc::new(Mutex::new(backend));
    let (operation_tx, operation_rx) = unbounded::<OperationEvent>();
    let mut active: Option<ActiveOperation> = None;
    let mut input_open = true;

    loop {
        if !input_open && active.is_none() {
            return Ok(());
        }

        if input_open {
            select! {
                recv(input_rx) -> event => {
                    match event {
                        Ok(InputEvent::Command(command)) => {
                            if handle_command(
                                command,
                                &backend,
                                &operation_tx,
                                &mut active,
                                output,
                            )? {
                                return Ok(());
                            }
                        }
                        Ok(InputEvent::ParseError { request_id, message }) => {
                            emit_error(output, &request_id, BackendError::invalid(message))?;
                        }
                        Ok(InputEvent::Eof) | Err(_) => input_open = false,
                    }
                }
                recv(operation_rx) -> event => {
                    handle_operation_event(event, &mut active, output)?;
                }
            }
        } else {
            let event = operation_rx.recv().map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "operation channel closed")
            })?;
            handle_operation_event(Ok(event), &mut active, output)?;
        }
    }
}

fn handle_command(
    command: WorkerCommand,
    backend: &Arc<Mutex<Box<dyn SourceBackend>>>,
    operation_tx: &Sender<OperationEvent>,
    active: &mut Option<ActiveOperation>,
    output: &mut dyn Write,
) -> io::Result<bool> {
    let request_id = command.request_id().to_owned();
    match command {
        WorkerCommand::Hello { protocol, .. } => {
            if protocol != PROTOCOL_VERSION {
                emit_error(
                    output,
                    &request_id,
                    BackendError::new(
                        "PROTOCOL_MISMATCH",
                        format!("expected {PROTOCOL_VERSION}, got {protocol}"),
                    ),
                )?;
            } else {
                write_frame(
                    output,
                    &WorkerFrame::Ready {
                        request_id: request_id.clone(),
                        protocol: PROTOCOL_VERSION.into(),
                        worker_version: env!("CARGO_PKG_VERSION").into(),
                    },
                )?;
                write_frame(
                    output,
                    &WorkerFrame::Complete {
                        request_id,
                        status: CompletionStatus::Ok,
                    },
                )?;
            }
        }
        WorkerCommand::Cancel {
            target_request_id, ..
        } => {
            if let Some(operation) = active.as_ref()
                && operation.request_id == target_request_id
            {
                operation.canceled.store(true, Ordering::Release);
                write_frame(
                    output,
                    &WorkerFrame::CancelAccepted {
                        request_id: request_id.clone(),
                        target_request_id,
                    },
                )?;
                write_frame(
                    output,
                    &WorkerFrame::Complete {
                        request_id,
                        status: CompletionStatus::Ok,
                    },
                )?;
            } else {
                emit_error(
                    output,
                    &request_id,
                    BackendError::new(
                        "NO_SUCH_ACTIVE_REQUEST",
                        format!("request {target_request_id} is not active"),
                    )
                    .recoverable(true),
                )?;
            }
        }
        WorkerCommand::Shutdown { .. } => {
            if active.is_some() {
                emit_error(
                    output,
                    &request_id,
                    BackendError::new("WORKER_BUSY", "cancel the active request before shutdown")
                        .recoverable(true),
                )?;
            } else {
                write_frame(
                    output,
                    &WorkerFrame::Complete {
                        request_id,
                        status: CompletionStatus::Ok,
                    },
                )?;
                return Ok(true);
            }
        }
        other => {
            if let Some(operation) = active.as_ref() {
                emit_error(
                    output,
                    &request_id,
                    BackendError::new(
                        "WORKER_BUSY",
                        format!("request {} is still active", operation.request_id),
                    )
                    .recoverable(true),
                )?;
                return Ok(false);
            }
            let operation = other
                .into_operation()
                .expect("non-control command must have a backend operation");
            let canceled = Arc::new(AtomicBool::new(false));
            *active = Some(ActiveOperation {
                request_id: request_id.clone(),
                canceled: canceled.clone(),
            });
            spawn_operation(
                request_id,
                operation,
                canceled,
                backend.clone(),
                operation_tx.clone(),
            );
        }
    }
    Ok(false)
}

fn spawn_operation(
    request_id: String,
    operation: crate::protocol::BackendOperation,
    canceled: Arc<AtomicBool>,
    backend: Arc<Mutex<Box<dyn SourceBackend>>>,
    sender: Sender<OperationEvent>,
) {
    thread::Builder::new()
        .name(format!("postmortem-tsk-{request_id}"))
        .spawn(move || {
            let progress_request_id = request_id.clone();
            let progress_sender = sender.clone();
            let sink: ProgressSink = Arc::new(move |progress| {
                let _ = progress_sender.send(OperationEvent::Frame(WorkerFrame::Progress {
                    request_id: progress_request_id.clone(),
                    progress,
                }));
            });
            let context = OperationContext::new(canceled, sink);
            let result = catch_unwind(AssertUnwindSafe(|| {
                let mut backend = backend
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                backend.execute(operation, &context)
            }));
            match result {
                Ok(Ok(result)) => {
                    let _ = sender.send(OperationEvent::Frame(frame_for_result(
                        request_id.clone(),
                        result,
                    )));
                    let _ = sender.send(OperationEvent::Frame(WorkerFrame::Complete {
                        request_id: request_id.clone(),
                        status: CompletionStatus::Ok,
                    }));
                }
                Ok(Err(error)) => {
                    let status = if error.code == "CANCELED" {
                        CompletionStatus::Canceled
                    } else {
                        CompletionStatus::Failed
                    };
                    let _ = sender.send(OperationEvent::Frame(error_frame(
                        request_id.clone(),
                        error,
                    )));
                    let _ = sender.send(OperationEvent::Frame(WorkerFrame::Complete {
                        request_id: request_id.clone(),
                        status,
                    }));
                }
                Err(_) => {
                    let _ = sender.send(OperationEvent::Frame(WorkerFrame::Error {
                        request_id: request_id.clone(),
                        code: "BACKEND_PANIC".into(),
                        message: "source backend panicked; the request was isolated".into(),
                        recoverable: false,
                        details: json!({}),
                    }));
                    let _ = sender.send(OperationEvent::Frame(WorkerFrame::Complete {
                        request_id: request_id.clone(),
                        status: CompletionStatus::Failed,
                    }));
                }
            }
            let _ = sender.send(OperationEvent::Done);
        })
        .expect("operation thread creation failed");
}

fn handle_operation_event(
    event: Result<OperationEvent, crossbeam_channel::RecvError>,
    active: &mut Option<ActiveOperation>,
    output: &mut dyn Write,
) -> io::Result<()> {
    match event {
        Ok(OperationEvent::Frame(frame)) => write_frame(output, &frame),
        Ok(OperationEvent::Done) => {
            *active = None;
            Ok(())
        }
        Err(_) => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "operation channel closed",
        )),
    }
}

fn emit_error(output: &mut dyn Write, request_id: &str, error: BackendError) -> io::Result<()> {
    write_frame(output, &error_frame(request_id.to_owned(), error))?;
    write_frame(
        output,
        &WorkerFrame::Complete {
            request_id: request_id.to_owned(),
            status: CompletionStatus::Failed,
        },
    )
}

fn error_frame(request_id: String, error: BackendError) -> WorkerFrame {
    WorkerFrame::Error {
        request_id,
        code: error.code,
        message: error.message,
        recoverable: error.recoverable,
        details: error.details,
    }
}

fn write_frame(output: &mut dyn Write, frame: &WorkerFrame) -> io::Result<()> {
    serde_json::to_writer(&mut *output, frame).map_err(io::Error::other)?;
    output.write_all(b"\n")?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        backend::SourceBackend,
        protocol::{BackendOperation, BackendResult, SourceKind, SourceSpec},
    };
    use std::{collections::BTreeMap, time::Duration};

    struct PanicBackend;

    impl SourceBackend for PanicBackend {
        fn execute(
            &mut self,
            _operation: BackendOperation,
            _context: &OperationContext,
        ) -> Result<BackendResult, BackendError> {
            panic!("fixture panic")
        }
    }

    #[test]
    fn error_frame_keeps_machine_code() {
        let frame = error_frame(
            "r1".into(),
            BackendError::new("TEST", "failure").recoverable(true),
        );
        assert!(matches!(frame, WorkerFrame::Error { code, .. } if code == "TEST"));
    }

    struct SlowBackend;

    impl SourceBackend for SlowBackend {
        fn execute(
            &mut self,
            _operation: BackendOperation,
            context: &OperationContext,
        ) -> Result<BackendResult, BackendError> {
            for _ in 0..200 {
                context.check_canceled()?;
                thread::sleep(Duration::from_millis(2));
            }
            unreachable!("test operation should be canceled")
        }
    }

    fn ignored_source() -> SourceSpec {
        SourceSpec {
            evidence_id: None,
            kind: SourceKind::Fixture,
            segments: Vec::new(),
            format_hint: None,
            sector_size_hint: None,
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn active_operation_can_be_canceled() {
        let (input_tx, input_rx) = unbounded();
        input_tx
            .send(InputEvent::Command(WorkerCommand::Open {
                request_id: "slow".into(),
                source: ignored_source(),
            }))
            .unwrap();
        input_tx
            .send(InputEvent::Command(WorkerCommand::Cancel {
                request_id: "cancel".into(),
                target_request_id: "slow".into(),
            }))
            .unwrap();
        input_tx.send(InputEvent::Eof).unwrap();
        let mut output = Vec::new();
        run_event_loop(Box::new(SlowBackend), input_rx, &mut output).unwrap();
        let frames = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<WorkerFrame>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(
            frames
                .iter()
                .any(|frame| matches!(frame, WorkerFrame::CancelAccepted { .. }))
        );
        assert!(frames.iter().any(|frame| matches!(frame, WorkerFrame::Complete { request_id, status: CompletionStatus::Canceled } if request_id == "slow")));
    }

    #[test]
    fn backend_panics_are_isolated_into_frames() {
        let (input_tx, input_rx) = unbounded();
        input_tx
            .send(InputEvent::Command(WorkerCommand::Open {
                request_id: "panic".into(),
                source: ignored_source(),
            }))
            .unwrap();
        input_tx.send(InputEvent::Eof).unwrap();
        let mut output = Vec::new();
        run_event_loop(Box::new(PanicBackend), input_rx, &mut output).unwrap();
        let frames = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<WorkerFrame>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(frames.iter().any(
            |frame| matches!(frame, WorkerFrame::Error { code, .. } if code == "BACKEND_PANIC")
        ));
    }
}
