mod inventory;

use inventory::Inventory;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        #[serde(rename = "run_id")]
        _run_id: String,
    },
    Input {
        input_id: String,
        staged_path: PathBuf,
        #[serde(default)]
        metadata: Value,
    },
    Cancel,
    Finish,
}

// As in memory-map, allow a queued cancellation to interrupt a long input.
fn commands(tx: mpsc::SyncSender<(Option<Command>, Arc<AtomicBool>)>) -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut cancelled = Arc::new(AtomicBool::new(false));
    loop {
        let mut line = String::new();
        let n = stdin.by_ref().take(65537).read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }
        if n > 65536 {
            let _ = tx.send((None, cancelled));
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        let command = serde_json::from_str(&line).ok();
        match command {
            Some(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Some(Command::Start { .. }) => cancelled = Arc::new(AtomicBool::new(false)),
            _ => (),
        }
        if tx.send((command, cancelled.clone())).is_err() {
            return Ok(());
        }
    }
}

fn main() -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel(4);
    std::thread::spawn(move || commands(tx));
    let mut out = io::stdout().lock();
    let mut remaining = 32 * 1024 * 1024usize;
    let mut send = |frame: Value| -> io::Result<()> {
        let line = frame.to_string();
        remaining = remaining
            .checked_sub(line.len() + 1)
            .ok_or_else(|| io::Error::other("Output limit reached"))?;
        writeln!(out, "{line}")?;
        out.flush()
    };
    let mut ready = false;
    for (command, cancelled) in rx {
        match command {
            Some(Command::Start { protocol, .. }) if protocol == "martyrdom.plugin/v1" => {
                ready = true;
                send(json!({"type":"ready", "plugin_version":env!("CARGO_PKG_VERSION")}))?;
            }
            Some(Command::Input {
                input_id,
                staged_path,
                metadata,
            }) if ready
                && !input_id.is_empty()
                && input_id.len() <= 128
                && !input_id.contains(char::is_control) =>
            {
                let stopped = || cancelled.load(Ordering::Relaxed);
                let mut artifacts = 0;
                if !stopped() {
                    if let Some(inventory) = Inventory::load(&staged_path, &metadata) {
                        for artifact in inventory.artifacts() {
                            if stopped() {
                                break;
                            }
                            send(
                                json!({"type":"artifact", "input_id":input_id, "artifact":artifact}),
                            )?;
                            artifacts += 1;
                        }
                    } else {
                        send(
                            json!({"type":"error", "input_id":input_id, "code":"INPUT_ERROR",
                            "message":"Invalid or oversized MemProcFS snapshot inventory", "recoverable":true}),
                        )?;
                    }
                }
                send(json!({"type":"complete", "input_id":input_id,
                    "stats":{"artifacts":artifacts, "warnings":0, "cancelled":stopped()}}))?;
            }
            Some(Command::Finish) => break,
            Some(Command::Cancel) => (),
            _ => {
                send(json!({"type":"error", "code":"PROTOCOL_ERROR",
                    "message":"Invalid command or missing compatible start", "recoverable":false}))?;
                break;
            }
        }
    }
    Ok(())
}
