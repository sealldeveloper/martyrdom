mod audio;
mod containers;
mod markers;
mod pixels;

use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
};

const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_COMMAND: u64 = 1024 * 1024;
const MAX_OUTPUT: usize = 32 * 1024 * 1024;
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Scanner descriptions must contain only diagnostic labels and measurements, not file contents.
#[derive(Debug)]
pub struct Finding {
    pub method: String,
    pub confidence: &'static str,
    pub reason: String,
    pub offset: Option<u64>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
    },
    Input {
        input_id: String,
        staged_path: PathBuf,
        #[serde(default)]
        object_id: Value,
        #[serde(default)]
        metadata: Value,
    },
    Cancel,
    Finish,
}

struct Output<W> {
    writer: W,
    remaining: usize,
}

impl<W: Write> Output<W> {
    fn frame(&mut self, frame: Value) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(&frame)?;
        bytes.push(b'\n');
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("worker output limit exceeded"))?;
        self.writer.write_all(&bytes)?;
        self.writer.flush()
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>, &'static str> {
    let unreadable = "Cannot read staged file";
    let oversized = "File exceeds 64 MiB";
    let metadata = fs::symlink_metadata(path).map_err(|_| unreadable)?;
    if !metadata.is_file() {
        return Err("Expected a regular staged file");
    }
    if metadata.len() > MAX_FILE {
        return Err(oversized);
    }
    let file = File::open(path).map_err(|_| unreadable)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize + 1);
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(oversized);
    }
    Ok(bytes)
}

fn analyze(
    output: &mut Output<impl Write>,
    id: &str,
    path: &Path,
    object_id: Value,
    metadata: Value,
) -> io::Result<()> {
    let bytes = match read_file(path) {
        Ok(bytes) => bytes,
        Err(message) => {
            output.frame(
                json!({"type":"warning", "input_id":id, "code":"INPUT_SKIPPED", "message":message}),
            )?;
            return output.frame(json!({"type":"complete", "input_id":id, "stats":{"artifacts":0, "warnings":1, "skipped":true}}));
        }
    };
    let mut findings = Vec::new();
    pixels::scan(&bytes, &mut findings);
    containers::scan(&bytes, &mut findings);
    audio::scan(&bytes, &mut findings);
    markers::scan(&bytes, &mut findings);

    let source = ["source_path", "sourcePath", "path"]
        .into_iter()
        .find_map(|key| metadata[key].as_str().filter(|s| !s.is_empty()))
        .unwrap_or(id);
    let count = findings.len();
    for finding in findings {
        output.frame(json!({
            "type":"artifact", "input_id":id,
            "artifact":{
                "type":"stego.indicator", "category":"analysis", "sensitivity":"private",
                "attributes":{
                    "method":finding.method, "confidence":finding.confidence,
                    "reason":finding.reason, "offset":finding.offset, "status":"unresolved"
                },
                "provenance":{
                    "source":source, "sourceObjectId":object_id, "fileSize":bytes.len(),
                    "parser":"org.martyrdom.steganography", "parserVersion":VERSION
                }
            }
        }))?;
    }
    output
        .frame(json!({"type":"complete", "input_id":id, "stats":{"artifacts":count,"warnings":0}}))
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = Output {
        writer: io::stdout().lock(),
        remaining: MAX_OUTPUT,
    };
    let mut started = false;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = input
            .by_ref()
            .take(MAX_COMMAND + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) && n <= MAX_COMMAND as usize {
            continue;
        }
        let command = (n <= MAX_COMMAND as usize)
            .then(|| serde_json::from_slice::<Command>(&line).ok())
            .flatten();
        match command {
            Some(Command::Start { protocol }) if !started && protocol == "martyrdom.plugin/v1" => {
                started = true;
                output.frame(json!({"type":"ready", "plugin_version":VERSION}))?;
            }
            Some(Command::Input {
                input_id,
                staged_path,
                object_id,
                metadata,
            }) if started => {
                analyze(&mut output, &input_id, &staged_path, object_id, metadata)?;
            }
            Some(Command::Finish | Command::Cancel) => break,
            _ => {
                output.frame(json!({"type":"error", "code":"PROTOCOL_ERROR", "message":"Invalid, oversized or out-of-order command", "recoverable":false}))?;
                break;
            }
        }
    }
    Ok(())
}
