use martyrdom_ntfs_resident_recovery::{ID, MAX_INPUT, recover_path};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

const MAX_FRAME: u64 = 64 * 1024;
const MAX_OUTPUT: usize = 16 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        #[allow(dead_code)]
        run_id: String,
        config: Value,
    },
    Input {
        input_id: String,
        staged_path: PathBuf,
        #[serde(default)]
        metadata: serde_json::Map<String, Value>,
    },
    Cancel,
    Finish,
}
enum Inbound {
    Command(Command),
    Invalid,
    End,
}
struct Output<W> {
    writer: W,
    bytes: usize,
}
impl<W: Write> Output<W> {
    fn frame(&mut self, value: Value) -> io::Result<()> {
        let mut encoded = serde_json::to_vec(&value)?;
        encoded.push(b'\n');
        if encoded.len() > MAX_OUTPUT.saturating_sub(self.bytes) {
            return Err(io::Error::other("output budget exceeded"));
        }
        self.writer.write_all(&encoded)?;
        self.writer.flush()?;
        self.bytes += encoded.len();
        Ok(())
    }
}
fn config(value: &Value) -> Option<(PathBuf, u64)> {
    let map = value.as_object()?;
    if map
        .keys()
        .any(|k| !["outputDirectory", "maxInputBytes"].contains(&k.as_str()))
    {
        return None;
    }
    let path = PathBuf::from(map.get("outputDirectory")?.as_str()?);
    if !path.is_absolute()
        || fs::symlink_metadata(&path).ok()?.file_type().is_symlink()
        || !path.is_dir()
    {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&path).ok()?.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    let root = path.canonicalize().ok()?;
    let limit = match map.get("maxInputBytes") {
        None => MAX_INPUT,
        Some(v) => v.as_u64()?,
    };
    (limit > 0 && limit <= MAX_INPUT).then_some((root, limit))
}
fn main() {
    if run().is_err() {
        eprintln!("martyrdom-ntfs-resident-recovery: bounded recovery failed");
        std::process::exit(1);
    }
}
fn run() -> io::Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let reader_cancel = cancelled.clone();
    let (sender, receiver) = mpsc::sync_channel(16);
    thread::Builder::new()
        .name("mft-control".into())
        .spawn(move || {
            let stdin = io::stdin();
            let mut reader = BufReader::new(stdin.lock());
            loop {
                let mut frame = Vec::new();
                match reader
                    .by_ref()
                    .take(MAX_FRAME + 1)
                    .read_until(b'\n', &mut frame)
                {
                    Ok(0) => break,
                    Ok(_) if frame.len() as u64 <= MAX_FRAME => {}
                    _ => {
                        let _ = sender.send(Inbound::Invalid);
                        break;
                    }
                }
                if frame.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let value = match serde_json::from_slice::<Command>(&frame) {
                    Ok(c) => {
                        if matches!(c, Command::Cancel) {
                            reader_cancel.store(true, Ordering::Relaxed);
                        }
                        Inbound::Command(c)
                    }
                    Err(_) => Inbound::Invalid,
                };
                if sender.send(value).is_err() {
                    return;
                }
            }
            let _ = sender.send(Inbound::End);
        })?;
    let stdout = io::stdout();
    let mut out = Output {
        writer: BufWriter::new(stdout.lock()),
        bytes: 0,
    };
    let mut active = None;
    while let Ok(inbound) = receiver.recv() {
        match inbound {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config: requested,
            }) => {
                active = if protocol == "martyrdom.plugin/v1" {
                    config(&requested)
                } else {
                    None
                };
                if active.is_some() {
                    out.frame(json!({"type":"ready","plugin_version":env!("CARGO_PKG_VERSION"),"capabilities":{"derived_file":true}}))?;
                } else {
                    out.frame(json!({"type":"error","code":"INVALID_CONFIG","message":"valid private outputDirectory and bounded maxInputBytes required","recoverable":false}))?;
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                staged_path,
                metadata,
            }) => {
                let source = metadata
                    .get("source_path")
                    .or_else(|| metadata.get("sourcePath"))
                    .and_then(Value::as_str);
                let Some((root, limit)) = active.as_ref() else {
                    out.frame(json!({"type":"error","code":"PROTOCOL_ERROR","message":"start required","recoverable":false}))?;
                    continue;
                };
                let Some(source) =
                    source.filter(|s| s.len() <= 4096 && !s.chars().any(char::is_control))
                else {
                    out.frame(json!({"type":"error","code":"INVALID_INPUT","message":"canonical source provenance required","recoverable":false}))?;
                    continue;
                };
                if input_id.len() > 256 || input_id.chars().any(char::is_control) {
                    return Err(io::Error::other("invalid input id"));
                }
                out.frame(json!({"type":"progress","input_id":input_id,"completed":0,"message":"Validating MFT records and resident evidence"}))?;
                match recover_path(&staged_path, *limit, &cancelled) {
                    Ok(result) => {
                        let mut count = 0;
                        let prefix = format!("{:x}", Sha256::digest(input_id.as_bytes()));
                        for file in &result.files {
                            if cancelled.load(Ordering::Relaxed) {
                                return Err(io::Error::other("cancelled"));
                            }
                            let name = file
                                .original_path
                                .rsplit('/')
                                .next()
                                .ok_or_else(|| io::Error::other("missing filename"))?;
                            let directory_name =
                                format!("{}-record-{}", &prefix[..16], file.record_number);
                            let directory = root.join(&directory_name);
                            let mut builder = fs::DirBuilder::new();
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::DirBuilderExt;
                                builder.mode(0o700);
                            }
                            builder.create(&directory)?;
                            let path = directory.join(name);
                            let mut options = OpenOptions::new();
                            options.write(true).create_new(true);
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::OpenOptionsExt;
                                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                            }
                            let mut target = options.open(&path)?;
                            target.write_all(&file.resident.bytes)?;
                            target.sync_all()?;
                            drop(target);
                            let metadata = file.metadata();
                            out.frame(json!({"type":"artifact","input_id":input_id,"artifact":{
                                "type":"file.resident_recovery","category":"file","sensitivity":"private","attributes":metadata,
                                "provenance":{"source":source,"parser":ID,"parserVersion":"martyrdom-ntfs-resident-recovery/1",
                                    "sourceSha256":result.source_sha256,"byteOffset":file.record_number*file.record_size as u64,"byteLength":file.record_size,"schemaVersion":"1"}}}))?;
                            out.frame(json!({"type":"derived_file","input_id":input_id,"path":path,"name":name,
                                "relative_path":format!("{directory_name}/{name}"),"relationship":"recovered_resident_file",
                                "size":file.resident.bytes.len(),"sha256":file.sha256(),"parent_container":metadata,
                                "source_offset":file.record_number*file.record_size as u64,"source_length":file.record_size}))?;
                            count += 1;
                        }
                        let warnings = u64::from(result.invalid_file_records > 0)
                            + u64::from(result.rejected_paths > 0);
                        if result.invalid_file_records > 0 {
                            out.frame(json!({"type":"warning","input_id":input_id,"code":"INVALID_MFT_RECORDS","message":format!("{} malformed FILE records were rejected",result.invalid_file_records)}))?;
                        }
                        if result.rejected_paths > 0 {
                            out.frame(json!({"type":"warning","input_id":input_id,"code":"UNVERIFIED_PARENT_PATH","message":format!("{} candidates lacked an unambiguous validated Protect path",result.rejected_paths)}))?;
                        }
                        out.frame(json!({"type":"complete","input_id":input_id,"stats":{"recordsScanned":result.records_scanned,"artifacts":count,"derived_files":count,"warnings":warnings,"sourceSha256":result.source_sha256,"decrypted":false}}))?;
                    }
                    Err(message) => {
                        out.frame(json!({"type":"error","input_id":input_id,"code":"MFT_RECOVERY_REJECTED","message":message,"recoverable":false}))?;
                        return Err(io::Error::other("MFT recovery rejected"));
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => {
                active = None;
                out.frame(json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid or oversized control frame","recoverable":false}))?;
            }
        }
    }
    Ok(())
}
