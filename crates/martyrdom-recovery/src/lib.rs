//! Shared bounded, read-only recovery worker protocol.
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};
pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
pub static CANCEL: AtomicBool = AtomicBool::new(false);
pub struct Input {
    pub path: PathBuf,
    pub source: String,
    pub companions: Vec<PathBuf>,
    id: String,
    count: usize,
    warnings: usize,
    remaining: usize,
}
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(2 * bytes.len());
    for b in bytes {
        write!(s, "{b:02x}").unwrap()
    }
    s
}
impl Input {
    pub fn check(&self) -> Result {
        if CANCEL.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        Ok(())
    }
    pub fn warn(&mut self, message: &str) {
        if self.warnings < 64 {
            println!(
                "{}",
                json!({"type":"warning","input_id":self.id,"code":"RECOVERY_WARNING","message":message})
            );
            self.warnings += 1;
        }
    }
    pub fn emit(&mut self, kind: &str, offset: u64, attrs: Value) -> Result {
        self.record(kind, "Recovery", None, attrs, json!({"byte_offset":offset}))
    }
    pub fn record(
        &mut self,
        kind: &str,
        category: &str,
        timestamp: Option<String>,
        attrs: Value,
        mut provenance: Value,
    ) -> Result {
        self.check()?;
        provenance["source"] = json!(self.source);
        let mut artifact = json!({"type":kind,"category":category,"sensitivity":"sensitive","attributes":attrs,"provenance":provenance});
        if let Some(t) = timestamp {
            artifact["timestamp"] = json!(t)
        }
        let line = json!({"type":"artifact","input_id":self.id,"artifact":artifact}).to_string();
        if line.len() > self.remaining || self.count >= 50000 {
            return Err("Recovery output limit reached; results incomplete".into());
        }
        self.remaining -= line.len();
        self.count += 1;
        println!("{line}");
        Ok(())
    }
}
pub fn run(parse: fn(&mut Input) -> Result) -> Result {
    let (tx, rx) = mpsc::sync_channel(16);
    std::thread::spawn(move || {
        for line in io::stdin()
            .lock()
            .lines()
            .map_while(std::result::Result::ok)
        {
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                break;
            };
            if v["type"] == "cancel" {
                CANCEL.store(true, Ordering::Relaxed);
                break;
            }
            if tx.send(v).is_err() {
                break;
            }
        }
    });
    let mut started = false;
    for v in rx {
        match v["type"].as_str() {
            Some("start") if v["protocol"] == "martyrdom.plugin/v1" => {
                started = true;
                println!("{}", json!({"type":"ready","plugin_version":"0.1.0"}))
            }
            Some("input") if started => {
                let path = v["staged_path"].as_str().ok_or("missing path")?;
                let mut i = Input {
                    path: path.into(),
                    companions: serde_json::from_value(v["companions"].clone()).unwrap_or_default(),
                    source: v["metadata"]["source_path"].as_str().unwrap_or(path).into(),
                    id: v["input_id"].as_str().ok_or("missing id")?.into(),
                    count: 0,
                    warnings: 0,
                    remaining: 60 << 20,
                };
                let result = if i.path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                    parse(&mut i)
                } else {
                    Err("Expected staged regular file".into())
                };
                if let Err(ref e) = result {
                    i.warn(&e.to_string())
                }
                println!(
                    "{}",
                    json!({"type":"complete","input_id":i.id,"stats":{"artifacts":i.count,"warnings":i.warnings,"partial":result.is_err()}})
                );
            }
            Some("finish") => break,
            _ => return Err("Invalid recovery command".into()),
        }
        io::stdout().flush()?;
    }
    Ok(())
}
