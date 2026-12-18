//! Shared bounded, read-only recovery worker protocol.
use serde_json::Value;
use std::{
    io::{self, BufRead, BufWriter, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};
pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
pub static CANCEL: AtomicBool = AtomicBool::new(false);
const MAX_RETAINED_BUF_CAP: usize = 64 * 1024;
pub struct Input {
    pub path: PathBuf,
    pub source: String,
    pub companions: Vec<PathBuf>,
    id: String,
    count: usize,
    warnings: usize,
    remaining: usize,
    out: BufWriter<io::StdoutLock<'static>>,
    buf: Vec<u8>,
}
pub fn hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize]);
        out.push(LUT[(b & 0x0f) as usize]);
    }
    // SAFETY: LUT contains only ASCII hex digits.
    unsafe { String::from_utf8_unchecked(out) }
}
fn prepare_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > MAX_RETAINED_BUF_CAP {
        *buf = Vec::new();
    } else {
        buf.clear();
    }
}
fn format_warning_line(buf: &mut Vec<u8>, input_id: &str, message: &str) -> serde_json::Result<()> {
    prepare_buf(buf);
    buf.extend_from_slice(br#"{"code":"RECOVERY_WARNING","input_id":"#);
    serde_json::to_writer(&mut *buf, input_id)?;
    buf.extend_from_slice(br#","message":"#);
    serde_json::to_writer(&mut *buf, message)?;
    buf.extend_from_slice(br#","type":"warning"}"#);
    Ok(())
}
fn format_emit_line(
    buf: &mut Vec<u8>,
    input_id: &str,
    source: &str,
    kind: &str,
    offset: u64,
    attrs: &Value,
) -> serde_json::Result<()> {
    prepare_buf(buf);
    buf.extend_from_slice(br#"{"artifact":{"attributes":"#);
    serde_json::to_writer(&mut *buf, attrs)?;
    buf.extend_from_slice(br#","category":"Recovery","provenance":{"byte_offset":"#);
    serde_json::to_writer(&mut *buf, &offset)?;
    buf.extend_from_slice(br#","source":"#);
    serde_json::to_writer(&mut *buf, source)?;
    buf.extend_from_slice(br#"},"sensitivity":"sensitive","type":"#);
    serde_json::to_writer(&mut *buf, kind)?;
    buf.extend_from_slice(br#"},"input_id":"#);
    serde_json::to_writer(&mut *buf, input_id)?;
    buf.extend_from_slice(br#","type":"artifact"}"#);
    Ok(())
}
fn format_record_line(
    buf: &mut Vec<u8>,
    input_id: &str,
    kind: &str,
    category: &str,
    timestamp: Option<&str>,
    attrs: &Value,
    provenance: &Value,
) -> serde_json::Result<()> {
    prepare_buf(buf);
    buf.extend_from_slice(br#"{"artifact":{"attributes":"#);
    serde_json::to_writer(&mut *buf, attrs)?;
    buf.extend_from_slice(br#","category":"#);
    serde_json::to_writer(&mut *buf, category)?;
    buf.extend_from_slice(br#","provenance":"#);
    serde_json::to_writer(&mut *buf, provenance)?;
    buf.extend_from_slice(br#","sensitivity":"sensitive""#);
    if let Some(t) = timestamp {
        buf.extend_from_slice(br#","timestamp":"#);
        serde_json::to_writer(&mut *buf, t)?;
    }
    buf.extend_from_slice(br#","type":"#);
    serde_json::to_writer(&mut *buf, kind)?;
    buf.extend_from_slice(br#"},"input_id":"#);
    serde_json::to_writer(&mut *buf, input_id)?;
    buf.extend_from_slice(br#","type":"artifact"}"#);
    Ok(())
}
fn format_complete_line(
    buf: &mut Vec<u8>,
    input_id: &str,
    artifacts: usize,
    warnings: usize,
    partial: bool,
) -> serde_json::Result<()> {
    prepare_buf(buf);
    buf.extend_from_slice(br#"{"input_id":"#);
    serde_json::to_writer(&mut *buf, input_id)?;
    buf.extend_from_slice(br#","stats":{"artifacts":"#);
    serde_json::to_writer(&mut *buf, &artifacts)?;
    buf.extend_from_slice(br#","partial":"#);
    buf.extend_from_slice(if partial { b"true" } else { b"false" });
    buf.extend_from_slice(br#","warnings":"#);
    serde_json::to_writer(&mut *buf, &warnings)?;
    buf.extend_from_slice(br#"},"type":"complete"}"#);
    Ok(())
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
            if format_warning_line(&mut self.buf, &self.id, message).is_ok() {
                self.buf.push(b'\n');
                let _ = self.out.write_all(&self.buf);
            }
            self.warnings += 1;
        }
    }
    fn commit_artifact_line(&mut self) -> Result {
        let line_len = self.buf.len();
        if line_len > self.remaining {
            return Err("Recovery output limit reached; results incomplete".into());
        }
        self.remaining = self.remaining.saturating_sub(line_len);
        self.count += 1;
        self.buf.push(b'\n');
        self.out.write_all(&self.buf)?;
        Ok(())
    }
    pub fn emit(&mut self, kind: &str, offset: u64, attrs: Value) -> Result {
        self.check()?;
        format_emit_line(&mut self.buf, &self.id, &self.source, kind, offset, &attrs)?;
        self.commit_artifact_line()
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
        provenance["source"] = Value::String(self.source.clone());
        format_record_line(
            &mut self.buf,
            &self.id,
            kind,
            category,
            timestamp.as_deref(),
            &attrs,
            &provenance,
        )?;
        self.commit_artifact_line()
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
    let mut out = BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    let mut buf = Vec::new();
    let mut started = false;
    for v in rx {
        match v["type"].as_str() {
            Some("start") if v["protocol"] == "martyrdom.plugin/v1" => {
                started = true;
                out.write_all(b"{\"plugin_version\":\"0.1.0\",\"type\":\"ready\"}\n")?;
                out.flush()?;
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
                    remaining: usize::MAX,
                    out,
                    buf,
                };
                let result = if i.path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                    parse(&mut i)
                } else {
                    Err("Expected staged regular file".into())
                };
                if let Err(ref e) = result {
                    i.warn(&e.to_string())
                }
                out = i.out;
                buf = i.buf;
                format_complete_line(&mut buf, &i.id, i.count, i.warnings, result.is_err())?;
                buf.push(b'\n');
                out.write_all(&buf)?;
                out.flush()?;
            }
            Some("finish") => {
                out.flush()?;
                break;
            }
            _ => {
                let _ = out.flush();
                return Err("Invalid recovery command".into());
            }
        }
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hex_matches_lowercase_format() {
        let all: Vec<u8> = (0..=255).collect();
        let expected: String = all.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex(&all), expected);
        assert_eq!(hex(&[]), "");
    }

    #[test]
    fn formatted_frames_match_json_macro_byte_for_byte() {
        let mut buf = Vec::new();
        let id = "in\"1\\λ\n";
        let source = "/case/a\"b\\c";

        format_warning_line(&mut buf, id, "msg\n\"\\").unwrap();
        assert_eq!(
            String::from_utf8(buf.clone()).unwrap(),
            json!({"type":"warning","input_id":id,"code":"RECOVERY_WARNING","message":"msg\n\"\\"})
                .to_string()
        );

        let attrs = json!({"z": 1, "a": "ok"});
        format_emit_line(&mut buf, id, source, "test.kind", 42, &attrs).unwrap();
        assert_eq!(
            String::from_utf8(buf.clone()).unwrap(),
            json!({
                "type":"artifact",
                "input_id":id,
                "artifact":{
                    "type":"test.kind",
                    "category":"Recovery",
                    "sensitivity":"sensitive",
                    "attributes":attrs,
                    "provenance":{"byte_offset":42,"source":source}
                }
            })
            .to_string()
        );

        let mut prov = json!({"extra": true});
        prov["source"] = json!(source);
        format_record_line(
            &mut buf,
            id,
            "k",
            "Cat",
            Some("2026-01-01T00:00:00Z"),
            &attrs,
            &prov,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(buf.clone()).unwrap(),
            json!({
                "type":"artifact",
                "input_id":id,
                "artifact":{
                    "type":"k",
                    "category":"Cat",
                    "sensitivity":"sensitive",
                    "timestamp":"2026-01-01T00:00:00Z",
                    "attributes":attrs,
                    "provenance":prov
                }
            })
            .to_string()
        );

        format_complete_line(&mut buf, id, 12, 3, true).unwrap();
        assert_eq!(
            String::from_utf8(buf.clone()).unwrap(),
            json!({"type":"complete","input_id":id,"stats":{"artifacts":12,"warnings":3,"partial":true}})
                .to_string()
        );
    }
}
