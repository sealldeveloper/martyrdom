use martyrdom_recovery::{Input, Result, run};
use serde_json::json;
fn event(i: &mut Input, xml: &str) -> Result {
    let doc = roxmltree::Document::parse(xml)?;
    let get = |name: &str| {
        doc.descendants()
            .find(|n| n.has_tag_name(name))
            .and_then(|n| n.text())
    };
    if get("EventID") != Some("307") {
        return Ok(());
    }
    let time = doc
        .descendants()
        .find(|n| n.has_tag_name("TimeCreated"))
        .and_then(|n| n.attribute("SystemTime"))
        .map(str::to_owned);
    i.record("print.job","Windows",time,json!({"job_id":get("Param1"),"document":get("Param2"),"user":get("Param3"),"computer":get("Param4"),"printer":get("Param5"),"port":get("Param6"),"bytes":get("Param7"),"pages":get("Param8")}),json!({"event_id":307,"record":get("EventRecordID")}))
}
fn main() -> Result {
    run(|i| {
        let path = i.path.clone();
        let ext = path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        if ext == "evtx" {
            let mut parser = evtx::EvtxParser::from_path(&path)?;
            for r in parser.records() {
                i.check()?;
                match r {
                    Ok(row) => event(i, &row.data)?,
                    Err(_) => i.warn("Skipped malformed print event"),
                }
            }
            return Ok(());
        }
        if path.metadata()?.len() > 128 << 20 {
            return Err("Spool file too large".into());
        }
        let b = std::fs::read(&path)?;
        let job = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u32>().ok());
        if ext == "shd" {
            let mut strings = vec![];
            let mut run = vec![];
            for pair in b.chunks_exact(2).take(524288) {
                let c = u16::from_le_bytes([pair[0], pair[1]]);
                if c >= 32 {
                    if run.len() < 1024 {
                        run.push(c)
                    }
                } else {
                    if run.len() >= 3
                        && let Ok(text) = String::from_utf16(&run)
                    {
                        strings.push(text)
                    }
                    run.clear();
                    if strings.len() == 64 {
                        break;
                    }
                }
            }
            i.record(
                "print.shadow",
                "Windows",
                None,
                json!({"filename_job_id":job,"utf16_candidates":strings}),
                json!({"byte_offset":0}),
            )
        } else {
            let (format, off) = if let Some(n) = b.windows(5).position(|v| v == b"%PDF-") {
                ("PDF candidate", n)
            } else if b.starts_with(b"%!PS") {
                ("PostScript", 0)
            } else if b.starts_with(b"PK\x03\x04") {
                ("ZIP or XPS", 0)
            } else if b.starts_with(b"\x1b") {
                ("PCL or PJL", 0)
            } else {
                ("unknown", 0)
            };
            let end = if format == "PDF candidate" {
                b.windows(5)
                    .rposition(|v| v == b"%%EOF")
                    .filter(|n| *n > off)
                    .map(|n| n + 5)
            } else {
                Some(b.len())
            };
            let preview = b[off..]
                .split(|v| !v.is_ascii_graphic() && *v != 32)
                .filter(|s| s.len() > 5)
                .take(100)
                .map(|s| String::from_utf8_lossy(&s[..s.len().min(256)]))
                .collect::<Vec<_>>();
            i.record("print.spool","Windows",None,json!({"filename_job_id":job,"format":format,"end_exclusive":end,"text_candidates":preview}),json!({"byte_offset":off}))
        }
    })
}
#[test]
fn sample() {
    let xml = "<Event><System><EventID>307</EventID></System></Event>";
    assert!(roxmltree::Document::parse(xml).is_ok())
}
