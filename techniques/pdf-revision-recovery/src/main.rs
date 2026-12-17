use martyrdom_recovery::{Result, run};
use regex::bytes::Regex;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::LazyLock};

static RE_EOF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"startxref\s+([0-9]{1,10})\s+%%EOF(?:\r\n|\n|\r)?").unwrap());
static RE_PREV: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/Prev\s+([0-9]{1,10})\b").unwrap());
static RE_STREAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d+\s+\d+\s+obj\s*<<[\s\S]{0,512}?/Type\s*/XRef\b").unwrap()
});
static RE_OBJ: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(\d{1,10})\s+(\d{1,5})\s+obj\b").unwrap());
static RE_ENDOBJ: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bendobj\b").unwrap());

fn main() -> Result {
    run(|i| {
        if i.path.metadata()?.len() > 128 << 20 {
            return Err("PDF size limit exceeded".into());
        }
        let b = std::fs::read(&i.path)?;
        if !b.starts_with(b"%PDF-") {
            return Err("Invalid PDF header".into());
        }
        let eof = &*RE_EOF;
        let prev = &*RE_PREV;
        let stream = &*RE_STREAM;
        let obj = &*RE_OBJ;
        let endobj = &*RE_ENDOBJ;
        let mut revisions = HashMap::new();
        let mut last = None;
        let mut boundary = 0;
        for m in eof.captures_iter(&b) {
            let off = std::str::from_utf8(&m[1])?.parse::<usize>()?;
            let marker = m.get(0).unwrap();
            if off < boundary || off >= marker.start() {
                continue;
            }
            let trailer = &b[off..marker.start()];
            if !trailer.starts_with(b"xref") && !stream.is_match(trailer) {
                continue;
            }
            let prior = prev
                .captures(trailer)
                .and_then(|v| std::str::from_utf8(&v[1]).ok()?.parse::<usize>().ok());
            if revisions.len() >= 1024 {
                return Err("Too many revisions".into());
            }
            boundary = marker.end();
            revisions.insert(off, (prior, boundary));
            last = Some(off);
        }
        let mut chain = vec![];
        while let Some(off) = last {
            let Some((prior, end)) = revisions.remove(&off) else {
                i.warn("Missing or cyclic previous cross-reference");
                break;
            };
            chain.push((off, end));
            last = prior;
        }
        if chain.is_empty() {
            return Err("No supported PDF revision boundaries".into());
        }
        let mut known = HashMap::new();
        let mut start = 0;
        let mut digest = Sha256::new();
        for (n, (xref, end)) in chain.into_iter().rev().enumerate() {
            i.check()?;
            let rev = n + 1;
            digest.update(&b[start..end]);
            i.record("pdf.revision","File Analysis",None,json!({"revision":rev,"startxref":xref,"end_exclusive":end,"appended_from":start,"prefix_sha256":format!("{:x}",digest.clone().finalize())}),json!({"byte_offset":0}))?;
            let mut cursor = start;
            while let Some(c) = obj.captures_at(&b[..xref], cursor) {
                let m = c.get(0).unwrap();
                let Some(stop) = endobj.find_at(&b[..xref], m.end()) else {
                    break;
                };
                cursor = stop.end();
                let key = format!(
                    "{} {}",
                    std::str::from_utf8(&c[1])?,
                    std::str::from_utf8(&c[2])?
                );
                let body = &b[m.start()..cursor];
                let hash = format!("{:x}", Sha256::digest(body));
                let old = known.insert(key.clone(), hash.clone());
                let preview = String::from_utf8_lossy(&body[..body.len().min(2048)]);
                i.record("pdf.object","File Analysis",None,json!({"revision":rev,"object":key,"sha256":hash,"prior_sha256":old,"preview":preview,"end_exclusive":cursor}),json!({"byte_offset":m.start()}))?
            }
            start = end;
        }
        Ok(())
    })
}
