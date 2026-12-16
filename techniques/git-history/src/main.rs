use martyrdom_recovery::{Input, Result, hex, run};
use serde_json::json;
use sha1::{Digest, Sha1};
use std::io::Read;
fn oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn time(s: &str) -> Option<String> {
    chrono::DateTime::from_timestamp(s.split_whitespace().rev().nth(1)?.parse().ok()?, 0)
        .map(|v| v.to_rfc3339())
}
fn loose(i: &mut Input, key: &str) -> Result {
    let id = key.replace('/', "");
    if id.len() != 40 || !oid(&id) {
        i.warn("Not a supported SHA-1 loose object");
        return Ok(());
    }
    let mut raw = vec![];
    flate2::read::ZlibDecoder::new(std::fs::File::open(&i.path)?)
        .take((32 << 20) + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > 32 << 20 || format!("{:x}", Sha1::digest(&raw)) != id {
        return Err("Loose object exceeds limit or hash mismatch".into());
    }
    let (header, data) = raw.split_at(raw.iter().position(|&x| x == 0).ok_or("Missing header")?);
    let data = &data[1..];
    let (kind, len) = std::str::from_utf8(header)?
        .split_once(' ')
        .ok_or("Invalid object")?;
    if len.parse::<usize>()? != data.len() {
        return Err("Object size mismatch".into());
    }
    let mut attrs = json!({"object_id":id,"kind":kind,"size":data.len()});
    let mut stamp = None;
    match kind {
        "commit" | "tag" => {
            let text = String::from_utf8_lossy(&data[..data.len().min(65536)]);
            let (meta, msg) = text.split_once("\n\n").unwrap_or((&text, ""));
            attrs["message"] = json!(msg);
            let mut parents = vec![];
            for line in meta.lines() {
                if let Some((k, v)) = line.split_once(' ') {
                    match k {
                        "parent" => parents.push(v),
                        "committer" | "tagger" => {
                            stamp = time(v);
                            attrs[k] = json!(v)
                        }
                        "author" | "tree" | "tag" | "object" => attrs[k] = json!(v),
                        _ => (),
                    }
                }
            }
            attrs["parents"] = json!(parents);
        }
        "tree" => {
            let mut rest = data;
            let mut rows = vec![];
            while !rest.is_empty() {
                if rows.len() == 1024 {
                    i.warn("Tree listing truncated");
                    break;
                }
                let n = rest
                    .iter()
                    .position(|&c| c == 0)
                    .ok_or("Invalid tree entry")?;
                let entry = String::from_utf8_lossy(&rest[..n]);
                let (mode, name) = entry.split_once(' ').ok_or("Invalid tree mode")?;
                let hash = rest.get(n + 1..n + 21).ok_or("Short tree entry")?;
                rows.push(json!({"name":name,"mode":mode,"id":hex(hash)}));
                rest = &rest[n + 21..];
            }
            attrs["entries"] = json!(rows)
        }
        "blob" => {
            let preview = &data[..data.len().min(32768)];
            if !preview.contains(&0) {
                attrs["text"] = json!(String::from_utf8_lossy(preview));
                attrs["truncated"] = json!(preview.len() < data.len())
            }
        }
        _ => return Err("Unknown Git object".into()),
    }
    i.record(
        "git.object",
        "Recent Activity",
        stamp,
        attrs,
        json!({"byte_offset":0}),
    )
}
fn main() -> Result {
    run(|i| {
        let source = i.source.replace('\\', "/");
        let Some((repo, path)) = source.rsplit_once(".git/") else {
            return Ok(());
        };
        if i.path.metadata()?.len() > 64 << 20 {
            return Err("Git input too large".into());
        }
        if let Some(key) = path.strip_prefix("objects/") {
            return loose(i, key);
        }
        let bytes = std::fs::read(&i.path)?;
        for (n, line) in bytes.split(|&x| x == 10).enumerate() {
            i.check()?;
            if line.len() > 65536 {
                i.warn("Skipped long Git record");
                continue;
            }
            let text = String::from_utf8_lossy(line);
            let text = text.trim_end();
            if text.is_empty() || text.starts_with(['#', '^']) {
                continue;
            }
            let prov = json!({"line":n+1});
            if let Some(reference) = path.strip_prefix("logs/") {
                let (head, msg) = text.split_once('\t').unwrap_or((text, ""));
                let mut parts = head.splitn(3, ' ');
                if let (Some(old), Some(new), Some(actor)) =
                    (parts.next(), parts.next(), parts.next())
                    && oid(old)
                    && oid(new)
                {
                    i.record("git.reflog","Recent Activity",time(actor),json!({"repository":repo,"ref":reference,"old_id":old,"new_id":new,"actor":actor,"message":msg}),prov)?
                }
            } else {
                let (target, reference) = if path == "packed-refs" {
                    text.split_once(' ').unwrap_or(("", ""))
                } else {
                    (text, path)
                };
                if oid(target) || target.starts_with("ref: refs/") {
                    i.record(
                        "git.ref",
                        "Recent Activity",
                        None,
                        json!({"repository":repo,"ref":reference,"target":target}),
                        prov,
                    )?
                }
            }
        }
        Ok(())
    })
}
