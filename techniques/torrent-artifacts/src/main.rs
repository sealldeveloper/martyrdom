use martyrdom_recovery::{Input, Result, hex, run};
use serde_json::json;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::BTreeMap;
// Retain original byte ranges: re-serializing info can change its hash.
#[derive(Default)]
struct Node<'a> {
    raw: &'a [u8],
    bytes: Option<&'a [u8]>,
    num: Option<i64>,
    map: BTreeMap<&'a [u8], Node<'a>>,
    list: Vec<Node<'a>>,
}
fn parse<'a>(b: &mut &'a [u8], depth: usize, left: &mut usize) -> Result<Node<'a>> {
    if depth > 48 || *left == 0 {
        return Err("Bencode complexity limit".into());
    }
    *left -= 1;
    let src = *b;
    let mut node = Node::default();
    let kind = *src.first().ok_or("Missing token")?;
    match kind {
        b'd' | b'l' => {
            *b = &src[1..];
            while b.first() != Some(&b'e') {
                if kind == b'd' {
                    let k = parse(b, depth + 1, left)?
                        .bytes
                        .ok_or("Invalid dictionary key")?;
                    if node.map.insert(k, parse(b, depth + 1, left)?).is_some() {
                        return Err("Duplicate dictionary key".into());
                    }
                } else {
                    node.list.push(parse(b, depth + 1, left)?);
                }
            }
            *b = &b[1..]
        }
        b'i' => {
            let end = src
                .iter()
                .take(23)
                .position(|&x| x == b'e')
                .ok_or("Invalid integer")?;
            node.num = Some(std::str::from_utf8(&src[1..end])?.parse()?);
            *b = &src[end + 1..]
        }
        b'0'..=b'9' => {
            let end = src
                .iter()
                .take(12)
                .position(|&x| x == b':')
                .ok_or("Bad length")?;
            let n = std::str::from_utf8(&src[..end])?.parse::<usize>()?;
            let value = src[end + 1..].get(..n).ok_or("Short string")?;
            node.bytes = Some(value);
            *b = &src[end + 1 + n..]
        }
        _ => return Err("Invalid bencode".into()),
    }
    node.raw = &src[..src.len() - b.len()];
    Ok(node)
}
impl Node<'_> {
    fn get(&self, k: &str) -> Option<&Self> {
        self.map.get(k.as_bytes())
    }
    fn text(&self, k: &str) -> Option<&str> {
        let b = self.get(k)?.bytes?;
        if b.len() > 8192 {
            return None;
        }
        std::str::from_utf8(b).ok()
    }
    fn number(&self, k: &str) -> Option<i64> {
        self.get(k)?.num
    }
}
fn time(t: Option<i64>) -> Option<String> {
    chrono::DateTime::from_timestamp(t.filter(|&x| x > 0)?, 0).map(|v| v.to_rfc3339())
}
fn resume(i: &mut Input, r: &Node, key: Option<&[u8]>) -> Result {
    let mut attrs = json!({});
    for name in [
        "save_path",
        "qBt-savePath",
        "destination",
        "path",
        "name",
        "magnet_uri",
        "magnetURI",
        "url",
    ] {
        if let Some(s) = r.text(name) {
            attrs[name] = json!(s)
        }
    }
    for name in [
        "added_time",
        "added-date",
        "added_on",
        "completed_time",
        "completed_on",
        "done-date",
        "total_downloaded",
        "total_uploaded",
        "downloaded",
        "uploaded",
        "paused",
        "active_time",
    ] {
        if let Some(n) = r.number(name) {
            attrs[name] = json!(n)
        }
    }
    if let Some(hash) = r
        .get("info-hash")
        .and_then(|n| n.bytes)
        .filter(|h| h.len() == 20)
    {
        attrs["info_hash"] = json!(hex(hash))
    }
    if attrs != json!({}) {
        i.record(
            "torrent.resume",
            "Recent Activity",
            time(
                r.number("added_time")
                    .or(r.number("added-date"))
                    .or(r.number("added_on")),
            ),
            attrs,
            json!({"key":key.map(|k|String::from_utf8_lossy(&k[..k.len().min(1024)]))}),
        )?
    }
    Ok(())
}
fn main() -> Result {
    run(|i| {
        if i.path.metadata()?.len() > 64 << 20 {
            return Err("Torrent input too large".into());
        }
        let data = std::fs::read(&i.path)?;
        let mut bytes = &data[..];
        let root = parse(&mut bytes, 0, &mut 250000)?;
        if !bytes.is_empty() || root.raw.first() != Some(&b'd') {
            return Err("Expected one bencoded dictionary".into());
        }
        if let Some(info) = root.get("info").filter(|x| x.raw.first() == Some(&b'd')) {
            let mut attrs = json!({"name":info.text("name.utf-8").or(info.text("name")),"creation_date":root.number("creation date"),"piece_length":info.number("piece length"),"length":info.number("length"),"file_count":info.get("files").map(|f|f.list.len())});
            if info.number("meta version") == Some(2) {
                attrs["info_hash_v2"] = json!(hex(&Sha256::digest(info.raw)))
            }
            if info.get("pieces").is_some() {
                attrs["info_hash_v1"] = json!(hex(&Sha1::digest(info.raw)))
            }
            i.record(
                "torrent.metadata",
                "Recent Activity",
                time(root.number("creation date")),
                attrs,
                json!({"byte_offset":info.raw.as_ptr() as usize-data.as_ptr() as usize}),
            )?
        }
        resume(i, &root, None)?;
        for (k, v) in &root.map {
            if !v.map.is_empty() && *k != b"info" {
                resume(i, v, Some(k))?
            }
        }
        Ok(())
    })
}
