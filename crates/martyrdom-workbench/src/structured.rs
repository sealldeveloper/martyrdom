//! Headless structured preview dispatch for NTFS $I30, Finder metadata,
//! property lists, main-file-only SQLite databases, and UDIF disk image trailers.
use martyrdom_api::{
    NativeCore,
    models::{FileQuery, FileRecord},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;

type Result<T> = std::result::Result<T, String>;

const MAX_STRUCTURED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StructuredKind {
    DirectoryIndex,
    Finder,
    Plist,
    Sqlite,
    DiskImage,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredPreview {
    pub kind: StructuredKind,
    pub label: String,
    pub value: Value,
}

pub fn kind(name: &str, mime: &str) -> Option<StructuredKind> {
    let n = name.to_ascii_lowercase();
    if matches!(
        n.as_str(),
        "$i30" | "$i30:$index_allocation" | "$i30:$index_root"
    ) {
        return Some(StructuredKind::DirectoryIndex);
    }
    if n.starts_with("._") || n == ".ds_store" {
        return Some(StructuredKind::Finder);
    }
    if n.starts_with('.') && n.ends_with(".dmg") {
        return Some(StructuredKind::DiskImage);
    }
    match n.rsplit('.').next()? {
        "plist" => Some(StructuredKind::Plist),
        "db" | "db3" | "sqlite" | "sqlite3" => Some(StructuredKind::Sqlite),
        _ => match mime.split(';').next()? {
            "application/x-plist"
            | "application/x-apple-binary-plist"
            | "text/x-apple-plist+xml" => Some(StructuredKind::Plist),
            "application/x-sqlite3" | "application/vnd.sqlite3" => Some(StructuredKind::Sqlite),
            _ => None,
        },
    }
}

pub fn supports(name: &str, mime: &str) -> bool {
    kind(name, mime).is_some()
}

pub fn load(core: &NativeCore, file: &FileRecord, cap: u64) -> Result<StructuredPreview> {
    load_with_limits(core, file, cap, MAX_STRUCTURED_BYTES)
}

pub fn load_preview(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    max_bytes: u64,
) -> Result<StructuredPreview> {
    if max_bytes == 0 {
        return Err("Empty file or byte reads disabled".into());
    }
    let file = lookup_file(core, case_id, file_id)?;
    let limit = max_bytes.min(MAX_STRUCTURED_BYTES);
    load_with_limits(core, &file, max_bytes, limit)
}

fn lookup_file(core: &NativeCore, case_id: &str, file_id: &str) -> Result<FileRecord> {
    if file_id.is_empty() {
        return Err("File ID is required".into());
    }
    let mut cursor = None;
    let mut seen = HashSet::new();
    loop {
        let page = core
            .list_files(
                case_id,
                FileQuery {
                    cursor: cursor.take(),
                    limit: Some(500),
                    ..Default::default()
                },
            )
            .map_err(|e| format!("Cannot look up file: {e}"))?;
        if let Some(file) = page.items.into_iter().find(|f| f.id == file_id) {
            return Ok(file);
        }
        let Some(next) = page.next_cursor else {
            return Err(format!("File not found: {file_id}"));
        };
        if next.is_empty() || !seen.insert(next.clone()) {
            return Err("Invalid file listing cursor".into());
        }
        cursor = Some(next);
    }
}

fn load_with_limits(
    core: &NativeCore,
    file: &FileRecord,
    chunk_cap: u64,
    total_cap: u64,
) -> Result<StructuredPreview> {
    let size = file.size.ok_or("Unknown file size")?;
    let k = kind(&file.name, &file.mime_type).ok_or("Unsupported format")?;
    if size == 0 || chunk_cap == 0 || total_cap == 0 {
        return Err("Empty file or byte reads disabled".into());
    }
    let start = if k == StructuredKind::DiskImage {
        size.saturating_sub(512)
    } else {
        0
    };
    if size - start > total_cap.min(MAX_STRUCTURED_BYTES) {
        return Err("Structured preview exceeds size limit · use Hex".into());
    }
    let mut bytes = Vec::with_capacity((size - start) as usize);
    let mut offset = start;
    while offset < size {
        let length = (size - offset).min(chunk_cap).min(1024 * 1024);
        let part = core
            .read_file_range(&file.case_id, &file.id, offset, length)
            .map_err(|e| e.to_string())?;
        if part.total != size
            || part.offset != offset
            || part.bytes.is_empty()
            || part.bytes.len() as u64 > length
        {
            return Err("Inconsistent evidence range".into());
        }
        offset += part.bytes.len() as u64;
        bytes.extend(part.bytes);
    }
    let (label, value) = match k {
        StructuredKind::DirectoryIndex => ("NTFS directory index", crate::i30::parse(&bytes)?),
        StructuredKind::Finder => (
            "Finder metadata",
            crate::finder_preview::parse(&file.name, &bytes)?,
        ),
        StructuredKind::Sqlite => (
            "SQLite · main database only",
            crate::sqlite_preview::parse(&bytes)?,
        ),
        StructuredKind::Plist => ("Property list", plist_tree(&bytes)?),
        StructuredKind::DiskImage => {
            if bytes.len() != 512 || !bytes.starts_with(b"koly") {
                return Err("No UDIF trailer · use Hex".into());
            }
            let number = |i| u64::from_be_bytes(bytes[i..i + 8].try_into().unwrap());
            (
                "Hidden disk image",
                json!({
                    "File": file.name,
                    "Size (bytes)": size,
                    "Format": "Apple UDIF",
                    "Data fork bytes": number(32),
                    "Sector count": number(492)
                }),
            )
        }
    };
    Ok(StructuredPreview {
        kind: k,
        label: label.to_owned(),
        value,
    })
}

pub fn parse_plist(bytes: &[u8]) -> Result<Value> {
    plist_tree(bytes)
}

fn plist_tree(bytes: &[u8]) -> Result<Value> {
    use plist::stream::{Event, Reader};
    let mut stack: Vec<(Value, Option<String>)> = Vec::new();
    let mut root = None;
    let mut budget = 4usize * 1024 * 1024;
    for (i, event) in Reader::new(std::io::Cursor::new(bytes)).enumerate() {
        if i >= 50000 || stack.len() > 60 {
            return Err("Property list exceeds preview complexity".into());
        }
        let v = match event.map_err(|_| "Invalid property list")? {
            Event::StartArray(_) => {
                stack.push((json!([]), None));
                continue;
            }
            Event::StartDictionary(_) => {
                stack.push((json!({}), None));
                continue;
            }
            Event::EndCollection => {
                let (v, key) = stack.pop().ok_or("Unmatched container")?;
                if key.is_some() {
                    return Err("Missing value".into());
                }
                v
            }
            Event::String(s) => {
                budget = budget
                    .checked_sub(s.len())
                    .ok_or("Expanded property list too large")?;
                Value::String(s.into_owned())
            }
            Event::Data(d) => json!(format!("Binary data · {} bytes", d.len())),
            Event::Date(d) => json!(d.to_xml_format()),
            Event::Uid(u) => json!(format!("UID {}", u.get())),
            Event::Integer(n) => {
                if let Some(u) = n.as_unsigned() {
                    json!(u)
                } else {
                    json!(n.as_signed())
                }
            }
            Event::Boolean(b) => json!(b),
            Event::Real(n) => json!(n),
            _ => return Err("Unsupported property list value".into()),
        };
        match stack.last_mut() {
            Some((Value::Array(a), _)) => a.push(v),
            Some((Value::Object(o), key)) => {
                if let Some(k) = key.take() {
                    let sensitive = [
                        "password",
                        "token",
                        "secret",
                        "privatekey",
                        "credential",
                        "cookie",
                    ]
                    .iter()
                    .any(|s| k.to_ascii_lowercase().contains(s));
                    o.insert(k, if sensitive { json!("Hidden") } else { v });
                } else {
                    *key = Some(v.as_str().ok_or("Invalid dictionary key")?.to_owned())
                }
            }
            None if root.is_none() => root = Some(v),
            _ => return Err("Invalid property list structure".into()),
        }
    }
    if !stack.is_empty() {
        return Err("Incomplete property list".into());
    }
    root.ok_or("Empty property list".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_and_xml_properties() {
        let v = plist::Value::from_reader_xml(
            &b"<plist version=\"1.0\"><dict><key>Items</key><array><integer>7</integer></array><key>Password</key><string>fixture</string></dict></plist>"[..],
        )
        .unwrap();
        for binary in [true, false] {
            let mut b = Vec::new();
            if binary {
                v.to_writer_binary(&mut b).unwrap()
            } else {
                v.to_writer_xml(&mut b).unwrap()
            };
            assert_eq!(
                plist_tree(&b).unwrap(),
                json!({"Items":[7],"Password":"Hidden"})
            );
        }
    }
}
