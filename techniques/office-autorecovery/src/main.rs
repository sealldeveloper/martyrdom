use martyrdom_recovery::{Input, Result, run};
use serde_json::json;
use std::io::{Read, Seek, SeekFrom};
fn content(i: &mut Input, name: &str, text: &str) -> Result {
    if text.trim().is_empty() {
        return Ok(());
    }
    let end = text.floor_char_boundary(65536);
    i.record(
        "office.content",
        "File Analysis",
        None,
        json!({"text":&text[..end],"truncated":end<text.len()}),
        json!({"member":name}),
    )
}
fn main() -> Result {
    run(|i| {
        let mut file = std::fs::File::open(&i.path)?;
        let size = file.metadata()?.len();
        if size > 64 << 20 {
            return Err("Recovery file exceeds limit".into());
        }
        let mut header = [0; 8];
        file.read_exact(&mut header)?;
        file.seek(SeekFrom::Start(0))?;
        let name = i.source.rsplit(['/', '\\']).next().unwrap_or_default();
        let hint = name
            .strip_prefix("AutoRecovery save of ")
            .or_else(|| name.strip_prefix("Backup of "))
            .map(str::to_owned);
        let kind = if header.starts_with(b"PK\x03\x04") {
            "ZIP"
        } else if header == [208, 207, 17, 224, 161, 177, 26, 225] {
            "Compound File"
        } else if name.starts_with("~$") {
            "owner file"
        } else {
            "unrecognized"
        };
        i.record(
            "office.recovery",
            "File Analysis",
            None,
            json!({"container":kind,"filename_hint":hint,"size":size}),
            json!({"byte_offset":0}),
        )?;
        match kind {
            "ZIP" => {
                let mut zip = zip::ZipArchive::new(file)?;
                let mut remaining = 16 << 20;
                if zip.len() > 4096 {
                    return Err("Too many archive members".into());
                }
                for n in 0..zip.len() {
                    i.check()?;
                    let f = zip.by_index(n)?;
                    let path = f.name().to_owned();
                    if !matches!(
                        path.as_str(),
                        "word/document.xml" | "xl/sharedStrings.xml" | "docProps/core.xml"
                    ) && !path.starts_with("ppt/slides/slide")
                        && !path.starts_with("xl/worksheets/sheet")
                    {
                        continue;
                    }
                    let mut s = String::new();
                    let len = f.take(remaining.min(4 << 20) + 1).read_to_string(&mut s)? as u64;
                    if len > remaining || len > 4 << 20 {
                        return Err("Office XML limit reached".into());
                    }
                    remaining -= len;
                    let doc = roxmltree::Document::parse_with_options(
                        &s,
                        roxmltree::ParsingOptions {
                            nodes_limit: 150000,
                            ..Default::default()
                        },
                    )?;
                    let text = doc
                        .descendants()
                        .filter(|node| {
                            node.is_text()
                                && node.parent_element().is_some_and(|p| {
                                    path == "docProps/core.xml"
                                        || matches!(p.tag_name().name(), "t" | "v" | "f")
                                })
                        })
                        .filter_map(|node| node.text())
                        .collect::<Vec<_>>()
                        .join("\n");
                    content(i, &path, &text)?
                }
            }
            "Compound File" => {
                let mut doc = cfb::CompoundFile::open(file)?;
                for stream in ["WordDocument", "Workbook", "PowerPoint Document"] {
                    if !doc.is_stream(stream) {
                        continue;
                    }
                    let mut bytes = vec![];
                    doc.open_stream(stream)?
                        .take(4 << 20)
                        .read_to_end(&mut bytes)?;
                    let units = bytes
                        .chunks_exact(2)
                        .map(|b| u16::from_le_bytes([b[0], b[1]]))
                        .collect::<Vec<_>>();
                    let text = units
                        .split(|c| !(32..=126).contains(c))
                        .filter(|s| s.len() >= 6)
                        .take(256)
                        .map(String::from_utf16_lossy)
                        .collect::<Vec<_>>()
                        .join("\n");
                    content(i, &format!("{stream} (UTF-16 candidates)"), &text)?
                }
            }
            _ => i.warn("No supported Office content stream"),
        };
        Ok(())
    })
}
