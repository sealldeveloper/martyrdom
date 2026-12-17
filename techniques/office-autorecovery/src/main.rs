use martyrdom_recovery::{Input, Result, run};
use serde_json::json;
use std::io::{BufReader, Read, Seek, SeekFrom};

const IO_BUFFER_BYTES: usize = 64 * 1024;
const RETAINED_BUFFER_BYTES: usize = 64 * 1024;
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
                let mut zip = zip::ZipArchive::new(BufReader::with_capacity(IO_BUFFER_BYTES, file))?;
                let mut remaining = 16 << 20;
                if zip.len() > 4096 {
                    return Err("Too many archive members".into());
                }
                let mut s = String::new();
                let mut text = String::new();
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
                    s.clear();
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
                    text.clear();
                    let is_core = path == "docProps/core.xml";
                    let mut first_fragment = true;
                    for node in doc.descendants() {
                        if node.is_text()
                            && node.parent_element().is_some_and(|p| {
                                is_core || matches!(p.tag_name().name(), "t" | "v" | "f")
                            })
                            && let Some(fragment) = node.text()
                        {
                            if !first_fragment {
                                text.push('\n');
                            }
                            first_fragment = false;
                            text.push_str(fragment);
                        }
                    }
                    content(i, &path, &text)?;
                    if s.capacity() > RETAINED_BUFFER_BYTES {
                        s.clear();
                        s.shrink_to(RETAINED_BUFFER_BYTES);
                    }
                    if text.capacity() > RETAINED_BUFFER_BYTES {
                        text.clear();
                        text.shrink_to(RETAINED_BUFFER_BYTES);
                    }
                }
            }
            "Compound File" => {
                let mut doc =
                    cfb::CompoundFile::open(BufReader::with_capacity(IO_BUFFER_BYTES, file))?;
                let mut bytes = Vec::new();
                let mut text = String::new();
                for stream in ["WordDocument", "Workbook", "PowerPoint Document"] {
                    if !doc.is_stream(stream) {
                        continue;
                    }
                    bytes.clear();
                    doc.open_stream(stream)?
                        .take(4 << 20)
                        .read_to_end(&mut bytes)?;
                    text.clear();
                    let mut runs = 0usize;
                    let mut run_start: Option<usize> = None;
                    let chunks = bytes.chunks_exact(2);
                    let total_units = chunks.len();
                    for (idx, pair) in chunks.enumerate() {
                        let unit = u16::from_le_bytes([pair[0], pair[1]]);
                        if (32..=126).contains(&unit) {
                            run_start.get_or_insert(idx);
                        } else if let Some(start) = run_start.take()
                            && idx - start >= 6
                        {
                            if runs > 0 {
                                text.push('\n');
                            }
                            for p in bytes[start * 2..idx * 2].chunks_exact(2) {
                                text.push(p[0] as char);
                            }
                            runs += 1;
                            if runs >= 256 {
                                break;
                            }
                        }
                    }
                    if runs < 256
                        && let Some(start) = run_start
                        && total_units - start >= 6
                    {
                        if runs > 0 {
                            text.push('\n');
                        }
                        for p in bytes[start * 2..total_units * 2].chunks_exact(2) {
                            text.push(p[0] as char);
                        }
                    }
                    content(i, &format!("{stream} (UTF-16 candidates)"), &text)?;
                    if bytes.capacity() > RETAINED_BUFFER_BYTES {
                        bytes.clear();
                        bytes.shrink_to(RETAINED_BUFFER_BYTES);
                    }
                    if text.capacity() > RETAINED_BUFFER_BYTES {
                        text.clear();
                        text.shrink_to(RETAINED_BUFFER_BYTES);
                    }
                }
            }
            _ => i.warn("No supported Office content stream"),
        };
        Ok(())
    })
}
