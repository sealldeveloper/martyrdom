//! Bounded streaming of document parts; never extract paths or follow references.
use super::records::Reader;
use quick_xml::events::Event;
use std::io::{Cursor, Read};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn read(kind: Reader, data: &[u8]) -> Result<Vec<String>> {
    if !data.starts_with(b"PK") {
        return match kind {
            Reader::Model => mesh(data),
            _ => xml(kind, data),
        };
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(data))?;
    if zip.len() > 4096 {
        return Err("Package exceeds 4096 entries".into());
    }
    let mut remaining: u64 = 32 << 20;
    let mut out = vec![];
    let mut display = 0;
    for i in 0..zip.len() {
        let part = zip.by_index(i)?;
        let name = part.name()?.to_lowercase();
        let relevant = match kind {
            Reader::Document => {
                matches!(
                    name.as_str(),
                    "docprops/core.xml"
                        | "docprops/app.xml"
                        | "word/document.xml"
                        | "word/comments.xml"
                        | "meta.xml"
                        | "content.xml"
                ) || (name.starts_with("xl/comments") || name.starts_with("ppt/comments/"))
                    && name.ends_with(".xml")
            }
            Reader::Book => {
                name.ends_with(".opf")
                    || name.ends_with(".annot")
                    || name.ends_with("bookmarks.xml")
                    || name.ends_with("annotations.xml")
            }
            Reader::Model => name.ends_with(".model"),
            _ => false,
        };
        if !relevant {
            continue;
        }
        if part.size() > remaining {
            return Err("Selected XML exceeds 32 MiB".into());
        }
        let mut bytes = vec![];
        part.take(remaining + 1).read_to_end(&mut bytes)?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or("Expansion limit reached")?;
        let rows = xml(kind, &bytes)?;
        if rows.is_empty() {
            continue;
        }
        out.push(format!(
            "── {} ──",
            name.chars().take(256).collect::<String>()
        ));
        for row in rows {
            display += row.len();
            if display > 256 * 1024 || out.len() >= 1000 {
                out.push("Display limit reached".into());
                return Ok(out);
            }
            out.push(row);
        }
    }
    if out.is_empty() {
        return Err("No recognized metadata or changes in this package".into());
    }
    Ok(out)
}

fn xml(kind: Reader, data: &[u8]) -> Result<Vec<String>> {
    if data.len() > 32 << 20 {
        return Err("XML exceeds 32 MiB".into());
    }
    let mut parser = quick_xml::Reader::from_reader(data);
    parser.config_mut().expand_empty_elements = true;
    let mut out = Vec::new();
    let mut depth: usize = 0;
    let (mut vertices, mut triangles, mut total) = (0, 0, 0);
    let mut capture = None;
    let mut value = String::new();
    loop {
        match parser.read_event()? {
            Event::Start(node) => {
                if depth >= 128 || node.len() > 65536 {
                    return Err("XML nesting or tag limit".into());
                }
                let local = node.local_name();
                let tag = std::str::from_utf8(local.as_ref())?;
                let selected = match kind {
                    Reader::Document => matches!(
                        tag,
                        "creator"
                            | "lastModifiedBy"
                            | "created"
                            | "modified"
                            | "revision"
                            | "TotalTime"
                            | "Application"
                            | "ins"
                            | "del"
                            | "moveFrom"
                            | "moveTo"
                            | "comment"
                            | "cm"
                            | "annotation"
                            | "change-info"
                            | "editing-cycles"
                            | "editing-duration"
                            | "initial-creator"
                            | "date"
                    ),
                    Reader::Book => matches!(
                        tag,
                        "title"
                            | "creator"
                            | "identifier"
                            | "publisher"
                            | "date"
                            | "language"
                            | "subject"
                            | "meta"
                            | "bookmark"
                            | "annotation"
                            | "lastRead"
                            | "last-position"
                            | "highlight"
                    ),
                    Reader::Model => match tag {
                        "vertex" => {
                            vertices += 1;
                            false
                        }
                        "triangle" => {
                            triangles += 1;
                            false
                        }
                        "metadata" | "object" | "model" | "item" => true,
                        _ => false,
                    },
                    _ => false,
                };
                depth += 1;
                if selected && capture.is_none() {
                    value.clear();
                    value.push_str(tag);
                    for attr in node.attributes().take(64) {
                        let attr = attr?;
                        let key = attr.key.local_name();
                        let name = std::str::from_utf8(key.as_ref())?;
                        if matches!(
                            name,
                            "id" | "name"
                                | "author"
                                | "date"
                                | "initials"
                                | "dt"
                                | "authorId"
                                | "property"
                                | "content"
                                | "type"
                                | "unit"
                                | "objectid"
                                | "href"
                                | "position"
                                | "timestamp"
                        ) {
                            let raw = std::str::from_utf8(&attr.value)?;
                            value.push(' ');
                            value.push_str(name);
                            value.push('=');
                            value.push_str(&quick_xml::escape::unescape(raw)?);
                        }
                    }
                    if matches!(tag, "model" | "object" | "item") {
                        total += value.len();
                        out.push(std::mem::take(&mut value));
                    } else {
                        capture = Some(depth);
                        value.push(' ');
                    }
                }
            }
            Event::Text(t) if capture.is_some() && value.len() < 4096 => {
                let text = t.decode()?;
                if !text.trim().is_empty() || !text.contains(['\r', '\n']) {
                    value.extend(text.chars().take(4096 - value.len()));
                }
            }
            Event::CData(t) if capture.is_some() && value.len() < 4096 => {
                value.extend(t.decode()?.chars().take(4096 - value.len()));
            }
            Event::GeneralRef(r) if capture.is_some() && value.len() < 4096 => {
                let entity = r.decode()?;
                if entity.len() > 32 {
                    return Err("Oversized XML reference".into());
                }
                let encoded = format!("&{entity};");
                value.push_str(&quick_xml::escape::unescape(&encoded)?);
            }
            Event::End(_) => {
                if capture == Some(depth) {
                    capture = None;
                    value.truncate(value.trim_end().len());
                    if value.len() >= 4096 {
                        value.push('…');
                    }
                    total += value.len();
                    out.push(std::mem::take(&mut value));
                }
                depth = depth.checked_sub(1).ok_or("Unbalanced XML")?;
            }
            Event::DocType(_) => return Err("DTD not supported".into()),
            Event::Eof => break,
            _ => (),
        }
        if out.len() >= 1000 || total >= 256 * 1024 {
            out.push("Display limit reached · XML partially read".into());
            return Ok(out);
        }
    }
    if depth != 0 {
        return Err("Truncated XML".into());
    }
    if vertices > 0 || triangles > 0 {
        out.push(format!("3MF · {vertices} vertices · {triangles} triangles"));
    }
    Ok(out)
}

fn mesh(data: &[u8]) -> Result<Vec<String>> {
    let mut min = [f64::INFINITY; 3];
    let mut max = [f64::NEG_INFINITY; 3];
    let (mut vertices, mut faces) = (0usize, 0usize);
    let mut point = |p: [f64; 3]| -> Result<()> {
        for i in 0..3 {
            if !p[i].is_finite() {
                return Err("Invalid coordinate".into());
            }
            min[i] = min[i].min(p[i]);
            max[i] = max[i].max(p[i]);
        }
        vertices += 1;
        Ok(())
    };
    let mut out = vec![];
    let format = if data.len() >= 84
        && 84 + 50 * u32::from_le_bytes(data[80..84].try_into()?) as u64 == data.len() as u64
    {
        for tri in data[84..].chunks_exact(50) {
            for v in tri[12..48].chunks_exact(12) {
                point(std::array::from_fn(|i| {
                    f32::from_le_bytes(v[4 * i..4 * i + 4].try_into().unwrap()) as f64
                }))?;
            }
            faces += 1;
        }
        "Binary STL"
    } else {
        let mut stl = false;
        for line in std::str::from_utf8(data)?.lines() {
            let mut fields = line.split_whitespace();
            match fields.next() {
                Some(key @ ("v" | "vertex")) => {
                    stl |= key == "vertex";
                    let mut p = [0.; 3];
                    for c in &mut p {
                        *c = fields.next().ok_or("Missing coordinate")?.parse()?;
                    }
                    point(p)?;
                }
                Some("f" | "facet") => faces += 1,
                Some("o" | "g" | "usemtl" | "mtllib" | "solid") if out.len() < 128 => {
                    out.push(line.chars().take(256).collect())
                }
                _ => (),
            }
        }
        if stl { "ASCII STL" } else { "OBJ" }
    };
    if vertices == 0 {
        return Err("No mesh vertices found".into());
    }
    out.insert(
        0,
        format!(
            "{format} · {vertices} vertex records · {faces} faces · bounds {min:?} to {max:?} (file units)"
        ),
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn comment_and_book_annotations_decode_text_without_external_references() {
        let comment = xml(
            Reader::Document,
            br#"<w:comment w:author="A &amp; B"><w:t>Review &amp; confirm</w:t></w:comment>"#,
        )
        .unwrap();
        assert_eq!(comment, ["comment author=A & B Review & confirm"]);
        let annotation = xml(
            Reader::Book,
            b"<annotation><![CDATA[Check <map>]]></annotation>",
        )
        .unwrap();
        assert_eq!(annotation, ["annotation Check <map>"]);
        assert_eq!(
            xml(Reader::Book, b"<title>R&amp;D: A&#47;B</title>").unwrap(),
            ["title R&D: A/B"]
        );
        assert!(
            xml(
                Reader::Book,
                b"<!DOCTYPE book><book><title>Title</title></book>"
            )
            .is_err()
        );
        assert!(xml(Reader::Book, b"<title>&unresolved;</title>").is_err());
    }
    #[test]
    fn compressed_parts_are_attributed() {
        for (kind, name, body, expected) in [
            (
                Reader::Document,
                "word/document.xml",
                "<w:del w:author='Alice'><w:r><w:delText>removed</w:delText></w:r></w:del>",
                "author=Alice removed",
            ),
            (
                Reader::Book,
                "OPS/package.opf",
                "<metadata><dc:title>Atlas</dc:title></metadata>",
                "title Atlas",
            ),
            (
                Reader::Model,
                "3D/3dmodel.model",
                "<model unit='millimeter'><vertex/><triangle/></model>",
                "1 vertices · 1 triangles",
            ),
        ] {
            let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
            writer
                .start_file(
                    name,
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated),
                )
                .unwrap();
            writer.write_all(body.as_bytes()).unwrap();
            let bytes = writer.finish().unwrap().into_inner();
            let report = read(kind, &bytes).unwrap().join("\n");
            assert!(
                report.contains(expected) && report.contains(&name.to_lowercase()),
                "{report}"
            );
        }
    }
    #[test]
    fn mesh_bounds_and_invalid_values() {
        assert!(
            mesh(b"v -1 0 0\nv 0 1 2\nv 1 1 1\nf 1 2 3").unwrap()[0].contains("[1.0, 1.0, 2.0]")
        );
        assert!(mesh(b"vertex NaN 0 0").is_err());
        let mut binary = vec![0; 134];
        binary[80] = 1;
        assert!(mesh(&binary).unwrap()[0].contains("Binary STL"));
    }
}
