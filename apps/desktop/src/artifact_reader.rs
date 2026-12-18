use super::{ArtifactQuery, ArtifactRecord, NativeCore, Page, Result, egui, safe_preview};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

pub fn history(
    core: &NativeCore,
    case: &str,
    mut query: ArtifactQuery,
    cap: u64,
) -> Result<Page<ArtifactRecord>> {
    let mut files = BTreeMap::new();
    query.limit = Some(500);
    query.cursor = None;
    let mut page = loop {
        let mut page = core
            .list_artifacts(case, query.clone())
            .map_err(|e| e.to_string())?;
        for row in page.items.drain(..) {
            files
                .entry((
                    row.data_source_id.clone(),
                    row.file_id.clone(),
                    if row.file_id.is_none() {
                        row.source.clone()
                    } else {
                        String::new()
                    },
                ))
                .or_insert(row);
        }
        if page.next_cursor.is_none() {
            break page;
        }
        query.cursor = page.next_cursor.take();
    };
    for mut row in files.into_values() {
        let lines = count_lines(core, &row, cap);
        row.title = row
            .source
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_owned();
        row.value = lines.unwrap_or_else(|_| "Unavailable".into());
        row.timestamp = None;
        row.details = serde_json::json!({
            "attributes": {
                "shell": row.details["attributes"]["shell"],
                "user_profile": row.details["attributes"]["user_profile"],
                "username": row.details["attributes"]["username"],
                "lines": row.value
            }
        });
        row.provenance = serde_json::Value::Null;
        page.items.push(row);
    }
    page.items.sort_by(|a, b| a.source.cmp(&b.source));
    page.total = page.items.len() as u64;
    page.previous_cursor = None;
    page.page = 1;
    Ok(page)
}
fn count_lines(core: &NativeCore, row: &ArtifactRecord, cap: u64) -> Result<String> {
    let file = core
        .artifact_source_file(&row.case_id, &row.data_source_id, &row.id)
        .map_err(|e| e.to_string())?;
    let total = file.size.ok_or("No size")?;
    let mut offset = 0;
    let mut n = 0u64;
    let mut last = None;
    while offset < total {
        let len = (total - offset).min(cap).min(1024 * 1024);
        let data = core
            .read_file_range(&row.case_id, &file.id, offset, len)
            .map_err(|e| e.to_string())?;
        if data.offset != offset
            || data.total != total
            || data.bytes.is_empty()
            || data.bytes.len() as u64 > len
        {
            return Err("Incomplete history read".into());
        }
        n += data.bytes.iter().filter(|b| **b == b'\n').count() as u64;
        last = data.bytes.last().copied();
        offset += data.bytes.len() as u64;
    }
    Ok((n + u64::from(last.is_some_and(|b| b != b'\n'))).to_string())
}

pub enum Preview {
    Text(String),
    Image(Option<egui::ColorImage>),
}

#[derive(PartialEq, Eq)]
struct GalleyKey {
    text_len: usize,
    wrap_width_bits: u32,
    pixels_per_point_bits: u32,
    dark_mode: bool,
    font_size_bits: u32,
    text_color: egui::Color32,
}

struct CachedGalley {
    key: GalleyKey,
    galley: Arc<egui::Galley>,
}

#[derive(Default)]
pub struct Reader {
    pub key: Option<(u64, String)>,
    pub result: Option<Result<Preview>>,
    texture: Option<egui::TextureHandle>,
    galley: Option<CachedGalley>,
}
impl Reader {
    pub fn show(&mut self, ui: &mut egui::Ui, row: &ArtifactRecord, generation: u64) -> bool {
        let key = (generation, row.id.clone());
        if self.key.as_ref() != Some(&key) {
            *self = Self::default();
            self.key = Some(key);
            ui.spinner();
            return true;
        }
        let mut retry = false;
        match &mut self.result {
            None => {
                ui.spinner();
            }
            Some(Err(e)) => {
                ui.weak(e.as_str());
                if ui.button("Retry preview").clicked() {
                    retry = true;
                }
            }
            Some(Ok(Preview::Text(text))) => {
                let wrap_width = ui.available_width().max(1.0);
                let font = egui::TextStyle::Body.resolve(ui.style());
                let text_color = ui.visuals().text_color();
                let key = GalleyKey {
                    text_len: text.len(),
                    wrap_width_bits: wrap_width.to_bits(),
                    pixels_per_point_bits: ui.ctx().pixels_per_point().to_bits(),
                    dark_mode: ui.visuals().dark_mode,
                    font_size_bits: font.size.to_bits(),
                    text_color,
                };
                let hit = self
                    .galley
                    .as_ref()
                    .is_some_and(|cached| cached.key == key && cached.galley.text() == text.as_str());
                if !hit {
                    let job =
                        egui::text::LayoutJob::simple(text.clone(), font, text_color, wrap_width);
                    let galley = ui.painter().layout_job(job);
                    self.galley = Some(CachedGalley { key, galley });
                }
                if let Some(cached) = &self.galley {
                    ui.add(egui::Label::new(cached.galley.clone()).selectable(true));
                }
            }
            Some(Ok(Preview::Image(img))) => {
                if let Some(color) = img.take() {
                    self.texture = Some(ui.ctx().load_texture(
                        "Attachment",
                        color,
                        egui::TextureOptions::LINEAR,
                    ));
                }
                if let Some(tex) = &self.texture {
                    let [w, h] = tex.resolution();
                    let scale = (ui.available_width() / w as f32).min(1.);
                    ui.image((tex.id(), egui::vec2(w as f32, h as f32) * scale));
                }
            }
        }
        if retry {
            self.result = None;
            self.texture = None;
            self.galley = None;
            return true;
        }
        ui.separator();
        false
    }
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn load(core: &NativeCore, row: &ArtifactRecord, cap: u64) -> Result<Preview> {
    let a = &row.details["attributes"];
    let p = &row.provenance;
    if row.artifact_type == "email.message"
        && a["body_text_truncated"] == false
        && let Some(body) = a["body_text"].as_str().filter(|s| !s.is_empty())
    {
        return Ok(Preview::Text(body.into()));
    }
    let file = core
        .artifact_source_file(&row.case_id, &row.data_source_id, &row.id)
        .map_err(|e| e.to_string())?;
    let mut offset = p["container_offset_start"]
        .as_u64()
        .ok_or("Message offset unavailable")?;
    let end = p["container_offset_end"]
        .as_u64()
        .ok_or("Message end unavailable")?;
    if end <= offset || end - offset > 16 * 1024 * 1024 || file.size.is_none_or(|s| end > s) {
        return Err(
            "Invalid message range or message exceeds 16 MiB. Open source file instead.".into(),
        );
    }
    let mut bytes = Vec::new();
    while offset < end {
        let len = (end - offset).min(cap);
        let data = core
            .read_file_range(&row.case_id, &file.id, offset, len)
            .map_err(|e| e.to_string())?;
        if data.offset != offset
            || Some(data.total) != file.size
            || data.bytes.is_empty()
            || data.bytes.len() as u64 > len
        {
            return Err("Incomplete message read".into());
        }
        offset += data.bytes.len() as u64;
        bytes.extend(data.bytes);
    }
    let expected = p["message_sha256"]
        .as_str()
        .ok_or("Missing message digest")?;
    if hash(&bytes) != expected {
        let mut unquoted = Vec::new();
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            let n = line.iter().take_while(|b| **b == b'>').count();
            unquoted.extend_from_slice(if n > 0 && line[n..].starts_with(b"From ") {
                &line[1..]
            } else {
                line
            });
        }
        bytes = unquoted;
    }
    if hash(&bytes) != expected {
        return Err(
            "Message digest mismatch or nested message. Open the original source file.".into(),
        );
    }
    decode(&bytes, row)
}
fn decode(bytes: &[u8], row: &ArtifactRecord) -> Result<Preview> {
    let message = mail_parser::MessageParser::default()
        .parse(bytes)
        .ok_or("Cannot decode email")?;
    if row.artifact_type == "email.message" {
        let body = (0..message.text_body_count())
            .filter_map(|i| message.body_text(i))
            .collect::<Vec<_>>()
            .join("\n\n");
        return Ok(Preview::Text(if body.is_empty() {
            "No readable message body".into()
        } else {
            body
        }));
    }
    let a = &row.details["attributes"];
    let index = a["mime_part_index"]
        .as_u64()
        .ok_or("Missing attachment index")?;
    let part = message
        .parts
        .get(index as usize)
        .ok_or("Missing attachment")?;
    let data = part.contents();
    let size = data.len() as u64;
    if a["sha256"].as_str() != Some(hash(data).as_str()) {
        return Err("Attachment digest mismatch".into());
    }
    let mime = a["content_type"].as_str().unwrap_or("");
    if mime.starts_with("image/")
        && let Ok(safe_preview::SafePreview::Image(img)) =
            safe_preview::decode_preview(safe_preview::PreviewEvidence {
                bytes: data,
                indexed_size: size,
                returned_total: size,
                returned_offset: 0,
                indexed_mime: mime,
                returned_mime: mime,
            })
    {
        return Ok(Preview::Image(Some(
            egui::ColorImage::from_rgba_unmultiplied(
                [img.width as usize, img.height as usize],
                &img.rgba,
            ),
        )));
    }
    if let Ok(text) = std::str::from_utf8(data)
        && !text.contains('\0')
    {
        return Ok(Preview::Text(if mime == "text/html" {
            mail_parser::decoders::html::html_to_text(text)
        } else {
            text.to_owned()
        }));
    }
    Ok(Preview::Text(format!(
        "Binary attachment · {size} bytes · first {} bytes (hex)\n{}",
        size.min(4096),
        super::hex_dump(&data[..data.len().min(4096)], 0)
    )))
}
