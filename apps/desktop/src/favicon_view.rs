//! Local favicon reads only. Neither the page URL nor icon URL is used.
use super::{ArtifactRecord, NativeCore, Result, egui, safe_preview};
use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Weak};

const MAX_THUMBNAILS: usize = 512;

#[derive(Clone, PartialEq, Eq)]
struct CacheKey {
    case_id: String,
    artifact_id: String,
    source_id: String,
    file_id: Option<String>,
}

impl CacheKey {
    fn from_request(r: &Request) -> Self {
        Self {
            case_id: r.case_id.clone(),
            artifact_id: r.artifact_id.clone(),
            source_id: r.source_id.clone(),
            file_id: r.file_id.clone(),
        }
    }
}

trait CacheKeyRef {
    fn as_tuple(&self) -> (&str, &str, &str, Option<&str>);
}

impl CacheKeyRef for CacheKey {
    fn as_tuple(&self) -> (&str, &str, &str, Option<&str>) {
        (
            &self.case_id,
            &self.artifact_id,
            &self.source_id,
            self.file_id.as_deref(),
        )
    }
}

impl CacheKeyRef for (&str, &str, &str, Option<&str>) {
    fn as_tuple(&self) -> (&str, &str, &str, Option<&str>) {
        *self
    }
}

impl<'a> Borrow<dyn CacheKeyRef + 'a> for CacheKey {
    fn borrow(&self) -> &(dyn CacheKeyRef + 'a) {
        self
    }
}

impl Hash for CacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_tuple().hash(state);
    }
}

impl PartialEq for dyn CacheKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_tuple() == other.as_tuple()
    }
}

impl Eq for dyn CacheKeyRef + '_ {}

impl Hash for dyn CacheKeyRef + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_tuple().hash(state);
    }
}

pub struct Request {
    case_id: String,
    artifact_id: String,
    source_id: String,
    file_id: Option<String>,
}

impl Request {
    fn matches(&self, row: &ArtifactRecord) -> bool {
        row.artifact_type == "web.favicon"
            && self.case_id == row.case_id
            && self.artifact_id == row.id
            && self.source_id == row.data_source_id
            && self.file_id == row.file_id
    }
}

pub type Ticket = Weak<Request>;

pub fn load(core: &NativeCore, request: &Request) -> Result<egui::ColorImage> {
    let png = core.favicon_png(&request.case_id, &request.artifact_id)
        .map_err(|_| "Favicon unavailable: the local database, source provenance or image did not pass validation.".to_owned())?;
    decode(&png)
}

fn decode(png: &[u8]) -> Result<egui::ColorImage> {
    let size = png.len() as u64;
    let decoded = safe_preview::decode_preview(safe_preview::PreviewEvidence {
        bytes: png,
        indexed_size: size,
        returned_total: size,
        returned_offset: 0,
        indexed_mime: "image/png",
        returned_mime: "image/png",
    })
    .map_err(|_| "Invalid sanitized favicon PNG.".to_owned())?;
    match decoded {
        safe_preview::SafePreview::Image(raster) if raster.width <= 512 && raster.height <= 512 => {
            Ok(egui::ColorImage::from_rgba_unmultiplied(
                [raster.width as usize, raster.height as usize],
                &raster.rgba,
            ))
        }
        _ => Err("Unexpected favicon thumbnail dimensions.".into()),
    }
}

#[derive(Default)]
pub struct View {
    current: Option<Arc<Request>>,
    texture: Option<egui::TextureHandle>,
    error: Option<String>,
    pending_row: Option<Arc<Request>>,
    thumbnails: HashMap<CacheKey, Option<egui::TextureHandle>>,
    thumbnail_order: VecDeque<CacheKey>,
}

impl View {
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    fn lookup_thumbnail(&self, row: &ArtifactRecord) -> Option<&Option<egui::TextureHandle>> {
        if row.artifact_type != "web.favicon" {
            return None;
        }
        let key: (&str, &str, &str, Option<&str>) = (
            row.case_id.as_str(),
            row.id.as_str(),
            row.data_source_id.as_str(),
            row.file_id.as_deref(),
        );
        let key_ref: &dyn CacheKeyRef = &key;
        self.thumbnails.get(key_ref)
    }

    fn insert_thumbnail(&mut self, key: CacheKey, texture: Option<egui::TextureHandle>) {
        if self.thumbnails.contains_key(&key) {
            self.thumbnails.insert(key, texture);
            return;
        }
        while self.thumbnails.len() >= MAX_THUMBNAILS {
            if let Some(oldest) = self.thumbnail_order.pop_front() {
                self.thumbnails.remove(&oldest);
            } else {
                break;
            }
        }
        self.thumbnail_order.push_back(key.clone());
        self.thumbnails.insert(key, texture);
    }

    // Each click owns a fresh allocation, so even identical A→B→A selections
    // and retries cannot accept one another's replies. Queued commands are weak.
    fn begin(&mut self, row: &ArtifactRecord) -> Ticket {
        self.error = None;
        self.texture = None;
        let request = Arc::new(Request {
            case_id: row.case_id.clone(),
            artifact_id: row.id.clone(),
            source_id: row.data_source_id.clone(),
            file_id: row.file_id.clone(),
        });
        let ticket = Arc::downgrade(&request);
        self.current = Some(request);
        ticket
    }

    // Only one background thumbnail at a time; never queue the whole page.
    pub fn thumbnail(&mut self, ui: &mut egui::Ui, row: &ArtifactRecord) -> Option<Ticket> {
        let mut ticket = None;
        let texture = if self.current.as_ref().is_some_and(|r| r.matches(row)) {
            self.texture.as_ref()
        } else if let Some(texture) = self.lookup_thumbnail(row) {
            texture.as_ref()
        } else {
            if self.pending_row.is_none() {
                let request = Arc::new(Request {
                    case_id: row.case_id.clone(),
                    artifact_id: row.id.clone(),
                    source_id: row.data_source_id.clone(),
                    file_id: row.file_id.clone(),
                });
                ticket = Some(Arc::downgrade(&request));
                self.pending_row = Some(request);
            }
            None
        };
        if let Some(texture) = texture {
            ui.image((texture.id(), egui::vec2(16., 16.)));
        } else {
            ui.add_space(16.);
        }
        ticket
    }

    pub fn retain_selection(
        &mut self,
        case: Option<&str>,
        id: Option<&str>,
        rows: &[ArtifactRecord],
    ) {
        if let Some(request) = &self.current
            && (case != Some(request.case_id.as_str())
                || id != Some(request.artifact_id.as_str())
                || !rows.iter().any(|r| request.matches(r)))
        {
            self.current = None;
            self.texture = None;
            self.error = None;
        }
    }

    pub fn finish(
        &mut self,
        ctx: &egui::Context,
        ticket: Ticket,
        result: Result<egui::ColorImage>,
    ) {
        if self
            .pending_row
            .as_ref()
            .is_some_and(|r| ticket.ptr_eq(&Arc::downgrade(r)))
        {
            let request = self.pending_row.take().unwrap();
            let texture = result
                .ok()
                .map(|img| ctx.load_texture("favicon row", img, egui::TextureOptions::LINEAR));
            self.insert_thumbnail(CacheKey::from_request(&request), texture);
            ctx.request_repaint();
            return;
        }
        if !self
            .current
            .as_ref()
            .is_some_and(|active| ticket.ptr_eq(&Arc::downgrade(active)))
        {
            return;
        }
        match result {
            Ok(image) => {
                self.texture =
                    Some(ctx.load_texture("local favicon", image, egui::TextureOptions::LINEAR))
            }
            Err(message) => self.error = Some(message),
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, row: &ArtifactRecord) -> Option<Ticket> {
        if row.artifact_type != "web.favicon" {
            return None;
        }
        if self
            .current
            .as_ref()
            .is_some_and(|request| !request.matches(row))
        {
            self.current = None;
        }
        if self.current.is_none() {
            let ticket = self.begin(row);
            self.texture = self.lookup_thumbnail(row).and_then(|t| t.clone());
            if self.texture.is_none() {
                ui.spinner();
                return Some(ticket);
            }
        }
        if let Some(texture) = &self.texture {
            let [width, height] = texture.resolution();
            let scale = (44.0 / width.max(height) as f32).min(1.5);
            ui.image((
                texture.id(),
                egui::vec2(width as f32, height as f32) * scale,
            ));
            return None;
        } else if let Some(error) = &self.error {
            ui.weak("No preview").on_hover_text(error);
        } else if self.current.is_some() {
            ui.spinner();
            if ui.button("Cancel favicon preview").clicked() {
                self.begin(row);
                self.error = Some("Preview cancelled".into());
            }
            return None;
        }
        ui.small_button("Retry")
            .on_hover_text("Read the local browser database only. No website requests.")
            .clicked()
            .then(|| self.begin(row))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn only_bounded_png_thumbnails_are_accepted() {
        assert!(decode(b"<svg/>").is_err());
        for width in [16, 512, 513] {
            let mut png = Cursor::new(Vec::new());
            image::DynamicImage::new_rgba8(width, 8)
                .write_to(&mut png, image::ImageFormat::Png)
                .unwrap();
            assert_eq!(decode(png.get_ref()).is_ok(), width <= 512);
        }
    }

    #[test]
    fn stale_tickets_cannot_update_reused_ids() {
        let new_request = || {
            Arc::new(Request {
                case_id: "case".into(),
                artifact_id: "a".into(),
                source_id: "s".into(),
                file_id: None,
            })
        };
        let mut view = View::default();
        let old = new_request();
        let ticket = Arc::downgrade(&old);
        view.current = Some(new_request());
        view.finish(
            &egui::Context::default(),
            ticket.clone(),
            Err("stale".into()),
        );
        assert!(view.error.is_none());
        drop(old);
        assert!(ticket.upgrade().is_none());
        view.retain_selection(Some("case"), Some("a"), &[]);
        assert!(view.current.is_none());
    }
}
