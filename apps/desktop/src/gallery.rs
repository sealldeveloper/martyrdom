//! Session-scoped media collections; only explicitly selected images are OCR'd.
use super::{ArtifactQuery, DataSourceRecord, FileRecord, NativeCore, Result, egui, lab};
use image::{RgbaImage, imageops};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct Request {
    file: FileRecord,
    epoch: u64,
    ocr: bool,
}
#[derive(Debug)]
pub struct Item {
    file: FileRecord,
    digest: String,
    image: Option<RgbaImage>,
    fingerprint: Option<u64>,
    text: String,
    info: String,
    gps: Vec<(f64, f64)>,
}

fn within_km(point: (f64, f64), center: (f64, f64), radius: f64) -> bool {
    let (a, b) = (point.0.to_radians(), center.0.to_radians());
    let longitude = (point.1 - center.1).to_radians();
    let h = ((a - b) / 2.).sin().powi(2) + a.cos() * b.cos() * (longitude / 2.).sin().powi(2);
    12742.0 * h.clamp(0., 1.).sqrt().asin() <= radius
}
fn fingerprint(image: &RgbaImage) -> u64 {
    let small = imageops::resize(image, 9, 8, imageops::FilterType::Triangle);
    let gray = imageops::grayscale(&small);
    let mut hash = 0;
    for y in 0..8 {
        for x in 0..8 {
            hash = (hash << 1) | u64::from(gray.get_pixel(x, y)[0] > gray.get_pixel(x + 1, y)[0]);
        }
    }
    hash
}
fn group(a: &Item, b: &Item) -> Option<&'static str> {
    if a.digest == b.digest {
        return Some("Matching SHA-256");
    }
    if let Some((x, y)) = a.fingerprint.zip(b.fingerprint)
        && (x ^ y).count_ones() <= 8
    {
        return Some("Similar appearance");
    }
    None
}
#[derive(Default)]
struct PhotoMetadata {
    models: std::collections::BTreeSet<String>,
    gps: Vec<(f64, f64)>,
}
impl PhotoMetadata {
    fn append(&mut self, target: (&str, &str, &str), a: &super::ArtifactRecord, info: &mut String) {
        let (case, source, file) = target;
        if a.case_id != case || a.data_source_id != source || a.file_id.as_deref() != Some(file) {
            return;
        }
        let d = a.details.get("attributes").unwrap_or(&a.details);
        if let Some(model) = d.get("camera_model").and_then(|v| v.as_str()) {
            let model: String = model.trim().chars().take(128).collect();
            if !model.is_empty() && self.models.insert(model.to_lowercase()) {
                info.push_str(&format!(" · {model}"));
            }
        }
        if let Some(lat) = d.get("latitude").and_then(|v| v.as_f64())
            && let Some(lon) = d.get("longitude").and_then(|v| v.as_f64())
            && (-90.0..=90.0).contains(&lat)
            && (-180.0..=180.0).contains(&lon)
            && !self.gps.contains(&(lat, lon))
        {
            self.gps.push((lat, lon));
            info.push_str(&format!(" · {lat:.6}, {lon:.6}"));
        }
    }
}
pub fn run(core: &NativeCore, cap: u64, r: &Request) -> Result<Item> {
    let f = &r.file;
    let (data, mime) = lab::read_media(core, cap, f)?;
    let digest = format!("{:x}", Sha256::digest(&data));
    let (image, hash, text, mut info) = if mime.starts_with("video/") {
        let (lines, sheet) = lab::media::video(&data)?;
        (
            image::DynamicImage::ImageRgb8(sheet).to_rgba8(),
            None,
            lines.join("\n"),
            "Video contact sheet".to_owned(),
        )
    } else {
        let pixels = lab::vision::raster(&data, &f.name, &f.mime_type, &mime)?;
        let (width, height) = pixels.dimensions();
        let text = if r.ocr {
            lab::vision::recognize(&pixels, false)?.join("\n")
        } else {
            String::new()
        };
        let hash = fingerprint(&pixels);
        let scale = (320. / width as f64).min(240. / height as f64).min(1.);
        let thumb = imageops::thumbnail(
            &pixels,
            (scale * width as f64).max(1.) as u32,
            (scale * height as f64).max(1.) as u32,
        );
        (thumb, Some(hash), text, format!("{width}x{height}"))
    };
    let mut metadata = PhotoMetadata::default();
    if f.artifact_count > 0 {
        let mut cursor = None;
        for _ in 0..20 {
            let page = core
                .list_artifacts(
                    &f.case_id,
                    ArtifactQuery {
                        cursor: cursor.take(),
                        data_source_id: Some(f.data_source_id.clone()),
                        limit: Some(250),
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_string())?;
            for a in &page.items {
                metadata.append((&f.case_id, &f.data_source_id, &f.id), a, &mut info);
                if info.len() > 1024 {
                    break;
                }
            }
            cursor = page.next_cursor;
            if cursor.is_none() || info.len() > 1024 {
                break;
            }
        }
        if cursor.is_some() || info.len() > 1024 {
            info.push_str(" · metadata scan partial");
        }
    }
    Ok(Item {
        file: f.clone(),
        digest,
        image: Some(image),
        fingerprint: hash,
        text,
        info,
        gps: metadata.gps,
    })
}
#[derive(Clone, PartialEq, Eq)]
struct GroupsKey {
    epoch: u64,
    items_version: u64,
    items_len: usize,
    filter: String,
    location: bool,
    center_bits: (u64, u64),
    radius_bits: u64,
    grouped: bool,
    duplicates: bool,
    similar: Option<(String, u64)>,
}

#[derive(Default)]
pub struct Gallery {
    pub open: bool,
    case: String,
    epoch: u64,
    items: Vec<(Item, Option<egui::TextureHandle>)>,
    items_version: u64,
    last_sources: Vec<(String, String)>,
    filter: String,
    location: bool,
    center: (f64, f64),
    radius: f64,
    similar: Option<(String, u64)>,
    grouped: bool,
    duplicates: bool,
    pending: usize,
    error: String,
    cached_groups_key: Option<GroupsKey>,
    cached_groups: Vec<Vec<(usize, &'static str)>>,
}
impl Gallery {
    fn reset_filters(&mut self) {
        self.similar = None;
        self.filter.clear();
        self.location = false;
        self.center = (0., 0.);
        self.radius = 0.;
        self.grouped = false;
        self.duplicates = false;
    }
    fn clear_collection(&mut self) {
        self.reset_filters();
        self.items.clear();
        self.items_version = self.items_version.wrapping_add(1);
        self.last_sources.clear();
        self.cached_groups_key = None;
        self.cached_groups.clear();
        self.epoch = self.epoch.wrapping_add(1);
        self.pending = 0;
        self.error.clear();
    }
    pub fn add(&mut self, file: FileRecord, ocr: bool) -> Option<Request> {
        self.open = true;
        if self.items.len() + self.pending >= 128 || file.case_id != self.case {
            self.error = "Collection limit or case changed".into();
            return None;
        }
        self.pending += 1;
        Some(Request {
            file,
            epoch: self.epoch,
            ocr,
        })
    }
    pub fn receive(&mut self, r: Request, result: Result<Item>) {
        if r.epoch != self.epoch || self.case != r.file.case_id {
            return;
        }
        self.pending = self.pending.saturating_sub(1);
        match result {
            Err(e) => self.error = e,
            Ok(mut item) => {
                if let Some(i) = self
                    .items
                    .iter()
                    .position(|(v, _)| v.file.id == item.file.id)
                {
                    let (old, _) = self.items.remove(i);
                    if item.text.is_empty() {
                        item.text = old.text;
                    }
                }
                self.items.push((item, None));
                self.items.sort_by_cached_key(|(v, _)| {
                    super::biography::time_key(v.file.modified_at.as_deref())
                });
                self.items_version = self.items_version.wrapping_add(1);
                self.cached_groups_key = None;
            }
        }
    }
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        case: Option<&str>,
        sources: &[DataSourceRecord],
    ) -> Option<FileRecord> {
        let case = case.unwrap_or_default();
        if case != self.case {
            *self = Self {
                case: case.into(),
                epoch: self.epoch.wrapping_add(1),
                ..Default::default()
            };
        }
        if !self.items.is_empty() {
            let sources_unchanged = self.last_sources.len() == sources.len()
                && self
                    .last_sources
                    .iter()
                    .zip(sources.iter())
                    .all(|((c, id), s)| c == &s.case_id && id == &s.id);
            if !sources_unchanged {
                let before = self.items.len();
                self.items.retain(|(v, _)| {
                    sources
                        .iter()
                        .any(|s| s.id == v.file.data_source_id && s.case_id == case)
                });
                if self.items.len() != before {
                    self.items_version = self.items_version.wrapping_add(1);
                    self.cached_groups_key = None;
                }
                self.last_sources.clear();
                self.last_sources.extend(
                    sources
                        .iter()
                        .map(|s| (s.case_id.clone(), s.id.clone())),
                );
            }
        }
        if !self.open || case.is_empty() {
            return None;
        }
        let mut history = None;
        let bounds = ctx.content_rect().shrink(12.);
        let size = egui::vec2(810., 560.).min(bounds.size());
        let mut open = self.open;
        egui::Window::new("Advanced media gallery")
            .default_rect(egui::Rect::from_center_size(bounds.center(), size))
            .min_size(egui::vec2(520., 285.).min(bounds.size()))
            .constrain_to(bounds).max_size(bounds.size()).vscroll(true).open(&mut open).show(ctx,|ui|{
            ui.horizontal_wrapped(|ui|{
                ui.strong(format!("{} collected · {} pending",self.items.len(),self.pending));
                ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(275.).hint_text("OCR, camera, coordinates, 1920x1080…"));
            });
            ui.horizontal_wrapped(|ui|{
                ui.checkbox(&mut self.location,"With GPS");ui.checkbox(&mut self.grouped,"Similarity groups");
                ui.checkbox(&mut self.duplicates,"Exact duplicates only");
                if ui.button("Clear collection").on_hover_text("Remove items and reset filters. Source files are unchanged.").clicked() {
                    self.clear_collection();
                }
            });
            if self.location {
                ui.horizontal_wrapped(|ui|{
                    ui.add(egui::DragValue::new(&mut self.center.0).range(-90.0..=90.0).speed(0.001).prefix("Lat "));
                    ui.add(egui::DragValue::new(&mut self.center.1).range(-180.0..=180.0).speed(0.001).prefix("Lon "));
                    ui.add(egui::DragValue::new(&mut self.radius).range(0.0..=20040.0).speed(0.1).prefix("Radius ").suffix(" km"));
                    ui.weak("0 km shows all geotagged items");
                });
            }
            if let Some((name,_))=&self.similar {
                ui.label(format!("Similar to {name} · up to 8 differing dHash bits"));
                if ui.button("Show all images").clicked(){self.similar=None;}
            }
            ui.weak("Sorted by modified time. Similarity is a visual hint, not a duplicate verdict.");
            ui.separator();
            let center_bits = (self.center.0.to_bits(), self.center.1.to_bits());
            let radius_bits = self.radius.to_bits();
            let cache_hit = self.cached_groups_key.as_ref().is_some_and(|k| {
                k.epoch == self.epoch
                    && k.items_version == self.items_version
                    && k.items_len == self.items.len()
                    && k.filter == self.filter
                    && k.location == self.location
                    && k.center_bits == center_bits
                    && k.radius_bits == radius_bits
                    && k.grouped == self.grouped
                    && k.duplicates == self.duplicates
                    && k.similar == self.similar
            });
            if !cache_hit {
                let q = self.filter.to_lowercase();
                let mut groups: Vec<Vec<(usize, &'static str)>> = vec![];
                let mut digest_groups: HashMap<&str, usize> = HashMap::new();
                for (i, (v, _)) in self.items.iter().enumerate() {
                    if let Some((_, reference)) = &self.similar
                        && !v.fingerprint.is_some_and(|f| (f ^ reference).count_ones() <= 8)
                    {
                        continue;
                    }
                    if self.location
                        && !v
                            .gps
                            .iter()
                            .any(|&p| self.radius == 0. || within_km(p, self.center, self.radius))
                    {
                        continue;
                    }
                    if !q.is_empty()
                        && ![&v.file.path, &v.info, &v.text, &v.digest]
                            .iter()
                            .any(|x| x.to_lowercase().contains(&q))
                    {
                        continue;
                    }
                    if self.duplicates {
                        if let Some(&group_idx) = digest_groups.get(v.digest.as_str()) {
                            groups[group_idx].push((i, "Matching SHA-256"));
                        } else {
                            digest_groups.insert(v.digest.as_str(), groups.len());
                            groups.push(vec![(i, "")]);
                        }
                    } else if self.grouped {
                        if let Some((g, label)) = groups.iter_mut().find_map(|g| {
                            let first = &self.items[g[0].0].0;
                            group(first, v).map(|label| (g, label))
                        }) {
                            g.push((i, label));
                        } else {
                            groups.push(vec![(i, "")]);
                        }
                    } else {
                        groups.push(vec![(i, "")]);
                    }
                }
                self.cached_groups = groups;
                self.cached_groups_key = Some(GroupsKey {
                    epoch: self.epoch,
                    items_version: self.items_version,
                    items_len: self.items.len(),
                    filter: self.filter.clone(),
                    location: self.location,
                    center_bits,
                    radius_bits,
                    grouped: self.grouped,
                    duplicates: self.duplicates,
                    similar: self.similar.clone(),
                });
            }
            crate::theme::tool_results(ui, "gallery-results", |ui|{
                if !self.error.is_empty(){ui.colored_label(ui.visuals().error_fg_color,&self.error);}
                let has_results = self.cached_groups.iter().any(|g| !self.duplicates || g.len() >= 2);
                if !has_results {
                    ui.vertical_centered(|ui| {
                        ui.add_space(18.);
                        if self.pending > 0 {
                            ui.spinner();
                            ui.weak("Loading media…");
                        } else if self.items.is_empty() {
                            ui.strong("No media collected");
                            ui.weak("Add images or videos from Metadata.");
                        } else {
                            ui.weak("No media matches the current filters.");
                            if ui.button("Reset filters").clicked() { self.reset_filters(); }
                        }
                    });
                } else {
                    for g in &self.cached_groups {
                        if self.duplicates && g.len()<2 {continue;}
                        if self.grouped || self.duplicates {ui.strong(format!("Group · {}", crate::count_label(g.len() as u64, "item")));}
                        for &(i,label) in g {
                            let (v,texture)=&mut self.items[i];
                            let handle = texture.get_or_insert_with(|| {
                                let color = if let Some(img) = v.image.take() {
                                    let size = [img.width() as usize, img.height() as usize];
                                    egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw())
                                } else {
                                    egui::ColorImage::filled([1, 1], egui::Color32::TRANSPARENT)
                                };
                                ctx.load_texture(&v.file.id, color, egui::TextureOptions::LINEAR)
                            });
                            ui.horizontal(|ui|{
                                let width = (ui.available_width() * 0.36).min(270.);
                                ui.add(egui::Image::new(&*handle).max_width(width).max_height(240.));
                                ui.vertical(|ui|{
                                    ui.add(egui::Label::new(egui::RichText::new(&v.file.name).strong()).wrap());
                                    if !label.is_empty() {ui.strong(label);}
                                    ui.label(&v.info);
                                    ui.label(v.file.modified_at.as_deref().unwrap_or("No modified time"));
                                    ui.add(egui::Label::new(egui::RichText::new(format!("SHA-256 · {}",v.digest)).monospace().size(12.)).wrap());
                                    if !v.text.is_empty(){
                                        egui::CollapsingHeader::new("Extracted text & samples")
                                            .id_salt((&v.file.id, i)).show(ui,|ui|{ui.label(&v.text);});
                                    }
                                    if let Some(hash)=v.fingerprint {
                                        if let Some((_,reference))=&self.similar {
                                            ui.label(format!("dHash · {} of 64 bits match",64-(hash^reference).count_ones()));
                                        }
                                        if ui.button("Find similar images").clicked(){
                                            self.similar=Some((v.file.name.clone(),hash));
                                            self.grouped=false;
                                            self.duplicates=false;
                                        }
                                    }
                                    if ui.button("File biography").clicked(){history=Some(v.file.clone());}
                                });
                            });ui.separator();
                        }
                    }
                }
            });
        });
        self.open = open;
        history
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gallery_reset_and_clear_have_distinct_effects() {
        let mut gallery = Gallery {
            open: true,
            case: "demo".into(),
            epoch: 7,
            pending: 1,
            grouped: true,
            duplicates: true,
            location: true,
            filter: "missing".into(),
            center: (1., 2.),
            radius: 5.,
            ..Default::default()
        };
        gallery.reset_filters();
        assert!(!gallery.location && !gallery.grouped && !gallery.duplicates);
        assert_eq!(gallery.center, (0., 0.));
        assert!(gallery.filter.is_empty() && gallery.radius == 0.);
        assert_eq!((gallery.pending, gallery.epoch), (1, 7));
        gallery.filter = "still hidden".into();
        gallery.duplicates = true;
        gallery.clear_collection();
        assert!(gallery.filter.is_empty() && !gallery.duplicates);
        assert_eq!((gallery.pending, gallery.epoch), (0, 8));
        assert!(gallery.open && gallery.case == "demo");
    }

    #[test]
    fn photo_metadata_is_scoped_and_deduplicated() {
        let mut a = crate::ArtifactRecord {
            id: "image".into(),
            case_id: "c".into(),
            data_source_id: "s".into(),
            file_id: Some("f".into()),
            artifact_type: "picture".into(),
            title: String::new(),
            value: String::new(),
            source: String::new(),
            timestamp: None,
            domain: None,
            parser_id: "picture-analyzer".into(),
            parser_version: String::new(),
            provenance: serde_json::Value::Null,
            details: serde_json::json!({"attributes":{"camera_model":" Cam X ","latitude":-33.5,"longitude":151.0}}),
        };
        let mut data = PhotoMetadata::default();
        let mut info = String::new();
        for target in [
            ("other", "s", "f"),
            ("c", "other", "f"),
            ("c", "s", "other"),
        ] {
            data.append(target, &a, &mut info);
        }
        assert!(info.is_empty() && data.gps.is_empty());
        let target = ("c", "s", "f");
        data.append(target, &a, &mut info);
        a.details = serde_json::json!({"camera_model":"CAM X","latitude":-33.5,"longitude":151.0});
        data.append(target, &a, &mut info);
        a.details["latitude"] = serde_json::json!(91);
        data.append(target, &a, &mut info);
        assert_eq!(info, " · Cam X · -33.500000, 151.000000");
        assert_eq!(data.gps, [(-33.5, 151.0)]);
    }
    #[test]
    fn geographic_filter_handles_dateline_and_poles() {
        assert!(within_km((0., 179.99), (0., -179.99), 3.));
        assert!(!within_km((0., 179.99), (0., -179.99), 2.));
        assert!(within_km((90., 0.), (90., 180.), 0.01));
        assert!(!within_km((0., 0.), (1., 0.), 100.));
    }
    #[test]
    fn identical_bytes_and_similar_rasters_are_distinct() {
        use crate::{Config, CreateCase, CreateDataSource, FileQuery};
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::for_data_dir(dir.path().join("workspace"));
        config.technique_root =
            Some(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Gallery fixture".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let folder = dir.path().join("images");
        std::fs::create_dir(&folder).unwrap();
        let img = RgbaImage::from_fn(100, 80, |x, _| image::Rgba([x as u8, 0, 0, 255]));
        img.save(folder.join("original.png")).unwrap();
        std::fs::copy(folder.join("original.png"), folder.join("copy.png")).unwrap();
        imageops::resize(&img, 50, 40, imageops::FilterType::Triangle)
            .save(folder.join("small.png"))
            .unwrap();
        let source = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: None,
                    path: folder.to_string_lossy().into_owned(),
                    kind: "directory".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        let start = std::time::Instant::now();
        let files = loop {
            let page = core
                .list_files(
                    &case.id,
                    FileQuery {
                        data_source_id: Some(source.id.clone()),
                        kind: Some("file".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            if page.items.len() == 3 {
                break page.items;
            }
            assert!(
                start.elapsed().as_secs() < 15,
                "Gallery fixture indexing timeout"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let [a, b, c] = ["original.png", "copy.png", "small.png"].map(|name| {
            let mut file = files.iter().find(|f| f.name == name).unwrap().clone();
            file.hash = None;
            run(
                &core,
                1024,
                &Request {
                    file,
                    epoch: 0,
                    ocr: false,
                },
            )
            .unwrap()
        });
        assert_eq!(a.digest.len(), 64);
        assert_eq!(group(&a, &b), Some("Matching SHA-256"));
        assert_eq!(group(&a, &c), Some("Similar appearance"));
        assert_ne!(a.digest, c.digest);
    }
    #[test]
    fn resized_gradients_match_but_reversed_do_not() {
        let a = RgbaImage::from_fn(100, 80, |x, _| image::Rgba([x as u8, 0, 0, 255]));
        let b = imageops::resize(&a, 50, 40, imageops::FilterType::Triangle);
        assert!((fingerprint(&a) ^ fingerprint(&b)).count_ones() <= 8);
        assert!((fingerprint(&a) ^ fingerprint(&imageops::flip_horizontal(&a))).count_ones() > 8);
    }
}
