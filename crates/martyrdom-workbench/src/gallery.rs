//! Headless media gallery analysis and clustering engine.
//! Only explicitly requested images are OCR'd.

use std::{
    collections::{BTreeSet, HashMap},
    fs::File,
    io::{Read, Seek, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use image::{RgbaImage, imageops};
use martyrdom_api::{
    NativeCore,
    models::{ArtifactQuery, ArtifactRecord, FileQuery, FileRecord},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_READ_CAP: u64 = 4 * 1024 * 1024;
const MAX_MEDIA_BYTES: u64 = 128 * 1024 * 1024;
const MAX_LOOKUP_PAGES: usize = 200;
const MAX_DHASH_DISTANCE: u32 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GalleryItemSummary {
    pub file_id: String,
    pub data_source_id: String,
    pub name: String,
    pub path: String,
    pub digest: String,
    pub width: u32,
    pub height: u32,
    pub fingerprint_hex: Option<String>,
    pub text: String,
    pub info: String,
    pub gps: Vec<(f64, f64)>,
    pub camera_models: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GalleryItemResult {
    pub summary: GalleryItemSummary,
    #[serde(skip)]
    pub rgba: Option<(u32, u32, Vec<u8>)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GalleryClusterFilter {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub similar_to_fingerprint_hex: Option<String>,
    #[serde(default)]
    pub with_gps: bool,
    #[serde(default)]
    pub center_latitude: Option<f64>,
    #[serde(default)]
    pub center_longitude: Option<f64>,
    #[serde(default)]
    pub radius_km: Option<f64>,
    #[serde(default)]
    pub grouped: bool,
    #[serde(default)]
    pub exact_duplicates_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GalleryClusterMember {
    pub index: usize,
    pub file_id: String,
    pub relation: String,
    pub dhash_matching_bits: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GalleryClusterGroup {
    pub members: Vec<GalleryClusterMember>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GalleryClusterReport {
    pub total_input: usize,
    pub matched_items: usize,
    pub groups: Vec<GalleryClusterGroup>,
}

/// Great-circle Haversine distance check (in km) between two WGS84 `(lat, lon)` points.
pub fn within_km(point: (f64, f64), center: (f64, f64), radius: f64) -> bool {
    let (a, b) = (point.0.to_radians(), center.0.to_radians());
    let longitude = (point.1 - center.1).to_radians();
    let h = ((a - b) / 2.0).sin().powi(2) + a.cos() * b.cos() * (longitude / 2.0).sin().powi(2);
    12_742.0 * h.clamp(0.0, 1.0).sqrt().asin() <= radius
}

/// Compute a 64-bit horizontal gradient difference hash (dHash) over a 9x8 grayscale raster.
pub fn fingerprint(image: &RgbaImage) -> u64 {
    let small = imageops::resize(image, 9, 8, imageops::FilterType::Triangle);
    let gray = imageops::grayscale(&small);
    let mut hash = 0u64;
    for y in 0..8 {
        for x in 0..8 {
            hash = (hash << 1) | u64::from(gray.get_pixel(x, y)[0] > gray.get_pixel(x + 1, y)[0]);
        }
    }
    hash
}

pub fn parse_fingerprint_hex(hex: &str) -> Option<u64> {
    let trimmed = hex.trim();
    let trimmed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if trimmed.is_empty() || trimmed.len() > 16 {
        return None;
    }
    u64::from_str_radix(trimmed, 16).ok()
}

fn match_pair(
    a: &GalleryItemSummary,
    a_fp: Option<u64>,
    b: &GalleryItemSummary,
    b_fp: Option<u64>,
) -> Option<&'static str> {
    if !a.digest.is_empty() && a.digest == b.digest {
        return Some("Matching SHA-256");
    }
    if let Some((x, y)) = a_fp.zip(b_fp)
        && (x ^ y).count_ones() <= MAX_DHASH_DISTANCE
    {
        return Some("Similar appearance");
    }
    None
}

#[derive(Default)]
struct PhotoMetadata {
    seen_models: BTreeSet<String>,
    models: Vec<String>,
    gps: Vec<(f64, f64)>,
}

impl PhotoMetadata {
    fn append(&mut self, target: (&str, &str, &str), a: &ArtifactRecord, info: &mut String) {
        let (case, source, file) = target;
        if a.case_id != case || a.data_source_id != source || a.file_id.as_deref() != Some(file) {
            return;
        }
        let d = a.details.get("attributes").unwrap_or(&a.details);
        if let Some(model) = d.get("camera_model").and_then(|v| v.as_str()) {
            let model: String = model.trim().chars().take(128).collect();
            if !model.is_empty() && self.seen_models.insert(model.to_lowercase()) {
                info.push_str(&format!(" · {model}"));
                self.models.push(model);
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

fn read_media_bytes(
    core: &NativeCore,
    cap: u64,
    file: &FileRecord,
) -> Result<(Vec<u8>, String), String> {
    let size = file.size.unwrap_or_default();
    if size == 0 || size > MAX_MEDIA_BYTES || cap == 0 {
        return Err("Requires a known, nonzero file size up to 128 MiB".into());
    }
    let mut data = Vec::with_capacity(size as usize);
    let mut mime = String::new();
    while (data.len() as u64) < size {
        let offset = data.len() as u64;
        let len = (size - offset).min(cap).min(DEFAULT_READ_CAP);
        let part = core
            .read_file_range(&file.case_id, &file.id, offset, len)
            .map_err(|e| e.to_string())?;
        if part.total != size
            || part.offset != offset
            || part.bytes.is_empty()
            || part.bytes.len() as u64 > len
        {
            return Err("Incomplete or changed evidence range".into());
        }
        if offset == 0 {
            mime = part.mime_type;
        } else if mime != part.mime_type {
            return Err("Evidence MIME changed".into());
        }
        data.extend_from_slice(&part.bytes);
    }
    Ok((data, mime))
}

fn invoke_media_tool(mut cmd: Command, seconds: u64, limit: u64) -> Result<Vec<u8>, String> {
    let name = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{name}: {e}"))?;
    let pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("{name}: stdout unavailable"))?;
    let output = std::thread::spawn(move || {
        let mut buf = Vec::new();
        pipe.take(limit + 1).read_to_end(&mut buf).map(|_| buf)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(status)) => {
                return Err(format!(
                    "{name} failed ({status}); check local codec or model support"
                ));
            }
            Ok(None) if start.elapsed() < Duration::from_secs(seconds) => {
                std::thread::sleep(Duration::from_millis(30));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{name} timed out"));
            }
        }
    }
    let bytes = output
        .join()
        .map_err(|_| "Media reader stopped".to_owned())?
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Media output limit".into());
    }
    Ok(bytes)
}

fn media_source_cmd(tool: &str, data: &[u8]) -> Result<Command, String> {
    let input = (|| -> std::io::Result<File> {
        let mut input = tempfile::tempfile()?;
        input.write_all(data)?;
        input.rewind()?;
        Ok(input)
    })()
    .map_err(|e| e.to_string())?;
    let mut cmd = Command::new(tool);
    cmd.stdin(input).args([
        "-v",
        "error",
        "-max_alloc",
        "67108864",
        "-protocol_whitelist",
        "fd",
        "-format_whitelist",
        "mov,matroska,webm,avi,mp3,wav,ogg,flac,aac,mpeg,mpegts,asf",
        "-threads",
        "2",
        "-fd",
        "0",
        "-i",
        "fd:",
    ]);
    Ok(cmd)
}

fn video_contact_sheet(data: &[u8]) -> Result<(Vec<String>, image::RgbImage), String> {
    let mut probe = media_source_cmd("ffprobe", data)?;
    probe.args([
        "-show_entries",
        "stream=codec_name,codec_type,width,height,avg_frame_rate:format=duration,format_name",
        "-of",
        "default=noprint_wrappers=1",
    ]);
    let mut lines: Vec<_> = String::from_utf8_lossy(&invoke_media_tool(probe, 12, 65_536)?)
        .lines()
        .map(str::to_owned)
        .collect();
    let duration = lines
        .iter()
        .find_map(|s| s.strip_prefix("duration=")?.parse::<f64>().ok())
        .filter(|d| d.is_finite() && *d > 0.0)
        .unwrap_or(60.0)
        .min(300.0);
    let mut cmd = media_source_cmd("ffmpeg", data)?;
    let rate = (120.0 / duration).clamp(0.4, 12.0);
    let filter = format!(
        "fps={rate:.6},scale=192:108:force_original_aspect_ratio=decrease,pad=192:108:(ow-iw)/2:(oh-ih)/2"
    );
    cmd.args([
        "-map",
        "0:v:0",
        "-an",
        "-sn",
        "-vf",
        &filter,
        "-frames:v",
        "120",
        "-pix_fmt",
        "rgb24",
        "-f",
        "rawvideo",
        "pipe:1",
    ]);
    const FRAME: usize = 192 * 108 * 3;
    let bytes = invoke_media_tool(cmd, 40, (FRAME * 120) as u64)?;
    let frames: Vec<_> = bytes.chunks_exact(FRAME).collect();
    if frames.is_empty() {
        return Err("No decodable video frames".into());
    }
    let mut picks = vec![0];
    for (i, pair) in frames.windows(2).enumerate() {
        let delta = pair[0]
            .iter()
            .zip(pair[1])
            .step_by(9)
            .map(|(a, b)| a.abs_diff(*b) as usize)
            .sum::<usize>()
            * 9
            / FRAME;
        if delta > 35 {
            lines.push(format!(
                "Possible scene change · {:.2} s · mean sample difference {delta}",
                (i + 1) as f64 / rate
            ));
            if picks.len() < 12 {
                picks.push(i + 1);
            }
        }
    }
    for i in 0..12 {
        let n = i * frames.len() / 12;
        if picks.len() < 12 && !picks.contains(&n) {
            picks.push(n);
        }
    }
    picks.sort_unstable();
    let mut sheet = image::RgbImage::new(576, 108 * picks.len().div_ceil(3) as u32);
    lines.push(format!(
        "{} samples at {rate:.2} fps · approximate scene keyframes, up to first 300 s",
        frames.len()
    ));
    for (i, &n) in picks.iter().enumerate() {
        let frame = image::RgbImage::from_raw(192, 108, frames[n].to_vec())
            .ok_or_else(|| "Invalid decoded video frame".to_owned())?;
        imageops::replace(
            &mut sheet,
            &frame,
            192 * (i % 3) as i64,
            108 * (i / 3) as i64,
        );
        lines.push(format!("Frame {} · {:.2} s", i + 1, n as f64 / rate));
    }
    Ok((lines, sheet))
}

fn find_file(core: &NativeCore, case_id: &str, file_id: &str) -> Result<FileRecord, String> {
    if case_id.is_empty() || file_id.is_empty() {
        return Err("Case ID and file ID are required".into());
    }
    let mut cursor = None;
    for page_num in 1..=(MAX_LOOKUP_PAGES as u64) {
        let page = core
            .list_files(
                case_id,
                FileQuery {
                    page: Some(page_num),
                    cursor: cursor.take(),
                    limit: Some(500),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for f in page.items {
            if f.id == file_id && f.case_id == case_id {
                return Ok(f);
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    Err(format!("File {file_id} not found in case {case_id}"))
}

pub fn analyze_file(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    ocr: bool,
) -> Result<GalleryItemResult, String> {
    let file = find_file(core, case_id, file_id)?;
    analyze_file_record(core, DEFAULT_READ_CAP, &file, ocr)
}

pub fn analyze_file_record(
    core: &NativeCore,
    cap: u64,
    file: &FileRecord,
    ocr: bool,
) -> Result<GalleryItemResult, String> {
    let (data, mime) = read_media_bytes(core, cap, file)?;
    let digest = format!("{:x}", Sha256::digest(&data));
    let (thumb, width, height, fingerprint_hex, text, mut info) = if mime.starts_with("video/") {
        let (lines, sheet) = video_contact_sheet(&data)?;
        let rgba = image::DynamicImage::ImageRgb8(sheet).to_rgba8();
        let (w, h) = rgba.dimensions();
        (
            rgba,
            w,
            h,
            None,
            lines.join("\n"),
            "Video contact sheet".to_owned(),
        )
    } else {
        let pixels = crate::lab::vision::raster(&data, &file.name, &file.mime_type, &mime)?;
        let (width, height) = pixels.dimensions();
        let text = if ocr {
            crate::lab::vision::recognize(&pixels, false)?.join("\n")
        } else {
            String::new()
        };
        let hash = fingerprint(&pixels);
        let scale = (320.0 / width as f64).min(240.0 / height as f64).min(1.0);
        let thumb = imageops::thumbnail(
            &pixels,
            (scale * width as f64).max(1.0) as u32,
            (scale * height as f64).max(1.0) as u32,
        );
        (
            thumb,
            width,
            height,
            Some(format!("{hash:016x}")),
            text,
            format!("{width}x{height}"),
        )
    };
    let mut metadata = PhotoMetadata::default();
    if file.artifact_count > 0 {
        let mut cursor = None;
        for page_num in 1..=20u64 {
            let page = core
                .list_artifacts(
                    &file.case_id,
                    ArtifactQuery {
                        page: Some(page_num),
                        cursor: cursor.take(),
                        data_source_id: Some(file.data_source_id.clone()),
                        limit: Some(250),
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_string())?;
            for a in &page.items {
                metadata.append((&file.case_id, &file.data_source_id, &file.id), a, &mut info);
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
    let (thumb_w, thumb_h) = thumb.dimensions();
    Ok(GalleryItemResult {
        summary: GalleryItemSummary {
            file_id: file.id.clone(),
            data_source_id: file.data_source_id.clone(),
            name: file.name.clone(),
            path: file.path.clone(),
            digest,
            width,
            height,
            fingerprint_hex,
            text,
            info,
            gps: metadata.gps,
            camera_models: metadata.models,
        },
        rgba: Some((thumb_w, thumb_h, thumb.into_raw())),
    })
}

pub fn cluster_items(
    items: &[GalleryItemSummary],
    filter: &GalleryClusterFilter,
) -> GalleryClusterReport {
    let q = filter
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .unwrap_or_default();
    let reference_fp = filter
        .similar_to_fingerprint_hex
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(parse_fingerprint_hex);
    let parsed_fps: Vec<Option<u64>> = items
        .iter()
        .map(|item| {
            item.fingerprint_hex
                .as_deref()
                .and_then(parse_fingerprint_hex)
        })
        .collect();

    let radius_center = filter
        .center_latitude
        .zip(filter.center_longitude)
        .filter(|&(lat, lon)| {
            lat.is_finite()
                && lon.is_finite()
                && (-90.0..=90.0).contains(&lat)
                && (-180.0..=180.0).contains(&lon)
        });
    let radius_km = filter
        .radius_km
        .filter(|r| r.is_finite() && *r > 0.0)
        .unwrap_or(0.0);
    let require_gps = filter.with_gps || (radius_center.is_some() && radius_km > 0.0);

    let mut groups: Vec<Vec<(usize, &'static str, Option<u32>)>> = Vec::new();
    let mut digest_groups: HashMap<&str, usize> = HashMap::new();

    for (i, item) in items.iter().enumerate() {
        let item_fp = parsed_fps[i];
        let mut dhash_matching_bits = None;
        if let Some(ref_opt) = reference_fp {
            let Some(reference) = ref_opt else {
                continue;
            };
            let Some(fp) = item_fp else {
                continue;
            };
            let diff = (fp ^ reference).count_ones();
            if diff > MAX_DHASH_DISTANCE {
                continue;
            }
            dhash_matching_bits = Some(64 - diff);
        }
        if require_gps {
            let gps_ok = item.gps.iter().any(|&p| {
                if radius_km == 0.0 {
                    true
                } else if let Some(center) = radius_center {
                    within_km(p, center, radius_km)
                } else {
                    true
                }
            });
            if !gps_ok {
                continue;
            }
        }
        if !q.is_empty() {
            let text_match = [&item.path, &item.name, &item.info, &item.text, &item.digest]
                .iter()
                .any(|x| x.to_lowercase().contains(&q))
                || item
                    .camera_models
                    .iter()
                    .any(|m| m.to_lowercase().contains(&q));
            if !text_match {
                continue;
            }
        }
        if filter.exact_duplicates_only {
            if item.digest.is_empty() {
                continue;
            }
            if let Some(&group_idx) = digest_groups.get(item.digest.as_str()) {
                groups[group_idx].push((i, "Matching SHA-256", dhash_matching_bits));
            } else {
                digest_groups.insert(item.digest.as_str(), groups.len());
                groups.push(vec![(i, "", dhash_matching_bits)]);
            }
        } else if filter.grouped {
            if let Some((g, label)) = groups.iter_mut().find_map(|g| {
                let first_idx = g[0].0;
                match_pair(&items[first_idx], parsed_fps[first_idx], item, item_fp)
                    .map(|label| (g, label))
            }) {
                let bits = parsed_fps[g[0].0]
                    .zip(item_fp)
                    .map(|(x, y)| 64 - (x ^ y).count_ones());
                g.push((i, label, dhash_matching_bits.or(bits)));
            } else {
                groups.push(vec![(i, "", dhash_matching_bits)]);
            }
        } else {
            groups.push(vec![(i, "", dhash_matching_bits)]);
        }
    }

    let out_groups: Vec<GalleryClusterGroup> = groups
        .into_iter()
        .filter(|g| !filter.exact_duplicates_only || g.len() >= 2)
        .map(|g| GalleryClusterGroup {
            members: g
                .into_iter()
                .map(|(index, relation, dhash_matching_bits)| GalleryClusterMember {
                    index,
                    file_id: items[index].file_id.clone(),
                    relation: relation.to_owned(),
                    dhash_matching_bits,
                })
                .collect(),
        })
        .collect();

    let matched_items = out_groups.iter().map(|g| g.members.len()).sum();
    GalleryClusterReport {
        total_input: items.len(),
        matched_items,
        groups: out_groups,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geographic_filter_handles_dateline_and_poles() {
        assert!(within_km((0.0, 179.99), (0.0, -179.99), 3.0));
        assert!(!within_km((0.0, 179.99), (0.0, -179.99), 2.0));
        assert!(within_km((90.0, 0.0), (90.0, 180.0), 0.01));
        assert!(!within_km((0.0, 0.0), (1.0, 0.0), 100.0));
    }

    #[test]
    fn resized_gradients_match_but_reversed_do_not() {
        let a = RgbaImage::from_fn(100, 80, |x, _| image::Rgba([x as u8, 0, 0, 255]));
        let b = imageops::resize(&a, 50, 40, imageops::FilterType::Triangle);
        assert!((fingerprint(&a) ^ fingerprint(&b)).count_ones() <= MAX_DHASH_DISTANCE);
        assert!(
            (fingerprint(&a) ^ fingerprint(&imageops::flip_horizontal(&a))).count_ones()
                > MAX_DHASH_DISTANCE
        );
    }

    #[test]
    fn photo_metadata_is_scoped_and_deduplicated() {
        let mut a = ArtifactRecord {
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
        a.details =
            serde_json::json!({"camera_model":"CAM X","latitude":-33.5,"longitude":151.0});
        data.append(target, &a, &mut info);
        a.details["latitude"] = serde_json::json!(91);
        data.append(target, &a, &mut info);
        assert_eq!(info, " · Cam X · -33.500000, 151.000000");
        assert_eq!(data.gps, [(-33.5, 151.0)]);
        assert_eq!(data.models, ["Cam X"]);
    }

    #[test]
    fn clusters_duplicates_visual_similarity_search_and_gps() {
        let item = |id: &str, digest: &str, fp: Option<&str>, text: &str, gps: Vec<(f64, f64)>| {
            GalleryItemSummary {
                file_id: id.into(),
                data_source_id: "s1".into(),
                name: format!("{id}.png"),
                path: format!("/photos/{id}.png"),
                digest: digest.into(),
                width: 100,
                height: 80,
                fingerprint_hex: fp.map(str::to_owned),
                text: text.into(),
                info: "100x80".into(),
                gps,
                camera_models: vec![],
            }
        };
        let items = vec![
            item("a", "aaaa", Some("0000000000000000"), "receipt", vec![(37.77, -122.42)]),
            item("b", "aaaa", Some("0000000000000000"), "copy", vec![]),
            item("c", "cccc", Some("00000000000000ff"), "similar", vec![(37.78, -122.42)]),
            item("d", "dddd", Some("ffffffffffffffff"), "other", vec![(51.50, -0.12)]),
        ];

        let dup = cluster_items(
            &items,
            &GalleryClusterFilter {
                exact_duplicates_only: true,
                ..Default::default()
            },
        );
        assert_eq!(dup.groups.len(), 1);
        assert_eq!(dup.groups[0].members.len(), 2);

        let grouped = cluster_items(
            &items,
            &GalleryClusterFilter {
                grouped: true,
                ..Default::default()
            },
        );
        assert_eq!(grouped.groups.len(), 2);
        assert_eq!(grouped.groups[0].members.len(), 3);
        assert_eq!(grouped.groups[0].members[1].relation, "Matching SHA-256");
        assert_eq!(grouped.groups[0].members[2].relation, "Similar appearance");

        let geo = cluster_items(
            &items,
            &GalleryClusterFilter {
                with_gps: true,
                center_latitude: Some(37.77),
                center_longitude: Some(-122.42),
                radius_km: Some(5.0),
                ..Default::default()
            },
        );
        assert_eq!(geo.matched_items, 2);

        let text = cluster_items(
            &items,
            &GalleryClusterFilter {
                query: Some("RECEIPT".into()),
                ..Default::default()
            },
        );
        assert_eq!(text.matched_items, 1);
        assert_eq!(text.groups[0].members[0].file_id, "a");
    }
}
