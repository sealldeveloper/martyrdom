use serde_json::{Map, Value};

use crate::{model::Warning, time::TimestampEvidence};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoPoint {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_m: Option<f64>,
}

impl GeoPoint {
    pub fn valid(self) -> bool {
        self.latitude.is_finite()
            && self.longitude.is_finite()
            && (-90.0..=90.0).contains(&self.latitude)
            && (-180.0..=180.0).contains(&self.longitude)
            && self.altitude_m.is_none_or(f64::is_finite)
    }
}

#[derive(Debug, Default)]
pub struct MetadataResult {
    pub values: Map<String, Value>,
    pub timestamp: Option<TimestampEvidence>,
    pub geo: Option<GeoPoint>,
    pub dimensions: Option<(u32, u32)>,
    pub has_thumbnail: bool,
    pub fields: Vec<String>,
    pub warnings: Vec<Warning>,
}

pub fn clean_text(value: &str, max_bytes: usize) -> Option<String> {
    let normalized = value
        .trim_matches(|character: char| character == '\0' || character.is_whitespace())
        .replace(['\r', '\n', '\t'], " ");
    let normalized = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return None;
    }
    Some(truncate_utf8(&normalized, max_bytes))
}

pub fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}
