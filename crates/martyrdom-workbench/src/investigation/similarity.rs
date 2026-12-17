//! Compare indexed perceptual hash fingerprints by Hamming distance.

use super::{InvestigationItem, InvestigationSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SUPPORTED_ALGORITHM: &str = "triangle-gray-dct32-v1";
pub const SUPPORTED_METRICS: [&str; 3] = ["phash", "dhash", "ahash"];

pub fn fingerprint(attrs: &Value, metric: &str) -> Option<u64> {
    if attrs["algorithm"] != SUPPORTED_ALGORITHM {
        return None;
    }
    if !matches!(metric, "phash" | "dhash" | "ahash") {
        return None;
    }
    let hex = attrs[metric].as_str()?;
    if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

pub fn rank(images: &[(usize, u64)], reference: (usize, u64), limit: u32) -> Vec<(u32, usize)> {
    let mut hits = Vec::new();
    for &(i, bits) in images {
        let distance = (bits ^ reference.1).count_ones();
        if i != reference.0 && distance <= limit {
            hits.push((distance, i));
        }
    }
    hits.sort_unstable();
    hits
}

pub fn label(r: &InvestigationItem) -> String {
    let name = if r.path.is_empty() { &r.title } else { &r.path };
    format!("{name} · {} · {}", r.source, r.id)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimilarityReference {
    pub index: usize,
    pub id: String,
    pub source: String,
    pub title: String,
    pub path: String,
    pub hash_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimilarityMatch {
    pub index: usize,
    pub distance: u32,
    pub id: String,
    pub source: String,
    pub title: String,
    pub path: String,
    pub hash_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimilarityReport {
    pub metric: String,
    pub max_distance: u32,
    pub other_sources_only: bool,
    pub compatible_count: usize,
    pub skipped_count: usize,
    pub reference: Option<SimilarityReference>,
    pub total_matches: usize,
    pub truncated: bool,
    pub partial_snapshot: bool,
    pub matches: Vec<SimilarityMatch>,
}

pub fn list_references(
    snapshot: &InvestigationSnapshot,
    metric: &str,
    filter: Option<&str>,
    limit: usize,
) -> Vec<SimilarityReference> {
    let needle = filter.unwrap_or_default().trim().to_lowercase();
    let mut refs = Vec::new();
    for (index, r) in snapshot.rows.iter().enumerate() {
        if r.kind != "image.perceptual_hash" {
            continue;
        }
        let Some(bits) = fingerprint(&r.attrs, metric) else {
            continue;
        };
        if !needle.is_empty()
            && ![&r.path, &r.title, &r.source, &r.id]
                .iter()
                .any(|s| s.to_lowercase().contains(&needle))
        {
            continue;
        }
        refs.push(SimilarityReference {
            index,
            id: r.id.clone(),
            source: r.source.clone(),
            title: r.title.clone(),
            path: r.path.clone(),
            hash_hex: format!("{bits:016x}"),
        });
        if refs.len() >= limit {
            break;
        }
    }
    refs
}

pub fn find_similar(
    snapshot: &InvestigationSnapshot,
    reference_source: &str,
    reference_id: &str,
    metric: &str,
    max_distance: u32,
    other_sources_only: bool,
    limit: usize,
) -> SimilarityReport {
    let max_distance = max_distance.min(64);
    let mut skipped_count = 0usize;
    let mut images = Vec::new();

    for (i, r) in snapshot.rows.iter().enumerate() {
        if r.kind != "image.perceptual_hash" {
            continue;
        }
        if let Some(bits) = fingerprint(&r.attrs, metric) {
            images.push((i, bits));
        } else {
            skipped_count += 1;
        }
    }

    let compatible_count = images.len();
    let reference = images.iter().copied().find(|&(i, _)| {
        snapshot.rows[i].id == reference_id && snapshot.rows[i].source == reference_source
    });

    let Some((ref_idx, ref_bits)) = reference else {
        return SimilarityReport {
            metric: metric.to_owned(),
            max_distance,
            other_sources_only,
            compatible_count,
            skipped_count,
            reference: None,
            total_matches: 0,
            truncated: false,
            partial_snapshot: snapshot.partial,
            matches: Vec::new(),
        };
    };

    let ref_row = &snapshot.rows[ref_idx];
    let reference_info = SimilarityReference {
        index: ref_idx,
        id: ref_row.id.clone(),
        source: ref_row.source.clone(),
        title: ref_row.title.clone(),
        path: ref_row.path.clone(),
        hash_hex: format!("{ref_bits:016x}"),
    };

    if other_sources_only {
        images.retain(|&(i, _)| snapshot.rows[i].source != ref_row.source);
    }

    let hits = rank(&images, (ref_idx, ref_bits), max_distance);
    let total_matches = hits.len();
    let matches: Vec<SimilarityMatch> = hits
        .into_iter()
        .take(limit)
        .map(|(distance, i)| {
            let candidate = &snapshot.rows[i];
            SimilarityMatch {
                index: i,
                distance,
                id: candidate.id.clone(),
                source: candidate.source.clone(),
                title: candidate.title.clone(),
                path: candidate.path.clone(),
                hash_hex: candidate.attrs[metric]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            }
        })
        .collect();

    SimilarityReport {
        metric: metric.to_owned(),
        max_distance,
        other_sources_only,
        compatible_count,
        skipped_count,
        reference: Some(reference_info),
        total_matches,
        truncated: total_matches > matches.len(),
        partial_snapshot: snapshot.partial,
        matches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_worker_format() {
        let mut a = json!({
            "algorithm": "triangle-gray-dct32-v1",
            "phash": "FFFFFFFFFFFFFFFF",
            "ahash": "+000000000000001"
        });
        assert_eq!(fingerprint(&a, "phash"), Some(u64::MAX));
        assert_eq!(fingerprint(&a, "ahash"), None);
        assert_eq!(fingerprint(&a, "dhash"), None);
        a["algorithm"] = json!("other");
        assert_eq!(fingerprint(&a, "phash"), None);
    }

    #[test]
    fn keeps_collisions_not_reference_and_preserves_row_indices() {
        let images = [(40, 3), (21, 0), (9, 0), (51, 1), (70, u64::MAX)];
        assert_eq!(rank(&images, (21, 0), 2), vec![(0, 9), (1, 51), (2, 40)]);
        assert_eq!(rank(&images, (21, 0), 0), vec![(0, 9)]);
    }
}
