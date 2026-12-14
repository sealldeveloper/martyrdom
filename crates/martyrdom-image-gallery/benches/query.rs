use std::{collections::BTreeSet, hint::black_box, time::Instant};

use martyrdom_image_gallery::{
    ExifSummary, GalleryQuery, ImageGalleryIndex, ImageRecord, PageRequest, ReviewStatus,
};

fn record(index: usize) -> ImageRecord {
    ImageRecord {
        id: format!("image-{index:08}"),
        case_id: "case-bench".into(),
        data_source_id: format!("source-{}", index % 8),
        data_source_name: format!("Evidence source {}", index % 8),
        file_id: format!("file-{index}"),
        name: format!("IMG_{index:08}.jpg"),
        path: format!("/Photos/{}/{}/IMG_{index:08}.jpg", index % 40, index % 200),
        mime_type: if index % 5 == 0 {
            "image/png"
        } else {
            "image/jpeg"
        }
        .into(),
        size_bytes: Some(800_000 + index as u64 * 17),
        capture_time_micros: Some(1_700_000_000_000_000 + index as i64 * 1_000_000),
        capture_time_raw: None,
        modified_time_micros: None,
        width: Some(4_032),
        height: Some(3_024),
        exif: Some(ExifSummary {
            make: Some("Camera".into()),
            model: Some(format!("Model {}", index % 6)),
            ..Default::default()
        }),
        gps: None,
        score: Some((index % 100) as u8),
        tags: if index % 20 == 0 {
            BTreeSet::from(["incident".into()])
        } else {
            BTreeSet::new()
        },
        review_status: ReviewStatus::Unreviewed,
        sensitivity: "internal".into(),
        sha256: Some(format!("{:064x}", index)),
        duplicate_group_id: None,
        duplicate_kind: None,
        thumbnail_revision: "metadata-v3".into(),
    }
}

fn main() {
    let record_count = if cfg!(debug_assertions) {
        5_000
    } else {
        50_000
    };
    let query_count = if cfg!(debug_assertions) { 10 } else { 100 };
    let mut index = ImageGalleryIndex::new();
    let started = Instant::now();
    index.upsert_batch((0..record_count).map(record)).unwrap();
    let ingest = started.elapsed();

    let query = GalleryQuery::default();
    let started = Instant::now();
    for _ in 0..query_count {
        black_box(
            index
                .query(PageRequest {
                    cursor: None,
                    expected_watermark: Some(index.watermark()),
                    limit: 100,
                    query: query.clone(),
                })
                .unwrap(),
        );
    }
    let queries = started.elapsed();
    println!(
        "indexed {record_count} records in {ingest:?}; {query_count} bounded gallery queries in {queries:?}"
    );
}
