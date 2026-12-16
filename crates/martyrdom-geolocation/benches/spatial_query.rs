use std::{collections::BTreeMap, hint::black_box, time::Instant};

use martyrdom_geolocation::{
    Bounds, Coordinate, EvidenceTime, GeoFilter, GeolocationIndex, Motion, PointRecord, Precision,
    Provenance, Sensitivity, SourceRef, ViewportRequest,
};

fn point(index: usize) -> PointRecord {
    PointRecord {
        id: format!("point-{index:07}"),
        label: format!("Location {index}"),
        coordinate: Coordinate {
            latitude: -43.0 + (index % 25_000) as f64 / 1_000.0,
            longitude: 112.0 + (index * 17 % 50_000) as f64 / 1_000.0,
            altitude_meters: None,
        },
        motion: Motion {
            accuracy_meters: Some(8.0),
            speed_meters_per_second: None,
            heading_degrees: None,
        },
        timestamp: EvidenceTime {
            normalized_micros: Some(1_700_000_000_000_000 + index as i64),
            raw: None,
            source_timezone: Some("UTC".into()),
            source_field: Some("time".into()),
            precision: Precision::Second,
            inferred: false,
        },
        source: SourceRef {
            data_source_id: format!("source-{}", index % 8),
            data_source_name: "Fixture".into(),
            category_id: format!("category-{}", index % 5),
            category_label: "Fixture".into(),
            object_id: None,
            file_id: None,
            artifact_id: None,
            evidence_path: format!("/fixture/{index}"),
        },
        provenance: Provenance {
            parser: "bench".into(),
            parser_version: Some("1".into()),
            run_id: None,
            method: "fixture".into(),
            source_field: None,
            source_record: None,
            json_pointer: None,
            byte_offset: None,
        },
        sensitivity: Sensitivity::Internal,
        attributes: BTreeMap::new(),
    }
}

fn main() {
    let mut index = GeolocationIndex::new();
    index
        .upsert_points((0..100_000).map(point))
        .expect("fixture must index");
    let request = ViewportRequest {
        bounds: Bounds {
            north: -10.0,
            south: -45.0,
            west: 110.0,
            east: 155.0,
        },
        zoom: 9,
        filter: GeoFilter::default(),
        max_clusters: 600,
        expected_watermark: Some(index.watermark()),
    };
    let started = Instant::now();
    for _ in 0..50 {
        black_box(
            index
                .query_viewport(request.clone())
                .expect("query must succeed"),
        );
    }
    println!(
        "50 bounded queries over 100,000 points: {:?}",
        started.elapsed()
    );
}
