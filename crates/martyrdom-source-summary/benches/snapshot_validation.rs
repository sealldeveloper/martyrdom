use martyrdom_source_summary::{BoundedFacet, DecimalCount, MAX_FACET_LIMIT};
use std::{hint::black_box, time::Instant};

fn main() {
    let facet = BoundedFacet {
        items: (0..MAX_FACET_LIMIT).map(u64::from).collect::<Vec<_>>(),
        total_items: DecimalCount(u64::from(MAX_FACET_LIMIT) + 128),
        other_count: DecimalCount(50_000),
        limit: MAX_FACET_LIMIT,
        truncated: true,
    };
    let iterations = 1_000_000u64;
    let started = Instant::now();
    for _ in 0..iterations {
        black_box(
            black_box(&facet)
                .validate_shape(black_box("benchmark"))
                .unwrap(),
        );
    }
    let elapsed = started.elapsed();
    println!(
        "validated {iterations} bounded facet shapes in {:?} ({:.1} ns/validation)",
        elapsed,
        elapsed.as_nanos() as f64 / iterations as f64
    );
}
