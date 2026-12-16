use martyrdom_timeline::{choose_interval, Filter};
use std::{hint::black_box, time::Instant};

fn main() {
    let started = Instant::now();
    let mut checksum = 0u64;
    for index in 0..500_000u64 {
        checksum ^= choose_interval(index.saturating_mul(86_400_000), 120).approximate_millis();
        let filter = Filter {
            category_ids: vec!["web".into(), " web ".into(), "filesystem".into()],
            source_ids: vec!["source-1".into(), "source-2".into()],
            notable_only: index % 2 == 0,
            query: "browser history".into(),
        }
        .normalized()
        .unwrap();
        checksum ^= filter.category_ids.len() as u64;
    }
    black_box(checksum);
    eprintln!(
        "validated 500000 timeline queries in {:?}",
        started.elapsed()
    );
}
