use std::{collections::BTreeSet, hint::black_box, time::Instant};

use martyrdom_keyword_query::{
    CombineMode, KeywordDateRange, KeywordQuery, MatchMode, PlanInput, TextScope, plan,
};

fn main() {
    let input = PlanInput {
        case_id: "benchmark-case".into(),
        query: KeywordQuery {
            terms: (0..256)
                .map(|index| format!("incident-keyword-{index:03}"))
                .collect(),
            mode: MatchMode::Phrase,
            combine: CombineMode::Any,
            case_sensitive: false,
            whole_word: true,
            scopes: BTreeSet::from([TextScope::FileText, TextScope::ResultText]),
            data_source_ids: (0..16).map(|index| format!("source-{index}")).collect(),
            type_filters: (0..16)
                .map(|index| format!("artifact.type.{index}"))
                .collect(),
            date: KeywordDateRange {
                from: Some("2025-01-01T00:00:00Z".into()),
                to: Some("2025-12-31T23:59:59Z".into()),
            },
        },
        page_size: Some(200),
        snippet_chars: Some(320),
    };
    let started = Instant::now();
    for _ in 0..1_000 {
        let planned = plan(black_box(input.clone())).expect("bounded plan");
        assert_eq!(planned.candidate_requests.len(), 256);
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 15,
        "query planning exceeded deterministic budget: {elapsed:?}"
    );
    println!("planned 256,000 bounded candidate requests in {elapsed:?}");
}
