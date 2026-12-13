use std::{collections::BTreeMap, time::Instant};

use postmortem_search::{
    CancellationToken, DocumentBatch, DocumentKind, KeywordMode, SearchDocument, SearchExpression,
    SearchIndex, SearchRequest, TantivySearchIndex,
};
use tempfile::tempdir;

fn main() {
    let temp = tempdir().expect("temporary index");
    let index = TantivySearchIndex::open_or_create(temp.path()).expect("open index");
    let documents = (0..10_000)
        .map(|number| SearchDocument {
            document_id: format!("document-{number}"),
            case_id: "benchmark-case".into(),
            data_source_id: "source".into(),
            file_id: Some(format!("file-{number}")),
            kind: DocumentKind::ExtractedText,
            filename: Some(format!("evidence-{number}.txt")),
            path: Some(format!("/fixture/{number}/evidence.txt")),
            extracted_text: Some("repeatable forensic keyword fixture content".into()),
            browser: None,
            timestamp: None,
            revision: 1,
            provenance: BTreeMap::new(),
        })
        .collect();
    let started = Instant::now();
    index
        .index_batch(
            &DocumentBatch {
                case_id: "benchmark-case".into(),
                batch_id: "benchmark-batch".into(),
                source_watermark: 1,
                documents,
            },
            &CancellationToken::new(),
        )
        .expect("index fixture");
    let index_elapsed = started.elapsed();
    let request = SearchRequest {
        case_id: "benchmark-case".into(),
        expression: SearchExpression::Keyword {
            terms: vec!["forensic".into()],
            mode: KeywordMode::All,
        },
        fields: vec![],
        data_source_ids: vec![],
        kinds: vec![],
        cursor: None,
        page_size: Some(200),
        snippet_chars: Some(160),
    };
    let started = Instant::now();
    let page = index
        .search(&request, &CancellationToken::new())
        .expect("bounded search");
    let search_elapsed = started.elapsed();
    assert_eq!(page.items.len(), 200);
    assert_eq!(page.total_hits, 10_000);
    println!(
        "indexed=10000 index_ms={} search_ms={} returned={} total={}",
        index_elapsed.as_millis(),
        search_elapsed.as_millis(),
        page.items.len(),
        page.total_hits
    );
}
