use std::{collections::BTreeMap, sync::Arc};

use postmortem_text_view::{
    CancellationToken, IndexedTextProvenance, IndexedTextSource, MemoryIndexedTextStore,
    TextHighlight, TextHighlightKind, TextLocator, TextOffset, TextPageRequest, TextRange,
    TextSearchRequest, TextViewError, TextViewService,
};

fn provenance(document_id: &str, source: IndexedTextSource) -> IndexedTextProvenance {
    IndexedTextProvenance {
        document_id: document_id.into(),
        source,
        extractor: Some("test-extractor".into()),
        extractor_version: Some("1".into()),
        index_generation: Some(TextOffset(9)),
        document_revision: Some(TextOffset(2)),
        indexed_at: Some("2026-12-10T00:00:00Z".into()),
        original_path: Some("/evidence/file.txt".into()),
        attributes: BTreeMap::from([("field".into(), "value".into())]),
    }
}

#[test]
fn pages_utf8_text_on_exact_boundaries_with_provenance_and_hits() {
    let store = Arc::new(MemoryIndexedTextStore::new());
    let locator = TextLocator {
        case_id: "case".into(),
        file_id: "file".into(),
        result_id: None,
        source: IndexedTextSource::File,
    };
    store
        .insert(
            locator.clone(),
            "AβC\nsecond",
            provenance("doc-file", IndexedTextSource::File),
            vec![TextHighlight {
                range: TextRange {
                    start_offset: TextOffset(1),
                    end_offset: TextOffset(3),
                },
                kind: TextHighlightKind::IndexedHit,
                label: Some("beta".into()),
                provenance: BTreeMap::new(),
            }],
        )
        .unwrap();
    let service = TextViewService::new(store);

    let page = service
        .page(
            &TextPageRequest {
                locator,
                // Inside beta's two-byte encoding; the store safely aligns backward.
                offset: TextOffset(2),
                limit_bytes: Some(4),
            },
            &CancellationToken::new(),
        )
        .unwrap();

    assert_eq!(page.text, "βC\n");
    assert_eq!(page.start_offset, TextOffset(1));
    assert_eq!(page.end_offset, TextOffset(5));
    assert_eq!(page.previous_offset, Some(TextOffset(0)));
    assert_eq!(page.highlights.len(), 1);
    assert_eq!(page.provenance.document_id, "doc-file");
    assert!(page.next_offset.is_some());
}

#[test]
fn file_and_result_text_are_distinct_documents() {
    let store = Arc::new(MemoryIndexedTextStore::new());
    let file = TextLocator {
        case_id: "case".into(),
        file_id: "file".into(),
        result_id: None,
        source: IndexedTextSource::File,
    };
    let result = TextLocator {
        case_id: "case".into(),
        file_id: "file".into(),
        result_id: Some("result".into()),
        source: IndexedTextSource::Result,
    };
    store
        .insert(
            file.clone(),
            "file body",
            provenance("file-doc", IndexedTextSource::File),
            vec![],
        )
        .unwrap();
    store
        .insert(
            result.clone(),
            "result body",
            provenance("result-doc", IndexedTextSource::Result),
            vec![],
        )
        .unwrap();
    let service = TextViewService::new(store);
    let cancel = CancellationToken::new();

    let file_page = service
        .page(
            &TextPageRequest {
                locator: file,
                offset: TextOffset::ZERO,
                limit_bytes: None,
            },
            &cancel,
        )
        .unwrap();
    let result_page = service
        .page(
            &TextPageRequest {
                locator: result,
                offset: TextOffset::ZERO,
                limit_bytes: None,
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(file_page.text, "file body");
    assert_eq!(result_page.text, "result body");
}

#[test]
fn search_finds_a_literal_across_bounded_store_reads() {
    let store = Arc::new(MemoryIndexedTextStore::new());
    let locator = TextLocator {
        case_id: "case".into(),
        file_id: "large".into(),
        result_id: None,
        source: IndexedTextSource::File,
    };
    let mut text = "x".repeat(65_533);
    text.push_str("Needle follows");
    store
        .insert(
            locator.clone(),
            text,
            provenance("large-doc", IndexedTextSource::File),
            vec![],
        )
        .unwrap();
    let service = TextViewService::new(store);

    let found = service
        .search(
            &TextSearchRequest {
                locator,
                query: "needle".into(),
                after_offset: TextOffset::ZERO,
                case_sensitive: false,
                max_scan_bytes: Some(70_000),
                page_bytes: Some(1024),
            },
            &CancellationToken::new(),
        )
        .unwrap();

    assert_eq!(
        found.match_range,
        Some(TextRange {
            start_offset: TextOffset(65_533),
            end_offset: TextOffset(65_539),
        })
    );
    assert_eq!(found.page_offset, Some(TextOffset(64_512)));
    let snippet = found.snippet.unwrap();
    assert!(snippet.text.contains("Needle follows"));
    assert_eq!(snippet.highlights[0].kind, TextHighlightKind::SearchHit);
}

#[test]
fn search_reports_when_the_scan_bound_stops_before_end() {
    let store = Arc::new(MemoryIndexedTextStore::new());
    let locator = store
        .insert_file("case", "file", "a".repeat(10_000), "doc")
        .unwrap();
    let service = TextViewService::new(store);
    let result = service
        .search(
            &TextSearchRequest {
                locator,
                query: "missing".into(),
                after_offset: TextOffset::ZERO,
                case_sensitive: true,
                max_scan_bytes: Some(1024),
                page_bytes: None,
            },
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(result.match_range.is_none());
    assert!(result.bounded);
    assert_eq!(result.scanned_bytes, TextOffset(1024));
}

#[test]
fn cancellation_is_checked_before_store_work() {
    let store = Arc::new(MemoryIndexedTextStore::new());
    let locator = store
        .insert_file("case", "file", "body", "doc")
        .unwrap();
    let service = TextViewService::new(store);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let error = service
        .page(
            &TextPageRequest {
                locator,
                offset: TextOffset::ZERO,
                limit_bytes: None,
            },
            &cancel,
        )
        .unwrap_err();
    assert_eq!(error, TextViewError::Cancelled);
}

#[test]
fn offsets_serialize_as_decimal_strings_and_match_uses_the_frontend_field_name() {
    let payload = serde_json::to_value(postmortem_text_view::TextSearchResult {
        match_range: Some(TextRange {
            start_offset: TextOffset(9_007_199_254_740_993),
            end_offset: TextOffset(9_007_199_254_740_999),
        }),
        page_offset: Some(TextOffset(9_007_199_254_700_000)),
        snippet: None,
        scanned_bytes: TextOffset(10),
        bounded: false,
    })
    .unwrap();
    assert_eq!(payload["match"]["startOffset"], "9007199254740993");
    assert_eq!(payload["pageOffset"], "9007199254700000");
    assert_eq!(payload["scannedBytes"], "10");
}
