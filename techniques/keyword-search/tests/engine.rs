use std::{
    io::{Cursor, Write},
    sync::{Arc, atomic::AtomicBool},
};

use postmortem_keyword_search::{CollectingSink, InputMessage, KeywordSearchConfig, analyze_input};
use serde_json::{Map, Value, json};
use tempfile::NamedTempFile;
use zip::{ZipWriter, write::SimpleFileOptions};

fn input(path: &std::path::Path, source: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source.into()));
    InputMessage {
        input_id: "input-1".into(),
        object_id: Some(json!("file-42")),
        staged_path: path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

fn keyword_config(extra: Value) -> KeywordSearchConfig {
    KeywordSearchConfig::from_json(&extra).unwrap()
}

#[test]
fn exact_substring_and_regex_hits_have_offsets_snippets_and_list_provenance() {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(b"Cat concatenate secret-42 cat.\n").unwrap();
    let config = keyword_config(json!({
        "keywordLists":[{
            "id":"triage",
            "name":"Triage terms",
            "notify":true,
            "keywords":[
                {"value":"cat","matchType":"exact"},
                {"value":"cat","matchType":"substring"},
                {"value":"secret-[0-9]+","matchType":"regex"}
            ]
        }]
    }));
    let mut sink = CollectingSink::default();
    let stats = analyze_input(
        &input(file.path(), "/evidence/Users/alice/notes.txt"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.hits, 6);
    assert_eq!(stats.extraction_method, "utf-8-text");
    assert!(!stats.text_truncated);
    let exact = sink
        .artifacts
        .iter()
        .filter(|artifact| artifact.attributes["match_type"] == "exact")
        .collect::<Vec<_>>();
    assert_eq!(exact.len(), 2, "exact must not match inside concatenate");
    let regex = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["match_type"] == "regex")
        .unwrap();
    assert_eq!(regex.attributes["matched_text"], "secret-42");
    assert_eq!(regex.attributes["keyword_list_id"], "triage");
    assert_eq!(regex.attributes["notify_requested"], true);
    assert_eq!(regex.attributes["field"], "content");
    assert_eq!(regex.provenance.source, "/evidence/Users/alice/notes.txt");
    assert_eq!(regex.provenance.coordinate_space, "source_bytes");
    assert_eq!(
        regex.provenance.byte_offset,
        "Cat concatenate ".len() as u64
    );
    assert_eq!(regex.provenance.byte_length, "secret-42".len() as u64);
    assert!(
        regex.attributes["snippet"]
            .as_str()
            .unwrap()
            .contains("secret-42")
    );
    assert_eq!(regex.attributes["object_id"], "file-42");
}

#[test]
fn binary_fallback_finds_ascii_and_utf16_strings_without_exposing_stage_path() {
    let mut file = NamedTempFile::new().unwrap();
    let mut bytes = vec![0, 1, 2, 0xff];
    bytes.extend_from_slice(b"PREFIX password RESET");
    bytes.extend_from_slice(&[0, 0xff, 0]);
    for unit in "TOKEN42".encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    file.write_all(&bytes).unwrap();
    let config = keyword_config(json!({
        "keywordLists":[{
            "name":"Secrets",
            "keywords":[
                {"value":"password","matchType":"exact"},
                {"value":"TOKEN[0-9]+","matchType":"regex"}
            ]
        }]
    }));
    let mut sink = CollectingSink::default();
    let stats = analyze_input(
        &input(file.path(), "/evidence/memory/pagefile.bin"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.extraction_method, "binary-strings");
    assert!(
        sink.artifacts
            .iter()
            .any(|artifact| artifact.attributes["matched_text"] == "password")
    );
    assert_eq!(
        sink.artifacts
            .iter()
            .filter(|artifact| artifact.attributes["matched_text"] == "TOKEN42")
            .count(),
        1,
        "wrong-endian UTF-16 decoding must not create a duplicate hit"
    );
    let encoded = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!encoded.contains(file.path().to_string_lossy().as_ref()));
}

#[test]
fn ooxml_text_is_searched_with_member_provenance() {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file("word/document.xml", SimpleFileOptions::default())
        .unwrap();
    writer
        .write_all(b"<w:document><w:p><w:t>forensic needle</w:t></w:p></w:document>")
        .unwrap();
    let archive = writer.finish().unwrap().into_inner();
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(&archive).unwrap();
    let config = keyword_config(json!({
        "keywordLists":[{
            "name":"Documents",
            "keywords":[{"value":"forensic needle","matchType":"exact"}]
        }]
    }));
    let mut sink = CollectingSink::default();
    let stats = analyze_input(
        &input(file.path(), "/evidence/report.docx"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.hits, 1);
    assert_eq!(stats.extraction_method, "zip-xml");
    assert_eq!(
        sink.artifacts[0].attributes["extraction_unit"],
        "word/document.xml"
    );
    assert_eq!(
        sink.artifacts[0].provenance.coordinate_space,
        "extracted_member_text"
    );
}

#[test]
fn filename_and_path_are_explicit_opt_in_search_fields() {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(b"no matching content").unwrap();
    let config = keyword_config(json!({
        "keywordLists":[{
            "name":"Names",
            "keywords":[
                {"value":"passwords","matchType":"substring","fields":["filename"]},
                {"value":"alice","matchType":"exact","fields":["path"]}
            ]
        }]
    }));
    let mut sink = CollectingSink::default();
    let stats = analyze_input(
        &input(file.path(), "/evidence/Users/alice/passwords.txt"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.hits, 2);
    assert!(
        sink.artifacts
            .iter()
            .any(|artifact| artifact.attributes["field"] == "filename")
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|artifact| artifact.attributes["field"] == "path")
    );
}

#[test]
fn unsafe_or_ambiguous_configuration_is_rejected() {
    let substring = KeywordSearchConfig::from_json(&json!({
        "keywordLists":[{"name":"bad","keywords":[{"value":"two words","matchType":"substring"}]}]
    }))
    .unwrap_err();
    assert!(
        substring
            .to_string()
            .contains("letters, numbers, or underscore")
    );

    let empty_regex = KeywordSearchConfig::from_json(&json!({
        "keywordLists":[{"name":"bad","keywords":[{"value":".*","matchType":"regex"}]}]
    }))
    .unwrap_err();
    assert!(empty_regex.to_string().contains("empty text"));
}

#[test]
fn snippets_remain_bounded_when_regex_match_is_larger_than_context() {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(&vec![b'A'; 200]).unwrap();
    let config = keyword_config(json!({
        "snippetChars":32,
        "keywordLists":[{"name":"runs","keywords":[{"value":"A+","matchType":"regex","caseSensitive":true}]}]
    }));
    let mut sink = CollectingSink::default();
    let stats = analyze_input(
        &input(file.path(), "/evidence/run.txt"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.hits, 1);
    let hit = &sink.artifacts[0];
    assert_eq!(
        hit.attributes["snippet"].as_str().unwrap().chars().count(),
        32
    );
    assert_eq!(hit.attributes["snippet_match_truncated"], true);
    assert_eq!(hit.attributes["matched_text_truncated"], false);
}

#[test]
fn hit_limit_is_explicit_and_bounded() {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(b"needle needle needle").unwrap();
    let config = keyword_config(json!({
        "maxHitsPerInput":2,
        "keywordLists":[{"name":"terms","keywords":[{"value":"needle","matchType":"exact"}]}]
    }));
    let mut sink = CollectingSink::default();
    let stats = analyze_input(
        &input(file.path(), "/evidence/repeated.txt"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.hits, 2);
    assert!(stats.hits_truncated);
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "HIT_LIMIT")
    );
}

#[test]
fn cancellation_is_checked_before_evidence_is_opened() {
    let config = keyword_config(json!({
        "keywordLists":[{"name":"terms","keywords":[{"value":"needle","matchType":"exact"}]}]
    }));
    let mut sink = CollectingSink::default();
    let error = analyze_input(
        &input(std::path::Path::new("/not/read"), "/evidence/file.txt"),
        &config,
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(error.code(), "CANCELLED");
}

#[test]
fn known_good_files_can_be_skipped_before_reading() {
    let path = std::path::PathBuf::from("/definitely/not/a/staged/file");
    let mut message = input(&path, "/evidence/known.dll");
    message
        .metadata
        .insert("known_status".into(), Value::String("known_good".into()));
    let config = keyword_config(json!({
        "skipKnownFiles":true,
        "keywordLists":[{"name":"terms","keywords":[{"value":"needle","matchType":"exact"}]}]
    }));
    let mut sink = CollectingSink::default();
    let stats = analyze_input(
        &message,
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert!(stats.skipped_known_file);
    assert!(sink.artifacts.is_empty());
}
