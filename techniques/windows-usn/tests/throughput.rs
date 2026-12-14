//! Opt-in, parser-only throughput baseline on repeated, valid V2 records.
//! This does not include JSONL serialization, worker I/O, database ingestion,
//! sparse padding, V3 records, malformed input, or cold filesystem reads.
use std::{
    fs::File,
    io::{BufWriter, Write},
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

use martyrdom_windows_usn::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::Map;
use tempfile::tempdir;

const RECORDS: u64 = 50_000;
const RECORD_BYTES: usize = 80;

#[derive(Default)]
struct CountingSink {
    count: u64,
    first_offset: Option<u64>,
    last_offset: Option<u64>,
    warnings: Vec<Warning>,
}

impl ArtifactSink for CountingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.first_offset
            .get_or_insert(artifact.provenance.byte_offset);
        self.last_offset = Some(artifact.provenance.byte_offset);
        self.count += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
}

#[test]
#[ignore = "run explicitly for a parser-only synthetic USN throughput baseline"]
fn repeated_v2_records_parser_baseline() {
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic-v2-v3.j");
    let fixture = std::fs::read(fixture).unwrap();
    let record = &fixture[4096..4096 + RECORD_BYTES];
    assert_eq!(
        u32::from_le_bytes(record[..4].try_into().unwrap()) as usize,
        RECORD_BYTES
    );
    assert_eq!(u16::from_le_bytes(record[4..6].try_into().unwrap()), 2);

    let dir = tempdir().unwrap();
    let path = dir.path().join("repeated-v2.j");
    let mut output = BufWriter::new(File::create(&path).unwrap());
    for _ in 0..RECORDS {
        output.write_all(record).unwrap();
    }
    output.flush().unwrap();
    drop(output);
    let input = InputMessage {
        input_id: "synthetic-v2-throughput".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut samples = Vec::new();
    for iteration in 0..3 {
        let mut sink = CountingSink::default();
        let start = Instant::now();
        let stats = parse_input(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(sink.count, RECORDS);
        assert_eq!(stats.records_seen, RECORDS);
        assert_eq!(stats.artifacts, RECORDS);
        assert_eq!(stats.bytes_scanned, RECORDS * RECORD_BYTES as u64);
        assert_eq!(sink.first_offset, Some(0));
        assert_eq!(sink.last_offset, Some((RECORDS - 1) * RECORD_BYTES as u64));
        assert!(sink.warnings.is_empty());
        assert!(!stats.partial);
        println!(
            "usn_parser records={RECORDS} iteration={iteration} elapsed_ms={:.3}",
            elapsed.as_secs_f64() * 1000.0
        );
        samples.push(elapsed);
    }
    samples.sort_unstable();
    println!(
        "usn_parser median_ms={:.3}",
        samples[1].as_secs_f64() * 1000.0
    );
}
