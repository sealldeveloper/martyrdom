use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

use martyrdom_windows_thumbcache::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::Map;
use sha2::{Digest, Sha256};

#[derive(Default)]
struct DigestSink {
    artifacts: u64,
    warnings: u64,
    digest: Sha256,
}

impl ArtifactSink for DigestSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts += 1;
        self.digest
            .update(artifact.provenance.byte_offset.to_le_bytes());
        self.digest.update(
            artifact.attributes["data_sha256"]
                .as_str()
                .unwrap()
                .as_bytes(),
        );
        Ok(())
    }

    fn warning(&mut self, _warning: Warning) -> Result<(), PluginError> {
        self.warnings += 1;
        Ok(())
    }
}

// Diagnostic only: repeat an existing, valid v21 entry without changing its payload.
// Compare identical release binaries and source trees before asserting any speedup.
#[test]
#[ignore = "manual release-build ingestion benchmark"]
fn repeated_raster_entry_throughput() {
    const COUNT: u32 = 20_000;
    let fixture = std::fs::read(format!(
        "{}/fixtures/synthetic-v21.db",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let entry_size = u32::from_le_bytes(fixture[28..32].try_into().unwrap()) as usize;
    let mut bytes = Vec::with_capacity(24 + COUNT as usize * entry_size);
    bytes.extend_from_slice(&fixture[..24]);
    for _ in 0..COUNT {
        bytes.extend_from_slice(&fixture[24..24 + entry_size]);
    }
    let available = bytes.len() as u32;
    bytes[16..20].copy_from_slice(&available.to_le_bytes());
    bytes[20..24].copy_from_slice(&COUNT.to_le_bytes());
    let directory = tempfile::tempdir().unwrap();
    let staged_path = directory.path().join("thumbcache_256.db");
    std::fs::write(&staged_path, bytes).unwrap();
    let input = InputMessage {
        input_id: "repeated-raster".into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    for iteration in 0..4 {
        let mut sink = DigestSink::default();
        let start = Instant::now();
        let stats = parse_input(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, COUNT as u64);
        assert_eq!(stats.valid_rasters, COUNT as u64);
        assert_eq!(sink.artifacts, COUNT as u64);
        assert_eq!(sink.warnings, 0);
        eprintln!(
            "thumbcache run={iteration} elapsed_ms={:.3} digest={:x}",
            start.elapsed().as_secs_f64() * 1000.0,
            sink.digest.finalize()
        );
    }
}
