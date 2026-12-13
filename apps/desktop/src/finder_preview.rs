//! Finder tree preview. Never forward whole artifacts, decoded free text, or fork data.
use postmortem_macos_activity::{
    Artifact, ArtifactSink, ParseConfig, PluginError, Warning, parse_finder_bytes,
};
use serde_json::{Value, json};
use std::sync::atomic::AtomicBool;

const MAX_ROWS: usize = 256;

#[derive(Default)]
struct Preview(Vec<Value>);

impl ArtifactSink for Preview {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        if self.0.len() >= MAX_ROWS {
            return Ok(());
        }
        let fields = Value::Object(artifact.attributes);
        let mut row = match artifact.artifact_type.as_str() {
            "os.ds_store_entry" => {
                let filename = fields["filename"].as_str().unwrap_or_default();
                let filename = if filename.len() <= 512 && !filename.chars().any(char::is_control) {
                    filename
                } else {
                    "[omitted]"
                };
                json!({"filename": filename, "code": fields["record_code"], "type": fields["record_type"]})
            }
            "os.appledouble" => {
                let mut header = json!({"version": fields["version"], "extendedAttributes": fields["extended_attribute_count"]});
                if let Some(flags) = fields.pointer("/finder_info/flags") {
                    header["finderFlags"] = flags.clone();
                }
                if let Some(length) = fields.pointer("/resource_fork/length") {
                    header["resourceForkBytes"] = length.clone();
                }
                header
            }
            "os.extended_attribute" => {
                let name = match fields["name"].as_str() {
                    Some(
                        n @ ("com.apple.FinderInfo"
                        | "com.apple.ResourceFork"
                        | "com.apple.quarantine"
                        | "com.apple.metadata:_kMDItemUserTags"
                        | "com.apple.metadata:kMDItemWhereFroms"),
                    ) => n,
                    _ => "[other]",
                };
                let mut attr = json!({"attribute": name, "flags": fields["flags"]});
                if let Some(tags) = fields["tags"].as_array() {
                    attr["tagCount"] = json!(tags.len());
                }
                if let Some(time) = artifact.timestamp {
                    attr["quarantineTime"] = json!(time);
                }
                attr
            }
            _ => return Ok(()),
        };
        row["offset"] = json!(artifact.provenance.byte_offset);
        row["length"] = json!(artifact.provenance.byte_length);
        self.0.push(row);
        Ok(())
    }

    fn warning(&mut self, _: Warning) -> Result<(), PluginError> {
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub(crate) fn parse(name: &str, bytes: &[u8]) -> Result<Value, String> {
    let config = ParseConfig {
        max_input_bytes: 8 << 20,
        max_records: 8192,
        max_artifacts: 8192,
        max_text_bytes: 16 << 10,
        ..Default::default()
    };
    let mut preview = Preview::default();
    let stats = parse_finder_bytes(name, bytes, config, &AtomicBool::new(false), &mut preview)
        .map_err(|e| format!("Finder preview unavailable: {}", e.code()))?;
    Ok(json!({
        "format": if name.starts_with("._") { "AppleDouble" } else { ".DS_Store" },
        "records": stats.records_seen,
        "warnings": stats.warnings,
        "truncated": stats.artifacts > preview.0.len() as u64,
        "entries": preview.0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_contents_and_target_are_not_returned() {
        let mut bytes = vec![0; 26];
        bytes[..8].copy_from_slice(&[0, 5, 22, 7, 0, 2, 0, 0]);
        bytes[25] = 1;
        for word in [2u32, 38, 6] {
            bytes.extend(word.to_be_bytes());
        }
        bytes.extend(b"secret");
        let tree = parse("._secret", &bytes).unwrap();
        assert_eq!(tree["entries"][0]["resourceForkBytes"], 6);
        assert!(!tree.to_string().contains("secret"));
        assert!(parse(".DS_Store", &bytes).is_err());
        assert!(parse("other", &bytes).is_err());
    }

    #[test]
    fn ds_store_omits_string_values_and_caps_rows() {
        let mut bytes = vec![0; 16388];
        let mut words = |offset: usize, values: &[u32]| {
            for (chunk, word) in bytes[offset..].chunks_exact_mut(4).zip(values) {
                chunk.copy_from_slice(&word.to_be_bytes());
            }
        };
        words(0, &[1, 0x42756431, 2048, 2048, 2048]);
        words(2052, &[3, 0, 0, 4096 | 5, 8192 | 13]);
        words(3084, &[1]);
        words(3093, &[1]);
        words(4100, &[2, 1, 257, 1, 8192]);
        words(8196, &[0, 257]);
        bytes[3088..3093].copy_from_slice(b"\x04DSDB");
        let record = b"\0\0\0\x01\0Xcmmtustr\0\0\0\x06\0s\0e\0c\0r\0e\0t";
        for chunk in bytes[8204..].chunks_exact_mut(record.len()).take(257) {
            chunk.copy_from_slice(record);
        }
        let tree = parse(".ds_store", &bytes).unwrap();
        assert_eq!(tree["entries"][0]["filename"], "X");
        assert_eq!(tree["entries"].as_array().unwrap().len(), MAX_ROWS);
        assert_eq!(tree["truncated"], true);
        assert!(!tree.to_string().contains("secret"));
    }
}
