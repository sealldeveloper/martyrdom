use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use serde_json::{Value, json};

use crate::{
    jumplist::{parse_automatic, parse_custom},
    lnk::parse_lnk,
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning, provenance,
        source_name,
    },
    shellbags::parse_shellbags,
    util::profile_context,
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_messages: Vec<(u64, Option<u64>, String)>,
}
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_messages
            .push((completed, total, message.into()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let basename = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .unwrap_or_default();
    let lower = basename.to_ascii_lowercase();
    if matches!(lower.as_str(), "ntuser.dat" | "usrclass.dat") {
        return parse_shellbags(input, metadata.len(), config, &cancelled, sink);
    }

    let data = std::fs::read(&input.staged_path)?;
    let mut stats = ParseStats {
        bytes_read: data.len() as u64,
        ..ParseStats::default()
    };
    let app_id = basename.split('.').next().unwrap_or_default();
    if lower.ends_with(".automaticdestinations-ms") {
        let (records, warnings) =
            parse_automatic(data, app_id, config.max_streams, config.max_string_bytes)?;
        for warning in warnings {
            emit_warning("JUMP_LIST_PARTIAL", warning, &mut stats, sink)?;
        }
        let profile = profile_context(input);
        for record in records {
            check_cancelled(&cancelled)?;
            for warning in &record.warnings {
                emit_warning("JUMP_LIST_ENTRY_PARTIAL", warning, &mut stats, sink)?;
            }
            let mut attributes = profile.clone();
            attributes.extend(record.attributes);
            let mut prov = provenance(
                input,
                "windows-automatic-destinations",
                record.locator,
                Some(&record.schema),
            );
            prov.byte_offset = record.byte_offset;
            prov.byte_length = Some(record.byte_length);
            emit_artifact(
                Artifact {
                    artifact_type: "os.jump_list".into(),
                    category: "data".into(),
                    timestamp: record.timestamp,
                    attributes,
                    provenance: prov,
                    sensitivity: "private".into(),
                },
                config,
                &mut stats,
                sink,
            )?;
        }
    } else if lower.ends_with(".customdestinations-ms") {
        let (records, warnings) =
            parse_custom(&data, app_id, config.max_streams, config.max_string_bytes)?;
        for warning in warnings {
            emit_warning("JUMP_LIST_PARTIAL", warning, &mut stats, sink)?;
        }
        let profile = profile_context(input);
        for record in records {
            check_cancelled(&cancelled)?;
            for warning in &record.warnings {
                emit_warning("JUMP_LIST_ENTRY_PARTIAL", warning, &mut stats, sink)?;
            }
            let mut attributes = profile.clone();
            attributes.extend(record.attributes);
            let mut prov = provenance(
                input,
                "windows-custom-destinations",
                record.locator,
                Some(&record.schema),
            );
            prov.byte_offset = record.byte_offset;
            prov.byte_length = Some(record.byte_length);
            emit_artifact(
                Artifact {
                    artifact_type: "os.jump_list".into(),
                    category: "data".into(),
                    timestamp: record.timestamp,
                    attributes,
                    provenance: prov,
                    sensitivity: "private".into(),
                },
                config,
                &mut stats,
                sink,
            )?;
        }
    } else if lower.ends_with(".lnk") {
        let parsed = parse_lnk(&data, 0, config.max_string_bytes)?;
        for warning in parsed.warnings {
            emit_warning("SHORTCUT_PARTIAL", warning, &mut stats, sink)?;
        }
        let mut attributes = profile_context(input);
        attributes.extend(parsed.attributes);
        attributes.insert("evidence_kind".into(), Value::String("shortcut".into()));
        let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
        attributes.insert("recent_document".into(), json!(source.contains("/recent/")));
        attributes.insert("shortcut_name".into(), Value::String(basename.into()));
        let mut prov = provenance(input, "windows-shell-link", "LNK", Some("MS-SHLLINK"));
        prov.byte_offset = Some(0);
        prov.byte_length = Some(parsed.consumed as u64);
        emit_artifact(
            Artifact {
                artifact_type: "os.shortcut".into(),
                category: "data".into(),
                timestamp: parsed.timestamp,
                attributes,
                provenance: prov,
                sensitivity: "private".into(),
            },
            config,
            &mut stats,
            sink,
        )?;
    } else {
        return Err(PluginError::UnsupportedInput(basename.into()));
    }
    Ok(stats)
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn emit_artifact(
    artifact: Artifact,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    let artifact_type = artifact.artifact_type.clone();
    sink.artifact(artifact)?;
    stats.record(&artifact_type);
    if stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(stats.artifacts, None, "Parsing Windows shell evidence")?;
    }
    Ok(())
}

pub(crate) fn emit_warning(
    code: &str,
    message: impl Into<String>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}
