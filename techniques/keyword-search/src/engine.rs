use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use serde_json::{Map, Number, Value};

use crate::{
    config::{KeywordSearchConfig, SearchField},
    extract::{ByteMapping, TextSegment, extract},
    model::{
        Artifact, HARD_MAX_MATCH_TEXT_BYTES, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseStats,
        PluginError, Provenance, Warning, basename, bounded_text, metadata_string, source_path,
    },
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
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
        self.progress.push((completed, total, message.to_owned()));
        Ok(())
    }
}

pub fn analyze_input(
    input: &InputMessage,
    config: &KeywordSearchConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    if config.skip_known_files && is_known_good(input) {
        return Ok(ParseStats {
            skipped_known_file: true,
            extraction_method: "skipped-known-file".into(),
            ..ParseStats::default()
        });
    }
    if config.expression_count == 0 {
        return Ok(ParseStats {
            extraction_method: "no-keywords-configured".into(),
            ..ParseStats::default()
        });
    }

    let source = source_path(input);
    let filename = basename(input);
    let extracted = extract(&input.staged_path, &filename, config, &cancelled)?;
    let mut stats = ParseStats {
        bytes_read: extracted.bytes_read,
        extracted_text_bytes: extracted.extracted_text_bytes as u64,
        extraction_method: extracted.method.clone(),
        text_truncated: extracted.truncated,
        ..ParseStats::default()
    };
    for (code, message) in extracted.warnings {
        sink.warning(Warning { code, message })?;
        stats.warnings += 1;
    }
    if extracted.truncated {
        sink.warning(Warning {
            code: "EXTRACTED_TEXT_LIMIT".into(),
            message: format!(
                "text extraction stopped at the configured {} byte limit",
                config.max_extracted_text_bytes
            ),
        })?;
        stats.warnings += 1;
    }

    let total_targets = extracted.segments.len() + 2;
    let mut completed_targets = 0usize;
    for segment in &extracted.segments {
        check_cancelled(&cancelled)?;
        search_target(
            input,
            config,
            &source,
            &filename,
            SearchField::Content,
            segment,
            &mut stats,
            sink,
            &cancelled,
        )?;
        completed_targets += 1;
        if completed_targets % 64 == 0 || completed_targets == total_targets {
            sink.progress(
                completed_targets as u64,
                Some(total_targets as u64),
                "Searching extracted text",
            )?;
        }
        if stats.hits as usize >= config.max_hits_per_input {
            let content_targets_remain = completed_targets < extracted.segments.len();
            stats.hits_truncated |= content_targets_remain
                || config.plan.searches_field(SearchField::Filename)
                || config.plan.searches_field(SearchField::Path);
            break;
        }
    }

    if (stats.hits as usize) < config.max_hits_per_input {
        let filename_segment = TextSegment {
            text: filename.clone(),
            source_byte_offset: 0,
            source_byte_length: 0,
            method: "file-metadata".into(),
            unit: Some("filename".into()),
            mapping: ByteMapping::Decoded,
        };
        search_target(
            input,
            config,
            &source,
            &filename,
            SearchField::Filename,
            &filename_segment,
            &mut stats,
            sink,
            &cancelled,
        )?;
        completed_targets += 1;
    }
    if (stats.hits as usize) < config.max_hits_per_input {
        let path_segment = TextSegment {
            text: source.clone(),
            source_byte_offset: 0,
            source_byte_length: 0,
            method: "file-metadata".into(),
            unit: Some("path".into()),
            mapping: ByteMapping::Decoded,
        };
        search_target(
            input,
            config,
            &source,
            &filename,
            SearchField::Path,
            &path_segment,
            &mut stats,
            sink,
            &cancelled,
        )?;
        completed_targets += 1;
    }
    sink.progress(
        completed_targets as u64,
        Some(total_targets as u64),
        "Keyword search complete",
    )?;

    if stats.hits_truncated {
        sink.warning(Warning {
            code: "HIT_LIMIT".into(),
            message: format!(
                "stopped after {} keyword hits for this input",
                config.max_hits_per_input
            ),
        })?;
        stats.warnings += 1;
    }
    check_cancelled(&cancelled)?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn search_target(
    input: &InputMessage,
    config: &KeywordSearchConfig,
    source: &str,
    filename: &str,
    field: SearchField,
    segment: &TextSegment,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
    cancelled: &AtomicBool,
) -> Result<(), PluginError> {
    let remaining = config
        .max_hits_per_input
        .saturating_sub(stats.hits as usize);
    let (hits, truncated) = config
        .plan
        .find(field, &segment.text, remaining, cancelled)?;
    if truncated {
        stats.hits_truncated = true;
    }
    let mut previous_byte = 0usize;
    let mut previous_char = 0usize;
    for hit in hits {
        check_cancelled(cancelled)?;
        if hit.start >= previous_byte {
            previous_char += segment.text[previous_byte..hit.start].chars().count();
            previous_byte = hit.start;
        }
        let match_char_offset = previous_char;
        let match_char_length = segment.text[hit.start..hit.end].chars().count();
        let expression = config.plan.expression(hit.expression_index);
        let (snippet, highlight_start, highlight_end, snippet_match_truncated) =
            snippet(&segment.text, hit.start, hit.end, config.snippet_chars);
        let raw_match = &segment.text[hit.start..hit.end];
        let matched_text = bounded_text(raw_match, HARD_MAX_MATCH_TEXT_BYTES);
        let matched_text_truncated = matched_text.chars().count() < raw_match.chars().count();

        let mut attributes = Map::new();
        attributes.insert("source_path".into(), Value::String(source.to_owned()));
        attributes.insert("filename".into(), Value::String(filename.to_owned()));
        if let Some(object_id) = input.object_id.clone() {
            attributes.insert("object_id".into(), object_id);
        }
        attributes.insert(
            "keyword_list_id".into(),
            Value::String(expression.list_id.clone()),
        );
        attributes.insert(
            "keyword_list".into(),
            Value::String(expression.list_name.clone()),
        );
        attributes.insert("expression_index".into(), number(expression.index as u64));
        attributes.insert("keyword".into(), Value::String(expression.value.clone()));
        attributes.insert(
            "match_type".into(),
            Value::String(expression.match_type.as_str().into()),
        );
        attributes.insert(
            "case_sensitive".into(),
            Value::Bool(expression.case_sensitive),
        );
        attributes.insert("notify_requested".into(), Value::Bool(expression.notify));
        attributes.insert("field".into(), Value::String(field.as_str().into()));
        attributes.insert("matched_text".into(), Value::String(matched_text));
        attributes.insert(
            "matched_text_truncated".into(),
            Value::Bool(matched_text_truncated),
        );
        attributes.insert(
            "snippet_match_truncated".into(),
            Value::Bool(snippet_match_truncated),
        );
        attributes.insert("match_byte_offset".into(), number(hit.start as u64));
        attributes.insert(
            "match_byte_length".into(),
            number((hit.end - hit.start) as u64),
        );
        attributes.insert("match_char_offset".into(), number(match_char_offset as u64));
        attributes.insert("match_char_length".into(), number(match_char_length as u64));
        attributes.insert("snippet".into(), Value::String(snippet));
        attributes.insert(
            "snippet_highlight_start".into(),
            number(highlight_start as u64),
        );
        attributes.insert("snippet_highlight_end".into(), number(highlight_end as u64));
        attributes.insert(
            "extraction_method".into(),
            Value::String(segment.method.clone()),
        );
        attributes.insert(
            "coordinate_space".into(),
            Value::String(segment.mapping.coordinate_space().into()),
        );
        if let Some(unit) = &segment.unit {
            attributes.insert("extraction_unit".into(), Value::String(unit.clone()));
        }
        attributes.insert("text_truncated".into(), Value::Bool(stats.text_truncated));
        attributes.insert(
            "search_plan_sha256".into(),
            Value::String(config.plan_sha256.clone()),
        );

        let (byte_offset, byte_length) =
            if field == SearchField::Content && segment.mapping == ByteMapping::Direct {
                (
                    segment.source_byte_offset.saturating_add(hit.start as u64),
                    (hit.end - hit.start) as u64,
                )
            } else {
                (segment.source_byte_offset, segment.source_byte_length)
            };
        let artifact = Artifact {
            artifact_type: "analysis.keyword_hit".into(),
            category: "analysis".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: source.to_owned(),
                byte_offset,
                byte_length,
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                extraction_method: segment.method.clone(),
                extraction_unit: segment.unit.clone(),
                coordinate_space: segment.mapping.coordinate_space().into(),
            },
            sensitivity: "private".into(),
        };
        sink.artifact(artifact)?;
        stats.record("analysis.keyword_hit");
    }
    Ok(())
}

fn is_known_good(input: &InputMessage) -> bool {
    metadata_string(&input.metadata, &["known_status", "knownStatus"])
        .map(|value| {
            matches!(
                value.to_ascii_lowercase().replace(['-', ' '], "_").as_str(),
                "known" | "known_good" | "known_uninteresting"
            )
        })
        .unwrap_or(false)
}

fn snippet(text: &str, start: usize, end: usize, max_chars: usize) -> (String, usize, usize, bool) {
    let match_chars = text[start..end].chars().count();
    if match_chars >= max_chars {
        let visible = text[start..end].chars().take(max_chars).collect::<String>();
        let visible_chars = visible.chars().count();
        return (
            sanitize_snippet(&visible),
            0,
            visible_chars,
            match_chars > max_chars,
        );
    }
    let context = max_chars.saturating_sub(match_chars);
    let before_limit = context / 2;
    let after_limit = context.saturating_sub(before_limit);
    let before_reversed = text[..start]
        .chars()
        .rev()
        .take(before_limit)
        .collect::<Vec<_>>();
    let before = before_reversed.iter().rev().collect::<String>();
    let matched = text[start..end].to_owned();
    let after = text[end..].chars().take(after_limit).collect::<String>();
    let highlight_start = before.chars().count();
    let highlight_end = highlight_start + matched.chars().count();
    let combined = format!("{before}{matched}{after}");
    (
        sanitize_snippet(&combined),
        highlight_start,
        highlight_end,
        false,
    )
}

fn sanitize_snippet(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() && !matches!(character, '\t' | '\n' | '\r') {
                '�'
            } else {
                character
            }
        })
        .collect()
}

fn number(value: u64) -> Value {
    Value::Number(Number::from(value))
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Acquire) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
