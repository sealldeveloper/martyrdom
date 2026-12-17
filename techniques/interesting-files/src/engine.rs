use std::{
    cell::OnceCell,
    collections::HashMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Number, Value};

use crate::{
    model::{
        Artifact, HARD_MAX_EVALUATED_STRING_BYTES, InputMessage, PLUGIN_ID, PLUGIN_VERSION,
        ParseConfig, ParseStats, PluginError, Provenance, Warning, bounded_text, metadata_string,
        source_path,
    },
    rules::{
        CompiledCondition, CompiledRule, CompiledRuleSet, NumberMatcher, RuleEffect, TextField,
        TextMatcher, TimeMatcher, ValueMatcher, parse_datetime_value,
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

struct InputFacts<'a> {
    source_path: String,
    source_path_lower: OnceCell<String>,
    source_path_ascii_lower: OnceCell<String>,
    name: String,
    name_lower: OnceCell<String>,
    name_ascii_lower: OnceCell<String>,
    extension: Option<String>,
    extension_lower: OnceCell<String>,
    kind: String,
    size: Option<u64>,
    modified_at: Option<DateTime<Utc>>,
    mime_types: Vec<String>,
    hashes: HashMap<String, String>,
    known_status: String,
    metadata: &'a Map<String, Value>,
    artifacts: Vec<&'a Map<String, Value>>,
}

impl InputFacts<'_> {
    fn source_path_lower(&self) -> &str {
        self.source_path_lower.get_or_init(|| {
            bounded_text(&self.source_path, HARD_MAX_EVALUATED_STRING_BYTES).to_lowercase()
        })
    }

    fn source_path_ascii_lower(&self) -> &str {
        self.source_path_ascii_lower.get_or_init(|| {
            bounded_text(&self.source_path, HARD_MAX_EVALUATED_STRING_BYTES).to_ascii_lowercase()
        })
    }

    fn name_lower(&self) -> &str {
        self.name_lower.get_or_init(|| {
            bounded_text(&self.name, HARD_MAX_EVALUATED_STRING_BYTES).to_lowercase()
        })
    }

    fn name_ascii_lower(&self) -> &str {
        self.name_ascii_lower.get_or_init(|| {
            bounded_text(&self.name, HARD_MAX_EVALUATED_STRING_BYTES).to_ascii_lowercase()
        })
    }

    fn extension_lower(&self) -> &str {
        self.extension_lower.get_or_init(|| {
            self.extension
                .as_deref()
                .map(|ext| bounded_text(ext, HARD_MAX_EVALUATED_STRING_BYTES).to_lowercase())
                .unwrap_or_default()
        })
    }
}

struct RuleMatch<'a> {
    rule: &'a CompiledRule,
    condition_labels: Vec<String>,
}

pub fn analyze_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let staged_metadata = std::fs::metadata(&input.staged_path)?;
    if !staged_metadata.is_file() && !staged_metadata.is_dir() {
        return Err(PluginError::UnsupportedInput(
            "staged input must be a regular file or directory".into(),
        ));
    }

    let (facts, truncated_artifact_records) =
        InputFacts::from_input(input, &staged_metadata, config.max_artifact_records);
    let mut stats = ParseStats {
        truncated_artifact_records: truncated_artifact_records as u64,
        ..ParseStats::default()
    };
    if truncated_artifact_records > 0 {
        sink.warning(Warning {
            code: "ARTIFACT_METADATA_LIMIT".into(),
            message: format!(
                "ignored {truncated_artifact_records} artifact metadata records beyond the configured limit"
            ),
        })?;
        stats.warnings += 1;
    }

    let total = config.rule_sets.len() as u64;
    for (index, rule_set) in config.rule_sets.iter().enumerate() {
        check_cancelled(&cancelled)?;
        if stats.artifacts as usize >= config.max_artifacts_per_input {
            sink.warning(Warning {
                code: "ARTIFACT_LIMIT".into(),
                message: format!(
                    "stopped after {} interesting-file results for this input",
                    config.max_artifacts_per_input
                ),
            })?;
            stats.warnings += 1;
            break;
        }

        stats.rule_sets_evaluated += 1;
        if rule_set.ignore_known_files && is_known_good(&facts.known_status) {
            stats.skipped_known_rule_sets += 1;
        } else {
            let outcome = evaluate_rule_set(
                rule_set,
                &facts,
                config.evaluation_time,
                &cancelled,
                &mut stats,
            )?;
            match outcome {
                SetOutcome::NoMatch => {}
                SetOutcome::Excluded => stats.excluded_rule_sets += 1,
                SetOutcome::Match {
                    matched,
                    implicit_include,
                } => {
                    let score = matched
                        .iter()
                        .map(|matched| matched.rule.score.unwrap_or(rule_set.default_score))
                        .max()
                        .unwrap_or(rule_set.default_score);
                    let score_class = score_class(rule_set, score);
                    let artifact = build_artifact(
                        input,
                        &facts,
                        rule_set,
                        &matched,
                        implicit_include,
                        score,
                        score_class,
                        config.evaluation_time,
                    );
                    sink.artifact(artifact)?;
                    stats.artifacts += 1;
                    stats.rule_sets_matched += 1;
                    stats.record_score_class(score_class);
                }
            }
        }

        let completed = index + 1;
        if completed % config.rule_batch_size == 0 || completed == config.rule_sets.len() {
            sink.progress(
                completed as u64,
                Some(total),
                "Evaluating interesting-file rule sets",
            )?;
        }
    }
    check_cancelled(&cancelled)?;
    Ok(stats)
}

enum SetOutcome<'a> {
    NoMatch,
    Excluded,
    Match {
        matched: Vec<RuleMatch<'a>>,
        implicit_include: bool,
    },
}

fn evaluate_rule_set<'a>(
    rule_set: &'a CompiledRuleSet,
    facts: &InputFacts<'_>,
    evaluation_time: DateTime<Utc>,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
) -> Result<SetOutcome<'a>, PluginError> {
    if rule_set.rules.is_empty() {
        return Ok(SetOutcome::NoMatch);
    }
    let has_includes = rule_set
        .rules
        .iter()
        .any(|rule| rule.effect == RuleEffect::Include);
    let mut matched_includes = Vec::new();
    let mut excluded = false;

    for rule in &rule_set.rules {
        check_cancelled(cancelled)?;
        stats.rules_evaluated += 1;
        let mut labels = Vec::with_capacity(rule.conditions.len());
        let mut matched = true;
        for condition in &rule.conditions {
            check_cancelled(cancelled)?;
            stats.conditions_evaluated += 1;
            if condition_matches(condition, facts, evaluation_time) {
                labels.push(condition.label());
            } else {
                matched = false;
                break;
            }
        }
        if !matched {
            continue;
        }
        stats.rules_matched += 1;
        match rule.effect {
            RuleEffect::Include => matched_includes.push(RuleMatch {
                rule,
                condition_labels: labels,
            }),
            RuleEffect::Exclude => excluded = true,
        }
    }

    if excluded {
        return Ok(SetOutcome::Excluded);
    }
    if has_includes && matched_includes.is_empty() {
        return Ok(SetOutcome::NoMatch);
    }
    Ok(SetOutcome::Match {
        matched: matched_includes,
        implicit_include: !has_includes,
    })
}

fn condition_matches(
    condition: &CompiledCondition,
    facts: &InputFacts<'_>,
    evaluation_time: DateTime<Utc>,
) -> bool {
    match condition {
        CompiledCondition::Text { field, matcher } => match field {
            TextField::Path => text_matches_with_cache(
                matcher,
                Some(&facts.source_path),
                || facts.source_path_lower(),
                || facts.source_path_ascii_lower(),
            ),
            TextField::Name => text_matches_with_cache(
                matcher,
                Some(&facts.name),
                || facts.name_lower(),
                || facts.name_ascii_lower(),
            ),
            TextField::Extension => match facts.extension.as_deref() {
                None => false,
                Some(ext) => {
                    let ext_bounded = bounded_text(ext, HARD_MAX_EVALUATED_STRING_BYTES);
                    text_matches_with_cache(
                        matcher,
                        Some(ext),
                        || facts.extension_lower(),
                        || ext_bounded.as_ref(),
                    )
                }
            },
            TextField::Kind => text_matches_with_cache(
                matcher,
                Some(&facts.kind),
                || &facts.kind,
                || &facts.kind,
            ),
            TextField::Mime => facts
                .mime_types
                .iter()
                .any(|mime_type| text_matches(matcher, Some(mime_type))),
        },
        CompiledCondition::Size(matcher) => number_matches(matcher, facts.size.map(|v| v as f64)),
        CompiledCondition::Modified(matcher) => {
            time_matches(matcher, facts.modified_at, evaluation_time)
        }
        CompiledCondition::Hash { algorithm, matcher } => {
            text_matches(matcher, facts.hashes.get(algorithm).map(String::as_str))
        }
        CompiledCondition::Metadata { key, matcher } => {
            value_matches(matcher, lookup_dotted(facts.metadata, key))
        }
        CompiledCondition::Artifact {
            artifact_type,
            attribute,
            matcher,
        } => facts.artifacts.iter().any(|artifact| {
            if artifact.get("type").and_then(Value::as_str) != Some(artifact_type.as_str()) {
                return false;
            }
            let Some(parts) = attribute else {
                return matches!(matcher, ValueMatcher::Exists);
            };
            let value = artifact
                .get("attributes")
                .and_then(Value::as_object)
                .and_then(|attributes| lookup_dotted(attributes, parts));
            value_matches(matcher, value)
        }),
    }
}

fn text_matches(matcher: &TextMatcher, actual: Option<&str>) -> bool {
    match matcher {
        TextMatcher::Exists => actual.is_some(),
        _ => {
            let Some(actual) = actual else {
                return false;
            };
            let actual = bounded_text(actual, HARD_MAX_EVALUATED_STRING_BYTES);
            match matcher {
                TextMatcher::Equals(expected, case_sensitive) => {
                    text_equals(&actual, expected, *case_sensitive)
                }
                TextMatcher::Contains(expected, case_sensitive) => {
                    if *case_sensitive {
                        actual.contains(expected.as_str())
                    } else {
                        actual.to_lowercase().contains(expected.as_str())
                    }
                }
                TextMatcher::StartsWith(expected, case_sensitive) => {
                    if *case_sensitive {
                        actual.starts_with(expected.as_str())
                    } else {
                        actual.to_lowercase().starts_with(expected.as_str())
                    }
                }
                TextMatcher::EndsWith(expected, case_sensitive) => {
                    if *case_sensitive {
                        actual.ends_with(expected.as_str())
                    } else {
                        actual.to_lowercase().ends_with(expected.as_str())
                    }
                }
                TextMatcher::Regex(regex) => regex.is_match(&actual),
                TextMatcher::In(expected, case_sensitive) => {
                    if *case_sensitive {
                        expected.contains(actual.as_ref())
                    } else if actual.bytes().all(|b| !b.is_ascii_uppercase()) {
                        expected.contains(actual.as_ref())
                    } else {
                        expected.contains(&actual.to_ascii_lowercase())
                    }
                }
                TextMatcher::ComponentEquals(expected, case_sensitive) => actual
                    .split(['/', '\\'])
                    .any(|component| text_equals(component, expected, *case_sensitive)),
                TextMatcher::Exists => true,
            }
        }
    }
}

fn text_matches_with_cache<'a>(
    matcher: &TextMatcher,
    actual: Option<&str>,
    lower: impl FnOnce() -> &'a str,
    ascii_lower: impl FnOnce() -> &'a str,
) -> bool {
    match matcher {
        TextMatcher::Exists => actual.is_some(),
        _ => {
            let Some(actual) = actual else {
                return false;
            };
            match matcher {
                TextMatcher::Equals(expected, case_sensitive) => {
                    let actual = bounded_text(actual, HARD_MAX_EVALUATED_STRING_BYTES);
                    text_equals(&actual, expected, *case_sensitive)
                }
                TextMatcher::Contains(expected, case_sensitive) => {
                    if *case_sensitive {
                        let actual = bounded_text(actual, HARD_MAX_EVALUATED_STRING_BYTES);
                        actual.contains(expected.as_str())
                    } else {
                        lower().contains(expected.as_str())
                    }
                }
                TextMatcher::StartsWith(expected, case_sensitive) => {
                    if *case_sensitive {
                        let actual = bounded_text(actual, HARD_MAX_EVALUATED_STRING_BYTES);
                        actual.starts_with(expected.as_str())
                    } else {
                        lower().starts_with(expected.as_str())
                    }
                }
                TextMatcher::EndsWith(expected, case_sensitive) => {
                    if *case_sensitive {
                        let actual = bounded_text(actual, HARD_MAX_EVALUATED_STRING_BYTES);
                        actual.ends_with(expected.as_str())
                    } else {
                        lower().ends_with(expected.as_str())
                    }
                }
                TextMatcher::Regex(regex) => {
                    let actual = bounded_text(actual, HARD_MAX_EVALUATED_STRING_BYTES);
                    regex.is_match(&actual)
                }
                TextMatcher::In(expected, case_sensitive) => {
                    if *case_sensitive {
                        let actual = bounded_text(actual, HARD_MAX_EVALUATED_STRING_BYTES);
                        expected.contains(actual.as_ref())
                    } else {
                        expected.contains(ascii_lower())
                    }
                }
                TextMatcher::ComponentEquals(expected, case_sensitive) => {
                    let actual = bounded_text(actual, HARD_MAX_EVALUATED_STRING_BYTES);
                    actual
                        .split(['/', '\\'])
                        .any(|component| text_equals(component, expected, *case_sensitive))
                }
                TextMatcher::Exists => true,
            }
        }
    }
}

fn number_matches(matcher: &NumberMatcher, actual: Option<f64>) -> bool {
    match matcher {
        NumberMatcher::Exists => actual.is_some(),
        _ => {
            let Some(actual) = actual else {
                return false;
            };
            match matcher {
                NumberMatcher::Equals(expected) => actual == *expected,
                NumberMatcher::GreaterThan(expected) => actual > *expected,
                NumberMatcher::GreaterOrEqual(expected) => actual >= *expected,
                NumberMatcher::LessThan(expected) => actual < *expected,
                NumberMatcher::LessOrEqual(expected) => actual <= *expected,
                NumberMatcher::Between(min, max) => actual >= *min && actual <= *max,
                NumberMatcher::Exists => true,
            }
        }
    }
}

fn time_matches(
    matcher: &TimeMatcher,
    actual: Option<DateTime<Utc>>,
    evaluation_time: DateTime<Utc>,
) -> bool {
    match matcher {
        TimeMatcher::Exists => actual.is_some(),
        _ => {
            let Some(actual) = actual else {
                return false;
            };
            match matcher {
                TimeMatcher::Before(expected) => actual < *expected,
                TimeMatcher::After(expected) => actual > *expected,
                TimeMatcher::WithinSeconds(seconds) => {
                    actual <= evaluation_time
                        && evaluation_time.signed_duration_since(actual).num_seconds()
                            <= *seconds as i64
                }
                TimeMatcher::Exists => true,
            }
        }
    }
}

fn value_matches(matcher: &ValueMatcher, actual: Option<&Value>) -> bool {
    match matcher {
        ValueMatcher::Exists => actual.is_some(),
        ValueMatcher::Text(text_matcher) => {
            text_matches(text_matcher, actual.and_then(Value::as_str))
        }
        ValueMatcher::Number(number_matcher) => {
            number_matches(number_matcher, actual.and_then(Value::as_f64))
        }
        ValueMatcher::Equals(expected, case_sensitive) => actual
            .map(|actual| value_equals(actual, expected, *case_sensitive))
            .unwrap_or(false),
        ValueMatcher::In(expected, case_sensitive) => actual
            .map(|actual| {
                expected
                    .iter()
                    .any(|value| value_equals(actual, value, *case_sensitive))
            })
            .unwrap_or(false),
    }
}

fn value_equals(actual: &Value, expected: &Value, case_sensitive: bool) -> bool {
    match (actual, expected) {
        (Value::String(actual), Value::String(expected)) => {
            text_equals(actual, expected, case_sensitive)
        }
        _ => actual == expected,
    }
}

fn text_equals(actual: &str, expected: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        actual == expected
    } else {
        actual.eq_ignore_ascii_case(expected)
    }
}

fn lookup_dotted<'a>(root: &'a Map<String, Value>, parts: &[String]) -> Option<&'a Value> {
    let (first, rest) = parts.split_first()?;
    let mut value = root.get(first)?;
    for part in rest {
        value = value.as_object()?.get(part)?;
    }
    Some(value)
}

fn score_class(rule_set: &CompiledRuleSet, score: u8) -> &'static str {
    if score >= rule_set.notable_threshold {
        "notable"
    } else if score >= rule_set.likely_notable_threshold {
        "likely_notable"
    } else if score >= 40 {
        "interesting"
    } else {
        "informational"
    }
}

#[allow(clippy::too_many_arguments)]
fn build_artifact(
    input: &InputMessage,
    facts: &InputFacts<'_>,
    rule_set: &CompiledRuleSet,
    matched: &[RuleMatch<'_>],
    implicit_include: bool,
    score: u8,
    score_class: &str,
    evaluation_time: DateTime<Utc>,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert(
        "source_path".into(),
        Value::String(facts.source_path.clone()),
    );
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    attributes.insert("file_name".into(), Value::String(facts.name.clone()));
    attributes.insert("file_kind".into(), Value::String(facts.kind.clone()));
    if let Some(size) = facts.size {
        attributes.insert("size_bytes".into(), Value::Number(Number::from(size)));
    }
    if let Some(modified_at) = facts.modified_at {
        attributes.insert(
            "modified_at".into(),
            Value::String(modified_at.to_rfc3339_opts(SecondsFormat::Secs, true)),
        );
    }
    if let Some(mime_type) = facts.mime_types.first() {
        attributes.insert("mime_type".into(), Value::String(mime_type.clone()));
    }
    attributes.insert(
        "known_status".into(),
        Value::String(facts.known_status.clone()),
    );
    attributes.insert("rule_set_id".into(), Value::String(rule_set.id.clone()));
    attributes.insert("rule_set_name".into(), Value::String(rule_set.name.clone()));
    attributes.insert(
        "rule_set_version".into(),
        Value::String(rule_set.version.clone()),
    );
    if let Some(description) = &rule_set.description {
        attributes.insert(
            "rule_set_description".into(),
            Value::String(description.clone()),
        );
    }
    attributes.insert(
        "ignore_known_files".into(),
        Value::Bool(rule_set.ignore_known_files),
    );
    attributes.insert("implicit_include".into(), Value::Bool(implicit_include));
    attributes.insert("score".into(), Value::Number(Number::from(score)));
    attributes.insert("score_class".into(), Value::String(score_class.into()));
    attributes.insert("notable".into(), Value::Bool(score_class == "notable"));
    attributes.insert(
        "likely_notable".into(),
        Value::Bool(matches!(score_class, "notable" | "likely_notable")),
    );
    attributes.insert(
        "matched_rule_ids".into(),
        Value::Array(
            matched
                .iter()
                .map(|matched| Value::String(matched.rule.id.clone()))
                .collect(),
        ),
    );
    attributes.insert(
        "matched_rules".into(),
        Value::Array(
            matched
                .iter()
                .map(|matched| {
                    let mut value = Map::new();
                    value.insert("id".into(), Value::String(matched.rule.id.clone()));
                    if let Some(name) = &matched.rule.name {
                        value.insert("name".into(), Value::String(name.clone()));
                    }
                    value.insert(
                        "score".into(),
                        Value::Number(Number::from(
                            matched.rule.score.unwrap_or(rule_set.default_score),
                        )),
                    );
                    value.insert(
                        "conditions".into(),
                        Value::Array(
                            matched
                                .condition_labels
                                .iter()
                                .cloned()
                                .map(Value::String)
                                .collect(),
                        ),
                    );
                    Value::Object(value)
                })
                .collect(),
        ),
    );

    Artifact {
        artifact_type: "analysis.interesting_file".into(),
        category: "analysis".into(),
        timestamp: facts
            .modified_at
            .map(|value| value.to_rfc3339_opts(SecondsFormat::Secs, true)),
        attributes,
        provenance: Provenance {
            source: facts.source_path.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            rule_schema: rule_set.schema.clone(),
            rule_set_id: rule_set.id.clone(),
            rule_set_version: rule_set.version.clone(),
            rule_set_sha256: rule_set.digest.clone(),
            rule_source: rule_set.source.clone(),
            evaluation_time: evaluation_time.to_rfc3339_opts(SecondsFormat::Secs, true),
        },
        sensitivity: "internal".into(),
    }
}

impl<'a> InputFacts<'a> {
    fn from_input(
        input: &'a InputMessage,
        staged_metadata: &std::fs::Metadata,
        max_artifact_records: usize,
    ) -> (Self, usize) {
        let source_path = source_path(input).replace('\\', "/");
        let name = metadata_string(&input.metadata, &["name", "file_name", "fileName"])
            .or_else(|| {
                Path::new(&source_path)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| input.input_id.clone());
        let extension = Path::new(&name)
            .extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| extension.trim_start_matches('.').to_ascii_lowercase())
            .filter(|extension| !extension.is_empty());
        let kind = metadata_string(&input.metadata, &["kind", "object_kind", "objectKind"])
            .map(|kind| kind.to_ascii_lowercase())
            .filter(|kind| matches!(kind.as_str(), "file" | "directory"))
            .unwrap_or_else(|| {
                if staged_metadata.is_dir() {
                    "directory".into()
                } else {
                    "file".into()
                }
            });
        let size = metadata_u64(&input.metadata, &["size", "size_bytes", "sizeBytes"])
            .or_else(|| staged_metadata.is_file().then_some(staged_metadata.len()));
        let modified_at = metadata_value(&input.metadata, &["modified_at", "modifiedAt", "mtime"])
            .and_then(|value| parse_datetime_value(value).ok())
            .or_else(|| {
                input
                    .metadata
                    .get("times")
                    .and_then(Value::as_object)
                    .and_then(|times| times.get("modified"))
                    .and_then(|value| parse_datetime_value(value).ok())
            });

        let all_artifacts = input
            .metadata
            .get("artifacts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let artifacts = all_artifacts
            .iter()
            .take(max_artifact_records)
            .filter_map(Value::as_object)
            .collect::<Vec<_>>();
        let truncated = all_artifacts.len().saturating_sub(max_artifact_records);

        let mime_types = extract_mime_types(&input.metadata, &artifacts);
        let hashes = extract_hashes(&input.metadata, &artifacts);
        let known_status = extract_known_status(&input.metadata, &artifacts);
        (
            Self {
                source_path,
                source_path_lower: OnceCell::new(),
                source_path_ascii_lower: OnceCell::new(),
                name,
                name_lower: OnceCell::new(),
                name_ascii_lower: OnceCell::new(),
                extension,
                extension_lower: OnceCell::new(),
                kind,
                size,
                modified_at,
                mime_types,
                hashes,
                known_status,
                metadata: &input.metadata,
                artifacts,
            },
            truncated,
        )
    }
}

fn extract_mime_types(
    metadata: &Map<String, Value>,
    artifacts: &[&Map<String, Value>],
) -> Vec<String> {
    let mut values = Vec::new();
    for key in [
        "mime_type",
        "mimeType",
        "detected_mime_type",
        "detectedMimeType",
    ] {
        if let Some(value) = metadata.get(key).and_then(Value::as_str) {
            push_unique(&mut values, value.to_ascii_lowercase());
        }
    }
    for artifact in artifacts {
        if artifact.get("type").and_then(Value::as_str) != Some("file.type") {
            continue;
        }
        if let Some(attributes) = artifact.get("attributes").and_then(Value::as_object) {
            for key in ["mime_type", "mimeType", "detected_mime_type"] {
                if let Some(value) = attributes.get(key).and_then(Value::as_str) {
                    push_unique(&mut values, value.to_ascii_lowercase());
                }
            }
        }
    }
    values
}

fn extract_hashes(
    metadata: &Map<String, Value>,
    artifacts: &[&Map<String, Value>],
) -> HashMap<String, String> {
    let mut hashes = HashMap::new();
    if let Some(values) = metadata.get("hashes").and_then(Value::as_object) {
        for algorithm in ["md5", "sha1", "sha256"] {
            if let Some(value) = values.get(algorithm).and_then(Value::as_str) {
                insert_hash(&mut hashes, algorithm, value);
            }
        }
    }
    for algorithm in ["md5", "sha1", "sha256"] {
        if let Some(value) = metadata.get(algorithm).and_then(Value::as_str) {
            insert_hash(&mut hashes, algorithm, value);
        }
    }
    for artifact in artifacts {
        if artifact.get("type").and_then(Value::as_str) != Some("file.hash") {
            continue;
        }
        if let Some(attributes) = artifact.get("attributes").and_then(Value::as_object) {
            for algorithm in ["md5", "sha1", "sha256"] {
                if let Some(value) = attributes.get(algorithm).and_then(Value::as_str) {
                    insert_hash(&mut hashes, algorithm, value);
                }
            }
        }
    }
    hashes
}

fn insert_hash(hashes: &mut HashMap<String, String>, algorithm: &str, value: &str) {
    let expected = match algorithm {
        "md5" => 32,
        "sha1" => 40,
        "sha256" => 64,
        _ => return,
    };
    if value.len() == expected && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hashes.insert(algorithm.into(), value.to_ascii_lowercase());
    }
}

fn extract_known_status(
    metadata: &Map<String, Value>,
    artifacts: &[&Map<String, Value>],
) -> String {
    let mut status = "unknown".to_owned();
    for key in ["known_status", "knownStatus"] {
        if let Some(value) = metadata.get(key).and_then(Value::as_str) {
            status = preferred_known_status(&status, &normalize_known_status(value));
        }
    }
    for artifact in artifacts {
        if artifact.get("type").and_then(Value::as_str) != Some("file.hash") {
            continue;
        }
        if let Some(value) = artifact
            .get("attributes")
            .and_then(Value::as_object)
            .and_then(|attributes| attributes.get("known_status"))
            .and_then(Value::as_str)
        {
            status = preferred_known_status(&status, &normalize_known_status(value));
        }
    }
    status
}

fn preferred_known_status(current: &str, candidate: &str) -> String {
    let rank = |value: &str| match value {
        "notable" => 3,
        "no_change" => 2,
        "known" => 1,
        _ => 0,
    };
    if rank(candidate) > rank(current) {
        candidate.to_owned()
    } else {
        current.to_owned()
    }
}

fn normalize_known_status(value: &str) -> String {
    match value.to_ascii_lowercase().as_str() {
        "known" | "known_good" | "known-good" => "known".into(),
        "no_change" | "no-change" => "no_change".into(),
        "notable" | "known_bad" | "known-bad" => "notable".into(),
        _ => "unknown".into(),
    }
}

fn is_known_good(value: &str) -> bool {
    matches!(value, "known" | "no_change")
}

fn metadata_value<'a>(metadata: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|key| metadata.get(*key))
}

fn metadata_u64(metadata: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    metadata_value(metadata, keys).and_then(Value::as_u64)
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !value.is_empty() && !values.iter().any(|existing| existing == &value) {
        values.push(value);
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    fn input(path: &Path, metadata: Value) -> InputMessage {
        InputMessage {
            input_id: "input-1".into(),
            object_id: Some(json!("object-1")),
            staged_path: path.to_path_buf(),
            companions: Vec::new(),
            metadata: metadata.as_object().unwrap().clone(),
        }
    }

    fn config(rules: Value) -> ParseConfig {
        ParseConfig::from_json(&json!({
            "evaluationTime":"2026-01-10T00:00:00Z",
            "ruleBatchSize":1,
            "ruleSets":[{
                "schema":"martyrdom.interesting-files/v1",
                "id":"test.rules",
                "name":"Test rules",
                "version":"1.2.3",
                "ignoreKnownFiles":true,
                "rules":rules
            }]
        }))
        .unwrap()
    }

    #[test]
    fn all_conditions_and_any_include_rule_with_exclusion() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("archive.zip");
        fs::write(&path, b"payload").unwrap();
        let config = config(json!([
            {"id":"archive","name":"Downloaded archive","effect":"include","score":92,"conditions":[
                {"field":"path","operator":"regex","value":"Users/.*/Downloads"},
                {"field":"extension","operator":"in","values":["zip","rar","7z"]},
                {"field":"size","operator":"greater_than","value":5},
                {"field":"modifiedAt","operator":"within_seconds","seconds":604800},
                {"field":"mime","operator":"equals","value":"application/zip"},
                {"field":"hash","operator":"equals","algorithm":"sha256","value":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                {"field":"artifact","operator":"equals","artifactType":"file.type","attribute":"confidence","value":"high"},
                {"field":"metadata","operator":"equals","key":"owner.department","value":"Research"}
            ]},
            {"id":"exclude-temp","effect":"exclude","conditions":[
                {"field":"path","operator":"component_equals","value":"Temp"}
            ]}
        ]));
        let metadata = json!({
            "source_path":"C:/Users/alice/Downloads/archive.zip",
            "size":7,
            "modifiedAt":"2026-01-09T00:00:00Z",
            "mime_type":"application/zip",
            "hashes":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
            "owner":{"department":"research"},
            "artifacts":[{"type":"file.type","attributes":{"confidence":"HIGH"}}]
        });
        let mut sink = CollectingSink::default();
        let stats = analyze_input(
            &input(&path, metadata),
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 1);
        assert_eq!(sink.artifacts[0].attributes["score"], 92);
        assert_eq!(sink.artifacts[0].attributes["score_class"], "notable");
        assert_eq!(sink.artifacts[0].attributes["notable"], true);
        assert_eq!(
            sink.artifacts[0].attributes["matched_rule_ids"][0],
            "archive"
        );
        assert_eq!(sink.artifacts[0].provenance.rule_set_version, "1.2.3");
    }

    #[test]
    fn matching_exclusion_suppresses_inclusive_match() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("secret.txt");
        fs::write(&path, b"secret").unwrap();
        let config = config(json!([
            {"id":"all-text","effect":"include","conditions":[{"field":"extension","operator":"equals","value":"txt"}]},
            {"id":"temp","effect":"exclude","conditions":[{"field":"path","operator":"component_equals","value":"Temp"}]}
        ]));
        let mut sink = CollectingSink::default();
        let stats = analyze_input(
            &input(&path, json!({"source_path":"C:/Temp/secret.txt"})),
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 0);
        assert_eq!(stats.excluded_rule_sets, 1);
    }

    #[test]
    fn exclusion_only_set_implicitly_includes_nonmatching_files() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("report.txt");
        fs::write(&path, b"report").unwrap();
        let config = config(json!([
            {"id":"skip-cache","effect":"exclude","conditions":[{"field":"path","operator":"component_equals","value":"Cache"}]}
        ]));
        let mut sink = CollectingSink::default();
        analyze_input(
            &input(
                &path,
                json!({"source_path":"/Users/alice/Documents/report.txt"}),
            ),
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(sink.artifacts.len(), 1);
        assert_eq!(sink.artifacts[0].attributes["implicit_include"], true);
        assert_eq!(sink.artifacts[0].attributes["matched_rule_ids"], json!([]));
    }

    #[test]
    fn per_input_artifact_limit_stops_additional_rule_sets() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("report.txt");
        fs::write(&path, b"report").unwrap();
        let rule_set = |id: &str| {
            json!({
                "schema":"martyrdom.interesting-files/v1",
                "id":id,
                "name":id,
                "version":"1",
                "rules":[{"id":"text","effect":"include","conditions":[
                    {"field":"extension","operator":"equals","value":"txt"}
                ]}]
            })
        };
        let config = ParseConfig::from_json(&json!({
            "maxArtifactsPerInput":1,
            "ruleSets":[rule_set("first.rules"),rule_set("second.rules")]
        }))
        .unwrap();
        let mut sink = CollectingSink::default();
        let stats = analyze_input(
            &input(&path, json!({"source_path":"/report.txt"})),
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(sink.artifacts.len(), 1);
        assert_eq!(stats.warnings, 1);
        assert_eq!(sink.warnings[0].code, "ARTIFACT_LIMIT");
    }

    #[test]
    fn ignore_known_files_does_not_ignore_known_bad_files() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("tool.exe");
        fs::write(&path, b"MZ").unwrap();
        let config = config(json!([
            {"id":"executables","effect":"include","conditions":[{"field":"extension","operator":"equals","value":"exe"}]}
        ]));
        let mut known_sink = CollectingSink::default();
        let known_stats = analyze_input(
            &input(
                &path,
                json!({"source_path":"/tool.exe","known_status":"known"}),
            ),
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut known_sink,
        )
        .unwrap();
        assert_eq!(known_stats.skipped_known_rule_sets, 1);
        assert!(known_sink.artifacts.is_empty());

        let mut notable_sink = CollectingSink::default();
        analyze_input(
            &input(
                &path,
                json!({"source_path":"/tool.exe","known_status":"notable"}),
            ),
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut notable_sink,
        )
        .unwrap();
        assert_eq!(notable_sink.artifacts.len(), 1);
    }
}
