use std::{collections::HashSet, fs};

use chrono::{DateTime, Utc};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::model::{
    HARD_MAX_ARTIFACT_RECORDS, HARD_MAX_ARTIFACTS_PER_INPUT, HARD_MAX_CONDITIONS,
    HARD_MAX_IN_VALUES, HARD_MAX_REGEX_BYTES, HARD_MAX_RULE_FILE_BYTES, HARD_MAX_RULE_SETS,
    HARD_MAX_RULES, HARD_MAX_TOTAL_REGEX_BYTES, HARD_MAX_TOTAL_RULE_FILE_BYTES, ParseConfig,
    PluginError, RULE_SCHEMA,
};

const DEFAULT_SCORE: u8 = 50;
const DEFAULT_LIKELY_NOTABLE_THRESHOLD: u8 = 70;
const DEFAULT_NOTABLE_THRESHOLD: u8 = 90;
const DEFAULT_MAX_ARTIFACTS_PER_INPUT: usize = 128;
const DEFAULT_MAX_ARTIFACT_RECORDS: usize = 1000;
const DEFAULT_RULE_BATCH_SIZE: usize = 16;
const HARD_MAX_RULE_BATCH_SIZE: usize = 256;
const MAX_IDENTIFIER_BYTES: usize = 160;
const MAX_DESCRIPTION_BYTES: usize = 4096;
const MAX_CONDITION_STRING_BYTES: usize = 16 * 1024;
const MAX_WITHIN_SECONDS: u64 = 100 * 366 * 24 * 60 * 60;

#[derive(Debug, Clone)]
pub(crate) struct CompiledRuleSet {
    pub schema: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub ignore_known_files: bool,
    pub default_score: u8,
    pub likely_notable_threshold: u8,
    pub notable_threshold: u8,
    pub rules: Vec<CompiledRule>,
    pub digest: String,
    pub source: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRule {
    pub id: String,
    pub name: Option<String>,
    pub effect: RuleEffect,
    pub score: Option<u8>,
    pub conditions: Vec<CompiledCondition>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RuleEffect {
    Include,
    Exclude,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum ConditionField {
    Path,
    Name,
    Extension,
    Kind,
    Mime,
    Size,
    ModifiedAt,
    Hash,
    Metadata,
    Artifact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operator {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    In,
    Exists,
    ComponentEquals,
    GreaterThan,
    GreaterOrEqual,
    LessThan,
    LessOrEqual,
    Between,
    Before,
    After,
    WithinSeconds,
}

#[derive(Debug, Clone)]
pub(crate) enum CompiledCondition {
    Text {
        field: TextField,
        matcher: TextMatcher,
    },
    Size(NumberMatcher),
    Modified(TimeMatcher),
    Hash {
        algorithm: String,
        matcher: TextMatcher,
    },
    Metadata {
        key: Vec<String>,
        matcher: ValueMatcher,
    },
    Artifact {
        artifact_type: String,
        attribute: Option<Vec<String>>,
        matcher: ValueMatcher,
    },
}

impl CompiledCondition {
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Text { field, matcher } => format!("{}:{}", field.label(), matcher.label()),
            Self::Size(matcher) => format!("size:{}", matcher.label()),
            Self::Modified(matcher) => format!("modified_at:{}", matcher.label()),
            Self::Hash { algorithm, matcher } => {
                format!("hash.{algorithm}:{}", matcher.label())
            }
            Self::Metadata { key, matcher } => {
                format!("metadata.{}:{}", key.join("."), matcher.label())
            }
            Self::Artifact {
                artifact_type,
                attribute,
                matcher,
            } => {
                let suffix = attribute
                    .as_ref()
                    .map(|parts| format!(".{}", parts.join(".")))
                    .unwrap_or_default();
                format!("artifact.{artifact_type}{suffix}:{}", matcher.label())
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum TextField {
    Path,
    Name,
    Extension,
    Kind,
    Mime,
}

impl TextField {
    fn label(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Name => "name",
            Self::Extension => "extension",
            Self::Kind => "kind",
            Self::Mime => "mime",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum TextMatcher {
    Equals(String, bool),
    Contains(String, bool),
    StartsWith(String, bool),
    EndsWith(String, bool),
    Regex(Regex),
    In(HashSet<String>, bool),
    Exists,
    ComponentEquals(String, bool),
}

impl TextMatcher {
    fn label(&self) -> &'static str {
        match self {
            Self::Equals(_, _) => "equals",
            Self::Contains(_, _) => "contains",
            Self::StartsWith(_, _) => "starts_with",
            Self::EndsWith(_, _) => "ends_with",
            Self::Regex(_) => "regex",
            Self::In(_, _) => "in",
            Self::Exists => "exists",
            Self::ComponentEquals(_, _) => "component_equals",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum NumberMatcher {
    Equals(f64),
    GreaterThan(f64),
    GreaterOrEqual(f64),
    LessThan(f64),
    LessOrEqual(f64),
    Between(f64, f64),
    Exists,
}

impl NumberMatcher {
    fn label(&self) -> &'static str {
        match self {
            Self::Equals(_) => "equals",
            Self::GreaterThan(_) => "greater_than",
            Self::GreaterOrEqual(_) => "greater_or_equal",
            Self::LessThan(_) => "less_than",
            Self::LessOrEqual(_) => "less_or_equal",
            Self::Between(_, _) => "between",
            Self::Exists => "exists",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum TimeMatcher {
    Before(DateTime<Utc>),
    After(DateTime<Utc>),
    WithinSeconds(u64),
    Exists,
}

impl TimeMatcher {
    fn label(&self) -> &'static str {
        match self {
            Self::Before(_) => "before",
            Self::After(_) => "after",
            Self::WithinSeconds(_) => "within_seconds",
            Self::Exists => "exists",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ValueMatcher {
    Text(TextMatcher),
    Number(NumberMatcher),
    Equals(Value, bool),
    In(Vec<Value>, bool),
    Exists,
}

impl ValueMatcher {
    fn label(&self) -> &'static str {
        match self {
            Self::Text(matcher) => matcher.label(),
            Self::Number(matcher) => matcher.label(),
            Self::Equals(_, _) => "equals",
            Self::In(_, _) => "in",
            Self::Exists => "exists",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleSetDocument {
    schema: String,
    id: String,
    name: String,
    version: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    ignore_known_files: bool,
    #[serde(default = "default_score")]
    default_score: u8,
    #[serde(default = "default_likely_notable_threshold")]
    likely_notable_threshold: u8,
    #[serde(default = "default_notable_threshold")]
    notable_threshold: u8,
    #[serde(default)]
    rules: Vec<RuleDocument>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleDocument {
    id: String,
    #[serde(default)]
    name: Option<String>,
    effect: RuleEffect,
    #[serde(default)]
    score: Option<u8>,
    conditions: Vec<ConditionDocument>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConditionDocument {
    field: ConditionField,
    operator: Operator,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    values: Option<Vec<Value>>,
    #[serde(default)]
    min: Option<Value>,
    #[serde(default)]
    max: Option<Value>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    artifact_type: Option<String>,
    #[serde(default)]
    attribute: Option<String>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    case_sensitive: Option<bool>,
    #[serde(default)]
    seconds: Option<u64>,
}

fn default_score() -> u8 {
    DEFAULT_SCORE
}

fn default_likely_notable_threshold() -> u8 {
    DEFAULT_LIKELY_NOTABLE_THRESHOLD
}

fn default_notable_threshold() -> u8 {
    DEFAULT_NOTABLE_THRESHOLD
}

#[derive(Default)]
struct CompileBudget {
    rule_sets: usize,
    rules: usize,
    conditions: usize,
    regex_bytes: usize,
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let object = value.as_object().ok_or_else(|| {
            PluginError::InvalidConfiguration("start config must be a JSON object".into())
        })?;
        const ALLOWED_CONFIG_KEYS: &[&str] = &[
            "evaluationTime",
            "maxArtifactsPerInput",
            "maxArtifactRecords",
            "ruleBatchSize",
            "ruleSets",
            "ruleSetPaths",
        ];
        if let Some(key) = object
            .keys()
            .find(|key| !ALLOWED_CONFIG_KEYS.contains(&key.as_str()))
        {
            return Err(PluginError::InvalidConfiguration(format!(
                "unknown start config field {key:?}"
            )));
        }
        let evaluation_time = object
            .get("evaluationTime")
            .map(parse_datetime_value)
            .transpose()?
            .unwrap_or_else(Utc::now);
        let max_artifacts_per_input = bounded_usize(
            object.get("maxArtifactsPerInput"),
            DEFAULT_MAX_ARTIFACTS_PER_INPUT,
            1,
            HARD_MAX_ARTIFACTS_PER_INPUT,
            "maxArtifactsPerInput",
        )?;
        let max_artifact_records = bounded_usize(
            object.get("maxArtifactRecords"),
            DEFAULT_MAX_ARTIFACT_RECORDS,
            1,
            HARD_MAX_ARTIFACT_RECORDS,
            "maxArtifactRecords",
        )?;
        let rule_batch_size = bounded_usize(
            object.get("ruleBatchSize"),
            DEFAULT_RULE_BATCH_SIZE,
            1,
            HARD_MAX_RULE_BATCH_SIZE,
            "ruleBatchSize",
        )?;

        let mut sources = Vec::new();
        if let Some(inline) = object.get("ruleSets") {
            let rule_sets = inline.as_array().ok_or_else(|| {
                PluginError::InvalidConfiguration("ruleSets must be an array".into())
            })?;
            for rule_set in rule_sets {
                let encoded = serde_json::to_vec(rule_set)?;
                if encoded.len() as u64 > HARD_MAX_RULE_FILE_BYTES {
                    return Err(PluginError::RuleFileTooLarge {
                        actual: encoded.len() as u64,
                        limit: HARD_MAX_RULE_FILE_BYTES,
                    });
                }
                sources.push((rule_set.clone(), sha256(&encoded), "inline".to_owned()));
            }
        }

        let mut total_rule_file_bytes = 0_u64;
        if let Some(paths) = object.get("ruleSetPaths") {
            let paths = paths.as_array().ok_or_else(|| {
                PluginError::InvalidConfiguration("ruleSetPaths must be an array".into())
            })?;
            for path in paths {
                let path = path.as_str().ok_or_else(|| {
                    PluginError::InvalidConfiguration(
                        "every ruleSetPaths entry must be a string".into(),
                    )
                })?;
                let metadata = fs::metadata(path)?;
                if !metadata.is_file() {
                    return Err(PluginError::InvalidConfiguration(
                        "ruleSetPaths entries must identify regular files".into(),
                    ));
                }
                if metadata.len() > HARD_MAX_RULE_FILE_BYTES {
                    return Err(PluginError::RuleFileTooLarge {
                        actual: metadata.len(),
                        limit: HARD_MAX_RULE_FILE_BYTES,
                    });
                }
                total_rule_file_bytes = total_rule_file_bytes.checked_add(metadata.len()).ok_or(
                    PluginError::TotalRuleFilesTooLarge {
                        actual: u64::MAX,
                        limit: HARD_MAX_TOTAL_RULE_FILE_BYTES,
                    },
                )?;
                if total_rule_file_bytes > HARD_MAX_TOTAL_RULE_FILE_BYTES {
                    return Err(PluginError::TotalRuleFilesTooLarge {
                        actual: total_rule_file_bytes,
                        limit: HARD_MAX_TOTAL_RULE_FILE_BYTES,
                    });
                }
                let bytes = fs::read(path)?;
                let parsed: Value = serde_json::from_slice(&bytes)?;
                let digest = sha256(&bytes);
                for document in documents_from_value(parsed)? {
                    sources.push((document, digest.clone(), "file".to_owned()));
                }
            }
        }

        if sources.is_empty() {
            return Err(PluginError::InvalidConfiguration(
                "at least one inline rule set or ruleSetPaths entry is required".into(),
            ));
        }

        let mut budget = CompileBudget::default();
        let mut ids = HashSet::new();
        let mut rule_sets = Vec::new();
        for (document, digest, source) in sources {
            let compiled = compile_rule_set(document, digest, source, &mut budget)?;
            if !ids.insert(compiled.id.clone()) {
                return Err(PluginError::InvalidRuleSet(format!(
                    "duplicate rule-set id {:?}",
                    compiled.id
                )));
            }
            rule_sets.push(compiled);
        }

        Ok(Self {
            rule_sets,
            evaluation_time,
            max_artifacts_per_input,
            max_artifact_records,
            rule_batch_size,
        })
    }

    pub fn rule_set_count(&self) -> usize {
        self.rule_sets.len()
    }

    pub fn rule_count(&self) -> usize {
        self.rule_sets.iter().map(|set| set.rules.len()).sum()
    }
}

fn documents_from_value(value: Value) -> Result<Vec<Value>, PluginError> {
    match value {
        Value::Array(values) => Ok(values),
        Value::Object(mut object)
            if object.contains_key("ruleSets") && !object.contains_key("id") =>
        {
            object
                .remove("ruleSets")
                .and_then(|value| value.as_array().cloned())
                .ok_or_else(|| {
                    PluginError::InvalidRuleSet("ruleSets bundle member must be an array".into())
                })
        }
        other => Ok(vec![other]),
    }
}

fn compile_rule_set(
    value: Value,
    digest: String,
    source: String,
    budget: &mut CompileBudget,
) -> Result<CompiledRuleSet, PluginError> {
    budget.rule_sets += 1;
    if budget.rule_sets > HARD_MAX_RULE_SETS {
        return Err(PluginError::InvalidRuleSet(format!(
            "at most {HARD_MAX_RULE_SETS} rule sets are allowed"
        )));
    }
    let document: RuleSetDocument = serde_json::from_value(value).map_err(|error| {
        PluginError::InvalidRuleSet(format!("rule-set document is invalid: {error}"))
    })?;
    if document.schema != RULE_SCHEMA {
        return Err(PluginError::InvalidRuleSet(format!(
            "unsupported schema {:?}; expected {RULE_SCHEMA:?}",
            document.schema
        )));
    }
    validate_identifier(&document.id, "rule-set id")?;
    validate_text(&document.name, "rule-set name", MAX_IDENTIFIER_BYTES)?;
    validate_text(&document.version, "rule-set version", MAX_IDENTIFIER_BYTES)?;
    if let Some(description) = &document.description {
        validate_text(description, "rule-set description", MAX_DESCRIPTION_BYTES)?;
    }
    validate_score(document.default_score, "defaultScore")?;
    validate_score(document.likely_notable_threshold, "likelyNotableThreshold")?;
    validate_score(document.notable_threshold, "notableThreshold")?;
    if document.likely_notable_threshold > document.notable_threshold {
        return Err(PluginError::InvalidRuleSet(
            "likelyNotableThreshold must not exceed notableThreshold".into(),
        ));
    }

    let mut rule_ids = HashSet::new();
    let mut rules = Vec::with_capacity(document.rules.len());
    for rule in document.rules {
        budget.rules += 1;
        if budget.rules > HARD_MAX_RULES {
            return Err(PluginError::InvalidRuleSet(format!(
                "at most {HARD_MAX_RULES} rules are allowed"
            )));
        }
        validate_identifier(&rule.id, "rule id")?;
        if !rule_ids.insert(rule.id.clone()) {
            return Err(PluginError::InvalidRuleSet(format!(
                "duplicate rule id {:?} in set {:?}",
                rule.id, document.id
            )));
        }
        if let Some(name) = &rule.name {
            validate_text(name, "rule name", MAX_IDENTIFIER_BYTES)?;
        }
        if let Some(score) = rule.score {
            validate_score(score, "rule score")?;
            if rule.effect == RuleEffect::Exclude {
                return Err(PluginError::InvalidRuleSet(
                    "exclude rules must not define a score".into(),
                ));
            }
        }
        if rule.conditions.is_empty() {
            return Err(PluginError::InvalidRuleSet(format!(
                "rule {:?} must contain at least one condition",
                rule.id
            )));
        }
        let mut conditions = Vec::with_capacity(rule.conditions.len());
        for condition in rule.conditions {
            budget.conditions += 1;
            if budget.conditions > HARD_MAX_CONDITIONS {
                return Err(PluginError::InvalidRuleSet(format!(
                    "at most {HARD_MAX_CONDITIONS} conditions are allowed"
                )));
            }
            conditions.push(compile_condition(condition, budget)?);
        }
        rules.push(CompiledRule {
            id: rule.id,
            name: rule.name,
            effect: rule.effect,
            score: rule.score,
            conditions,
        });
    }

    Ok(CompiledRuleSet {
        schema: document.schema,
        id: document.id,
        name: document.name,
        version: document.version,
        description: document.description,
        ignore_known_files: document.ignore_known_files,
        default_score: document.default_score,
        likely_notable_threshold: document.likely_notable_threshold,
        notable_threshold: document.notable_threshold,
        rules,
        digest,
        source,
    })
}

fn compile_condition(
    condition: ConditionDocument,
    budget: &mut CompileBudget,
) -> Result<CompiledCondition, PluginError> {
    let case_sensitive = condition.case_sensitive.unwrap_or(false);
    match condition.field {
        ConditionField::Path
        | ConditionField::Name
        | ConditionField::Extension
        | ConditionField::Kind
        | ConditionField::Mime => {
            reject_unused(
                &condition,
                &[
                    "key",
                    "artifactType",
                    "attribute",
                    "algorithm",
                    "seconds",
                    "min",
                    "max",
                ],
            )?;
            let field = match condition.field {
                ConditionField::Path => TextField::Path,
                ConditionField::Name => TextField::Name,
                ConditionField::Extension => TextField::Extension,
                ConditionField::Kind => TextField::Kind,
                ConditionField::Mime => TextField::Mime,
                _ => unreachable!(),
            };
            let matcher = compile_text_matcher(&condition, case_sensitive, budget)?;
            if matches!(matcher, TextMatcher::ComponentEquals(_, _))
                && !matches!(field, TextField::Path)
            {
                return Err(PluginError::InvalidRuleSet(
                    "component_equals is only valid for path conditions".into(),
                ));
            }
            Ok(CompiledCondition::Text { field, matcher })
        }
        ConditionField::Size => {
            reject_unused(
                &condition,
                &[
                    "key",
                    "artifactType",
                    "attribute",
                    "algorithm",
                    "seconds",
                    "caseSensitive",
                    "values",
                ],
            )?;
            Ok(CompiledCondition::Size(compile_number_matcher(&condition)?))
        }
        ConditionField::ModifiedAt => {
            reject_unused(
                &condition,
                &[
                    "key",
                    "artifactType",
                    "attribute",
                    "algorithm",
                    "caseSensitive",
                    "values",
                    "min",
                    "max",
                ],
            )?;
            Ok(CompiledCondition::Modified(compile_time_matcher(
                &condition,
            )?))
        }
        ConditionField::Hash => {
            reject_unused(
                &condition,
                &["key", "artifactType", "attribute", "seconds", "min", "max"],
            )?;
            let algorithm = condition.algorithm.clone().ok_or_else(|| {
                PluginError::InvalidRuleSet("hash conditions require algorithm".into())
            })?;
            let algorithm = algorithm.to_ascii_lowercase();
            if !matches!(algorithm.as_str(), "md5" | "sha1" | "sha256") {
                return Err(PluginError::InvalidRuleSet(
                    "hash algorithm must be md5, sha1, or sha256".into(),
                ));
            }
            let matcher = compile_text_matcher(&condition, false, budget)?;
            if !matches!(
                matcher,
                TextMatcher::Equals(_, _) | TextMatcher::In(_, _) | TextMatcher::Exists
            ) {
                return Err(PluginError::InvalidRuleSet(
                    "hash conditions support equals, in, or exists".into(),
                ));
            }
            validate_hash_matcher(&algorithm, &matcher)?;
            Ok(CompiledCondition::Hash { algorithm, matcher })
        }
        ConditionField::Metadata => {
            reject_unused(
                &condition,
                &["artifactType", "attribute", "algorithm", "seconds"],
            )?;
            let key = compile_key(condition.key.as_deref(), "metadata")?;
            let matcher = compile_value_matcher(&condition, case_sensitive, budget)?;
            Ok(CompiledCondition::Metadata { key, matcher })
        }
        ConditionField::Artifact => {
            reject_unused(&condition, &["key", "algorithm", "seconds"])?;
            let artifact_type = condition.artifact_type.clone().ok_or_else(|| {
                PluginError::InvalidRuleSet("artifact conditions require artifactType".into())
            })?;
            validate_identifier(&artifact_type, "artifactType")?;
            let attribute = condition
                .attribute
                .as_deref()
                .map(|value| compile_key(Some(value), "artifact attribute"))
                .transpose()?;
            if attribute.is_none() && condition.operator != Operator::Exists {
                return Err(PluginError::InvalidRuleSet(
                    "artifact conditions without attribute only support exists".into(),
                ));
            }
            let matcher = compile_value_matcher(&condition, case_sensitive, budget)?;
            Ok(CompiledCondition::Artifact {
                artifact_type,
                attribute,
                matcher,
            })
        }
    }
}

fn reject_unused(condition: &ConditionDocument, names: &[&str]) -> Result<(), PluginError> {
    for name in names {
        let present = match *name {
            "key" => condition.key.is_some(),
            "artifactType" => condition.artifact_type.is_some(),
            "attribute" => condition.attribute.is_some(),
            "algorithm" => condition.algorithm.is_some(),
            "seconds" => condition.seconds.is_some(),
            "caseSensitive" => condition.case_sensitive.is_some(),
            "values" => condition.values.is_some(),
            "min" => condition.min.is_some(),
            "max" => condition.max.is_some(),
            _ => false,
        };
        if present {
            return Err(PluginError::InvalidRuleSet(format!(
                "{name} is not valid for {:?} conditions",
                condition.field
            )));
        }
    }
    Ok(())
}

fn compile_text_matcher(
    condition: &ConditionDocument,
    case_sensitive: bool,
    budget: &mut CompileBudget,
) -> Result<TextMatcher, PluginError> {
    match condition.operator {
        Operator::Equals => {
            let value = required_string(condition.value.as_ref(), "value")?;
            let value = if case_sensitive {
                value
            } else {
                value.to_ascii_lowercase()
            };
            Ok(TextMatcher::Equals(value, case_sensitive))
        }
        Operator::Contains => {
            let value = required_string(condition.value.as_ref(), "value")?;
            let value = if case_sensitive {
                value
            } else {
                value.to_lowercase()
            };
            Ok(TextMatcher::Contains(value, case_sensitive))
        }
        Operator::StartsWith => {
            let value = required_string(condition.value.as_ref(), "value")?;
            let value = if case_sensitive {
                value
            } else {
                value.to_lowercase()
            };
            Ok(TextMatcher::StartsWith(value, case_sensitive))
        }
        Operator::EndsWith => {
            let value = required_string(condition.value.as_ref(), "value")?;
            let value = if case_sensitive {
                value
            } else {
                value.to_lowercase()
            };
            Ok(TextMatcher::EndsWith(value, case_sensitive))
        }
        Operator::Regex => {
            let pattern = required_string(condition.value.as_ref(), "value")?;
            if pattern.len() > HARD_MAX_REGEX_BYTES {
                return Err(PluginError::InvalidRuleSet(format!(
                    "regex exceeds {HARD_MAX_REGEX_BYTES} bytes"
                )));
            }
            budget.regex_bytes += pattern.len();
            if budget.regex_bytes > HARD_MAX_TOTAL_REGEX_BYTES {
                return Err(PluginError::InvalidRuleSet(format!(
                    "total regex text exceeds {HARD_MAX_TOTAL_REGEX_BYTES} bytes"
                )));
            }
            let regex = RegexBuilder::new(&pattern)
                .case_insensitive(!case_sensitive)
                .size_limit(2 * 1024 * 1024)
                .dfa_size_limit(2 * 1024 * 1024)
                .build()
                .map_err(|error| {
                    PluginError::InvalidRuleSet(format!("invalid safe regex: {error}"))
                })?;
            Ok(TextMatcher::Regex(regex))
        }
        Operator::In => {
            let values = required_strings(condition.values.as_ref())?;
            let set: HashSet<String> = if case_sensitive {
                values.into_iter().collect()
            } else {
                values
                    .into_iter()
                    .map(|value| value.to_ascii_lowercase())
                    .collect()
            };
            Ok(TextMatcher::In(set, case_sensitive))
        }
        Operator::Exists => Ok(TextMatcher::Exists),
        Operator::ComponentEquals => {
            let value = required_string(condition.value.as_ref(), "value")?;
            let value = if case_sensitive {
                value
            } else {
                value.to_ascii_lowercase()
            };
            Ok(TextMatcher::ComponentEquals(value, case_sensitive))
        }
        other => Err(PluginError::InvalidRuleSet(format!(
            "operator {other:?} is not valid for text conditions"
        ))),
    }
}

fn compile_number_matcher(condition: &ConditionDocument) -> Result<NumberMatcher, PluginError> {
    match condition.operator {
        Operator::Equals => Ok(NumberMatcher::Equals(required_number(
            condition.value.as_ref(),
            "value",
        )?)),
        Operator::GreaterThan => Ok(NumberMatcher::GreaterThan(required_number(
            condition.value.as_ref(),
            "value",
        )?)),
        Operator::GreaterOrEqual => Ok(NumberMatcher::GreaterOrEqual(required_number(
            condition.value.as_ref(),
            "value",
        )?)),
        Operator::LessThan => Ok(NumberMatcher::LessThan(required_number(
            condition.value.as_ref(),
            "value",
        )?)),
        Operator::LessOrEqual => Ok(NumberMatcher::LessOrEqual(required_number(
            condition.value.as_ref(),
            "value",
        )?)),
        Operator::Between => {
            let min = required_number(condition.min.as_ref(), "min")?;
            let max = required_number(condition.max.as_ref(), "max")?;
            if min > max {
                return Err(PluginError::InvalidRuleSet(
                    "between min must not exceed max".into(),
                ));
            }
            Ok(NumberMatcher::Between(min, max))
        }
        Operator::Exists => Ok(NumberMatcher::Exists),
        other => Err(PluginError::InvalidRuleSet(format!(
            "operator {other:?} is not valid for numeric conditions"
        ))),
    }
}

fn compile_time_matcher(condition: &ConditionDocument) -> Result<TimeMatcher, PluginError> {
    match condition.operator {
        Operator::Before => Ok(TimeMatcher::Before(parse_datetime_value(
            condition
                .value
                .as_ref()
                .ok_or_else(|| PluginError::InvalidRuleSet("before requires value".into()))?,
        )?)),
        Operator::After => Ok(TimeMatcher::After(parse_datetime_value(
            condition
                .value
                .as_ref()
                .ok_or_else(|| PluginError::InvalidRuleSet("after requires value".into()))?,
        )?)),
        Operator::WithinSeconds => {
            let seconds = condition.seconds.ok_or_else(|| {
                PluginError::InvalidRuleSet("within_seconds requires seconds".into())
            })?;
            if seconds == 0 || seconds > MAX_WITHIN_SECONDS {
                return Err(PluginError::InvalidRuleSet(format!(
                    "seconds must be between 1 and {MAX_WITHIN_SECONDS}"
                )));
            }
            Ok(TimeMatcher::WithinSeconds(seconds))
        }
        Operator::Exists => Ok(TimeMatcher::Exists),
        other => Err(PluginError::InvalidRuleSet(format!(
            "operator {other:?} is not valid for modifiedAt conditions"
        ))),
    }
}

fn compile_value_matcher(
    condition: &ConditionDocument,
    case_sensitive: bool,
    budget: &mut CompileBudget,
) -> Result<ValueMatcher, PluginError> {
    match condition.operator {
        Operator::Contains | Operator::StartsWith | Operator::EndsWith | Operator::Regex => Ok(
            ValueMatcher::Text(compile_text_matcher(condition, case_sensitive, budget)?),
        ),
        Operator::Equals => {
            let value = condition
                .value
                .clone()
                .ok_or_else(|| PluginError::InvalidRuleSet("equals requires value".into()))?;
            validate_condition_value(&value)?;
            Ok(ValueMatcher::Equals(value, case_sensitive))
        }
        Operator::In => {
            let values = condition
                .values
                .clone()
                .ok_or_else(|| PluginError::InvalidRuleSet("in requires values".into()))?;
            if values.is_empty() || values.len() > HARD_MAX_IN_VALUES {
                return Err(PluginError::InvalidRuleSet(format!(
                    "values must contain between 1 and {HARD_MAX_IN_VALUES} items"
                )));
            }
            for value in &values {
                validate_condition_value(value)?;
            }
            Ok(ValueMatcher::In(values, case_sensitive))
        }
        Operator::GreaterThan
        | Operator::GreaterOrEqual
        | Operator::LessThan
        | Operator::LessOrEqual
        | Operator::Between => Ok(ValueMatcher::Number(compile_number_matcher(condition)?)),
        Operator::Exists => Ok(ValueMatcher::Exists),
        other => Err(PluginError::InvalidRuleSet(format!(
            "operator {other:?} is not valid for metadata/artifact conditions"
        ))),
    }
}

fn compile_key(value: Option<&str>, kind: &str) -> Result<Vec<String>, PluginError> {
    let value =
        value.ok_or_else(|| PluginError::InvalidRuleSet(format!("{kind} key is required")))?;
    if value.is_empty() || value.len() > 512 || value.starts_with('.') || value.ends_with('.') {
        return Err(PluginError::InvalidRuleSet(format!("invalid {kind} key")));
    }
    let parts = value.split('.').map(ToOwned::to_owned).collect::<Vec<_>>();
    if parts.len() > 16
        || parts
            .iter()
            .any(|part| part.is_empty() || part.len() > 128 || part.chars().any(char::is_control))
    {
        return Err(PluginError::InvalidRuleSet(format!("invalid {kind} key")));
    }
    Ok(parts)
}

fn validate_hash_matcher(algorithm: &str, matcher: &TextMatcher) -> Result<(), PluginError> {
    let length = match algorithm {
        "md5" => 32,
        "sha1" => 40,
        "sha256" => 64,
        _ => unreachable!(),
    };
    let validate = |value: &str| {
        if value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            Ok(())
        } else {
            Err(PluginError::InvalidRuleSet(format!(
                "invalid {algorithm} condition value"
            )))
        }
    };
    match matcher {
        TextMatcher::Equals(value, _) => validate(value),
        TextMatcher::In(values, _) => values.iter().try_for_each(|value| validate(value)),
        TextMatcher::Exists => Ok(()),
        _ => unreachable!(),
    }
}

fn validate_identifier(value: &str, field: &str) -> Result<(), PluginError> {
    if value.is_empty()
        || value.len() > MAX_IDENTIFIER_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(PluginError::InvalidRuleSet(format!(
            "{field} must contain only ASCII letters, numbers, dot, underscore, or hyphen"
        )));
    }
    Ok(())
}

fn validate_text(value: &str, field: &str, max: usize) -> Result<(), PluginError> {
    if value.trim().is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(PluginError::InvalidRuleSet(format!("invalid {field}")));
    }
    Ok(())
}

fn validate_score(score: u8, field: &str) -> Result<(), PluginError> {
    if score > 100 {
        return Err(PluginError::InvalidRuleSet(format!(
            "{field} must be between 0 and 100"
        )));
    }
    Ok(())
}

fn validate_condition_value(value: &Value) -> Result<(), PluginError> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(value) if value.len() <= MAX_CONDITION_STRING_BYTES => Ok(()),
        Value::String(_) => Err(PluginError::InvalidRuleSet(format!(
            "condition string exceeds {MAX_CONDITION_STRING_BYTES} bytes"
        ))),
        _ => Err(PluginError::InvalidRuleSet(
            "condition values must be scalar JSON values".into(),
        )),
    }
}

fn required_string(value: Option<&Value>, field: &str) -> Result<String, PluginError> {
    let value = value
        .and_then(Value::as_str)
        .ok_or_else(|| PluginError::InvalidRuleSet(format!("{field} must be a string")))?;
    if value.is_empty() || value.len() > MAX_CONDITION_STRING_BYTES {
        return Err(PluginError::InvalidRuleSet(format!(
            "{field} must contain between 1 and {MAX_CONDITION_STRING_BYTES} bytes"
        )));
    }
    Ok(value.to_owned())
}

fn required_strings(values: Option<&Vec<Value>>) -> Result<Vec<String>, PluginError> {
    let values = values.ok_or_else(|| PluginError::InvalidRuleSet("in requires values".into()))?;
    if values.is_empty() || values.len() > HARD_MAX_IN_VALUES {
        return Err(PluginError::InvalidRuleSet(format!(
            "values must contain between 1 and {HARD_MAX_IN_VALUES} items"
        )));
    }
    values
        .iter()
        .map(|value| required_string(Some(value), "values item"))
        .collect()
}

fn required_number(value: Option<&Value>, field: &str) -> Result<f64, PluginError> {
    let number = value
        .and_then(Value::as_f64)
        .ok_or_else(|| PluginError::InvalidRuleSet(format!("{field} must be a finite number")))?;
    if !number.is_finite() || number < 0.0 {
        return Err(PluginError::InvalidRuleSet(format!(
            "{field} must be a non-negative finite number"
        )));
    }
    Ok(number)
}

pub(crate) fn parse_datetime_value(value: &Value) -> Result<DateTime<Utc>, PluginError> {
    if let Some(text) = value.as_str() {
        return DateTime::parse_from_rfc3339(text)
            .map(|value| value.with_timezone(&Utc))
            .map_err(|_| PluginError::InvalidRuleSet("timestamp values must use RFC 3339".into()));
    }
    if let Some(seconds) = value.as_i64() {
        return DateTime::from_timestamp(seconds, 0).ok_or_else(|| {
            PluginError::InvalidRuleSet("timestamp epoch seconds are out of range".into())
        });
    }
    Err(PluginError::InvalidRuleSet(
        "timestamp must be RFC 3339 text or epoch seconds".into(),
    ))
}

fn bounded_usize(
    value: Option<&Value>,
    default: usize,
    minimum: usize,
    maximum: usize,
    name: &str,
) -> Result<usize, PluginError> {
    let Some(value) = value else {
        return Ok(default);
    };
    let number = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfiguration(format!("{name} must be an integer")))?;
    let number = usize::try_from(number)
        .map_err(|_| PluginError::InvalidConfiguration(format!("{name} is too large")))?;
    if !(minimum..=maximum).contains(&number) {
        return Err(PluginError::InvalidConfiguration(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(number)
}

fn sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn config(rule_set: Value) -> Result<ParseConfig, PluginError> {
        ParseConfig::from_json(
            &json!({"ruleSets":[rule_set],"evaluationTime":"2026-01-10T00:00:00Z"}),
        )
    }

    fn base_rule(condition: Value) -> Value {
        json!({
            "schema":RULE_SCHEMA,
            "id":"test.rules",
            "name":"Test rules",
            "version":"1",
            "rules":[{"id":"match","effect":"include","conditions":[condition]}]
        })
    }

    #[test]
    fn rejects_backtracking_and_lookaround_regex_features() {
        let result = config(base_rule(json!({
            "field":"path","operator":"regex","value":"(?=secret)secret"
        })));
        assert!(matches!(result, Err(PluginError::InvalidRuleSet(_))));
    }

    #[test]
    fn accepts_linear_time_regex_and_versioned_set() {
        let parsed = config(base_rule(json!({
            "field":"path","operator":"regex","value":"Users/.*/Downloads"
        })))
        .unwrap();
        assert_eq!(parsed.rule_set_count(), 1);
        assert_eq!(parsed.rule_count(), 1);
    }

    #[test]
    fn rejects_oversized_and_invalid_hash_conditions() {
        let result = config(base_rule(json!({
            "field":"hash","operator":"equals","algorithm":"sha256","value":"abcd"
        })));
        assert!(matches!(result, Err(PluginError::InvalidRuleSet(_))));
    }

    #[test]
    fn empty_rule_set_is_valid_and_matches_nothing() {
        let parsed = config(json!({
            "schema":RULE_SCHEMA,"id":"empty.rules","name":"Empty","version":"1","rules":[]
        }))
        .unwrap();
        assert_eq!(parsed.rule_count(), 0);
    }
}
