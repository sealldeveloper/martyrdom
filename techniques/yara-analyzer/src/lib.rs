use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use walkdir::WalkDir;
use yara_x::{Compiler, PatternKind, Rules, Scanner, SourceCode};

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ENGINE_VERSION: &str = "1.25.0";
pub const HARD_MAX_FILE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RULE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RULE_FILES: usize = 2_048;
pub const HARD_MAX_MATCHES_PER_PATTERN: usize = 4_096;
pub const HARD_MAX_MATCHED_RULES: usize = 10_000;

#[derive(Debug, Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Provenance {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_object_id: Option<Value>,
    pub parser: String,
    pub parser_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    All,
    Executables,
}

#[derive(Debug, Clone)]
pub struct ScanLimits {
    pub max_file_bytes: u64,
    pub scan_timeout: Duration,
    pub max_matches_per_pattern: usize,
    pub max_matched_rules: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RuleDiagnostic {
    pub source: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CompileSummary {
    pub discovered_files: usize,
    pub compiled_files: usize,
    pub rejected_files: usize,
    pub compiled_rule_bytes: u64,
    pub diagnostics: Vec<RuleDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ScanStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_scanned: u64,
    pub matched_rules: u64,
    pub skipped: bool,
}

#[derive(Debug, Clone)]
struct RuleSource {
    display_name: String,
    rule_set: String,
    sha256: String,
    size: u64,
}

pub struct Analyzer {
    rules: Rules,
    rule_sources: HashMap<String, RuleSource>,
    limits: ScanLimits,
    scan_mode: ScanMode,
    summary: CompileSummary,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    rule_files: Vec<PathBuf>,
    #[serde(default)]
    rule_directories: Vec<PathBuf>,
    #[serde(default)]
    rule_sets: Vec<RuleSetConfig>,
    #[serde(default)]
    scan_mode: RawScanMode,
    #[serde(alias = "maxInputBytes")]
    max_file_bytes: Option<u64>,
    scan_timeout_seconds: Option<u64>,
    max_matches_per_pattern: Option<usize>,
    max_matched_rules: Option<usize>,
    max_rule_bytes: Option<u64>,
    max_rule_files: Option<usize>,
    max_rule_depth: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum RawScanMode {
    #[default]
    All,
    Executables,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleSetConfig {
    name: String,
    #[serde(default)]
    files: Vec<PathBuf>,
    #[serde(default)]
    directories: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct DiscoveredRule {
    path: PathBuf,
    rule_set: String,
}

impl Analyzer {
    pub fn from_json(value: &Value, cancelled: &AtomicBool) -> Result<Self, PluginError> {
        let raw: RawConfig = serde_json::from_value(value.clone())?;
        let max_rule_bytes = raw
            .max_rule_bytes
            .unwrap_or(16 * 1024 * 1024)
            .clamp(1, HARD_MAX_RULE_BYTES);
        let max_rule_files = raw
            .max_rule_files
            .unwrap_or(512)
            .clamp(1, HARD_MAX_RULE_FILES);
        let max_rule_depth = raw.max_rule_depth.unwrap_or(12).clamp(1, 64);
        let scan_mode = match raw.scan_mode {
            RawScanMode::All => ScanMode::All,
            RawScanMode::Executables => ScanMode::Executables,
        };
        let limits = ScanLimits {
            max_file_bytes: raw
                .max_file_bytes
                .unwrap_or(100 * 1024 * 1024)
                .clamp(1, HARD_MAX_FILE_BYTES),
            scan_timeout: Duration::from_secs(raw.scan_timeout_seconds.unwrap_or(30).clamp(1, 300)),
            max_matches_per_pattern: raw
                .max_matches_per_pattern
                .unwrap_or(64)
                .clamp(1, HARD_MAX_MATCHES_PER_PATTERN),
            max_matched_rules: raw
                .max_matched_rules
                .unwrap_or(1_024)
                .clamp(1, HARD_MAX_MATCHED_RULES),
        };

        let discovered = discover_rules(&raw, max_rule_files, max_rule_depth)?;
        if discovered.is_empty() {
            return Err(PluginError::NoRules);
        }

        let discovered_files = discovered.len();
        let mut compiler = safe_compiler();
        let mut sources = HashMap::new();
        let mut diagnostics = Vec::new();
        let mut compiled_files = 0usize;
        let mut rejected_files = 0usize;
        let mut compiled_rule_bytes = 0u64;

        for (source_index, rule) in discovered.into_iter().enumerate() {
            check_cancelled(cancelled)?;
            let metadata = fs::metadata(&rule.path).map_err(|source| PluginError::RuleIo {
                path: rule.path.clone(),
                source,
            })?;
            if !metadata.is_file() {
                diagnostics.push(RuleDiagnostic {
                    source: safe_rule_name(&rule.path),
                    code: "RULE_NOT_FILE".into(),
                    message: "rule source is not a regular file".into(),
                });
                rejected_files += 1;
                continue;
            }
            let size = metadata.len();
            let next_total = compiled_rule_bytes.saturating_add(size);
            if size > max_rule_bytes || next_total > max_rule_bytes {
                diagnostics.push(RuleDiagnostic {
                    source: safe_rule_name(&rule.path),
                    code: "RULE_BYTES_LIMIT".into(),
                    message: format!("rule source exceeds the configured aggregate limit of {max_rule_bytes} bytes"),
                });
                rejected_files += 1;
                continue;
            }
            let bytes = fs::read(&rule.path).map_err(|source| PluginError::RuleIo {
                path: rule.path.clone(),
                source,
            })?;
            let sha256 = sha256_hex(&bytes);
            let display_name = safe_rule_name(&rule.path);
            let namespace = namespace_for(&rule.rule_set, &display_name, &sha256, source_index);
            let origin = format!("{}/{}", safe_label(&rule.rule_set), display_name);

            let mut validator = safe_compiler();
            validator.new_namespace(&namespace);
            if let Err(error) =
                validator.add_source(SourceCode::from(bytes.as_slice()).with_origin(origin.clone()))
            {
                diagnostics.push(RuleDiagnostic {
                    source: origin,
                    code: "RULE_COMPILE_ERROR".into(),
                    message: safe_diagnostic(&error.to_string()),
                });
                rejected_files += 1;
                continue;
            }
            diagnostics.extend(validator.warnings().iter().map(|warning| RuleDiagnostic {
                source: origin.clone(),
                code: "RULE_COMPILE_WARNING".into(),
                message: safe_diagnostic(&warning.to_string()),
            }));

            compiler.new_namespace(&namespace);
            compiler
                .add_source(SourceCode::from(bytes.as_slice()).with_origin(origin.clone()))
                .map_err(|error| PluginError::RuleCompile {
                    rule_source: origin.clone(),
                    message: safe_diagnostic(&error.to_string()),
                })?;
            sources.insert(
                namespace,
                RuleSource {
                    display_name,
                    rule_set: safe_label(&rule.rule_set),
                    sha256,
                    size,
                },
            );
            compiled_files += 1;
            compiled_rule_bytes = next_total;
        }

        if compiled_files == 0 {
            return Err(PluginError::NoValidRules { diagnostics });
        }
        let rules = compiler.build();
        if rules.iter().next().is_none() {
            diagnostics.push(RuleDiagnostic {
                source: "configured rule sources".into(),
                code: "NO_COMPILED_RULES".into(),
                message: "configured sources did not define any usable rules".into(),
            });
            return Err(PluginError::NoValidRules { diagnostics });
        }
        let summary = CompileSummary {
            discovered_files,
            compiled_files,
            rejected_files,
            compiled_rule_bytes,
            diagnostics,
        };
        Ok(Self {
            rules,
            rule_sources: sources,
            limits,
            scan_mode,
            summary,
        })
    }

    pub fn summary(&self) -> &CompileSummary {
        &self.summary
    }

    pub fn scanner(&self) -> Scanner<'_> {
        let mut scanner = Scanner::new(&self.rules);
        scanner
            .set_timeout(self.limits.scan_timeout)
            .max_matches_per_pattern(self.limits.max_matches_per_pattern);
        scanner
    }

    pub fn scan_input(
        &self,
        input: &InputMessage,
        cancelled: &AtomicBool,
        sink: &mut dyn ArtifactSink,
    ) -> Result<ScanStats, PluginError> {
        let mut scanner = self.scanner();
        self.scan_input_with_scanner(&mut scanner, input, cancelled, sink)
    }

    pub fn scan_input_with_scanner(
        &self,
        scanner: &mut Scanner<'_>,
        input: &InputMessage,
        cancelled: &AtomicBool,
        sink: &mut dyn ArtifactSink,
    ) -> Result<ScanStats, PluginError> {
        check_cancelled(cancelled)?;
        let metadata = fs::metadata(&input.staged_path)?;
        if !metadata.is_file() {
            return Err(PluginError::UnsupportedInput(
                input.staged_path.display().to_string(),
            ));
        }
        let size = metadata.len();
        if size == 0 || is_unallocated(input) {
            sink.progress(size, Some(size), "skipped empty or unallocated input")?;
            return Ok(ScanStats {
                skipped: true,
                ..ScanStats::default()
            });
        }
        if size > self.limits.max_file_bytes {
            return Err(PluginError::InputTooLarge {
                actual: size,
                limit: self.limits.max_file_bytes,
            });
        }
        if self.scan_mode == ScanMode::Executables && !is_executable_file(input)? {
            sink.progress(size, Some(size), "skipped non-executable file")?;
            return Ok(ScanStats {
                bytes_scanned: 0,
                skipped: true,
                ..ScanStats::default()
            });
        }

        sink.progress(0, Some(size), "reading staged file")?;
        let data = fs::read(&input.staged_path)?;
        check_cancelled(cancelled)?;

        sink.progress(size, Some(size), "scanning compiled YARA rules")?;
        scanner
            .set_timeout(self.limits.scan_timeout)
            .max_matches_per_pattern(self.limits.max_matches_per_pattern);
        let results = scanner.scan(&data).map_err(|error| {
            if error.to_string() == "timeout" {
                PluginError::ScanTimeout(self.limits.scan_timeout.as_secs())
            } else {
                PluginError::Scan(error.to_string())
            }
        })?;
        check_cancelled(cancelled)?;

        let total_matched = results.matching_rules().len();
        let limited = total_matched.min(self.limits.max_matched_rules);
        let mut stats = ScanStats {
            bytes_scanned: size,
            matched_rules: limited as u64,
            ..ScanStats::default()
        };

        if total_matched > self.limits.max_matched_rules {
            sink.warning(Warning {
                code: "MATCHED_RULE_LIMIT".into(),
                message: format!(
                    "{} matching rules were omitted after the configured limit of {}",
                    total_matched - self.limits.max_matched_rules,
                    self.limits.max_matched_rules
                ),
            })?;
            stats.warnings += 1;
        }

        for rule in results.matching_rules().take(self.limits.max_matched_rules) {
            check_cancelled(cancelled)?;
            let namespace = rule.namespace().to_owned();
            let tags = rule
                .tags()
                .map(|tag| Value::String(tag.identifier().to_owned()))
                .collect::<Vec<_>>();
            let metadata = rule.metadata().into_json();
            let (score, disposition, score_reasons) = score_match(&tags, &metadata);
            let mut patterns = Vec::new();
            let mut captured_matches = 0usize;
            for pattern in rule.patterns().include_private(true) {
                let occurrences = pattern
                    .matches()
                    .map(|matched| {
                        captured_matches += 1;
                        let range = matched.range();
                        json!({
                            "offset": range.start,
                            "length": range.end.saturating_sub(range.start),
                            "xor_key": matched.xor_key()
                        })
                    })
                    .collect::<Vec<_>>();
                if occurrences.is_empty() {
                    continue;
                }
                let matches_may_be_truncated =
                    occurrences.len() >= self.limits.max_matches_per_pattern;
                patterns.push(json!({
                    "identifier": pattern.identifier(),
                    "kind": pattern_kind(pattern.kind()),
                    "private": pattern.is_private(),
                    "matches": occurrences,
                    "matches_may_be_truncated": matches_may_be_truncated
                }));
            }

            let source = self.rule_sources.get(&namespace);
            let mut attributes = Map::new();
            attributes.insert("rule".into(), Value::String(rule.identifier().to_owned()));
            attributes.insert("namespace".into(), Value::String(namespace.clone()));
            attributes.insert("tags".into(), Value::Array(tags));
            attributes.insert("metadata".into(), metadata);
            attributes.insert("patterns".into(), Value::Array(patterns));
            attributes.insert("captured_match_count".into(), json!(captured_matches));
            attributes.insert("score".into(), json!(score));
            attributes.insert("disposition".into(), Value::String(disposition.into()));
            attributes.insert(
                "score_reasons".into(),
                Value::Array(score_reasons.into_iter().map(Value::String).collect()),
            );
            attributes.insert("engine".into(), Value::String("YARA-X".into()));
            attributes.insert(
                "engine_version".into(),
                Value::String(ENGINE_VERSION.into()),
            );
            if let Some(source) = source {
                attributes.insert("rule_set".into(), Value::String(source.rule_set.clone()));
                attributes.insert(
                    "rule_source".into(),
                    Value::String(source.display_name.clone()),
                );
                attributes.insert(
                    "rule_source_sha256".into(),
                    Value::String(source.sha256.clone()),
                );
                attributes.insert("rule_source_bytes".into(), json!(source.size));
            }
            if let Some(name) = metadata_string(&input.metadata, &["name", "basename"]) {
                attributes.insert("file_name".into(), Value::String(name));
            }
            attributes.insert("file_size".into(), json!(size));

            sink.artifact(Artifact {
                artifact_type: "analysis.yara_match".into(),
                category: "analysis".into(),
                attributes,
                provenance: Provenance {
                    source: source_name(input),
                    source_object_id: input.object_id.clone(),
                    parser: "org.martyrdom.yara.analyzer".into(),
                    parser_version: PLUGIN_VERSION.into(),
                },
                sensitivity: "internal".into(),
            })?;
            stats.artifacts += 1;
        }
        Ok(stats)
    }
}

fn safe_compiler() -> Compiler<'static> {
    let mut compiler = Compiler::new();
    compiler
        .enable_includes(false)
        .relaxed_re_syntax(true)
        .error_on_slow_pattern(true)
        .error_on_slow_loop(true)
        .max_warnings(64)
        .errors_max_width(120)
        .ban_module(
            "console",
            "console module disabled",
            "Martyrdom disables the console module to keep plugin output deterministic",
        );
    compiler
}

fn discover_rules(
    raw: &RawConfig,
    max_rule_files: usize,
    max_depth: usize,
) -> Result<Vec<DiscoveredRule>, PluginError> {
    let mut candidates = Vec::new();
    add_rule_candidates(
        &mut candidates,
        "default",
        &raw.rule_files,
        &raw.rule_directories,
        max_depth,
    )?;
    for rule_set in &raw.rule_sets {
        let name = safe_label(&rule_set.name);
        if name.is_empty() {
            return Err(PluginError::Config(
                "rule set names must not be empty".into(),
            ));
        }
        add_rule_candidates(
            &mut candidates,
            &name,
            &rule_set.files,
            &rule_set.directories,
            max_depth,
        )?;
    }

    candidates
        .sort_by(|left, right| (&left.rule_set, &left.path).cmp(&(&right.rule_set, &right.path)));
    let mut seen = HashSet::new();
    candidates.retain(|candidate| {
        let key = fs::canonicalize(&candidate.path).unwrap_or_else(|_| candidate.path.clone());
        seen.insert((candidate.rule_set.clone(), key))
    });
    if candidates.len() > max_rule_files {
        return Err(PluginError::TooManyRuleFiles {
            actual: candidates.len(),
            limit: max_rule_files,
        });
    }
    Ok(candidates)
}

fn add_rule_candidates(
    output: &mut Vec<DiscoveredRule>,
    rule_set: &str,
    files: &[PathBuf],
    directories: &[PathBuf],
    max_depth: usize,
) -> Result<(), PluginError> {
    output.extend(files.iter().cloned().map(|path| DiscoveredRule {
        path,
        rule_set: rule_set.to_owned(),
    }));
    for directory in directories {
        let metadata = fs::metadata(directory).map_err(|source| PluginError::RuleIo {
            path: directory.clone(),
            source,
        })?;
        if !metadata.is_dir() {
            return Err(PluginError::Config(format!(
                "rule directory is not a directory: {}",
                directory.display()
            )));
        }
        for entry in WalkDir::new(directory)
            .follow_links(false)
            .max_depth(max_depth)
            .into_iter()
        {
            let entry = entry.map_err(|error| PluginError::RuleWalk(error.to_string()))?;
            if !entry.file_type().is_file() || !is_rule_extension(entry.path()) {
                continue;
            }
            output.push(DiscoveredRule {
                path: entry.into_path(),
                rule_set: rule_set.to_owned(),
            });
        }
    }
    Ok(())
}

fn is_rule_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| {
            value.eq_ignore_ascii_case("yar") || value.eq_ignore_ascii_case("yara")
        })
}

fn namespace_for(rule_set: &str, display_name: &str, sha256: &str, source_index: usize) -> String {
    format!(
        "ns_{}_{}_{}_{source_index}",
        identifier_component(rule_set),
        identifier_component(display_name),
        &sha256[..12]
    )
}

fn identifier_component(value: &str) -> String {
    let mut output = String::new();
    for character in value.chars().take(48) {
        if character.is_ascii_alphanumeric() || character == '_' {
            output.push(character.to_ascii_lowercase());
        } else if !output.ends_with('_') {
            output.push('_');
        }
    }
    output
        .trim_matches('_')
        .to_owned()
        .chars()
        .take(48)
        .collect::<String>()
}

fn safe_label(value: &str) -> String {
    let label = value
        .chars()
        .filter(|character| !character.is_control())
        .take(160)
        .collect::<String>();
    label.trim().to_owned()
}

fn safe_rule_name(path: &Path) -> String {
    path.file_name()
        .and_then(|value| value.to_str())
        .map(safe_label)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unnamed-rule-source".into())
}

fn safe_diagnostic(value: &str) -> String {
    value
        .lines()
        .next()
        .unwrap_or("rule compilation failed")
        .chars()
        .filter(|character| !character.is_control())
        .take(300)
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pattern_kind(kind: PatternKind) -> &'static str {
    match kind {
        PatternKind::Text => "text",
        PatternKind::Hex => "hex",
        PatternKind::Regexp => "regexp",
    }
}

fn score_match(tags: &[Value], metadata: &Value) -> (u8, &'static str, Vec<String>) {
    let mut score = 40u8;
    let mut reasons = vec!["default YARA match score".to_owned()];
    let mut meta = BTreeMap::new();
    if let Some(entries) = metadata.as_array() {
        for entry in entries {
            let Some(pair) = entry.as_array() else {
                continue;
            };
            if pair.len() == 2 {
                if let Some(key) = pair[0].as_str() {
                    meta.insert(key.to_ascii_lowercase(), pair[1].clone());
                }
            }
        }
    }
    if let Some(value) = meta.get("score").and_then(Value::as_i64) {
        score = value.clamp(0, 100) as u8;
        reasons = vec!["rule metadata score".into()];
    }
    if meta.get("notable").and_then(Value::as_bool) == Some(true) {
        score = score.max(80);
        reasons.push("rule metadata notable=true".into());
    }
    if let Some(severity) = meta.get("severity").and_then(Value::as_str) {
        let severity = severity.to_ascii_lowercase();
        let severity_score = match severity.as_str() {
            "critical" | "malicious" | "malware" => 100,
            "high" => 85,
            "medium" | "suspicious" => 60,
            "low" => 30,
            _ => 0,
        };
        if severity_score > score {
            score = severity_score;
            reasons.push(format!("rule severity={severity}"));
        }
    }
    for tag in tags.iter().filter_map(Value::as_str) {
        let lowered = tag.to_ascii_lowercase();
        let tag_score = match lowered.as_str() {
            "malware" | "ransomware" | "rootkit" | "credential_theft" => 90,
            "critical" => 100,
            "high" => 85,
            "suspicious" | "medium" => 60,
            _ => 0,
        };
        if tag_score > score {
            score = tag_score;
            reasons.push(format!("rule tag={tag}"));
        }
    }
    let disposition = if score >= 80 {
        "notable"
    } else if score >= 50 {
        "interesting"
    } else {
        "informational"
    };
    (score, disposition, reasons)
}

fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

fn is_unallocated(input: &InputMessage) -> bool {
    metadata_string(&input.metadata, &["kind", "file_type", "fileType"]).is_some_and(|value| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "unallocated" | "unallocated_blocks" | "unalloc"
        )
    })
}

fn has_executable_magic(header: &[u8]) -> bool {
    header.starts_with(b"MZ")
        || header.starts_with(b"\x7fELF")
        || matches!(
            header.get(..4),
            Some(
                [0xfe, 0xed, 0xfa, 0xce]
                    | [0xfe, 0xed, 0xfa, 0xcf]
                    | [0xce, 0xfa, 0xed, 0xfe]
                    | [0xcf, 0xfa, 0xed, 0xfe]
                    | [0xca, 0xfe, 0xba, 0xbe]
                    | [0xbe, 0xba, 0xfe, 0xca]
            )
        )
}

fn has_executable_extension(input: &InputMessage) -> bool {
    let name = metadata_string(&input.metadata, &["name", "basename"])
        .or_else(|| {
            input
                .staged_path
                .file_name()?
                .to_str()
                .map(ToOwned::to_owned)
        })
        .unwrap_or_default();
    Path::new(&name)
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "exe"
                    | "dll"
                    | "sys"
                    | "com"
                    | "scr"
                    | "cpl"
                    | "ocx"
                    | "efi"
                    | "elf"
                    | "so"
                    | "dylib"
                    | "bin"
                    | "appimage"
            )
        })
}

fn is_executable_file(input: &InputMessage) -> Result<bool, PluginError> {
    if has_executable_extension(input) {
        return Ok(true);
    }
    let mut file = fs::File::open(&input.staged_path)?;
    let mut header = [0u8; 4];
    let mut read = 0usize;
    while read < header.len() {
        let count = file.read(&mut header[read..])?;
        if count == 0 {
            break;
        }
        read += count;
    }
    Ok(has_executable_magic(&header[..read]))
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("no YARA rule files were configured")]
    NoRules,
    #[error("no configured YARA rule file compiled successfully")]
    NoValidRules { diagnostics: Vec<RuleDiagnostic> },
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("too many rule files ({actual} > {limit})")]
    TooManyRuleFiles { actual: usize, limit: usize },
    #[error("failed to access rule source {path}: {source}")]
    RuleIo {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to enumerate rule sources: {0}")]
    RuleWalk(String),
    #[error("failed to compile rule source {rule_source}: {message}")]
    RuleCompile {
        rule_source: String,
        message: String,
    },
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("YARA scan timed out after {0} seconds")]
    ScanTimeout(u64),
    #[error("YARA scan failed: {0}")]
    Scan(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::NoRules | Self::NoValidRules { .. } | Self::Config(_) => "CONFIG_ERROR",
            Self::TooManyRuleFiles { .. } => "RULE_FILE_LIMIT",
            Self::RuleIo { .. } | Self::RuleWalk(_) => "RULE_IO_ERROR",
            Self::RuleCompile { .. } => "RULE_COMPILE_ERROR",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::ScanTimeout(_) => "SCAN_TIMEOUT",
            Self::Scan(_) => "SCAN_ERROR",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::NoRules
                | Self::NoValidRules { .. }
                | Self::Config(_)
                | Self::TooManyRuleFiles { .. }
                | Self::RuleIo { .. }
                | Self::RuleWalk(_)
                | Self::RuleCompile { .. }
                | Self::Json(_)
        )
    }

    pub fn diagnostics(&self) -> Option<&[RuleDiagnostic]> {
        match self {
            Self::NoValidRules { diagnostics } => Some(diagnostics),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;

    #[derive(Default)]
    struct Sink {
        artifacts: Vec<Artifact>,
        warnings: Vec<Warning>,
    }

    impl ArtifactSink for Sink {
        fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
            self.artifacts.push(artifact);
            Ok(())
        }
        fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
            self.warnings.push(warning);
            Ok(())
        }
        fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
            Ok(())
        }
    }

    #[test]
    fn host_and_analyzer_size_keys_address_the_same_limit() {
        for config in [json!({"maxInputBytes": 42}), json!({"maxFileBytes": 42})] {
            let raw: RawConfig = serde_json::from_value(config).unwrap();
            assert_eq!(raw.max_file_bytes, Some(42));
        }
        for invalid in [
            json!({"maxInputBytes": 42, "maxFileBytes": 43}),
            json!({"maxInputByte": 42}),
        ] {
            assert!(serde_json::from_value::<RawConfig>(invalid).is_err());
        }
    }

    #[test]
    fn host_limit_alone_still_requires_rules() {
        let config = json!({"maxInputBytes": 104857600});
        assert!(matches!(
            Analyzer::from_json(&config, &AtomicBool::new(false)),
            Err(PluginError::NoRules)
        ));
    }

    #[test]
    fn score_uses_metadata_and_tags() {
        let tags = vec![Value::String("malware".into())];
        let metadata = json!([["severity", "high"]]);
        let (score, disposition, reasons) = score_match(&tags, &metadata);
        assert_eq!(score, 90);
        assert_eq!(disposition, "notable");
        assert!(reasons.iter().any(|reason| reason.contains("malware")));
    }

    #[test]
    fn invalid_rule_is_isolated_while_valid_rule_scans() {
        let dir = tempdir().unwrap();
        let rules = dir.path().join("rules");
        fs::create_dir(&rules).unwrap();
        fs::write(
            rules.join("valid.yar"),
            r#"rule Demo : malware { meta: severity = "high" strings: $a = "needle" condition: $a }"#,
        )
        .unwrap();
        fs::write(rules.join("invalid.yar"), "rule broken { condition: ").unwrap();
        let sample = dir.path().join("sample.bin");
        fs::write(&sample, b"prefix needle suffix").unwrap();

        let analyzer = Analyzer::from_json(
            &json!({"ruleDirectories":[rules],"scanTimeoutSeconds":5}),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(analyzer.summary().compiled_files, 1);
        assert_eq!(analyzer.summary().rejected_files, 1);
        assert_eq!(analyzer.summary().diagnostics[0].code, "RULE_COMPILE_ERROR");

        let input = InputMessage {
            input_id: "sample".into(),
            object_id: Some(json!(7)),
            staged_path: sample,
            companions: Vec::new(),
            metadata: Map::from_iter([(
                "source_path".into(),
                Value::String("/evidence/sample.bin".into()),
            )]),
        };
        let mut sink = Sink::default();
        let stats = analyzer
            .scan_input(&input, &AtomicBool::new(false), &mut sink)
            .unwrap();
        assert_eq!(stats.artifacts, 1);
        let artifact = &sink.artifacts[0];
        assert_eq!(artifact.artifact_type, "analysis.yara_match");
        assert_eq!(artifact.attributes["rule"], "Demo");
        assert_eq!(artifact.attributes["disposition"], "notable");
        assert_eq!(
            artifact.attributes["patterns"][0]["matches"][0]["offset"],
            7
        );
        let encoded = serde_json::to_string(artifact).unwrap();
        assert!(
            !encoded.contains("needle"),
            "matched bytes must not be emitted"
        );
    }

    #[test]
    fn executable_mode_skips_plain_text() {
        let dir = tempdir().unwrap();
        let rule = dir.path().join("rule.yar");
        fs::write(&rule, "rule Always { condition: true }").unwrap();
        let sample = dir.path().join("note.txt");
        fs::write(&sample, b"hello").unwrap();
        let analyzer = Analyzer::from_json(
            &json!({"ruleFiles":[rule],"scanMode":"executables"}),
            &AtomicBool::new(false),
        )
        .unwrap();
        let input = InputMessage {
            input_id: "sample".into(),
            object_id: None,
            staged_path: sample,
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let stats = analyzer
            .scan_input(&input, &AtomicBool::new(false), &mut Sink::default())
            .unwrap();
        assert!(stats.skipped);
        assert_eq!(stats.artifacts, 0);
    }
}
