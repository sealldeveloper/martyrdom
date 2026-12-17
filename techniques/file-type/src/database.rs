use std::collections::HashSet;

use serde::Deserialize;
use serde_json::Value;

use crate::model::PluginError;

pub const BUILTIN_DATABASE_NAME: &str = "martyrdom-magic";
pub const BUILTIN_DATABASE_VERSION: &str = "2026.12.1";
pub const MAX_CUSTOM_SIGNATURES: usize = 256;
pub const MAX_PATTERN_BYTES: usize = 1_024;

#[derive(Debug, Clone)]
pub(crate) struct RuleIndex {
    pub offset0: Box<[Vec<usize>; 256]>,
    pub non_offset0: Vec<usize>,
    pub empty: bool,
}

impl RuleIndex {
    fn build(rules: &[CompiledRule], custom: bool) -> Self {
        let mut offset0: Box<[Vec<usize>; 256]> =
            std::array::from_fn(|_| Vec::new()).into();
        let mut non_offset0 = Vec::new();
        let mut empty = true;
        for (idx, rule) in rules.iter().enumerate() {
            if rule.custom != custom {
                continue;
            }
            empty = false;
            if let Some(first_byte) = rule
                .patterns
                .iter()
                .find(|pattern| pattern.offset == 0)
                .map(|pattern| pattern.bytes[0])
            {
                offset0[first_byte as usize].push(idx);
            } else {
                non_offset0.push(idx);
            }
        }
        Self {
            offset0,
            non_offset0,
            empty,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignatureCatalog {
    pub(crate) rules: Vec<CompiledRule>,
    pub(crate) builtin_index: RuleIndex,
    pub(crate) custom_index: RuleIndex,
    pub(crate) has_custom: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRule {
    pub id: String,
    pub mime_type: String,
    pub description: String,
    pub confidence: u8,
    pub priority: i32,
    pub total_pattern_bytes: usize,
    pub patterns: Vec<CompiledPattern>,
    pub database_name: String,
    pub database_version: String,
    pub custom: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledPattern {
    pub offset: usize,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseDocument {
    name: String,
    version: String,
    rules: Vec<RuleDocument>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleDocument {
    id: String,
    mime_type: String,
    description: String,
    #[serde(default = "default_confidence")]
    confidence: u8,
    #[serde(default)]
    priority: i32,
    patterns: Vec<PatternDocument>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatternDocument {
    offset: u64,
    #[serde(default)]
    hex: Option<String>,
    #[serde(default)]
    ascii: Option<String>,
}

const fn default_confidence() -> u8 {
    100
}

impl SignatureCatalog {
    pub fn built_in() -> Result<Self, PluginError> {
        let document: DatabaseDocument =
            serde_json::from_str(include_str!("../resources/signatures.json"))
                .map_err(|error| PluginError::SignatureDatabase(error.to_string()))?;
        if document.name != BUILTIN_DATABASE_NAME || document.version != BUILTIN_DATABASE_VERSION {
            return Err(PluginError::SignatureDatabase(format!(
                "embedded database identity is {:?} {:?}, expected {:?} {:?}",
                document.name, document.version, BUILTIN_DATABASE_NAME, BUILTIN_DATABASE_VERSION
            )));
        }
        let rules = compile_rules(document.rules, &document.name, &document.version, false)?;
        let builtin_index = RuleIndex::build(&rules, false);
        let custom_index = RuleIndex::build(&rules, true);
        Ok(Self {
            rules,
            builtin_index,
            custom_index,
            has_custom: false,
        })
    }

    pub fn with_custom_from_config(mut self, config: &Value) -> Result<Self, PluginError> {
        let Some(custom) = config.get("customSignatures") else {
            return Ok(self);
        };
        let documents: Vec<RuleDocument> = serde_json::from_value(custom.clone())
            .map_err(|error| PluginError::InvalidConfig(format!("customSignatures: {error}")))?;
        if documents.is_empty() {
            return Ok(self);
        }
        if documents.len() > MAX_CUSTOM_SIGNATURES {
            return Err(PluginError::InvalidConfig(format!(
                "customSignatures contains {} rules; maximum is {MAX_CUSTOM_SIGNATURES}",
                documents.len()
            )));
        }
        let mut custom_rules =
            compile_rules(documents, "coordinator-custom", "run-config/v1", true)?;
        custom_rules.append(&mut self.rules);
        self.rules = custom_rules;
        self.builtin_index = RuleIndex::build(&self.rules, false);
        self.custom_index = RuleIndex::build(&self.rules, true);
        self.has_custom = !self.custom_index.empty;
        Ok(self)
    }

    pub fn required_prefix_bytes(&self) -> usize {
        self.rules
            .iter()
            .flat_map(|rule| &rule.patterns)
            .filter_map(|pattern| pattern.offset.checked_add(pattern.bytes.len()))
            .max()
            .unwrap_or(0)
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn custom_required_prefix_bytes(&self) -> usize {
        self.rules
            .iter()
            .filter(|rule| rule.custom)
            .flat_map(|rule| &rule.patterns)
            .filter_map(|pattern| pattern.offset.checked_add(pattern.bytes.len()))
            .max()
            .unwrap_or(0)
    }
}

fn compile_rules(
    documents: Vec<RuleDocument>,
    database_name: &str,
    database_version: &str,
    custom: bool,
) -> Result<Vec<CompiledRule>, PluginError> {
    if documents.is_empty() {
        return Err(database_error(custom, "signature rule list is empty"));
    }
    let mut ids = HashSet::with_capacity(documents.len());
    let mut rules = Vec::with_capacity(documents.len());
    for document in documents {
        validate_id(&document.id).map_err(|message| database_error(custom, message))?;
        if !ids.insert(document.id.clone()) {
            return Err(database_error(
                custom,
                format!("duplicate signature id {:?}", document.id),
            ));
        }
        validate_mime(&document.mime_type).map_err(|message| database_error(custom, message))?;
        if document.description.trim().is_empty() || document.description.len() > 240 {
            return Err(database_error(
                custom,
                format!("signature {:?} has an invalid description", document.id),
            ));
        }
        if !(1..=100).contains(&document.confidence) {
            return Err(database_error(
                custom,
                format!("signature {:?} confidence must be 1..=100", document.id),
            ));
        }
        if document.patterns.is_empty() || document.patterns.len() > 8 {
            return Err(database_error(
                custom,
                format!("signature {:?} must have 1..=8 patterns", document.id),
            ));
        }
        let mut patterns = Vec::with_capacity(document.patterns.len());
        for pattern in document.patterns {
            let offset = usize::try_from(pattern.offset).map_err(|_| {
                database_error(
                    custom,
                    format!("signature {:?} offset is too large", document.id),
                )
            })?;
            let bytes = match (pattern.hex, pattern.ascii) {
                (Some(hex), None) => decode_hex(&hex).map_err(|message| {
                    database_error(
                        custom,
                        format!("signature {:?} has invalid hex: {message}", document.id),
                    )
                })?,
                (None, Some(ascii)) => {
                    if !ascii.is_ascii() {
                        return Err(database_error(
                            custom,
                            format!("signature {:?} ASCII pattern is not ASCII", document.id),
                        ));
                    }
                    ascii.into_bytes()
                }
                _ => {
                    return Err(database_error(
                        custom,
                        format!(
                            "signature {:?} pattern must contain exactly one of hex or ascii",
                            document.id
                        ),
                    ));
                }
            };
            if bytes.is_empty() || bytes.len() > MAX_PATTERN_BYTES {
                return Err(database_error(
                    custom,
                    format!(
                        "signature {:?} pattern must contain 1..={MAX_PATTERN_BYTES} bytes",
                        document.id
                    ),
                ));
            }
            let end = offset.checked_add(bytes.len()).ok_or_else(|| {
                database_error(
                    custom,
                    format!("signature {:?} pattern range overflows", document.id),
                )
            })?;
            if end > crate::model::HARD_MAX_READ_BYTES {
                return Err(database_error(
                    custom,
                    format!(
                        "signature {:?} ends at byte {end}, beyond the {} byte hard read ceiling",
                        document.id,
                        crate::model::HARD_MAX_READ_BYTES
                    ),
                ));
            }
            patterns.push(CompiledPattern { offset, bytes });
        }
        let total_pattern_bytes = patterns.iter().map(|pattern| pattern.bytes.len()).sum();
        rules.push(CompiledRule {
            id: document.id,
            mime_type: document.mime_type.to_ascii_lowercase(),
            description: document.description,
            confidence: document.confidence,
            priority: document.priority,
            total_pattern_bytes,
            patterns,
            database_name: database_name.to_owned(),
            database_version: database_version.to_owned(),
            custom,
        });
    }
    Ok(rules)
}

fn database_error(custom: bool, message: impl Into<String>) -> PluginError {
    if custom {
        PluginError::InvalidConfig(message.into())
    } else {
        PluginError::SignatureDatabase(message.into())
    }
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid signature id {id:?}"));
    }
    Ok(())
}

fn validate_mime(mime: &str) -> Result<(), String> {
    let Some((media_type, subtype)) = mime.split_once('/') else {
        return Err(format!("invalid MIME type {mime:?}"));
    };
    if media_type.is_empty()
        || subtype.is_empty()
        || subtype.contains('/')
        || !mime.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-' | b'/'
                )
        })
    {
        return Err(format!("invalid MIME type {mime:?}"));
    }
    Ok(())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    let compact: String = value
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    if !compact.len().is_multiple_of(2) {
        return Err("hex string has an odd number of digits".into());
    }
    let mut bytes = Vec::with_capacity(compact.len() / 2);
    for chunk in compact.as_bytes().chunks_exact(2) {
        let pair = std::str::from_utf8(chunk).map_err(|error| error.to_string())?;
        bytes.push(u8::from_str_radix(pair, 16).map_err(|_| format!("invalid byte {pair:?}"))?);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn embedded_database_is_valid_and_versioned() {
        let catalog = SignatureCatalog::built_in().unwrap();
        assert!(catalog.rule_count() >= 30);
        assert!(catalog.required_prefix_bytes() >= 32_774);
    }

    #[test]
    fn accepts_ascii_custom_signature() {
        let catalog = SignatureCatalog::built_in()
            .unwrap()
            .with_custom_from_config(&json!({
                "customSignatures":[{
                    "id":"example.foo",
                    "mimeType":"application/x-foo",
                    "description":"Example Foo",
                    "patterns":[{"offset":2,"ascii":"FOO"}]
                }]
            }))
            .unwrap();
        assert!(catalog.rules[0].custom);
        assert_eq!(catalog.rules[0].patterns[0].bytes, b"FOO");
    }

    #[test]
    fn accepts_empty_custom_rule_list() {
        let catalog = SignatureCatalog::built_in()
            .unwrap()
            .with_custom_from_config(&json!({"customSignatures":[]}))
            .unwrap();
        assert_eq!(catalog.custom_required_prefix_bytes(), 0);
    }

    #[test]
    fn rejects_ambiguous_custom_pattern() {
        let error = SignatureCatalog::built_in()
            .unwrap()
            .with_custom_from_config(&json!({
                "customSignatures":[{
                    "id":"example.bad",
                    "mimeType":"application/x-bad",
                    "description":"Bad",
                    "patterns":[{"offset":0,"ascii":"BAD","hex":"424144"}]
                }]
            }))
            .unwrap_err();
        assert!(matches!(error, PluginError::InvalidConfig(_)));
    }
}
