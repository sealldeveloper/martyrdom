use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;

use crate::model::PluginError;

pub const MAPPING_DATABASE_NAME: &str = "martyrdom-extension-map";
pub const MAPPING_DATABASE_VERSION: &str = "2026.12.1";
const MAX_CUSTOM_MAPPINGS: usize = 256;
const MAX_EXTENSIONS_PER_MAPPING: usize = 256;

#[derive(Debug, Clone)]
pub struct ExtensionCatalog {
    name: String,
    version: String,
    aliases: BTreeMap<String, String>,
    rules: BTreeMap<String, MappingRule>,
}

#[derive(Debug, Clone)]
pub(crate) struct MappingRule {
    pub mime_type: String,
    pub family: String,
    pub extensions: BTreeSet<String>,
    pub origin: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MappingDocument {
    name: String,
    version: String,
    #[serde(default)]
    aliases: BTreeMap<String, String>,
    mappings: Vec<RawMapping>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawMapping {
    mime_type: String,
    #[serde(default)]
    family: Option<String>,
    extensions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CustomMapping {
    mime_type: String,
    #[serde(default)]
    family: Option<String>,
    extensions: Vec<String>,
    #[serde(default)]
    replace: bool,
}

impl ExtensionCatalog {
    pub fn built_in() -> Result<Self, PluginError> {
        let document: MappingDocument =
            serde_json::from_str(include_str!("../resources/mime_extensions.json"))
                .map_err(|error| PluginError::MappingDatabase(error.to_string()))?;
        if document.name != MAPPING_DATABASE_NAME || document.version != MAPPING_DATABASE_VERSION {
            return Err(PluginError::MappingDatabase(format!(
                "mapping identity {} {} does not match compiled constants {} {}",
                document.name, document.version, MAPPING_DATABASE_NAME, MAPPING_DATABASE_VERSION
            )));
        }
        let mut catalog = Self {
            name: document.name,
            version: document.version,
            aliases: BTreeMap::new(),
            rules: BTreeMap::new(),
        };
        for (alias, target) in document.aliases {
            let alias = normalize_mime(&alias).ok_or_else(|| {
                PluginError::MappingDatabase(format!("invalid MIME alias {alias:?}"))
            })?;
            let target = normalize_mime(&target).ok_or_else(|| {
                PluginError::MappingDatabase(format!("invalid MIME alias target {target:?}"))
            })?;
            if catalog.aliases.insert(alias.clone(), target).is_some() {
                return Err(PluginError::MappingDatabase(format!(
                    "duplicate MIME alias {alias}"
                )));
            }
        }
        for mapping in document.mappings {
            catalog.insert_built_in(mapping)?;
        }
        for (alias, target) in &catalog.aliases {
            if !catalog.rules.contains_key(target) {
                return Err(PluginError::MappingDatabase(format!(
                    "MIME alias {alias} targets missing mapping {target}"
                )));
            }
        }
        Ok(catalog)
    }

    pub fn from_config(config: &Value) -> Result<Self, PluginError> {
        let mut catalog = Self::built_in()?;
        let Some(custom) = config.get("customMappings") else {
            return Ok(catalog);
        };
        let custom = custom
            .as_array()
            .ok_or_else(|| PluginError::InvalidConfig("customMappings must be an array".into()))?;
        if custom.len() > MAX_CUSTOM_MAPPINGS {
            return Err(PluginError::InvalidConfig(format!(
                "customMappings may contain at most {MAX_CUSTOM_MAPPINGS} entries"
            )));
        }
        for value in custom {
            let mapping: CustomMapping =
                serde_json::from_value(value.clone()).map_err(|error| {
                    PluginError::InvalidConfig(format!("invalid custom mapping: {error}"))
                })?;
            catalog.insert_custom(mapping)?;
        }
        Ok(catalog)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn canonical_mime(&self, mime_type: &str) -> Option<String> {
        let normalized = normalize_mime(mime_type)?;
        Some(self.aliases.get(&normalized).cloned().unwrap_or(normalized))
    }

    // Ranked evidence has already been normalized. Preserve the alias lookup
    // without allocating and validating the same MIME string again.
    pub(crate) fn rule_for_normalized(&self, mime_type: &str) -> Option<&MappingRule> {
        let canonical = self
            .aliases
            .get(mime_type)
            .map_or(mime_type, String::as_str);
        self.rules.get(canonical)
    }

    fn insert_built_in(&mut self, mapping: RawMapping) -> Result<(), PluginError> {
        let mime_type = normalize_mime(&mapping.mime_type).ok_or_else(|| {
            PluginError::MappingDatabase(format!("invalid MIME type {:?}", mapping.mime_type))
        })?;
        if self.rules.contains_key(&mime_type) {
            return Err(PluginError::MappingDatabase(format!(
                "duplicate mapping for {mime_type}"
            )));
        }
        let extensions =
            normalize_extensions(mapping.extensions, true).map_err(PluginError::MappingDatabase)?;
        self.rules.insert(
            mime_type.clone(),
            MappingRule {
                family: validate_family(mapping.family.as_deref(), &mime_type)
                    .map_err(PluginError::MappingDatabase)?,
                mime_type,
                extensions,
                origin: "built-in",
            },
        );
        Ok(())
    }

    fn insert_custom(&mut self, mapping: CustomMapping) -> Result<(), PluginError> {
        let normalized_mime = normalize_mime(&mapping.mime_type).ok_or_else(|| {
            PluginError::InvalidConfig(format!("invalid MIME type {:?}", mapping.mime_type))
        })?;
        let mime_type = self
            .aliases
            .get(&normalized_mime)
            .cloned()
            .unwrap_or(normalized_mime);
        let extensions =
            normalize_extensions(mapping.extensions, false).map_err(PluginError::InvalidConfig)?;
        let family = validate_family(mapping.family.as_deref(), &mime_type)
            .map_err(PluginError::InvalidConfig)?;
        match self.rules.get_mut(&mime_type) {
            Some(existing) if !mapping.replace => {
                if existing.extensions.len().saturating_add(extensions.len())
                    > MAX_EXTENSIONS_PER_MAPPING
                {
                    return Err(PluginError::InvalidConfig(format!(
                        "merged mapping for {mime_type} exceeds {MAX_EXTENSIONS_PER_MAPPING} extensions"
                    )));
                }
                existing.extensions.extend(extensions);
                existing.family = family;
                existing.origin = "custom-merged";
            }
            _ => {
                self.rules.insert(
                    mime_type.clone(),
                    MappingRule {
                        mime_type,
                        family,
                        extensions,
                        origin: "custom",
                    },
                );
            }
        }
        Ok(())
    }
}

fn normalize_extensions(
    extensions: Vec<String>,
    database: bool,
) -> Result<BTreeSet<String>, String> {
    if extensions.is_empty() || extensions.len() > MAX_EXTENSIONS_PER_MAPPING {
        return Err(format!(
            "a mapping must contain 1 to {MAX_EXTENSIONS_PER_MAPPING} extensions"
        ));
    }
    let mut normalized = BTreeSet::new();
    for extension in extensions {
        let extension = normalize_extension(&extension)
            .ok_or_else(|| format!("invalid extension {extension:?}"))?;
        if !normalized.insert(extension.clone()) && database {
            return Err(format!("duplicate extension {extension:?}"));
        }
    }
    Ok(normalized)
}

pub(crate) fn normalize_extension(value: &str) -> Option<String> {
    let value = value.trim().trim_start_matches('.').to_ascii_lowercase();
    if value.is_empty() || value.len() > 64 {
        return None;
    }
    if !value.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '+' | ':' | '.')
    }) {
        return None;
    }
    Some(value)
}

fn normalize_mime(value: &str) -> Option<String> {
    let value = value.split(';').next()?.trim().to_ascii_lowercase();
    let (media, subtype) = value.split_once('/')?;
    if media.is_empty() || subtype.is_empty() || value.len() > 255 {
        return None;
    }
    let valid = |part: &str| {
        part.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(
                    character,
                    '!' | '#' | '$' | '&' | '^' | '_' | '.' | '+' | '-'
                )
        })
    };
    valid(media).then_some(())?;
    valid(subtype).then_some(())?;
    Some(value)
}

fn validate_family(family: Option<&str>, mime_type: &str) -> Result<String, String> {
    let family = family
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            mime_type
                .split_once('/')
                .map(|parts| parts.0)
                .unwrap_or("other")
        });
    if family.len() > 64
        || !family
            .chars()
            .all(|character| character.is_ascii_lowercase() || character == '_')
    {
        return Err(format!("invalid mapping family {family:?}"));
    }
    Ok(family.to_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn built_in_database_is_valid_and_aliases_are_canonical() {
        let catalog = ExtensionCatalog::built_in().unwrap();
        assert_eq!(catalog.name(), MAPPING_DATABASE_NAME);
        assert_eq!(catalog.version(), MAPPING_DATABASE_VERSION);
        assert_eq!(
            catalog.canonical_mime("Application/X-GZip; charset=binary"),
            Some("application/gzip".into())
        );
        assert!(
            catalog
                .rule_for_normalized("application/pdf")
                .unwrap()
                .extensions
                .contains("pdf")
        );
    }

    #[test]
    fn custom_mapping_can_replace_a_rule() {
        let catalog = ExtensionCatalog::from_config(&json!({
            "customMappings":[{
                "mimeType":"application/pdf",
                "extensions":["safe-pdf"],
                "replace":true
            }]
        }))
        .unwrap();
        let rule = catalog.rule_for_normalized("application/pdf").unwrap();
        assert_eq!(rule.extensions.iter().collect::<Vec<_>>(), vec!["safe-pdf"]);
        assert_eq!(rule.origin, "custom");
    }

    #[test]
    fn custom_mapping_for_alias_updates_the_canonical_rule() {
        let catalog = ExtensionCatalog::from_config(&json!({
            "customMappings":[{
                "mimeType":"application/x-gzip",
                "extensions":["compressed"],
                "replace":true
            }]
        }))
        .unwrap();
        let rule = catalog.rule_for_normalized("application/gzip").unwrap();
        assert!(std::ptr::eq(
            rule,
            catalog.rule_for_normalized("application/x-gzip").unwrap()
        ));
        assert_eq!(
            rule.extensions.iter().collect::<Vec<_>>(),
            vec!["compressed"]
        );
    }

    #[test]
    fn rejects_malformed_extensions() {
        let error = ExtensionCatalog::from_config(&json!({
            "customMappings":[{"mimeType":"application/pdf","extensions":["../exe"]}]
        }))
        .unwrap_err();
        assert!(matches!(error, PluginError::InvalidConfig(_)));
    }
}
