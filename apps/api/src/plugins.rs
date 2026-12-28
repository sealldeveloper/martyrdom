use std::{
    cell::OnceCell,
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    ops::Range,
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    error::{AppError, AppResult},
    models::{ArtifactRecord, FileRecord, TechniqueSummary},
};

const MAX_SELECTOR_NAME_BYTES: usize = 255;
const MAX_SELECTOR_PATH_BYTES: usize = 2_048;

/// Stable parser/technique metadata recorded with every module run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TechniqueManifest {
    pub protocol: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub license: String,
    #[serde(default)]
    pub executable: Vec<String>,
    pub mode: TechniqueMode,
    pub selectors: Vec<InputSelector>,
    pub outputs: Vec<String>,
    pub network: bool,
    pub limits: ResourceLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TechniqueMode {
    DataSource,
    File,
    Artifact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InputSelector {
    pub basename: Option<String>,
    pub basename_prefix: Option<String>,
    pub extension: Option<String>,
    pub mime_type: Option<String>,
    pub path_contains: Option<String>,
    #[serde(default)]
    pub path_contains_any: Vec<String>,
    pub path_suffix: Option<String>,
    #[serde(default)]
    pub source_root_only: bool,
    pub source_root_max_depth: Option<usize>,
    #[serde(default = "default_case_sensitive")]
    pub case_sensitive: bool,
    pub maximum_bytes: Option<u64>,
}

const fn default_case_sensitive() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceLimits {
    pub memory_mb: u64,
    pub timeout_seconds: u64,
    pub max_output_mb: u64,
}

#[derive(Debug, Clone)]
pub struct TechniqueDefinition {
    pub manifest: TechniqueManifest,
    pub description: String,
    pub category: String,
    pub enabled_by_default: bool,
    pub supported_source_kinds: Vec<String>,
    /// Canonical directory containing the selected manifest. Packaged workers
    /// may live beside it; development workers may live under its Cargo target.
    pub package_directory: PathBuf,
}

/// Per-file selector fields shared across all selected techniques in one fan-out.
/// Only the current file is retained, so new modules and changing MIME values
/// are matched against their current inputs rather than a cross-run cache.
pub(crate) struct PreparedFileMatch {
    normalized_path: String,
    folded_path: OnceCell<String>,
    normalized_relative_path: Option<String>,
    relative_depth: usize,
    basename_start: usize,
    extension_range: Option<Range<usize>>,
}

impl PreparedFileMatch {
    pub(crate) fn new(path: &Path, source_relative_path: &Path) -> Self {
        let normalized_path = normalize_evidence_path(path);
        let normalized_relative_path = if path == source_relative_path {
            None
        } else {
            Some(normalize_evidence_path(source_relative_path))
        };
        let relative_depth = path_depth(
            normalized_relative_path
                .as_deref()
                .unwrap_or(&normalized_path),
        );
        let basename_start = normalized_path.rfind('/').map_or(0, |index| index + 1);
        let basename = &normalized_path[basename_start..];
        let extension_range = if matches!(basename, "" | "." | "..") {
            None
        } else {
            basename.rfind('.').and_then(|dot| {
                if dot == 0 {
                    None
                } else {
                    Some((basename_start + dot + 1)..normalized_path.len())
                }
            })
        };
        Self {
            normalized_path,
            folded_path: OnceCell::new(),
            normalized_relative_path,
            relative_depth,
            basename_start,
            extension_range,
        }
    }

    #[inline]
    fn basename(&self) -> &str {
        &self.normalized_path[self.basename_start..]
    }

    #[inline]
    fn extension(&self) -> Option<&str> {
        self.extension_range
            .as_ref()
            .map(|range| &self.normalized_path[range.clone()])
    }

    #[inline]
    fn relative_path(&self) -> &str {
        self.normalized_relative_path
            .as_deref()
            .unwrap_or(&self.normalized_path)
    }
}

struct PreparedSelector<'a> {
    raw: &'a InputSelector,
    path_contains: Option<String>,
    path_contains_any: Vec<String>,
    path_suffix: Option<String>,
}

pub(crate) struct PreparedTechniqueMatcher<'a> {
    definition: &'a TechniqueDefinition,
    selectors: Vec<PreparedSelector<'a>>,
}

pub(crate) struct PreparedCatalogMatcher<'m, 'd> {
    matchers: &'m [PreparedTechniqueMatcher<'d>],
    by_basename: HashMap<String, Vec<usize>>,
    by_extension: HashMap<String, Vec<usize>>,
    by_mime: HashMap<String, Vec<usize>>,
    fallback: Vec<usize>,
}

impl<'m, 'd> PreparedCatalogMatcher<'m, 'd> {
    pub(crate) fn new(matchers: &'m [PreparedTechniqueMatcher<'d>]) -> Self {
        let mut by_basename: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_extension: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_mime: HashMap<String, Vec<usize>> = HashMap::new();
        let mut fallback = Vec::new();

        for (index, matcher) in matchers.iter().enumerate() {
            let needs_fallback = matcher.selectors.iter().any(|selector| {
                selector.raw.basename.is_none()
                    && selector.raw.extension.is_none()
                    && selector.raw.mime_type.is_none()
            });
            if needs_fallback {
                fallback.push(index);
                continue;
            }
            for selector in &matcher.selectors {
                if let Some(basename) = selector.raw.basename.as_deref() {
                    by_basename
                        .entry(basename.to_ascii_lowercase())
                        .or_default()
                        .push(index);
                } else if let Some(extension) = selector.raw.extension.as_deref() {
                    by_extension
                        .entry(extension.to_ascii_lowercase())
                        .or_default()
                        .push(index);
                } else if let Some(mime_type) = selector.raw.mime_type.as_deref() {
                    by_mime
                        .entry(mime_type.to_ascii_lowercase())
                        .or_default()
                        .push(index);
                }
            }
            if matcher.definition.manifest.id == "org.martyrdom.browser.cache" {
                by_basename
                    .entry("index".to_owned())
                    .or_default()
                    .push(index);
                by_basename
                    .entry("_cache_map_".to_owned())
                    .or_default()
                    .push(index);
            }
        }

        for bucket in by_basename.values_mut() {
            bucket.dedup();
        }
        for bucket in by_extension.values_mut() {
            bucket.dedup();
        }
        for bucket in by_mime.values_mut() {
            bucket.dedup();
        }

        Self {
            matchers,
            by_basename,
            by_extension,
            by_mime,
            fallback,
        }
    }

    pub(crate) fn matching_indices_into(
        &self,
        file: &PreparedFileMatch,
        mime_type: &str,
        size: u64,
        output: &mut Vec<usize>,
    ) {
        output.clear();
        let lists: [&[usize]; 4] = [
            self.fallback.as_slice(),
            lookup_folded(&self.by_basename, file.basename()).map_or(&[], Vec::as_slice),
            file.extension()
                .and_then(|extension| lookup_folded(&self.by_extension, extension))
                .map_or(&[], Vec::as_slice),
            lookup_folded(&self.by_mime, mime_type).map_or(&[], Vec::as_slice),
        ];

        let mut non_empty = 0usize;
        let mut only_index = 0usize;
        for (slot, list) in lists.iter().enumerate() {
            if !list.is_empty() {
                non_empty += 1;
                only_index = slot;
            }
        }
        if non_empty == 0 {
            return;
        }
        if non_empty == 1 {
            for &index in lists[only_index] {
                if self.matchers[index].matches(file, mime_type, size) {
                    output.push(index);
                }
            }
            return;
        }

        let mut positions = [0_usize; 4];
        loop {
            let mut next: Option<usize> = None;
            for slot in 0..4 {
                if let Some(&candidate) = lists[slot].get(positions[slot]) {
                    next = Some(match next {
                        Some(current) => current.min(candidate),
                        None => candidate,
                    });
                }
            }
            let Some(index) = next else {
                break;
            };
            for slot in 0..4 {
                if lists[slot].get(positions[slot]) == Some(&index) {
                    positions[slot] += 1;
                }
            }
            if self.matchers[index].matches(file, mime_type, size) {
                output.push(index);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn matching_indices(
        &self,
        file: &PreparedFileMatch,
        mime_type: &str,
        size: u64,
    ) -> Vec<usize> {
        let mut output = Vec::new();
        self.matching_indices_into(file, mime_type, size, &mut output);
        output
    }
}

fn lookup_folded<'a, V>(map: &'a HashMap<String, V>, key: &str) -> Option<&'a V> {
    if !key.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return map.get(key);
    }
    let mut stack = [0_u8; 256];
    if key.len() <= stack.len() {
        for (dst, &src) in stack[..key.len()].iter_mut().zip(key.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        let folded = std::str::from_utf8(&stack[..key.len()]).ok()?;
        map.get(folded)
    } else {
        let folded = key.to_ascii_lowercase();
        map.get(folded.as_str())
    }
}

impl PreparedTechniqueMatcher<'_> {
    pub(crate) fn matches(&self, file: &PreparedFileMatch, mime_type: &str, size: u64) -> bool {
        self.matches_with_contains(file, mime_type, size, true)
    }

    // The test-only alternate keeps the already-prepared file and literals,
    // isolating the substring-search change from path/selector preparation.
    #[cfg(test)]
    fn matches_with_window_contains(
        &self,
        file: &PreparedFileMatch,
        mime_type: &str,
        size: u64,
    ) -> bool {
        self.matches_with_contains(file, mime_type, size, false)
    }

    #[inline]
    fn matches_with_contains(
        &self,
        file: &PreparedFileMatch,
        mime_type: &str,
        size: u64,
        folded: bool,
    ) -> bool {
        let basename = file.basename();
        if self.definition.manifest.id == "org.martyrdom.browser.cache"
            && matches_firefox_grouped_cache_primary(
                &file.normalized_path,
                file.relative_path(),
                basename,
                size,
            )
        {
            return true;
        }
        if !crate::kape_detection::permits(
            &self.definition.manifest.id,
            file.relative_path(),
        ) {
            return false;
        }
        self.selectors.iter().any(|prepared| {
            let selector = prepared.raw;
            (!selector.source_root_only
                || file.relative_depth <= selector.source_root_max_depth.unwrap_or(1))
                && selector
                    .basename
                    .as_deref()
                    .map(|expected| literal_eq(basename, expected, selector.case_sensitive))
                    .unwrap_or(true)
                && selector
                    .basename_prefix
                    .as_deref()
                    .map(|expected| {
                        literal_starts_with(basename, expected, selector.case_sensitive)
                    })
                    .unwrap_or(true)
                && selector
                    .extension
                    .as_deref()
                    .map(|expected| {
                        file.extension().is_some_and(|actual| {
                            literal_eq(actual, expected, selector.case_sensitive)
                        })
                    })
                    .unwrap_or(true)
                && selector
                    .mime_type
                    .as_deref()
                    .map(|expected| literal_eq(mime_type, expected, selector.case_sensitive))
                    .unwrap_or(true)
                && prepared
                    .path_contains
                    .as_deref()
                    .map(|expected| {
                        prepared_path_contains(file, expected, selector.case_sensitive, folded)
                    })
                    .unwrap_or(true)
                && (prepared.path_contains_any.is_empty()
                    || prepared.path_contains_any.iter().any(|expected| {
                        prepared_path_contains(file, expected, selector.case_sensitive, folded)
                    }))
                && prepared
                    .path_suffix
                    .as_deref()
                    .map(|expected| {
                        literal_ends_with(&file.normalized_path, expected, selector.case_sensitive)
                    })
                    .unwrap_or(true)
        })
    }
}

impl TechniqueDefinition {
    pub(crate) fn prepared_matcher(&self) -> PreparedTechniqueMatcher<'_> {
        PreparedTechniqueMatcher {
            definition: self,
            selectors: self
                .manifest
                .selectors
                .iter()
                .map(|selector| PreparedSelector {
                    raw: selector,
                    path_contains: selector.path_contains.as_deref().map(|value| {
                        let path = normalize_path_literal(value);
                        if selector.case_sensitive {
                            path
                        } else {
                            path.to_ascii_lowercase()
                        }
                    }),
                    path_contains_any: selector
                        .path_contains_any
                        .iter()
                        .map(|value| {
                            let path = normalize_path_literal(value);
                            if selector.case_sensitive {
                                path
                            } else {
                                path.to_ascii_lowercase()
                            }
                        })
                        .collect(),
                    path_suffix: selector.path_suffix.as_deref().map(normalize_path_literal),
                })
                .collect(),
        }
    }

    pub fn summary(&self) -> TechniqueSummary {
        TechniqueSummary {
            id: self.manifest.id.clone(),
            name: self.manifest.name.clone(),
            description: self.description.clone(),
            version: self.manifest.version.clone(),
            category: self.category.clone(),
            enabled_by_default: self.enabled_by_default,
            supported_source_kinds: self.supported_source_kinds.clone(),
        }
    }

    pub fn uses_file_runner(&self) -> bool {
        self.manifest.mode == TechniqueMode::File
    }

    pub fn supports_source_kind(&self, kind: &str) -> bool {
        self.supported_source_kinds
            .iter()
            .any(|supported| supported == kind)
    }

    pub fn matches_file(&self, path: &Path, mime_type: &str, size: u64) -> bool {
        self.matches_file_in_source(path, path, mime_type, size)
    }

    /// Match a file using both its canonical evidence path and its path relative
    /// to the selected source root. Root-scoped selectors use the latter so a
    /// deliberately imported browser profile/cache directory remains usable
    /// without turning generic basenames into global matches.
    pub fn matches_file_in_source(
        &self,
        path: &Path,
        source_relative_path: &Path,
        mime_type: &str,
        size: u64,
    ) -> bool {
        self.prepared_matcher().matches(
            &PreparedFileMatch::new(path, source_relative_path),
            mime_type,
            size,
        )
    }
}

fn matches_firefox_grouped_cache_primary(
    normalized_path: &str,
    normalized_relative_path: &str,
    basename: &str,
    _size: u64,
) -> bool {
    if !basename.eq_ignore_ascii_case("index") && !basename.eq_ignore_ascii_case("_cache_map_") {
        return false;
    }
    let relative = normalized_relative_path.trim_start_matches('/');
    let is_cache2 = basename.eq_ignore_ascii_case("index")
        && (relative.eq_ignore_ascii_case("index")
            || literal_ends_with(relative, "/cache2/index", false));
    let is_legacy = basename.eq_ignore_ascii_case("_cache_map_")
        && (relative.eq_ignore_ascii_case("_cache_map_")
            || literal_ends_with(relative, "/cache/_cache_map_", false));
    if !is_cache2 && !is_legacy {
        return false;
    }

    // A cache directory deliberately selected as the source root is allowed.
    if !relative.contains('/') {
        return true;
    }
    let path = normalized_path.to_ascii_lowercase();
    path.contains("/mozilla/firefox/profiles/")
        || path.contains("/.cache/mozilla/firefox/")
        || path.contains("/library/caches/firefox/profiles/")
        || path.contains("/library/caches/mozilla/firefox/profiles/")
}

fn normalize_evidence_path(path: &Path) -> String {
    let source = path.as_os_str().to_string_lossy();
    let mut normalized = String::with_capacity(source.len() + 1);
    normalized.push('/');
    let mut previous_was_slash = true;
    for character in source.chars() {
        let character = if character == '\\' { '/' } else { character };
        if character == '/' {
            if !previous_was_slash {
                normalized.push('/');
            }
            previous_was_slash = true;
        } else {
            normalized.push(character);
            previous_was_slash = false;
        }
    }
    normalized
}

fn path_depth(normalized_path: &str) -> usize {
    normalized_path
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .count()
}

fn normalize_path_literal(literal: &str) -> String {
    let mut normalized = String::with_capacity(literal.len());
    let mut previous_was_slash = false;
    for character in literal.chars() {
        let character = if character == '\\' { '/' } else { character };
        if character == '/' {
            if !previous_was_slash {
                normalized.push('/');
            }
            previous_was_slash = true;
        } else {
            normalized.push(character);
            previous_was_slash = false;
        }
    }
    normalized
}

fn literal_eq(actual: &str, expected: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        actual == expected
    } else {
        actual.eq_ignore_ascii_case(expected)
    }
}

fn literal_starts_with(actual: &str, expected: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        actual.starts_with(expected)
    } else {
        actual
            .as_bytes()
            .get(..expected.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(expected.as_bytes()))
    }
}

fn prepared_path_contains(
    file: &PreparedFileMatch,
    expected: &str,
    case_sensitive: bool,
    folded: bool,
) -> bool {
    if case_sensitive {
        file.normalized_path.contains(expected)
    } else if folded {
        file.folded_path
            .get_or_init(|| file.normalized_path.to_ascii_lowercase())
            .contains(expected)
    } else {
        literal_contains(&file.normalized_path, expected, false)
    }
}

fn literal_contains(actual: &str, expected: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        actual.contains(expected)
    } else {
        actual
            .as_bytes()
            .windows(expected.len())
            .any(|window| window.eq_ignore_ascii_case(expected.as_bytes()))
    }
}

fn literal_ends_with(actual: &str, expected: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        actual.ends_with(expected)
    } else {
        actual
            .as_bytes()
            .get(actual.len().saturating_sub(expected.len())..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(expected.as_bytes()))
    }
}

impl InputSelector {
    fn has_match_constraint(&self) -> bool {
        self.basename.is_some()
            || self.basename_prefix.is_some()
            || self.extension.is_some()
            || self.mime_type.is_some()
            || self.path_contains.is_some()
            || !self.path_contains_any.is_empty()
            || self.path_suffix.is_some()
    }

    fn validate(&self, technique_id: &str) -> AppResult<()> {
        if !self.has_match_constraint() {
            return Err(AppError::Internal(format!(
                "bundled technique '{technique_id}' has a selector without a match constraint"
            )));
        }
        if self.maximum_bytes == Some(0) {
            return Err(AppError::Internal(format!(
                "bundled technique '{technique_id}' has a zero maximumBytes selector limit"
            )));
        }
        if self.source_root_max_depth.is_some() && !self.source_root_only {
            return Err(AppError::Internal(format!(
                "bundled technique '{technique_id}' uses sourceRootMaxDepth without sourceRootOnly"
            )));
        }
        if self.source_root_max_depth == Some(0)
            || self.source_root_max_depth.is_some_and(|depth| depth > 32)
        {
            return Err(AppError::Internal(format!(
                "bundled technique '{technique_id}' has an invalid sourceRootMaxDepth"
            )));
        }
        if self.path_contains_any.len() > 32 {
            return Err(AppError::Internal(format!(
                "bundled technique '{technique_id}' has too many pathContainsAny literals"
            )));
        }
        for value in &self.path_contains_any {
            validate_selector_literal(
                technique_id,
                "pathContainsAny",
                value,
                MAX_SELECTOR_PATH_BYTES,
            )?;
        }
        for (field, value, maximum) in [
            (
                "basename",
                self.basename.as_deref(),
                MAX_SELECTOR_NAME_BYTES,
            ),
            (
                "basenamePrefix",
                self.basename_prefix.as_deref(),
                MAX_SELECTOR_NAME_BYTES,
            ),
            (
                "extension",
                self.extension.as_deref(),
                MAX_SELECTOR_NAME_BYTES,
            ),
            (
                "mimeType",
                self.mime_type.as_deref(),
                MAX_SELECTOR_NAME_BYTES,
            ),
            (
                "pathContains",
                self.path_contains.as_deref(),
                MAX_SELECTOR_PATH_BYTES,
            ),
            (
                "pathSuffix",
                self.path_suffix.as_deref(),
                MAX_SELECTOR_PATH_BYTES,
            ),
        ] {
            if let Some(value) = value {
                validate_selector_literal(technique_id, field, value, maximum)?;
            }
        }
        Ok(())
    }
}

fn validate_selector_literal(
    technique_id: &str,
    field: &str,
    value: &str,
    maximum: usize,
) -> AppResult<()> {
    if value.is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(AppError::Internal(format!(
            "bundled technique '{technique_id}' has an invalid {field} selector literal"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct TechniqueCatalog {
    definitions: BTreeMap<String, TechniqueDefinition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactOutputDeclaration {
    pub artifact_type: String,
    pub technique_id: String,
    pub technique_name: String,
    pub technique_description: String,
    pub platform: String,
}

impl TechniqueCatalog {
    /// Discover repository/development and packaged techniques from explicitly
    /// configured roots. Only immediate child packages containing
    /// `technique.json` are considered; symlinks and path traversal are never
    /// followed. Duplicate IDs across roots fail startup instead of allowing
    /// root-order shadowing.
    pub fn discover(roots: &[PathBuf]) -> AppResult<Self> {
        let mut definitions = BTreeMap::new();
        let mut seen_roots = HashSet::new();
        for configured_root in roots {
            let root = configured_root.canonicalize().map_err(|error| {
                AppError::Internal(format!(
                    "technique root '{}' is unavailable: {error}",
                    configured_root.display()
                ))
            })?;
            if !seen_roots.insert(root.clone()) {
                continue;
            }
            if !fs::metadata(&root)?.is_dir() {
                return Err(AppError::Internal(format!(
                    "technique root '{}' is not a directory",
                    root.display()
                )));
            }
            let mut packages = fs::read_dir(&root)?.collect::<Result<Vec<_>, _>>()?;
            packages.sort_by_key(fs::DirEntry::file_name);
            for package in packages {
                let metadata = fs::symlink_metadata(package.path())?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    continue;
                }
                let package_directory = package.path().canonicalize()?;
                if package_directory.parent() != Some(root.as_path()) {
                    return Err(AppError::Internal(format!(
                        "technique package '{}' escaped its configured root",
                        package_directory.display()
                    )));
                }
                let manifest_path = package_directory.join("technique.json");
                let Ok(manifest_metadata) = fs::symlink_metadata(&manifest_path) else {
                    continue;
                };
                if manifest_metadata.file_type().is_symlink() || !manifest_metadata.is_file() {
                    return Err(AppError::Internal(format!(
                        "technique manifest '{}' must be a regular non-symlink file",
                        manifest_path.display()
                    )));
                }
                let bytes = fs::read(&manifest_path)?;
                if bytes.len() > 1024 * 1024 {
                    return Err(AppError::Internal(format!(
                        "technique manifest '{}' exceeds 1 MiB",
                        manifest_path.display()
                    )));
                }
                let manifest: TechniqueManifest =
                    serde_json::from_slice(&bytes).map_err(|error| {
                        AppError::Internal(format!(
                            "invalid technique manifest '{}': {error}",
                            manifest_path.display()
                        ))
                    })?;
                validate_manifest(&manifest)?;
                // The example package is a developer template, not an examiner-facing
                // analysis technique. It must never appear in the production catalog.
                if manifest.id == "org.martyrdom.example.metadata" {
                    continue;
                }
                let definition = discovered_definition(manifest, package_directory);
                let id = definition.manifest.id.clone();
                if definitions.insert(id.clone(), definition).is_some() {
                    return Err(AppError::Internal(format!(
                        "duplicate technique id '{id}' across configured roots"
                    )));
                }
            }
        }
        Ok(Self { definitions })
    }

    /// Development convenience used by focused unit tests. Production startup
    /// passes roots from `Config` instead.
    pub fn bundled() -> AppResult<Self> {
        Self::discover(&[PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../techniques")])
    }

    pub fn summaries(&self) -> Vec<TechniqueSummary> {
        self.definitions
            .values()
            .map(TechniqueDefinition::summary)
            .collect()
    }

    pub fn artifact_output_declarations(&self) -> Vec<ArtifactOutputDeclaration> {
        self.definitions
            .values()
            .flat_map(|definition| {
                definition
                    .manifest
                    .outputs
                    .iter()
                    .map(move |artifact_type| ArtifactOutputDeclaration {
                        artifact_type: artifact_type.clone(),
                        technique_id: definition.manifest.id.clone(),
                        technique_name: definition.manifest.name.clone(),
                        technique_description: definition.description.clone(),
                        platform: technique_platform(&definition.manifest.id).into(),
                    })
            })
            .collect()
    }

    pub fn resolve_selection(
        &self,
        requested: Option<&[String]>,
        source_kind: &str,
    ) -> AppResult<Vec<TechniqueDefinition>> {
        let ids = match requested {
            Some(ids) => {
                // Selection is bounded by actual catalog membership, not an
                // arbitrary technique count. HTTP body limits and per-worker
                // resource limits remain separate and unchanged.
                let mut unique = ids.to_vec();
                unique.sort();
                if unique.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(AppError::BadRequest(
                        "techniqueIds must not contain duplicates".into(),
                    ));
                }
                ids.to_vec()
            }
            None => self
                .definitions
                .values()
                .filter(|definition| {
                    definition.enabled_by_default && definition.supports_source_kind(source_kind)
                })
                .map(|definition| definition.manifest.id.clone())
                .collect(),
        };
        let mut selected = ids
            .into_iter()
            .map(|id| {
                let definition = self
                    .definitions
                    .get(&id)
                    .ok_or_else(|| AppError::BadRequest(format!("unknown technique id '{id}'")))?;
                // A reserved sensitive parser ID must not be claimable by a
                // different package or executable even with explicit opt-in.
                if id == "org.martyrdom.chat.cline-task-history"
                    && (definition
                        .package_directory
                        .file_name()
                        .and_then(|name| name.to_str())
                        != Some("cline-task-history")
                        || definition.manifest.executable.len() != 1
                        || definition.manifest.executable[0] != "martyrdom-cline-task-history")
                {
                    return Err(AppError::BadRequest("Cline technique package identity mismatch".into()));
                }
                if !definition.supports_source_kind(source_kind) {
                    return Err(AppError::BadRequest(format!(
                        "technique '{}' is catalogued but not runnable for source kind '{source_kind}' in this coordinator build",
                        definition.manifest.name
                    )));
                }
                Ok(definition.clone())
            })
            .collect::<AppResult<Vec<_>>>()?;
        selected.sort_by(|left, right| {
            execution_priority(&left.manifest.id)
                .cmp(&execution_priority(&right.manifest.id))
                .then_with(|| left.manifest.id.cmp(&right.manifest.id))
        });
        Ok(selected)
    }
}

fn discovered_definition(
    manifest: TechniqueManifest,
    package_directory: PathBuf,
) -> TechniqueDefinition {
    let (description, category, enabled_by_default) =
        trusted_catalog_policy(&manifest, &package_directory);
    let memory = matches!(
        manifest.id.as_str(),
        "org.martyrdom.volatility"
            | "org.martyrdom.memory-overview"
            | "org.martyrdom.memory-map"
            | "org.martyrdom.memory-psscan"
            | "org.martyrdom.memory-modules"
            | "org.martyrdom.memory-media"
            | "org.martyrdom.memory-netstrings"
    );
    let enabled_by_default =
        enabled_by_default && (!memory || manifest.mode == TechniqueMode::DataSource);
    let supported_source_kinds = match manifest.mode {
        _ if memory && enabled_by_default => vec!["memory-dump".into()],
        _ if memory => Vec::new(),
        TechniqueMode::File
            if matches!(
                manifest.id.as_str(),
                "org.martyrdom.memprocfs" | "org.martyrdom.memory-filesystem"
            ) =>
        {
            vec!["directory".into()]
        }
        TechniqueMode::File => vec!["directory".into(), "disk-image".into()],
        TechniqueMode::DataSource => data_source_supported_kinds(&manifest.id),
        // Artifact-mode scheduling needs an artifact query and dependency plan,
        // so it remains catalogued but cannot yet be selected.
        TechniqueMode::Artifact => Vec::new(),
    };
    TechniqueDefinition {
        manifest,
        description,
        category,
        enabled_by_default,
        supported_source_kinds,
        package_directory,
    }
}

fn data_source_supported_kinds(id: &str) -> Vec<String> {
    match id {
        // These adapters require the original source container, not an indexed
        // ordinary file. Their dedicated runner is an explicit future seam.
        "org.martyrdom.plaso" => {
            vec!["disk-image".into()]
        }
        _ => vec!["directory".into(), "disk-image".into()],
    }
}

fn trusted_catalog_policy(
    manifest: &TechniqueManifest,
    package_directory: &Path,
) -> (String, String, bool) {
    let package_name = package_directory
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    let program = manifest
        .executable
        .first()
        .map(String::as_str)
        .unwrap_or_default();
    let (description, enabled, expected_package, expected_program) = match manifest.id.as_str() {
        "org.martyrdom.memory-filesystem" => (
            "Indexes process, module and version files in MemProcFS and Linux memory snapshots.",
            true,
            "memory-filesystem",
            "martyrdom-memory-filesystem",
        ),
        "org.martyrdom.memprocfs" => (
            "Indexes system, process, module and service metadata in a Martyrdom MemProcFS snapshot.",
            true,
            "memprocfs",
            "martyrdom-memprocfs",
        ),
        "org.martyrdom.volatility" => (
            "Inventories process, module and network metadata from a memory dump.",
            true,
            "volatility",
            "martyrdom-volatility",
        ),
        "org.martyrdom.memory-map" => (
            "Samples a raw dump through the offline memflow reader.",
            false,
            "memory-map",
            "martyrdom-memory-map",
        ),
        "org.martyrdom.memory-overview" => (
            "Summarizes memory dump format, geometry and sampled page counts.",
            true,
            "memory-overview",
            "martyrdom-memory-overview",
        ),
        "org.martyrdom.memory-psscan" => (
            "Scans Windows EPROCESS/KDBG/ETHREAD structures for active and DKOM-hidden processes and walks per-process DTB user memory pages.",
            true,
            "memory-psscan",
            "martyrdom-memory-psscan",
        ),
        "org.martyrdom.memory-modules" => (
            "Extracts loaded PE modules (ImageBase, Export DLL names, CodeView PDBs) and Minidump ModuleList entries.",
            true,
            "memory-modules",
            "martyrdom-memory-modules",
        ),
        "org.martyrdom.memory-media" => (
            "Carves embedded PNG, JPEG, and BMP images and detects raw 32-bit BGRA/BGRX DWM/GDI framebuffer surfaces.",
            true,
            "memory-media",
            "martyrdom-memory-media",
        ),
        "org.martyrdom.memory-netstrings" => (
            "Scans ASCII and UTF-16LE memory for network/RDP/VNC endpoints and high-signal remote-desktop, UNC, and command-line indicators.",
            true,
            "memory-netstrings",
            "martyrdom-memory-netstrings",
        ),
        "org.martyrdom.browser.chromium" => (
            "Extracts Chromium-family history, searches, downloads, and bookmarks from supported profile files.",
            true,
            "browser-chromium",
            "martyrdom-browser-chromium",
        ),
        "org.martyrdom.browser.firefox" => (
            "Extracts Firefox history, bookmarks, and download evidence from supported profile files.",
            true,
            "browser-firefox",
            "martyrdom-browser-firefox",
        ),
        "org.martyrdom.browser.safari" => (
            "Extracts Safari history and bookmarks from supported profile files.",
            true,
            "browser-safari",
            "martyrdom-browser-safari",
        ),
        "org.martyrdom.browser.extensions" => (
            "Extracts Chromium and Safari extension metadata; Firefox extension metadata remains handled by the Firefox technique.",
            true,
            "browser-extensions",
            "martyrdom-browser-extensions",
        ),
        "org.martyrdom.browser.state" => (
            "Extracts Chromium permissions, site settings, network state, and transport-security state.",
            true,
            "browser-state",
            "martyrdom-browser-state",
        ),
        "org.martyrdom.browser.cache" => (
            "Extracts browser HTTP cache request, response, and entry metadata without cached bodies.",
            false,
            "browser-cache",
            "martyrdom-browser-cache",
        ),
        "org.martyrdom.browser.storage" => (
            "Extracts supported browser local-storage records.",
            false,
            "browser-storage",
            "martyrdom-browser-storage",
        ),
        "org.martyrdom.cloud.sync" => (
            "Extracts guarded Dropbox roots, OneDrive diagnostic status snapshots, and Google Drive indexed metadata; no per-file transfer is inferred.",
            false,
            "cloud-sync",
            "martyrdom-cloud-sync",
        ),
        "org.martyrdom.vm.extractor" => (
            "Inventories virtual-machine configurations, disk references and bounded VMware snapshot metadata without opening guest filesystems.",
            false,
            "vm-extractor",
            "martyrdom-vm-extractor",
        ),
        "org.martyrdom.recent-activity" => (
            "Identifies operating systems and extracts supported recent-activity evidence from Windows, Linux, and macOS sources.",
            true,
            "recent-activity",
            "martyrdom-recent-activity",
        ),
        "org.martyrdom.windows.accounts" => (
            "Correlates Windows SAM, SOFTWARE, and SYSTEM registry evidence into local accounts, groups, profiles, realms, and host identities.",
            true,
            "windows-accounts",
            "martyrdom-windows-accounts",
        ),
        "org.martyrdom.windows.account-secrets" => (
            "Recovers bounded offline Windows local-account credential material and system secrets from explicitly paired SAM, SYSTEM, and optional SECURITY hives without using recovered credentials.",
            false,
            "windows-account-secrets",
            "martyrdom-windows-account-secrets",
        ),
        "org.martyrdom.windows.prefetch" => (
            "Extracts bounded Windows Prefetch program-execution evidence and exact run timestamps.",
            true,
            "windows-prefetch",
            "martyrdom-windows-prefetch",
        ),
        "org.martyrdom.windows.shell" => (
            "Extracts Windows shortcuts, Jump Lists, and shell-navigation evidence.",
            true,
            "windows-shell",
            "martyrdom-windows-shell",
        ),
        "org.martyrdom.windows.execution" => (
            "Parses Amcache, RecentFileCache, execution, service, task, and autorun registry evidence.",
            true,
            "windows-execution",
            "martyrdom-windows-execution",
        ),
        "org.martyrdom.windows.download-origin" => (
            "Extracts Windows download-origin and Zone.Identifier evidence.",
            true,
            "windows-download-origin",
            "martyrdom-windows-download-origin",
        ),
        "org.martyrdom.windows.event-logs" => (
            "Normalizes EVTX records and conservative semantic Windows logon, service, process, remote-session, device, and time-change evidence.",
            true,
            "windows-event-logs",
            "martyrdom-windows-event-logs",
        ),
        "org.martyrdom.windows.usage" => (
            "Parses Windows Timeline activities, SRUM resource usage and Server User Access Logging (SUM). ESE databases require libesedb.",
            true,
            "windows-usage",
            "martyrdom-windows-usage",
        ),
        "org.martyrdom.windows.thumbcache" => (
            "Extracts Windows thumbnail-cache metadata and relationships without enabling high-volume media output by default.",
            false,
            "windows-thumbcache",
            "martyrdom-windows-thumbcache",
        ),
        "org.martyrdom.windows.mft" => (
            "Parses NTFS Master File Table records, names, parent references, allocation and timestamps.",
            true,
            "windows-mft",
            "martyrdom-windows-mft",
        ),
        "org.martyrdom.windows.phone-link" => (
            "Reads accessible Phone Link messages, calls, contacts, notifications and device records.",
            false, "windows-phone-link", "martyrdom-windows-phone-link",
        ),
        "org.martyrdom.windows.sticky-notes" => (
            "Reads modern and legacy Sticky Notes, including retained deletion markers.",
            false, "windows-sticky-notes", "martyrdom-windows-sticky-notes",
        ),
        "org.martyrdom.docker.artifacts" => (
            "Reads offline container metadata, image history, mounts and JSON logs.",
            false, "docker-artifacts", "martyrdom-docker-artifacts",
        ),
        "org.martyrdom.windows.wsl" => (
            "Reads WSL distribution registrations, configuration and virtual disk signatures.",
            false, "wsl-artifacts", "martyrdom-wsl-artifacts",
        ),
        "org.martyrdom.bluetooth.history" => (
            "Reads Windows, BlueZ and macOS Bluetooth device records.",
            false, "bluetooth-history", "martyrdom-bluetooth-history",
        ),
        "org.martyrdom.git.history" => (
            "Reads Git refs, reflogs and verified loose objects.",
            false, "git-history", "martyrdom-git-history",
        ),
        "org.martyrdom.cloud.dropbox" => (
            "Reads local Dropbox account, cache and accessible sync metadata.",
            false, "dropbox-artifacts", "martyrdom-dropbox-artifacts",
        ),
        "org.martyrdom.torrent.artifacts" => (
            "Parses BitTorrent metadata, info hashes and client resume records offline.",
            false, "torrent-artifacts", "martyrdom-torrent-artifacts",
        ),
        "org.martyrdom.office.autorecovery" => (
            "Inspects Office recovery and backup files for document text and metadata.",
            false, "office-autorecovery", "martyrdom-office-autorecovery",
        ),
        "org.martyrdom.editor.history" => (
            "Reads VS Code, Codium, VSCodium and Cursor local versions, backups and workspace history.",
            false, "vscode-history", "martyrdom-vscode-history",
        ),
        "org.martyrdom.pdf.revisions" => (
            "Identifies incremental PDF revisions, byte ranges and historical object changes.",
            false, "pdf-revision-recovery", "martyrdom-pdf-revision-recovery",
        ),
        "org.martyrdom.audio.transcription" => (
            "Transcribes media locally using FFmpeg, whisper-cli and a configured local model.",
            false, "audio-transcription", "martyrdom-audio-transcription",
        ),
        "org.martyrdom.windows.print-history" => (
            "Indexes spool content, shadow metadata and PrintService job events.",
            false, "windows-print-history", "martyrdom-windows-print-history",
        ),
        "org.martyrdom.remote.activity" => (
            "Reads local AnyDesk, TeamViewer and RustDesk connection and transfer log evidence.",
            false, "remote-access-artifacts", "martyrdom-remote-access-artifacts",
        ),
        "org.martyrdom.remote.winscp-recovery" => (
            "Recovers WinSCP saved sessions and stored credentials from WinSCP.ini files and Windows NTUSER.DAT registry hives using classic de-obfuscation or an optional ephemeral master password.",
            false,
            "winscp-recovery",
            "martyrdom-winscp-recovery",
        ),
        "org.martyrdom.remote.mremoteng-recovery" => (
            "Recovers mRemoteNG saved connections and encrypted credentials from confCons.xml files using the default key or an optional ephemeral master password.",
            false,
            "mremoteng-recovery",
            "martyrdom-mremoteng-recovery",
        ),
        "org.martyrdom.remote.rdcman-recovery" => (
            "Recovers Microsoft RDCMan (.rdg) server hierarchies, credential profiles, and DPAPI-protected or cleartext passwords using optional ephemeral DPAPI recovery material.",
            false,
            "rdcman-recovery",
            "martyrdom-rdcman-recovery",
        ),
        "org.martyrdom.remote.filezilla-recovery" => (
            "Recovers FileZilla Client saved and recent server configurations, credentials, and transfer queue history using an optional ephemeral master password.",
            false,
            "filezilla-recovery",
            "martyrdom-filezilla-recovery",
        ),
        "org.martyrdom.cloud.onedrive-odl-recovery" => (
            "Parses OneDrive ODL binary telemetry logs (.odl, .odlgz, .aodl, .odlsent) and de-obfuscates AES-CBC strings using an optional staged general.keystore companion or ephemeral key.",
            false,
            "onedrive-odl-recovery",
            "martyrdom-onedrive-odl-recovery",
        ),
        "org.martyrdom.cloud.cli-credentials" => (
            "Recovers Azure CLI MSAL token caches, AWS CLI, Kubernetes kubeconfig, Git credentials, and MobaXterm sessions and credentials using optional ephemeral DPAPI or MobaXterm recovery material.",
            false,
            "cli-credentials-recovery",
            "martyrdom-cli-credentials-recovery",
        ),
        "org.martyrdom.cloud.rclone-recovery" => (
            "Recovers Rclone remote definitions and de-obscured credentials from plaintext or password-encrypted rclone.conf files using an optional ephemeral config password.",
            false,
            "rclone-recovery",
            "martyrdom-rclone-recovery",
        ),
        "org.martyrdom.windows.logfile" => (
            "Parses intact NTFS log transactions and available filename index records.",
            false, "ntfs-logfile", "martyrdom-ntfs-logfile",
        ),
        "org.martyrdom.cloud.google-drive" => (
            "Reads DriveFS metadata, parent links and local cache references.",
            false, "cloud-google-drive", "martyrdom-cloud-google-drive",
        ),
        "org.martyrdom.image.perceptual" => (
            "Calculates 64-bit average, difference and perceptual hashes for raster images.",
            false, "perceptual-hashing", "martyrdom-perceptual-hashing",
        ),
        "org.martyrdom.cloud.onedrive" => (
            "Reads local OneDrive sync metadata, resource references and deletion records.",
            false,
            "cloud-onedrive",
            "martyrdom-cloud-onedrive",
        ),
        "org.martyrdom.windows.notifications" => (
            "Reads Windows notification previews, application identifiers and timestamps.",
            false,
            "windows-notifications",
            "martyrdom-windows-notifications",
        ),
        "org.martyrdom.chat.whatsapp" => (
            "Reads accessible WhatsApp chat, contact, call and media databases.",
            false,
            "whatsapp-artifacts",
            "martyrdom-whatsapp-artifacts",
        ),
        "org.martyrdom.chat.whatsapp-crypt-recovery" => (
            "Inspects encrypted Android WhatsApp SQLite backups (crypt14/crypt15) and, with explicit recovery opt-in plus an ephemeral key or staged Android keyfile companion, verifies and exports a restricted plaintext SQLite derivative.",
            false,
            "whatsapp-crypt-recovery",
            "martyrdom-whatsapp-crypt-recovery",
        ),
        "org.martyrdom.ai.history" => (
            "Parses local ChatGPT and Claude conversation exports and Claude Code and Codex transcripts.",
            false,
            "ai-chat-history",
            "martyrdom-ai-chat-history",
        ),
        "org.martyrdom.sqlite.recovery" => (
            "Recovers table leaf records from committed SQLite WAL frames and intact freelist pages.",
            false,
            "sqlite-recovery",
            "martyrdom-sqlite-recovery",
        ),
        "org.martyrdom.leveldb.recovery" => (
            "Shows physical LevelDB value versions and deletion markers in logs and tables.",
            false,
            "leveldb-recovery",
            "martyrdom-leveldb-recovery",
        ),
        "org.martyrdom.windows.shadow-copies" => (
            "Reads VSS snapshots and preserved blocks in raw NTFS volume files.",
            false,
            "windows-shadow-copies",
            "martyrdom-windows-shadow-copies",
        ),
        "org.martyrdom.windows.usn" => (
            "Extracts bounded Windows NTFS USN change-journal evidence.",
            true,
            "windows-usn",
            "martyrdom-windows-usn",
        ),
        "org.martyrdom.windows.devices" => (
            "Correlates bounded Windows device, USB, storage, and volume-mount evidence.",
            false,
            "windows-devices",
            "martyrdom-windows-devices",
        ),
        "org.martyrdom.windows.security" => (
            "Extracts bounded Windows security-product, firewall, audit-policy, and volume-protection configuration evidence.",
            false,
            "windows-security",
            "martyrdom-windows-security",
        ),
        "org.martyrdom.windows.recycle-bin" => (
            "Parses bounded Windows Recycle Bin metadata, exact deletion times and original paths, and same-input companion relationships without reading deleted payloads.",
            true,
            "windows-recycle-bin",
            "martyrdom-windows-recycle-bin",
        ),
        "org.martyrdom.windows.defender" => (
            "Normalizes bounded Microsoft Defender operational logs into security-product, scan, and malware-finding evidence without duplicating generic EVTX parsing.",
            false,
            "windows-defender",
            "martyrdom-windows-defender",
        ),
        "org.martyrdom.windows.search-index" => (
            "Extracts bounded modern Windows Search SQLite property-store metadata with schema-driven values and exact timestamps.",
            false,
            "windows-search-index",
            "martyrdom-windows-search-index",
        ),
        "org.martyrdom.linux.logs" => (
            "Parses Linux system, audit, authentication and login records plus package history from dpkg, APT, pacman, DNF and apk, including supported compressed rotations.",
            false,
            "linux-logs",
            "martyrdom-linux-logs",
        ),
        "org.martyrdom.linux.journal" => (
            "Parses bounded systemd journal records into system, authentication, service, and audit evidence with exact source timing and provenance.",
            false,
            "linux-journal",
            "martyrdom-linux-journal",
        ),
        "org.martyrdom.linux.system" => (
            "Extracts Linux system, account, package, startup, service, task, network, mount and shell-history evidence, plus Trash, recent documents, launchers, GTK bookmarks, MIME associations and thumbnail metadata.",
            false,
            "linux-system",
            "martyrdom-linux-system",
        ),
        "org.martyrdom.macos.system" => (
            "Extracts macOS identity, accounts, installed applications, startup, services, tasks, networks, mounts and recent activity. Library application traces are reported separately from installations with their source paths.",
            false,
            "macos-system",
            "martyrdom-macos-system",
        ),
        "org.martyrdom.macos.activity" => (
            "Extracts Finder .DS_Store and AppleDouble metadata, FSEvents, Quick Look, WebKit, HTTP storage, quarantine, privacy, application activity and diagnostic metadata.",
            false,
            "macos-activity",
            "martyrdom-macos-activity",
        ),
        "org.martyrdom.macos.pim" => (
            "Extracts contacts, calendars and metadata from supported Messages, FaceTime, Mail, Notes, Reminders, Photos, Voice Memos, Maps and AirDrop records.",
            false,
            "macos-pim",
            "martyrdom-macos-pim",
        ),
        "org.martyrdom.macos.keychain" => (
            "Inventories modern macOS Data Protection keychain metadata and can explicitly recover bounded legacy login.keychain generic/internet passwords with an ephemeral password or derived master key.",
            false,
            "macos-keychain",
            "martyrdom-macos-keychain",
        ),
        "org.martyrdom.android.apk" => (
            "Parses bounded Android APK manifests, permissions, components, native and DEX inventories, signing metadata, and cautious application findings.",
            false,
            "android-apk",
            "martyrdom-android-apk",
        ),
        "org.martyrdom.android.activity" => (
            "Extracts bounded Android calendar, application-usage, media-provider, and supported health records from standard platform databases and usage files.",
            false,
            "android-activity",
            "martyrdom-android-activity",
        ),
        "org.martyrdom.android.appops" => (
            "Parses bounded Android AppOps access and history records into conservative permission-access and usage summaries without claiming permission grants.",
            false,
            "android-appops",
            "martyrdom-android-appops",
        ),
        "org.martyrdom.steganography" => (
            "Flags possible hidden content in images, audio, text and containers. Includes unresolved indicators and confidence, not recovered payloads.",
            false,
            "steganography",
            "martyrdom-steganography",
        ),
        "org.martyrdom.archive.protection" => (
            "Classifies ZIP, RAR, and 7z archive encryption and header-protection state without extracting content or attempting password recovery.",
            false,
            "archive-protection",
            "martyrdom-archive-protection",
        ),
        "org.martyrdom.archive.password-recovery" => (
            "Authenticates and recovers WinZip AES encrypted ZIP members using an ephemeral examiner-supplied password, publishing verified plaintext as restricted derived content.",
            false,
            "archive-password-recovery",
            "martyrdom-archive-password-recovery",
        ),
        "org.martyrdom.archive.sevenzip-recovery" => (
            "Authenticates and recovers 7zAES encrypted 7-Zip (.7z) archive members using an optional ephemeral examiner-supplied password, publishing CRC32-verified plaintext as restricted derived content.",
            false,
            "sevenzip-password-recovery",
            "martyrdom-sevenzip-password-recovery",
        ),
        "org.martyrdom.document.password-recovery" => (
            "Authenticates and recovers ECMA-376 Agile encrypted OOXML documents using an ephemeral examiner-supplied password, publishing verified plaintext as restricted derived content.",
            false,
            "document-password-recovery",
            "martyrdom-document-password-recovery",
        ),
        "org.martyrdom.document.pdf-password-recovery" => (
            "Authenticates and recovers Standard Security Handler (R2-R6) encrypted PDF documents using an optional ephemeral password or empty user password, publishing verified plaintext as restricted derived content.",
            false,
            "pdf-password-recovery",
            "martyrdom-pdf-password-recovery",
        ),
        "org.martyrdom.crypto.aes-recovery" => (
            "Recovers an AES-CBC encrypted file with examiner-supplied per-run key and IV material, publishing verified plaintext as restricted derived content.",
            false,
            "aes-recovery",
            "martyrdom-aes-recovery",
        ),
        "org.martyrdom.mail.clients" => (
            "Maps bounded Thunderbird, Apple Mail, and supported Outlook evidence into client, profile, account, identity, folder, message, and attachment relationships; message bodies remain disabled by default.",
            false,
            "mail-clients",
            "martyrdom-mail-clients",
        ),
        "org.martyrdom.windows.licensing" => (
            "Reads offline SOFTWARE-hive product and licensing evidence, including stored backup keys and conservative pre-Windows-8 key decoding. Does not prove activation or license ownership.",
            false,
            "windows-licensing",
            "martyrdom-windows-licensing",
        ),
        "org.martyrdom.windows.dpapi-masterkeys" => (
            "Parses and authenticates bounded offline Windows DPAPI master-key files using explicitly supplied per-run recovery material. Raw recovered keys are not persisted.",
            false,
            "windows-dpapi-masterkeys",
            "martyrdom-windows-dpapi-masterkeys",
        ),
        "org.martyrdom.windows.wifi-recovery" => (
            "Recovers an offline Windows WLAN pre-shared key only after DPAPI master-key and blob authentication using explicitly supplied per-run recovery material.",
            false,
            "windows-wifi-recovery",
            "martyrdom-windows-wifi-recovery",
        ),
        "org.martyrdom.windows.wireguard-recovery" => (
            "Recovers an offline Windows WireGuard VPN tunnel configuration only after DPAPI master-key and blob authentication using explicitly supplied per-run recovery material or a matched SYSTEM/SECURITY hive pair.",
            false,
            "windows-wireguard-recovery",
            "martyrdom-windows-wireguard-recovery",
        ),
        "org.martyrdom.windows.credential-recovery" => (
            "Recovers bounded offline Windows Credential Manager and supported Web Password Vault values after exact same-principal DPAPI master-key authentication and strict same-directory Vault record grouping.",
            false,
            "windows-credential-recovery",
            "martyrdom-windows-credential-recovery",
        ),
        "org.martyrdom.windows.powershell-credential-recovery" => (
            "Recovers bounded offline Windows PowerShell Export-Clixml PSCredential and SecureString values after exact same-user DPAPI master-key authentication.",
            false,
            "windows-powershell-credential-recovery",
            "martyrdom-windows-powershell-credential-recovery",
        ),
        "org.martyrdom.android.adb-backup-recovery" => (
            "Unlocks and expands bounded legacy Android ADB backup files into restricted derived TAR evidence without exposing the supplied password.",
            false,
            "android-adb-backup-recovery",
            "martyrdom-android-adb-backup-recovery",
        ),
        "org.martyrdom.ios.backup-recovery" => (
            "Authenticates and recovers a bounded password-encrypted Manifest.db-era iTunes/Finder backup into restricted logical TAR evidence for downstream iLEAPP analysis.",
            false,
            "ios-backup-recovery",
            "martyrdom-ios-backup-recovery",
        ),
        "org.martyrdom.windows.efs-recovery" => (
            "Recovers Windows 7+ EFS content from an exact disk-image NTFS $DATA/$EFS attribute pair using an ephemeral PKCS#8 RSA key (unencrypted or password-protected PEM) or an authenticated EFS.pfx archive. Directory sources are intentionally unsupported because they do not preserve the required raw NTFS attributes.",
            false,
            "windows-efs-recovery",
            "martyrdom-windows-efs-recovery",
        ),
        "org.martyrdom.chat.slack" => (
            "Identifies Slack installations from package and launcher metadata and parses offline Slack exports without connecting to a workspace.",
            false,
            "slack-artifacts",
            "martyrdom-slack-artifacts",
        ),
        "org.martyrdom.chat.signal" => (
            "Parses readable Signal databases and app activity logs and database metadata for Zoom, Messenger, Signal, Slack, Discord and Electron. Protected stores are inventoried without decryption.",
            false,
            "signal-artifacts",
            "martyrdom-signal-artifacts",
        ),
        "org.martyrdom.chat.telegram" => (
            "Parses Telegram Desktop JSON exports and inventories supported local-store envelopes without recovering authentication material or decrypting tdata.",
            false,
            "telegram-artifacts",
            "martyrdom-telegram-artifacts",
        ),
        "org.martyrdom.chat.telegram-logs" => (
            "Extracts limited Telegram Desktop main-log lifecycle metadata with local-time timestamps only; logs do not establish messages, successful login, or UTC time. Native Windows build/runtime validation is pending.",
            false,
            "telegram-logs",
            "martyrdom-telegram-logs",
        ),
        "org.martyrdom.chat.mirc-logs" => (
            "Extracts only a bounded mIRC historical Session Start marker with local-time source notation from offline Windows user logs. No messages, UTC instant, completed session or message delivery is established. Native Windows build/runtime validation is pending.",
            false,
            "mirc-logs",
            "martyrdom-mirc-logs",
        ),
        "org.martyrdom.chat.cline-task-history" => (
            "Inventories bounded offline Windows Cline task-history message structure only; structural records do not prove message content, task completion, network delivery, or UTC time. Native Windows build/runtime validation is pending.",
            false,
            "cline-task-history",
            "martyrdom-cline-task-history",
        ),
        "org.martyrdom.chat.skype-classic" => (
            "Extracts bounded private legacy Skype main.db message records from an offline Windows profile. Main-database snapshot only: no WAL completeness or modern Skype support. Optional message text may contain sensitive data despite heuristic filtering; no account credential columns or network access. Native Windows build/runtime validation is pending.",
            false,
            "skype-classic",
            "martyrdom-skype-classic",
        ),
        "org.martyrdom.chat.telegram-tdata-recovery" => (
            "Decrypts and parses Telegram Desktop tdata key_datas and validated same-tdata companion files using the default empty passcode or an optional ephemeral passcode; MTProto session auth keys remain withheld unless explicitly opted in.",
            false,
            "telegram-tdata-recovery",
            "martyrdom-telegram-tdata-recovery",
        ),
        "org.martyrdom.chat.discord" => (
            "Parses supported offline Discord data-package messages and channel metadata; references are not downloaded and account tokens are never extracted.",
            false,
            "discord-artifacts",
            "martyrdom-discord-artifacts",
        ),
        "org.martyrdom.chat.teams" => (
            "Parses supported structured Teams message exports without accessing Microsoft accounts, executing HTML, or recovering session material.",
            false,
            "teams-artifacts",
            "martyrdom-teams-artifacts",
        ),
        "org.martyrdom.chat.teams-desktop-config" => (
            "Inventories allowlisted classic Teams desktop preferences from an offline Windows profile. Settings on disk do not prove execution, sign-in, or chat activity; Windows worker execution awaits native build/runtime validation.",
            false,
            "teams-desktop-config",
            "martyrdom-teams-desktop-config",
        ),
        "org.martyrdom.app.zoom-qos" => (
            "Experimental, opt-in: extracts allowlisted Zoom autosaved QoS measurements from offline Windows tpstat JSONL. Only synthetic tests exist; a complete app-authored fixture and native Windows validation are pending. Raw source time has no verified units or timezone and must not be converted to UTC; QoS samples do not establish meeting attendance, identity, or complete history.",
            false,
            "zoom-qos",
            "martyrdom-zoom-qos",
        ),
        "org.martyrdom.chat.opencode-log" => (
            "Experimental, opt-in: extracts bounded structural OpenCode application-log timestamp, severity and line/offset provenance from an offline Windows user profile. No prompts, tool output, run identifiers or raw messages are emitted; log records do not establish conversations, completed actions or complete history. Original Windows source path and native Windows runtime validation remain unverified.",
            false,
            "opencode-log",
            "martyrdom-opencode-log",
        ),
        "org.martyrdom.chat.electron-secrets" => (
            "Recovers bounded offline cookies, saved logins, Discord tokens, and Signal database keys from explicitly grouped Chromium-compatible Electron chat stores. Recovery is opt-in and never contacts a live OS credential service.",
            false,
            "electron-chat-secrets",
            "martyrdom-electron-chat-secrets",
        ),
        "org.martyrdom.transfer.filezilla-client" => (
            "Inventories only allowlisted FileZilla client server configuration from exact offline Windows user XML paths. Saved settings do not prove a connection; credentials and raw XML are excluded. Native Windows build/runtime validation is pending.",
            false,
            "filezilla-client",
            "martyrdom-filezilla-client",
        ),
        "org.martyrdom.cloud.google-drive-sync-log" => (
            "Extracts bounded structural legacy Google Drive sync-log events from an offline Windows user profile. Does not read raw message text, prove a sync completed or support modern DriveFS. Native Windows build/runtime validation is pending.",
            false,
            "google-drive-sync-log",
            "martyrdom-google-drive-sync-log",
        ),
        "org.martyrdom.cloud.megasync-logs" => (
            "Extracts bounded offline Windows MEGAsync log levels and partial UTC month/day/time markers only. No year or absolute timestamp is inferred; message text is excluded and log markers do not prove sync success. Native Windows build/runtime validation is pending.",
            false,
            "megasync-logs",
            "martyrdom-megasync-logs",
        ),
        "org.martyrdom.cloud.dropbox-profile" => (
            "Reads bounded Dropbox profile sync-root references and historical main-database sync events; does not follow paths, assess WAL completeness, decrypt databases, recover credentials or contact Dropbox.",
            false,
            "dropbox-profile",
            "martyrdom-dropbox-profile",
        ),
        "org.martyrdom.cloud.onedrive-odl" => (
            "Extracts only OneDrive ODL structural timestamp and code-location events from offline Windows logs; these do not establish sync completion. Native Windows build/runtime validation is pending.",
            false,
            "onedrive-odl",
            "martyrdom-onedrive-odl",
        ),
        "org.martyrdom.cloud.syncthing-config" => (
            "Reads only offline Windows Syncthing config.xml folder configuration; configured folders do not prove sync activity or completion. Native Windows build/runtime validation is pending.",
            false,
            "syncthing-config",
            "martyrdom-syncthing-config",
        ),
        "org.martyrdom.cloud.rclone-config" => (
            "Experimental, opt-in: inventories allowlisted rclone saved backend types from only the direct offline Windows user Roaming rclone.conf. No remote names, credential values, private paths or raw config are emitted. A saved configuration does not establish a working remote, transfer, sync completion or exfiltration. Consented Windows fixture and native Windows runtime validation are pending.",
            false,
            "rclone-config",
            "martyrdom-rclone-config",
        ),
        "org.martyrdom.password.keepassxc-state" => (
            "Reads bounded KeePassXC default per-user settings and last-active-vault paths without opening vaults, key files or credentials. Windows native execution remains unverified.",
            false,
            "keepassxc-state",
            "martyrdom-keepassxc-state",
        ),
        "org.martyrdom.password.keepass2-config" => (
            "Reads bounded offline Windows KeePass 2 user MRU local vault references only; a listed reference does not prove a vault was opened, and no vault contents or credentials are read. Native Windows build/runtime validation is pending.",
            false,
            "keepass2-config",
            "martyrdom-keepass2-config",
        ),
        "org.martyrdom.chat.zoom-native-db" => (
            "Inspects exact same-user Windows Zoom native legacy encrypted databases and, with explicit profile and key-recovery opt-in, verifies and exports a restricted plaintext SQLite derivative. Other Zoom formats are unsupported.",
            false,
            "zoom-native-db",
            "martyrdom-zoom-native-db",
        ),
        "org.martyrdom.cloud.dropbox-dbx-recovery" => (
            "Inspects encrypted Windows Dropbox SQLite (.dbx) databases and, with explicit raw key or offline User DPAPI recovery material, verifies and exports a restricted plaintext SQLite derivative.",
            false,
            "dropbox-dbx-recovery",
            "martyrdom-dropbox-dbx-recovery",
        ),
        "org.martyrdom.password.vault-inventory" => (
            "Identifies supported KeePass and Password Safe headers and explicitly labeled password-store candidates without extracting credentials or attempting decryption.",
            false,
            "password-vault-inventory",
            "martyrdom-password-vault-inventory",
        ),
        "org.martyrdom.password.keepass-recovery" => (
            "Authenticates and recovers bounded KeePass KDBX entries using explicitly supplied per-run password/key material; recovered values remain restricted case evidence.",
            false,
            "keepass-recovery",
            "martyrdom-keepass-recovery",
        ),
        "org.martyrdom.password.pwsafe-recovery" => (
            "Authenticates and recovers bounded Password Safe V3 (.psafe3) vault entries using an optional ephemeral passphrase; recovered values remain restricted case evidence.",
            false,
            "pwsafe-recovery",
            "martyrdom-pwsafe-recovery",
        ),
        "org.martyrdom.password.bitwarden-recovery" => (
            "Authenticates and recovers bounded Bitwarden Desktop local vaults and encrypted JSON exports using an optional ephemeral password and email override; recovered values remain restricted case evidence.",
            false,
            "bitwarden-recovery",
            "martyrdom-bitwarden-recovery",
        ),
        "org.martyrdom.password.onepassword-recovery" => (
            "Authenticates and recovers bounded 1Password OPVault stores and parses .1pux exports using an optional ephemeral master password; recovered values remain restricted case evidence.",
            false,
            "onepassword-recovery",
            "martyrdom-onepassword-recovery",
        ),
        "org.martyrdom.crypto.wallet-vault-recovery" => (
            "Extracts browser cryptocurrency wallet metadata from MetaMask, Phantom, Rabby, and Coinbase Wallet stores and authenticates offline vault decryption using an optional ephemeral password.",
            false,
            "wallet-vault-recovery",
            "martyrdom-wallet-vault-recovery",
        ),
        "org.martyrdom.windows.rdp-bitmap-cache" => (
            "Decodes Windows RDP persistent bitmap cache files (bcache*.bmc and RDP8 Cache*.bin) into tile metadata and materialized PNG derived images.",
            false,
            "windows-rdp-bitmap-cache",
            "martyrdom-windows-rdp-bitmap-cache",
        ),
        "org.martyrdom.windows.bits" => (
            "Parses Windows Background Intelligent Transfer Service (BITS) ESE (qmgr.db) and legacy (qmgr0.dat/qmgr1.dat) transfer jobs and notification commands.",
            false,
            "windows-bits",
            "martyrdom-windows-bits",
        ),
        "org.martyrdom.windows.wmi-repository" => (
            "Parses Windows WMI CIM repository files (OBJECTS.DATA with optional MAPPING*.MAP companions) for permanent event subscription persistence artifacts.",
            false,
            "windows-wmi-repository",
            "martyrdom-windows-wmi-repository",
        ),
        "org.martyrdom.chat.teams-v2" => (
            "Parses Microsoft Teams v2 (MSIX WebView2) IndexedDB LevelDB caches into normalized chat messages, conversations, contacts, calls, and attachment metadata.",
            false,
            "teams-v2-artifacts",
            "martyrdom-teams-v2-artifacts",
        ),
        "org.martyrdom.chat.zoom-decrypted" => (
            "Parses decrypted plaintext Zoom SQLite databases into normalized chat messages, conversations, contacts, meeting history, and redacted client settings.",
            false,
            "zoom-decrypted-parser",
            "martyrdom-zoom-decrypted-parser",
        ),
        "org.martyrdom.windows.powershell-history" => (
            "Parses Windows PowerShell PSReadLine command history and PowerShell session transcripts with triage indicators.",
            false,
            "windows-powershell-history",
            "martyrdom-windows-powershell-history",
        ),
        "org.martyrdom.office.onenote" => (
            "Parses Microsoft OneNote binary revision store files (.one, .onebin) and offline cache blobs for active and historical note text and embedded files.",
            false,
            "onenote-artifacts",
            "martyrdom-onenote-artifacts",
        ),
        "org.martyrdom.windows.defender-quarantine" => (
            "Decrypts Windows Defender quarantine Entries and ResourceData files for metadata and hashes, with opt-in restricted sample extraction.",
            false,
            "windows-defender-quarantine",
            "martyrdom-windows-defender-quarantine",
        ),
        "org.martyrdom.windows.pca-wer" => (
            "Parses Windows 11 Program Compatibility Assistant execution logs and Windows Error Reporting crash reports.",
            false,
            "windows-pca-wer",
            "martyrdom-windows-pca-wer",
        ),
        "org.martyrdom.windows.cryptnet-cache" => (
            "Parses Windows CryptnetUrlCache metadata records and correlates optional cached payload companions.",
            false,
            "windows-cryptnet-cache",
            "martyrdom-windows-cryptnet-cache",
        ),
        "org.martyrdom.mail.outlook-autocomplete" => (
            "Parses Microsoft Outlook autocomplete caches (Stream_Autocomplete and NK2) for recipient history and weights.",
            false,
            "outlook-autocomplete",
            "martyrdom-outlook-autocomplete",
        ),
        "org.martyrdom.remote.rmm-vnc" => (
            "Recovers ScreenConnect, Splashtop, and MeshAgent session and log evidence and RealVNC, TightVNC, and UltraVNC configurations and credentials.",
            false,
            "rmm-vnc-artifacts",
            "martyrdom-rmm-vnc-artifacts",
        ),
        "org.martyrdom.db.client-credentials" => (
            "Recovers saved database connections and credentials from DBeaver, Navicat, HeidiSQL, and pgAdmin 4 stores using an optional ephemeral pgAdmin master password.",
            false,
            "db-client-credentials",
            "martyrdom-db-client-credentials",
        ),
        "org.martyrdom.crypto.ssh-pgp-keys" => (
            "Inventories OpenSSH, PuTTY PPK, and PEM private keys and OpenPGP secret keyrings with optional ephemeral passphrase verification without emitting raw private key material.",
            false,
            "ssh-pgp-key-audit",
            "martyrdom-ssh-pgp-key-audit",
        ),
        "org.martyrdom.crypto.volume-headers" => (
            "Inspects LUKS1, LUKS2, VeraCrypt, and TrueCrypt volume encryption headers via bounded prefix reads with optional ephemeral passphrase verification without mounting or persisting key material.",
            false,
            "volume-encryption-headers",
            "martyrdom-volume-encryption-headers",
        ),
        "org.martyrdom.apple.notes-recovery" => (
            "Parses Apple Notes NoteStore.sqlite databases and authenticates locked-note decryption using an optional ephemeral password.",
            false,
            "apple-notes-recovery",
            "martyrdom-apple-notes-recovery",
        ),
        "org.martyrdom.ai.ide-artifacts" => (
            "Parses Cursor and Windsurf state.vscdb AI chat history, Claude Desktop and IDE MCP server configs, and Claude MCP logs with opt-in secret environment value capture.",
            false,
            "ai-ide-artifacts",
            "martyrdom-ai-ide-artifacts",
        ),
        "org.martyrdom.dev.jetbrains" => (
            "Parses JetBrains IDE recentProjects.xml and recentSolutions.xml histories, dataSources.xml database connections, and LocalHistory change sets.",
            false,
            "jetbrains-artifacts",
            "martyrdom-jetbrains-artifacts",
        ),
        "org.martyrdom.dev.api-clients" => (
            "Extracts saved API requests, environments, and classified credentials from Postman backups and IndexedDB caches, Insomnia NeDB stores, and Bruno collections.",
            false,
            "api-client-artifacts",
            "martyrdom-api-client-artifacts",
        ),
        "org.martyrdom.office.notes-apps" => (
            "Parses Notion Desktop, Obsidian vault configs, Joplin SQLite databases, and Evernote Legacy EXB databases into note entries and workspace configurations.",
            false,
            "notes-apps-artifacts",
            "martyrdom-notes-apps-artifacts",
        ),
        "org.martyrdom.network.vpn-clients" => (
            "Parses Tailscale, OpenVPN, Mullvad VPN, and ProtonVPN configurations, state files, and connection logs without emitting raw private keys or auth tokens.",
            false,
            "vpn-client-artifacts",
            "martyrdom-vpn-client-artifacts",
        ),
        "org.martyrdom.macos.unified-logs" => (
            "Parses macOS Unified Log (.tracev3) binary archives with optional timesync and uuidtext companions into structured log events.",
            false,
            "macos-unified-logs",
            "martyrdom-macos-unified-logs",
        ),
        "org.martyrdom.macos.spotlight" => (
            "Parses macOS Spotlight store.db index databases to reconstruct file paths, timestamps, quarantine WhereFroms, and orphaned or deleted entries.",
            false,
            "macos-spotlight",
            "martyrdom-macos-spotlight",
        ),
        "org.martyrdom.linux.auditd" => (
            "Parses and correlates multi-line Linux auditd logs including EXECVE command lines, decoded sockaddr endpoints, and SELinux AVC denials.",
            false,
            "linux-auditd",
            "martyrdom-linux-auditd",
        ),
        "org.martyrdom.linux.shell-history" => (
            "Parses Bash, Zsh, Fish, Python, SQL, less, and Vim histories alongside SSH known_hosts, authorized_keys, and client config files.",
            false,
            "linux-shell-ssh-history",
            "martyrdom-linux-shell-ssh-history",
        ),
        "org.martyrdom.server.web-container-logs" => (
            "Parses Apache, Nginx, Caddy, HAProxy, and Squid access logs alongside Docker configs, containerd meta.db, and Docker or Kubernetes container logs.",
            false,
            "web-server-container-logs",
            "martyrdom-web-server-container-logs",
        ),
        "org.martyrdom.chat.live-caches" => (
            "Parses Slack, Discord, and Element desktop LevelDB caches, state configs, and Discord Chromium HTTP caches into chat messages, accounts, and channels without emitting raw auth tokens.",
            false,
            "live-chat-caches",
            "martyrdom-live-chat-caches",
        ),
        "org.martyrdom.network.captures" => (
            "Parses PCAP, PCAPNG, HAR, and Fiddler SAZ network captures into DNS queries, TLS handshakes with JA3 fingerprints, HTTP sessions, and SMB2 or Kerberos protocol events without emitting raw auth headers.",
            false,
            "network-capture-artifacts",
            "martyrdom-network-capture-artifacts",
        ),
        "org.martyrdom.geolocation.history" => (
            "Parses Google Location History, Garmin FIT, TCX, GPX tracks, and Apple Health exports into normalized geolocation points and fitness activity records.",
            false,
            "location-fitness-artifacts",
            "martyrdom-location-fitness-artifacts",
        ),
        "org.martyrdom.app.gaming" => (
            "Parses Steam VDF configs and logs, Epic Games Launcher manifests and logs, Minecraft launcher profiles and logs, and Roblox storage and logs into gaming accounts and activity events.",
            false,
            "gaming-artifacts",
            "martyrdom-gaming-artifacts",
        ),
        "org.martyrdom.auth.backup-recovery" => (
            "Recovers TOTP and HOTP authenticator entries from Aegis, 2FAS, andOTP, Ente Auth, and Google Authenticator backups using an optional ephemeral backup password.",
            false,
            "authenticator-backup-recovery",
            "martyrdom-authenticator-backup-recovery",
        ),
        "org.martyrdom.password.managers-tier2-recovery" => (
            "Recovers vault entries and metadata from KeePass 1.x (.kdb), LastPass local vaults, Dashlane containers, and Enpass vaults using optional ephemeral credentials.",
            false,
            "password-managers-tier2-recovery",
            "martyrdom-password-managers-tier2-recovery",
        ),
        "org.martyrdom.crypto.desktop-wallets" => (
            "Inspects and optionally decrypts Ethereum Keystore V3, Electrum, Exodus SECO, and Bitcoin Core desktop wallets using an optional ephemeral wallet password.",
            false,
            "desktop-crypto-wallet-recovery",
            "martyrdom-desktop-crypto-wallet-recovery",
        ),
        "org.martyrdom.cloud.vault-recovery" => (
            "Inspects and optionally decrypts Cryptomator Format 6/7/8 and EncFS v6 encrypted cloud vaults offline, emitting decrypted files for downstream analysis.",
            false,
            "cloud-vault-recovery",
            "martyrdom-cloud-vault-recovery",
        ),
        "org.martyrdom.archive.backup-container-recovery" => (
            "Inspects and optionally decrypts RAR5, Age, AESCrypt v2, Restic, and BorgBackup encrypted backup containers offline, emitting decrypted copies and archive members.",
            false,
            "backup-container-recovery",
            "martyrdom-backup-container-recovery",
        ),
        "org.martyrdom.apple.dmg-recovery" => (
            "Inspects macOS encrypted DMG (encrcdsa v2 and cdsaencr v1) headers offline with optional ephemeral passphrase verification and opt-in decrypted copy export.",
            false,
            "apple-dmg-recovery",
            "martyrdom-apple-dmg-recovery",
        ),
        "org.martyrdom.mail.credentials-recovery" => (
            "Recovers saved credentials and account inventories from Thunderbird/SeaMonkey NSS stores, Outlook NTUSER.DAT hives, and eM Client databases using optional ephemeral primary password or User DPAPI recovery material.",
            false,
            "mail-client-credentials-recovery",
            "martyrdom-mail-client-credentials-recovery",
        ),
        "org.martyrdom.notes.encrypted-recovery" => (
            "Decrypts Standard Notes 003/004 backups and Joplin E2EE databases, verifies Session Desktop SQLCipher keys, and parses Outlook PST/OST mail stores offline.",
            false,
            "encrypted-notes-chat-recovery",
            "martyrdom-encrypted-notes-chat-recovery",
        ),
        "org.martyrdom.remote.terminal-sftp-recovery" => (
            "Recovers saved credentials from SecureCRT, Xshell, Xftp, Royal TS, CoreFTP, FlashFXP, SmartFTP, and Subversion configs offline using optional ephemeral passphrases, user context, or User DPAPI material.",
            false,
            "terminal-sftp-credentials-recovery",
            "martyrdom-terminal-sftp-credentials-recovery",
        ),
        "org.martyrdom.remote.enterprise-vpn-rmm" => (
            "Recovers TeamViewer and FortiClient credentials, AnyDesk and Cisco AnyConnect configs, GlobalProtect logs, and Cyberduck bookmarks offline.",
            false,
            "enterprise-vpn-rmm-recovery",
            "martyrdom-enterprise-vpn-rmm-recovery",
        ),
        "org.martyrdom.dev.devops-secrets-recovery" => (
            "Recovers Jenkins credentials.xml secrets, Ansible Vault encrypted files, SSMS SqlStudio.bin connections, and Terraform state secrets offline using optional ephemeral Ansible Vault or User DPAPI material.",
            false,
            "devops-secrets-recovery",
            "martyrdom-devops-secrets-recovery",
        ),
        "org.martyrdom.windows.notepad-tabstate" => (
            "Parses Windows 11 Notepad TabState binary files to recover unsaved text buffers, original paths, encodings, and edit chunks.",
            false,
            "windows-notepad-tabstate",
            "martyrdom-windows-notepad-tabstate",
        ),
        "org.martyrdom.windows.screensketch" => (
            "Inspects Windows Snipping Tool and ScreenSketch captures and Pictures/Screenshots headers, dimensions, SHA-256 hashes, and session JSON metadata.",
            false,
            "windows-screensketch",
            "martyrdom-windows-screensketch",
        ),
        "org.martyrdom.windows.fast-triage" => (
            "Parses saved Windows RDP profiles, Voidtools Everything search and run history, .url Internet Shortcuts with NTLM-trap detection, and Startup folder scripts.",
            false,
            "windows-fast-triage",
            "martyrdom-windows-fast-triage",
        ),
        "org.martyrdom.editor.sessions" => (
            "Recovers Notepad++ and Sublime Text open tabs, unsaved scratch backups, recent file histories, and find/replace search histories.",
            false,
            "editor-sessions",
            "martyrdom-editor-sessions",
        ),
        "org.martyrdom.media.player-history" => (
            "Parses VLC recent MRLs and media library playlists, mpv watch_later state files, and Windows Photos MediaDb.v1.sqlite entries.",
            false,
            "media-player-history",
            "martyrdom-media-player-history",
        ),
        "org.martyrdom.vm.configs" => (
            "Parses VMware .vmx, VirtualBox .vbox and VirtualBox.xml, libvirt/QEMU XML, and Hyper-V XML hypervisor configuration files.",
            false,
            "hypervisor-configs",
            "martyrdom-hypervisor-configs",
        ),
        "org.martyrdom.network.hosts-tunnels" => (
            "Parses hosts, lmhosts, resolv.conf, Windows Firewall logs, and reverse-tunnel or proxy configs (ngrok, cloudflared, frpc, proxychains, torrc, ZeroTier).",
            false,
            "network-hosts-tunnels",
            "martyrdom-network-hosts-tunnels",
        ),
        "org.martyrdom.macos.recent-items" => (
            "Parses macOS Spotlight Shortcuts, Shared File Lists (.sfl2/.sfl3), Finder and Dock plists, and Homebrew installation logs.",
            false,
            "macos-recent-items",
            "martyrdom-macos-recent-items",
        ),
        "org.martyrdom.server.configs" => (
            "Parses SSHd, IIS applicationHost.config, Nginx, Apache, sudoers, and TCP wrappers (hosts.allow/hosts.deny) configuration and privilege policies.",
            false,
            "server-service-configs",
            "martyrdom-server-service-configs",
        ),
        "org.martyrdom.file.binary-filename-triage" => (
            "Inspects bounded 64 KiB PE, ELF, and Mach-O binary headers alongside double-extension, Unicode BiDi spoofing, and system-binary masquerading checks.",
            false,
            "binary-filename-triage",
            "martyrdom-binary-filename-triage",
        ),
        _ => ("", false, "", ""),
    };
    let trusted_identity = package_name == expected_package && program == expected_program;
    let enabled = enabled && trusted_identity;
    let description = if description.is_empty() || !trusted_identity {
        format!(
            "{} forensic technique. Explicit selection is required.",
            manifest.name
        )
    } else {
        description.into()
    };
    (description, catalog_category(&manifest.id).into(), enabled)
}

fn catalog_category(id: &str) -> &'static str {
    match id {
        id if id.starts_with("org.martyrdom.browser.") => "Browser",
        "org.martyrdom.cloud.sync" => "Cloud Sync",
        id if id.starts_with("org.martyrdom.windows.") => "Windows",
        id if id.starts_with("org.martyrdom.linux.") => "Linux",
        id if id.starts_with("org.martyrdom.macos.")
            || id == "org.martyrdom.apple.dmg-recovery" =>
        {
            "macOS"
        }
        "org.martyrdom.remote.activity"
        | "org.martyrdom.remote.winscp-recovery"
        | "org.martyrdom.remote.mremoteng-recovery"
        | "org.martyrdom.remote.rdcman-recovery"
        | "org.martyrdom.remote.filezilla-recovery"
        | "org.martyrdom.remote.rmm-vnc"
        | "org.martyrdom.cloud.google-drive"
        | "org.martyrdom.cloud.onedrive"
        | "org.martyrdom.cloud.onedrive-odl-recovery"
        | "org.martyrdom.ai.history"
        | "org.martyrdom.ai.ide-artifacts"
        | "org.martyrdom.dev.jetbrains"
        | "org.martyrdom.app.gaming" => "Recent Activity",
        "org.martyrdom.image.perceptual"
        | "org.martyrdom.audio.transcription"
        | "org.martyrdom.media.player-history" => "Media",
        "org.martyrdom.office.autorecovery"
        | "org.martyrdom.office.onenote"
        | "org.martyrdom.office.notes-apps"
        | "org.martyrdom.notes.encrypted-recovery"
        | "org.martyrdom.pdf.revisions" => "File Analysis",
        "org.martyrdom.docker.artifacts" | "org.martyrdom.bluetooth.history"
        | "org.martyrdom.git.history" | "org.martyrdom.cloud.dropbox"
        | "org.martyrdom.cloud.dropbox-dbx-recovery"
        | "org.martyrdom.cloud.rclone-recovery"
        | "org.martyrdom.torrent.artifacts" => "Recent Activity",
        "org.martyrdom.editor.history" | "org.martyrdom.editor.sessions" => "Recent Activity",
        "org.martyrdom.chat.whatsapp"
        | "org.martyrdom.chat.whatsapp-crypt-recovery" => "Communications",
        "org.martyrdom.mail.clients" => "Email",
        "org.martyrdom.chat.slack"
        | "org.martyrdom.chat.signal"
        | "org.martyrdom.chat.telegram"
        | "org.martyrdom.chat.telegram-logs"
        | "org.martyrdom.chat.mirc-logs"
        | "org.martyrdom.chat.cline-task-history"
        | "org.martyrdom.chat.skype-classic"
        | "org.martyrdom.chat.telegram-tdata-recovery"
        | "org.martyrdom.chat.discord"
        | "org.martyrdom.chat.teams"
        | "org.martyrdom.chat.teams-v2"
        | "org.martyrdom.chat.electron-secrets"
        | "org.martyrdom.chat.teams-desktop-config"
        | "org.martyrdom.app.zoom-qos"
        | "org.martyrdom.chat.opencode-log"
        | "org.martyrdom.chat.zoom-native-db"
        | "org.martyrdom.chat.zoom-decrypted"
        | "org.martyrdom.chat.live-caches"
        | "org.martyrdom.mail.outlook-autocomplete" => "Communications",
        "org.martyrdom.transfer.filezilla-client" => "File Transfer",
        "org.martyrdom.cloud.google-drive-sync-log"
        | "org.martyrdom.cloud.megasync-logs"
        | "org.martyrdom.cloud.dropbox-profile"
        | "org.martyrdom.cloud.onedrive-odl"
        | "org.martyrdom.cloud.syncthing-config"
        | "org.martyrdom.cloud.rclone-config" => "Cloud Storage",
        "org.martyrdom.password.vault-inventory"
        | "org.martyrdom.password.keepassxc-state"
        | "org.martyrdom.password.keepass2-config"
        | "org.martyrdom.password.keepass-recovery"
        | "org.martyrdom.password.pwsafe-recovery"
        | "org.martyrdom.password.bitwarden-recovery"
        | "org.martyrdom.password.onepassword-recovery"
        | "org.martyrdom.password.managers-tier2-recovery"
        | "org.martyrdom.auth.backup-recovery"
        | "org.martyrdom.crypto.wallet-vault-recovery"
        | "org.martyrdom.crypto.desktop-wallets"
        | "org.martyrdom.cloud.vault-recovery"
        | "org.martyrdom.cloud.cli-credentials"
        | "org.martyrdom.db.client-credentials"
        | "org.martyrdom.dev.api-clients"
        | "org.martyrdom.dev.devops-secrets-recovery"
        | "org.martyrdom.mail.credentials-recovery"
        | "org.martyrdom.remote.terminal-sftp-recovery"
        | "org.martyrdom.crypto.ssh-pgp-keys"
        | "org.martyrdom.crypto.volume-headers"
        | "org.martyrdom.crypto.aes-recovery" => "Security",
        "org.martyrdom.network.vpn-clients"
        | "org.martyrdom.network.hosts-tunnels"
        | "org.martyrdom.remote.enterprise-vpn-rmm"
        | "org.martyrdom.network.captures"
        | "org.martyrdom.server.web-container-logs"
        | "org.martyrdom.server.configs" => "Network",
        id if id.starts_with("org.martyrdom.android.") => "Mobile",
        "org.martyrdom.ios.ileapp"
        | "org.martyrdom.ios.backup-recovery"
        | "org.martyrdom.apple.notes-recovery" => "Mobile",
        "org.martyrdom.dji.drone"
        | "org.martyrdom.gpx.analyzer"
        | "org.martyrdom.geolocation.history" => "Geolocation",
        "org.martyrdom.file.type"
        | "org.martyrdom.extension.mismatch"
        | "org.martyrdom.encryption.detection"
        | "org.martyrdom.interesting.files"
        | "org.martyrdom.ntfs.resident-recovery"
        | "org.martyrdom.file.binary-filename-triage" => "File Analysis",
        "org.martyrdom.hash.lookup" => "Hash Analysis",
        "org.martyrdom.email.parser" | "org.martyrdom.email.headers" => "Email",
        "org.martyrdom.embedded.extraction" => "Embedded Files",
        "org.martyrdom.sqlite.recovery" | "org.martyrdom.leveldb.recovery" => "Carving",
        "org.martyrdom.photorec.carver" => "Carving",
        "org.martyrdom.picture.analyzer" | "org.martyrdom.object.detection" => "Media",
        "org.martyrdom.keyword.search" => "Search",
        "org.martyrdom.recent-activity" => "Recent Activity",
        "org.martyrdom.vm.extractor" | "org.martyrdom.vm.configs" => "Virtual Machines",
        "org.martyrdom.plaso" => "Timeline",
        "org.martyrdom.volatility"
        | "org.martyrdom.memory-overview"
        | "org.martyrdom.memory-map"
        | "org.martyrdom.memory-psscan"
        | "org.martyrdom.memory-modules"
        | "org.martyrdom.memory-media"
        | "org.martyrdom.memory-netstrings"
        | "org.martyrdom.memprocfs"
        | "org.martyrdom.memory-filesystem" => "Memory",
        "org.martyrdom.yara.analyzer" | "org.martyrdom.malware.scanner" => "Malware",
        "org.martyrdom.data-source.integrity" => "Data Integrity",
        "org.martyrdom.archive.protection"
        | "org.martyrdom.archive.password-recovery"
        | "org.martyrdom.archive.sevenzip-recovery"
        | "org.martyrdom.archive.backup-container-recovery"
        | "org.martyrdom.document.password-recovery"
        | "org.martyrdom.document.pdf-password-recovery"
        | "org.martyrdom.steganography" => "File Analysis",
        _ => "Other",
    }
}

fn technique_platform(id: &str) -> &'static str {
    match id {
        id if id.starts_with("org.martyrdom.windows.") => "windows",
        "org.martyrdom.ntfs.resident-recovery"
        | "org.martyrdom.chat.teams-desktop-config"
        | "org.martyrdom.app.zoom-qos"
        | "org.martyrdom.chat.opencode-log"
        | "org.martyrdom.cloud.onedrive-odl"
        | "org.martyrdom.cloud.syncthing-config"
        | "org.martyrdom.cloud.rclone-config"
        | "org.martyrdom.password.keepass2-config"
        | "org.martyrdom.chat.telegram-logs"
        | "org.martyrdom.chat.skype-classic"
        | "org.martyrdom.chat.mirc-logs"
        | "org.martyrdom.chat.cline-task-history"
        | "org.martyrdom.transfer.filezilla-client"
        | "org.martyrdom.cloud.google-drive-sync-log"
        | "org.martyrdom.cloud.megasync-logs"
        | "org.martyrdom.chat.teams-v2"
        | "org.martyrdom.remote.winscp-recovery"
        | "org.martyrdom.remote.mremoteng-recovery"
        | "org.martyrdom.remote.rdcman-recovery"
        | "org.martyrdom.remote.rmm-vnc"
        | "org.martyrdom.mail.outlook-autocomplete" => "windows",
        id if id.starts_with("org.martyrdom.linux.")
            && id != "org.martyrdom.linux.shell-history" =>
        {
            "linux"
        }
        id if id.starts_with("org.martyrdom.macos.")
            || id == "org.martyrdom.apple.dmg-recovery" =>
        {
            "macos"
        }
        id if id.starts_with("org.martyrdom.android.") => "android",
        "org.martyrdom.ios.ileapp" | "org.martyrdom.ios.backup-recovery" => "ios",
        "org.martyrdom.recent-activity"
        | "org.martyrdom.chat.whatsapp"
        | "org.martyrdom.chat.whatsapp-crypt-recovery"
        | "org.martyrdom.cloud.onedrive"
        | "org.martyrdom.cloud.onedrive-odl-recovery"
        | "org.martyrdom.cloud.google-drive"
        | "org.martyrdom.remote.activity"
        | "org.martyrdom.remote.filezilla-recovery"
        | "org.martyrdom.image.perceptual"
        | "org.martyrdom.docker.artifacts"
        | "org.martyrdom.bluetooth.history"
        | "org.martyrdom.git.history"
        | "org.martyrdom.cloud.dropbox"
        | "org.martyrdom.cloud.dropbox-dbx-recovery"
        | "org.martyrdom.cloud.rclone-recovery"
        | "org.martyrdom.torrent.artifacts"
        | "org.martyrdom.office.autorecovery"
        | "org.martyrdom.office.onenote"
        | "org.martyrdom.editor.history"
        | "org.martyrdom.pdf.revisions"
        | "org.martyrdom.audio.transcription"
        | "org.martyrdom.ai.history"
        | "org.martyrdom.chat.slack"
        | "org.martyrdom.chat.signal"
        | "org.martyrdom.chat.telegram"
        | "org.martyrdom.chat.telegram-tdata-recovery"
        | "org.martyrdom.chat.discord"
        | "org.martyrdom.chat.teams"
        | "org.martyrdom.chat.electron-secrets"
        | "org.martyrdom.chat.zoom-native-db"
        | "org.martyrdom.cloud.dropbox-profile"
        | "org.martyrdom.password.keepassxc-state"
        | "org.martyrdom.chat.zoom-decrypted"
        | "org.martyrdom.password.vault-inventory"
        | "org.martyrdom.password.keepass-recovery"
        | "org.martyrdom.password.pwsafe-recovery"
        | "org.martyrdom.password.bitwarden-recovery"
        | "org.martyrdom.password.onepassword-recovery"
        | "org.martyrdom.password.managers-tier2-recovery"
        | "org.martyrdom.auth.backup-recovery"
        | "org.martyrdom.crypto.wallet-vault-recovery"
        | "org.martyrdom.crypto.desktop-wallets"
        | "org.martyrdom.cloud.vault-recovery"
        | "org.martyrdom.cloud.cli-credentials"
        | "org.martyrdom.archive.password-recovery"
        | "org.martyrdom.archive.sevenzip-recovery"
        | "org.martyrdom.document.password-recovery"
        | "org.martyrdom.document.pdf-password-recovery"
        | "org.martyrdom.db.client-credentials"
        | "org.martyrdom.crypto.ssh-pgp-keys"
        | "org.martyrdom.crypto.volume-headers"
        | "org.martyrdom.apple.notes-recovery"
        | "org.martyrdom.ai.ide-artifacts"
        | "org.martyrdom.dev.jetbrains"
        | "org.martyrdom.dev.api-clients"
        | "org.martyrdom.office.notes-apps"
        | "org.martyrdom.network.vpn-clients"
        | "org.martyrdom.linux.shell-history"
        | "org.martyrdom.server.web-container-logs"
        | "org.martyrdom.chat.live-caches"
        | "org.martyrdom.network.captures"
        | "org.martyrdom.geolocation.history"
        | "org.martyrdom.app.gaming"
        | "org.martyrdom.archive.backup-container-recovery"
        | "org.martyrdom.mail.credentials-recovery"
        | "org.martyrdom.notes.encrypted-recovery"
        | "org.martyrdom.remote.terminal-sftp-recovery"
        | "org.martyrdom.remote.enterprise-vpn-rmm"
        | "org.martyrdom.dev.devops-secrets-recovery"
        | "org.martyrdom.crypto.aes-recovery"
        | "org.martyrdom.editor.sessions"
        | "org.martyrdom.media.player-history"
        | "org.martyrdom.vm.configs"
        | "org.martyrdom.network.hosts-tunnels"
        | "org.martyrdom.server.configs"
        | "org.martyrdom.file.binary-filename-triage" => "cross-platform",
        id if id.starts_with("org.martyrdom.browser.")
            || id == "org.martyrdom.cloud.sync"
            || id == "org.martyrdom.mail.clients"
            || id == "org.martyrdom.email.parser"
            || id == "org.martyrdom.email.headers" =>
        {
            "cross-platform"
        }
        _ => "unknown",
    }
}

fn execution_priority(id: &str) -> u8 {
    match id {
        "org.martyrdom.file.type" => 0,
        "org.martyrdom.chat.electron-secrets"
        | "org.martyrdom.chat.whatsapp-crypt-recovery"
        | "org.martyrdom.chat.zoom-native-db"
        | "org.martyrdom.archive.password-recovery"
        | "org.martyrdom.archive.sevenzip-recovery"
        | "org.martyrdom.archive.backup-container-recovery"
        | "org.martyrdom.cloud.vault-recovery"
        | "org.martyrdom.apple.dmg-recovery"
        | "org.martyrdom.document.password-recovery"
        | "org.martyrdom.document.pdf-password-recovery"
        | "org.martyrdom.android.adb-backup-recovery"
        | "org.martyrdom.ios.backup-recovery"
        | "org.martyrdom.windows.efs-recovery" => 5,
        "org.martyrdom.embedded.extraction"
        | "org.martyrdom.photorec.carver"
        | "org.martyrdom.filesystem.deleted-recovery"
        | "org.martyrdom.ntfs.resident-recovery"
        | "org.martyrdom.windows.rdp-bitmap-cache"
        | "org.martyrdom.windows.defender-quarantine" => 10,
        "org.martyrdom.hash.lookup" => 20,
        "org.martyrdom.extension.mismatch" => 80,
        "org.martyrdom.interesting.files" => 90,
        _ => 50,
    }
}

fn valid_identifier(value: &str) -> bool {
    let mut separators = 0;
    if value.is_empty() || value.len() > 255 {
        return false;
    }
    for (index, segment) in value.split(['.', '_', '-']).enumerate() {
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        {
            return false;
        }
        if index > 0 {
            separators += 1;
        }
    }
    separators > 0
}

fn validate_manifest(manifest: &TechniqueManifest) -> AppResult<()> {
    if manifest.protocol != "martyrdom.plugin/v1" {
        return Err(AppError::Internal(format!(
            "technique '{}' has unsupported protocol '{}'",
            manifest.id, manifest.protocol
        )));
    }
    if !valid_identifier(&manifest.id)
        || manifest.name.is_empty()
        || manifest.name.len() > 160
        || manifest.version.is_empty()
        || manifest.version.len() > 64
        || manifest.license.is_empty()
        || manifest.executable.is_empty()
        || manifest.outputs.is_empty()
        || manifest.selectors.is_empty()
    {
        return Err(AppError::Internal(format!(
            "technique manifest '{}' is missing or has invalid required metadata",
            manifest.id
        )));
    }
    if manifest.network {
        return Err(AppError::Internal(format!(
            "technique '{}' requests network access, which is not permitted",
            manifest.id
        )));
    }
    let program = Path::new(&manifest.executable[0]);
    let mut components = program.components();
    if !matches!(components.next(), Some(Component::Normal(_)))
        || components.next().is_some()
        || manifest.executable[0].chars().any(char::is_control)
    {
        return Err(AppError::Internal(format!(
            "technique '{}' has an unsafe executable path",
            manifest.id
        )));
    }
    if manifest.executable.iter().any(|argument| {
        argument.is_empty() || argument.len() > 4096 || argument.chars().any(char::is_control)
    }) {
        return Err(AppError::Internal(format!(
            "technique '{}' has an invalid executable argument",
            manifest.id
        )));
    }
    if manifest.limits.memory_mb < 16
        || manifest.limits.timeout_seconds == 0
        || manifest.limits.max_output_mb == 0
    {
        return Err(AppError::Internal(format!(
            "technique '{}' has invalid resource limits",
            manifest.id
        )));
    }
    let mut outputs = HashSet::new();
    for output in &manifest.outputs {
        if !valid_identifier(output) || !outputs.insert(output) {
            return Err(AppError::Internal(format!(
                "technique '{}' has an invalid or duplicate output type",
                manifest.id
            )));
        }
    }
    for selector in &manifest.selectors {
        selector.validate(&manifest.id)?;
    }
    Ok(())
}

pub struct TechniqueContext {
    pub case_id: String,
    pub data_source_id: String,
    pub staged_root: String,
    pub config: Value,
}

/// In-process techniques implement this trait. Untrusted/out-of-process plugins use
/// the equivalent versioned JSONL protocol and are normalized into the same outputs.
pub trait Technique: Send + Sync {
    fn manifest(&self) -> &TechniqueManifest;
    fn accepts(&self, file: &FileRecord) -> bool;
    fn analyze(
        &self,
        context: &TechniqueContext,
        file: &FileRecord,
    ) -> AppResult<Vec<ArtifactRecord>>;
}

#[derive(Default)]
pub struct TechniqueRegistry {
    techniques: Vec<Box<dyn Technique>>,
}

impl TechniqueRegistry {
    pub fn register(&mut self, technique: impl Technique + 'static) {
        self.techniques.push(Box::new(technique));
    }

    pub fn matching<'a>(&'a self, file: &'a FileRecord) -> impl Iterator<Item = &'a dyn Technique> {
        self.techniques
            .iter()
            .map(Box::as_ref)
            .filter(move |technique| technique.accepts(file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_manifest(root: &Path, package: &str, id: &str, executable: &str) {
        let directory = root.join(package);
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            directory.join("technique.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "protocol":"martyrdom.plugin/v1",
                "id":id,
                "name":package,
                "version":"1.0.0",
                "license":"Apache-2.0",
                "executable":[executable],
                "mode":"file",
                "selectors":[{"pathContains":"/","caseSensitive":false}],
                "outputs":[format!("{id}.result")],
                "network":false,
                "limits":{"memoryMb":64,"timeoutSeconds":30,"maxOutputMb":8}
            }))
            .unwrap(),
        )
        .unwrap();
    }

    // Independent copy of the matcher before batch preparation. Keep this as
    // a test oracle so both current and newly bundled selector manifests must
    // preserve their original path and short-circuit behavior.
    fn legacy_file_match(
        definition: &TechniqueDefinition,
        path: &Path,
        source_relative_path: &Path,
        mime_type: &str,
        size: u64,
    ) -> bool {
        let normalized_path = normalize_evidence_path(path);
        let normalized_relative_path = normalize_evidence_path(source_relative_path);
        let relative_depth = path_depth(&normalized_relative_path);
        let basename = normalized_path.rsplit('/').next().unwrap_or_default();
        let extension = Path::new(basename)
            .extension()
            .map(|value| value.to_string_lossy());
        if definition.manifest.id == "org.martyrdom.browser.cache"
            && matches_firefox_grouped_cache_primary(
                &normalized_path,
                &normalized_relative_path,
                basename,
                size,
            )
        {
            return true;
        }
        definition.manifest.selectors.iter().any(|selector| {
            (!selector.source_root_only
                || relative_depth <= selector.source_root_max_depth.unwrap_or(1))
                && selector
                    .basename
                    .as_deref()
                    .map(|expected| literal_eq(basename, expected, selector.case_sensitive))
                    .unwrap_or(true)
                && selector
                    .basename_prefix
                    .as_deref()
                    .map(|expected| {
                        literal_starts_with(basename, expected, selector.case_sensitive)
                    })
                    .unwrap_or(true)
                && selector
                    .extension
                    .as_deref()
                    .map(|expected| {
                        extension.as_deref().is_some_and(|actual| {
                            literal_eq(actual, expected, selector.case_sensitive)
                        })
                    })
                    .unwrap_or(true)
                && selector
                    .mime_type
                    .as_deref()
                    .map(|expected| literal_eq(mime_type, expected, selector.case_sensitive))
                    .unwrap_or(true)
                && selector
                    .path_contains
                    .as_deref()
                    .map(|expected| {
                        let expected = normalize_path_literal(expected);
                        literal_contains(&normalized_path, &expected, selector.case_sensitive)
                    })
                    .unwrap_or(true)
                && (selector.path_contains_any.is_empty()
                    || selector.path_contains_any.iter().any(|expected| {
                        let expected = normalize_path_literal(expected);
                        literal_contains(&normalized_path, &expected, selector.case_sensitive)
                    }))
                && selector
                    .path_suffix
                    .as_deref()
                    .map(|expected| {
                        let expected = normalize_path_literal(expected);
                        literal_ends_with(&normalized_path, &expected, selector.case_sensitive)
                    })
                    .unwrap_or(true)
        })
    }

    #[test]
    fn prepared_file_selector_matches_legacy_across_bundled_modules() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let definitions = catalog
            .definitions
            .values()
            .filter(|definition| definition.uses_file_runner())
            .collect::<Vec<_>>();
        let matchers = definitions
            .iter()
            .map(|definition| definition.prepared_matcher())
            .collect::<Vec<_>>();
        let paths = [
            (
                r"C:\Users\A\AppData\Local\Google\Chrome\User Data\Default\hIsToRy",
                "History",
            ),
            (
                "/Users//a/Library/Application Support/Mozilla/Firefox//Profiles/p/places.sqlite",
                "nested/places.sqlite",
            ),
            (
                "/home/a/.cache/mozilla/firefox/cache2/index",
                "cache2/index",
            ),
            ("/evidence/Cache/_CACHE_MAP_", "_CACHE_MAP_"),
            ("/evidence/Default/Bookmarks.bak", "./Bookmarks.bak"),
            ("/evidence/Windows/System32/config/NTUSER.DAT", "NTUSER.DAT"),
            ("/evidence/café/𝄞.jpg", "café/𝄞.jpg"),
            ("/evidence/Default/History/", "History/"),
            ("/evidence/Default/Network Cookies", "Network Cookies"),
            ("/evidence/Documents/report.PDF", "report.PDF"),
            ("/evidence/device/FIRMWARE.rom", "FIRMWARE.rom"),
        ];
        for (path, relative) in paths {
            let path = Path::new(path);
            let relative = Path::new(relative);
            let file = PreparedFileMatch::new(path, relative);
            for mime in [
                "application/octet-stream",
                "image/PNG",
                "text/plain",
                "APPLICATION/PDF",
            ] {
                for size in [0, 4096, 5 * 1024 * 1024 * 1024] {
                    for (definition, matcher) in definitions.iter().zip(&matchers) {
                        // Pinned KAPE target intersections intentionally narrow
                        // these fourteen former manifest-only matcher behaviors.
                        // Their acquisition-root contract is tested separately.
                        if matches!(
                            definition.manifest.id.as_str(),
                            "org.martyrdom.chat.cline-task-history"
                                | "org.martyrdom.chat.mirc-logs"
                                | "org.martyrdom.chat.telegram-logs"
                                | "org.martyrdom.chat.skype-classic"
                                | "org.martyrdom.cloud.onedrive-odl"
                                | "org.martyrdom.cloud.megasync-logs"
                                | "org.martyrdom.cloud.google-drive-sync-log"
                                | "org.martyrdom.cloud.syncthing-config"
                                | "org.martyrdom.cloud.rclone-config"
                                | "org.martyrdom.transfer.filezilla-client"
                                | "org.martyrdom.chat.teams-desktop-config"
                                | "org.martyrdom.app.zoom-qos"
                                | "org.martyrdom.chat.opencode-log"
                                | "org.martyrdom.password.keepass2-config"
                                | "org.martyrdom.password.keepassxc-state"
                        ) {
                            continue;
                        }
                        let expected = legacy_file_match(definition, path, relative, mime, size);
                        assert_eq!(
                            matcher.matches(&file, mime, size),
                            expected,
                            "prepared matcher changed {} on {}",
                            definition.manifest.id,
                            path.display()
                        );
                        assert_eq!(
                            definition.matches_file_in_source(path, relative, mime, size),
                            expected,
                            "public matcher changed {} on {}",
                            definition.manifest.id,
                            path.display()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn pinned_kape_root_intersects_opt_in_manifest_selector() {
        let root = tempdir().unwrap();
        let cases = [
            (
                "cline-task-history",
                "org.martyrdom.chat.cline-task-history",
                "martyrdom-cline-task-history",
                "Users/a/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/123/api_conversation_history.json",
                "Users/a/AppData/Roaming/Code/User/globalStorage/other.claude-dev/tasks/123/api_conversation_history.json",
            ),
            (
                "mirc-logs",
                "org.martyrdom.chat.mirc-logs",
                "martyrdom-mirc-logs",
                "Users/a/AppData/Roaming/mIRC/logs/channel.log",
                "Users/a/AppData/Roaming/IceChat/logs/channel.log",
            ),
            (
                "telegram-logs",
                "org.martyrdom.chat.telegram-logs",
                "martyrdom-telegram-logs",
                "Users/a/AppData/Roaming/Telegram Desktop/log.txt",
                "Users/a/Downloads/Telegram Desktop/log.txt",
            ),
            (
                "skype-classic",
                "org.martyrdom.chat.skype-classic",
                "martyrdom-skype-classic",
                "Users/a/AppData/Roaming/Skype/profile/main.db",
                "Users/a/AppData/Roaming/Skype/profile/nested/main.db",
            ),
            (
                "onedrive-odl",
                "org.martyrdom.cloud.onedrive-odl",
                "martyrdom-onedrive-odl",
                "Users/a/AppData/Local/Microsoft/OneDrive/logs/Personal/x.odl",
                "Users/a/AppData/Local/Microsoft/OneDriveOther/logs/Personal/x.odl",
            ),
            (
                "megasync-logs",
                "org.martyrdom.cloud.megasync-logs",
                "martyrdom-megasync-logs",
                "Users/a/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log",
                "Users/a/AppData/Local/Mega Limited/MEGAsync-fake/logs/MEGAsync.log",
            ),
            (
                "google-drive-sync-log",
                "org.martyrdom.cloud.google-drive-sync-log",
                "martyrdom-google-drive-sync-log",
                "Users/a/AppData/Local/Google/Drive/user_default/sync_log.log",
                "Users/a/AppData/Local/Google/DriveFS/user_default/sync_log.log",
            ),
            (
                "filezilla-client",
                "org.martyrdom.transfer.filezilla-client",
                "martyrdom-filezilla-client",
                "Users/a/AppData/Roaming/FileZilla/sitemanager.xml",
                "Users/a/AppData/Roaming/FileZilla/nested/sitemanager.xml",
            ),
            (
                "teams-desktop-config",
                "org.martyrdom.chat.teams-desktop-config",
                "martyrdom-teams-desktop-config",
                "Users/a/AppData/Roaming/Microsoft/Teams/desktop-config.json",
                "Users/a/AppData/Roaming/Microsoft/Teams/nested/desktop-config.json",
            ),
            (
                "zoom-qos",
                "org.martyrdom.app.zoom-qos",
                "martyrdom-zoom-qos",
                "Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.log",
                "Users/a/Documents/Zoom/tpstat/tp_stat_123_0.log",
            ),
            (
                "opencode-log",
                "org.martyrdom.chat.opencode-log",
                "martyrdom-opencode-log",
                "Users/a/.local/share/opencode/log/opencode.log",
                "Users/a/.local/share/opencode/snapshot/opencode.log",
            ),
            (
                "syncthing-config",
                "org.martyrdom.cloud.syncthing-config",
                "martyrdom-syncthing-config",
                "Users/a/AppData/Local/Syncthing/config.xml",
                "Users/a/AppData/Local/Syncthing/nested/config.xml",
            ),
            (
                "rclone-config",
                "org.martyrdom.cloud.rclone-config",
                "martyrdom-rclone-config",
                "Users/a/AppData/Roaming/rclone/rclone.conf",
                "Users/a/AppData/Local/rclone/rclone.conf",
            ),
            (
                "keepass2-config",
                "org.martyrdom.password.keepass2-config",
                "martyrdom-keepass2-config",
                "Users/a/AppData/Roaming/KeePass/KeePass.config.xml",
                "Users/a/AppData/Roaming/KeePass/nested/KeePass.config.xml",
            ),
            (
                "keepassxc-state",
                "org.martyrdom.password.keepassxc-state",
                "martyrdom-keepassxc-state",
                "Users/a/AppData/Local/KeePassXC/keepassxc.ini",
                "Users/a/AppData/Local/KeePassXC/nested/keepassxc.ini",
            ),
        ];
        for (package, id, executable, accepted, rejected) in cases {
            write_manifest(root.path(), package, id, executable);
            let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = catalog.definitions.get(id).unwrap();
            // The deliberately broad synthetic selector matches both basenames;
            // only the pinned KAPE acquisition root can separate them. The
            // host path is intentionally unrelated to the source-relative path.
            let host = Path::new("/tmp/evidence/unrelated.bin");
            assert!(definition.matches_file_in_source(host, Path::new(accepted), "text/plain", 5));
            // KAPE replaces its C: template with the selected acquisition
            // volume. An indexed alternate one-letter volume must not be lost.
            let alternate_volume = format!("D:/{accepted}");
            assert!(definition.matches_file_in_source(
                host,
                Path::new(&alternate_volume),
                "text/plain",
                5,
            ));
            assert!(!definition.matches_file_in_source(host, Path::new(rejected), "text/plain", 5));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
    }

    #[test]
    fn ascii_folded_substring_search_preserves_valid_selector_bytes() {
        for path in [
            "/evidence/Users/A/APPDATA/Local/Google/Chrome/Default/History",
            "/evidence/café/École/𝄞.sqlite",
            r"C:\Users\A\Mozilla\Firefox\Profiles\p\cache2\index",
            "/evidence/aaaaa/aaa",
        ] {
            let file = PreparedFileMatch::new(Path::new(path), Path::new(path));
            for literal in [
                "/appdata/",
                "HISTORY",
                "café",
                "École",
                "école",
                "𝄞",
                "aaa",
                "/",
                "missing",
            ] {
                let normalized = normalize_path_literal(literal);
                assert_eq!(
                    prepared_path_contains(&file, &normalized.to_ascii_lowercase(), false, true),
                    literal_contains(&file.normalized_path, &normalized, false),
                    "ASCII-folded substring changed {literal:?} on {path:?}",
                );
            }
        }
    }

    #[test]
    fn prepared_catalog_matcher_matches_linear_scan_across_bundled_catalog() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let definitions = catalog.definitions.values().collect::<Vec<_>>();
        let matchers = definitions
            .iter()
            .map(|definition| definition.prepared_matcher())
            .collect::<Vec<_>>();
        let indexed = PreparedCatalogMatcher::new(&matchers);

        let paths = [
            (
                r"Users\A\AppData\Local\Google\Chrome\User Data\Default\History",
                r"Users\A\AppData\Local\Google\Chrome\User Data\Default\History",
            ),
            (
                "/home/a/.config/chromium/Default/Sessions/Session_123",
                "Sessions/Session_123",
            ),
            (
                "/home/a/.mozilla/firefox/x.default/PLACES.SQLITE",
                "PLACES.SQLITE",
            ),
            (
                "/home/a/.cache/mozilla/firefox/x.default/cache2/INDEX",
                "cache2/INDEX",
            ),
            ("/evidence/Cache/_CACHE_MAP_", "_CACHE_MAP_"),
            ("/Users/a/Library/Safari/History.db", "History.db"),
            ("/evidence/Windows/System32/config/NTUSER.DAT", "NTUSER.DAT"),
            (
                "/evidence/Windows/Prefetch/CMD.EXE-1234.PF",
                "CMD.EXE-1234.PF",
            ),
            (
                "/evidence/Windows/System32/winevt/Logs/Security.evtx",
                "Security.evtx",
            ),
            ("/evidence/Documents/report.PDF", "report.PDF"),
            ("/evidence/café/𝄞.jpg", "café/𝄞.jpg"),
            ("/evidence/Default/History/", "History/"),
            ("/evidence/.bashrc", ".bashrc"),
            ("/evidence/..foo", "..foo"),
            ("/evidence/foo.", "foo."),
            ("/evidence/device/FIRMWARE.rom", "FIRMWARE.rom"),
        ];

        for (path, relative) in paths {
            let file = PreparedFileMatch::new(Path::new(path), Path::new(relative));
            for mime in [
                "application/octet-stream",
                "image/PNG",
                "text/plain",
                "APPLICATION/PDF",
                "application/x-sqlite3",
                "application/zip",
            ] {
                for size in [0, 4096, 5 * 1024 * 1024 * 1024] {
                    let expected = matchers
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, matcher)| {
                            matcher.matches(&file, mime, size).then_some(idx)
                        })
                        .collect::<Vec<_>>();
                    let actual = indexed.matching_indices(&file, mime, size);
                    assert_eq!(
                        actual, expected,
                        "PreparedCatalogMatcher mismatch for path={path:?} relative={relative:?} mime={mime:?} size={size}"
                    );
                }
            }
        }
    }

    #[test]
    #[ignore = "synthetic selector fan-out profile; run explicitly"]
    fn benchmark_file_selector_fanout() {
        use sha2::{Digest, Sha256};
        let catalog = TechniqueCatalog::bundled().unwrap();
        let mut definitions = catalog
            .definitions
            .values()
            .filter(|definition| {
                definition.uses_file_runner() && definition.supports_source_kind("directory")
            })
            .collect::<Vec<_>>();
        definitions.sort_by(|left, right| left.manifest.id.cmp(&right.manifest.id));
        let matchers = definitions
            .iter()
            .map(|definition| definition.prepared_matcher())
            .collect::<Vec<_>>();
        let names = [
            "History",
            "Cookies",
            "places.sqlite",
            "index",
            "_CACHE_MAP_",
            "NTUSER.DAT",
            "Bookmarks.bak",
            "messages.eml",
            "random.bin",
            "report.PDF",
            "firmware.rom",
        ];
        let files = (0..30_000)
            .map(|index| {
                let name = names[index % names.len()];
                let relative = PathBuf::from(format!(
                    "Users/user-{}/AppData/Local/Google/Chrome/User Data/Default/{name}",
                    index % 5
                ));
                let path = PathBuf::from("/case/evidence").join(&relative);
                let mime = if index % 7 == 0 {
                    "text/plain"
                } else {
                    "application/octet-stream"
                };
                (path, relative, mime, 512 + (index % 17) as u64)
            })
            .collect::<Vec<_>>();
        let mut reference = None;
        for (iteration, variant) in [0, 1, 2, 2, 1, 0, 0, 1, 2].into_iter().enumerate() {
            let started = std::time::Instant::now();
            let mut membership = vec![Vec::<u32>::new(); definitions.len()];
            for (index, (path, relative, mime, size)) in files.iter().enumerate() {
                let selector = (variant != 0).then(|| PreparedFileMatch::new(path, relative));
                for (technique_index, (definition, matcher)) in
                    definitions.iter().zip(&matchers).enumerate()
                {
                    let matches = match (variant, &selector) {
                        (1, Some(selector)) => {
                            matcher.matches_with_window_contains(selector, mime, *size)
                        }
                        (2, Some(selector)) => matcher.matches(selector, mime, *size),
                        _ => legacy_file_match(definition, path, relative, mime, *size),
                    };
                    if matches {
                        membership[technique_index].push(index as u32);
                    }
                }
            }
            let elapsed = started.elapsed();
            if let Some(expected) = &reference {
                assert_eq!(&membership, expected, "selector candidate order changed");
            } else {
                reference = Some(membership.clone());
            }
            let mut digest = Sha256::new();
            let mut matched = 0_usize;
            for (definition, indices) in definitions.iter().zip(&membership) {
                digest.update(definition.manifest.id.as_bytes());
                digest.update([0]);
                matched += indices.len();
                for index in indices {
                    digest.update(index.to_le_bytes());
                }
            }
            println!(
                "selector fanout run={iteration} variant={variant} files={} techniques={} matches={matched} ms={:.3} sha256={:x}",
                files.len(),
                definitions.len(),
                elapsed.as_secs_f64() * 1_000.,
                digest.finalize()
            );
        }
    }

    #[test]
    fn bundled_catalog_exposes_browser_techniques_and_defaults() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        assert!(summaries.len() >= 7);
        assert!(
            summaries
                .iter()
                .any(|technique| technique.id == "org.martyrdom.browser.chromium")
        );
        assert!(
            summaries
                .iter()
                .all(|technique| technique.id != "org.martyrdom.example.metadata")
        );
        assert_eq!(
            summaries
                .iter()
                .find(|technique| technique.id == "org.martyrdom.dji.drone")
                .map(|technique| technique.category.as_str()),
            Some("Geolocation")
        );
        assert_eq!(
            summaries
                .iter()
                .find(|technique| technique.id == "org.martyrdom.volatility")
                .map(|technique| technique.category.as_str()),
            Some("Memory")
        );
        let defaults = catalog.resolve_selection(None, "directory").unwrap();
        assert!(defaults.len() >= 6);
        for id in [
            "org.martyrdom.browser.chromium",
            "org.martyrdom.browser.firefox",
            "org.martyrdom.browser.safari",
            "org.martyrdom.browser.extensions",
            "org.martyrdom.browser.state",
            "org.martyrdom.recent-activity",
        ] {
            assert!(
                defaults
                    .iter()
                    .any(|definition| definition.manifest.id == id)
            );
        }
        assert!(
            catalog
                .resolve_selection(Some(&[]), "directory")
                .unwrap()
                .is_empty()
        );
        for id in [
            "org.martyrdom.browser.cache",
            "org.martyrdom.browser.storage",
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap();
            assert!(!summary.enabled_by_default);
            assert_eq!(summary.category, "Browser");
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
        }
        assert_eq!(
            catalog
                .definitions
                .get("org.martyrdom.browser.cache")
                .unwrap()
                .package_directory
                .file_name()
                .unwrap(),
            "browser-cache"
        );
        assert_eq!(
            catalog
                .definitions
                .get("org.martyrdom.browser.storage")
                .unwrap()
                .package_directory
                .file_name()
                .unwrap(),
            "browser-storage"
        );
        let cloud = summaries
            .iter()
            .find(|technique| technique.id == "org.martyrdom.cloud.sync")
            .unwrap();
        assert!(!cloud.enabled_by_default);
        assert_eq!(cloud.category, "Cloud Sync");
        assert_eq!(technique_platform(&cloud.id), "cross-platform");
        assert!(catalog.resolve_selection(Some(&["org.martyrdom.cloud.sync".into()]), "directory").is_ok());
        let extensions = summaries
            .iter()
            .find(|technique| technique.id == "org.martyrdom.browser.extensions")
            .unwrap();
        assert!(extensions.enabled_by_default);
        assert_eq!(
            catalog
                .definitions
                .get("org.martyrdom.browser.extensions")
                .unwrap()
                .package_directory
                .file_name()
                .unwrap(),
            "browser-extensions"
        );
        let state = summaries
            .iter()
            .find(|technique| technique.id == "org.martyrdom.browser.state")
            .unwrap();
        assert!(state.enabled_by_default);
        assert_eq!(
            catalog
                .definitions
                .get("org.martyrdom.browser.state")
                .unwrap()
                .package_directory
                .file_name()
                .unwrap(),
            "browser-state"
        );
        let recent_activity = summaries
            .iter()
            .find(|technique| technique.id == "org.martyrdom.recent-activity")
            .unwrap();
        assert!(recent_activity.enabled_by_default);
        assert_eq!(recent_activity.category, "Recent Activity");
        assert_eq!(
            catalog
                .definitions
                .get("org.martyrdom.recent-activity")
                .unwrap()
                .package_directory
                .file_name()
                .unwrap(),
            "recent-activity"
        );
        let account_secrets = summaries
            .iter()
            .find(|technique| technique.id == "org.martyrdom.windows.account-secrets")
            .unwrap();
        assert!(!account_secrets.enabled_by_default);
        assert_eq!(account_secrets.category, "Windows");
        assert!(!defaults.iter().any(|definition| {
            definition.manifest.id == "org.martyrdom.windows.account-secrets"
        }));
        assert_eq!(
            catalog
                .definitions
                .get("org.martyrdom.windows.account-secrets")
                .unwrap()
                .package_directory
                .file_name()
                .unwrap(),
            "windows-account-secrets"
        );
        let electron_secrets = summaries
            .iter()
            .find(|technique| technique.id == "org.martyrdom.chat.electron-secrets")
            .unwrap();
        assert!(!electron_secrets.enabled_by_default);
        assert_eq!(electron_secrets.category, "Communications");
        assert!(
            !defaults.iter().any(|definition| {
                definition.manifest.id == "org.martyrdom.chat.electron-secrets"
            })
        );
        assert_eq!(
            catalog
                .definitions
                .get("org.martyrdom.chat.electron-secrets")
                .unwrap()
                .package_directory
                .file_name()
                .unwrap(),
            "electron-chat-secrets"
        );
    }

    #[test]
    fn vm_catalog_policy_requires_exact_package_and_binary_identity() {
        let root = tempdir().unwrap();
        write_manifest(
            root.path(),
            "vm-extractor",
            "org.martyrdom.vm.extractor",
            "martyrdom-vm-extractor",
        );
        write_manifest(
            root.path(),
            "vm-lookalike",
            "org.martyrdom.vm.extractor.lookalike",
            "martyrdom-vm-extractor",
        );
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let summaries = catalog.summaries();
        let vm = summaries
            .iter()
            .find(|summary| summary.id == "org.martyrdom.vm.extractor")
            .unwrap();
        assert_eq!(vm.category, "Virtual Machines");
        assert!(!vm.enabled_by_default);
        assert!(vm.description.contains("snapshot metadata"));
        let lookalike = summaries
            .iter()
            .find(|summary| summary.id == "org.martyrdom.vm.extractor.lookalike")
            .unwrap();
        assert!(!lookalike.enabled_by_default);
        assert!(lookalike.description.contains("Explicit selection is required"));
    }

    #[test]
    fn windows_catalog_policy_is_identity_bound_and_cost_aware() {
        let root = tempdir().unwrap();
        write_manifest(
            root.path(),
            "windows-accounts",
            "org.martyrdom.windows.accounts",
            "martyrdom-windows-accounts",
        );
        write_manifest(
            root.path(),
            "windows-account-secrets",
            "org.martyrdom.windows.account-secrets",
            "martyrdom-windows-account-secrets",
        );
        write_manifest(
            root.path(),
            "windows-event-logs",
            "org.martyrdom.windows.event-logs",
            "martyrdom-windows-event-logs",
        );
        write_manifest(
            root.path(),
            "windows-execution",
            "org.martyrdom.windows.execution",
            "martyrdom-windows-execution",
        );
        for (package, id, executable) in [
            (
                "windows-usn",
                "org.martyrdom.windows.usn",
                "martyrdom-windows-usn",
            ),
            (
                "windows-devices",
                "org.martyrdom.windows.devices",
                "martyrdom-windows-devices",
            ),
            (
                "windows-security",
                "org.martyrdom.windows.security",
                "martyrdom-windows-security",
            ),
        ] {
            write_manifest(root.path(), package, id, executable);
        }
        write_manifest(
            root.path(),
            "lookalike-prefetch",
            "org.martyrdom.windows.prefetch",
            "martyrdom-windows-prefetch",
        );
        write_manifest(
            root.path(),
            "lookalike-account-secrets",
            "org.martyrdom.windows.account-secrets.lookalike",
            "martyrdom-windows-account-secrets",
        );
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let summaries = catalog.summaries();
        let accounts = summaries
            .iter()
            .find(|summary| summary.id == "org.martyrdom.windows.accounts")
            .unwrap();
        assert!(accounts.enabled_by_default);
        assert_eq!(accounts.category, "Windows");
        let account_secrets = summaries
            .iter()
            .find(|summary| summary.id == "org.martyrdom.windows.account-secrets")
            .unwrap();
        assert!(!account_secrets.enabled_by_default);
        assert_eq!(account_secrets.category, "Windows");
        assert!(account_secrets.description.contains("credential material"));
        assert!(
            catalog
                .resolve_selection(
                    Some(&["org.martyrdom.windows.account-secrets".into()]),
                    "directory",
                )
                .is_ok()
        );
        let event_logs = summaries
            .iter()
            .find(|summary| summary.id == "org.martyrdom.windows.event-logs")
            .unwrap();
        assert!(event_logs.enabled_by_default);
        let execution = summaries
            .iter()
            .find(|summary| summary.id == "org.martyrdom.windows.execution")
            .unwrap();
        assert!(execution.enabled_by_default);
        assert!(
            summaries
                .iter()
                .any(|s| s.id == "org.martyrdom.windows.usn" && s.enabled_by_default)
        );
        for id in [
            "org.martyrdom.windows.devices",
            "org.martyrdom.windows.security",
        ] {
            let summary = summaries.iter().find(|summary| summary.id == id).unwrap();
            assert!(!summary.enabled_by_default);
            assert_eq!(summary.category, "Windows");
        }
        let lookalike = summaries
            .iter()
            .find(|summary| summary.id == "org.martyrdom.windows.prefetch")
            .unwrap();
        assert!(!lookalike.enabled_by_default);
        let account_secret_lookalike = summaries
            .iter()
            .find(|summary| summary.id == "org.martyrdom.windows.account-secrets.lookalike")
            .unwrap();
        assert!(!account_secret_lookalike.enabled_by_default);
        assert!(
            !account_secret_lookalike
                .description
                .contains("credential material")
        );

        let spoofed_root = tempdir().unwrap();
        write_manifest(
            spoofed_root.path(),
            "lookalike-windows-account-secrets",
            "org.martyrdom.windows.account-secrets",
            "martyrdom-windows-account-secrets",
        );
        let spoofed = TechniqueCatalog::discover(&[spoofed_root.path().to_path_buf()]).unwrap();
        let spoofed_summary = spoofed
            .summaries()
            .into_iter()
            .find(|summary| summary.id == "org.martyrdom.windows.account-secrets")
            .unwrap();
        assert!(!spoofed_summary.enabled_by_default);
        assert!(
            spoofed_summary
                .description
                .contains("Explicit selection is required")
        );
    }

    #[test]
    fn platform_families_classify_new_operating_system_techniques() {
        assert_eq!(catalog_category("org.martyrdom.android.activity"), "Mobile");
        assert_eq!(catalog_category("org.martyrdom.linux.logs"), "Linux");
        assert_eq!(catalog_category("org.martyrdom.macos.activity"), "macOS");
        assert_eq!(
            catalog_category("org.martyrdom.windows.recycle-bin"),
            "Windows"
        );
        assert_eq!(technique_platform("org.martyrdom.android.apk"), "android");
        assert_eq!(technique_platform("org.martyrdom.linux.journal"), "linux");
        assert_eq!(technique_platform("org.martyrdom.macos.pim"), "macos");
        assert_eq!(
            technique_platform("org.martyrdom.windows.defender"),
            "windows"
        );
    }

    #[test]
    fn email_headers_metadata_classification_is_exact() {
        assert_eq!(catalog_category("org.martyrdom.email.headers"), "Email");
        assert_eq!(
            technique_platform("org.martyrdom.email.headers"),
            "cross-platform"
        );
        for lookalike in [
            "org.martyrdom.email.headers.extra",
            "org.martyrdom.email.headers2",
        ] {
            assert_eq!(catalog_category(lookalike), "Other");
            assert_eq!(technique_platform(lookalike), "unknown");
        }
    }

    #[test]
    fn email_headers_discovery_keeps_opt_in_and_exact_output_identity() {
        let root = tempdir().unwrap();
        let package = root.path().join("email-headers");
        fs::create_dir(&package).unwrap();
        fs::write(
            package.join("technique.json"),
            include_str!("../../../techniques/email-headers/technique.json"),
        )
        .unwrap();
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let summaries = catalog.summaries();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].id, "org.martyrdom.email.headers");
        assert_eq!(summaries[0].category, "Email");
        assert!(!summaries[0].enabled_by_default);
        assert!(
            catalog
                .resolve_selection(None, "directory")
                .unwrap()
                .is_empty()
        );
        let selection = ["org.martyrdom.email.headers".to_owned()];
        assert_eq!(
            catalog
                .resolve_selection(Some(&selection), "directory")
                .unwrap()
                .len(),
            1
        );
        let declarations = catalog.artifact_output_declarations();
        assert_eq!(declarations.len(), 1);
        assert_eq!(declarations[0].artifact_type, "email.message_headers");
        assert_eq!(declarations[0].technique_id, "org.martyrdom.email.headers");
        assert_eq!(declarations[0].platform, "cross-platform");
        assert!(!declarations.iter().any(|row| matches!(
            row.artifact_type.as_str(),
            "email.message" | "email.attachment"
        )));
        // Reusing the package/program names does not grant lookalikes a trusted
        // default or a prefix-based classification.
        fs::remove_dir_all(&package).unwrap();
        write_manifest(
            root.path(),
            "email-headers",
            "org.martyrdom.email.headers.extra",
            "martyrdom-email-headers",
        );
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert_eq!(lookalike.summaries()[0].category, "Other");
        assert!(!lookalike.summaries()[0].enabled_by_default);
        assert_eq!(
            lookalike.artifact_output_declarations()[0].platform,
            "unknown"
        );
    }

    #[test]
    fn new_technique_catalog_policies_are_identity_bound() {
        let root = tempdir().unwrap();
        for (package, id, executable, category) in [
            (
                "android-apk",
                "org.martyrdom.android.apk",
                "martyrdom-android-apk",
                "Mobile",
            ),
            (
                "android-activity",
                "org.martyrdom.android.activity",
                "martyrdom-android-activity",
                "Mobile",
            ),
            (
                "windows-defender",
                "org.martyrdom.windows.defender",
                "martyrdom-windows-defender",
                "Windows",
            ),
            (
                "windows-search-index",
                "org.martyrdom.windows.search-index",
                "martyrdom-windows-search-index",
                "Windows",
            ),
            (
                "linux-logs",
                "org.martyrdom.linux.logs",
                "martyrdom-linux-logs",
                "Linux",
            ),
            (
                "linux-journal",
                "org.martyrdom.linux.journal",
                "martyrdom-linux-journal",
                "Linux",
            ),
            (
                "macos-activity",
                "org.martyrdom.macos.activity",
                "martyrdom-macos-activity",
                "macOS",
            ),
            (
                "macos-pim",
                "org.martyrdom.macos.pim",
                "martyrdom-macos-pim",
                "macOS",
            ),
            (
                "macos-keychain",
                "org.martyrdom.macos.keychain",
                "martyrdom-macos-keychain",
                "macOS",
            ),
            (
                "android-appops",
                "org.martyrdom.android.appops",
                "martyrdom-android-appops",
                "Mobile",
            ),
            (
                "steganography",
                "org.martyrdom.steganography",
                "martyrdom-steganography",
                "File Analysis",
            ),
            (
                "archive-protection",
                "org.martyrdom.archive.protection",
                "martyrdom-archive-protection",
                "File Analysis",
            ),
        ] {
            write_manifest(root.path(), package, id, executable);
            let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let summary = catalog
                .summaries()
                .into_iter()
                .find(|summary| summary.id == id)
                .unwrap();
            assert_eq!(summary.category, category);
            assert!(!summary.enabled_by_default);
            assert!(
                !summary
                    .description
                    .contains("Explicit selection is required")
            );
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
    }

    #[test]
    fn chat_password_and_cloud_modules_are_explicit_cross_platform_choices() {
        let root = tempdir().unwrap();
        for (package, id, executable, category) in [
            (
                "dropbox-profile", "org.martyrdom.cloud.dropbox-profile", "martyrdom-dropbox-profile", "Cloud Storage",
            ),
            (
                "keepassxc-state", "org.martyrdom.password.keepassxc-state", "martyrdom-keepassxc-state", "Security",
            ),
            (
                "slack-artifacts",
                "org.martyrdom.chat.slack",
                "martyrdom-slack-artifacts",
                "Communications",
            ),
            (
                "signal-artifacts",
                "org.martyrdom.chat.signal",
                "martyrdom-signal-artifacts",
                "Communications",
            ),
            (
                "telegram-artifacts",
                "org.martyrdom.chat.telegram",
                "martyrdom-telegram-artifacts",
                "Communications",
            ),
            (
                "discord-artifacts",
                "org.martyrdom.chat.discord",
                "martyrdom-discord-artifacts",
                "Communications",
            ),
            (
                "teams-artifacts",
                "org.martyrdom.chat.teams",
                "martyrdom-teams-artifacts",
                "Communications",
            ),
            (
                "electron-chat-secrets",
                "org.martyrdom.chat.electron-secrets",
                "martyrdom-electron-chat-secrets",
                "Communications",
            ),
            (
                "zoom-native-db",
                "org.martyrdom.chat.zoom-native-db",
                "martyrdom-zoom-native-db",
                "Communications",
            ),
            (
                "password-vault-inventory",
                "org.martyrdom.password.vault-inventory",
                "martyrdom-password-vault-inventory",
                "Security",
            ),
        ] {
            write_manifest(root.path(), package, id, executable);
            let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = catalog.definitions.get(id).unwrap();
            assert_eq!(definition.category, category);
            assert_eq!(technique_platform(id), "cross-platform");
            assert!(!definition.enabled_by_default);
            assert!(definition.supports_source_kind("directory"));
            assert!(definition.supports_source_kind("disk-image"));
            assert!(
                !definition
                    .description
                    .contains("Explicit selection is required")
            );
            assert!(
                catalog
                    .resolve_selection(None, "disk-image")
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                catalog
                    .resolve_selection(Some(&[id.to_owned()]), "disk-image")
                    .unwrap()
                    .len(),
                1
            );
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
    }

    #[test]
    fn classic_teams_profile_settings_are_windows_source_and_explicit_only() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.chat.teams-desktop-config";
        write_manifest(root.path(), "teams-desktop-config", id, "martyrdom-teams-desktop-config");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Communications");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("Windows worker execution awaits native build/runtime validation"));
        assert!(!definition.description.contains("Explicit selection is required"));
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("teams-desktop-config")).unwrap();
        write_manifest(root.path(), "lookalike", id, "martyrdom-teams-desktop-config");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert!(lookalike.definitions.get(id).unwrap().description.contains("Explicit selection is required"));
    }

    #[test]
    fn experimental_zoom_qos_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.app.zoom-qos";
        write_manifest(root.path(), "zoom-qos", id, "martyrdom-zoom-qos");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Communications");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        for qualifier in [
            "Experimental, opt-in",
            "Only synthetic tests",
            "native Windows validation",
            "no verified units or timezone",
            "must not be converted to UTC",
            "do not establish meeting attendance",
        ] {
            assert!(definition.description.contains(qualifier), "missing {qualifier}");
        }
        assert_eq!(catalog.resolve_selection(None, "disk-image").unwrap().len(), 0);
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("zoom-qos")).unwrap();
        for (package, executable) in [
            ("zoom-qos-lookalike", "martyrdom-zoom-qos"),
            ("zoom-qos", "martyrdom-zoom-qos-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let fake = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            assert!(fake.definitions.get(id).unwrap().description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let fake_id = "org.martyrdom.app.zoom-qos-lookalike";
        write_manifest(root.path(), "zoom-qos", fake_id, "martyrdom-zoom-qos");
        let fake = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert_eq!(fake.definitions.get(fake_id).unwrap().category, "Other");
        assert_eq!(technique_platform(fake_id), "unknown");
    }

    #[test]
    fn experimental_opencode_log_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.chat.opencode-log";
        write_manifest(root.path(), "opencode-log", id, "martyrdom-opencode-log");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Communications");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        for qualifier in [
            "Experimental, opt-in",
            "structural OpenCode application-log",
            "No prompts, tool output, run identifiers or raw messages",
            "do not establish conversations",
            "native Windows runtime validation remain unverified",
        ] {
            assert!(definition.description.contains(qualifier), "missing {qualifier}");
        }
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("opencode-log")).unwrap();
        for (package, executable) in [
            ("opencode-log-lookalike", "martyrdom-opencode-log"),
            ("opencode-log", "martyrdom-opencode-log-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let fake = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            assert!(fake.definitions.get(id).unwrap().description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let fake_id = "org.martyrdom.chat.opencode-log-lookalike";
        write_manifest(root.path(), "opencode-log", fake_id, "martyrdom-opencode-log");
        let fake = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert_eq!(fake.definitions.get(fake_id).unwrap().category, "Other");
        assert_eq!(technique_platform(fake_id), "unknown");
    }

    #[test]
    fn bundled_opencode_log_selector_intersects_pinned_acquisition_root() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let id = "org.martyrdom.chat.opencode-log";
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.manifest.outputs, ["chat.opencode_log_event"]);
        assert_eq!(definition.manifest.mode, TechniqueMode::File);
        assert!(!definition.enabled_by_default);
        let host = Path::new("/tmp/evidence/Users/a/.local/share/opencode/log/opencode.log");
        let good = Path::new("Users/a/.local/share/opencode/log/opencode.log");
        assert!(definition.matches_file_in_source(host, good, "text/plain", 1));
        assert!(definition.matches_file_in_source(host, good, "text/plain", 16_777_217));
        for outside in [
            "Users/a/.local/share/opencode/storage/opencode.log",
            "Users/a/.local/share/opencode/snapshot/opencode.log",
            "Users/a/.local/share/opencode-fake/log/opencode.log",
            "Users/a/.local/share/opencode/log/../log/opencode.log",
        ] {
            assert!(!definition.matches_file_in_source(host, Path::new(outside), "text/plain", 1));
        }
        // The manifest and KAPE gate are candidate filters; the worker's
        // independent exact-source check rejects nested/rotated files.
    }

    #[test]
    fn onedrive_odl_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.cloud.onedrive-odl";
        write_manifest(root.path(), "onedrive-odl", id, "martyrdom-onedrive-odl");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Cloud Storage");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("structural timestamp and code-location events"));
        assert!(definition.description.contains("do not establish sync completion"));
        assert!(definition.description.contains("Native Windows build/runtime validation is pending"));
        assert!(!definition.description.contains("Explicit selection is required"));
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("onedrive-odl")).unwrap();

        for (package, executable) in [
            ("onedrive-odl-lookalike", "martyrdom-onedrive-odl"),
            ("onedrive-odl", "martyrdom-onedrive-odl-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = lookalike.definitions.get(id).unwrap();
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let lookalike_id = "org.martyrdom.cloud.onedrive-odl-lookalike";
        write_manifest(root.path(), "onedrive-odl", lookalike_id, "martyrdom-onedrive-odl");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = lookalike.definitions.get(lookalike_id).unwrap();
        assert_eq!(definition.category, "Other");
        assert_eq!(technique_platform(lookalike_id), "unknown");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("Explicit selection is required"));
    }

    #[test]
    fn syncthing_config_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.cloud.syncthing-config";
        write_manifest(root.path(), "syncthing-config", id, "martyrdom-syncthing-config");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Cloud Storage");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("only offline Windows Syncthing config.xml folder configuration"));
        assert!(definition.description.contains("do not prove sync activity or completion"));
        assert!(definition.description.contains("Native Windows build/runtime validation is pending"));
        assert!(!definition.description.contains("Explicit selection is required"));
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("syncthing-config")).unwrap();

        for (package, executable) in [
            ("syncthing-config-lookalike", "martyrdom-syncthing-config"),
            ("syncthing-config", "martyrdom-syncthing-config-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = lookalike.definitions.get(id).unwrap();
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let lookalike_id = "org.martyrdom.cloud.syncthing-config-lookalike";
        write_manifest(root.path(), "syncthing-config", lookalike_id, "martyrdom-syncthing-config");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = lookalike.definitions.get(lookalike_id).unwrap();
        assert_eq!(definition.category, "Other");
        assert_eq!(technique_platform(lookalike_id), "unknown");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("Explicit selection is required"));
    }

    #[test]
    fn experimental_rclone_config_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.cloud.rclone-config";
        write_manifest(root.path(), "rclone-config", id, "martyrdom-rclone-config");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Cloud Storage");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        for qualifier in [
            "Experimental, opt-in",
            "allowlisted rclone saved backend types",
            "direct offline Windows user Roaming rclone.conf",
            "No remote names, credential values, private paths or raw config",
            "does not establish a working remote, transfer, sync completion or exfiltration",
            "Consented Windows fixture and native Windows runtime validation are pending",
        ] {
            assert!(definition.description.contains(qualifier), "missing {qualifier}");
        }
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("rclone-config")).unwrap();
        for (package, executable) in [
            ("rclone-config-lookalike", "martyrdom-rclone-config"),
            ("rclone-config", "martyrdom-rclone-config-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let fake = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            assert!(fake.definitions.get(id).unwrap().description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let fake_id = "org.martyrdom.cloud.rclone-config-lookalike";
        write_manifest(root.path(), "rclone-config", fake_id, "martyrdom-rclone-config");
        let fake = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert_eq!(fake.definitions.get(fake_id).unwrap().category, "Other");
        assert_eq!(technique_platform(fake_id), "unknown");
    }

    #[test]
    fn bundled_rclone_config_selector_intersects_pinned_direct_user_roaming_rule() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let id = "org.martyrdom.cloud.rclone-config";
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.manifest.outputs, ["cloud.rclone_configured_backend"]);
        assert_eq!(definition.manifest.mode, TechniqueMode::File);
        assert!(!definition.enabled_by_default);
        let host = Path::new("/tmp/evidence/Users/a/AppData/Roaming/rclone/rclone.conf");
        let good = Path::new("Users/a/AppData/Roaming/rclone/rclone.conf");
        assert!(definition.matches_file_in_source(host, good, "text/plain", 1));
        assert!(definition.matches_file_in_source(host, Path::new("D:/Users/a/AppData/Roaming/rclone/rclone.conf"), "text/plain", 1));
        assert!(definition.matches_file_in_source(host, good, "text/plain", 1_048_577));
        for outside in [
            "Users/a/AppData/Local/rclone/rclone.conf",
            "Users/a/.config/rclone/rclone.conf",
            "Users/a/AppData/Roaming/rclone/nested/rclone.conf",
            "Users/a/AppData/Roaming/rclone-fake/rclone.conf",
            "Users/a/AppData/Roaming/rclone/../rclone/rclone.conf",
            "Windows/System32/config/systemprofile/AppData/Roaming/rclone/rclone.conf",
            "fake/Users/a/AppData/Roaming/rclone/rclone.conf",
        ] {
            assert!(!definition.matches_file_in_source(host, Path::new(outside), "text/plain", 1), "outside reviewed direct KAPE rule: {outside}");
        }
        // The selector and byte-pinned KAPE gate identify only candidates;
        // the worker independently checks original source path and file grammar.
    }

    #[test]
    fn keepass2_config_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.password.keepass2-config";
        write_manifest(root.path(), "keepass2-config", id, "martyrdom-keepass2-config");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Security");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("MRU local vault references only"));
        assert!(definition.description.contains("does not prove a vault was opened"));
        assert!(definition.description.contains("no vault contents or credentials are read"));
        assert!(definition.description.contains("Native Windows build/runtime validation is pending"));
        assert!(!definition.description.contains("Explicit selection is required"));
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("keepass2-config")).unwrap();

        for (package, executable) in [
            ("keepass2-config-lookalike", "martyrdom-keepass2-config"),
            ("keepass2-config", "martyrdom-keepass2-config-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = lookalike.definitions.get(id).unwrap();
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let lookalike_id = "org.martyrdom.password.keepass2-config-lookalike";
        write_manifest(root.path(), "keepass2-config", lookalike_id, "martyrdom-keepass2-config");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = lookalike.definitions.get(lookalike_id).unwrap();
        assert_eq!(definition.category, "Other");
        assert_eq!(technique_platform(lookalike_id), "unknown");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("Explicit selection is required"));
    }

    #[test]
    fn telegram_logs_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.chat.telegram-logs";
        write_manifest(root.path(), "telegram-logs", id, "martyrdom-telegram-logs");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Communications");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("limited Telegram Desktop main-log lifecycle metadata"));
        assert!(definition.description.contains("local-time timestamps only"));
        assert!(definition.description.contains("do not establish messages, successful login, or UTC time"));
        assert!(definition.description.contains("Native Windows build/runtime validation is pending"));
        assert!(!definition.description.contains("Explicit selection is required"));
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("telegram-logs")).unwrap();

        for (package, executable) in [
            ("telegram-logs-lookalike", "martyrdom-telegram-logs"),
            ("telegram-logs", "martyrdom-telegram-logs-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = lookalike.definitions.get(id).unwrap();
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let lookalike_id = "org.martyrdom.chat.telegram-logs-lookalike";
        write_manifest(root.path(), "telegram-logs", lookalike_id, "martyrdom-telegram-logs");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = lookalike.definitions.get(lookalike_id).unwrap();
        assert_eq!(definition.category, "Other");
        assert_eq!(technique_platform(lookalike_id), "unknown");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("Explicit selection is required"));
    }

    #[test]
    fn skype_classic_catalog_requires_exact_identity_and_explicit_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.chat.skype-classic";
        write_manifest(root.path(), "skype-classic", id, "martyrdom-skype-classic");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Communications");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("legacy Skype main.db"));
        assert!(definition.description.contains("no WAL completeness"));
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "directory").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("skype-classic")).unwrap();
        for (package, executable) in [
            ("skype-classic-lookalike", "martyrdom-skype-classic"),
            ("skype-classic", "martyrdom-skype-classic-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            assert!(lookalike.definitions.get(id).unwrap().description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let lookalike_id = "org.martyrdom.chat.skype-classic-lookalike";
        write_manifest(root.path(), "skype-classic", lookalike_id, "martyrdom-skype-classic");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert_eq!(lookalike.definitions.get(lookalike_id).unwrap().category, "Other");
        assert_eq!(technique_platform(lookalike_id), "unknown");
    }

    #[test]
    fn filezilla_and_legacy_drive_catalogs_require_exact_identity() {
        for (id, package, binary, category, qualifier) in [
            ("org.martyrdom.transfer.filezilla-client", "filezilla-client", "martyrdom-filezilla-client", "File Transfer", "Saved settings do not prove a connection"),
            ("org.martyrdom.cloud.google-drive-sync-log", "google-drive-sync-log", "martyrdom-google-drive-sync-log", "Cloud Storage", "modern DriveFS"),
        ] {
            let root = tempdir().unwrap();
            write_manifest(root.path(), package, id, binary);
            let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = catalog.definitions.get(id).unwrap();
            assert_eq!(definition.category, category);
            assert_eq!(technique_platform(id), "windows");
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains(qualifier));
            assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "directory").unwrap().len(), 1);
            fs::remove_dir_all(root.path().join(package)).unwrap();
            for (subdir, program) in [
                (format!("{package}-lookalike"), binary.to_string()),
                (package.to_string(), format!("{binary}-lookalike")),
            ] {
                write_manifest(root.path(), &subdir, id, &program);
                let fake = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
                assert!(fake.definitions.get(id).unwrap().description.contains("Explicit selection is required"));
                fs::remove_dir_all(root.path().join(subdir)).unwrap();
            }
            let fake_id = format!("{id}-lookalike");
            write_manifest(root.path(), package, &fake_id, binary);
            let fake = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            assert_eq!(fake.definitions.get(&fake_id).unwrap().category, "Other");
            assert_eq!(technique_platform(&fake_id), "unknown");
        }
    }

    #[test]
    fn batch1_recovery_modules_are_default_off_and_registered() {
        let root = tempdir().unwrap();
        for (package, id, executable, category, platform) in [
            (
                "windows-wireguard-recovery",
                "org.martyrdom.windows.wireguard-recovery",
                "martyrdom-windows-wireguard-recovery",
                "Windows",
                "windows",
            ),
            (
                "dropbox-dbx-recovery",
                "org.martyrdom.cloud.dropbox-dbx-recovery",
                "martyrdom-dropbox-dbx-recovery",
                "Recent Activity",
                "cross-platform",
            ),
        ] {
            write_manifest(root.path(), package, id, executable);
            let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = catalog.definitions.get(id).unwrap();
            assert_eq!(definition.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(!definition.enabled_by_default);
            assert!(definition.supports_source_kind("directory"));
            assert!(definition.supports_source_kind("disk-image"));
            assert!(
                !definition
                    .description
                    .contains("Explicit selection is required")
            );
            assert!(
                catalog
                    .resolve_selection(None, "disk-image")
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                catalog
                    .resolve_selection(Some(&[id.to_owned()]), "disk-image")
                    .unwrap()
                    .len(),
                1
            );
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
    }

    #[test]
    fn mirc_logs_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.chat.mirc-logs";
        write_manifest(root.path(), "mirc-logs", id, "martyrdom-mirc-logs");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Communications");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("bounded mIRC historical Session Start marker"));
        assert!(definition.description.contains("local-time source notation"));
        assert!(definition.description.contains("No messages, UTC instant, completed session or message delivery is established"));
        assert!(definition.description.contains("Native Windows build/runtime validation is pending"));
        assert!(!definition.description.contains("Explicit selection is required"));
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("mirc-logs")).unwrap();

        for (package, executable) in [
            ("mirc-logs-lookalike", "martyrdom-mirc-logs"),
            ("mirc-logs", "martyrdom-mirc-logs-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = lookalike.definitions.get(id).unwrap();
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let lookalike_id = "org.martyrdom.chat.mirc-logs-lookalike";
        write_manifest(root.path(), "mirc-logs", lookalike_id, "martyrdom-mirc-logs");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = lookalike.definitions.get(lookalike_id).unwrap();
        assert_eq!(definition.category, "Other");
        assert_eq!(technique_platform(lookalike_id), "unknown");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("Explicit selection is required"));
    }

    #[test]
    fn cline_task_history_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.chat.cline-task-history";
        write_manifest(root.path(), "cline-task-history", id, "martyrdom-cline-task-history");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Communications");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("offline Windows Cline task-history message structure"));
        assert!(definition.description.contains("structural records do not prove message content"));
        assert!(definition.description.contains("Native Windows build/runtime validation is pending"));
        assert!(!definition.description.contains("Explicit selection is required"));
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("cline-task-history")).unwrap();

        for (package, executable) in [
            ("cline-task-history-lookalike", "martyrdom-cline-task-history"),
            ("cline-task-history", "martyrdom-cline-task-history-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = lookalike.definitions.get(id).unwrap();
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains("Explicit selection is required"));
            assert!(!definition.description.contains("offline Windows Cline task-history message structure"));
            assert!(lookalike.resolve_selection(Some(&[id.to_owned()]), "disk-image").is_err());
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let lookalike_id = "org.martyrdom.chat.cline-task-history-lookalike";
        write_manifest(root.path(), "cline-task-history", lookalike_id, "martyrdom-cline-task-history");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = lookalike.definitions.get(lookalike_id).unwrap();
        assert_eq!(definition.category, "Other");
        assert_eq!(technique_platform(lookalike_id), "unknown");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("Explicit selection is required"));
    }

    #[test]
    fn megasync_logs_catalog_requires_exact_identity_and_explicit_windows_selection() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.cloud.megasync-logs";
        write_manifest(root.path(), "megasync-logs", id, "martyrdom-megasync-logs");
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = catalog.definitions.get(id).unwrap();
        assert_eq!(definition.category, "Cloud Storage");
        assert_eq!(technique_platform(id), "windows");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("partial UTC month/day/time markers only"));
        assert!(definition.description.contains("No year or absolute timestamp is inferred"));
        assert!(definition.description.contains("message text is excluded"));
        assert!(definition.description.contains("do not prove sync success"));
        assert!(definition.description.contains("Native Windows build/runtime validation is pending"));
        assert!(!definition.description.contains("Explicit selection is required"));
        assert!(catalog.resolve_selection(None, "disk-image").unwrap().is_empty());
        assert_eq!(catalog.resolve_selection(Some(&[id.to_owned()]), "disk-image").unwrap().len(), 1);
        fs::remove_dir_all(root.path().join("megasync-logs")).unwrap();

        for (package, executable) in [
            ("megasync-logs-lookalike", "martyrdom-megasync-logs"),
            ("megasync-logs", "martyrdom-megasync-logs-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = lookalike.definitions.get(id).unwrap();
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
        let lookalike_id = "org.martyrdom.cloud.megasync-logs-lookalike";
        write_manifest(root.path(), "megasync-logs", lookalike_id, "martyrdom-megasync-logs");
        let lookalike = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let definition = lookalike.definitions.get(lookalike_id).unwrap();
        assert_eq!(definition.category, "Other");
        assert_eq!(technique_platform(lookalike_id), "unknown");
        assert!(!definition.enabled_by_default);
        assert!(definition.description.contains("Explicit selection is required"));
    }

    #[test]
    fn keepassxc_catalog_rejects_lookalike_package_and_executable() {
        let root = tempdir().unwrap();
        let id = "org.martyrdom.password.keepassxc-state";
        for (package, executable) in [
            ("keepassxc-state-lookalike", "martyrdom-keepassxc-state"),
            ("keepassxc-state", "martyrdom-keepassxc-state-lookalike"),
        ] {
            write_manifest(root.path(), package, id, executable);
            let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
            let definition = catalog.definitions.get(id).unwrap();
            assert!(!definition.enabled_by_default);
            assert!(definition.description.contains("Explicit selection is required"));
            fs::remove_dir_all(root.path().join(package)).unwrap();
        }
    }

    #[test]
    fn phase_a_and_batch4_recovery_modules_are_default_off_registered_and_prioritized() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();
        for (package, id, executable, category, platform) in [
            (
                "archive-password-recovery",
                "org.martyrdom.archive.password-recovery",
                "martyrdom-archive-password-recovery",
                "File Analysis",
                "cross-platform",
            ),
            (
                "document-password-recovery",
                "org.martyrdom.document.password-recovery",
                "martyrdom-document-password-recovery",
                "File Analysis",
                "cross-platform",
            ),
            (
                "windows-powershell-credential-recovery",
                "org.martyrdom.windows.powershell-credential-recovery",
                "martyrdom-windows-powershell-credential-recovery",
                "Windows",
                "windows",
            ),
            (
                "pwsafe-recovery",
                "org.martyrdom.password.pwsafe-recovery",
                "martyrdom-pwsafe-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "bitwarden-recovery",
                "org.martyrdom.password.bitwarden-recovery",
                "martyrdom-bitwarden-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "onepassword-recovery",
                "org.martyrdom.password.onepassword-recovery",
                "martyrdom-onepassword-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "wallet-vault-recovery",
                "org.martyrdom.crypto.wallet-vault-recovery",
                "martyrdom-wallet-vault-recovery",
                "Security",
                "cross-platform",
            ),
        ] {
            let definition = catalog.definitions.get(id).expect("bundled technique");
            assert_eq!(definition.package_directory.file_name().unwrap(), package);
            assert_eq!(definition.manifest.executable[0], executable);
            assert_eq!(definition.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(!definition.enabled_by_default);
            assert!(definition.supports_source_kind("directory"));
            assert!(definition.supports_source_kind("disk-image"));
            assert!(
                !definition
                    .description
                    .contains("Explicit selection is required")
            );
            assert!(!defaults.iter().any(|d| d.manifest.id == id));
            assert_eq!(
                catalog
                    .resolve_selection(Some(&[id.to_owned()]), "disk-image")
                    .unwrap()
                    .len(),
                1
            );
        }

        // Derived-file decryptors must execute ahead of embedded extraction and document parsers.
        let ordered = catalog
            .resolve_selection(
                Some(&[
                    "org.martyrdom.document.metadata".into(),
                    "org.martyrdom.embedded.extraction".into(),
                    "org.martyrdom.document.password-recovery".into(),
                    "org.martyrdom.archive.password-recovery".into(),
                    "org.martyrdom.file.type".into(),
                ]),
                "directory",
            )
            .unwrap();
        assert_eq!(
            ordered
                .iter()
                .map(|d| d.manifest.id.as_str())
                .collect::<Vec<_>>(),
            [
                "org.martyrdom.file.type",
                "org.martyrdom.archive.password-recovery",
                "org.martyrdom.document.password-recovery",
                "org.martyrdom.embedded.extraction",
                "org.martyrdom.document.metadata",
            ]
        );
    }

    #[test]
    fn batch8_recovery_modules_are_default_off_registered_and_prioritized() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();
        for (package, id, executable, category, platform) in [
            (
                "pdf-password-recovery",
                "org.martyrdom.document.pdf-password-recovery",
                "martyrdom-pdf-password-recovery",
                "File Analysis",
                "cross-platform",
            ),
            (
                "sevenzip-password-recovery",
                "org.martyrdom.archive.sevenzip-recovery",
                "martyrdom-sevenzip-password-recovery",
                "File Analysis",
                "cross-platform",
            ),
            (
                "db-client-credentials",
                "org.martyrdom.db.client-credentials",
                "martyrdom-db-client-credentials",
                "Security",
                "cross-platform",
            ),
            (
                "ssh-pgp-key-audit",
                "org.martyrdom.crypto.ssh-pgp-keys",
                "martyrdom-ssh-pgp-key-audit",
                "Security",
                "cross-platform",
            ),
            (
                "volume-encryption-headers",
                "org.martyrdom.crypto.volume-headers",
                "martyrdom-volume-encryption-headers",
                "Security",
                "cross-platform",
            ),
            (
                "apple-notes-recovery",
                "org.martyrdom.apple.notes-recovery",
                "martyrdom-apple-notes-recovery",
                "Mobile",
                "cross-platform",
            ),
        ] {
            let definition = catalog.definitions.get(id).expect("bundled Batch 8 technique");
            assert_eq!(definition.package_directory.file_name().unwrap(), package);
            assert_eq!(definition.manifest.executable[0], executable);
            assert_eq!(definition.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(!definition.enabled_by_default);
            assert!(definition.supports_source_kind("directory"));
            assert!(definition.supports_source_kind("disk-image"));
            assert!(
                !definition
                    .description
                    .contains("Explicit selection is required")
            );
            assert!(!defaults.iter().any(|d| d.manifest.id == id));
            assert_eq!(
                catalog
                    .resolve_selection(Some(&[id.to_owned()]), "disk-image")
                    .unwrap()
                    .len(),
                1
            );
        }

        // Batch 8 derived-file decryptors execute at priority 5 ahead of embedded extraction and PDF/document parsers.
        let ordered = catalog
            .resolve_selection(
                Some(&[
                    "org.martyrdom.document.metadata".into(),
                    "org.martyrdom.embedded.extraction".into(),
                    "org.martyrdom.document.pdf-password-recovery".into(),
                    "org.martyrdom.archive.sevenzip-recovery".into(),
                    "org.martyrdom.file.type".into(),
                ]),
                "directory",
            )
            .unwrap();
        assert_eq!(
            ordered
                .iter()
                .map(|d| d.manifest.id.as_str())
                .collect::<Vec<_>>(),
            [
                "org.martyrdom.file.type",
                "org.martyrdom.archive.sevenzip-recovery",
                "org.martyrdom.document.pdf-password-recovery",
                "org.martyrdom.embedded.extraction",
                "org.martyrdom.document.metadata",
            ]
        );
    }

    #[test]
    fn chat_and_vault_lookalikes_do_not_inherit_identity_policy() {
        assert_eq!(catalog_category("org.martyrdom.password.keepassxc-state-lookalike"), "Other");
        assert_eq!(catalog_category("org.martyrdom.chat.unreviewed"), "Other");
        assert_eq!(
            catalog_category("org.martyrdom.password.vault-inventory-lookalike"),
            "Other"
        );
        assert_eq!(
            technique_platform("org.martyrdom.chat.unreviewed"),
            "unknown"
        );
    }

    #[test]
    fn discovery_excludes_the_developer_example_package() {
        let root = tempdir().unwrap();
        write_manifest(
            root.path(),
            "example",
            "org.martyrdom.example.metadata",
            "martyrdom-example-technique",
        );
        write_manifest(
            root.path(),
            "real",
            "org.martyrdom.file.type",
            "martyrdom-file-type",
        );
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert!(
            !catalog
                .definitions
                .contains_key("org.martyrdom.example.metadata")
        );
        assert!(catalog.definitions.contains_key("org.martyrdom.file.type"));
    }

    #[test]
    fn discovery_rejects_duplicate_ids_and_unsafe_executables() {
        let first = tempdir().unwrap();
        let second = tempdir().unwrap();
        write_manifest(first.path(), "one", "org.example.one", "worker-one");
        write_manifest(second.path(), "two", "org.example.one", "worker-two");
        assert!(
            TechniqueCatalog::discover(&[first.path().to_path_buf(), second.path().to_path_buf(),])
                .is_err()
        );

        let unsafe_root = tempdir().unwrap();
        write_manifest(
            unsafe_root.path(),
            "unsafe",
            "org.example.unsafe",
            "../outside",
        );
        assert!(TechniqueCatalog::discover(&[unsafe_root.path().to_path_buf()]).is_err());
    }

    #[test]
    fn discovered_techniques_are_opt_in_and_file_type_runs_first() {
        let root = tempdir().unwrap();
        write_manifest(
            root.path(),
            "extension",
            "org.martyrdom.extension.mismatch",
            "extension-worker",
        );
        write_manifest(
            root.path(),
            "typing",
            "org.martyrdom.file.type",
            "typing-worker",
        );
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert!(
            catalog
                .resolve_selection(None, "directory")
                .unwrap()
                .is_empty()
        );
        let selected = catalog
            .resolve_selection(
                Some(&[
                    "org.martyrdom.extension.mismatch".into(),
                    "org.martyrdom.file.type".into(),
                ]),
                "directory",
            )
            .unwrap();
        assert_eq!(selected[0].manifest.id, "org.martyrdom.file.type");
    }

    #[test]
    fn extraction_runs_before_hash_and_analysis_dependencies() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let selected = catalog
            .resolve_selection(
                Some(&[
                    "org.martyrdom.extension.mismatch".into(),
                    "org.martyrdom.hash.lookup".into(),
                    "org.martyrdom.embedded.extraction".into(),
                    "org.martyrdom.filesystem.deleted-recovery".into(),
                    "org.martyrdom.chat.slack".into(),
                    "org.martyrdom.file.type".into(),
                ]),
                "disk-image",
            )
            .unwrap();
        assert_eq!(
            selected
                .iter()
                .map(|definition| definition.manifest.id.as_str())
                .collect::<Vec<_>>(),
            [
                "org.martyrdom.file.type",
                "org.martyrdom.embedded.extraction",
                "org.martyrdom.filesystem.deleted-recovery",
                "org.martyrdom.hash.lookup",
                "org.martyrdom.chat.slack",
                "org.martyrdom.extension.mismatch",
            ]
        );
    }

    #[test]
    fn data_source_modes_are_selectable_but_never_file_runner_techniques() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let integrity = catalog
            .resolve_selection(
                Some(&["org.martyrdom.data-source.integrity".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        assert_eq!(integrity.manifest.mode, TechniqueMode::DataSource);
        assert!(!integrity.uses_file_runner());

        let plaso = catalog
            .resolve_selection(Some(&["org.martyrdom.plaso".into()]), "disk-image")
            .unwrap()
            .remove(0);
        assert_eq!(plaso.manifest.mode, TechniqueMode::DataSource);
        assert!(!plaso.uses_file_runner());
        assert!(
            catalog
                .resolve_selection(Some(&["org.martyrdom.plaso".into()]), "directory")
                .is_err()
        );
    }

    #[test]
    fn selection_accepts_the_entire_discovered_catalog_above_sixty_four() {
        let root = tempdir().unwrap();
        let mut ids = Vec::new();
        for index in 0..96 {
            let id = format!("org.fixture.selection.technique-{index:03}");
            write_manifest(
                root.path(),
                &format!("fixture-{index:03}"),
                &id,
                "fixture-worker",
            );
            ids.push(id);
        }
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        assert_eq!(
            catalog
                .resolve_selection(Some(&ids), "directory")
                .unwrap()
                .len(),
            96
        );
        assert_eq!(
            catalog
                .resolve_selection(Some(&ids), "disk-image")
                .unwrap()
                .len(),
            96
        );
        let selected = catalog.resolve_selection(Some(&ids), "directory").unwrap();
        let mut selected_ids = selected
            .iter()
            .map(|definition| definition.manifest.id.clone())
            .collect::<Vec<_>>();
        selected_ids.sort();
        assert_eq!(selected_ids, ids);
        // Discovered opt-in modules do not silently become defaults merely
        // because the explicit selection count no longer has a fixed ceiling.
        assert!(
            catalog
                .resolve_selection(None, "directory")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn large_catalog_selection_still_rejects_duplicates_unknown_and_incompatible_ids() {
        let root = tempdir().unwrap();
        let ids = (0..96)
            .map(|index| {
                let id = format!("org.fixture.selection.technique-{index:03}");
                write_manifest(
                    root.path(),
                    &format!("fixture-{index:03}"),
                    &id,
                    "fixture-worker",
                );
                id
            })
            .collect::<Vec<_>>();
        let catalog = TechniqueCatalog::discover(&[root.path().to_path_buf()]).unwrap();
        let mut duplicate = ids.clone();
        duplicate.push(ids[0].clone());
        assert!(
            matches!(catalog.resolve_selection(Some(&duplicate), "directory"), Err(AppError::BadRequest(message)) if message.contains("duplicates"))
        );
        let mut unknown = ids.clone();
        unknown.push("org.fixture.selection.missing".into());
        assert!(
            matches!(catalog.resolve_selection(Some(&unknown), "directory"), Err(AppError::BadRequest(message)) if message.contains("unknown technique id"))
        );
        assert!(
            matches!(catalog.resolve_selection(Some(&ids), "unsupported-fixture-source"), Err(AppError::BadRequest(message)) if message.contains("not runnable"))
        );
    }

    #[test]
    fn selection_rejects_unknown_and_duplicate_ids() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        assert!(matches!(
            catalog.resolve_selection(Some(&["missing.technique".into()]), "directory"),
            Err(AppError::BadRequest(_))
        ));
        let duplicate = vec![
            "org.martyrdom.browser.firefox".into(),
            "org.martyrdom.browser.firefox".into(),
        ];
        assert!(matches!(
            catalog.resolve_selection(Some(&duplicate), "directory"),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn chromium_selectors_require_a_known_profile_path_or_direct_source_root() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let definition = catalog
            .resolve_selection(
                Some(&["org.martyrdom.browser.chromium".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);

        for path in [
            r"C:\Users\A\AppData\Local\Google\Chrome\User Data\Default\hIsToRy",
            "/home/a/.config/chromium/Profile 1/BOOKMARKS.BAK",
            "/Users/a/Library/Application Support/Microsoft Edge/Default/Network Cookies",
        ] {
            assert!(definition.matches_file(Path::new(path), "application/octet-stream", 5));
        }
        assert!(!definition.matches_file(
            Path::new("/Users/a/Documents/History"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file(
            Path::new("/tmp/Default/Preferences"),
            "application/octet-stream",
            5
        ));
        assert!(definition.matches_file_in_source(
            Path::new("/evidence/arbitrary-profile/HISTORY"),
            Path::new("HISTORY"),
            "application/octet-stream",
            5,
        ));
        assert!(!definition.matches_file_in_source(
            Path::new("/evidence/arbitrary-profile/nested/History"),
            Path::new("nested/History"),
            "application/octet-stream",
            5,
        ));
        assert!(definition.matches_file(
            Path::new("/home/a/.config/chromium/Default/History"),
            "application/octet-stream",
            3 * 1024 * 1024 * 1024
        ));
        assert!(!definition.matches_file(
            Path::new("/home/a/.config/chromium/Default/places.sqlite"),
            "application/octet-stream",
            5
        ));
    }

    #[test]
    fn cache_and_storage_selectors_match_only_supported_inputs() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let cache = catalog
            .resolve_selection(Some(&["org.martyrdom.browser.cache".into()]), "directory")
            .unwrap()
            .remove(0);
        assert!(cache.matches_file(
            Path::new(r"C:\Users\A\AppData\Local\Google\Chrome\User Data\Default\CACHE\DaTa_0"),
            "application/octet-stream",
            5
        ));
        assert!(cache.matches_file(
            Path::new("/Users/a/Library/Caches/com.apple.Safari/CACHE.DB"),
            "application/octet-stream",
            5
        ));
        assert!(cache.matches_file(
            Path::new("/home/a/.CONFIG/CHROMIUM/Default/Cache/DATA_2"),
            "application/octet-stream",
            5
        ));
        assert!(cache.matches_file_in_source(
            Path::new("/evidence/selected-cache/DATA_1"),
            Path::new("DATA_1"),
            "application/octet-stream",
            5,
        ));
        assert!(cache.matches_file_in_source(
            Path::new("/evidence/selected-cache/cache.db"),
            Path::new("cache.db"),
            "application/octet-stream",
            5,
        ));
        assert!(cache.matches_file(
            Path::new("/Users/a/AppData/Local/Mozilla/Firefox/Profiles/p/cache2/index"),
            "application/octet-stream",
            5,
        ));
        assert!(cache.matches_file(
            Path::new("/Documents and Settings/a/Local Settings/Application Data/Mozilla/Firefox/Profiles/p/Cache/_CACHE_MAP_"),
            "application/octet-stream",
            5,
        ));
        assert!(cache.matches_file_in_source(
            Path::new("/evidence/selected-cache/index"),
            Path::new("index"),
            "application/octet-stream",
            5,
        ));
        assert!(!cache.matches_file(
            Path::new("/Users/a/Documents/cache2/index"),
            "application/octet-stream",
            5,
        ));
        assert!(!cache.matches_file(
            Path::new("/Users/a/Documents/Cache/_CACHE_MAP_"),
            "application/octet-stream",
            5,
        ));
        assert!(!cache.matches_file(
            Path::new("/Users/a/Documents/data_0"),
            "application/octet-stream",
            5
        ));
        assert!(!cache.matches_file(
            Path::new("/Users/a/Documents/Cache.db"),
            "application/octet-stream",
            5
        ));
        assert!(!cache.matches_file(
            Path::new("/home/a/.config/chromium/Default/Cache/data_4"),
            "application/octet-stream",
            5
        ));
        assert!(
            cache
                .manifest
                .selectors
                .iter()
                .all(|selector| !selector.case_sensitive)
        );

        let storage = catalog
            .resolve_selection(Some(&["org.martyrdom.browser.storage".into()]), "directory")
            .unwrap()
            .remove(0);
        assert!(storage.matches_file(
            Path::new("Users/A/AppData/Roaming/Mozilla/Firefox/Profiles/x/webappsstore.sqlite"),
            "application/octet-stream",
            5
        ));
        assert!(storage.matches_file(
            Path::new("Users/A/Library/Safari/LocalStorage/example.localstorage"),
            "application/octet-stream",
            5
        ));
        assert!(!storage.matches_file(
            Path::new("Users/A/Documents/webappsstore.sqlite"),
            "application/octet-stream",
            5
        ));
        assert!(
            storage
                .manifest
                .selectors
                .iter()
                .any(|selector| { selector.path_contains.is_some() && !selector.case_sensitive })
        );

        let extensions = catalog
            .resolve_selection(
                Some(&["org.martyrdom.browser.extensions".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        assert!(extensions.matches_file(
            Path::new("Default/Extensions/abcdefghijklmnop/1.0/manifest.json"),
            "application/json",
            5
        ));
        assert!(extensions.matches_file(
            Path::new("Safari/Example.safariextension/Info.plist"),
            "application/xml",
            5
        ));
        assert!(!extensions.matches_file(
            Path::new("Documents/manifest.json"),
            "application/json",
            5
        ));

        let state = catalog
            .resolve_selection(Some(&["org.martyrdom.browser.state".into()]), "directory")
            .unwrap()
            .remove(0);
        assert!(state.matches_file(
            Path::new("Users/A/Library/Application Support/Google/Chrome/Default/Preferences"),
            "application/json",
            5
        ));
        assert!(state.matches_file(
            Path::new("Users/A/.config/chromium/Default/TransportSecurity"),
            "application/octet-stream",
            5
        ));
        assert!(!state.matches_file(
            Path::new("Users/A/Documents/Preferences"),
            "application/json",
            5
        ));
    }

    #[test]
    fn chromium_modern_sessions_are_prefix_and_path_guarded() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let definition = catalog
            .resolve_selection(
                Some(&["org.martyrdom.browser.chromium".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);

        assert!(definition.matches_file(
            Path::new(r"Users\A\AppData\Local\Chromium\User Data\Default\SeSsIoNs\sEsSiOn_123"),
            "application/octet-stream",
            5
        ));
        assert!(definition.matches_file(
            Path::new("/home/A/.CONFIG/CHROMIUM/Default/SESSIONS/TaBs_456"),
            "application/octet-stream",
            5
        ));
        assert!(definition.matches_file_in_source(
            Path::new("/selected/profile/Sessions/Session_789"),
            Path::new("Sessions/Session_789"),
            "application/octet-stream",
            5,
        ));
        assert!(!definition.matches_file(
            Path::new("/Users/A/Documents/Sessions/Session_123"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file(
            Path::new("/home/A/.config/chromium/Default/NotSessions/Session_123"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file(
            Path::new("/home/A/.config/chromium/Default/Sessions/NotSession_123"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file_in_source(
            Path::new("/selected/profile/extra/Sessions/Session_123"),
            Path::new("extra/Sessions/Session_123"),
            "application/octet-stream",
            5,
        ));
    }

    #[test]
    fn firefox_selectors_are_profile_scoped_and_backup_sessions_are_path_guarded() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let definition = catalog
            .resolve_selection(Some(&["org.martyrdom.browser.firefox".into()]), "directory")
            .unwrap()
            .remove(0);

        for path in [
            r"Users\A\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\PLACES.SQLITE",
            "/home/a/.mozilla/firefox/x.default-release/cookies.sqlite",
            "/Users/a/Library/Application Support/Firefox/Profiles/x.default/prefs.js",
        ] {
            assert!(definition.matches_file(Path::new(path), "application/octet-stream", 5));
        }
        assert!(definition.matches_file(
            Path::new(r"Users\A\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\SESSIONSTORE-BACKUPS\Recovery.JSONLZ4"),
            "application/octet-stream",
            5
        ));
        assert!(definition.matches_file(
            Path::new(
                "/home/a/.mozilla/firefox/x.default/sessionstore-backups/UPGRADE.JSONLZ4-20261210"
            ),
            "application/octet-stream",
            5
        ));
        assert!(definition.matches_file_in_source(
            Path::new("/selected/arbitrary-profile/places.sqlite"),
            Path::new("places.sqlite"),
            "application/octet-stream",
            5,
        ));
        assert!(definition.matches_file_in_source(
            Path::new("/selected/arbitrary-profile/sessionstore-backups/previous.jsonlz4"),
            Path::new("sessionstore-backups/previous.jsonlz4"),
            "application/octet-stream",
            5,
        ));
        assert!(!definition.matches_file(
            Path::new("/home/a/Documents/places.sqlite"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file(
            Path::new("/home/a/.mozilla/firefox/x.default/recovery.jsonlz4"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file_in_source(
            Path::new("/selected/arbitrary-profile/nested/places.sqlite"),
            Path::new("nested/places.sqlite"),
            "application/octet-stream",
            5,
        ));
    }

    #[test]
    fn safari_selectors_require_known_locations_or_a_direct_source_root() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let definition = catalog
            .resolve_selection(Some(&["org.martyrdom.browser.safari".into()]), "directory")
            .unwrap()
            .remove(0);

        for path in [
            "/Users/a/Library/Safari/HiStOrY.Db",
            "/Users/a/Library/Containers/com.apple.Safari/Data/Library/Safari/FREQUENTLYVISITEDSITES.PLIST",
            "/Users/a/Library/Cookies/Cookies.binarycookies",
            "/Users/a/Library/Preferences/com.apple.Safari.plist",
        ] {
            assert!(definition.matches_file(Path::new(path), "application/octet-stream", 5));
        }
        assert!(definition.matches_file_in_source(
            Path::new("/selected/safari-profile/SafariTabs.db"),
            Path::new("SafariTabs.db"),
            "application/octet-stream",
            5,
        ));
        assert!(!definition.matches_file(
            Path::new("/Users/a/Documents/History.db"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file(
            Path::new("/Users/a/Documents/Bookmarks.plist"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file_in_source(
            Path::new("/selected/safari-profile/nested/CloudTabs.db"),
            Path::new("nested/CloudTabs.db"),
            "application/octet-stream",
            5,
        ));
    }

    #[test]
    fn path_suffix_and_explicit_case_policy_are_honored() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let mut definition = catalog
            .resolve_selection(
                Some(&["org.martyrdom.browser.chromium".into()]),
                "directory",
            )
            .unwrap()
            .remove(0);
        definition.manifest.selectors = vec![
            serde_json::from_value(serde_json::json!({
                "basename": "data.sqlite",
                "pathContains": "/storage/default/",
                "pathSuffix": "/ls/data.sqlite",
                "caseSensitive": false,
                "maximumBytes": 1024
            }))
            .unwrap(),
        ];

        assert!(definition.matches_file(
            Path::new(r"Profile\Storage\Default\https+++example.test\LS\DATA.SQLITE"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file(
            Path::new(r"Profile\Storage\Default\https+++example.test\idb\data.sqlite"),
            "application/octet-stream",
            5
        ));

        definition.manifest.selectors = vec![
            serde_json::from_value(serde_json::json!({
                "basename": "webappsstore.sqlite",
                "pathContains": "/Mozilla/Firefox/Profiles/",
                "caseSensitive": false
            }))
            .unwrap(),
        ];
        assert!(definition.matches_file(
            Path::new(r"Mozilla\Firefox\Profiles\X.DEFAULT\WEBAPPSSTORE.SQLITE"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file(
            Path::new(r"NotMozilla\Firefox\Profiles\X.DEFAULT\webappsstore.sqlite"),
            "application/octet-stream",
            5
        ));

        definition.manifest.selectors = vec![
            serde_json::from_value(serde_json::json!({
                "basename": "History"
            }))
            .unwrap(),
        ];
        assert!(definition.matches_file(
            Path::new("Default/History"),
            "application/octet-stream",
            5
        ));
        assert!(!definition.matches_file(
            Path::new("Default/history"),
            "application/octet-stream",
            5
        ));
    }

    #[test]
    fn selector_validation_requires_a_bounded_literal_constraint() {
        let selector: InputSelector = serde_json::from_value(serde_json::json!({
            "maximumBytes": 1024
        }))
        .unwrap();
        assert!(matches!(
            selector.validate("test"),
            Err(AppError::Internal(_))
        ));

        let selector: InputSelector = serde_json::from_value(serde_json::json!({
            "basenamePrefix": ""
        }))
        .unwrap();
        assert!(matches!(
            selector.validate("test"),
            Err(AppError::Internal(_))
        ));

        let selector: InputSelector = serde_json::from_value(serde_json::json!({
            "pathContains": "x".repeat(MAX_SELECTOR_PATH_BYTES + 1)
        }))
        .unwrap();
        assert!(matches!(
            selector.validate("test"),
            Err(AppError::Internal(_))
        ));

        let selector: InputSelector = serde_json::from_value(serde_json::json!({
            "basename": "History",
            "sourceRootMaxDepth": 2
        }))
        .unwrap();
        assert!(matches!(
            selector.validate("test"),
            Err(AppError::Internal(_))
        ));

        let selector: InputSelector = serde_json::from_value(serde_json::json!({
            "basename": "History",
            "sourceRootOnly": true,
            "sourceRootMaxDepth": 33
        }))
        .unwrap();
        assert!(matches!(
            selector.validate("test"),
            Err(AppError::Internal(_))
        ));

        let selector: InputSelector = serde_json::from_value(serde_json::json!({
            "basename": "History",
            "pathContainsAny": vec!["/browser/"; 33]
        }))
        .unwrap();
        assert!(matches!(
            selector.validate("test"),
            Err(AppError::Internal(_))
        ));

        assert!(
            serde_json::from_value::<InputSelector>(serde_json::json!({
                "basenamePrefx": "Session_"
            }))
            .is_err()
        );
    }

    #[test]
    fn batch2_recovery_techniques_are_registered_default_off_with_expected_policy() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (id, package, executable, category, platform) in [
            (
                "org.martyrdom.remote.winscp-recovery",
                "winscp-recovery",
                "martyrdom-winscp-recovery",
                "Recent Activity",
                "windows",
            ),
            (
                "org.martyrdom.remote.mremoteng-recovery",
                "mremoteng-recovery",
                "martyrdom-mremoteng-recovery",
                "Recent Activity",
                "windows",
            ),
            (
                "org.martyrdom.cloud.rclone-recovery",
                "rclone-recovery",
                "martyrdom-rclone-recovery",
                "Recent Activity",
                "cross-platform",
            ),
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap_or_else(|| panic!("missing technique {id}"));
            assert!(!summary.enabled_by_default, "{id} must be default-off");
            assert_eq!(summary.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(
                !defaults.iter().any(|definition| definition.manifest.id == id),
                "{id} must not be selected by default"
            );
            let def = catalog.definitions.get(id).unwrap();
            assert_eq!(def.package_directory.file_name().unwrap(), package);
            assert_eq!(def.manifest.executable, vec![executable.to_owned()]);
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "disk-image")
                    .is_ok()
            );
        }

        let winscp = catalog
            .definitions
            .get("org.martyrdom.remote.winscp-recovery")
            .unwrap();
        assert!(winscp.matches_file(
            Path::new("Users/alice/AppData/Roaming/WinSCP.ini"),
            "text/plain",
            2048,
        ));
        assert!(winscp.matches_file(
            Path::new("Users/alice/NTUSER.DAT"),
            "application/octet-stream",
            4096,
        ));

        let mremoteng = catalog
            .definitions
            .get("org.martyrdom.remote.mremoteng-recovery")
            .unwrap();
        assert!(mremoteng.matches_file(
            Path::new("Users/alice/AppData/Roaming/mRemoteNG/confCons.xml"),
            "application/xml",
            2048,
        ));

        let rclone = catalog
            .definitions
            .get("org.martyrdom.cloud.rclone-recovery")
            .unwrap();
        assert!(rclone.matches_file(
            Path::new("home/alice/.config/rclone/rclone.conf"),
            "text/plain",
            1024,
        ));
    }

    #[test]
    fn batch3_recovery_techniques_register_default_off_with_expected_metadata() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (id, package, executable, category, platform) in [
            (
                "org.martyrdom.chat.telegram-tdata-recovery",
                "telegram-tdata-recovery",
                "martyrdom-telegram-tdata-recovery",
                "Communications",
                "cross-platform",
            ),
            (
                "org.martyrdom.chat.whatsapp-crypt-recovery",
                "whatsapp-crypt-recovery",
                "martyrdom-whatsapp-crypt-recovery",
                "Communications",
                "cross-platform",
            ),
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap_or_else(|| panic!("missing technique {id}"));
            assert!(!summary.enabled_by_default, "{id} must be default-off");
            assert_eq!(summary.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(
                !defaults.iter().any(|definition| definition.manifest.id == id),
                "{id} must not be selected by default"
            );
            let def = catalog.definitions.get(id).unwrap();
            assert_eq!(def.package_directory.file_name().unwrap(), package);
            assert_eq!(def.manifest.executable, vec![executable.to_owned()]);
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "disk-image")
                    .is_ok()
            );
        }

        let telegram = catalog
            .definitions
            .get("org.martyrdom.chat.telegram-tdata-recovery")
            .unwrap();
        assert!(telegram.matches_file(
            Path::new("Users/alice/AppData/Roaming/Telegram Desktop/tdata/key_datas"),
            "application/octet-stream",
            1024,
        ));
        assert!(telegram.matches_file_in_source(
            Path::new("key_datas"),
            Path::new("key_datas"),
            "application/octet-stream",
            1024,
        ));

        let whatsapp = catalog
            .definitions
            .get("org.martyrdom.chat.whatsapp-crypt-recovery")
            .unwrap();
        assert!(whatsapp.matches_file(
            Path::new("sdcard/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt14"),
            "application/octet-stream",
            4096,
        ));
        assert!(whatsapp.matches_file(
            Path::new("sdcard/Android/media/com.whatsapp/WhatsApp/Databases/wa.db.crypt15"),
            "application/octet-stream",
            4096,
        ));
        assert!(
            execution_priority("org.martyrdom.chat.whatsapp-crypt-recovery")
                < execution_priority("org.martyrdom.chat.whatsapp")
        );
    }

    #[test]
    fn batch5_recovery_techniques_register_default_off_with_expected_metadata() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (id, package, executable, category, platform) in [
            (
                "org.martyrdom.cloud.onedrive-odl-recovery",
                "onedrive-odl-recovery",
                "martyrdom-onedrive-odl-recovery",
                "Recent Activity",
                "cross-platform",
            ),
            (
                "org.martyrdom.remote.rdcman-recovery",
                "rdcman-recovery",
                "martyrdom-rdcman-recovery",
                "Recent Activity",
                "windows",
            ),
            (
                "org.martyrdom.remote.filezilla-recovery",
                "filezilla-recovery",
                "martyrdom-filezilla-recovery",
                "Recent Activity",
                "cross-platform",
            ),
            (
                "org.martyrdom.cloud.cli-credentials",
                "cli-credentials-recovery",
                "martyrdom-cli-credentials-recovery",
                "Security",
                "cross-platform",
            ),
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap_or_else(|| panic!("missing technique {id}"));
            assert!(!summary.enabled_by_default, "{id} must be default-off");
            assert_eq!(summary.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(
                !defaults.iter().any(|definition| definition.manifest.id == id),
                "{id} must not be selected by default"
            );
            let def = catalog.definitions.get(id).unwrap();
            assert_eq!(def.package_directory.file_name().unwrap(), package);
            assert_eq!(def.manifest.executable, vec![executable.to_owned()]);
            assert!(
                !def.description.contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "disk-image")
                    .is_ok()
            );
        }

        let onedrive = catalog
            .definitions
            .get("org.martyrdom.cloud.onedrive-odl-recovery")
            .unwrap();
        assert!(onedrive.matches_file(
            Path::new("Users/alice/AppData/Local/Microsoft/OneDrive/logs/Business1/SyncEngine.odl"),
            "application/octet-stream",
            4096,
        ));
        assert!(onedrive.matches_file(
            Path::new("Users/alice/AppData/Local/Microsoft/OneDrive/logs/Personal/SyncEngine.odlgz"),
            "application/gzip",
            4096,
        ));

        let rdcman = catalog
            .definitions
            .get("org.martyrdom.remote.rdcman-recovery")
            .unwrap();
        assert!(rdcman.matches_file(
            Path::new("Users/alice/Documents/Servers.rdg"),
            "application/xml",
            2048,
        ));

        let filezilla = catalog
            .definitions
            .get("org.martyrdom.remote.filezilla-recovery")
            .unwrap();
        assert!(filezilla.matches_file(
            Path::new("Users/alice/AppData/Roaming/FileZilla/sitemanager.xml"),
            "application/xml",
            2048,
        ));
        assert!(filezilla.matches_file(
            Path::new("Users/alice/AppData/Roaming/FileZilla/queue.sqlite3"),
            "application/x-sqlite3",
            4096,
        ));

        let cli_creds = catalog
            .definitions
            .get("org.martyrdom.cloud.cli-credentials")
            .unwrap();
        assert!(cli_creds.matches_file(
            Path::new("Users/alice/.azure/msal_token_cache.bin"),
            "application/octet-stream",
            4096,
        ));
        assert!(cli_creds.matches_file(
            Path::new("home/alice/.aws/credentials"),
            "text/plain",
            1024,
        ));
        assert!(cli_creds.matches_file(
            Path::new("home/alice/.kube/config"),
            "text/plain",
            2048,
        ));
        assert!(cli_creds.matches_file(
            Path::new("Users/alice/AppData/Roaming/MobaXterm/MobaXterm.ini"),
            "text/plain",
            2048,
        ));
        assert!(cli_creds.matches_file(
            Path::new("Users/alice/NTUSER.DAT"),
            "application/octet-stream",
            8192,
        ));
    }

    #[test]
    fn batch6_techniques_register_default_off_with_expected_policy_and_priority() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (id, package, executable, category, platform, expected_priority) in [
            (
                "org.martyrdom.windows.rdp-bitmap-cache",
                "windows-rdp-bitmap-cache",
                "martyrdom-windows-rdp-bitmap-cache",
                "Windows",
                "windows",
                10u8,
            ),
            (
                "org.martyrdom.windows.bits",
                "windows-bits",
                "martyrdom-windows-bits",
                "Windows",
                "windows",
                50u8,
            ),
            (
                "org.martyrdom.windows.wmi-repository",
                "windows-wmi-repository",
                "martyrdom-windows-wmi-repository",
                "Windows",
                "windows",
                50u8,
            ),
            (
                "org.martyrdom.chat.teams-v2",
                "teams-v2-artifacts",
                "martyrdom-teams-v2-artifacts",
                "Communications",
                "windows",
                50u8,
            ),
            (
                "org.martyrdom.chat.zoom-decrypted",
                "zoom-decrypted-parser",
                "martyrdom-zoom-decrypted-parser",
                "Communications",
                "cross-platform",
                50u8,
            ),
            (
                "org.martyrdom.windows.powershell-history",
                "windows-powershell-history",
                "martyrdom-windows-powershell-history",
                "Windows",
                "windows",
                50u8,
            ),
            (
                "org.martyrdom.office.onenote",
                "onenote-artifacts",
                "martyrdom-onenote-artifacts",
                "File Analysis",
                "cross-platform",
                50u8,
            ),
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap_or_else(|| panic!("missing technique {id}"));
            assert!(!summary.enabled_by_default, "{id} must be default-off");
            assert_eq!(summary.category, category);
            assert_eq!(technique_platform(id), platform);
            assert_eq!(execution_priority(id), expected_priority);
            assert!(
                !defaults.iter().any(|definition| definition.manifest.id == id),
                "{id} must not be selected by default"
            );
            let def = catalog.definitions.get(id).unwrap();
            assert_eq!(def.package_directory.file_name().unwrap(), package);
            assert_eq!(def.manifest.executable, vec![executable.to_owned()]);
            assert!(
                !def.description.contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "disk-image")
                    .is_ok()
            );
        }

        // RDP bitmap cache (priority 10) runs ahead of hash lookup (20) and image parsers (50).
        // Zoom native decryptor (priority 5) runs ahead of zoom-decrypted-parser (50).
        let ordered = catalog
            .resolve_selection(
                Some(&[
                    "org.martyrdom.chat.zoom-decrypted".into(),
                    "org.martyrdom.picture.analyzer".into(),
                    "org.martyrdom.hash.lookup".into(),
                    "org.martyrdom.windows.rdp-bitmap-cache".into(),
                    "org.martyrdom.chat.zoom-native-db".into(),
                ]),
                "directory",
            )
            .unwrap();
        assert_eq!(
            ordered
                .iter()
                .map(|d| d.manifest.id.as_str())
                .collect::<Vec<_>>(),
            [
                "org.martyrdom.chat.zoom-native-db",
                "org.martyrdom.windows.rdp-bitmap-cache",
                "org.martyrdom.hash.lookup",
                "org.martyrdom.chat.zoom-decrypted",
                "org.martyrdom.picture.analyzer",
            ]
        );
    }

    #[test]
    fn batch7_enterprise_ir_techniques_are_registered_default_off_and_identity_bound() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (id, package, executable, category, platform, expected_priority) in [
            (
                "org.martyrdom.windows.defender-quarantine",
                "windows-defender-quarantine",
                "martyrdom-windows-defender-quarantine",
                "Windows",
                "windows",
                10u8,
            ),
            (
                "org.martyrdom.windows.pca-wer",
                "windows-pca-wer",
                "martyrdom-windows-pca-wer",
                "Windows",
                "windows",
                50u8,
            ),
            (
                "org.martyrdom.windows.cryptnet-cache",
                "windows-cryptnet-cache",
                "martyrdom-windows-cryptnet-cache",
                "Windows",
                "windows",
                50u8,
            ),
            (
                "org.martyrdom.mail.outlook-autocomplete",
                "outlook-autocomplete",
                "martyrdom-outlook-autocomplete",
                "Communications",
                "windows",
                50u8,
            ),
            (
                "org.martyrdom.remote.rmm-vnc",
                "rmm-vnc-artifacts",
                "martyrdom-rmm-vnc-artifacts",
                "Recent Activity",
                "windows",
                50u8,
            ),
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap_or_else(|| panic!("missing technique {id}"));
            assert!(!summary.enabled_by_default, "{id} must be default-off");
            assert_eq!(summary.category, category);
            assert_eq!(technique_platform(id), platform);
            assert_eq!(execution_priority(id), expected_priority);
            assert!(
                !defaults.iter().any(|definition| definition.manifest.id == id),
                "{id} must not be selected by default"
            );
            let def = catalog.definitions.get(id).unwrap();
            assert_eq!(def.package_directory.file_name().unwrap(), package);
            assert_eq!(def.manifest.executable, vec![executable.to_owned()]);
            assert!(
                !def.description.contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "disk-image")
                    .is_ok()
            );
        }

        // Defender quarantine (priority 10) runs ahead of hash lookup (20) and YARA (50).
        let ordered = catalog
            .resolve_selection(
                Some(&[
                    "org.martyrdom.yara.analyzer".into(),
                    "org.martyrdom.hash.lookup".into(),
                    "org.martyrdom.windows.defender-quarantine".into(),
                ]),
                "directory",
            )
            .unwrap();
        assert_eq!(
            ordered
                .iter()
                .map(|d| d.manifest.id.as_str())
                .collect::<Vec<_>>(),
            [
                "org.martyrdom.windows.defender-quarantine",
                "org.martyrdom.hash.lookup",
                "org.martyrdom.yara.analyzer",
            ]
        );
    }

    #[test]
    fn batch9_techniques_are_registered_default_off_and_identity_bound() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (id, package, executable, category, platform) in [
            (
                "org.martyrdom.ai.ide-artifacts",
                "ai-ide-artifacts",
                "martyrdom-ai-ide-artifacts",
                "Recent Activity",
                "cross-platform",
            ),
            (
                "org.martyrdom.dev.jetbrains",
                "jetbrains-artifacts",
                "martyrdom-jetbrains-artifacts",
                "Recent Activity",
                "cross-platform",
            ),
            (
                "org.martyrdom.dev.api-clients",
                "api-client-artifacts",
                "martyrdom-api-client-artifacts",
                "Security",
                "cross-platform",
            ),
            (
                "org.martyrdom.office.notes-apps",
                "notes-apps-artifacts",
                "martyrdom-notes-apps-artifacts",
                "File Analysis",
                "cross-platform",
            ),
            (
                "org.martyrdom.network.vpn-clients",
                "vpn-client-artifacts",
                "martyrdom-vpn-client-artifacts",
                "Network",
                "cross-platform",
            ),
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap_or_else(|| panic!("missing technique {id}"));
            assert!(!summary.enabled_by_default, "{id} must be default-off");
            assert_eq!(summary.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(
                !defaults.iter().any(|definition| definition.manifest.id == id),
                "{id} must not be selected by default"
            );
            let def = catalog.definitions.get(id).unwrap();
            assert_eq!(def.package_directory.file_name().unwrap(), package);
            assert_eq!(def.manifest.executable, vec![executable.to_owned()]);
            assert!(
                !def.description.contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "disk-image")
                    .is_ok()
            );
        }
    }

    #[test]
    fn batch10_techniques_are_registered_default_off_and_identity_bound() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (id, package, executable, category, platform) in [
            (
                "org.martyrdom.macos.unified-logs",
                "macos-unified-logs",
                "martyrdom-macos-unified-logs",
                "macOS",
                "macos",
            ),
            (
                "org.martyrdom.macos.spotlight",
                "macos-spotlight",
                "martyrdom-macos-spotlight",
                "macOS",
                "macos",
            ),
            (
                "org.martyrdom.linux.auditd",
                "linux-auditd",
                "martyrdom-linux-auditd",
                "Linux",
                "linux",
            ),
            (
                "org.martyrdom.linux.shell-history",
                "linux-shell-ssh-history",
                "martyrdom-linux-shell-ssh-history",
                "Linux",
                "cross-platform",
            ),
            (
                "org.martyrdom.server.web-container-logs",
                "web-server-container-logs",
                "martyrdom-web-server-container-logs",
                "Network",
                "cross-platform",
            ),
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap_or_else(|| panic!("missing technique {id}"));
            assert!(!summary.enabled_by_default, "{id} must be default-off");
            assert_eq!(summary.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(
                !defaults.iter().any(|definition| definition.manifest.id == id),
                "{id} must not be selected by default"
            );
            let def = catalog.definitions.get(id).unwrap();
            assert_eq!(def.package_directory.file_name().unwrap(), package);
            assert_eq!(def.manifest.executable, vec![executable.to_owned()]);
            assert!(
                !def.description.contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "disk-image")
                    .is_ok()
            );
        }
    }

    #[test]
    fn batch11_techniques_are_registered_default_off_and_identity_bound() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let summaries = catalog.summaries();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (id, package, executable, category, platform) in [
            (
                "org.martyrdom.chat.live-caches",
                "live-chat-caches",
                "martyrdom-live-chat-caches",
                "Communications",
                "cross-platform",
            ),
            (
                "org.martyrdom.network.captures",
                "network-capture-artifacts",
                "martyrdom-network-capture-artifacts",
                "Network",
                "cross-platform",
            ),
            (
                "org.martyrdom.geolocation.history",
                "location-fitness-artifacts",
                "martyrdom-location-fitness-artifacts",
                "Geolocation",
                "cross-platform",
            ),
            (
                "org.martyrdom.app.gaming",
                "gaming-artifacts",
                "martyrdom-gaming-artifacts",
                "Recent Activity",
                "cross-platform",
            ),
        ] {
            let summary = summaries
                .iter()
                .find(|technique| technique.id == id)
                .unwrap_or_else(|| panic!("missing technique {id}"));
            assert!(!summary.enabled_by_default, "{id} must be default-off");
            assert_eq!(summary.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(
                !defaults.iter().any(|definition| definition.manifest.id == id),
                "{id} must not be selected by default"
            );
            let def = catalog.definitions.get(id).unwrap();
            assert_eq!(def.package_directory.file_name().unwrap(), package);
            assert_eq!(def.manifest.executable, vec![executable.to_owned()]);
            assert!(
                !def.description.contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "directory")
                    .is_ok()
            );
            assert!(
                catalog
                    .resolve_selection(Some(&[id.into()]), "disk-image")
                    .is_ok()
            );
        }
    }

    #[test]
    fn batch12_recovery_modules_are_default_off_registered_and_prioritized() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();
        for (package, id, executable, category, platform) in [
            (
                "authenticator-backup-recovery",
                "org.martyrdom.auth.backup-recovery",
                "martyrdom-authenticator-backup-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "password-managers-tier2-recovery",
                "org.martyrdom.password.managers-tier2-recovery",
                "martyrdom-password-managers-tier2-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "desktop-crypto-wallet-recovery",
                "org.martyrdom.crypto.desktop-wallets",
                "martyrdom-desktop-crypto-wallet-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "cloud-vault-recovery",
                "org.martyrdom.cloud.vault-recovery",
                "martyrdom-cloud-vault-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "backup-container-recovery",
                "org.martyrdom.archive.backup-container-recovery",
                "martyrdom-backup-container-recovery",
                "File Analysis",
                "cross-platform",
            ),
            (
                "apple-dmg-recovery",
                "org.martyrdom.apple.dmg-recovery",
                "martyrdom-apple-dmg-recovery",
                "macOS",
                "macos",
            ),
        ] {
            let definition = catalog
                .definitions
                .get(id)
                .unwrap_or_else(|| panic!("missing bundled Batch 12 technique {id}"));
            assert_eq!(definition.package_directory.file_name().unwrap(), package);
            assert_eq!(definition.manifest.executable, vec![executable.to_owned()]);
            assert_eq!(definition.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(!definition.enabled_by_default);
            assert!(definition.supports_source_kind("directory"));
            assert!(definition.supports_source_kind("disk-image"));
            assert!(
                !definition
                    .description
                    .contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(!defaults.iter().any(|d| d.manifest.id == id));
            assert_eq!(
                catalog
                    .resolve_selection(Some(&[id.to_owned()]), "disk-image")
                    .unwrap()
                    .len(),
                1
            );
        }

        // Batch 12 derived-file decryptors execute at priority 5 ahead of embedded extraction and downstream parsers.
        let ordered = catalog
            .resolve_selection(
                Some(&[
                    "org.martyrdom.document.metadata".into(),
                    "org.martyrdom.embedded.extraction".into(),
                    "org.martyrdom.cloud.vault-recovery".into(),
                    "org.martyrdom.archive.backup-container-recovery".into(),
                    "org.martyrdom.apple.dmg-recovery".into(),
                    "org.martyrdom.file.type".into(),
                ]),
                "directory",
            )
            .unwrap();
        assert_eq!(
            ordered
                .iter()
                .map(|d| d.manifest.id.as_str())
                .collect::<Vec<_>>(),
            [
                "org.martyrdom.file.type",
                "org.martyrdom.apple.dmg-recovery",
                "org.martyrdom.archive.backup-container-recovery",
                "org.martyrdom.cloud.vault-recovery",
                "org.martyrdom.embedded.extraction",
                "org.martyrdom.document.metadata",
            ]
        );
    }

    #[test]
    fn batch13_recovery_modules_are_default_off_and_identity_bound() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();
        for (package, id, executable, category, platform) in [
            (
                "mail-client-credentials-recovery",
                "org.martyrdom.mail.credentials-recovery",
                "martyrdom-mail-client-credentials-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "encrypted-notes-chat-recovery",
                "org.martyrdom.notes.encrypted-recovery",
                "martyrdom-encrypted-notes-chat-recovery",
                "File Analysis",
                "cross-platform",
            ),
            (
                "terminal-sftp-credentials-recovery",
                "org.martyrdom.remote.terminal-sftp-recovery",
                "martyrdom-terminal-sftp-credentials-recovery",
                "Security",
                "cross-platform",
            ),
            (
                "enterprise-vpn-rmm-recovery",
                "org.martyrdom.remote.enterprise-vpn-rmm",
                "martyrdom-enterprise-vpn-rmm-recovery",
                "Network",
                "cross-platform",
            ),
            (
                "devops-secrets-recovery",
                "org.martyrdom.dev.devops-secrets-recovery",
                "martyrdom-devops-secrets-recovery",
                "Security",
                "cross-platform",
            ),
        ] {
            let definition = catalog
                .definitions
                .get(id)
                .unwrap_or_else(|| panic!("missing bundled Batch 13 technique {id}"));
            assert_eq!(definition.package_directory.file_name().unwrap(), package);
            assert_eq!(definition.manifest.executable, vec![executable.to_owned()]);
            assert_eq!(definition.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(!definition.enabled_by_default);
            assert!(definition.supports_source_kind("directory"));
            assert!(definition.supports_source_kind("disk-image"));
            assert!(
                !definition
                    .description
                    .contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(!defaults.iter().any(|d| d.manifest.id == id));
            assert_eq!(
                catalog
                    .resolve_selection(Some(&[id.to_owned()]), "disk-image")
                    .unwrap()
                    .len(),
                1
            );
        }
    }

    #[test]
    fn fast_triage_techniques_are_registered_default_off_and_identity_bound() {
        let catalog = TechniqueCatalog::bundled().unwrap();
        let defaults = catalog.resolve_selection(None, "directory").unwrap();

        for (package, id, executable, category, platform) in [
            (
                "windows-notepad-tabstate",
                "org.martyrdom.windows.notepad-tabstate",
                "martyrdom-windows-notepad-tabstate",
                "Windows",
                "windows",
            ),
            (
                "windows-screensketch",
                "org.martyrdom.windows.screensketch",
                "martyrdom-windows-screensketch",
                "Windows",
                "windows",
            ),
            (
                "windows-fast-triage",
                "org.martyrdom.windows.fast-triage",
                "martyrdom-windows-fast-triage",
                "Windows",
                "windows",
            ),
            (
                "editor-sessions",
                "org.martyrdom.editor.sessions",
                "martyrdom-editor-sessions",
                "Recent Activity",
                "cross-platform",
            ),
            (
                "media-player-history",
                "org.martyrdom.media.player-history",
                "martyrdom-media-player-history",
                "Media",
                "cross-platform",
            ),
            (
                "hypervisor-configs",
                "org.martyrdom.vm.configs",
                "martyrdom-hypervisor-configs",
                "Virtual Machines",
                "cross-platform",
            ),
            (
                "network-hosts-tunnels",
                "org.martyrdom.network.hosts-tunnels",
                "martyrdom-network-hosts-tunnels",
                "Network",
                "cross-platform",
            ),
            (
                "macos-recent-items",
                "org.martyrdom.macos.recent-items",
                "martyrdom-macos-recent-items",
                "macOS",
                "macos",
            ),
            (
                "server-service-configs",
                "org.martyrdom.server.configs",
                "martyrdom-server-service-configs",
                "Network",
                "cross-platform",
            ),
            (
                "binary-filename-triage",
                "org.martyrdom.file.binary-filename-triage",
                "martyrdom-binary-filename-triage",
                "File Analysis",
                "cross-platform",
            ),
        ] {
            let definition = catalog
                .definitions
                .get(id)
                .unwrap_or_else(|| panic!("missing bundled fast-triage technique {id}"));
            assert_eq!(definition.package_directory.file_name().unwrap(), package);
            assert_eq!(definition.manifest.executable, vec![executable.to_owned()]);
            assert_eq!(definition.category, category);
            assert_eq!(technique_platform(id), platform);
            assert!(!definition.enabled_by_default);
            assert!(definition.supports_source_kind("directory"));
            assert!(definition.supports_source_kind("disk-image"));
            assert!(
                !definition
                    .description
                    .contains("Explicit selection is required"),
                "{id} failed trusted identity binding"
            );
            assert!(!defaults.iter().any(|d| d.manifest.id == id));
            assert_eq!(
                catalog
                    .resolve_selection(Some(&[id.to_owned()]), "disk-image")
                    .unwrap()
                    .len(),
                1
            );
        }
    }
}
