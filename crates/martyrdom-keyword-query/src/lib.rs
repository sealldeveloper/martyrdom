//! Validated query planning for Martyrdom's Ad Hoc Keyword Search UI.
//!
//! The crate deliberately does not execute searches. It translates examiner
//! intent into bounded candidate queries for `martyrdom-search` and records the
//! authoritative verification and filter intersections that an API adapter must
//! apply before returning results.

use std::collections::BTreeSet;

use martyrdom_search::{
    DocumentKind, KeywordMode, MAX_QUERY_CHARS, MAX_REGEX_CHARS, SearchExpression, SearchField,
    SearchRequest,
};
use regex_syntax::ParserBuilder;
use serde::{Deserialize, Serialize};

pub const MAX_TERMS: usize = 256;
pub const MAX_TERM_CHARS: usize = 512;
pub const MAX_TOTAL_TERM_CHARS: usize = 32 * 1024;
pub const MAX_FILTER_VALUES: usize = 128;
pub const MAX_FILTER_VALUE_CHARS: usize = 256;
pub const MAX_CANDIDATE_REQUESTS: usize = 256;
pub const DEFAULT_PAGE_SIZE: usize = 80;
pub const MAX_PAGE_SIZE: usize = 200;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MatchMode {
    Exact,
    Phrase,
    Substring,
    SafeRegex,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CombineMode {
    Any,
    All,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum TextScope {
    FileText,
    ResultText,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeywordDateRange {
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeywordQuery {
    pub terms: Vec<String>,
    pub mode: MatchMode,
    pub combine: CombineMode,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub whole_word: bool,
    pub scopes: BTreeSet<TextScope>,
    #[serde(default)]
    pub data_source_ids: Vec<String>,
    #[serde(default)]
    pub type_filters: Vec<String>,
    pub date: KeywordDateRange,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlanInput {
    pub case_id: String,
    pub query: KeywordQuery,
    pub page_size: Option<usize>,
    pub snippet_chars: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthoritativeFilters {
    pub type_filters: Vec<String>,
    pub date: KeywordDateRange,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerificationPlan {
    /// Literal or regex checks must run against the authoritative indexed field,
    /// never only the stored snippet preview.
    pub required: bool,
    pub case_sensitive: bool,
    pub whole_word: bool,
    pub literal_substring: bool,
    pub terms: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeywordQueryPlan {
    pub schema_version: String,
    pub candidate_requests: Vec<SearchRequest>,
    pub candidate_combine: CombineMode,
    pub authoritative_filters: AuthoritativeFilters,
    pub verification: VerificationPlan,
    pub fingerprint: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("case ID is required")]
    MissingCaseId,
    #[error("at least one keyword is required")]
    MissingTerms,
    #[error("at least one text scope is required")]
    MissingScope,
    #[error("too many keywords; maximum is {MAX_TERMS}")]
    TooManyTerms,
    #[error("keyword {index} exceeds {MAX_TERM_CHARS} characters")]
    TermTooLong { index: usize },
    #[error("combined keyword text exceeds {MAX_TOTAL_TERM_CHARS} characters")]
    TermsTooLarge,
    #[error("safe regex {index} is invalid: {message}")]
    InvalidRegex { index: usize, message: String },
    #[error("safe regex {index} exceeds {MAX_REGEX_CHARS} characters")]
    RegexTooLong { index: usize },
    #[error("substring keyword {index} has no searchable token anchor")]
    UnanchoredSubstring { index: usize },
    #[error("filter contains too many values")]
    TooManyFilterValues,
    #[error("filter value exceeds {MAX_FILTER_VALUE_CHARS} characters")]
    FilterValueTooLong,
    #[error("date range is invalid")]
    InvalidDateRange,
    #[error("query expands to too many candidate requests")]
    TooManyCandidateRequests,
    #[error("query serialization failed: {0}")]
    Serialization(String),
}

pub type Result<T> = std::result::Result<T, PlanError>;

pub fn plan(input: PlanInput) -> Result<KeywordQueryPlan> {
    let case_id = input.case_id.trim();
    if case_id.is_empty() {
        return Err(PlanError::MissingCaseId);
    }
    let query = normalize_query(input.query)?;
    let fields = fields_for_scopes(&query.scopes);
    let kinds = kinds_for_scopes(&query.scopes);
    let page_size = input
        .page_size
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_PAGE_SIZE);
    let snippet_chars = input.snippet_chars.map(|value| value.clamp(64, 320));
    let mut warnings = Vec::new();

    let (expressions, verification_required, literal_substring) = match query.mode {
        MatchMode::Phrase => {
            let expressions = query
                .terms
                .iter()
                .map(|term| SearchExpression::Exact {
                    phrase: term.clone(),
                })
                .collect::<Vec<_>>();
            (expressions, query.case_sensitive || query.whole_word, false)
        }
        MatchMode::Exact => {
            let expressions = query
                .terms
                .iter()
                .map(|term| SearchExpression::Exact {
                    phrase: term.clone(),
                })
                .collect::<Vec<_>>();
            warnings.push("Exact matching uses Tantivy phrase candidates followed by authoritative literal verification.".into());
            (expressions, true, true)
        }
        MatchMode::Substring => {
            let mut expressions = Vec::with_capacity(query.terms.len());
            for (index, term) in query.terms.iter().enumerate() {
                let anchor = longest_token(term).ok_or(PlanError::UnanchoredSubstring { index })?;
                expressions.push(SearchExpression::Keyword {
                    terms: vec![anchor],
                    mode: KeywordMode::All,
                });
            }
            warnings.push("Substring matching uses bounded token candidates and must verify the authoritative field text.".into());
            (expressions, true, true)
        }
        MatchMode::SafeRegex => {
            let expressions = query
                .terms
                .iter()
                .map(|pattern| SearchExpression::Regex {
                    pattern: pattern.clone(),
                })
                .collect::<Vec<_>>();
            warnings.push("Safe regex is evaluated over indexed Tantivy terms, not arbitrary binary bytes or cross-token text.".into());
            (expressions, query.case_sensitive || query.whole_word, false)
        }
    };

    if expressions.len() > MAX_CANDIDATE_REQUESTS {
        return Err(PlanError::TooManyCandidateRequests);
    }
    if query.case_sensitive {
        warnings.push("Case-sensitive results require verification against authoritative text because the default index is case-folded.".into());
    }
    if query.whole_word {
        warnings.push("Word boundaries are verified against authoritative Unicode text, not inferred from snippets.".into());
    }
    if !query.type_filters.is_empty() || query.date.from.is_some() || query.date.to.is_some() {
        warnings.push("Type and date filters are intersected by the API with the search snapshot; Tantivy snippets are not used as filter evidence.".into());
    }

    let candidate_requests = expressions
        .into_iter()
        .map(|expression| SearchRequest {
            case_id: case_id.to_owned(),
            expression,
            fields: fields.clone(),
            data_source_ids: query.data_source_ids.clone(),
            kinds: kinds.clone(),
            cursor: None,
            page_size: Some(page_size),
            snippet_chars,
        })
        .collect::<Vec<_>>();

    let verification = VerificationPlan {
        required: verification_required,
        case_sensitive: query.case_sensitive,
        whole_word: query.whole_word,
        literal_substring,
        terms: query.terms.clone(),
    };
    let authoritative_filters = AuthoritativeFilters {
        type_filters: query.type_filters.clone(),
        date: query.date.clone(),
    };
    let fingerprint_payload = serde_json::to_vec(&(
        &candidate_requests,
        query.combine,
        &authoritative_filters,
        &verification,
    ))
    .map_err(|error| PlanError::Serialization(error.to_string()))?;
    let fingerprint = blake3::hash(&fingerprint_payload).to_hex().to_string();

    Ok(KeywordQueryPlan {
        schema_version: "martyrdom.keyword-query-plan/v1".into(),
        candidate_requests,
        candidate_combine: query.combine,
        authoritative_filters,
        verification,
        fingerprint,
        warnings,
    })
}

pub fn normalize_query(mut query: KeywordQuery) -> Result<KeywordQuery> {
    if query.scopes.is_empty() {
        return Err(PlanError::MissingScope);
    }
    if query.terms.len() > MAX_TERMS {
        return Err(PlanError::TooManyTerms);
    }
    query.terms = query
        .terms
        .into_iter()
        .map(|term| term.replace(['\0', '\r'], "").trim().to_owned())
        .filter(|term| !term.is_empty())
        .collect();
    let mut seen = BTreeSet::new();
    query.terms.retain(|term| seen.insert(term.clone()));
    if query.terms.is_empty() {
        return Err(PlanError::MissingTerms);
    }
    if query.terms.len() > MAX_TERMS {
        return Err(PlanError::TooManyTerms);
    }
    let mut total = 0usize;
    for (index, term) in query.terms.iter().enumerate() {
        let chars = term.chars().count();
        if chars > MAX_TERM_CHARS {
            return Err(PlanError::TermTooLong { index });
        }
        total = total.saturating_add(chars);
        if query.mode == MatchMode::SafeRegex {
            if chars > MAX_REGEX_CHARS {
                return Err(PlanError::RegexTooLong { index });
            }
            validate_regex(index, term)?;
        } else if chars > MAX_QUERY_CHARS {
            return Err(PlanError::TermTooLong { index });
        }
    }
    if total > MAX_TOTAL_TERM_CHARS {
        return Err(PlanError::TermsTooLarge);
    }
    query.data_source_ids = normalize_filter(query.data_source_ids)?;
    query.type_filters = normalize_filter(query.type_filters)?;
    query.date.from = normalize_date(query.date.from)?;
    query.date.to = normalize_date(query.date.to)?;
    if let (Some(from), Some(to)) = (&query.date.from, &query.date.to) {
        if from > to {
            return Err(PlanError::InvalidDateRange);
        }
    }
    Ok(query)
}

fn validate_regex(index: usize, pattern: &str) -> Result<()> {
    if pattern.contains('\n') || pattern.contains('\r') {
        return Err(PlanError::InvalidRegex {
            index,
            message: "line breaks are not allowed".into(),
        });
    }
    ParserBuilder::new()
        .unicode(true)
        .nest_limit(32)
        .build()
        .parse(pattern)
        .map(|_| ())
        .map_err(|error| PlanError::InvalidRegex {
            index,
            message: error.to_string(),
        })
}

fn normalize_filter(values: Vec<String>) -> Result<Vec<String>> {
    if values.len() > MAX_FILTER_VALUES {
        return Err(PlanError::TooManyFilterValues);
    }
    let mut normalized = BTreeSet::new();
    for value in values {
        let value = value.trim();
        if value.chars().count() > MAX_FILTER_VALUE_CHARS {
            return Err(PlanError::FilterValueTooLong);
        }
        if !value.is_empty() {
            normalized.insert(value.to_owned());
        }
    }
    Ok(normalized.into_iter().collect())
}

fn normalize_date(value: Option<String>) -> Result<Option<String>> {
    let Some(value) = value else { return Ok(None) };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let valid = value.len() >= 20
        && value.contains('T')
        && (value.ends_with('Z')
            || value.as_bytes().get(value.len().saturating_sub(6)) == Some(&b'+')
            || value.as_bytes().get(value.len().saturating_sub(6)) == Some(&b'-'));
    if !valid {
        return Err(PlanError::InvalidDateRange);
    }
    Ok(Some(value.to_owned()))
}

fn fields_for_scopes(scopes: &BTreeSet<TextScope>) -> Vec<SearchField> {
    let mut fields = Vec::new();
    if scopes.contains(&TextScope::FileText) {
        fields.extend([
            SearchField::Filename,
            SearchField::Path,
            SearchField::ExtractedText,
        ]);
    }
    if scopes.contains(&TextScope::ResultText) {
        fields.extend([
            SearchField::ExtractedText,
            SearchField::BrowserUrl,
            SearchField::BrowserDomain,
            SearchField::BrowserTitle,
            SearchField::BrowserValue,
        ]);
    }
    fields.sort_by_key(|field| format!("{field:?}"));
    fields.dedup();
    fields
}

fn kinds_for_scopes(scopes: &BTreeSet<TextScope>) -> Vec<DocumentKind> {
    let mut kinds = Vec::new();
    if scopes.contains(&TextScope::FileText) {
        kinds.extend([DocumentKind::File, DocumentKind::ExtractedText]);
    }
    if scopes.contains(&TextScope::ResultText) {
        kinds.extend([DocumentKind::Artifact, DocumentKind::BrowserArtifact]);
    }
    kinds
}

fn longest_token(value: &str) -> Option<String> {
    value
        .split(|character: char| {
            !character.is_alphanumeric() && character != '_' && character != '-'
        })
        .filter(|token| token.chars().count() >= 2)
        .max_by_key(|token| token.chars().count())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(mode: MatchMode) -> KeywordQuery {
        KeywordQuery {
            terms: vec!["Quarterly Incident".into(), "credential".into()],
            mode,
            combine: CombineMode::Any,
            case_sensitive: false,
            whole_word: false,
            scopes: [TextScope::FileText, TextScope::ResultText]
                .into_iter()
                .collect(),
            data_source_ids: vec!["source-b".into(), "source-a".into()],
            type_filters: vec!["browser.history".into()],
            date: KeywordDateRange {
                from: Some("2025-01-01T00:00:00Z".into()),
                to: None,
            },
        }
    }

    #[test]
    fn phrase_plan_maps_scopes_and_backend_filters() {
        let plan = plan(PlanInput {
            case_id: "case-1".into(),
            query: query(MatchMode::Phrase),
            page_size: Some(900),
            snippet_chars: Some(12),
        })
        .unwrap();
        assert_eq!(plan.candidate_requests.len(), 2);
        assert_eq!(plan.candidate_requests[0].page_size, Some(MAX_PAGE_SIZE));
        assert_eq!(plan.candidate_requests[0].snippet_chars, Some(64));
        assert_eq!(
            plan.candidate_requests[0].data_source_ids,
            vec!["source-a", "source-b"]
        );
        assert_eq!(plan.candidate_requests[0].kinds.len(), 4);
        assert_eq!(
            plan.authoritative_filters.type_filters,
            vec!["browser.history"]
        );
        assert!(!plan.verification.required);
        assert_eq!(plan.fingerprint.len(), 64);
    }

    #[test]
    fn exact_case_and_boundary_require_authoritative_verification() {
        let mut value = query(MatchMode::Exact);
        value.case_sensitive = true;
        value.whole_word = true;
        let plan = plan(PlanInput {
            case_id: "case-1".into(),
            query: value,
            page_size: None,
            snippet_chars: None,
        })
        .unwrap();
        assert!(plan.verification.required);
        assert!(plan.verification.literal_substring);
        assert!(plan.verification.case_sensitive);
        assert!(plan.verification.whole_word);
        assert!(
            plan.warnings
                .iter()
                .any(|warning| warning.contains("case-folded"))
        );
    }

    #[test]
    fn substring_requires_a_selective_token_anchor() {
        let mut value = query(MatchMode::Substring);
        value.terms = vec!["***".into()];
        assert_eq!(
            plan(PlanInput {
                case_id: "case-1".into(),
                query: value,
                page_size: None,
                snippet_chars: None
            })
            .unwrap_err(),
            PlanError::UnanchoredSubstring { index: 0 }
        );
    }

    #[test]
    fn safe_regex_is_parsed_and_bounded() {
        let mut value = query(MatchMode::SafeRegex);
        value.terms = vec![r"cred(?:ential|s)".into()];
        let planned = plan(PlanInput {
            case_id: "case-1".into(),
            query: value.clone(),
            page_size: None,
            snippet_chars: None,
        })
        .unwrap();
        assert!(matches!(
            planned.candidate_requests[0].expression,
            SearchExpression::Regex { .. }
        ));
        value.terms = vec!["(".into()];
        assert!(matches!(
            plan(PlanInput {
                case_id: "case-1".into(),
                query: value,
                page_size: None,
                snippet_chars: None
            }),
            Err(PlanError::InvalidRegex { .. })
        ));
    }

    #[test]
    fn normalization_deduplicates_terms_and_rejects_bad_ranges() {
        let mut value = query(MatchMode::Phrase);
        value.terms = vec![" alpha ".into(), "alpha".into(), "".into()];
        value.date = KeywordDateRange {
            from: Some("2026-02-01T00:00:00Z".into()),
            to: Some("2026-01-01T00:00:00Z".into()),
        };
        assert_eq!(
            normalize_query(value).unwrap_err(),
            PlanError::InvalidDateRange
        );
    }
}
