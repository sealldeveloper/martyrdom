use std::sync::atomic::{AtomicBool, Ordering};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::{Regex, RegexBuilder};

use crate::{
    config::{MatchType, PlannedExpression, SearchField},
    model::PluginError,
};

const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct SearchPlan {
    expressions: Vec<PlannedExpression>,
    sensitive_literals: Option<LiteralPlan>,
    insensitive_ascii_literals: Option<LiteralPlan>,
    regexes: Vec<RegexPlan>,
}

#[derive(Debug)]
struct LiteralPlan {
    matcher: AhoCorasick,
    expression_indexes: Vec<usize>,
}

#[derive(Debug)]
struct RegexPlan {
    matcher: Regex,
    expression_index: usize,
    boundary_exact: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HitCandidate {
    pub expression_index: usize,
    pub start: usize,
    pub end: usize,
}

impl SearchPlan {
    pub(crate) fn compile(expressions: Vec<PlannedExpression>) -> Result<Self, PluginError> {
        let mut sensitive_patterns = Vec::new();
        let mut sensitive_indexes = Vec::new();
        let mut insensitive_patterns = Vec::new();
        let mut insensitive_indexes = Vec::new();
        let mut regexes = Vec::new();

        for expression in &expressions {
            match expression.match_type {
                MatchType::Exact | MatchType::Substring
                    if expression.case_sensitive || expression.value.is_ascii() =>
                {
                    if expression.case_sensitive {
                        sensitive_patterns.push(expression.value.as_str());
                        sensitive_indexes.push(expression.index);
                    } else {
                        insensitive_patterns.push(expression.value.as_str());
                        insensitive_indexes.push(expression.index);
                    }
                }
                MatchType::Exact | MatchType::Substring => {
                    let matcher = build_regex(&regex::escape(&expression.value), false)?;
                    regexes.push(RegexPlan {
                        matcher,
                        expression_index: expression.index,
                        boundary_exact: expression.match_type == MatchType::Exact,
                    });
                }
                MatchType::Regex => {
                    let matcher = build_regex(&expression.value, expression.case_sensitive)?;
                    if matcher.is_match("") {
                        return Err(PluginError::InvalidConfiguration(format!(
                            "regular expression in list {:?} can match empty text",
                            expression.list_name
                        )));
                    }
                    regexes.push(RegexPlan {
                        matcher,
                        expression_index: expression.index,
                        boundary_exact: false,
                    });
                }
            }
        }

        let sensitive_literals = build_literals(sensitive_patterns, sensitive_indexes, false)?;
        let insensitive_ascii_literals =
            build_literals(insensitive_patterns, insensitive_indexes, true)?;
        Ok(Self {
            expressions,
            sensitive_literals,
            insensitive_ascii_literals,
            regexes,
        })
    }

    pub(crate) fn expression(&self, index: usize) -> &PlannedExpression {
        &self.expressions[index]
    }

    pub(crate) fn searches_field(&self, field: SearchField) -> bool {
        self.expressions
            .iter()
            .any(|expression| expression.fields.contains(&field))
    }

    pub(crate) fn find(
        &self,
        field: SearchField,
        text: &str,
        limit: usize,
        cancelled: &AtomicBool,
    ) -> Result<(Vec<HitCandidate>, bool), PluginError> {
        if limit == 0 {
            return Ok((Vec::new(), true));
        }
        let capture_limit = limit.saturating_add(1);
        let mut hits = Vec::with_capacity(capture_limit.min(1024));
        if let Some(plan) = &self.sensitive_literals {
            collect_literal_hits(
                plan,
                &self.expressions,
                field,
                text,
                capture_limit,
                cancelled,
                &mut hits,
            )?;
        }
        if hits.len() < capture_limit {
            if let Some(plan) = &self.insensitive_ascii_literals {
                collect_literal_hits(
                    plan,
                    &self.expressions,
                    field,
                    text,
                    capture_limit,
                    cancelled,
                    &mut hits,
                )?;
            }
        }
        if hits.len() < capture_limit {
            for (regex_index, plan) in self.regexes.iter().enumerate() {
                check_cancelled(cancelled)?;
                let expression = &self.expressions[plan.expression_index];
                if !expression.fields.contains(&field) {
                    continue;
                }
                for (match_index, found) in plan.matcher.find_iter(text).enumerate() {
                    if match_index % 1024 == 0 {
                        check_cancelled(cancelled)?;
                    }
                    if plan.boundary_exact
                        && !has_exact_boundaries(text, found.start(), found.end())
                    {
                        continue;
                    }
                    hits.push(HitCandidate {
                        expression_index: plan.expression_index,
                        start: found.start(),
                        end: found.end(),
                    });
                    if hits.len() >= capture_limit {
                        break;
                    }
                }
                if hits.len() >= capture_limit {
                    break;
                }
                if regex_index % 32 == 0 {
                    check_cancelled(cancelled)?;
                }
            }
        }
        hits.sort_by_key(|hit| (hit.start, hit.end, hit.expression_index));
        hits.dedup();
        let truncated = hits.len() > limit;
        hits.truncate(limit);
        Ok((hits, truncated))
    }
}

fn build_literals(
    patterns: Vec<&str>,
    expression_indexes: Vec<usize>,
    ascii_case_insensitive: bool,
) -> Result<Option<LiteralPlan>, PluginError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let matcher = AhoCorasickBuilder::new()
        .ascii_case_insensitive(ascii_case_insensitive)
        .build(patterns)?;
    Ok(Some(LiteralPlan {
        matcher,
        expression_indexes,
    }))
}

fn build_regex(pattern: &str, case_sensitive: bool) -> Result<Regex, PluginError> {
    RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .unicode(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|error| {
            PluginError::InvalidConfiguration(format!("invalid safe regex {pattern:?}: {error}"))
        })
}

fn collect_literal_hits(
    plan: &LiteralPlan,
    expressions: &[PlannedExpression],
    field: SearchField,
    text: &str,
    limit: usize,
    cancelled: &AtomicBool,
    hits: &mut Vec<HitCandidate>,
) -> Result<(), PluginError> {
    for (match_index, found) in plan.matcher.find_overlapping_iter(text).enumerate() {
        if match_index % 4096 == 0 {
            check_cancelled(cancelled)?;
        }
        let expression_index = plan.expression_indexes[found.pattern().as_usize()];
        let expression = &expressions[expression_index];
        if !expression.fields.contains(&field) {
            continue;
        }
        if expression.match_type == MatchType::Exact
            && !has_exact_boundaries(text, found.start(), found.end())
        {
            continue;
        }
        hits.push(HitCandidate {
            expression_index,
            start: found.start(),
            end: found.end(),
        });
        if hits.len() >= limit {
            break;
        }
    }
    Ok(())
}

fn has_exact_boundaries(text: &str, start: usize, end: usize) -> bool {
    let before = text[..start].chars().next_back();
    let after = text[end..].chars().next();
    !before.is_some_and(is_word_character) && !after.is_some_and(is_word_character)
}

fn is_word_character(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Acquire) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;

    fn expression(value: &str, match_type: MatchType, case_sensitive: bool) -> PlannedExpression {
        PlannedExpression {
            index: 0,
            list_id: "list".into(),
            list_name: "List".into(),
            notify: false,
            value: value.into(),
            match_type,
            case_sensitive,
            fields: vec![SearchField::Content],
        }
    }

    #[test]
    fn exact_requires_word_boundaries() {
        let plan = SearchPlan::compile(vec![expression("cat", MatchType::Exact, false)]).unwrap();
        let (hits, _) = plan
            .find(
                SearchField::Content,
                "Cat concatenate cat.",
                10,
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(
            hits.iter()
                .map(|hit| (hit.start, hit.end))
                .collect::<Vec<_>>(),
            vec![(0, 3), (16, 19)]
        );
    }

    #[test]
    fn substring_matches_inside_word() {
        let plan =
            SearchPlan::compile(vec![expression("cat", MatchType::Substring, false)]).unwrap();
        let (hits, _) = plan
            .find(
                SearchField::Content,
                "CONCATENATE",
                10,
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].start, hits[0].end), (3, 6));
    }

    #[test]
    fn regex_that_matches_empty_is_rejected() {
        let error =
            SearchPlan::compile(vec![expression(".*", MatchType::Regex, false)]).unwrap_err();
        assert!(error.to_string().contains("empty text"));
    }
}
