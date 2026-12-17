//! A bounded, local query language. Expressions never become SQL or regexes.

use super::{InvestigationItem, InvestigationSnapshot};
use chrono::{DateTime, NaiveDate};
use serde::{Deserialize, Serialize};

pub const MAX_QUERY_BYTES: usize = 4096;
pub const MAX_QUERY_TOKENS: usize = 96;
pub const MAX_QUERY_DEPTH: usize = 12;

type Parsed<T> = Result<T, &'static str>;

#[derive(PartialEq)]
enum Token {
    Word(String),
    Left,
    Right,
    And,
    Or,
    Not,
}

fn lex(input: &str) -> Parsed<Vec<Token>> {
    if input.len() > MAX_QUERY_BYTES {
        return Err("Query exceeds 4096 bytes");
    }
    let mut out = vec![];
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if out.len() >= MAX_QUERY_TOKENS {
            return Err("Limit: 96 terms, operators and parentheses");
        }
        if matches!(c, '(' | ')') {
            chars.next();
            out.push(if c == '(' { Token::Left } else { Token::Right });
            continue;
        }
        let mut word = String::new();
        let mut quoted = false;
        let literal = c == '"';
        while let Some(&ch) = chars.peek() {
            if !quoted && (ch.is_whitespace() || matches!(ch, '(' | ')')) {
                break;
            }
            chars.next();
            if ch == '"' {
                quoted = !quoted;
            } else {
                word.push(ch);
            }
        }
        if quoted {
            return Err("Unclosed quote");
        }
        if literal {
            word.insert_str(0, "any:");
        }
        out.push(match word.to_ascii_lowercase().as_str() {
            "and" => Token::And,
            "or" => Token::Or,
            "not" => Token::Not,
            _ => Token::Word(word),
        });
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub enum Expr {
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Not(Box<Expr>),
    Text(String, String),
    Deleted(bool),
    Size(String, u64),
    Date(NaiveDate, NaiveDate),
}

pub fn parse(input: &str) -> Parsed<Expr> {
    let tokens = lex(input)?;
    if tokens.is_empty() {
        return Ok(Expr::All(vec![]));
    }
    let mut rest = &tokens[..];
    let expr = alternatives(&mut rest, 0)?;
    if !rest.is_empty() {
        return Err("Unexpected closing parenthesis");
    }
    Ok(expr)
}

// NOT binds more tightly than AND (including adjacency), then OR.
fn alternatives(rest: &mut &[Token], depth: usize) -> Parsed<Expr> {
    let mut choices = vec![];
    loop {
        let mut terms = vec![factor(rest, depth)?];
        while !matches!(rest.first(), None | Some(Token::Right | Token::Or)) {
            if rest.first() == Some(&Token::And) {
                *rest = &rest[1..];
            }
            terms.push(factor(rest, depth)?);
        }
        choices.push(Expr::All(terms));
        if rest.first() != Some(&Token::Or) {
            break;
        }
        *rest = &rest[1..];
    }
    Ok(Expr::Any(choices))
}

fn factor(rest: &mut &[Token], depth: usize) -> Parsed<Expr> {
    if depth > MAX_QUERY_DEPTH {
        return Err("Limit: 12 nested groups or negations");
    }
    let (token, tail) = rest.split_first().ok_or("Expected a search term")?;
    *rest = tail;
    match token {
        Token::Not => Ok(Expr::Not(Box::new(factor(rest, depth + 1)?))),
        Token::Left => {
            let inner = alternatives(rest, depth + 1)?;
            if rest.first() != Some(&Token::Right) {
                return Err("Missing closing parenthesis");
            }
            *rest = &rest[1..];
            Ok(inner)
        }
        Token::Word(word) => predicate(word),
        _ => Err("Expected a search term"),
    }
}

fn size(value: &str) -> Parsed<Expr> {
    let op = [">=", "<=", ">", "<", "="]
        .into_iter()
        .find(|p| value.starts_with(*p))
        .unwrap_or("");
    let raw = &value[op.len()..];
    let end = raw.bytes().take_while(u8::is_ascii_digit).count();
    let multiplier = match &raw[end..] {
        "" | "b" => 1,
        "kb" => 1000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "kib" => 1024,
        "mib" => 1 << 20,
        "gib" => 1 << 30,
        _ => return Err("Expected B, KB, MB, GB, KiB, MiB or GiB"),
    };
    let bytes = raw[..end]
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .ok_or("Expected a whole size in range")?;
    Ok(Expr::Size(op.into(), bytes))
}

fn predicate(word: &str) -> Parsed<Expr> {
    let (key, value) = word.split_once(':').unwrap_or(("any", word));
    if value.is_empty() {
        return Err("Expected a non-empty value");
    }
    let value = value.to_lowercase();
    if key.starts_with("attr.") && key.len() > 5 {
        return Ok(Expr::Text(key.into(), value));
    }
    let field = key.to_ascii_lowercase();
    match field.as_str() {
        "deleted" => Ok(Expr::Deleted(
            value
                .parse()
                .map_err(|_| "Use deleted:true or deleted:false")?,
        )),
        "size" => size(&value),
        "date" => {
            let (a, b) = value.split_once("..").unwrap_or((&value, &value));
            let day = |s: &str| {
                NaiveDate::parse_from_str(s, "%Y-%m-%d")
                    .map_err(|_| "Use YYYY-MM-DD or YYYY-MM-DD..YYYY-MM-DD")
            };
            let (start, end) = (day(a)?, day(b)?);
            if start > end {
                return Err("Date range is reversed");
            }
            Ok(Expr::Date(start, end))
        }
        "any" | "id" | "source" | "kind" | "type" | "event" | "title" | "text" | "path"
        | "hash" | "extension" | "browser" | "has" => Ok(Expr::Text(field, value)),
        _ => Err("Unknown field. Quote a literal containing a colon or use attr.name:value."),
    }
}

impl Expr {
    pub fn matches(&self, r: &InvestigationItem) -> bool {
        match self {
            Self::All(v) => v.iter().all(|e| e.matches(r)),
            Self::Any(v) => v.iter().any(|e| e.matches(r)),
            Self::Not(e) => !e.matches(r),
            Self::Deleted(want) => r.deleted == *want,
            Self::Date(a, b) => DateTime::parse_from_rfc3339(&r.time)
                .is_ok_and(|d| (*a..=*b).contains(&d.naive_utc().date())),
            Self::Size(op, v) => r.size.is_some_and(|s| match op.as_str() {
                ">" => s > *v,
                ">=" => s >= *v,
                "<" => s < *v,
                "<=" => s <= *v,
                _ => s == *v,
            }),
            Self::Text(field, v) => {
                let contains = |s: &str| s.to_lowercase().contains(v.as_str());
                match field.as_str() {
                    "any" => [
                        &r.title, &r.path, &r.kind, &r.source, &r.id, &r.text, &r.hash,
                    ]
                    .into_iter()
                    .any(|s| contains(s)),
                    "id" => contains(&r.id),
                    "source" => contains(&r.source),
                    "title" => contains(&r.title),
                    "text" => contains(&r.text),
                    "path" => contains(&r.path),
                    "hash" => contains(&r.hash),
                    "kind" | "type" | "event" => contains(&r.kind),
                    "extension" => r
                        .path
                        .rsplit(['/', '\\'])
                        .next()
                        .and_then(|name| name.rsplit_once('.'))
                        .is_some_and(|(base, ext)| !base.is_empty() && ext.to_lowercase() == *v),
                    "browser" => ["browser", "browser_family"].iter().any(|k| {
                        r.attrs
                            .get(*k)
                            .and_then(|x| x.as_str())
                            .is_some_and(contains)
                    }),
                    "has" => r.attrs.get(v.as_str()).is_some_and(|x| !x.is_null()),
                    _ => r.attrs.get(&field[5..]).is_some_and(|x| match x {
                        serde_json::Value::String(s) => contains(s),
                        serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                            contains(&x.to_string())
                        }
                        _ => false,
                    }),
                }
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryHit {
    pub index: usize,
    pub id: String,
    pub source: String,
    pub kind: String,
    pub title: String,
    pub path: String,
    pub time: String,
    pub text: String,
    pub hash: String,
    pub parser: String,
    pub file_id: String,
    pub size: Option<u64>,
    pub deleted: bool,
}

impl QueryHit {
    fn from_item(index: usize, item: &InvestigationItem) -> Self {
        Self {
            index,
            id: item.id.clone(),
            source: item.source.clone(),
            kind: item.kind.clone(),
            title: item.title.clone(),
            path: item.path.clone(),
            time: item.time.clone(),
            text: item.text.clone(),
            hash: item.hash.clone(),
            parser: item.parser.clone(),
            file_id: item.file_id.clone(),
            size: item.size,
            deleted: item.deleted,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryReport {
    pub query: String,
    pub total_matches: usize,
    pub examined: usize,
    pub truncated: bool,
    pub partial_snapshot: bool,
    pub hits: Vec<QueryHit>,
}

pub fn evaluate(
    snapshot: &InvestigationSnapshot,
    query: &str,
    limit: usize,
) -> Result<QueryReport, String> {
    let expr = parse(query).map_err(str::to_owned)?;
    let mut total_matches = 0usize;
    let mut hits = Vec::new();
    for (index, row) in snapshot.rows.iter().enumerate() {
        if expr.matches(row) {
            total_matches += 1;
            if hits.len() < limit {
                hits.push(QueryHit::from_item(index, row));
            }
        }
    }
    Ok(QueryReport {
        query: query.to_owned(),
        total_matches,
        examined: snapshot.rows.len(),
        truncated: total_matches > hits.len(),
        partial_snapshot: snapshot.partial,
        hits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> InvestigationItem {
        InvestigationItem {
            id: "item-1".into(),
            title: "Annual Report".into(),
            source: "device A".into(),
            path: r"C:\Report.PDF".into(),
            time: "2026-01-01T00:15:00+01:00".into(),
            size: Some(1024),
            attrs: serde_json::json!({"stateCode": 12}),
            ..Default::default()
        }
    }

    #[test]
    fn precedence_and_phrases() {
        let row = sample();
        assert!(parse("annual OR absent AND absent").unwrap().matches(&row));
        assert!(
            !parse("(annual OR absent) AND absent")
                .unwrap()
                .matches(&row)
        );
        assert!(
            parse("source:\"device A\" title:\"annual report\" NOT deleted:true attr.stateCode:12")
                .unwrap()
                .matches(&row)
        );
    }

    #[test]
    fn typed_fields() {
        let row = sample();
        assert!(
            parse("size:>=1KiB size:>1KB extension:pdf date:2025-11-01..2025-12-31")
                .unwrap()
                .matches(&row)
        );
        assert!(
            !parse("date:2026-01-01 OR size:>1KiB")
                .unwrap()
                .matches(&row)
        );
        assert!(!parse("size:0").unwrap().matches(&InvestigationItem::default()));
    }

    #[test]
    fn rejects_invalid_or_costly_input() {
        for bad in [
            "bad:value",
            "(foo",
            "foo OR",
            "()",
            "x)",
            "\"no",
            "size:18446744073709551615GB",
            "date:2025-02-29",
            "deleted:yes",
            "foo AND OR bar",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse(&"x ".repeat(100)).is_err());
        assert!(parse(&format!("{}x", "NOT ".repeat(14))).is_err());
    }

    #[test]
    fn evaluate_respects_limit_and_reports_totals() {
        let snap = InvestigationSnapshot {
            case_id: "case-1".into(),
            rows: vec![sample(), sample(), InvestigationItem::default()],
            partial: true,
        };
        let report = evaluate(&snap, "extension:pdf", 1).unwrap();
        assert_eq!(report.total_matches, 2);
        assert_eq!(report.examined, 3);
        assert!(report.truncated);
        assert!(report.partial_snapshot);
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].index, 0);
    }
}
