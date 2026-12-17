//! A bounded, local query language. Expressions never become SQL or regexes.
use super::Item;
use chrono::{DateTime, NaiveDate};
use eframe::egui;
use std::time::{Duration, Instant};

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
    if input.len() > 4096 {
        return Err("Query exceeds 4096 bytes");
    }
    let mut out = vec![];
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if out.len() >= 96 {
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
                quoted = !quoted
            } else {
                word.push(ch)
            }
        }
        if quoted {
            return Err("Unclosed quote");
        }
        if literal {
            word.insert_str(0, "any:")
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

enum Expr {
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Not(Box<Expr>),
    Text(String, String),
    Deleted(bool),
    Size(String, u64),
    Date(NaiveDate, NaiveDate),
}
fn parse(input: &str) -> Parsed<Expr> {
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
                *rest = &rest[1..]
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
    if depth > 12 {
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
    fn matches(&self, r: &Item) -> bool {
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

#[derive(Default)]
pub(super) struct View {
    input: String,
    compiled: Option<Parsed<Expr>>,
    key: (usize, usize),
    scanned: usize,
    hits: Vec<usize>,
}
impl View {
    pub(super) fn show(&mut self, ui: &mut egui::Ui, rows: &[Item]) -> Option<usize> {
        let changed = ui
            .horizontal(|ui| {
                let changed = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.input)
                            .desired_width((ui.available_width() - 65.).max(80.))
                            .char_limit(1024)
                            .hint_text("extension:pdf AND size:>1MB"),
                    )
                    .changed();
                if ui.button("Clear").clicked() {
                    self.input.clear();
                    true
                } else {
                    changed
                }
            })
            .inner;
        ui.collapsing("Query syntax",|ui|{
            ui.label("Case-insensitive substrings: id, source (ID), type / kind / event, title, text, path, hash, browser, attr.key (exact key). Exact extension. has:key checks for a non-null lowercase attribute. Dates are inclusive UTC days.");
            ui.label("Use quotes for phrases. NOT, AND (or spaces), OR in decreasing precedence.");
            ui.monospace("(extension:pdf OR title:\"annual report\") NOT deleted:true\ntype:web.download date:2025-01-01..2025-12-31\nsize:>=512KiB AND attr.status:pending");
        });
        let key = (rows.as_ptr() as usize, rows.len());
        if changed || self.compiled.is_none() || self.key != key {
            self.compiled = Some(parse(&self.input));
            self.key = key;
            self.scanned = 0;
            self.hits.clear()
        }
        let expr = match self.compiled.as_ref()? {
            Err(message) => {
                ui.colored_label(ui.visuals().error_fg_color, *message);
                return None;
            }
            Ok(e) => e,
        };
        let started = Instant::now();
        for i in self.scanned..(self.scanned + 2048).min(rows.len()) {
            if expr.matches(&rows[i]) {
                self.hits.push(i)
            }
            self.scanned = i + 1;
            if started.elapsed() >= Duration::from_millis(4) {
                break;
            }
        }
        if self.scanned < rows.len() {
            ui.ctx().request_repaint()
        }
        ui.label(format!(
            "{} matches · {} of {} rows examined",
            self.hits.len(),
            self.scanned,
            rows.len()
        ));
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .id_salt(("investigation_query", &self.input))
            .show_rows(ui, 24., self.hits.len(), |ui, visible| {
                for &i in &self.hits[visible] {
                    let r = &rows[i];
                    let label = format!(
                        "{:.60} · {:.128} · {:.64} · {:.128}",
                        r.kind, r.title, r.source, r.path
                    );
                    if ui
                        .add_sized(
                            [ui.available_width(), 24.],
                            egui::Button::new(label).truncate(),
                        )
                        .on_hover_text(format!("{:.64} · {:.64}\n{:.256}", r.id, r.time, r.text))
                        .clicked()
                    {
                        clicked = Some(i)
                    }
                }
            });
        clicked
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Item {
        Item {
            title: "Annual Report".into(),
            source: "device A".into(),
            path: r"C:\Report.PDF".into(),
            time: "2026-01-01T00:15:00+01:00".into(),
            size: Some(1024),
            attrs: serde_json::json!({"stateCode":12}),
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
        assert!(!parse("size:0").unwrap().matches(&Item::default()));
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
            assert!(parse(bad).is_err(), "{bad}")
        }
        assert!(parse(&"x ".repeat(100)).is_err());
        assert!(parse(&format!("{}x", "NOT ".repeat(14))).is_err());
    }
}
