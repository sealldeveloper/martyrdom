//! Independent, non-evaluating UCI config grammar. Parsing alone is not proof
//! of effective host configuration. Callers must classify/redact secret values
//! before serializing artifacts; never log raw parsed configurations.
//!
//! Raw section/setting types deliberately do not implement Debug or Serialize.
//! ```compile_fail
//! fn serializable<T: serde::Serialize>() {}
//! serializable::<martyrdom_uci::Section>();
//! ```
//! ```compile_fail
//! fn serializable<T: serde::Serialize>() {}
//! serializable::<martyrdom_uci::Setting>();
//! ```
//! ```compile_fail
//! fn debuggable<T: std::fmt::Debug>() {}
//! debuggable::<martyrdom_uci::Section>();
//! ```
//! ```compile_fail
//! fn debuggable<T: std::fmt::Debug>() {}
//! debuggable::<martyrdom_uci::Setting>();
//! ```
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
const MAX_INPUT: usize = 1024 * 1024;
const MAX_COMMANDS: usize = 10000;
const MAX_TOKEN: usize = 4096;
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Span {
    pub offset: usize,
    pub length: usize,
    pub start_line: usize,
    pub end_line: usize,
}
// Deliberately neither Serialize nor Debug: values may contain credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct Setting {
    pub values: Vec<String>,
    pub list: bool,
    pub sources: Vec<Span>,
}
// Deliberately neither Serialize nor Debug: callers must redact first.
#[derive(Clone, PartialEq, Eq)]
pub struct Section {
    pub kind: String,
    pub name: Option<String>,
    pub kind_index: usize,
    pub span: Span,
    pub settings: BTreeMap<String, Setting>,
}
#[derive(Clone, PartialEq, Eq)]
struct Command {
    tokens: Vec<String>,
    span: Span,
}
pub type Result<T> = std::result::Result<T, &'static str>;
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn push_token(tokens: &mut Vec<String>, token: String) -> Result<()> {
    if tokens.len() >= 32 {
        return Err("UCI argument bound exceeded");
    }
    tokens.push(token);
    Ok(())
}
fn tokenize(input: &str) -> Result<Vec<Command>> {
    if input.len() > MAX_INPUT || input.contains('\0') {
        return Err("UCI input exceeds bound or contains NUL");
    }
    let mut chars = input.char_indices().peekable();
    let mut commands = Vec::new();
    let mut tokens = Vec::new();
    let mut token = String::new();
    let (mut quote, mut token_active, mut comment, mut line, mut start, mut start_line) =
        (None, false, false, 1usize, None, 1usize);
    while let Some((offset, c)) = chars.next() {
        if comment && c != '\n' {
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
                continue;
            }
            if c == '\\' && q == '"' {
                let Some((_, escaped)) = chars.next() else {
                    return Err("trailing quoted escape");
                };
                if escaped == '\n' {
                    line += 1;
                } else {
                    token.push(escaped);
                }
            } else {
                token.push(c);
                if c == '\n' {
                    line += 1;
                }
            }
            if token.len() > MAX_TOKEN {
                return Err("UCI token exceeds bound");
            }
            continue;
        }
        if comment {
            comment = false;
        }
        if c == '\n' || c == ';' {
            if token_active {
                push_token(&mut tokens, std::mem::take(&mut token))?;
                token_active = false;
            }
            if !tokens.is_empty() {
                if commands.len() >= MAX_COMMANDS {
                    return Err("UCI command count exceeds bound");
                }
                let begin = start.take().ok_or("missing command start")?;
                commands.push(Command {
                    tokens: std::mem::take(&mut tokens),
                    span: Span {
                        offset: begin,
                        length: offset + c.len_utf8() - begin,
                        start_line,
                        end_line: line,
                    },
                });
            }
            start = None;
            if c == '\n' {
                line += 1;
            }
            continue;
        }
        if c == '#' {
            if token_active {
                push_token(&mut tokens, std::mem::take(&mut token))?;
                token_active = false;
            }
            comment = true;
            continue;
        }
        if c.is_whitespace() {
            if token_active {
                push_token(&mut tokens, std::mem::take(&mut token))?;
                token_active = false;
            }
            continue;
        }
        if start.is_none() {
            start = Some(offset);
            start_line = line;
        }
        token_active = true;
        match c {
            '\'' | '"' => quote = Some(c),
            '\\' => {
                let Some((_, escaped)) = chars.next() else {
                    return Err("trailing unquoted escape");
                };
                if escaped == '\n' {
                    line += 1;
                } else {
                    token.push(escaped);
                }
            }
            _ => token.push(c),
        }
        if token.len() > MAX_TOKEN || tokens.len() > 32 {
            return Err("UCI token/argument bound exceeded");
        }
    }
    if quote.is_some() {
        return Err("unterminated UCI quote");
    }
    if token_active {
        push_token(&mut tokens, token)?;
    }
    if !tokens.is_empty() {
        if commands.len() >= MAX_COMMANDS {
            return Err("UCI command count exceeds bound");
        }
        let begin = start.ok_or("missing command start")?;
        commands.push(Command {
            tokens,
            span: Span {
                offset: begin,
                length: input.len() - begin,
                start_line,
                end_line: line,
            },
        });
    }
    Ok(commands)
}

pub fn parse(input: &str, expected_package: Option<&str>) -> Result<Vec<Section>> {
    if expected_package.is_some_and(|p| !identifier(p)) {
        return Err("invalid expected package");
    }
    let commands = tokenize(input)?;
    let mut sections: Vec<Section> = Vec::new();
    let mut named = BTreeSet::new();
    let mut kind_counts = BTreeMap::<String, usize>::new();
    let mut package_seen = false;
    for command in commands {
        let tokens = &command.tokens;
        let verb = tokens.first().ok_or("empty UCI command")?.as_str();
        match verb {
            "package" | "p" => {
                if package_seen
                    || !sections.is_empty()
                    || tokens.len() != 2
                    || !identifier(&tokens[1])
                    || expected_package.is_some_and(|p| p != tokens[1])
                {
                    return Err("unsupported or mismatched package declaration");
                }
                package_seen = true;
            }
            "config" | "c" => {
                if sections.len() >= 4096
                    || !(2..=3).contains(&tokens.len())
                    || !identifier(&tokens[1])
                {
                    return Err("invalid config command or section bound");
                }
                let name = tokens.get(2).cloned();
                if name
                    .as_ref()
                    .is_some_and(|n| !identifier(n) || !named.insert(n.clone()))
                {
                    return Err("invalid or repeated named section");
                }
                let index = kind_counts.entry(tokens[1].clone()).or_default();
                let kind_index = *index;
                *index += 1;
                sections.push(Section {
                    kind: tokens[1].clone(),
                    name,
                    kind_index,
                    span: command.span,
                    settings: BTreeMap::new(),
                });
            }
            "option" | "o" | "list" | "l" => {
                if tokens.len() != 3 || !identifier(&tokens[1]) {
                    return Err("invalid option/list command");
                }
                let section = sections.last_mut().ok_or("setting before config section")?;
                if !section.settings.contains_key(&tokens[1]) && section.settings.len() >= 128 {
                    return Err("section setting count exceeds bound");
                }
                let is_list = matches!(verb, "list" | "l");
                let setting = section
                    .settings
                    .entry(tokens[1].clone())
                    .or_insert_with(|| Setting {
                        values: Vec::new(),
                        list: is_list,
                        sources: Vec::new(),
                    });
                if setting.sources.len() >= 256 {
                    return Err("setting occurrence bound exceeded");
                }
                if is_list {
                    if setting.values.len() >= 256 {
                        return Err("list value bound exceeded");
                    }
                    setting.values.push(tokens[2].clone());
                    setting.list = true;
                } else {
                    setting.values = vec![tokens[2].clone()];
                    setting.list = false;
                }
                setting.sources.push(command.span.clone());
                section.span.length =
                    command.span.offset + command.span.length - section.span.offset;
                section.span.end_line = command.span.end_line;
            }
            _ => return Err("unsupported UCI command"),
        }
    }
    Ok(sections)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quoted_values_comments_semicolons_and_lists() {
        let text = "# comment\nconfig interface 'lan'; option proto 'static'\nlist dns '1.1.1.1'\nlist dns \"8.8.8.8\" # comment\n";
        let s = parse(text, Some("network")).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].name.as_deref(), Some("lan"));
        assert_eq!(s[0].settings["dns"].values, ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(s[0].span.offset, 10);
        assert_eq!(s[0].settings["dns"].sources[0].start_line, 3);
    }
    #[test]
    fn escaped_quotes_multiline_and_shell_expressions_are_literal() {
        let s=parse("config test\noption a 'don'\\''t'\noption b \"one\\\ntwo\"\noption c '$(touch /tmp/never-execute)'\n",None).unwrap();
        assert_eq!(s[0].settings["a"].values, ["don't"]);
        assert_eq!(s[0].settings["b"].values, ["onetwo"]);
        assert_eq!(s[0].settings["c"].values, ["$(touch /tmp/never-execute)"]);
    }
    #[test]
    fn assignment_list_semantics_preserve_occurrence_provenance() {
        let s = parse("c test\no x a\nl x b\no x c\nl x d", None).unwrap();
        assert_eq!(s[0].settings["x"].values, ["c", "d"]);
        assert_eq!(s[0].settings["x"].sources.len(), 4);
    }
    #[test]
    fn malformed_or_ambiguous_grammar_fails_closed() {
        for text in [
            "option x y",
            "config x 'unclosed",
            "config x; option a b c",
            "config x name; config x name",
            "package one; package one",
            "exec arbitrary",
            "config x; option a abc\\",
        ] {
            assert!(parse(text, None).is_err());
        }
        assert!(parse("package other;config x", Some("network")).is_err());
    }
    #[test]
    fn bounds_and_nul_rejected() {
        assert!(parse(&"x".repeat(MAX_INPUT + 1), None).is_err());
        assert!(parse("config x\0", None).is_err());
        assert!(parse(&format!("config x\noption a '{}'", "x".repeat(4097)), None).is_err());
    }
    #[test]
    fn structural_bounds_fail_closed() {
        assert!(parse(&"config x\n".repeat(4097), None).is_err());
        let settings = (0..129)
            .map(|i| format!("option x{i} value\n"))
            .collect::<String>();
        assert!(parse(&format!("config x\n{settings}"), None).is_err());
        assert!(parse(&format!("config x\n{}", "list x value\n".repeat(257)), None).is_err());
        assert!(parse(&format!("config x\noption x {}\n", "a ".repeat(33)), None).is_err());
        assert!(parse(&"package x\n".repeat(10001), None).is_err());
    }
    #[test]
    fn unicode_byte_spans_are_not_character_offsets() {
        let text = "config x\noption name '雪'\noption flag 1\n";
        let s = parse(text, None).unwrap();
        let span = &s[0].settings["flag"].sources[0];
        assert_eq!(
            &text[span.offset..span.offset + span.length],
            "option flag 1\n"
        );
        assert_eq!(span.start_line, 3);
    }
}
