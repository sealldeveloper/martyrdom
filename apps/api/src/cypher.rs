//! Read-only BloodHound/Cypher-style graph and attribute query engine compiled
//! directly to parameterized DuckDB SQL over `files`, `artifacts`, and
//! `derived_relationships`.
//!
//! Supported syntax examples:
//! - `MATCH (e:EventLog) WHERE e.event_id IN [4624, 4625] RETURN e.timestamp, e.event_id, e.channel, e.title ORDER BY e.timestamp DESC LIMIT 200`
//! - `MATCH (f:File)-[:HAS_ARTIFACT]->(a:Artifact) WHERE f.extension = 'exe' RETURN f.name, f.path, a.type, a.title LIMIT 200`
//! - `MATCH (a:Account)-[:HAS_ARTIFACT]->(e:EventLog) WHERE e.event_id = 4672 RETURN a.title AS account, e.timestamp, e.title LIMIT 200`
//! - `MATCH (p:File)-[:DERIVED]->(c:File) RETURN p.name AS parent, c.name AS derived, c.size LIMIT 200`
//! - `MATCH (e:EventLog) RETURN e.event_id, COUNT(e) AS count ORDER BY count DESC LIMIT 50`

use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

use duckdb::{Connection, params_from_iter, types::Value as DuckValue};
use serde::{Deserialize, Serialize};

use crate::{
    artifact_secrets::is_sensitive_field_name,
    error::{AppError, AppResult},
};

pub const DEFAULT_CYPHER_LIMIT: usize = 200;
pub const MAX_CYPHER_LIMIT: usize = 2_000;
const MAX_HOPS: usize = 3;
const MAX_QUERY_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CypherNode {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub file_id: Option<String>,
    pub artifact_id: Option<String>,
    pub data_source_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CypherEdge {
    pub from_id: String,
    pub to_id: String,
    pub rel_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CypherQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub row_targets: Vec<Option<CypherNode>>,
    pub nodes: Vec<CypherNode>,
    pub edges: Vec<CypherEdge>,
    pub total_returned: usize,
    pub truncated: bool,
    pub elapsed_ms: u64,
}

// ============================================================================
// AST & Lexer / Parser
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Colon,
    Comma,
    Dot,
    Pipe,
    Dash,
    ArrowRight, // ->
    ArrowLeft,  // <-
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    RegexMatch, // =~
    Star,
    Semicolon,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    if input.len() > MAX_QUERY_BYTES {
        return Err(format!("Query exceeds {MAX_QUERY_BYTES}-byte limit"));
    }
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `// ...`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                out.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                out.push(Token::RBracket);
                i += 1;
            }
            b'{' => {
                out.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(Token::RBrace);
                i += 1;
            }
            b':' => {
                out.push(Token::Colon);
                i += 1;
            }
            b',' => {
                out.push(Token::Comma);
                i += 1;
            }
            b'.' => {
                out.push(Token::Dot);
                i += 1;
            }
            b'|' => {
                out.push(Token::Pipe);
                i += 1;
            }
            b'*' => {
                out.push(Token::Star);
                i += 1;
            }
            b';' => {
                out.push(Token::Semicolon);
                i += 1;
            }
            b'-' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    out.push(Token::ArrowRight);
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                        i += 1;
                        while i < bytes.len() && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                        let s = &input[start..i];
                        let f: f64 = s.parse().map_err(|_| format!("Invalid number: {s}"))?;
                        out.push(Token::Float(f));
                    } else {
                        let s = &input[start..i];
                        let n: i64 = s.parse().map_err(|_| format!("Invalid integer: {s}"))?;
                        out.push(Token::Int(n));
                    }
                } else {
                    out.push(Token::Dash);
                    i += 1;
                }
            }
            b'<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                    out.push(Token::ArrowLeft);
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    out.push(Token::Neq);
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token::Le);
                    i += 2;
                } else {
                    out.push(Token::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token::Ge);
                    i += 2;
                } else {
                    out.push(Token::Gt);
                    i += 1;
                }
            }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'~' {
                    out.push(Token::RegexMatch);
                    i += 2;
                } else {
                    out.push(Token::Eq);
                    i += 1;
                }
            }
            b'!' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token::Neq);
                    i += 2;
                } else {
                    return Err("Unexpected '!' (use NOT or !=)".into());
                }
            }
            b'\'' | b'"' => {
                let quote = b;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = input[i..].chars().next().unwrap();
                    i += ch.len_utf8();
                    if ch as u32 == quote as u32 {
                        closed = true;
                        break;
                    }
                    if ch == '\\' && i < bytes.len() {
                        let esc = input[i..].chars().next().unwrap();
                        i += esc.len_utf8();
                        match esc {
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'r' => s.push('\r'),
                            '\\' => s.push('\\'),
                            '\'' => s.push('\''),
                            '"' => s.push('"'),
                            other => {
                                s.push('\\');
                                s.push(other);
                            }
                        }
                    } else {
                        s.push(ch);
                    }
                }
                if !closed {
                    return Err("Unterminated string literal".into());
                }
                out.push(Token::Str(s));
            }
            b'`' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'`' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err("Unterminated backtick identifier".into());
                }
                out.push(Token::Ident(input[start..i].to_owned()));
                i += 1;
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    let s = &input[start..i];
                    let f: f64 = s.parse().map_err(|_| format!("Invalid number: {s}"))?;
                    out.push(Token::Float(f));
                } else {
                    let s = &input[start..i];
                    let n: i64 = s.parse().map_err(|_| format!("Invalid integer: {s}"))?;
                    out.push(Token::Int(n));
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                out.push(Token::Ident(input[start..i].to_owned()));
            }
            _ => {
                let ch = input[i..].chars().next().unwrap_or('?');
                return Err(format!("Unexpected character '{ch}'"));
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeTable {
    Files,
    Artifacts,
}

#[derive(Debug, Clone)]
struct NodePattern {
    var: String,
    label: String,
    props: Vec<(String, Literal)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelDir {
    Right,
    Left,
    Both,
}

#[derive(Debug, Clone)]
struct RelPattern {
    rel_types: Vec<String>,
    dir: RelDir,
}

#[derive(Debug, Clone)]
enum Literal {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone)]
struct PropRef {
    var: String,
    prop: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
}

#[derive(Debug, Clone)]
enum WhereExpr {
    And(Box<WhereExpr>, Box<WhereExpr>),
    Or(Box<WhereExpr>, Box<WhereExpr>),
    Not(Box<WhereExpr>),
    Cmp(PropRef, CmpOp, Literal),
    InList(PropRef, Vec<Literal>, bool), // bool = negated
    IsNull(PropRef, bool),               // bool = negated (IS NOT NULL)
}

#[derive(Debug, Clone)]
enum ReturnExpr {
    Star,
    Node(String),
    Prop(PropRef),
    Count(Option<String>, bool), // var (None = *), distinct
}

#[derive(Debug, Clone)]
struct ReturnItem {
    expr: ReturnExpr,
    alias: Option<String>,
}

#[derive(Debug, Clone)]
enum OrderTarget {
    Prop(PropRef),
    Alias(String),
}

#[derive(Debug, Clone)]
struct OrderItem {
    target: OrderTarget,
    desc: bool,
}

#[derive(Debug, Clone)]
struct ParsedCypher {
    nodes: Vec<NodePattern>,
    rels: Vec<RelPattern>,
    where_clause: Option<WhereExpr>,
    distinct: bool,
    returns: Vec<ReturnItem>,
    order_by: Vec<OrderItem>,
    limit: usize,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if let Some(Token::Ident(s)) = self.peek()
            && s.eq_ignore_ascii_case(kw)
        {
            self.pos += 1;
            return true;
        }
        false
    }

    fn peek_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Token::Ident(s)) if s.eq_ignore_ascii_case(kw))
    }

    fn expect_ident(&mut self, what: &str) -> Result<String, String> {
        match self.next() {
            Some(Token::Ident(s)) => Ok(s),
            other => Err(format!("Expected {what}, found {other:?}")),
        }
    }

    fn parse_query(&mut self) -> Result<ParsedCypher, String> {
        if !self.eat_kw("MATCH") {
            return Err("Cypher query must start with MATCH (e.g. MATCH (e:EventLog) WHERE e.event_id = 4624 RETURN e LIMIT 100)".into());
        }
        let mut nodes = Vec::new();
        let mut rels = Vec::new();
        nodes.push(self.parse_node_pattern(0)?);

        while matches!(self.peek(), Some(Token::Dash | Token::ArrowLeft)) {
            if rels.len() >= MAX_HOPS {
                return Err(format!("Query exceeds maximum {MAX_HOPS} relationship hops"));
            }
            rels.push(self.parse_rel_pattern()?);
            nodes.push(self.parse_node_pattern(nodes.len())?);
        }

        let where_clause = if self.eat_kw("WHERE") {
            Some(self.parse_or()?)
        } else {
            None
        };

        let mut distinct = false;
        let mut returns = Vec::new();
        if self.eat_kw("RETURN") {
            if self.eat_kw("DISTINCT") {
                distinct = true;
            }
            loop {
                returns.push(self.parse_return_item()?);
                if matches!(self.peek(), Some(Token::Comma)) {
                    self.next();
                } else {
                    break;
                }
            }
        } else {
            // Default RETURN all matched node variables if omitted
            for node in &nodes {
                returns.push(ReturnItem {
                    expr: ReturnExpr::Node(node.var.clone()),
                    alias: None,
                });
            }
        }

        let mut order_by = Vec::new();
        if self.eat_kw("ORDER") {
            if !self.eat_kw("BY") {
                return Err("Expected BY after ORDER".into());
            }
            loop {
                let target = self.parse_order_target()?;
                let desc = if self.eat_kw("DESC") {
                    true
                } else {
                    self.eat_kw("ASC");
                    false
                };
                order_by.push(OrderItem { target, desc });
                if matches!(self.peek(), Some(Token::Comma)) {
                    self.next();
                } else {
                    break;
                }
            }
        }

        let mut limit = DEFAULT_CYPHER_LIMIT;
        if self.eat_kw("LIMIT") {
            match self.next() {
                Some(Token::Int(n)) if n >= 1 => {
                    limit = (n as usize).min(MAX_CYPHER_LIMIT);
                }
                _ => return Err("Expected positive integer after LIMIT".into()),
            }
        }

        while matches!(self.peek(), Some(Token::Semicolon)) {
            self.next();
        }
        if let Some(extra) = self.peek() {
            return Err(format!("Unexpected token at end of query: {extra:?}"));
        }

        Ok(ParsedCypher {
            nodes,
            rels,
            where_clause,
            distinct,
            returns,
            order_by,
            limit,
        })
    }

    fn parse_node_pattern(&mut self, index: usize) -> Result<NodePattern, String> {
        if !matches!(self.next(), Some(Token::LParen)) {
            return Err("Expected '(' to start node pattern".into());
        }
        let var = match self.peek() {
            Some(Token::Ident(_)) => self.expect_ident("node variable")?,
            _ => format!("_n{index}"),
        };
        let label = if matches!(self.peek(), Some(Token::Colon)) {
            self.next();
            self.expect_ident("node label")?
        } else {
            "Artifact".into()
        };
        let mut props = Vec::new();
        if matches!(self.peek(), Some(Token::LBrace)) {
            self.next();
            if !matches!(self.peek(), Some(Token::RBrace)) {
                loop {
                    let key = self.expect_ident("property name")?;
                    if !matches!(self.next(), Some(Token::Colon)) {
                        return Err(format!("Expected ':' after property '{key}'"));
                    }
                    let val = self.parse_literal()?;
                    props.push((key, val));
                    if matches!(self.peek(), Some(Token::Comma)) {
                        self.next();
                    } else {
                        break;
                    }
                }
            }
            if !matches!(self.next(), Some(Token::RBrace)) {
                return Err("Expected '}' after property map".into());
            }
        }
        if !matches!(self.next(), Some(Token::RParen)) {
            return Err("Expected ')' to close node pattern".into());
        }
        Ok(NodePattern { var, label, props })
    }

    fn parse_rel_pattern(&mut self) -> Result<RelPattern, String> {
        let left_arrow = match self.next() {
            Some(Token::ArrowLeft) => true,
            Some(Token::Dash) => false,
            other => return Err(format!("Expected '-' or '<-' for relationship, got {other:?}")),
        };
        let mut rel_types = Vec::new();
        if matches!(self.peek(), Some(Token::LBracket)) {
            self.next();
            // Optional unused rel variable before ':'
            if let Some(Token::Ident(_)) = self.peek()
                && matches!(self.tokens.get(self.pos + 1), Some(Token::Colon))
            {
                self.next();
            }
            if matches!(self.peek(), Some(Token::Colon)) {
                self.next();
                loop {
                    rel_types.push(self.expect_ident("relationship type")?);
                    if matches!(self.peek(), Some(Token::Pipe)) {
                        self.next();
                        if matches!(self.peek(), Some(Token::Colon)) {
                            self.next();
                        }
                    } else {
                        break;
                    }
                }
            }
            if !matches!(self.next(), Some(Token::RBracket)) {
                return Err("Expected ']' to close relationship pattern".into());
            }
        }
        let right_arrow = match self.next() {
            Some(Token::ArrowRight) => true,
            Some(Token::Dash) => false,
            other => return Err(format!("Expected '->' or '-' after relationship, got {other:?}")),
        };
        let dir = match (left_arrow, right_arrow) {
            (false, true) => RelDir::Right,
            (true, false) => RelDir::Left,
            _ => RelDir::Both,
        };
        Ok(RelPattern { rel_types, dir })
    }

    fn parse_or(&mut self) -> Result<WhereExpr, String> {
        let mut left = self.parse_and()?;
        while self.eat_kw("OR") {
            let right = self.parse_and()?;
            left = WhereExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<WhereExpr, String> {
        let mut left = self.parse_not()?;
        while self.eat_kw("AND") {
            let right = self.parse_not()?;
            left = WhereExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<WhereExpr, String> {
        if self.eat_kw("NOT") {
            return Ok(WhereExpr::Not(Box::new(self.parse_not()?)));
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            let inner = self.parse_or()?;
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err("Expected ')' in WHERE expression".into());
            }
            return Ok(inner);
        }
        self.parse_predicate()
    }

    fn parse_prop_ref(&mut self) -> Result<PropRef, String> {
        let var = self.expect_ident("variable")?;
        if !matches!(self.next(), Some(Token::Dot)) {
            return Err(format!("Expected '.property' after '{var}'"));
        }
        let mut prop = self.expect_ident("property name")?;
        // Allow `e.attr.field_name` shorthand
        if prop.eq_ignore_ascii_case("attr") && matches!(self.peek(), Some(Token::Dot)) {
            self.next();
            prop = self.expect_ident("attribute name")?;
        }
        Ok(PropRef { var, prop })
    }

    fn parse_predicate(&mut self) -> Result<WhereExpr, String> {
        let prop = self.parse_prop_ref()?;
        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            if !self.eat_kw("NULL") {
                return Err("Expected NULL after IS [NOT]".into());
            }
            return Ok(WhereExpr::IsNull(prop, negated));
        }
        if self.eat_kw("NOT") {
            if self.eat_kw("IN") {
                let list = self.parse_literal_list()?;
                return Ok(WhereExpr::InList(prop, list, true));
            }
            return Err("Expected IN after NOT in comparison".into());
        }
        if self.eat_kw("IN") {
            let list = self.parse_literal_list()?;
            return Ok(WhereExpr::InList(prop, list, false));
        }
        if self.eat_kw("CONTAINS") {
            let lit = self.parse_literal()?;
            return Ok(WhereExpr::Cmp(prop, CmpOp::Contains, lit));
        }
        if self.eat_kw("STARTS") {
            if !self.eat_kw("WITH") {
                return Err("Expected WITH after STARTS".into());
            }
            let lit = self.parse_literal()?;
            return Ok(WhereExpr::Cmp(prop, CmpOp::StartsWith, lit));
        }
        if self.eat_kw("ENDS") {
            if !self.eat_kw("WITH") {
                return Err("Expected WITH after ENDS".into());
            }
            let lit = self.parse_literal()?;
            return Ok(WhereExpr::Cmp(prop, CmpOp::EndsWith, lit));
        }
        let op = match self.next() {
            Some(Token::Eq) => CmpOp::Eq,
            Some(Token::Neq) => CmpOp::Neq,
            Some(Token::Lt) => CmpOp::Lt,
            Some(Token::Le) => CmpOp::Le,
            Some(Token::Gt) => CmpOp::Gt,
            Some(Token::Ge) => CmpOp::Ge,
            Some(Token::RegexMatch) => CmpOp::Regex,
            other => return Err(format!("Expected comparison operator, found {other:?}")),
        };
        let lit = self.parse_literal()?;
        Ok(WhereExpr::Cmp(prop, op, lit))
    }

    fn parse_literal_list(&mut self) -> Result<Vec<Literal>, String> {
        if !matches!(self.next(), Some(Token::LBracket)) {
            return Err("Expected '[' to start list".into());
        }
        let mut items = Vec::new();
        if !matches!(self.peek(), Some(Token::RBracket)) {
            loop {
                items.push(self.parse_literal()?);
                if matches!(self.peek(), Some(Token::Comma)) {
                    self.next();
                } else {
                    break;
                }
            }
        }
        if !matches!(self.next(), Some(Token::RBracket)) {
            return Err("Expected ']' to close list".into());
        }
        if items.is_empty() || items.len() > 200 {
            return Err("IN list must contain between 1 and 200 items".into());
        }
        Ok(items)
    }

    fn parse_literal(&mut self) -> Result<Literal, String> {
        match self.next() {
            Some(Token::Str(s)) => Ok(Literal::Str(s)),
            Some(Token::Int(n)) => Ok(Literal::Int(n)),
            Some(Token::Float(f)) => Ok(Literal::Float(f)),
            Some(Token::Ident(s)) if s.eq_ignore_ascii_case("true") => Ok(Literal::Bool(true)),
            Some(Token::Ident(s)) if s.eq_ignore_ascii_case("false") => Ok(Literal::Bool(false)),
            Some(Token::Ident(s)) if s.eq_ignore_ascii_case("null") => Ok(Literal::Null),
            other => Err(format!("Expected literal value, found {other:?}")),
        }
    }

    fn parse_return_item(&mut self) -> Result<ReturnItem, String> {
        let expr = if matches!(self.peek(), Some(Token::Star)) {
            self.next();
            ReturnExpr::Star
        } else if self.peek_kw("COUNT") && matches!(self.tokens.get(self.pos + 1), Some(Token::LParen)) {
            self.next(); // COUNT
            self.next(); // (
            let distinct = self.eat_kw("DISTINCT");
            let var = if matches!(self.peek(), Some(Token::Star)) {
                self.next();
                None
            } else {
                Some(self.expect_ident("variable inside COUNT(...)")?)
            };
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err("Expected ')' after COUNT(...)".into());
            }
            ReturnExpr::Count(var, distinct)
        } else {
            let var = self.expect_ident("RETURN expression")?;
            if matches!(self.peek(), Some(Token::Dot)) {
                self.next();
                let mut prop = self.expect_ident("property name")?;
                if prop.eq_ignore_ascii_case("attr") && matches!(self.peek(), Some(Token::Dot)) {
                    self.next();
                    prop = self.expect_ident("attribute name")?;
                }
                ReturnExpr::Prop(PropRef { var, prop })
            } else {
                ReturnExpr::Node(var)
            }
        };
        let alias = if self.eat_kw("AS") {
            Some(self.expect_ident("column alias")?)
        } else {
            None
        };
        Ok(ReturnItem { expr, alias })
    }

    fn parse_order_target(&mut self) -> Result<OrderTarget, String> {
        let name = self.expect_ident("ORDER BY column or property")?;
        if matches!(self.peek(), Some(Token::Dot)) {
            self.next();
            let mut prop = self.expect_ident("property name")?;
            if prop.eq_ignore_ascii_case("attr") && matches!(self.peek(), Some(Token::Dot)) {
                self.next();
                prop = self.expect_ident("attribute name")?;
            }
            Ok(OrderTarget::Prop(PropRef { var: name, prop }))
        } else {
            Ok(OrderTarget::Alias(name))
        }
    }
}

// ============================================================================
// SQL Compiler & Executor
// ============================================================================

struct BoundNode {
    var: String,
    alias: String,
    label: String,
    table: NodeTable,
}

fn label_to_table_and_filter(label: &str, alias: &str) -> (NodeTable, Option<String>) {
    match label.to_ascii_lowercase().as_str() {
        "file" => (NodeTable::Files, Some(format!("{alias}.kind = 'file'"))),
        "directory" | "dir" | "folder" => {
            (NodeTable::Files, Some(format!("{alias}.kind = 'directory'")))
        }
        "deletedfile" | "deleted" => (
            NodeTable::Files,
            Some(format!("{alias}.allocation = 'deleted'")),
        ),
        "derivedfile" | "derived" => (
            NodeTable::Files,
            Some(format!("{alias}.allocation = 'derived'")),
        ),
        "artifact" => (NodeTable::Artifacts, None),
        "eventlog" | "event" | "evtx" => (
            NodeTable::Artifacts,
            Some(format!(
                "({alias}.artifact_type = 'os.event_log_record' OR starts_with({alias}.artifact_type, 'os.event') OR contains({alias}.details_json, '\"event_id\"'))"
            )),
        ),
        "account" | "user" | "osaccount" => (
            NodeTable::Artifacts,
            Some(format!(
                "{alias}.artifact_type IN ('os.account', 'os.account_group')"
            )),
        ),
        "credential" | "secret" => (
            NodeTable::Artifacts,
            Some(format!("{alias}.artifact_type = 'os.account_credential'")),
        ),
        "process" | "execution" => (
            NodeTable::Artifacts,
            Some(format!(
                "{alias}.artifact_type IN ('os.process', 'os.program_execution', 'os.prefetch_execution', 'memory.process')"
            )),
        ),
        "service" => (
            NodeTable::Artifacts,
            Some(format!("{alias}.artifact_type = 'os.service'")),
        ),
        "download" => (
            NodeTable::Artifacts,
            Some(format!(
                "{alias}.artifact_type IN ('web.download', 'windows.download_origin')"
            )),
        ),
        "web" | "browser" => (
            NodeTable::Artifacts,
            Some(format!("starts_with({alias}.artifact_type, 'web.')")),
        ),
        "network" => (
            NodeTable::Artifacts,
            Some(format!("starts_with({alias}.artifact_type, 'network.')")),
        ),
        "registry" => (
            NodeTable::Artifacts,
            Some(format!(
                "(starts_with({alias}.artifact_type, 'windows.registry') OR starts_with({alias}.artifact_type, 'os.registry'))"
            )),
        ),
        "persistence" => (
            NodeTable::Artifacts,
            Some(format!(
                "{alias}.artifact_type IN ('os.autorun', 'os.scheduled_task', 'os.service', 'windows.startup')"
            )),
        ),
        _ => (
            NodeTable::Artifacts,
            // Treat unknown label as an exact/prefix artifact type (replacing `_` with `.` if needed)
            None,
        ),
    }
}

fn is_safe_attr_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_safe_ascii_lit(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

enum CompiledProp {
    /// Direct SQL column expression (string or numeric).
    Column { sql: String, is_numeric: bool },
    /// JSON attribute inside `details_json` with SIMD key pre-filter.
    JsonAttr {
        alias: String,
        attr_key: String,
        extract_sql: String,
    },
}

fn resolve_prop(node: &BoundNode, prop: &str) -> Result<CompiledProp, String> {
    let a = &node.alias;
    let p = prop.to_ascii_lowercase();
    match node.table {
        NodeTable::Files => match p.as_str() {
            "id" => Ok(CompiledProp::Column { sql: format!("{a}.id"), is_numeric: false }),
            "name" | "title" => Ok(CompiledProp::Column { sql: format!("{a}.name"), is_numeric: false }),
            "path" | "relative_path" | "source" => Ok(CompiledProp::Column { sql: format!("{a}.relative_path"), is_numeric: false }),
            "extension" | "ext" => Ok(CompiledProp::Column { sql: format!("{a}.extension"), is_numeric: false }),
            "mime" | "mime_type" => Ok(CompiledProp::Column { sql: format!("COALESCE({a}.detected_mime_type, {a}.mime_type)"), is_numeric: false }),
            "size" => Ok(CompiledProp::Column { sql: format!("{a}.size"), is_numeric: true }),
            "kind" => Ok(CompiledProp::Column { sql: format!("{a}.kind"), is_numeric: false }),
            "allocation" => Ok(CompiledProp::Column { sql: format!("{a}.allocation"), is_numeric: false }),
            "hash" | "sha256" => Ok(CompiledProp::Column { sql: format!("COALESCE({a}.content_sha256, {a}.hash)"), is_numeric: false }),
            "modified" | "modified_at" | "timestamp" => Ok(CompiledProp::Column { sql: format!("{a}.modified_at"), is_numeric: false }),
            "created" | "created_at" => Ok(CompiledProp::Column { sql: format!("{a}.created_at"), is_numeric: false }),
            "owner" => Ok(CompiledProp::Column { sql: format!("{a}.owner"), is_numeric: false }),
            "source_id" | "data_source_id" => Ok(CompiledProp::Column { sql: format!("{a}.data_source_id"), is_numeric: false }),
            _ => Err(format!("Unknown File property '{prop}' (supported: id, name, path, extension, mime, size, kind, allocation, hash, modified, created, owner)")),
        },
        NodeTable::Artifacts => {
            if is_sensitive_field_name(prop) {
                return Err(format!("Property '{prop}' is redacted and cannot be queried in Cypher"));
            }
            match p.as_str() {
                "id" => Ok(CompiledProp::Column { sql: format!("{a}.id"), is_numeric: false }),
                "type" | "artifact_type" => Ok(CompiledProp::Column { sql: format!("{a}.artifact_type"), is_numeric: false }),
                "title" => Ok(CompiledProp::Column { sql: format!("{a}.title"), is_numeric: false }),
                "value" => Ok(CompiledProp::Column {
                    sql: format!("CASE WHEN {a}.artifact_type IN ('os.account_credential','os.system_secret') THEN '[REDACTED]' ELSE {a}.value END"),
                    is_numeric: false,
                }),
                "source" | "path" => Ok(CompiledProp::Column { sql: format!("{a}.source"), is_numeric: false }),
                "timestamp" | "event_timestamp" | "time" => Ok(CompiledProp::Column { sql: format!("{a}.event_timestamp"), is_numeric: false }),
                "domain" => Ok(CompiledProp::Column { sql: format!("{a}.domain"), is_numeric: false }),
                "parser" | "parser_id" => Ok(CompiledProp::Column { sql: format!("{a}.parser_id"), is_numeric: false }),
                "file_id" => Ok(CompiledProp::Column { sql: format!("{a}.file_id"), is_numeric: false }),
                "source_id" | "data_source_id" => Ok(CompiledProp::Column { sql: format!("{a}.data_source_id"), is_numeric: false }),
                _ => {
                    if !is_safe_attr_ident(prop) {
                        return Err(format!("Invalid attribute name '{prop}'"));
                    }
                    let attr_key = match p.as_str() {
                        "eid" | "eventid" => "event_id".to_owned(),
                        _ => prop.to_owned(),
                    };
                    let extract_sql = if attr_key == "provider" {
                        format!(
                            "COALESCE(json_extract_string({a}.details_json, '$.attributes.provider'), json_extract_string({a}.details_json, '$.attributes.provider_name'))"
                        )
                    } else if attr_key == "user" {
                        format!(
                            "COALESCE(json_extract_string({a}.details_json, '$.attributes.username'), json_extract_string({a}.details_json, '$.attributes.target_user_name'), json_extract_string({a}.details_json, '$.attributes.subject_user_name'), json_extract_string({a}.details_json, '$.attributes.user'))"
                        )
                    } else {
                        format!("json_extract_string({a}.details_json, '$.attributes.{attr_key}')")
                    };
                    Ok(CompiledProp::JsonAttr {
                        alias: a.clone(),
                        attr_key,
                        extract_sql,
                    })
                }
            }
        }
    }
}

fn literal_to_string(lit: &Literal) -> Option<String> {
    match lit {
        Literal::Str(s) => Some(s.clone()),
        Literal::Int(n) => Some(n.to_string()),
        Literal::Float(f) => Some(f.to_string()),
        Literal::Bool(b) => Some(if *b { "true" } else { "false" }.into()),
        Literal::Null => None,
    }
}

fn compile_where(
    expr: &WhereExpr,
    node_map: &HashMap<String, usize>,
    nodes: &[BoundNode],
    params: &mut Vec<DuckValue>,
) -> Result<String, String> {
    match expr {
        WhereExpr::And(l, r) => Ok(format!(
            "({} AND {})",
            compile_where(l, node_map, nodes, params)?,
            compile_where(r, node_map, nodes, params)?
        )),
        WhereExpr::Or(l, r) => Ok(format!(
            "({} OR {})",
            compile_where(l, node_map, nodes, params)?,
            compile_where(r, node_map, nodes, params)?
        )),
        WhereExpr::Not(inner) => Ok(format!(
            "(NOT {})",
            compile_where(inner, node_map, nodes, params)?
        )),
        WhereExpr::IsNull(pref, negated) => {
            let idx = *node_map
                .get(&pref.var)
                .ok_or_else(|| format!("Unknown variable '{}' in WHERE", pref.var))?;
            let cp = resolve_prop(&nodes[idx], &pref.prop)?;
            let sql_expr = match cp {
                CompiledProp::Column { sql, .. } => sql,
                CompiledProp::JsonAttr { extract_sql, .. } => extract_sql,
            };
            Ok(if *negated {
                format!("({sql_expr} IS NOT NULL)")
            } else {
                format!("({sql_expr} IS NULL)")
            })
        }
        WhereExpr::InList(pref, list, negated) => {
            let idx = *node_map
                .get(&pref.var)
                .ok_or_else(|| format!("Unknown variable '{}' in WHERE", pref.var))?;
            let cp = resolve_prop(&nodes[idx], &pref.prop)?;
            let not_kw = if *negated { "NOT " } else { "" };
            match cp {
                CompiledProp::Column { sql, is_numeric } => {
                    let placeholders = vec!["?"; list.len()].join(",");
                    for item in list {
                        if is_numeric {
                            match item {
                                Literal::Int(n) => params.push(DuckValue::BigInt(*n)),
                                Literal::Float(f) => params.push(DuckValue::Double(*f)),
                                _ => return Err(format!("Numeric property '{}' requires numeric values in IN list", pref.prop)),
                            }
                        } else {
                            let s = literal_to_string(item).unwrap_or_default().to_lowercase();
                            params.push(DuckValue::Text(s));
                        }
                    }
                    if is_numeric {
                        Ok(format!("({sql} {not_kw}IN ({placeholders}))"))
                    } else {
                        Ok(format!("(lower(COALESCE({sql}, '')) {not_kw}IN ({placeholders}))"))
                    }
                }
                CompiledProp::JsonAttr {
                    alias,
                    attr_key,
                    extract_sql,
                } => {
                    let placeholders = vec!["?"; list.len()].join(",");
                    let mut pre_clauses = Vec::new();
                    if !*negated {
                        pre_clauses.push(json_key_prefilter(&alias, &attr_key));
                        let mut val_pres = Vec::new();
                        let mut all_safe = true;
                        for item in list {
                            if let Some(s) = literal_to_string(item)
                                && is_safe_ascii_lit(&s)
                            {
                                val_pres.push(format!("contains({alias}.details_json, ?)"));
                                params.push(DuckValue::Text(s));
                            } else {
                                all_safe = false;
                                break;
                            }
                        }
                        if all_safe && !val_pres.is_empty() {
                            pre_clauses.push(format!("({})", val_pres.join(" OR ")));
                        } else {
                            // Remove any partial params pushed before bailing out
                            let to_drop = val_pres.len();
                            params.truncate(params.len() - to_drop);
                        }
                    }
                    for item in list {
                        let s = literal_to_string(item).unwrap_or_default().to_lowercase();
                        params.push(DuckValue::Text(s));
                    }
                    if !*negated {
                        Ok(format!(
                            "({alias}.artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN ({}) THEN lower(COALESCE({extract_sql}, '')) IN ({placeholders}) ELSE FALSE END)",
                            pre_clauses.join(" AND ")
                        ))
                    } else {
                        Ok(format!(
                            "(lower(COALESCE({extract_sql}, '')) NOT IN ({placeholders}))"
                        ))
                    }
                }
            }
        }
        WhereExpr::Cmp(pref, op, lit) => {
            let idx = *node_map
                .get(&pref.var)
                .ok_or_else(|| format!("Unknown variable '{}' in WHERE", pref.var))?;
            let cp = resolve_prop(&nodes[idx], &pref.prop)?;
            compile_cmp(&cp, &pref.prop, *op, lit, params)
        }
    }
}

fn json_key_prefilter(alias: &str, attr_key: &str) -> String {
    if attr_key == "provider" {
        format!(
            "(contains({alias}.details_json, '\"provider\"') OR contains({alias}.details_json, '\"provider_name\"'))"
        )
    } else if attr_key == "user" {
        format!(
            "(contains({alias}.details_json, '\"username\"') OR contains({alias}.details_json, '\"target_user_name\"') OR contains({alias}.details_json, '\"subject_user_name\"') OR contains({alias}.details_json, '\"user\"'))"
        )
    } else {
        format!("contains({alias}.details_json, '\"{attr_key}\"')")
    }
}

fn compile_cmp(
    cp: &CompiledProp,
    prop_name: &str,
    op: CmpOp,
    lit: &Literal,
    params: &mut Vec<DuckValue>,
) -> Result<String, String> {
    match cp {
        CompiledProp::Column { sql, is_numeric } => {
            if *is_numeric {
                let sql_op = match op {
                    CmpOp::Eq => "=",
                    CmpOp::Neq => "<>",
                    CmpOp::Lt => "<",
                    CmpOp::Le => "<=",
                    CmpOp::Gt => ">",
                    CmpOp::Ge => ">=",
                    _ => return Err(format!("String operator not supported on numeric property '{prop_name}'")),
                };
                match lit {
                    Literal::Int(n) => params.push(DuckValue::BigInt(*n)),
                    Literal::Float(f) => params.push(DuckValue::Double(*f)),
                    _ => return Err(format!("Property '{prop_name}' expects a number")),
                }
                return Ok(format!("({sql} {sql_op} ?)"));
            }
            let s = literal_to_string(lit)
                .ok_or_else(|| format!("Use IS NULL / IS NOT NULL instead of comparing '{prop_name}' to null"))?;
            match op {
                CmpOp::Eq => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!("(lower(COALESCE({sql}, '')) = ?)"))
                }
                CmpOp::Neq => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!("(lower(COALESCE({sql}, '')) <> ?)"))
                }
                CmpOp::Lt => {
                    params.push(DuckValue::Text(s));
                    Ok(format!("(COALESCE({sql}, '') < ?)"))
                }
                CmpOp::Le => {
                    params.push(DuckValue::Text(s));
                    Ok(format!("(COALESCE({sql}, '') <= ?)"))
                }
                CmpOp::Gt => {
                    params.push(DuckValue::Text(s));
                    Ok(format!("(COALESCE({sql}, '') > ?)"))
                }
                CmpOp::Ge => {
                    params.push(DuckValue::Text(s));
                    Ok(format!("(COALESCE({sql}, '') >= ?)"))
                }
                CmpOp::Contains => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!("contains(lower(COALESCE({sql}, '')), ?)"))
                }
                CmpOp::StartsWith => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!("starts_with(lower(COALESCE({sql}, '')), ?)"))
                }
                CmpOp::EndsWith => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!("ends_with(lower(COALESCE({sql}, '')), ?)"))
                }
                CmpOp::Regex => {
                    params.push(DuckValue::Text(s));
                    Ok(format!("regexp_matches(COALESCE({sql}, ''), ?, 'i')"))
                }
            }
        }
        CompiledProp::JsonAttr {
            alias,
            attr_key,
            extract_sql,
        } => {
            let s = literal_to_string(lit)
                .ok_or_else(|| format!("Use IS NULL / IS NOT NULL instead of comparing '{prop_name}' to null"))?;
            let key_pre = json_key_prefilter(alias, attr_key);
            match op {
                CmpOp::Eq => {
                    let pre = if is_safe_ascii_lit(&s) && s.chars().all(|c| c.is_ascii_digit() || matches!(c, '-' | '_' | '.')) {
                        params.push(DuckValue::Text(s.clone()));
                        format!("{key_pre} AND contains({alias}.details_json, ?)")
                    } else {
                        key_pre
                    };
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!(
                        "({alias}.artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN ({pre}) THEN lower(COALESCE({extract_sql}, '')) = ? ELSE FALSE END)"
                    ))
                }
                CmpOp::Neq => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!("(lower(COALESCE({extract_sql}, '')) <> ?)"))
                }
                CmpOp::Contains => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!(
                        "({alias}.artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN ({key_pre}) THEN contains(lower(COALESCE({extract_sql}, '')), ?) ELSE FALSE END)"
                    ))
                }
                CmpOp::StartsWith => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!(
                        "({alias}.artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN ({key_pre}) THEN starts_with(lower(COALESCE({extract_sql}, '')), ?) ELSE FALSE END)"
                    ))
                }
                CmpOp::EndsWith => {
                    params.push(DuckValue::Text(s.to_lowercase()));
                    Ok(format!(
                        "({alias}.artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN ({key_pre}) THEN ends_with(lower(COALESCE({extract_sql}, '')), ?) ELSE FALSE END)"
                    ))
                }
                CmpOp::Regex => {
                    params.push(DuckValue::Text(s));
                    Ok(format!(
                        "({alias}.artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN ({key_pre}) THEN regexp_matches(COALESCE({extract_sql}, ''), ?, 'i') ELSE FALSE END)"
                    ))
                }
                CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                    let sql_op = match op {
                        CmpOp::Lt => "<",
                        CmpOp::Le => "<=",
                        CmpOp::Gt => ">",
                        CmpOp::Ge => ">=",
                        _ => unreachable!(),
                    };
                    if let Literal::Int(n) = lit {
                        params.push(DuckValue::BigInt(*n));
                        Ok(format!(
                            "({alias}.artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN ({key_pre}) THEN TRY_CAST({extract_sql} AS BIGINT) {sql_op} ? ELSE FALSE END)"
                        ))
                    } else {
                        params.push(DuckValue::Text(s));
                        Ok(format!(
                            "({alias}.artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN ({key_pre}) THEN COALESCE({extract_sql}, '') {sql_op} ? ELSE FALSE END)"
                        ))
                    }
                }
            }
        }
    }
}

fn compile_relationship_join(
    left: &BoundNode,
    right: &BoundNode,
    rel: &RelPattern,
    rel_idx: usize,
    case_id: &str,
    from_parts: &mut Vec<String>,
    where_clauses: &mut Vec<String>,
    params: &mut Vec<DuckValue>,
) -> Result<String, String> {
    let rel_name = rel
        .rel_types
        .first()
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| "RELATED".into());
    let la = &left.alias;
    let ra = &right.alias;

    match (left.table, right.table) {
        (NodeTable::Files, NodeTable::Artifacts) => {
            where_clauses.push(format!("{ra}.file_id = {la}.id"));
            Ok(if rel.rel_types.is_empty() {
                "HAS_ARTIFACT".into()
            } else {
                rel_name
            })
        }
        (NodeTable::Artifacts, NodeTable::Files) => {
            where_clauses.push(format!("{la}.file_id = {ra}.id"));
            Ok(if rel.rel_types.is_empty() {
                "FROM_FILE".into()
            } else {
                rel_name
            })
        }
        (NodeTable::Files, NodeTable::Files) => {
            let dr = format!("dr{rel_idx}");
            from_parts.push(format!("INNER JOIN derived_relationships AS {dr} ON {dr}.case_id = ?"));
            params.push(DuckValue::Text(case_id.to_owned()));
            let is_reverse = rel.dir == RelDir::Left
                || rel
                    .rel_types
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case("DERIVED_FROM"));
            if is_reverse {
                where_clauses.push(format!(
                    "{dr}.child_file_id = {la}.id AND {dr}.parent_file_id = {ra}.id"
                ));
                Ok("DERIVED_FROM".into())
            } else {
                where_clauses.push(format!(
                    "{dr}.parent_file_id = {la}.id AND {dr}.child_file_id = {ra}.id"
                ));
                Ok("DERIVED".into())
            }
        }
        (NodeTable::Artifacts, NodeTable::Artifacts) => {
            let rt_upper = rel_name.as_str();
            if rt_upper == "SAME_FILE" {
                where_clauses.push(format!(
                    "{la}.file_id IS NOT NULL AND {la}.file_id = {ra}.file_id AND {la}.id <> {ra}.id"
                ));
                Ok("SAME_FILE".into())
            } else if rt_upper == "SAME_DOMAIN" {
                where_clauses.push(format!(
                    "{la}.domain IS NOT NULL AND {la}.domain <> '' AND lower({la}.domain) = lower({ra}.domain) AND {la}.id <> {ra}.id"
                ));
                Ok("SAME_DOMAIN".into())
            } else if rt_upper == "SAME_COMPUTER" {
                where_clauses.push(format!(
                    "contains({la}.details_json, '\"computer\"') AND contains({ra}.details_json, '\"computer\"') AND lower(json_extract_string({la}.details_json, '$.attributes.computer')) = lower(json_extract_string({ra}.details_json, '$.attributes.computer')) AND {la}.id <> {ra}.id"
                ));
                Ok("SAME_COMPUTER".into())
            } else if left.label.eq_ignore_ascii_case("account")
                || left.label.eq_ignore_ascii_case("user")
                || right.label.eq_ignore_ascii_case("account")
                || right.label.eq_ignore_ascii_case("user")
            {
                let (acct, other) = if left.label.eq_ignore_ascii_case("account")
                    || left.label.eq_ignore_ascii_case("user")
                {
                    (la, ra)
                } else {
                    (ra, la)
                };
                // Account <-> Artifact join on SID or username with SIMD key pre-filter
                where_clauses.push(format!(
                    "{acct}.id <> {other}.id AND (\
                        (contains({acct}.details_json, '\"sid\"') AND contains({other}.details_json, json_extract_string({acct}.details_json, '$.attributes.sid')) AND COALESCE(json_extract_string({other}.details_json, '$.attributes.sid'), json_extract_string({other}.details_json, '$.attributes.target_user_sid'), json_extract_string({other}.details_json, '$.attributes.user_sid'), json_extract_string({other}.details_json, '$.attributes.system_user_sid')) = json_extract_string({acct}.details_json, '$.attributes.sid')) \
                        OR (contains({acct}.details_json, '\"username\"') AND (contains({other}.details_json, '\"username\"') OR contains({other}.details_json, '\"target_user_name\"') OR contains({other}.details_json, '\"subject_user_name\"')) AND lower(COALESCE(json_extract_string({other}.details_json, '$.attributes.username'), json_extract_string({other}.details_json, '$.attributes.target_user_name'), json_extract_string({other}.details_json, '$.attributes.subject_user_name'), '')) = lower(COALESCE(json_extract_string({acct}.details_json, '$.attributes.username'), ''))) \
                    )"
                ));
                Ok(if rel.rel_types.is_empty() {
                    "HAS_ARTIFACT".into()
                } else {
                    rel_name
                })
            } else {
                // Default artifact-to-artifact link: shared source file
                where_clauses.push(format!(
                    "{la}.file_id IS NOT NULL AND {la}.file_id = {ra}.file_id AND {la}.id <> {ra}.id"
                ));
                Ok("SAME_FILE".into())
            }
        }
    }
}

pub fn execute_cypher(
    connection: &Connection,
    case_id: &str,
    data_source_id: Option<&str>,
    query_str: &str,
) -> AppResult<CypherQueryResult> {
    let t0 = Instant::now();
    let trimmed = query_str.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Enter a Cypher query starting with MATCH".into()));
    }
    let tokens = tokenize(trimmed).map_err(AppError::BadRequest)?;
    let mut parser = Parser { tokens, pos: 0 };
    let parsed = parser.parse_query().map_err(AppError::BadRequest)?;

    let mut bound_nodes = Vec::with_capacity(parsed.nodes.len());
    let mut node_map = HashMap::new();
    let mut from_parts = Vec::new();
    let mut where_clauses = Vec::new();
    let mut params: Vec<DuckValue> = Vec::new();

    for (idx, np) in parsed.nodes.iter().enumerate() {
        let alias = format!("n{idx}");
        let (table, label_filter) = label_to_table_and_filter(&np.label, &alias);
        if node_map.insert(np.var.clone(), idx).is_some() {
            return Err(AppError::BadRequest(format!(
                "Duplicate node variable '{}' in MATCH pattern",
                np.var
            )));
        }
        let tbl_name = match table {
            NodeTable::Files => "files",
            NodeTable::Artifacts => "artifacts",
        };
        if idx == 0 {
            from_parts.push(format!("FROM {tbl_name} AS {alias}"));
        } else {
            from_parts.push(format!("CROSS JOIN {tbl_name} AS {alias}"));
        }
        where_clauses.push(format!("{alias}.case_id = ?"));
        params.push(DuckValue::Text(case_id.to_owned()));
        if let Some(src) = data_source_id {
            where_clauses.push(format!("{alias}.data_source_id = ?"));
            params.push(DuckValue::Text(src.to_owned()));
        }
        if table == NodeTable::Artifacts {
            where_clauses.push(format!("COALESCE({alias}.is_current, TRUE) = TRUE"));
        }
        if let Some(filter) = label_filter {
            where_clauses.push(filter);
        }
        bound_nodes.push(BoundNode {
            var: np.var.clone(),
            alias,
            label: np.label.clone(),
            table,
        });
    }

    // Inline `{prop: val}` filters on each node pattern
    for (idx, np) in parsed.nodes.iter().enumerate() {
        for (prop, lit) in &np.props {
            let cp = resolve_prop(&bound_nodes[idx], prop).map_err(AppError::BadRequest)?;
            let sql = compile_cmp(&cp, prop, CmpOp::Eq, lit, &mut params)
                .map_err(AppError::BadRequest)?;
            where_clauses.push(sql);
        }
    }

    // Compile relationship joins
    let mut rel_labels = Vec::with_capacity(parsed.rels.len());
    for (ridx, rel) in parsed.rels.iter().enumerate() {
        let label = compile_relationship_join(
            &bound_nodes[ridx],
            &bound_nodes[ridx + 1],
            rel,
            ridx,
            case_id,
            &mut from_parts,
            &mut where_clauses,
            &mut params,
        )
        .map_err(AppError::BadRequest)?;
        rel_labels.push(label);
    }

    // Compile WHERE expression
    if let Some(where_expr) = &parsed.where_clause {
        let sql = compile_where(where_expr, &node_map, &bound_nodes, &mut params)
            .map_err(AppError::BadRequest)?;
        where_clauses.push(sql);
    }

    // Determine if this is an aggregate query
    let is_aggregate = parsed
        .returns
        .iter()
        .any(|r| matches!(r.expr, ReturnExpr::Count(_, _)));

    // Build SELECT expressions, column headers, and GROUP BY expressions
    let mut columns = Vec::new();
    let mut select_sqls = Vec::new();
    let mut group_by_sqls = Vec::new();
    let mut alias_to_select_sql = HashMap::<String, String>::new();

    for item in &parsed.returns {
        match &item.expr {
            ReturnExpr::Star => {
                for node in &bound_nodes {
                    push_default_node_columns(node, &mut columns, &mut select_sqls, &mut group_by_sqls);
                }
            }
            ReturnExpr::Node(var) => {
                let idx = *node_map
                    .get(var)
                    .ok_or_else(|| AppError::BadRequest(format!("Unknown variable '{var}' in RETURN")))?;
                push_default_node_columns(
                    &bound_nodes[idx],
                    &mut columns,
                    &mut select_sqls,
                    &mut group_by_sqls,
                );
            }
            ReturnExpr::Prop(pref) => {
                let idx = *node_map
                    .get(&pref.var)
                    .ok_or_else(|| AppError::BadRequest(format!("Unknown variable '{}' in RETURN", pref.var)))?;
                let cp = resolve_prop(&bound_nodes[idx], &pref.prop).map_err(AppError::BadRequest)?;
                let raw_sql = match cp {
                    CompiledProp::Column { sql, .. } => sql,
                    CompiledProp::JsonAttr { extract_sql, .. } => extract_sql,
                };
                let col_name = item
                    .alias
                    .clone()
                    .unwrap_or_else(|| format!("{}.{}", pref.var, pref.prop));
                let cast_sql = format!("COALESCE(CAST({raw_sql} AS VARCHAR), '')");
                alias_to_select_sql.insert(col_name.to_ascii_lowercase(), raw_sql.clone());
                columns.push(col_name);
                select_sqls.push(cast_sql);
                group_by_sqls.push(raw_sql);
            }
            ReturnExpr::Count(var, distinct) => {
                let target_sql = match var {
                    None => "*".to_owned(),
                    Some(v) => {
                        let idx = *node_map
                            .get(v)
                            .ok_or_else(|| AppError::BadRequest(format!("Unknown variable '{v}' in COUNT")))?;
                        let a = &bound_nodes[idx].alias;
                        if *distinct {
                            format!("DISTINCT {a}.id")
                        } else {
                            format!("{a}.id")
                        }
                    }
                };
                let agg = format!("COUNT({target_sql})");
                let col_name = item.alias.clone().unwrap_or_else(|| agg.clone());
                alias_to_select_sql.insert(col_name.to_ascii_lowercase(), agg.clone());
                columns.push(col_name);
                select_sqls.push(format!("CAST({agg} AS VARCHAR)"));
            }
        }
    }

    let user_col_count = select_sqls.len();

    // For non-aggregate queries, append hidden node metadata columns so we can
    // populate interactive BloodHound graph nodes/edges and row click targets!
    if !is_aggregate {
        for node in &bound_nodes {
            let a = &node.alias;
            match node.table {
                NodeTable::Files => {
                    select_sqls.push(format!("{a}.id"));
                    select_sqls.push(format!("COALESCE({a}.name, '')"));
                    select_sqls.push(format!("COALESCE({a}.relative_path, '')"));
                    select_sqls.push(format!("{a}.id")); // file_id
                    select_sqls.push("''".into()); // artifact_id
                    select_sqls.push(format!("{a}.data_source_id"));
                }
                NodeTable::Artifacts => {
                    select_sqls.push(format!("{a}.id"));
                    select_sqls.push(format!("COALESCE({a}.title, {a}.artifact_type)"));
                    select_sqls.push(format!("COALESCE({a}.source, '')"));
                    select_sqls.push(format!("COALESCE({a}.file_id, '')"));
                    select_sqls.push(format!("{a}.id"));
                    select_sqls.push(format!("{a}.data_source_id"));
                }
            }
        }
    }

    let distinct_kw = if parsed.distinct { "DISTINCT " } else { "" };
    let mut sql = format!(
        "SELECT {distinct_kw}{} {} WHERE {}",
        select_sqls.join(", "),
        from_parts.join(" "),
        where_clauses.join(" AND ")
    );

    if is_aggregate && !group_by_sqls.is_empty() {
        sql.push_str(&format!(" GROUP BY {}", group_by_sqls.join(", ")));
    }

    if !parsed.order_by.is_empty() {
        let mut order_parts = Vec::new();
        for o in &parsed.order_by {
            let expr_sql = match &o.target {
                OrderTarget::Prop(pref) => {
                    let idx = *node_map
                        .get(&pref.var)
                        .ok_or_else(|| AppError::BadRequest(format!("Unknown variable '{}' in ORDER BY", pref.var)))?;
                    let cp = resolve_prop(&bound_nodes[idx], &pref.prop).map_err(AppError::BadRequest)?;
                    match cp {
                        CompiledProp::Column { sql, .. } => sql,
                        CompiledProp::JsonAttr { extract_sql, .. } => extract_sql,
                    }
                }
                OrderTarget::Alias(alias) => alias_to_select_sql
                    .get(&alias.to_ascii_lowercase())
                    .cloned()
                    .ok_or_else(|| AppError::BadRequest(format!("Unknown ORDER BY alias '{alias}'")))?,
            };
            let dir = if o.desc { "DESC" } else { "ASC" };
            order_parts.push(format!("{expr_sql} {dir}"));
        }
        sql.push_str(&format!(" ORDER BY {}", order_parts.join(", ")));
    }

    let fetch_limit = parsed.limit + 1;
    sql.push_str(&format!(" LIMIT {fetch_limit}"));

    let mut stmt = connection.prepare(&sql)?;
    let mut query_rows = stmt.query(params_from_iter(&params))?;

    let mut rows = Vec::new();
    let mut row_targets = Vec::new();
    let mut graph_nodes = Vec::new();
    let mut seen_nodes = HashSet::new();
    let mut graph_edges = Vec::new();
    let mut seen_edges = HashSet::new();
    let mut truncated = false;

    while let Some(row) = query_rows.next()? {
        if rows.len() >= parsed.limit {
            truncated = true;
            break;
        }
        let mut out_row = Vec::with_capacity(user_col_count);
        for c in 0..user_col_count {
            let val: Option<String> = row.get(c)?;
            out_row.push(val.unwrap_or_default());
        }
        rows.push(out_row);

        if !is_aggregate {
            let mut row_nodes = Vec::with_capacity(bound_nodes.len());
            for (nidx, bnode) in bound_nodes.iter().enumerate() {
                let base = user_col_count + nidx * 6;
                let id: String = row.get::<_, Option<String>>(base)?.unwrap_or_default();
                let title: String = row.get::<_, Option<String>>(base + 1)?.unwrap_or_default();
                let subtitle: String = row.get::<_, Option<String>>(base + 2)?.unwrap_or_default();
                let file_id_raw: String = row.get::<_, Option<String>>(base + 3)?.unwrap_or_default();
                let art_id_raw: String = row.get::<_, Option<String>>(base + 4)?.unwrap_or_default();
                let src_id: String = row.get::<_, Option<String>>(base + 5)?.unwrap_or_default();
                let kind = match bnode.table {
                    NodeTable::Files => "file",
                    NodeTable::Artifacts => "artifact",
                };
                let node_uid = format!("{kind}:{id}");
                let node = CypherNode {
                    id: node_uid.clone(),
                    label: bnode.label.clone(),
                    kind: kind.into(),
                    title,
                    subtitle,
                    file_id: (!file_id_raw.is_empty()).then_some(file_id_raw),
                    artifact_id: (!art_id_raw.is_empty()).then_some(art_id_raw),
                    data_source_id: src_id,
                };
                if seen_nodes.insert(node_uid) && graph_nodes.len() < 400 {
                    graph_nodes.push(node.clone());
                }
                row_nodes.push(node);
            }
            for (ridx, rel_label) in rel_labels.iter().enumerate() {
                let from_id = row_nodes[ridx].id.clone();
                let to_id = row_nodes[ridx + 1].id.clone();
                let edge_key = (from_id.clone(), to_id.clone(), rel_label.clone());
                if seen_edges.insert(edge_key) && graph_edges.len() < 800 {
                    graph_edges.push(CypherEdge {
                        from_id,
                        to_id,
                        rel_type: rel_label.clone(),
                    });
                }
            }
            // Prefer a node with a file_id (for instant jump to Source Explorer)
            let target = row_nodes
                .iter()
                .find(|n| n.file_id.is_some())
                .or_else(|| row_nodes.first())
                .cloned();
            row_targets.push(target);
        } else {
            row_targets.push(None);
        }
    }

    let total_returned = rows.len();
    Ok(CypherQueryResult {
        columns,
        rows,
        row_targets,
        nodes: graph_nodes,
        edges: graph_edges,
        total_returned,
        truncated,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

fn push_default_node_columns(
    node: &BoundNode,
    columns: &mut Vec<String>,
    select_sqls: &mut Vec<String>,
    group_by_sqls: &mut Vec<String>,
) {
    let a = &node.alias;
    let v = &node.var;
    match node.table {
        NodeTable::Files => {
            for (col, sql) in [
                (format!("{v}.name"), format!("COALESCE({a}.name, '')")),
                (format!("{v}.path"), format!("COALESCE({a}.relative_path, '')")),
                (format!("{v}.mime"), format!("COALESCE({a}.detected_mime_type, {a}.mime_type, '')")),
                (format!("{v}.size"), format!("COALESCE(CAST({a}.size AS VARCHAR), '')")),
                (format!("{v}.allocation"), format!("COALESCE({a}.allocation, '')")),
            ] {
                columns.push(col);
                select_sqls.push(sql.clone());
                group_by_sqls.push(sql);
            }
        }
        NodeTable::Artifacts => {
            if node.label.eq_ignore_ascii_case("eventlog")
                || node.label.eq_ignore_ascii_case("event")
                || node.label.eq_ignore_ascii_case("evtx")
            {
                for (col, sql) in [
                    (format!("{v}.timestamp"), format!("COALESCE({a}.event_timestamp, '')")),
                    (format!("{v}.event_id"), format!("COALESCE(json_extract_string({a}.details_json, '$.attributes.event_id'), '')")),
                    (format!("{v}.channel"), format!("COALESCE(json_extract_string({a}.details_json, '$.attributes.channel'), '')")),
                    (format!("{v}.computer"), format!("COALESCE(json_extract_string({a}.details_json, '$.attributes.computer'), '')")),
                    (format!("{v}.title"), format!("COALESCE({a}.title, '')")),
                    (format!("{v}.source"), format!("COALESCE({a}.source, '')")),
                ] {
                    columns.push(col);
                    select_sqls.push(sql.clone());
                    group_by_sqls.push(sql);
                }
            } else {
                for (col, sql) in [
                    (format!("{v}.type"), format!("COALESCE({a}.artifact_type, '')")),
                    (format!("{v}.title"), format!("COALESCE({a}.title, '')")),
                    (
                        format!("{v}.value"),
                        format!("CASE WHEN {a}.artifact_type IN ('os.account_credential','os.system_secret') THEN '[REDACTED]' ELSE COALESCE({a}.value, '') END"),
                    ),
                    (format!("{v}.source"), format!("COALESCE({a}.source, '')")),
                    (format!("{v}.timestamp"), format!("COALESCE({a}.event_timestamp, '')")),
                ] {
                    columns.push(col);
                    select_sqls.push(sql.clone());
                    group_by_sqls.push(sql);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::analytics::{AnalyticsStore, DuckDbAnalyticsStore};
    use martyrdom_core::models::{ArtifactBatch, ArtifactRecord, FileBatch, FileRecord};

    fn seed_store() -> (tempfile::TempDir, DuckDbAnalyticsStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(dir.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "c1".into(),
                source_id: "s1".into(),
                batch_sequence: 1,
                rows: vec![
                    FileRecord {
                        id: "f-evtx".into(),
                        case_id: "c1".into(),
                        data_source_id: "s1".into(),
                        parent_id: None,
                        name: "Security.evtx".into(),
                        path: "/Windows/System32/winevt/Logs/Security.evtx".into(),
                        extension: "evtx".into(),
                        mime_type: "application/x-ms-evtx".into(),
                        acquisition_mime_type: "application/x-ms-evtx".into(),
                        size: Some(65536),
                        modified_at: None,
                        created_at: None,
                        accessed_at: None,
                        hash: Some("abc123".into()),
                        kind: "file".into(),
                        allocation: "allocated".into(),
                        artifact_count: 2,
                        tags: vec![],
                        owner: None,
                        permissions: None,
                        preview_text: None,
                        detected_mime_type: None,
                        detected_mime_confidence: None,
                        detected_mime_parser: None,
                        detected_mime_version: None,
                        content_path: None,
                        derivation_depth: 0,
                        content_sha256: None,
                        ancestry_hashes: vec![],
                    },
                    FileRecord {
                        id: "f-exe".into(),
                        case_id: "c1".into(),
                        data_source_id: "s1".into(),
                        parent_id: None,
                        name: "payload.exe".into(),
                        path: "/Users/alice/Downloads/payload.exe".into(),
                        extension: "exe".into(),
                        mime_type: "application/x-dosexec".into(),
                        acquisition_mime_type: "application/x-dosexec".into(),
                        size: Some(4096),
                        modified_at: None,
                        created_at: None,
                        accessed_at: None,
                        hash: Some("deadbeef".into()),
                        kind: "file".into(),
                        allocation: "allocated".into(),
                        artifact_count: 1,
                        tags: vec![],
                        owner: None,
                        permissions: None,
                        preview_text: None,
                        detected_mime_type: None,
                        detected_mime_confidence: None,
                        detected_mime_parser: None,
                        detected_mime_version: None,
                        content_path: None,
                        derivation_depth: 0,
                        content_sha256: None,
                        ancestry_hashes: vec![],
                    },
                ],
            })
            .unwrap();
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "c1".into(),
                source_id: "s1".into(),
                batch_sequence: 2,
                module_run_id: None,
                technique_id: None,
                rows: vec![
                    ArtifactRecord {
                        id: "a-4624".into(),
                        case_id: "c1".into(),
                        data_source_id: "s1".into(),
                        file_id: Some("f-evtx".into()),
                        artifact_type: "os.event_log_record".into(),
                        title: "Logon success".into(),
                        value: "Event 4624".into(),
                        source: "/Windows/System32/winevt/Logs/Security.evtx".into(),
                        timestamp: Some("2026-01-10T10:00:00Z".into()),
                        domain: None,
                        details: serde_json::json!({
                            "attributes": {
                                "event_id": "4624",
                                "channel": "Security",
                                "computer": "WORKSTATION01",
                                "target_user_name": "alice",
                                "target_user_sid": "S-1-5-21-100-1001"
                            }
                        }),
                        parser_id: "org.martyrdom.windows.event-logs".into(),
                        parser_version: "1.0.0".into(),
                        provenance: serde_json::json!({}),
                    },
                    ArtifactRecord {
                        id: "a-4625".into(),
                        case_id: "c1".into(),
                        data_source_id: "s1".into(),
                        file_id: Some("f-evtx".into()),
                        artifact_type: "os.event_log_record".into(),
                        title: "Logon failed".into(),
                        value: "Event 4625".into(),
                        source: "/Windows/System32/winevt/Logs/Security.evtx".into(),
                        timestamp: Some("2026-01-10T10:05:00Z".into()),
                        domain: None,
                        details: serde_json::json!({
                            "attributes": {
                                "event_id": "4625",
                                "channel": "Security",
                                "computer": "WORKSTATION01",
                                "target_user_name": "bob"
                            }
                        }),
                        parser_id: "org.martyrdom.windows.event-logs".into(),
                        parser_version: "1.0.0".into(),
                        provenance: serde_json::json!({}),
                    },
                    ArtifactRecord {
                        id: "a-acct".into(),
                        case_id: "c1".into(),
                        data_source_id: "s1".into(),
                        file_id: None,
                        artifact_type: "os.account".into(),
                        title: "alice".into(),
                        value: "alice".into(),
                        source: "SAM".into(),
                        timestamp: None,
                        domain: None,
                        details: serde_json::json!({
                            "attributes": {
                                "username": "alice",
                                "sid": "S-1-5-21-100-1001"
                            }
                        }),
                        parser_id: "org.martyrdom.windows.accounts".into(),
                        parser_version: "1.0.0".into(),
                        provenance: serde_json::json!({}),
                    },
                    ArtifactRecord {
                        id: "a-dl".into(),
                        case_id: "c1".into(),
                        data_source_id: "s1".into(),
                        file_id: Some("f-exe".into()),
                        artifact_type: "windows.download_origin".into(),
                        title: "Zone.Identifier".into(),
                        value: "https://evil.example/payload.exe".into(),
                        source: "/Users/alice/Downloads/payload.exe".into(),
                        timestamp: Some("2026-01-10T09:55:00Z".into()),
                        domain: Some("evil.example".into()),
                        details: serde_json::json!({"attributes": {"zone_id": "3"}}),
                        parser_id: "org.martyrdom.windows.download-origin".into(),
                        parser_version: "1.0.0".into(),
                        provenance: serde_json::json!({}),
                    },
                ],
            })
            .unwrap();
        (dir, store)
    }

    #[test]
    fn cypher_event_id_filter_graph_hop_and_aggregation() {
        let (_dir, store) = seed_store();
        // 1. Event ID IN list + ORDER BY DESC
        let res = store
            .run_cypher_query(
                "c1",
                None,
                "MATCH (e:EventLog) WHERE e.event_id IN [4624, 4625] RETURN e.event_id, e.channel, e.title ORDER BY e.timestamp DESC LIMIT 10",
            )
            .unwrap();
        assert_eq!(res.total_returned, 2);
        assert_eq!(res.rows[0][0], "4625");
        assert_eq!(res.rows[1][0], "4624");

        // 2. File -> Artifact graph hop
        let hop = store
            .run_cypher_query(
                "c1",
                None,
                "MATCH (f:File)-[:HAS_ARTIFACT]->(d:Download) WHERE f.extension = 'exe' RETURN f.name, d.domain",
            )
            .unwrap();
        assert_eq!(hop.total_returned, 1);
        assert_eq!(hop.rows[0], vec!["payload.exe", "evil.example"]);
        assert_eq!(hop.nodes.len(), 2);
        assert_eq!(hop.edges.len(), 1);
        assert_eq!(hop.edges[0].rel_type, "HAS_ARTIFACT");

        // 3. Account -> EventLog graph hop via SID/username
        let acct_hop = store
            .run_cypher_query(
                "c1",
                None,
                "MATCH (a:Account)-[:HAS_ARTIFACT]->(e:EventLog) WHERE e.event_id = 4624 RETURN a.title AS account, e.event_id",
            )
            .unwrap();
        assert_eq!(acct_hop.total_returned, 1);
        assert_eq!(acct_hop.rows[0], vec!["alice", "4624"]);

        // 4. Aggregation COUNT(e)
        let agg = store
            .run_cypher_query(
                "c1",
                None,
                "MATCH (e:EventLog) RETURN e.channel, COUNT(e) AS total ORDER BY total DESC",
            )
            .unwrap();
        assert_eq!(agg.total_returned, 1);
        assert_eq!(agg.rows[0], vec!["Security", "2"]);

        // 5. Blocks querying secret properties
        let blocked = store.run_cypher_query(
            "c1",
            None,
            "MATCH (c:Credential) WHERE c.nt_hash = 'abc' RETURN c",
        );
        assert!(blocked.is_err());
    }
}
