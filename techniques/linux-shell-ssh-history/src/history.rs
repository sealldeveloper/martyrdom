//! Parsers for Linux shell and REPL history files (`linux.shell_history`).

use std::sync::atomic::{AtomicBool, Ordering};

use crate::{
    PluginError,
    util::{
        MAX_COMMAND_BYTES, epoch_to_rfc3339, has_potential_secret, split_bounded_lines,
        truncate_utf8_bytes,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Bash,
    Zsh,
    Fish,
    Python,
    Psql,
    Mysql,
    Sqlite,
    Less,
    Vim,
}

impl ShellKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Python => "python",
            Self::Psql => "psql",
            Self::Mysql => "mysql",
            Self::Sqlite => "sqlite",
            Self::Less => "less",
            Self::Vim => "vim",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRecord {
    pub shell_type: &'static str,
    pub entry_kind: Option<&'static str>,
    pub command: String,
    pub command_truncated: bool,
    pub timestamp: Option<String>,
    pub elapsed_seconds: Option<u64>,
    pub entry_index: u64,
    pub line_number: u64,
    pub line_start: u64,
    pub line_end: u64,
    pub referenced_paths: Vec<String>,
    pub has_potential_secret: bool,
    pub metafied: bool,
}

#[derive(Debug, Default)]
pub struct HistoryParseOutput {
    pub records: Vec<HistoryRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

/// Dispatch to the appropriate shell or REPL history parser.
pub fn parse_history(
    kind: ShellKind,
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<HistoryParseOutput, PluginError> {
    check_cancelled(cancelled)?;
    match kind {
        ShellKind::Bash => parse_bash(bytes, max_records, max_line_bytes, cancelled),
        ShellKind::Zsh => parse_zsh(bytes, max_records, max_line_bytes, cancelled),
        ShellKind::Fish => parse_fish(bytes, max_records, max_line_bytes, cancelled),
        ShellKind::Python => parse_line_repl("python", bytes, false, max_records, max_line_bytes, cancelled),
        ShellKind::Psql => parse_line_repl("psql", bytes, false, max_records, max_line_bytes, cancelled),
        ShellKind::Mysql => parse_line_repl("mysql", bytes, true, max_records, max_line_bytes, cancelled),
        ShellKind::Sqlite => parse_line_repl("sqlite", bytes, false, max_records, max_line_bytes, cancelled),
        ShellKind::Less => parse_less(bytes, max_records, max_line_bytes, cancelled),
        ShellKind::Vim => parse_viminfo(bytes, max_records, max_line_bytes, cancelled),
    }
}

fn push_record(
    out: &mut HistoryParseOutput,
    max_records: usize,
    shell_type: &'static str,
    entry_kind: Option<&'static str>,
    raw_command: &str,
    timestamp: Option<String>,
    elapsed_seconds: Option<u64>,
    line_number: u64,
    line_start: u64,
    line_end: u64,
    referenced_paths: Vec<String>,
    metafied: bool,
) -> bool {
    if out.records.len() >= max_records {
        out.truncated = true;
        out.warnings += 1;
        return false;
    }
    let secret_flag = has_potential_secret(raw_command);
    let (command, command_truncated) = truncate_utf8_bytes(raw_command, MAX_COMMAND_BYTES);
    if command_truncated {
        out.warnings += 1;
    }
    let entry_index = out.records.len() as u64;
    out.records.push(HistoryRecord {
        shell_type,
        entry_kind,
        command,
        command_truncated,
        timestamp,
        elapsed_seconds,
        entry_index,
        line_number,
        line_start,
        line_end,
        referenced_paths,
        has_potential_secret: secret_flag,
        metafied,
    });
    true
}

/// Parse Bash `.bash_history`, pairing optional `#<unix_epoch>` timestamp lines
/// with the following command line.
fn parse_bash(
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<HistoryParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = HistoryParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    let mut pending_ts: Option<(String, u64)> = None;

    for (line_no, raw_line) in lines {
        check_cancelled(cancelled)?;
        let line = String::from_utf8_lossy(raw_line);
        if let Some(rest) = line.strip_prefix('#')
            && !rest.is_empty()
            && rest.len() <= 12
            && rest.bytes().all(|b| b.is_ascii_digit())
            && let Ok(epoch) = rest.parse::<u64>()
            && let Some(rfc3339) = epoch_to_rfc3339(epoch)
        {
            pending_ts = Some((rfc3339, line_no));
            continue;
        }

        if line.is_empty() {
            continue;
        }

        let (timestamp, line_start) = match pending_ts.take() {
            Some((ts, ts_line)) => (Some(ts), ts_line),
            None => (None, line_no),
        };

        if !push_record(
            &mut out,
            max_records,
            "bash",
            None,
            &line,
            timestamp,
            None,
            line_no,
            line_start,
            line_no,
            Vec::new(),
            false,
        ) {
            break;
        }
    }

    Ok(out)
}

/// Decode Zsh metafied bytes (`0x83` followed by `byte ^ 0x20`) BEFORE UTF-8 decoding.
/// Returns `(decoded_bytes, had_metafied_escape)`.
pub fn unmetafy_zsh_bytes(raw: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(raw.len());
    let mut had_meta = false;
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == 0x83 && i + 1 < raw.len() {
            out.push(raw[i + 1] ^ 0x20);
            had_meta = true;
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    (out, had_meta)
}

fn ends_with_continuation_backslash(s: &str) -> bool {
    let trailing = s.bytes().rev().take_while(|&b| b == b'\\').count();
    trailing % 2 == 1
}

/// Parse `: <epoch>:<elapsed_sec>;<cmd>` extended Zsh history prefix.
fn parse_zsh_extended_prefix(entry: &str) -> Option<(String, u64, &str)> {
    let rest = entry.strip_prefix(": ")?;
    let rest = rest.trim_start_matches(' ');
    let colon_pos = rest.find(':')?;
    let epoch_str = &rest[..colon_pos];
    if epoch_str.is_empty() || !epoch_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let after_colon = &rest[colon_pos + 1..];
    let semi_pos = after_colon.find(';')?;
    let elapsed_str = &after_colon[..semi_pos];
    if elapsed_str.is_empty() || !elapsed_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let epoch = epoch_str.parse::<u64>().ok()?;
    let elapsed = elapsed_str.parse::<u64>().ok()?;
    let rfc3339 = epoch_to_rfc3339(epoch)?;
    let cmd = &after_colon[semi_pos + 1..];
    Some((rfc3339, elapsed, cmd))
}

/// Parse Zsh `.zsh_history` / `zsh_history` with unmetafication, extended format,
/// plain format, and backslash multi-line continuations.
fn parse_zsh(
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<HistoryParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = HistoryParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    let accum_cap = max_line_bytes.max(MAX_COMMAND_BYTES).saturating_add(512);
    let mut current = String::new();
    let mut current_start: Option<u64> = None;
    let mut current_end: u64 = 0;
    let mut current_metafied = false;
    let mut current_capped = false;

    for (line_no, raw_line) in lines {
        check_cancelled(cancelled)?;
        let (unmetafied, had_meta) = unmetafy_zsh_bytes(raw_line);
        let decoded = String::from_utf8_lossy(&unmetafied);
        let continues = ends_with_continuation_backslash(&decoded);
        let segment = if continues {
            &decoded[..decoded.len() - 1]
        } else {
            &decoded[..]
        };

        if current_start.is_none() {
            if segment.is_empty() && !continues {
                continue;
            }
            current_start = Some(line_no);
            current_end = line_no;
            current_metafied = had_meta;
            current_capped = false;
            current.clear();
            append_bounded(&mut current, segment, accum_cap, &mut current_capped);
        } else {
            current_end = line_no;
            current_metafied |= had_meta;
            append_bounded(&mut current, "\n", accum_cap, &mut current_capped);
            append_bounded(&mut current, segment, accum_cap, &mut current_capped);
        }

        if !continues {
            if current_capped {
                out.warnings += 1;
            }
            let start = current_start.take().unwrap_or(line_no);
            let keep_going = emit_zsh_entry(
                &mut out,
                max_records,
                &current,
                start,
                current_end,
                current_metafied,
            );
            current.clear();
            current_metafied = false;
            current_capped = false;
            if !keep_going {
                break;
            }
        }
    }

    // Flush any unterminated continuation at EOF.
    if let Some(start) = current_start.take() {
        if current_capped {
            out.warnings += 1;
        }
        emit_zsh_entry(
            &mut out,
            max_records,
            &current,
            start,
            current_end,
            current_metafied,
        );
    }

    Ok(out)
}

fn append_bounded(buf: &mut String, piece: &str, cap: usize, capped: &mut bool) {
    if buf.len() >= cap {
        *capped = true;
        return;
    }
    let remaining = cap - buf.len();
    if piece.len() <= remaining {
        buf.push_str(piece);
    } else {
        let (part, _) = truncate_utf8_bytes(piece, remaining);
        buf.push_str(&part);
        *capped = true;
    }
}

fn emit_zsh_entry(
    out: &mut HistoryParseOutput,
    max_records: usize,
    entry: &str,
    line_start: u64,
    line_end: u64,
    metafied: bool,
) -> bool {
    if entry.is_empty() {
        return true;
    }
    if let Some((ts, elapsed, cmd)) = parse_zsh_extended_prefix(entry) {
        if cmd.is_empty() {
            return true;
        }
        push_record(
            out,
            max_records,
            "zsh",
            None,
            cmd,
            Some(ts),
            Some(elapsed),
            line_start,
            line_start,
            line_end,
            Vec::new(),
            metafied,
        )
    } else {
        push_record(
            out,
            max_records,
            "zsh",
            None,
            entry,
            None,
            None,
            line_start,
            line_start,
            line_end,
            Vec::new(),
            metafied,
        )
    }
}

/// Unescape Fish YAML-like history strings (`\\` -> `\`, `\n` -> newline) in a single pass.
pub fn unescape_fish_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse Fish `fish_history` YAML-like entries (`- cmd:`, `  when:`, `  paths:`).
fn parse_fish(
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<HistoryParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = HistoryParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    struct FishEntry {
        cmd: String,
        timestamp: Option<String>,
        paths: Vec<String>,
        line_start: u64,
        line_end: u64,
        in_paths: bool,
    }

    let mut current: Option<FishEntry> = None;

    for (line_no, raw_line) in lines {
        check_cancelled(cancelled)?;
        let line = String::from_utf8_lossy(raw_line);

        if let Some(rest) = line.strip_prefix("- cmd:") {
            if let Some(entry) = current.take()
                && !entry.cmd.is_empty()
                && !push_record(
                    &mut out,
                    max_records,
                    "fish",
                    None,
                    &entry.cmd,
                    entry.timestamp,
                    None,
                    entry.line_start,
                    entry.line_start,
                    entry.line_end,
                    entry.paths,
                    false,
                )
            {
                return Ok(out);
            }
            let raw_cmd = rest.strip_prefix(' ').unwrap_or(rest);
            current = Some(FishEntry {
                cmd: unescape_fish_value(raw_cmd),
                timestamp: None,
                paths: Vec::new(),
                line_start: line_no,
                line_end: line_no,
                in_paths: false,
            });
            continue;
        }

        if let Some(entry) = current.as_mut() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(when_rest) = trimmed.strip_prefix("when:") {
                entry.in_paths = false;
                entry.line_end = line_no;
                let digits = when_rest.trim();
                if let Ok(epoch) = digits.parse::<u64>() {
                    entry.timestamp = epoch_to_rfc3339(epoch);
                }
            } else if trimmed == "paths:" {
                entry.in_paths = true;
                entry.line_end = line_no;
            } else if entry.in_paths
                && let Some(path_rest) = trimmed.strip_prefix("- ")
            {
                entry.line_end = line_no;
                if entry.paths.len() < 256 {
                    entry.paths.push(unescape_fish_value(path_rest));
                }
            } else {
                entry.in_paths = false;
            }
        }
    }

    if let Some(entry) = current.take()
        && !entry.cmd.is_empty()
    {
        push_record(
            &mut out,
            max_records,
            "fish",
            None,
            &entry.cmd,
            entry.timestamp,
            None,
            entry.line_start,
            entry.line_start,
            entry.line_end,
            entry.paths,
            false,
        );
    }

    Ok(out)
}

/// Decode libedit octal escapes (`\040`, `\012`, `\134`, `\011`, and general `\OOO` bytes)
/// before UTF-8 conversion.
pub fn decode_octal_escapes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 3 < raw.len()
            && is_octal_digit(raw[i + 1])
            && is_octal_digit(raw[i + 2])
            && is_octal_digit(raw[i + 3])
        {
            let val = ((raw[i + 1] - b'0') as u16) * 64
                + ((raw[i + 2] - b'0') as u16) * 8
                + ((raw[i + 3] - b'0') as u16);
            if val <= 255 {
                out.push(val as u8);
                i += 4;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

fn is_octal_digit(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

/// Parse line-oriented REPL history files (`.python_history`, `.psql_history`,
/// `.mysql_history`, `.sqlite_history`). Handles `_HiStOrY_V2_` libedit headers
/// and octal decoding (always enabled for MySQL, and automatically enabled if
/// `_HiStOrY_V2_` is present in other libedit-backed REPL histories).
fn parse_line_repl(
    shell_type: &'static str,
    bytes: &[u8],
    always_decode_octal: bool,
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<HistoryParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = HistoryParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    let mut libedit_v2 = false;
    let mut saw_first_non_empty = false;

    for (line_no, raw_line) in lines {
        check_cancelled(cancelled)?;
        if raw_line.is_empty() {
            continue;
        }
        if !saw_first_non_empty {
            saw_first_non_empty = true;
            if raw_line == b"_HiStOrY_V2_" {
                libedit_v2 = true;
                continue;
            }
        }

        let decoded_cow = if always_decode_octal || libedit_v2 {
            let decoded_bytes = decode_octal_escapes(raw_line);
            String::from_utf8_lossy(&decoded_bytes).into_owned()
        } else {
            String::from_utf8_lossy(raw_line).into_owned()
        };

        if decoded_cow.is_empty() {
            continue;
        }

        if !push_record(
            &mut out,
            max_records,
            shell_type,
            None,
            &decoded_cow,
            None,
            None,
            line_no,
            line_no,
            line_no,
            Vec::new(),
            false,
        ) {
            break;
        }
    }

    Ok(out)
}

/// Parse Less `.lesshst` `.search` and `.shell` sections.
fn parse_less(
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<HistoryParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = HistoryParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LessSection {
        None,
        Search,
        Shell,
        Other,
    }

    let mut section = LessSection::None;

    for (line_no, raw_line) in lines {
        check_cancelled(cancelled)?;
        let line = String::from_utf8_lossy(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('.') {
            section = match line.trim() {
                ".search" => LessSection::Search,
                ".shell" => LessSection::Shell,
                _ => LessSection::Other,
            };
            continue;
        }

        match section {
            LessSection::Search => {
                let entry = line.strip_prefix('"').unwrap_or(&line);
                if entry.is_empty() {
                    continue;
                }
                if !push_record(
                    &mut out,
                    max_records,
                    "less",
                    Some("search"),
                    entry,
                    None,
                    None,
                    line_no,
                    line_no,
                    line_no,
                    Vec::new(),
                    false,
                ) {
                    break;
                }
            }
            LessSection::Shell => {
                let entry = line
                    .strip_prefix('"')
                    .or_else(|| line.strip_prefix('!'))
                    .unwrap_or(&line);
                if entry.is_empty() {
                    continue;
                }
                if !push_record(
                    &mut out,
                    max_records,
                    "less",
                    Some("shell"),
                    entry,
                    None,
                    None,
                    line_no,
                    line_no,
                    line_no,
                    Vec::new(),
                    false,
                ) {
                    break;
                }
            }
            LessSection::None | LessSection::Other => {}
        }
    }

    Ok(out)
}

/// Extract Unix epoch timestamp from a Vim 8+ barline `|2,<type>,<epoch>,...`.
fn parse_vim_barline_timestamp(line: &str, expected_hist_type: &str) -> Option<String> {
    let rest = line.strip_prefix("|2,")?;
    let mut parts = rest.splitn(4, ',');
    let hist_type = parts.next()?;
    if hist_type != expected_hist_type {
        return None;
    }
    let epoch_str = parts.next()?.trim();
    let epoch = epoch_str.parse::<u64>().ok()?;
    epoch_to_rfc3339(epoch)
}

/// Parse Vim `.viminfo`: `:command` history, `/search` (and `?search`) history,
/// and `>` file marks (including optional `* <epoch>` timestamps).
fn parse_viminfo(
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<HistoryParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = HistoryParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    let decoded_lines: Vec<(u64, String)> = lines
        .into_iter()
        .map(|(n, raw)| (n, String::from_utf8_lossy(raw).into_owned()))
        .collect();

    let mut i = 0usize;
    while i < decoded_lines.len() {
        check_cancelled(cancelled)?;
        let (line_no, ref line) = decoded_lines[i];

        if line.starts_with(':') && line.len() > 1 {
            let mut timestamp = None;
            let mut line_end = line_no;
            if i + 1 < decoded_lines.len()
                && let Some(ts) = parse_vim_barline_timestamp(&decoded_lines[i + 1].1, "0")
            {
                timestamp = Some(ts);
                line_end = decoded_lines[i + 1].0;
                i += 1;
            }
            if !push_record(
                &mut out,
                max_records,
                "vim",
                Some("command"),
                line,
                timestamp,
                None,
                line_no,
                line_no,
                line_end,
                Vec::new(),
                false,
            ) {
                break;
            }
        } else if (line.starts_with('/') || line.starts_with('?')) && line.len() > 1 {
            let mut timestamp = None;
            let mut line_end = line_no;
            if i + 1 < decoded_lines.len()
                && let Some(ts) = parse_vim_barline_timestamp(&decoded_lines[i + 1].1, "1")
            {
                timestamp = Some(ts);
                line_end = decoded_lines[i + 1].0;
                i += 1;
            }
            if !push_record(
                &mut out,
                max_records,
                "vim",
                Some("search"),
                line,
                timestamp,
                None,
                line_no,
                line_no,
                line_end,
                Vec::new(),
                false,
            ) {
                break;
            }
        } else if let Some(rest) = line.strip_prefix('>') {
            let path = rest.trim();
            if !path.is_empty() {
                let mut timestamp = None;
                let mut line_end = line_no;
                while i + 1 < decoded_lines.len() {
                    let (next_no, ref next_line) = decoded_lines[i + 1];
                    if next_line.starts_with('\t') || next_line.starts_with(' ') {
                        line_end = next_no;
                        let trimmed = next_line.trim();
                        if let Some(after_star) = trimmed.strip_prefix('*')
                            && let Some(epoch_tok) = after_star.split_whitespace().next()
                            && let Ok(epoch) = epoch_tok.parse::<u64>()
                            && let Some(ts) = epoch_to_rfc3339(epoch)
                        {
                            timestamp = Some(ts);
                        }
                        i += 1;
                    } else {
                        break;
                    }
                }
                let cmd = format!("> {path}");
                if !push_record(
                    &mut out,
                    max_records,
                    "vim",
                    Some("file_mark"),
                    &cmd,
                    timestamp,
                    None,
                    line_no,
                    line_no,
                    line_end,
                    vec![path.to_owned()],
                    false,
                ) {
                    break;
                }
            }
        }

        i += 1;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zsh_unmetafy_decodes_0x83_xor_0x20_before_utf8() {
        // UTF-8 em-dash U+2014 is bytes E2 80 94; Zsh metafies 0x94 as 0x83 (0x94 ^ 0x20 = 0xB4).
        let raw = b"echo \xe2\x80\x83\xb4 ok";
        let (decoded, had_meta) = unmetafy_zsh_bytes(raw);
        assert!(had_meta);
        assert_eq!(String::from_utf8(decoded).unwrap(), "echo — ok");

        // Metafied UTF-8 4-byte emoji U+1F600 (F0 9F 98 80 -> F0 83 BF 83 B8 80).
        let raw_emoji = b"echo \xf0\x83\xbf\x83\xb8\x80";
        let (emoji_bytes, meta2) = unmetafy_zsh_bytes(raw_emoji);
        assert!(meta2);
        assert_eq!(String::from_utf8(emoji_bytes).unwrap(), "echo 😀");
    }

    #[test]
    fn mysql_octal_decoding_handles_spaces_newlines_backslashes_and_utf8() {
        let raw = br"SELECT\040*\040FROM\040users\012WHERE\040dir\040=\040'C:\134temp'\040AND\040name='caf\303\251';";
        let decoded = decode_octal_escapes(raw);
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            "SELECT * FROM users\nWHERE dir = 'C:\\temp' AND name='café';"
        );
    }

    #[test]
    fn fish_unescape_is_single_pass() {
        assert_eq!(unescape_fish_value(r"echo a\nb"), "echo a\nb");
        assert_eq!(unescape_fish_value(r"echo a\\nb"), r"echo a\nb");
        assert_eq!(unescape_fish_value(r"/tmp/a\\b"), r"/tmp/a\b");
    }
}
