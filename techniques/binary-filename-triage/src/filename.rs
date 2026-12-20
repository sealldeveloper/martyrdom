//! Suspicious filename and masquerading triage analyzer.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspiciousFilenameFinding {
    pub reason: &'static str,
    pub severity: &'static str,
    pub basename: String,
    pub detail: String,
}

const EXEC_SCRIPT_EXTENSIONS: &[&str] = &[
    "exe", "scr", "pif", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "lnk", "cpl", "msi", "dll", "jar", "sh", "app", "dmg",
];

const DECOY_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "jpg", "jpeg",
    "png", "gif", "bmp", "webp", "svg", "mp3", "mp4", "avi", "mov", "zip", "rar", "7z", "tar",
    "gz", "iso", "html", "htm", "msg", "eml",
];

const WINDOWS_SYSTEM_BINARIES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "explorer.exe",
    "taskhostw.exe",
    "conhost.exe",
    "spoolsv.exe",
    "dllhost.exe",
    "msiexec.exe",
];

fn is_bidi_char(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
}

fn normalized_parent_dir(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    let idx = trimmed.rfind('/')?;
    Some(trimmed[..idx].to_ascii_lowercase())
}

fn is_legitimate_windows_dir(basename_lower: &str, parent_lower: &str) -> bool {
    let segments: Vec<&str> = parent_lower
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }

    // Check `.../windows/system32`, `.../windows/syswow64`, `.../windows/winsxs/...`, and `.../windows` (for explorer.exe).
    for (idx, seg) in segments.iter().enumerate() {
        if *seg != "windows" {
            continue;
        }
        let rest = &segments[idx + 1..];
        match rest {
            [] if basename_lower == "explorer.exe" => return true,
            ["system32"] | ["syswow64"] => return true,
            ["winsxs", ..] if rest.len() >= 2 => return true,
            _ => {}
        }
    }
    false
}

/// Analyze a file's `source_path` and `basename` for spoofing and masquerading anomalies.
pub fn analyze_suspicious_filename(source_path: &str) -> Vec<SuspiciousFilenameFinding> {
    let basename = path_basename(source_path);
    if basename.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();

    // 1. Unicode BiDi override / isolate characters (`U+202A`..`U+202E`, `U+2066`..`U+2069`).
    let bidi_codes: Vec<String> = basename
        .chars()
        .filter(|c| is_bidi_char(*c))
        .map(|c| format!("U+{:04X}", c as u32))
        .collect();
    if !bidi_codes.is_empty() {
        findings.push(SuspiciousFilenameFinding {
            reason: "unicode_bidi_spoofing",
            severity: "high",
            basename: basename.to_owned(),
            detail: format!(
                "filename contains Unicode bidirectional override/isolate characters: {}",
                bidi_codes.join(", ")
            ),
        });
    }

    // 2. Trailing spaces/tabs or multiple dots right before extension (or trailing space/dot at end).
    let mut has_trailing_ws_or_dots = false;
    let mut ws_detail = String::new();
    if basename.ends_with(' ') || basename.ends_with('\t') || basename.ends_with('.') {
        has_trailing_ws_or_dots = true;
        ws_detail = "filename ends with trailing whitespace or dot".into();
    } else if let Some((stem, ext)) = basename.rsplit_once('.') {
        if !stem.is_empty() && !ext.is_empty() {
            if stem.ends_with(' ') || stem.ends_with('\t') {
                has_trailing_ws_or_dots = true;
                ws_detail = format!("trailing whitespace immediately before '.{ext}' extension");
            } else if stem.ends_with('.') {
                has_trailing_ws_or_dots = true;
                ws_detail = format!("extra trailing dot(s) immediately before '.{ext}' extension");
            }
        }
    }
    if has_trailing_ws_or_dots {
        findings.push(SuspiciousFilenameFinding {
            reason: "trailing_whitespace_spoofing",
            severity: "medium",
            basename: basename.to_owned(),
            detail: ws_detail,
        });
    }

    // 3. Double extension spoofing (e.g. `invoice.pdf.exe`, `report.docx   .scr`, `photo.jpg.vbs`).
    // Strip BiDi chars when evaluating extension structure so RLO does not hide double-extension detection.
    let clean_name: String = basename.chars().filter(|c| !is_bidi_char(*c)).collect();
    let trimmed_end = clean_name.trim_end_matches([' ', '\t', '.']);
    if let Some((before_outer, outer_ext)) = trimmed_end.rsplit_once('.') {
        let outer_lower = outer_ext.to_ascii_lowercase();
        if EXEC_SCRIPT_EXTENSIONS.contains(&outer_lower.as_str()) {
            let inner_clean = before_outer.trim_end_matches([' ', '\t', '.']);
            if let Some((_prefix, inner_ext)) = inner_clean.rsplit_once('.') {
                let inner_lower = inner_ext.to_ascii_lowercase();
                if DECOY_EXTENSIONS.contains(&inner_lower.as_str()) {
                    findings.push(SuspiciousFilenameFinding {
                        reason: "double_extension",
                        severity: "high",
                        basename: basename.to_owned(),
                        detail: format!(
                            "decoy '.{inner_lower}' extension followed by executable/script '.{outer_lower}'"
                        ),
                    });
                }
            }
        }
    }

    // 4. Masqueraded Windows system binary outside legitimate Windows system directories.
    let base_lower = clean_name.trim().to_ascii_lowercase();
    if WINDOWS_SYSTEM_BINARIES.contains(&base_lower.as_str()) {
        if let Some(parent_lower) = normalized_parent_dir(source_path) {
            if !is_legitimate_windows_dir(&base_lower, &parent_lower) {
                findings.push(SuspiciousFilenameFinding {
                    reason: "system_binary_masquerade",
                    severity: "high",
                    basename: basename.to_owned(),
                    detail: format!(
                        "Windows system binary name '{base_lower}' found outside standard Windows system directories"
                    ),
                });
            }
        }
    }

    findings
}
