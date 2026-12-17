//! CSP-hardened HTML report generator for saved investigation bookmarks.

use serde::{Deserialize, Serialize};
use std::{io::Write, path::Path};

#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportOptions {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub include_notes: bool,
    #[serde(default)]
    pub partial: bool,
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Renders a standalone CSP-hardened HTML report from `(reference, title, note)` tuples.
pub fn render_html_from_entries(
    case_id: &str,
    entries: &[(String, String, String)],
    options: &ReportOptions,
) -> String {
    let title = if options.title.is_empty() {
        "Investigation report"
    } else {
        &options.title
    };
    let mut text = format!(
        "<!doctype html><meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>{}</title><style>body{{max-width:52rem;margin:3rem auto;font:16px/1.5 sans-serif;overflow-wrap:anywhere}}article{{border-top:1px solid #888;break-inside:avoid}}p{{white-space:pre-wrap}}</style><h1>{}</h1><p>Case: {}<br>Examiner: {}</p><p>{}</p><h2>{} saved bookmarks</h2>",
        escape(title),
        escape(title),
        escape(case_id),
        escape(&options.author),
        escape(&options.summary),
        entries.len()
    );
    if options.partial {
        text.push_str("<p>Partial case index. This report includes saved bookmarks, not a complete evidence inventory.</p>");
    }
    for (reference, name, note) in entries {
        text.push_str(&format!(
            "<article><h3>{}</h3><p>{}</p>",
            escape(name),
            escape(reference)
        ));
        if options.include_notes {
            text.push_str(&format!("<p>{}</p>", escape(note)));
        }
        text.push_str("</article>");
    }
    text
}

/// Loads the case notebook from `data_dir` and renders a CSP-hardened HTML report.
pub fn render_html(
    data_dir: &Path,
    case_id: &str,
    options: &ReportOptions,
) -> Result<String, String> {
    let book = super::notebook::load(data_dir, case_id)?;
    let entries = book.formatted_entries();
    Ok(render_html_from_entries(case_id, &entries, options))
}

/// Atomically writes `html` to `path` without overwriting an existing file.
pub fn write_html_noclobber(path: &Path, html: &str) -> std::io::Result<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or(std::io::ErrorKind::InvalidInput)?)?;
    file.write_all(html.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::notebook::{NotebookEntry, upsert};

    #[test]
    fn untrusted_text_and_optional_notes() {
        let mut opts = ReportOptions {
            partial: true,
            ..Default::default()
        };
        let entries = [("ID".into(), "<script>".into(), "private".into())];
        let html = render_html_from_entries("sample", &entries, &opts);
        assert!(html.contains("&lt;script&gt;") && !html.contains("private"));
        assert!(html.contains("default-src 'none'; style-src 'unsafe-inline'"));
        opts.include_notes = true;
        opts.partial = false;
        assert!(render_html_from_entries("sample", &entries, &opts).contains("private"));
    }

    #[test]
    fn render_html_reads_saved_notebook() {
        let dir = tempfile::tempdir().unwrap();
        upsert(
            dir.path(),
            "case-9",
            NotebookEntry {
                source: "src".into(),
                kind: "file".into(),
                id: "1".into(),
                title: "Finding".into(),
                note: "Important".into(),
            },
        )
        .unwrap();
        let html = render_html(
            dir.path(),
            "case-9",
            &ReportOptions {
                include_notes: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(html.contains("Finding"));
        assert!(html.contains("Source: src · file · ID: 1"));
        assert!(html.contains("Important"));
    }
}
