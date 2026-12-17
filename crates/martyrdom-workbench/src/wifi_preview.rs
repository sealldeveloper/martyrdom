//! Resolve old Wi-Fi records by unique metadata, never by a parser-supplied path.
use martyrdom_api::{
    NativeCore,
    models::{ArtifactRecord, FileRecord},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

type Result<T> = std::result::Result<T, String>;

fn provenance_range(v: &Value) -> Option<(u64, u64)> {
    let number = |a: &str, b: &str| {
        let n = v.get(a).or_else(|| v.get(b))?;
        n.as_u64().or_else(|| n.as_str()?.parse().ok())
    };
    let start = number("byteOffset", "byte_offset")?;
    let length = number("byteLength", "byte_length")?;
    (length > 0).then_some((start, start.checked_add(length)?))
}

fn artifact_offset(a: &ArtifactRecord) -> Option<u64> {
    if a.artifact_type == "network.wifi" {
        return provenance_range(&a.provenance).map(|r| r.0);
    }
    if a.artifact_type != "os.autorun_entry" {
        return None;
    }
    let fields = &a.details["attributes"]["field_provenance"];
    ["exec", "command", "program", "target"]
        .into_iter()
        .find_map(|k| provenance_range(&fields[k]))
        .or_else(|| provenance_range(&a.provenance))
        .map(|r| r.0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub start: Option<u64>,
    pub keys: Vec<(String, String)>,
}

impl Target {
    pub fn new(start: Option<u64>, keys: Vec<(String, String)>) -> Self {
        Self { start, keys }
    }

    pub fn from_row(row: &ArtifactRecord) -> Self {
        let attrs = &row.details["attributes"];
        Self {
            start: artifact_offset(row),
            keys: [
                ("SSID", "ssid"),
                ("BSSID", "bssid"),
                ("ConfigKey", "config_key"),
            ]
            .into_iter()
            .filter_map(|(name, k)| Some((name.to_owned(), attrs[k].as_str()?.to_owned())))
            .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiPreviewLine {
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiPreview {
    pub start_offset: usize,
    pub end_offset: usize,
    pub header: String,
    pub lines: Vec<WifiPreviewLine>,
}

impl WifiPreview {
    pub fn into_pairs(self) -> Vec<(String, String)> {
        self.lines.into_iter().map(|l| (l.kind, l.text)).collect()
    }
}

pub fn load(core: &NativeCore, file: &FileRecord, cap: u64, target: Target) -> Result<WifiPreview> {
    let size = file
        .size
        .filter(|&s| s > 0 && s <= 16 << 20 && cap > 0)
        .ok_or("Wi-Fi XML unavailable or above 16 MiB")?;
    let mut bytes = Vec::with_capacity(size as usize);
    while bytes.len() < size as usize {
        let pos = bytes.len() as u64;
        let len = (size - pos).min(cap).min(1 << 20);
        let part = core
            .read_file_range(&file.case_id, &file.id, pos, len)
            .map_err(|e| e.to_string())?;
        if part.offset != pos
            || part.total != size
            || part.bytes.is_empty()
            || part.bytes.len() as u64 > len
        {
            return Err("Inconsistent Wi-Fi XML range".into());
        }
        bytes.extend(part.bytes);
    }
    render(
        std::str::from_utf8(&bytes).map_err(|_| "Expected UTF-8 XML")?,
        target,
    )
}

pub fn render(text: &str, target: Target) -> Result<WifiPreview> {
    let xml = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            nodes_limit: 250_000,
            ..Default::default()
        },
    )
    .map_err(|_| "Invalid Wi-Fi XML")?;
    let mut matches = xml
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("Network"))
        .filter(|n| {
            target
                .start
                .is_none_or(|offset| n.range().start as u64 == offset)
        })
        .filter(|n| {
            !target.keys.is_empty()
                && target.keys.iter().all(|(key, value)| {
                    n.descendants().any(|child| {
                        child
                            .attribute("name")
                            .is_some_and(|name| name.eq_ignore_ascii_case(key))
                            && child
                                .attribute("value")
                                .or_else(|| child.text())
                                .is_some_and(|s| {
                                    s.trim().trim_matches('"') == value.trim_matches('"')
                                })
                    })
                })
        });
    let node = matches
        .next()
        .ok_or("No matching Network element. Open Parsed for the indexed record.")?;
    if matches.next().is_some() {
        return Err("Multiple matching Network elements. Reanalyse for exact byte offsets.".into());
    }
    let range = node.range();
    let header = format!(
        "WifiConfigStore.xml · Network · bytes {}–{} · sensitive fields omitted",
        range.start,
        range.end - 1
    );
    let mut lines = vec![WifiPreviewLine {
        kind: String::new(),
        text: header.clone(),
    }];
    // Keep original XML syntax for known non-secret scalar fields only.
    for child in node.descendants().filter(|n| n.is_element()).take(1024) {
        let Some(name) = child.attribute("name") else {
            continue;
        };
        if ![
            "SSID",
            "BSSID",
            "ConfigKey",
            "CreatorUid",
            "LastUpdateUid",
            "Status",
            "Priority",
            "HiddenSSID",
            "HasEverConnected",
            "LastConnectedTime",
        ]
        .iter()
        .any(|key| name.eq_ignore_ascii_case(key))
            || child.children().any(|n| !n.is_text())
            || child
                .attributes()
                .any(|a| !matches!(a.name(), "name" | "value"))
            || child.range().len() > 4096
        {
            continue;
        }
        lines.push(WifiPreviewLine {
            kind: "wifi-field".into(),
            text: text[child.range()].to_owned(),
        });
    }
    Ok(WifiPreview {
        start_offset: range.start,
        end_offset: range.end.saturating_sub(1),
        header,
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguish_duplicate_ssids_without_disclosing_other_fields() {
        let entry = "<Network><string name='SSID'>Test</string><string name='Private'>omitted-value</string></Network>";
        let text = format!("<List>{entry}{entry}</List>");
        let target = |start| Target {
            start,
            keys: vec![("SSID".into(), "Test".into())],
        };
        assert!(render(&text, target(None)).is_err());
        let doc = render(&text, target(Some((6 + entry.len()) as u64))).unwrap();
        let json = serde_json::to_string(&doc).unwrap();
        assert!(json.contains("Test"));
        assert!(!json.contains("omitted-value"));
    }
}
