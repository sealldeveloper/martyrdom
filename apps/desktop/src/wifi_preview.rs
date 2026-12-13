//! Resolve old Wi-Fi records by unique metadata, never by a parser-supplied path.
use super::{ArtifactRecord, FileRecord, NativeCore, Result, document::Document};

pub struct Target {
    start: Option<u64>,
    keys: Vec<(&'static str, String)>,
}
impl Target {
    pub fn from_row(row: &ArtifactRecord) -> Self {
        let attrs = &row.details["attributes"];
        Self {
            start: super::autorun_preview::offset(row),
            keys: [
                ("SSID", "ssid"),
                ("BSSID", "bssid"),
                ("ConfigKey", "config_key"),
            ]
            .into_iter()
            .filter_map(|(name, k)| Some((name, attrs[k].as_str()?.to_owned())))
            .collect(),
        }
    }
}

pub fn load(core: &NativeCore, file: &FileRecord, cap: u64, target: Target) -> Result<Document> {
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
        if part.offset != pos || part.total != size || part.bytes.len() as u64 != len {
            return Err("Inconsistent Wi-Fi XML range".into());
        }
        bytes.extend(part.bytes);
    }
    render(
        std::str::from_utf8(&bytes).map_err(|_| "Expected UTF-8 XML")?,
        target,
    )
}

fn render(text: &str, target: Target) -> Result<Document> {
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
    let mut lines = vec![(
        String::new(),
        format!(
            "WifiConfigStore.xml · Network · bytes {}–{} · sensitive fields omitted",
            range.start,
            range.end - 1
        ),
    )];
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
        lines.push(("wifi-field".into(), text[child.range()].to_owned()));
    }
    Ok(Document::Wifi(lines))
}

#[test]
fn distinguish_duplicate_ssids_without_disclosing_other_fields() {
    let entry = "<Network><string name='SSID'>Test</string><string name='Private'>omitted-value</string></Network>";
    let text = format!("<List>{entry}{entry}</List>");
    let target = |start| Target {
        start,
        keys: vec![("SSID", "Test".into())],
    };
    assert!(render(&text, target(None)).is_err());
    let doc = render(&text, target(Some((6 + entry.len()) as u64))).unwrap();
    assert!(format!("{doc:?}").contains("Test"));
    assert!(!format!("{doc:?}").contains("omitted-value"));
}
