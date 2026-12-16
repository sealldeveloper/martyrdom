use crate::Error;
use plist::stream::{Event, Reader};
use std::io::Cursor;

pub enum Kind {
    Meta,
    Flatpak,
    Desktop,
    Releases,
    Bundle,
}
const INVALID: Error = Error::Malformed("Slack installation metadata");

impl Kind {
    pub fn select(source: &str) -> Option<Self> {
        let lower = format!("/{}", source.to_ascii_lowercase());
        match source.rsplit('/').next()? {
            "com.slack.Slack.metainfo.xml" => Some(Self::Meta),
            "com.slack.Slack.desktop" => Some(Self::Flatpak),
            name if name.eq_ignore_ascii_case("slack.desktop") => Some(Self::Desktop),
            _ if lower.ends_with("/slack/packages/releases") => Some(Self::Releases),
            _ if lower.ends_with("/slack.app/contents/info.plist") => Some(Self::Bundle),
            _ => None,
        }
    }

    pub fn parse(
        self,
        bytes: &[u8],
    ) -> Result<(&'static str, &'static str, Option<String>), Error> {
        if matches!(self, Self::Bundle) {
            return Ok(("macos", "info_plist", bundle(bytes)?));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| INVALID)?
            .trim_start_matches('\u{feff}');
        match self {
            Self::Meta => Ok(("linux", "flatpak_metainfo", meta(text)?)),
            Self::Releases => Ok(("windows", "squirrel_releases", Some(releases(text)?))),
            Self::Flatpak | Self::Desktop => {
                let mut entry = false;
                let mut name = false;
                for line in text.lines().map(str::trim) {
                    if line.starts_with('[') {
                        entry = line == "[Desktop Entry]";
                    }
                    if entry && let Some((key, value)) = line.split_once('=') {
                        match key.trim() {
                            "Name" if value.trim().eq_ignore_ascii_case("Slack") => name = true,
                            "Name" => return Err(INVALID),
                            "Type" if value.trim() != "Application" => return Err(INVALID),
                            _ => (),
                        }
                    }
                }
                if !name {
                    return Err(INVALID);
                }
                // Version is the desktop entry specification, not the app.
                let kind = if matches!(self, Self::Flatpak) {
                    "flatpak_desktop"
                } else {
                    "desktop"
                };
                Ok(("linux", kind, None))
            }
            Self::Bundle => unreachable!(),
        }
    }
}

fn version(s: &str) -> Option<String> {
    (s.len() <= 32
        && (2..=4).contains(&s.split('.').count())
        && s.split('.').all(|p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok()
        }))
    .then(|| s.to_owned())
}

fn meta(text: &str) -> Result<Option<String>, Error> {
    let options = roxmltree::ParsingOptions {
        nodes_limit: 16384,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(text, options).map_err(|_| INVALID)?;
    let root = doc.root_element();
    if !root.has_tag_name("component")
        || !root
            .children()
            .any(|n| n.has_tag_name("id") && n.text().map(str::trim) == Some("com.slack.Slack"))
    {
        return Err(INVALID);
    }
    Ok(root
        .children()
        .find(|n| n.has_tag_name("releases"))
        .and_then(|r| r.children().find(|n| n.has_tag_name("release")))
        .and_then(|n| n.attribute("version"))
        .and_then(version))
}

fn releases(text: &str) -> Result<String, Error> {
    let mut best = None;
    for line in text.lines().filter(|s| !s.trim().is_empty()) {
        let mut fields = line.split_ascii_whitespace();
        let (Some(hash), Some(file), Some(size), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(INVALID);
        };
        if hash.len() != 40
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            || size.parse::<u64>().is_err()
        {
            return Err(INVALID);
        }
        let lower = file.to_ascii_lowercase();
        let package = lower.strip_prefix("slack-").ok_or(INVALID)?;
        let v = package
            .strip_suffix("-full.nupkg")
            .or_else(|| package.strip_suffix("-delta.nupkg"))
            .and_then(version)
            .ok_or(INVALID)?;
        let key = v
            .split('.')
            .map(|n| n.parse::<u32>().unwrap())
            .collect::<Vec<_>>();
        best = best.max(Some((key, v)));
    }
    best.map(|(_, v)| v).ok_or(INVALID)
}

// Stream rather than expanding a binary plist's object graph. Only read
// identity/version fields from the top-level dictionary.
fn bundle(bytes: &[u8]) -> Result<Option<String>, Error> {
    if !bytes.starts_with(b"bplist00")
        && !std::str::from_utf8(bytes).is_ok_and(|s| s.trim_start().starts_with('<'))
    {
        return Err(INVALID);
    }
    let mut events = Reader::new(Cursor::new(bytes));
    if !matches!(events.next(), Some(Ok(Event::StartDictionary(_)))) {
        return Err(INVALID);
    }
    let mut depth = 1;
    let mut key: Option<String> = None;
    let mut identified = false;
    let mut short = None;
    let mut build = None;
    let mut budget = 2 * 1024 * 1024usize;
    for (i, event) in events.enumerate() {
        if i >= 16384 || depth > 32 {
            return Err(Error::Limit("plist structure"));
        }
        if depth == 0 {
            return Err(INVALID);
        }
        let event = event.map_err(|_| INVALID)?;
        let len = match &event {
            Event::String(s) => s.len(),
            Event::Data(d) => d.len(),
            _ => 0,
        };
        budget = budget
            .checked_sub(len)
            .ok_or(Error::Limit("plist expansion"))?;
        if depth == 1 {
            if let Some(field) = key.take() {
                if let Event::String(value) = &event {
                    match field.as_str() {
                        "CFBundleIdentifier"
                            if matches!(
                                value.as_ref(),
                                "com.tinyspeck.slackmacgap"
                                    | "com.tinyspeck.slackmacgap.mas"
                                    | "com.slack.Slack"
                            ) =>
                        {
                            identified = true
                        }
                        "CFBundleIdentifier" => return Err(INVALID),
                        "CFBundleDisplayName" | "CFBundleName"
                            if value.eq_ignore_ascii_case("Slack") =>
                        {
                            identified = true
                        }
                        "CFBundleShortVersionString" => short = version(value),
                        "CFBundleVersion" => build = version(value),
                        _ => (),
                    }
                } else if matches!(event, Event::EndCollection) {
                    return Err(INVALID);
                }
            } else if let Event::String(s) = &event {
                key = Some(s.to_string());
            } else if !matches!(event, Event::EndCollection) {
                return Err(INVALID);
            }
        }
        match event {
            Event::StartArray(_) | Event::StartDictionary(_) => depth += 1,
            Event::EndCollection => depth -= 1,
            _ => (),
        }
    }
    if depth != 0 || !identified {
        return Err(INVALID);
    }
    Ok(short.or(build))
}
