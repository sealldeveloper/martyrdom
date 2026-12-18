//! AppleDouble sidecars. All ATTR offsets are absolute, not FinderInfo-relative.
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit,
    model::{input_basename, provenance},
    warning,
};
use chrono::{DateTime, SecondsFormat};
use plist::stream::{Event, Reader};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Cursor, Read},
    ops::Range,
    sync::atomic::AtomicBool,
};

const MAX_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_COUNT: usize = 4096;
const TAGS: &str = "com.apple.metadata:_kMDItemUserTags";
const QUARANTINE: &str = "com.apple.quarantine";
type Result<T> = std::result::Result<T, PluginError>;
fn bad() -> PluginError {
    PluginError::Malformed("invalid AppleDouble structure or range".into())
}
// Only called on fixed-size fields after checking the containing record.
fn short(b: &[u8], p: usize) -> usize {
    u16::from_be_bytes(b[p..p + 2].try_into().unwrap()) as usize
}
fn word(b: &[u8], p: usize) -> usize {
    u32::from_be_bytes(b[p..p + 4].try_into().unwrap()) as usize
}
fn span(start: usize, len: usize, bounds: Range<usize>) -> Result<Range<usize>> {
    let end = start.checked_add(len).ok_or_else(bad)?;
    if start < bounds.start || end > bounds.end {
        return Err(bad());
    }
    Ok(start..end)
}
fn disjoint(mut ranges: Vec<Range<usize>>) -> Result<()> {
    ranges.retain(|r| !r.is_empty());
    ranges.sort_unstable_by_key(|r| r.start);
    if ranges.windows(2).any(|w| w[0].end > w[1].start) {
        return Err(bad());
    }
    Ok(())
}
struct Xattr<'a> {
    name: &'a str,
    flags: usize,
    descriptor: usize,
    value: Range<usize>,
}
fn attributes(b: &[u8], finder: Range<usize>) -> Result<Vec<Xattr<'_>>> {
    let h = (finder.start + 32).next_multiple_of(4);
    if finder.end <= h || b[h..finder.end].iter().all(|&x| x == 0) {
        return Ok(vec![]);
    }
    let header = &b[span(h, 36, finder.clone())?];
    if &header[..4] != b"ATTR" {
        return Err(bad());
    }
    let total = word(header, 8);
    let count = short(header, 34);
    if total > finder.end || count > MAX_COUNT {
        return Err(bad());
    }
    let mut p = h + 36;
    let data = span(word(header, 12), word(header, 16), p..total)?;
    let mut names = BTreeSet::new();
    let mut result = vec![];
    for _ in 0..count {
        let entry = &b[span(p, 11, p..data.start)?];
        let n = entry[10] as usize;
        let raw = &b[span(p + 11, n, p..data.start)?];
        let name =
            std::str::from_utf8(raw.strip_suffix(&[0]).ok_or_else(bad)?).map_err(|_| bad())?;
        if name.is_empty() || name.chars().any(char::is_control) || !names.insert(name) {
            return Err(bad());
        }
        result.push(Xattr {
            name,
            flags: short(entry, 8),
            descriptor: p,
            value: span(word(entry, 0), word(entry, 4), data.clone())?,
        });
        p = (p + 11 + n).next_multiple_of(4);
    }
    disjoint(result.iter().map(|a| a.value.clone()).collect())?;
    Ok(result)
}
fn finder_info(b: &[u8]) -> Value {
    let flags = short(b, 8);
    let mut v = json!({"flags":flags,"label_color":(flags>>1)&7,"invisible":flags&0x4000!=0,"alias":flags&0x8000!=0,"extended_flags":short(b,24)});
    for (key, code) in [("file_type", &b[..4]), ("creator", &b[4..8])] {
        if code.iter().all(|c| matches!(c, 32..=126)) {
            v[key] = json!(String::from_utf8_lossy(code));
        }
    }
    v
}
fn resource(b: &[u8], offset: usize) -> Value {
    let mut v = json!({"offset":offset,"length":b.len()});
    if b.len() >= 16
        && let Ok(data) = span(word(b, 0), word(b, 8), 16..b.len())
        && let Ok(map) = span(word(b, 4), word(b, 12), 16..b.len())
        && map.len() >= 28
        && (data.end <= map.start || map.end <= data.start)
    {
        v["data_offset"] = json!(offset + data.start);
        v["data_length"] = json!(data.len());
        v["map_offset"] = json!(offset + map.start);
        v["map_length"] = json!(map.len());
    }
    v
}
// Consume only a flat string array. Bound expanded text too: binary plists can reuse object references.
fn tags(b: &[u8], mut budget: usize) -> Option<Value> {
    let mut events = Reader::new(Cursor::new(b));
    if !matches!(events.next()?, Ok(Event::StartArray(_))) {
        return None;
    }
    let mut tags = vec![];
    loop {
        match events.next()?.ok()? {
            Event::String(s) if tags.len() < 256 => {
                budget = budget.checked_sub(s.len())?;
                let (name, color) = s
                    .rsplit_once('\n')
                    .and_then(|(n, c)| match c.as_bytes() {
                        [digit @ b'0'..=b'7'] => Some((n, Some(digit - b'0'))),
                        _ => None,
                    })
                    .unwrap_or((&s, None));
                if name.is_empty() || name.chars().any(char::is_control) {
                    return None;
                }
                tags.push(json!({"name":name,"color":color}));
            }
            Event::EndCollection if events.next().is_none() => return Some(Value::Array(tags)),
            _ => return None,
        }
    }
}
fn quarantine(b: &[u8]) -> Option<(Value, String)> {
    let mut fields = std::str::from_utf8(b)
        .ok()?
        .trim_end_matches('\0')
        .split(';');
    let flags = fields.next()?;
    // AppleDouble can serialize quarantine with a q/ marker before the flags.
    let flags = flags.strip_prefix("q/").unwrap_or(flags);
    let seconds = fields.next()?;
    if flags.len() > 8
        || seconds.len() > 16
        || !flags
            .bytes()
            .chain(seconds.bytes())
            .all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let flags = u32::from_str_radix(flags, 16).ok()?;
    let seconds = i64::from_str_radix(seconds, 16).ok()?;
    let time = DateTime::from_timestamp(seconds, 0)?.to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut v = json!({"flags":flags,"unix_seconds":seconds});
    if let Some(agent) = fields.next()
        && !agent.is_empty()
        && agent.len() <= 128
        && agent
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-()".contains(c))
    {
        v["agent"] = json!(agent)
    }
    if let Some(id) = fields.next()
        && id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    {
        v["event_id"] = json!(id)
    }
    Some((v, time))
}
fn artifact(
    input: &InputMessage,
    kind: &str,
    locator: String,
    r: Range<usize>,
    attributes: Map<String, Value>,
) -> Artifact {
    let mut provenance = provenance(input, "appledouble", locator);
    provenance.byte_offset = Some(r.start as u64);
    provenance.byte_length = Some(r.len() as u64);
    Artifact {
        artifact_type: kind.into(),
        category: "operating-system".into(),
        timestamp: None,
        attributes,
        provenance,
        sensitivity: "restricted".into(),
    }
}
pub(crate) fn parse(
    input: &InputMessage,
    c: ParseConfig,
    cancel: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    let limit = c.max_input_bytes.min(MAX_BYTES);
    let file = File::open(&input.staged_path)?;
    let size = file.metadata()?.len();
    if size > limit {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit,
        });
    }
    let mut b = Vec::with_capacity(size as usize);
    file.take(limit + 1).read_to_end(&mut b)?;
    parse_bytes(input, &b, c, cancel, sink)
}

pub(super) fn parse_bytes(
    input: &InputMessage,
    b: &[u8],
    c: ParseConfig,
    cancel: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    let limit = c.max_input_bytes.min(MAX_BYTES);
    if b.len() as u64 > limit {
        return Err(PluginError::InputTooLarge {
            actual: b.len() as u64,
            limit,
        });
    }
    check_cancelled(cancel)?;
    if b.len() < 26 || word(b, 0) != 0x00051607 || !matches!(word(b, 4), 0x10000 | 0x20000) {
        return Err(bad());
    }
    let count = short(b, 24);
    let end = 26 + 12 * count;
    if !(1..=MAX_COUNT).contains(&count) || end > b.len() {
        return Err(bad());
    }
    if count as u64 > c.max_records {
        return Err(PluginError::RecordLimit(c.max_records));
    }
    let target = input_basename(input).split_off(2);
    if target.len() > c.max_text_bytes {
        return Err(PluginError::TextLimit(c.max_text_bytes));
    }
    let mut summary = Map::new();
    summary.insert("target_name".into(), json!(target));
    summary.insert("version".into(), json!(word(b, 4) >> 16));
    let mut ids = BTreeSet::new();
    let mut ranges = vec![];
    let mut attrs = vec![];
    for entry in b[26..end].chunks_exact(12) {
        check_cancelled(cancel)?;
        let id = word(entry, 0);
        if id <= 1 || !ids.insert(id) {
            return Err(bad());
        }
        let r = span(word(entry, 4), word(entry, 8), end..b.len())?;
        match id {
            9 => {
                if r.len() < 32 {
                    return Err(bad());
                }
                summary.insert("finder_info_offset".into(), json!(r.start));
                summary.insert("finder_info".into(), finder_info(&b[r.clone()]));
                attrs = attributes(b, r.clone())?;
            }
            2 => {
                summary.insert("resource_fork".into(), resource(&b[r.clone()], r.start));
            }
            _ => {}
        }
        ranges.push(r);
    }
    disjoint(ranges)?;
    let records = (count + attrs.len()) as u64;
    if records > c.max_records {
        return Err(PluginError::RecordLimit(c.max_records));
    }
    let mut stats = ParseStats {
        records_seen: records,
        bytes_read: b.len() as u64,
        ..Default::default()
    };
    summary.insert("entry_ids".into(), json!(ids));
    summary.insert("extended_attribute_count".into(), json!(attrs.len()));
    emit(
        artifact(
            input,
            "os.appledouble",
            "header".into(),
            0..b.len(),
            summary,
        ),
        c,
        &mut stats,
        sink,
    )?;
    for a in attrs {
        check_cancelled(cancel)?;
        let data = &b[a.value.clone()];
        let mut fields = Map::new();
        fields.insert("name".into(), json!(a.name));
        fields.insert("flags".into(), json!(a.flags));
        fields.insert("value_length".into(), json!(data.len()));
        fields.insert("target_name".into(), json!(target));
        let mut out = artifact(
            input,
            "os.extended_attribute",
            format!("entry=9;ATTR;descriptor={}", a.descriptor),
            a.value,
            fields,
        );
        if matches!(a.name, TAGS | QUARANTINE) && data.len() > c.max_text_bytes.min(1 << 20) {
            return Err(PluginError::TextLimit(c.max_text_bytes));
        }
        let decoded = match a.name {
            TAGS => tags(data, c.max_text_bytes.min(1 << 20)).map(|v| ("tags", v)),
            QUARANTINE => quarantine(data).map(|(v, time)| {
                out.timestamp = Some(time);
                ("quarantine", v)
            }),
            "com.apple.FinderInfo" if data.len() == 32 => Some(("finder_info", finder_info(data))),
            "com.apple.ResourceFork" => Some((
                "resource_fork",
                resource(data, out.provenance.byte_offset.unwrap() as usize),
            )),
            _ => None,
        };
        if let Some((key, v)) = decoded {
            out.attributes.insert(key.into(), v);
        } else if matches!(a.name, TAGS | QUARANTINE | "com.apple.FinderInfo") {
            warning(
                "INVALID_XATTR_VALUE",
                "Unrecognized metadata encoding; value omitted",
                &mut stats,
                sink,
            )?;
        }
        emit(out, c, &mut stats, sink)?;
    }
    Ok(stats)
}
