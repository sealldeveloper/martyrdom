//! Parse local application history without opening referenced paths or launching tools.
use super::{Result, records::Reader};
use serde_json::Value;

fn selected(kind: Reader, key: &str) -> bool {
    let key = key.rsplit('.').next().unwrap_or(key).to_ascii_lowercase();
    match kind {
        Reader::Gaming => matches!(
            key.as_str(),
            "appid"
                | "name"
                | "installdir"
                | "lastupdated"
                | "lastplayed"
                | "playtime"
                | "playtime2wks"
                | "sizeondisk"
                | "buildid"
                | "displayname"
                | "appname"
                | "appversionstring"
                | "installlocation"
                | "catalogitemid"
                | "lastused"
                | "lastversionid"
                | "gamedir"
                | "minecraft:play_time"
                | "minecraft:deaths"
                | "minecraft:leave_game"
                | "minecraft:walk_one_cm"
        ),
        Reader::Developer => matches!(
            key.as_str(),
            "folderuri"
                | "workspaceuri"
                | "folder"
                | "workspace"
                | "path"
                | "configpath"
                | "file"
                | "timestamp"
                | "resource"
                | "languageid"
                | "lastopened"
        ),
        Reader::Vm => matches!(
            key.as_str(),
            "displayname"
                | "guestos"
                | "memsize"
                | "numvcpus"
                | "filename"
                | "virtualhw.version"
                | "version"
                | "createtimehigh"
                | "createtimelow"
                | "snapshotuid"
                | "description"
                | "uuid"
                | "name"
                | "ostype"
                | "laststatechange"
                | "timestamp"
                | "location"
                | "format"
                | "distributionname"
                | "basepath"
                | "kernel"
                | "memory"
                | "processors"
                | "swap"
                | "default"
                | "state"
                | "creationtime"
                | "configurationlocation"
                | "generation"
                | "checkpointtype"
                | "vmname"
                | "snapshotname"
        ),
        _ => false,
    }
}

fn json(kind: Reader, node: &Value, out: &mut Vec<String>, path: &str) {
    if out.len() >= 500 {
        return;
    }
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= 500 {
                    break;
                }
                if k.len() > 128 {
                    continue;
                }
                if v.is_object() || v.is_array() {
                    let prefix = if path.len() < 192 {
                        format!("{path}/{k}")
                    } else {
                        path.to_owned()
                    };
                    json(kind, v, out, &prefix);
                } else if selected(kind, k) {
                    let field = v
                        .as_str()
                        .map(|s| s.chars().take(512).collect())
                        .unwrap_or_else(|| v.to_string());
                    out.push(format!("{path}/{k} · {field}"));
                }
            }
        }
        Value::Array(list) => {
            for (i, v) in list.iter().enumerate() {
                if out.len() >= 500 {
                    break;
                }
                json(kind, v, out, &format!("{path}[{i}]"));
            }
        }
        _ => (),
    }
}

fn reflog(line: &str) -> Option<String> {
    let (head, event) = line.split_once('\t')?;
    let mut columns = head.split_whitespace();
    let (old, new) = (columns.next()?, columns.next()?);
    if !matches!(old.len(), 40 | 64)
        || new.len() != old.len()
        || ![old, new]
            .iter()
            .all(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    let mut tail = head.split_whitespace().rev();
    let zone = tail.next()?;
    let epoch = tail.next()?.parse::<i64>().ok()?;
    let verb = event.split(':').next()?;
    let label = match verb {
        "commit" | "commit (initial)" | "commit (amend)" | "checkout" | "reset" | "clone"
        | "rebase" | "merge" | "pull" => verb,
        _ => "ref update",
    };
    Some(format!("Git · {epoch} {zone} · {label} · {old} → {new}"))
}

fn xml(kind: Reader, s: &str, out: &mut Vec<String>) -> Result<()> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(s);
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(tag) | Event::Empty(tag) => {
                if tag.len() > 65536 {
                    return Err("Oversized XML tag".into());
                }
                let local = tag.local_name();
                let tag_name = String::from_utf8_lossy(local.as_ref());
                let mut parts = vec![];
                for attr in tag.attributes().take(32) {
                    let attr = attr.map_err(|e| e.to_string())?;
                    let k = String::from_utf8_lossy(attr.key.as_ref());
                    if selected(kind, &k)
                        || (matches!(kind, Reader::Developer)
                            && matches!(tag_name.as_ref(), "entry" | "project")
                            && k == "key")
                    {
                        let v = String::from_utf8_lossy(&attr.value);
                        parts.push(format!("{k}={}", v.chars().take(256).collect::<String>()));
                    }
                }
                if !parts.is_empty() {
                    out.push(format!("{tag_name} · {}", parts.join(" · ")));
                }
            }
            Event::DocType(_) => return Err("Unsupported DTD".into()),
            Event::Eof => break,
            _ => (),
        }
        if out.len() >= 500 {
            break;
        }
    }
    Ok(())
}

pub(super) fn read(kind: Reader, data: &[u8]) -> Result<Vec<String>> {
    if data.len() > 8 << 20 {
        return Err("Application history limit: 8 MiB".into());
    }
    let decoded;
    let s = if data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]) {
        if data.len() % 2 != 0 {
            return Err("Truncated UTF-16 activity export".into());
        }
        let little = data[0] == 0xff;
        let words = data[2..].chunks_exact(2).map(|pair| {
            let word = [pair[0], pair[1]];
            if little {
                u16::from_le_bytes(word)
            } else {
                u16::from_be_bytes(word)
            }
        });
        decoded = char::decode_utf16(words)
            .collect::<std::result::Result<String, _>>()
            .map_err(|_| "Invalid UTF-16 activity export")?;
        decoded.as_str()
    } else {
        std::str::from_utf8(data)
            .map_err(|_| "Expected UTF-8 or BOM-marked UTF-16 manifest or history")?
    }
    .trim_start_matches('\u{feff}')
    .trim_start();
    let mut out = vec![];
    if s.starts_with('<') {
        xml(kind, s, &mut out)?;
    } else if s.starts_with('{')
        || s.strip_prefix('[')
            .is_some_and(|tail| !matches!(kind, Reader::Vm) || tail.trim_start().starts_with('{'))
    {
        let root = serde_json::from_str(s).map_err(|e| e.to_string())?;
        json(kind, &root, &mut out, "");
    } else {
        for (i, line) in s.lines().enumerate() {
            if out.len() >= 500 {
                break;
            }
            if line.len() > 8192 {
                continue;
            }
            let line = line.trim();
            let row = match kind {
                Reader::Developer => reflog(line),
                Reader::Gaming if line.starts_with('"') => {
                    let mut tokens = line.split('"');
                    let key = tokens.nth(1).unwrap_or("");
                    tokens
                        .nth(1)
                        .filter(|_| selected(kind, key))
                        .map(|v| format!("{key} · {v}"))
                }
                Reader::Vm => line
                    .split_once('=')
                    .filter(|(k, _)| selected(kind, k.trim().trim_matches('"')))
                    .map(|(k, v)| format!("{} · {}", k.trim(), v.trim().trim_matches('"'))),
                _ => None,
            };
            if let Some(row) = row {
                out.push(format!(
                    "L{} · {}",
                    i + 1,
                    row.chars().take(768).collect::<String>()
                ));
            }
        }
    }
    if out.len() >= 500 {
        out.push("First 500 fields shown".into());
    }
    if out.is_empty() {
        return Err("No recognized local activity fields".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifests() {
        for (input, needle) in [
            ("\"LastPlayed\"\t\"123\"", "123"),
            (r#"{"DisplayName":"Puzzle","ignored":"omit"}"#, "Puzzle"),
            (
                r#"{"stats":{"minecraft:custom":{"minecraft:play_time":314}}}"#,
                "314",
            ),
        ] {
            let lines = read(Reader::Gaming, input.as_bytes()).unwrap().join("\n");
            assert!(lines.contains(needle) && !lines.contains("omit"));
        }
    }
    #[test]
    fn git_and_editor() {
        let record = format!(
            "{} {} A <a@example.org> 123 +0100\tcommit: message",
            "a".repeat(40),
            "b".repeat(40)
        );
        assert!(
            read(Reader::Developer, record.as_bytes()).unwrap()[0].contains("123 +0100 · commit")
        );
        assert!(
            read(Reader::Developer, br#"{"folders":[{"path":"project"}]}"#).unwrap()[0]
                .contains("project")
        );
    }
    #[test]
    fn windows_vm_exports_and_wsl_sections() {
        let mut data = vec![0xff, 0xfe];
        data.extend(
            r#"[ {"VMName":"Desktop","SnapshotName":"Before update"}, {"VMName":"Lab"} ]"#
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        let lines = read(Reader::Vm, &data).unwrap().join("\n");
        assert!(
            lines.contains("Desktop") && lines.contains("Before update") && lines.contains("Lab")
        );
        data.pop();
        assert!(read(Reader::Vm, &data).is_err());
        let mut ini = vec![0xfe, 0xff];
        ini.extend(
            "[wsl2]\r\nmemory=4GB"
                .encode_utf16()
                .flat_map(u16::to_be_bytes),
        );
        assert!(read(Reader::Vm, &ini).unwrap()[0].contains("4GB"));
    }
    #[test]
    fn vm_metadata() {
        for input in [
            "<Machine name='lab' OSType='Linux'/>",
            "snapshot0.displayName = \"lab\"",
            "[wsl2]\nkernel=lab",
        ] {
            assert!(read(Reader::Vm, input.as_bytes()).unwrap()[0].contains("lab"));
        }
    }
}
