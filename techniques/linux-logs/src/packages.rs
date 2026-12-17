use crate::{
    InputMessage, ParseConfig, ParseStats, PluginError,
    parser::{Emitter, LineRecord, artifact_for_line, base_attributes, line_provenance},
};
use chrono::{DateTime, FixedOffset, NaiveDateTime, SecondsFormat};
use serde_json::{Value, json};

const TYPE: &str = "linux.package_activity";
#[derive(Default)]
pub struct History {
    start: Option<Stamp>,
}
struct Stamp {
    raw: String,
    utc: Option<String>,
    basis: &'static str,
    source: Value,
}
impl Stamp {
    fn parse(raw: &str, line: &LineRecord<'_>, c: ParseConfig) -> Option<Self> {
        if raw.len() > 48 {
            return None;
        }
        let (time, basis) = if let Ok(dt) = DateTime::parse_from_rfc3339(raw)
            .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%z"))
        {
            (Some(dt), "explicit-offset")
        } else {
            let local = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S"]
                .iter()
                .find_map(|fmt| NaiveDateTime::parse_from_str(raw, fmt).ok())?;
            let dt = c
                .timezone_offset_minutes
                .and_then(|o| FixedOffset::east_opt(o.checked_mul(60)?))
                .and_then(|z| local.and_local_timezone(z).single());
            (
                dt,
                if dt.is_some() {
                    "configured-offset"
                } else {
                    "timezone-unknown"
                },
            )
        };
        Some(Self {
            raw: raw.into(),
            utc: time.map(|d| d.to_utc().to_rfc3339_opts(SecondsFormat::AutoSi, true)),
            basis,
            source: line_provenance(line, "timestamp"),
        })
    }
}
fn token(s: &str) -> bool {
    s.len() <= 256
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-_:~^".contains(&b))
}
fn action(word: &str) -> Option<&'static str> {
    let word = word.trim_end_matches(':');
    if [
        "install",
        "installed",
        "installing",
        "reinstall",
        "reinstalled",
    ]
    .iter()
    .any(|candidate| word.eq_ignore_ascii_case(candidate))
    {
        Some("install")
    } else if [
        "upgrade",
        "upgraded",
        "upgrading",
        "update",
        "updated",
        "downgrade",
        "downgraded",
        "downgrading",
    ]
    .iter()
    .any(|candidate| word.eq_ignore_ascii_case(candidate))
    {
        Some("update")
    } else if ["remove", "removed", "purge", "purging", "erased"]
        .iter()
        .any(|candidate| word.eq_ignore_ascii_case(candidate))
    {
        Some("remove")
    } else {
        None
    }
}
fn framed(text: &str) -> Option<(&str, &str)> {
    if let Some(s) = text.strip_prefix('[') {
        return s.split_once("] ");
    }
    let pos = if text.as_bytes().get(10) == Some(&b'T') {
        text.find(' ')?
    } else {
        19
    };
    Some((
        text.get(..pos)?,
        text.get(pos..)?.strip_prefix(' ')?.trim_start(),
    ))
}
fn transaction<'a>(manager: &str, body: &'a str) -> Option<(&'static str, &'a str, &'a str)> {
    let body = match manager {
        "pacman" => body.strip_prefix("[ALPM] ")?,
        "apk" if body.starts_with('(') => {
            let (count, rest) = body.split_once(") ")?;
            let (a, b) = count[1..].split_once('/')?;
            a.parse::<u32>().ok()?;
            b.parse::<u32>().ok()?;
            rest
        }
        "dnf" => body
            .strip_prefix("SUBDEBUG ")
            .or_else(|| body.strip_prefix("INFO "))
            .unwrap_or(body),
        _ => body,
    };
    let (verb, entry) = body.trim().split_once(' ')?;
    let op = action(verb)?;
    let entry = entry.trim();
    let (name, version) = match manager {
        "dnf" => {
            // RPM name-version-release.arch; names can include hyphens.
            let (nvr, arch) = entry.rsplit_once('.')?;
            if !token(arch) {
                return None;
            }
            let (nv, _) = nvr.rsplit_once('-')?;
            let (name, _) = nv.rsplit_once('-')?;
            (name, &nvr[name.len() + 1..])
        }
        _ => {
            let (name, versions) = entry.strip_suffix(')')?.split_once(" (")?;
            (
                name,
                versions.split_once(" -> ").map_or(versions, |(_, v)| v),
            )
        }
    };
    Some((op, name, version))
}
impl History {
    pub fn parse(
        &mut self,
        input: &InputMessage,
        source: &str,
        manager: &str,
        line: &LineRecord<'_>,
        c: ParseConfig,
        emitter: &mut Emitter<'_>,
        stats: &mut ParseStats,
    ) -> Result<(), PluginError> {
        let text = line.text.trim_end();
        let mut emit = |stamp: &Stamp, op: &str, name: &str, version: &str, index: usize| {
            if !token(name) || !token(version) {
                return Ok(());
            }
            let mut a = base_attributes(TYPE, source);
            a.extend([
                ("manager".into(), json!(manager)),
                ("package".into(), json!(name)),
                ("version".into(), json!(version)),
                ("action".into(), json!(op)),
                ("timestamp_raw".into(), json!(stamp.raw)),
                ("timestamp_basis".into(), json!(stamp.basis)),
                (
                    "field_provenance".into(),
                    json!({"record":line_provenance(line,"record"),"timestamp":stamp.source}),
                ),
            ]);
            let mut artifact = artifact_for_line(
                input,
                source,
                TYPE,
                &format!("{manager} log"),
                line,
                stamp.utc.clone(),
                a,
                "internal",
            );
            if manager == "apt" {
                artifact
                    .provenance
                    .locator
                    .push_str(&format!(":item:{index}"));
            }
            emitter.artifact(input, artifact, stats)
        };
        if manager == "apt" {
            if text.is_empty() || text.starts_with("End-Date:") {
                self.start = None;
                return Ok(());
            }
            let Some((key, body)) = text.split_once(':') else {
                return Ok(());
            };
            if key == "Start-Date" {
                self.start = Stamp::parse(body.trim(), line, c);
                return Ok(());
            }
            let (Some(stamp), Some(op)) = (&self.start, action(key)) else {
                return Ok(());
            };
            for (i, item) in body.split_inclusive(')').enumerate() {
                let item = item.trim().strip_prefix(',').unwrap_or(item).trim();
                let Some((name, versions)) =
                    item.strip_suffix(')').and_then(|s| s.split_once(" ("))
                else {
                    continue;
                };
                let version = match versions.split_once(',') {
                    Some((_, new)) if op == "update" => new.trim(),
                    Some((v, flag)) if flag.trim() == "automatic" => v,
                    None => versions,
                    _ => continue,
                };
                emit(stamp, op, name, version, i + 1)?;
            }
            return Ok(());
        }
        let Some((raw, body)) = framed(text) else {
            return Ok(());
        };
        let Some(stamp) = Stamp::parse(raw, line, c) else {
            return Ok(());
        };
        if manager == "dpkg" {
            const DPKG: &str = "os.package_transaction";
            let mut fields = body.split_whitespace();
            let Some(verb) = fields.next() else {
                return Ok(());
            };
            let mut args_buf = [""; 4];
            let mut args_len = 0usize;
            for item in fields.take(4) {
                args_buf[args_len] = item;
                args_len += 1;
            }
            let args = &args_buf[..args_len];
            if !args.iter().all(|s| token(s) || *s == "<none>") {
                return Ok(());
            }
            let mut a = base_attributes(DPKG, source);
            a.insert("manager".into(), json!(manager));
            a.insert("timestamp_raw".into(), json!(stamp.raw));
            a.insert("timestamp_basis".into(), json!(stamp.basis));
            a.insert(
                "field_provenance".into(),
                json!({"record":line_provenance(line,"record"),"timestamp":stamp.source}),
            );
            match (verb, args) {
                (
                    "install" | "upgrade" | "remove" | "purge" | "configure" | "trigproc"
                    | "disappear",
                    [name, old, new],
                ) => {
                    a.insert("package".into(), json!(name));
                    a.insert("version_before_or_state".into(), json!(old));
                    a.insert("version_after".into(), json!(new));
                    a.insert("action_raw".into(), json!(verb));
                    let op = action(verb).unwrap_or(verb);
                    a.insert("action".into(), json!(op));
                    let version = if op == "remove" || *new == "<none>" {
                        old
                    } else {
                        new
                    };
                    if *version != "<none>" {
                        a.insert("version".into(), json!(version));
                    }
                }
                ("status", [state, name, version]) => {
                    a.insert("action".into(), json!(verb));
                    a.insert("package".into(), json!(name));
                    a.insert("version_before_or_state".into(), json!(state));
                    a.insert("version".into(), json!(version));
                }
                ("startup", [mode, operation]) => {
                    a.insert("action".into(), json!(verb));
                    a.insert("mode".into(), json!(mode));
                    a.insert("operation".into(), json!(operation));
                }
                _ => return Ok(()),
            }
            return emitter.artifact(
                input,
                artifact_for_line(
                    input,
                    source,
                    DPKG,
                    "dpkg log",
                    line,
                    stamp.utc,
                    a,
                    "internal",
                ),
                stats,
            );
        }
        if let Some((op, name, version)) = transaction(manager, body) {
            emit(&stamp, op, name, version, 1)?;
        }
        Ok(())
    }
}
