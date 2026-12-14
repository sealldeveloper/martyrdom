use serde_json::{Value, json};
use std::{fs, io::Read, path::Path};

fn decimal(s: &str) -> Option<u32> {
    if s.len() > 10 || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

fn identifier(s: &str, limit: usize, extra: &[u8]) -> bool {
    (1..=limit).contains(&s.len())
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

fn version(s: &str, digits: usize) -> bool {
    s.split('.').count() == 3
        && s.split('.')
            .all(|p| (1..=digits).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

// Select by the logical path only. Never resolve or open that path on the host.
pub fn load(staged: &Path, metadata: &Value) -> Option<Vec<Value>> {
    let path = metadata["source_path"].as_str()?;
    if path.len() > 96 {
        return Some(vec![]);
    }
    let parts = path.split('/').collect::<Vec<_>>();
    let (filesystem, kind, limit) = match parts.as_slice() {
        ["pid", n, field] if decimal(n).is_some() => match *field {
            "name.txt" => ("memprocfs", "process_name", 17),
            "pid.txt" => ("memprocfs", "pid", 12),
            "ppid.txt" => ("memprocfs", "ppid", 12),
            _ => return Some(vec![]),
        },
        ["sys", "version.txt"] => ("memprocfs", "version", 34),
        ["proc", n, "status"] if matches!(decimal(n), Some(1..=4194303)) => {
            ("linux", "process_status", 96)
        }
        ["proc", "modules"] => ("linux", "module", 300000),
        ["sys", "module", name, "coresize"] if identifier(name, 63, b"_-") => {
            ("linux", "coresize", 12)
        }
        ["proc", "sys", "kernel", "osrelease"] => ("linux", "osrelease", 19),
        _ => return Some(vec![]),
    };
    let info = staged.symlink_metadata().ok()?;
    if !info.is_file() || info.len() > limit {
        return None;
    }
    let mut text = String::new();
    fs::File::open(staged)
        .ok()?
        .take(limit + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 != info.len() || !text.is_ascii() {
        return None;
    }
    let value = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    let artifact = |mut attrs: Value| {
        attrs["filesystem"] = json!(filesystem);
        attrs["entry_kind"] = json!(kind);
        json!({"type":"memory.filesystem_entry", "category":"data", "sensitivity":"private", "attributes":attrs,
            "provenance":{"technique":"org.martyrdom.memory-filesystem", "source_path":path}})
    };
    let attrs = match kind {
        "process_name" if identifier(value, 15, b" _.+@()-") && value.trim() == value => {
            json!({"pid":decimal(parts[1])?, "process_name":value})
        }
        "pid" if parts[1] == value => json!({"pid":decimal(value)?}),
        "ppid" => json!({"pid":decimal(parts[1])?, "ppid":decimal(value)?}),
        "version" if version(value, 10) => json!({"os_version":value}),
        "osrelease" if version(value, 5) => json!({"kernel_release":value}),
        "coresize" => json!({"module_name":parts[2], "code_size":decimal(value)?}),
        "process_status" => {
            let mut lines = text.lines();
            let name = lines.next()?.strip_prefix("Name:\t")?;
            let pid = lines.next()?.strip_prefix("Pid:\t")?;
            let ppid = decimal(lines.next()?.strip_prefix("PPid:\t")?)?;
            if lines.next().is_some()
                || !identifier(name, 15, b"_.:+@-")
                || pid != parts[1]
                || ppid >= 4194304
            {
                return None;
            }
            json!({"process_name":name,"pid":decimal(pid)?,"ppid":ppid})
        }
        "module" => {
            // Validate the whole list before returning any rows.
            let mut rows = Vec::new();
            for line in text.lines() {
                let mut fields = line.split(' ');
                let name = fields.next()?;
                if rows.len() >= 4000 || !identifier(name, 63, b"_-") {
                    return None;
                }
                let mut module = json!({"module_name":name});
                if let Some(size) = fields.next() {
                    module["code_size"] = json!(decimal(size)?);
                }
                if fields.next().is_some() {
                    return None;
                }
                rows.push(artifact(module));
            }
            return Some(rows);
        }
        _ => return None,
    };
    Some(vec![artifact(attrs)])
}
