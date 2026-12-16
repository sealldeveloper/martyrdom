use martyrdom_app_records::*;
fn main() -> Result {
    run(|i| {
        let source = i.source.replace('\\', "/");
        let lower = source.to_ascii_lowercase();
        let parts = lower.split('/').collect::<Vec<_>>();
        let Some((pos, app)) = parts.iter().enumerate().rev().find_map(|(n, s)| {
            Some((
                n,
                match *s {
                    "code" | "code - insiders" => "VS Code",
                    "codium" | "vscodium" | "vscodium - insiders" => "VSCodium",
                    "code - oss" => "Code - OSS",
                    "cursor" => "Cursor",
                    "user-data" => "Portable editor",
                    _ => return None,
                },
            ))
        }) else {
            return Ok(());
        };
        let path = parts[pos + 1..].join("/");
        let file = source.rsplit('/').next().unwrap_or_default();
        if i.path.metadata()?.len() > 32 << 20 {
            return Err("Editor input too large".into());
        }
        if path == "user/globalstorage/state.vscdb" {
            return Db::open(i)?
                .scan("ItemTable", "key value", |r, p| {
                    if r["key"] == "history.recentlyOpenedPathsList" {
                        let data: Value =
                            serde_json::from_str(r["value"].as_str().unwrap_or_default())?;
                        if let Some(rows) = data["entries"].as_array() {
                            for row in rows {
                                i.record(
                                    "editor.recent",
                                    "Recent Activity",
                                    None,
                                    json!({"editor":app,"entry":row}),
                                    p.clone(),
                                )?
                            }
                        }
                    }
                    Ok(())
                })
                .map(|_| ());
        }
        let bytes = std::fs::read(&i.path)?;
        if path.starts_with("user/history/") && path.ends_with("/entries.json") {
            let data: Value = serde_json::from_slice(&bytes)?;
            let dir = source.rsplit_once('/').unwrap().0;
            for (n, e) in data["entries"]
                .as_array()
                .ok_or("No history entries")?
                .iter()
                .enumerate()
            {
                let Some(id) = e["id"]
                    .as_str()
                    .filter(|s| !s.contains(['/', '\\']) && !matches!(*s, "" | "." | ".."))
                else {
                    continue;
                };
                i.record("editor.version","Recent Activity",timestamp(&e["timestamp"],"ms"),json!({"editor":app,"resource":data["resource"],"version_path":format!("{dir}/{id}"),"reason":e["source"],"timestamp_ms":e["timestamp"]}),json!({"entry_index":n}))?
            }
        } else if path.starts_with("user/workspacestorage/") && path.ends_with("/workspace.json") {
            let data: Value = serde_json::from_slice(&bytes)?;
            i.record(
                "editor.workspace",
                "Recent Activity",
                None,
                json!({"editor":app,"folder":data["folder"],"workspace":data["workspace"]}),
                json!({}),
            )?
        } else if path.starts_with("user/history/") || path.starts_with("backups/") {
            let backup = path.starts_with("backups/");
            let mut offset = 0;
            let mut resource = None;
            if backup {
                let Some(end) = bytes.iter().take(16384).position(|&b| b == 10) else {
                    return Ok(());
                };
                let uri = std::str::from_utf8(&bytes[..end])?
                    .split_whitespace()
                    .next()
                    .unwrap_or_default();
                if !uri.contains(':') {
                    return Ok(());
                }
                resource = Some(uri);
                offset = end + 1;
            }
            let body = &bytes[offset..];
            let preview = &body[..body.len().min(65536)];
            let text = (!preview.contains(&0)).then(|| String::from_utf8_lossy(preview));
            i.record(if backup{"editor.backup"}else{"editor.snapshot"},"Recent Activity",None,json!({"editor":app,"resource":resource,"version_path":source,"file":file,"text":text,"bytes":body.len(),"truncated":preview.len()<body.len()}),json!({"byte_offset":offset}))?
        }
        Ok(())
    })
}
