use martyrdom_recovery::{Result, run};
use serde_json::{Value, json};
fn time(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    if s.starts_with("0001-") {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.to_rfc3339())
}
fn main() -> Result {
    run(|i| {
        let path = i.source.replace('\\', "/");
        let file = path.rsplit('/').next().unwrap_or_default();
        let parent = path.rsplit('/').nth(1);
        let log = file.ends_with("-json.log");
        if i.path.metadata()?.len() > if log { 128 << 20 } else { 16 << 20 } {
            return Err("Docker input size limit".into());
        }
        let data = std::fs::read(&i.path)?;
        if log {
            for (n, line) in data.split(|&b| b == 10).enumerate() {
                i.check()?;
                if line.is_empty() {
                    continue;
                }
                if line.len() > 65536 {
                    i.warn("Oversized log line");
                    continue;
                }
                let Ok(r) = serde_json::from_slice::<Value>(line) else {
                    i.warn("Malformed log record");
                    continue;
                };
                if r["log"].is_string() {
                    i.record(
                        "docker.log",
                        "Recent Activity",
                        time(&r["time"]),
                        json!({"container":parent,"stream":r["stream"],"text":r["log"]}),
                        json!({"line":n+1}),
                    )?
                }
            }
            return Ok(());
        }
        let r: Value = serde_json::from_slice(&data)?;
        match file {
            "config.v2.json" => {
                if !r["ID"].is_string() {
                    return Err("Missing container ID".into());
                }
                let state = &r["State"];
                for (event, t) in [
                    ("created", &r["Created"]),
                    ("started", &state["StartedAt"]),
                    ("finished", &state["FinishedAt"]),
                ] {
                    if event != "created" && time(t).is_none() {
                        continue;
                    }
                    i.record("docker.container","Recent Activity",time(t),json!({"event":event,"container":r["ID"],"name":r["Name"],"image":r["Config"]["Image"],"image_id":r["Image"],"running":state["Running"],"exit_code":state["ExitCode"]}),json!({"field":event}))?
                }
                if let Some(m) = r["MountPoints"].as_object() {
                    for (dest, v) in m {
                        i.record("docker.mount","Recent Activity",None,json!({"container":r["ID"],"destination":dest,"host_path":v["Source"],"volume":v["Name"],"writable":v["RW"]}),json!({"field":"MountPoints"}))?
                    }
                }
            }
            "hostconfig.json" => {
                if let Some(rows) = r["Binds"].as_array() {
                    for bind in rows {
                        i.record(
                            "docker.mount",
                            "Recent Activity",
                            None,
                            json!({"container":parent,"bind":bind}),
                            json!({"field":"Binds"}),
                        )?
                    }
                }
            }
            "containers.json" | "images.json" => {
                for (n, m) in r
                    .as_array()
                    .ok_or("Invalid Podman inventory")?
                    .iter()
                    .enumerate()
                {
                    i.record(if file=="containers.json"{"docker.container"}else{"docker.image"},"Recent Activity",time(&m["created"]),json!({"engine":"containers/storage","id":m["id"],"names":m["names"],"image":m["image"],"layer":m["layer"]}),json!({"index":n}))?
                }
            }
            _ => {
                i.record("docker.image","Recent Activity",time(&r["created"]),json!({"image_id":file,"architecture":r["architecture"],"os":r["os"],"layers":r["rootfs"]["diff_ids"]}),json!({}))?;
                if let Some(rows) = r["history"].as_array() {
                    for (n, h) in rows.iter().enumerate() {
                        i.record("docker.layer","Recent Activity",time(&h["created"]),json!({"image_id":file,"empty_layer":h["empty_layer"],"comment":h["comment"]}),json!({"history_index":n}))?
                    }
                }
            }
        }
        Ok(())
    })
}
