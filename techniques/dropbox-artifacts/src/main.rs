use martyrdom_app_records::*;
use std::io::Read;
fn main() -> Result {
    run(|i| {
        let path = i.source.replace('\\', "/");
        let lower = path.to_ascii_lowercase();
        let size = i.path.metadata()?.len();
        if size > 64 << 20 {
            return Err("Dropbox input size exceeds limit".into());
        }
        if lower.contains(".dropbox.cache/") {
            return i.record("dropbox.cache","Recent Activity",None,json!({"relative_path":path[lower.find(".dropbox.cache/").unwrap()+15..],"bytes":size}),json!({}));
        }
        if lower.ends_with("info.json") {
            if size > 1 << 20 {
                return Err("Large account manifest".into());
            }
            let accounts: Value = serde_json::from_slice(&std::fs::read(&i.path)?)?;
            for key in ["personal", "business"] {
                let a = &accounts[key];
                if a.is_object() {
                    i.record("dropbox.account","Recent Activity",None,json!({"profile":key,"local_path":a["path"],"host":a["host"],"subscription":a["subscription_type"],"team":a["team_name"]}),json!({"key":key}))?
                }
            }
            return Ok(());
        }
        let mut sig = [0; 16];
        std::fs::File::open(&i.path)?.read_exact(&mut sig)?;
        if &sig != b"SQLite format 3\0" {
            return Err("Protected or unsupported Dropbox store; no rows decoded".into());
        }
        let db = Db::open(i)?;
        let mut found = false;
        for (table, kind, fields) in [
            (
                "file_journal",
                "dropbox.sync",
                "path=server_path|local_path|path modified=mtime|modified size is_dir blocklist deleted=is_deleted|deleted namespace=ns_id revision=rev|sjid",
            ),
            (
                "sync_history",
                "dropbox.sync",
                "path=local_path|path|server_path action=action|event_type modified=timestamp|mtime size deleted",
            ),
            (
                "namespace_map",
                "dropbox.sync",
                "namespace=ns_id path=mount_path|path",
            ),
            (
                "members",
                "dropbox.membership",
                "namespace=ns_id|namespace_id account_id=user_id|account_id name=display_name|name role",
            ),
        ] {
            found |= db.scan(table, fields, |r, p| {
                let epoch = if r["modified"].as_i64().is_some_and(|n| n > 100000000000) {
                    "ms"
                } else {
                    "unix"
                };
                i.record(
                    kind,
                    "Recent Activity",
                    timestamp(&r["modified"], epoch),
                    r,
                    p,
                )
            })?;
        }
        if !found {
            i.warn("Unrecognized Dropbox schema")
        }
        Ok(())
    })
}
