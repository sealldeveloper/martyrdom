use martyrdom_app_records::*;
fn main() -> Result {
    run(|i| {
        let db = Db::open(i)?;
        let mut found = false;
        for (table, kind, fields) in [
            (
                "items",
                "drive.item",
                "stable_id id=local_id|id title=title|name mime_type size=file_size|size modified=modified_date|modified_time created=created_date|created_time trashed=trashed|is_trashed owner=owner_id|owner owned_by_me shared md5=md5_checksum pinned=offline|pinned",
            ),
            (
                "cloud_entry",
                "drive.item",
                "id=doc_id title=filename modified=modified size shared removed owner mime_type",
            ),
            ("stable_ids", "drive.item", "stable_id id=local_id|id"),
            (
                "parents",
                "drive.parent",
                "child=child_stable_id|item_stable_id|child_id parent=parent_stable_id|parent_id",
            ),
            (
                "cloud_relations",
                "drive.parent",
                "child=child_doc_id parent=parent_doc_id",
            ),
            (
                "mirror_item",
                "drive.cache",
                "stable_id id=local_id path=local_path|path inode name",
            ),
            (
                "local_entry",
                "drive.cache",
                "inode path=path|filename modified size volume",
            ),
            ("mapping", "drive.cache", "id=doc_id inode volume"),
            (
                "accounts",
                "drive.account",
                "id=account_id|id email display_name",
            ),
        ] {
            found |= db.scan(table, fields, |mut r, p| {
                if let Some(s) = i
                    .source
                    .split(['/', '\\'])
                    .find(|s| s.len() >= 12 && s.bytes().all(|b| b.is_ascii_digit()))
                {
                    r["profile_directory"] = json!(s)
                }
                let mut n = r["modified"].clone();
                let t = match n.as_i64() {
                    Some(1_000_000_000_000_000..=9_999_999_999_999_999) => {
                        n = json!(n.as_i64().unwrap() / 1000);
                        timestamp(&n, "ms")
                    }
                    Some(1_000_000_000_000..=9_999_999_999_999) => timestamp(&n, "ms"),
                    Some(1..=9_999_999_999) => timestamp(&n, "unix"),
                    _ => None,
                };
                i.record(kind, "Cloud", t, r, p)
            })?;
        }
        if !found {
            i.warn("Unrecognized Drive database schema")
        }
        Ok(())
    })
}
