use martyrdom_app_records::*;
fn main() -> Result {
    run(|i| {
        let db = Db::open(i)?;
        let mut matched = false;
        for (table, kind, fields) in [
            (
                "od_ClientFile_Records",
                "onedrive.file",
                "resource_id=resourceID parent_id=parentResourceID scope_id=scopeID name=fileName|name size=fileSize|size modified=lastChange status=fileStatus shared=isShared hydration=hydrationType etag local_path=localPath owner=ownerID",
            ),
            (
                "od_ClientFolder_Records",
                "onedrive.folder",
                "resource_id=resourceID parent_id=parentResourceID scope_id=scopeID name=folderName|name status=folderStatus shared=isShared",
            ),
            (
                "od_ScopeInfo_Records",
                "onedrive.scope",
                "scope_id=scopeID site_id=siteID web_id=webID list_id=listID url=webURL|siteURL library_type=libraryType account=accountID mount_path=mountPoint",
            ),
            (
                "items_moved_to_recycle_bin",
                "onedrive.deletion",
                "resource_id=resourceId name=itemName|fileName|name path=path|originalPath deleted=deleteTime|timeStamp volume_id=volumeId file_id=fileId",
            ),
            (
                "filter_delete_info",
                "onedrive.deletion",
                "resource_id=resourceId path=path|filePath deleted=deleteTime|timeStamp file_id=fileId",
            ),
        ] {
            matched |= db.scan(table, fields, |mut r, p| {
                if let Some(profile) = i.source.split(['/', '\\']).find(|s| {
                    s.eq_ignore_ascii_case("personal")
                        || s.to_ascii_lowercase().starts_with("business")
                }) {
                    r["profile_directory"] = json!(profile)
                }
                let n = if kind == "onedrive.deletion" {
                    &r["deleted"]
                } else {
                    &r["modified"]
                };
                let t = match n.as_i64() {
                    Some(1_000_000_000..=9_999_999_999) => timestamp(n, "unix"),
                    Some(1_000_000_000_000..=9_999_999_999_999) => timestamp(n, "ms"),
                    Some(116444736000000000..) => timestamp(n, "filetime"),
                    _ => None,
                };
                i.record(kind, "Cloud", t, r, p)
            })?;
        }
        if !matched {
            i.warn("Unsupported OneDrive schema")
        }
        Ok(())
    })
}
