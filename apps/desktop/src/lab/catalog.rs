//! Project recognized columns from ordinary catalog tables. Table and column names
//! in statements are constants, never input from the case or editable SQL.
use super::{Report, records::Reader};
use rusqlite::Connection;

type Projection = (&'static str, &'static str, &'static [&'static str]);
const CLOUD: &[Projection] = &[
    (
        "OneDrive",
        "od_ClientFile_Records",
        &[
            "fileName",
            "resourceID",
            "parentResourceID",
            "size",
            "lastChange",
            "fileStatus",
            "lastKnownPinState",
            "sharedItem",
        ],
    ),
    (
        "OneDrive",
        "od_ClientFolder_Records",
        &[
            "folderName",
            "resourceID",
            "parentResourceID",
            "folderStatus",
            "sharedItem",
        ],
    ),
    (
        "Dropbox",
        "file_journal",
        &[
            "server_path",
            "local_filename",
            "local_mtime",
            "local_size",
            "server_mtime",
            "server_size",
            "is_dir",
            "sjid",
            "local_revision",
        ],
    ),
    (
        "Dropbox",
        "local_file",
        &["local_path", "name", "mtime", "size", "is_dir", "parent_id"],
    ),
    (
        "Google Drive",
        "cloud_entry",
        &[
            "filename", "doc_id", "modified", "created", "size", "removed", "shared", "checksum",
        ],
    ),
    (
        "Google Drive",
        "items",
        &[
            "title",
            "stable_id",
            "id",
            "modified_date",
            "created_date",
            "file_size",
            "trashed",
            "mime_type",
            "is_folder",
            "md5_checksum",
        ],
    ),
    (
        "iCloud Drive",
        "client_items",
        &[
            "item_filename",
            "item_id",
            "item_parent_id",
            "item_file_size",
            "item_last_used_time",
            "item_content_modification_time",
            "item_download_status",
        ],
    ),
    (
        "iCloud Drive",
        "server_items",
        &[
            "item_filename",
            "item_id",
            "item_parent_id",
            "item_file_size",
            "item_content_modification_time",
        ],
    ),
];
const BACKUP: &[Projection] = &[
    (
        "Apple mobile backup",
        "Files",
        &["fileID", "domain", "relativePath", "flags"],
    ),
    (
        "Duplicati",
        "Fileset",
        &["ID", "OperationID", "VolumeID", "Timestamp", "IsFullBackup"],
    ),
    (
        "Duplicati",
        "FilesetEntry",
        &["FilesetID", "FileID", "Lastmodified"],
    ),
    (
        "Duplicati",
        "FileLookup",
        &["ID", "PrefixID", "Path", "BlocksetID", "MetadataID"],
    ),
    ("Duplicati", "PathPrefix", &["ID", "Prefix"]),
    (
        "Backup versions",
        "FileVersions",
        &[
            "FileId",
            "Version",
            "Path",
            "Size",
            "Modified",
            "BackupDate",
            "Hash",
        ],
    ),
];
const BOOKS: &[Projection] = &[
    (
        "Kobo library",
        "content",
        &[
            "ContentID",
            "BookID",
            "Title",
            "Attribution",
            "ReadStatus",
            "DateLastRead",
            "___PercentRead",
            "TimeSpentReading",
            "ChapterIDBookmarked",
        ],
    ),
    (
        "Kobo annotations",
        "Bookmark",
        &[
            "BookmarkID",
            "VolumeID",
            "ContentID",
            "Type",
            "Text",
            "Annotation",
            "DateCreated",
            "DateModified",
            "ChapterProgress",
        ],
    ),
];
const NOTES: &[Projection] = &[
    (
        "Sticky Notes",
        "Note",
        &["Id", "Text", "CreatedAt", "UpdatedAt", "DeletedAt"],
    ),
    (
        "Apple Notes",
        "ZICCLOUDSYNCINGOBJECT",
        &[
            "Z_PK",
            "ZTITLE1",
            "ZSNIPPET",
            "ZCREATIONDATE1",
            "ZMODIFICATIONDATE1",
            "ZMARKEDFORDELETION",
        ],
    ),
    (
        "Apple Notes",
        "ZNOTE",
        &[
            "Z_PK",
            "ZTITLE",
            "ZSUMMARY",
            "ZCREATIONDATE",
            "ZMODIFICATIONDATE",
        ],
    ),
];

pub(super) fn project(
    db: &Connection,
    tables: &[String],
    reader: Reader,
) -> Result<Report, Box<dyn std::error::Error>> {
    let profiles = match reader {
        Reader::Cloud => CLOUD,
        Reader::Backup => BACKUP,
        Reader::Notes => NOTES,
        Reader::Book => BOOKS,
        _ => return Err("Not a catalog reader".into()),
    };
    let mut lines = vec![];
    let mut bytes = 0;
    for &(label, table, columns) in profiles {
        if !tables.iter().any(|name| name.eq_ignore_ascii_case(table)) {
            continue;
        }
        let source = db.prepare(&format!("SELECT * FROM main.[{table}] LIMIT 0"))?;
        let names: Vec<_> = source.column_names().collect();
        let fields: Vec<_> = columns
            .iter()
            .copied()
            .filter(|s| names.iter().any(|n| n.eq_ignore_ascii_case(s)))
            .collect();
        if matches!(reader, Reader::Book) {
            let recognized = match table {
                "content" => {
                    fields.contains(&"ContentID")
                        && (fields.contains(&"DateLastRead") || fields.contains(&"___PercentRead"))
                }
                "Bookmark" => fields.contains(&"VolumeID") && fields.contains(&"BookmarkID"),
                _ => false,
            };
            if !recognized {
                continue;
            }
        } else if matches!(reader, Reader::Notes) {
            if !fields
                .iter()
                .any(|f| matches!(*f, "Text" | "ZTITLE1" | "ZSNIPPET" | "ZTITLE" | "ZSUMMARY"))
            {
                continue;
            }
        } else if fields.len() < 2
            || (table == "items" && !fields.contains(&"stable_id"))
            || (table == "Files" && !fields.contains(&"relativePath"))
        {
            continue;
        }
        let selection = fields
            .iter()
            .map(|f| format!("substr(CAST([{f}] AS TEXT),1,512)"))
            .collect::<Vec<_>>()
            .join(",");
        let mut stmt = db.prepare(&format!("SELECT {selection} FROM main.[{table}] LIMIT 101"))?;
        let mut rows = stmt.query([])?;
        lines.push(format!("{label} schema match · {table} · raw dates · first 512 characters per field · main database only"));
        let mut count = 0;
        while let Some(row) = rows.next()? {
            if count == 100 {
                lines.push(
                    "Only first 100 records shown · browse full table in SQLite Explorer".into(),
                );
                break;
            }
            count += 1;
            let mut values = vec![];
            for (i, field) in fields.iter().enumerate() {
                if let rusqlite::types::ValueRef::Text(value) = row.get_ref(i)? {
                    values.push(format!("{field}: {}", String::from_utf8_lossy(value)));
                }
            }
            if values.is_empty() {
                continue;
            }
            let line = values.join(" | ");
            bytes += line.len();
            if bytes > 512 * 1024 {
                lines.push("Display limit reached".into());
                return Ok(Report {
                    lines,
                    tables: vec![],
                    more: false,
                    sheet: None,
                });
            }
            lines.push(line);
        }
    }
    if lines.is_empty() {
        return Err("No recognized catalog tables".into());
    }
    Ok(Report {
        lines,
        tables: vec![],
        more: false,
        sheet: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reading_history_and_bookmarks_require_distinctive_columns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("books.sqlite");
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "
            CREATE TABLE content(ContentID, Title, DateLastRead, ___PercentRead);
            INSERT INTO content VALUES ('book1','Atlas','2026-10-01',64);
            CREATE TABLE Bookmark(BookmarkID, VolumeID, Annotation, ChapterProgress);
            INSERT INTO Bookmark VALUES ('b1','book1','Check the map',0.4);
        ",
            )
            .unwrap();
        let report = Reader::Book
            .read(&std::fs::read(&path).unwrap())
            .unwrap()
            .lines
            .join("\n");
        for field in [
            "Atlas",
            "2026-10-01",
            "___PercentRead: 64",
            "Check the map",
            "ChapterProgress: 0.4",
        ] {
            assert!(report.contains(field));
        }
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "DROP TABLE content; DROP TABLE Bookmark; CREATE TABLE content(Title, BookID);",
            )
            .unwrap();
        assert!(Reader::Book.read(&std::fs::read(path).unwrap()).is_err());
    }
    #[test]
    fn cloud_profiles_and_backup_versions_are_separate() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("test.db");
        Connection::open(&file).unwrap().execute_batch("
          CREATE TABLE od_ClientFile_Records(fileName,resourceID,other); INSERT INTO od_ClientFile_Records VALUES ('one',1,'excluded');
          CREATE TABLE file_journal(server_path,server_size); INSERT INTO file_journal VALUES ('two',2);
          CREATE TABLE items(title,stable_id); INSERT INTO items VALUES ('three',3);
          CREATE TABLE client_items(item_filename,item_id); INSERT INTO client_items VALUES ('four',4);
          CREATE TABLE Files(fileID,relativePath); INSERT INTO Files VALUES (5,'mobile');
          CREATE TABLE FilesetEntry(FilesetID,FileID,Lastmodified); INSERT INTO FilesetEntry VALUES (7,8,123),(9,8,456);
        ").unwrap();
        let bytes = std::fs::read(file).unwrap();
        let cloud = Reader::Cloud.read(&bytes).unwrap().lines.join("\n");
        for name in [
            "OneDrive",
            "Dropbox",
            "Google Drive",
            "iCloud Drive",
            "one",
            "two",
            "three",
            "four",
        ] {
            assert!(cloud.contains(name));
        }
        assert!(!cloud.contains("mobile") && !cloud.contains("excluded"));
        let backup = Reader::Backup.read(&bytes).unwrap().lines.join("\n");
        assert!(
            backup.contains("mobile")
                && backup.contains("123")
                && backup.contains("456")
                && !backup.contains("Dropbox")
        );
    }
}
