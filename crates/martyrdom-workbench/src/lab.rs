//! Bounded, on-demand analysis of an indexed evidence file, never its host path.
use martyrdom_api::{AppError, NativeCore, models::FileRecord};
use rusqlite::{Connection, OpenFlags, limits::Limit, types::ValueRef};
use serde::{Deserialize, Serialize};
use std::io::Write;

mod activity;
mod catalog;
mod fitness;
pub mod media;
mod packages;
pub mod records;
mod torrent;
pub mod vision;

pub type Result<T> = std::result::Result<T, String>;

const DEFAULT_READ_CAP: u64 = 4 * 1024 * 1024;
const MAX_LAB_FILE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum LabAction {
    Schema,
    Rows {
        table: String,
        #[serde(default)]
        offset: usize,
    },
    Ocr,
    Barcode,
    Pdf {
        page: u32,
        #[serde(default)]
        barcode: bool,
    },
    Video,
    Audio {
        #[serde(default, rename = "modelPath", alias = "model_path")]
        model_path: Option<String>,
    },
    Records {
        reader: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabReport {
    pub lines: Vec<String>,
    pub tables: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<Vec<String>>,
    pub more: bool,
    pub has_sheet: bool,
    pub sheet_width: Option<u32>,
    pub sheet_height: Option<u32>,
    #[serde(skip)]
    pub sheet_rgb: Option<(u32, u32, Vec<u8>)>,
}

impl LabReport {
    pub fn from_lines(lines: Vec<String>) -> Self {
        Self {
            lines,
            tables: Vec::new(),
            columns: Vec::new(),
            rows: Vec::new(),
            more: false,
            has_sheet: false,
            sheet_width: None,
            sheet_height: None,
            sheet_rgb: None,
        }
    }

    pub fn with_sheet(lines: Vec<String>, sheet: image::RgbImage) -> Self {
        let width = sheet.width();
        let height = sheet.height();
        let raw = sheet.into_raw();
        Self {
            lines,
            tables: Vec::new(),
            columns: Vec::new(),
            rows: Vec::new(),
            more: false,
            has_sheet: true,
            sheet_width: Some(width),
            sheet_height: Some(height),
            sheet_rgb: Some((width, height, raw)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabReaderInfo {
    pub id: String,
    pub label: String,
}

pub fn list_readers() -> Vec<LabReaderInfo> {
    records::Reader::ALL
        .iter()
        .map(|reader| LabReaderInfo {
            id: reader.id().to_owned(),
            label: reader.label().to_owned(),
        })
        .collect()
}

pub fn read_media(core: &NativeCore, cap: u64, file: &FileRecord) -> Result<(Vec<u8>, String)> {
    let size = file.size.unwrap_or_default();
    if size == 0 || size > MAX_LAB_FILE_BYTES || cap == 0 {
        return Err("Requires a known, nonzero file size up to 512 MiB".into());
    }
    let mut data = Vec::with_capacity(size as usize);
    let mut mime = String::new();
    while (data.len() as u64) < size {
        let offset = data.len() as u64;
        let len = (size - offset).min(cap).min(DEFAULT_READ_CAP);
        let part = core
            .read_file_range(&file.case_id, &file.id, offset, len)
            .map_err(|e| e.to_string())?;
        if part.total != size
            || part.offset != offset
            || part.bytes.is_empty()
            || part.bytes.len() as u64 > len
        {
            return Err("Incomplete or changed evidence range".into());
        }
        if offset == 0 {
            mime = part.mime_type;
        } else if mime != part.mime_type {
            return Err("Evidence MIME changed".into());
        }
        data.extend_from_slice(&part.bytes);
    }
    Ok((data, mime))
}

pub fn run_file_action(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    action: LabAction,
) -> Result<LabReport> {
    let file = lookup_file(core, case_id, file_id)?;
    run_for_file(core, DEFAULT_READ_CAP, &file, action)
}

pub fn run_for_file(
    core: &NativeCore,
    cap: u64,
    file: &FileRecord,
    action: LabAction,
) -> Result<LabReport> {
    match action {
        LabAction::Audio { model_path } => {
            // Validate model path before reading or retaining evidence bytes.
            let model = media::resolve_model(model_path.as_deref())?;
            let (data, _) = read_media(core, cap, file)?;
            Ok(LabReport::from_lines(media::transcribe(&data, &model)?))
        }
        LabAction::Video => {
            let (data, _) = read_media(core, cap, file)?;
            let (lines, sheet) = media::video(&data)?;
            Ok(LabReport::with_sheet(lines, sheet))
        }
        LabAction::Pdf { page, barcode } => {
            let (data, _) = read_media(core, cap, file)?;
            vision::pdf(&data, page, barcode)
        }
        LabAction::Ocr => {
            let (data, mime) = read_media(core, cap, file)?;
            vision::analyze(false, &data, &file.name, &file.mime_type, &mime)
        }
        LabAction::Barcode => {
            let (data, mime) = read_media(core, cap, file)?;
            vision::analyze(true, &data, &file.name, &file.mime_type, &mime)
        }
        LabAction::Records { reader } => {
            let reader = records::Reader::from_id(&reader)
                .ok_or_else(|| format!("Unknown record reader: {reader}"))?;
            let (data, _) = read_media(core, cap, file)?;
            reader.read(&data)
        }
        LabAction::Schema => {
            let (data, _) = read_media(core, cap, file)?;
            run_sqlite_schema(&data)
        }
        LabAction::Rows { table, offset } => {
            let (data, _) = read_media(core, cap, file)?;
            run_sqlite_rows(&data, &table, offset)
        }
    }
}

pub fn run_sqlite_schema(data: &[u8]) -> Result<LabReport> {
    sqlite(data, SqliteAction::Schema).map_err(|e| e.to_string())
}

pub fn run_sqlite_rows(data: &[u8], table: &str, offset: usize) -> Result<LabReport> {
    sqlite(data, SqliteAction::Rows(table, offset)).map_err(|e| e.to_string())
}

pub(crate) fn sqlite_records(data: &[u8], reader: records::Reader) -> Result<LabReport> {
    sqlite(data, SqliteAction::Records(reader)).map_err(|e| e.to_string())
}

enum SqliteAction<'a> {
    Schema,
    Rows(&'a str, usize),
    Records(records::Reader),
}

fn sqlite(
    data: &[u8],
    action: SqliteAction<'_>,
) -> std::result::Result<LabReport, Box<dyn std::error::Error>> {
    if !data.starts_with(b"SQLite format 3\0") {
        return Err("Not a plain SQLite database".into());
    }
    let dir = private_workspace()?;
    let path = dir.path().join("copy.db");
    std::fs::File::create_new(&path)?.write_all(data)?;
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 4 << 20)?;
    db.set_limit(Limit::SQLITE_LIMIT_COLUMN, 512)?;
    let start = std::time::Instant::now();
    db.progress_handler(1000, Some(move || start.elapsed().as_secs() >= 3))?;
    let mut report = LabReport::from_lines(Vec::new());
    let mut schema = db.prepare("SELECT name,substr(sql,1,4096) FROM main.sqlite_schema WHERE type='table' AND rootpage>0 ORDER BY name LIMIT 513")?;
    let mut rows = schema.query([])?;
    while let Some(row) = rows.next()? {
        if report.tables.len() == 512 {
            report.lines.push("Table list limited to 512".into());
            break;
        }
        let name: String = row.get(0)?;
        if name.len() > 1024 {
            return Err("Table name exceeds 1024 bytes".into());
        }
        report.tables.push(name);
        report.lines.push(row.get(1)?);
    }
    if let SqliteAction::Records(reader) = action {
        return catalog::project(&db, &report.tables, reader);
    }
    if report.tables.is_empty() {
        report.lines.push("No ordinary tables".into());
    }
    if let SqliteAction::Rows(name, offset) = action {
        if !report.tables.iter().any(|t| t == name) {
            return Err("Table no longer present".into());
        }
        let mut stmt = db.prepare(&format!(
            "SELECT * FROM main.\"{}\" LIMIT 51 OFFSET ?1",
            name.replace('"', "\"\"")
        ))?;
        let n = stmt.column_count();
        let col_names: Vec<String> = stmt.column_names().into_iter().map(str::to_owned).collect();
        report.tables.clear();
        report.columns = col_names.clone();
        report.lines = vec![col_names.join(" | ")];
        let mut rows = stmt.query([i64::try_from(offset)?])?;
        while let Some(row) = rows.next()? {
            if report.lines.len() > 50 {
                report.more = true;
                break;
            }
            let mut cells = vec![];
            let mut raw_cells = vec![];
            for i in 0..n {
                match row.get_ref(i)? {
                    ValueRef::Null => {
                        cells.push("NULL".into());
                        raw_cells.push("NULL".into());
                    }
                    ValueRef::Integer(v) => {
                        let s = v.to_string();
                        cells.push(s.clone());
                        raw_cells.push(s);
                    }
                    ValueRef::Real(v) => {
                        let s = v.to_string();
                        cells.push(s.clone());
                        raw_cells.push(s);
                    }
                    ValueRef::Blob(v) => {
                        let s = format!("[{} bytes]", v.len());
                        cells.push(s.clone());
                        raw_cells.push(s);
                    }
                    ValueRef::Text(v) => {
                        let text = String::from_utf8_lossy(&v[..v.len().min(256)]);
                        let suffix = if v.len() > 256 { "..." } else { "" };
                        cells.push(format!("{:?}{}", text, if v.len() > 256 { "…" } else { "" }));
                        raw_cells.push(format!("{text}{suffix}"));
                    }
                }
            }
            report.lines.push(cells.join(" | "));
            report.rows.push(raw_cells);
        }
    }
    Ok(report)
}

fn lookup_file(core: &NativeCore, case_id: &str, file_id: &str) -> Result<FileRecord> {
    if file_id.is_empty() {
        return Err("File ID is required".into());
    }
    core.get_file(case_id, file_id).map_err(|e| match e {
        AppError::NotFound(ref what) if what == "file" => format!("File not found: {file_id}"),
        other => format!("Cannot look up file: {other}"),
    })
}

pub(crate) fn private_workspace() -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.prefix("martyrdom-analysis-").tempdir()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn analysis_workspace_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let workspace = private_workspace().unwrap();
        let path = workspace.path().to_owned();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
            0
        );
        drop(workspace);
        assert!(!path.exists());
    }

    #[test]
    fn native_file_reader_round_trip() {
        use martyrdom_api::{
            Config,
            models::{CreateCase, CreateDataSource, FileQuery},
        };
        let temp = tempfile::tempdir().unwrap();
        let mut config = Config::for_data_dir(temp.path().join("workspace"));
        config.technique_root =
            Some(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Reader fixture".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let folder = temp.path().join("input");
        std::fs::create_dir(&folder).unwrap();
        let path = folder.join("catalog.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE Files(fileID,relativePath); INSERT INTO Files VALUES (42,'Documents/Example.txt');",
            )
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        let source = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: None,
                    path: folder.to_string_lossy().into_owned(),
                    kind: "directory".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        let start = std::time::Instant::now();
        let file = loop {
            let page = core
                .list_files(
                    &case.id,
                    FileQuery {
                        data_source_id: Some(source.id.clone()),
                        ..Default::default()
                    },
                )
                .unwrap();
            if let Some(file) = page.items.into_iter().find(|f| f.name == "catalog.db") {
                break file;
            }
            assert!(start.elapsed().as_secs() < 15, "Fixture not indexed");
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let schema = run_file_action(&core, &case.id, &file.id, LabAction::Schema).unwrap();
        assert_eq!(schema.tables, ["Files"]);
        let rows = run_file_action(
            &core,
            &case.id,
            &file.id,
            LabAction::Rows {
                table: "Files".into(),
                offset: 0,
            },
        )
        .unwrap();
        assert!(rows.lines[1].contains("Example.txt"));
        let backup = run_file_action(
            &core,
            &case.id,
            &file.id,
            LabAction::Records {
                reader: "backup".into(),
            },
        )
        .unwrap();
        assert!(backup.lines[1].contains("relativePath: Documents/Example.txt"));
        let mut altered = file.clone();
        altered.size = altered.size.map(|s| s + 1);
        assert!(run_for_file(&core, 1024, &altered, LabAction::Schema).is_err());
        assert_eq!(std::fs::read(path).unwrap(), original);
    }

    #[test]
    fn quoted_table_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE \"a\"\"b\"(n); WITH RECURSIVE t(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM t WHERE x<51) INSERT INTO \"a\"\"b\" SELECT x FROM t;",
            )
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        let schema = run_sqlite_schema(&bytes).unwrap();
        assert_eq!(schema.tables, ["a\"b"]);
        assert!(run_sqlite_rows(&bytes, "a\"b", 0).unwrap().more);
        assert_eq!(
            run_sqlite_rows(&bytes, "a\"b", 50).unwrap().lines,
            ["n", "51"]
        );
        assert!(run_sqlite_schema(b"invalid").is_err());
    }

    #[test]
    fn readers_and_action_serialization_round_trip() {
        let readers = list_readers();
        assert_eq!(readers.len(), records::Reader::ALL.len());
        assert!(readers.iter().any(|r| r.id == "backup"));
        let action: LabAction = serde_json::from_str(r#"{"kind":"audio"}"#).unwrap();
        assert_eq!(action, LabAction::Audio { model_path: None });
        let rows: LabAction =
            serde_json::from_str(r#"{"kind":"rows","table":"Files","offset":50}"#).unwrap();
        assert_eq!(
            rows,
            LabAction::Rows {
                table: "Files".into(),
                offset: 50
            }
        );
    }
}
