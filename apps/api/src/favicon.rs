use std::{
    fs,
    io::Cursor,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use image::{DynamicImage, ImageFormat, ImageReader, imageops::FilterType};
use rusqlite::{Connection, OpenFlags, params, types::ValueRef};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    analytics::DynAnalyticsStore,
    control::DynControlStore,
    error::{AppError, AppResult},
    image_content::TskImageContentReader,
    models::{ArtifactRecord, DataSourceRecord, FileRecord},
};

const MAX_COMPRESSED_BYTES: usize = 2 * 1024 * 1024;
const MAX_DATABASE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_DIMENSION: u32 = 1_024;
const MAX_PIXELS: u64 = 1_048_576;
const MAX_PNG_BYTES: usize = 4 * 1024 * 1024;
const THUMBNAIL_DIMENSION: u32 = 512;

pub struct FaviconPreview {
    pub png: Vec<u8>,
    pub source_path: String,
    pub table: String,
    pub record: Value,
}

struct StagingDirectory(PathBuf);

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render_favicon_preview(
    analytics: DynAnalyticsStore,
    control: DynControlStore,
    image_content: Arc<TskImageContentReader>,
    data_dir: &Path,
    case_id: &str,
    artifact_id: &str,
    maximum_stage_bytes: u64,
) -> AppResult<FaviconPreview> {
    let artifact = analytics
        .get_artifact(case_id, artifact_id)?
        .ok_or_else(|| AppError::NotFound("artifact".into()))?;
    validate_favicon_artifact(&artifact)?;
    let file_id = artifact.file_id.as_deref().ok_or_else(|| {
        AppError::BadRequest("favicon artifact has no source database file".into())
    })?;
    let file = analytics
        .get_file(case_id, file_id)?
        .ok_or_else(|| AppError::NotFound("favicon source database".into()))?;
    validate_favicon_source(&artifact, &file)?;
    let source = control
        .get_source(case_id, &artifact.data_source_id)?
        .ok_or_else(|| AppError::NotFound("data source".into()))?;
    if source.id != file.data_source_id {
        return Err(AppError::NotFound("favicon source database".into()));
    }

    let stage_limit = maximum_stage_bytes.min(MAX_DATABASE_BYTES);
    let (staging, database) = stage_database(
        &source,
        &file,
        image_content,
        data_dir,
        case_id,
        stage_limit,
    )?;
    let _cleanup = staging;
    let blob = select_favicon_blob(&database, &artifact)?;
    let png = sanitize_raster(&blob)?;
    Ok(FaviconPreview {
        png,
        source_path: artifact
            .provenance
            .get("sourcePath")
            .and_then(Value::as_str)
            .unwrap_or(&artifact.source)
            .to_owned(),
        table: artifact
            .provenance
            .get("table")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        record: artifact
            .provenance
            .get("rowid")
            .cloned()
            .unwrap_or(Value::Null),
    })
}

fn validate_favicon_source(artifact: &ArtifactRecord, file: &FileRecord) -> AppResult<()> {
    if file.data_source_id != artifact.data_source_id || file.kind != "file" {
        return Err(AppError::BadRequest(
            "favicon artifact does not reference a regular file in its data source".into(),
        ));
    }
    let provenance_path = artifact
        .provenance
        .get("sourcePath")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::BadRequest("favicon artifact has no exact source provenance".into())
        })?;
    let normalize = |path: &str| path.replace('\\', "/").trim_matches('/').to_owned();
    if normalize(provenance_path) != normalize(&file.path) {
        return Err(AppError::BadRequest(
            "favicon artifact provenance does not match its source database file".into(),
        ));
    }
    Ok(())
}

fn validate_favicon_artifact(artifact: &ArtifactRecord) -> AppResult<()> {
    if artifact.artifact_type != "web.favicon" {
        return Err(AppError::BadRequest(
            "favicon preview is available only for web.favicon artifacts".into(),
        ));
    }
    let attributes = artifact
        .details
        .get("attributes")
        .and_then(Value::as_object)
        .ok_or_else(|| AppError::BadRequest("favicon artifact has no attributes".into()))?;
    let present = attributes
        .get("image_data_present")
        .or_else(|| attributes.get("data_present"));
    if matches!(present, Some(Value::Bool(false))) {
        return Err(AppError::NotFound("favicon image".into()));
    }
    let source_path = artifact
        .provenance
        .get("sourcePath")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::BadRequest("favicon artifact has no exact source provenance".into())
        })?;
    if source_path.trim().is_empty() || source_path.contains('\0') {
        return Err(AppError::BadRequest(
            "favicon source provenance is invalid".into(),
        ));
    }
    Ok(())
}

fn stage_database(
    source: &DataSourceRecord,
    file: &FileRecord,
    image_content: Arc<TskImageContentReader>,
    data_dir: &Path,
    case_id: &str,
    maximum_bytes: u64,
) -> AppResult<(StagingDirectory, PathBuf)> {
    let size = file
        .size
        .ok_or_else(|| AppError::BadRequest("favicon database size is unavailable".into()))?;
    if size == 0 || size > maximum_bytes {
        return Err(AppError::BadRequest(format!(
            "favicon database size {size} exceeds the bounded preview limit"
        )));
    }
    let stage = data_dir
        .join("cases")
        .join(case_id)
        .join("sources")
        .join(&source.id)
        .join("techniques")
        .join("favicon-preview")
        .join(Uuid::new_v4().simple().to_string());
    fs::create_dir_all(&stage)?;
    let cleanup = StagingDirectory(stage.clone());
    let basename = Path::new(&file.path)
        .file_name()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| std::ffi::OsStr::new("favicon.sqlite"));
    let database = stage.join(basename);

    match source.kind.as_str() {
        "directory" => stage_directory_database(source, file, &database, maximum_bytes)?,
        "disk-image" => {
            if file.allocation != "allocated" {
                return Err(AppError::BadRequest(
                    "favicon preview does not read deleted or slack database files".into(),
                ));
            }
            image_content.extract_file(case_id, source, &file.id, size, &database)?;
            let mut total = size;
            for companion in image_content.sqlite_companions(case_id, source, &file.id)? {
                total = total.checked_add(companion.size).ok_or_else(|| {
                    AppError::BadRequest("favicon staging byte count overflowed".into())
                })?;
                if total > maximum_bytes {
                    return Err(AppError::BadRequest(
                        "favicon database companions exceed the bounded preview limit".into(),
                    ));
                }
                let target = stage.join(&companion.name);
                image_content.extract_file(
                    case_id,
                    source,
                    &companion.file_id,
                    companion.size,
                    &target,
                )?;
                make_read_only(&target)?;
            }
        }
        _ => {
            return Err(AppError::BadRequest(format!(
                "favicon preview does not support data-source kind '{}'",
                source.kind
            )));
        }
    }
    make_read_only(&database)?;
    Ok((cleanup, database))
}

fn stage_directory_database(
    source: &DataSourceRecord,
    file: &FileRecord,
    target: &Path,
    maximum_bytes: u64,
) -> AppResult<()> {
    let root = PathBuf::from(&source.canonical_path);
    let root_metadata = fs::symlink_metadata(&root)?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return Err(AppError::Conflict(
            "the approved evidence root was replaced".into(),
        ));
    }
    let canonical_root = root.canonicalize()?;
    if canonical_root != root {
        return Err(AppError::Conflict(
            "the approved evidence root now resolves elsewhere".into(),
        ));
    }
    let relative = Path::new(&file.path);
    if relative.is_absolute()
        || relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(AppError::BadRequest(
            "favicon database path is not a safe evidence-relative path".into(),
        ));
    }
    let unresolved = root.join(relative);
    let metadata = fs::symlink_metadata(&unresolved)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AppError::BadRequest(
            "favicon database is not a regular no-follow file".into(),
        ));
    }
    let source_path = unresolved.canonicalize()?;
    if !source_path.starts_with(&canonical_root)
        || metadata.len() != file.size.unwrap_or(metadata.len())
        || metadata.len() > maximum_bytes
    {
        return Err(AppError::Conflict(
            "favicon database identity, size, or containment changed".into(),
        ));
    }
    copy_exact(&source_path, target, metadata.len())?;
    let parent = source_path
        .parent()
        .ok_or_else(|| AppError::BadRequest("favicon database has no parent".into()))?;
    let basename = source_path
        .file_name()
        .ok_or_else(|| AppError::BadRequest("favicon database has no basename".into()))?
        .to_string_lossy();
    let mut total = metadata.len();
    for suffix in ["-wal", "-shm", "-journal"] {
        let name = format!("{basename}{suffix}");
        let candidate = parent.join(&name);
        let Ok(companion_metadata) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if companion_metadata.file_type().is_symlink() || !companion_metadata.is_file() {
            continue;
        }
        let resolved = candidate.canonicalize()?;
        if !resolved.starts_with(&canonical_root) {
            return Err(AppError::Conflict(
                "favicon SQLite companion escaped the evidence root".into(),
            ));
        }
        total = total
            .checked_add(companion_metadata.len())
            .ok_or_else(|| AppError::BadRequest("favicon staging byte count overflowed".into()))?;
        if total > maximum_bytes {
            return Err(AppError::BadRequest(
                "favicon SQLite companions exceed the bounded preview limit".into(),
            ));
        }
        let staged = target.with_file_name(name);
        copy_exact(&resolved, &staged, companion_metadata.len())?;
        make_read_only(&staged)?;
    }
    Ok(())
}

fn copy_exact(source: &Path, target: &Path, expected: u64) -> AppResult<()> {
    let copied = fs::copy(source, target)?;
    if copied != expected || fs::symlink_metadata(target)?.len() != expected {
        let _ = fs::remove_file(target);
        return Err(AppError::Conflict(
            "favicon staging copy changed length".into(),
        ));
    }
    Ok(())
}

fn make_read_only(path: &Path) -> AppResult<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

fn select_favicon_blob(database: &Path, artifact: &ArtifactRecord) -> AppResult<Vec<u8>> {
    let connection = Connection::open_with_flags(
        database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.pragma_update(None, "query_only", true)?;
    let table = artifact
        .provenance
        .get("table")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::BadRequest("favicon provenance has no table".into()))?;
    let attributes = artifact
        .details
        .get("attributes")
        .and_then(Value::as_object)
        .ok_or_else(|| AppError::BadRequest("favicon artifact has no attributes".into()))?;
    let rowid = artifact.provenance.get("rowid").unwrap_or(&Value::Null);

    let blob = if table.contains("favicon_bitmaps") {
        let id = attributes
            .get("bitmap_id")
            .and_then(lossless_i64)
            .or_else(|| rowid.get("favicon_bitmaps").and_then(lossless_i64))
            .ok_or_else(|| {
                AppError::BadRequest("Chromium favicon has no bitmap identity".into())
            })?;
        select_blob_by_id(&connection, "favicon_bitmaps", "id", "image_data", id)?
    } else if table.contains("moz_favicons") {
        let id = attributes
            .get("favicon_id")
            .and_then(lossless_i64)
            .or_else(|| rowid.get("favicon_id").and_then(lossless_i64))
            .ok_or_else(|| AppError::BadRequest("legacy Firefox favicon has no identity".into()))?;
        select_blob_by_id(&connection, "moz_favicons", "id", "data", id)?
    } else if table.contains("moz_icons") {
        let id = attributes
            .get("icon_id")
            .and_then(lossless_i64)
            .or_else(|| rowid.get("icon_id").and_then(lossless_i64))
            .or_else(|| lossless_i64(rowid))
            .ok_or_else(|| AppError::BadRequest("Firefox favicon has no icon identity".into()))?;
        select_blob_by_id(&connection, "moz_icons", "id", "data", id)?
    } else if table == "PageURL+IconInfo+IconData" {
        let id = attributes
            .get("icon_id")
            .and_then(lossless_i64)
            .ok_or_else(|| AppError::BadRequest("Safari favicon has no icon identity".into()))?;
        select_blob_by_case_insensitive_columns(&connection, "IconData", "iconID", "data", id)?
    } else if !table.contains('+') {
        select_safari_provenanced_blob(&connection, table, rowid, &artifact.provenance)?
    } else {
        return Err(AppError::BadRequest(
            "favicon parser provenance does not identify a supported image record".into(),
        ));
    };
    if blob.is_empty() {
        return Err(AppError::NotFound("favicon image".into()));
    }
    if blob.len() > MAX_COMPRESSED_BYTES {
        return Err(AppError::BadRequest(format!(
            "favicon image exceeds the {}-byte compressed limit",
            MAX_COMPRESSED_BYTES
        )));
    }
    Ok(blob)
}

fn select_blob_by_id(
    connection: &Connection,
    table: &str,
    id_column: &str,
    blob_column: &str,
    id: i64,
) -> AppResult<Vec<u8>> {
    require_columns(connection, table, &[id_column, blob_column])?;
    let sql = format!(
        "SELECT {} FROM {} WHERE {}=? LIMIT 2",
        quote_identifier(blob_column),
        quote_identifier(table),
        quote_identifier(id_column)
    );
    select_single_blob(connection, &sql, params![id])
}

fn select_blob_by_case_insensitive_columns(
    connection: &Connection,
    table: &str,
    id_column: &str,
    blob_column: &str,
    id: i64,
) -> AppResult<Vec<u8>> {
    let columns = table_columns(connection, table)?;
    let actual_id = columns
        .iter()
        .find(|column| column.eq_ignore_ascii_case(id_column))
        .ok_or_else(|| AppError::BadRequest("favicon identifier column is absent".into()))?;
    let actual_blob = columns
        .iter()
        .find(|column| column.eq_ignore_ascii_case(blob_column))
        .ok_or_else(|| AppError::BadRequest("favicon image column is absent".into()))?;
    let sql = format!(
        "SELECT {} FROM {} WHERE {}=? LIMIT 2",
        quote_identifier(actual_blob),
        quote_identifier(table),
        quote_identifier(actual_id)
    );
    select_single_blob(connection, &sql, params![id])
}

fn select_safari_provenanced_blob(
    connection: &Connection,
    table: &str,
    rowid: &Value,
    provenance: &Value,
) -> AppResult<Vec<u8>> {
    let id = lossless_i64(rowid).ok_or_else(|| {
        AppError::BadRequest("Safari favicon provenance has no scalar row identity".into())
    })?;
    let columns = provenance
        .get("columns")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::BadRequest("Safari favicon provenance has no columns".into()))?;
    let blob_names = columns
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|column| {
            column
                .strip_prefix("length(")
                .and_then(|value| value.strip_suffix(')'))
        })
        .collect::<Vec<_>>();
    if blob_names.len() != 1 {
        return Err(AppError::BadRequest(
            "Safari favicon provenance does not identify exactly one image column".into(),
        ));
    }
    require_columns(connection, table, &[blob_names[0]])?;
    let sql = format!(
        "SELECT {} FROM {} WHERE rowid=? LIMIT 2",
        quote_identifier(blob_names[0]),
        quote_identifier(table)
    );
    select_single_blob(connection, &sql, params![id])
}

fn select_single_blob<P: rusqlite::Params>(
    connection: &Connection,
    sql: &str,
    parameters: P,
) -> AppResult<Vec<u8>> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(parameters)?;
    let Some(row) = rows.next()? else {
        return Err(AppError::NotFound("favicon image record".into()));
    };
    let value = match row.get_ref(0)? {
        ValueRef::Blob(bytes) => bytes.to_vec(),
        ValueRef::Null => return Err(AppError::NotFound("favicon image".into())),
        _ => {
            return Err(AppError::BadRequest(
                "favicon image column was not a BLOB".into(),
            ));
        }
    };
    if rows.next()?.is_some() {
        return Err(AppError::Conflict(
            "favicon provenance matched more than one image record".into(),
        ));
    }
    Ok(value)
}

fn table_columns(connection: &Connection, table: &str) -> AppResult<Vec<String>> {
    let mut statement =
        connection.prepare(&format!("PRAGMA table_info({})", quote_identifier(table)))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
}

fn require_columns(connection: &Connection, table: &str, expected: &[&str]) -> AppResult<()> {
    let columns = table_columns(connection, table)?;
    if expected
        .iter()
        .any(|expected| !columns.iter().any(|column| column == expected))
    {
        return Err(AppError::BadRequest(
            "favicon database schema does not match parser provenance".into(),
        ));
    }
    Ok(())
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn lossless_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|value| i64::try_from(value).ok()))
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
}

fn sanitize_raster(bytes: &[u8]) -> AppResult<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > MAX_COMPRESSED_BYTES {
        return Err(AppError::BadRequest(
            "favicon image is empty or exceeds the compressed byte limit".into(),
        ));
    }
    let format = detected_raster_format(bytes).ok_or_else(|| {
        AppError::BadRequest("favicon BLOB is not an allowed raster image".into())
    })?;
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(MAX_PIXELS * 16);
    reader.limits(limits);
    let (width, height) = reader.into_dimensions().map_err(|error| {
        AppError::BadRequest(format!("favicon dimensions could not be decoded: {error}"))
    })?;
    if width == 0
        || height == 0
        || width > MAX_DIMENSION
        || height > MAX_DIMENSION
        || u64::from(width) * u64::from(height) > MAX_PIXELS
    {
        return Err(AppError::BadRequest(
            "favicon dimensions exceed the bounded raster policy".into(),
        ));
    }
    let mut decoder = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(MAX_PIXELS * 16);
    decoder.limits(limits);
    let mut image = decoder
        .decode()
        .map_err(|error| AppError::BadRequest(format!("favicon raster is invalid: {error}")))?;
    if image.width() > THUMBNAIL_DIMENSION || image.height() > THUMBNAIL_DIMENSION {
        image = image.resize(
            THUMBNAIL_DIMENSION,
            THUMBNAIL_DIMENSION,
            FilterType::Lanczos3,
        );
    }
    encode_png(&image)
}

fn detected_raster_format(bytes: &[u8]) -> Option<ImageFormat> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageFormat::Png)
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some(ImageFormat::Jpeg)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(ImageFormat::Gif)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(ImageFormat::WebP)
    } else if bytes.starts_with(&[0, 0, 1, 0]) {
        Some(ImageFormat::Ico)
    } else {
        None
    }
}

fn encode_png(image: &DynamicImage) -> AppResult<Vec<u8>> {
    let mut output = Cursor::new(Vec::new());
    image
        .write_to(&mut output, ImageFormat::Png)
        .map_err(|error| {
            AppError::Internal(format!("could not encode safe favicon PNG: {error}"))
        })?;
    let output = output.into_inner();
    if output.len() > MAX_PNG_BYTES {
        return Err(AppError::BadRequest(
            "decoded favicon exceeds the bounded PNG response limit".into(),
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgba};
    use tempfile::tempdir;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let image = DynamicImage::ImageRgba8(ImageBuffer::from_pixel(
            width,
            height,
            Rgba([12, 34, 56, 255]),
        ));
        let mut output = Cursor::new(Vec::new());
        image.write_to(&mut output, ImageFormat::Png).unwrap();
        output.into_inner()
    }

    fn favicon_artifact(table: &str, rowid: Value, attributes: Value) -> ArtifactRecord {
        ArtifactRecord {
            id: "favicon".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: Some("file".into()),
            artifact_type: "web.favicon".into(),
            title: "favicon".into(),
            value: String::new(),
            source: "Favicons".into(),
            timestamp: None,
            domain: None,
            details: serde_json::json!({"attributes":attributes}),
            parser_id: "fixture".into(),
            parser_version: "1".into(),
            provenance: serde_json::json!({"sourcePath":"Favicons","table":table,"rowid":rowid,"columns":[]}),
        }
    }

    #[test]
    fn selects_exact_chromium_firefox_and_safari_records() {
        let temp = tempdir().unwrap();
        let database = temp.path().join("favicons.sqlite");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE favicon_bitmaps(id INTEGER PRIMARY KEY,image_data BLOB);\
                 CREATE TABLE moz_icons(id INTEGER PRIMARY KEY,data BLOB);\
                 CREATE TABLE moz_favicons(id INTEGER PRIMARY KEY,data BLOB);\
                 CREATE TABLE IconData(iconID INTEGER PRIMARY KEY,data BLOB);",
            )
            .unwrap();
        let valid = png(16, 16);
        connection
            .execute(
                "INSERT INTO favicon_bitmaps VALUES(1,?)",
                params![valid.clone()],
            )
            .unwrap();
        connection
            .execute("INSERT INTO moz_icons VALUES(2,?)", params![valid.clone()])
            .unwrap();
        connection
            .execute(
                "INSERT INTO moz_favicons VALUES(3,?)",
                params![valid.clone()],
            )
            .unwrap();
        connection
            .execute("INSERT INTO IconData VALUES(4,?)", params![valid.clone()])
            .unwrap();
        drop(connection);

        for artifact in [
            favicon_artifact(
                "icon_mapping+favicons+favicon_bitmaps",
                serde_json::json!({"favicon_bitmaps":1}),
                serde_json::json!({"image_data_present":true}),
            ),
            favicon_artifact(
                "moz_icons",
                serde_json::json!(2),
                serde_json::json!({"data_present":true}),
            ),
            favicon_artifact(
                "moz_favicons+moz_places",
                serde_json::json!({"favicon_id":3}),
                serde_json::json!({"data_present":true}),
            ),
            favicon_artifact(
                "PageURL+IconInfo+IconData",
                serde_json::json!(9),
                serde_json::json!({"icon_id":4,"image_data_present":true}),
            ),
        ] {
            assert_eq!(select_favicon_blob(&database, &artifact).unwrap(), valid);
        }
    }

    #[test]
    fn rejects_artifact_source_mismatch() {
        let artifact = favicon_artifact(
            "moz_icons",
            serde_json::json!(1),
            serde_json::json!({"data_present":true}),
        );
        let file = FileRecord {
            id: "file".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            parent_id: None,
            name: "other.sqlite".into(),
            path: "Profiles/default/other.sqlite".into(),
            extension: "sqlite".into(),
            mime_type: "application/x-sqlite3".into(),
            acquisition_mime_type: "application/x-sqlite3".into(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: Some(1),
            modified_at: None,
            created_at: None,
            accessed_at: None,
            hash: None,
            kind: "file".into(),
            allocation: "allocated".into(),
            artifact_count: 1,
            tags: Vec::new(),
            owner: None,
            permissions: None,
            preview_text: None,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        };
        assert!(validate_favicon_source(&artifact, &file).is_err());
    }

    #[test]
    fn rejects_wrong_record_type_absent_images_and_non_rasters() {
        let mut wrong = favicon_artifact(
            "moz_icons",
            serde_json::json!(1),
            serde_json::json!({"data_present":true}),
        );
        wrong.artifact_type = "web.history".into();
        assert!(validate_favicon_artifact(&wrong).is_err());
        let absent = favicon_artifact(
            "moz_icons",
            serde_json::json!(1),
            serde_json::json!({"data_present":false}),
        );
        assert!(matches!(
            validate_favicon_artifact(&absent),
            Err(AppError::NotFound(_))
        ));
        assert!(sanitize_raster(b"<svg><script>alert(1)</script></svg>").is_err());
        assert!(sanitize_raster(b"<!doctype html><html></html>").is_err());
        assert!(sanitize_raster(b"not an image").is_err());
    }

    #[test]
    fn rejects_oversized_compressed_and_decompression_bomb_dimensions() {
        assert!(sanitize_raster(&vec![0_u8; MAX_COMPRESSED_BYTES + 1]).is_err());
        let mut bomb = png(1, 1);
        // PNG IHDR width and height are bytes 16..24. A valid signature with
        // enormous declared geometry must fail before full pixel allocation.
        bomb[16..20].copy_from_slice(&100_000_u32.to_be_bytes());
        bomb[20..24].copy_from_slice(&100_000_u32.to_be_bytes());
        assert!(sanitize_raster(&bomb).is_err());
    }

    #[test]
    fn converts_allowed_raster_to_bounded_safe_png() {
        let output = sanitize_raster(&png(32, 32)).unwrap();
        assert!(output.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(output.len() <= MAX_PNG_BYTES);
    }
}
