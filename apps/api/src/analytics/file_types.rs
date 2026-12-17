//! One classification expression for both navigation and paginated file queries.
use super::{AppResult, NavigationPresence, params};
use crate::native::FileTypeGroup;

// Ordered, full-match RE2 patterns on normalized detected MIME, not filenames.
const CATEGORIES: &[(&str, &str)] = &[
    (
        "Documents",
        r"text/.*|application/(pdf|rtf|postscript|epub\+zip|msword|vnd\.(ms-(word|excel|powerpoint).*|openxmlformats-officedocument\..*|oasis\.opendocument\..*))",
    ),
    ("Videos", "video/.*"),
    ("Images", "image/.*"),
    ("Audio", "audio/.*"),
    (
        "Archives",
        r"application/(x-)?(zip|zip-compressed|gzip|tar|compressed-tar|bzip2?|xz|zstd|7z-compressed|rar|rar-compressed|vnd\.rar|lzma|lz4|compress|cpio|java-archive|archive|cab|vnd\.ms-cab-compressed)",
    ),
    (
        "Executables",
        r"application/(x-(dosexec|executable|elf|pie-executable|sharedlib|mach-binary|msdownload)|vnd\.microsoft\.portable-executable|wasm)",
    ),
    (
        "Databases",
        r"application/(x-sqlite3?|vnd\.sqlite3|sqlite3?|x-msaccess)",
    ),
    (
        "Fonts",
        r"font/.*|application/(x-font-.*|font-.*|vnd\.ms-fontobject)",
    ),
    ("Models", "model/.*"),
    ("Messages", "message/.*|application/(mbox|vnd.ms-outlook)"),
];
const OTHER: &str = "Other";

fn categories() -> impl Iterator<Item = &'static str> {
    CATEGORIES.iter().map(|c| c.0).chain([OTHER])
}

impl FileTypeGroup {
    pub fn valid_filter(filter: &str) -> bool {
        filter.strip_prefix("type:").is_some_and(recognized)
    }
}

pub(super) fn recognized(label: &str) -> bool {
    categories().any(|name| name == label)
}

pub(super) fn classification(mime: &str) -> String {
    // Mirror valid_mime_type: never advertise an unqueryable leaf, including
    // missing detections and malformed legacy values, even under Other.
    let mut sql = format!(
        "CASE WHEN {mime} IS NULL OR length({mime}) > 255 OR NOT regexp_full_match({mime}, '[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+') THEN NULL "
    );
    for (name, pattern) in CATEGORIES {
        sql.push_str(&format!(
            "WHEN regexp_full_match({mime}, '{pattern}') THEN '{name}' "
        ));
    }
    format!("{sql}ELSE '{OTHER}' END")
}

pub(super) fn load_files_presence(
    connection: &duckdb::Connection,
    case: &str,
    source: Option<&str>,
    presence: &mut NavigationPresence,
) -> AppResult<()> {
    // Group once by effective detected MIME so a single scan of `files`
    // populates both navigation presence booleans and the file-type tree,
    // while classification still runs only once per observed MIME.
    let mut stmt = connection.prepare(&format!(
        "SELECT {}, mime, n, deleted_n, notable_n, sensitive_n, browser_tag_n FROM (
            SELECT CASE WHEN kind='file' AND detected_mime_type IS NOT NULL
                        THEN lower(detected_mime_type) ELSE NULL END AS mime,
                   count(*) AS n,
                   count(*) FILTER (WHERE allocation='deleted') AS deleted_n,
                   count(*) FILTER (WHERE tags_json <> '[]' AND tags_json LIKE '%\"Notable\"%') AS notable_n,
                   count(*) FILTER (WHERE tags_json <> '[]' AND tags_json LIKE '%\"Sensitive\"%') AS sensitive_n,
                   count(*) FILTER (WHERE tags_json <> '[]' AND tags_json LIKE '%\"Browser data\"%') AS browser_tag_n
            FROM files
            WHERE case_id=? AND (? IS NULL OR data_source_id=?)
            GROUP BY 1
         ) AS observed ORDER BY mime",
        classification("mime")
    ))?;
    let mut groups: Vec<_> = categories()
        .map(|label| FileTypeGroup {
            label,
            filter: format!("type:{label}"),
            count: 0,
            types: Vec::new(),
        })
        .collect();
    let mut rows = stmt.query(params![case, source, source])?;
    while let Some(row) = rows.next()? {
        let count = row.get::<_, i64>(2)? as u64;
        if count > 0 {
            presence.files = true;
        }
        if row.get::<_, i64>(3)? > 0 {
            presence.deleted = true;
        }
        if row.get::<_, i64>(4)? > 0 {
            presence.notable = true;
        }
        if row.get::<_, i64>(5)? > 0 {
            presence.sensitive = true;
        }
        if row.get::<_, i64>(6)? > 0 {
            presence.browser_tag = true;
        }
        let Some(label) = row.get::<_, Option<String>>(0)? else {
            continue;
        };
        if let Some(group) = groups.iter_mut().find(|g| g.label == label) {
            group.count += count;
            group.types.push((row.get(1)?, count));
        }
    }
    groups.retain(|group| group.count > 0);
    presence.file_types = groups;
    Ok(())
}
