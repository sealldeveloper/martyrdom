//! Read-only check of the same disk resolution path used by analysis.
use martyrdom_api::{image_representation, models::DataSourceRecord};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

fn count(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let [_, data, case, source] = args.as_slice() else {
        return Err("expected DATA_DIR CASE_ID SOURCE_ID".into());
    };
    let data = Path::new(data);
    let db = Connection::open_with_flags(
        data.join("control.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let record = db.query_row(
        "SELECT id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at
         FROM data_sources WHERE case_id=? AND id=? AND kind='disk-image' AND status='ready'",
        [case, source],
        |row| Ok(DataSourceRecord {
            id: row.get(0)?, case_id: row.get(1)?, name: row.get(2)?, path: row.get(3)?,
            canonical_path: row.get(4)?, kind: row.get(5)?, status: row.get(6)?,
            file_count: count(row, 7)?, artifact_count: count(row, 8)?,
            technique_ids: serde_json::from_str(&row.get::<_, String>(9)?).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(err))
            })?,
            error: row.get(10)?, created_at: row.get(11)?, updated_at: row.get(12)?,
        }),
    )?;
    let spec = image_representation::resolve(data, &record)?;
    println!(
        "Resolved {} ({} bytes in primary image)",
        spec.format,
        spec.primary.metadata()?.len()
    );
    Ok(())
}
