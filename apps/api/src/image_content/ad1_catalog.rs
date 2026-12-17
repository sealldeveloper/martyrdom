//! AD1 uses the common file/parent catalog and companion queries, but has no
//! block device or inode. Only this adapter interprets the opaque entry offset.
use super::*;

fn sql_int(value: impl TryInto<i64>) -> AppResult<i64> {
    value
        .try_into()
        .map_err(|_| AppError::Conflict("AD1 value exceeds SQLite integer range".into()))
}

fn identity(path: &Path) -> AppResult<String> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() {
        return Err(AppError::Conflict(
            "AD1 source is not a regular file".into(),
        ));
    }
    let modified = info
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AppError::Conflict("invalid AD1 modification time".into()))?
        .as_nanos();
    #[cfg(unix)]
    let key = {
        use std::os::unix::fs::MetadataExt;
        format!(
            "{}:{}:{}:{}",
            info.dev(),
            info.ino(),
            info.ctime(),
            info.ctime_nsec()
        )
    };
    #[cfg(not(unix))]
    let key = path.to_string_lossy();
    Ok(format!("{key}:{}:{modified}", info.len()))
}

// Unix st_dev may change across mounts (notably Btrfs subvolumes).
// Only tolerate that field changing between indexing and opening. The
// in-flight read still checks the full stamp, including the current device.
fn matches_source(saved: &str, current: &str) -> bool {
    if saved == current {
        return true;
    }
    #[cfg(unix)]
    if let (Some((device, old)), Some((_, new))) = (saved.split_once(':'), current.split_once(':'))
    {
        return device.parse::<u64>().is_ok() && old == new;
    }
    false
}

pub(crate) fn create(catalog: &Path, source: &DataSourceRecord, image: &Path) -> AppResult<()> {
    let stamp = identity(image)?;
    let entries = crate::ad1::index(image).map_err(AppError::Unavailable)?;
    if entries.is_empty() || stamp != identity(image)? {
        return Err(AppError::Conflict("empty or changed AD1 image".into()));
    }
    let mut directories = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        if entry.path.contains(['\\', '\0'])
            || entry.path.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err(AppError::Conflict("unsafe AD1 entry path".into()));
        }
        if entry.directory
            && directories
                .insert(entry.path.as_str(), sql_int(index + 1)?)
                .is_some()
        {
            return Err(AppError::Conflict("ambiguous AD1 directory".into()));
        }
    }
    File::create_new(catalog)?;
    let mut db = Connection::open_with_flags(
        catalog,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE ad1_source(case_id TEXT, source_id TEXT, stamp TEXT);
        CREATE TABLE tsk_objects(obj_id INTEGER PRIMARY KEY, par_obj_id INTEGER);
        CREATE TABLE tsk_files(obj_id INTEGER PRIMARY KEY, name TEXT, parent_path TEXT, size INTEGER,
            meta_type INTEGER, dir_type INTEGER, entry_offset INTEGER UNIQUE,
            type INTEGER DEFAULT 0, fs_obj_id INTEGER DEFAULT 1, dir_flags INTEGER DEFAULT 1,
            meta_flags INTEGER DEFAULT 1, extension, mime_type, crtime, mtime, atime, mode, uid, gid,
            meta_addr, attr_type, attr_id);")?;
    tx.execute(
        "INSERT INTO ad1_source VALUES(?,?,?)",
        params![source.case_id, source.id, stamp],
    )?;
    {
        let mut object = tx.prepare("INSERT INTO tsk_objects VALUES(?,?)")?;
        let mut file = tx.prepare("INSERT INTO tsk_files(obj_id,name,parent_path,size,meta_type,dir_type,entry_offset) VALUES(?,?,?,?,?,?,?)")?;
        for (index, entry) in entries.iter().enumerate() {
            let (parent, name) = entry.path.rsplit_once('/').unwrap_or(("", &entry.path));
            let parent_id = if parent.is_empty() {
                None
            } else {
                Some(
                    *directories
                        .get(parent)
                        .ok_or_else(|| AppError::Conflict("missing AD1 parent".into()))?,
                )
            };
            let id = sql_int(index + 1)?;
            object.execute(params![id, parent_id])?;
            let (meta, dir) = if entry.directory { (2, 3) } else { (1, 5) };
            file.execute(params![
                id,
                name,
                parent,
                sql_int(entry.size)?,
                meta,
                dir,
                sql_int(entry.offset)?
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(super) struct Member {
    image: PathBuf,
    stamp: String,
    entry_offset: u64,
    size: u64,
}

impl Member {
    pub(super) fn load(
        data_dir: &Path,
        catalog: &Path,
        source: &DataSourceRecord,
        locator: &ImageLocator,
        size: u64,
    ) -> AppResult<Self> {
        let ImageLocator::Catalog(id) = locator else {
            return Err(AppError::BadRequest("AD1 requires a catalog entry".into()));
        };
        if source.kind != "disk-image" || source.status == "detached" {
            return Err(AppError::NotFound("attached disk image".into()));
        }
        let image = resolve_image(data_dir, source)?.primary;
        let stamp = identity(&image)?;
        let db = Connection::open_with_flags(
            catalog,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let (entry_offset, name, saved) = db
            .query_row(
                "SELECT entry_offset, name, stamp FROM tsk_files CROSS JOIN ad1_source
            WHERE obj_id=? AND size=? AND type=0 AND meta_type=1 AND dir_type=5
            AND meta_flags=1 AND dir_flags=1 AND case_id=? AND source_id=?",
                params![id, sql_int(size)?, source.case_id, source.id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| AppError::Conflict("AD1 source or catalog entry mismatch".into()))?;
        let entry_offset = u64::try_from(entry_offset)
            .map_err(|_| AppError::Conflict("Negative AD1 entry offset".into()))?;
        if !matches_source(&saved, &stamp) {
            return Err(AppError::Conflict(
                "AD1 source changed since indexing".into(),
            ));
        }
        let entry = crate::ad1::entry_at(&image, entry_offset).map_err(AppError::Unavailable)?;
        if entry.directory || entry.size != size || entry.path != name {
            return Err(AppError::Conflict("AD1 member differs from catalog".into()));
        }
        Ok(Self {
            image,
            stamp,
            entry_offset,
            size,
        })
    }

    pub(super) fn read(&self, offset: u64, length: u64) -> AppResult<Vec<u8>> {
        let length = length.min(self.size.saturating_sub(offset));
        let bytes = crate::ad1::read_range(&self.image, self.entry_offset, offset, length)
            .map_err(AppError::Unavailable)?;
        if bytes.len() as u64 != length || identity(&self.image)? != self.stamp {
            return Err(AppError::Conflict(
                "short read or changed AD1 source".into(),
            ));
        }
        Ok(bytes)
    }

    pub(super) fn stage(&self, target: &Path, length: u64) -> AppResult<()> {
        if length > self.size {
            return Err(AppError::Conflict(
                "short read or changed AD1 source".into(),
            ));
        }
        if identity(&self.image)? != self.stamp {
            return Err(AppError::Conflict(
                "short read or changed AD1 source".into(),
            ));
        }
        let mut output = open_staging_target(target)?;
        let result = (|| -> AppResult<()> {
            if length > 0 {
                let mut image =
                    crate::ad1::OpenImage::open(&self.image).map_err(AppError::Unavailable)?;
                let written = image.stream_chunks(
                    self.entry_offset,
                    0,
                    length,
                    |chunk| {
                        output.write_all(chunk)?;
                        Ok(())
                    },
                    AppError::Unavailable,
                )?;
                if written != length {
                    return Err(AppError::Conflict(
                        "short read or changed AD1 source".into(),
                    ));
                }
            }
            if identity(&self.image)? != self.stamp {
                return Err(AppError::Conflict(
                    "short read or changed AD1 source".into(),
                ));
            }
            output.flush()?;
            if output.metadata()?.len() != length || !prefix_target_matches_handle(&output, target)?
            {
                return Err(AppError::Conflict("AD1 staging identity mismatch".into()));
            }
            Ok(())
        })();
        if result.is_err() && prefix_target_matches_handle(&output, target).unwrap_or(false) {
            let _ = fs::remove_file(target);
        }
        result
    }
}
