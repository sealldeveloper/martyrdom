//! Logical ZIP images share the common file/parent SQLite catalog and companion
//! queries with AD1 and TSK images, reading member bytes on demand without
//! extracting the entire archive to disk.
use super::*;

fn sql_int(value: impl TryInto<i64>) -> AppResult<i64> {
    value
        .try_into()
        .map_err(|_| AppError::Conflict("ZIP value exceeds SQLite integer range".into()))
}

fn identity(path: &Path) -> AppResult<String> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() {
        return Err(AppError::Conflict(
            "ZIP source is not a regular file".into(),
        ));
    }
    let modified = info
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AppError::Conflict("invalid ZIP modification time".into()))?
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
    let entries = crate::zip_image::index(image).map_err(AppError::Unavailable)?;
    if entries.is_empty() || stamp != identity(image)? {
        return Err(AppError::Conflict("empty or changed ZIP image".into()));
    }
    let mut directories = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        if entry.path.contains(['\\', '\0'])
            || entry.path.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err(AppError::Conflict("unsafe ZIP entry path".into()));
        }
        if entry.directory
            && directories
                .insert(entry.path.as_str(), sql_int(index + 1)?)
                .is_some()
        {
            return Err(AppError::Conflict("ambiguous ZIP directory".into()));
        }
    }
    File::create_new(catalog)?;
    let mut db = Connection::open_with_flags(
        catalog,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE zip_source(case_id TEXT, source_id TEXT, stamp TEXT);
        CREATE TABLE tsk_objects(obj_id INTEGER PRIMARY KEY, par_obj_id INTEGER);
        CREATE TABLE tsk_files(obj_id INTEGER PRIMARY KEY, name TEXT, parent_path TEXT, size INTEGER,
            meta_type INTEGER, dir_type INTEGER, entry_index INTEGER UNIQUE,
            type INTEGER DEFAULT 0, fs_obj_id INTEGER DEFAULT 1, dir_flags INTEGER DEFAULT 1,
            meta_flags INTEGER DEFAULT 1, extension TEXT, mime_type, crtime, mtime INTEGER, atime,
            mode, uid, gid, meta_addr, attr_type, attr_id);",
    )?;
    tx.execute(
        "INSERT INTO zip_source VALUES(?,?,?)",
        params![source.case_id, source.id, stamp],
    )?;
    {
        let mut object = tx.prepare("INSERT INTO tsk_objects VALUES(?,?)")?;
        let mut file = tx.prepare(
            "INSERT INTO tsk_files(obj_id,name,parent_path,size,meta_type,dir_type,entry_index,extension,mtime) \
             VALUES(?,?,?,?,?,?,?,?,?)",
        )?;
        for (index, entry) in entries.iter().enumerate() {
            let (parent, name) = entry.path.rsplit_once('/').unwrap_or(("", &entry.path));
            let parent_id = if parent.is_empty() {
                None
            } else {
                Some(
                    *directories
                        .get(parent)
                        .ok_or_else(|| AppError::Conflict("missing ZIP parent".into()))?,
                )
            };
            let id = sql_int(index + 1)?;
            object.execute(params![id, parent_id])?;
            let (meta, dir) = if entry.directory { (2, 3) } else { (1, 5) };
            let entry_index = entry.index.map(sql_int).transpose()?;
            let extension = if entry.directory {
                None
            } else {
                Path::new(name)
                    .extension()
                    .map(|ext| ext.to_string_lossy().to_ascii_lowercase())
            };
            file.execute(params![
                id,
                name,
                parent,
                sql_int(entry.size)?,
                meta,
                dir,
                entry_index,
                extension,
                entry.modified,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(super) struct Member {
    image: PathBuf,
    stamp: String,
    entry_index: usize,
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
            return Err(AppError::BadRequest("ZIP requires a catalog entry".into()));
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
        let (entry_index, name, parent_path, saved) = db
            .query_row(
                "SELECT entry_index, name, COALESCE(parent_path, ''), stamp FROM tsk_files CROSS JOIN zip_source
                WHERE obj_id=? AND size=? AND type=0 AND meta_type=1 AND dir_type=5
                AND meta_flags=1 AND dir_flags=1 AND entry_index IS NOT NULL AND case_id=? AND source_id=?",
                params![id, sql_int(size)?, source.case_id, source.id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| AppError::Conflict("ZIP source or catalog entry mismatch".into()))?;
        let entry_index = usize::try_from(entry_index)
            .map_err(|_| AppError::Conflict("Negative ZIP entry index".into()))?;
        if !matches_source(&saved, &stamp) {
            return Err(AppError::Conflict(
                "ZIP source changed since indexing".into(),
            ));
        }
        let expected_path = if parent_path.is_empty() {
            name
        } else {
            format!("{parent_path}/{name}")
        };
        let entry =
            crate::zip_image::entry_at(&image, entry_index).map_err(AppError::Unavailable)?;
        if entry.directory || entry.size != size || entry.path != expected_path {
            return Err(AppError::Conflict("ZIP member differs from catalog".into()));
        }
        Ok(Self {
            image,
            stamp,
            entry_index,
            size,
        })
    }

    pub(super) fn read(&self, offset: u64, length: u64) -> AppResult<Vec<u8>> {
        let length = length.min(self.size.saturating_sub(offset));
        let bytes = crate::zip_image::read_range(
            &self.image,
            self.entry_index,
            self.size,
            offset,
            length,
        )
        .map_err(AppError::Unavailable)?;
        if bytes.len() as u64 != length || identity(&self.image)? != self.stamp {
            return Err(AppError::Conflict(
                "short read or changed ZIP source".into(),
            ));
        }
        Ok(bytes)
    }

    pub(super) fn stage(&self, target: &Path, length: u64) -> AppResult<()> {
        if length > self.size {
            return Err(AppError::Conflict(
                "short read or changed ZIP source".into(),
            ));
        }
        if identity(&self.image)? != self.stamp {
            return Err(AppError::Conflict(
                "short read or changed ZIP source".into(),
            ));
        }
        let mut output = open_staging_target(target)?;
        let result = (|| -> AppResult<()> {
            if length > 0 {
                let written = crate::zip_image::stream_to_writer(
                    &self.image,
                    self.entry_index,
                    self.size,
                    length,
                    &mut output,
                )
                .map_err(AppError::Unavailable)?;
                if written != length {
                    return Err(AppError::Conflict(
                        "short read or changed ZIP source".into(),
                    ));
                }
            }
            if identity(&self.image)? != self.stamp {
                return Err(AppError::Conflict(
                    "short read or changed ZIP source".into(),
                ));
            }
            output.flush()?;
            if output.metadata()?.len() != length
                || !prefix_target_matches_handle(&output, target)?
            {
                return Err(AppError::Conflict("ZIP staging identity mismatch".into()));
            }
            Ok(())
        })();
        if result.is_err() && prefix_target_matches_handle(&output, target).unwrap_or(false) {
            let _ = fs::remove_file(target);
        }
        result
    }
}
