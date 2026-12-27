//! Logical multi-format archive images (`.7z`, `.tar`, `.tar.gz`/`.tgz`,
//! `.tar.bz2`/`.tbz2`, `.tar.xz`/`.txz`, `.tar.zst`/`.tzst`, `.rar`, `.gz`,
//! `.bz2`, `.xz`, `.zst`) share the standard `tsk.sqlite` schema with AD1/ZIP
//! images and serve O(1) positioned reads from integer-indexed member blobs.

use std::io::{Read, Seek, SeekFrom};

use super::*;

const ARCHIVE_STREAM_BUF: usize = 64 * 1024;

fn sql_int(value: impl TryInto<i64>) -> AppResult<i64> {
    value
        .try_into()
        .map_err(|_| AppError::Conflict("archive value exceeds SQLite integer range".into()))
}

fn identity(path: &Path) -> AppResult<String> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() {
        return Err(AppError::Conflict(
            "archive source is not a regular file".into(),
        ));
    }
    let modified = info
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AppError::Conflict("invalid archive modification time".into()))?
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

fn blob_dir_for(catalog: &Path) -> AppResult<PathBuf> {
    let parent = catalog
        .parent()
        .ok_or_else(|| AppError::Conflict("archive catalog has no parent directory".into()))?;
    Ok(parent.join("archive-members"))
}

pub(crate) fn create(catalog: &Path, source: &DataSourceRecord, image: &Path) -> AppResult<()> {
    let stamp = identity(image)?;
    let blob_dir = blob_dir_for(catalog)?;
    if blob_dir.exists() {
        let _ = fs::remove_dir_all(&blob_dir);
    }
    let entries = crate::archive_image::extract_logical_to_cache(image, &blob_dir)
        .map_err(AppError::Unavailable)?;
    if entries.is_empty() || stamp != identity(image)? {
        let _ = fs::remove_dir_all(&blob_dir);
        return Err(AppError::Conflict("empty or changed archive image".into()));
    }
    let mut directories = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        if entry.path.contains(['\\', '\0'])
            || entry.path.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            let _ = fs::remove_dir_all(&blob_dir);
            return Err(AppError::Conflict("unsafe archive entry path".into()));
        }
        if entry.directory
            && directories
                .insert(entry.path.as_str(), sql_int(index + 1)?)
                .is_some()
        {
            let _ = fs::remove_dir_all(&blob_dir);
            return Err(AppError::Conflict("ambiguous archive directory".into()));
        }
    }
    File::create_new(catalog)?;
    let mut db = Connection::open_with_flags(
        catalog,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE archive_source(case_id TEXT, source_id TEXT, stamp TEXT);
        CREATE TABLE tsk_objects(obj_id INTEGER PRIMARY KEY, par_obj_id INTEGER);
        CREATE TABLE tsk_files(obj_id INTEGER PRIMARY KEY, name TEXT, parent_path TEXT, size INTEGER,
            meta_type INTEGER, dir_type INTEGER, entry_index INTEGER UNIQUE,
            type INTEGER DEFAULT 0, fs_obj_id INTEGER DEFAULT 1, dir_flags INTEGER DEFAULT 1,
            meta_flags INTEGER DEFAULT 1, extension TEXT, mime_type, crtime, mtime INTEGER, atime,
            mode, uid, gid, meta_addr, attr_type, attr_id);",
    )?;
    tx.execute(
        "INSERT INTO archive_source VALUES(?,?,?)",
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
                        .ok_or_else(|| AppError::Conflict("missing archive parent".into()))?,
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
    blob_path: PathBuf,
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
            return Err(AppError::BadRequest(
                "archive requires a catalog entry".into(),
            ));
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
        let (entry_index, saved) = db
            .query_row(
                "SELECT entry_index, stamp FROM tsk_files CROSS JOIN archive_source
                WHERE obj_id=? AND size=? AND type=0 AND meta_type=1 AND dir_type=5
                AND meta_flags=1 AND dir_flags=1 AND entry_index IS NOT NULL AND case_id=? AND source_id=?",
                params![id, sql_int(size)?, source.case_id, source.id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
            .ok_or_else(|| AppError::Conflict("archive source or catalog entry mismatch".into()))?;
        let entry_index = usize::try_from(entry_index)
            .map_err(|_| AppError::Conflict("negative archive entry index".into()))?;
        if !matches_source(&saved, &stamp) {
            return Err(AppError::Conflict(
                "archive source changed since indexing".into(),
            ));
        }
        let blob_path = blob_dir_for(catalog)?.join(format!("{entry_index}.bin"));
        let info = fs::symlink_metadata(&blob_path)?;
        if info.file_type().is_symlink() || !info.is_file() || info.len() != size {
            return Err(AppError::Conflict(
                "cached archive member missing or size mismatch".into(),
            ));
        }
        Ok(Self {
            image,
            stamp,
            blob_path,
            size,
        })
    }

    pub(super) fn read(&self, offset: u64, length: u64) -> AppResult<Vec<u8>> {
        let length = length.min(self.size.saturating_sub(offset));
        let len_usize = usize::try_from(length)
            .map_err(|_| AppError::RangeNotSatisfiable("requested range too large".into()))?;
        if len_usize == 0 {
            return Ok(Vec::new());
        }
        let mut file = File::open(&self.blob_path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len_usize];
        file.read_exact(&mut buf)?;
        if identity(&self.image)? != self.stamp {
            return Err(AppError::Conflict(
                "archive source changed during read".into(),
            ));
        }
        Ok(buf)
    }

    pub(super) fn stage(&self, target: &Path, length: u64) -> AppResult<()> {
        if length > self.size {
            return Err(AppError::Conflict(
                "short read or changed archive source".into(),
            ));
        }
        if identity(&self.image)? != self.stamp {
            return Err(AppError::Conflict(
                "short read or changed archive source".into(),
            ));
        }
        let mut output = open_staging_target(target)?;
        let result = (|| -> AppResult<()> {
            if length > 0 {
                let written = self.stream_to_writer(length, &mut output)?;
                if written != length {
                    return Err(AppError::Conflict(
                        "short read or changed archive source".into(),
                    ));
                }
            }
            if identity(&self.image)? != self.stamp {
                return Err(AppError::Conflict(
                    "short read or changed archive source".into(),
                ));
            }
            output.flush()?;
            if output.metadata()?.len() != length
                || !prefix_target_matches_handle(&output, target)?
            {
                return Err(AppError::Conflict(
                    "archive staging identity mismatch".into(),
                ));
            }
            Ok(())
        })();
        if result.is_err() && prefix_target_matches_handle(&output, target).unwrap_or(false) {
            let _ = fs::remove_file(target);
        }
        result
    }

    pub(super) fn stream_to_writer<W: Write>(&self, length: u64, writer: &mut W) -> AppResult<u64> {
        let mut file = File::open(&self.blob_path)?;
        let mut remaining = length.min(self.size);
        let mut written = 0u64;
        let mut buf = [0u8; ARCHIVE_STREAM_BUF];
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = file.read(&mut buf[..want])?;
            if n == 0 {
                return Err(AppError::Conflict("truncated cached archive member".into()));
            }
            writer.write_all(&buf[..n])?;
            remaining -= n as u64;
            written += n as u64;
        }
        if identity(&self.image)? != self.stamp {
            return Err(AppError::Conflict(
                "archive source changed during staging".into(),
            ));
        }
        Ok(written)
    }
}
