use memflow::mem::MemoryMap;
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{self, ErrorKind, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const PAGE: u64 = 4096;
const MAX_SAMPLES: u64 = 1024;

fn open_dump(path: &Path) -> io::Result<File> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !["raw", "mem", "bin", "dmp", "mdmp", "dump"]
        .iter()
        .any(|e| ext.eq_ignore_ascii_case(e))
        || !path.symlink_metadata()?.is_file()
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: don't follow a substituted link.
        options.custom_flags(0x00200000);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

pub fn inspect(path: &Path, expected: Option<u64>, cancelled: &AtomicBool) -> io::Result<Value> {
    let file = open_dump(path)?;
    let before = file.metadata()?;
    let size = before.len();
    if size == 0 || expected.is_some_and(|n| n != size) {
        return Err(ErrorKind::InvalidData.into());
    }
    let map = sample(&file, size, cancelled)?;
    let after = file.metadata()?;
    if size != after.len() || before.modified()? != after.modified()? {
        return Err(ErrorKind::InvalidData.into());
    }
    let zero = map.bytes().filter(|&v| v == b'0').count();
    Ok(json!({
        "backend": "memflow", "layout": "flat-file", "size_bytes": size,
        "page_size": PAGE, "total_pages": size.div_ceil(PAGE), "sampled_pages": map.len(),
        "zero_pages": zero, "nonzero_pages": map.len() - zero, "sample_map": map
    }))
}

fn sample(mut file: &File, size: u64, cancelled: &AtomicBool) -> io::Result<String> {
    let mut physical = MemoryMap::new();
    physical.push_remap(0.into(), size, 0.into());
    let pages = size.div_ceil(PAGE);
    let count = pages.min(MAX_SAMPLES);
    let mut map = String::with_capacity(count as usize);
    let mut buf = [0u8; PAGE as usize];
    for i in 0..count {
        if cancelled.load(Ordering::Relaxed) {
            return Err(ErrorKind::Interrupted.into());
        }
        // Both endpoints included. The page count is at most 2^52, i < 2^10.
        let offset = (i * (pages - 1) / (count - 1).max(1)) * PAGE;
        let length = (size - offset).min(PAGE);
        let mut unmapped = |_| false;
        let mut spans = physical.map(offset.into(), length, Some(&mut unmapped));
        let span = spans.next().ok_or(ErrorKind::InvalidData)?;
        if span.2 != length || spans.next().is_some() {
            return Err(ErrorKind::InvalidData.into());
        }
        let (address, _) = span.0;
        let page = &mut buf[..length as usize];
        file.seek(SeekFrom::Start(address.to_umem()))?;
        file.read_exact(page)?;
        map.push(if page.iter().all(|&byte| byte == 0) {
            '0'
        } else {
            '1'
        });
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_reads_and_cancellation_never_return_a_map() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(PAGE + 1).unwrap();
        let run = AtomicBool::new(false);
        assert_eq!(
            sample(&file, PAGE * 2, &run).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        assert_eq!(
            sample(&file, PAGE, &AtomicBool::new(true))
                .unwrap_err()
                .kind(),
            ErrorKind::Interrupted
        );
    }
}
