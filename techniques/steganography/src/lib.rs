mod audio;
mod containers;
mod markers;
mod pixels;

use std::{
    fs::{self, File},
    io::Read,
    path::Path,
};

pub const MAX_FILE: u64 = 64 * 1024 * 1024;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Scanner descriptions must contain only diagnostic labels and measurements, not file contents.
#[derive(Debug)]
pub struct Finding {
    pub method: String,
    pub confidence: &'static str,
    pub reason: String,
    pub offset: Option<u64>,
}

pub fn read_file(path: &Path) -> Result<Vec<u8>, &'static str> {
    let unreadable = "Cannot read staged file";
    let oversized = "File exceeds 64 MiB";
    let metadata = fs::symlink_metadata(path).map_err(|_| unreadable)?;
    if !metadata.is_file() {
        return Err("Expected a regular staged file");
    }
    if metadata.len() > MAX_FILE {
        return Err(oversized);
    }
    let file = File::open(path).map_err(|_| unreadable)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize + 1);
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(oversized);
    }
    Ok(bytes)
}

pub fn scan_bytes(bytes: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    pixels::scan(bytes, &mut findings);
    containers::scan(bytes, &mut findings);
    audio::scan(bytes, &mut findings);
    markers::scan(bytes, &mut findings);
    findings
}
