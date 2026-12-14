use std::{
    fs::File,
    io::BufReader,
    path::{Path, PathBuf},
};

use quick_xml::{Reader, events::Event};

use crate::{ByteRun, PluginError};

const MAX_XML_DEPTH: usize = 64;
const MAX_FILENAME_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportEntry {
    pub filename: String,
    pub declared_size: Option<u64>,
    pub byte_runs: Vec<ReportRun>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRun {
    pub file_offset: u64,
    pub image_offset: u64,
    pub length: u64,
}

impl ReportEntry {
    pub fn source_runs(
        &self,
        source_range_offset: u64,
        source_range_length: u64,
    ) -> Result<Vec<ByteRun>, PluginError> {
        let mut runs = Vec::with_capacity(self.byte_runs.len());
        for run in &self.byte_runs {
            let end = run
                .image_offset
                .checked_add(run.length)
                .ok_or_else(|| PluginError::Report("byte run overflows u64".into()))?;
            if end > source_range_length {
                return Err(PluginError::Report(format!(
                    "byte run {}..{} lies outside staged range of {} bytes",
                    run.image_offset, end, source_range_length
                )));
            }
            runs.push(ByteRun {
                file_offset: run.file_offset,
                source_offset: source_range_offset
                    .checked_add(run.image_offset)
                    .ok_or_else(|| PluginError::Report("source byte run overflows u64".into()))?,
                length: run.length,
            });
        }
        Ok(runs)
    }
}

pub fn discover_reports(root: &Path, max_files: u64) -> Result<Vec<PathBuf>, PluginError> {
    let mut reports = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let mut visited = 0_u64;
    while let Some(directory) = pending.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&directory)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            visited = visited.saturating_add(1);
            if visited > max_files.saturating_add(1024) {
                return Err(PluginError::FileCountLimit(max_files));
            }
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if file_type.is_file()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("report.xml")
            {
                reports.push(entry.path());
            }
        }
    }
    reports.sort();
    Ok(reports)
}

pub fn parse_report(
    path: &Path,
    max_bytes: u64,
    max_entries: u64,
) -> Result<Vec<ReportEntry>, PluginError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(PluginError::Report("report is not a regular file".into()));
    }
    if metadata.len() > max_bytes {
        return Err(PluginError::Report(format!(
            "report size {} exceeds {} byte limit",
            metadata.len(),
            max_bytes
        )));
    }

    let file = File::open(path)?;
    let mut reader = Reader::from_reader(BufReader::new(file));
    reader.config_mut().trim_text(true);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    let mut depth = 0_usize;
    let mut current: Option<ReportEntry> = None;
    let mut capture: Option<Capture> = None;
    let mut entries = Vec::new();

    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(element)) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    return Err(PluginError::Report("XML nesting depth exceeded".into()));
                }
                match element.local_name().as_ref() {
                    b"fileobject" => {
                        if current.is_some() {
                            return Err(PluginError::Report("nested fileobject".into()));
                        }
                        current = Some(ReportEntry {
                            filename: String::new(),
                            declared_size: None,
                            byte_runs: Vec::new(),
                        });
                    }
                    b"filename" if current.is_some() => {
                        capture = Some(Capture::Filename(String::new()))
                    }
                    b"filesize" if current.is_some() => {
                        capture = Some(Capture::FileSize(String::new()))
                    }
                    b"byte_run" if current.is_some() => {
                        let run = parse_byte_run(&element)?;
                        current.as_mut().expect("checked").byte_runs.push(run);
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(element)) => {
                if element.local_name().as_ref() == b"byte_run" && current.is_some() {
                    let run = parse_byte_run(&element)?;
                    current.as_mut().expect("checked").byte_runs.push(run);
                }
            }
            Ok(Event::Text(text)) => {
                if let Some(capture) = &mut capture {
                    let decoded = text
                        .decode()
                        .map_err(|error| PluginError::Report(error.to_string()))?;
                    capture.push(&decoded)?;
                }
            }
            Ok(Event::CData(text)) => {
                if let Some(capture) = &mut capture {
                    let decoded = text
                        .decode()
                        .map_err(|error| PluginError::Report(error.to_string()))?;
                    capture.push(&decoded)?;
                }
            }
            Ok(Event::End(element)) => {
                match element.local_name().as_ref() {
                    b"filename" => {
                        if let Some(Capture::Filename(value)) = capture.take()
                            && let Some(entry) = &mut current
                        {
                            entry.filename = normalize_report_name(&value)?;
                        }
                    }
                    b"filesize" => {
                        if let Some(Capture::FileSize(value)) = capture.take()
                            && let Some(entry) = &mut current
                        {
                            entry.declared_size = value.trim().parse().ok();
                        }
                    }
                    b"fileobject" => {
                        let entry = current.take().ok_or_else(|| {
                            PluginError::Report("fileobject end without start".into())
                        })?;
                        if !entry.filename.is_empty() {
                            entries.push(entry);
                            if entries.len() as u64 > max_entries {
                                return Err(PluginError::FileCountLimit(max_entries));
                            }
                        }
                    }
                    _ => {}
                }
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => return Err(PluginError::Report(error.to_string())),
        }
        buffer.clear();
    }
    if current.is_some() {
        return Err(PluginError::Report("unterminated fileobject".into()));
    }
    Ok(entries)
}

fn parse_byte_run(element: &quick_xml::events::BytesStart<'_>) -> Result<ReportRun, PluginError> {
    let mut file_offset = None;
    let mut image_offset = None;
    let mut length = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|error| PluginError::Report(error.to_string()))?;
        let value = std::str::from_utf8(attribute.value.as_ref())
            .map_err(|error| PluginError::Report(error.to_string()))?;
        let parsed = value
            .parse::<u64>()
            .map_err(|_| PluginError::Report(format!("invalid byte_run number {value:?}")))?;
        match attribute.key.local_name().as_ref() {
            b"file_offset" | b"offset" => file_offset = Some(parsed),
            b"img_offset" => image_offset = Some(parsed),
            b"len" => length = Some(parsed),
            _ => {}
        }
    }
    Ok(ReportRun {
        file_offset: file_offset
            .ok_or_else(|| PluginError::Report("byte_run lacks offset/file_offset".into()))?,
        image_offset: image_offset
            .ok_or_else(|| PluginError::Report("byte_run lacks img_offset".into()))?,
        length: length.ok_or_else(|| PluginError::Report("byte_run lacks len".into()))?,
    })
}

fn normalize_report_name(value: &str) -> Result<String, PluginError> {
    if value.len() > MAX_FILENAME_BYTES || value.contains('\0') {
        return Err(PluginError::Report("invalid report filename".into()));
    }
    let normalized = value.replace('\\', "/");
    let normalized = normalized.trim_start_matches("./").trim_start_matches('/');
    if normalized.split('/').any(|part| part == "..") {
        return Err(PluginError::Report(
            "report filename contains parent traversal".into(),
        ));
    }
    Ok(normalized.to_string())
}

#[derive(Debug)]
enum Capture {
    Filename(String),
    FileSize(String),
}

impl Capture {
    fn push(&mut self, value: &str) -> Result<(), PluginError> {
        let target = match self {
            Self::Filename(target) | Self::FileSize(target) => target,
        };
        if target.len().saturating_add(value.len()) > MAX_FILENAME_BYTES {
            return Err(PluginError::Report("XML text value is too long".into()));
        }
        target.push_str(value);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn parses_dfxml_and_maps_file_offsets_to_evidence() {
        let temp = tempdir().unwrap();
        let report = temp.path().join("report.xml");
        fs::write(
            &report,
            br#"<?xml version="1.0"?><dfxml><fileobject><filename>recup_dir.1/f000.jpg</filename><filesize>12</filesize><byte_runs><byte_run offset="0" img_offset="16" len="8"/><byte_run offset="8" img_offset="64" len="4"/></byte_runs></fileobject></dfxml>"#,
        )
        .unwrap();
        let entries = parse_report(&report, 4096, 10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].filename, "recup_dir.1/f000.jpg");
        assert_eq!(
            entries[0].source_runs(1000, 100).unwrap(),
            vec![
                ByteRun {
                    file_offset: 0,
                    source_offset: 1016,
                    length: 8
                },
                ByteRun {
                    file_offset: 8,
                    source_offset: 1064,
                    length: 4
                }
            ]
        );
    }

    #[test]
    fn rejects_out_of_range_byte_run() {
        let entry = ReportEntry {
            filename: "f.jpg".into(),
            declared_size: Some(20),
            byte_runs: vec![ReportRun {
                file_offset: 0,
                image_offset: 90,
                length: 20,
            }],
        };
        assert!(entry.source_runs(0, 100).is_err());
    }
}
