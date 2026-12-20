use std::{
    fs::{self, File},
    io::{BufReader, Cursor, Read, Seek, SeekFrom, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use flate2::read::GzDecoder;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    adapters::{ContainerFormat, adapter_plan},
    model::{
        Artifact, DerivedFile, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats,
        PluginError, Provenance, Warning,
    },
    safety::{OutputRoot, normalized_member_path},
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub derived_files: Vec<DerivedFile>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(file);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.into()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancel(&cancelled)?;
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input must be a regular non-symlink file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let source = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .or_else(|| input.metadata.get("sourcePath").and_then(Value::as_str))
        .or_else(|| input.metadata.get("basename").and_then(Value::as_str))
        .unwrap_or("<unknown evidence path>")
        .replace('\\', "/");
    let output = config
        .output_directory
        .as_deref()
        .map(|directory| OutputRoot::prepare(directory, &input.input_id))
        .transpose()?;
    let mut extractor = Extractor {
        source: source.clone(),
        config,
        cancelled,
        sink,
        output,
        stats: ParseStats::default(),
        next_entry: 0,
        total_extracted: 0,
    };
    extractor
        .sink
        .progress(0, None, "Inspecting embedded-file container")?;
    let mut file = BufReader::with_capacity(64 * 1024, File::open(&input.staged_path)?);
    let format = detect_format(&mut file, &source)?;
    extractor.process_seekable(file, format, &source, 0, metadata.len())?;
    extractor.sink.progress(
        extractor.stats.members_scanned,
        None,
        "Embedded-file extraction complete",
    )?;
    extractor.stats.bytes_extracted = extractor.total_extracted;
    Ok(extractor.stats)
}

struct Extractor<'a> {
    source: String,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &'a mut dyn ArtifactSink,
    output: Option<OutputRoot>,
    stats: ParseStats,
    next_entry: u64,
    total_extracted: u64,
}

struct ConsumedMember {
    size: u64,
    sha256: String,
    nested_bytes: Option<Vec<u8>>,
    header: [u8; 512],
    header_len: usize,
    derived: Option<DerivedFile>,
}

impl Extractor<'_> {
    fn process_seekable<R: Read + Seek>(
        &mut self,
        mut reader: R,
        format: ContainerFormat,
        container: &str,
        depth: u32,
        compressed_size: u64,
    ) -> Result<(), PluginError> {
        check_cancel(&self.cancelled)?;
        if depth > self.config.max_nesting_depth {
            return Err(PluginError::DepthLimit(self.config.max_nesting_depth));
        }
        *self
            .stats
            .formats
            .entry(format.as_str().into())
            .or_default() += 1;
        if !adapter_plan(format).available {
            self.emit_warning(
                "ADAPTER_UNAVAILABLE",
                format!(
                    "{} input was recognized, but this build requires a sandboxed {} adapter",
                    format.as_str(),
                    format.as_str()
                ),
            )?;
            return Ok(());
        }
        reader.seek(SeekFrom::Start(0))?;
        match format {
            ContainerFormat::Zip | ContainerFormat::Ooxml => {
                self.process_zip(reader, format, container, depth)
            }
            ContainerFormat::Tar => self.process_tar(reader, container, depth),
            ContainerFormat::Gzip => self.process_gzip(reader, container, depth, compressed_size),
            ContainerFormat::SevenZip | ContainerFormat::Rar => Ok(()),
        }
    }

    fn process_zip<R: Read + Seek>(
        &mut self,
        reader: R,
        format: ContainerFormat,
        container: &str,
        depth: u32,
    ) -> Result<(), PluginError> {
        let mut archive = zip::ZipArchive::new(reader)?;
        for index in 0..archive.len() {
            check_cancel(&self.cancelled)?;
            self.scan_member()?;
            let raw = archive.by_index_raw(index)?;
            let raw_name = String::from_utf8_lossy(raw.name_raw()).into_owned();
            let encrypted = raw.encrypted();
            let is_directory = raw.is_dir();
            let is_symlink = raw.is_symlink();
            let declared_size = raw.size();
            let compressed_size = raw.compressed_size();
            drop(raw);

            let member_path = match normalized_member_path(&raw_name) {
                Ok(path) => path,
                Err(_) => {
                    self.emit_warning(
                        "UNSAFE_MEMBER_PATH",
                        format!("skipped unsafe ZIP member path {raw_name:?}"),
                    )?;
                    continue;
                }
            };
            if is_directory {
                continue;
            }
            if is_symlink {
                self.emit_warning(
                    "UNSAFE_MEMBER_TYPE",
                    format!("skipped symbolic-link ZIP member {member_path:?}"),
                )?;
                continue;
            }
            if encrypted {
                self.emit_warning(
                    "ENCRYPTED_ARCHIVE_MEMBER",
                    format!("skipped encrypted ZIP member {member_path:?}"),
                )?;
                continue;
            }
            if format == ContainerFormat::Ooxml && !is_ooxml_embedded_payload(&member_path) {
                continue;
            }
            self.check_declared_bounds(declared_size, compressed_size)?;
            let mut member = archive.by_index(index)?;
            let consumed = self.consume_member(&mut member, &member_path, container, depth)?;
            self.emit_member(
                format,
                container,
                depth,
                index as u64,
                &member_path,
                compressed_size,
                consumed,
            )?;
        }
        Ok(())
    }

    fn process_tar<R: Read>(
        &mut self,
        reader: R,
        container: &str,
        depth: u32,
    ) -> Result<(), PluginError> {
        let mut archive = tar::Archive::new(reader);
        let entries = archive
            .entries()
            .map_err(|error| PluginError::MalformedArchive(error.to_string()))?;
        for (index, entry) in entries.enumerate() {
            check_cancel(&self.cancelled)?;
            self.scan_member()?;
            let mut entry =
                entry.map_err(|error| PluginError::MalformedArchive(error.to_string()))?;
            let raw_name = String::from_utf8_lossy(entry.path_bytes().as_ref()).into_owned();
            let member_path = match normalized_member_path(&raw_name) {
                Ok(path) => path,
                Err(_) => {
                    self.emit_warning(
                        "UNSAFE_MEMBER_PATH",
                        format!("skipped unsafe TAR member path {raw_name:?}"),
                    )?;
                    continue;
                }
            };
            let entry_type = entry.header().entry_type();
            if !entry_type.is_file() {
                if entry_type.is_symlink() || entry_type.is_hard_link() {
                    self.emit_warning(
                        "UNSAFE_MEMBER_TYPE",
                        format!("skipped TAR link member {member_path:?}"),
                    )?;
                }
                continue;
            }
            let declared_size = entry.size();
            self.check_declared_bounds(declared_size, declared_size)?;
            let consumed = self.consume_member(&mut entry, &member_path, container, depth)?;
            self.emit_member(
                ContainerFormat::Tar,
                container,
                depth,
                index as u64,
                &member_path,
                declared_size,
                consumed,
            )?;
        }
        Ok(())
    }

    fn process_gzip<R: Read>(
        &mut self,
        reader: R,
        container: &str,
        depth: u32,
        compressed_size: u64,
    ) -> Result<(), PluginError> {
        self.scan_member()?;
        let mut decoder = GzDecoder::new(reader);
        let header_name = decoder
            .header()
            .and_then(|header| header.filename())
            .map(|name| String::from_utf8_lossy(name).into_owned());
        let fallback = gzip_fallback_name(container);
        let raw_name = header_name.as_deref().unwrap_or(&fallback);
        let member_path = match normalized_member_path(raw_name) {
            Ok(path) => path,
            Err(_) => {
                self.emit_warning(
                    "UNSAFE_MEMBER_PATH",
                    format!("skipped unsafe GZIP member path {raw_name:?}"),
                )?;
                return Ok(());
            }
        };
        let consumed = self.consume_member(&mut decoder, &member_path, container, depth)?;
        if let Err(error) = self.check_actual_ratio(consumed.size, compressed_size) {
            if let Some(derived) = &consumed.derived {
                let _ = fs::remove_file(&derived.path);
            }
            return Err(error);
        }
        self.emit_member(
            ContainerFormat::Gzip,
            container,
            depth,
            0,
            &member_path,
            compressed_size,
            consumed,
        )
    }

    fn consume_member<R: Read>(
        &mut self,
        reader: &mut R,
        member_path: &str,
        container: &str,
        depth: u32,
    ) -> Result<ConsumedMember, PluginError> {
        let sequence = self.next_entry;
        self.next_entry += 1;
        let (mut output_file, output_path, output_relative) = if let Some(output) = &self.output {
            let (file, path, relative) = output.create_member(sequence, member_path)?;
            (Some(file), Some(path), Some(relative))
        } else {
            (None, None, None)
        };
        let mut hasher = Sha256::new();
        let can_recurse = depth < self.config.max_nesting_depth;
        let container_name = looks_like_container_name(member_path);
        let mut nested = if can_recurse { Some(Vec::new()) } else { None };
        let mut format_checked = container_name;
        let mut header = [0_u8; 512];
        let mut header_len = 0_usize;
        let mut size = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        let result = (|| -> Result<(), PluginError> {
            loop {
                check_cancel(&self.cancelled)?;
                let read = reader.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                size = size
                    .checked_add(read as u64)
                    .ok_or(PluginError::MemberTooLarge {
                        actual: u64::MAX,
                        limit: self.config.max_member_bytes,
                    })?;
                if size > self.config.max_member_bytes {
                    return Err(PluginError::MemberTooLarge {
                        actual: size,
                        limit: self.config.max_member_bytes,
                    });
                }
                let projected_total = self.total_extracted.checked_add(read as u64).ok_or(
                    PluginError::TotalBytesLimit {
                        actual: u64::MAX,
                        limit: self.config.max_total_extracted_bytes,
                    },
                )?;
                if projected_total > self.config.max_total_extracted_bytes {
                    return Err(PluginError::TotalBytesLimit {
                        actual: projected_total,
                        limit: self.config.max_total_extracted_bytes,
                    });
                }
                self.total_extracted = projected_total;
                hasher.update(&buffer[..read]);
                if header_len < header.len() {
                    let take = (header.len() - header_len).min(read);
                    header[header_len..header_len + take].copy_from_slice(&buffer[..take]);
                    header_len += take;
                }
                if can_recurse && !format_checked && header_len >= 262 {
                    format_checked = true;
                    if detect_format_bytes(&header[..header_len], member_path).is_none() {
                        nested = None;
                    }
                }
                if let Some(collected) = &mut nested {
                    if collected.len().saturating_add(read)
                        <= self.config.max_nested_archive_bytes as usize
                    {
                        collected.extend_from_slice(&buffer[..read]);
                    } else {
                        nested = None;
                    }
                }
                if let Some(file) = &mut output_file {
                    file.write_all(&buffer[..read])?;
                }
            }
            if let Some(file) = &mut output_file {
                file.flush()?;
            }
            Ok(())
        })();
        if result.is_err() {
            if let Some(path) = &output_path {
                let _ = fs::remove_file(path);
            }
        }
        result?;
        let sha256 = hex::encode(hasher.finalize());
        let derived = output_path.map(|path| {
            let relative_path = output_relative.expect("relative path accompanies output path");
            let name = derived_basename(member_path, &relative_path);
            DerivedFile {
                path,
                relative_path,
                name,
                relationship: "archive_member".into(),
                parent_container: container.into(),
                size,
                sha256: sha256.clone(),
            }
        });
        Ok(ConsumedMember {
            size,
            sha256,
            nested_bytes: nested,
            header,
            header_len,
            derived,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_member(
        &mut self,
        format: ContainerFormat,
        container: &str,
        depth: u32,
        entry_index: u64,
        member_path: &str,
        compressed_size: u64,
        consumed: ConsumedMember,
    ) -> Result<(), PluginError> {
        let output_relative = consumed
            .derived
            .as_ref()
            .map(|file| file.relative_path.clone());
        let mut attributes = Map::new();
        attributes.insert(
            "name".into(),
            json!(member_path.rsplit('/').next().unwrap_or(member_path)),
        );
        attributes.insert("member_path".into(), json!(member_path));
        attributes.insert("parent_container".into(), json!(container));
        attributes.insert("relationship".into(), json!("archive_member"));
        attributes.insert("archive_format".into(), json!(format.as_str()));
        attributes.insert("container_depth".into(), json!(depth));
        attributes.insert("size".into(), json!(consumed.size));
        attributes.insert("compressed_size".into(), json!(compressed_size));
        attributes.insert("sha256".into(), json!(consumed.sha256));
        attributes.insert("media_type".into(), json!(media_type(member_path)));
        attributes.insert("materialized".into(), json!(consumed.derived.is_some()));
        if let Some(relative) = &output_relative {
            attributes.insert("output_relative_path".into(), json!(relative));
        } else {
            attributes.insert(
                "coordinator_action".into(),
                json!("provide a fresh controlled config.outputDirectory to materialize this derived file"),
            );
        }
        let artifact = Artifact {
            artifact_type: "file.embedded".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: self.source.clone(),
                container: container.into(),
                entry_index,
                member_path: member_path.into(),
                archive_format: format.as_str().into(),
                container_depth: depth,
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
            },
            sensitivity: "private".into(),
        };
        self.sink.artifact(artifact)?;
        self.stats.artifacts += 1;
        if let Some(derived) = consumed.derived {
            self.sink.derived_file(derived)?;
            self.stats.derived_files += 1;
        }
        if self.stats.artifacts % self.config.progress_interval == 0 {
            self.sink.progress(
                self.stats.members_scanned,
                None,
                "Extracting bounded archive members",
            )?;
        }

        if depth < self.config.max_nesting_depth {
            match consumed.nested_bytes {
                Some(bytes) => {
                    if let Some(nested_format) = detect_format_bytes(&bytes, member_path) {
                        let nested_container = format!("{container}!/{member_path}");
                        self.process_seekable(
                            Cursor::new(bytes),
                            nested_format,
                            &nested_container,
                            depth + 1,
                            consumed.size,
                        )?;
                    }
                }
                None if consumed.size > self.config.max_nested_archive_bytes
                    && looks_like_container_name(member_path) =>
                {
                    self.emit_warning(
                        "NESTED_ARCHIVE_NOT_RECURSED",
                        format!(
                            "nested candidate {member_path:?} exceeded maxNestedArchiveBytes ({})",
                            self.config.max_nested_archive_bytes
                        ),
                    )?;
                }
                None => {}
            }
        } else if consumed.size > self.config.max_nested_archive_bytes {
            if looks_like_container_name(member_path) {
                self.emit_warning(
                    "NESTED_ARCHIVE_NOT_RECURSED",
                    format!(
                        "nested candidate {member_path:?} exceeded maxNestedArchiveBytes ({})",
                        self.config.max_nested_archive_bytes
                    ),
                )?;
            }
        } else if detect_format_bytes(&consumed.header[..consumed.header_len], member_path)
            .is_some()
        {
            self.emit_warning(
                "NESTING_DEPTH_LIMIT",
                format!(
                    "did not recurse into {member_path:?}: maximum container depth is {}",
                    self.config.max_nesting_depth
                ),
            )?;
        }
        Ok(())
    }

    fn scan_member(&mut self) -> Result<(), PluginError> {
        self.stats.members_scanned += 1;
        if self.stats.members_scanned > self.config.max_members {
            return Err(PluginError::MemberLimit(self.config.max_members));
        }
        Ok(())
    }

    fn check_declared_bounds(
        &self,
        uncompressed_size: u64,
        compressed_size: u64,
    ) -> Result<(), PluginError> {
        if uncompressed_size > self.config.max_member_bytes {
            return Err(PluginError::MemberTooLarge {
                actual: uncompressed_size,
                limit: self.config.max_member_bytes,
            });
        }
        self.check_actual_ratio(uncompressed_size, compressed_size)
    }

    fn check_actual_ratio(
        &self,
        uncompressed_size: u64,
        compressed_size: u64,
    ) -> Result<(), PluginError> {
        if uncompressed_size < self.config.compression_ratio_min_bytes {
            return Ok(());
        }
        let ratio = uncompressed_size / compressed_size.max(1);
        if ratio > self.config.max_compression_ratio {
            return Err(PluginError::CompressionRatio {
                actual: ratio,
                limit: self.config.max_compression_ratio,
            });
        }
        Ok(())
    }

    fn emit_warning(&mut self, code: &str, message: String) -> Result<(), PluginError> {
        self.sink.warning(Warning {
            code: code.into(),
            message,
        })?;
        self.stats.warnings += 1;
        Ok(())
    }
}

pub fn detect_format<R: Read + Seek>(
    reader: &mut R,
    source_name: &str,
) -> Result<ContainerFormat, PluginError> {
    let mut prefix = [0_u8; 512];
    let read = reader.read(&mut prefix)?;
    reader.seek(SeekFrom::Start(0))?;
    detect_format_bytes(&prefix[..read], source_name).ok_or_else(|| {
        PluginError::UnsupportedInput(format!("unrecognized container format for {source_name:?}"))
    })
}

pub fn detect_format_bytes(bytes: &[u8], source_name: &str) -> Option<ContainerFormat> {
    let lower = source_name.to_ascii_lowercase();
    if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return Some(ContainerFormat::SevenZip);
    }
    if bytes.starts_with(b"Rar!\x1A\x07\x00") || bytes.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return Some(ContainerFormat::Rar);
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return Some(if is_ooxml_name(&lower) {
            ContainerFormat::Ooxml
        } else {
            ContainerFormat::Zip
        });
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return Some(ContainerFormat::Gzip);
    }
    if bytes.get(257..262) == Some(b"ustar") || lower.ends_with(".tar") {
        return Some(ContainerFormat::Tar);
    }
    match lower.rsplit('.').next() {
        Some("7z") => Some(ContainerFormat::SevenZip),
        Some("rar") => Some(ContainerFormat::Rar),
        Some("zip") => Some(ContainerFormat::Zip),
        Some("gz" | "tgz") => Some(ContainerFormat::Gzip),
        Some("tar") => Some(ContainerFormat::Tar),
        Some("docx" | "docm" | "pptx" | "pptm" | "xlsx" | "xlsm") => Some(ContainerFormat::Ooxml),
        _ => None,
    }
}

fn is_ooxml_name(lower: &str) -> bool {
    [".docx", ".docm", ".pptx", ".pptm", ".xlsx", ".xlsm"]
        .iter()
        .any(|extension| lower.ends_with(extension))
}

fn is_ooxml_embedded_payload(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "word/media/",
        "word/embeddings/",
        "ppt/media/",
        "ppt/embeddings/",
        "xl/media/",
        "xl/embeddings/",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn gzip_fallback_name(container: &str) -> String {
    let leaf = container.rsplit(['/', '!']).next().unwrap_or("member.gz");
    let lower = leaf.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") {
        leaf[..leaf.len() - 3].to_owned()
    } else if lower.ends_with(".tgz") {
        format!("{}.tar", &leaf[..leaf.len() - 4])
    } else if lower.ends_with(".gz") {
        leaf[..leaf.len() - 3].to_owned()
    } else {
        "gzip-member.bin".into()
    }
}

fn derived_basename(member_path: &str, relative_path: &str) -> String {
    let raw = member_path
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or(member_path);
    let mut cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | '\0') && !c.is_control())
        .collect();
    if cleaned.len() > 255 {
        let mut end = 255;
        while !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        cleaned.truncate(end);
    }
    let trimmed = cleaned.trim();
    if !trimmed.is_empty() && !matches!(trimmed, "." | "..") {
        return trimmed.to_owned();
    }
    relative_path
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("member.bin")
        .to_owned()
}

fn looks_like_container_name(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".zip", ".tar", ".tgz", ".gz", ".7z", ".rar", ".docx", ".docm", ".pptx", ".pptm", ".xlsx",
        ".xlsm",
    ]
    .iter()
    .any(|extension| lower.ends_with(extension))
}

fn media_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let extension = lower.rsplit('.').next().unwrap_or_default();
    match extension {
        "txt" | "log" | "csv" => "text/plain",
        "json" => "application/json",
        "xml" => "application/xml",
        "html" | "htm" => "text/html",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        _ => "application/octet-stream",
    }
}

fn check_cancel(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
