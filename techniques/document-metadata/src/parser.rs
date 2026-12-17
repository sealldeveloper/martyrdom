use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{DateTime, FixedOffset, NaiveDate, TimeZone, Utc};
use quick_xml::{Reader, events::Event};
use regex::bytes::Regex;
use serde_json::{Map, Value, json};
use zip::ZipArchive;

use crate::model::*;

static PDF_FIELD_REGEXES: LazyLock<[(&'static str, Regex); 9]> = LazyLock::new(|| {
    [
        ("title", "Title"),
        ("author", "Author"),
        ("subject", "Subject"),
        ("keywords", "Keywords"),
        ("creator", "Creator"),
        ("producer", "Producer"),
        ("created", "CreationDate"),
        ("modified", "ModDate"),
        ("trapped", "Trapped"),
    ]
    .map(|(field, pdf_key)| {
        let pattern = format!(
            r"(?s)/{}\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]+>|/[^\s<>\[\]()]+)",
            regex::escape(pdf_key)
        );
        (field, Regex::new(&pattern).expect("static PDF field regex"))
    })
});

static PDF_URI_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)/URI\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]+>)")
        .expect("static PDF URI regex")
});

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancel(&cancelled)?;
    let size = std::fs::metadata(&input.staged_path)?.len();
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    let mut file = File::open(&input.staged_path)?;
    let mut magic = [0_u8; 8];
    let read = file.read(&mut magic)?;
    file.rewind()?;
    let source = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .unwrap_or_else(|| input.staged_path.to_str().unwrap_or("staged-input"));

    if magic[..read].starts_with(b"%PDF-") {
        parse_pdf(file, source, size, config, cancelled, sink)
    } else if magic[..read].starts_with(b"PK\x03\x04") || magic[..read].starts_with(b"PK\x05\x06") {
        parse_zip_document(file, source, config, cancelled, sink)
    } else {
        Err(PluginError::UnsupportedInput)
    }
}

fn parse_pdf(
    mut file: File,
    source: &str,
    size: u64,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut data = Vec::with_capacity(size as usize);
    file.read_to_end(&mut data)?;
    check_cancel(&cancelled)?;
    let mut stats = ParseStats {
        format: "pdf".into(),
        ..Default::default()
    };
    let mut metadata = Map::new();
    let mut raw_timestamps = Map::new();
    let mut sources = Vec::new();
    for (field, regex) in PDF_FIELD_REGEXES.iter() {
        check_cancel(&cancelled)?;
        if let Some(capture) = regex.captures(&data) {
            if let Some(value_match) = capture.get(1) {
                let decoded = decode_pdf_value(value_match.as_bytes(), config.max_string_chars);
                if !decoded.is_empty() {
                    if *field == "created" || *field == "modified" {
                        raw_timestamps
                            .insert(format!("{field}_raw"), Value::String(decoded.clone()));
                        if let Some(normalized) = normalize_pdf_date(&decoded) {
                            metadata.insert(format!("{field}_at"), Value::String(normalized));
                        }
                    } else {
                        metadata.insert((*field).into(), Value::String(decoded));
                    }
                    sources.push(json!({
                        "field":field,
                        "byte_offset_start":value_match.start(),
                        "byte_offset_end":value_match.end()
                    }));
                }
            }
        }
    }

    let has_javascript = contains_pdf_name(&data, b"JavaScript") || contains_pdf_name(&data, b"JS");
    let has_embedded_objects =
        contains_pdf_name(&data, b"EmbeddedFile") || contains_pdf_name(&data, b"EmbeddedFiles");
    let encrypted = contains_pdf_name(&data, b"Encrypt");
    let mut attributes = Map::new();
    attributes.insert("format".into(), Value::String("pdf".into()));
    attributes.insert("metadata".into(), Value::Object(metadata.clone()));
    attributes.insert("raw_timestamps".into(), Value::Object(raw_timestamps));
    attributes.insert(
        "has_macros_or_active_content".into(),
        Value::Bool(has_javascript),
    );
    attributes.insert(
        "has_embedded_objects".into(),
        Value::Bool(has_embedded_objects),
    );
    attributes.insert("encrypted".into(), Value::Bool(encrypted));

    let timestamp = metadata
        .get("modified_at")
        .or_else(|| metadata.get("created_at"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    emit(
        sink,
        &mut stats,
        config,
        Artifact {
            artifact_type: "document.metadata".into(),
            category: "document".into(),
            timestamp,
            attributes,
            provenance: json!({"source":source,"format":"pdf","metadata_sources":sources,"parser":PLUGIN_ID,"parser_version":env!("CARGO_PKG_VERSION")}),
            sensitivity: "private".into(),
        },
    )?;

    let mut seen = BTreeSet::new();
    let mut uri_matches = 0usize;
    for capture in PDF_URI_REGEX.captures_iter(&data) {
        check_cancel(&cancelled)?;
        uri_matches += 1;
        if stats.external_references as usize >= config.max_external_references {
            if uri_matches > config.max_external_references {
                break;
            }
            continue;
        }
        let Some(m) = capture.get(1) else {
            continue;
        };
        let target = decode_pdf_value(m.as_bytes(), config.max_string_chars);
        if target.is_empty() || !seen.insert(target.clone()) {
            continue;
        }
        emit_external(
            sink,
            &mut stats,
            config,
            source,
            "pdf",
            target,
            json!({
                "source":source,"format":"pdf","byte_offset_start":m.start(),"byte_offset_end":m.end(),
                "parser":PLUGIN_ID,"parser_version":env!("CARGO_PKG_VERSION")
            }),
        )?;
    }
    if stats.external_references as usize >= config.max_external_references
        && uri_matches > config.max_external_references
    {
        warn(
            sink,
            &mut stats,
            "REFERENCE_LIMIT",
            "additional PDF external references were omitted",
        )?;
    }
    if !data.windows(5).rev().any(|window| window == b"%%EOF") {
        warn(
            sink,
            &mut stats,
            "MALFORMED_PDF",
            "PDF end-of-file marker was not found; metadata may be partial",
        )?;
    }
    sink.progress(size, Some(size), "document metadata parsed")?;
    Ok(stats)
}

fn parse_zip_document(
    file: File,
    source: &str,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut archive = ZipArchive::new(file)?;
    if archive.len() > config.max_archive_entries {
        return Err(PluginError::ArchiveEntryLimit {
            actual: archive.len(),
            limit: config.max_archive_entries,
        });
    }
    let mut declared_total = 0_u64;
    let mut names = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        check_cancel(&cancelled)?;
        let entry = archive.by_index(index)?;
        let name = entry.name()?.into_owned();
        if name.chars().count() > 1024 {
            return Err(PluginError::Malformed(
                "archive member name exceeds 1024 characters".into(),
            ));
        }
        declared_total =
            declared_total
                .checked_add(entry.size())
                .ok_or(PluginError::UncompressedLimit {
                    actual: u64::MAX,
                    limit: config.max_uncompressed_bytes,
                })?;
        if declared_total > config.max_uncompressed_bytes {
            return Err(PluginError::UncompressedLimit {
                actual: declared_total,
                limit: config.max_uncompressed_bytes,
            });
        }
        names.push(name);
    }
    let format = detect_zip_format(&names);
    let Some(format) = format else {
        return Err(PluginError::UnsupportedInput);
    };
    let mut stats = ParseStats {
        format: format.into(),
        ..Default::default()
    };
    let mut metadata = Map::new();
    let mut raw_timestamps = Map::new();
    let mut metadata_sources = Vec::new();
    let mut references = Vec::new();
    let mut parsed_bytes = 0_u64;

    for index in 0..archive.len() {
        check_cancel(&cancelled)?;
        let entry_name = archive.by_index(index)?.name()?.into_owned();
        let lower = entry_name.to_ascii_lowercase();
        let is_metadata = matches!(
            lower.as_str(),
            "docprops/core.xml" | "docprops/app.xml" | "docprops/custom.xml" | "meta.xml"
        );
        let is_relationship = lower.ends_with(".rels");
        if !is_metadata && !is_relationship {
            continue;
        }
        let bytes = read_bounded_member(&mut archive, index, &entry_name, config)?;
        parsed_bytes = parsed_bytes.checked_add(bytes.len() as u64).ok_or(
            PluginError::ParsedMetadataLimit {
                actual: u64::MAX,
                limit: config.max_parsed_metadata_bytes,
            },
        )?;
        if parsed_bytes > config.max_parsed_metadata_bytes {
            return Err(PluginError::ParsedMetadataLimit {
                actual: parsed_bytes,
                limit: config.max_parsed_metadata_bytes,
            });
        }
        if is_relationship {
            match parse_relationships(&bytes, &entry_name, config.max_string_chars) {
                Ok(mut found) => references.append(&mut found),
                Err(message) => warn(
                    sink,
                    &mut stats,
                    "MALFORMED_RELATIONSHIPS",
                    &format!("{entry_name}: {message}"),
                )?,
            }
        } else {
            match parse_metadata_xml(&bytes, &entry_name, format, config.max_string_chars) {
                Ok(fields) => {
                    for (key, value) in fields {
                        if key == "created"
                            || key == "modified"
                            || key == "creation-date"
                            || key == "date"
                        {
                            raw_timestamps.insert(
                                format!("{}_raw", key.replace('-', "_")),
                                Value::String(value.clone()),
                            );
                            if let Some(normalized) = normalize_xml_date(&value) {
                                let output_key = if key == "created" || key == "creation-date" {
                                    "created_at"
                                } else {
                                    "modified_at"
                                };
                                metadata.insert(output_key.into(), Value::String(normalized));
                            }
                        } else {
                            metadata
                                .entry(normalized_metadata_key(&key))
                                .or_insert(Value::String(value));
                        }
                    }
                    metadata_sources.push(Value::String(entry_name.clone()));
                }
                Err(message) => warn(
                    sink,
                    &mut stats,
                    "MALFORMED_METADATA_XML",
                    &format!("{entry_name}: {message}"),
                )?,
            }
        }
    }
    stats.parsed_metadata_bytes = parsed_bytes;
    let macro_members = names
        .iter()
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with("vbaproject.bin")
                || lower.contains("/macros/")
                || lower.ends_with("basic/script-lc.xml")
        })
        .take(100)
        .cloned()
        .collect::<Vec<_>>();
    let embedded_members = names
        .iter()
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            lower.contains("/embeddings/")
                || lower.starts_with("objectreplacements/")
                || lower.starts_with("objects/")
        })
        .take(100)
        .cloned()
        .collect::<Vec<_>>();
    let mut attributes = Map::new();
    attributes.insert("format".into(), Value::String(format.into()));
    attributes.insert("metadata".into(), Value::Object(metadata.clone()));
    attributes.insert("raw_timestamps".into(), Value::Object(raw_timestamps));
    attributes.insert(
        "has_macros_or_active_content".into(),
        Value::Bool(!macro_members.is_empty()),
    );
    attributes.insert(
        "has_embedded_objects".into(),
        Value::Bool(!embedded_members.is_empty()),
    );
    attributes.insert(
        "macro_member_names".into(),
        serde_json::to_value(&macro_members)?,
    );
    attributes.insert(
        "embedded_object_member_names".into(),
        serde_json::to_value(&embedded_members)?,
    );
    attributes.insert("archive_entry_count".into(), json!(archive.len()));
    let timestamp = metadata
        .get("modified_at")
        .or_else(|| metadata.get("created_at"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    emit(
        sink,
        &mut stats,
        config,
        Artifact {
            artifact_type: "document.metadata".into(),
            category: "document".into(),
            timestamp,
            attributes,
            provenance: json!({"source":source,"format":format,"metadata_members":metadata_sources,"parser":PLUGIN_ID,"parser_version":env!("CARGO_PKG_VERSION")}),
            sensitivity: "private".into(),
        },
    )?;

    let mut seen = BTreeSet::new();
    for reference in references {
        check_cancel(&cancelled)?;
        if stats.external_references as usize >= config.max_external_references {
            break;
        }
        if !seen.insert(reference.target.clone()) {
            continue;
        }
        emit_external(
            sink,
            &mut stats,
            config,
            source,
            format,
            reference.target.clone(),
            json!({
                "source":source,"format":format,"member":reference.member,"relationship_id":reference.id,
                "relationship_type":reference.relationship_type,"parser":PLUGIN_ID,"parser_version":env!("CARGO_PKG_VERSION")
            }),
        )?;
    }
    if seen.len() > config.max_external_references {
        warn(
            sink,
            &mut stats,
            "REFERENCE_LIMIT",
            "additional archive external references were omitted",
        )?;
    }
    sink.progress(parsed_bytes, Some(parsed_bytes), "document metadata parsed")?;
    Ok(stats)
}

#[derive(Debug)]
struct ExternalReference {
    member: String,
    id: Option<String>,
    relationship_type: Option<String>,
    target: String,
}

fn read_bounded_member<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    name: &str,
    config: ParseConfig,
) -> Result<Vec<u8>, PluginError> {
    let mut entry = archive.by_index(index)?;
    if entry.size() > config.max_metadata_member_bytes {
        return Err(PluginError::MetadataMemberLimit {
            member: name.into(),
            actual: entry.size(),
            limit: config.max_metadata_member_bytes,
        });
    }
    let compressed = entry.compressed_size();
    if entry.size() > 4096
        && (compressed == 0 || entry.size() / compressed.max(1) > config.max_zip_ratio)
    {
        return Err(PluginError::CompressionRatio {
            member: name.into(),
        });
    }
    let mut bytes = Vec::with_capacity(entry.size() as usize);
    entry
        .by_ref()
        .take(config.max_metadata_member_bytes + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > config.max_metadata_member_bytes {
        return Err(PluginError::MetadataMemberLimit {
            member: name.into(),
            actual: bytes.len() as u64,
            limit: config.max_metadata_member_bytes,
        });
    }
    Ok(bytes)
}

fn detect_zip_format(names: &[String]) -> Option<&'static str> {
    let lower = names
        .iter()
        .map(|v| v.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    if lower.contains("word/document.xml") {
        Some("ooxml-wordprocessing")
    } else if lower.contains("xl/workbook.xml") {
        Some("ooxml-spreadsheet")
    } else if lower.contains("ppt/presentation.xml") {
        Some("ooxml-presentation")
    } else if lower.contains("meta.xml") && lower.contains("mimetype") {
        Some("opendocument")
    } else {
        None
    }
}

fn parse_metadata_xml(
    bytes: &[u8],
    member: &str,
    format: &str,
    max_chars: usize,
) -> Result<BTreeMap<String, String>, String> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut fields = BTreeMap::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(event)) => {
                let key = local_name(event.name().as_ref());
                if allowed_metadata_key(format, &key) {
                    let value = reader.read_text(event.name()).map_err(|e| e.to_string())?;
                    let value = quick_xml::escape::unescape(&value).map_err(|e| e.to_string())?;
                    let value = truncate(value.trim(), max_chars);
                    if !value.is_empty() {
                        fields.entry(key).or_insert(value);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(error) => {
                return Err(format!(
                    "XML error at byte {}: {error}",
                    reader.error_position()
                ));
            }
            _ => {}
        }
    }
    if fields.is_empty()
        && (member.eq_ignore_ascii_case("docProps/core.xml")
            || member.eq_ignore_ascii_case("meta.xml"))
    {
        return Err("no recognized metadata fields were readable".into());
    }
    Ok(fields)
}

fn normalized_metadata_key(key: &str) -> &str {
    match key {
        "lastModifiedBy" => "last_modified_by",
        "contentStatus" => "content_status",
        "initial-creator" => "initial_creator",
        "editing-duration" => "editing_duration",
        "editing-cycles" => "editing_cycles",
        "printed-by" => "printed_by",
        "print-date" => "print_date_raw",
        "Pages" => "page_count",
        "Words" => "word_count",
        "Characters" => "character_count",
        "Application" => "application",
        "AppVersion" => "application_version",
        "Company" => "company",
        "Manager" => "manager",
        "Template" => "template",
        "TotalTime" => "total_editing_minutes",
        "HyperlinksChanged" => "hyperlinks_changed",
        "LinksUpToDate" => "links_up_to_date",
        "SharedDoc" => "shared_document",
        other => other,
    }
}

fn allowed_metadata_key(format: &str, key: &str) -> bool {
    let ooxml = [
        "title",
        "subject",
        "creator",
        "keywords",
        "description",
        "lastModifiedBy",
        "revision",
        "created",
        "modified",
        "category",
        "contentStatus",
        "identifier",
        "language",
        "version",
        "Pages",
        "Words",
        "Characters",
        "Application",
        "AppVersion",
        "Company",
        "Manager",
        "Template",
        "TotalTime",
        "HyperlinksChanged",
        "LinksUpToDate",
        "SharedDoc",
    ];
    let odf = [
        "title",
        "subject",
        "creator",
        "initial-creator",
        "keyword",
        "description",
        "generator",
        "creation-date",
        "date",
        "editing-duration",
        "editing-cycles",
        "language",
        "printed-by",
        "print-date",
    ];
    if format == "opendocument" {
        odf.contains(&key)
    } else {
        ooxml.contains(&key)
    }
}

fn parse_relationships(
    bytes: &[u8],
    member: &str,
    max_chars: usize,
) -> Result<Vec<ExternalReference>, String> {
    let mut reader = Reader::from_reader(bytes);
    let mut references = Vec::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(event)) | Ok(Event::Empty(event))
                if local_name(event.name().as_ref()) == "Relationship" =>
            {
                let mut attrs = BTreeMap::new();
                for attr in event.attributes().with_checks(true) {
                    let attr = attr.map_err(|e| e.to_string())?;
                    let key = local_name(attr.key.as_ref());
                    let value = attr
                        .decode_and_unescape_value(reader.decoder())
                        .map_err(|e| e.to_string())?;
                    attrs.insert(key, truncate(&value, max_chars));
                }
                if attrs
                    .get("TargetMode")
                    .is_some_and(|v| v.eq_ignore_ascii_case("external"))
                {
                    if let Some(target) = attrs.remove("Target").filter(|v| !v.is_empty()) {
                        references.push(ExternalReference {
                            member: member.into(),
                            id: attrs.remove("Id"),
                            relationship_type: attrs.remove("Type"),
                            target,
                        });
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(error) => {
                return Err(format!(
                    "XML error at byte {}: {error}",
                    reader.error_position()
                ));
            }
            _ => {}
        }
    }
    Ok(references)
}

fn emit(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    config: ParseConfig,
    artifact: Artifact,
) -> Result<(), PluginError> {
    if stats.artifacts as usize >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    if artifact.artifact_type == "document.metadata" {
        stats.metadata_artifacts += 1;
    }
    sink.artifact(artifact)?;
    stats.artifacts += 1;
    Ok(())
}

fn emit_external(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    config: ParseConfig,
    source: &str,
    format: &str,
    target: String,
    provenance: Value,
) -> Result<(), PluginError> {
    let mut attrs = Map::new();
    attrs.insert("target".into(), Value::String(target));
    attrs.insert("format".into(), Value::String(format.into()));
    emit(
        sink,
        stats,
        config,
        Artifact {
            artifact_type: "document.external_reference".into(),
            category: "document".into(),
            timestamp: None,
            attributes: attrs,
            provenance,
            sensitivity: "private".into(),
        },
    )?;
    stats.external_references += 1;
    let _ = source;
    Ok(())
}

fn warn(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: &str,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}

fn check_cancel(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Acquire) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn contains_pdf_name(data: &[u8], name: &[u8]) -> bool {
    data.windows(name.len() + 1)
        .any(|window| window[0] == b'/' && &window[1..] == name)
}

fn decode_pdf_value(raw: &[u8], max_chars: usize) -> String {
    let bytes = if raw.starts_with(b"(") && raw.ends_with(b")") {
        let mut out = Vec::new();
        let mut index = 1;
        while index + 1 < raw.len() {
            if raw[index] == b'\\' && index + 1 < raw.len() - 1 {
                index += 1;
                match raw[index] {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'\n' => {}
                    b'\r' => {
                        if raw.get(index + 1) == Some(&b'\n') {
                            index += 1;
                        }
                    }
                    b'0'..=b'7' => {
                        let mut value = (raw[index] - b'0') as u16;
                        let mut count = 1;
                        while count < 3
                            && index + 1 < raw.len() - 1
                            && matches!(raw[index + 1], b'0'..=b'7')
                        {
                            index += 1;
                            value = value * 8 + (raw[index] - b'0') as u16;
                            count += 1;
                        }
                        out.push(value.min(255) as u8);
                    }
                    other => out.push(other),
                }
            } else {
                out.push(raw[index]);
            }
            index += 1;
        }
        out
    } else if raw.starts_with(b"<") && raw.ends_with(b">") {
        let hex = raw[1..raw.len() - 1]
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect::<Vec<_>>();
        let mut out = Vec::new();
        for pair in hex.chunks(2) {
            if pair.len() != 2 {
                break;
            }
            if let (Some(a), Some(b)) = (hex_value(pair[0]), hex_value(pair[1])) {
                out.push(a * 16 + b);
            }
        }
        out
    } else if raw.starts_with(b"/") {
        raw[1..].to_vec()
    } else {
        raw.to_vec()
    };
    let text = if bytes.starts_with(&[0xfe, 0xff]) {
        let units = bytes[2..]
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
    } else if bytes.starts_with(&[0xff, 0xfe]) {
        let units = bytes[2..]
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    truncate(text.trim(), max_chars)
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}
fn local_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name.rsplit(|b| *b == b':').next().unwrap_or(name)).into_owned()
}

fn normalize_xml_date(raw: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(raw).ok().map(|v| {
        v.with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    })
}

fn normalize_pdf_date(raw: &str) -> Option<String> {
    let value = raw.strip_prefix("D:").unwrap_or(raw);
    if value.len() < 14 {
        return None;
    }
    let year = value.get(0..4)?.parse().ok()?;
    let month = value.get(4..6)?.parse().ok()?;
    let day = value.get(6..8)?.parse().ok()?;
    let hour = value.get(8..10)?.parse().ok()?;
    let minute = value.get(10..12)?.parse().ok()?;
    let second = value.get(12..14)?.parse().ok()?;
    let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, minute, second)?;
    let suffix = value.get(14..)?.trim();
    let offset = if suffix == "Z" || suffix == "Z00'00'" {
        FixedOffset::east_opt(0)?
    } else if suffix.starts_with('+') || suffix.starts_with('-') {
        let sign = if suffix.starts_with('-') { -1 } else { 1 };
        let digits = suffix[1..]
            .chars()
            .filter(char::is_ascii_digit)
            .collect::<String>();
        if digits.len() < 4 {
            return None;
        }
        let hours: i32 = digits[0..2].parse().ok()?;
        let minutes: i32 = digits[2..4].parse().ok()?;
        FixedOffset::east_opt(sign * (hours * 3600 + minutes * 60))?
    } else {
        return None;
    };
    offset.from_local_datetime(&naive).single().map(|v| {
        v.with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    })
}
