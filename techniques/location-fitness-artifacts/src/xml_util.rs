use std::io::BufRead;

use quick_xml::{
    Reader,
    events::{BytesRef, BytesStart, Event},
};

use crate::model::PluginError;

pub const MAX_XML_DEPTH: usize = 64;
pub const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_BENIGN_DOCTYPE_BYTES: usize = 64 * 1024;

/// Extract the local XML element or attribute name (stripping any namespace prefix).
pub fn local_name(raw: &[u8]) -> Result<String, PluginError> {
    let slice = match raw.iter().rposition(|&b| b == b':') {
        Some(idx) => &raw[idx + 1..],
        None => raw,
    };
    let s = std::str::from_utf8(slice)
        .map_err(|_| PluginError::MalformedInput("invalid UTF-8 in XML name".to_owned()))?;
    Ok(s.to_owned())
}

/// Resolve only numeric character references and the 5 standard XML predefined entities.
/// Any custom DTD entity reference is rejected with `PluginError::UnsafeXml`.
pub fn resolve_general_ref(reference: &BytesRef<'_>) -> Result<String, PluginError> {
    let decoded = reference
        .decode()
        .map_err(|e| PluginError::MalformedInput(format!("invalid XML reference: {e}")))?;
    if let Some(ch) = reference.resolve_char_ref()? {
        Ok(ch.to_string())
    } else if let Some(val) = quick_xml::escape::resolve_xml_entity(&decoded) {
        Ok(val.to_owned())
    } else {
        Err(PluginError::UnsafeXml)
    }
}

/// Validate a `<!DOCTYPE ...>` declaration.
/// When `allow_benign_health_dtd` is `false`, any DOCTYPE is rejected.
/// When `true` (for Apple Health `export.xml`), benign element/attlist declarations are
/// permitted while any `<!ENTITY`, `SYSTEM`, `PUBLIC`, or oversized DOCTYPE is rejected.
pub fn validate_doctype(
    doctype_bytes: &[u8],
    allow_benign_health_dtd: bool,
) -> Result<(), PluginError> {
    if !allow_benign_health_dtd {
        return Err(PluginError::UnsafeXml);
    }
    if doctype_bytes.len() > MAX_BENIGN_DOCTYPE_BYTES {
        return Err(PluginError::UnsafeXml);
    }
    let lower = String::from_utf8_lossy(doctype_bytes).to_ascii_lowercase();
    if lower.contains("<!entity") || lower.contains("system") || lower.contains("public") {
        return Err(PluginError::UnsafeXml);
    }
    Ok(())
}

/// Append text to a bounded scratch buffer, truncating safely at UTF-8 char boundaries.
pub fn append_bounded(target: &mut String, text: &str, max_bytes: usize) {
    if target.len() >= max_bytes {
        return;
    }
    let remaining = max_bytes - target.len();
    if text.len() <= remaining {
        target.push_str(text);
    } else {
        let mut end = remaining;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        target.push_str(&text[..end]);
    }
}

/// Decode all attributes of an XML element into `(local_name, unescaped_value)` pairs.
pub fn decode_attributes(element: &BytesStart<'_>) -> Result<Vec<(String, String)>, PluginError> {
    let mut out = Vec::new();
    for attr in element.attributes() {
        let attr = attr.map_err(|e| {
            PluginError::MalformedInput(format!("malformed XML attribute: {e}"))
        })?;
        let key = local_name(attr.key.as_ref())?;
        let val = attr
            .unescape_value()
            .map_err(|e| PluginError::MalformedInput(format!("invalid XML attribute value: {e}")))?
            .into_owned();
        out.push((key, val));
    }
    Ok(out)
}

/// Peek the root element local name from an XML reader without reading the entire document.
/// Rejects DTD entity declarations or external DTDs immediately.
pub fn sniff_xml_root<R: BufRead>(reader: R) -> Result<Option<String>, PluginError> {
    let mut xml = Reader::from_reader(reader);
    xml.config_mut().trim_text(false);
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        match xml.read_event_into(&mut buf)? {
            Event::Start(e) | Event::Empty(e) => {
                return Ok(Some(local_name(e.name().as_ref())?));
            }
            Event::DocType(e) => {
                // Allow benign Apple Health inline DOCTYPE during sniffing,
                // reject entity expansion or external DTDs immediately.
                validate_doctype(e.as_ref(), true)?;
            }
            Event::Eof => return Ok(None),
            _ => {}
        }
    }
}
