use std::sync::atomic::AtomicBool;

use roxmltree::{Document, Node};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, PluginError, provenance},
    parser::{ParsedInput, check_cancelled},
};

pub fn parse_wlan_profile(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedInput, PluginError> {
    check_cancelled(cancelled)?;
    let bytes = std::fs::read(&input.staged_path)?;
    if bytes.len() as u64 > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: bytes.len() as u64,
            limit: config.max_input_bytes,
        });
    }
    let decoded = decode_xml(&bytes)?;
    if decoded.text.len() > config.max_text_bytes.saturating_mul(16) {
        return Err(PluginError::Malformed(
            "decoded WLAN XML exceeds bounded text size".into(),
        ));
    }
    let document =
        Document::parse(&decoded.text).map_err(|error| PluginError::Xml(error.to_string()))?;
    let root = document.root_element();
    if !root.tag_name().name().eq_ignore_ascii_case("WLANProfile") {
        return Err(PluginError::UnsupportedInput(format!(
            "XML root {:?} is not WLANProfile",
            root.tag_name().name()
        )));
    }
    let name = child_text(root, "name");
    let ssid_node = child_path(root, &["SSIDConfig", "SSID"]);
    let ssid = ssid_node.and_then(|node| child_text(node, "name"));
    let ssid_hex = ssid_node.and_then(|node| child_text(node, "hex"));
    if name.is_none() && ssid.is_none() && ssid_hex.is_none() {
        return Err(PluginError::Malformed(
            "WLAN profile has no profile name or SSID".into(),
        ));
    }

    let mut attributes = Map::new();
    attributes.insert(
        "id".into(),
        Value::String(format!(
            "windows:wlan-profile:{}",
            stable_token(
                ssid.as_deref()
                    .or(name.as_deref())
                    .or(ssid_hex.as_deref())
                    .unwrap_or("unknown")
            )
        )),
    );
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert(
        "evidence_kind".into(),
        Value::String("wlan_profile_xml".into()),
    );
    attributes.insert("credential_material_emitted".into(), Value::Bool(false));
    attributes.insert("secrets_omitted".into(), Value::Bool(true));
    if let Some(value) = name {
        attributes.insert("profile_name".into(), Value::String(value));
    }
    if let Some(value) = ssid {
        attributes.insert("ssid".into(), Value::String(value));
    }
    if let Some(value) = ssid_hex {
        attributes.insert("ssid_hex".into(), Value::String(value));
    }
    for (path, role) in [
        (&["connectionType"][..], "connection_type"),
        (&["connectionMode"][..], "connection_mode"),
        (&["autoSwitch"][..], "auto_switch"),
        (
            &["MSM", "security", "authEncryption", "authentication"][..],
            "authentication",
        ),
        (
            &["MSM", "security", "authEncryption", "encryption"][..],
            "encryption",
        ),
        (
            &["MSM", "security", "authEncryption", "useOneX"][..],
            "uses_8021x",
        ),
        (
            &["MSM", "security", "authEncryption", "FIPSMode"][..],
            "fips_mode",
        ),
        (
            &["MacRandomization", "enableRandomization"][..],
            "mac_randomization_enabled",
        ),
    ] {
        if let Some(value) = child_path(root, path).and_then(node_text) {
            attributes.insert(role.into(), typed_bool_or_string(&value));
        }
    }
    if let Some(value) =
        child_path(root, &["MacRandomization", "randomizationSeed"]).and_then(node_text)
    {
        if value.chars().all(|character| character.is_ascii_digit()) {
            attributes.insert("mac_randomization_seed_raw".into(), Value::String(value));
        }
    }
    attributes.insert(
        "field_provenance".into(),
        json!({
            "profile_name":{"format":"wlan-profile-xml","xmlPath":"/WLANProfile/name"},
            "ssid":{"format":"wlan-profile-xml","xmlPath":"/WLANProfile/SSIDConfig/SSID/name|hex"},
            "security":{"format":"wlan-profile-xml","xmlPath":"/WLANProfile/MSM/security/authEncryption","secretFieldsExcluded":true}
        }),
    );
    let mut prov = provenance(
        input,
        "windows-wlan-profile-xml",
        "/WLANProfile",
        Some("wlan-profile/v1"),
    );
    if decoded.offsets_match_original {
        let range = root.range();
        prov.byte_offset = Some(range.start as u64);
        prov.byte_length = Some(range.end.saturating_sub(range.start) as u64);
    }
    let artifact = Artifact {
        artifact_type: "network.wifi".into(),
        category: "data".into(),
        timestamp: None,
        attributes,
        provenance: prov,
        sensitivity: "private".into(),
    };
    let mut parsed = ParsedInput {
        records_seen: 1,
        bytes_read: bytes.len() as u64,
        ..ParsedInput::default()
    };
    parsed.push(&input.input_id, artifact, config)?;
    Ok(parsed)
}

struct DecodedXml {
    text: String,
    offsets_match_original: bool,
}

fn decode_xml(bytes: &[u8]) -> Result<DecodedXml, PluginError> {
    if bytes.starts_with(&[0xff, 0xfe]) {
        let body = &bytes[2..];
        if body.len() % 2 != 0 {
            return Err(PluginError::Malformed("odd-length UTF-16LE XML".into()));
        }
        let words = body
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect::<Vec<_>>();
        return Ok(DecodedXml {
            text: String::from_utf16(&words)
                .map_err(|_| PluginError::Malformed("invalid UTF-16LE WLAN XML".into()))?,
            offsets_match_original: false,
        });
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        let body = &bytes[2..];
        if body.len() % 2 != 0 {
            return Err(PluginError::Malformed("odd-length UTF-16BE XML".into()));
        }
        let words = body
            .chunks_exact(2)
            .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
            .collect::<Vec<_>>();
        return Ok(DecodedXml {
            text: String::from_utf16(&words)
                .map_err(|_| PluginError::Malformed("invalid UTF-16BE WLAN XML".into()))?,
            offsets_match_original: false,
        });
    }
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    Ok(DecodedXml {
        text: std::str::from_utf8(body)
            .map_err(|_| PluginError::Malformed("WLAN XML is not valid UTF-8/UTF-16".into()))?
            .to_owned(),
        offsets_match_original: body.len() == bytes.len(),
    })
}

fn child_path<'a>(mut node: Node<'a, 'a>, path: &[&str]) -> Option<Node<'a, 'a>> {
    for component in path {
        node = node.children().find(|child| {
            child.is_element() && child.tag_name().name().eq_ignore_ascii_case(component)
        })?;
    }
    Some(node)
}

fn child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name().eq_ignore_ascii_case(name))
        .and_then(node_text)
}

fn node_text(node: Node<'_, '_>) -> Option<String> {
    let text = node.text()?.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn typed_bool_or_string(value: &str) -> Value {
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" => Value::Bool(true),
        "false" | "no" => Value::Bool(false),
        _ => Value::String(value.into()),
    }
}

fn stable_token(value: &str) -> String {
    let digest = Sha256::digest(value.trim().to_ascii_uppercase().as_bytes());
    digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::InputMessage;
    use serde_json::Map;
    use std::sync::{Arc, atomic::AtomicBool};

    #[test]
    fn wlan_profile_omits_key_material() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("fixture.xml");
        std::fs::write(&path, include_bytes!("../fixtures/wlan-profile.xml")).unwrap();
        let input = InputMessage {
            input_id: "wlan".into(),
            object_id: None,
            staged_path: path,
            companions: vec![],
            metadata: Map::from_iter([
                ("basename".into(), Value::String("fixture.xml".into())),
                (
                    "source_path".into(),
                    Value::String(
                        "/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{x}/fixture.xml".into(),
                    ),
                ),
            ]),
        };
        let parsed = parse_wlan_profile(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)).as_ref(),
        )
        .unwrap();
        let encoded = serde_json::to_string(&parsed.artifacts[0].artifact).unwrap();
        assert!(encoded.contains("Fixture WiFi"));
        assert!(encoded.contains("WPA2PSK"));
        assert_eq!(
            parsed.artifacts[0].artifact.attributes["mac_randomization_seed_raw"],
            "18446744073709551615"
        );
        assert!(!encoded.contains("NEVER-EMIT-WLAN-SECRET"));
        assert!(!encoded.contains("keyMaterial"));
    }
}
