use roxmltree::{Document, Node, ParsingOptions};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    fs::{self, OpenOptions},
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub const ID: &str = "org.martyrdom.windows.wifi";
pub const MAX_BYTES: usize = (isize::MAX - 1) as usize;
const WLAN_NS: &str = "http://www.microsoft.com/networking/WLAN/profile/v1";

fn check(cancelled: &AtomicBool) -> Result<(), &'static str> {
    if cancelled.load(Ordering::Relaxed) {
        Err("cancelled")
    } else {
        Ok(())
    }
}

/// Read only a coordinator-staged, regular file. Final-component symlinks are
/// rejected; callers must also keep ancestor directories private and immutable.
pub fn audit_file(
    path: &Path,
    source: &str,
    object: Option<&Value>,
    cancelled: &AtomicBool,
) -> Result<Value, &'static str> {
    audit_file_limited(path, source, object, cancelled, MAX_BYTES)
}

pub fn audit_file_limited(
    path: &Path,
    source: &str,
    object: Option<&Value>,
    cancelled: &AtomicBool,
    limit: usize,
) -> Result<Value, &'static str> {
    check(cancelled)?;
    if limit == 0 || limit > MAX_BYTES {
        return Err("invalid input limit");
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| "cannot stat staged input")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("input must be a regular non-symlink file");
    }
    if metadata.len() > limit as u64 {
        return Err("input byte limit exceeded");
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| "cannot open staged input")?;
    let opened = file.metadata().map_err(|_| "cannot stat opened input")?;
    if !opened.is_file() {
        return Err("opened input is not regular");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.dev() != opened.dev() || metadata.ino() != opened.ino() {
            return Err("input changed during open");
        }
    }
    let prealloc = usize::try_from(opened.len()).unwrap_or(0).min(limit);
    let mut bytes = Vec::with_capacity(prealloc);
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read staged input")?;
    if bytes.len() > limit || bytes.len() as u64 != opened.len() {
        return Err("input grew, shrank, or exceeded limit");
    }
    audit_bytes(&bytes, source, object, cancelled)
}

pub fn audit_bytes(
    bytes: &[u8],
    source: &str,
    object: Option<&Value>,
    cancelled: &AtomicBool,
) -> Result<Value, &'static str> {
    check(cancelled)?;
    if bytes.len() > MAX_BYTES {
        return Err("input byte limit exceeded");
    }
    if source.len() > 4096 || source.chars().any(char::is_control) {
        return Err("invalid source provenance");
    }
    let text = decode(bytes)?;
    let doc = Document::parse_with_options(
        &text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 8192,
        },
    )
    .map_err(|_| "invalid or excessive XML")?;
    check(cancelled)?;
    let root = doc.root_element();
    if root.tag_name().name() != "WLANProfile" || root.tag_name().namespace() != Some(WLAN_NS) {
        return Err("not a supported Windows WLAN profile");
    }
    if root
        .descendants()
        .any(|node| node.ancestors().take(33).count() > 32)
    {
        return Err("XML depth limit exceeded");
    }
    let ssid_config = child(root, "SSIDConfig")?;
    let ssid = ssid_config
        .map(|node| child(node, "SSID"))
        .transpose()?
        .flatten();
    let msm = child(root, "MSM")?;
    let security = msm
        .map(|node| child(node, "security"))
        .transpose()?
        .flatten();
    let auth = security
        .map(|node| child(node, "authEncryption"))
        .transpose()?
        .flatten();
    let shared = security
        .map(|node| child(node, "sharedKey"))
        .transpose()?
        .flatten();
    let mut fields = serde_json::Map::new();
    for (key, parent, tag) in [
        ("profileName", Some(root), "name"),
        ("ssidName", ssid, "name"),
        ("ssidHex", ssid, "hex"),
        ("connectionType", Some(root), "connectionType"),
        ("connectionMode", Some(root), "connectionMode"),
        ("authentication", auth, "authentication"),
        ("encryption", auth, "encryption"),
        ("useOneX", auth, "useOneX"),
        ("keyType", shared, "keyType"),
        ("keyProtected", shared, "protected"),
    ] {
        let value = parent
            .map(|node| text_field(node, tag))
            .transpose()?
            .flatten();
        fields.insert(key.into(), value.map(Value::String).unwrap_or(Value::Null));
    }
    // Never read or serialize keyMaterial text. Presence is not proof of DPAPI
    // compatibility, recoverability, a plaintext password, or a live connection.
    fields.insert(
        "keyMaterialPresent".into(),
        json!(
            shared
                .map(|node| child(node, "keyMaterial"))
                .transpose()?
                .flatten()
                .is_some()
        ),
    );
    fields.insert("secretMaterialEmitted".into(), json!(false));
    fields.insert("profileAppliedOrConnected".into(), Value::Null);
    fields.insert(
        "limitations".into(),
        json!([
            "profile configuration only; no connection history or DPAPI decryption",
            "no cross-file or interface identity inference"
        ]),
    );
    check(cancelled)?;
    Ok(
        json!({"type":"network.wifi_profile", "category":"network", "sensitivity":"private",
        "attributes": fields,
        "provenance": {"source":source, "sourceObjectId":object,
            "parser":ID, "parserVersion":"martyrdom-windows-wifi/1",
            "format":"windows_wlan_profile_xml", "schemaVersion":"1",
            "locator":"WLANProfile", "byteOffset":0, "byteLength":bytes.len(),
            "sha256":format!("{:x}", Sha256::digest(bytes))}}),
    )
}

fn child<'a, 'input>(
    node: Node<'a, 'input>,
    name: &str,
) -> Result<Option<Node<'a, 'input>>, &'static str> {
    let mut matching = node.children().filter(|node| {
        node.is_element()
            && node.tag_name().name() == name
            && node.tag_name().namespace() == Some(WLAN_NS)
    });
    let first = matching.next();
    if matching.next().is_some() {
        return Err("ambiguous duplicate WLAN field");
    }
    Ok(first)
}

fn text_field(node: Node<'_, '_>, name: &str) -> Result<Option<String>, &'static str> {
    let Some(field) = child(node, name)? else {
        return Ok(None);
    };
    if field.children().any(|node| node.is_element()) {
        return Err("nested WLAN scalar field");
    }
    let value: String = field
        .children()
        .filter_map(|node| node.text().filter(|_| node.is_text()))
        .collect();
    if value.len() > 1024
        || value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return Err("WLAN scalar limit exceeded");
    }
    Ok(Some(value.trim().to_owned()))
}

fn decode(bytes: &[u8]) -> Result<Cow<'_, str>, &'static str> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        if bytes.len() % 2 != 0 {
            return Err("odd UTF-16 input length");
        }
        let little = bytes[0] == 0xff;
        let payload = &bytes[2..];
        let mut out = String::with_capacity(payload.len() / 2);
        let iter = payload.chunks_exact(2).map(|pair| {
            if little {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        });
        for decoded in char::decode_utf16(iter) {
            out.push(decoded.map_err(|_| "invalid UTF-16 input")?);
        }
        Ok(Cow::Owned(out))
    } else {
        std::str::from_utf8(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes))
            .map(Cow::Borrowed)
            .map_err(|_| "input must be UTF-8 or BOM-marked UTF-16")
    }
}
