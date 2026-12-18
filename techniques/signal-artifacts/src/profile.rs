//! Presence-only Signal Desktop config inventory. Never copy key material,
//! unknown JSON values, source paths or the original document to an artifact.
use std::collections::HashSet;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::json;
use crate::{Context, Error, Input, emit};

pub const MAX_CONFIG_BYTES: u64 = (i64::MAX - 1) as u64;

// source_path is path attribution supplied by the coordinator, not proof that
// Signal authored the file. Never use this string as a path to open.
pub fn is_native_profile(input: &Input) -> bool {
    let Some(original) = input.metadata.get("source_path").and_then(|v| v.as_str()) else { return false };
    if original.len() > crate::model::MAX_TEXT || original.chars().any(char::is_control) { return false; }
    // A backslash is a valid character in a Unix filename, not a path separator.
    // Accept Windows separators only for explicit drive-rooted native paths.
    let drive_rooted = original.as_bytes().get(1) == Some(&b':')
        && original.as_bytes().first().is_some_and(u8::is_ascii_alphabetic);
    if original.contains('\\') && !drive_rooted { return false; }
    let path = original.replace('\\', "/");
    let has_drive = path.len() >= 2 && path.as_bytes()[0].is_ascii_alphabetic() && path.as_bytes()[1] == b':';
    let path = if has_drive { &path[2..] } else { &path };
    // The coordinator also reports directory/image evidence paths relative to
    // the source root. An optional leading '/' is therefore accepted, but no
    // other prefix can precede Users/<user> or home/<user>.
    if path.starts_with("//") || path.contains("//") || path.contains(':') || (has_drive && !path.starts_with('/')) { return false; }
    let parts: Vec<_> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
    if parts.iter().any(|p| p.is_empty() || matches!(*p,"."|".."|"__MACOSX") || p.starts_with("._")) { return false; }
    let win = matches!(parts.as_slice(),[root,user,appdata,roaming,signal,config]
        if root.eq_ignore_ascii_case("Users") && !user.is_empty()
        && appdata.eq_ignore_ascii_case("AppData") && roaming.eq_ignore_ascii_case("Roaming")
        && signal.eq_ignore_ascii_case("Signal") && config.eq_ignore_ascii_case("config.json"));
    let mac = matches!(parts.as_slice(),["Users",_,"Library","Application Support","Signal","config.json"]);
    let linux = matches!(parts.as_slice(),["home",_,".config","Signal","config.json"]);
    win || (!has_drive && (mac || linux))
}

#[derive(Default)]
struct Fields { key: bool, encrypted_key: bool, duplicate: bool }
struct FieldsVisitor;
impl<'de> Visitor<'de> for FieldsVisitor {
    type Value = Fields;
    fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result { f.write_str("a JSON object") }
    fn visit_map<M:MapAccess<'de>>(self,mut map:M)->Result<Fields,M::Error> {
        let mut seen = HashSet::new();
        let mut fields = Fields::default();
        while let Some(name) = map.next_key::<String>()? {
            if !seen.insert(name.clone()) { fields.duplicate = true; }
            // JSON values are skipped without constructing value strings or
            // objects: even a legacy plaintext key is never copied to output.
            if name == "key" { fields.key = true; }
            if name == "encryptedKey" { fields.encrypted_key = true; }
            map.next_value::<IgnoredAny>()?;
        }
        Ok(fields)
    }
}

pub fn parse(c:&mut Context,bytes:&[u8])->Result<(),Error> {
    c.guard.check()?;
    let mut deserializer=serde_json::Deserializer::from_slice(bytes);
    let fields=match deserializer.deserialize_map(FieldsVisitor).and_then(|fields| { deserializer.end()?; Ok(fields) }) {
        Ok(fields)=>fields,
        Err(_)=>{
            c.warn("MALFORMED_SIGNAL_CONFIG","The supplied Signal config is not a supported JSON object; no key fields were inventoried.")?;
            return Ok(());
        }
    };
    if fields.duplicate {
        c.warn("AMBIGUOUS_SIGNAL_CONFIG","Duplicate top-level fields; key-field presence was not inventoried.")?;
        return Ok(());
    }
    let presence=match (fields.key,fields.encrypted_key) {
        (true,true)=>"both_fields_present",
        (true,false)=>"key_field_present",
        (false,true)=>"encrypted_key_field_present",
        (false,false)=>{
            c.warn("NO_SIGNAL_KEY_FIELD","No recognized database-key field; this does not establish Signal use.")?;
            return Ok(());
        }
    };
    c.record()?;
    emit(c,"signal","app.signal_profile","$config",json!({
        "state":"field_presence_only",
        "database_key_field_presence":presence,
        "key_material_assessed":false
    }),None)
}
