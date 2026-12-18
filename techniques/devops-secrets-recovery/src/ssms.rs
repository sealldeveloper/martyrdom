//! Offline SQL Server Management Studio (`SqlStudio.bin`) MS-NRBF / .NET BinaryFormatter
//! parser and Windows DPAPI credential recovery.

use crate::{
    DbConnectionRecord, DecryptionStatus, InputMessage, PluginError, RecoveryConfig, check,
    dpapi::{DpapiPasswordResult, MasterKeyStore, try_decrypt_dpapi_b64_password},
};
use std::{collections::HashMap, sync::atomic::AtomicBool};
use zeroize::Zeroizing;

const MAX_NRBF_RECORDS: usize = 500_000;
const MAX_NRBF_STRING_BYTES: usize = 256 * 1024;
const MAX_NRBF_MEMBERS: usize = 4_096;
const MAX_NRBF_ARRAY_LEN: usize = 100_000;
const MAX_NRBF_DEPTH: usize = 64;

#[derive(Default)]
pub struct SsmsParseResult {
    pub connections: Vec<DbConnectionRecord>,
    pub warnings: u64,
}

#[derive(Default)]
struct SsmsConnectionRaw {
    host: Option<String>,
    username: Option<String>,
    auth_type: Option<String>,
    encrypted_password: Option<Zeroizing<String>>,
}

/// Parse SSMS `SqlStudio.bin` (MS-NRBF / .NET BinaryFormatter stream) and decrypt
/// `EncryptedPassword` DPAPI blobs when a matching same-user DPAPI master key companion
/// and ephemeral unlock material are supplied.
pub fn parse_ssms_sqlstudio(
    bytes: &[u8],
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<SsmsParseResult, PluginError> {
    check(cancelled)?;
    validate_nrbf_header(bytes)?;

    let mut masterkeys = MasterKeyStore::from_input(input, source)?;
    let raw_connections = extract_ssms_connections(bytes, max_records, cancelled)?;

    let mut result = SsmsParseResult::default();
    for raw in raw_connections {
        check(cancelled)?;
        if result.connections.len() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }

        let auth_type = raw.auth_type.as_deref().map(normalize_auth_type);

        let (status, password, has_saved_password, master_key_guid, method) =
            match raw.encrypted_password {
                Some(enc_b64) if !enc_b64.trim().is_empty() => {
                    match try_decrypt_dpapi_b64_password(
                        enc_b64.as_str(),
                        config,
                        &mut masterkeys,
                        cancelled,
                    )? {
                        DpapiPasswordResult::Decrypted {
                            password,
                            master_key_guid,
                        } => (
                            DecryptionStatus::Decrypted,
                            Some(password),
                            true,
                            Some(master_key_guid),
                            Some("windows_dpapi"),
                        ),
                        DpapiPasswordResult::Locked { master_key_guid } => (
                            DecryptionStatus::Locked,
                            None,
                            true,
                            Some(master_key_guid),
                            None,
                        ),
                        DpapiPasswordResult::Failed { master_key_guid } => {
                            result.warnings += 1;
                            (
                                DecryptionStatus::DecryptionFailed,
                                None,
                                true,
                                master_key_guid,
                                None,
                            )
                        }
                        DpapiPasswordResult::Empty { master_key_guid } => (
                            DecryptionStatus::NoPassword,
                            None,
                            false,
                            Some(master_key_guid),
                            None,
                        ),
                    }
                }
                _ => (DecryptionStatus::NoPassword, None, false, None, None),
            };

        result.connections.push(DbConnectionRecord {
            client: "SSMS",
            decryption_status: status,
            host: raw.host,
            username: raw.username,
            auth_type,
            password,
            has_saved_password,
            master_key_guid,
            decryption_method: method,
        });
    }

    Ok(result)
}

fn validate_nrbf_header(bytes: &[u8]) -> Result<(), PluginError> {
    if bytes.len() < 17 || bytes[0] != 0x00 {
        return Err(PluginError::Malformed);
    }
    let major = i32::from_le_bytes(bytes[9..13].try_into().map_err(|_| PluginError::Malformed)?);
    let minor = i32::from_le_bytes(bytes[13..17].try_into().map_err(|_| PluginError::Malformed)?);
    if major != 1 || minor != 0 {
        return Err(PluginError::Malformed);
    }
    Ok(())
}

#[derive(Clone, Debug)]
enum MemberType {
    Primitive(u8),
    String,
    Object,
    SystemClass,
    Class,
    ObjectArray,
    StringArray,
    PrimitiveArray,
}

#[derive(Clone)]
struct ClassMeta {
    member_names: Vec<String>,
    member_types: Vec<MemberType>,
}

#[derive(Clone)]
enum FieldVal {
    Str(String),
    Int(i64),
    Ref(i32),
    Null,
}

struct ParsedClassObject {
    fields: Vec<(String, FieldVal)>,
}

struct NrbfParser<'a> {
    data: &'a [u8],
    pos: usize,
    records_read: usize,
    classes: HashMap<i32, ClassMeta>,
    strings_by_id: HashMap<i32, String>,
    ordered_tokens: Vec<Token>,
    objects: Vec<ParsedClassObject>,
}

enum Token {
    Str(String),
    Int(i64),
    Ref(i32),
}

impl<'a> NrbfParser<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            records_read: 0,
            classes: HashMap::new(),
            strings_by_id: HashMap::new(),
            ordered_tokens: Vec::new(),
            objects: Vec::new(),
        }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_i32(&mut self) -> Option<i32> {
        let b = self.read_bytes(4)?;
        Some(i32::from_le_bytes(b.try_into().ok()?))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let b = self.read_bytes(4)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }

    fn read_i64(&mut self) -> Option<i64> {
        let b = self.read_bytes(8)?;
        Some(i64::from_le_bytes(b.try_into().ok()?))
    }

    fn read_7bit_len(&mut self) -> Option<usize> {
        let mut result: usize = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let b = self.read_u8()?;
            result |= usize::from(b & 0x7f).checked_shl(shift)?;
            if (b & 0x80) == 0 {
                return Some(result);
            }
            shift += 7;
        }
        None
    }

    fn read_lp_string(&mut self) -> Option<String> {
        let len = self.read_7bit_len()?;
        if len > MAX_NRBF_STRING_BYTES {
            return None;
        }
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes).ok().map(ToOwned::to_owned)
    }

    fn read_primitive(&mut self, ptype: u8) -> Option<FieldVal> {
        match ptype {
            // Boolean
            1 => Some(FieldVal::Int(i64::from(self.read_u8()?))),
            // Byte
            2 => Some(FieldVal::Int(i64::from(self.read_u8()?))),
            // Char (UTF-8 encoded char in MS-NRBF)
            3 => {
                let first = self.read_u8()?;
                let extra = if first & 0x80 == 0 {
                    0
                } else if first & 0xE0 == 0xC0 {
                    1
                } else if first & 0xF0 == 0xE0 {
                    2
                } else {
                    3
                };
                self.read_bytes(extra)?;
                Some(FieldVal::Null)
            }
            // Decimal (LengthPrefixedString)
            5 => Some(FieldVal::Str(self.read_lp_string()?)),
            // Double
            6 => {
                self.read_bytes(8)?;
                Some(FieldVal::Null)
            }
            // Int16
            7 => {
                let b = self.read_bytes(2)?;
                Some(FieldVal::Int(i64::from(i16::from_le_bytes(
                    b.try_into().ok()?,
                ))))
            }
            // Int32
            8 => Some(FieldVal::Int(i64::from(self.read_i32()?))),
            // Int64
            9 => Some(FieldVal::Int(self.read_i64()?)),
            // SByte
            10 => Some(FieldVal::Int(i64::from(self.read_u8()? as i8))),
            // Single
            11 => {
                self.read_bytes(4)?;
                Some(FieldVal::Null)
            }
            // TimeSpan / DateTime (8 bytes)
            12 | 13 => Some(FieldVal::Int(self.read_i64()?)),
            // UInt16
            14 => {
                let b = self.read_bytes(2)?;
                Some(FieldVal::Int(i64::from(u16::from_le_bytes(
                    b.try_into().ok()?,
                ))))
            }
            // UInt32
            15 => Some(FieldVal::Int(i64::from(self.read_u32()?))),
            // UInt64
            16 => {
                let b = self.read_bytes(8)?;
                Some(FieldVal::Int(u64::from_le_bytes(b.try_into().ok()?) as i64))
            }
            // Null
            17 => Some(FieldVal::Null),
            // String
            18 => Some(FieldVal::Str(self.read_lp_string()?)),
            _ => None,
        }
    }

    fn read_member_type_info(&mut self, count: usize) -> Option<Vec<MemberType>> {
        let mut raw_types = Vec::with_capacity(count);
        for _ in 0..count {
            raw_types.push(self.read_u8()?);
        }
        let mut out = Vec::with_capacity(count);
        for bt in raw_types {
            match bt {
                // Primitive
                0 => {
                    let ptype = self.read_u8()?;
                    out.push(MemberType::Primitive(ptype));
                }
                // String
                1 => out.push(MemberType::String),
                // Object
                2 => out.push(MemberType::Object),
                // SystemClass
                3 => {
                    let _class_name = self.read_lp_string()?;
                    out.push(MemberType::SystemClass);
                }
                // Class
                4 => {
                    let _class_name = self.read_lp_string()?;
                    let _lib_id = self.read_i32()?;
                    out.push(MemberType::Class);
                }
                // ObjectArray
                5 => out.push(MemberType::ObjectArray),
                // StringArray
                6 => out.push(MemberType::StringArray),
                // PrimitiveArray
                7 => {
                    let _ptype = self.read_u8()?;
                    out.push(MemberType::PrimitiveArray);
                }
                _ => return None,
            }
        }
        Some(out)
    }

    fn read_member_value(
        &mut self,
        mtype: &MemberType,
        depth: usize,
        cancelled: &AtomicBool,
    ) -> Result<Option<FieldVal>, PluginError> {
        check(cancelled)?;
        if depth >= MAX_NRBF_DEPTH {
            return Ok(None);
        }
        match mtype {
            MemberType::Primitive(ptype) => Ok(self.read_primitive(*ptype)),
            MemberType::String
            | MemberType::Object
            | MemberType::SystemClass
            | MemberType::Class
            | MemberType::ObjectArray
            | MemberType::StringArray
            | MemberType::PrimitiveArray => self.read_record_value(depth + 1, cancelled),
        }
    }

    fn read_record_value(
        &mut self,
        depth: usize,
        cancelled: &AtomicBool,
    ) -> Result<Option<FieldVal>, PluginError> {
        check(cancelled)?;
        if depth >= MAX_NRBF_DEPTH || self.records_read >= MAX_NRBF_RECORDS {
            return Ok(None);
        }
        let Some(tag) = self.read_u8() else {
            return Ok(None);
        };
        self.records_read += 1;

        match tag {
            // SerializedStreamHeader
            0x00 => {
                if self.read_bytes(16).is_none() {
                    return Ok(None);
                }
                Ok(Some(FieldVal::Null))
            }
            // BinaryLibrary
            0x0C => {
                if self.read_i32().is_none() || self.read_lp_string().is_none() {
                    return Ok(None);
                }
                // Transparent metadata record; read the actual following value if called inline.
                if depth > 0 {
                    self.read_record_value(depth + 1, cancelled)
                } else {
                    Ok(Some(FieldVal::Null))
                }
            }
            // BinaryObjectString
            0x06 => {
                let Some(obj_id) = self.read_i32() else {
                    return Ok(None);
                };
                let Some(s) = self.read_lp_string() else {
                    return Ok(None);
                };
                self.strings_by_id.insert(obj_id, s.clone());
                self.ordered_tokens.push(Token::Str(s.clone()));
                Ok(Some(FieldVal::Str(s)))
            }
            // MemberPrimitiveTyped
            0x08 => {
                let Some(ptype) = self.read_u8() else {
                    return Ok(None);
                };
                let Some(val) = self.read_primitive(ptype) else {
                    return Ok(None);
                };
                match &val {
                    FieldVal::Str(s) => self.ordered_tokens.push(Token::Str(s.clone())),
                    FieldVal::Int(n) => self.ordered_tokens.push(Token::Int(*n)),
                    _ => {}
                }
                Ok(Some(val))
            }
            // MemberReference
            0x09 => {
                let Some(id_ref) = self.read_i32() else {
                    return Ok(None);
                };
                self.ordered_tokens.push(Token::Ref(id_ref));
                Ok(Some(FieldVal::Ref(id_ref)))
            }
            // ObjectNull
            0x0A => Ok(Some(FieldVal::Null)),
            // ObjectNullMultiple256
            0x0D => {
                let _ = self.read_u8();
                Ok(Some(FieldVal::Null))
            }
            // ObjectNullMultiple
            0x0E => {
                let _ = self.read_i32();
                Ok(Some(FieldVal::Null))
            }
            // MessageEnd
            0x0B => Ok(None),
            // SystemClassWithMembersAndTypes (0x04) / ClassWithMembersAndTypes (0x05)
            0x04 | 0x05 => {
                let Some(obj_id) = self.read_i32() else {
                    return Ok(None);
                };
                let Some(_name) = self.read_lp_string() else {
                    return Ok(None);
                };
                let Some(member_count_i32) = self.read_i32() else {
                    return Ok(None);
                };
                if member_count_i32 < 0 || member_count_i32 as usize > MAX_NRBF_MEMBERS {
                    return Ok(None);
                }
                let member_count = member_count_i32 as usize;
                let mut member_names = Vec::with_capacity(member_count);
                for _ in 0..member_count {
                    let Some(mn) = self.read_lp_string() else {
                        return Ok(None);
                    };
                    member_names.push(mn);
                }
                let Some(member_types) = self.read_member_type_info(member_count) else {
                    return Ok(None);
                };
                if tag == 0x05 && self.read_i32().is_none() {
                    return Ok(None);
                }
                let meta = ClassMeta {
                    member_names,
                    member_types,
                };
                self.classes.insert(obj_id, meta.clone());
                self.read_class_members(&meta, depth + 1, cancelled)?;
                Ok(Some(FieldVal::Null))
            }
            // ClassWithId
            0x01 => {
                let Some(_obj_id) = self.read_i32() else {
                    return Ok(None);
                };
                let Some(metadata_id) = self.read_i32() else {
                    return Ok(None);
                };
                let Some(meta) = self.classes.get(&metadata_id).cloned() else {
                    return Ok(None);
                };
                self.read_class_members(&meta, depth + 1, cancelled)?;
                Ok(Some(FieldVal::Null))
            }
            // ArraySinglePrimitive
            0x0F => {
                let Some(_obj_id) = self.read_i32() else {
                    return Ok(None);
                };
                let Some(len_i32) = self.read_i32() else {
                    return Ok(None);
                };
                let Some(ptype) = self.read_u8() else {
                    return Ok(None);
                };
                if len_i32 < 0 || len_i32 as usize > MAX_NRBF_ARRAY_LEN {
                    return Ok(None);
                }
                for _ in 0..len_i32 {
                    check(cancelled)?;
                    if self.read_primitive(ptype).is_none() {
                        return Ok(None);
                    }
                }
                Ok(Some(FieldVal::Null))
            }
            // ArraySingleObject (0x10) / ArraySingleString (0x11)
            0x10 | 0x11 => {
                let Some(_obj_id) = self.read_i32() else {
                    return Ok(None);
                };
                let Some(len_i32) = self.read_i32() else {
                    return Ok(None);
                };
                if len_i32 < 0 || len_i32 as usize > MAX_NRBF_ARRAY_LEN {
                    return Ok(None);
                }
                let mut remaining = len_i32 as usize;
                while remaining > 0 {
                    check(cancelled)?;
                    let Some(&peek) = self.data.get(self.pos) else {
                        return Ok(None);
                    };
                    if peek == 0x0D {
                        self.pos += 1;
                        let Some(cnt) = self.read_u8() else {
                            return Ok(None);
                        };
                        remaining = remaining.saturating_sub(usize::from(cnt));
                        continue;
                    }
                    if peek == 0x0E {
                        self.pos += 1;
                        let Some(cnt) = self.read_i32() else {
                            return Ok(None);
                        };
                        if cnt < 0 {
                            return Ok(None);
                        }
                        remaining = remaining.saturating_sub(cnt as usize);
                        continue;
                    }
                    if self.read_record_value(depth + 1, cancelled)?.is_none() {
                        return Ok(None);
                    }
                    remaining -= 1;
                }
                Ok(Some(FieldVal::Null))
            }
            _ => Ok(None),
        }
    }

    fn read_class_members(
        &mut self,
        meta: &ClassMeta,
        depth: usize,
        cancelled: &AtomicBool,
    ) -> Result<(), PluginError> {
        let mut fields = Vec::with_capacity(meta.member_names.len());
        for (name, mtype) in meta.member_names.iter().zip(meta.member_types.iter()) {
            check(cancelled)?;
            let Some(val) = self.read_member_value(mtype, depth, cancelled)? else {
                break;
            };
            fields.push((name.clone(), val));
        }
        if !fields.is_empty() {
            self.objects.push(ParsedClassObject { fields });
        }
        Ok(())
    }

    fn parse_all(&mut self, cancelled: &AtomicBool) -> Result<(), PluginError> {
        while self.pos < self.data.len() && self.records_read < MAX_NRBF_RECORDS {
            check(cancelled)?;
            let before = self.pos;
            if self.read_record_value(0, cancelled)?.is_none() {
                break;
            }
            if self.pos <= before {
                break;
            }
        }
        Ok(())
    }
}

fn extract_ssms_connections(
    bytes: &[u8],
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<SsmsConnectionRaw>, PluginError> {
    let mut parser = NrbfParser::new(bytes);
    parser.parse_all(cancelled)?;

    let mut connections: Vec<SsmsConnectionRaw> = Vec::new();
    let mut seen_keys: Vec<(Option<String>, Option<String>, Option<String>)> = Vec::new();

    // 1. Structured MS-NRBF class objects (e.g. ServerConnectionItem / ConnectionInfo)
    for obj in &parser.objects {
        check(cancelled)?;
        let mut conn = SsmsConnectionRaw::default();
        let mut matched_any = false;

        for (raw_name, val) in &obj.fields {
            let norm = normalize_member_name(raw_name);
            let resolved_str = resolve_field_string(val, &parser.strings_by_id);
            match norm.as_str() {
                "servername" | "datasource" | "server" => {
                    if let Some(s) = resolved_str.filter(|s| !s.is_empty()) {
                        conn.host = Some(s);
                        matched_any = true;
                    }
                }
                "username" | "user" | "login" => {
                    if let Some(s) = resolved_str.filter(|s| !s.is_empty()) {
                        conn.username = Some(s);
                        matched_any = true;
                    }
                }
                "authenticationtype" | "authenticationmethod" | "authtype" => {
                    if let Some(s) = resolved_str.filter(|s| !s.is_empty()) {
                        conn.auth_type = Some(s);
                        matched_any = true;
                    }
                }
                "encryptedpassword" | "password" => {
                    if let Some(s) = resolved_str.filter(|s| !s.is_empty()) {
                        conn.encrypted_password = Some(Zeroizing::new(s));
                        matched_any = true;
                    }
                }
                _ => {}
            }
        }

        if matched_any && (conn.host.is_some() || conn.encrypted_password.is_some()) {
            push_unique_connection(conn, max_records, &mut seen_keys, &mut connections)?;
        }
    }

    // 2. Sequential BinaryObjectString / token key-value pairs (Hashtable/Dictionary/MRU format)
    let resolved_tokens: Vec<String> = parser
        .ordered_tokens
        .iter()
        .filter_map(|t| match t {
            Token::Str(s) => Some(s.clone()),
            Token::Int(n) => Some(n.to_string()),
            Token::Ref(id) => parser.strings_by_id.get(id).cloned(),
        })
        .collect();
    collect_kv_token_connections(&resolved_tokens, max_records, &mut seen_keys, &mut connections)?;

    // 3. Bounded fallback BinaryObjectString (0x06) scanner for tail bytes if the structured
    //    parser stopped before EOF on an extended MS-NRBF record (e.g. complex BinaryArray).
    if parser.pos < bytes.len() {
        let scanned = scan_binary_object_strings(&bytes[parser.pos..], cancelled)?;
        collect_kv_token_connections(&scanned, max_records, &mut seen_keys, &mut connections)?;
    }

    Ok(connections)
}

fn collect_kv_token_connections(
    tokens: &[String],
    max_records: usize,
    seen_keys: &mut Vec<(Option<String>, Option<String>, Option<String>)>,
    connections: &mut Vec<SsmsConnectionRaw>,
) -> Result<(), PluginError> {
    let mut current = SsmsConnectionRaw::default();
    let mut has_data = false;
    let mut i = 0usize;

    while i < tokens.len() {
        let key = normalize_member_name(&tokens[i]);
        let next_val = tokens.get(i + 1).map(|s| s.trim()).filter(|s| !s.is_empty());

        match key.as_str() {
            "servername" => {
                if let Some(val) = next_val
                    && !is_ssms_field_keyword(val)
                {
                    if has_data && current.host.is_some() {
                        push_unique_connection(
                            std::mem::take(&mut current),
                            max_records,
                            seen_keys,
                            connections,
                        )?;
                    }
                    current.host = Some(val.to_owned());
                    has_data = true;
                    i += 2;
                    continue;
                }
            }
            "username" => {
                if let Some(val) = next_val
                    && !is_ssms_field_keyword(val)
                {
                    current.username = Some(val.to_owned());
                    has_data = true;
                    i += 2;
                    continue;
                }
            }
            "authenticationtype" => {
                if let Some(val) = next_val
                    && !is_ssms_field_keyword(val)
                {
                    current.auth_type = Some(val.to_owned());
                    has_data = true;
                    i += 2;
                    continue;
                }
            }
            "encryptedpassword" => {
                if let Some(val) = next_val
                    && !is_ssms_field_keyword(val)
                {
                    current.encrypted_password = Some(Zeroizing::new(val.to_owned()));
                    has_data = true;
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if has_data && (current.host.is_some() || current.encrypted_password.is_some()) {
        push_unique_connection(current, max_records, seen_keys, connections)?;
    }

    Ok(())
}

/// Bounded safe scanner for MS-NRBF `BinaryObjectString` (`0x06`, `objectId: i32`, 7-bit len, UTF-8)
/// records when a stream contains extended record types mid-file.
fn scan_binary_object_strings(
    slice: &[u8],
    cancelled: &AtomicBool,
) -> Result<Vec<String>, PluginError> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut steps = 0usize;

    while i + 6 < slice.len() && steps < MAX_NRBF_RECORDS {
        if steps.is_multiple_of(4096) {
            check(cancelled)?;
        }
        steps += 1;

        if slice[i] == 0x06 {
            let obj_id = i32::from_le_bytes([slice[i + 1], slice[i + 2], slice[i + 3], slice[i + 4]]);
            if obj_id > 0
                && let Some((len, len_bytes)) = decode_7bit_at(slice, i + 5)
                && len > 0
                && len <= MAX_NRBF_STRING_BYTES
            {
                let str_start = i + 5 + len_bytes;
                if let Some(str_end) = str_start.checked_add(len)
                    && str_end <= slice.len()
                    && let Ok(s) = std::str::from_utf8(&slice[str_start..str_end])
                    && !s.chars().any(|c| c.is_control() && c != '\r' && c != '\n' && c != '\t')
                {
                    out.push(s.to_owned());
                    i = str_end;
                    continue;
                }
            }
        }
        i += 1;
    }

    Ok(out)
}

fn decode_7bit_at(data: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut result: usize = 0;
    let mut shift: u32 = 0;
    for offset in 0..5 {
        let b = *data.get(start + offset)?;
        result |= usize::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some((result, offset + 1));
        }
        shift += 7;
    }
    None
}

fn push_unique_connection(
    conn: SsmsConnectionRaw,
    max_records: usize,
    seen_keys: &mut Vec<(Option<String>, Option<String>, Option<String>)>,
    connections: &mut Vec<SsmsConnectionRaw>,
) -> Result<(), PluginError> {
    let dedup_key = (
        conn.host.clone(),
        conn.username.clone(),
        conn.auth_type.clone(),
    );
    if seen_keys.contains(&dedup_key) {
        return Ok(());
    }
    if connections.len() >= max_records {
        return Err(PluginError::RecordLimit(max_records));
    }
    seen_keys.push(dedup_key);
    connections.push(conn);
    Ok(())
}

fn resolve_field_string(val: &FieldVal, strings: &HashMap<i32, String>) -> Option<String> {
    match val {
        FieldVal::Str(s) => Some(s.trim().to_owned()),
        FieldVal::Int(n) => Some(n.to_string()),
        FieldVal::Ref(id) => strings.get(id).map(|s| s.trim().to_owned()),
        FieldVal::Null => None,
    }
}

fn normalize_member_name(raw: &str) -> String {
    let trimmed = raw.trim();
    // Strip C# auto-property backing field format `<ServerName>k__BackingField`
    let inner = if let Some(rest) = trimmed.strip_prefix('<')
        && let Some(end) = rest.find('>')
    {
        &rest[..end]
    } else {
        trimmed
    };
    // Strip optional `m_` or leading `_` prefix
    let inner = inner
        .strip_prefix("m_")
        .or_else(|| inner.strip_prefix('_'))
        .unwrap_or(inner);
    inner.to_ascii_lowercase()
}

fn is_ssms_field_keyword(val: &str) -> bool {
    matches!(
        normalize_member_name(val).as_str(),
        "servername" | "username" | "authenticationtype" | "encryptedpassword" | "password"
    )
}

fn normalize_auth_type(raw: &str) -> String {
    match raw.trim() {
        "0" => "WindowsAuthentication".into(),
        "1" => "SqlPassword".into(),
        "2" => "ActiveDirectoryPassword".into(),
        "3" => "ActiveDirectoryIntegrated".into(),
        "4" => "ActiveDirectoryInteractive".into(),
        other => other.to_owned(),
    }
}
