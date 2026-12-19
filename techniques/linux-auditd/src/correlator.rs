//! Bounded multi-line Linux auditd event correlator and forensic enricher.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value, json};

use crate::{
    Artifact, Provenance,
    record::{
        AuditRecord, FieldValue, decode_audit_bytes, decode_audit_string, decode_proctitle,
        is_unset_sentinel, sanitize_text,
    },
    sockaddr::{DecodedSockaddr, decode_saddr_hex},
    syscalls::{resolve_arch, resolve_syscall},
    time::format_audit_timestamp,
};

const MAX_EVENT_TYPES_PER_GROUP: usize = 64;
const MAX_PATHS_PER_EVENT: usize = 256;
const MAX_EXECVE_ARGS: usize = 512;
const MAX_ARG_CHUNKS: usize = 256;
const MAX_SINGLE_ARG_BYTES: usize = 8 * 1024;
const MAX_COMMAND_LINE_BYTES: usize = 16 * 1024;

const UNSET_U32_ID: u64 = u32::MAX as u64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventKey {
    pub node: Option<String>,
    pub epoch_secs: u64,
    pub millis: u16,
    pub serial: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathItem {
    pub item_index: Option<usize>,
    pub name: Option<String>,
    pub nametype: Option<String>,
    pub inode: Option<u64>,
    pub mode: Option<String>,
    pub ouid: Option<u64>,
}

#[derive(Debug, Clone)]
enum ExecveArg {
    Direct(Vec<u8>),
    Chunked {
        chunks: BTreeMap<usize, Vec<u8>>,
        total_bytes: usize,
    },
}

impl ExecveArg {
    fn assemble_bytes(&self) -> Vec<u8> {
        match self {
            Self::Direct(bytes) => bytes.clone(),
            Self::Chunked { chunks, .. } => {
                let mut out = Vec::new();
                for chunk in chunks.values() {
                    let room = MAX_SINGLE_ARG_BYTES.saturating_sub(out.len());
                    if room == 0 {
                        break;
                    }
                    let take = chunk.len().min(room);
                    out.extend_from_slice(&chunk[..take]);
                }
                out
            }
        }
    }
}

#[derive(Debug)]
struct OpenGroup {
    order_id: u64,
    key: EventKey,
    line_start: u64,
    line_end: u64,
    primary_type: Option<String>,
    event_types: Vec<String>,
    arch_raw: Option<String>,
    arch_enriched: Option<String>,
    syscall_number: Option<u64>,
    syscall_name_direct: Option<String>,
    syscall_enriched: Option<String>,
    pid: Option<u64>,
    ppid: Option<u64>,
    uid: Option<u64>,
    euid: Option<u64>,
    auid: Option<u64>,
    auid_unset: bool,
    gid: Option<u64>,
    exe: Option<String>,
    comm: Option<String>,
    execve_args: BTreeMap<usize, ExecveArg>,
    user_cmd: Option<String>,
    proctitle: Option<String>,
    cwd: Option<String>,
    paths: Vec<PathItem>,
    sockaddr: Option<DecodedSockaddr>,
    audit_key: Option<String>,
    success: Option<bool>,
    exit_code: Option<i64>,
    result: Option<String>,
    user_acct: Option<String>,
    terminal: Option<String>,
    tty_fallback: Option<String>,
    hostname: Option<String>,
    source_addr: Option<String>,
    op: Option<String>,
    bpf_prog_id: Option<u64>,
    avc_permissions: Vec<String>,
    scontext: Option<String>,
    tcontext: Option<String>,
    tclass: Option<String>,
    permissive: Option<u64>,
    avc_target_name: Option<String>,
    avc_target_inode: Option<u64>,
    service_unit: Option<String>,
    audit_enabled: Option<u64>,
}

impl OpenGroup {
    fn new(order_id: u64, key: EventKey, line_number: u64) -> Self {
        Self {
            order_id,
            key,
            line_start: line_number,
            line_end: line_number,
            primary_type: None,
            event_types: Vec::new(),
            arch_raw: None,
            arch_enriched: None,
            syscall_number: None,
            syscall_name_direct: None,
            syscall_enriched: None,
            pid: None,
            ppid: None,
            uid: None,
            euid: None,
            auid: None,
            auid_unset: false,
            gid: None,
            exe: None,
            comm: None,
            execve_args: BTreeMap::new(),
            user_cmd: None,
            proctitle: None,
            cwd: None,
            paths: Vec::new(),
            sockaddr: None,
            audit_key: None,
            success: None,
            exit_code: None,
            result: None,
            user_acct: None,
            terminal: None,
            tty_fallback: None,
            hostname: None,
            source_addr: None,
            op: None,
            bpf_prog_id: None,
            avc_permissions: Vec::new(),
            scontext: None,
            tcontext: None,
            tclass: None,
            permissive: None,
            avc_target_name: None,
            avc_target_inode: None,
            service_unit: None,
            audit_enabled: None,
        }
    }

    fn ingest(&mut self, record: AuditRecord) {
        if record.line_number < self.line_start {
            self.line_start = record.line_number;
        }
        if record.line_number > self.line_end {
            self.line_end = record.line_number;
        }

        if self.event_types.len() < MAX_EVENT_TYPES_PER_GROUP
            && !self.event_types.iter().any(|t| t == &record.record_type)
        {
            self.event_types.push(record.record_type.clone());
        }

        if !is_auxiliary_record_type(&record.record_type) && self.primary_type.is_none() {
            self.primary_type = Some(record.record_type.clone());
        }

        if let Some(ref verdict) = record.avc_verdict {
            if self.result.is_none() {
                self.result = Some(verdict.clone());
            }
            if self.success.is_none() {
                self.success = Some(verdict == "granted");
            }
        }
        if !record.avc_permissions.is_empty() && self.avc_permissions.is_empty() {
            self.avc_permissions = record.avc_permissions.clone();
        }

        match record.record_type.as_str() {
            "EXECVE" => self.ingest_execve(&record.fields),
            "PROCTITLE" => self.ingest_proctitle(&record.fields),
            "CWD" => self.ingest_cwd(&record.fields),
            "PATH" => self.ingest_path(&record.fields),
            "SOCKADDR" => self.ingest_sockaddr(&record.fields),
            "EOE" => {}
            _ => {
                self.ingest_general_fields(&record.record_type, &record.fields);
                if !record.nested_fields.is_empty() {
                    self.ingest_general_fields(&record.record_type, &record.nested_fields);
                }
            }
        }
    }

    fn ingest_execve(&mut self, fields: &[(String, FieldValue)]) {
        for (key, val) in fields {
            if key == "argc" || key.ends_with("_len") {
                continue;
            }
            if let Some(rest) = key.strip_prefix('a') {
                if let Some((idx_str, chunk_part)) = rest.split_once('[') {
                    let Some(chunk_str) = chunk_part.strip_suffix(']') else {
                        continue;
                    };
                    let (Ok(arg_idx), Ok(chunk_idx)) =
                        (idx_str.parse::<usize>(), chunk_str.parse::<usize>())
                    else {
                        continue;
                    };
                    if arg_idx >= MAX_EXECVE_ARGS || chunk_idx >= MAX_ARG_CHUNKS {
                        continue;
                    }
                    let mut decoded = decode_audit_bytes(val);
                    if decoded.len() > MAX_SINGLE_ARG_BYTES {
                        decoded.truncate(MAX_SINGLE_ARG_BYTES);
                    }
                    let entry =
                        self.execve_args
                            .entry(arg_idx)
                            .or_insert_with(|| ExecveArg::Chunked {
                                chunks: BTreeMap::new(),
                                total_bytes: 0,
                            });
                    if let ExecveArg::Chunked {
                        chunks,
                        total_bytes,
                    } = entry
                    {
                        if chunks.len() < MAX_ARG_CHUNKS && *total_bytes < MAX_SINGLE_ARG_BYTES {
                            let room = MAX_SINGLE_ARG_BYTES.saturating_sub(*total_bytes);
                            if decoded.len() > room {
                                decoded.truncate(room);
                            }
                            *total_bytes = total_bytes.saturating_add(decoded.len());
                            chunks.insert(chunk_idx, decoded);
                        }
                    }
                } else if let Ok(arg_idx) = rest.parse::<usize>() {
                    if arg_idx >= MAX_EXECVE_ARGS {
                        continue;
                    }
                    let mut decoded = decode_audit_bytes(val);
                    if decoded.len() > MAX_SINGLE_ARG_BYTES {
                        decoded.truncate(MAX_SINGLE_ARG_BYTES);
                    }
                    self.execve_args
                        .entry(arg_idx)
                        .or_insert(ExecveArg::Direct(decoded));
                }
            }
        }
    }

    fn ingest_proctitle(&mut self, fields: &[(String, FieldValue)]) {
        if self.proctitle.is_some() {
            return;
        }
        for (key, val) in fields {
            if key == "proctitle" {
                self.proctitle = decode_proctitle(val);
                break;
            }
        }
    }

    fn ingest_cwd(&mut self, fields: &[(String, FieldValue)]) {
        if self.cwd.is_some() {
            return;
        }
        for (key, val) in fields {
            if key == "cwd" {
                self.cwd = decode_audit_string(val);
                break;
            }
        }
    }

    fn ingest_path(&mut self, fields: &[(String, FieldValue)]) {
        if self.paths.len() >= MAX_PATHS_PER_EVENT {
            return;
        }
        let mut item = PathItem {
            item_index: None,
            name: None,
            nametype: None,
            inode: None,
            mode: None,
            ouid: None,
        };
        for (key, val) in fields {
            match key.as_str() {
                "item" => item.item_index = val.raw.parse::<usize>().ok(),
                "name" => item.name = decode_audit_string(val),
                "nametype" => {
                    if !is_unset_sentinel(&val.raw) {
                        item.nametype = Some(sanitize_text(&val.raw));
                    }
                }
                "inode" => item.inode = val.raw.parse::<u64>().ok(),
                "mode" => {
                    if !is_unset_sentinel(&val.raw) {
                        item.mode = Some(sanitize_text(&val.raw));
                    }
                }
                "ouid" => item.ouid = parse_uid_field(&val.raw),
                _ => {}
            }
        }
        if item.name.is_some()
            || item.nametype.is_some()
            || item.inode.is_some()
            || item.mode.is_some()
        {
            self.paths.push(item);
        }
    }

    fn ingest_sockaddr(&mut self, fields: &[(String, FieldValue)]) {
        if self.sockaddr.is_some() {
            return;
        }
        for (key, val) in fields {
            if key == "saddr" {
                if let Some(decoded) = decode_saddr_hex(&val.raw) {
                    self.sockaddr = Some(decoded);
                    break;
                }
            }
        }
    }

    fn ingest_general_fields(&mut self, record_type: &str, fields: &[(String, FieldValue)]) {
        let is_syscall_like = record_type == "SYSCALL" || record_type == "SECCOMP";
        let is_avc = record_type == "AVC" || record_type == "USER_AVC";

        for (key, val) in fields {
            match key.as_str() {
                "arch" if is_syscall_like || self.arch_raw.is_none() => {
                    if !is_unset_sentinel(&val.raw) {
                        self.arch_raw = Some(sanitize_text(&val.raw));
                    }
                }
                "ARCH" => {
                    if self.arch_enriched.is_none() && !is_unset_sentinel(&val.raw) {
                        self.arch_enriched = Some(sanitize_text(&val.raw));
                    }
                }
                "syscall" if is_syscall_like || self.syscall_number.is_none() => {
                    if let Ok(num) = val.raw.parse::<u64>() {
                        self.syscall_number = Some(num);
                    } else if !is_unset_sentinel(&val.raw) {
                        self.syscall_name_direct = Some(sanitize_text(&val.raw));
                    }
                }
                "SYSCALL" => {
                    if self.syscall_enriched.is_none() && !is_unset_sentinel(&val.raw) {
                        self.syscall_enriched = Some(sanitize_text(&val.raw));
                    }
                }
                "pid" => {
                    if self.pid.is_none() {
                        self.pid = val.raw.parse::<u64>().ok();
                    }
                }
                "ppid" => {
                    if self.ppid.is_none() {
                        self.ppid = val.raw.parse::<u64>().ok();
                    }
                }
                "uid" => {
                    if self.uid.is_none() {
                        self.uid = parse_uid_field(&val.raw);
                    }
                }
                "euid" => {
                    if self.euid.is_none() {
                        self.euid = parse_uid_field(&val.raw);
                    }
                }
                "auid" => {
                    if self.auid.is_none() && !self.auid_unset {
                        match parse_auid_field(&val.raw) {
                            AuidValue::Set(id) => self.auid = Some(id),
                            AuidValue::Unset => self.auid_unset = true,
                            AuidValue::Invalid => {}
                        }
                    }
                }
                "gid" => {
                    if self.gid.is_none() {
                        self.gid = parse_uid_field(&val.raw);
                    }
                }
                "exe" => {
                    if self.exe.is_none() {
                        self.exe = decode_audit_string(val);
                    }
                }
                "comm" => {
                    if self.comm.is_none() {
                        self.comm = decode_audit_string(val);
                    }
                }
                "cwd" => {
                    if self.cwd.is_none() {
                        self.cwd = decode_audit_string(val);
                    }
                }
                "cmd" => {
                    if self.user_cmd.is_none() {
                        self.user_cmd = decode_audit_string(val);
                    }
                }
                "key" => {
                    if self.audit_key.is_none() {
                        self.audit_key = decode_audit_string(val);
                    }
                }
                "success" => {
                    if self.success.is_none() {
                        match val.raw.as_str() {
                            "yes" | "1" | "true" => self.success = Some(true),
                            "no" | "0" | "false" => self.success = Some(false),
                            _ => {}
                        }
                    }
                }
                "exit" => {
                    if self.exit_code.is_none() {
                        self.exit_code = val.raw.parse::<i64>().ok();
                    }
                }
                "res" => {
                    if self.result.is_none() && !is_unset_sentinel(&val.raw) {
                        let cleaned = sanitize_text(&val.raw);
                        if self.success.is_none() {
                            match cleaned.as_str() {
                                "success" | "1" | "yes" => self.success = Some(true),
                                "failed" | "fail" | "0" | "no" => self.success = Some(false),
                                _ => {}
                            }
                        }
                        self.result = Some(cleaned);
                    }
                }
                "acct" => {
                    if self.user_acct.is_none() {
                        self.user_acct = decode_audit_string(val);
                    }
                }
                "terminal" => {
                    if self.terminal.is_none() {
                        self.terminal = decode_audit_string(val);
                    }
                }
                "tty" => {
                    if self.tty_fallback.is_none() {
                        self.tty_fallback = decode_audit_string(val);
                    }
                }
                "hostname" => {
                    if self.hostname.is_none() {
                        self.hostname = decode_audit_string(val);
                    }
                }
                "addr" => {
                    if self.source_addr.is_none() {
                        self.source_addr = decode_audit_string(val);
                    }
                }
                "op" => {
                    if self.op.is_none() {
                        self.op = decode_audit_string(val);
                    }
                }
                "prog-id" => {
                    if self.bpf_prog_id.is_none() {
                        self.bpf_prog_id = val.raw.parse::<u64>().ok();
                    }
                }
                "scontext" => {
                    if self.scontext.is_none() && !is_unset_sentinel(&val.raw) {
                        self.scontext = Some(sanitize_text(&val.raw));
                    }
                }
                "tcontext" => {
                    if self.tcontext.is_none() && !is_unset_sentinel(&val.raw) {
                        self.tcontext = Some(sanitize_text(&val.raw));
                    }
                }
                "tclass" => {
                    if self.tclass.is_none() && !is_unset_sentinel(&val.raw) {
                        self.tclass = Some(sanitize_text(&val.raw));
                    }
                }
                "permissive" => {
                    if self.permissive.is_none() {
                        self.permissive = val.raw.parse::<u64>().ok();
                    }
                }
                "name" if is_avc => {
                    if self.avc_target_name.is_none() {
                        self.avc_target_name = decode_audit_string(val);
                    }
                }
                "ino" if is_avc => {
                    if self.avc_target_inode.is_none() {
                        self.avc_target_inode = val.raw.parse::<u64>().ok();
                    }
                }
                "unit" => {
                    if self.service_unit.is_none() {
                        self.service_unit = decode_audit_string(val);
                    }
                }
                "audit_enabled" => {
                    if self.audit_enabled.is_none() {
                        self.audit_enabled = val.raw.parse::<u64>().ok();
                    }
                }
                _ => {}
            }
        }
    }

    fn reconstruct_command_line(&self) -> Option<String> {
        if !self.execve_args.is_empty() {
            let mut joined = String::new();
            for (idx, arg) in self.execve_args.values().enumerate() {
                if idx > 0 && joined.len() < MAX_COMMAND_LINE_BYTES {
                    joined.push(' ');
                }
                let bytes = arg.assemble_bytes();
                let text = sanitize_text(&String::from_utf8_lossy(&bytes));
                let room = MAX_COMMAND_LINE_BYTES.saturating_sub(joined.len());
                if room == 0 {
                    break;
                }
                if text.len() <= room {
                    joined.push_str(&text);
                } else {
                    let mut end = room;
                    while end > 0 && !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    joined.push_str(&text[..end]);
                    break;
                }
            }
            if !joined.is_empty() {
                return Some(joined);
            }
        }

        if let Some(ref cmd) = self.user_cmd {
            if !cmd.is_empty() {
                return Some(cmd.clone());
            }
        }

        self.proctitle.clone()
    }

    fn into_artifact(mut self, source: &str, input_id: &str, sha256: &str) -> Artifact {
        let timestamp = format_audit_timestamp(self.key.epoch_secs, self.key.millis);
        let raw_timestamp = format!("{}.{:03}", self.key.epoch_secs, self.key.millis);

        let primary_type = self
            .primary_type
            .clone()
            .or_else(|| self.event_types.first().cloned())
            .unwrap_or_else(|| "UNKNOWN".to_owned());

        let arch = self
            .arch_raw
            .as_deref()
            .and_then(|raw| {
                resolve_arch(raw)
                    .map(str::to_owned)
                    .or_else(|| self.arch_enriched.clone())
                    .or_else(|| Some(raw.to_owned()))
            })
            .or_else(|| self.arch_enriched.clone());

        let syscall = self
            .syscall_name_direct
            .clone()
            .or_else(|| {
                match (arch.as_deref(), self.syscall_number) {
                    (Some(a), Some(num)) => resolve_syscall(a, num).map(str::to_owned),
                    _ => None,
                }
            })
            .or_else(|| self.syscall_enriched.clone());

        let command_line = self.reconstruct_command_line();
        let terminal = self.terminal.clone().or_else(|| self.tty_fallback.clone());

        // Sort PATH items deterministically by `item` index when present.
        if self.paths.iter().any(|p| p.item_index.is_some()) {
            self.paths
                .sort_by_key(|p| p.item_index.unwrap_or(usize::MAX));
        }

        // If AVC targeted a file name and no PATH record already captured it, expose it in `paths`.
        if self.paths.is_empty() && self.avc_target_name.is_some() {
            self.paths.push(PathItem {
                item_index: None,
                name: self.avc_target_name.clone(),
                nametype: None,
                inode: self.avc_target_inode,
                mode: None,
                ouid: None,
            });
        }

        let paths_json: Vec<Value> = self
            .paths
            .iter()
            .map(|p| {
                let mut m = Map::new();
                m.insert("name".into(), opt_str(p.name.as_deref()));
                m.insert("nametype".into(), opt_str(p.nametype.as_deref()));
                m.insert("inode".into(), opt_u64(p.inode));
                m.insert("mode".into(), opt_str(p.mode.as_deref()));
                if let Some(ouid) = p.ouid {
                    m.insert("ouid".into(), json!(ouid));
                }
                Value::Object(m)
            })
            .collect();

        let (address_family, remote_ip, remote_port, unix_socket_path, netlink_pid, netlink_groups) =
            match self.sockaddr {
                Some(ref sa) => (
                    Some(sa.address_family.as_str()),
                    sa.remote_ip.as_deref(),
                    sa.remote_port,
                    sa.unix_socket_path.as_deref(),
                    sa.netlink_pid,
                    sa.netlink_groups,
                ),
                None => (None, None, None, None, None, None),
            };

        let mut attrs = Map::new();
        attrs.insert("timestamp".into(), opt_str(timestamp.as_deref()));
        attrs.insert("audit_serial".into(), json!(self.key.serial));
        attrs.insert("node".into(), opt_str(self.key.node.as_deref()));
        attrs.insert("primary_type".into(), json!(primary_type));
        attrs.insert("event_types".into(), json!(self.event_types));
        attrs.insert("syscall".into(), opt_str(syscall.as_deref()));
        attrs.insert("syscall_number".into(), opt_u64(self.syscall_number));
        attrs.insert("arch".into(), opt_str(arch.as_deref()));
        attrs.insert("pid".into(), opt_u64(self.pid));
        attrs.insert("ppid".into(), opt_u64(self.ppid));
        attrs.insert("uid".into(), opt_u64(self.uid));
        attrs.insert("euid".into(), opt_u64(self.euid));
        attrs.insert("auid".into(), opt_u64(self.auid));
        attrs.insert("auid_unset".into(), json!(self.auid_unset));
        attrs.insert("gid".into(), opt_u64(self.gid));
        attrs.insert("exe".into(), opt_str(self.exe.as_deref()));
        attrs.insert("comm".into(), opt_str(self.comm.as_deref()));
        attrs.insert("command_line".into(), opt_str(command_line.as_deref()));
        attrs.insert("cwd".into(), opt_str(self.cwd.as_deref()));
        attrs.insert("paths".into(), Value::Array(paths_json));
        attrs.insert("address_family".into(), opt_str(address_family));
        attrs.insert("remote_ip".into(), opt_str(remote_ip));
        attrs.insert(
            "remote_port".into(),
            remote_port.map_or(Value::Null, |p| json!(p)),
        );
        attrs.insert("unix_socket_path".into(), opt_str(unix_socket_path));
        attrs.insert("audit_key".into(), opt_str(self.audit_key.as_deref()));
        attrs.insert(
            "success".into(),
            self.success.map_or(Value::Null, Value::Bool),
        );
        attrs.insert(
            "exit_code".into(),
            self.exit_code.map_or(Value::Null, |c| json!(c)),
        );
        attrs.insert("result".into(), opt_str(self.result.as_deref()));
        attrs.insert("user_acct".into(), opt_str(self.user_acct.as_deref()));
        attrs.insert("terminal".into(), opt_str(terminal.as_deref()));
        attrs.insert("hostname".into(), opt_str(self.hostname.as_deref()));
        attrs.insert("source_addr".into(), opt_str(self.source_addr.as_deref()));
        attrs.insert("line_start".into(), json!(self.line_start));
        attrs.insert("line_end".into(), json!(self.line_end));
        attrs.insert("raw_timestamp".into(), json!(raw_timestamp));

        // Optional context-specific forensic enrichments.
        if let Some(ref op) = self.op {
            attrs.insert("op".into(), json!(op));
        }
        if let Some(prog_id) = self.bpf_prog_id {
            attrs.insert("bpf_prog_id".into(), json!(prog_id));
        }
        if !self.avc_permissions.is_empty() {
            attrs.insert("avc_permissions".into(), json!(self.avc_permissions));
        }
        if let Some(ref sc) = self.scontext {
            attrs.insert("scontext".into(), json!(sc));
        }
        if let Some(ref tc) = self.tcontext {
            attrs.insert("tcontext".into(), json!(tc));
        }
        if let Some(ref tclass) = self.tclass {
            attrs.insert("tclass".into(), json!(tclass));
        }
        if let Some(perm) = self.permissive {
            attrs.insert("permissive".into(), json!(perm));
        }
        if let Some(nl_pid) = netlink_pid {
            attrs.insert("netlink_pid".into(), json!(nl_pid));
        }
        if let Some(nl_groups) = netlink_groups {
            attrs.insert("netlink_groups".into(), json!(nl_groups));
        }
        if let Some(ref unit) = self.service_unit {
            attrs.insert("service_unit".into(), json!(unit));
        }
        if let Some(enabled) = self.audit_enabled {
            attrs.insert("audit_enabled".into(), json!(enabled));
        }

        let location = if self.line_start == self.line_end {
            Some(format!("line:{}", self.line_start))
        } else {
            Some(format!("lines:{}-{}", self.line_start, self.line_end))
        };

        Artifact {
            artifact_type: "linux.audit_event".to_owned(),
            category: "system".to_owned(),
            timestamp,
            attributes: attrs,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input_id.to_owned(),
                operation: "parse_audit_log".to_owned(),
                parser: crate::PLUGIN_ID.to_owned(),
                parser_version: crate::PLUGIN_VERSION.to_owned(),
                sha256: sha256.to_owned(),
                location,
            },
            sensitivity: "private".to_owned(),
        }
    }
}

/// Bounded sliding-window correlator grouping auditd records by `(node, epoch_secs, millis, serial)`.
pub struct EventCorrelator {
    max_open_groups: usize,
    next_order_id: u64,
    groups: HashMap<EventKey, OpenGroup>,
    order_index: BTreeMap<u64, EventKey>,
}

impl EventCorrelator {
    pub fn new(max_open_groups: usize) -> Self {
        Self {
            max_open_groups: max_open_groups.max(1),
            next_order_id: 0,
            groups: HashMap::new(),
            order_index: BTreeMap::new(),
        }
    }

    /// Ingest one parsed record and return zero or more completed/evicted artifacts.
    pub fn push(
        &mut self,
        record: AuditRecord,
        source: &str,
        input_id: &str,
        sha256: &str,
    ) -> Vec<Artifact> {
        let mut emitted = Vec::new();
        let is_eoe = record.record_type == "EOE";
        let key = EventKey {
            node: record.node.clone(),
            epoch_secs: record.epoch_secs,
            millis: record.millis,
            serial: record.serial,
        };

        if let Some(group) = self.groups.get_mut(&key) {
            group.ingest(record);
        } else {
            let order_id = self.next_order_id;
            self.next_order_id = self.next_order_id.saturating_add(1);
            let mut group = OpenGroup::new(order_id, key.clone(), record.line_number);
            group.ingest(record);
            self.order_index.insert(order_id, key.clone());
            self.groups.insert(key.clone(), group);
        }

        if is_eoe {
            if let Some(group) = self.groups.remove(&key) {
                self.order_index.remove(&group.order_id);
                emitted.push(group.into_artifact(source, input_id, sha256));
            }
        }

        while self.groups.len() > self.max_open_groups {
            if let Some((_, oldest_key)) = self.order_index.pop_first() {
                if let Some(group) = self.groups.remove(&oldest_key) {
                    emitted.push(group.into_artifact(source, input_id, sha256));
                }
            } else {
                break;
            }
        }

        emitted
    }

    /// Flush all remaining open serial groups in deterministic first-seen order.
    pub fn flush_all(&mut self, source: &str, input_id: &str, sha256: &str) -> Vec<Artifact> {
        let mut emitted = Vec::with_capacity(self.groups.len());
        while let Some((_, oldest_key)) = self.order_index.pop_first() {
            if let Some(group) = self.groups.remove(&oldest_key) {
                emitted.push(group.into_artifact(source, input_id, sha256));
            }
        }
        self.groups.clear();
        emitted
    }
}

fn is_auxiliary_record_type(record_type: &str) -> bool {
    matches!(
        record_type,
        "EXECVE"
            | "PROCTITLE"
            | "CWD"
            | "PATH"
            | "SOCKADDR"
            | "EOE"
            | "FD_PAIR"
            | "IPC"
            | "IPC_SET_PERM"
            | "OBJ_PID"
            | "MMAP"
            | "BPRM_FCAPS"
            | "CAPSET"
            | "MQ_OPEN"
            | "MQ_SENDRECV"
            | "MQ_NOTIFY"
            | "MQ_GETSETATTR"
    )
}

enum AuidValue {
    Set(u64),
    Unset,
    Invalid,
}

fn parse_auid_field(raw: &str) -> AuidValue {
    if raw == "-1" || raw == "unset" {
        return AuidValue::Unset;
    }
    match raw.parse::<u64>() {
        Ok(UNSET_U32_ID) => AuidValue::Unset,
        Ok(id) => AuidValue::Set(id),
        Err(_) => AuidValue::Invalid,
    }
}

fn parse_uid_field(raw: &str) -> Option<u64> {
    if raw == "-1" || raw == "unset" {
        return None;
    }
    match raw.parse::<u64>() {
        Ok(UNSET_U32_ID) => None,
        Ok(id) => Some(id),
        Err(_) => None,
    }
}

fn opt_str(v: Option<&str>) -> Value {
    match v {
        Some(s) => Value::String(s.to_owned()),
        None => Value::Null,
    }
}

fn opt_u64(v: Option<u64>) -> Value {
    match v {
        Some(n) => json!(n),
        None => Value::Null,
    }
}
