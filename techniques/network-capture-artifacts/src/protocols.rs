//! Application-layer protocol dissectors for network capture payloads:
//! - DNS / mDNS (UDP/TCP 53, 5353) with loop-safe RFC 1035 compression pointer decoding
//! - TLS ClientHello & ServerHello with SNI, ALPN, and GREASE-filtered JA3 MD5 fingerprinting
//! - Plaintext HTTP/1.x request/response extraction preserving verbatim URLs and captured auth/cookie headers
//! - SMB2/3 (`\xfeSMB`) Negotiate, SessionSetup, and TreeConnect UNC share path extraction
//! - Kerberos (UDP/TCP 88) ASN.1 AS-REQ, TGS-REQ, AS-REP, TGS-REP, and KRB-ERROR extraction

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::{Ipv4Addr, Ipv6Addr},
};

use md5::{Digest as _, Md5};
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ArtifactSink, ParseContext, ParseStats, PluginError, emit_artifact,
    redact::{
        MAX_HEADER_VALUE_BYTES, extract_host_from_url, is_sensitive_auth_header, normalize_host,
        redact_url, sanitize_text,
    },
};

const MAX_DNS_POINTER_JUMPS: usize = 16;
const MAX_DNS_NAME_BYTES: usize = 512;
const MAX_DNS_QUESTIONS: usize = 64;
const MAX_DNS_ANSWERS: usize = 128;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_SET_COOKIE_HEADERS: usize = 32;
const MAX_HTTP_HEAD_BYTES: usize = 32 * 1024;
const MAX_PENDING_HTTP_REQUESTS: usize = 4_096;
const MAX_ASN1_DEPTH: usize = 16;
const MAX_ASN1_ITEMS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone)]
pub struct DecodedPacket<'a> {
    pub packet_number: u64,
    pub timestamp: Option<String>,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub transport: Transport,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    client_ip: String,
    client_port: u16,
    server_ip: String,
    server_port: u16,
}

#[derive(Debug, Clone)]
struct PendingHttpRequest {
    source_format: &'static str,
    packet_number: u64,
    timestamp: Option<String>,
    src_ip: String,
    dst_ip: String,
    host: Option<String>,
    method: String,
    url: String,
    user_agent: Option<String>,
    referer: Option<String>,
    authorization: Option<String>,
    proxy_authorization: Option<String>,
    cookie: Option<String>,
    auth_headers: BTreeMap<String, String>,
    has_auth_header: bool,
}

/// Stateful per-capture protocol processor (correlates plaintext HTTP/1.x requests with responses).
pub(crate) struct CaptureDissector {
    source_format: &'static str,
    pending_http: HashMap<FlowKey, VecDeque<PendingHttpRequest>>,
    pending_http_order: VecDeque<FlowKey>,
    pending_http_count: usize,
}

impl CaptureDissector {
    pub(crate) fn new(source_format: &'static str) -> Self {
        Self {
            source_format,
            pending_http: HashMap::new(),
            pending_http_order: VecDeque::new(),
            pending_http_count: 0,
        }
    }

    pub(crate) fn process_packet(
        &mut self,
        pkt: &DecodedPacket<'_>,
        ctx: &ParseContext<'_>,
        stats: &mut ParseStats,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), PluginError> {
        if pkt.payload.is_empty() {
            return Ok(());
        }

        // 1. DNS / mDNS on port 53 or 5353 (UDP or TCP)
        if matches!(pkt.src_port, 53 | 5353) || matches!(pkt.dst_port, 53 | 5353) {
            if let Some(artifacts) = dissect_dns(pkt, ctx) {
                for artifact in artifacts {
                    emit_artifact(
                        artifact,
                        ctx.config.max_records,
                        stats,
                        sink,
                        "extracting network capture artifacts",
                    )?;
                }
                return Ok(());
            }
        }

        // 2. Kerberos on port 88 (UDP or TCP)
        if pkt.src_port == 88 || pkt.dst_port == 88 {
            if let Some(artifact) = dissect_kerberos(pkt, ctx) {
                emit_artifact(
                    artifact,
                    ctx.config.max_records,
                    stats,
                    sink,
                    "extracting network capture artifacts",
                )?;
                return Ok(());
            }
        }

        if pkt.transport != Transport::Tcp {
            return Ok(());
        }

        // 3. TLS Handshake (ClientHello / ServerHello)
        if let Some(artifact) = dissect_tls(pkt, ctx) {
            emit_artifact(
                artifact,
                ctx.config.max_records,
                stats,
                sink,
                "extracting network capture artifacts",
            )?;
            return Ok(());
        }

        // 4. SMB2/3 (`\xfeSMB`)
        if let Some(artifact) = dissect_smb2(pkt, ctx) {
            emit_artifact(
                artifact,
                ctx.config.max_records,
                stats,
                sink,
                "extracting network capture artifacts",
            )?;
            return Ok(());
        }

        // 5. Plaintext HTTP/1.x request or response
        if let Some(req) = parse_http_request_head(pkt.payload) {
            let pending = PendingHttpRequest {
                source_format: self.source_format,
                packet_number: pkt.packet_number,
                timestamp: pkt.timestamp.clone(),
                src_ip: pkt.src_ip.clone(),
                dst_ip: pkt.dst_ip.clone(),
                host: req.host,
                method: req.method,
                url: req.url,
                user_agent: req.user_agent,
                referer: req.referer,
                authorization: req.authorization,
                proxy_authorization: req.proxy_authorization,
                cookie: req.cookie,
                auth_headers: req.auth_headers,
                has_auth_header: req.has_auth_header,
            };
            let key = FlowKey {
                client_ip: pkt.src_ip.clone(),
                client_port: pkt.src_port,
                server_ip: pkt.dst_ip.clone(),
                server_port: pkt.dst_port,
            };
            self.enqueue_http_request(key, pending, ctx, stats, sink)?;
            return Ok(());
        }

        if let Some(resp) = parse_http_response_head(pkt.payload) {
            let rev_key = FlowKey {
                client_ip: pkt.dst_ip.clone(),
                client_port: pkt.dst_port,
                server_ip: pkt.src_ip.clone(),
                server_port: pkt.src_port,
            };
            if let Some(req) = self.pop_http_request(&rev_key) {
                let mut auth_headers = req.auth_headers;
                for (k, v) in resp.auth_headers {
                    auth_headers.entry(k).or_insert(v);
                }
                let artifact = build_http_session_artifact(
                    HttpSessionData {
                        source_format: req.source_format,
                        timestamp: req.timestamp.or_else(|| pkt.timestamp.clone()),
                        src_ip: Some(req.src_ip),
                        dst_ip: Some(req.dst_ip),
                        host: req.host,
                        method: Some(req.method),
                        url: Some(req.url),
                        status_code: Some(resp.status_code),
                        content_type: resp.content_type,
                        response_bytes: resp.response_bytes,
                        user_agent: req.user_agent,
                        referer: req.referer,
                        authorization: req.authorization,
                        proxy_authorization: req.proxy_authorization,
                        cookie: req.cookie,
                        set_cookie: resp.set_cookie,
                        auth_headers,
                        client_process: None,
                        has_auth_header: req.has_auth_header || resp.has_auth_header,
                        location: Some(format!(
                            "packet:{}..{}",
                            req.packet_number, pkt.packet_number
                        )),
                    },
                    ctx,
                );
                emit_artifact(
                    artifact,
                    ctx.config.max_records,
                    stats,
                    sink,
                    "extracting network capture artifacts",
                )?;
            } else {
                // Standalone HTTP response without a captured request.
                let artifact = build_http_session_artifact(
                    HttpSessionData {
                        source_format: self.source_format,
                        timestamp: pkt.timestamp.clone(),
                        src_ip: Some(pkt.dst_ip.clone()),
                        dst_ip: Some(pkt.src_ip.clone()),
                        host: None,
                        method: None,
                        url: None,
                        status_code: Some(resp.status_code),
                        content_type: resp.content_type,
                        response_bytes: resp.response_bytes,
                        user_agent: None,
                        referer: None,
                        authorization: None,
                        proxy_authorization: None,
                        cookie: None,
                        set_cookie: resp.set_cookie,
                        auth_headers: resp.auth_headers,
                        client_process: None,
                        has_auth_header: resp.has_auth_header,
                        location: Some(format!("packet:{}", pkt.packet_number)),
                    },
                    ctx,
                );
                emit_artifact(
                    artifact,
                    ctx.config.max_records,
                    stats,
                    sink,
                    "extracting network capture artifacts",
                )?;
            }
        }

        Ok(())
    }

    /// Flush any remaining unmatched plaintext HTTP requests at end of capture.
    pub(crate) fn flush(
        &mut self,
        ctx: &ParseContext<'_>,
        stats: &mut ParseStats,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), PluginError> {
        while let Some(key) = self.pending_http_order.pop_front() {
            ctx.check_cancelled()?;
            if let Some(req) = self.pop_http_request(&key) {
                let artifact = build_http_session_artifact(
                    HttpSessionData {
                        source_format: req.source_format,
                        timestamp: req.timestamp,
                        src_ip: Some(req.src_ip),
                        dst_ip: Some(req.dst_ip),
                        host: req.host,
                        method: Some(req.method),
                        url: Some(req.url),
                        status_code: None,
                        content_type: None,
                        response_bytes: None,
                        user_agent: req.user_agent,
                        referer: req.referer,
                        authorization: req.authorization,
                        proxy_authorization: req.proxy_authorization,
                        cookie: req.cookie,
                        set_cookie: Vec::new(),
                        auth_headers: req.auth_headers,
                        client_process: None,
                        has_auth_header: req.has_auth_header,
                        location: Some(format!("packet:{}", req.packet_number)),
                    },
                    ctx,
                );
                emit_artifact(
                    artifact,
                    ctx.config.max_records,
                    stats,
                    sink,
                    "extracting network capture artifacts",
                )?;
            }
        }
        self.pending_http.clear();
        self.pending_http_count = 0;
        Ok(())
    }

    fn enqueue_http_request(
        &mut self,
        key: FlowKey,
        req: PendingHttpRequest,
        ctx: &ParseContext<'_>,
        stats: &mut ParseStats,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), PluginError> {
        while self.pending_http_count >= MAX_PENDING_HTTP_REQUESTS {
            let Some(oldest_key) = self.pending_http_order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.pop_http_request(&oldest_key) {
                let artifact = build_http_session_artifact(
                    HttpSessionData {
                        source_format: evicted.source_format,
                        timestamp: evicted.timestamp,
                        src_ip: Some(evicted.src_ip),
                        dst_ip: Some(evicted.dst_ip),
                        host: evicted.host,
                        method: Some(evicted.method),
                        url: Some(evicted.url),
                        status_code: None,
                        content_type: None,
                        response_bytes: None,
                        user_agent: evicted.user_agent,
                        referer: evicted.referer,
                        authorization: evicted.authorization,
                        proxy_authorization: evicted.proxy_authorization,
                        cookie: evicted.cookie,
                        set_cookie: Vec::new(),
                        auth_headers: evicted.auth_headers,
                        client_process: None,
                        has_auth_header: evicted.has_auth_header,
                        location: Some(format!("packet:{}", evicted.packet_number)),
                    },
                    ctx,
                );
                emit_artifact(
                    artifact,
                    ctx.config.max_records,
                    stats,
                    sink,
                    "extracting network capture artifacts",
                )?;
            }
        }

        self.pending_http_order.push_back(key.clone());
        self.pending_http.entry(key).or_default().push_back(req);
        self.pending_http_count += 1;
        Ok(())
    }

    fn pop_http_request(&mut self, key: &FlowKey) -> Option<PendingHttpRequest> {
        let queue = self.pending_http.get_mut(key)?;
        let item = queue.pop_front();
        if queue.is_empty() {
            self.pending_http.remove(key);
        }
        if item.is_some() {
            self.pending_http_count = self.pending_http_count.saturating_sub(1);
        }
        item
    }
}

/// Shared builder for `network.http_session` artifacts across PCAP, PCAPNG, HAR, and SAZ.
pub(crate) struct HttpSessionData {
    pub source_format: &'static str,
    pub timestamp: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub host: Option<String>,
    pub method: Option<String>,
    pub url: Option<String>,
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub response_bytes: Option<u64>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub authorization: Option<String>,
    pub proxy_authorization: Option<String>,
    pub cookie: Option<String>,
    pub set_cookie: Vec<String>,
    pub auth_headers: BTreeMap<String, String>,
    pub client_process: Option<String>,
    pub has_auth_header: bool,
    pub location: Option<String>,
}

pub(crate) fn build_http_session_artifact(
    data: HttpSessionData,
    ctx: &ParseContext<'_>,
) -> Artifact {
    let mut attrs = Map::new();
    attrs.insert("source_format".into(), json!(data.source_format));
    attrs.insert("timestamp".into(), opt_str(data.timestamp.as_deref()));
    attrs.insert("src_ip".into(), opt_str(data.src_ip.as_deref()));
    attrs.insert("dst_ip".into(), opt_str(data.dst_ip.as_deref()));
    attrs.insert("host".into(), opt_str(data.host.as_deref()));
    attrs.insert("method".into(), opt_str(data.method.as_deref()));
    attrs.insert("url".into(), opt_str(data.url.as_deref()));
    attrs.insert(
        "status_code".into(),
        data.status_code.map_or(Value::Null, |c| json!(c)),
    );
    attrs.insert("content_type".into(), opt_str(data.content_type.as_deref()));
    attrs.insert(
        "response_bytes".into(),
        data.response_bytes.map_or(Value::Null, |n| json!(n)),
    );
    attrs.insert("user_agent".into(), opt_str(data.user_agent.as_deref()));
    attrs.insert("referer".into(), opt_str(data.referer.as_deref()));
    if let Some(auth) = data.authorization {
        attrs.insert("authorization".into(), json!(auth));
    }
    if let Some(proxy_auth) = data.proxy_authorization {
        attrs.insert("proxy_authorization".into(), json!(proxy_auth));
    }
    if let Some(cookie) = data.cookie {
        attrs.insert("cookie".into(), json!(cookie));
    }
    if !data.set_cookie.is_empty() {
        attrs.insert("set_cookie".into(), json!(data.set_cookie));
    }
    if !data.auth_headers.is_empty() {
        attrs.insert("auth_headers".into(), json!(data.auth_headers));
    }
    attrs.insert(
        "client_process".into(),
        opt_str(data.client_process.as_deref()),
    );
    attrs.insert("has_auth_header".into(), json!(data.has_auth_header));

    Artifact {
        artifact_type: "network.http_session".to_owned(),
        category: "network".to_owned(),
        timestamp: data.timestamp,
        attributes: attrs,
        provenance: ctx.provenance("parse_http_session", data.location),
        sensitivity: "private".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// DNS Dissector (RFC 1035)
// ---------------------------------------------------------------------------

fn dissect_dns(pkt: &DecodedPacket<'_>, ctx: &ParseContext<'_>) -> Option<Vec<Artifact>> {
    let msg = if pkt.transport == Transport::Tcp {
        if pkt.payload.len() < 14 {
            return None;
        }
        let declared = u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]) as usize;
        if declared >= 12 && 2 + declared <= pkt.payload.len() {
            &pkt.payload[2..2 + declared]
        } else {
            pkt.payload
        }
    } else {
        pkt.payload
    };

    if msg.len() < 12 {
        return None;
    }

    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let opcode = (flags >> 11) & 0x0f;
    if opcode > 5 {
        return None;
    }
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000f;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    if (qdcount == 0 && ancount == 0) || qdcount > MAX_DNS_QUESTIONS || ancount > MAX_DNS_ANSWERS {
        return None;
    }

    let mut offset = 12usize;
    let mut questions = Vec::with_capacity(qdcount);
    for _ in 0..qdcount {
        let (qname, next) = decode_dns_name(msg, offset)?;
        if next + 4 > msg.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
        offset = next + 4;
        questions.push((qname, dns_type_name(qtype)));
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        let Some((name, next)) = decode_dns_name(msg, offset) else {
            break;
        };
        if next + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
        let ttl = u32::from_be_bytes([msg[next + 4], msg[next + 5], msg[next + 6], msg[next + 7]]);
        let rdlength = u16::from_be_bytes([msg[next + 8], msg[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlength) else {
            break;
        };
        if rdata_end > msg.len() {
            break;
        }
        let data = decode_dns_rdata(msg, rtype, rdata_start, rdlength);
        offset = rdata_end;

        let mut ans = Map::new();
        ans.insert("name".into(), json!(name));
        ans.insert("type".into(), json!(dns_type_name(rtype)));
        ans.insert("ttl".into(), json!(ttl));
        ans.insert("data".into(), opt_str(data.as_deref()));
        answers.push(Value::Object(ans));
    }

    if questions.is_empty() {
        // Unsolicited mDNS response with answers only.
        let first_name = answers
            .first()
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let first_type = answers
            .first()
            .and_then(|v| v.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_owned();
        if first_name.is_empty() {
            return None;
        }
        questions.push((first_name, first_type));
    }

    let response_code = if is_response {
        Some(dns_rcode_name(rcode))
    } else {
        None
    };

    let mut out = Vec::with_capacity(questions.len());
    for (idx, (qname, qtype)) in questions.into_iter().enumerate() {
        let q_answers = if idx == 0 {
            answers.clone()
        } else {
            Vec::new()
        };
        let mut attrs = Map::new();
        attrs.insert("timestamp".into(), opt_str(pkt.timestamp.as_deref()));
        attrs.insert("src_ip".into(), json!(pkt.src_ip));
        attrs.insert("src_port".into(), json!(pkt.src_port));
        attrs.insert("dst_ip".into(), json!(pkt.dst_ip));
        attrs.insert("dst_port".into(), json!(pkt.dst_port));
        attrs.insert("query_name".into(), json!(qname));
        attrs.insert("query_type".into(), json!(qtype));
        attrs.insert("is_response".into(), json!(is_response));
        attrs.insert("response_code".into(), opt_str(response_code.as_deref()));
        attrs.insert("answers".into(), Value::Array(q_answers));
        attrs.insert("packet_number".into(), json!(pkt.packet_number));

        out.push(Artifact {
            artifact_type: "network.dns_query".to_owned(),
            category: "network".to_owned(),
            timestamp: pkt.timestamp.clone(),
            attributes: attrs,
            provenance: ctx.provenance("parse_dns", Some(format!("packet:{}", pkt.packet_number))),
            sensitivity: "private".to_owned(),
        });
    }

    Some(out)
}

/// Loop-safe RFC 1035 DNS name decoder enforcing `<= 16` compression pointer jumps
/// and rejecting cyclic or out-of-bounds pointers.
pub fn decode_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut next_after: Option<usize> = None;
    let mut jumps = 0usize;
    let mut visited = Vec::with_capacity(MAX_DNS_POINTER_JUMPS);
    let mut labels = Vec::new();
    let mut total_bytes = 0usize;

    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos];
        if len == 0 {
            pos += 1;
            if next_after.is_none() {
                next_after = Some(pos);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= msg.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (msg[pos + 1] as usize);
            if ptr >= msg.len() {
                return None;
            }
            if next_after.is_none() {
                next_after = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_DNS_POINTER_JUMPS || visited.contains(&ptr) {
                return None;
            }
            visited.push(ptr);
            pos = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let label_len = len as usize;
        if pos + 1 + label_len > msg.len() {
            return None;
        }
        total_bytes = total_bytes.checked_add(label_len + 1)?;
        if total_bytes > MAX_DNS_NAME_BYTES {
            return None;
        }
        let raw = &msg[pos + 1..pos + 1 + label_len];
        labels.push(sanitize_text(&String::from_utf8_lossy(raw), 128));
        pos += 1 + label_len;
    }

    Some((labels.join("."), next_after.unwrap_or(pos)))
}

fn decode_dns_rdata(msg: &[u8], rtype: u16, start: usize, len: usize) -> Option<String> {
    let rdata = msg.get(start..start + len)?;
    match rtype {
        1 if rdata.len() == 4 => Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string()),
        28 if rdata.len() == 16 => {
            let octets: [u8; 16] = rdata.try_into().ok()?;
            Some(Ipv6Addr::from(octets).to_string())
        }
        2 | 5 | 12 => decode_dns_name(msg, start).map(|(name, _)| name),
        15 if rdata.len() >= 3 => {
            let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
            let (exchange, _) = decode_dns_name(msg, start + 2)?;
            Some(format!("{pref} {exchange}"))
        }
        16 => {
            let mut pos = 0usize;
            let mut parts = Vec::new();
            let mut total = 0usize;
            while pos < rdata.len() {
                let slen = rdata[pos] as usize;
                pos += 1;
                if pos + slen > rdata.len() {
                    break;
                }
                let txt = sanitize_text(&String::from_utf8_lossy(&rdata[pos..pos + slen]), 512);
                total += txt.len();
                parts.push(txt);
                pos += slen;
                if total >= 1024 {
                    break;
                }
            }
            Some(parts.join(""))
        }
        33 if rdata.len() >= 7 => {
            let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            let (target, _) = decode_dns_name(msg, start + 6)?;
            Some(format!("{prio} {weight} {port} {target}"))
        }
        _ => {
            let take = rdata.len().min(64);
            Some(hex::encode(&rdata[..take]))
        }
    }
}

fn dns_type_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_owned(),
        2 => "NS".to_owned(),
        5 => "CNAME".to_owned(),
        6 => "SOA".to_owned(),
        12 => "PTR".to_owned(),
        15 => "MX".to_owned(),
        16 => "TXT".to_owned(),
        28 => "AAAA".to_owned(),
        33 => "SRV".to_owned(),
        64 => "SVCB".to_owned(),
        65 => "HTTPS".to_owned(),
        255 => "ANY".to_owned(),
        other => format!("TYPE{other}"),
    }
}

fn dns_rcode_name(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR".to_owned(),
        1 => "FORMERR".to_owned(),
        2 => "SERVFAIL".to_owned(),
        3 => "NXDOMAIN".to_owned(),
        4 => "NOTIMP".to_owned(),
        5 => "REFUSED".to_owned(),
        6 => "YXDOMAIN".to_owned(),
        7 => "YXRRSET".to_owned(),
        8 => "NXRRSET".to_owned(),
        9 => "NOTAUTH".to_owned(),
        10 => "NOTZONE".to_owned(),
        other => format!("RCODE_{other}"),
    }
}

// ---------------------------------------------------------------------------
// TLS Handshake Dissector (ClientHello + ServerHello + JA3)
// ---------------------------------------------------------------------------

/// RFC 8701 GREASE 16-bit value detector (`0x?a?a` with matching upper/lower bytes).
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0x00ff)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    pub tls_version: String,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ja3_string: String,
    pub ja3_hash: String,
    pub cipher_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsServerHelloInfo {
    pub tls_version: String,
    pub alpn: Vec<String>,
    pub selected_cipher: u16,
}

/// Parse a TLS ClientHello record (`0x16` + handshake type `0x01`) and compute SNI, ALPN, and JA3.
pub fn parse_tls_client_hello(payload: &[u8]) -> Option<TlsClientHelloInfo> {
    let body = extract_tls_handshake_body(payload, 0x01)?;
    if body.len() < 34 {
        return None;
    }

    let client_version = u16::from_be_bytes([body[0], body[1]]);
    if (client_version >> 8) != 0x03 {
        return None;
    }
    let mut pos = 34usize; // 2 bytes version + 32 bytes random

    // Session ID
    let session_id_len = *body.get(pos)? as usize;
    pos += 1;
    if pos + session_id_len > body.len() {
        return None;
    }
    pos += session_id_len;

    // Cipher Suites
    if pos + 2 > body.len() {
        return None;
    }
    let cipher_bytes = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cipher_bytes == 0 || cipher_bytes % 2 != 0 || pos + cipher_bytes > body.len() {
        return None;
    }
    let mut ciphers = Vec::with_capacity(cipher_bytes / 2);
    for chunk in body[pos..pos + cipher_bytes].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_grease(cs) {
            ciphers.push(cs);
        }
    }
    pos += cipher_bytes;

    // Compression Methods
    let comp_len = *body.get(pos)? as usize;
    pos += 1;
    if pos + comp_len > body.len() {
        return None;
    }
    pos += comp_len;

    // Extensions (optional)
    let mut extensions = Vec::new();
    let mut curves = Vec::new();
    let mut point_formats = Vec::new();
    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();
    let mut highest_supported_version: Option<u16> = None;

    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());

        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            if !is_grease(ext_type) {
                extensions.push(ext_type);
            }

            match ext_type {
                0x0000 => {
                    // Server Name Indication (SNI)
                    if sni.is_none() {
                        sni = parse_sni_extension(ext_data);
                    }
                }
                0x000a => {
                    // Supported Groups / Elliptic Curves
                    if ext_data.len() >= 2 {
                        let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                        let end = (2 + list_len).min(ext_data.len());
                        for chunk in ext_data[2..end].chunks_exact(2) {
                            let group = u16::from_be_bytes([chunk[0], chunk[1]]);
                            if !is_grease(group) {
                                curves.push(group);
                            }
                        }
                    }
                }
                0x000b => {
                    // EC Point Formats
                    if let Some(&fmt_len) = ext_data.first() {
                        let end = (1 + fmt_len as usize).min(ext_data.len());
                        point_formats.extend_from_slice(&ext_data[1..end]);
                    }
                }
                0x0010 => {
                    // ALPN
                    parse_alpn_extension(ext_data, &mut alpn);
                }
                0x002b => {
                    // Supported Versions (ClientHello format: 1-byte list length + u16 versions)
                    if let Some(&list_len) = ext_data.first() {
                        let end = (1 + list_len as usize).min(ext_data.len());
                        for chunk in ext_data[1..end].chunks_exact(2) {
                            let ver = u16::from_be_bytes([chunk[0], chunk[1]]);
                            if !is_grease(ver) && (ver >> 8) == 0x03 {
                                highest_supported_version =
                                    Some(highest_supported_version.map_or(ver, |cur| cur.max(ver)));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let ja3_string = format!(
        "{},{},{},{},{}",
        client_version,
        join_u16_dash(&ciphers),
        join_u16_dash(&extensions),
        join_u16_dash(&curves),
        join_u8_dash(&point_formats),
    );
    let ja3_hash = hex::encode(Md5::digest(ja3_string.as_bytes()));

    let display_version = highest_supported_version
        .map(|v| v.max(client_version))
        .unwrap_or(client_version);

    Some(TlsClientHelloInfo {
        tls_version: tls_version_name(display_version),
        sni,
        alpn,
        ja3_string,
        ja3_hash,
        cipher_count: ciphers.len(),
    })
}

/// Parse a TLS ServerHello record (`0x16` + handshake type `0x02`).
pub fn parse_tls_server_hello(payload: &[u8]) -> Option<TlsServerHelloInfo> {
    let body = extract_tls_handshake_body(payload, 0x02)?;
    if body.len() < 34 {
        return None;
    }

    let server_version = u16::from_be_bytes([body[0], body[1]]);
    if (server_version >> 8) != 0x03 {
        return None;
    }
    let mut pos = 34usize;

    let session_id_len = *body.get(pos)? as usize;
    pos += 1;
    if pos + session_id_len + 3 > body.len() {
        return None;
    }
    pos += session_id_len;

    let selected_cipher = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3; // 2-byte cipher + 1-byte compression method

    let mut alpn = Vec::new();
    let mut negotiated_version = server_version;

    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());

        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            match ext_type {
                0x0010 => parse_alpn_extension(ext_data, &mut alpn),
                0x002b if ext_data.len() == 2 => {
                    let ver = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                    if (ver >> 8) == 0x03 {
                        negotiated_version = ver;
                    }
                }
                _ => {}
            }
        }
    }

    Some(TlsServerHelloInfo {
        tls_version: tls_version_name(negotiated_version),
        alpn,
        selected_cipher,
    })
}

fn extract_tls_handshake_body(payload: &[u8], expected_hs_type: u8) -> Option<&[u8]> {
    if payload.len() < 9 || payload[0] != 0x16 {
        return None;
    }
    let rec_major = payload[1];
    let rec_minor = payload[2];
    if rec_major != 0x03 || rec_minor > 0x04 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if rec_len < 4 {
        return None;
    }
    let hs_end = (5 + rec_len).min(payload.len());
    let hs = &payload[5..hs_end];
    if hs.len() < 4 || hs[0] != expected_hs_type {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = (4 + hs_len).min(hs.len());
    Some(&hs[4..body_end])
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 5 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let end = (2 + list_len).min(data.len());
    let mut pos = 2usize;
    while pos + 3 <= end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            break;
        }
        if name_type == 0x00 && name_len > 0 {
            let host = sanitize_text(&String::from_utf8_lossy(&data[pos..pos + name_len]), 512);
            if !host.is_empty() {
                return Some(host);
            }
        }
        pos += name_len;
    }
    None
}

fn parse_alpn_extension(data: &[u8], out: &mut Vec<String>) {
    if data.len() < 3 {
        return;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let end = (2 + list_len).min(data.len());
    let mut pos = 2usize;
    while pos < end && out.len() < 32 {
        let plen = data[pos] as usize;
        pos += 1;
        if plen == 0 || pos + plen > end {
            break;
        }
        let proto = sanitize_text(&String::from_utf8_lossy(&data[pos..pos + plen]), 128);
        if !proto.is_empty() {
            out.push(proto);
        }
        pos += plen;
    }
}

fn dissect_tls(pkt: &DecodedPacket<'_>, ctx: &ParseContext<'_>) -> Option<Artifact> {
    if let Some(ch) = parse_tls_client_hello(pkt.payload) {
        let mut attrs = Map::new();
        attrs.insert("timestamp".into(), opt_str(pkt.timestamp.as_deref()));
        attrs.insert("src_ip".into(), json!(pkt.src_ip));
        attrs.insert("src_port".into(), json!(pkt.src_port));
        attrs.insert("dst_ip".into(), json!(pkt.dst_ip));
        attrs.insert("dst_port".into(), json!(pkt.dst_port));
        attrs.insert("handshake_type".into(), json!("client_hello"));
        attrs.insert("sni".into(), opt_str(ch.sni.as_deref()));
        attrs.insert("tls_version".into(), json!(ch.tls_version));
        attrs.insert("alpn".into(), json!(ch.alpn));
        attrs.insert("ja3_hash".into(), json!(ch.ja3_hash));
        attrs.insert("ja3_string".into(), json!(ch.ja3_string));
        attrs.insert("cipher_count".into(), json!(ch.cipher_count));
        attrs.insert("packet_number".into(), json!(pkt.packet_number));

        return Some(Artifact {
            artifact_type: "network.tls_handshake".to_owned(),
            category: "network".to_owned(),
            timestamp: pkt.timestamp.clone(),
            attributes: attrs,
            provenance: ctx.provenance(
                "parse_tls_client_hello",
                Some(format!("packet:{}", pkt.packet_number)),
            ),
            sensitivity: "private".to_owned(),
        });
    }

    if let Some(sh) = parse_tls_server_hello(pkt.payload) {
        let mut attrs = Map::new();
        attrs.insert("timestamp".into(), opt_str(pkt.timestamp.as_deref()));
        attrs.insert("src_ip".into(), json!(pkt.src_ip));
        attrs.insert("src_port".into(), json!(pkt.src_port));
        attrs.insert("dst_ip".into(), json!(pkt.dst_ip));
        attrs.insert("dst_port".into(), json!(pkt.dst_port));
        attrs.insert("handshake_type".into(), json!("server_hello"));
        attrs.insert("sni".into(), Value::Null);
        attrs.insert("tls_version".into(), json!(sh.tls_version));
        attrs.insert("alpn".into(), json!(sh.alpn));
        attrs.insert("ja3_hash".into(), Value::Null);
        attrs.insert("ja3_string".into(), Value::Null);
        attrs.insert("cipher_count".into(), json!(1));
        attrs.insert(
            "selected_cipher".into(),
            json!(format!("0x{:04x}", sh.selected_cipher)),
        );
        attrs.insert("packet_number".into(), json!(pkt.packet_number));

        return Some(Artifact {
            artifact_type: "network.tls_handshake".to_owned(),
            category: "network".to_owned(),
            timestamp: pkt.timestamp.clone(),
            attributes: attrs,
            provenance: ctx.provenance(
                "parse_tls_server_hello",
                Some(format!("packet:{}", pkt.packet_number)),
            ),
            sensitivity: "private".to_owned(),
        });
    }

    None
}

fn tls_version_name(ver: u16) -> String {
    match ver {
        0x0300 => "SSL 3.0".to_owned(),
        0x0301 => "TLS 1.0".to_owned(),
        0x0302 => "TLS 1.1".to_owned(),
        0x0303 => "TLS 1.2".to_owned(),
        0x0304 => "TLS 1.3".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

fn join_u16_dash(vals: &[u16]) -> String {
    let mut out = String::new();
    for (i, v) in vals.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        use std::fmt::Write as _;
        let _ = write!(out, "{v}");
    }
    out
}

fn join_u8_dash(vals: &[u8]) -> String {
    let mut out = String::new();
    for (i, v) in vals.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        use std::fmt::Write as _;
        let _ = write!(out, "{v}");
    }
    out
}

// ---------------------------------------------------------------------------
// Plaintext HTTP/1.x Head Parser (shared with SAZ parser)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct ParsedHttpRequest {
    pub method: String,
    pub url: String,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub authorization: Option<String>,
    pub proxy_authorization: Option<String>,
    pub cookie: Option<String>,
    pub auth_headers: BTreeMap<String, String>,
    pub has_auth_header: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedHttpResponse {
    pub status_code: u16,
    pub content_type: Option<String>,
    pub response_bytes: Option<u64>,
    pub set_cookie: Vec<String>,
    pub auth_headers: BTreeMap<String, String>,
    pub has_auth_header: bool,
}

pub(crate) fn parse_http_request_head(payload: &[u8]) -> Option<ParsedHttpRequest> {
    let (head_bytes, _) = split_http_head(payload);
    let head = std::str::from_utf8(head_bytes).ok()?;
    let mut lines = head.lines();
    let request_line = lines.next()?.trim_end_matches('\r');

    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "CONNECT" | "TRACE"
    ) {
        return None;
    }
    if !(version == "HTTP/1.1" || version == "HTTP/1.0" || version == "HTTP/2" || version == "HTTP/2.0") {
        return None;
    }

    let mut host: Option<String> = None;
    let mut user_agent: Option<String> = None;
    let mut referer: Option<String> = None;
    let mut authorization: Option<String> = None;
    let mut proxy_authorization: Option<String> = None;
    let mut cookie: Option<String> = None;
    let mut auth_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut has_auth_header = false;

    for line in lines.take(MAX_HTTP_HEADERS) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        let Some((name, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let header_name = name.trim();
        let val = sanitize_text(raw_val, MAX_HEADER_VALUE_BYTES);
        if is_sensitive_auth_header(header_name) {
            has_auth_header = true;
            if val.is_empty() {
                continue;
            }
            if header_name.eq_ignore_ascii_case("authorization") && authorization.is_none() {
                authorization = Some(val);
            } else if header_name.eq_ignore_ascii_case("proxy-authorization")
                && proxy_authorization.is_none()
            {
                proxy_authorization = Some(val);
            } else if header_name.eq_ignore_ascii_case("cookie") {
                match &mut cookie {
                    Some(existing) => {
                        let combined = format!("{existing}; {val}");
                        *existing = sanitize_text(&combined, MAX_HEADER_VALUE_BYTES);
                    }
                    None => cookie = Some(val),
                }
            } else if auth_headers.len() < 16 {
                auth_headers
                    .entry(header_name.to_ascii_lowercase())
                    .or_insert(val);
            }
            continue;
        }
        if val.is_empty() {
            continue;
        }
        if header_name.eq_ignore_ascii_case("host") {
            host = normalize_host(&val);
        } else if header_name.eq_ignore_ascii_case("user-agent") {
            user_agent = Some(val);
        } else if header_name.eq_ignore_ascii_case("referer") {
            referer = Some(redact_url(&val));
        }
    }

    let full_url = if target.starts_with("http://") || target.starts_with("https://") {
        if host.is_none() {
            host = extract_host_from_url(target);
        }
        redact_url(target)
    } else if method == "CONNECT" {
        if host.is_none() {
            host = normalize_host(target);
        }
        redact_url(target)
    } else if let Some(ref h) = host {
        let sep = if target.starts_with('/') { "" } else { "/" };
        redact_url(&format!("http://{h}{sep}{target}"))
    } else {
        redact_url(target)
    };

    Some(ParsedHttpRequest {
        method: method.to_owned(),
        url: full_url,
        host,
        user_agent,
        referer,
        authorization,
        proxy_authorization,
        cookie,
        auth_headers,
        has_auth_header,
    })
}

pub(crate) fn parse_http_response_head(payload: &[u8]) -> Option<ParsedHttpResponse> {
    let (head_bytes, body_len) = split_http_head(payload);
    let head = std::str::from_utf8(head_bytes).ok()?;
    let mut lines = head.lines();
    let status_line = lines.next()?.trim_end_matches('\r');

    let mut parts = status_line.split_whitespace();
    let version = parts.next()?;
    if !(version == "HTTP/1.1" || version == "HTTP/1.0" || version == "HTTP/2" || version == "HTTP/2.0") {
        return None;
    }
    let status_str = parts.next()?;
    let status_code = status_str.parse::<u16>().ok()?;
    if !(100..=599).contains(&status_code) {
        return None;
    }

    let mut content_type: Option<String> = None;
    let mut content_length: Option<u64> = None;
    let mut set_cookie: Vec<String> = Vec::new();
    let mut auth_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut has_auth_header = false;

    for line in lines.take(MAX_HTTP_HEADERS) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        let Some((name, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let header_name = name.trim();
        let val = sanitize_text(raw_val, MAX_HEADER_VALUE_BYTES);
        if is_sensitive_auth_header(header_name) {
            has_auth_header = true;
            if val.is_empty() {
                continue;
            }
            if header_name.eq_ignore_ascii_case("set-cookie") {
                if set_cookie.len() < MAX_SET_COOKIE_HEADERS {
                    set_cookie.push(val);
                }
            } else if auth_headers.len() < 16 {
                auth_headers
                    .entry(header_name.to_ascii_lowercase())
                    .or_insert(val);
            }
            continue;
        }
        if val.is_empty() {
            continue;
        }
        if header_name.eq_ignore_ascii_case("content-type") {
            content_type = Some(val);
        } else if header_name.eq_ignore_ascii_case("content-length") {
            content_length = val.parse::<u64>().ok();
        }
    }

    let response_bytes = content_length.or(body_len);

    Some(ParsedHttpResponse {
        status_code,
        content_type,
        response_bytes,
        set_cookie,
        auth_headers,
        has_auth_header,
    })
}

fn split_http_head(payload: &[u8]) -> (&[u8], Option<u64>) {
    let search_len = payload.len().min(MAX_HTTP_HEAD_BYTES);
    let slice = &payload[..search_len];
    if let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") {
        let body = payload.len().saturating_sub(pos + 4) as u64;
        return (&payload[..pos], Some(body));
    }
    if let Some(pos) = slice.windows(2).position(|w| w == b"\n\n") {
        let body = payload.len().saturating_sub(pos + 2) as u64;
        return (&payload[..pos], Some(body));
    }
    (slice, None)
}

// ---------------------------------------------------------------------------
// SMB2/3 Dissector (`\xfeSMB`)
// ---------------------------------------------------------------------------

fn dissect_smb2(pkt: &DecodedPacket<'_>, ctx: &ParseContext<'_>) -> Option<Artifact> {
    const SMB2_MAGIC: [u8; 4] = [0xfe, b'S', b'M', b'B'];

    let smb = if pkt.payload.starts_with(&SMB2_MAGIC) {
        pkt.payload
    } else if pkt.payload.len() >= 68
        && pkt.payload[0] == 0x00
        && pkt.payload[4..8] == SMB2_MAGIC
    {
        &pkt.payload[4..]
    } else {
        return None;
    };

    if smb.len() < 64 {
        return None;
    }
    let struct_size = u16::from_le_bytes([smb[4], smb[5]]);
    if struct_size != 64 {
        return None;
    }

    let command = u16::from_le_bytes([smb[12], smb[13]]);
    let flags = u32::from_le_bytes([smb[16], smb[17], smb[18], smb[19]]);
    let is_response = (flags & 0x0000_0001) != 0;

    let (operation, share_path) = match command {
        0x0000 => (
            if is_response {
                "negotiate_response"
            } else {
                "negotiate"
            },
            None,
        ),
        0x0001 => (
            if is_response {
                "session_setup_response"
            } else {
                "session_setup"
            },
            None,
        ),
        0x0003 => {
            let share = if !is_response {
                parse_smb2_tree_connect_path(smb)
            } else {
                None
            };
            (
                if is_response {
                    "tree_connect_response"
                } else {
                    "tree_connect"
                },
                share,
            )
        }
        _ => return None,
    };

    let mut attrs = Map::new();
    attrs.insert("protocol".into(), json!("smb2"));
    attrs.insert("timestamp".into(), opt_str(pkt.timestamp.as_deref()));
    attrs.insert("src_ip".into(), json!(pkt.src_ip));
    attrs.insert("src_port".into(), json!(pkt.src_port));
    attrs.insert("dst_ip".into(), json!(pkt.dst_ip));
    attrs.insert("dst_port".into(), json!(pkt.dst_port));
    attrs.insert("operation".into(), json!(operation));
    attrs.insert("share_path".into(), opt_str(share_path.as_deref()));
    attrs.insert("realm".into(), Value::Null);
    attrs.insert("principal".into(), Value::Null);
    attrs.insert("packet_number".into(), json!(pkt.packet_number));

    Some(Artifact {
        artifact_type: "network.protocol_event".to_owned(),
        category: "network".to_owned(),
        timestamp: pkt.timestamp.clone(),
        attributes: attrs,
        provenance: ctx.provenance("parse_smb2", Some(format!("packet:{}", pkt.packet_number))),
        sensitivity: "private".to_owned(),
    })
}

fn parse_smb2_tree_connect_path(smb: &[u8]) -> Option<String> {
    // SMB2 TREE_CONNECT Request (MS-SMB2 2.2.9): 64-byte header + 8-byte fixed body
    if smb.len() < 72 {
        return None;
    }
    let body_struct_size = u16::from_le_bytes([smb[64], smb[65]]);
    if body_struct_size != 9 {
        return None;
    }
    let path_offset = u16::from_le_bytes([smb[68], smb[69]]) as usize;
    let path_length = u16::from_le_bytes([smb[70], smb[71]]) as usize;
    if path_offset < 64 || path_length == 0 || path_length > 2048 || path_length % 2 != 0 {
        return None;
    }
    let end = path_offset.checked_add(path_length)?;
    let raw_utf16 = smb.get(path_offset..end)?;
    let code_units: Vec<u16> = raw_utf16
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let decoded = String::from_utf16_lossy(&code_units);
    let cleaned = sanitize_text(&decoded, 1024);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

// ---------------------------------------------------------------------------
// Kerberos ASN.1 Dissector (UDP/TCP port 88)
// ---------------------------------------------------------------------------

fn dissect_kerberos(pkt: &DecodedPacket<'_>, ctx: &ParseContext<'_>) -> Option<Artifact> {
    let mut data = pkt.payload;
    if pkt.transport == Transport::Tcp && data.len() > 4 {
        let first = data[0];
        if !matches!(first, 0x6a | 0x6b | 0x6c | 0x6d | 0x7e) {
            let rec_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
            if rec_len >= 4 && 4 + rec_len <= data.len() {
                data = &data[4..4 + rec_len];
            }
        }
    }

    let (app_tag, app_body, _) = parse_der_tlv(data)?;
    let operation = match app_tag {
        0x6a => "as_req",
        0x6b => "as_rep",
        0x6c => "tgs_req",
        0x6d => "tgs_rep",
        0x7e => "krb_error",
        _ => return None,
    };

    let (seq_tag, seq_body, _) = parse_der_tlv(app_body)?;
    if seq_tag != 0x30 {
        return None;
    }

    let mut realm: Option<String> = None;
    let mut cname: Option<String> = None;
    let mut sname: Option<String> = None;

    match app_tag {
        0x6a | 0x6c => {
            // KDC-REQ: [4] req-body -> KDC-REQ-BODY SEQUENCE
            if let Some(req_body_wrap) = find_der_context_tag(seq_body, 0xa4) {
                if let Some((0x30, req_body, _)) = parse_der_tlv(req_body_wrap) {
                    if let Some(cn_bytes) = find_der_context_tag(req_body, 0xa1) {
                        cname = parse_krb_principal(cn_bytes, 0);
                    }
                    if let Some(realm_bytes) = find_der_context_tag(req_body, 0xa2) {
                        realm = parse_der_string(realm_bytes);
                    }
                    if let Some(sn_bytes) = find_der_context_tag(req_body, 0xa3) {
                        sname = parse_krb_principal(sn_bytes, 0);
                    }
                }
            }
        }
        0x6b | 0x6d => {
            // KDC-REP: [3] crealm, [4] cname
            if let Some(realm_bytes) = find_der_context_tag(seq_body, 0xa3) {
                realm = parse_der_string(realm_bytes);
            }
            if let Some(cn_bytes) = find_der_context_tag(seq_body, 0xa4) {
                cname = parse_krb_principal(cn_bytes, 0);
            }
        }
        0x7e => {
            // KRB-ERROR: [7] crealm, [8] cname, [9] realm, [10] sname
            if let Some(r) = find_der_context_tag(seq_body, 0xa7)
                .or_else(|| find_der_context_tag(seq_body, 0xa9))
            {
                realm = parse_der_string(r);
            }
            if let Some(cn) = find_der_context_tag(seq_body, 0xa8) {
                cname = parse_krb_principal(cn, 0);
            }
            if let Some(sn) = find_der_context_tag(seq_body, 0xaa) {
                sname = parse_krb_principal(sn, 0);
            }
        }
        _ => {}
    }

    let principal = cname.or(sname);

    let mut attrs = Map::new();
    attrs.insert("protocol".into(), json!("kerberos"));
    attrs.insert("timestamp".into(), opt_str(pkt.timestamp.as_deref()));
    attrs.insert("src_ip".into(), json!(pkt.src_ip));
    attrs.insert("src_port".into(), json!(pkt.src_port));
    attrs.insert("dst_ip".into(), json!(pkt.dst_ip));
    attrs.insert("dst_port".into(), json!(pkt.dst_port));
    attrs.insert("operation".into(), json!(operation));
    attrs.insert("share_path".into(), Value::Null);
    attrs.insert("realm".into(), opt_str(realm.as_deref()));
    attrs.insert("principal".into(), opt_str(principal.as_deref()));
    attrs.insert("packet_number".into(), json!(pkt.packet_number));

    Some(Artifact {
        artifact_type: "network.protocol_event".to_owned(),
        category: "network".to_owned(),
        timestamp: pkt.timestamp.clone(),
        attributes: attrs,
        provenance: ctx.provenance(
            "parse_kerberos",
            Some(format!("packet:{}", pkt.packet_number)),
        ),
        sensitivity: "private".to_owned(),
    })
}

fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut val = 0usize;
        for &b in &input[2..2 + count] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

fn find_der_context_tag(mut seq_body: &[u8], wanted_tag: u8) -> Option<&[u8]> {
    for _ in 0..MAX_ASN1_ITEMS {
        if seq_body.is_empty() {
            break;
        }
        let (tag, body, rest) = parse_der_tlv(seq_body)?;
        if tag == wanted_tag {
            return Some(body);
        }
        seq_body = rest;
    }
    None
}

fn parse_der_string(input: &[u8]) -> Option<String> {
    let (tag, body, _) = parse_der_tlv(input)?;
    // GeneralString (0x1b), UTF8String (0x0c), PrintableString (0x13), IA5String (0x16)
    if !matches!(tag, 0x1b | 0x0c | 0x13 | 0x16) {
        return None;
    }
    let s = sanitize_text(&String::from_utf8_lossy(body), 512);
    if s.is_empty() { None } else { Some(s) }
}

fn parse_krb_principal(input: &[u8], depth: usize) -> Option<String> {
    if depth >= MAX_ASN1_DEPTH {
        return None;
    }
    let (tag, seq_body, _) = parse_der_tlv(input)?;
    if tag != 0x30 {
        return None;
    }
    // PrincipalName ::= SEQUENCE { name-type [0] Int32, name-string [1] SEQUENCE OF KerberosString }
    let name_string_wrap = find_der_context_tag(seq_body, 0xa1)?;
    let (list_tag, mut list_body, _) = parse_der_tlv(name_string_wrap)?;
    if list_tag != 0x30 {
        return None;
    }
    let mut parts = Vec::new();
    for _ in 0..16 {
        if list_body.is_empty() {
            break;
        }
        let (item_tag, item_body, rest) = parse_der_tlv(list_body)?;
        if matches!(item_tag, 0x1b | 0x0c | 0x13 | 0x16) {
            let s = sanitize_text(&String::from_utf8_lossy(item_body), 256);
            if !s.is_empty() {
                parts.push(s);
            }
        }
        list_body = rest;
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn opt_str(v: Option<&str>) -> Value {
    v.map_or(Value::Null, |s| Value::String(s.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_compression_pointer_loop_is_rejected() {
        // Cyclic pointer: offset 0 points to offset 0 (`0xc0 0x00`).
        let cyclic = [0xc0, 0x00];
        assert!(decode_dns_name(&cyclic, 0).is_none());

        // Chain exceeding 16 jumps (17 pointers).
        let mut chain = Vec::new();
        for i in 0..18usize {
            let next = (i + 1) * 2;
            chain.push(0xc0 | ((next >> 8) as u8 & 0x3f));
            chain.push((next & 0xff) as u8);
        }
        chain.push(0x00);
        assert!(decode_dns_name(&chain, 0).is_none());
    }

    #[test]
    fn grease_filter_matches_rfc8701_values_only() {
        assert!(is_grease(0x0a0a));
        assert!(is_grease(0x1a1a));
        assert!(is_grease(0xfafa));
        assert!(!is_grease(0x0a1a));
        assert!(!is_grease(0x1301));
        assert!(!is_grease(0x0000));
    }
}
