use std::{
    fs::File,
    io::{Cursor, Write},
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::AtomicBool,
    },
};

use martyrdom_network_capture_artifacts::{
    CollectingSink, InputMessage, ParserConfig, PluginError, parse_input,
};
use md5::{Digest as _, Md5};
use serde_json::{Map, Value, json};
use tempfile::tempdir;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn make_input(path: &Path, input_id: &str, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: input_id.to_owned(),
        object_id: None,
        staged_path: path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

// ---------------------------------------------------------------------------
// Packet Construction Helpers
// ---------------------------------------------------------------------------

fn build_ethernet(ethertype: u16, vlan: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(18 + payload.len());
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    if let Some(vid) = vlan {
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&vid.to_be_bytes());
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45); // version=4, ihl=5
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF, frag offset 0
    pkt.push(64);
    pkt.push(proto);
    pkt.extend_from_slice(&[0x00, 0x00]); // checksum
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

fn build_ipv6(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(40 + payload.len());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.push(next_hdr);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

fn build_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut seg = Vec::with_capacity(udp_len as usize);
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&udp_len.to_be_bytes());
    seg.extend_from_slice(&[0x00, 0x00]);
    seg.extend_from_slice(payload);
    seg
}

fn build_tcp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut seg = Vec::with_capacity(20 + payload.len());
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&1u32.to_be_bytes()); // seq
    seg.extend_from_slice(&1u32.to_be_bytes()); // ack
    seg.push(0x50); // data offset = 5 (20 bytes)
    seg.push(0x18); // PSH+ACK
    seg.extend_from_slice(&65535u16.to_be_bytes());
    seg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    seg.extend_from_slice(payload);
    seg
}

fn build_pcap_le(link_type: u32, packets: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // LE microsecond magic
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&link_type.to_le_bytes());

    for (sec, usec, data) in packets {
        out.extend_from_slice(&sec.to_le_bytes());
        out.extend_from_slice(&usec.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn build_pcap_be_nano(link_type: u32, packets: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xa1, 0xb2, 0x3c, 0x4d]); // BE nanosecond magic
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&65535u32.to_be_bytes());
    out.extend_from_slice(&link_type.to_be_bytes());

    for (sec, nsec, data) in packets {
        out.extend_from_slice(&sec.to_be_bytes());
        out.extend_from_slice(&nsec.to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn push_pcapng_block_le(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
    let pad = (4 - (body.len() % 4)) % 4;
    let total_len = (12 + body.len() + pad) as u32;
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + pad, 0);
    out.extend_from_slice(&total_len.to_le_bytes());
}

fn build_pcapng_le(link_type: u16, epb_packets: &[(u64, Vec<u8>)], spb_packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();

    // SHB
    let mut shb = Vec::new();
    shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    push_pcapng_block_le(&mut out, 0x0a0d_0d0a, &shb);

    // IDB with if_tsresol = 6 (microseconds)
    let mut idb = Vec::new();
    idb.extend_from_slice(&link_type.to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&65535u32.to_le_bytes());
    // option code 9 (if_tsresol), len 1, value 6, 3 bytes padding
    idb.extend_from_slice(&9u16.to_le_bytes());
    idb.extend_from_slice(&1u16.to_le_bytes());
    idb.extend_from_slice(&[6, 0, 0, 0]);
    // opt_endofopt
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    push_pcapng_block_le(&mut out, 0x0000_0001, &idb);

    // EPBs
    for (ts_us, frame) in epb_packets {
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes()); // iface_id
        epb.extend_from_slice(&((*ts_us >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(*ts_us as u32).to_le_bytes());
        epb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        epb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        epb.extend_from_slice(frame);
        push_pcapng_block_le(&mut out, 0x0000_0006, &epb);
    }

    // SPBs
    for frame in spb_packets {
        let mut spb = Vec::new();
        spb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        spb.extend_from_slice(frame);
        push_pcapng_block_le(&mut out, 0x0000_0003, &spb);
    }

    out
}

fn encode_dns_labels(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// Build a DNS response with RFC 1035 compression pointers in BOTH Answer NAME (`0xc00c`)
/// and CNAME RDATA (`www` + pointer to `example.com` at offset 16).
fn build_dns_response_with_pointers() -> Vec<u8> {
    let mut msg = Vec::new();
    // Header: txid=0x4242, flags=0x8180 (response, NOERROR), qd=1, an=2, ns=0, ar=0
    msg.extend_from_slice(&0x4242u16.to_be_bytes());
    msg.extend_from_slice(&0x8180u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&2u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());

    // Question at offset 12: "api.example.com" -> [3]api(12..16) [7]example(16..24) [3]com(24..28) [0](28)
    let qname_offset = msg.len();
    assert_eq!(qname_offset, 12);
    msg.extend_from_slice(&encode_dns_labels("api.example.com"));
    msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    // Answer 1: CNAME api.example.com -> edge.example.com (using pointer to offset 12 for name
    // and pointer to offset 16 for "example.com" in RDATA!)
    msg.extend_from_slice(&[0xc0, 0x0c]); // pointer to offset 12 ("api.example.com")
    msg.extend_from_slice(&5u16.to_be_bytes()); // CNAME
    msg.extend_from_slice(&1u16.to_be_bytes()); // IN
    msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
    let mut cname_rdata = Vec::new();
    cname_rdata.push(4);
    cname_rdata.extend_from_slice(b"edge");
    cname_rdata.extend_from_slice(&[0xc0, 0x10]); // pointer to offset 16 ("example.com")
    msg.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
    let edge_offset = msg.len();
    msg.extend_from_slice(&cname_rdata);

    // Answer 2: A edge.example.com -> 93.184.216.34 (using pointer to `edge_offset`)
    msg.push(0xc0 | ((edge_offset >> 8) as u8 & 0x3f));
    msg.push((edge_offset & 0xff) as u8);
    msg.extend_from_slice(&1u16.to_be_bytes()); // A
    msg.extend_from_slice(&1u16.to_be_bytes()); // IN
    msg.extend_from_slice(&120u32.to_be_bytes()); // TTL
    msg.extend_from_slice(&4u16.to_be_bytes());
    msg.extend_from_slice(&[93, 184, 216, 34]);

    msg
}

fn build_tls_client_hello_with_grease(sni: &str) -> Vec<u8> {
    let mut body = Vec::new();
    // Legacy client version: TLS 1.2 (0x0303 = 771)
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    // 32-byte random
    body.extend_from_slice(&[0x11u8; 32]);
    // Session ID len = 0
    body.push(0);

    // Cipher suites: GREASE 0x0a0a, 0x1301 (4865), 0x1302 (4866), 0xc02f (49199)
    let ciphers: &[u16] = &[0x0a0a, 0x1301, 0x1302, 0xc02f];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for &c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }

    // Compression methods: 1 byte [0x00]
    body.push(1);
    body.push(0);

    // Extensions:
    // - GREASE 0x1a1a (empty)
    // - SNI 0x0000
    // - Supported Groups 0x000a (GREASE 0x2a2a, x25519=29, secp256r1=23)
    // - EC Point Formats 0x000b ([0])
    // - ALPN 0x0010 (["h2", "http/1.1"])
    // - Supported Versions 0x002b (GREASE 0x3a3a, TLS 1.3 0x0304, TLS 1.2 0x0303)
    let mut exts = Vec::new();

    // GREASE ext 0x1a1a
    exts.extend_from_slice(&0x1a1au16.to_be_bytes());
    exts.extend_from_slice(&0u16.to_be_bytes());

    // SNI 0x0000
    let mut sni_data = Vec::new();
    let list_len = (3 + sni.len()) as u16;
    sni_data.extend_from_slice(&list_len.to_be_bytes());
    sni_data.push(0x00); // host_name
    sni_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(sni.as_bytes());
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_data);

    // Supported Groups 0x000a
    let groups: &[u16] = &[0x2a2a, 0x001d, 0x0017];
    let mut grp_data = Vec::new();
    grp_data.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for &g in groups {
        grp_data.extend_from_slice(&g.to_be_bytes());
    }
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&(grp_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&grp_data);

    // EC Point Formats 0x000b
    exts.extend_from_slice(&0x000bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&[1, 0]);

    // ALPN 0x0010
    let mut alpn_list = Vec::new();
    for proto in ["h2", "http/1.1"] {
        alpn_list.push(proto.len() as u8);
        alpn_list.extend_from_slice(proto.as_bytes());
    }
    let mut alpn_data = Vec::new();
    alpn_data.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
    alpn_data.extend_from_slice(&alpn_list);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&(alpn_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_data);

    // Supported Versions 0x002b
    let sv_data: &[u8] = &[6, 0x3a, 0x3a, 0x03, 0x04, 0x03, 0x03];
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&(sv_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(sv_data);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header (0x01 ClientHello + 24-bit length)
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS Record header (0x16 Handshake, TLS 1.0 record version 0x0301)
    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16);
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn build_smb2_tree_connect(unc_path: &str) -> Vec<u8> {
    let mut smb = vec![0u8; 64];
    smb[0..4].copy_from_slice(b"\xfeSMB");
    smb[4..6].copy_from_slice(&64u16.to_le_bytes()); // StructureSize = 64
    smb[12..14].copy_from_slice(&0x0003u16.to_le_bytes()); // TREE_CONNECT
    smb[16..20].copy_from_slice(&0u32.to_le_bytes()); // Flags (request)

    let utf16: Vec<u8> = unc_path
        .encode_utf16()
        .flat_map(|cu| cu.to_le_bytes())
        .collect();
    // TREE_CONNECT body: StructureSize=9 (2), Flags=0 (2), PathOffset=72 (2), PathLength (2)
    smb.extend_from_slice(&9u16.to_le_bytes());
    smb.extend_from_slice(&0u16.to_le_bytes());
    smb.extend_from_slice(&72u16.to_le_bytes());
    smb.extend_from_slice(&(utf16.len() as u16).to_le_bytes());
    smb.extend_from_slice(&utf16);

    // Prepend 4-byte NetBIOS session service framing header
    let mut nbss = Vec::with_capacity(4 + smb.len());
    nbss.push(0x00);
    let len = smb.len();
    nbss.push(((len >> 16) & 0xff) as u8);
    nbss.push(((len >> 8) & 0xff) as u8);
    nbss.push((len & 0xff) as u8);
    nbss.extend_from_slice(&smb);
    nbss
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xff {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn build_kerberos_as_req(realm: &str, principal_parts: &[&str]) -> Vec<u8> {
    let mut name_strings = Vec::new();
    for p in principal_parts {
        name_strings.extend_from_slice(&der_tlv(0x1b, p.as_bytes()));
    }
    let name_seq = der_tlv(0x30, &name_strings);
    let mut cname_seq_body = Vec::new();
    cname_seq_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[1]))); // name-type NT-PRINCIPAL
    cname_seq_body.extend_from_slice(&der_tlv(0xa1, &name_seq));
    let cname = der_tlv(0xa1, &der_tlv(0x30, &cname_seq_body));
    let realm_field = der_tlv(0xa2, &der_tlv(0x1b, realm.as_bytes()));

    let mut req_body_inner = Vec::new();
    req_body_inner.extend_from_slice(&cname);
    req_body_inner.extend_from_slice(&realm_field);
    let req_body = der_tlv(0xa4, &der_tlv(0x30, &req_body_inner));

    let mut kdc_req_inner = Vec::new();
    kdc_req_inner.extend_from_slice(&der_tlv(0xa1, &der_tlv(0x02, &[5]))); // pvno=5
    kdc_req_inner.extend_from_slice(&der_tlv(0xa2, &der_tlv(0x02, &[10]))); // msg-type=10
    kdc_req_inner.extend_from_slice(&req_body);

    der_tlv(0x6a, &der_tlv(0x30, &kdc_req_inner))
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[test]
fn parses_pcap_dns_with_vlan_and_compression_pointers() {
    let dir = tempdir().unwrap();
    let pcap_path = dir.path().join("dns_vlan.pcap");

    let dns_resp = build_dns_response_with_pointers();
    let udp = build_udp(53, 51234, &dns_resp);
    let ip = build_ipv4(
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(10, 0, 0, 25),
        17,
        &udp,
    );
    let frame = build_ethernet(0x0800, Some(100), &ip);

    let pcap = build_pcap_le(1, &[(1_710_000_000, 250_000, frame)]);
    std::fs::write(&pcap_path, pcap).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(&pcap_path, "in-dns", "/captures/dns_vlan.pcap"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.packets, 1);
    assert_eq!(sink.artifacts.len(), 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "network.dns_query");
    assert_eq!(art.category, "network");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["query_name"], "api.example.com");
    assert_eq!(art.attributes["query_type"], "A");
    assert_eq!(art.attributes["is_response"], true);
    assert_eq!(art.attributes["response_code"], "NOERROR");
    assert_eq!(art.attributes["src_ip"], "8.8.8.8");
    assert_eq!(art.attributes["dst_ip"], "10.0.0.25");
    assert_eq!(art.attributes["packet_number"], 1);

    let answers = art.attributes["answers"].as_array().unwrap();
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0]["name"], "api.example.com");
    assert_eq!(answers[0]["type"], "CNAME");
    assert_eq!(answers[0]["data"], "edge.example.com");
    assert_eq!(answers[1]["name"], "edge.example.com");
    assert_eq!(answers[1]["type"], "A");
    assert_eq!(answers[1]["data"], "93.184.216.34");
}

#[test]
fn parses_pcapng_ipv6_tls_client_hello_and_exact_ja3_with_grease_filtering() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("tls_v6.pcapng");

    let ch = build_tls_client_hello_with_grease("secure.forensics.test");
    let tcp = build_tcp(54321, 443, &ch);
    let ip6 = build_ipv6(
        "2001:db8::10".parse().unwrap(),
        "2001:db8::443".parse().unwrap(),
        6,
        &tcp,
    );
    let frame = build_ethernet(0x86dd, None, &ip6);

    // Also include a Simple Packet Block (SPB) carrying Kerberos AS-REQ over IPv6 UDP 88.
    let krb_payload = build_kerberos_as_req("CORP.LOCAL", &["alice"]);
    let krb_udp = build_udp(49152, 88, &krb_payload);
    let krb_ip6 = build_ipv6(
        "2001:db8::10".parse().unwrap(),
        "2001:db8::88".parse().unwrap(),
        17,
        &krb_udp,
    );
    let krb_frame = build_ethernet(0x86dd, None, &krb_ip6);

    let pcapng = build_pcapng_le(1, &[(1_710_000_000_123_456u64, frame)], &[krb_frame]);
    std::fs::write(&path, pcapng).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(&path, "in-tls", "/captures/tls_v6.pcapng"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.packets, 2);
    assert_eq!(sink.artifacts.len(), 2);

    let tls = &sink.artifacts[0];
    assert_eq!(tls.artifact_type, "network.tls_handshake");
    assert_eq!(tls.category, "network");
    assert_eq!(tls.sensitivity, "private");
    assert_eq!(tls.attributes["sni"], "secure.forensics.test");
    assert_eq!(tls.attributes["tls_version"], "TLS 1.3");
    assert_eq!(tls.attributes["alpn"], json!(["h2", "http/1.1"]));
    assert_eq!(tls.attributes["cipher_count"], 3);
    assert_eq!(tls.attributes["src_ip"], "2001:db8::10");
    assert_eq!(tls.attributes["dst_ip"], "2001:db8::443");

    // Verify exact JA3 string (GREASE 0x0a0a, 0x1a1a, 0x2a2a stripped!) and MD5 hash.
    let expected_ja3_str = "771,4865-4866-49199,0-10-11-16-43,29-23,0";
    let expected_ja3_md5 = hex::encode(Md5::digest(expected_ja3_str.as_bytes()));
    assert_eq!(tls.attributes["ja3_string"], expected_ja3_str);
    assert_eq!(tls.attributes["ja3_hash"], expected_ja3_md5);

    // Verify SPB Kerberos AS-REQ extraction.
    let krb = &sink.artifacts[1];
    assert_eq!(krb.artifact_type, "network.protocol_event");
    assert_eq!(krb.attributes["protocol"], "kerberos");
    assert_eq!(krb.attributes["operation"], "as_req");
    assert_eq!(krb.attributes["realm"], "CORP.LOCAL");
    assert_eq!(krb.attributes["principal"], "alice");
}

#[test]
fn parses_pcap_plaintext_http_preserving_urls_auth_and_cookies_and_smb2_tree_connect() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("http_smb.pcap");

    let req_bytes = concat!(
        "GET /api/data?page=1&token=SUPER_SECRET_TOKEN&password=hunter2 HTTP/1.1\r\n",
        "Host: intranet.corp.local\r\n",
        "User-Agent: ForensicTestAgent/1.0\r\n",
        "Referer: http://portal.corp.local/login?secret=REF_SECRET\r\n",
        "Authorization: Bearer TOP_SECRET_BEARER_JWT\r\n",
        "Cookie: sessionid=COOKIE_SECRET_999\r\n",
        "\r\n"
    )
    .as_bytes();
    let resp_bytes = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 42\r\n",
        "Set-Cookie: sid=SET_COOKIE_SECRET_888; HttpOnly\r\n",
        "\r\n",
        "{\"status\":\"ok\",\"count\":1,\"extra\":\"padding\"}"
    )
    .as_bytes();

    let pkt1 = build_ethernet(
        0x0800,
        None,
        &build_ipv4(
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(10, 1, 2, 100),
            6,
            &build_tcp(55000, 80, req_bytes),
        ),
    );
    let pkt2 = build_ethernet(
        0x0800,
        None,
        &build_ipv4(
            Ipv4Addr::new(10, 1, 2, 100),
            Ipv4Addr::new(10, 1, 2, 3),
            6,
            &build_tcp(80, 55000, resp_bytes),
        ),
    );

    let smb_tc = build_smb2_tree_connect(r"\\fileserver.corp.local\finance");
    let pkt3 = build_ethernet(
        0x0800,
        None,
        &build_ipv4(
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(10, 1, 2, 200),
            6,
            &build_tcp(55111, 445, &smb_tc),
        ),
    );

    let pcap = build_pcap_be_nano(
        1,
        &[
            (1_710_000_100, 100_000_000, pkt1),
            (1_710_000_100, 200_000_000, pkt2),
            (1_710_000_101, 0, pkt3),
        ],
    );
    std::fs::write(&path, pcap).unwrap();

    let mut sink = CollectingSink::default();
    parse_input(
        &make_input(&path, "in-http-smb", "/captures/http_smb.pcap"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(sink.artifacts.len(), 2);

    let http = &sink.artifacts[0];
    assert_eq!(http.artifact_type, "network.http_session");
    assert_eq!(http.attributes["source_format"], "pcap");
    assert_eq!(http.attributes["method"], "GET");
    assert_eq!(http.attributes["host"], "intranet.corp.local");
    assert_eq!(http.attributes["status_code"], 200);
    assert_eq!(http.attributes["content_type"], "application/json");
    assert_eq!(http.attributes["response_bytes"], 42);
    assert_eq!(http.attributes["user_agent"], "ForensicTestAgent/1.0");
    assert_eq!(http.attributes["has_auth_header"], true);
    assert_eq!(
        http.attributes["url"],
        "http://intranet.corp.local/api/data?page=1&token=SUPER_SECRET_TOKEN&password=hunter2"
    );
    assert_eq!(
        http.attributes["referer"],
        "http://portal.corp.local/login?secret=REF_SECRET"
    );
    assert_eq!(
        http.attributes["authorization"],
        "Bearer TOP_SECRET_BEARER_JWT"
    );
    assert_eq!(http.attributes["cookie"], "sessionid=COOKIE_SECRET_999");
    assert_eq!(
        http.attributes["set_cookie"],
        json!(["sid=SET_COOKIE_SECRET_888; HttpOnly"])
    );

    let smb = &sink.artifacts[1];
    assert_eq!(smb.artifact_type, "network.protocol_event");
    assert_eq!(smb.attributes["protocol"], "smb2");
    assert_eq!(smb.attributes["operation"], "tree_connect");
    assert_eq!(
        smb.attributes["share_path"],
        r"\\fileserver.corp.local\finance"
    );
}

#[test]
fn parses_har_preserving_urls_auth_and_cookies_verbatim() {
    let dir = tempdir().unwrap();
    let har_path = dir.path().join("session.har");

    let har_json = json!({
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "startedDateTime": "2024-07-15T09:30:00.123Z",
                    "time": 84.5,
                    "serverIPAddress": "198.51.100.42",
                    "request": {
                        "method": "POST",
                        "url": "https://api.service.test/v2/export?key=APIKEY_SECRET&auth=AUTH_SECRET&token=TOK_SECRET&password=PW_SECRET&secret=SEC_SECRET&format=csv",
                        "httpVersion": "HTTP/2.0",
                        "headers": [
                            {"name": "User-Agent", "value": "Mozilla/5.0 Test"},
                            {"name": "Referer", "value": "https://app.service.test/home?token=REF_TOK"},
                            {"name": "Authorization", "value": "Bearer HAR_SECRET_BEARER"},
                            {"name": "Cookie", "value": "auth=HAR_SECRET_COOKIE"}
                        ],
                        "cookies": [{"name": "auth", "value": "HAR_SECRET_COOKIE"}]
                    },
                    "response": {
                        "status": 201,
                        "bodySize": 1024,
                        "headers": [
                            {"name": "Set-Cookie", "value": "sid=HAR_SET_COOKIE_SECRET"}
                        ],
                        "content": {
                            "size": 1024,
                            "mimeType": "text/csv"
                        }
                    }
                }
            ]
        }
    });
    std::fs::write(&har_path, serde_json::to_vec(&har_json).unwrap()).unwrap();

    let mut sink = CollectingSink::default();
    parse_input(
        &make_input(&har_path, "in-har", "/Downloads/session.har"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(sink.artifacts.len(), 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "network.http_session");
    assert_eq!(art.attributes["source_format"], "har");
    assert_eq!(art.attributes["method"], "POST");
    assert_eq!(art.attributes["host"], "api.service.test");
    assert_eq!(art.attributes["dst_ip"], "198.51.100.42");
    assert_eq!(art.attributes["status_code"], 201);
    assert_eq!(art.attributes["content_type"], "text/csv");
    assert_eq!(art.attributes["response_bytes"], 1024);
    assert_eq!(art.attributes["user_agent"], "Mozilla/5.0 Test");
    assert_eq!(art.attributes["has_auth_header"], true);
    assert_eq!(
        art.attributes["url"],
        "https://api.service.test/v2/export?key=APIKEY_SECRET&auth=AUTH_SECRET&token=TOK_SECRET&password=PW_SECRET&secret=SEC_SECRET&format=csv"
    );
    assert_eq!(
        art.attributes["referer"],
        "https://app.service.test/home?token=REF_TOK"
    );
    assert_eq!(art.attributes["authorization"], "Bearer HAR_SECRET_BEARER");
    assert_eq!(art.attributes["cookie"], "auth=HAR_SECRET_COOKIE");
    assert_eq!(
        art.attributes["set_cookie"],
        json!(["sid=HAR_SET_COOKIE_SECRET"])
    );
}

#[test]
fn parses_saz_archive_preserves_urls_and_headers_skips_traversal_and_rejects_zip_bomb() {
    let dir = tempdir().unwrap();
    let saz_path = dir.path().join("capture.saz");

    {
        let f = File::create(&saz_path).unwrap();
        let mut z = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        // Path traversal entry must be safely ignored (warning incremented, never extracted).
        z.start_file("../escape.txt", opts).unwrap();
        z.write_all(b"evil").unwrap();

        z.start_file("raw/01_c.txt", opts).unwrap();
        z.write_all(
            concat!(
                "GET https://portal.example.org/dashboard?token=SAZ_QUERY_SECRET&tab=1 HTTP/1.1\r\n",
                "Host: portal.example.org\r\n",
                "User-Agent: FiddlerTest/1.0\r\n",
                "Authorization: Basic U0FaX1NFQ1JFVA==\r\n",
                "Cookie: sid=SAZ_COOKIE_SECRET\r\n",
                "\r\n"
            )
            .as_bytes(),
        )
        .unwrap();

        z.start_file("raw/01_s.txt", opts).unwrap();
        z.write_all(
            concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "Content-Length: 19\r\n",
                "\r\n",
                "<html>hello!</html>"
            )
            .as_bytes(),
        )
        .unwrap();

        z.start_file("raw/01_m.xml", opts).unwrap();
        z.write_all(
            br#"<?xml version="1.0" encoding="utf-8"?>
<Session SID="1" BitFlags="0">
  <SessionTimers ClientBeginRequest="2024-08-01T11:22:33.444Z" />
  <SessionFlags>
    <SessionFlag N="x-processinfo" V="chrome:4120" />
    <SessionFlag N="x-hostip" V="203.0.113.10" />
    <SessionFlag N="x-clientip" V="::ffff:127.0.0.1" />
  </SessionFlags>
</Session>"#,
        )
        .unwrap();

        z.finish().unwrap();
    }

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(&saz_path, "in-saz", "/fiddler/capture.saz"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.warnings, 1); // path traversal entry skipped with warning
    assert_eq!(sink.artifacts.len(), 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "network.http_session");
    assert_eq!(art.attributes["source_format"], "saz");
    assert_eq!(art.attributes["timestamp"], "2024-08-01T11:22:33.444Z");
    assert_eq!(art.attributes["client_process"], "chrome:4120");
    assert_eq!(art.attributes["src_ip"], "127.0.0.1");
    assert_eq!(art.attributes["dst_ip"], "203.0.113.10");
    assert_eq!(art.attributes["host"], "portal.example.org");
    assert_eq!(art.attributes["status_code"], 200);
    assert_eq!(art.attributes["response_bytes"], 19);
    assert_eq!(art.attributes["has_auth_header"], true);
    assert_eq!(
        art.attributes["url"],
        "https://portal.example.org/dashboard?token=SAZ_QUERY_SECRET&tab=1"
    );
    assert_eq!(art.attributes["authorization"], "Basic U0FaX1NFQ1JFVA==");
    assert_eq!(art.attributes["cookie"], "sid=SAZ_COOKIE_SECRET");

    // Zip-bomb check: entry decompressing beyond maxZipEntryBytes must be rejected.
    let bomb_path = dir.path().join("bomb.saz");
    {
        let cursor = Cursor::new(Vec::new());
        let mut z = ZipWriter::new(cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        z.start_file("raw/01_c.txt", opts).unwrap();
        let big = vec![b'A'; 128 * 1024];
        z.write_all(&big).unwrap();
        let bytes = z.finish().unwrap().into_inner();
        std::fs::write(&bomb_path, bytes).unwrap();
    }

    let tight_cfg = ParserConfig {
        max_zip_entry_bytes: 8 * 1024,
        ..ParserConfig::default()
    };
    let mut bomb_sink = CollectingSink::default();
    let err = parse_input(
        &make_input(&bomb_path, "in-bomb", "/fiddler/bomb.saz"),
        &tight_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut bomb_sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::ZipLimit(8192)));
}

#[test]
fn handles_malformed_truncated_packets_symlinks_and_cancellation() {
    let dir = tempdir().unwrap();

    // 1. Truncated trailing packet in PCAP succeeds with warning and preserves earlier packet.
    let trunc_path = dir.path().join("truncated.pcap");
    let dns_resp = build_dns_response_with_pointers();
    let frame = build_ethernet(
        0x0800,
        None,
        &build_ipv4(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(192, 168, 1, 5),
            17,
            &build_udp(53, 40000, &dns_resp),
        ),
    );
    let mut pcap = build_pcap_le(1, &[(1_710_000_000, 0, frame)]);
    // Append a truncated packet header announcing 500 bytes but providing only 10 bytes.
    pcap.extend_from_slice(&1_710_000_001u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&500u32.to_le_bytes());
    pcap.extend_from_slice(&500u32.to_le_bytes());
    pcap.extend_from_slice(&[0u8; 10]);
    std::fs::write(&trunc_path, pcap).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(&trunc_path, "in-trunc", "/captures/truncated.pcap"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(stats.warnings, 1);

    // 2. Symlink rejection.
    #[cfg(unix)]
    {
        let link_path = dir.path().join("symlink.pcap");
        std::os::unix::fs::symlink(&trunc_path, &link_path).unwrap();
        let mut sym_sink = CollectingSink::default();
        let err = parse_input(
            &make_input(&link_path, "in-sym", "/captures/symlink.pcap"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sym_sink,
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::UnsupportedInput));
    }

    // 3. Cancellation check.
    let mut cancel_sink = CollectingSink::default();
    let err = parse_input(
        &make_input(&trunc_path, "in-cancel", "/captures/truncated.pcap"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut cancel_sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
}

#[test]
fn plugin_v1_jsonl_subprocess_end_to_end() {
    let dir = tempdir().unwrap();
    let pcap_path = dir.path().join("e2e.pcap");

    let dns_resp = build_dns_response_with_pointers();
    let frame = build_ethernet(
        0x0800,
        None,
        &build_ipv4(
            Ipv4Addr::new(8, 8, 4, 4),
            Ipv4Addr::new(10, 10, 0, 5),
            17,
            &build_udp(53, 53000, &dns_resp),
        ),
    );
    std::fs::write(&pcap_path, build_pcap_le(1, &[(1_710_000_200, 500_000, frame)])).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-network-capture-artifacts"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-e2e-1",
                "config": {
                    "maxPackets": 1000,
                    "maxRecords": 100
                }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "inp-1",
                "staged_path": pcap_path,
                "metadata": {
                    "source_path": "/captures/e2e.pcap"
                }
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["plugin_version"], "0.1.0");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["input_id"], "inp-1");
    assert_eq!(frames[1]["artifact"]["type"], "network.dns_query");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["query_name"],
        "api.example.com"
    );
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["input_id"], "inp-1");
    assert_eq!(frames[2]["stats"]["artifacts"], 1);
    assert_eq!(frames[2]["stats"]["packets"], 1);
}

#[test]
fn covers_extra_link_layers_tls_server_hello_tcp_kerberos_and_limits() {
    let dir = tempdir().unwrap();

    // 1. Raw IP (101) + TLS ServerHello
    let mut sh_body = Vec::new();
    sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
    sh_body.extend_from_slice(&[0x22u8; 32]);
    sh_body.push(0); // session_id_len
    sh_body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    sh_body.push(0); // compression
    // Extensions: supported_versions (0x002b) = 0x0304 (TLS 1.3), ALPN (0x0010) = "h2"
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&5u16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(b"h2");
    sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&exts);

    let mut hs = vec![0x02, 0x00, ((sh_body.len() >> 8) & 0xff) as u8, (sh_body.len() & 0xff) as u8];
    hs.extend_from_slice(&sh_body);
    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    let raw_ip = build_ipv4(
        Ipv4Addr::new(93, 184, 216, 34),
        Ipv4Addr::new(10, 0, 0, 5),
        6,
        &build_tcp(443, 55555, &rec),
    );
    let raw_path = dir.path().join("raw_tls_sh.pcap");
    std::fs::write(&raw_path, build_pcap_le(101, &[(1_710_000_300, 0, raw_ip)])).unwrap();

    let mut sink = CollectingSink::default();
    parse_input(
        &make_input(&raw_path, "in-raw", "/captures/raw_tls_sh.pcap"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].artifact_type, "network.tls_handshake");
    assert_eq!(sink.artifacts[0].attributes["handshake_type"], "server_hello");
    assert_eq!(sink.artifacts[0].attributes["tls_version"], "TLS 1.3");
    assert_eq!(sink.artifacts[0].attributes["alpn"], json!(["h2"]));

    // 2. Linux SLL (113), SLL2 (276), and Loopback/NULL (0) with TCP Kerberos TGS-REQ + SMB2 Negotiate
    let krb_tgs_inner = {
        let mut sname_strs = Vec::new();
        sname_strs.extend_from_slice(&der_tlv(0x1b, b"cifs"));
        sname_strs.extend_from_slice(&der_tlv(0x1b, b"dc01.corp.local"));
        let mut sname_body = Vec::new();
        sname_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[2])));
        sname_body.extend_from_slice(&der_tlv(0xa1, &der_tlv(0x30, &sname_strs)));
        let sname = der_tlv(0xa3, &der_tlv(0x30, &sname_body));
        let realm = der_tlv(0xa2, &der_tlv(0x1b, b"CORP.LOCAL"));
        let mut req_body = Vec::new();
        req_body.extend_from_slice(&realm);
        req_body.extend_from_slice(&sname);
        let kdc_req = [
            der_tlv(0xa1, &der_tlv(0x02, &[5])),
            der_tlv(0xa2, &der_tlv(0x02, &[12])),
            der_tlv(0xa4, &der_tlv(0x30, &req_body)),
        ]
        .concat();
        der_tlv(0x6c, &der_tlv(0x30, &kdc_req))
    };
    // 4-byte TCP record mark prefix
    let mut krb_tcp_payload = (krb_tgs_inner.len() as u32).to_be_bytes().to_vec();
    krb_tcp_payload.extend_from_slice(&krb_tgs_inner);
    let ip_krb = build_ipv4(
        Ipv4Addr::new(10, 0, 0, 9),
        Ipv4Addr::new(10, 0, 0, 2),
        6,
        &build_tcp(49000, 88, &krb_tcp_payload),
    );
    // SLL (113): 16-byte header, protocol 0x0800 at bytes 14..16
    let mut sll_frame = vec![0u8; 16];
    sll_frame[14..16].copy_from_slice(&0x0800u16.to_be_bytes());
    sll_frame.extend_from_slice(&ip_krb);

    let sll_path = dir.path().join("sll_krb.pcap");
    std::fs::write(&sll_path, build_pcap_le(113, &[(1_710_000_400, 0, sll_frame)])).unwrap();
    let mut sll_sink = CollectingSink::default();
    parse_input(
        &make_input(&sll_path, "in-sll", "/captures/sll_krb.pcap"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sll_sink,
    )
    .unwrap();
    assert_eq!(sll_sink.artifacts.len(), 1);
    assert_eq!(sll_sink.artifacts[0].attributes["protocol"], "kerberos");
    assert_eq!(sll_sink.artifacts[0].attributes["operation"], "tgs_req");
    assert_eq!(sll_sink.artifacts[0].attributes["realm"], "CORP.LOCAL");
    assert_eq!(
        sll_sink.artifacts[0].attributes["principal"],
        "cifs/dc01.corp.local"
    );

    // Loopback NULL (0) with SMB2 Negotiate + packet limit enforcement
    let mut smb_neg = vec![0u8; 64];
    smb_neg[0..4].copy_from_slice(b"\xfeSMB");
    smb_neg[4..6].copy_from_slice(&64u16.to_le_bytes());
    smb_neg[12..14].copy_from_slice(&0x0000u16.to_le_bytes());
    let ip_smb = build_ipv4(
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(127, 0, 0, 1),
        6,
        &build_tcp(50000, 445, &smb_neg),
    );
    let mut null_frame = 2u32.to_le_bytes().to_vec(); // AF_INET
    null_frame.extend_from_slice(&ip_smb);

    let null_path = dir.path().join("null_smb.pcap");
    std::fs::write(
        &null_path,
        build_pcap_le(
            0,
            &[
                (1_710_000_500, 0, null_frame.clone()),
                (1_710_000_501, 0, null_frame),
            ],
        ),
    )
    .unwrap();

    // Enforce max_packets = 1
    let mut lim_sink = CollectingSink::default();
    let err = parse_input(
        &make_input(&null_path, "in-lim", "/captures/null_smb.pcap"),
        &ParserConfig {
            max_packets: 1,
            ..ParserConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut lim_sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::PacketLimit(1)));
    assert_eq!(lim_sink.artifacts.len(), 1);
    assert_eq!(lim_sink.artifacts[0].attributes["operation"], "negotiate");

    // SLL2 (276): 20-byte header, protocol 0x0800 at bytes 0..2
    let mut sll2_frame = vec![0u8; 20];
    sll2_frame[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
    sll2_frame.extend_from_slice(&ip_smb);
    let sll2_path = dir.path().join("sll2_smb.pcap");
    std::fs::write(&sll2_path, build_pcap_le(276, &[(1_710_000_600, 0, sll2_frame)])).unwrap();
    let mut sll2_sink = CollectingSink::default();
    parse_input(
        &make_input(&sll2_path, "in-sll2", "/captures/sll2_smb.pcap"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sll2_sink,
    )
    .unwrap();
    assert_eq!(sll2_sink.artifacts.len(), 1);
    assert_eq!(sll2_sink.artifacts[0].attributes["protocol"], "smb2");
    assert_eq!(sll2_sink.artifacts[0].attributes["operation"], "negotiate");
}
