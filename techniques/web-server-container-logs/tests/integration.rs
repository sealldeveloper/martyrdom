use martyrdom_web_server_container_logs::{
    CollectingSink, InputMessage, ParserConfig, PluginError,
    bolt::{BOLT_MAGIC, BOLT_VERSION, FLAG_BRANCH, FLAG_LEAF, FLAG_META, LEAF_FLAG_BUCKET, fnv1a_64},
    parse_input,
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

const PAGE_HEADER_SIZE: usize = 16;
const META_PAYLOAD_SIZE: usize = 64;
const BRANCH_ELEM_SIZE: usize = 16;
const LEAF_ELEM_SIZE: usize = 16;
const BUCKET_HEADER_SIZE: usize = 16;

fn make_input(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

fn write_meta_page(
    buf: &mut [u8],
    pgid: u64,
    page_size: usize,
    root_pgid: u64,
    high_water: u64,
    txid: u64,
) {
    let off = (pgid as usize) * page_size;
    let page = &mut buf[off..off + page_size];
    page[0..8].copy_from_slice(&pgid.to_le_bytes());
    page[8..10].copy_from_slice(&FLAG_META.to_le_bytes());
    let meta = &mut page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + META_PAYLOAD_SIZE];
    meta[0..4].copy_from_slice(&BOLT_MAGIC.to_le_bytes());
    meta[4..8].copy_from_slice(&BOLT_VERSION.to_le_bytes());
    meta[8..12].copy_from_slice(&(page_size as u32).to_le_bytes());
    meta[16..24].copy_from_slice(&root_pgid.to_le_bytes());
    meta[40..48].copy_from_slice(&high_water.to_le_bytes());
    meta[48..56].copy_from_slice(&txid.to_le_bytes());
    let csum = fnv1a_64(&meta[0..56]);
    meta[56..64].copy_from_slice(&csum.to_le_bytes());
}

fn build_branch_page(pgid: u64, page_size: usize, children: &[(&[u8], u64)]) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    page[0..8].copy_from_slice(&pgid.to_le_bytes());
    page[8..10].copy_from_slice(&FLAG_BRANCH.to_le_bytes());
    page[10..12].copy_from_slice(&(children.len() as u16).to_le_bytes());
    let mut data_cursor = PAGE_HEADER_SIZE + children.len() * BRANCH_ELEM_SIZE;
    for (i, (key, child_pgid)) in children.iter().enumerate() {
        let elem_off = PAGE_HEADER_SIZE + i * BRANCH_ELEM_SIZE;
        let rel_pos = (data_cursor - elem_off) as u32;
        page[elem_off..elem_off + 4].copy_from_slice(&rel_pos.to_le_bytes());
        page[elem_off + 4..elem_off + 8].copy_from_slice(&(key.len() as u32).to_le_bytes());
        page[elem_off + 8..elem_off + 16].copy_from_slice(&child_pgid.to_le_bytes());
        page[data_cursor..data_cursor + key.len()].copy_from_slice(key);
        data_cursor += key.len();
    }
    page
}

fn build_leaf_page(pgid: u64, page_size: usize, items: &[(&[u8], &[u8], bool)]) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    page[0..8].copy_from_slice(&pgid.to_le_bytes());
    page[8..10].copy_from_slice(&FLAG_LEAF.to_le_bytes());
    page[10..12].copy_from_slice(&(items.len() as u16).to_le_bytes());
    let mut data_cursor = PAGE_HEADER_SIZE + items.len() * LEAF_ELEM_SIZE;
    for (i, (k, v, is_bucket)) in items.iter().enumerate() {
        let elem_off = PAGE_HEADER_SIZE + i * LEAF_ELEM_SIZE;
        let flags: u32 = if *is_bucket { LEAF_FLAG_BUCKET } else { 0 };
        let rel_pos = (data_cursor - elem_off) as u32;
        page[elem_off..elem_off + 4].copy_from_slice(&flags.to_le_bytes());
        page[elem_off + 4..elem_off + 8].copy_from_slice(&rel_pos.to_le_bytes());
        page[elem_off + 8..elem_off + 12].copy_from_slice(&(k.len() as u32).to_le_bytes());
        page[elem_off + 12..elem_off + 16].copy_from_slice(&(v.len() as u32).to_le_bytes());
        page[data_cursor..data_cursor + k.len()].copy_from_slice(k);
        data_cursor += k.len();
        page[data_cursor..data_cursor + v.len()].copy_from_slice(v);
        data_cursor += v.len();
    }
    page
}

fn bucket_ref(root_pgid: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&root_pgid.to_le_bytes());
    b
}

fn inline_bucket(items: &[(&[u8], &[u8], bool)]) -> Vec<u8> {
    let needed = PAGE_HEADER_SIZE
        + items.len() * LEAF_ELEM_SIZE
        + items.iter().map(|(k, v, _)| k.len() + v.len()).sum::<usize>();
    let mut header = vec![0u8; BUCKET_HEADER_SIZE];
    let inline_page = build_leaf_page(0, needed, items);
    header.extend_from_slice(&inline_page);
    header
}

fn go_time_binary(unix_sec: i64, nanos: u32) -> [u8; 15] {
    const GO_OFFSET: i64 = 62_135_596_800;
    let mut buf = [0u8; 15];
    buf[0] = 1;
    buf[1..9].copy_from_slice(&(unix_sec + GO_OFFSET).to_be_bytes());
    buf[9..13].copy_from_slice(&nanos.to_be_bytes());
    buf[13..15].copy_from_slice(&(-1i16).to_be_bytes());
    buf
}

/// Build a synthetic BoltDB `meta.db` exercising:
/// - Dual meta pages (page 0 txid=3 pointing to stale page, page 1 txid=11 active)
/// - Branch page (`0x01`) fanning out to two leaf pages (`0x02`) inside `v1/k8s.io/containers`
/// - Nested `v1/k8s.io/containers`, `images`, `snapshots/overlayfs`, and `leases` buckets
fn build_synthetic_containerd_meta_db() -> Vec<u8> {
    let ps = 4096usize;
    let total_pages = 12usize;
    let mut img = vec![0u8; ps * total_pages];

    // Page 0: older txid=3 (root=2), Page 1: newer txid=11 (root=2)
    write_meta_page(&mut img, 0, ps, 2, total_pages as u64, 3);
    write_meta_page(&mut img, 1, ps, 2, total_pages as u64, 11);

    // Page 2 (root): `v1` -> page 3
    let p2 = build_leaf_page(2, ps, &[(b"v1", &bucket_ref(3), true)]);
    img[2 * ps..3 * ps].copy_from_slice(&p2);

    // Page 3 (`v1`): `k8s.io` -> page 4
    let p3 = build_leaf_page(3, ps, &[(b"k8s.io", &bucket_ref(4), true)]);
    img[3 * ps..4 * ps].copy_from_slice(&p3);

    // Page 4 (`v1/k8s.io`): containers -> branch page 5, images -> leaf page 8,
    // snapshots -> leaf page 9, leases -> leaf page 11
    let p4 = build_leaf_page(
        4,
        ps,
        &[
            (b"containers", &bucket_ref(5), true),
            (b"images", &bucket_ref(8), true),
            (b"leases", &bucket_ref(11), true),
            (b"snapshots", &bucket_ref(9), true),
        ],
    );
    img[4 * ps..5 * ps].copy_from_slice(&p4);

    // Page 5 (`containers` branch page): splits across leaf page 6 and leaf page 7
    let p5 = build_branch_page(5, ps, &[(b"ctr-alpha", 6), (b"ctr-beta", 7)]);
    img[5 * ps..6 * ps].copy_from_slice(&p5);

    // Page 6: `ctr-alpha` with inline sub-buckets + Go binary timestamp
    let rt_inline = inline_bucket(&[(b"name", b"io.containerd.runc.v2", false)]);
    let lbl_inline = inline_bucket(&[
        (b"app.secret_key", b"bolt_secret_value_123", false),
        (b"io.kubernetes.pod.name", b"payments-0", false),
        (b"io.kubernetes.pod.namespace", b"prod", false),
    ]);
    let ts_bin = go_time_binary(1_797_597_296, 500_000_000); // 2026-12-18T12:34:56.5Z
    let ctr_alpha = inline_bucket(&[
        (b"createdat", &ts_bin, false),
        (b"image", b"ghcr.io/acme/payments:2.1", false),
        (b"labels", &lbl_inline, true),
        (b"runtime", &rt_inline, true),
        (b"snapshotter", b"overlayfs", false),
    ]);
    let p6 = build_leaf_page(6, ps, &[(b"ctr-alpha", &ctr_alpha, true)]);
    img[6 * ps..7 * ps].copy_from_slice(&p6);

    // Page 7: `ctr-beta` stored as direct JSON leaf blob
    let ctr_beta_json = br#"{"image":"docker.io/library/redis:7.4","runtime":"io.containerd.runc.v2","createdat":"2026-12-18T12:40:00Z","labels":{"tier":"cache"}}"#;
    let p7 = build_leaf_page(7, ps, &[(b"ctr-beta", ctr_beta_json, false)]);
    img[7 * ps..8 * ps].copy_from_slice(&p7);

    // Page 8 (`images`): `ghcr.io/acme/payments:2.1`
    let target_inline = inline_bucket(&[
        (b"digest", b"sha256:abcdef0123456789", false),
        (
            b"mediatype",
            b"application/vnd.oci.image.manifest.v1+json",
            false,
        ),
        (b"size", b"1048576", false),
    ]);
    let img_val = inline_bucket(&[
        (b"createdat", b"2026-12-18T12:00:00Z", false),
        (b"target", &target_inline, true),
    ]);
    let p8 = build_leaf_page(8, ps, &[(b"ghcr.io/acme/payments:2.1", &img_val, true)]);
    img[8 * ps..9 * ps].copy_from_slice(&p8);

    // Page 9 (`snapshots`): `overlayfs` -> page 10
    let p9 = build_leaf_page(9, ps, &[(b"overlayfs", &bucket_ref(10), true)]);
    img[9 * ps..10 * ps].copy_from_slice(&p9);

    // Page 10 (`snapshots/overlayfs`): `snap-01`
    let snap_val = inline_bucket(&[
        (b"createdat", b"2026-12-18T12:15:00Z", false),
        (b"name", b"snap-01", false),
        (b"parent", b"sha256:base-layer-0", false),
    ]);
    let p10 = build_leaf_page(10, ps, &[(b"snap-01", &snap_val, true)]);
    img[10 * ps..11 * ps].copy_from_slice(&p10);

    // Page 11 (`leases`): `lease-k8s-1`
    let lease_val = inline_bucket(&[(b"createdat", b"2026-12-18T12:10:00Z", false)]);
    let p11 = build_leaf_page(11, ps, &[(b"lease-k8s-1", &lease_val, true)]);
    img[11 * ps..12 * ps].copy_from_slice(&p11);

    img
}

#[test]
fn parses_all_web_and_proxy_access_logs() {
    let dir = TempDir::new().unwrap();
    let cfg = ParserConfig::default();
    let cancelled = Arc::new(AtomicBool::new(false));

    // 1. Apache / Nginx Combined log
    let nginx_path = dir.path().join("access.log");
    fs::write(
        &nginx_path,
        concat!(
            "192.0.2.10 - frank [18/Dec/2026:12:34:56 +0000] \"GET /index.html HTTP/1.1\" 200 2326 \"https://example.com/\" \"Mozilla/5.0\"\n",
            "shop.example.com 198.51.100.22 - - [18/Dec/2026:12:35:00 -0500] \"POST /checkout HTTP/2.0\" 302 0 \"https://shop.example.com/cart\" \"curl/8.6\" \"203.0.113.77\"\n"
        ),
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("in-nginx", nginx_path, "/var/log/nginx/access.log"),
        &cfg,
        cancelled.clone(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(sink.artifacts[0].artifact_type, "server.http_access");
    assert_eq!(sink.artifacts[0].category, "network");
    assert_eq!(sink.artifacts[0].sensitivity, "private");
    assert_eq!(sink.artifacts[0].attributes["server_type"], "nginx");
    assert_eq!(sink.artifacts[0].attributes["timestamp"], "2026-12-18T12:34:56Z");
    assert_eq!(sink.artifacts[0].attributes["remote_user"], "frank");
    assert_eq!(sink.artifacts[1].attributes["vhost"], "shop.example.com");
    assert_eq!(sink.artifacts[1].attributes["timestamp"], "2026-12-18T17:35:00Z");
    assert_eq!(sink.artifacts[1].attributes["forwarded_for"], "203.0.113.77");

    // 2. Caddy JSON log preserving Authorization, Cookie, X-Api-Key & Set-Cookie verbatim
    let caddy_path = dir.path().join("caddy.log");
    fs::write(
        &caddy_path,
        "{\"level\":\"info\",\"ts\":1797597296.25,\"request\":{\"remote_ip\":\"203.0.113.8\",\"remote_port\":\"60123\",\"client_ip\":\"203.0.113.8\",\"proto\":\"HTTP/2.0\",\"method\":\"GET\",\"host\":\"vault.example.com\",\"uri\":\"/api/secrets\",\"headers\":{\"User-Agent\":[\"Go-http-client/2.0\"],\"Authorization\":[\"Bearer VERY_SECRET_BEARER_TOKEN_999\"],\"Cookie\":[\"sid=VERY_SECRET_COOKIE_888\"],\"X-Api-Key\":[\"VERY_SECRET_API_KEY_666\"]}},\"resp_headers\":{\"Set-Cookie\":[\"sid=VERY_SECRET_SET_COOKIE_777\"]},\"duration\":0.014,\"size\":1024,\"status\":200}\n",
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("in-caddy", caddy_path, "/var/log/caddy/access.log"),
        &cfg,
        cancelled.clone(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts[0].attributes["server_type"], "caddy");
    assert_eq!(sink.artifacts[0].attributes["status_code"], 200);
    assert_eq!(sink.artifacts[0].attributes["user_agent"], "Go-http-client/2.0");
    assert_eq!(
        sink.artifacts[0].attributes["headers"]["Authorization"],
        "Bearer VERY_SECRET_BEARER_TOKEN_999"
    );
    assert_eq!(
        sink.artifacts[0].attributes["headers"]["Cookie"],
        "sid=VERY_SECRET_COOKIE_888"
    );
    assert_eq!(
        sink.artifacts[0].attributes["headers"]["X-Api-Key"],
        "VERY_SECRET_API_KEY_666"
    );
    assert_eq!(
        sink.artifacts[0].attributes["response_headers"]["Set-Cookie"],
        json!(["sid=VERY_SECRET_SET_COOKIE_777"])
    );

    // 3. HAProxy HTTP log preserving captured cookies verbatim
    let haproxy_path = dir.path().join("haproxy.log");
    fs::write(
        &haproxy_path,
        "Dec 18 12:34:56 lb-01 haproxy[9876]: 198.51.100.44:50200 [18/Dec/2026:12:34:56.789] https-in~ api_pool/node2 0/0/1/12/13 200 8192 RAW_HAPROXY_REQ_COOKIE RAW_HAPROXY_RESP_COOKIE ---- 8/8/2/1/0 0/0 \"DELETE /v1/session HTTP/1.1\"\n",
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("in-haproxy", haproxy_path, "/var/log/haproxy.log"),
        &cfg,
        cancelled.clone(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts[0].attributes["server_type"], "haproxy");
    assert_eq!(sink.artifacts[0].attributes["backend"], "api_pool");
    assert_eq!(sink.artifacts[0].attributes["server"], "node2");
    assert_eq!(sink.artifacts[0].attributes["termination_state"], "----");
    assert_eq!(sink.artifacts[0].attributes["method"], "DELETE");
    assert_eq!(
        sink.artifacts[0].attributes["request_cookie"],
        "RAW_HAPROXY_REQ_COOKIE"
    );
    assert_eq!(
        sink.artifacts[0].attributes["response_cookie"],
        "RAW_HAPROXY_RESP_COOKIE"
    );

    // 4. Squid native access.log
    let squid_path = dir.path().join("squid_access.log");
    fs::write(
        &squid_path,
        "1797597296.450    210 10.1.2.3 TCP_MISS/200 40960 CONNECT downloads.example.org:443 bob HIER_DIRECT/93.184.216.34 -\n",
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("in-squid", squid_path, "/var/log/squid/access.log"),
        &cfg,
        cancelled,
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts[0].attributes["server_type"], "squid");
    assert_eq!(sink.artifacts[0].attributes["proxy_action"], "TCP_MISS");
    assert_eq!(sink.artifacts[0].attributes["status_code"], 200);
    assert_eq!(sink.artifacts[0].attributes["duration_ms"], 210.0);
    assert_eq!(sink.artifacts[0].attributes["remote_user"], "bob");
}

#[test]
fn parses_docker_configs_and_logs_and_k8s_cri_logs() {
    let dir = TempDir::new().unwrap();
    let cfg = ParserConfig::default();
    let cancelled = Arc::new(AtomicBool::new(false));

    // Docker config.v2.json + companion hostconfig.json
    let cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let config_path = dir.path().join("config.v2.json");
    let hostconfig_path = dir.path().join("hostconfig.json");
    fs::write(
        &config_path,
        serde_json::to_vec(&json!({
            "ID": cid,
            "Name": "/worker-prod",
            "Created": "2026-12-18T08:00:00Z",
            "State": {
                "Running": true,
                "Pid": 1337,
                "StartedAt": "2026-12-18T08:00:05Z",
                "FinishedAt": "0001-01-01T00:00:00Z"
            },
            "Config": {
                "Image": "acme/worker:3.0",
                "Cmd": ["run", "--workers=4"],
                "Entrypoint": ["/bin/worker"],
                "WorkingDir": "/app",
                "Env": [
                    "LOG_LEVEL=info",
                    "POSTGRES_PASSWORD=DO_NOT_LEAK_POSTGRES_PW",
                    "AWS_SECRET_ACCESS_KEY=DO_NOT_LEAK_AWS_KEY",
                    "SERVICE_AUTH_TOKEN=DO_NOT_LEAK_AUTH_TOKEN"
                ]
            },
            "MountPoints": {
                "/var/data": {
                    "Source": "/srv/worker/data",
                    "Destination": "/var/data",
                    "RW": true
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &hostconfig_path,
        serde_json::to_vec(&json!({
            "Privileged": true,
            "NetworkMode": "host",
            "CapAdd": ["NET_ADMIN", "SYS_PTRACE"],
            "Binds": ["/etc/ssl:/certs:ro"],
            "PortBindings": {
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut input = make_input(
        "in-docker-cfg",
        config_path,
        &format!("/var/lib/docker/containers/{cid}/config.v2.json"),
    );
    input.companions.push(hostconfig_path.clone());
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &cfg, cancelled.clone(), &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    let rec = &sink.artifacts[0];
    assert_eq!(rec.artifact_type, "server.container_record");
    assert_eq!(rec.category, "system");
    assert_eq!(rec.attributes["privileged"], true);
    assert_eq!(rec.attributes["network_mode"], "host");
    assert_eq!(rec.attributes["cap_add"], json!(["NET_ADMIN", "SYS_PTRACE"]));
    assert_eq!(rec.attributes["has_secret_env_keys"], true);
    assert_eq!(
        rec.attributes["env_keys"],
        json!([
            "LOG_LEVEL",
            "POSTGRES_PASSWORD",
            "AWS_SECRET_ACCESS_KEY",
            "SERVICE_AUTH_TOKEN"
        ])
    );
    assert_eq!(
        rec.attributes["env"],
        json!([
            "LOG_LEVEL=info",
            "POSTGRES_PASSWORD=DO_NOT_LEAK_POSTGRES_PW",
            "AWS_SECRET_ACCESS_KEY=DO_NOT_LEAK_AWS_KEY",
            "SERVICE_AUTH_TOKEN=DO_NOT_LEAK_AUTH_TOKEN"
        ])
    );

    // Standalone hostconfig.json
    let mut hc_sink = CollectingSink::default();
    let hc_stats = parse_input(
        &make_input(
            "in-hc",
            hostconfig_path,
            &format!("/var/lib/docker/containers/{cid}/hostconfig.json"),
        ),
        &cfg,
        cancelled.clone(),
        &mut hc_sink,
    )
    .unwrap();
    assert_eq!(hc_stats.artifacts, 1);
    assert_eq!(hc_sink.artifacts[0].attributes["container_id"], cid);
    assert_eq!(hc_sink.artifacts[0].attributes["privileged"], true);

    // Docker *-json.log
    let dlog_path = dir.path().join(format!("{cid}-json.log"));
    fs::write(
        &dlog_path,
        concat!(
            "{\"log\":\"Server listening on :8080\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-18T12:00:01.123456789Z\"}\n",
            "{\"log\":\"WARN retrying db connection\\n\",\"stream\":\"stderr\",\"time\":\"2026-12-18T12:00:02.000000000Z\"}\n"
        ),
    )
    .unwrap();
    let mut dlog_sink = CollectingSink::default();
    let dlog_stats = parse_input(
        &make_input(
            "in-dlog",
            dlog_path,
            &format!("/var/lib/docker/containers/{cid}/{cid}-json.log"),
        ),
        &cfg,
        cancelled.clone(),
        &mut dlog_sink,
    )
    .unwrap();
    assert_eq!(dlog_stats.artifacts, 2);
    assert_eq!(dlog_sink.artifacts[0].artifact_type, "server.container_log");
    assert_eq!(dlog_sink.artifacts[0].attributes["container_id"], cid);
    assert_eq!(dlog_sink.artifacts[0].attributes["stream"], "stdout");
    assert_eq!(
        dlog_sink.artifacts[0].attributes["message"],
        "Server listening on :8080"
    );
    assert_eq!(dlog_sink.artifacts[1].attributes["stream"], "stderr");

    // Kubernetes CRI pod log
    let cri_path = dir.path().join("0.log");
    fs::write(
        &cri_path,
        concat!(
            "2026-12-18T12:10:00.111111111Z stdout P first half \n",
            "2026-12-18T12:10:00.222222222Z stderr F second half complete\n"
        ),
    )
    .unwrap();
    let mut cri_sink = CollectingSink::default();
    let cri_stats = parse_input(
        &make_input(
            "in-cri",
            cri_path,
            "/var/log/pods/payments_api-7d9c_aaaa-bbbb-cccc/server/0.log",
        ),
        &cfg,
        cancelled,
        &mut cri_sink,
    )
    .unwrap();
    assert_eq!(cri_stats.artifacts, 2);
    assert_eq!(cri_sink.artifacts[0].artifact_type, "server.container_log");
    assert_eq!(cri_sink.artifacts[0].attributes["pod_namespace"], "payments");
    assert_eq!(cri_sink.artifacts[0].attributes["pod_name"], "api-7d9c");
    assert_eq!(cri_sink.artifacts[0].attributes["container_name"], "server");
    assert_eq!(cri_sink.artifacts[0].attributes["partial"], true);
    assert_eq!(cri_sink.artifacts[1].attributes["partial"], false);
    assert_eq!(cri_sink.artifacts[1].attributes["stream"], "stderr");
}

#[test]
fn parses_synthetic_containerd_bolt_meta_db() {
    let dir = TempDir::new().unwrap();
    let meta_path = dir.path().join("meta.db");
    fs::write(&meta_path, build_synthetic_containerd_meta_db()).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(
            "in-bolt",
            meta_path,
            "/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    // 2 containers (via branch page split) + 1 image + 1 snapshot + 1 lease = 5 records
    assert_eq!(stats.artifacts, 5);
    assert_eq!(stats.container_records, 5);

    let alpha = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["container_id"] == "ctr-alpha")
        .unwrap();
    assert_eq!(alpha.artifact_type, "server.container_record");
    assert_eq!(alpha.category, "system");
    assert_eq!(alpha.attributes["bolt_txid"], 11);
    assert_eq!(alpha.attributes["image"], "ghcr.io/acme/payments:2.1");
    assert_eq!(alpha.attributes["container_runtime"], "io.containerd.runc.v2");
    assert_eq!(alpha.attributes["created_at"], "2026-12-18T12:34:56.5Z");
    assert_eq!(alpha.attributes["labels"]["io.kubernetes.pod.name"], "payments-0");
    assert_eq!(
        alpha.attributes["labels"]["app.secret_key"],
        "bolt_secret_value_123"
    );

    let beta = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["container_id"] == "ctr-beta")
        .unwrap();
    assert_eq!(beta.attributes["image"], "docker.io/library/redis:7.4");

    let image = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["record_type"] == "image")
        .unwrap();
    assert_eq!(image.attributes["digest"], "sha256:abcdef0123456789");
    assert_eq!(image.attributes["size"], 1_048_576);

    let snap = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["record_type"] == "snapshot")
        .unwrap();
    assert_eq!(snap.attributes["snapshotter"], "overlayfs");
    assert_eq!(snap.attributes["parent"], "sha256:base-layer-0");
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_handles_cancellation() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real_file = dir.path().join("real_access.log");
    fs::write(
        &real_file,
        "192.0.2.1 - - [18/Dec/2026:12:34:56 +0000] \"GET / HTTP/1.1\" 200 12\n",
    )
    .unwrap();
    let link_path = dir.path().join("access.log");
    symlink(&real_file, &link_path).unwrap();

    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("in-sym", link_path, "/var/log/nginx/access.log"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput));
    assert_eq!(err.code(), "UNSUPPORTED_INPUT");

    // Pre-cancelled token immediately returns PluginError::Cancelled
    let err_cancel = parse_input(
        &make_input("in-cancel", real_file, "/var/log/nginx/access.log"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err_cancel, PluginError::Cancelled));
    assert_eq!(err_cancel.code(), "CANCELLED");
}

#[test]
fn subprocess_martyrdom_plugin_v1_jsonl_protocol_end_to_end() {
    let dir = TempDir::new().unwrap();
    let access_path = dir.path().join("access.log");
    fs::write(
        &access_path,
        "192.0.2.55 - - [18/Dec/2026:12:34:56 +0000] \"GET /status HTTP/1.1\" 200 42 \"-\" \"probe/1.0\"\n",
    )
    .unwrap();

    let meta_path = dir.path().join("meta.db");
    fs::write(&meta_path, build_synthetic_containerd_meta_db()).unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-web-server-container-logs");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut read_frame = || -> Value {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).expect("read stdout frame");
        assert!(n > 0, "unexpected EOF from plugin stdout");
        serde_json::from_str(&line).expect("valid JSONL frame")
    };

    // 0. Invalid config key is rejected cleanly with INVALID_CONFIG
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad",
            "config": { "bogusKey": 123 }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let bad_start = read_frame();
    assert_eq!(bad_start["type"], "error");
    assert_eq!(bad_start["code"], "INVALID_CONFIG");

    // 1. Start with valid allowlisted config
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-e2e-1",
            "config": {
                "maxInputBytes": 16 * 1024 * 1024,
                "maxBoltBytes": 8 * 1024 * 1024,
                "maxRecords": 1000,
                "maxLineBytes": 32768
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let ready = read_frame();
    assert_eq!(ready["type"], "ready");
    assert_eq!(ready["capabilities"]["containerd_bolt_meta_db"], true);

    // 2. Process nginx access log and wait for completion
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "i1",
            "staged_path": access_path,
            "metadata": { "source_path": "/var/log/nginx/access.log" }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut i1_artifacts = Vec::new();
    loop {
        let frame = read_frame();
        if frame["type"] == "artifact" && frame["input_id"] == "i1" {
            i1_artifacts.push(frame);
        } else if frame["type"] == "complete" && frame["input_id"] == "i1" {
            break;
        }
    }
    assert_eq!(i1_artifacts.len(), 1);
    assert_eq!(i1_artifacts[0]["artifact"]["type"], "server.http_access");

    // 3. Process containerd BoltDB meta.db and wait for completion
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "i2",
            "staged_path": meta_path,
            "metadata": { "source_path": "/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db" }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut i2_artifacts = Vec::new();
    loop {
        let frame = read_frame();
        if frame["type"] == "artifact" && frame["input_id"] == "i2" {
            i2_artifacts.push(frame);
        } else if frame["type"] == "complete" && frame["input_id"] == "i2" {
            break;
        }
    }
    assert_eq!(i2_artifacts.len(), 5);
    assert!(
        i2_artifacts
            .iter()
            .all(|f| f["artifact"]["type"] == "server.container_record")
    );

    // 4. Send cancel, then another input (should report CANCELLED), then finish
    writeln!(stdin, "{}", json!({"type": "cancel"})).unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "i3",
            "staged_path": access_path,
            "metadata": { "source_path": "/var/log/nginx/access.log" }
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let mut i3_err = None;
    let mut i3_complete = None;
    loop {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).expect("read trailing stdout");
        if n == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let frame: Value = serde_json::from_str(&line).unwrap();
        if frame["type"] == "error" && frame["input_id"] == "i3" {
            i3_err = Some(frame);
        } else if frame["type"] == "complete" && frame["input_id"] == "i3" {
            i3_complete = Some(frame);
        }
    }

    let status = child.wait().expect("wait plugin");
    assert!(status.success());

    let i3_err = i3_err.expect("expected cancel error frame for i3");
    assert_eq!(i3_err["code"], "CANCELLED");

    let i3_complete = i3_complete.expect("expected complete frame for i3");
    assert_eq!(i3_complete["stats"]["cancelled"], true);
}
