# Web Server, Proxy, and Container Logs Technique

Standalone, opt-in Martyrdom forensic technique (`org.martyrdom.server.web-container-logs`, protocol `martyrdom.plugin/v1`) for offline parsing of web server access logs, reverse proxy logs, Docker container metadata and logs, Kubernetes CRI pod logs, and containerd BoltDB metadata stores.

## Supported Sources

### Web & Proxy Access Logs (`server.http_access`)
- **Apache / Nginx**: Common and Combined Log Format (with optional leading vhost and trailing `X-Forwarded-For`).
- **Caddy**: Structured JSON access logs (`ts`, `request.*`, `status`, `size`, `duration`, `User-Agent`, `Referer`, `headers`, `response_headers`). Request and response headers (including `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, and `X-Auth-Token`) are preserved verbatim within bounded length limits.
- **HAProxy**: HTTP and TCP syslog access logs (`client_ip`, `client_port`, `frontend`, `backend`, `server`, `status_code`, `response_bytes`, `termination_state`, `duration_ms`, `method`, `uri`, `request_cookie`, `response_cookie`). Captured request/response cookie fields are preserved verbatim within bounded length limits.
- **Squid**: Native `access.log` format (`epoch.ms`, `duration_ms`, `client_ip`, `action/status`, `bytes`, `method`, `url`, `rfc931_user`, `hierarchy/peer`, `mime`).

### Container & Kubernetes Artifacts (`server.container_record`, `server.container_log`)
- **Docker `config.v2.json` & `hostconfig.json`**: Container identity, image, lifecycle timestamps, runtime state, command/entrypoint, working directory, privilege/capability flags, network mode, mounts, and port bindings. Preserves bounded environment `KEY=VALUE` entries in `env` alongside `env_keys` and the `has_secret_env_keys` indicator.
- **containerd `meta.db`**: Pure-Rust read-only BoltDB / bbolt parser validating dual meta pages (`0xED0CDAED` magic, FNV-1a checksum, higher `txid`), traversing branch (`0x01`) and leaf (`0x02`) pages (including inline sub-buckets) with visited-page cycle detection and bounded depth/record caps across `v1/<namespace>/containers`, `images`, `snapshots`, and `leases`, preserving label values verbatim within bounded length limits.
- **Docker `*-json.log` & Kubernetes CRI pod logs**: Streaming line-bounded parser normalizing timestamps to RFC 3339 UTC, extracting stream (`stdout`/`stderr`), partial flag (`P`/`F`), path-inferred container/pod identity, and UTF-8 safe bounded messages (up to 8 KiB).

## Security & Resource Bounds
- Offline only (`network: false`).
- Rejects symlinks and non-regular files before reading.
- Strict `start.config` allowlist: `maxInputBytes`, `maxBoltBytes`, `maxRecords`, `maxLineBytes`.
- Responsive `cancel` handling and 64 MiB protocol output cap.

## Validation & Testing

```bash
python3 scripts/techniques.py validate web-server-container-logs
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/web-server-container-logs/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/web-server-container-logs/Cargo.toml --offline --locked --all-targets
```
