# Martyrdom Network Capture and Web Archive Artifact Parser

Opt-in offline forensic technique (`org.martyrdom.network.captures`, executable `martyrdom-network-capture-artifacts`) implementing `martyrdom.plugin/v1`.

## Supported Formats

- **Classic PCAP** (`.pcap`, `.cap`): Big-endian and little-endian microsecond (`0xa1b2c3d4`, `0xd4c3b2a1`) and nanosecond (`0xa1b23c4d`, `0x4d3cb2a1`) captures.
- **PCAPNG** (`.pcapng`): Section Header Block (SHB), Interface Description Block (IDB with `if_tsresol` and `if_tsoffset`), Enhanced Packet Block (EPB), and Simple Packet Block (SPB).
- **HTTP Archive** (`.har`): JSON `log.entries[]` sessions preserving verbatim URLs, query strings, and captured authentication/cookie headers within bounded length limits.
- **Fiddler Session Archive** (`.saz`): Bounded ZIP extraction of `raw/<id>_c.txt`, `raw/<id>_s.txt`, and `raw/<id>_m.xml` with zip-bomb and path-traversal protection.

## Extracted Artifacts

All artifacts use `category: "network"` and `sensitivity: "private"`:

- `network.dns_query`: DNS/mDNS questions and answer records (A, AAAA, CNAME, NS, PTR, MX, TXT, SRV) with loop-safe RFC 1035 compression pointer decoding (`<= 16` jumps).
- `network.tls_handshake`: TLS ClientHello and ServerHello extraction including SNI, ALPN, TLS version, cipher count, and standard JA3 MD5 fingerprint with RFC 8701 GREASE filtering.
- `network.http_session`: HTTP/1.x sessions from PCAP/PCAPNG, HAR, and SAZ. Full URLs (including userinfo, query parameters, and fragments) and captured `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and related auth headers are preserved verbatim within bounded length limits alongside `has_auth_header`.
- `network.protocol_event`: SMB2/3 (`\xfeSMB`) Negotiate, SessionSetup, and TreeConnect (UTF-16LE UNC share path extraction) and Kerberos (port 88) ASN.1 AS-REQ, TGS-REQ, AS-REP, TGS-REP, and KRB-ERROR realm/principal extraction.

## Configuration

`start.config` accepts only the strict allowlist:

- `maxInputBytes` (default 256 MiB, max 1 GiB)
- `maxPackets` (default 250,000, max 250,000)
- `maxRecords` (default 50,000, max 50,000)
- `maxZipEntryBytes` (default 4 MiB, max 32 MiB)
