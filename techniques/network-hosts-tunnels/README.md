# Hosts, Firewall Logs, and Reverse Tunnel/Proxy Configurations

`org.martyrdom.network.hosts-tunnels` is an opt-in offline forensic technique for parsing `hosts`, `lmhosts`, `resolv.conf`, Windows Firewall W3C logs (`pfirewall.log`), and reverse tunnel/proxy configurations (`ngrok`, `cloudflared`, `frpc`, `proxychains`, `torrc`, `zerotier-one`).

## Capabilities

- **`hosts`, `lmhosts`, and `resolv.conf`**:
  - Extracts active IP-to-hostname mappings (flagging `is_loopback_sinkhole` when non-localhost domains map to `127.0.0.1`, `0.0.0.0`, or `::1`), `lmhosts` directives, and `nameserver`/`search`/`domain`/`options` lines.
  - Emits `network.hosts_entry` (`category: "network"`, `sensitivity: "private"`).
- **Windows Firewall logs (`pfirewall.log`, `/LogFiles/Firewall/*.log`)**:
  - Parses W3C space-delimited `#Fields:` firewall events (`date`, `time`, `action`, `protocol`, `src-ip`, `dst-ip`, `src-port`, `dst-port`, `size`, `path`, etc.), strictly bounded per file.
  - Emits `network.firewall_event` (`category: "network"`, `sensitivity: "private"`).
- **Reverse tunnel and proxy configurations**:
  - Parses `ngrok.yml`/`ngrok.yaml`, `cloudflared/*.yml|yaml|json`, `frpc.ini`/`frpc.toml`, `proxychains.conf`/`proxychains4.conf`, `torrc`, and `zerotier-one/*.conf`.
  - Extracts tunnel IDs, remote servers, local target addresses/ports, proxy chains, Tor `HiddenServiceDir`/`HiddenServicePort`/`SocksPort`/`Bridge`, and ZeroTier network settings.
  - Flags sensitive auth tokens (`authtoken`, `AccountTag`, `TunnelSecret`, `token`, control passwords) via `has_auth_token: true` and `redacted_secret_fields` without emitting raw secrets.
  - Emits `network.tunnel_config` (`category: "network"`, `sensitivity: "private"`).

## Ephemeral configuration

Accepted `start.config` fields:

- `maxInputBytes` (optional integer, `1..=67108864`, default `67108864`)
- `maxRecords` (optional integer, `1..=100000`, default `50000`)
