# VPN client artifacts (Tailscale, OpenVPN, Mullvad VPN, ProtonVPN)

`org.martyrdom.network.vpn-clients` is a standalone, opt-in offline Martyrdom forensic technique that parses VPN client configuration, state, and connection log files without invoking external binaries or network access.

## Supported evidence sources

- **Tailscale**: `tailscaled.state`, `server-mode-state.json`, and `tailscaled*.log` (`*.log` under `Tailscale`).
  - Safely decodes base64-encoded JSON sub-documents (bounded to 16 MiB total decoded output) to extract tailnet name, login/display name, node ID, assigned Tailscale IPs (`100.x.y.z`, `fd7a:...`), hostname, exit node ID/IP, advertised routes, control URL, and cached peers.
  - Emits `network.vpn_config` (`sensitivity: "restricted"`) and `network.vpn_event` (`sensitivity: "private"`).
- **OpenVPN**: `*.ovpn`, `*.conf` under `OpenVPN`, and `openvpn*.log` (`*.log` under `OpenVPN`).
  - Extracts `remote` hosts/ports/protocols, `proto`, `cipher`, `data-ciphers`, `auth`, `dev`, `auth-user-pass` file references, routes, and inline `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>`, `<secret>`, and `<pkcs12>` presence and SHA-256 fingerprints.
- **Mullvad VPN**: `settings.json` and `daemon.log` under `Mullvad`.
  - Extracts relay location constraints (country/city/hostname), multihop entry location, tunnel protocol, custom DNS/endpoints, device metadata, and timestamped tunnel state transitions.
- **ProtonVPN**: `app-logs.txt`, `service-logs.txt`, `*.log`, and `user.config` under `ProtonVPN`.
  - Extracts timestamped connection/disconnection events, server identifiers/IPs/countries, protocols (`wireguard`, `openvpn`, `ikev2`), and non-secret `user.config` settings.

## Security invariants

- Raw Tailscale private keys (`privkey:...`, `nlpriv:...`), auth keys (`tskey-...`), inline OpenVPN `<key>` / `<tls-auth>` / `<tls-crypt>` bodies, Mullvad account numbers/tokens, and ProtonVPN authentication tokens are held only in `Zeroizing` buffers to compute SHA-256 fingerprints and are never emitted in artifacts, errors, progress frames, or stderr.
- Symlinks, non-regular files, empty inputs, and oversized inputs fail closed.
- Streaming line-bounded log parsing enforces strict memory, line length (64 KiB), input size, artifact count, and output byte (32 MiB) limits with cooperative cancellation.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/vpn-client-artifacts/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/vpn-client-artifacts/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate vpn-client-artifacts
```
