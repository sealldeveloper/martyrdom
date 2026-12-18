# Browser Crypto Wallet Vault Recovery (`org.martyrdom.crypto.wallet-vault-recovery`)

Standalone, opt-in Martyrdom forensic technique (`martyrdom.plugin/v1`) for offline browser cryptocurrency wallet extension forensics and authenticated WebCrypto / NaCl vault decryption.

## Supported Wallets

| Wallet | Chromium Extension ID | Vault Format |
| --- | --- | --- |
| **MetaMask** | `nkbihfbeogaeaoehlefnkodbefgpgknn` | WebCrypto PBKDF2-HMAC-SHA256 + AES-256-GCM (16-byte or 12-byte IV; legacy 10,000 iterations or `keyMetadata.params.iterations`) |
| **Phantom** | `bfnaelmomeimhlpmgjnjophhpkkoljpa` | scrypt / PBKDF2 + NaCl `crypto_secretbox` (`XSalsa20-Poly1305`) or AES-256-GCM (single-envelope and 2-layer `encryptionKey` + `seed`) |
| **Rabby** | `acmacodkjbdgmoleebolmdjonilkdbch` | WebCrypto PBKDF2-HMAC-SHA256 + AES-256-GCM (`keyringState.booted`) |
| **Coinbase Wallet** | `hnfanknocfeofbddgcijnmhnfnkdnaad` | WebCrypto PBKDF2-HMAC-SHA256 + AES-256-GCM |

## Capabilities

1. **Passwordless Metadata Extraction** (works without `walletPassword`):
   - Parses bounded Chromium LevelDB stores (`CURRENT` + `MANIFEST-*` + `.ldb`/`.sst`/`.log` including pure-Rust Snappy decompression and CRC32C verification) as well as direct triage JSON files (`vault*.json`, `metamask*.json`, `phantom*.json`, `rabby*.json`, `coinbase*.json`).
   - Extracts `wallet_app`, `extension_id`, deduplicated EVM (`0x...`) and Solana Base58 public addresses, configured networks / RPC endpoints, address book contacts, connected dApp origins, and bounded cached transaction metadata.
2. **Authenticated Offline Vault Decryption** (when ephemeral `walletPassword` is supplied in `start.config`):
   - Strictly authenticates the AES-256-GCM or Poly1305 tag before emitting any decrypted keyring material (`mnemonics`, `private_keys`, `hd_keyring_types`, `account_count`).
   - Classifies output sensitivity and `secret_fields`:
     - No password supplied for encrypted vault: `decryption_state: "secret_required"`, `sensitivity: "private"`, `secret_fields: []`.
     - Authentication failure or KDF rejection: `decryption_state: "decryption_failed"`, `sensitivity: "private"`, `secret_fields: []`, zero secret material emitted.
     - Authenticated recovery: `decryption_state: "recovered"`, `decryption_authenticated: true`, `sensitivity: "secret"`, with emitted `mnemonics` / `private_keys` listed in `attributes.secret_fields`.

## Security Boundaries

- **Offline only** (`"network": false`); no external calls, no persistent key storage (`persistent_key_material: false`).
- **KDF DoS caps**: PBKDF2 iterations strictly bounded to `1..=2_000_000`; scrypt strictly bounded to `N <= 131_072`, `r <= 16`, `p <= 8`, `N * r <= 524_288`. Unsupported KDFs, versions, or oversized parameters fail closed immediately.
- **Zeroization**: All ephemeral passwords, derived 32-byte keys, scrypt/Salsa20 working buffers, decrypted plaintext buffers, and JSONL output buffers are zeroized after use. Passwords are never reflected in stdout, stderr, warnings, or errors.
- **Input hardening**: Symlinks, non-regular files, cross-directory companions, duplicate basenames, and unknown LevelDB companions are rejected.

## Build & Validation

```bash
python3 scripts/techniques.py validate wallet-vault-recovery
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/wallet-vault-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/wallet-vault-recovery/Cargo.toml --offline --all-targets
```
