# Martyrdom Windows DPAPI

Shared, bounded offline Windows DPAPI parsing and cryptographic primitives.

The crate derives user prekey candidates from a password or NT hash and SID, parses DPAPI master-key files, and decrypts supported AES-256/SHA-512 and legacy 3DES/SHA-1 master keys with embedded-HMAC verification. Master-key derivation uses DPAPI's cumulative-XOR PRF variant, not standard PBKDF2; an independent Impacket oracle vector and the public L3akCTF AiR corpus exercise this distinction.

It also provides bounded classic `DPAPI_BLOB` primitives backed by the audited, byte-oriented `dpapi-core` 0.2.1 implementation:

- non-secret blob metadata with the referenced master-key GUID rendered in canonical Windows text form;
- authenticated blob decryption with an exact 64-byte master key and optional entropy;
- Chromium/Edge `Local State` base64 DPAPI-key unwrapping, requiring exactly 32 recovered bytes;
- bounded helpers for WLAN `keyMaterial`, Credential Manager files, and Vault VPOL/VCRD records.

Martyrdom applies a 16 MiB blob/plaintext ceiling, a 64 KiB entropy ceiling, supported-algorithm checks, and fixed-size key arguments before or around the dependency boundary. Plaintext and returned key material are wrapped immediately in `Zeroizing` containers. Errors intentionally do not reproduce credential, entropy, key, ciphertext, or unrecognized-prefix contents.

The crate does not select or group evidence, persist keys, access live Windows services, use domain backup keys, or use the network. Callers remain responsible for exact case/source/profile grouping, ephemeral secret admission, cancellation, artifact sensitivity, and ensuring that no key bytes enter logs or durable plans.

```bash
cargo test --all-targets
```
