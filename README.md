# Martyrdom

> note from author: this is a slop description for now. the app is entirely vibecoded but i hate autopsy, that is the purpose of this project enjoy.

Martyrdom is a cross-platform, local-first digital-forensics workbench. The supported application is the native Rust desktop in [`apps/desktop`](apps/desktop); it embeds the coordinator from [`apps/api`](apps/api) and does not require a browser, WebView, Electron, or localhost service.

> Use Martyrdom only with evidence and systems you are authorized to examine. Source evidence is treated as read-only; recovered credentials and decrypted derivatives are sensitive case material.

## Release 1.0.0

Release builds are produced for Linux, Windows, and macOS on x86-64 and ARM64. Linux release assets include portable archives, AppImage, Flatpak, DEB, and RPM packages. Platform packaging is automated by [the desktop release workflow](.github/workflows/desktop-build.yml).

The distributed Windows and macOS packages are currently unsigned; macOS builds use ad-hoc signing. Verify release checksums before use. Some optional forensic backends are platform-dependent and fail closed when unavailable.

## Capabilities

- Native case, source, evidence-tree, artifact, timeline, search, reporting, and content-viewer workflows.
- Directory, archive, mobile-backup, logical image, and supported disk/image source handling through bounded readers and isolated workers.
- Independently packaged forensic techniques under [`techniques`](techniques).
- Browser, chat, password-store, operating-system, registry, filesystem, document, media, and mobile artifacts.
- Ephemeral secret delivery for authorized recovery workflows, including Chromium/Electron DPAPI and Linux keyrings, Windows Wi-Fi/Credential Manager/Vault, Signal SQLCipher, KeePass, legacy macOS Keychain, EFS, encrypted mobile backups, and bounded BitLocker access where the reviewed native backend is present.
- Restricted/redacted treatment for recovered secrets and decrypted derivatives.

See:

- [Desktop guide](apps/desktop/README.md)
- [Analysis and recovery](apps/desktop/ANALYSIS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Native desktop architecture](docs/NATIVE_DESKTOP_ARCHITECTURE.md)
- [Storage and performance](docs/STORAGE_AND_PERFORMANCE.md)
- [Technique packaging](docs/TECHNIQUE_PACKAGING.md)
- [Credential recovery](docs/CREDENTIAL_RECOVERY.md)

## Build and run

A current Rust toolchain and native C/C++ build tools are required. Some Linux image and BitLocker functionality additionally builds the pinned native dependencies documented in [`docs/TSK_WORKER.md`](docs/TSK_WORKER.md).

```bash
cargo build --manifest-path apps/desktop/Cargo.toml --locked
cargo run --manifest-path apps/desktop/Cargo.toml --locked
```

The first build can take several minutes because the coordinator includes substantial native dependencies.

## Test

```bash
cargo test --manifest-path apps/desktop/Cargo.toml --locked
cargo test --manifest-path apps/api/Cargo.toml --locked
python3 apps/desktop/scripts/validate_techniques.py
```

Individual crates and techniques also carry focused unit, protocol, fixture, and coordinator tests.

## Repository layout

- `apps/desktop` — native egui/eframe desktop application and release tooling.
- `apps/api` — embedded case coordinator, storage, source adapters, and worker scheduler.
- `crates` — shared bounded parsing, recovery, and protocol libraries.
- `techniques` — isolated forensic worker packages and schemas.
- `native/tsk-bridge` — reviewed native image/BitLocker bridge and vendored dependency build definitions.
- `docs` — public architecture and operator documentation.

The historical browser workbench and launcher are legacy and are not part of the public native application release.

## Security and test fixtures

The repository contains deterministic synthetic encrypted fixtures. Their passwords, keys, certificates, and recovered values are intentionally public and compromised; never reuse them. The EFS fixture includes a synthetic RSA private key solely for a reproducible known-answer test.

Do not commit real case databases, source images, recovered secrets, generated reports, build trees, or local operational receipts.

## License

Licensed under the [Apache License 2.0](LICENSE). Third-party components retain their respective licenses and notices.
