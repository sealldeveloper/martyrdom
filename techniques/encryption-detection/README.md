# Encryption detection

`org.postmortem.encryption.detection` is a read-only `postmortem.plugin/v1` file technique inspired by Autopsy 4.23's **Encryption Detection Module**. It reports structural encryption evidence as `analysis.encryption_detected` and entropy-only evidence as `analysis.encryption_suspected`. It never attempts decryption, password recovery, mounting, or key validation.

## Autopsy parity and deliberate safeguards

Autopsy documents these checks:

- general Shannon byte entropy with a default minimum of **7.5 bits/byte**;
- a default minimum file size of **5 MiB**;
- an optional/default size-multiple-of-512 constraint;
- password-protected Office, PDF, and Access files;
- BitLocker volumes;
- SQLCipher and VeraCrypt-compatible high-entropy candidates.

References:

- <https://www.sleuthkit.org/autopsy/docs/user-docs/4.23.0/encryption_page.html>
- <https://sleuthkit.org/autopsy/docs/api-docs/4.23.0/_encryption_detection_file_ingest_module_8java_source.html>
- <https://sleuthkit.org/autopsy/docs/api-docs/4.23.0/_encryption_detection_ingest_job_settings_8java_source.html>

This implementation preserves the 7.5 / 5 MiB / 512-byte defaults, while bounding entropy work instead of reading an arbitrarily large file in full. Large files are sampled at deterministic, evenly distributed offsets. The artifact explicitly records whether the whole file was examined, every sampled range, and a caveat that entropy is not proof of encryption.

## High-confidence structural detections

The worker recognizes:

- BitLocker `-FVE-FS-` volume headers;
- LUKS1/LUKS2 volume headers;
- KeePass KDBX encrypted databases;
- OpenSSL `Salted__`, age, and ASCII-armored OpenPGP encrypted payloads;
- encrypted ZIP entries from general-purpose flags in local or central headers;
- RAR4 password flags and RAR5 encryption headers;
- 7-Zip AES method identifiers within the bounded header scan;
- PDF `/Encrypt` structural markers;
- encrypted OOXML wrappers identified by an OLE/CFB header plus both `EncryptionInfo` and `EncryptedPackage` UTF-16 directory markers;
- Jet 3/4 Access page encryption by RC4-unmasking page zero and checking the database key;
- ACE Access encryption descriptors.

The output contains only metadata, reasons, scores, byte ranges, and source provenance. It does not echo document text, archive member names, keys, salts, passwords, or ciphertext.

## Suspected encryption

Entropy-only findings remain `suspected`:

- a `.db`, `.sqlite`, or `.sqlite3` file of at least 65,536 bytes that lacks the plaintext SQLite header and meets the entropy threshold is labelled **SQLCipher-compatible**, never confirmed SQLCipher;
- a generic/unknown binary meeting the configured size and entropy constraints is labelled a high-entropy file/container;
- sufficiently extensive localized high-entropy regions may be reported when the whole sampled set falls just below the threshold.

Recognized unencrypted compressed/media signatures are suppressed from generic entropy reporting by default. Compression, packing, random test data, and secure erasure can still resemble ciphertext, so corroboration is required.

## Configuration

Start-message `config` keys:

| Key | Default | Bounds / behavior |
| --- | ---: | --- |
| `minimumEntropy` | `7.5` | `6.0..=8.0` bits/byte |
| `minimumFileSize` | `5242880` | generic entropy test minimum; `.db` candidates use 65,536 bytes |
| `fileSizeMultiple512` | `true` | generic test requires file size divisible by 512 |
| `maxSampleBytes` | `16777216` | hard maximum 64 MiB |
| `regionBytes` | `65536` | 4 KiB to 1 MiB |
| `maxRegions` | `256` | hard maximum 1,024 |
| `maxReportedRegions` | `32` | hard maximum 128 region records |
| `specializedScanBytes` | `8388608` | prefix and, when distinct, tail; hard maximum 32 MiB each |
| `skipKnownGood` | `true` | honors coordinator known-good metadata |
| `analyzeSlack` | `true` | matches Autopsy's default slack setting |
| `suppressKnownCompressed` | `true` | avoids obvious compression/media entropy false positives |

All I/O is chunked and cancellation is checked between chunks and sample regions. The manifest also applies coordinator memory, runtime, and output limits.

## Limitations

- VeraCrypt/TrueCrypt containers intentionally have no identifying signature. They are only high-entropy container candidates.
- SQLCipher cannot generally be confirmed without a valid key and application-specific cipher settings.
- Encrypted 7-Zip headers can conceal method identifiers; such archives may only receive an entropy result.
- OOXML detection validates the CFB signature and both required stream-name markers but does not decrypt or fully validate the CFB stream graph.
- Legacy binary Office formats have many encryption variants. Only structurally supported markers are reported; absence of a result is not proof of plaintext.
- BitLocker detection expects the staged input to begin at the volume/partition start.
- Bounded prefix/tail scans and entropy sampling trade exhaustive coverage for predictable CPU and memory use.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
```

Validate `technique.json` against `../manifest.schema.json` before bundling. API/catalog registration is intentionally outside this isolated package.
