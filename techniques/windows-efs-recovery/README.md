# Windows EFS file recovery

Opt-in offline recovery for a deliberately narrow Windows 7+ EFS case: raw sector-aligned encrypted `$DATA`, exactly one raw `$LOGGED_UTILITY_STREAM:$EFS` companion staged with the exact leaf name `$EFS`, and an examiner-supplied unencrypted PKCS#8 RSA private key. The coordinator must provide each input's NTFS logical file size as unsigned `metadata.logical_size`; the start-config `logicalSize` field remains only as a compatibility fallback. A certificate thumbprint may select one DDF; otherwise exactly one DDF must exist.

The worker authenticates key identity by successful RSA PKCS#1 v1.5 unwrap and strict FEK structure checks (`CALG_AES_256`, 32-byte key), then writes a restricted `decrypted_copy` below the coordinator output directory. Its leaf name preserves the sanitized original `metadata.source_path` filename so extension-selected downstream parsers can consume it; a bounded explicit `outputName` remains available for direct protocol use. Private keys and FEKs never appear in artifacts, warnings, progress, stderr, or derived metadata. Partial output is removed on failure/cancellation.

The API's disk-image adapter performs the required discovery and extraction: it pairs one allocated unnamed NTFS `$DATA` attribute with exactly one same-record `$LOGGED_UTILITY_STREAM:$EFS` attribute, revalidates the catalog identity, and stages only bounded raw inputs. Directory sources are intentionally not candidates because ordinary filesystem copies do not preserve this attribute contract. The worker itself remains independent of image parsing and accepts only the coordinator-staged pair.

## Deliberate exclusions

- No NTFS/image parsing or implicit companion discovery inside the worker.
- No password/PFX/DPAPI private-key acquisition; supply an already recovered PKCS#8 key ephemerally.
- No DES, DESX, 3DES, ECC, CryptoAPI-container DDFs, or unvalidated EFS metadata versions.
- No online operations or key persistence.

The `.efsdata`/`.efs-encrypted` selectors exist only for controlled direct-protocol fixtures. Production disk-image analysis uses the API's special NTFS attribute enumeration rather than filename extensions; direct invocation must still satisfy every structural check.
