# martyrdom-windows-efs

Bounded, offline Windows EFS recovery primitives. The crate strictly parses V1/version-2 `$LOGGED_UTILITY_STREAM:$EFS` certificate-thumbprint DDF entries, unwraps a CAPI little-endian RSA PKCS#1 v1.5 FEK using an unencrypted PKCS#8 key, accepts only the 48-byte `CALG_AES_256` FEK structure, and decrypts 512-byte Windows EFS AES-256-CBC sectors using the standard offset-derived IV.

It does not parse NTFS, acquire private keys, emit FEKs, support CAPI container credentials, ECC, DES, DESX, 3DES, or uncertain metadata layouts. Metadata, entry counts, RSA sizes, allocations, and logical sizes are bounded. Key/plaintext working buffers are zeroized.
