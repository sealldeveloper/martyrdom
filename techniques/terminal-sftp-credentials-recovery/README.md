# Terminal, SFTP, and Subversion Credential Recovery (`org.martyrdom.remote.terminal-sftp-recovery`)

Standalone, opt-in, offline forensic credential recovery technique for Martyrdom (`martyrdom.plugin/v1`).

## Supported Clients

- **SecureCRT** (`Sessions/*.ini`):
  - `Password V2` (`02:<hex>`): AES-256-CBC with zero IV and `SHA-256(passphrase)` key (empty default passphrase auto-tried first, plus optional `securecrtPassphrase`), constant-time SHA-256 plaintext verification.
  - Legacy `Password` (`u<hex>`): two-pass Blowfish-CBC decoding UTF-16LE passwords.
  - `Password V2` (`03:<hex>`): detected and reported as locked inventory.
- **Xshell & Xftp** (`*.xsh`, `*.xfp`):
  - v5.0 (`< 5.1`): `RC4(MD5("!X@s#h$e%l^l&"))` with constant-time SHA-256 checksum verification.
  - v5.1 / v5.2: `RC4(SHA256(windowsUserSid))` with constant-time SHA-256 checksum verification.
  - v6 / v7: `RC4(SHA256(windowsUsername + windowsUserSid))` and `RC4(SHA256(rev(windowsUsername) + windowsUserSid))` (v7.0.0099+) with constant-time SHA-256 checksum verification.
  - Emits locked metadata when SID/username context is not supplied.
- **Royal TS** (`*.rtsz`, `*.rtsx`):
  - Strict XML parsing (`allow_dtd: false`) for `<RoyalSSHConnection>`, `<RoyalRDPConnection>`, `<RoyalCredential>`, and encrypted document envelopes.
  - PBKDF2-HMAC-SHA1 + AES-256-CBC decryption using optional `royaltsPassword`; emits locked inventory when encrypted without a password.
- **CoreFTP** (`sites.idx` / INI): AES-128-ECB decryption using documented static key `hdfzpysvpzimorhk`.
- **FlashFXP** (`Sites.dat`): INI site parsing and XOR-rolling hex decryption using documented key `yA36zA48dEhfrvghGRg57h5UlDv3`.
- **SmartFTP** (`Favorites/**/*.xml`): Strict XML parsing and optional Windows DPAPI decryption.
- **TortoiseSVN / Subversion** (`auth/svn.simple/*`):
  - Key-value hash parsing (`svn:realmstring`, `username`, `passtype`, `password`).
  - `simple` plaintext and `wincrypt` User DPAPI decryption when staged same-user masterkey companion and ephemeral DPAPI unlock material are provided.

## Ephemeral `start.config` Keys

Only the following allowlisted keys are accepted:

- `securecrtPassphrase`
- `windowsUsername`
- `windowsUserSid`
- `royaltsPassword`
- `dpapiPassword`
- `dpapiNtHashHex`
- `dpapiPrekeyHex`
- `maxInputBytes`
- `maxRecords`

All passphrases, derived keys, DPAPI material, and recovered secrets are held in `Zeroizing` containers and never logged or reflected in errors or warnings.
