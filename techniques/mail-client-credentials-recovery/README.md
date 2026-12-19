# Mail Client Credentials Recovery (`org.martyrdom.mail.credentials-recovery`)

Standalone, opt-in offline forensic recovery technique for desktop mail client credentials and account inventories in Martyrdom (`martyrdom.plugin/v1`, `network: false`).

## Supported Clients & Artifacts

- **Thunderbird / SeaMonkey**
  - `logins.json` with companion `key4.db` (NSS PBES2 `PBKDF2-HMAC-SHA256` + `AES-256-CBC` and legacy `pbeWithSHA1And3-KeyTripleDES-CBC`, constant-time `password-check` verification, automatic empty Primary Password `""` unlock, optional ephemeral `primaryPassword`, and optional `prefs.js` correlation).
  - `prefs.js` (`mail.server.serverN.*`, `mail.smtpserver.*`, `mail.identity.*`) for mail account metadata inventory.
  - `openpgp.sqlite` (`acceptance_email`, `acceptance_decision`) for OpenPGP mail identity inventory.
- **Microsoft Outlook (Windows Registry)**
  - `NTUSER.DAT` walking `Software\Microsoft\Office\*\Outlook\Profiles\*\9375CFF0413111d3B88A00104B2A6676\*` and `Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\*\9375CFF0413111d3B88A00104B2A6676\*`.
  - Extracts account metadata and strips Outlook's `0x02` prefix byte from `IMAP Password`, `POP3 Password`, `SMTP Password`, and `HTTP Password` DPAPI blobs.
  - Emits locked inventory with `master_key_guid` when DPAPI material is absent; authenticates and decrypts via same-user DPAPI master-key companion + ephemeral `dpapiPassword` / `dpapiNtHashHex` / `dpapiPrekeyHex`.
- **eM Client**
  - `accounts.dat` SQLite (opened via private read-only temporary copy with `-wal`/`-shm` companion support) inspecting `AccountData` and `AccountAddresses`.
  - Decrypts `CurrentUser` and `LocalMachine` DPAPI-protected password blobs when matching master-key companions and recovery material are supplied; emits locked metadata otherwise.

## Output Schema (`mail.credential`)

- Decrypted credentials: `category: "credential-access"`, `sensitivity: "secret"`, `attributes.secret_fields: ["password"]`.
- Locked / metadata-only records: `category: "credential-access"`, `sensitivity: "private"` (no `password` field).

## Ephemeral `start.config` Allowlist

All secret fields are held in `Zeroizing` buffers and never echoed in errors, progress frames, or stderr:

- `primaryPassword`: optional Thunderbird/SeaMonkey NSS Primary Password
- `dpapiPassword`: optional Windows user password for DPAPI master-key derivation
- `dpapiNtHashHex`: optional 32-hex-char (16-byte) Windows NT hash
- `dpapiPrekeyHex`: optional 40-hex-char (20-byte) DPAPI master-key prekey
- `maxInputBytes`: optional bounded file size limit (up to 512 MiB)
- `maxRecords`: optional bounded output record limit (up to 100,000)
