# Offline credential recovery

Martyrdom should offer actual decryption of supported **local case evidence**,
not substitute credential-presence metadata for recovery. Recovery does not
include testing credentials against online services.

## Current paths

| Evidence | Actual recovery | Required material / limitation |
|---|---|---|
| Chromium-family profile secrets | `org.martyrdom.browser.chromium` recovers supported cookie, login/password-note and Web Data values including Windows `v20` App-Bound Encryption (ABE) | Linux `v10` needs no secret; Linux `v11` and macOS use exact Safe Storage material. Windows `v10`/`v11` and `v20` ABE accept an unwrapped 32-byte key (`chromiumMasterKeyHex`, `chromiumV20MasterKeyHex`, or custom `chromiumAbeKeyHex`) or perform consumer-local classic SYSTEM/User DPAPI `Local State` (`os_crypt.app_bound_encrypted_key`) recovery from strict same-host companions. |
| Chromium-compatible Electron chat profile secrets | Opt-in `org.martyrdom.chat.electron-secrets` recovers supported cookies/logins, Discord tokens, Signal database keys, and a restricted plaintext Signal database derived copy | Uses exact Linux/macOS Safe Storage material, an unwrapped Windows profile key, or consumer-local classic DPAPI recovery. Native Zoom `*.encks.db`, arbitrary DPAPI values and app-bound `v20` are not recovered. |
| Firefox saved logins | `org.martyrdom.browser.firefox` decrypts `logins.json`, schema-compatible `logins-backup.json`, and supported `signons.sqlite` fields | A matching same-profile `key4.db` or supported `key3.db` is required. The empty Primary Password is tried automatically; otherwise supply the correct Primary Password. JSON `encryptedUnknownFields` and vulnerable-password entries use the same SDR path. Firefox payment-card/OSKeyStore and newer token-key JWE stores are not implemented. |
| GPP Groups.xml cpassword | Existing `org.martyrdom.windows.group-policy` parser | Valid supported legacy GPP encrypted value; uses the published format key. Emits `recovered_password` only in the secret-sensitive preference artifact. |
| Windows WLAN profile | `org.martyrdom.windows.wifi` remains metadata-only; opt-in `org.martyrdom.windows.wifi-recovery` authenticates classic DPAPI master-key and WLAN blobs | Requires exact coordinator-staged same-context master-key evidence. Offline disk-image/directory runs also try uniquely paired same-installation SYSTEM+SECURITY hives for transient DPAPI_SYSTEM recovery; otherwise an ephemeral password/NT hash/prekey/DPAPI_SYSTEM value is needed. Recovered PSKs are restricted; raw master keys are never persisted. |
| Windows WireGuard `.conf.dpapi` tunnels | Opt-in `org.martyrdom.windows.wireguard-recovery` authenticates LocalSystem/User classic DPAPI blobs and parses recovered WireGuard INI tunnel configs into reveal-gated `network.vpn_config` artifacts | Requires exact coordinator-staged same-context master-key evidence and either a uniquely paired same-installation SYSTEM+SECURITY hive pair or ephemeral DPAPI recovery material. Private keys and pre-shared keys stay redacted until explicitly revealed. |
| Windows DPAPI master-key files | Opt-in `org.martyrdom.windows.dpapi-masterkeys` performs bounded, embedded-HMAC-verified recovery and emits restricted unlock metadata | Requires an exact `Microsoft/Protect/<SID>/<GUID>` path plus an examiner-supplied password, NT hash, 20-byte prekey, or DPAPI_SYSTEM machine/user key through the ephemeral secret boundary. Raw keys are not persisted; Chromium/Electron/WLAN consumers recover and consume matching keys locally from strict companions. |
| Windows SAM/SYSTEM/SECURITY account secrets | Opt-in `org.martyrdom.windows.account-secrets` correlates a same-context hive set and recovers supported account/system secret material into reveal-gated artifacts | Requires exactly one structurally valid SYSTEM companion for each SAM; SECURITY is optional for SAM hashes and required for LSA/security-question/DPAPI_SYSTEM material. Unsupported/corrupt/ambiguous sets fail closed. The existing registry-backup parser remains metadata-only. |
| Windows Credential Manager / Vault | Opt-in `org.martyrdom.windows.credential-recovery` authenticates the exact referenced classic-DPAPI master key and recovers supported Credential Manager records plus the allowlisted Vault Web Password schema | Directory and disk-image staging remain same-user/same-vault and bounded. Unknown credential revisions and Vault schemas fail closed; no raw master key or Vault AES key is emitted. |
| Windows EFS files | Opt-in `org.martyrdom.windows.efs-recovery` pairs exact NTFS `$DATA` and `$EFS` attributes from disk-image catalogs and publishes a restricted decrypted child under the original sanitized filename | Requires an examiner-supplied PKCS#8 RSA private key (unencrypted or password-protected PEM) or an authenticated `EFS.pfx` / PKCS#12 archive delivered ephemerally. Initial support is bounded Windows AES-256 EFS with supported certificate-thumbprint DDFs; DESX/3DES, ECC and unknown layouts fail closed. |
| WinZip AES encrypted ZIP archives | Opt-in `org.martyrdom.archive.password-recovery` authenticates WinZip AE-1/AE-2 AES-128/192/256 ZIP members and publishes verified plaintext as restricted `decrypted_archive_member` derived files | Requires an ephemeral examiner-supplied password (`archivePassword`). Enforces strict member-count, expansion-ratio, and byte bounds; wrong passwords, ZipCrypto, and malformed archives fail closed without partial output. |
| OOXML Agile encrypted Office documents | Opt-in `org.martyrdom.document.password-recovery` authenticates ECMA-376 Agile encrypted `.docx`/`.xlsx`/`.pptx` containers and publishes verified plaintext as restricted `decrypted_copy` derived files | Requires an ephemeral examiner-supplied password (`documentPassword`). Supports Agile PBKDF2/SHA-1..SHA-512 + AES-128/256-CBC with HMAC integrity verification; legacy Standard/RC4 encryption and wrong passwords fail closed. |
| Windows PowerShell CLIXML DPAPI credentials | Opt-in `org.martyrdom.windows.powershell-credential-recovery` authenticates exact same-user classic DPAPI master keys and recovers `Export-Clixml` `PSCredential` / `SecureString` values into reveal-gated artifacts | Requires coordinator-staged same-user DPAPI master-key companions plus ephemeral DPAPI recovery material (password, NT hash, or prekey). Recovered passwords and secure strings stay redacted until one-field reveal. |
| KeePass KDBX | Opt-in `org.martyrdom.password.keepass-recovery` recovers bounded KDBX 3.x/4.x entry fields into restricted vault-entry artifacts | Supports the validated AES-KDF/Argon2 and keyfile/password combinations documented by the worker; unsupported ciphers/KDFs and malformed resource parameters fail closed. |
| Password Safe V3 vaults | Opt-in `org.martyrdom.password.pwsafe-recovery` authenticates `.psafe3` Twofish-256-CBC + HMAC-SHA256 vaults and recovers bounded entries into reveal-gated `vault.entry` artifacts | Inventory-only without a passphrase; decryption requires an ephemeral passphrase (`pwsafePassphrase`). Enforces stretched-key iteration caps and fails closed on HMAC mismatch. |
| Bitwarden local vaults & encrypted exports | Opt-in `org.martyrdom.password.bitwarden-recovery` authenticates Bitwarden Desktop `data.json` vaults and encrypted JSON exports (PBKDF2/Argon2id + AES-256-CBC-HMAC) into reveal-gated `vault.entry` artifacts | Decryption requires an ephemeral master password (`bitwardenPassword`) and optional email override (`bitwardenEmail`) when not stored in the vault. Secrets stay redacted until one-field reveal. |
| 1Password OPVault & `.1pux` exports | Opt-in `org.martyrdom.password.onepassword-recovery` authenticates OPVault (`profile.js` + `band_*.js` companions) via PBKDF2-HMAC-SHA512 + AES-256-CBC/HMAC and parses `.1pux` exports into reveal-gated `vault.entry` artifacts | OPVault decryption requires coordinator-staged same-vault `band_*.js` companions and an ephemeral master password (`onepasswordMasterPassword`). `.1pux` exports are parsed offline with secret fields redacted until reveal. |
| Browser cryptocurrency wallet vaults | Opt-in `org.martyrdom.crypto.wallet-vault-recovery` extracts MetaMask, Phantom, Rabby, and Coinbase Wallet metadata from browser LevelDB/JSON stores and authenticates offline vault decryption into reveal-gated `crypto.wallet_vault` artifacts | Stages same-extension LevelDB companions (`CURRENT` + `.ldb`/`.sst`/`.log`/`MANIFEST-*`). Decryption requires an ephemeral wallet password (`walletPassword`); mnemonics and private keys stay redacted until one-field reveal. |
| Legacy macOS Keychain | `org.martyrdom.macos.keychain` decrypts supported legacy `kych` generic/internet password records and can hand exact Safe Storage values to selected Chromium/Electron consumers without desktop reveal | Accepts one ephemeral login password or 24-byte derived master key; an eligible legacy keychain without either reports `KEYCHAIN_LOCKED`. Modern Data Protection `keychain-2.db` remains metadata-only because a login password alone cannot supply AKS/class keys. |
| Android ADB backup | Opt-in `org.martyrdom.android.adb-backup-recovery` authenticates/decrypts supported `.ab` backups and publishes a restricted TAR for downstream processing | Supports bounded legacy ADB versions 1–5, compression and documented AES-256 password wrapping. Wrong/missing passwords and expansion/cancellation limits leave no partial output. |
| Encrypted iTunes/Finder backup | Opt-in `org.martyrdom.ios.backup-recovery` unwraps supported software backup keybags and publishes a restricted logical TAR for iLEAPP | Initial scope is deliberately named Manifest.db-era ZIP inputs with supported software keybags; hardware/device-bound and legacy MBDB layouts fail closed. |
| BitLocker volume | The vendored read-only TSK/libbde bridge authenticates an exact selected volume with an ephemeral 48-digit recovery password and exposes only a bounded random-access decrypted projection | No plaintext image is materialized. Source-admission/catalog integration in the native desktop/API is capability-gated and uses the exact worker-returned volume object identity. |
| Investigator-supplied AES-CBC file recovery | Opt-in `org.martyrdom.crypto.aes-recovery` materializes a `decrypted_copy` derived file after bounded PKCS#7/digest validation | Requires a 16/24/32-byte hexadecimal key and 16-byte hexadecimal IV supplied ephemerally. CBC without an expected plaintext SHA-256 is not authenticated and must be independently validated. |
| Dropbox Windows `.dbx` SQLite databases | Opt-in `org.martyrdom.cloud.dropbox-dbx-recovery` verifies and exports restricted `decrypted_copy` SQLite derivatives for `filecache.dbx`, `config.dbx`, `aggregation.dbx`, `deleted.dbx`, and `sigstore.dbx` | Inventory-only without opt-in. Decryption accepts either a 64-hex raw SQLCipher key (`dropboxDbxKeyHex`) or User DPAPI recovery material (password, NT hash, or prekey) paired with same-user `NTUSER.DAT` / `ks` blob and DPAPI master keys. |
| WinSCP saved sessions | Opt-in `org.martyrdom.remote.winscp-recovery` recovers saved sessions and stored credentials from `WinSCP.ini` and Windows `NTUSER.DAT` hives into reveal-gated `remote.saved_session` artifacts | Classic de-obfuscation requires no password; master-password-protected configs accept an optional ephemeral `winscpMasterPassword`. Recovered passwords and proxy passwords stay redacted on generic reads. |
| mRemoteNG saved connections | Opt-in `org.martyrdom.remote.mremoteng-recovery` decrypts `confCons.xml` connection credentials into reveal-gated `remote.saved_session` artifacts | Tries the default mRemoteNG key automatically; custom-protected configs accept an optional ephemeral `mremotengMasterPassword`. Supports AES-GCM and legacy AES-CBC layouts with strict bounds. |
| Rclone remote configurations | Opt-in `org.martyrdom.cloud.rclone-recovery` parses plaintext, obscured, and encrypted `rclone.conf` files into reveal-gated `cloud.rclone_remote` artifacts | Plaintext and obscured configs need no password; NaCl/scrypt encrypted configs accept an optional ephemeral `rcloneConfigPassword`. All credential fields remain redacted until explicitly revealed. |
| Telegram Desktop `tdata` storage | Opt-in `org.martyrdom.chat.telegram-tdata-recovery` verifies TDF containers, decrypts `key_datas` and validated same-`tdata` account key, map, and settings companions into `chat.telegram_tdata` artifacts | Tries the default empty passcode automatically; passcode-protected `tdata` accepts an optional ephemeral `telegramPasscode`. Raw 256-byte MTProto session auth keys remain withheld unless `telegramRecoverAuthKeys` is explicitly opted in, and stay redacted until one-field reveal. |
| WhatsApp Android encrypted backups (`crypt14`/`crypt15`) | Opt-in `org.martyrdom.chat.whatsapp-crypt-recovery` authenticates AES-256-GCM backups, verifies zlib-compressed SQLite databases, and exports restricted `decrypted_copy` SQLite files for downstream `org.martyrdom.chat.whatsapp` parsing | Default-off inventory mode reads only the 4 KiB protobuf header. Opt-in decryption (`whatsappDecrypt`) accepts one mutually exclusive key source: a 64-hex `crypt15` E2EE root key (`whatsappE2eeKeyHex`), a 64-hex raw AES-256 key (`whatsappKeyHex`), or a staged same-directory / same-device `/data/data/com.whatsapp/files/` `key` or `encrypted_backup.key` companion. |
| OneDrive ODL binary telemetry logs | Opt-in `org.martyrdom.cloud.onedrive-odl-recovery` parses `.odl`, `.odlgz`, `.aodl`, and `.odlsent` logs and de-obfuscates AES-CBC strings into `cloud.onedrive_odl_event` artifacts | Stages optional same-directory `general.keystore` companions automatically; also accepts an optional ephemeral AES key (`onedriveOdlKeyHex`). Unkeyed obfuscated payloads remain metadata-only. |
| Microsoft RDCMan `.rdg` server files | Opt-in `org.martyrdom.remote.rdcman-recovery` parses `.rdg` server hierarchies, credential profiles, and cleartext or User DPAPI-protected passwords into reveal-gated `remote.saved_session` artifacts | Stages exact same-user DPAPI master-key companions automatically; DPAPI decryption requires ephemeral User DPAPI recovery material (password, NT hash, or prekey). |
| FileZilla Client configs & transfer queue | Opt-in `org.martyrdom.remote.filezilla-recovery` recovers `sitemanager.xml`/`recentservers.xml` base64 and X25519/AES-256-GCM master-password-encrypted credentials plus `queue.sqlite3` transfers into `remote.saved_session` and `remote.file_transfer` artifacts | Base64 passwords require no secret; master-password-encrypted servers accept an optional ephemeral `filezillaMasterPassword`. Stages optional `queue.sqlite3-wal` companions (excluding `-shm`). |
| Cloud CLI & MobaXterm credentials | Opt-in `org.martyrdom.cloud.cli-credentials` recovers Azure CLI `msal_token_cache.bin` (User DPAPI), AWS CLI, Kubernetes `kubeconfig`, Git `.git-credentials`/`.netrc`, and MobaXterm INI/registry sessions into reveal-gated `app.credential` and `remote.saved_session` artifacts | Azure MSAL DPAPI blobs stage same-user master-key companions and accept ephemeral User DPAPI material; MobaXterm master-password-protected entries accept an optional ephemeral `mobaxtermMasterPassword` (and `mobaxtermSessionKey`). |
| Windows Defender Quarantine | Opt-in `org.martyrdom.windows.defender-quarantine` RC4-deobfuscates `Entries` metadata and optionally extracts `.quarantined` sample files via `extractSamples` | Default mode is metadata-only using the published Defender quarantine RC4 key. Opt-in `extractSamples` materializes restricted `.quarantined` derived copies under bounded byte/count caps without executing samples. |
| RMM & VNC saved sessions | Opt-in `org.martyrdom.remote.rmm-vnc` parses ScreenConnect, Splashtop, and MeshAgent configs and de-obfuscates VNC fixed-key DES-ECB passwords into reveal-gated `remote.saved_session` artifacts | VNC de-obfuscation uses the published fixed 8-byte DES-ECB key and requires no examiner secret. Recovered passwords stay redacted until one-field reveal. |
| Password-protected PDF documents | Opt-in `org.martyrdom.document.pdf-password-recovery` authenticates PDF Standard Security Handler R2–R6 documents and publishes verified plaintext as restricted `decrypted_copy` derived files | Automatically tries the empty user password for owner-restricted PDFs; user-password-protected PDFs accept an ephemeral `pdfPassword`. Enforces strict byte and expansion bounds and fails closed on wrong passwords or unsupported handlers. |
| 7-Zip encrypted archives | Opt-in `org.martyrdom.archive.sevenzip-recovery` authenticates `7zAES` (SHA-256 + AES-256-CBC) encrypted `.7z` headers/members and publishes verified plaintext as restricted `decrypted_archive_member` derived files | Inventory-only without a password; decryption requires an ephemeral `sevenzipPassword`. Enforces strict KDF power, member-count, expansion-ratio, and byte bounds and fails closed without partial output. |
| Database client credentials | Opt-in `org.martyrdom.db.client-credentials` recovers DBeaver (AES-128-CBC), Navicat v11 (Blowfish) / v12+ (AES-128-CBC), HeidiSQL, and pgAdmin 4 saved connection credentials into reveal-gated `db.saved_connection` artifacts | DBeaver, Navicat, and HeidiSQL use their documented format/local obfuscation keys (DBeaver stages optional same-directory `data-sources.json` companions); pgAdmin 4 encrypted passwords require an optional ephemeral `pgadminMasterPassword`. Passwords stay redacted until reveal. |
| SSH & OpenPGP private keys | Opt-in `org.martyrdom.crypto.ssh-pgp-keys` inventories OpenSSH, PuTTY `.ppk`, PEM PKCS#1/PKCS#8 private keys, and RFC 4880 OpenPGP secret keyrings with optional offline passphrase verification | Inventory-only by default without emitting raw private key material. Optional ephemeral `keyPassphrase` verifies unlock status offline; raw key bodies are never persisted or emitted. |
| Disk encryption volume headers | Opt-in `org.martyrdom.crypto.volume-headers` inspects LUKS1/LUKS2 and VeraCrypt/TrueCrypt volume headers via bounded prefix reads with optional offline passphrase verification | Reads only bounded header prefixes without mounting volumes. Optional ephemeral `volumePassphrase` (and VeraCrypt PIM/keyfile options) verifies header unlock status offline without persisting raw volume or master keys. |
| Apple Notes locked notes | Opt-in `org.martyrdom.apple.notes-recovery` parses `NoteStore.sqlite` databases and authenticates locked notes (PBKDF2-SHA256 + RFC 3394 AES Key Wrap + AES-GCM) into reveal-gated `apple.note` artifacts | Stages optional SQLite WAL/SHM companions. Locked notes stay inventory-only without a password and accept an optional ephemeral `appleNotesPassword`; decrypted locked note bodies remain redacted until one-field reveal. |
| AI IDE MCP server configs | Opt-in `org.martyrdom.ai.ide-artifacts` parses Cursor/Windsurf `state.vscdb` chats and Claude/IDE MCP server configs with opt-in `captureSecretEnv` capture of sensitive environment values | Secret MCP environment values are omitted by default (only key names and `has_secret_env` metadata are recorded). When `captureSecretEnv` is explicitly enabled, captured values are declared in `secret_fields` and redacted until one-field reveal. |
| API client collections & credentials | Opt-in `org.martyrdom.dev.api-clients` extracts saved requests, environments, and classified `app.credential` secrets from Postman backups/IndexedDB LevelDB caches, Insomnia NeDB stores, and Bruno collections | Stages Postman IndexedDB LevelDB companions automatically; no passphrase is required for plaintext local stores. Classified bearer tokens, API keys, and basic-auth secrets stay redacted until one-field reveal. |
| Authenticator app backups | Opt-in `org.martyrdom.auth.backup-recovery` authenticates Aegis, 2FAS, andOTP, Ente Auth, and Google Authenticator `otpauth-migration` backups into reveal-gated `auth.totp_entry` artifacts | Inventory-only without a password for encrypted backups; decryption accepts an optional ephemeral `authenticatorPassword`. Recovered TOTP/HOTP secrets and URIs stay redacted until one-field reveal. |
| Tier-2 password managers | Opt-in `org.martyrdom.password.managers-tier2-recovery` recovers KeePass 1.x (`.kdb`), LastPass local vaults, Dashlane containers, and Enpass vaults into reveal-gated `vault.entry` artifacts | Accepts optional ephemeral `vaultPassword`, `vaultEmail`, `lastpassIterations`, and `keyfileHex` slots. Recovered passwords, notes, and TOTP secrets stay redacted until one-field reveal. |
| Desktop cryptocurrency wallets | Opt-in `org.martyrdom.crypto.desktop-wallets` inspects and optionally decrypts Ethereum Keystore V3, Electrum, Exodus SECO, and Bitcoin Core (`wallet.dat`) stores into reveal-gated `crypto.wallet_vault` artifacts | Keeps SQLite WAL/SHM companions where applicable; decryption accepts an optional ephemeral `walletPassword`. Mnemonics, seed phrases, private keys, and master keys stay redacted until one-field reveal. |
| Encrypted cloud vaults (Cryptomator / EncFS) | Opt-in `org.martyrdom.cloud.vault-recovery` authenticates Cryptomator Format 6/7/8 and EncFS v6 vaults offline and emits `crypto.cloud_vault` summaries plus restricted `decrypted_copy` derived files | Stages same-vault companions (`masterkey.cryptomator`, bounded `d/*/*.c9r`, `.encfs6.xml`) automatically. Decryption accepts an optional ephemeral `vaultPassword` and fails closed on MAC/HMAC mismatch. |
| Encrypted backup containers (RAR5 / Age / AESCrypt / Restic / Borg) | Opt-in `org.martyrdom.archive.backup-container-recovery` inspects and optionally decrypts RAR5, Age, AESCrypt v2, Restic keys, and BorgBackup keys into `crypto.backup_container` artifacts and restricted `decrypted_copy` / `decrypted_archive_member` derived files | Inventory-only without a password; decryption accepts an optional ephemeral `backupPassword` under strict KDF, expansion-ratio, and byte caps. |
| macOS encrypted DMG images | Opt-in `org.martyrdom.apple.dmg-recovery` inspects `encrcdsa` (v2) and `cdsaencr` (v1) DMG headers offline with optional passphrase verification and opt-in bounded `decrypted_copy` export | Accepts an optional ephemeral `dmgPassphrase` and default-off `extractDecryptedDmg` flag. Never mounts images or persists raw AES/HMAC key material. |
| Mail client credentials | Opt-in `org.martyrdom.mail.credentials-recovery` recovers Thunderbird/SeaMonkey NSS (`logins.json`, `prefs.js`, `openpgp.sqlite`), Microsoft Outlook (`NTUSER.DAT`), and eM Client (`accounts.dat`) credentials into reveal-gated `mail.credential` artifacts | Stages same-profile `key4.db` (`-wal`/`-shm`), `key3.db`, and optional `prefs.js` for Mozilla profiles, plus same-user DPAPI master keys and ordinary registry/SQLite companions for Outlook/eM Client. Accepts optional `primaryPassword` or shared User DPAPI material (`dpapiPassword`, `dpapiNtHashHex`, `dpapiPrekeyHex`). |
| Encrypted notes, Session Desktop, and Outlook PST/OST | Opt-in `org.martyrdom.notes.encrypted-recovery` decrypts Standard Notes 003/004 backups and Joplin E2EE SQLite databases (`office.note_entry`), verifies Session Desktop SQLCipher keys (`chat.account`), and parses Outlook `.pst`/`.ost` mail stores (`mail.message`) | Stages ordinary SQLite `-wal`/`-shm` companions and Session Desktop sibling `config.json` / `sql/db.sqlite`. Accepts optional ephemeral `notesPassword` and 64-hex `sessionDbKeyHex`; decrypted encrypted note bodies stay redacted until one-field reveal. |
| Terminal, SFTP, and Subversion clients | Opt-in `org.martyrdom.remote.terminal-sftp-recovery` recovers SecureCRT, Xshell, Xftp, Royal TS, CoreFTP, FlashFXP, SmartFTP, and Subversion (`svn.simple`) credentials into reveal-gated `remote.saved_session` and `app.credential` artifacts | Stages same-user DPAPI master-key companions for Subversion `wincrypt` and SmartFTP XML. Accepts optional ephemeral `securecrtPassphrase`, `windowsUsername`, `windowsUserSid`, `royaltsPassword`, and shared User DPAPI material. |
| Enterprise VPN & RMM clients | Opt-in `org.martyrdom.remote.enterprise-vpn-rmm` recovers TeamViewer and FortiClient credentials, AnyDesk and Cisco AnyConnect configs, Palo Alto GlobalProtect logs, and Cyberduck/Mountain Duck bookmarks into `remote.saved_session`, `remote.rmm_event`, `network.vpn_config`, and `network.vpn_event` artifacts | Stages ordinary registry `.LOG1`/`.LOG2` companions for `SOFTWARE`/`NTUSER.DAT`. Uses documented local/static decryption formats without requiring an examiner secret; recovered passwords and preshared keys stay redacted until one-field reveal. |
| DevOps & enterprise secret stores | Opt-in `org.martyrdom.dev.devops-secrets-recovery` recovers Jenkins `credentials.xml`, Ansible Vault files, SSMS `SqlStudio.bin` DPAPI connections, and Terraform state secrets into reveal-gated `app.credential` and `db.saved_connection` artifacts | Stages same-`JENKINS_HOME` `secrets/master.key` + `secrets/hudson.util.Secret` companions and same-user DPAPI master keys for SSMS. Accepts optional ephemeral `ansibleVaultPassword` and shared User DPAPI material; all secrets stay redacted until one-field reveal. |

`org.martyrdom.firefox.credential-audit` is supplemental readiness analysis. It
does not recover saved logins; select the actual Firefox browser parser as well.

## Windows account secret recovery

The Windows secret worker is separate from the default metadata-only Windows account and registry techniques and is disabled by default. For each SAM primary input, the coordinator stages only same-directory, same-source SYSTEM and optional SECURITY companions plus their transaction logs. It refuses cross-directory, cross-snapshot and ambiguous pairing. Recovered per-user values are emitted as `os.account_credential` with canonical `account_id`/SID association; machine-wide values use `os.system_secret`. Secret values are never promoted into account summaries or ordinary account attributes. The OS-account Credentials list receives descriptor-only summaries. Each eye fetches the exact scoped credential row and displays only the chosen field; changing the row, page, tab, account or source scope clears the transient value. The general artifact inspector also supports one-field reveal for account credentials, orphan credentials and machine-wide system secrets. Generic artifact reads, tables, raw-record views and portable exports remain redacted. Reveal does not encrypt the persistent case database. A Copy button is available only beside the single currently revealed field; masked fields, sibling secrets and raw records cannot be copied through this control.

Supported output depends on the hive generation and available material. The current worker recovers bounded current SAM NT/LM hashes, password hints, DCC1/DCC2 cached-domain verifiers, and recognized LSA secrets, including `DPAPI_SYSTEM`, service/machine secrets and known-version `L$_SQSA_<SID>` security-question records. Password-hash history is explicitly reported as not implemented rather than inferred from schema presence. A cached-domain value is a verifier, not a reusable NT hash, and a stored verifier/hash is never mislabeled as a plaintext answer. Boot keys and intermediate SAM/LSA keys are transient/zeroized and are not ordinary table summaries. The shared DPAPI library contains bounded, embedded-HMAC-verifying classic master-key primitives. The separate opt-in `org.martyrdom.windows.dpapi-masterkeys` worker now selects canonical user-profile master-key files and can try an examiner-supplied password, NT hash, direct 20-byte prekey, or DPAPI_SYSTEM machine/user key. It reports an explicit authenticated recovery state without emitting raw master-key bytes. CREDHIST traversal, domain backup keys, and broad cross-worker key handoff remain unimplemented. Classic Chromium/Electron Local State and WLAN consumers instead recover and consume the exact referenced master key privately inside their own worker. Credential Manager and the allowlisted Windows Vault Web Password schema are separately bounded and opt-in; both authenticate the exact referenced master key inside the recovery worker and never publish it.

## Browser profile decryption

### Chromium

The Chromium worker uses one explicit platform mode: `auto`, `linux`, `macos`,
or `windows`. `auto` relies only on unambiguous evidence metadata or source paths
and fails closed for direct or unknown roots. It never tries several unauthenticated
CBC schemes until one happens to produce plausible text.

Supported envelopes are:

- Linux `v10`: the documented `peanuts` basic-store key, PBKDF2-HMAC-SHA1,
  AES-128-CBC, and no examiner secret.
- Linux `v11`: the same envelope using the exact raw browser Secret
  Service/GNOME Keyring secret, or offline recovery of that exact item from one
  strict same-user legacy `.keyring` companion using the generic
  `linuxKeyringPassword` slot. The raw Safe Storage value still takes precedence;
  it and the keyring password are mutually exclusive. There is no empty-key fallback.
- macOS `v10`/`v11`: the exact raw browser Keychain Safe Storage secret, with
  Chromium's macOS PBKDF2-HMAC-SHA1/AES-128-CBC parameters. Supply the stored
  secret value itself, not base64 text or a derived key.
- Windows `v10`/`v11`: AES-256-GCM using an already-unwrapped 32-byte profile
  key encoded as exactly 64 hexadecimal characters, or consumer-local classic
  DPAPI recovery from one exact staged `Local State` and its referenced
  same-user `Protect/<SID>/<GUID>` master-key file. Recovered keys remain transient.

The shared decryptor applies to `Cookies`, `Network Cookies`, `Extension
Cookies`, `Safe Browsing Cookies`, `Login Data`, `Login Data For Account`, `Web
Data`, and `Account Web Data` when those stores are selected and staged. It can
emit bounded UTF-8 cookie values, login passwords, associated password notes,
card numbers (including bounded legacy plaintext `credit_cards.card_number`), IBANs across the legacy `ibans` and current `local_ibans` schemas, local/server CVCs, token-service tokens, and Autofill AI
scalar values. Generic serialized payment-instrument and creation-option
payloads remain opaque: after bounded decryption they expose only byte length and
SHA-256, never raw or interpreted payload bytes. Token-service binding keys are
inventory-only.

Chromium schema version 24 or later cookies must also contain the correct
`SHA256(host_key)` prefix before the value is exposed. Linux/macOS CBC has no
authentication tag and is marked `decryption_authenticated:false`; Windows GCM
is authenticated. Unsupported raw DPAPI blobs, Windows app-bound `v20`, missing
keys, failed authentication/padding, invalid UTF-8, and oversized values remain
metadata with an explicit decryption state. Ciphertext is not copied into the
artifact.

### Firefox

The Firefox worker stages the login store with its same-profile NSS database,
preferring `key4.db` over `key3.db`. Modern `key4.db` handling includes bounded
NSS PBE/PBES2 decoding, password-check validation, PBKDF2-HMAC-SHA256 with
AES-256-CBC as observed in Firefox 141 evidence, and supported legacy
SHA-1/3DES forms. Legacy BSD DB 1.85 `key3.db`, 3DES login blobs, and supported
AES-256-CBC login blobs are also handled. Username and password recovery are
independent, so one missing, corrupt, or oversized field does not suppress a
valid result from the other. JSON `encryptedUnknownFields` and
`potentiallyVulnerablePasswords[].encryptedPassword` are independently bounded
and recovered through the same SDR key; vulnerable-password entries are not
assigned a fabricated origin/account. Ciphertext is represented only by
presence/length metadata. Malformed/non-object JSON login entries are skipped individually and non-array/null collections are treated as empty, preserving other valid login evidence. Firefox OSKeyStore card numbers, `autofill.db` /
`logins.db` token-key JWE records, and `signedInUser.json` tokens remain explicit
unsupported stores rather than being guessed through the SDR key.

### Electron chat profiles

`org.martyrdom.chat.electron-secrets` is separate from the message/export
parsers. It is catalog-disabled by default and must be selected explicitly.
Selection can persist an existing plaintext cookie or exact plaintext Signal
config key; `electronDecryptSecrets` separately controls protected-envelope
decryption. It parses only coordinator-grouped Chromium-compatible profile stores for Discord,
Signal, Slack, classic Microsoft Teams and Zoom:

- `Cookies` and `Network Cookies` produce `web.cookie` artifacts;
- `Login Data` produces `web.login` artifacts;
- Discord `Local Storage/leveldb` entries with the exact supported marker can
  produce authenticated `app.credential` token artifacts;
- Signal `config.json` can produce a database-key `app.credential` artifact.

The Electron platform is `auto`, `linux`, `macos` or `windows`. `auto` uses
trusted evidence metadata/path conventions and fails closed when ambiguous.
Linux `v10` basic-store values use the historical Chromium derivation without
an examiner secret. Linux `v11` accepts the exact raw app keyring secret or
recovers an exact app-specific Safe Storage item from one strict same-user
legacy `.keyring` companion using `linuxKeyringPassword`; ambiguous item names
fail closed. macOS needs the exact app Safe Storage password. Windows `v10`/`v11` and the supported
Discord marker envelope need a 32-byte profile key, supplied directly or
recovered locally from strict classic DPAPI companions. The worker does not
query a live keychain or credential service and never emits recovered keys.

Signal accepts either an exact 32-byte hexadecimal `key` or a bounded
`encryptedKey` from `config.json`. An encrypted key is recovered only through a
supported Electron envelope. If `db.sqlite` is staged, the candidate key is
used ephemerally against a private copy and is persisted only after SQLCipher
compatibility 4 or 3 can read `sqlite_master`. Failed verification emits no key
value. A verified database is exported with WAL state into a restricted
`decrypted_copy` derived SQLite file so the selected Signal parser can process it.

Only Discord's documented marker layout is parsed from LevelDB. Slack, Teams,
Signal and Zoom LevelDB credential/session formats are reported unsupported,
not guessed. Native Zoom `*.encks.db` databases are outside this Chromium
profile path and are not selected. Arbitrary DPAPI blobs, Chromium app-bound `v20`, modern
non-Electron Teams storage and arbitrary Electron applications remain
unsupported.

## Local UI and API

The native analysis dialog exposes opt-in **Recover and persist Firefox saved-login values**, **Recover and persist Chromium protected values**, and **Recover and persist Chromium-compatible Electron chat secrets** controls. It also exposes masked fields for shared DPAPI material used by Wi-Fi and Credential Manager/Vault recovery, KeePass, legacy macOS Keychain, Windows EFS, AES, Android ADB backup recovery, and encrypted iTunes/Finder backup recovery. Chromium and Electron Linux recovery distinguish the raw Safe Storage secret from the legacy GNOME keyring login password. Electron recovery uses the **Electron app profile platform** selector with Auto, Linux, macOS and Windows, plus the applicable raw Safe Storage secret, **Legacy GNOME keyring password**, macOS Safe Storage password, or **Unwrapped Windows Electron profile key** field. When explicitly selected, AES recovery offers its masked hexadecimal key/IV fields in a collapsed optional section; leaving both blank does not block starting analysis. DPAPI master-key recovery adds masked password, NT-hash, direct-prekey and DPAPI_SYSTEM key fields. The native **All techniques** selection and API allow these recovery techniques to start without examiner-supplied values; a worker that needs missing decryption material reports an input failure (Wi-Fi first tries exact same-installation staged SYSTEM/SECURITY hives) rather than guessing a key or decrypting with an empty value. Supplying one AES value without its matching key/IV remains invalid. Account-secret artifacts are not passed to DPAPI consumers; Wi-Fi recovery instead derives DPAPI_SYSTEM directly from exact staged same-installation hives in transient worker memory.

The Electron API fields are `electronDecryptSecrets`, `electronPlatform`,
`electronSafeStoragePassword`, and `electronMasterKeyHex`. Browser recovery uses
`firefoxDecryptLogins`, `firefoxPrimaryPassword`, `chromiumDecryptSecrets`,
`chromiumPlatform`, `chromiumSafeStoragePassword`, and
`chromiumMasterKeyHex`. An eligible already-recovered legacy Keychain item can be selected by non-plaintext `analysisSecretReferences`; the API resolves its exact same-source classified field directly into transient worker memory, without desktop reveal or clipboard use. The separate `chromiumUseRecoveredKeychainSecret` and `electronUseRecoveredKeychainSecret` intents request a same-analysis Keychain producer dependency and never contain plaintext. Chromium and Electron additionally accept the generic
password slot `linuxKeyringPassword` for strict legacy GNOME keyring recovery. Recovery defaults to disabled when neither an explicit
recovery flag nor a decryption secret is supplied. Supplying a decryption secret
is itself an explicit recovery request; explicitly setting the corresponding
flag to `false` rejects that combination.

Android ADB backup recovery uses the generic `password` slot when an encrypted
legacy `.ab` container needs one; unencrypted backups need no secret. Encrypted
iTunes/Finder backup recovery uses the generic `password` slot and intentionally
selects only `*.iosbackup.zip` or `*.itunes-backup.zip` archives. Both produce
restricted derived TAR content for downstream mobile parsers and never emit
recovered key material.

Examiner-supplied passwords and keys exist only in request/run memory and the
worker start frame. Generic analysis-secret inputs are scoped to a selected
technique and named slot, kind/shape validated before dispatch, masked in the
dialog, zeroized when discarded, not persisted in jobs, events, provenance or
replay plans, and never passed through argv. A run that used an examiner secret
is non-retryable; start a new run and supply it again.

Successfully recovered plaintext **is intentionally persisted** in sensitive
case artifacts for examiner use. Canonical API artifact lists/details, native
tables and portable exports redact classified browser, app, account and system
secret fields. In the native inspector, an eye requests one exact sensitive
field from the current case/source/artifact and reveals only that field. Other
fields stay masked, and the raw-record view remains redacted even after a
reveal. The OS Accounts Credentials view follows the same one-field-at-a-time
presentation and clears transient values on context changes. This is
**not encryption at rest or an authorization boundary**: workspace files and
backups must be protected as sensitive evidence.

## Fresh observations from the CTF recovery

- **The Turn Chromium profile (26-icc):** the supplied Chrome 146 evidence had
  95 encrypted Linux `v11` cookies across the regular and Extension Cookies
  stores and one encrypted `v11` saved password. An isolated offline unlock of
  the included GNOME login keyring produced the raw 24-byte Chrome secret
  without disclosing it. That value decrypted all 95 cookies and the saved
  password; every schema-24 cookie passed the `SHA256(host_key)` binding check.
  No plaintext cookie values, `v10`, or `v20` records were observed. Protected
  password-note and Web Data schemas existed but were empty, so this corpus does
  not independently validate their plaintext recovery paths.
- **Bad Policies:** one preference artifact contains a recovered password. Its
  value was not printed in agent logs or progress summaries.
- **Cursed Credential:** matching original `key4.db` and `logins.json` were
  staged separately from solver material. The Firefox evidence uses the modern
  Firefox 141 PBES2 family, but the actual parser completed with
  `decryption_state=requires_secret`, with no plaintext password. A protected
  Primary Password was independently confirmed by the readiness audit. Supply
  the correct password in the local UI; a successful parser process alone is
  not proof of credential decryption.
- **WiFight:** two original WLAN profiles are available. The profile module has
  synthetic test/build/manifest validation and passed explicit corpus validation
  on both original profiles. The API start-config mismatch was fixed, all 11
  Wi-Fi tests passed, and the API rerun committed two current profile artifacts.
  These are metadata, not decrypted passwords. A separate bounded, no-atime
  inspection found one profile with a
  protected DPAPI blob and one with no stored key material. The protected blob's
  referenced master-key filename is absent as a standalone extracted/ZIP file,
  but deeper investigation found its **468-byte resident content in MFT record
  2375**. Validated parent references reconstruct the SYSTEM-context Protect path;
  recovery with NTFS fixups and provenance completed successfully. Reusable
  module `org.martyrdom.ntfs.resident-recovery` subsequently recovered five
  resident evidence files through the live API. The matching child, MFT parent
  relationship and HTTP content-range hash were verified. The earlier assertion
  that the key was absent from the supplied evidence is withdrawn. SYSTEM and
  SECURITY hives are also present. See `docs/WIFIGHT_EVIDENCE_REVIEW.md` for exact
  evidence. The historical review stopped before password decryption, but the
  current opt-in `org.martyrdom.windows.wifi-recovery` worker now performs
  authenticated DPAPI recovery when the exact LocalSystem master-key companion
  and an authorized ephemeral recovery value are available. Directory and disk-
  image staging both fail closed on missing, ambiguous, or cross-context evidence.

Do not print recovered credentials, primary passwords, key bodies, tokens or
private case contents in operational summaries. Keep decryption results and
readiness/unsupported states distinguishable in the UI and reports.
