# Cloud, developer CLI, and MobaXterm credentials (`org.martyrdom.cloud.cli-credentials`)

Standalone, opt-in, offline Martyrdom plugin (`martyrdom.plugin/v1`) that parses cloud/developer CLI credential stores and MobaXterm session/credential stores.

## Supported Evidence Formats

1. **Azure CLI / MSAL token cache (`msal_token_cache.bin`, `msal_token_cache.json`)**
   - Unwraps classic Windows User DPAPI blobs using `martyrdom-windows-dpapi` when the exact same-user `Microsoft/Protect/<SID>/<GUID>` companion and ephemeral DPAPI key material (`dpapiPassword`, `dpapiNtHashHex`, `dpapiPrekeyHex`, `dpapiSystemMachineKeyHex`, `dpapiSystemUserKeyHex`) are provided.
   - Emits `app.credential` inventory with `decryption_state: "secret_required"` and `masterkey_guid` when key material or the matching masterkey companion is absent.
   - Parses decrypted or plaintext MSAL JSON (`Account`, `AccessToken`, `RefreshToken`, `IdToken`), emitting `app.credential` artifacts with `secret_fields: ["secret"]` and `sensitivity: "secret"`.
2. **AWS CLI (`~/.aws/credentials`, `~/.aws/config`)**
   - Bounded INI parser per `[profile]` / `[sso-session]`, classifying `aws_secret_access_key`, `aws_session_token`, and `aws_security_token` in `secret_fields`.
3. **Kubernetes (`~/.kube/config`)**
   - Bounded YAML parser (`serde_yaml_ng`) extracting `current_context`, clusters, contexts, and users, classifying `token`, `password`, `client_key_data`, and OIDC/auth-provider secret tokens in `secret_fields`.
4. **Git credential store (`~/.git-credentials`)**
   - Bounded URL-line parser extracting `scheme`, `host`, `port`, `username`, `path`, and percent-decoded `secret` (`secret_fields: ["secret"]`).
5. **MobaXterm (`MobaXterm.ini` and `NTUSER.DAT\Software\Mobatek\MobaXterm`)**
   - Parses `[Bookmarks*]` saved sessions into `remote.saved_session` artifacts (SSH, RDP, VNC, SFTP, FTP, Telnet, Mosh, etc.).
   - Parses `[Passwords]` / `[Credentials]` (and registry `P` / `C` subkeys) into `app.credential` artifacts.
   - Supports MobaXterm's documented `VariantBase64` + 2-byte rolling keystream (`mobaxtermSessionP`) and AES-256-CBC with SHA-512 key derivation (`mobaxtermMasterPassword`). When key material is absent, emits credential inventory with `decryption_state: "secret_required"`.

## Ephemeral Start Configuration

Allowed `start.config` keys (empty `{}` is valid):

- `dpapiPassword` (string, 1..=1024 bytes, no NUL)
- `dpapiNtHashHex` (32 hex chars)
- `dpapiPrekeyHex` (40 hex chars)
- `dpapiSystemMachineKeyHex` (40 hex chars)
- `dpapiSystemUserKeyHex` (40 hex chars)
- `mobaxtermMasterPassword` (string, 1..=1024 bytes, no NUL)
- `mobaxtermSessionP` (string, 1..=1024 bytes, no NUL)
- `maxInputBytes` (integer, 1..=536870912)

Unknown keys are rejected with `INVALID_CONFIG`. All supplied secrets and recovered plaintexts are wrapped in `Zeroizing` and never echoed in `ready`, `error`, or stderr output.
