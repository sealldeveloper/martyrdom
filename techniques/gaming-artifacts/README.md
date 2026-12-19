# Gaming Artifacts (`org.martyrdom.app.gaming`)

Standalone, opt-in offline forensic parser for desktop gaming platforms speaking `martyrdom.plugin/v1`.

## Supported Platforms and Files

- **Steam** (pure-Rust Valve KeyValues VDF parser with nesting depth bounded to `<= 32`):
  - `Steam/config/loginusers.vdf` (SteamID64, AccountName, PersonaName, RememberPassword, MostRecent, AllowAutoLogin, WantsOfflineMode, Timestamp)
  - `Steam/config/config.vdf` (Accounts username to SteamID64, `ConnectCache` presence and entries, `BaseInstallFolder_*` library paths)
  - `Steam/userdata/*/config/localconfig.vdf` (SteamID3 from path, played apps with LastPlayed/Playtime/LaunchOptions, friend aliases and nicknames)
  - `Steam/userdata/*/760/screenshots.vdf` (app ID, filename, creation timestamp, caption, privacy/permissions, tagged SteamIDs)
  - `Steam/logs/connection_log*.txt` (server connection and login timestamps and endpoints)
- **Epic Games Launcher**:
  - `Epic/UnrealEngineLauncher/LauncherInstalled.dat` (installed app names, install paths, versions, namespaces)
  - `EpicGamesLauncher/Saved/Config/**/GameUserSettings.ini` (`[RememberMe]` presence and `Data=`, account and region metadata)
  - `EpicGamesLauncher/Saved/Logs/EpicGamesLauncher.log` (timestamped login, launch, and download events)
- **Minecraft**:
  - `.minecraft/launcher_accounts.json` (Microsoft/Mojang accounts, profile ID/name, username, active account, last used, and `accessToken`/`refreshToken`/`mojangClientToken`)
  - `.minecraft/launcher_profiles.json` (profiles, lastUsed, lastVersionId, gameDir)
  - `.minecraft/logs/latest.log` (player login name, server connections, chat/join lines)
- **Roblox**:
  - `Roblox/LocalStorage/appStorage.json` (UserId, Username, DisplayName, CountryCode, recent place/universe IDs, and `.ROBLOSECURITY` / session tokens)
  - `Roblox/GlobalBasicSettings_13.xml` (user settings metadata extracted via bounded pure-Rust XML scanning)
  - `Roblox/logs/*.log` (game join events with PlaceId, UniverseId, GameId, UserId, server IP/port, and timestamps)

## Emitted Artifact Types

- `gaming.account` (`category: "applications"`, `sensitivity: "private"`)
- `gaming.activity` (`category: "applications"`, `sensitivity: "private"`)

## Security and Resource Bounds

- Preserves extracted session and authentication tokens (`ConnectCache`, `[RememberMe]` `Data=`, `eg1~`, `accessToken`, `refreshToken`, `mojangClientToken`, `.ROBLOSECURITY`, `Bearer` tokens) verbatim in emitted artifacts within bounded field lengths.
- Rejects symlinks and non-regular files.
- Strict `start.config` allowlist: `maxInputBytes`, `maxRecords`, `maxLineBytes`.
- Responsive cancellation, 32 MiB output cap, offline-only (`network: false`).
