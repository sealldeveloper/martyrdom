# Classic Microsoft Teams desktop configuration (opt-in)

`org.martyrdom.chat.teams-desktop-config` reads **only** the staged,
regular-file, <=64 KiB `Users/<profile>/AppData/Roaming/Microsoft/Teams/desktop-config.json`
(or matching root/drive-qualified source path). It emits one private
`app.teams_desktop_config` record, with provenance, for explicitly validated
non-secret UI preferences, `currentWebLanguage`, and the *Electron runtime*
`lastKnownElectronVersion` when present. Absent supported settings produce an
`UNSUPPORTED_SCHEMA` warning, not a fabricated record. Duplicate JSON keys,
including keys in ignored subtrees, and malformed recognized fields fail closed.
`source_path` is mandatory; staged paths alone cannot establish the profile.

**Interpretation:** These are *settings on disk*, not proof Teams was launched,
a user signed in, a preference was applied, a meeting occurred or a message
existed. Administrators can pre-stage this exact file before first launch.
This targets **classic** Microsoft Teams, not new Teams. The older separate
`org.martyrdom.chat.teams` worker handles offline Graph chat exports; this
worker does **not** parse chat caches or collect chats. The pinned KapeFiles
`Targets/Apps/MicrosoftTeams.tkape` (source commit
`454c95aa23cff83f8a568589a6207b53e3b55f8b`, definition SHA-256
`779d44c2e2af5a1679b31f213bd4cccef11fda3bb86087428d18296aba3aea5d`)
is an *acquisition selector*, not an app schema or evidence of parsed coverage.
This implements only this reviewed JSON file, not the full KAPE target.

**Schema source:** James Rankin, [Microsoft Teams on Citrix Virtual Apps and
Desktops, Part 2: default settings and JSON wrangling](https://james-rankin.com/articles/microsoft-teams-on-citrix-virtual-apps-and-desktops-part-2-default-settings-and-json-wrangling/)
publishes a redacted real classic desktop-config.json sample, its
`appPreferenceSettings` boolean meanings, language, runtime version, and a
pre-staging example. Our tests use **synthetic** account/identity strings and
that documented shape: they are *not* a verified live image or modern-client
compatibility test. Do not infer current Teams support from this source.

**Safety:** Unknown JSON fields (including `userUpn`, `upnWindowUserUpn`,
`userOid`, `userTid`, `homeTenantId`, `guestTenantId`, `userAccounts`,
`machineId`, device IDs, and token-like keys) never enter artifacts, warnings,
or diagnostic text. No OS identity, chat content, URLs, raw JSON, credentials,
network, or companion files are accessed. Final staged component is opened
no-follow and stat-checked before and after bounded reading on Unix, or
opened with `FILE_FLAG_OPEN_REPARSE_POINT`, verified not reparse, and checked
for stable Windows volume/file identity before and after reading and on a
reopened path. Windows staged paths must be absolute local drive roots;
UNC/device paths and mapped network drives are rejected before opening.
Ancestors must be trusted coordinator staging on both systems.
The Windows adapter is not yet Windows-built or runtime-tested in CI; Linux
unit tests alone cannot certify native Windows behavior. Other OSes fail
closed. The source
profile path is private/sensitive case data. Worker runs default-off, and an
explicit privacy-aware view is needed before displaying nested attributes.

`cargo test --offline --locked --manifest-path techniques/teams-desktop-config/Cargo.toml`
