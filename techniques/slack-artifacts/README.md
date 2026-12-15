# Slack offline profile, installation and exported chat artifacts (opt-in)

ID `org.martyrdom.chat.slack`; package/executable `martyrdom-slack-artifacts`.
Linux/macOS/Windows staged directory and disk-image files. Network disabled;
keep default-off. The shared protocol runner dispatches installation/profile
files locally and passes exports through the shared offline parser.

## Installation metadata

One `app.slack_installation` per recognized regular file (512 KiB maximum,
no companions). Attributes: `name` = `Slack`, `platform`, `kind`, and optional
`version` (2–4 numeric components, at most 32 bytes). No commands, updater
hashes, package paths or unrelated plist values are emitted.

| Source basename or required suffix | platform | kind | Version source |
|---|---|---|---|
| `com.slack.Slack.metainfo.xml` | linux | flatpak_metainfo | first AppStream release, e.g. `4.53.280` |
| `com.slack.Slack.desktop` | linux | flatpak_desktop | omitted |
| `slack.desktop` | linux | desktop | omitted |
| `/Slack/packages/RELEASES` | windows | squirrel_releases | highest numeric Slack full/delta package version |
| `/Slack.app/Contents/Info.plist` | macos | info_plist | XML/binary short version, then dotted bundle version |

Flatpak names are case-sensitive. Other matches ignore ASCII case. Supply
`metadata.source_path` for renamed staged files. Desktop `Version` describes
the launcher specification. Release lists do not prove which version ran.
AppStream XML is limited to 16,384 nodes; plist traversal to 32 levels,
16,384 events after the root and 2 MiB of decoded strings/data.

## Native desktop workspace index (noncredential)

Reads **only** `storage/root-state.json` under the known Slack user-data
profile paths below, from a regular staged file with a coordinator-supplied
`metadata.source_path`. Neither a generic file named `root-state.json` nor a
staging path alone establishes Slack provenance. The manifest caps the selected
file at 1 MiB; the worker independently enforces the same limit, rejects
companions/symlinks, allows at most 128 workspace entries, checks cancellation,
and enforces the shared run byte/record/output limits.

| Profile suffix (following the user home) | Platform | Status |
|---|---|---|
| `Users/<user>/AppData/Roaming/Slack` | Windows | standard/older installer |
| `Users/<user>/AppData/Local/Packages/com.tinyspeck.slackdesktop_8yrtsj140pw4g/LocalCache/Roaming/Slack` | Windows | MSIX |
| `Users/<user>/AppData/Local/Packages/91750D7E.Slack_8she8kybcnzg4/LocalCache/Roaming/Slack` | Windows | documented third-party legacy package |
| `Users/<user>/Library/Application Support/Slack` or `Users/<user>/Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack` | macOS | native/container |
| `home/<user>/.config/Slack` or `root/.config/Slack` | Linux | conventional config path |

A known `workspaces` JSON **map** whose entries have matching map key and
inner `id` (bounded Slack `T…` ID), nonempty bounded `name`, and valid subdomain
`domain` yields one private `app.slack_workspace` per entry. An optional `url`
must identify the same `https://<domain>.slack.com` host. Only `id`, `name`,
`domain` are persisted as attributes; provenance records parser/version,
source file, platform and corroborated workspace map key. Extra fields are
ignored, **never** emitted (including cookies, tokens, download records or
session content). Malformed JSON, contradictory IDs/URLs, invalid identities,
files over budget, and wrong source paths fail closed. Empty, absent or partial
`workspaces` objects emit a fixed `UNSUPPORTED_PROFILE_STATE` warning and
zero workspace artifacts, never a speculative identity from map keys. No
observed profile version or owner is inferred from this state, and an indexed
workspace is **not** proof of login timing, authorship or complete history.
Other `root-state.json` variants, older `slack-workspaces`, arbitrary Linux
XDG/Flatpak/Snap profile roots, IndexedDB/LevelDB and cache content are out of
scope in this version. A source path must be rooted at the profile home shown
above (or, for Windows, `C:/Users/<user>/…`); an archive extraction prefix is
not silently treated as the original filesystem root. Ordinary tests use
explicitly synthetic fixtures. An optional hash-gated public CTF fixture test
can be enabled without adding the underlying evidence to Git.

Sources: [Slack Windows MSIX location](https://slack.com/help/articles/212475728-Deploy-Slack-for-Windows),
[public desktop config-path reader](https://github.com/gammons/slk/blob/main/internal/slackdesktop/configdir.go),
[public workspace-map parser and synthetic fixture](https://github.com/gammons/slk/blob/main/internal/slackdesktop/workspaces.go),
[independent forensic observation of `root-state.json`](https://github.com/raven-telepak/slack-artifact-forensics/blob/main/findings/windows-ftk-analysis.md).
These sources do not warrant a stable Slack schema across client versions.

## Exports

Supports standard daily JSON message arrays and users/channels/groups/dms/mpims
reference arrays, with bounded allowlisted message/contact/conversation metadata
and attachment **links only**. Edit/delete envelopes are not posts: preserve
nested original post times, label event/deletion times separately, and represent
bodyless deletion references honestly. Export directory labels are separate
conversation keys, never platform IDs or values inferred from staging paths.
No native cache, credentials, sessions, account
access, attachment binaries, or live Slack API. Untrusted message text must be
escaped, not actively rendered. Malformed supported input fails nonzero without
per-input completion, even if earlier observations were emitted.

See [support, exact schema, limits, safety, references and synthetic acceptance](../../crates/martyrdom-chat-forensics/README.md).
Schema: [chat-artifact.v1.json](../../crates/martyrdom-chat-forensics/schemas/chat-artifact.v1.json).

## Offline verification (synthetic inputs only)

```
cargo build --offline --locked
cargo test --offline --locked
cargo build --offline --locked --release
# Optional public Stop Slacking Off CTF profile, downloaded outside this repo:
MARTYRDOM_SLACK_TEST_ROOT_STATE=/path/to/root-state.json cargo test --offline --locked --test profile optional_public_ctf_profile_fixture
```

The optional public fixture must have SHA-256
`49083730ea17e60eb6dced1d3757e05609e395bc68d85cd17dc299a99e6bdc49`
and be exactly 4,830 bytes. The test requires `sha256sum`, reconstructs the
original evidence path for protocol dispatch and verifies only the bounded
workspace identity and private output; no fixture bytes or account data
are committed. Source: [public Stop Slacking Off challenge](https://drive.google.com/file/d/11N8RmTAGu3xjwItq0mDNyWa5Npm5n5E-/view).
