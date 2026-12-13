# Slack offline chat artifacts (opt-in)

ID `org.postmortem.chat.slack`; package/executable `postmortem-slack-artifacts`.
Linux/macOS/Windows staged directory and disk-image files. Network disabled;
keep default-off. The shared protocol runner dispatches installation files locally
and passes exports through the shared offline parser.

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

See [support, exact schema, limits, safety, references and synthetic acceptance](../../crates/postmortem-chat-forensics/README.md).
Schema: [chat-artifact.v1.json](../../crates/postmortem-chat-forensics/schemas/chat-artifact.v1.json).

## Offline verification (synthetic inputs only)

```
cargo build --offline --locked
cargo test --offline --locked
cargo build --offline --locked --release
```
