# Discord offline data-package chat artifacts (opt-in)

ID `org.postmortem.chat.discord`; package/executable `postmortem-discord-artifacts`.
Linux/macOS/Windows staged directory and disk-image files. Network disabled;
keep default-off. Thin identity wrapper around the shared offline parser.

Supports channel.json, messages.json and historical exact-four-column messages.csv
with real quoting/newlines. Data packages contain only the account owner's sent
messages: **not a full conversation transcript or other-party message recovery**.
Directory labels from explicit source metadata are separate conversation keys,
not platform IDs; only a known c<digits> export directory or channel.json supplies
an ID. Nothing derives identity from staged temporary directories.
Attachment links are sanitized references, never recovered local binaries. No
LevelDB/cache/token-store parsing, session/account access, secrets or network.

See [support, exact schema, limits, safety, references and synthetic acceptance](../../crates/postmortem-chat-forensics/README.md).
Schema: [chat-artifact.v1.json](../../crates/postmortem-chat-forensics/schemas/chat-artifact.v1.json).
No builds/tests or evidence operations were run by the authoring worker.
