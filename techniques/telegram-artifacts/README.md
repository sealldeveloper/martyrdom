# Telegram offline exported chat artifacts (opt-in)

ID `org.postmortem.chat.telegram`; package/executable `postmortem-telegram-artifacts`.
Linux/macOS/Windows staged directory and disk-image files. Network disabled;
keep default-off. Thin identity wrapper around the shared offline parser.

Supports Desktop result.json full chats.list or single-chat exports, ordered
text/entity joining, lossless IDs/raw timestamps and safe attachment references.
TDF$ map prefixes receive unsupported/header-only inventory, not a claim of a
valid or encrypted envelope. No tdata payload/auth-key/session parsing, native
cache decoding, key extraction, account access, attachment reads
or downloads. No zero-message extraction claim for opaque/unsupported input.

See [support, exact schema, limits, safety, references and synthetic acceptance](../../crates/postmortem-chat-forensics/README.md).
Schema: [chat-artifact.v1.json](../../crates/postmortem-chat-forensics/schemas/chat-artifact.v1.json).
No builds/tests or evidence operations were run by the authoring worker.
