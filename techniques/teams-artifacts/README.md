# Teams offline Graph-exported chat artifacts (opt-in)

ID `org.martyrdom.chat.teams`; package/executable `martyrdom-teams-artifacts`.
Linux/macOS/Windows staged directory and disk-image files. Network disabled;
keep default-off. Thin identity wrapper around the shared offline parser.

Supports recognizable Microsoft Graph chatMessage value-array JSON only. Generic
JSON is not promoted to Teams messages. Personal conversation.messageList and
native Teams/LevelDB/IndexedDB caches are unsupported. HTML remains inert escaped
text with content_format=untrusted_html_text; **never actively render it**. No
pagination/attachment fetches, account/session/API access or credential extraction.

See [support, exact schema, limits, safety, references and synthetic acceptance](../../crates/martyrdom-chat-forensics/README.md).
Schema: [chat-artifact.v1.json](../../crates/martyrdom-chat-forensics/schemas/chat-artifact.v1.json).
No builds/tests or evidence operations were run by the authoring worker.
