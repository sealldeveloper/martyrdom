# Live desktop chat caches (`org.martyrdom.chat.live-caches`)

Standalone, opt-in offline forensic technique for extracting messages, accounts, and channels from live Electron / Chromium desktop chat caches for **Slack**, **Discord**, and **Element (Matrix)**.

## Supported Artifacts

1. **Slack Desktop**:
   - `Slack/storage/root-state.json`: workspace team IDs, team names, domains, user IDs, email addresses, and recent workspaces.
   - `Slack/IndexedDB/**/CURRENT` & `Slack/Local Storage/leveldb/CURRENT` (+ `.ldb`/`.sst`/`.log`): messages with Slack epoch `ts` normalized to RFC 3339 UTC, threads (`thread_ts`), file attachments, drafts, deleted message tombstones, channels, and user profiles.
2. **Discord Desktop**:
   - `discord/Local Storage/leveldb/CURRENT` (+ `.ldb`/`.sst`/`.log`): `SelectedChannelStore`, `UserStore`, `GuildStore`, `DraftStore`, `MultiAccountStore`, `RecentMentions`, `user_id_cache`, `email_cache`, and auth token extraction (`has_auth_token` and verbatim `auth_token` / `additional_auth_tokens`).
   - `discord/sentry/scope_v3.json`: user ID, username, email, OS and client build metadata.
   - `discord/settings.json`: desktop client profile settings.
   - `discord/Cache/Cache_Data/{index,data_*,f_*}`: Chromium Simple Cache, Blockfile (`EntryStore` + external `f_XXXXXX` / `data_N` resolution), raw HTTP responses, and bounded `flate2` gzip-decompressed Discord API JSON (`/api/v9/channels/.../messages`, `/api/v9/users/@me`, channels, guilds) with Discord Snowflake UTC timestamp recovery (`(id >> 22) + 1420070400000` ms).
3. **Element / Matrix Desktop**:
   - `Element/config.json`: configured Matrix homeserver URL / server name and client metadata.
   - `Element/IndexedDB/**/CURRENT` & `Element/Local Storage/leveldb/CURRENT` (+ `.ldb`/`.sst`/`.log`): `mx_user_id`, `mx_device_id`, `mx_hs_url`, room IDs/names/aliases/topics, decrypted/plaintext `m.room.message`, `m.room.member`, and `m.room.redaction` events, and composer drafts.

## Outputs

All outputs use `category: "communications"` and `sensitivity: "private"`:

- `chat.message`: `app`, `message_id`, `channel_id`, `channel_name`, `workspace_or_guild`, `sender_id`, `sender_name`, `body` (UTF-8 safe bounded <= 16 KiB), `timestamp` (RFC 3339 UTC), `thread_id`, `attachment_names`, `is_draft`, `is_deleted`, and `provenance`.
- `chat.account`: `app`, `account_id`, `username`, `display_name`, `email`, `workspace_or_homeserver`, `device_id`, `has_auth_token`, `auth_token` (plus `refresh_token`, `auth_cookie`, `crypto_pickle_key`, `additional_auth_tokens` when present), `timestamp`, and `provenance`.
- `chat.channel`: `app`, `channel_id`, `channel_name`, `workspace_or_guild`, `channel_type`, `topic`, `member_count`, `timestamp`, and `provenance`.

## Configuration (`start.config`)

Strict allowlist (all optional):

- `maxFileBytes` (u64, `1..=67108864`)
- `maxLevelDbTotalBytes` (u64, `1..=268435456`)
- `maxRecords` (usize, `1..=200000`)
- `maxMessageBytes` (usize, `1..=16384`)

## Security & Bounds

- Offline read-only parser (`network: false`); never modifies staged inputs or opens Martyrdom databases.
- Preserves raw evidence text and extracted authentication/session tokens (`xox*`, `mfa.`, 3-part Discord tokens, `mx_access_token`, `mx_refresh_token`, `mx_crypto_pickle_key`, Matrix `syt_`/`syr_` tokens, `Bearer` tokens) verbatim in emitted artifacts within bounded field lengths.
- Rejects symlinks and non-regular files on primary inputs and LevelDB/cache companions.
- Pure-Rust bounded LevelDB + Snappy + `flate2` gzip decompression, responsive `cancel`, and 64 MiB protocol output cap.
