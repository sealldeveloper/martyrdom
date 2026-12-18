# API client artifacts (`org.martyrdom.dev.api-clients`)

Standalone, opt-in offline forensic technique for extracting saved API endpoints, HTTP methods, request metadata, environment variable names, and classified secrets from **Postman**, **Insomnia**, and **Bruno**.

## Supported Artifacts

1. **Postman**:
   - Local backups (`backup-*.json`): collections (v1/v2), requests, environments, globals, header presets, and history.
   - Exported collections (`*.postman_collection.json`) and environments (`*.postman_environment.json`): nested folder trees, collection/folder inherited auth, v2.x structured URLs and auth arrays, secret-typed and sensitive-named variables.
   - Chromium IndexedDB LevelDB (`CURRENT` + companion/sibling `.ldb`, `.sst`, `.log`): pure-Rust bounded LevelDB table/log parser with bounded Snappy decompression and CRC32C verification.
2. **Insomnia**:
   - `insomnia.Request.db`: NeDB JSON-lines request records (headers, parameters, bearer/basic/apikey/oauth2/aws authentication, epoch-ms timestamps normalized to RFC 3339 UTC, and `$$deleted` tombstones preserved with `is_deleted: true`).
   - `insomnia.Environment.db`: NeDB JSON-lines environment `data` maps (including nested objects) with sensitive-key classification.
   - `insomnia.Workspace.db`: workspace names, descriptions, and timestamps.
3. **Bruno**:
   - `.bru` DSL files: `meta`, HTTP method blocks (`get`/`post`/`put`/`delete`/`patch`/`head`/`options`/`trace`/`connect`/`http`), `headers`, `params:query`, `auth:bearer`, `auth:basic`, `auth:apikey`, `auth:digest`, `auth:oauth2`, `auth:awsv4`, `vars` / `vars:pre-request` / `vars:post-response`, and `vars:secret`.
   - `bruno.json`: collection manifest metadata.

## Outputs

- `dev.api_request` (`category: "developer"`, `sensitivity: "private"`): client, storage format, record kind, name, HTTP method, sanitized URL (userinfo passwords and sensitive query params redacted), `url_host`, `header_names` (names only, never values), `auth_type`, `has_credentials`, UTC `timestamp`, and full `provenance`. Never contains raw secret values.
- `app.credential` (`category: "credential-access"`, `sensitivity: "secret"`): `attributes.secret_fields: ["secret"]`, `client`, `credential_kind`, sanitized `target_url`, `key_name`, `username`, `secret`, and full `provenance`.

## Configuration (`start.config`)

All keys are optional:
- `maxFileBytes` (u64, <= 64 MiB)
- `maxBrunoBytes` (u64, <= 4 MiB)
- `maxLevelDbTotalBytes` (u64, <= 256 MiB)
- `maxRecords` (usize, <= 200,000)

## Security & Bounds

- Offline read-only parser (`network: false`); never modifies inputs or opens Martyrdom databases.
- Rejects symlinks for primary inputs and companions.
- Zeroizes extracted secrets in memory after serialization and never emits secret values into `dev.api_request` artifacts, error frames, or stderr.
- Bounded output (32 MiB), bounded Snappy decompression, bounded recursion depth, and responsive `cancel` handling.
