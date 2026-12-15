# Syncthing config.xml folder declarations (offline, opt-in)

`org.martyrdom.cloud.syncthing-config` reads **only** `config.xml` at the exact
Windows original-evidence path `C:/Users/<profile>/AppData/Local/Syncthing/config.xml`
(or normalized image-root/relative equivalent), using coordinator-supplied
`metadata.source_path` as provenance. A source path does not authenticate a
file's author. The staged path must be a complete regular file; `metadata.size`,
when supplied, must equal its actual length. Companions and partial
materializations are rejected **before any file read**. `cert.pem`, `key.pem`,
`https-cert.pem`, `https-key.pem`, databases, logs and SyncTrazor directories
are never selected, read or interpreted. No file-content inspection of the
configured folder, key retrieval, network access or external KAPE execution.

The pinned KapeFiles revision
[`454c95aa23cff83f8a568589a6207b53e3b55f8b`](https://github.com/EricZimmerman/KapeFiles/blob/454c95aa23cff83f8a568589a6207b53e3b55f8b/Targets/Apps/Syncthing.tkape)
contains `Targets/Apps/Syncthing.tkape`, SHA-256
`29de87d593b97305ee6113aa389913c38ebb80f044c8cec17553f5b4ed2e8379`.
That **acquisition recipe** collects the whole Local/Syncthing directory,
plus SyncTrazor cache and logs. This worker implements only its narrow
`config.xml` subset, **not** full target coverage.
Syncthing's [first-party config documentation](https://docs.syncthing.net/users/config.html)
describes the Windows directory, private `key.pem` and configuration folder
attributes `id`, `label`, `path`, `type`. Its folder `<device>` declarations
can include the **local** device, so this worker does **not** emit a peer count:
counting them would falsely label a local device as a remote peer. Peer IDs,
addresses, usernames, passwords, API keys, encryption passwords, certificates,
private key bytes and arbitrary XML subtrees are never output.

For each **top-level** `<configuration><folder>` only, one private/sensitive
`cloud.syncthing_configured_folder` artifact contains the folder ID, optional
label, configured local path, optional documented mode (`sendreceive`,
`sendonly`, `receiveonly`, `receiveencrypted`) and provenance original source
path + 1-based record index. `<defaults><folder>` is a template, not an
observed configured folder. An absent mode is omitted rather than inferred.
Legacy `ro` and `readwrite`/`readonly` mode forms yield a fixed warning and
no mode, without suppressing other supported fields. This is **configuration
on disk, not proof** of running Syncthing, an existing folder, successful
transfer, active peer connection, or sync/exfiltration. No timestamps or
file changes are inferred.

The parser admits UTF-8 XML with configuration version 10–37 only. Future
versions, additional mode names, schema changes (including version 2.1's
`group` and `blockIndexing`) and non-Windows config locations are **not**
interpreted; unsupported versions fail closed. It rejects DTDs, processing
instructions, general references (including external entities), malformed
structures, duplicate attributes, invalid folder declarations and excessive
nesting. Complete input is at most **1 MiB**, 50,000 XML events, 32 levels,
128 folders, 64 attributes per element, 1,024 bytes per selected attribute
and 256 bytes per emitted ID/label. Parsed observations are buffered until
**all** XML has been checked, so trailing malformed content cannot leak a
partial artifact. JSONL frames (64 KiB each), input count and output total
(1 MiB) are capped; errors and warnings contain only static messages.

On Unix, the staged final component is opened with `O_NOFOLLOW | O_NONBLOCK`
and verified using device/inode/size/timestamps before and after reading.
On Windows, a local drive-rooted staged path is required; the adapter uses
`FILE_FLAG_OPEN_REPARSE_POINT`, rejects reparse attributes and checks the
volume/file index, size and write time against a reopened handle. It trusts
the coordinator to secure staging **ancestors**, which neither platform
verifies with an `openat2`-style walk. Windows native **build and runtime**
validation has not been done here; do not claim Windows production readiness
from Linux-only test results. No real acquired user configuration corpus has
been checked; synthetic tests are not production compatibility evidence.

Run `cargo test --offline --locked` from this directory. An optional
first-party **historical v10** XML fixture is available at
[`syncthing/syncthing` example.xml](https://raw.githubusercontent.com/syncthing/syncthing/main/lib/config/testdata/example.xml),
length 2523, SHA-256
`5a32362feec2af10428b87ab0309810e2b49dff2e0547f44dd701d48e793b05d`.
Download it outside this repo, then set `MARTYRDOM_SYNCTHING_XML_FIXTURE`
to the file path before running tests. The fixture is **not vendored** and
contains a sample API key-like value; never display, log or attach its raw
content. Its hash-gated test checks that value never appears in JSONL output.
