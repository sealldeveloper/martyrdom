# Desktop analysis tools

Open a case and select a file in Files or Explorer. Use **Metadata** for on-demand readers. These actions read the indexed file through the native coordinator; they are not automatic ingest modules. Results are local to the inspector, not added to the case-wide search index. Files must have a known, nonzero size no greater than 128 MiB. Individual decoders can impose lower limits.

## File tools

- **SQLite Explorer** shows up to 512 ordinary tables with schema excerpts. Browse 50 rows at a time. The filter searches the displayed page. Only a temporary copy of the main database is opened, read-only; sidecars and WAL transactions are not included. Values may be abbreviated.
- **Record analyzers** opens a chooser. Select the reader matching the file, not the source containing it. Raw timestamp units and timezone conventions vary by product. Schema matches indicate a candidate format, not verified provenance.

| Reader | Examples and limits |
|---|---|
| Calendar | UTF-8 iCalendar events, tasks, recurrence properties and alarms; rules are not expanded into occurrences. |
| Notes | Markdown properties, tasks and links; Sticky Notes text and selected Apple Notes titles/snippets in SQLite. |
| Print history | CUPS page logs, binary IPP job control attributes, selected PJL and PostScript metadata. IPP parsing stops before the document payload. No printing or document rendering. |
| Document history | Selected Office and OpenDocument XML properties, comments and tracked change elements retained in the file. |
| E-books | EPUB metadata, XML reading records, and matching Kobo SQLite library and bookmark tables with last-read dates, reading progress and annotations. |
| 3D | STL and OBJ geometry counts and bounds; 3MF part metadata and mesh counts. |
| Gaming | Steam text manifests, Epic JSON manifests and Minecraft JSON statistics. |
| Developer activity | Git reflog updates, editor workspace JSON and selected XML project attributes. |
| Virtualization | VirtualBox XML, VMware text settings, WSL settings and selected Hyper-V JSON fields from single records or arrays. Accepts UTF-8 and BOM-marked UTF-16 (little or big endian). |
| Cloud sync | Selected OneDrive, Dropbox, Google Drive and iCloud local SQLite tables. No network retrieval. |
| Backup catalogs | Apple mobile backup manifests, Duplicati fileset records and selected version tables. |
| Torrent | Bencoded file metadata and local resume counters, paths and timestamps. No tracker or peer contact. |
| Fitness & health | GPX, TCX and Apple Health XML; FIT record samples with timestamp, position and selected measurements. |

## Media

Install the optional tools on the desktop process's PATH. OCR requires `tesseract` with language data; QR and barcode reading requires `zbarimg`. These readers receive a normalized PNG. Explicit still-image analysis and the media gallery support PNG and JPEG files up to 16 MiB and 16 megapixels, with neither dimension above 8,192 pixels. Automatic preview retains its smaller limits. They do not open links in the decoded text. For a scanned PDF, install Poppler’s `pdftoppm`, select a page in Metadata, then choose **OCR page** or **Scan page for codes**. The selected page is rendered locally at up to 1,024 pixels on its longer edge.

Video requires `ffmpeg` and `ffprobe` with the `fd` protocol. Scene suggestions are based on sampled frame differences, not an exhaustive shot list. Audio requires FFmpeg and the OpenAI Whisper `whisper` executable. Choose a trusted local `.pt` model in the file picker when transcribing, or set `MARTYRDOM_WHISPER_MODEL` to its absolute path before launching to skip the picker. Do not use a model from evidence. The reader does not download models. Audio and video analysis cover up to the first five minutes. Verify machine output against the original.

Add images or videos from Metadata to **More → Advanced media gallery**. Choose **Add to gallery with OCR** to include recognized text. Search filenames, text, resolution, indexed camera models and coordinates. Camera and location depend on previously indexed picture artifacts. Enable **With GPS** and enter a latitude, longitude and radius in kilometres to narrow the results. A radius of zero includes all geotagged items. Collections are session-only, up to 128 entries. **Exact duplicates only** groups matching SHA-256 digests calculated from the original file bytes, even without prior hash ingest. Search by digest or prefix. **Similarity groups** also uses a visual difference hash and can include unrelated images; check the originals before drawing conclusions.

### Repeating the media checks

From `apps/desktop`, run `python3 scripts/test_analysis_media.py` with Pillow 10.1+, libqrencode, the media tools above, and FFplay installed. The script generates temporary image, barcode and PDF fixtures. It also runs the synthetic playback and conversion checks. For the speech fixture install `espeak-ng` and set `MARTYRDOM_WHISPER_MODEL` to the absolute path of a trusted `base.en.pt` checkpoint. Without that variable, the speech test is explicitly skipped. The script downloads nothing.

## Case Explorer categories

The native tree separates extracted records from findings, following the [Autopsy Tree Viewer](https://sleuthkit.org/autopsy/docs/user-docs/4.22.0/tree_viewer_page.html) distinction. **File Views** browses indexed files. **Data Artifacts** groups records such as web activity, email and documents. **Analysis Results** groups matches and detections, not every file examined. A recorded file hash, for example, is a data artifact; a hash set hit is an analysis result. **Reports** appears when indexed reports are available. **OS Accounts** and **Tags** provide separate views, not additional artifact totals.

Right-click an Artifacts column heading to show or hide fields, add metadata columns, or reset the layout. Drag a heading onto another heading to reorder the columns. Layouts are kept separately for each artifact type during the session.

Select a file and open **Preview** for expandable binary or XML property lists, `.DS_Store` entries, AppleDouble (`._`) metadata and SQLite databases. SQLite previews sample up to five rows per table from the main database only (up to 16 MiB, 16 tables and 16 columns). They omit blobs and filter sensitive field names. A missing row in this preview does not establish its absence from the database or its write-ahead log.

Expand a category to select an exact type. Hover a label to see its stored type ID. Counts use the current case or source, not just the visible page. **Artifact catalog** retains the combined list. In both **Add source** and **Run analysis**, explicit technique selection is grouped by category. Expand a group to select or clear its compatible techniques, then review individual choices before submitting.

## Browser secret decryption

In **Run analysis**, browser recovery is disabled by default. Selecting the Firefox technique exposes opt-in **Recover and persist Firefox saved-login values** and an optional Primary Password. The worker requires a matching same-profile `key4.db` or supported `key3.db`, prefers `key4.db`, and supports `logins.json`, schema-compatible `logins-backup.json`, and supported legacy `signons.sqlite` fields. Modern bounded NSS PBE/PBES2 handling includes the PBKDF2-HMAC-SHA256/AES-256-CBC form observed in Firefox 141 evidence; supported legacy SHA-1/3DES PBE, key3, 3DES login blobs, and AES login blobs remain available. The empty Primary Password is tried automatically. Username and password fields recover independently, and Firefox payment-card OSKeyStore values are not recovered.

Selecting Chromium exposes an offline decryption section with an explicit **Auto**, **Linux**, **macOS**, or **Windows** profile-platform choice. Auto detects only an unambiguous evidence platform and fails closed otherwise. Linux `v10` basic-store decryption needs no supplied secret. Linux `v11` requires the exact raw browser Secret Service/GNOME Keyring value; macOS requires the exact raw browser Keychain Safe Storage secret. Enter the secret itself, not base64 text, a derived key, or the user's login password. Windows `v10`/`v11` AES-GCM values require an already-unwrapped 32-byte profile key as 64 hexadecimal characters.

The shared Chromium decryptor covers supported values in `Cookies`, `Network Cookies`, `Extension Cookies`, `Safe Browsing Cookies`, `Login Data`, `Login Data For Account`, `Web Data`, and `Account Web Data`. This includes bounded UTF-8 cookie values, passwords, password notes, card numbers, IBANs, local/server CVCs, token-service tokens, and Autofill AI scalars. Generic serialized payment payloads are not interpreted or displayed; successful bounded decryption records only their byte length and SHA-256. Token-service binding keys remain inventory-only.

Examiner inputs are ephemeral, password-masked, removed from egui undo history, zeroized when the dialog closes or the selected platform makes them irrelevant, and never written to the analysis plan. A run using an examiner secret cannot be retried; start a new run and enter it again. The workers do not access a live OS account, keychain, credential manager, DPAPI service or network. Raw Windows DPAPI blobs and app-bound `v20` remain metadata-only.

Historical Linux/macOS CBC envelopes have no authentication tag, so decrypted artifacts identify `decryption_authenticated: false`; Windows GCM output is authenticated. Cookie databases at schema version 24 or later must also pass Chromium's encrypted `SHA256(host_key)` prefix before a value is exposed. Review `decryption_state`, method and warning fields rather than assuming every encrypted row was recoverable.

Recovered plaintext is persisted in sensitive case artifacts. Generic API responses, artifact tables, detail fields, raw records, and portable exports redact classified secret values. Each hidden field has its own eye control; revealing one exact field leaves sibling fields and the raw record masked, disables text selection for that value, and resets when its artifact or surrounding context changes. This protection is not encryption at rest or a substitute for workspace access control, and other forensic values can remain sensitive. Protect the workspace, backups, API access, and exports accordingly.

## Analysis coverage

**Current run** reports the selected plan only. Open **Details** for source coverage across plans, or use **Actions → Run analysis** on an indexed source. Coverage uses the latest attempt for each compatible technique at its installed version, including attempts outside the recent job list. A completed technique can have warnings or zero findings. Skips are counted separately, not as completed techniques.

**Missing techniques** selects failed, cancelled and never-run current versions. **All compatible techniques** also selects completed and skipped techniques. **All techniques** selects the entire installed catalog for review, including entries outside the current source kind. The dialog lists unavailable entries and their reasons; only runnable techniques are submitted. Each worker still requires matching inputs and any mandatory local settings. Review the selection before pressing **Run analysis**. These presets do not reimport the source. Unavailable views remain disabled; hover for the reason. Scroll the Results sidebar for all observed artifact types.

## Investigation workspaces

- Right-click a filename in Files → **View file history**. Switch between a timeline and an evidence graph. Select a link for supporting record identifiers. **Explore linked file** follows a file relationship and scans the new file’s immediate neighbors. **Back to previous file** retraces up to 32 steps. Each step keeps the graph/history view and inferred-link setting but resets the search and page. Name/size and path matches are inferred; they do not establish identity. The biography and gallery sort RFC 3339 timestamps by instant while displaying the original offsets. Unrecognized and missing times follow, without guessing a local timezone. The scan is bounded at 25,000 artifacts and 50,000 files, and can stop earlier at relationship limits.
- **More → Snapshot comparison** compares two indexed sources by exact path. Use equivalent source roots and wait for indexing to finish. The limit is 100,000 files per source. Missing paths do not prove deletion. Modified times with explicit RFC 3339 offsets are compared by instant, so an offset change alone does not count as a time change. Expand the path to see both original timestamps. Missing or unparseable timestamps are distinguished from confirmed time changes. Files without comparable digests may have undetected content changes.
- **Live results:** While a file technique runs, the Artifacts table and sidebar counts refresh about every two seconds. Workers can buffer output, so nothing appears until the first batch is committed. On a rerun, that batch temporarily replaces the previous results for the same source and technique. If the run fails or is cancelled, the last successful results return. Other techniques remain visible.
- **Current run** appears above the bottom status bar when the current case or selected source has jobs. The bar prioritizes running jobs, then queued jobs, and shows one job’s counts rather than summing unrelated work units. An active job without a known total shows a spinner instead of a percentage. Click the bar or **Details** to open the resizable pane. **Current** shows each technique’s status, progress, findings and warnings. Expand a row for diagnostics. **Show error** reveals the full job error; **Hide error** returns to the one-line summary. Use **Cancel** for an active analysis or **Retry** to rerun an eligible analysis without reimporting the source. **Previous attempts** shows older attempts and paged lists of technique runs and jobs. **Hide details** collapses the pane without stopping analysis.
- **More → Evidence coverage** summarizes loaded job history for listed sources, including retries. The case query returns at most 500 jobs, prioritizing parent jobs over child runs. The dashboard warns at this limit because module runs may be missing. Expand a job for version, parent ID, timing and error details when reported. Missing job records do not prove a parser skipped a particular file.
