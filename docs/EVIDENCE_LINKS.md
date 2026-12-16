# Browser downloads and cross-device correlation

**More > Browser downloads** reads `web.download` from the selected sources. It does not select by parser, profile, or browser name. New browser engines, forks and profiles do not need a desktop registration. A module that parses only cache, extensions or bookmarks cannot supply downloads on its own.

## Contract for browser module developers

Declare `web.download` in the manifest outputs and emit one such artifact per observed download. Use `attributes.url`, `target_path` (or `destination_uri` for file URIs), `url_chain` in redirect order, `state` or `status`, `interrupt_reason`, `received_bytes`, `total_bytes`, `current_path` and `end_time` when available. Include the source-specific raw state rather than assuming every browser uses the same numeric codes. Supply the actual parser ID, source association and original timestamp. No field is required to display a download beyond its artifact type. Do not synthesize download events from unrelated visits.

Run the relevant browser parser first. File path and Windows origin path matches are scoped to the same source. USN matches use filenames only. Matches do not establish file identity, that the download completed, or a causal relationship. Refresh after new analysis.

**More > Cross-device correlation** scans the entire case. It groups exact recorded 64-hex file digests and selected identifier candidates seen in at least two different sources. Email candidates span parsers; other identifier fields are parser-scoped. Short, missing and numeric-only JSON number identifiers are not compared. A backup and its original can be distinct sources for the same physical device.

Both views query up to 10,000 files and 10,000 records per queried artifact set, and display up to eight supporting references per key per source. Long values are previewed. Review original evidence by the source and record IDs before drawing conclusions.

## Related Windows file workers

Select Windows Phone Link and Windows Sticky Notes in custom analysis. They support selected readable SQLite schemas. Sticky Notes also reads legacy compound-file streams 0 and 3 as RTF or UTF-16LE, not a rendered document. Deleted markers and retained history rows are not recovery of overwritten data.

Run `python3 scripts/test_phone_notes.py` with the two debug binaries built. Run `cargo test --bin martyrdom-desktop evidence_links::` in apps/desktop. Set `MARTYRDOM_FIXTURE_LINKS=1` when running the `seed_native_web_tree` example against a new disposable workspace for synthetic download and digest records, including a previously unknown producer. This tests the indexed consumer rather than a real browser parser.
