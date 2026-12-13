# Dock configuration evidence

`os.dock_item` is an ordinary configuration record, not proof that an app is installed, executed, or used at a particular time. Only a source path ending in `/Library/Preferences/com.apple.dock.plist` is accepted (case-insensitive). Bare-root lookalikes are deliberately rejected, including otherwise structurally plausible plists.

The three exact arrays `persistent-apps`, `persistent-others`, and `recent-apps` produce one record per tile. Preserve collection/position, numeric GUID as a decimal string, tile type, recorded label, bundle identifier and the explicit `tile-data/file-data/_CFURLString` with its numeric string type. No path is inferred from a label. Unresolved/spacer tiles remain configuration records without fabricated targets. Every copied field has a plist-pointer provenance locator; all output is `private`.

Bookmark bytes, root analytics dates, `file-mod-date` and `parent-mod-date` are not decoded or emitted. There is no event timestamp. Credential-looking strings, URL userinfo, recognized token/auth/session/signature query forms and ambiguous encoded query strings are omitted with `redacted_fields=true`; warnings/errors do not echo values. Encoded ordinary path components remain intact.

Tree depth/node counts, input bytes, text bytes and artifact counts obey existing bounds; traversal checks cancellation and no arbitrary nested fields are copied.

## Original fixture validation

Metadata/structure was inspected from the existing CTF directory `26-icc/an-apple-adventure`, relative path `tmp/student/Library/Preferences/com.apple.dock.plist`. Its 14,632 bytes contain 17 persistent-app tiles, one persistent-other tile and zero recent-app tiles. The original was opened with Linux `O_RDONLY|O_NOFOLLOW|O_NOATIME`, regular-file checked and bounded to 1 MiB. Before/after access time was identical. No original labels/URLs were logged or copied into this package.

The opt-in integration test opens the original with those same flags, stages bytes into a private temporary file, parses the copy and prints only counts. Failure to use `O_NOATIME` is an error, not a fallback. This check expects the above specific corpus counts; no corpus data is bundled.

Parent acceptance (run from this package):

```sh
./release-validate.sh
POSTMORTEM_DOCK_CORPUS="$HOME/Documents/CTFs/26-icc/an-apple-adventure/tmp/student/Library/Preferences/com.apple.dock.plist" cargo test --test dock optional_original_corpus_preserves_atime_and_reports_counts_only -- --nocapture
```

The release script additionally validates three synthetic XML fixture protocol artifacts against the strict new schema. Rust tests cover binary plist input, all three collections, provenance/lossless GUIDs, bounds, path qualification, malformed structures, omitted sensitive strings and unresolved bookmark-only tiles.

## Accepted parent verification

Parent-owned acceptance task `be4099094` completed with exit 0: all 21 Rust tests passed (including five Dock tests), documentation and release build passed, manifest validation passed, and all three synthetic protocol artifacts passed the strict Dock schema. The explicit original-corpus test parsed 14,632 bytes into 17 persistent-app configuration tiles, one persistent-other tile and zero recent-app tiles, with original atime unchanged. These are configured Dock entries, not claims of application installation or execution.

No API/catalog ingestion, restarts, credential parsing, downloads, or wallpaper parsing are part of this change.
