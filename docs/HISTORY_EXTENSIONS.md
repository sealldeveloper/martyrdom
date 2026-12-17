# Repository, synchronization and document history

Select the first three under Recent Activity and Office AutoRecovery under File Analysis. All four are optional offline file workers with a 64 MiB per-file limit. Include the original containing directory in the source so path selectors can identify evidence.

1. Git History reads `.git/HEAD`, refs, packed refs, reflogs and zlib-compressed loose SHA-1 objects. Commit times are committer times. Stash references and historical branch tips can appear in reflogs. Object IDs are checked before reporting content. Packfiles, reachability classification and automatic editor-history joins are not supported. Loose objects are limited to 32 MiB decoded. Blob text previews stop at 32 KiB.
2. Dropbox Artifacts reads Dropbox `info.json`, cache paths, and selected SQLite schemas. Protected stores are not decrypted. A cache entry does not establish deletion or completed synchronization.
3. Torrent Artifacts accepts bencoded `.torrent`, `.fastresume`, `.resume` and `resume.dat` files. Hashes use the original encoded info dictionary. Transfer statistics and paths reflect recorded client state, not verified downloads. No external addresses are contacted.
4. Office AutoRecovery recognizes backup paths and extensions, extracts text from selected OOXML members and reports candidate UTF-16 strings from supported compound document streams. It does not rebuild damaged documents. File names are hints, not proof of an original path.

Build the debug binaries for `git-history`, `dropbox-artifacts`, `torrent-artifacts` and `office-autorecovery` under `techniques/`. Run `python3 scripts/test_history_extensions.py` from the repository root for synthetic protocol tests.
