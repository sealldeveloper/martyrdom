# Microsoft OneNote revision store parser

`org.martyrdom.office.onenote` is an opt-in, standalone, pure-Rust forensic technique for offline parsing of Microsoft OneNote binary revision store files (`.one`, `.onebin`) and `OneNoteOfflineCache_Files` cache blobs (KAPE `Targets/Apps/OneNote.tkape`), implementing the `[MS-ONESTORE]` and `[MS-ONE]` binary specifications.

## Capabilities

- **MS-ONESTORE header validation**:
  - Validates the 1024-byte revision store header, exact `guidFileType` (`.one` section `{7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}` and `.onetoc2` table of contents `{43FF2FA1-EFD9-4C76-9EE2-10EA5722765F}`), and `guidFileFormat` (`{109ADD3F-911B-49F5-A5D0-1791EDC8AED8}`).
  - Extracts `guidFile`, `guidLegacyFileVersion`, `guidAncestor`, `ffvLastCodeThatWroteToThisFile`, `fcrHashedChunkList`, `fcrTransactionLog`, `fcrFileNodeListRoot`, `cbExpectedFileLength`, and `cbFreeSpaceInFreeChunkList`.
- **Revision store & FileNodeList traversal**:
  - Follows `FileNodeListFragment` chains from `fcrFileNodeListRoot` with cycle detection, recursion depth limits, and fragment/node count caps, strictly verifying fragment header magic (`0xA4567AB1F5F7F4C4`) and footer magic (`0x8BC215C38233BA4B`).
  - Parses `FileNode` records (`ObjectSpaceManifestListReference`, `RevisionManifestListReference`, `RevisionManifestStart4/6/7`, `ObjectGroupListReference`, `ObjectDeclaration2RefCountFND`, `ObjectDeclarationFileData3RefCountFND`, `FileDataStoreListReferenceFND`, `FileDataStoreObjectReferenceFND`, and `GlobalIdTable` mappings).
  - Decodes `ObjectSpaceObjectPropSet` and `PropertySet` structures across `JCID` object types (`jcidPageManifestNode`, `jcidPageNode`, `jcidPageMetaData`, `jcidOutlineElementNode`, `jcidRichTextOENode`, `jcidTitleNode`, `jcidEmbeddedFileNode`, `jcidImageNode`, `jcidRevisionMetaData`, and author containers).
  - Extracts `RichEditTextUnicode` (`0x1C001C22`) UTF-16LE and `RichEditTextAscii` (`0x1C003498`) ASCII text runs, page titles, authors, `Time32` / `FILETIME` timestamps normalized to RFC 3339 UTC, and `is_historical_revision` / `revision_index` distinguishing active revisions from older or deleted revisions.
- **Embedded `FileDataStoreObject` and offline cache extraction**:
  - Parses `FileDataStoreObject` containers (`{BDC15E72-A1FA-424C-8C35-380923484863}` header through `{71FBA722-0F79-4A0B-BB13-899256426B24}` footer), correlating filenames and extensions from property nodes and `ObjectDeclarationFileData3` records.
  - Performs magic-byte sniffing (PDF, PNG, JPEG, GIF, BMP, WEBP, ZIP/OOXML, PE/MZ, ELF, Windows LNK, OLE, CHM, scripts) and extension analysis to flag `is_executable_or_script` for malware and phishing triage, along with payload SHA-256, size, and byte offset.
  - Handles standalone `FileDataStoreObject` blobs and `FileNodeListFragment` cache blobs stored under `OneNoteOfflineCache_Files` and `.onebin`.

## Outputs

- `office.onenote_note` (`category: "documents"`, `sensitivity: "private"`)
- `office.onenote_embedded` (`category: "documents"`, `sensitivity: "private"`)

## Configuration

Accepted optional `start.config` fields (unknown fields are rejected):

- `maxInputBytes`: integer in `1..=134217728` (default `134217728`)
- `maxArtifacts`: integer in `1..=100000` (default `50000`)

## Security boundaries

- Fully offline (`network: false`), read-only, pure Rust.
- Rejects symlinks, non-regular files, oversized inputs, path traversal in `source_path`, cyclic or truncated fragment chains, and corrupt magic values.
- Supports cooperative cancellation via the `cancel` protocol command and enforces the 32 MiB output limit.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/onenote-artifacts/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/onenote-artifacts/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate onenote-artifacts
```
