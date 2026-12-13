# Desktop analysis verification

Use disposable inputs, not an investigator's case. Run from `apps/desktop`. The standard tests include native coordinator integration with temporary cases. The Linux GUI smoke test checks workspace visibility, case persistence and whether a native close request leaves an unsaved finding open. It requires Xvfb, xdotool, ImageMagick (`magick` and `import`), Tesseract and Python `python-xlib`. It does not test the accuracy of every reader.

Run the commands sequentially. The picker script launches the test executable directly after Cargo releases its build lock. Another build using the same target directory can replace that executable before the picker starts.

```sh
cargo test --locked --offline
cargo build --locked --offline
python3 scripts/test_analysis_media.py
bash scripts/test_model_picker_linux.sh
xvfb-run -a -s '-screen 0 1350x900x24' python3 scripts/gui_smoke_linux.py --analysis-windows --progress-dock
```

`--offline` expects a populated Cargo cache. See [analysis tools](ANALYSIS.md) for the external media utilities and trusted speech checkpoint. The media script skips speech unless `MARTYRDOM_WHISPER_MODEL` points to a local checkpoint. When configured, it copies the file into the temporary fixture directory and checks the copy against the official Whisper `base.en.pt` SHA-256 before starting Cargo. A mismatch stops the test. A passing run with speech skipped is not evidence of speech recognition. The separate Linux picker check runs the native Zenity fallback under Xvfb with a disposable home directory and no desktop session bus. It does not exercise the desktop portal. By default it cancels once and selects an empty `.pt` fixture with a space in its path, without loading it. To also transcribe synthetic speech through the selected path, run `bash scripts/test_model_picker_linux.sh --speech /path/to/base.en.pt`. This mode checks a temporary copy against the official Whisper base.en SHA-256 before selection. It requires `espeak-ng`, FFmpeg and Whisper; the script does not download the checkpoint.

## Native Firefox input recovery

From `apps/desktop`, build the standalone worker before running the opt-in coordinator tests. They use desktop discovery, not a forced debug binary: a worker beside the manifest takes precedence, followed by `target/release` and then `target/debug`. If a release worker is installed, rebuild it with `cargo build --release --offline --locked` in `techniques/browser-firefox` after changing worker code; the debug protocol test alone does not exercise that binary. The two tests use a disposable directory and an unmounted 32 MiB ext2 image, respectively. The image test needs `mkfs.ext2`, `tsk_loaddb` and `icat`. It removes the temporary source directory before ingestion so the reader must use the image. The first disk analysis uses a disposable copy of `/bin/false` in place of the worker to force a nonzero exit. An empty worker directory would not reliably force a failed parent job. The test then reopens the same native case with normal worker discovery and retries the persisted parent job, checking for distinct parent and child IDs without reimporting the source. Both successful analyses require 38 processed inputs, 36 findings and two warnings for malformed databases. No HTTP server is involved.

```sh
(cd ../../techniques/browser-firefox && cargo build --offline --locked && cargo test --offline --locked --test protocol malformed_databases_do_not_interrupt_later_inputs)
(cd ../api && cargo test --offline --locked --no-default-features --test native_firefox_recovery -- --ignored --nocapture)
```

## Unsupported disk recovery

With `tsk_loaddb` installed, run this from `apps/desktop`. A blank 4 KiB image must fail with a filesystem diagnostic and no findings. A directory must then import successfully in the same disposable case with only one ingest slot available. Neither import may leave an active job.

```sh
(cd ../api && cargo test --offline --locked --no-default-features --test native_disk_failure -- --ignored)
```

## Acceptance checks

| Feature | Fixture or check | What to inspect |
|---|---|---|
| OCR and QR/barcodes | `vision::tests::local_readers`, `scanned_pdf`, `full_hd_still_with_mime_checks` | Generated text and QR payload; PDF page 2, missing page, 1080p image and mismatched MIME. |
| SQLite Explorer | `lab::tests::native_file_reader_round_trip`, `quoted_table_pages` | Indexed copy, table names containing quotes, 51 rows across pages, stale response rejection, unchanged input. |
| Gallery camera and GPS | `gallery::tests::photo_metadata_is_scoped_and_deduplicated`, `gallery::tests::geographic_filter_handles_dateline_and_poles` | Reject unrelated case/source/file records and invalid latitude; merge repeated camera names and coordinates. Check radius across the dateline and near a pole. |
| Similarity and duplicates | `gallery::tests::identical_bytes_and_similar_rasters_are_distinct` | Copy and resize of one image with no indexed hash. Only the copy should match SHA-256. |
| Cross-source correlation | `biography::tests::cross_source_links_keep_evidence_and_inference_separate` | Two source directories with different content sharing a filename and size. The association must remain inferred. Render both views, follow a linked file across sources, reject a late response from the previous file, and navigate back. Remove the linked source and switch cases to check stale results are discarded. |
| Cloud storage and backup catalogs | `catalog::tests::cloud_profiles_and_backup_versions_are_separate` | Four schema profiles, mobile backup path, two backup versions, exclusion of unrelated columns. |
| Document history | `packages::tests::compressed_parts_are_attributed`, `comment_and_book_annotations_decode_text_without_external_references` | Deleted text, author, comment, escaped punctuation and part name. |
| File history and biography | `biography::tests::nested_recycle_metadata_and_unpaired_rename`, `orders_by_instant_without_guessing_a_zone` | Recycle path matching, unpaired rename roles, fractional times and timezone offsets. |
| Snapshot comparison | `snapshots::tests` | Compare indexed directories, ambiguous paths and unknown content. Check offset-equivalent instants, fractional differences, missing times and simultaneous allocation, size, digest and timestamp changes. |
| Audio transcription | `media::tests::offline_speech_fixture`, `stereo_to_whisper_audio`, `transcript_intervals` | Known speech, normalized WAV and timestamps. Accuracy check is phrase-specific, not a general accuracy benchmark. |
| Video | `media::tests::two_scenes` | FFmpeg-generated transition produces a scene suggestion and contact sheet. |
| Printer, calendar and notes | `records::tests` | Queue/job, PJL and PostScript; folded event, recurrence and alarm; Markdown and SQLite notes. |
| Torrent | `torrent::tests::metadata_resume_and_malformed` | Multi-file paths, resume fields and rejection of malformed lengths. |
| Gaming, virtualization and developer activity | `activity::tests` | Steam, Epic and Minecraft records; VM and WSL settings; reflog and editor workspace. |
| E-books | `packages::tests`, `catalog::tests::reading_history_and_bookmarks_require_distinctive_columns` | EPUB metadata, annotation text, Kobo progress and unrelated-schema rejection. |
| Fitness and health | `fitness::tests` | GPX, TCX, Apple Health XML and FIT with compressed time and CRC. |
| 3D models | `packages::tests::mesh_bounds_and_invalid_values`, `compressed_parts_are_attributed` | OBJ bounds, binary STL, invalid coordinates, 3MF counts. |
| Bottom progress bar | `progress_view::tests`, `gui_smoke_linux.py --progress-dock` (Pillow) | Open Details on a disposable failed job with ten ingestors and a multiline error. Check Current shows findings and Retry without triggering it. Show error should reveal the diagnostic lines; Hide error should restore the compact summary. At 1350 × 900, measure ten unclipped progress bars with left edges aligned within two pixels. Switch to Previous attempts to find the cancelled job, then collapse the drawer. Verify the rendered fill stays at 40% for 4 of 10 units in all five screenshots (collapsed, expanded, diagnostic, restored and closed). |
| Coverage | `coverage::tests` | Reported warnings and shortfalls, unknown totals, skipped and unsupported job states. Retries remain visible; removed sources and other cases are excluded. |

## Interactive checks beyond the automated suite

1. In a disposable case, index two directories with overlapping file names. From Files, right-click a name → **View file history**. Switch to **Evidence graph**, select a relationship, and confirm its source and record identifier. Choose **Explore linked file**, confirm the source and file ID changed, then **Back to previous file** and confirm the original IDs return. Toggle inferred links. Artifact links should expose the indexed record and indicate truncation when applicable.
2. Check the More menu, file and artifact inspectors, history and snapshot comparison for obsolete annotation actions. Confirm Reports is hidden when there are no indexed reports.
3. Add a photo, a copy and a resize to the gallery. Check similarity grouping, exact duplicates and OCR search. Use a previously parsed photo with known camera and GPS metadata for the camera and radius filters. A photo without indexed GPS should not appear with **With GPS** enabled.
4. Open **Evidence coverage** after ingest and expand job details. Compare the displayed totals and errors against their source job records, including any retries. No matching job is not a confirmed skip.
5. Exercise the model picker with a trusted local model in a fresh process without `MARTYRDOM_WHISPER_MODEL`. Cancel once, then select the model and verify a timestamped transcript. The media fixture exercises the configured-path route. The optional `--speech` picker check covers Zenity, not the desktop portal.

These checks cover selected format variants. No fixture-only result certifies every software version or every source format.
