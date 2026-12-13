# postmortem-text-view

Bounded backend domain/service for the Indexed Text content viewer. It mirrors Autopsy's useful distinction between:

- **File text**: canonical text extracted/indexed from an associated file.
- **Result text**: text indexed specifically for an analysis result (for example, a keyword hit or derived artifact).

The crate is isolated: it does not modify or depend on `postmortem-search`, the API, or an authoritative evidence store.

## Guarantees

- Page sizes are capped at 256 KiB.
- Search is literal (not analyst-supplied regex), escaped before compilation, chunked, capped at 32 MiB per request, and cancellation-aware.
- Matches can span storage-read boundaries.
- Page, hit, snippet, revision, and generation offsets serialize as exact decimal strings.
- Offsets are bytes in canonical UTF-8 text and all returned ranges are UTF-8 boundaries.
- Search/index text is treated as a disposable projection. The service never mutates evidence.
- File and result locators are distinct keys and include a case ID, preventing accidental cross-case lookup in a correctly implemented store.
- Every response carries extractor/index/document provenance supplied by the projection store.

## API integration seam

Implement `IndexedTextStore` over the existing analytical/search projection:

```rust
impl IndexedTextStore for DuckDbOrSearchProjection {
    fn metadata(&self, locator: &TextLocator) -> Result<Option<TextMetadata>> { /* ... */ }
    fn read_window(&self, locator: &TextLocator, offset: u64, limit: usize)
        -> Result<Option<TextChunk>> { /* ... */ }
    fn highlights(&self, locator: &TextLocator, start: u64, end: u64)
        -> Result<Vec<TextHighlight>> { /* ... */ }
}
```

Then create one `TextViewService<YourStore>` and expose:

- file/result `GET .../indexed-text` -> `TextViewService::page`,
- file/result `POST .../indexed-text/search` -> `TextViewService::search`.

The route handler must construct `TextLocator` from authenticated path parameters, not trust client-supplied case/file/result IDs. Map `NotFound` to 404, `InvalidInput` to 400, `Cancelled` to the server's cancelled-request status, and `Store`/`Invariant` to 500 without leaking evidence text.

`MemoryIndexedTextStore` is only for tests, demos, and small embeddings. Production adapters should page from durable extracted-text storage and use the existing search index to accelerate large searches where possible, while preserving the same scan-bound and cancellation contract.

## Verification

```bash
cargo fmt --manifest-path crates/postmortem-text-view/Cargo.toml --check
cargo clippy --manifest-path crates/postmortem-text-view/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/postmortem-text-view/Cargo.toml
cargo doc --manifest-path crates/postmortem-text-view/Cargo.toml --no-deps
```
