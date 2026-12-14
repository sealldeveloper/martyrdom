# Memflow sampled file map

`org.martyrdom.memory-map` is a `martyrdom.plugin/v1` data-source worker. Build `martyrdom-memory-map` with `cargo build --release --locked -j2`. Run synthetic tests with `cargo test --release --locked -j2`.

Input is a nonempty regular flat `.raw`, `.mem` or `.bin` dump, opened read-only. The extension selects a file layout assumption, not a verified format. The worker uses memflow 0.2.4 `MemoryMap` to translate sampled spans into offsets on a read-only file handle. Only the `64_bit_mem` feature is enabled, without plugin discovery, live connectors or OS helpers. There is no extraction, network access or raw content output.

A successful input produces one private `memory.map` artifact:

- `backend`: `memflow`; `layout`: `flat-file`.
- `size_bytes`: file length. `page_size`: 4096. `total_pages`: file length divided by 4096 rounded up.
- `sampled_pages`: min(`total_pages`, 1024). `zero_pages` and `nonzero_pages` count sampled pages only.
- `sample_map`: one character per sample, `0` for all zero, `1` otherwise. For index `i` starting at zero the file page is `floor(i * (total_pages - 1) / max(1, sampled_pages - 1))`. Only existing bytes of a short final page are tested. The read budget is at most 4 MiB per input. Partial reads fail the input rather than reporting artificial zero pages.

This distribution does not identify physical addresses, missing pages, acquisition completeness or process ownership. Sparse holes and stored zeros may appear identical. Unsampled regions are unknown.
