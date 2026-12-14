# Fixtures

- `$IABC123.txt`: synthetic Windows version 2 `$I` metadata with a variable UTF-16LE path.
- `$ILEGACY.bin`: synthetic Windows version 1 fixed 544-byte record.
- `$RABC123.txt`: inert companion used to prove name/size correlation without payload parsing or recovery claims.

The CTF disk image is not copied into this package. `tests/live_corpus.rs` accesses it only when explicitly selected by environment variable.
