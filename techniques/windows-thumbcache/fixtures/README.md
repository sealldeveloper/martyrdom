# Synthetic thumbnail-cache fixtures

Run `python3 generate_fixtures.py` to reproduce every committed `.db` file.
The generator uses only the Python standard library.

- `synthetic-v20.db`, `synthetic-v26.db`, `synthetic-v28.db`,
  `synthetic-v30.db`, and `synthetic-v31.db` each contain one deterministic PNG
  entry and exercise their distinct database/entry layouts.
- `synthetic-v21.db` contains valid BMP and PNG payloads plus an empty entry.
- `synthetic-v32.db` contains a structurally valid JPEG and an opaque payload
  which must not be promoted as a raster.

The fixtures contain no real user data. Tests also generate malformed,
truncated, oversized-validation, and index-database cases at runtime.
