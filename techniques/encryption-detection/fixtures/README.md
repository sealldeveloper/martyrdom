# Test fixtures

All fixtures are synthetic and contain no user data or credentials.

- `bitlocker-header.bin` — 512-byte volume prefix with the documented `-FVE-FS-` signature.
- `encrypted-entry.zip` — minimal ZIP local header with general-purpose encryption bit 0 set; it contains no member payload.
- `encrypted.pdf` — minimal PDF-shaped text containing an `/Encrypt` reference.
- `encrypted-ooxml.cfb` — synthetic CFB signature and the two UTF-16 encryption stream markers used by the bounded marker detector; it is not a valid Office document.
- `plain.txt` — low-entropy negative fixture.
- `uniform-high-entropy.bin` — deterministic uniform byte distribution (`00..ff` repeated), used to test entropy math without random or encrypted material.
