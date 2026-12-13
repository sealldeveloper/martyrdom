# Synthetic DJI fixtures

These tiny redistributable fixtures were generated for this technique and contain no third-party or real-world evidence:

- `synthetic_dji_v3.dat` has a DJI DAT V3 marker and two CRC-valid, XOR-obfuscated `0x0830` GPS records.
- `synthetic_dji_xmp.jpg` is a minimal JPEG-shaped container with a bounded synthetic `XMP-drone-dji` packet.

They are deliberately not valid flight/camera evidence and must not be used to validate an independent forensic tool.
