# Windows DPAPI master-key recovery

`org.martyrdom.windows.dpapi-masterkeys` is an opt-in, offline worker for bounded parsing and authenticated recovery of classic Windows DPAPI master-key files beneath `Microsoft/Protect/<SID>/`.

It supports the AES-256/SHA-512 and legacy 3DES/SHA-1 master-key forms implemented by `crates/martyrdom-windows-dpapi`. It verifies the embedded HMAC before reporting recovery. Raw master-key bytes and supplied credentials are never emitted.

Accepted per-run start fields are `dpapiPassword`, `dpapiNtHashHex`, `dpapiPrekeyHex`, `dpapiSystemMachineKeyHex`, and `dpapiSystemUserKeyHex`. They must be supplied through Martyrdom's ephemeral secret boundary, never persisted in a plan or passed in argv. The source path must establish an exact `Protect/<SID>/<GUID>` context, and the filename GUID must match the master-key header.

The initial worker emits `os.dpapi_masterkey` recovery metadata only. It does not yet register the recovered key for another worker, parse `Preferred` or `CREDHIST`, decrypt arbitrary DPAPI blobs, use domain backup keys, access live Windows services, or contact a network.

```bash
cargo test --all-targets
```
