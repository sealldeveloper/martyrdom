# postmortem-tsk-worker

A standalone, versioned stdin/stdout source-worker boundary for Postmortem disk images and filesystems.

- Default build: metadata format probing plus a deterministic fixture backend.
- `native-tsk` feature: dynamically loads the ABI in `include/postmortem_tsk_bridge.h` from `POSTMORTEM_TSK_BRIDGE_PATH`.
- stdout is reserved for one JSON protocol frame per line; diagnostics use stderr.

See [`../../docs/TSK_WORKER.md`](../../docs/TSK_WORKER.md) for the protocol, native build contract, integration sequence, security rules, and current gaps.
