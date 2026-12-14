# martyrdom-tsk-worker

A standalone, versioned stdin/stdout source-worker boundary for Martyrdom disk images and filesystems.

- Default build: metadata format probing plus a deterministic fixture backend.
- `native-tsk` feature: dynamically loads the ABI in `include/martyrdom_tsk_bridge.h` from `MARTYRDOM_TSK_BRIDGE_PATH`.
- Optional BitLocker recovery-password unlock uses an ephemeral stdin command, an exact `volume_object_id` returned by the open source handle, and a capability-gated secret ABI. The native bridge request JSON carries only `[REDACTED]`; the password is never placed in argv/environment, emitted in output frames, persisted, or used to materialize a plaintext image.
- The checked-in `native/tsk-bridge` advertises native capability only when built against its pinned private TSK/libbde prefix. Without that prefix it fails closed rather than faking unlock.
- stdout is reserved for one JSON protocol frame per line; diagnostics use stderr.

See [`../../docs/TSK_WORKER.md`](../../docs/TSK_WORKER.md) for the protocol, native build contract, integration sequence, security rules, and current gaps.
