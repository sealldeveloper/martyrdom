# postmortem-evidence

Prototype read-only evidence boundary for Martyrdom.

The crate turns an approved directory into an OS capability and resolves every
untrusted child path with handle-relative, no-follow opens. It also provides
bounded positioned reads, handle-derived identity/geometry, Linux `O_NOATIME`
policy, and root-path substitution detection.

```rust
use postmortem_evidence::{EvidenceRoot, NoAtimePolicy, RootOptions};

let root = EvidenceRoot::open(
    "/evidence/case-1",
    RootOptions::default()
        .with_max_read_len(64 * 1024)
        .with_no_atime(NoAtimePolicy::BestEffort),
)?;
let users = root.open_dir("Users/Alice")?;
for entry in users.entries(Default::default())? {
    // Names and type hints are untrusted until opened through the capability.
    if entry.name() == "History" {
        let file = users.open_file(entry.name())?;
        file.verify_geometry()?;
        let header = file.read_at(0, 16)?;
        file.verify_geometry()?;
        assert_eq!(header.len(), 16);
    }
}
# Ok::<(), postmortem_evidence::EvidenceError>(())
```

On Unix, each pathname component is opened with `openat(2)`, `O_NOFOLLOW`, and
read-only flags. Intermediate directories are pinned as handles. Immediate
children can be enumerated through an independent `fdopendir` stream opened
relative to the pinned handle; `.`/`..`, entry count, per-name bytes, and
aggregate name bytes are bounded. Returned names and type hints remain
untrusted and must be opened through the capability. The final file is opened
nonblocking and accepted only when handle metadata says it is a regular file.

`EvidenceFile::len()` retains the open-time logical length. Call
`verify_geometry()` before and after a bounded read to recheck regular-file
identity and current logical length using the same handle, never a pathname
reopen. This detects observed growth/shrinkage, not content immutability:
same-size writes and resize-then-restore mutations between checks remain
undetected. Allocation-only changes are not treated as logical-size changes.

On Windows, the backend opens only the drive root by pathname, then uses native
`NtCreateFile` opens relative to pinned directory handles, rejects reparse points
and special devices by handle metadata, and enumerates the pinned directory
handle. UNC, device, and verbatim root paths are refused; `NoAtimePolicy::Required`
is unavailable and fails closed, while `BestEffort` reports `FellBack`. There is
no joined-path fallback. This implementation has not yet been compiled or run
on a Windows host; its Windows API and filesystem behavior requires runtime
verification before claiming Windows GUI parity.
