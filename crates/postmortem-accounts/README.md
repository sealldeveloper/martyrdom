# postmortem-accounts

Storage-neutral domain contracts for Postmortem's operating-system account viewer.

The crate models accounts, SIDs/UIDs and other identifiers, realms, hosts, data-source instances, typed extended attributes, associated files/artifacts, and exact source provenance. `AccountStore` is a synchronous read boundary that can be implemented by a coordinator-owned database adapter; it does not expose evidence paths for direct access and does not depend on a web framework.

See [`../../docs/viewers/os-accounts.md`](../../docs/viewers/os-accounts.md) for the UI and API integration contract.

```bash
cargo fmt --check
cargo test --all-targets
cargo check --all-targets
```
