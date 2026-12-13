# postmortem-personas

Storage-neutral identity primitives for Postmortem's Autopsy-style Personas workspace.

The crate separates **candidate clustering** from confirmed people. `cluster_candidates` is deterministic and advisory: it emits candidate groups with evidence signals and existing-person references, but it never creates or merges a `Person`. Analyst `confirmed_different` constraints are checked before every union, including transitive unions.

`PersonaIndex` is a bounded reference implementation for:

- snapshot/watermark-bound cursor search;
- aliases, entity membership, sources, sensitivity, and status;
- explicit optimistic-concurrency checks;
- exact-partition person splits;
- explicit multi-person merges; and
- append-only before/after audit events; and
- newest-first, watermark-bound audit cursor pages.

It is not an authentication, authorization, or persistence layer. Production storage must apply case access controls and return only authorized display values. Merge and split calls require an expected watermark, actor identity, and bounded reason; a split must exactly and non-overlappingly partition every current member. Candidate output always has `requires_analyst_decision = true` and cannot mutate `PersonaIndex`.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo bench --bench candidate_clustering
```
