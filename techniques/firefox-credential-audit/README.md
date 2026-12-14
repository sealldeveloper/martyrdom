# Firefox credential-store readiness audit

`org.martyrdom.firefox.credential-audit` inventories Firefox NSS/login-store
compatibility. It emits `analysis.firefox_credential_recovery`, **not saved
passwords**, and makes no network requests.

## Inputs and interpretation

- `key4.db`: checks required NSS tables, password-check wrapper compatibility,
  bounded KDF parameters, and the presence of an SDR private-key record. The
  empty-password marker assessment distinguishes an unset primary password from
  a protected or indeterminate store.
- `key3.db`: recognizes the legacy BSD DB header and inventories declared
  dimensions. Legacy password verification is not implemented.
- `logins.json`: counts entries and checks encrypted-field structure and
  supported cipher identifiers. Hostnames, usernames, encrypted field values,
  passwords, salts and private-key material are not emitted.

Inputs are assessed independently. A compatible `logins.json` does not prove
that a separately selected key database belongs to it. Companions are not joined
by this module. Readiness is not proof that login decryption will succeed.

The existing optional `candidatePrimaryPasswords` protocol configuration checks
only the NSS password-check marker; it never decrypts SDR keys or saved logins.
The normal coordinator does not supply such a candidate list to this module.
There are no ambient wordlists, dictionary paths or automatic password searches.
Do not store candidate secrets in case metadata, command lines or reports.

## Bounds and safety

The parser rejects non-regular inputs and final-component symlinks, opens SQLite
read-only/query-only, and limits input/JSON bytes, login entries, encrypted field
size, NSS rows, KDF iterations/work and output. Cancellation is checked between
records and candidates, not inside an individual KDF operation. Protocol timeout
and memory ceilings remain important for hostile evidence. Use coordinator-staged
immutable inputs; pathname checks alone do not eliminate mutable-tree races.

Default limits and hard ceilings are defined in `src/model.rs`; accepted
configuration is described by `schemas/config.v1.json`. Output sensitivity is
`private`. JSONL warnings must not contain candidate or credential values.

## Verification

```bash
cargo test --locked --all-targets
python3 ../../scripts/techniques.py validate firefox-credential-audit
```

The corpus test returns without running when its environment variable is unset.
For explicit read-only validation of the local protected profile:

```bash
MARTYRDOM_FIREFOX_CREDENTIAL_PROFILE=/path/to/original/profile \
  cargo test --locked --test live_corpus -- --nocapture
```

That fixture-specific test expects a protected `key4.db` and one structurally
compatible saved-login entry. It does not assert or disclose any password.
