# Windows Credential Manager recovery

Opt-in offline recovery of classic Windows Credential Manager files and bounded
Windows Web Password Vault records. Credential files are selected below
`%APPDATA%\Microsoft\Credentials` or `%LOCALAPPDATA%\Microsoft\Credentials`;
Vault recovery is selected only from an exact `Microsoft\Vault\<GUID>\Policy.vpol`.
The worker authenticates exactly one same-principal DPAPI master-key companion
before emitting any restricted `os.account_credential`.

## Ephemeral configuration

At least one value is required and is accepted only in the start frame:

- `dpapiPassword` (maximum 1024 bytes, no NUL)
- `dpapiNtHashHex` (16 bytes)
- `dpapiPrekeyHex` (20 bytes)
- `dpapiSystemMachineKeyHex` (20 bytes)
- `dpapiSystemUserKeyHex` (20 bytes)

Values, derived prekeys, master keys and plaintexts are zeroized and never
included in errors, progress messages, provenance, or logs. The artifact marks
only `attributes.secret` in `secret_fields`; generic API reads therefore redact
it and explicit restricted reveal is required.

## Companion contract

The coordinator supplies `companions` and `metadata.companion_source_paths`.
The worker accepts one master-key file whose basename and embedded GUID equal
the DPAPI blob GUID. User credentials require a master key below the same
`Users/<name>/.../Microsoft/Protect/<SID>/` profile. System-profile credentials
require `S-1-5-18`.

For Vault input, every non-master-key companion must be a GUID-named `.vcrd`
record in the exact same user and Vault GUID directory as `Policy.vpol`. Only
the allowlisted Windows Web Password schema
`3CCD5499-87A8-4B10-A215-608888DD3B55` and its single encrypted attribute ID
`100` are decoded. The policy's authenticated key1 decrypts the record; unknown
schemas, duplicate web attributes, unrelated companions, cross-user records,
ambiguous master keys, symlinks, oversized files and malformed offsets fail
closed.

## Scope and exclusions

Supported: classic Credential Manager `CredentialFile` / `CREDENTIAL_BLOB`
records and Web Password `Policy.vpol` / `.vcrd` records using the shared
bounded, authenticated classic-DPAPI and Vault implementations.

Other Vault schemas and attributes, domain backup-key/RPC recovery, live LSASS
access, Windows Hello/NGC, Credential Guard, and online collection are excluded.
