# Windows Group Policy

`org.martyrdom.windows.group-policy` is a bounded, cancellable, file-mode parser for Windows Group Policy files recovered from SYSVOL or a logical collection.

## Supported inputs and outputs

| Input | Output |
|---|---|
| `GPT.INI` | `os.group_policy_policy` with the canonical policy GUID from the evidence path and split machine/user version counters |
| `Registry.pol` | `os.group_policy_registry_setting` for version-1 records, including registry type, decoded bounded value or binary digest, operation directives, exact record offsets, and cautious security findings |
| `GptTmpl.inf` | `os.group_policy_security_setting` for security-template sections, raw values, typed numeric/list/registry interpretations, and cautious findings |
| `Groups.xml` | `os.group_policy_preference_account` for Group Policy Preferences users/groups, membership metadata, and `cpassword` recovery state |
| `Scripts.ini` / `psscripts.ini` | `os.group_policy_script` command metadata by phase and order |
| policy `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js` files | `os.group_policy_script` size, SHA-256, line count, and signature-block presence; scripts are never executed |

The parser extracts a policy GUID only from an exact braced GUID path component. Machine/user scope is derived only from exact path components. Every protocol input is processed independently: it does not join records across policies, infer a domain link, or claim that an exported SYSVOL policy was applied to a host or identity.

## GPP `cpassword` handling

Microsoft published the static AES-256 key used by legacy Group Policy Preferences `cpassword` fields. When a field is valid base64, block-aligned AES-CBC ciphertext, valid PKCS#7, and valid bounded UTF-16LE, this technique decrypts it and emits the exact value only in the `secret`-sensitive `os.group_policy_preference_account` artifact. The separate `security.finding` never contains the recovered password. Invalid values produce only length/SHA-256 metadata and a generic warning; ciphertext or candidate plaintext is never logged.

This behavior is forensic recovery, not password guessing: no network, dictionary, brute force, credential validation, or account authentication occurs. Recovered passwords remain highly sensitive and should be handled under the case's evidence policy.

## Cautious findings

Rules are exact-value checks, not behavioral conclusions. Current checks include:

- recoverable GPP `cpassword`;
- Defender antispyware, real-time monitoring, or remediation disabled;
- PowerShell `Unrestricted`/`Bypass` execution policy;
- reversible password storage;
- minimum password length below a conservative 12-character baseline;
- account lockout disabled;
- SMB or LDAP signing explicitly not required;
- Run/RunOnce registry values;
- remote policy scripts and encoded PowerShell command syntax.

A finding means the exported policy contains the stated setting. It does not prove the GPO was linked, in scope, successfully processed, or effective on an endpoint.

## Safety and limits

- Input must be a regular, non-symlink file and remain the same size across validation/read.
- Default input ceiling: 8 MiB; hard ceiling and manifest selector: 16 MiB.
- Default 10,000-record limit; hard 50,000-record limit.
- Text, per-string, XML node/depth, output, and cancellation limits are enforced.
- XML parsing does not fetch external resources. Script content is hashed and counted but never evaluated.
- `Registry.pol` validates `PReg` version 1, UTF-16 delimiters, checked lengths, and type-specific sizes.
- Binary registry values are represented by bounded prefix, size, and SHA-256 rather than full payload.
- Raw local-looking `changed` times from Preferences remain raw; the parser does not invent a timezone.
- Artifact provenance records the exact source byte span for each INI line, Registry.pol record, XML item, or complete script file.
- Companions are ignored; there is no unsafe cross-input correlation.

Out of scope: AD link/order/inheritance resolution, LDAP/SYSVOL acquisition, ADMX display-name resolution, WMI filters, Group Policy history databases, policy-result simulation, script execution, and generic XML/INF parsing outside the declared Group Policy names and paths.

## CTF-derived validation

Live read-only validation targets:

```text
/home/n/Documents/CTFs/24-DownUnderCTF/bad-policies/badpolicies
```

The corpus contains five policies and exercises GPT versions, machine registry settings, security templates, Defender and PowerShell weakening, EFS binary policy values, privilege rights, and a valid recoverable GPP user `cpassword`. Tests assert only types/counts and recovery validity; the recovered live secret is never printed.

Override the corpus path with `MARTYRDOM_GROUP_POLICY_CORPUS`.

## Validation

```bash
./scripts/validate.sh
```
