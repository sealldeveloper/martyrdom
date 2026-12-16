# Synthetic fixtures

- `GPT.INI` contains a split machine/user version.
- `GptTmpl.inf` contains weak password and SMB-signing settings.
- `Groups.xml` contains a synthetic GPP `cpassword` decrypting to `Password123!`.
- `Scripts.ini` contains a local startup script and a remote logon script.
- `bootstrap.ps1` exercises script-file metadata hashing without executing content.

All identities and secrets in these fixtures are synthetic.
