# Synthetic EFS known-answer fixture

Every file in this directory is deterministic, synthetic test material.

`private-key.pkcs8.pem` is a real, usable RSA private key generated solely for the public EFS known-answer test. It protects no personal, production, or externally issued identity. Treat it, the associated ciphertext, and all fixture secrets as permanently public and compromised; never reuse them outside these tests.
