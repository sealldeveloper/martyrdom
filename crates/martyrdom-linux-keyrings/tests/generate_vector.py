#!/usr/bin/env python3
"""Regenerate the independent GNOME Keyring v0 test vector.

This intentionally uses Python hashlib + cryptography, not the Rust crate under
test. It follows GNOME's docs/file-format.txt and gkm-secret-binary.c writer.
The generated evidence contains synthetic non-production secrets only.
"""
from pathlib import Path
import hashlib
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

be = lambda value: struct.pack(">I", value)
u64 = lambda value: struct.pack(">II", value >> 32, value & 0xFFFFFFFF)
def string(value):
    if value is None: return be(0xFFFFFFFF)
    encoded = value.encode()
    return be(len(encoded)) + encoded
def byte_array(value): return be(len(value)) + value
def attributes(values):
    output = be(len(values))
    for name, kind, value in values:
        output += string(name) + be(kind)
        output += string(value) if kind == 0 else be(value)
    return output
def hashed_attributes(values):
    output = be(len(values))
    for name, kind, value in values:
        output += string(name) + be(kind)
        if kind == 0:
            output += hashlib.md5(value.encode()).digest()
        else:
            swapped = ((value >> 16) | ((value & 0xFFFF) << 16)) & 0xFFFFFFFF
            output += be(0xDEADBEEF ^ value ^ swapped)
    return output

password = b"correct horse battery staple"
salt = bytes.fromhex("0102030405060708")
iterations = 2048
items = [
    (7, 0, "Chrome Safe Storage", b"raw-keyring-secret-12345",
     [("application", 0, "chrome"), ("service", 0, "Chrome Safe Storage")]),
    (9, 0, "Unrelated Secret", bytes([0, 255, 1, 2]), [("application", 0, "other")]),
]
public = b"GnomeKeyring\n\r\0\n" + bytes([0, 0, 0, 0]) + string("login")
public += u64(1_700_000_000) + u64(1_700_000_100) + be(3) + be(300)
public += be(iterations) + salt + be(0) * 4 + be(len(items))
for item_id, item_type, _, _, attrs in items:
    public += be(item_id) + be(item_type) + hashed_attributes(attrs)

plaintext = bytes(16)
for item_id, _, label, secret, attrs in items:
    plaintext += string(label) + byte_array(secret)
    plaintext += u64(1_700_000_200 + item_id) + u64(1_700_000_300 + item_id)
    plaintext += string(None) + be(0) * 4 + attributes(attrs) + be(0)
while len(plaintext) % 16:
    plaintext += bytes(1)
plaintext = hashlib.md5(plaintext[16:]).digest() + plaintext[16:]

derived = hashlib.sha256(password + salt).digest()
for _ in range(1, iterations):
    derived = hashlib.sha256(derived).digest()
encryptor = Cipher(algorithms.AES(derived[:16]), modes.CBC(derived[16:])).encryptor()
ciphertext = encryptor.update(plaintext) + encryptor.finalize()
Path(__file__).with_name("vectors").joinpath("login.keyring").write_bytes(
    public + be(len(ciphertext)) + ciphertext
)
