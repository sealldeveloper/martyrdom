#!/usr/bin/env python3
"""Generate deterministic SYNTHETIC DPAPI masterkey/CLIXML pair for tests.

Requires pycryptodome; not Windows-generated, not a claim of Windows interop.
Matches the independently implemented DPAPI wire/HMAC formula in dpapi-core.
"""
from pathlib import Path
import hashlib
import hmac
import struct
import uuid
from Crypto.Cipher import AES

root = Path(__file__).parent
master = bytes(range(64))
prekey = bytes(range(20))
guid = uuid.UUID('5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6')
u32 = lambda n: struct.pack('<I', n)
u64 = lambda n: struct.pack('<Q', n)
mac = lambda key, msg: hmac.new(key, msg, hashlib.sha512).digest()

# Masterkey-file authentication uses HMAC(prekey, salt), then HMAC(result, key).
salt = bytes([0x31]) * 16
rounds = 32
output = bytearray()
for counter in range(1, 2):
    value = bytearray(mac(prekey, salt + struct.pack('>I', counter)))
    for _ in range(1, rounds):
        next_value = mac(prekey, value)
        value[:] = (a ^ b for a, b in zip(value, next_value))
    output.extend(value)
hmac_salt = bytes([0x32]) * 16
clear = hmac_salt + mac(mac(prekey, hmac_salt), master) + master
ciphertext = AES.new(output[:32], AES.MODE_CBC, bytes(output[32:48])).encrypt(clear)
subfield = u32(2) + salt + u32(rounds) + u32(0x800e) + u32(0x6610) + ciphertext
file = bytearray(128)
file[:4] = u32(2)
file[12:84] = str(guid).encode('utf-16le')
file[96:104] = u64(len(subfield))
(root / str(guid)).write_bytes(file + subfield)

# Classic DPAPI blob with an authenticated UTF-16LE password string.
provider = uuid.UUID('df9d8cd0-1501-11d1-8c7a-00c04fc297eb').bytes_le
blob_salt = bytes([0x45]) * 32
hmac_field = bytes([0x46]) * 32
key_hash = hashlib.sha1(master).digest()
session = mac(key_hash, blob_salt)
password = 'synthetic-password-123'.encode('utf-16le')
padding = 16 - len(password) % 16
blob_ciphertext = AES.new(session[:32], AES.MODE_CBC, bytes(16)).encrypt(password + bytes([padding]) * padding)
field = lambda data: u32(len(data)) + data
blob = (u32(1) + provider + u32(1) + guid.bytes_le + u32(0) + field(b'') +
        u32(0x6610) + u32(256) + field(blob_salt) + field(b'') +
        u32(0x800e) + u32(512) + field(hmac_field) + field(blob_ciphertext))
sign = mac(key_hash, hmac_field + blob[20:])
blob += field(sign)
xml = ('<?xml version="1.0" encoding="utf-8"?>\n'
       '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
       '<Obj RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCredential</T>'
       '<T>System.Object</T></TN><Props><S N="UserName">Alice</S>'
       f'<SS N="Password">{blob.hex()}</SS></Props></Obj></Objs>\n')
(root / 'authenticated-pscredential.clixml').write_text(xml, encoding='utf-8')
print('Generated synthetic DPAPI fixture; no real credentials.')
