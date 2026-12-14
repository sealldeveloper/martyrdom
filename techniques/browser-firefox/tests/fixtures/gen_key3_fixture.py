#!/usr/bin/env python3
"""Generate a wholly synthetic BSD DB 1.85 Firefox key3 fixture.

Known credentials: alice@example.com / S3cr3t-Passw0rd!, empty Primary Password.
The file layout is the minimal hash-page form consumed by Firefox-era NSS and
firepwd's independent readBsddb algorithm. Requires PyCryptodome.
"""
from base64 import b64encode
from hashlib import sha1
from pathlib import Path
import hmac, json, os, struct
from Crypto.Cipher import DES3

OUT = Path(__file__).parent / "nss-key3"
CKA = bytes.fromhex("f8000000000000000000000000000001")
OID_PBE = bytes.fromhex("2a864886f70d010c050103")
OID_DES3 = bytes.fromhex("2a864886f70d0307")
OID_RSA = bytes.fromhex("2a864886f70d010101")
CHECK = b"password-check\x02\x02"
MASTER = bytes.fromhex("102132435465768798a9bacbdcedfe0f1122334455667788")


def tlv(tag, body):
    length = len(body)
    encoded = bytes([length]) if length < 128 else bytes([0x81, length])
    return bytes([tag]) + encoded + body

def seq(*values): return tlv(0x30, b"".join(values))
def octets(value): return tlv(0x04, value)
def oid(value): return tlv(0x06, value)
def integer(value):
    value = value.lstrip(b"\0") or b"\0"
    if value[0] & 0x80: value = b"\0" + value
    return tlv(0x02, value)
def null(): return b"\x05\x00"

def key_iv(global_salt, entry_salt, password=b""):
    hp = sha1(global_salt + password).digest()
    padded = entry_salt + b"\0" * (20 - len(entry_salt))
    chp = sha1(hp + entry_salt).digest()
    k1 = hmac.new(chp, padded + entry_salt, sha1).digest()
    temporary = hmac.new(chp, padded, sha1).digest()
    k2 = hmac.new(chp, temporary + entry_salt, sha1).digest()
    combined = k1 + k2
    return combined[:24], combined[-8:]

def pbe(global_salt, entry_salt, plaintext, password=b""):
    key, iv = key_iv(global_salt, entry_salt, password)
    encrypted = DES3.new(key, DES3.MODE_CBC, iv).encrypt(plaintext)
    return seq(seq(oid(OID_PBE), seq(octets(entry_salt), integer(b"\1"))), octets(encrypted))

def pad(value, block=8):
    amount = block - len(value) % block
    return value + bytes([amount]) * amount

def login_field(value):
    iv = os.urandom(8)
    encrypted = DES3.new(MASTER, DES3.MODE_CBC, iv).encrypt(pad(value.encode()))
    return b64encode(seq(octets(CKA), seq(oid(OID_DES3), octets(iv)), octets(encrypted))).decode()

def write_bsd_db(path, records):
    page_size = 4096
    header = bytearray(page_size)
    struct.pack_into(">I", header, 0, 0x61561)
    struct.pack_into(">I", header, 4, 2)
    struct.pack_into(">I", header, 12, page_size)
    struct.pack_into(">I", header, 0x38, len(records))
    page = bytearray(page_size)
    cursor = 128
    starts = []
    for key, value in records:
        value_start = cursor; page[cursor:cursor+len(value)] = value; cursor += len(value)
        key_start = cursor; page[cursor:cursor+len(key)] = key; cursor += len(key)
        starts.append((key_start, value_start))
    for index, (key_start, value_start) in enumerate(starts):
        struct.pack_into("<H", page, 2 + index * 4, key_start)
        struct.pack_into("<H", page, 4 + index * 4, value_start)
    struct.pack_into("<H", page, 4 + len(starts) * 4, starts[-1][1])
    path.write_bytes(header + page)


def generate(out, password):
    out.mkdir(exist_ok=True)
    global_salt = bytes.fromhex("00112233445566778899aabbccddeeff00112233")
    check_salt = bytes.fromhex("102030405060708090a0b0c0d0e0f00102030405")
    key_salt = bytes.fromhex("99887766554433221100ffeeddccbbaa99887766")
    check_key, check_iv = key_iv(global_salt, check_salt, password)
    encrypted_check = DES3.new(check_key, DES3.MODE_CBC, check_iv).encrypt(CHECK)
    password_record = b"\0" + bytes([len(check_salt), 0]) + check_salt + encrypted_check
    private_inner = seq(
        integer(b"\0"), integer(CKA), integer(b"\0"), integer(MASTER),
        integer(b"\0"), integer(b"\0"), integer(b"\0"), integer(b"\0"), integer(b"\x15")
    )
    private_outer = seq(integer(b"\0"), seq(oid(OID_RSA), null()), octets(private_inner))
    wrapped = pbe(global_salt, key_salt, pad(private_outer), password)
    private_record = b"\0" + bytes([len(key_salt), 0]) + key_salt + wrapped
    write_bsd_db(out / "key3.db", [
        (b"global-salt", global_salt),
        (b"password-check", password_record),
        (CKA, private_record),
        (b"Version", b"\x03"),
    ])
    (out / "logins.json").write_text(json.dumps({"version": 3, "logins": [{
        "id": 1, "hostname": "https://legacy-accounts.example.com",
        "formSubmitURL": "https://legacy-accounts.example.com",
        "usernameField": "email", "passwordField": "password",
        "encryptedUsername": login_field("alice@example.com"),
        "encryptedPassword": login_field("S3cr3t-Passw0rd!"),
        "timeCreated": 1500000000000
    }]}))


def main():
    generate(OUT, b"")
    generate(Path(__file__).parent / "nss-key3-primary", b"examiner-secret")

if __name__ == "__main__": main()
