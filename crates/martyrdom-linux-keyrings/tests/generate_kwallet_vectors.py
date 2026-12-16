#!/usr/bin/env python3
"""Generate deterministic classic KWallet fixtures using PyCryptodome.

This intentionally does not import Martyrdom code. The layout follows KDE's
QDataStream wallet writer and is suitable for cross-implementation vectors.
"""
from hashlib import md5, sha1
from pathlib import Path
from struct import pack
from Crypto.Cipher import Blowfish
from Crypto.Protocol.KDF import PBKDF2

PASSWORD = b"correct horse battery staple"
ROOT = Path(__file__).parent / "vectors"


def qstring(value: str) -> bytes:
    raw = value.encode("utf-16-be")
    return pack(">I", len(raw)) + raw


def qbytes(value: bytes) -> bytes:
    return pack(">I", len(value)) + value


def legacy_key(password: bytes) -> bytes:
    blocks = []
    chunks = [password[i:i+16] for i in range(0, min(len(password), 64), 16)] or [b""]
    for chunk in chunks:
        digest = sha1(chunk).digest()
        for _ in range(1, 2000):
            digest = sha1(digest).digest()
        blocks.append(digest)
    if len(blocks) == 1: return blocks[0]
    if len(blocks) == 2: return blocks[0] + blocks[1]
    if len(blocks) == 3: return blocks[0] + blocks[1] + blocks[2][:16]
    return b"".join(block[:14] for block in blocks[:4])


def wallet(path: Path, minor: int, hash_id: int, key: bytes, entries):
    folders = {}
    for folder, name, kind, value in entries:
        folders.setdefault(folder, []).append((name, kind, value))
    clear = b""
    index = pack(">I", len(folders))
    for folder, values in folders.items():
        clear += qstring(folder) + pack(">I", len(values))
        index += md5(folder.encode()).digest() + pack(">I", len(values))
        for name, kind, value in values:
            clear += qstring(name) + pack(">i", kind) + qbytes(value)
            index += md5(name.encode()).digest()
    total = 8 + 4 + len(clear) + 20
    padding = 8 - (total % 8)
    plaintext = bytes.fromhex("1021324354657687") + pack(">I", len(clear)) + clear
    plaintext += bytes(range(0x90, 0x90 + padding)) + sha1(clear).digest()
    encrypted = Blowfish.new(key, Blowfish.MODE_CBC, iv=b"\0" * 8).encrypt(plaintext)
    path.write_bytes(b"KWALLET\n\r\0\r\n" + bytes([0, minor, 3, hash_id]) + index + encrypted)


def main():
    ROOT.mkdir(exist_ok=True)
    entries = [
        ("Chrome Keys", "Chrome Safe Storage", 1, b"kwallet-chrome-safe-storage"),
        ("Slack Keys", "Slack Safe Storage", 1, b"kwallet-slack-safe-storage"),
        ("Unrelated", "not the requested key", 1, b"do-not-select"),
    ]
    wallet(ROOT / "kdewallet-legacy.kwl", 0, 0, legacy_key(PASSWORD), entries)
    salt = bytes(range(56))
    # PyCryptodome's independent PBKDF2 implementation expects its SHA module.
    from Crypto.Hash import SHA512
    modern_key = PBKDF2(PASSWORD, salt, dkLen=56, count=50000, hmac_hash_module=SHA512)
    wallet(ROOT / "kdewallet-modern.kwl", 1, 2, modern_key, entries)
    (ROOT / "kdewallet-modern.salt").write_bytes(salt)


if __name__ == "__main__": main()
