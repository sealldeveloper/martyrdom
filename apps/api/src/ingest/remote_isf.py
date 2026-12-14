"""Host-only ISF provisioning. Invoked with python3 -I -c SOURCE DUMP ROOT OS.

The parent supplies a verified file and a trusted per-user cache root, and
kills the helper on cancellation or timeout. Nothing is printed. Requests
contain no evidence bytes, but the selected public asset can identify a build.
"""
import base64
import hashlib
import http.client
import json
import lzma
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from urllib.parse import urlsplit

INDEX = 'https://raw.githubusercontent.com/Abyss-W4tcher/volatility3-symbols/master/banners/banners.json'
RELEASE = 'https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/'
ASSET = re.compile(re.escape(RELEASE) + r'isf-[A-Za-z0-9_.-]+/(?:[A-Za-z0-9_.-]|%2B)+\.json\.xz')
CDNS = {'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}
BANNERS = {'linux': (b'Linux version ', 'linux_banner'), 'mac': (b'Darwin Kernel Version ', 'version')}
MIB = 1 << 20
SCAN_LIMIT = 1024 * MIB
ISF_LIMIT = 128 * MIB
BANNER_LIMIT = 2048


def require(condition):
    if not condition:
        raise ValueError('invalid ISF input')


def check_time(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError


def fetch(url, limit, deadline):
    # Direct TLS only. Never follow redirects from the index, or allow a
    # release redirect to change the scheme, use credentials or select a port.
    require(url == INDEX or (len(url) <= 1024 and ASSET.fullmatch(url)))
    for hop in range(3):
        check_time(deadline)
        require(len(url) <= 8192 and re.fullmatch(r'[!-~]+', url))
        target = urlsplit(url)
        if hop:
            require(target.scheme == 'https' and target.netloc in CDNS
                    and target.path.startswith('/') and not target.fragment)
        conn = http.client.HTTPSConnection(target.netloc, timeout=8)
        try:
            path = target.path + ('?' + target.query if target.query else '')
            conn.request('GET', path, headers={'User-Agent': 'Martyrdom-ISF/1'})
            with conn.getresponse() as response:
                if response.status in (301, 302, 303, 307, 308) and url != INDEX:
                    url = response.getheader('Location', '')
                    continue
                require(response.status == 200)
                size = response.length
                require(size is None or size <= limit)
                data = bytearray()
                while True:
                    check_time(deadline)
                    chunk = response.read1(min(65536, limit + 1 - len(data)))
                    if not chunk:
                        require(size is None or len(data) == size)
                        return data
                    data.extend(chunk)
                    require(len(data) <= limit)
        finally:
            conn.close()
    raise ValueError('too many redirects')


def candidates(path, prefix, deadline):
    require(stat.S_ISREG(path.lstat().st_mode))
    found = set()
    remaining = SCAN_LIMIT
    overlap = b''
    pattern = re.compile(re.escape(prefix) + rb'[ -~\t]{1,2000}\n\x00')
    with path.open('rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        while remaining:
            check_time(deadline)
            chunk = stream.read(min(remaining, MIB))
            if not chunk:
                break
            remaining -= len(chunk)
            block = overlap + chunk
            for match in pattern.finditer(block):
                found.add(base64.b64encode(match.group()).decode('ascii'))
                require(len(found) <= 1024)
            overlap = block[-BANNER_LIMIT:]
    return found


def unpack(blob):
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=96 * MIB)
    data = decoder.decompress(blob, max_length=ISF_LIMIT + 1)
    require(len(data) <= ISF_LIMIT and decoder.eof and not decoder.unused_data)
    return data


def validate(data, system, key):
    require(len(data) <= ISF_LIMIT)
    obj = json.loads(data.decode('utf-8'))
    require(re.fullmatch(r'6\.[0-3]\.0', obj['metadata']['format']))
    for table in ('base_types', 'user_types', 'symbols', 'enums'):
        rows = obj[table]
        require(isinstance(rows, dict) and (rows or table == 'enums'))
        require(all(isinstance(row, dict) for row in rows.values()))
    for row in obj['symbols'].values():
        require(type(row['address']) is int and 0 <= row['address'] < 2**64)
    for row in obj['base_types'].values():
        require(row['endian'] in ('big', 'little') and isinstance(row['signed'], bool)
                and isinstance(row['kind'], str) and type(row['size']) is int and row['size'] >= 0)
    for row in obj['user_types'].values():
        require(isinstance(row['fields'], dict) and isinstance(row['kind'], str)
                and type(row['size']) is int and row['size'] >= 0)
    require(obj['symbols'][BANNERS[system][1]]['constant_data'] == key)


def provision(dump, root, system):
    deadline = time.monotonic() + 45
    require(dump.is_absolute() and root.is_absolute() and system in BANNERS)
    keys = candidates(dump, BANNERS[system][0], deadline)
    if not keys:
        return 2
    index = json.loads(fetch(INDEX, 16 * MIB, deadline))
    require(index['version'] == 1 and isinstance(index[system], dict))
    matches = keys.intersection(index[system])
    if len(matches) != 1:
        return 2
    key = matches.pop()
    urls = index[system][key]
    require(isinstance(urls, list))
    # Multiple KDKs can share a macOS banner. Never guess among them.
    if len(urls) != 1:
        return 2
    url = urls[0]
    require(len(url) <= 1024 and ASSET.fullmatch(url))
    folder = root / system
    for directory in (root, folder):
        directory.mkdir(mode=0o700, exist_ok=True)
        require(stat.S_ISDIR(directory.lstat().st_mode))
    target = folder / (hashlib.sha256(key.encode('ascii')).hexdigest() + '.json')

    def check_cached():
        require(stat.S_ISREG(target.lstat().st_mode))
        with target.open('rb') as stream:
            validate(stream.read(ISF_LIMIT + 1), system, key)

    try:
        check_cached()
        return 0
    except FileNotFoundError:
        pass
    data = unpack(fetch(url, 32 * MIB, deadline))
    validate(data, system, key)
    check_time(deadline)
    fd, name = tempfile.mkstemp(dir=folder)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
        try:
            os.link(name, target)
        except FileExistsError:
            check_cached()
    finally:
        os.unlink(name)
    return 0


if __name__ == '__main__':
    try:
        if sys.platform.startswith('linux'):
            # Also bound the expansion of JSON into Python objects.
            import resource
            hard = resource.getrlimit(resource.RLIMIT_AS)[1]
            cap = 1536 * MIB
            resource.setrlimit(resource.RLIMIT_AS, (cap if hard < 0 else min(cap, hard), hard))
        _, dump, root, system = sys.argv
        sys.exit(provision(Path(dump), Path(root), system))
    except Exception:
        sys.exit(1)
