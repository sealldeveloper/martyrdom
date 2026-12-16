"""Host-only ISF provisioning. Invoked with python3 -I -c SOURCE DUMP ROOT OS [INDEX_URL].

Exit: 0 cached, 1 local/input error, 2 no unique match, 3 index failure,
4 asset download failed, 5 invalid asset, 6 timeout.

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
SCAN_LIMIT = 16 * 1024 * MIB
MAX_LINUX_MATCHES = 3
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
    block = bytearray(MIB + BANNER_LIMIT)
    view = memoryview(block)
    overlap = 0
    ending = rb'\n?\x00' if prefix == BANNERS['mac'][0] else rb'\n\x00'
    pattern = re.compile(re.escape(prefix) + rb'[ -~\t]{1,2000}' + ending)
    with path.open('rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        while remaining:
            check_time(deadline)
            count = stream.readinto(view[overlap:overlap + min(remaining, MIB)])
            if not count:
                break
            remaining -= count
            end = overlap + count
            for match in pattern.finditer(block, 0, end):
                found.add(base64.b64encode(match.group()).decode('ascii'))
                require(len(found) <= 1024)
            overlap = min(end, BANNER_LIMIT)
            block[:overlap] = block[end - overlap:end]
    return found


def unpack(blob):
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=96 * MIB)
    data = decoder.decompress(blob, max_length=ISF_LIMIT + 1)
    require(len(data) <= ISF_LIMIT and decoder.eof and not decoder.unused_data)
    return data


def index_key(key, system):
    # The remote index stores Darwin banners with LF+NUL, even for KDKs with only NUL.
    if system == 'mac':
        raw = base64.b64decode(key, validate=True)
        require(raw.endswith(b'\0'))
        if not raw.endswith(b'\n\0'):
            return base64.b64encode(raw[:-1] + b'\n\0').decode('ascii')
    return key


def validate(data, system, key, *, downloaded=False):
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
    symbol = obj['symbols'][BANNERS[system][1]]
    if symbol['constant_data'] != key:
        # Volatility searches for the exact bytes, not the index's normalized key.
        require(downloaded and system == 'mac' and
                index_key(symbol['constant_data'], system) == index_key(key, system))
        symbol['constant_data'] = key
        data = json.dumps(obj, separators=(',', ':'), allow_nan=False).encode()
        require(len(data) <= ISF_LIMIT)
    return data


def cache_path(folder, key):
    return folder / (hashlib.sha256(key.encode('ascii')).hexdigest() + '.json')


def cached(folder, system, key):
    target = cache_path(folder, key)
    try:
        for directory in (folder.parent, folder):
            require(stat.S_ISDIR(directory.lstat().st_mode))
        require(stat.S_ISREG(target.lstat().st_mode))
        with target.open('rb') as stream:
            validate(stream.read(ISF_LIMIT + 1), system, key)
        return True
    except FileNotFoundError:
        return False


class LookupFailure(ValueError):
    def __init__(self, code):
        super().__init__('ISF lookup failed')
        self.code = code


def provision(dump, root, system, index_url=INDEX):
    deadline = time.monotonic() + 45
    require(index_url == INDEX and dump.is_absolute() and root.is_absolute() and system in BANNERS)
    keys = candidates(dump, BANNERS[system][0], deadline)
    if not keys:
        return 2
    folder = root / system
    limit = MAX_LINUX_MATCHES if system == 'linux' else 1
    ready = set()
    if len(keys) <= limit:
        ready = {key for key in keys if cached(folder, system, key)}
        if ready == keys:
            return 0
    try:
        index = json.loads(fetch(index_url, 16 * MIB, deadline))
        require(type(index['version']) is int and index['version'] == 1 and isinstance(index[system], dict))
        # Distinct Linux kernel builds can coexist. Let Volatility identify
        # the active one; never select an arbitrary subset or guess a KDK.
        matches = []
        for key in sorted(keys):
            lookup = index_key(key, system)
            if lookup not in index[system]:
                continue
            urls = index[system][lookup]
            require(isinstance(urls, list))
            if len(urls) != 1:
                continue
            url = urls[0]
            require(isinstance(url, str) and len(url) <= 1024 and ASSET.fullmatch(url))
            matches.append((key, url))
        if not 1 <= len(matches) <= limit:
            return 2
    except TimeoutError:
        raise
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise LookupFailure(3) from exc
    for key, url in matches:
        check_time(deadline)
        if key in ready or (len(keys) > limit and cached(folder, system, key)):
            continue
        download(folder, system, key, url, deadline)
    return 0


def download(folder, system, key, url, deadline):
    try:
        blob = fetch(url, 32 * MIB, deadline)
    except TimeoutError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise LookupFailure(4) from exc
    try:
        data = validate(unpack(blob), system, key, downloaded=True)
    except (lzma.LZMAError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise LookupFailure(5) from exc
    check_time(deadline)
    for directory in (folder.parent, folder):
        directory.mkdir(mode=0o700, exist_ok=True)
        require(stat.S_ISDIR(directory.lstat().st_mode))
    target = cache_path(folder, key)
    fd, name = tempfile.mkstemp(dir=folder)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
        try:
            os.link(name, target)
        except FileExistsError:
            require(cached(folder, system, key))
    finally:
        os.unlink(name)


if __name__ == '__main__':
    try:
        if sys.platform.startswith('linux'):
            # Also bound the expansion of JSON into Python objects.
            import resource
            hard = resource.getrlimit(resource.RLIMIT_AS)[1]
            cap = 1536 * MIB
            resource.setrlimit(resource.RLIMIT_AS, (cap if hard < 0 else min(cap, hard), hard))
        _, dump, root, system, *index = sys.argv
        sys.exit(provision(Path(dump), Path(root), system, *index))
    except LookupFailure as exc:
        sys.exit(exc.code)
    except TimeoutError:
        sys.exit(6)
    except Exception:
        sys.exit(1)
