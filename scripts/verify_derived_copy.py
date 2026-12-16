#!/usr/bin/env python3
"""Offline Linux recovery for a copied RAW. Never modify the conversion record or images."""
import argparse, hashlib, json, os, pathlib, sqlite3, stat, tempfile
from datetime import datetime, timezone


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(s):
    return dict(device=s.st_dev, inode=s.st_ino, uid=s.st_uid, mode=stat.S_IMODE(s.st_mode),
                links=s.st_nlink, bytes=s.st_size, mtimeNs=s.st_mtime_ns, ctimeNs=s.st_ctime_ns,
                atimeNs=s.st_atime_ns)


def open_read(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, 'Expected canonical path')
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_NONBLOCK), 'rb')


def verify(root, publish=False):
    require(root.name == 'image-representation' and root.parents[1].name == 'sources' and root.parents[3].name == 'cases', 'Unexpected workspace layout')
    require(root.resolve(strict=True) == root and root.stat().st_uid == os.geteuid() and stat.S_IMODE(root.stat().st_mode) == 0o700, 'Expected private workspace')
    record = root / 'manifest.json'
    with open_read(record) as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= 131072, 'Invalid manifest file')
        raw_record = f.read(131073)
    m = json.loads(raw_record)
    require(m['schemaVersion'] == 1 and m['profile'] == 'standalone-streamOptimized-v1' and m['caseId'] == root.parents[2].name and m['sourceId'] == root.parent.name, 'Invalid scope')
    require(m['probe']['verified'] is True and m['execution']['verified'] is True and m['sourceSha256'] == m['stagedSha256'], 'Incomplete conversion')
    db = root.parents[4] / 'control.sqlite'
    conn = sqlite3.connect(db.as_uri()+'?mode=ro', uri=True)
    try:
        row = conn.execute("SELECT canonical_path FROM data_sources WHERE case_id=? AND id=? AND kind='disk-image' AND status='ready'", (m['caseId'], m['sourceId'])).fetchone()
        require(row == (m['sourcePath'],), 'Not a ready catalogued image')
        paths = [pathlib.Path(row[0]), root/'disk.raw']
        with open_read(paths[0]) as source, open_read(paths[1]) as raw:
            snapshots = []
            for key, stream in [('source',source),('raw',raw)]:
                s = os.fstat(stream.fileno())
                info = identity(s)
                require(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= (8 if key=='source' else 128)*1024**3, 'Unexpected image size or type')
                if key == 'source':
                    require(info == m[key], 'Original metadata differs')
                else:
                    require(s.st_uid == os.geteuid() and s.st_nlink == 1 and info['mode'] == 0o600 and s.st_size == m['nativeHeader']['virtualBytes'] and s.st_size%512 == 0, 'Invalid RAW')
                    require(all(info[k] == m[key][k] for k in ('uid','links','mode','bytes','mtimeNs')), 'Not a metadata-preserving copy')
                snapshots.append(info)
                require(hashlib.file_digest(stream, 'sha256').hexdigest() == m[key+'Sha256'], key+' checksum mismatch')
                print(key, 'SHA-256 verified', flush=True)
            require(all(identity(p.lstat()) == s for p,s in zip(paths,snapshots)), 'File changed during verification')
            require(identity(record.lstat()) == identity(st), 'Manifest changed')
            require(not conn.execute("SELECT 1 FROM jobs WHERE data_source_id=? AND status IN ('running','queued')",(m['sourceId'],)).fetchone(), 'Jobs still active')
            if publish:
                receipt = dict(schemaVersion=1, manifestSha256=hashlib.sha256(raw_record).hexdigest(), sourceSha256=m['sourceSha256'], rawSha256=m['rawSha256'], raw=snapshots[1], verifiedAt=datetime.now(timezone.utc).isoformat())
                with tempfile.NamedTemporaryFile(dir=root, mode='w') as out:
                    json.dump(receipt, out)
                    out.flush()
                    os.fsync(out.fileno())
                    os.link(out.name, root/'verified-copy.json')
                fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
                try: os.fsync(fd)
                finally: os.close(fd)
                print('Published verified-copy.json; manifest unchanged')
    finally:
        conn.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=pathlib.Path)
    parser.add_argument('--publish', action='store_true', help='Create a new verification receipt; close the app first')
    args = parser.parse_args()
    verify(args.root, args.publish)
