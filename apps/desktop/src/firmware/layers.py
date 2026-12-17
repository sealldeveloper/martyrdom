"""Run only inside the import sandbox. No writable host mounts."""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

kind, image = sys.argv[1:]
root = Path('/tmp/out')
if kind in ('JFFS2', 'UBI', 'UBIFS'):
    reader, flag = ('jefferson', '-d') if kind == 'JFFS2' else ('ubireader_extract_files', '-o')
    cmd = ['/usr/bin/python3', '-B', '-P', '/readers/bin/' + reader, flag, root, image]
    os.environ['PYTHONPATH'] = '/readers'
    os.environ['PYTHONNOUSERSITE'] = '1'
else:
    cmd = ['/usr/bin/7z', 'x', '-t' + kind, '-aos', '-o/tmp/out', image]
subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)

# Emit the same bounded pseudo-file stream as unsquashfs. Never dereference
# a symlink or open a device. Preserve UBI image/volume names as directories.
files = []
size = 0
records = 1
out = sys.stdout.buffer
out.write(b'/ D 0 755 0 0\n')


def visit(directory):
    global records, size
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError('not a directory')
    for path in sorted(directory.iterdir()):
        records += 1
        rel = path.relative_to(root)
        if records > 49999 or len(rel.parts) > 64 or '\\' in path.name or not path.name.isprintable():
            raise ValueError('unsupported tree')
        name = str(rel).replace(' ', '\\ ')
        meta = path.lstat()
        if stat.S_ISDIR(meta.st_mode):
            out.write(f'{name} D 0 755 0 0\n'.encode())
            visit(path)
        elif stat.S_ISREG(meta.st_mode):
            # Jefferson does not preserve mtime. Do not record the import time.
            stamp = 0 if kind == 'JFFS2' else int(meta.st_mtime)
            out.write(f'{name} R {stamp} 644 0 0 {meta.st_size} {size} 0\n'.encode())
            size += meta.st_size
            if size > 512 << 20:
                raise ValueError('oversized tree')
            files.append(path)
        else:
            out.write(f'{name} S 0 0 0 0\n'.encode())


visit(root)
out.write(b'#\n# START OF DATA - DO NOT MODIFY\n#\n')
for path in files:
    with open(path, 'rb', opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW)) as f:
        shutil.copyfileobj(f, out)
