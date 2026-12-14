"""python -I snapshot.py DUMP DESTINATION (private, empty caller-owned directory)."""

from contextlib import closing
import os
from pathlib import Path
import re
import stat
import sys

MAX_PROCESSES = 4096
MAX_FILES = 1 + 3 * MAX_PROCESSES
MAX_TOTAL = 128 * 1024
FLAGS = ('-disable-symbolserver', '-disable-symbols', '-disable-python', '-norefresh')


def require(condition):
    if not condition:
        raise ValueError('Invalid snapshot input or limit exceeded')


def load_engine(root):
    # Native VMM also auto-discovers shared libraries beside itself. There
    # is no native plugin opt-out flag, so require a plugin-free bundle.
    require(sys.flags.isolated and not root.is_symlink())
    for directory in (root.parent, root, root / 'memprocfs', root / 'leechcorepyc'):
        require(directory.is_dir() and not directory.is_symlink())
        require(not os.path.lexists(directory / 'plugins'))
    for name in ('memprocfs', 'leechcorepyc'):
        require((root / name / '__init__.py').is_file() and name not in sys.modules)
    sys.dont_write_bytecode = True
    sys.path[:] = [str(root)] + [p for p in sys.path if 'site-packages' not in p and 'dist-packages' not in p]
    import leechcorepyc  # Load the bundled native dependency first.
    import memprocfs
    for module in (leechcorepyc, memprocfs):
        require(Path(module.__file__).resolve().parent == root / module.__name__)
    return memprocfs.Vmm


def decimal(value):
    require(re.fullmatch(r'0|[1-9][0-9]{0,9}', value) and int(value) <= 0xffffffff)
    return value


def collect(vfs):
    # Validate the complete bounded snapshot before creating any files.
    files = {}
    total = 0

    def field(folder, entries, name, limit):
        nonlocal total
        info = entries[name]
        size = info['size']
        require(info['f_isdir'] is False and type(size) is int and 0 < size <= limit)
        total += size
        require(total <= MAX_TOTAL and len(files) < MAX_FILES)
        key = folder + '/' + name
        data = vfs.read('/' + key, size, 0)
        require(isinstance(data, bytes) and len(data) == size)
        text = data.removesuffix(b'\n').rstrip(b' ').decode('ascii')
        require(text and text.isprintable())
        if name == 'version.txt':
            require(re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,10}){2}', text))
        elif name == 'name.txt':
            require(len(text) <= 15 and not re.search(r'[\\/:*?"<>|]', text))
        else:
            decimal(text)
            if name == 'pid.txt':
                require(folder == 'pid/' + text)
        files[key] = text.encode('ascii')

    processes = vfs.list('/pid')
    require(0 < len(processes) <= MAX_PROCESSES)
    field('sys', vfs.list('/sys'), 'version.txt', 32)
    for pid, info in processes.items():
        require(info['f_isdir'] is True)
        folder = 'pid/' + decimal(pid)
        entries = vfs.list('/' + folder)
        field(folder, entries, 'pid.txt', 11)
        field(folder, entries, 'ppid.txt', 11)
        field(folder, entries, 'name.txt', 16)
    return files


def snapshot(dump, dest):
    require(not str(dump).startswith(('//', '\\\\')) and not dump.is_symlink())
    dump = dump.resolve(strict=True)
    before = dump.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_size > 0)
    require(not str(dump).startswith(('//', '\\\\')) and ':' not in str(dump)[len(dump.drive):])
    require(len(os.fsencode(dump)) < 260)
    mode = dest.lstat()
    require(stat.S_ISDIR(mode.st_mode) and not any(dest.iterdir()))
    if os.name == 'posix':
        require(mode.st_uid == os.geteuid() and mode.st_mode & 0o077 == 0)
    engine = load_engine(Path(__file__).resolve().parent / 'python')
    with closing(engine(['-device', str(dump), *FLAGS])) as vmm:
        files = collect(vmm.vfs)
    after = dump.stat()
    require(os.path.samestat(before, after) and before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns)
    created = []
    try:
        for directory in ['sys', 'pid'] + sorted({key.rsplit('/', 1)[0] for key in files if key.startswith('pid/')}):
            path = dest / directory
            path.mkdir(mode=0o700)
            created.append(path)
        for key, data in files.items():
            path = dest / key
            with path.open('xb') as stream:
                created.append(path)
                require(stream.write(data) == len(data))
    except BaseException:
        for path in reversed(created):
            if path.is_dir():
                path.rmdir()
            else:
                path.unlink()
        raise
    return len(files)


if __name__ == '__main__':
    if not sys.flags.isolated or len(sys.argv) != 3:
        sys.exit('Usage: python -I snapshot.py DUMP DESTINATION')
    os.umask(0o077)
    try:
        count = snapshot(Path(sys.argv[1]), Path(sys.argv[2]))
    except Exception:
        sys.exit('Memory metadata snapshot failed.')
    print(f'Exported {count} metadata files.')
