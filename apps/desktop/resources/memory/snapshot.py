"""python -I snapshot.py DUMP DESTINATION (private, empty caller-owned directory)."""

from contextlib import closing
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_PROCESSES = 4096
MAX_FILES = 1 + 3 * MAX_PROCESSES
MAX_TOTAL = 128 * 1024
MAX_MODULES = 32768
MAX_SERVICES = 4096
MAX_INVENTORY = 8 * 1024 * 1024
SERVICE_STATES = {1: 'stopped', 2: 'start_pending', 3: 'stop_pending', 4: 'running',
                  5: 'continue_pending', 6: 'pause_pending', 7: 'paused'}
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


def timestamp(vfs, folder, entries, name):
    info = entries[name]
    size = info['size']
    require(info['f_isdir'] is False and type(size) is int and 0 < size <= 32)
    data = vfs.read('/' + folder + '/' + name, size, 0)
    require(isinstance(data, bytes) and len(data) == size)
    text = data.decode('ascii').rstrip(' \r\n')
    require(re.fullmatch(r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC', text))
    return datetime.fromisoformat(text[:-4]).isoformat() + 'Z'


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
        return text

    processes = vfs.list('/pid')
    require(0 < len(processes) <= MAX_PROCESSES)
    version = field('sys', vfs.list('/sys'), 'version.txt', 32)
    rows = []
    for pid, info in processes.items():
        require(info['f_isdir'] is True)
        folder = 'pid/' + decimal(pid)
        entries = vfs.list('/' + folder)
        field(folder, entries, 'pid.txt', 11)
        row = {'pid': int(pid), 'ppid': int(field(folder, entries, 'ppid.txt', 11)),
               'process_name': field(folder, entries, 'name.txt', 16)}
        for name, key in (('time-create.txt', 'create_time'), ('time-exit.txt', 'exit_time')):
            if name in entries:
                try:
                    row[key] = timestamp(vfs, folder, entries, name)
                except Exception:
                    # Time fields may be blank, e.g. for running processes.
                    pass
        rows.append(row)
    return files, {'format': 'martyrdom.memprocfs/v1', 'system': {'version': version},
                   'processes': rows, 'modules': [], 'services': []}


def checked_name(value):
    require(type(value) is str and 0 < len(value) <= 255 and len(value.encode()) <= 255)
    require(value.isprintable() and value.strip() not in ('', '.', '..')
            and not re.search(r'[\\/:*?"<>|]', value))
    return value


def service_row(item):
    state = item['dwCurrentState']
    require(type(state) is int and state in SERVICE_STATES)
    row = {'service_name': checked_name(item['name']), 'state': SERVICE_STATES[state]}
    pid = item.get('pid', 0)
    if type(pid) is int and 0 < pid <= 0xffffffff:
        row['pid'] = pid
    return row


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()


def inventory(vmm, result):
    # Project only specific fields. Never serialize native objects or whole SCM
    # entries, which can also contain paths, arguments and account information.
    try:
        for i, item in enumerate(vmm.maps.service().values()):
            if i >= MAX_SERVICES:
                result['partial'] = True
                break
            try:
                result['services'].append(service_row(item))
            except (ValueError, KeyError, TypeError, AttributeError):
                result['partial'] = True
    except Exception:
        # The native binding raises plain Exception for unavailable maps.
        result['partial'] = True

    # Reserve space for optional process flags and the partial marker. Count
    # every attempted module (including rejected ones) against the work limit.
    remaining = MAX_INVENTORY - len(encode(result)) - 16 * (1 + len(result['processes']))
    attempts = 0
    for row in result['processes']:
        try:
            process = vmm.process(row['pid'])
            require(process.pid == row['pid'])
            wow64 = getattr(process, 'is_wow64', None)
            if type(wow64) is bool:
                row['wow64'] = wow64
            if attempts >= MAX_MODULES or remaining <= 0:
                result['partial'] = True
                continue
            for module in process.module_list():
                if attempts >= MAX_MODULES:
                    result['partial'] = True
                    break
                attempts += 1
                try:
                    size = module.image_size
                    require(type(size) is int and 0 < size <= 0xffffffff)
                    entry = {'pid': row['pid'], 'module_name': checked_name(module.name), 'size': size}
                except Exception:
                    result['partial'] = True
                    continue
                remaining -= len(encode(entry)) + 1
                if remaining < 0:
                    result['partial'] = True
                    break
                result['modules'].append(entry)
        except Exception:
            result['partial'] = True
    data = encode(result)
    require(len(data) <= MAX_INVENTORY)
    return data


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
        files, result = collect(vmm.vfs)
        files['martyrdom-memprocfs.json'] = inventory(vmm, result)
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
