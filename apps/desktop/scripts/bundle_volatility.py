"""Build the native inventory-only Volatility 3 helper on its target OS."""
import inspect
import os
from pathlib import Path
import platform as host
import shutil
import subprocess
import sys
import tempfile
import sysconfig

VERSION = '2.28.2'
WHEELS = f'''volatility3=={VERSION} --hash=sha256:0461d6dd71b9ddbaf70c96e079c06efdf174ac65383b3dcf10dd165181fbd3c3
pefile==2024.8.26 --hash=sha256:76f8b485dcd3b1bb8166f1128d395fa3d87af26360c2358fb75b80019b957c6f
'''
PLUGINS = (
    'windows.pslist.PsList',
    'windows.psscan.PsScan',
    'windows.pstree.PsTree',
    'windows.cmdline.CmdLine',
    'windows.modules.Modules',
    'windows.dlllist.DllList',
    'windows.netscan.NetScan',
    'windows.netstat.NetStat',
    'windows.svcscan.SvcScan',
    'windows.registry.hivelist.HiveList',
    'windows.malfind.Malfind',
    'linux.pslist.PsList',
    'linux.pstree.PsTree',
    'linux.psaux.PsAux',
    'linux.lsmod.Lsmod',
    'linux.sockstat.Sockstat',
    'linux.bash.Bash',
    'linux.malfind.Malfind',
    'mac.pslist.PsList',
    'mac.pstree.PsTree',
    'mac.lsmod.Lsmod',
    'mac.netstat.Netstat',
    'mac.bash.Bash',
)


def allowed(args):
    # Accept exactly the worker's invocation, never arbitrary CLI options.
    if args == ['-h']:
        return True
    if (len(args) not in (11, 13) or args[0] != '-f' or args[-1] not in PLUGINS
            or args[2:7] != ['--offline', '-q', '-r', 'jsonl', '--cache-path']
            or args[8] != '-o'):
        return False
    paths = [args[1], args[7], args[9]]
    if len(args) == 13:
        if args[10] != '-s':
            return False
        paths.extend(args[11].split(';'))
    return all(Path(p).is_absolute() and not p.startswith(('//', '\\')) for p in paths)


def inventory():
    import sys
    import importlib
    if not allowed(sys.argv[1:]):
        sys.exit('Expected a Martyrdom offline inventory request or -h')

    def deny_network(event, args):
        if event.startswith('socket.'):
            raise PermissionError('Offline inventory only')

    sys.addaudithook(deny_network)
    from volatility3 import framework, cli
    from volatility3.framework import constants
    from volatility3.framework.constants import architectures  # Registers the Linux architecture constants.
    # LinuxKernelIntermedSymbols references extensions.network even for PsList
    # and Lsmod. Normally plugin discovery imports these types as a side effect.
    from volatility3.framework.symbols.linux.extensions import network
    constants.OFFLINE = True
    # No filesystem plugin discovery, including beside the frozen executable.
    framework.import_files = lambda *a, **kw: []
    cli.CommandLine.load_system_defaults = lambda self, filename: ([], {})
    for module in MODULES:
        importlib.import_module(module)
    registered = framework.list_plugins()
    inventories = {name: registered[name] for name in PLUGINS}
    framework.list_plugins = lambda: inventories
    cli.main()


def freeze(work, python, site):
    package = site / 'volatility3'
    # PyInstaller's static analyzer doesn't follow Volatility's custom __path__.
    # Mirror the built-in namespace in this disposable environment only.
    shutil.copytree(package / 'framework/plugins', package / 'plugins', dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns('__init__.py', '__pycache__'))
    modules = ['volatility3.plugins.' + name.rsplit('.', 1)[0] for name in PLUGINS]
    for sub in ('layers', 'automagic'):
        modules.extend('volatility3.framework.' + sub + '.' + path.stem
                       for path in sorted((package / 'framework' / sub).glob('*.py'))
                       if path.stem not in ('__init__', 'leechcore', 'cloudstorage'))
    entry = work / 'vol.py'
    entry.write_text(f'from pathlib import Path\nPLUGINS = {PLUGINS!r}\nMODULES = {modules!r}\n'
                     + inspect.getsource(allowed) + inspect.getsource(inventory) + '\ninventory()\n',
                     encoding='utf-8')
    subprocess.run([python, '-I', '-m', 'PyInstaller', '--onefile', '--noupx', '--log-level=WARN',
                    '--collect-data=volatility3', *['--hidden-import=' + m for m in modules], entry],
                   cwd=work, check=True)


def verify(executable, work):
    env = {k: os.environ[k] for k in ('SystemRoot', 'WINDIR') if k in os.environ}
    env.update(HOME=str(work), APPDATA=str(work), TMPDIR=str(work), TEMP=str(work), PATH='')
    help_text = subprocess.run([executable, '-h'], cwd=work, env=env, stdout=subprocess.PIPE,
                               timeout=15, text=True, check=True).stdout
    if (f'Volatility 3 Framework {VERSION}' not in help_text
            or not set(PLUGINS).issubset(help_text.split())
            or not all(s in help_text for s in ('--offline', '--cache-path', '--renderer',
                                                '--file', 'jsonl', '--symbol-dirs'))):
        raise RuntimeError('Frozen Volatility failed the worker capability probe')
    for name in ('cache', 'generated', 'symbols'):
        (work / name).mkdir()
    (work / 'synthetic.raw').write_bytes(bytes(65536))
    args = ['-f', work / 'synthetic.raw', '--offline', '-q', '-r', 'jsonl', '--cache-path',
            work / 'cache', '-o', work / 'generated', '-s', work / 'symbols', PLUGINS[0]]
    result = subprocess.run([executable, *args], cwd=work, env=env, timeout=30,
                            capture_output=True, text=True)
    if 'Unsatisfied requirement' not in result.stdout or 'Traceback' in result.stderr:
        raise RuntimeError(f'Unexpected synthetic inventory result: {result!r}')


def documentation_directory(platform, binary_dir):
    binary_dir = Path(binary_dir)
    if platform == 'macos':
        return binary_dir.parent / 'Resources/volatility'
    return binary_dir / 'volatility'


def stage(platform, arch, binary_dir):
    system = {'linux': 'linux', 'darwin': 'macos', 'win32': 'windows'}[sys.platform]
    cpu = host.machine().lower()
    if (platform, arch) != (system, {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(cpu, cpu)):
        raise ValueError('Volatility must be built natively')
    windows = platform == 'windows'
    with tempfile.TemporaryDirectory(prefix='vol-build-') as folder:
        work = Path(folder).resolve()
        venv = work / 'venv'
        subprocess.run([sys.executable, '-I', '-m', 'venv', venv], check=True)
        python = venv / ('Scripts/python.exe' if windows else 'bin/python')
        pip = [python, '-I', '-m', 'pip', '--isolated', '--disable-pip-version-check',
               'install', '--only-binary=:all:']
        (work / 'engine.txt').write_text(WHEELS, encoding='ascii')
        subprocess.run([*pip, '--require-hashes', '-r', 'engine.txt'], cwd=work, check=True)
        subprocess.run([*pip, 'PyInstaller==6.18.0'], cwd=work, check=True)
        site = Path(subprocess.check_output([python, '-I', '-c',
                    'import sysconfig; print(sysconfig.get_path("purelib"))'], text=True).strip())
        freeze(work, python, site)
        exe = work / 'dist' / ('vol.exe' if windows else 'vol')
        verify(exe, work)
        destination = Path(binary_dir) / 'volatility'
        destination.mkdir(parents=True, exist_ok=True)
        notices = documentation_directory(platform, binary_dir)
        notices.mkdir(parents=True, exist_ok=True)
        for name in ('volatility3', 'pefile', 'pyinstaller'):
            pattern = 'COPYING.txt' if name == 'pyinstaller' else 'LICENSE*'
            license_path = next(p for p in site.glob(f'{name}-*.dist-info/**/{pattern}') if p.is_file())
            shutil.copyfile(license_path, notices / f'LICENSE-{name}.txt')
        python_license = Path(sys.base_prefix if windows else sysconfig.get_path('stdlib')) / 'LICENSE.txt'
        shutil.copyfile(python_license, notices / 'LICENSE-python.txt')
        shutil.copyfile(Path(__file__).with_name('VOLATILITY.md'), notices / 'VOLATILITY.md')
        shutil.copy2(exe, destination / exe.name)


if __name__ == '__main__':
    stage(*sys.argv[1:])
