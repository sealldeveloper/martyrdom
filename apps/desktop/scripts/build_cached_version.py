"""Opt-in Linux version rebuilds using a stable library and linker-managed ThinLTO."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib


def stage_executable(source, staged):
    # A reflink shares storage but not writes or permissions with Cargo's binary.
    # Python 3.11 lacks FICLONE. On this builder's x86-64 Linux host,
    # linux/fs.h defines it as _IOW(0x94, 9, int).
    clone = getattr(fcntl, 'FICLONE', 0x40049409)
    with source.open('rb') as src, staged.open('xb') as dst:
        try:
            fcntl.ioctl(dst, clone, src.fileno())
        except OSError:
            pass  # Not all filesystems support copy-on-write.
        else:
            shutil.copystat(source, staged)
            return
    shutil.copy2(source, staged)


def write_changed(path, content):
    if path.is_symlink():
        raise ValueError(f'Unexpected link in generated project: {path}')
    if not path.exists() or path.read_bytes() != content:
        # Replace rather than truncate a potentially hard-linked source file.
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            temporary = Path(tmp) / path.name
            temporary.write_bytes(content)
            temporary.replace(path)


def desktop_build_script(desktop, package):
    # Only the reviewed Windows icon script is version-independent. Recheck
    # this assumption if upstream changes it before updating the digest.
    script = desktop / 'build.rs'
    if package.get('build') is False:
        return None
    if 'build' not in package and not script.is_symlink():
        if not script.exists():
            return None
        if script.is_file():
            data = script.read_bytes()
            digest = hashlib.sha256(data.replace(b'\r\n', b'\n')).hexdigest()
            if digest == '52e7bc9f412220665fa908abf0edb827ec22853d1f518c353ec3a6a16fd0ec1b':
                return data
    raise ValueError('Use the standard build for unreviewed desktop build scripts')


def prepare(desktop, cache):
    # Keep the real manifest, source tree and standard Cargo outputs untouched.
    project = cache / 'apps/desktop'
    if project.resolve() != project:
        raise ValueError('Expected a private generated project directory')
    project.mkdir(parents=True, exist_ok=True)
    root = desktop.parents[1]
    for name in ('apps/api', 'crates', 'techniques', 'native', 'apps/desktop/src',
                 'apps/desktop/assets', 'apps/desktop/resources', 'apps/desktop/skills'):
        link = cache / name
        if not link.is_symlink():
            link.symlink_to(root / name, target_is_directory=True)
        if link.resolve(strict=True) != (root / name).resolve(strict=True):
            raise ValueError(f'Cache belongs to another checkout: {link}')
    manifest = (desktop / 'Cargo.toml').read_text(encoding='utf-8')
    lock = (desktop / 'Cargo.lock').read_text(encoding='utf-8')
    expected = tomllib.loads(manifest)
    version = expected['package']['version']
    if 'lib' in expected or expected['package']['name'] != 'martyrdom-desktop':
        raise ValueError('Unexpected desktop package layout')
    script = desktop_build_script(desktop, expected['package'])
    generated = project / 'build.rs'
    if generated.is_symlink() or (generated.exists() and (
            script is None or not generated.is_file() or
            generated.read_bytes().replace(b'\r\n', b'\n') != script.replace(b'\r\n', b'\n'))):
        raise ValueError('Unexpected cached build script; use the standard build')
    if script is not None:
        write_changed(generated, script)
    binary, = expected['bin']
    expected['package']['version'] = '1.0.0'
    expected['lib'] = {'path': binary['path']}
    binary['path'] = 'launcher.rs'
    needle = f'version = "{version}"'
    entry = 'name = "martyrdom-desktop"\n' + needle
    if entry not in lock or expected['lib']['path'] != 'src/main.rs':
        raise ValueError('Unexpected desktop manifest or lockfile')
    # Match only assignments in the intended tables, not examples in comments
    # or dependencies with the same version. Validate the full result below.
    lines = manifest.splitlines(keepends=True)
    table = None
    for i, line in enumerate(lines):
        code = line.partition('#')[0].strip()
        if code.startswith('['):
            table = code
        elif table == '[package]' and code == needle:
            lines[i] = line.replace(needle, 'version = "1.0.0"', 1)
        elif table == '[[bin]]' and code == 'path = "src/main.rs"':
            lines[i] = line.replace(code, 'path = "launcher.rs"', 1)
    manifest = ''.join(lines)
    manifest += '\n[lib]\npath = "src/main.rs"\n'
    if tomllib.loads(manifest) != expected:
        raise ValueError('Generated manifest changed unrelated settings')
    lock = lock.replace(entry, 'name = "martyrdom-desktop"\nversion = "1.0.0"', 1)
    write_changed(project / 'Cargo.toml', manifest.encode())
    write_changed(project / 'Cargo.lock', lock.encode())
    write_changed(project / 'launcher.rs', b'fn main() -> impl std::process::Termination {\n'
                  b'    martyrdom_desktop::start_desktop(env!("MARTYRDOM_BUILD_VERSION"))\n}\n')
    return project, version


def toolchain(project):
    # Keep proxy names (rustup and LLD dispatch on argv[0]). Probe in Cargo's
    # working directory so rustup honors the same directory overrides.
    tools = {}
    for name in ('cargo', 'rustc', 'clang', 'ld.lld'):
        command = os.getenv('RUSTC', name) if name == 'rustc' else name
        path = shutil.which(command)
        if not path:
            raise ValueError(f'Missing build tool: {command}')
        tools[name] = os.path.abspath(path)
    # Probe independently, but validate and hash in the original order.
    with ThreadPoolExecutor(max_workers=3) as pool:
        probes = {name: pool.submit(subprocess.check_output, [tools[name], flag], cwd=project, text=True)
                  for name, flag in (('rustc', '-vV'), ('clang', '--version'), ('ld.lld', '--version'))}
    rust = probes['rustc'].result()
    host = re.search(r'^host: (.+)$', rust, re.M)[1]
    if host != 'x86_64-unknown-linux-gnu':
        raise ValueError('Cached version builds require native x86_64 GNU/Linux')
    llvm = re.search(r'LLVM version: (\d+)\.', rust)[1]
    identity = [tools, rust]
    for tool, label in (('clang', 'clang version'), ('ld.lld', 'LLD')):
        info = probes[tool].result()
        if not re.search(rf'\b{label} {llvm}\.', info.splitlines()[0]):
            raise ValueError(f'{tool} must match rustc LLVM {llvm}')
        identity.append(info)
    return tools, host, hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:20]


def build(desktop, requested):
    if os.environ.get('RUSTFLAGS') or os.environ.get('CARGO_ENCODED_RUSTFLAGS'):
        raise ValueError('Use the standard build for custom Rust flags')
    cache = desktop / 'target/version-build'
    if ',' in str(cache):
        raise ValueError('Clang linker arguments cannot contain commas')
    cache.mkdir(parents=True, exist_ok=True)
    with (cache / 'build.lock').open('a') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        project, current = prepare(desktop, cache)
        version = current if requested is None else requested
        if not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}', version):
            raise ValueError('Expected a numeric version such as 1.2.3')
        tools, host, key = toolchain(project)
        target = cache / 'cargo'
        # Delegate ThinLTO to LLD instead of running it twice.
        flags = ['-Clinker-plugin-lto', f'-Clinker={tools["clang"]}', '-Clink-arg=-fuse-ld=lld',
                 f'-Clink-arg=--ld-path={tools["ld.lld"]}',
                 f'-Clink-arg=-Wl,--thinlto-cache-dir={cache / "lto" / key}', '-Clink-arg=-Wl,--lto-O3']
        env = dict(os.environ, MARTYRDOM_BUILD_VERSION=version, RUSTC=tools['rustc'],
                   RUSTC_WRAPPER='', RUSTC_WORKSPACE_WRAPPER='', CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
        # Keep four launcher slots for quick rollbacks without accumulating
        # a full linked binary per version in Cargo. Only the launcher gets
        # this cfg; env! still tracks the exact version on a slot collision.
        slot = sum(map(int, version.split('.'))) % 4
        subprocess.run([tools['cargo'], '--config', 'profile.release.lto="off"', '--config',
                        'profile.release.package.martyrdom-desktop.codegen-units=8', '--config',
                        'profile.release.package.martyrdom-desktop.strip="symbols"', 'rustc',
                        '--release', '--locked', '--target', host, '--target-dir', target,
                        '--bin', 'martyrdom-desktop', '--', '--cfg', f'desktop_slot="{slot}"'],
                       cwd=project, env=env, check=True)
        exe = target / host / 'release/martyrdom-desktop'
        request = json.dumps({'jsonrpc': '2.0', 'method': 'initialize', 'id': 1, 'params': {}})
        reply = subprocess.check_output([exe, '--mcp'], input=request + '\n', text=True, timeout=30)
        if json.loads(reply)['result']['serverInfo']['version'] != version:
            raise RuntimeError('Rebuilt desktop reported the wrong version')
        destination = cache / 'versions' / version / exe.name
        if destination.parent.resolve() != destination.parent:
            raise ValueError('Unexpected link in version output directory')
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
            staged = Path(tmp) / exe.name
            stage_executable(exe, staged)
            staged.replace(destination)
        print(f'Verified {version}: {destination}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', help='Defaults to the desktop manifest version')
    build(Path(__file__).resolve().parents[1], parser.parse_args().version)
