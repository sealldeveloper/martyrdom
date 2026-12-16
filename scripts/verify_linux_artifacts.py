"""Offline Linux plugin smoke test; runs against disposable copies of fixtures."""
import json
import subprocess
import tempfile
import struct
import zlib
from collections import Counter
from pathlib import Path

TECHNIQUES = Path(__file__).resolve().parents[1] / 'techniques'


def thumbnail():
    def chunk(tag, data):
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))
            + chunk(b'tEXt', b'Thumb::URI\0file:///home/demo/doc.txt')
            + chunk(b'IDAT', zlib.compress(bytes(4))) + chunk(b'IEND', b''))


def verify(module, cases):
    root = TECHNIQUES / module
    binary = root / 'target/release' / ('postmortem-' + module)
    with tempfile.TemporaryDirectory() as tmp:
        messages = [dict(type='start', protocol='postmortem.plugin/v1', run_id='linux-smoke', config={})]
        expected = {}
        for i, (source, data, kind) in enumerate(cases):
            path = Path(tmp) / source.lstrip('/')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data if isinstance(data, bytes) else (root / 'tests/fixtures' / data).read_bytes())
            expected[str(i)] = (kind, path, path.read_bytes())
            messages.append(dict(type='input', input_id=str(i), object_id=str(i), staged_path=str(path),
                                 metadata=dict(source_path=source, basename=path.name)))
        messages.append(dict(type='finish'))
        output = subprocess.check_output([binary], text=True, timeout=60,
                                         input=''.join(json.dumps(m)+'\n' for m in messages))
        frames = [json.loads(line) for line in output.splitlines()]
        assert frames[0]['type'] == 'ready'
        assert not any(f['type'] == 'error' for f in frames), [(f['input_id'], f['code']) for f in frames if f['type']=='error']
        assert {f['input_id'] for f in frames if f['type']=='complete'} == set(expected)
        results = Counter()
        for key, (kind, path, original) in expected.items():
            records = [f['artifact'] for f in frames if f['type']=='artifact' and f['input_id']==key]
            assert any(a['type']==kind for a in records), (path.name, kind, [a['type'] for a in records])
            assert all(a.get('provenance') for a in records)
            assert path.read_bytes() == original
            results.update(a['type'] for a in records)
        print(module, dict(results))


if __name__ == '__main__':
    verify('linux-system', [('/etc/os-release','os-release','os.system_info'),
                            ('/var/lib/dpkg/status','dpkg-status','os.installed_application'),
                            ('/etc/systemd/system/fixture.service','fixture.service','os.service'),
                            ('/etc/fstab','fstab','os.volume_mount'),
                            ('/etc/network/interfaces','interfaces','network.interface'),
                            ('/etc/crontab','crontab','os.scheduled_task'),
                            ('/etc/passwd','passwd','os.account'),
                            ('/home/demo/.local/share/Trash/info/doc.trashinfo',
                             b'[Trash Info]\nPath=/home/demo/doc.txt\nDeletionDate=2025-08-01T10:15:00\n', 'linux.trash_info'),
                            ('/home/demo/.config/gtk-3.0/bookmarks',b'file:///home/demo/Documents Documents\n','linux.gtk_bookmark'),
                            ('/usr/share/applications/reader.desktop',b'[Desktop Entry]\nType=Application\nName=Reader\nExec=reader\n','linux.desktop_launcher'),
                            ('/home/demo/.config/mimeapps.list',b'[Default Applications]\ntext/plain=reader.desktop;\n','linux.mime_association'),
                            ('/home/demo/.cache/thumbnails/normal/example.png', thumbnail(), 'linux.thumbnail'),
                            ('/home/demo/.local/share/recently-used.xbel',
                             b'<xbel version="1.0"><bookmark href="file:///home/demo/doc.txt" modified="2025-08-01T08:00:00Z"/></xbel>', 'linux.recent_document')])
    verify('linux-logs', [('/var/log/dpkg.log','dpkg.log','os.package_transaction'),
                          ('/var/log/pacman.log', b'[2025-01-02T10:00:00+0200] [ALPM] upgraded app (1 -> 2)\n', 'linux.package_activity'),
                          ('/var/log/apt/history.log', b'Start-Date: 2025-01-02  10:00:00\nInstall: app (2)\nEnd-Date: 2025-01-02  10:01:00\n', 'linux.package_activity'),
                          ('/var/log/dnf.rpm.log', b'2025-01-02T10:00:00+00:00 SUBDEBUG Installed: app-utils-1:2.0-3.fc40.x86_64\n', 'linux.package_activity'),
                          ('/var/log/apk.log', b'2025-01-02 10:00:00 (1/2) Upgrading app (1-r0 -> 2-r1)\n', 'linux.package_activity')])
