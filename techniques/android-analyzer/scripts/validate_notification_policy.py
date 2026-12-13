#!/usr/bin/env python3
"""ABX notification-policy validation: bounded stdout and no-atime originals.
Only aggregate counts are printed. No second production/audit ABX decoder:
controlled fixture construction supplies known boundaries; original spans are
checked against source bytes/hash plus the shared reader's strict validation.
"""
import argparse
import collections
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import threading

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / 'schemas/mobile.notification_policy.v1.json').read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
MAX_INPUT = 8 * 1024 * 1024


class Fixture:
    def __init__(self):
        self.data = bytearray(b'ABX\0\x10')
        self.stack = []
        self.spans = []

    def text(self, text):
        raw = text.encode('utf-8')
        self.data.extend(struct.pack('>H', len(raw)) + raw)

    def intern(self, text):
        self.data.extend(b'\xff\xff')
        self.text(text)

    def start(self, name):
        offset = len(self.data)
        self.data.append(0x32)
        self.intern(name)
        self.stack.append((name, offset))

    def end(self):
        name, offset = self.stack.pop()
        self.data.append(0x33)
        self.intern(name)
        self.spans.append((name, offset, len(self.data) - offset))

    def string(self, key, value):
        self.data.append(0x2f)
        self.intern(key)
        self.text(value)

    def number(self, key, value, long=False):
        self.data.append(0x8f if long else 0x6f)
        self.intern(key)
        self.data.extend(struct.pack('>q' if long else '>i', value))

    def boolean(self, key, value):
        self.data.append(0xcf if value else 0xdf)
        self.intern(key)

    def finish(self):
        assert not self.stack
        self.data.append(0x11)
        return bytes(self.data)


def synthetic():
    f = Fixture()
    f.start('notification-policy')
    f.start('zen')
    f.start('allow')
    f.boolean('calls', True)
    f.number('callsFrom', 1)
    f.end()
    f.start('automatic')
    f.string('pkg', 'com.example.notify')
    f.string('component', 'com.example.notify/.Provider')
    f.string('ruleId', 'PRIVATE_RULE_IDENTIFIER')
    f.string('conditionId', 'PRIVATE_CONDITION_URI')
    f.string('name', 'PRIVATE_RULE_LABEL')
    f.string('summary', 'PRIVATE_RULE_TEXT')
    f.number('creationTime', 9223372036854775807, True)
    f.boolean('enabled', True)
    f.end()
    f.end()
    f.start('ranking')
    f.start('package')
    f.string('name', 'com.example.notify')
    f.number('uid', 10123)
    f.boolean('show_badge', False)
    f.start('channel')
    f.string('id', 'PRIVATE_CONTACT_ID')
    f.string('group', 'PRIVATE_GROUP_ID')
    f.string('name', 'PRIVATE_CONTACT_NAME')
    f.string('desc', 'PRIVATE_NOTIFICATION_BODY')
    f.string('sound', 'PRIVATE_SOUND_URI')
    f.number('importance', 3)
    f.boolean('vibration_enabled', True)
    f.end()
    f.start('channelGroup')
    f.string('id', 'PRIVATE_GROUP_ID')
    f.string('name', 'PRIVATE_GROUP_LABEL')
    f.boolean('blocked', True)
    f.number('locked', 2)
    f.end()
    f.end()
    f.end()
    f.start('allow-secure-notifications-on-lockscreen')
    f.boolean('value', True)
    f.end()
    f.end()
    data = f.finish()
    selected = {'allow', 'automatic', 'package', 'channel', 'channelGroup', 'allow-secure-notifications-on-lockscreen'}
    spans = {(offset, length) for name, offset, length in f.spans if name in selected}
    return data, spans


def negative_schema(artifact):
    for mutation in ('type', 'text', 'setting', 'identifier', 'claim', 'span'):
        wrong = copy.deepcopy(artifact)
        if mutation == 'type':
            wrong['type'] = 'mobile.permission_access'
        elif mutation == 'text':
            wrong['attributes']['notification_text'] = 'PRIVATE_NOTIFICATION_BODY'
        elif mutation == 'setting':
            wrong['attributes']['settings_raw']['authSecret'] = {'wire_type': 'int32', 'value': 'SECRET'}
        elif mutation == 'identifier':
            wrong['attributes']['package_name'] = 'a private contact@example.test'
        elif mutation == 'claim':
            wrong['attributes']['runtime_effectiveness'] = 'enabled'
        else:
            del wrong['provenance']['byte_length']
        assert not VALIDATOR.is_valid(wrong), 'negative schema check failed'


def validate(binary, path, fixture_spans=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_NONBLOCK)
    before = os.fstat(fd)
    process = None
    try:
        assert stat.S_ISREG(before.st_mode) and before.st_size <= MAX_INPUT, 'input size/type outside validation bound'
        source = bytearray()
        while True:
            chunk = os.read(fd, min(8192, MAX_INPUT + 1 - len(source)))
            if not chunk:
                break
            source.extend(chunk)
            assert len(source) <= MAX_INPUT, 'input grew beyond byte bound'
        assert len(source) == before.st_size and source[:4] == b'ABX\0', 'source snapshot/format mismatch'
        digest = hashlib.sha256(source).hexdigest()
        process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        expired = threading.Event()
        writer_failed = threading.Event()

        def terminate():
            expired.set()
            try:
                process.kill()
            except ProcessLookupError:
                pass

        def write():
            try:
                commands = [dict(type='start', protocol='postmortem.plugin/v1', run_id='policy-validation', config={'maxInputBytes': MAX_INPUT}),
                            dict(type='input', input_id='policy-validation', object_id='policy-source', staged_path=str(path), companions=[],
                                 metadata={'basename': 'notification_policy.xml', 'source_path': 'data/system/notification_policy.xml'}),
                            dict(type='finish')]
                for command in commands:
                    encoded = (json.dumps(command, separators=(',', ':')) + '\n').encode()
                    assert len(encoded) <= 65536
                    process.stdin.write(encoded)
                    process.stdin.flush()
            except BaseException:
                writer_failed.set()
            finally:
                try:
                    process.stdin.close()
                except OSError:
                    pass

        writer = threading.Thread(target=write, daemon=True)
        timer = threading.Timer(30, terminate)
        timer.daemon = True
        counts = collections.Counter()
        kinds = collections.Counter()
        raw_types = collections.Counter()
        packages = set()
        groups = set()
        group_refs = collections.Counter()
        seen = set()
        spans = set()
        complete = ready = 0
        timer.start()
        writer.start()
        try:
            for line in iter(lambda: process.stdout.readline(65537), b''):
                assert len(line) <= 65536 and line.endswith(b'\n'), 'oversized/truncated protocol frame'
                counts['framed_bytes'] += len(line)
                counts['max_frame_bytes'] = max(counts['max_frame_bytes'], len(line))
                assert counts['framed_bytes'] <= 256 * 1024 * 1024, 'global output bound exceeded'
                frame = json.loads(line)
                assert frame['type'] != 'error', 'worker error (private details withheld)'
                if frame['type'] == 'ready':
                    ready += 1
                    assert ready == 1
                elif frame['type'] == 'artifact':
                    assert ready == 1
                    a = frame['artifact']
                    assert VALIDATOR.is_valid(a), 'policy schema mismatch (private instance withheld)'
                    attrs, p = a['attributes'], a['provenance']
                    offset, length = p['byte_offset'], p['byte_length']
                    assert p['source_sha256'] == digest
                    assert p['source'] == attrs['source_path'] == 'data/system/notification_policy.xml'
                    assert attrs['source_object_id'] == 'policy-source'
                    assert 5 <= offset < offset + length <= len(source) and source[offset] == 0x32, 'source span mismatch'
                    spans.add((offset, length))
                    key = attrs['record_key_sha256']
                    assert key not in seen, 'duplicate observation key'
                    seen.add(key)
                    kind = attrs['record_kind']
                    kinds[kind] += 1
                    counts['artifacts'] += 1
                    counts['artifact_frame_bytes'] += len(line)
                    assert counts['artifacts'] <= 10000
                    counts['validated_package_contexts'] += attrs['package_name'] is not None
                    counts['validated_components'] += attrs['component_class'] is not None
                    counts['hash_only_channel_ids'] += attrs['channel_id_hash_only_sha256'] is not None
                    counts['hash_only_group_ids'] += attrs['group_id_hash_only_sha256'] is not None
                    counts['hash_only_rule_ids'] += attrs['rule_id_hash_only_sha256'] is not None
                    for value in attrs['settings_raw'].values():
                        raw_types[value['wire_type']] += 1
                        counts['typed_settings'] += 1
                    if kind == 'package':
                        assert attrs['package_record_key_sha256'] == key
                        packages.add(key)
                    if kind in ('channel', 'channel_group'):
                        assert attrs['package_record_key_sha256'] in packages, 'package context join mismatch'
                    if kind == 'channel_group' and attrs['group_id_hash_only_sha256']:
                        groups.add(attrs['group_id_hash_only_sha256'])
                    if kind == 'channel' and attrs['group_id_hash_only_sha256']:
                        group_refs[attrs['group_id_hash_only_sha256']] += 1
                    if fixture_spans is not None:
                        assert 'PRIVATE_' not in json.dumps(a), 'synthetic private sentinel escaped'
                        negative_schema(a)
                        if kind == 'global_allow':
                            assert 'alarms' not in attrs['settings_raw'], 'absent flag was invented'
                        if kind == 'automatic_rule':
                            assert attrs['settings_raw']['creationTime']['value'] == '9223372036854775807'
                            assert attrs['package_name'] == 'com.example.notify'
                            assert attrs['component_class'] == 'com.example.notify/.Provider'
                elif frame['type'] == 'complete':
                    complete += 1
                    stats = frame['stats']
                    assert stats['artifacts'] == counts['artifacts'] and stats['inputs'] == 1
                    assert not stats.get('partial') and not stats.get('cancelled') and stats.get('warnings', 0) == 0
                    assert stats['records'] == {'mobile.notification_policy': counts['artifacts']}
                elif frame['type'] == 'progress':
                    continue
                else:
                    raise AssertionError('unexpected protocol frame')
            assert not expired.is_set(), 'validation deadline expired'
            assert process.wait(timeout=5) == 0 and ready == complete == 1
            assert not writer_failed.is_set()
            if fixture_spans is not None:
                assert spans == fixture_spans, 'exact controlled fixture spans changed'
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
            timer.join(timeout=5)
            writer.join(timeout=5)
            process.stdout.close()
            assert not writer.is_alive() and not timer.is_alive(), 'cleanup deadline exceeded'
        after = os.fstat(fd)
        assert after.st_atime_ns == before.st_atime_ns, 'source atime changed'
        assert (after.st_size, after.st_mtime_ns, after.st_ctime_ns) == (before.st_size, before.st_mtime_ns, before.st_ctime_ns), 'source snapshot changed'
        counts['source_bytes'] = len(source)
        counts['resolved_group_links'] = sum(n for key, n in group_refs.items() if key in groups)
        counts['unresolved_group_links'] = sum(n for key, n in group_refs.items() if key not in groups)
        return {'counts': dict(counts), 'record_kinds': dict(kinds), 'raw_wire_types': dict(raw_types),
                'source_hash_and_span_checks': 'passed', 'no_atime_check': 'passed',
                'runtime_effectiveness': 'not_established', 'delivery_and_installation': 'not_established'}
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', type=Path, default=ROOT / 'target/debug/postmortem-android-analyzer')
    parser.add_argument('--corpus', type=Path)
    args = parser.parse_args()
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    manifest = json.loads((ROOT / 'technique.json').read_text())
    jsonschema.Draft202012Validator(json.loads((ROOT.parent / 'manifest.schema.json').read_text())).validate(manifest)
    assert manifest['id'] == 'org.postmortem.android.core'
    policy_selectors = [s for s in manifest['selectors'] if s.get('basename') == 'notification_policy.xml']
    assert len(policy_selectors) == 2 and all(s['maximumBytes'] == MAX_INPUT for s in policy_selectors)
    assert 'mobile.notification_policy' in manifest['outputs']
    data, spans = synthetic()
    with tempfile.TemporaryDirectory(prefix='postmortem-policy-fixture-') as folder:
        path = Path(folder) / 'notification_policy.xml'
        path.write_bytes(data)
        fixture = validate(args.binary, path, spans)
    output = {'manifest_schema': 'passed', 'artifact_schema': 'passed', 'synthetic': fixture}
    if args.corpus:
        output['original_abx_policy'] = validate(args.binary, args.corpus)
    print(json.dumps(output, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
