#!/usr/bin/env python3
"""Counts-only explicit email-headers validation; no full-message/body reads.
Build email-headers first. Optional --original reads at most 65,537 prefix bytes
with mandatory no-atime, stopping exactly at the blank header separator.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import threading

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
DISPATCH = ROOT.parent / 'email-headers'
SCHEMA = json.loads((ROOT / 'schemas/email.message_headers.schema.json').read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA, format_checker=jsonschema.FormatChecker())
MAX_PREFIX = 65537


def independent_prefix(fd):
    prefix = bytearray()
    line_start = 0
    for _ in range(MAX_PREFIX):
        byte = os.read(fd, 1)
        assert byte, 'missing header separator'
        prefix.extend(byte)
        assert len(prefix) <= 65536, 'header byte cap exceeded'
        if byte == b'\n':
            line = bytes(prefix[line_start:])
            if line in (b'\n', b'\r\n'):
                return bytes(prefix)
            line_start = len(prefix)
    raise AssertionError('prefix bound exceeded')


def validate(binary, path, fixture=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOATIME | os.O_NOFOLLOW | os.O_NONBLOCK)
    before = os.fstat(fd)
    process = None
    try:
        assert stat.S_ISREG(before.st_mode) and before.st_size <= 268435456, 'unsupported source size/type'
        prefix = independent_prefix(fd)
        # No read beyond the separator and no whole-source hash.
        assert os.lseek(fd, 0, os.SEEK_CUR) == len(prefix), 'prefix reader crossed header span'
        process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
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
                commands = [dict(type='start', protocol='postmortem.plugin/v1',
                                 run_id='01J00000000000000000000000:batch-000000',
                                 config={'maxInputBytes': 268435456}),
                            dict(type='input', input_id='01J00000000000000000000000:batch-000000:0',
                                 object_id='01J00000000000000000000001', staged_path=str(path), companions=[],
                                 metadata={'source_path': 'validation/mail.eml'}), dict(type='finish')]
                for command in commands:
                    encoded = (json.dumps(command, separators=(',', ':')) + '\n').encode()
                    assert len(encoded) <= 65536, 'input frame bound exceeded'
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
        timer = threading.Timer(20, terminate)
        timer.daemon = True
        timer.start()
        writer.start()
        artifacts = completions = ready = wire = 0
        max_frame = 0
        retained = omitted = fields = 0
        try:
            for line in iter(lambda: process.stdout.readline(262145), b''):
                assert len(line) <= 262144 and line.endswith(b'\n'), 'oversized output frame'
                wire += len(line)
                max_frame = max(max_frame, len(line))
                assert wire <= 16 * 1024 * 1024, 'process output budget exceeded'
                frame = json.loads(line)
                assert frame['type'] != 'error', 'header-only parser error (details withheld)'
                if frame['type'] == 'ready':
                    ready += 1
                    assert ready == 1, 'duplicate ready'
                elif frame['type'] == 'artifact':
                    artifacts += 1
                    assert ready == 1 and artifacts == 1, 'unexpected artifact sequence/count'
                    artifact = frame['artifact']
                    assert VALIDATOR.is_valid(artifact), 'header-only schema mismatch (private instance withheld)'
                    a, p = artifact['attributes'], artifact['provenance']
                    assert a['header_bytes'] == a['read_prefix_bytes'] == p['byteLength'] == len(prefix)
                    assert a['source_size_bytes'] == before.st_size and p['byteOffset'] == 0
                    assert p['lineStart'] == 1 and p['lineEnd'] == prefix.count(b'\n')
                    assert p['locator'] == f'bytes:0-{len(prefix)};lines:1-{prefix.count(bytes([10]))}'
                    assert p['sourceObjectId'] == '01J00000000000000000000001'
                    assert p['source'] == 'validation/mail.eml'
                    assert a['header_prefix_sha256'] == hashlib.sha256(prefix).hexdigest(), 'header-only hash mismatch'
                    fields, retained, omitted = a['header_field_count'], len(a['retained_field_names']), a['omitted_field_count']
                    assert fields == retained + omitted
                    assert a['body_analysis']['status'] == a['attachment_analysis']['status'] == 'not_performed'
                    if fixture:
                        text = json.dumps(artifact)
                        for sentinel in ('RAW_AUTH_SENTINEL', 'RAW_TOKEN_SENTINEL', 'RAW_BOUNDARY_SENTINEL', 'BODY_MUST_NOT_BE_READ_OR_HASHED'):
                            assert sentinel not in text, 'synthetic raw sentinel escaped'
                        for mutation in ('type', 'auth', 'message_hash', 'body', 'span'):
                            wrong = copy.deepcopy(artifact)
                            if mutation == 'type':
                                wrong['type'] = 'email.message'
                            elif mutation == 'auth':
                                wrong['attributes']['authorization'] = 'SYNTHETIC_SECRET'
                            elif mutation == 'message_hash':
                                wrong['attributes']['message_sha256'] = '0' * 64
                            elif mutation == 'body':
                                wrong['attributes']['body_analysis']['status'] = 'complete'
                            else:
                                wrong['provenance']['byteOffset'] = 1
                            assert not VALIDATOR.is_valid(wrong), 'negative schema check failed'
                elif frame['type'] == 'complete':
                    completions += 1
                    stats = frame['stats']
                    assert stats['artifacts'] == stats['header_records'] == 1
                    assert stats['messages'] == stats['attachments'] == 0
                    assert stats['source_bytes'] == before.st_size and stats['read_prefix_bytes'] == len(prefix)
                    assert not stats.get('partial'), 'partial header-only completion'
                else:
                    raise AssertionError('unexpected protocol frame')
            assert not expired.is_set(), 'validation deadline expired'
            assert process.wait(timeout=5) == 0, 'header-only process failed'
            assert ready == artifacts == completions == 1, 'incomplete header-only protocol'
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
            timer.join(timeout=5)
            writer.join(timeout=5)
            process.stdout.close()
            assert not timer.is_alive() and not writer.is_alive(), 'validation cleanup failed'
        assert not writer_failed.is_set(), 'writer failed'
        after = os.fstat(fd)
        assert after.st_atime_ns == before.st_atime_ns, 'source atime changed'
        assert (after.st_size, after.st_mtime_ns, after.st_ctime_ns) == (before.st_size, before.st_mtime_ns, before.st_ctime_ns), 'source changed'
        return {'source_bytes': before.st_size, 'header_bytes': len(prefix), 'independent_read_prefix_bytes': len(prefix),
                'plugin_read_prefix_bytes': len(prefix), 'header_records': artifacts, 'full_messages': 0, 'attachments_analyzed': 0,
                'header_fields': fields, 'retained_fields': retained, 'omitted_fields': omitted,
                'framed_bytes': wire, 'max_frame_bytes': max_frame, 'header_hash_and_span_verified': True,
                'body_analysis': 'not_performed', 'attachment_analysis': 'not_performed', 'no_atime_check': 'passed'}
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', type=Path, default=DISPATCH / 'target/debug/postmortem-email-headers')
    parser.add_argument('--original', type=Path, help='optional explicit original EML; header prefix only, no body reads')
    args = parser.parse_args()
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    config = json.loads((ROOT / 'schemas/email.headers.config.schema.json').read_text())
    jsonschema.Draft202012Validator.check_schema(config)
    manifest = json.loads((DISPATCH / 'technique.json').read_text())
    jsonschema.Draft202012Validator(json.loads((ROOT.parent / 'manifest.schema.json').read_text())).validate(manifest)
    assert manifest['selectors'][0]['maximumBytes'] == config['properties']['maxInputBytes']['maximum'] == 268435456
    assert manifest['outputs'] == ['email.message_headers'] and manifest['limits']['maxOutputMb'] == 16
    normal = json.loads((ROOT / 'technique.json').read_text())
    assert all(s['maximumBytes'] == 134217728 for s in normal['selectors'])
    assert 'email.message_headers' not in normal['outputs']
    output = {'manifest_and_schema': 'passed', 'normal_full_parser_dispatch': 'unchanged',
              'synthetic': validate(args.binary, ROOT / 'tests/fixtures/headers-only.eml', True)}
    if args.original:
        output['original_header_prefix_only'] = validate(args.binary, args.original)
    print(json.dumps(output, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
