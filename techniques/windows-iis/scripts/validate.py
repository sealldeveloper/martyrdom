#!/usr/bin/env python3
"""Bounded counts-only protocol/schema/provenance validation; never API ingestion.
Requires Python jsonschema. Corpus paths have no built-in case-specific defaults.
"""
import argparse
import collections
import copy
import json
import os
from pathlib import Path
import queue
import stat
import subprocess
import threading

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / 'schemas/web.server_request.schema.json').read_text())
jsonschema.Draft202012Validator.check_schema(SCHEMA)
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
assert not VALIDATOR.is_valid({})
MAX_INPUT = 64 * 1024 * 1024
MAX_FRAME = 65536
MAX_FILES = 1024
MAX_TOTAL_INPUT = 512 * 1024 * 1024
MAX_ENTRIES = 10000
BUDGET = 256 * 1024 * 1024
RUN_ID = '01J00000000000000000000000:batch-000000'


class Evidence:
    """Open evidence and source-span cursor, bounded independently of plugin output."""
    def __init__(self, path, source_root, index, remaining_budget=MAX_TOTAL_INPUT):
        self.path = path
        self.source = path.relative_to(source_root).as_posix()
        assert len(self.source.encode()) <= 4096, 'source path exceeds bound'
        self.input_id = f'{RUN_ID}:{index}'
        self.object_id = f'{index:026d}'
        self.fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_NONBLOCK)
        self.cursor = None
        self.info = os.fstat(self.fd)
        self.counts = collections.Counter(files=1, bytes=self.info.st_size)
        self.complete = False
        self.offset = 0
        self.line_number = 0
        self.fields_line = 0
        self.fields_offset = 0
        self.raw_count = 0
        self.raw_fields = 0
        try:
            assert stat.S_ISREG(self.info.st_mode), 'input is not a regular file'
            assert self.info.st_size <= MAX_INPUT, 'input exceeds declared limit'
            assert self.info.st_size <= remaining_budget, 'aggregate validation input bound exceeded'
            scanned = 0
            with os.fdopen(os.dup(self.fd), 'rb') as stream:
                for number, line in enumerate(iter(lambda: stream.readline(MAX_FRAME + 1), b''), 1):
                    scanned += len(line)
                    assert scanned <= self.info.st_size, 'evidence grew during independent scan'
                    assert len(line) <= MAX_FRAME, 'input line exceeds bound'
                    content = line.removeprefix(b'\xef\xbb\xbf') if number == 1 else line
                    if content.startswith(b'#Fields:'):
                        self.raw_fields += 1
                    if content.strip() and not content.startswith(b'#'):
                        self.raw_count += 1
                        assert self.raw_count <= 100000, 'input row count exceeds bound'
            assert scanned == self.info.st_size, 'evidence shrank during independent scan'
            os.lseek(self.fd, 0, os.SEEK_SET)
            self.cursor = os.fdopen(os.dup(self.fd), 'rb')
        except BaseException:
            os.close(self.fd)
            raise

    def command(self):
        return dict(type='input', input_id=self.input_id, object_id=self.object_id,
                    staged_path=str(self.path), companions=[], metadata={'source_path': self.source})

    def artifact(self, artifact, wire_bytes):
        assert not self.complete, 'artifact after completion'
        assert VALIDATOR.is_valid(artifact), 'artifact schema mismatch (private instance withheld)'
        provenance = artifact['provenance']
        attributes = artifact['attributes']
        assert provenance['source'] == self.source, 'source path mismatch'
        assert provenance['sourceObjectId'] == self.object_id, 'object identity mismatch'
        target = provenance['byteOffset']
        assert target + provenance['byteLength'] <= self.info.st_size, 'source span exceeds input'
        assert target >= self.offset, 'duplicate or unordered source span'
        while True:
            offset = self.offset
            raw = self.cursor.readline(MAX_FRAME + 1)
            assert raw and len(raw) <= MAX_FRAME, 'invalid or oversized source span'
            self.offset += len(raw)
            self.line_number += 1
            content = raw.removeprefix(b'\xef\xbb\xbf') if self.line_number == 1 else raw
            if content.startswith(b'#Fields:'):
                self.fields_line, self.fields_offset = self.line_number, offset
            if offset == target:
                break
            assert self.offset <= target, 'span starts inside a source line'
        assert len(raw) == provenance['byteLength'], 'source byte length mismatch'
        assert provenance['lineNumber'] == self.line_number, 'source line number mismatch'
        assert provenance['locator'] == f'line:{self.line_number}', 'source locator mismatch'
        assert content.strip() and not content.startswith(b'#'), 'span is not a request row'
        assert attributes['fields_line'] == self.fields_line, 'active field line mismatch'
        assert attributes['fields_byte_offset'] == self.fields_offset, 'active field offset mismatch'
        self.counts.update(artifacts=1, artifact_frame_bytes=wire_bytes)
        self.counts['timestamps'] += artifact['timestamp'] is not None
        for key in ('cookie_present', 'authorization_present', 'query_present'):
            self.counts[key] += attributes[key]
        self.counts['retained_paths'] += attributes['uri_path']['value'] is not None
        self.counts['redacted_path_segments'] += attributes['uri_path'].get('redacted_segments', 0)
        self.counts['ua_products'] += len(attributes['user_agent']['products'])
        self.counts['retained_accounts'] += attributes['account']['value'] is not None
        self.counts['retained_cookies'] += attributes['cookie']['value'] is not None
        self.counts['retained_authorizations'] += attributes['authorization']['value'] is not None
        self.counts['unknown_columns'] += attributes['unknown_column_count']
        if self.path == ROOT / 'fixtures/changing.log.txt':
            negative_schema_checks(artifact)
        if self.path == ROOT / 'fixtures/display.log.txt':
            expected = ['GET 200 /admin/login.aspx',
                        '[method unavailable] [status unavailable] /token/RAW_AUTH_SENTINEL',
                        'GET 404 /bad%2FRAW_AUTH_SENTINEL',
                        '[method unavailable] [status unavailable] [path omitted]']
            assert attributes['title'] == attributes['value'] == expected[self.counts['artifacts'] - 1]
            assert attributes['uri_path']['redacted_segments'] == 0

    def completion(self, stats):
        assert not self.complete, 'duplicate completion'
        assert not stats.get('partial') and not stats.get('cancelled'), 'partial/cancelled completion'
        assert stats['artifacts'] == self.counts['artifacts'], 'artifact completion mismatch'
        assert stats['recordsSeen'] == self.raw_count, 'independent record count mismatch'
        assert stats['bytesScanned'] == self.info.st_size, 'independent byte count mismatch'
        assert stats['fieldDirectives'] == self.raw_fields, 'independent field count mismatch'
        assert stats['artifacts'] + stats['malformedRecords'] == self.raw_count, 'unaccounted request rows'
        self.counts.update(records=self.raw_count, malformed=stats['malformedRecords'],
                           field_directives=stats['fieldDirectives'], completions=1)
        self.complete = True

    def verify_stable(self):
        after = os.fstat(self.fd)
        assert after.st_atime_ns == self.info.st_atime_ns, 'access time changed'
        assert (after.st_size, after.st_mtime_ns, after.st_ctime_ns) == (
            self.info.st_size, self.info.st_mtime_ns, self.info.st_ctime_ns), 'evidence changed during validation'

    def close(self):
        if self.cursor is not None:
            self.cursor.close()
        os.close(self.fd)


def negative_schema_checks(artifact):
    for mutation in ('type', 'unknown_attr', 'span', 'title', 'value'):
        wrong = copy.deepcopy(artifact)
        if mutation == 'type':
            wrong['type'] = 'web.unknown'
        elif mutation == 'unknown_attr':
            wrong['attributes']['unknown_extra'] = 'SYNTHETIC_SECRET'
        elif mutation == 'span':
            del wrong['provenance']['byteOffset']
        elif mutation == 'title':
            wrong['attributes']['title'] = 'RAW_AUTH_SENTINEL'
        else:
            wrong['attributes']['value'] = 'GET 200 /' + 'x' * 512
        assert not VALIDATOR.is_valid(wrong), 'negative artifact schema check failed'


def protocol(binary, states, timeout):
    """One child, concurrent eager writer and bounded streaming stdout consumer."""
    assert 1 <= len(states) <= MAX_FILES, 'input count outside validation bound'
    process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    writer_errors = queue.Queue(maxsize=1)
    expired = threading.Event()

    def terminate():
        expired.set()
        try:
            process.kill()
        except ProcessLookupError:
            pass

    def write():
        try:
            commands = [dict(type='start', protocol='martyrdom.plugin/v1', run_id=RUN_ID,
                             config={'maxInputBytes': MAX_INPUT})]
            for command in commands:
                process.stdin.write((json.dumps(command, separators=(',', ':')) + '\n').encode())
                process.stdin.flush()
            for state in states:
                encoded = (json.dumps(state.command(), separators=(',', ':')) + '\n').encode()
                assert len(encoded) <= MAX_FRAME, 'input frame exceeds bound'
                process.stdin.write(encoded)
                process.stdin.flush()
            process.stdin.write(b'{"type":"finish"}\n')
            process.stdin.flush()
        except BaseException:
            writer_errors.put(True)
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass

    writer = threading.Thread(target=write, name='iis-validation-writer', daemon=True)
    timer = threading.Timer(timeout, terminate)
    timer.daemon = True
    counts = collections.Counter(processes=1)
    inputs = {state.input_id: state for state in states}
    ready = 0
    timer.start()
    writer.start()
    try:
        for line in iter(lambda: process.stdout.readline(MAX_FRAME + 1), b''):
            assert len(line) <= MAX_FRAME and line.endswith(b'\n'), 'oversized/truncated output frame'
            counts['frames'] += 1
            counts['framed_bytes'] += len(line)
            counts['max_frame_bytes'] = max(counts['max_frame_bytes'], len(line))
            assert counts['framed_bytes'] <= BUDGET, 'declared process output budget exceeded'
            frame = json.loads(line)
            kind = frame.get('type')
            assert kind != 'error', 'plugin error (private details withheld)'
            if kind == 'ready':
                ready += 1
                assert ready == 1, 'duplicate ready'
                assert frame['plugin_version'] == '0.1.0', 'unexpected plugin version'
                continue
            assert ready == 1, 'output before ready'
            state = inputs.get(frame.get('input_id'))
            assert state is not None, 'unknown input identity'
            if kind == 'artifact':
                state.artifact(frame['artifact'], len(line))
                counts['artifact_frame_bytes'] += len(line)
            elif kind == 'complete':
                state.completion(frame['stats'])
            else:
                raise AssertionError('unexpected protocol frame')
        assert not expired.is_set(), 'protocol validation deadline expired'
        assert process.wait(timeout=5) == 0, 'plugin process failed'
        assert ready == 1 and all(state.complete for state in states), 'missing input completion'
        for state in states:
            state.verify_stable()
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        timer.join(timeout=5)
        writer.join(timeout=5)
        process.stdout.close()
        assert not timer.is_alive(), 'deadline thread failed to stop after child cleanup'
        assert not writer.is_alive(), 'writer failed to stop after child cleanup'
    assert writer_errors.empty(), 'protocol writer failed'
    counts['output_budget_bytes'] = BUDGET
    counts['output_headroom_bytes'] = BUDGET - counts['framed_bytes']
    return counts


def run(binary, paths, source_root, timeout, single_process):
    total = collections.Counter()
    sites = collections.defaultdict(collections.Counter)
    wire = collections.Counter()
    states = []
    remaining_budget = MAX_TOTAL_INPUT
    try:
        for index, path in enumerate(paths):
            assert index < MAX_FILES, 'too many selected files'
            state = Evidence(path, source_root, index, remaining_budget)
            states.append(state)
            remaining_budget -= state.info.st_size
        assert states, 'no selected files'
        groups = [states] if single_process else ([state] for state in states)
        for group in groups:
            result = protocol(binary, group, timeout)
            maximum = max(wire['max_frame_bytes'], result['max_frame_bytes'])
            for key in ('processes', 'frames', 'framed_bytes', 'artifact_frame_bytes'):
                wire[key] += result[key]
            wire['max_frame_bytes'] = maximum
        for state in states:
            total.update(state.counts)
            sites[state.path.parent.name].update(state.counts)
    finally:
        for state in states:
            state.close()
    wire['per_process_budget_bytes'] = BUDGET
    if single_process:
        wire['single_process_headroom_bytes'] = BUDGET - wire['framed_bytes']
    return dict(total), {site: dict(counts) for site, counts in sites.items()}, dict(wire)


def names_noatime(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_DIRECTORY)
    try:
        names = []
        with os.scandir(fd) as entries:
            for entry in entries:
                assert len(names) < MAX_ENTRIES, 'directory entry validation bound exceeded'
                names.append(entry.name)
        return sorted(names)
    finally:
        os.close(fd)


def selected_logs(corpus):
    paths = []
    for name in names_noatime(corpus):
        directory = corpus / name
        if directory.is_symlink() or not directory.is_dir() or not name.upper().startswith('W3SVC'):
            continue
        for name in names_noatime(directory):
            path = directory / name
            if path.is_symlink() or not path.name.lower().startswith('u_ex') or path.suffix.lower() != '.log':
                continue
            assert len(paths) < MAX_FILES, 'too many selected corpus logs'
            paths.append(path)
    return paths


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', type=Path, default=ROOT / 'target/debug/martyrdom-windows-iis')
    parser.add_argument('--corpus', type=Path, help='explicit supplied LogFiles directory')
    parser.add_argument('--source-root', type=Path, help='source directory used by modeled API-relative provenance')
    parser.add_argument('--single-process', action='store_true', help='eagerly send all corpus inputs to ONE child')
    parser.add_argument('--timeout-seconds', type=int, default=120)
    args = parser.parse_args()
    assert 1 <= args.timeout_seconds <= 300, 'deadline outside validation bound'
    if args.single_process:
        assert args.corpus and args.source_root, 'single-process requires explicit corpus and source root'
    manifest = json.loads((ROOT / 'technique.json').read_text())
    jsonschema.Draft202012Validator(json.loads((ROOT.parent / 'manifest.schema.json').read_text())).validate(manifest)
    config_schema = json.loads((ROOT / 'schemas/config.schema.json').read_text())
    jsonschema.Draft202012Validator.check_schema(config_schema)
    assert manifest['limits']['maxOutputMb'] * 1024 * 1024 == BUDGET, 'manifest output budget mismatch'
    assert config_schema['properties']['maxOutputBytes']['maximum'] == BUDGET - 65536, 'config output budget mismatch'
    assert config_schema['properties']['maxOutputBytes']['default'] == BUDGET - 65536, 'config output default mismatch'
    output = {'manifest_schema': 'passed', 'artifact_schema': 'passed'}
    for name, expected, malformed in [('changing.log.txt', 4, 1), ('display.log.txt', 4, 0)]:
        counts, _, wire = run(args.binary, [ROOT / 'fixtures' / name], ROOT, args.timeout_seconds, True)
        assert counts['artifacts'] == expected and counts['malformed'] == malformed
        key = 'fixture' if name.startswith('changing') else 'display_fixture'
        output[key] = counts
        output[key + '_protocol'] = wire
    if args.corpus:
        counts, sites, wire = run(args.binary, selected_logs(args.corpus), args.source_root or args.corpus,
                                  args.timeout_seconds, args.single_process)
        output['corpus_totals'] = counts
        output['sites'] = sites
        output['corpus_protocol'] = wire
        output['corpus_mode'] = 'single-process' if args.single_process else 'per-file-processes'
        output['measurement'] = 'exact received wire bytes for this standalone run; synthetic API-shaped IDs; not an API ingestion'
    print(json.dumps(output, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
