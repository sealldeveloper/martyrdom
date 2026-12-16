#!/usr/bin/env python3
"""Bounded, counts-only acceptance for one explicitly selected local module run.

Read-only by default: --run-id selects an existing run. --submit is the sole
opt-in POST path and performs a non-transactional duplicate preflight first.
The current API returns an analysis root job and a distinct technique child;
their relationship is verified against a fresh jobs response. A failed POST or
post-submit verification may already have created work: inspect existing runs,
never blindly retry --submit. This helper never retries its POST.
Only current artifacts of the exact selected type are inspected; counts are a
subset of a multi-output run, not a claim that every output type was verified.
Zero selected-run artifacts require explicit --expected-count 0.
Pagination follows nextCursor; each request also supplies its API-required bound
page number. A missing cursor never triggers numeric-only pagination.
No credentials, API bodies, artifact values, paths or opaque cursors are logged.
Reports are deterministic aggregates, installed atomically without overwriting.

Example (no submission):
  python3 scripts/verify_module_run.py --base-url http://127.0.0.1:3001 \
    --case-id CASE --source-id SOURCE --technique-id org.postmortem.linux.logs \
    --run-id RUN --artifact-type os.system_log_event --expected-count 384 \
    --report /new/explicit/report.json
"""
import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
import time
import urllib.parse


class VerificationError(Exception):
    """Only constant, non-sensitive error codes may cross the CLI boundary."""


TERMINAL = frozenset(('complete', 'failed', 'cancelled', 'skipped'))
PENDING = frozenset(('queued', 'running', 'pending', 'staging', 'analyzing', 'ingesting'))
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}\Z')
MAX_CURSOR = 8192


def require(condition, code):
    if not condition:
        raise VerificationError(code)


def identifier(value):
    return isinstance(value, str) and bool(ID.fullmatch(value))


def uint(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**64


def loopback_endpoint(base):
    try:
        parsed = urllib.parse.urlsplit(base)
        host = parsed.hostname
        address = ipaddress.ip_address(host or '')
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == 'https' else 80)
        require(parsed.scheme in ('http', 'https') and address.is_loopback,
                'LOOPBACK_LITERAL_REQUIRED')
        require(parsed.username is None and parsed.password is None
                and parsed.path in ('', '/') and not parsed.query and not parsed.fragment
                and 1 <= port <= 65535, 'INVALID_BASE_URL')
        return parsed.scheme, host, port
    except (ValueError, TypeError):
        raise VerificationError('INVALID_BASE_URL') from None


class LocalHTTP:
    """Direct literal-loopback HTTP: no proxies, redirects or authentication."""
    def __init__(self, base, deadline, max_response_bytes, request_timeout=5):
        self.scheme, self.host, self.port = loopback_endpoint(base)
        self.deadline = deadline
        self.max_response_bytes = max_response_bytes
        self.request_timeout = request_timeout

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, 'TIMEOUT')
        return remaining

    def request(self, method, path, body=None):
        require(method in ('GET', 'POST') and path.startswith('/')
                and not path.startswith('//'), 'INVALID_REQUEST')
        connection_type = http.client.HTTPSConnection if self.scheme == 'https' else http.client.HTTPConnection
        connection = connection_type(self.host, self.port,
                                     timeout=min(self.request_timeout, self.remaining()))
        watchdog = None
        try:
            connection.connect()
            transport = connection.sock
            # A socket's per-read timeout alone does not bound slow-drip headers.
            # Shutdown the captured transport at the absolute run deadline, even
            # if HTTPResponse has detached it from connection.sock.
            def expire():
                try:
                    transport.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            watchdog = threading.Timer(self.remaining(), expire)
            watchdog.daemon = True
            watchdog.start()
            encoded = None if body is None else json.dumps(body, separators=(',', ':')).encode()
            headers = {'Accept': 'application/json'}
            if encoded is not None:
                headers['Content-Type'] = 'application/json'
            connection.request(method, path, body=encoded, headers=headers)
            response = connection.getresponse()
            # Never consume/echo failure bodies or follow a redirect Location.
            require(200 <= response.status < 300, 'HTTP_STATUS_REJECTED')
            length = response.getheader('Content-Length')
            if length is not None:
                require(length.isdigit() and int(length) <= self.max_response_bytes,
                        'RESPONSE_BOUND')
            payload = bytearray()
            while True:
                remaining = self.remaining()
                if connection.sock is not None:
                    connection.sock.settimeout(min(self.request_timeout, remaining))
                chunk = response.read1(min(65536, self.max_response_bytes + 1 - len(payload)))
                if not chunk:
                    break
                payload.extend(chunk)
                require(len(payload) <= self.max_response_bytes, 'RESPONSE_BOUND')
            require(length is None or len(payload) == int(length), 'INCOMPLETE_HTTP_RESPONSE')
            try:
                return json.loads(payload.decode('utf-8'))
            except (ValueError, UnicodeError, RecursionError):
                raise VerificationError('INVALID_JSON_RESPONSE') from None
        except VerificationError:
            raise
        except (OSError, http.client.HTTPException, ValueError):
            code = 'TIMEOUT' if time.monotonic() >= self.deadline else 'HTTP_TRANSPORT_FAILURE'
            raise VerificationError(code) from None
        finally:
            if watchdog is not None:
                watchdog.cancel()
            connection.close()


def new_report_path(path):
    path = Path(path)
    require(path.name not in ('', '.', '..') and path.parent.is_dir(), 'INVALID_REPORT_PATH')
    require(not os.path.lexists(path), 'REPORT_EXISTS')
    return path


def atomic_report(path, report):
    """Hard-link a fully written same-directory temporary file, never replace."""
    payload = (json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode()
    fd = None
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix='.verify-module-run-', dir=path.parent)
        with os.fdopen(fd, 'wb') as stream:
            fd = None
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path, follow_symlinks=False)
    except FileExistsError:
        raise VerificationError('REPORT_EXISTS') from None
    except OSError:
        raise VerificationError('REPORT_WRITE_FAILED') from None
    finally:
        if fd is not None:
            os.close(fd)
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def scoped(record, args):
    require(isinstance(record, dict)
            and record.get('caseId') == args.case_id
            and record.get('dataSourceId') == args.source_id, 'SCOPE_MISMATCH')


def load_runs(client, source_path, args):
    rows = client.request('GET', source_path + '/technique-runs')
    require(isinstance(rows, list), 'INVALID_RUN_LIST')
    seen = set()
    for row in rows:
        scoped(row, args)
        require(identifier(row.get('id')) and row['id'] not in seen
                and identifier(row.get('techniqueId')), 'INVALID_RUN_LIST')
        seen.add(row['id'])
    return rows


def choose_run(rows, run_id, args):
    matches = [row for row in rows if row['id'] == run_id]
    require(len(matches) == 1, 'RUN_NOT_FOUND')
    run = matches[0]
    scoped(run, args)
    require(run.get('techniqueId') == args.technique_id, 'TECHNIQUE_MISMATCH')
    return run


def submission_child_job(client, case_path, submitted, run, args):
    """Verify the actual API root -> unique technique child -> run contract."""
    root = submitted['job']
    scoped(root, args)
    root_id, child_id = root.get('id'), run.get('jobId')
    require(identifier(root_id) and identifier(child_id) and root_id != child_id
            and 'parentJobId' in root and root['parentJobId'] is None
            and 'techniqueId' in root and root['techniqueId'] is None,
            'INVALID_SUBMISSION_RELATIONSHIP')
    jobs = client.request('GET', case_path + '/jobs')
    require(isinstance(jobs, list), 'INVALID_JOB_LIST')
    by_id = {}
    for job in jobs:
        require(isinstance(job, dict) and job.get('caseId') == args.case_id,
                'SCOPE_MISMATCH')
        job_id = job.get('id')
        require(identifier(job_id) and job_id not in by_id, 'INVALID_JOB_LIST')
        by_id[job_id] = job
    require(root_id in by_id and child_id in by_id, 'MISSING_SUBMISSION_JOB')
    durable_root, child = by_id[root_id], by_id[child_id]
    scoped(durable_root, args)
    scoped(child, args)
    require('parentJobId' in durable_root and durable_root['parentJobId'] is None
            and 'techniqueId' in durable_root and durable_root['techniqueId'] is None
            and child.get('parentJobId') == root_id
            and child.get('techniqueId') == args.technique_id,
            'INVALID_SUBMISSION_RELATIONSHIP')
    # This helper requested exactly one technique and requires one returned run;
    # additional children under that new root are therefore ambiguous, even when
    # they claim a different source or technique.
    candidates = [job for job in jobs if job.get('parentJobId') == root_id]
    require(len(candidates) == 1 and candidates[0]['id'] == child_id,
            'AMBIGUOUS_SUBMISSION_CHILD')
    return child_id


def complete_run(client, source_path, args, run_id, rows=None, expected_job_id=None):
    while True:
        client.remaining()
        run = choose_run(rows if rows is not None else load_runs(client, source_path, args), run_id, args)
        rows = None
        require(identifier(run.get('jobId')), 'INVALID_RUN_JOB')
        if expected_job_id is not None:
            require(run['jobId'] == expected_job_id, 'RUN_JOB_MISMATCH')
        status = run.get('status')
        if status == 'complete':
            require(uint(run.get('artifactCount')) and isinstance(run.get('completedAt'), str)
                    and bool(run['completedAt']), 'INVALID_COMPLETE_RUN')
            return run
        require(status in PENDING, 'RUN_NOT_SUCCESSFUL')
        time.sleep(min(args.poll_interval, client.remaining()))


def verify(args):
    # Validate all local inputs and the new report destination before any POST.
    for value in (args.case_id, args.source_id, args.technique_id, args.artifact_type):
        require(identifier(value), 'INVALID_IDENTIFIER')
    require(bool(args.submit) != bool(args.run_id), 'SELECT_RUN_OR_SUBMIT')
    if args.run_id:
        require(identifier(args.run_id), 'INVALID_IDENTIFIER')
    require(0 < args.timeout <= 3600 and 0 < args.poll_interval <= 10
            and 1 <= args.page_size <= 50 and 1 <= args.max_pages <= 10000
            and 1 <= args.max_artifacts <= 1000000
            and 1024 <= args.max_response_bytes <= 16 * 1024 * 1024, 'INVALID_BOUND')
    require(args.expected_count is None or
            (uint(args.expected_count) and args.expected_count <= args.max_artifacts), 'INVALID_EXPECTED_COUNT')
    report_path = new_report_path(args.report)
    client = LocalHTTP(args.base_url, time.monotonic() + args.timeout, args.max_response_bytes)
    case_path = '/cases/' + urllib.parse.quote(args.case_id, safe='')
    source_path = case_path + '/data-sources/' + urllib.parse.quote(args.source_id, safe='')
    case = client.request('GET', case_path)
    require(isinstance(case, dict) and case.get('id') == args.case_id, 'SCOPE_MISMATCH')
    sources = client.request('GET', case_path + '/data-sources')
    require(isinstance(sources, list), 'INVALID_SOURCE_LIST')
    selected_sources = [source for source in sources if isinstance(source, dict) and source.get('id') == args.source_id]
    require(len(selected_sources) == 1, 'SOURCE_NOT_FOUND')
    require(selected_sources[0].get('caseId') == args.case_id, 'SCOPE_MISMATCH')
    rows = load_runs(client, source_path, args)
    run_id = args.run_id
    submitted_child_id = None
    if args.submit:
        require(not any(row['techniqueId'] == args.technique_id
                        and row.get('status') not in TERMINAL for row in rows), 'DUPLICATE_ACTIVE_RUN')
        jobs = client.request('GET', case_path + '/jobs')
        require(isinstance(jobs, list), 'INVALID_JOB_LIST')
        for job in jobs:
            require(isinstance(job, dict) and job.get('caseId') == args.case_id, 'SCOPE_MISMATCH')
            require(not (job.get('dataSourceId') == args.source_id
                         and job.get('techniqueId') == args.technique_id
                         and job.get('status') not in TERMINAL), 'DUPLICATE_ACTIVE_RUN')
        submitted = client.request('POST', source_path + '/analysis-runs',
                                   {'techniqueIds': [args.technique_id]})
        require(isinstance(submitted, dict) and isinstance(submitted.get('techniqueRuns'), list), 'INVALID_SUBMISSION_RESPONSE')
        scoped(submitted.get('job'), args)
        new_runs = submitted['techniqueRuns']
        require(len(new_runs) == 1, 'INVALID_SUBMISSION_RESPONSE')
        run_id = new_runs[0].get('id') if isinstance(new_runs[0], dict) else None
        require(identifier(run_id), 'INVALID_SUBMISSION_RESPONSE')
        run = choose_run(new_runs, run_id, args)
        submitted_child_id = submission_child_job(client, case_path, submitted, run, args)
        rows = None
    run = complete_run(client, source_path, args, run_id, rows, submitted_child_id)
    selected = 0
    scanned = 0
    located = 0
    seen_ids = set()
    seen_cursors = set()
    cursor = None
    total = None
    watermark = None
    pages = 0
    while True:
        client.remaining()
        require(pages < args.max_pages, 'PAGE_BOUND')
        # The API binds each opaque cursor to its page number. This number is
        # validation metadata, never a substitute for following nextCursor.
        query = {'data_source_id': args.source_id, 'artifact_type': args.artifact_type,
                 'limit': args.page_size, 'page': pages + 1}
        if cursor is not None:
            query['cursor'] = cursor
        page = client.request('GET', case_path + '/artifacts?' + urllib.parse.urlencode(query))
        require(isinstance(page, dict) and isinstance(page.get('items'), list)
                and uint(page.get('total')) and uint(page.get('asOfWatermark')), 'INVALID_ARTIFACT_PAGE')
        pages += 1
        if total is None:
            total, watermark = page['total'], page['asOfWatermark']
            require(total <= args.max_artifacts, 'ARTIFACT_BOUND')
        require(page['total'] == total and page['asOfWatermark'] == watermark, 'UNSTABLE_ARTIFACT_SNAPSHOT')
        require(len(page['items']) <= args.page_size, 'INVALID_ARTIFACT_PAGE')
        for artifact in page['items']:
            require(isinstance(artifact, dict) and artifact.get('dataSourceId') == args.source_id
                    and artifact.get('type') == args.artifact_type
                    and artifact.get('caseId', args.case_id) == args.case_id, 'ARTIFACT_SCOPE_MISMATCH')
            artifact_id = artifact.get('id')
            require(identifier(artifact_id) and artifact_id not in seen_ids, 'INVALID_OR_DUPLICATE_ARTIFACT')
            seen_ids.add(artifact_id)
            scanned += 1
            require(scanned <= args.max_artifacts and scanned <= total, 'ARTIFACT_BOUND')
            provenance = artifact.get('provenance')
            require(isinstance(provenance, dict) and identifier(provenance.get('moduleRunId')),
                    'MISSING_MODULE_PROVENANCE')
            if provenance['moduleRunId'] == run_id:
                require(provenance.get('techniqueId') == args.technique_id, 'PROVENANCE_TECHNIQUE_MISMATCH')
                require(identifier(provenance.get('inputId')) and identifier(provenance.get('workerRunId'))
                        and isinstance(provenance.get('inputSourcePath'), str)
                        and 0 < len(provenance['inputSourcePath']) <= 32768, 'MISSING_INPUT_PROVENANCE')
                require('sourceFileId' in provenance, 'MISSING_INPUT_PROVENANCE')
                source_file = provenance['sourceFileId']
                require(source_file is None or identifier(source_file), 'INVALID_FILE_PROVENANCE')
                require(artifact.get('fileId') == source_file, 'FILE_PROVENANCE_MISMATCH')
                selected += 1
                located += source_file is not None
        cursor = page.get('nextCursor')
        if cursor is None:
            break
        require(isinstance(cursor, str) and 0 < len(cursor) <= MAX_CURSOR
                and cursor not in seen_cursors and bool(page['items'])
                and scanned < total, 'INVALID_OR_REPEATED_CURSOR')
        seen_cursors.add(cursor)
    require(scanned == total, 'INCOMPLETE_ARTIFACT_PAGINATION')
    require(selected <= run['artifactCount'], 'RUN_COUNT_MISMATCH')
    require(selected > 0 or args.expected_count == 0, 'NO_SELECTED_RUN_ARTIFACTS')
    if args.expected_count is not None:
        require(selected == args.expected_count, 'EXPECTED_COUNT_MISMATCH')
    final_run = complete_run(client, source_path, args, run_id, expected_job_id=run['jobId'])
    require(final_run['artifactCount'] == run['artifactCount']
            and final_run['completedAt'] == run['completedAt'], 'RUN_CHANGED')
    client.remaining()
    report = {
        'schemaVersion': '1', 'status': 'verified',
        'scope': 'selected-artifact-type-only-at-cursor-watermark',
        'caseId': args.case_id, 'sourceId': args.source_id,
        'techniqueId': args.technique_id, 'moduleRunId': run_id,
        'artifactType': args.artifact_type, 'submitted': bool(args.submit),
        'moduleRunArtifactCount': run['artifactCount'],
        'selectedRunArtifacts': selected, 'otherRunArtifacts': scanned - selected,
        'scannedArtifacts': scanned, 'pages': pages, 'asOfWatermark': watermark,
        'expectedCount': args.expected_count,
        'provenance': {'verifiedSelectedArtifacts': selected,
                       'selectedArtifactsWithSourceFile': located},
    }
    atomic_report(report_path, report)
    return report


def parser():
    result = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    result.add_argument('--base-url', required=True, help='HTTP(S) literal loopback IP; hostnames/proxies/redirects are not supported')
    result.add_argument('--case-id', required=True)
    result.add_argument('--source-id', required=True)
    result.add_argument('--technique-id', required=True)
    mode = result.add_mutually_exclusive_group(required=True)
    mode.add_argument('--run-id', help='Read-only selection of an existing module run')
    mode.add_argument('--submit', action='store_true', help='Explicit opt-in to one analysis POST after duplicate preflight (not a transaction lock)')
    result.add_argument('--artifact-type', required=True)
    result.add_argument('--expected-count', type=int)
    result.add_argument('--report', type=Path, required=True, help='New report path; never overwritten, no report is written on verification failure')
    result.add_argument('--timeout', type=float, default=60)
    result.add_argument('--poll-interval', type=float, default=.25)
    result.add_argument('--page-size', type=int, default=10)
    result.add_argument('--max-pages', type=int, default=1000)
    result.add_argument('--max-artifacts', type=int, default=100000)
    result.add_argument('--max-response-bytes', type=int, default=8*1024*1024)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        report = verify(args)
    except VerificationError as error:
        print('verify_module_run: ' + str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print('verify_module_run: LOCAL_OR_RESPONSE_FAILURE', file=sys.stderr)
        return 1
    print(json.dumps({'status': 'verified', 'selectedArtifacts': report['selectedRunArtifacts'],
                      'scannedArtifacts': report['scannedArtifacts']}, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
