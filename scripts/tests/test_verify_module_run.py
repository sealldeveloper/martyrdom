"""Synthetic/mock HTTP tests only; never contact a real API or submit jobs."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse

SCRIPT = Path(__file__).resolve().parents[1] / 'verify_module_run.py'
SPEC = importlib.util.spec_from_file_location('verify_module_run', SCRIPT)
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)

CASE = 'case-1'
SOURCE = 'source-1'
TECHNIQUE = 'org.postmortem.synthetic'
RUN = 'run-1'
TYPE = 'os.system_log_event'
CURSOR = 'opaque:+/=?PRIVATE_CURSOR'


def run_record(status='complete'):
    return {'id': RUN, 'caseId': CASE, 'dataSourceId': SOURCE, 'jobId': 'job-child',
            'techniqueId': TECHNIQUE, 'status': status, 'artifactCount': 2,
            'completedAt': '2026-01-01T00:00:00Z', 'error': 'PRIVATE_FAILURE_BODY'}


def root_job():
    return {'id': 'job-root', 'caseId': CASE, 'dataSourceId': SOURCE,
            'techniqueId': None, 'parentJobId': None, 'status': 'queued'}


def child_job():
    return {'id': 'job-child', 'caseId': CASE, 'dataSourceId': SOURCE,
            'techniqueId': TECHNIQUE, 'parentJobId': 'job-root', 'status': 'queued'}


def artifact(identity, run=RUN):
    return {'id': identity, 'dataSourceId': SOURCE, 'type': TYPE, 'fileId': 'file-1',
            'title': 'PRIVATE_TITLE', 'value': 'PRIVATE_VALUE',
            'details': {'attributes': {'password': 'PRIVATE_SECRET_BODY'}},
            'provenance': {'moduleRunId': run, 'techniqueId': TECHNIQUE,
                           'inputId': 'run-1:batch-000001:0', 'workerRunId': 'run-1:batch-000001',
                           'inputSourcePath': '/PRIVATE_EVIDENCE_PATH', 'sourceFileId': 'file-1'}}


class FakeAPI:
    def __init__(self):
        self.calls = []
        self.run = run_record()
        self.statuses = []
        self.extra_runs = []
        self.jobs = []
        self.submission_jobs = [root_job(), child_job()]
        self.sources = [{'id': SOURCE, 'caseId': CASE, 'path': 'PRIVATE_SOURCE_PATH'}]
        self.case = {'id': CASE, 'name': 'PRIVATE_CASE_NAME'}
        self.submitted = False
        self.before_submit_runs = None
        self.post_override = None
        self.pages = {
            None: {'items': [artifact('a-1'), artifact('other', 'run-other')],
                   'total': 3, 'nextCursor': CURSOR, 'asOfWatermark': 42},
            CURSOR: {'items': [artifact('a-2')], 'total': 3,
                     'nextCursor': None, 'asOfWatermark': 42},
        }
        self.cursor_pages = {None: 1, CURSOR: 2}
        self.run_loads = 0
        self.change_final_count = False

    def request(self, method, path, body=None):
        self.calls.append((method, path, copy.deepcopy(body)))
        parsed = urllib.parse.urlsplit(path)
        query = urllib.parse.parse_qs(parsed.query)
        if method == 'GET' and parsed.path == '/cases/' + CASE:
            return copy.deepcopy(self.case)
        if method == 'GET' and parsed.path == '/cases/' + CASE + '/data-sources':
            return copy.deepcopy(self.sources)
        if method == 'GET' and parsed.path.endswith('/technique-runs'):
            self.run_loads += 1
            if self.before_submit_runs is not None and not self.submitted:
                return copy.deepcopy(self.before_submit_runs)
            row = copy.deepcopy(self.run)
            if self.statuses:
                row['status'] = self.statuses.pop(0)
            if self.change_final_count and self.run_loads > 1:
                row['artifactCount'] += 1
            return [row] + copy.deepcopy(self.extra_runs)
        if method == 'GET' and parsed.path == '/cases/' + CASE + '/jobs':
            return copy.deepcopy(self.jobs + self.submission_jobs if self.submitted else self.jobs)
        if method == 'POST' and parsed.path.endswith('/analysis-runs'):
            assert body == {'techniqueIds': [TECHNIQUE]}
            self.submitted = True
            if self.post_override is not None:
                return copy.deepcopy(self.post_override)
            return {'job': root_job(), 'techniqueRuns': [run_record('queued')]}
        if method == 'GET' and parsed.path == '/cases/' + CASE + '/artifacts':
            assert 'page_size' not in query
            cursor = query.get('cursor', [None])[0]
            # Match the API's cursor.page == requested page contract: neither a
            # cursor with default page 1 nor numeric-only page 2 is sufficient.
            assert query.get('page') == [str(self.cursor_pages[cursor])]
            assert query['data_source_id'] == [SOURCE]
            assert query['artifact_type'] == [TYPE]
            assert query['limit'] == ['2']
            return copy.deepcopy(self.pages[cursor])
        raise AssertionError('Unexpected mock request')


class FakeClient:
    def __init__(self, api, base, deadline, max_response_bytes):
        verify.loopback_endpoint(base)
        self.api, self.deadline = api, deadline

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        verify.require(remaining > 0, 'TIMEOUT')
        return remaining

    def request(self, method, path, body=None):
        self.remaining()
        return self.api.request(method, path, body)


class ModuleRunTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.report = Path(self.directory.name) / 'new-report.json'
        self.api = FakeAPI()

    def arguments(self, *extra):
        mode = ['--submit'] if '--submit' in extra else ['--run-id', RUN]
        extra = [value for value in extra if value != '--submit']
        return ['--base-url', 'http://127.0.0.1:3001', '--case-id', CASE,
                '--source-id', SOURCE, '--technique-id', TECHNIQUE,
                '--artifact-type', TYPE, '--report', str(self.report),
                '--page-size', '2', '--poll-interval', '.001', *mode, *extra]

    def cli(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        factory = lambda base, deadline, max_bytes: FakeClient(self.api, base, deadline, max_bytes)
        with mock.patch.object(verify, 'LocalHTTP', side_effect=factory), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = verify.main(self.arguments(*extra))
        return code, out.getvalue(), err.getvalue()

    def assert_failure(self, *extra, code=None):
        result, out, err = self.cli(*extra)
        self.assertEqual(result, 1)
        self.assertEqual(out, '')
        self.assertNotIn('PRIVATE', err)
        self.assertNotIn('password', err)
        self.assertFalse(self.report.exists())
        if code:
            self.assertIn(code, err)
        return err

    def test_read_only_cursor_contract_counts_provenance_and_redacted_deterministic_report(self):
        code, out, err = self.cli('--expected-count', '2')
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(json.loads(out), {'status': 'verified', 'selectedArtifacts': 2, 'scannedArtifacts': 3})
        report = json.loads(self.report.read_text())
        self.assertEqual(report['moduleRunId'], RUN)
        self.assertEqual(report['selectedRunArtifacts'], 2)
        self.assertEqual(report['otherRunArtifacts'], 1)
        self.assertEqual(report['pages'], 2)
        self.assertEqual(report['asOfWatermark'], 42)
        self.assertEqual(report['provenance']['verifiedSelectedArtifacts'], 2)
        self.assertEqual(report['scope'], 'selected-artifact-type-only-at-cursor-watermark')
        self.assertTrue(all(call[0] == 'GET' for call in self.api.calls))
        self.assertNotIn('PRIVATE', self.report.read_text())
        self.assertNotIn('password', self.report.read_text())
        first = self.report.read_bytes()
        self.report = self.report.with_name('second-report.json')
        self.assertEqual(self.cli('--expected-count', '2')[0], 0)
        self.assertEqual(self.report.read_bytes(), first)
        artifact_calls = [path for method, path, body in self.api.calls if '/artifacts?' in path]
        for index, path in enumerate(artifact_calls[:2], start=1):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            self.assertEqual(query['page'], [str(index)])
            if index == 1:
                self.assertNotIn('cursor', query)
            else:
                self.assertEqual(query['cursor'], [CURSOR])

    def test_mock_enforces_api_cursor_page_binding_not_numeric_only_pagination(self):
        query = {'data_source_id': SOURCE, 'artifact_type': TYPE, 'limit': '2'}
        for invalid in ({'cursor': CURSOR}, {'cursor': CURSOR, 'page': '1'}, {'page': '2'}):
            with self.subTest(invalid=invalid), self.assertRaises(AssertionError):
                self.api.request('GET', '/cases/' + CASE + '/artifacts?' + urllib.parse.urlencode({**query, **invalid}))
        valid = {**query, 'page': '2', 'cursor': CURSOR}
        response = self.api.request('GET', '/cases/' + CASE + '/artifacts?' + urllib.parse.urlencode(valid))
        self.assertEqual(response['items'][0]['id'], 'a-2')

    def test_three_pages_follow_each_opaque_cursor_with_its_bound_page_number(self):
        third_cursor = 'opaque-third:+/='
        self.api.pages[None]['total'] = 4
        self.api.pages[CURSOR].update(total=4, nextCursor=third_cursor)
        self.api.pages[third_cursor] = {'items': [artifact('a-3')], 'total': 4,
                                        'nextCursor': None, 'asOfWatermark': 42}
        self.api.cursor_pages[third_cursor] = 3
        self.api.run['artifactCount'] = 3
        self.assertEqual(self.cli('--expected-count', '3')[0], 0)
        queries = [urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
                   for _, path, _ in self.api.calls if '/artifacts?' in path]
        self.assertEqual([query['page'] for query in queries], [['1'], ['2'], ['3']])
        self.assertNotIn('cursor', queries[0])
        self.assertEqual(queries[1]['cursor'], [CURSOR])
        self.assertEqual(queries[2]['cursor'], [third_cursor])
        self.assertEqual(json.loads(self.report.read_text())['pages'], 3)

    def test_pending_is_polled_read_only_until_complete(self):
        self.api.statuses = ['queued', 'running', 'complete']
        self.assertEqual(self.cli()[0], 0)
        self.assertGreaterEqual(self.api.run_loads, 4)
        self.assertTrue(all(method == 'GET' for method, _, _ in self.api.calls))

    def test_pending_timeout_writes_no_report(self):
        self.api.run['status'] = 'running'
        self.assert_failure('--timeout', '.01', code='TIMEOUT')

    def test_failed_cancelled_skipped_and_unknown_runs_never_look_complete(self):
        for status in ('failed', 'cancelled', 'skipped', 'unknown'):
            with self.subTest(status=status):
                self.api.run['status'] = status
                self.assert_failure(code='RUN_NOT_SUCCESSFUL')
        self.assertTrue(all(method == 'GET' for method, _, _ in self.api.calls))

    def test_zero_selected_rows_require_an_explicit_zero_expectation(self):
        self.api.pages[None] = {'items': [artifact('other', 'run-other')], 'total': 1,
                                'nextCursor': None, 'asOfWatermark': 42}
        self.assert_failure(code='NO_SELECTED_RUN_ARTIFACTS')
        self.assertEqual(self.cli('--expected-count', '0')[0], 0)
        self.assertEqual(json.loads(self.report.read_text())['selectedRunArtifacts'], 0)

    def test_null_source_file_provenance_is_valid_when_artifact_file_is_null(self):
        for page in self.api.pages.values():
            for row in page['items']:
                row['fileId'] = None
                row['provenance']['sourceFileId'] = None
        self.assertEqual(self.cli()[0], 0)
        report = json.loads(self.report.read_text())
        self.assertEqual(report['provenance']['selectedArtifactsWithSourceFile'], 0)

    def test_expected_count_and_final_run_changes_are_rejected(self):
        self.assert_failure('--expected-count', '3', code='EXPECTED_COUNT_MISMATCH')
        self.api = FakeAPI()
        self.api.change_final_count = True
        self.assert_failure(code='RUN_CHANGED')

    def test_case_source_run_technique_and_artifact_scope_mismatches(self):
        mutations = [
            lambda api: api.case.update(id='case-other'),
            lambda api: api.sources[0].update(caseId='case-other'),
            lambda api: api.run.update(caseId='case-other'),
            lambda api: api.run.update(dataSourceId='source-other'),
            lambda api: api.run.update(techniqueId='org.other'),
            lambda api: api.pages[None]['items'][0].update(dataSourceId='source-other'),
            lambda api: api.pages[None]['items'][0].update(caseId='case-other'),
            lambda api: api.pages[None]['items'][0].update(type='os.other'),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.api = FakeAPI()
                mutate(self.api)
                self.assert_failure()

    def test_explicit_submission_is_one_post_after_preflight(self):
        self.api.before_submit_runs = []
        code, _, err = self.cli('--submit', '--expected-count', '2')
        self.assertEqual((code, err), (0, ''))
        methods = [method for method, _, _ in self.api.calls]
        self.assertEqual(methods.count('POST'), 1)
        post = methods.index('POST')
        self.assertTrue(any(path.endswith('/technique-runs') for _, path, _ in self.api.calls[:post]))
        self.assertTrue(any(path.endswith('/jobs') for _, path, _ in self.api.calls[:post]))
        self.assertTrue(any(path.endswith('/jobs') for _, path, _ in self.api.calls[post+1:]))
        self.assertTrue(json.loads(self.report.read_text())['submitted'])

    def test_active_or_unrecognized_duplicate_run_blocks_post(self):
        for status in ('queued', 'running', 'unknown'):
            with self.subTest(status=status):
                self.api = FakeAPI()
                self.api.run['status'] = status
                self.assert_failure('--submit', code='DUPLICATE_ACTIVE_RUN')
                self.assertTrue(all(method == 'GET' for method, _, _ in self.api.calls))

    def test_active_duplicate_job_blocks_post_but_other_technique_does_not(self):
        self.api.before_submit_runs = []
        self.api.jobs = [{'id': 'job-other', 'caseId': CASE, 'dataSourceId': SOURCE,
                          'techniqueId': TECHNIQUE, 'status': 'running'}]
        self.assert_failure('--submit', code='DUPLICATE_ACTIVE_RUN')
        self.assertTrue(all(method == 'GET' for method, _, _ in self.api.calls))
        self.api.jobs[0]['techniqueId'] = 'org.other'
        self.assertEqual(self.cli('--submit')[0], 0)

    def test_submission_response_scope_is_checked(self):
        self.api.before_submit_runs = []
        self.api.post_override = {'job': {'id': 'job-1', 'caseId': 'wrong', 'dataSourceId': SOURCE},
                                  'techniqueRuns': [run_record()]}
        self.assert_failure('--submit', code='SCOPE_MISMATCH')
        self.assertEqual(sum(method == 'POST' for method, _, _ in self.api.calls), 1)

    def test_submission_requires_exact_unique_root_child_relationship(self):
        def missing_root(api):
            api.submission_jobs.pop(0)
        def missing_child(api):
            api.submission_jobs.pop(1)
        def duplicate_child(api):
            api.submission_jobs.append(child_job())
        def extra_child(api):
            row = child_job()
            row['id'] = 'child-extra'
            api.submission_jobs.append(row)
        def other_technique_child(api):
            extra_child(api)
            api.submission_jobs[-1]['techniqueId'] = 'org.other'
        def other_source_child(api):
            extra_child(api)
            api.submission_jobs[-1]['dataSourceId'] = 'source-other'
        mutations = [
            missing_root, missing_child, duplicate_child, extra_child,
            other_technique_child, other_source_child,
            lambda api: api.submission_jobs[1].update(parentJobId='wrong-root'),
            lambda api: api.submission_jobs[1].update(techniqueId='org.other'),
            lambda api: api.submission_jobs[1].update(caseId='case-other'),
            lambda api: api.submission_jobs[1].update(dataSourceId='source-other'),
            lambda api: api.submission_jobs[0].update(parentJobId='not-a-root'),
            lambda api: api.submission_jobs[0].update(techniqueId=TECHNIQUE),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.api = FakeAPI()
                self.api.before_submit_runs = []
                mutate(self.api)
                self.assert_failure('--submit')
                self.assertEqual(sum(method == 'POST' for method, _, _ in self.api.calls), 1)
                self.assertFalse(any('/artifacts?' in path for _, path, _ in self.api.calls))

    def test_direct_root_run_is_rejected_by_current_analysis_api_contract(self):
        # create_analysis_run always returns a parent root with techniqueId=null
        # and distinct per-technique children; a directly root-bound run is not
        # a legal variant of that endpoint, even for one selected technique.
        self.api.before_submit_runs = []
        direct = run_record('queued')
        direct['jobId'] = 'job-root'
        self.api.post_override = {'job': root_job(), 'techniqueRuns': [direct]}
        self.assert_failure('--submit', code='INVALID_SUBMISSION_RELATIONSHIP')
        self.assertEqual(sum(method == 'POST' for method, _, _ in self.api.calls), 1)

    def test_durable_module_run_must_match_submitted_run_and_child_job(self):
        for mutate, error in [
            (lambda api: api.run.update(jobId='wrong-child'), 'RUN_JOB_MISMATCH'),
            (lambda api: api.run.update(id='different-run'), 'RUN_NOT_FOUND'),
            (lambda api: api.run.update(techniqueId='org.other'), 'TECHNIQUE_MISMATCH'),
        ]:
            with self.subTest(error=error):
                self.api = FakeAPI()
                self.api.before_submit_runs = []
                mutate(self.api)
                self.assert_failure('--submit', code=error)
                self.assertEqual(sum(method == 'POST' for method, _, _ in self.api.calls), 1)
                self.assertFalse(any('/artifacts?' in path for _, path, _ in self.api.calls))

    def test_cursor_errors_unstable_snapshot_and_duplicate_rows(self):
        def repeated(api):
            api.pages[None]['total'] = 5
            api.pages[CURSOR]['total'] = 5
            api.pages[CURSOR]['nextCursor'] = CURSOR
        mutations = [repeated,
                     lambda api: api.pages[None].update(nextCursor=None),
                     lambda api: api.pages[CURSOR].update(asOfWatermark=43),
                     lambda api: api.pages[CURSOR]['items'][0].update(id='a-1')]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.api = FakeAPI()
                mutate(self.api)
                self.assert_failure()

    def test_page_and_artifact_bounds(self):
        self.assert_failure('--max-pages', '1', code='PAGE_BOUND')
        self.api = FakeAPI()
        self.assert_failure('--max-artifacts', '2', code='ARTIFACT_BOUND')

    def test_chosen_run_provenance_fields_must_match(self):
        mutations = [
            lambda p: p.update(techniqueId='org.other'),
            lambda p: p.pop('inputId'),
            lambda p: p.pop('moduleRunId'),
            lambda p: p.pop('sourceFileId'),
            lambda p: p.update(sourceFileId='wrong-file'),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.api = FakeAPI()
                mutate(self.api.pages[None]['items'][0]['provenance'])
                self.assert_failure()

    def test_existing_report_blocks_even_explicit_submission_before_http(self):
        self.report.write_text('do not overwrite')
        result, out, err = self.cli('--submit')
        self.assertEqual(result, 1)
        self.assertIn('REPORT_EXISTS', err)
        self.assertEqual(out, '')
        self.assertEqual(self.report.read_text(), 'do not overwrite')
        self.assertEqual(self.api.calls, [])


class EndpointAndReportTests(unittest.TestCase):
    def test_only_literal_loopback_endpoints_without_credentials_or_paths(self):
        for base in ('http://127.0.0.1:3001', 'https://[::1]:443', 'http://127.2.3.4'):
            self.assertTrue(verify.loopback_endpoint(base))
        for base in ('http://localhost:3001', 'http://example.com', 'http://192.0.2.1',
                     'http://0.0.0.0', 'http://127.0.0.1.evil', 'http://user:secret@127.0.0.1',
                     'http://127.0.0.1/path', 'http://127.0.0.1?q=secret', 'http://127.0.0.1#secret',
                     'file:///tmp/a', 'http://127.0.0.1:0', 'http://127.0.0.1:99999'):
            with self.subTest(base=base), self.assertRaises(verify.VerificationError):
                verify.loopback_endpoint(base)

    def test_atomic_new_report_no_overwrite_and_cleanup_on_link_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.json'
            verify.atomic_report(path, {'count': 2, 'status': 'verified'})
            original = path.read_bytes()
            with self.assertRaises(verify.VerificationError):
                verify.atomic_report(path, {'count': 3})
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(Path(directory).iterdir()), [path])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with mock.patch.object(verify.os, 'link', side_effect=OSError('PRIVATE_FAILURE_BODY')):
                with self.assertRaises(verify.VerificationError):
                    verify.atomic_report(Path(directory) / 'absent.json', {'count': 4})
            self.assertEqual(list(Path(directory).iterdir()), [path])

    def test_atomic_report_race_does_not_replace_competing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.json'
            original_link = verify.os.link
            def race(source, destination, **kwargs):
                path.write_text('competitor')
                return original_link(source, destination, **kwargs)
            with mock.patch.object(verify.os, 'link', side_effect=race):
                with self.assertRaises(verify.VerificationError):
                    verify.atomic_report(path, {'count': 2})
            self.assertEqual(path.read_text(), 'competitor')
            self.assertEqual(list(Path(directory).iterdir()), [path])


class MockSocket:
    def __init__(self):
        self.expired = threading.Event()
    def settimeout(self, value):
        pass
    def shutdown(self, how):
        self.expired.set()


class MockResponse:
    def __init__(self, status=200, payload=b'{}', length=None):
        self.status, self.payload = status, payload
        self.length = length
        self.reads = 0
    def getheader(self, name):
        if name == 'Content-Length':
            return self.length
        return None
    def read1(self, size):
        self.reads += 1
        result, self.payload = self.payload[:size], self.payload[size:]
        return result


class MockConnection:
    def __init__(self, response, slow_headers=False):
        self.sock = MockSocket()
        self.response = response
        self.slow_headers = slow_headers
        self.requests = []
        self.closed = False
    def connect(self):
        pass
    def request(self, method, path, body=None, headers=None):
        self.requests.append((method, path))
    def getresponse(self):
        if self.slow_headers:
            if not self.sock.expired.wait(1):
                raise AssertionError('absolute deadline failed to interrupt headers')
            raise verify.http.client.HTTPException('PRIVATE_FAILURE_BODY')
        return self.response
    def close(self):
        self.closed = True


class HTTPBoundaryTests(unittest.TestCase):
    def client(self, timeout=1, max_bytes=1024):
        return verify.LocalHTTP('http://127.0.0.1:3001', time.monotonic()+timeout, max_bytes)

    def test_http_failure_and_redirect_bodies_are_not_read_or_exposed(self):
        for status in (302, 401, 422, 500):
            response = MockResponse(status, b'PRIVATE_FAILURE_BODY')
            connection = MockConnection(response)
            with mock.patch.object(verify.http.client, 'HTTPConnection', return_value=connection):
                with self.assertRaises(verify.VerificationError) as error:
                    self.client().request('GET', '/cases/case-1')
            self.assertEqual(str(error.exception), 'HTTP_STATUS_REJECTED')
            self.assertEqual(response.reads, 0)
            self.assertEqual(connection.requests, [('GET', '/cases/case-1')])
            self.assertTrue(connection.closed)

    def test_response_bounds_invalid_json_and_incomplete_bodies(self):
        cases = [(MockResponse(payload=b'x'*1025), 'RESPONSE_BOUND'),
                 (MockResponse(payload=b'{}', length='1025'), 'RESPONSE_BOUND'),
                 (MockResponse(payload=b'PRIVATE_FAILURE_BODY'), 'INVALID_JSON_RESPONSE'),
                 (MockResponse(payload=b'{}', length='20'), 'INCOMPLETE_HTTP_RESPONSE')]
        for response, code in cases:
            connection = MockConnection(response)
            with mock.patch.object(verify.http.client, 'HTTPConnection', return_value=connection):
                with self.assertRaises(verify.VerificationError) as error:
                    self.client().request('GET', '/cases/case-1')
            self.assertEqual(str(error.exception), code)
            self.assertNotIn('PRIVATE', str(error.exception))

    def test_absolute_deadline_interrupts_slow_headers(self):
        connection = MockConnection(MockResponse(), slow_headers=True)
        started = time.monotonic()
        with mock.patch.object(verify.http.client, 'HTTPConnection', return_value=connection):
            with self.assertRaises(verify.VerificationError) as error:
                self.client(timeout=.02).request('GET', '/cases/case-1')
        self.assertEqual(str(error.exception), 'TIMEOUT')
        self.assertLess(time.monotonic()-started, 1)
        self.assertTrue(connection.closed)


if __name__ == '__main__':
    unittest.main()
