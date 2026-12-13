#!/usr/bin/env python3
"""Synthetic standalone-validator regressions; no corpus or API access."""
import os
from pathlib import Path
import tempfile
import time
import unittest

import validate

BINARY = Path(os.environ.get('IIS_VALIDATION_BINARY', str(validate.ROOT / 'target/debug/postmortem-windows-iis')))


class ValidatorTests(unittest.TestCase):
    def source(self, root, index=0):
        path = root / f'u_ex{index}.txt'
        path.write_bytes(b'#Fields: date time cs-method cs-uri-stem sc-status\n2026-01-02 03:04:05 GET /safe.aspx 200\n')
        return path

    def mock(self, root, body):
        path = root / 'mock-plugin'
        path.write_text('#!/usr/bin/env python3\n' + body)
        path.chmod(0o700)
        return path

    def test_single_process_exact_wire_counts_and_all_completions(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            paths = [self.source(root, i) for i in range(96)]
            counts, _, wire = validate.run(BINARY, paths, root, 15, True)
            self.assertEqual(counts['artifacts'], 96)
            self.assertEqual(counts['completions'], 96)
            self.assertEqual(counts['records'], 96)
            self.assertEqual(wire['processes'], 1)
            self.assertEqual(wire['frames'], 193)
            self.assertEqual(wire['artifact_frame_bytes'], counts['artifact_frame_bytes'])
            self.assertGreater(wire['framed_bytes'], wire['artifact_frame_bytes'])
            self.assertGreater(wire['max_frame_bytes'], 0)
            self.assertEqual(wire['single_process_headroom_bytes'], validate.BUDGET - wire['framed_bytes'])

    def test_deadline_kills_and_reaps_child(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = self.source(root)
            binary = self.mock(root, 'import time\ntime.sleep(30)\n')
            started = time.monotonic()
            with self.assertRaisesRegex(AssertionError, 'deadline expired'):
                validate.run(binary, [source], root, 1, True)
            self.assertLess(time.monotonic() - started, 5)

    def test_oversized_stdout_frame_fails_without_capture(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = self.source(root)
            binary = self.mock(root, 'import sys\nsys.stdout.write("x" * 70000)\nsys.stdout.flush()\n')
            with self.assertRaisesRegex(AssertionError, 'oversized/truncated output frame'):
                validate.run(binary, [source], root, 5, True)


if __name__ == '__main__':
    unittest.main()
