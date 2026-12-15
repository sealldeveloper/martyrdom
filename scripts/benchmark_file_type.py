"""Compare two trusted file-type release binaries on disposable synthetic inputs.

Run: python3 scripts/benchmark_file_type.py /path/to/baseline /path/to/candidate
Times include process startup and protocol I/O, not fixture generation or validation.
"""
import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter


COUNT = 240


def fixture(root, size, prefixes, config=None):
    messages = [dict(type='start', protocol='martyrdom.plugin/v1', run_id='bench', config=config or {})]
    for i in range(COUNT):
        path = root / f'sample-{i}.txt'
        path.write_bytes(prefixes[i % len(prefixes)].ljust(size, b'a'))
        messages.append(dict(type='input', input_id=str(i), staged_path=str(path),
                             metadata={'source_path': path.name}))
    messages.append(dict(type='finish'))
    return b''.join(json.dumps(m).encode() + b'\n' for m in messages)


def compare(binaries, payload, size, rounds):
    reference = None
    samples = [[], []]
    for pair in range(rounds + 1):  # discard one warmup pair, alternate execution order
        for index in (pair % 2, 1 - pair % 2):
            start = perf_counter()
            output = subprocess.check_output([binaries[index]], input=payload, timeout=60)
            elapsed = perf_counter() - start
            if reference is None:
                frames = [json.loads(line) for line in output.splitlines()]
                done = [f for f in frames if f['type'] == 'complete']
                artifacts = [f for f in frames if f['type'] == 'artifact']
                ids = list(map(str, range(COUNT)))
                if (not frames or frames[0]['type'] != 'ready'
                        or any(f['type'] == 'error' for f in frames)
                        or [f['input_id'] for f in done] != ids
                        or [f['input_id'] for f in artifacts] != ids
                        or any(a['artifact']['type'] != 'file.type' or f['stats'] != {
                            'artifacts': 1, 'bytes_read': size, 'warnings': 0,
                            'detected_types': {a['artifact']['attributes']['mime_type']: 1},
                        } for a, f in zip(artifacts, done))):
                    raise ValueError('baseline did not process the expected synthetic batch')
                reference = output
                frame_count = len(frames)
            elif output != reference:
                raise ValueError(f'output changed: {binaries[index]}, pair {pair}, size {size}')
            if pair:
                samples[index].append(elapsed * 1000)
    before, after = map(median, samples)
    wins = sum(candidate < baseline for baseline, candidate in zip(*samples))
    print(f'{size:7d} bytes, {frame_count} byte-identical frames: '
          f'{before:.2f} -> {after:.2f} ms median ({before / after:.2f}x); '
          f'candidate faster in {wins}/{rounds} pairs', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--rounds', type=int, default=8)
    parser.add_argument('--signatures', action='store_true',
                        help='also compare mixed first bytes with custom offset and prefix rules')
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('rounds must be positive')
    binaries = [p.resolve(strict=True) for p in (args.baseline, args.candidate)]
    with TemporaryDirectory() as tmp:
        for name, prefixes in [
            ('text and boundary cases', [b'', b'\xef\xbb\xbf', b'\xef\xbb\xbf\x01',
                                         b'\xef\xbb\xbf\x00', b'\xff', b'<HtMl>', b'\ttext\n']),
            ('short and long first lines', [b'#!/bin/x\r\n', b'#!/bin/x']),
            ('ZIP markers', [b'PK\x03\x04', b'PK\x03\x04[Content_Types].xmlword/']),
        ]:
            print(name)
            for size in (63, 64, 100, 4096, 65536):
                compare(binaries, fixture(Path(tmp), size, prefixes), size, args.rounds)
        if args.signatures:
            for count in (0, 32, 256):
                print(f'{count} custom signatures')
                rules = [dict(id=f'custom.{i}', mimeType=f'application/x-item{i}',
                              description=f'Item {i}',
                              patterns=[dict(offset=1 if i % 7 == 0 else 0, hex=f'{i:02x}')])
                         for i in range(count)]
                prefixes = [bytes([i]) for i in range(256)]
                for start in range(0, len(prefixes), COUNT):
                    batch = prefixes[start:start + COUNT]
                    payload = fixture(Path(tmp), 128, batch, {'customSignatures': rules})
                    compare(binaries, payload, 128, args.rounds)


if __name__ == '__main__':
    main()
