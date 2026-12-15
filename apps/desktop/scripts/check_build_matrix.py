"""Validate native matrix identities and distinguish diagnostics from full coverage."""
import json
import os

EXPECTED = {(system, arch) for system in ('linux', 'windows', 'macos')
            for arch in ('x86_64', 'aarch64')}


def coverage(rows):
    if not isinstance(rows, list) or not 1 <= len(rows) <= len(EXPECTED):
        raise ValueError('Build matrix must contain one to six native target records')
    seen = set()
    required = {'platform', 'arch', 'runner'}
    for row in rows:
        if not isinstance(row, dict) or not required.issubset(row):
            raise ValueError('Each build record must contain platform, arch and runner')
        if any(not isinstance(row[key], str) or not row[key] for key in required):
            raise ValueError('Build matrix identities must be nonempty strings')
        options = row.keys() - required
        if options == {'gui_jobs'} and row['platform'] == 'linux':
            if type(row['gui_jobs']) is not int or row['gui_jobs'] != 4:
                raise ValueError('Linux gui_jobs must be the integer 4')
        elif options == {'verify_archives'} and row['platform'] == 'macos':
            if not isinstance(row['verify_archives'], bool):
                raise ValueError('macOS verify_archives must be a boolean')
        elif options:
            raise ValueError('Unsupported build matrix options')
        pair = (row['platform'], row['arch'])
        if pair not in EXPECTED:
            raise ValueError('Unsupported native platform/architecture')
        if pair in seen:
            raise ValueError('Duplicate native target')
        seen.add(pair)
    return {
        'full_native_matrix': seen == EXPECTED,
        'targets': [f'{system}-{arch}' for system, arch in sorted(seen)],
        'missing': [f'{system}-{arch}' for system, arch in sorted(EXPECTED - seen)],
    }


if __name__ == '__main__':
    result = coverage(json.loads(os.environ['BUILD_MATRIX_JSON']))
    full = result['full_native_matrix']
    label = 'Full native matrix' if full else 'Partial diagnostic matrix: NOT a six-target release validation'
    print(label)
    print(json.dumps(result, sort_keys=True))
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as output:
            print(f"### Coverage: {len(result['targets'])}/6 — {label}\n", file=output)
            print(', '.join(result['targets']) + '\n', file=output)
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            print('full_native_matrix=' + str(full).lower(), file=output)
