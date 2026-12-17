#!/usr/bin/env python3
"""Validate manifest, schemas and synthetic/corpus JSONL without printing evidence.

Requires Python jsonschema. Corpus files are opened only by the worker, with
O_NOATIME/O_NOFOLLOW. No artifact or evidence contents are saved by this script.
"""
import argparse
import collections
import json
import os
from pathlib import Path
import subprocess
import jsonschema

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ('network', 'wireless', 'firewall', 'dhcp', 'dropbear', 'system', 'uhttpd', 'rpcd', 'fstab')

def validate_run(binary, inputs, schemas):
    messages = [{'type': 'start', 'protocol': 'martyrdom.plugin/v1', 'run_id': 'read-only-validation', 'config': {}}]
    for index, (path, source) in enumerate(inputs):
        messages.append({'type': 'input', 'input_id': str(index), 'staged_path': str(path), 'metadata': {'source_path': source}})
    messages.append({'type': 'finish'})
    result = subprocess.run([str(binary)], input=''.join(json.dumps(m)+'\n' for m in messages), text=True, capture_output=True, check=True)
    assert not result.stderr, 'unexpected worker stderr (not displayed)'
    frames = [json.loads(line) for line in result.stdout.splitlines()]
    assert frames[0]['type'] == 'ready'
    counts = collections.Counter()
    per_input = collections.Counter()
    complete = set()
    for frame in frames:
        assert frame['type'] != 'error', 'worker rejected input (evidence details suppressed)'
        if frame['type'] == 'artifact':
            artifact = frame['artifact']
            schemas[artifact['type']].validate(artifact)
            counts[artifact['type']] += 1
            per_input[frame['input_id']] += 1
        elif frame['type'] == 'complete':
            assert frame['stats']['artifacts'] == per_input[frame['input_id']]
            complete.add(frame['input_id'])
    assert len(complete) == len(inputs)
    return counts, per_input

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', type=Path, default=ROOT/'target/debug/martyrdom-openwrt-config')
    parser.add_argument('--corpus-root', type=Path)
    args = parser.parse_args()
    manifest = json.loads((ROOT/'technique.json').read_text())
    manifest_schema = json.loads((ROOT.parent/'manifest.schema.json').read_text())
    jsonschema.Draft202012Validator(manifest_schema).validate(manifest)
    schemas = {}
    for kind in manifest['outputs']:
        schema = json.loads((ROOT/'schemas'/f'{kind}.v1.json').read_text())
        jsonschema.Draft202012Validator.check_schema(schema)
        schemas[kind] = jsonschema.Draft202012Validator(schema)
    inputs = [(ROOT/'fixtures'/name, f'etc/config/{name}') for name in ('network','wireless','firewall','system')]
    inputs.append((ROOT/'fixtures/status', 'usr/lib/opkg/status'))
    inputs.append((ROOT/'fixtures/openwrt_release', 'etc/openwrt_release'))
    inputs.append((ROOT/'fixtures/dhcp.leases', 'tmp/dhcp.leases'))
    counts, _ = validate_run(args.binary, inputs, schemas)
    assert set(counts) == set(manifest['outputs']), 'synthetic coverage must exercise every output schema'
    print(json.dumps({'synthetic_inputs':len(inputs), 'synthetic_artifacts':sum(counts.values()), 'types':dict(sorted(counts.items())), 'schemas_checked':len(schemas)}, sort_keys=True))
    if args.corpus_root:
        # List only directory entries, explicitly avoiding access-time updates.
        fd = os.open(args.corpus_root/'etc/config', os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NOATIME)
        try:
            names = set(os.listdir(fd))
        finally:
            os.close(fd)
        selected = [name for name in PACKAGES if name in names]
        inputs = [(args.corpus_root/'etc/config'/name, f'etc/config/{name}') for name in selected]
        inputs.append((args.corpus_root/'usr/lib/opkg/status','usr/lib/opkg/status'))
        counts, per_input = validate_run(args.binary, inputs, schemas)
        print(json.dumps({'corpus_config_entries':len(names), 'supported_config_files':len(selected), 'unselected_config_entries':len(names-set(PACKAGES)), 'inputs':len(inputs), 'artifacts':sum(counts.values()), 'types':dict(sorted(counts.items())), 'per_input':{source:per_input[str(i)] for i,(_,source) in enumerate(inputs)}}, sort_keys=True))

if __name__ == '__main__':
    main()
