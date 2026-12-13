#!/usr/bin/env python3
"""Validate packages XML/ABX JSONL observations without logging evidence bodies.
Requires jsonschema. Optional original corpus is opened no-atime by both reader
and worker; no staging, evidence copying, artifact files or ingestion occurs.
"""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import jsonschema

ROOT = Path(__file__).resolve().parents[1]

def synthetic_abx():
    out = bytearray(b'ABX\0\x10')
    def text(value):
        b = value.encode('utf-8')
        out.extend(struct.pack('>H', len(b)) + b)
    def intern(value):
        out.extend(b'\xff\xff')
        text(value)
    def tag(value, end=False):
        out.append(0x33 if end else 0x32)
        intern(value)
    def attr(key, value):
        out.append(0x2f)
        intern(key)
        text(value)
    tag('packages')
    tag('package')
    attr('name', 'com.example.app')
    attr('codePath', '/data/app/example')
    attr('version', '42')
    attr('ft', '18bcfe56800')
    attr('ut', '18bcfe56be8')
    attr('userId', '10123')
    attr('installer', 'com.android.vending')
    attr('privateUnknown', 'PRIVATE_UNKNOWN_SENTINEL')
    out.append(0x5f)
    intern('privateBytes')
    blob=b'PRIVATE_BINARY_SENTINEL'
    out.extend(struct.pack('>H',len(blob))+blob)
    tag('sigs')
    attr('key', 'PRIVATE_KEY_SENTINEL')
    tag('sigs', True)
    tag('package', True)
    tag('packages', True)
    out.append(0x11)
    return bytes(out)

def run(binary, path, validator):
    source = 'data/system/packages.xml'
    messages = [
        {'type':'start','protocol':'postmortem.plugin/v1','run_id':'packages-validation','config':{}},
        {'type':'input','input_id':'packages','staged_path':str(path),'metadata':{'basename':'packages.xml','source_path':source}},
        {'type':'finish'},
    ]
    result = subprocess.run([str(binary)], input=''.join(json.dumps(m)+'\n' for m in messages), text=True, capture_output=True, check=True)
    assert not result.stderr, 'worker stderr (not displayed)'
    frames = [json.loads(line) for line in result.stdout.splitlines()]
    assert frames[0]['type'] == 'ready'
    assert not any(f['type'] == 'error' for f in frames), 'worker rejected input (evidence details suppressed)'
    artifacts = [f['artifact'] for f in frames if f['type']=='artifact']
    complete = [f for f in frames if f['type']=='complete']
    assert len(complete)==1 and complete[0]['stats']['artifacts']==len(artifacts)
    for a in artifacts:
        validator.validate(a)
        assert a['provenance']['source']==source
    return artifacts

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--binary',type=Path,default=ROOT/'target/debug/postmortem-android-analyzer')
    parser.add_argument('--corpus',type=Path)
    args=parser.parse_args()
    manifest=json.loads((ROOT/'technique.json').read_text())
    jsonschema.Draft202012Validator(json.loads((ROOT.parent/'manifest.schema.json').read_text())).validate(manifest)
    schema=json.loads((ROOT/'schemas/software.package.packages.v1.json').read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    validator=jsonschema.Draft202012Validator(schema,format_checker=jsonschema.FormatChecker())
    xml=run(args.binary,ROOT/'tests/fixtures/packages.xml',validator)
    with tempfile.TemporaryDirectory(prefix='postmortem-synthetic-abx-') as folder:
        path=Path(folder)/'packages.xml'
        path.write_bytes(synthetic_abx())
        abx=run(args.binary,path,validator)
        legacy=json.loads((ROOT/'tests/fixtures/packages-abx-legacy-golden.json').read_text())
        assert abx==[legacy], 'shared wire decoder changed pre-refactor package output/provenance'
    assert len(xml)==len(abx)==1 and xml[0]['attributes']==abx[0]['attributes']
    assert 'PRIVATE_' not in json.dumps(abx), 'synthetic redaction failure'
    assert abx[0]['provenance']['format']=='android_abx_v0'
    assert abx[0]['provenance']['source_sha256']==hashlib.sha256(synthetic_abx()).hexdigest()
    # Schema must also reject missing ABX evidence coordinates and extra values.
    import copy
    for mutate in ('span','unknown'):
        invalid=copy.deepcopy(abx[0])
        if mutate=='span':
            del invalid['provenance']['byte_offset']
        else:
            invalid['attributes']['unknown_attribute']='not-allowed'
        assert not validator.is_valid(invalid)
    print(json.dumps({'manifest_valid':True,'package_schema_valid':True,'synthetic_xml_packages':len(xml),'synthetic_abx_packages':len(abx),'parity':True,'schema_negative_cases':2},sort_keys=True))
    if args.corpus:
        before=args.corpus.stat()
        fd=os.open(args.corpus,os.O_RDONLY|os.O_NOFOLLOW|os.O_NOATIME)
        with os.fdopen(fd,'rb') as stream:
            data=stream.read(128*1024*1024+1)
        assert len(data)<=128*1024*1024 and data[:4]==b'ABX\0'
        artifacts=run(args.binary,args.corpus,validator)
        digest=hashlib.sha256(data).hexdigest()
        coverage=collections.Counter()
        for a in artifacts:
            p=a['provenance']
            assert p['format']=='android_abx_v0' and p['source_sha256']==digest
            start=p['byte_offset']; end=start+p['byte_length']
            assert 4<=start<end<=len(data) and data[start]==0x32
            coverage.update(a['attributes'].keys())
        after=args.corpus.stat()
        assert before.st_atime_ns==after.st_atime_ns and before.st_mtime_ns==after.st_mtime_ns and before.st_size==after.st_size
        fields=('code_path','resource_path','native_library_path','version_code','version_name','uid','shared_uid','installer_package','first_install_time_raw','last_update_time_raw','public_flags','private_flags','enabled')
        print(json.dumps({'source_bytes':len(data),'packages':len(artifacts),'all_schema_valid':True,'all_provenance_valid':True,'atime_unchanged':True,'field_coverage':{key:coverage[key] for key in fields}},sort_keys=True))

if __name__=='__main__':
    main()
