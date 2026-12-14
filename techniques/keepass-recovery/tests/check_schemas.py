#!/usr/bin/env python3
import json, pathlib, subprocess, sys
import jsonschema
root=pathlib.Path(__file__).resolve().parents[1]
binary=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else root/'target/debug/martyrdom-keepass-recovery'
fixture=root/'tests/fixtures/kdbx4-password.kdbx'
commands='\n'.join([
 json.dumps({'type':'start','protocol':'martyrdom.plugin/v1','run_id':'schema','config':{'password':'demopass'}}),
 json.dumps({'type':'input','input_id':'fixture','staged_path':str(fixture),'metadata':{'source_path':'/synthetic/vault.kdbx'}}),
 json.dumps({'type':'finish'}),''])
result=subprocess.run([str(binary)],input=commands,text=True,capture_output=True,check=True)
schema=json.loads((root/'schemas/password.vault_entry.v1.json').read_text())
artifacts=0
for line in result.stdout.splitlines():
 frame=json.loads(line)
 if frame.get('type')=='artifact':
  jsonschema.validate(frame['artifact'],schema)
  artifacts+=1
assert artifacts==2, artifacts
assert 'demopass' not in result.stdout
print('PASS: authenticated KDBX artifacts validate against password.vault_entry/v1')
