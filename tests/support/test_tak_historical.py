"""Run unchanged recovered APNIC TA/MFT/CRL/TAK through the public CLI offline."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def run(binary, evidence=None):
    fixtures=Path(__file__).resolve().parents[1]/'fixtures/tak'
    proof=[]
    with tempfile.TemporaryDirectory(prefix='panda-historical-tak-') as temporary:
        base=Path(temporary)
        for case in json.loads((fixtures/'cases.json').read_text()):
            if 'historical' not in case: continue
            historical=case['historical']; prefix='rsync://'+historical['mirror_pp']+'/'
            members={prefix+name:str(fixtures/source) for name,source in historical['members'].items()}
            members[prefix+Path(historical['manifest']).name]=str(fixtures/historical['manifest'])
            for corrupt in (False,True):
                root=base/(case['id']+('-bad-member' if corrupt else '-original'));root.mkdir()
                mapping=members.copy()
                if corrupt:
                    broken=root/'broken.tak';broken.write_bytes(b'corrupted after manifest signing')
                    mapping[prefix+Path(case['tak']).name]=str(broken)
                wrapper=root/'rsync.py'
                wrapper.write_text('''#!/usr/bin/env python3
import pathlib,shutil,sys
mapping='''+repr(mapping)+'''
uri,destination=sys.argv[-2:]
destination=pathlib.Path(destination);destination.mkdir(parents=True,exist_ok=True)
selected=[(key,path) for key,path in mapping.items() if key.startswith(uri)]
if not selected: raise SystemExit(1)
for key,path in selected: shutil.copyfile(path,destination/pathlib.Path(key).name)
''');wrapper.chmod(0o755)
                values={'config-version':1,'mode':'validate','out':str(root/'out'),
                    'rrdp-state-dir':str(root/'state'),'validation-time':case['validation_time'],
                    'sync-preference':'rsync-only','rsync-command':str(wrapper),
                    'rsync-mirror-root':str(root/'mirror'),'rsync-scope':'publication-point',
                    'http-timeout-secs':1,'rsync-timeout-secs':2,'require-complete':False,
                    'ta-constraints-enabled':False,'log-format':'json','log-level':'info'}
                text='\n'.join(f'{key} = {json.dumps(value)}' for key,value in values.items())
                text+='\n[[anchors]]\n'+f'id = "{case["id"]}"\ntal = {json.dumps(str(fixtures/(case["id"]+".tal")))}\nta = {json.dumps(str(fixtures/historical["root"]))}\n'
                config=root/'validate.toml';config.write_text(text)
                result=subprocess.run([binary,'validate','--config',str(config)],capture_output=True,text=True,timeout=90)
                assert result.returncode==0,(case['id'],corrupt,result.stderr[-5000:])
                summary=json.loads((root/'out/summary.json').read_text())
                record=summary['trustAnchorKeyTransitions'][0]
                assert record['currentTakValid']==(not corrupt),(case['id'],corrupt,record,result.stderr[-5000:])
                if not corrupt: assert 'tak_ignored' not in result.stderr
                proof.append(dict(id=case['id'],validation_time=case['validation_time'],
                    original_der=not corrupt,current_tak_valid=record['currentTakValid'],
                    status=record['status'],historical_source=historical))
    if evidence:evidence.write_text(json.dumps(proof,indent=2)+'\n')
    return proof


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('binary');parser.add_argument('--evidence',type=Path)
    args=parser.parse_args();print(json.dumps(run(args.binary,args.evidence)))
