"""Two stable anchor identities keep independent automatic/manual TAK state."""
import argparse
import base64
from datetime import timedelta
import json
from pathlib import Path
import subprocess
import tempfile
from cryptography.hazmat.primitives.asymmetric import rsa
import generate_repository as g
from test_public_config import make_rsync_wrapper
from test_tak import BASE, START, repository, spki


def run(binary, evidence=None):
    proof=[];g.STRICT_NAMES=True
    with tempfile.TemporaryDirectory(prefix='panda-tak-multi-') as temporary:
        root=Path(temporary)
        keys={name:rsa.generate_private_key(public_exponent=65537,key_size=2048) for name in ('a','b')}
        bootstrap=root/'bootstrap';repository(bootstrap,keys)
        tal=root/'anchor.tal';tal.write_text(BASE+'a/ta.cer\n\n'+base64.b64encode(spki(keys['a'])).decode()+'\n')
        link=root/'repository';wrapper=root/'rsync.py';make_rsync_wrapper(wrapper,root,root/'requests.jsonl')
        wrapper.write_text(wrapper.read_text().replace(str(root/'cases/baseline-v1/repository'),str(link)))
        for sequence,day in enumerate((0,30,31),101):
            publication=root/f'publication-{day}';repository(publication,keys,number=sequence)
            if link.is_symlink():link.unlink()
            link.symlink_to(publication,target_is_directory=True)
            out=root/f'out-{day}'
            values={'config-version':1,'mode':'validate','out':str(out),'rrdp-state-dir':str(root/'state'),
                'tak-state-dir':str(root/'trust'),'validation-time':(START+timedelta(days=day)).isoformat(),
                'sync-preference':'rsync-only','rsync-command':str(wrapper),'rsync-mirror-root':str(root/'mirror'),
                'parallel-max-repo-sync-workers-global':2,'parallel-phase2-object-workers':2}
            text='\n'.join(f'{key} = {json.dumps(value)}' for key,value in values.items())
            for name in ('automatic','control'):
                text+='\n[[anchors]]\n'+f'id = "{name}"\ntal = {json.dumps(str(tal))}\n'
                if name=='control':text+='ta = '+json.dumps(str(bootstrap/'a/ta.cer'))+'\n'
            config=root/'validate.toml';config.write_text(text)
            result=subprocess.run([binary,'validate','--config',str(config)],capture_output=True,text=True,timeout=120)
            if evidence:(evidence.parent/f'multi-cli-{day}.log').write_text(result.stderr)
            assert result.returncode==0,result.stderr[-6000:]
            summary=json.loads((out/'summary.json').read_text())
            records={row['id']:row for row in summary['trustAnchorKeyTransitions']}
            expected={'automatic':'pending' if day==0 else 'accepted' if day==30 else 'no_successor',
                      'control':'pending' if day==0 else 'ready_manual'}
            assert {key:value['status'] for key,value in records.items()}==expected,records
            assert summary['vrps']==2,summary
            csv=(out/'vrps.csv').read_text()
            assert str(g.CHILD_PREFIX) in csv
            assert (str(g.SECOND_PREFIX) in csv)==(day>0),csv
            states={row['anchor_id']:row for path in (root/'trust').glob('*.json') for row in [json.loads(path.read_text())]}
            for name,active in [('control','a'),('automatic','a' if day==0 else 'b')]:
                assert states[name]['active']['certificate_uris']==[BASE+active+'/ta.cer']
            proof.append(dict(day=day,statuses=expected,vrps=summary['vrps']))
        # Separate single-anchor URI edit: both roots use the same key, and
        # bootstrap's legacy SPKI-only TA cache must not undo the operator edit.
        family=root/'operator-change';family.mkdir()
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048);keys={'a':key,'b':key}
        link=family/'repository';wrapper=family/'rsync.py';make_rsync_wrapper(wrapper,family,family/'requests.jsonl')
        wrapper.write_text(wrapper.read_text().replace(str(family/'cases/baseline-v1/repository'),str(link)))
        for day,name in enumerate(('a','b')):
            publication=family/f'publication-{day}';repository(publication,keys,successor=False,number=101+day)
            if link.is_symlink():link.unlink()
            link.symlink_to(publication,target_is_directory=True)
            tal=family/'anchor.tal';tal.write_text(BASE+name+'/ta.cer\n\n'+base64.b64encode(spki(key)).decode()+'\n')
            out=family/f'out-{day}'
            values={'config-version':1,'mode':'validate','out':str(out),'rrdp-state-dir':str(family/'state'),
                'tak-state-dir':str(family/'trust'),'validation-time':(START+timedelta(days=day)).isoformat(),
                'sync-preference':'rsync-only','rsync-command':str(wrapper),'rsync-mirror-root':str(family/'mirror')}
            text='\n'.join(f'{key} = {json.dumps(value)}' for key,value in values.items())
            text+='\n[[anchors]]\nid = "operator"\ntal = '+json.dumps(str(tal))+'\n'
            config=family/'validate.toml';config.write_text(text)
            result=subprocess.run([binary,'validate','--config',str(config)],capture_output=True,text=True,timeout=120)
            if evidence:(evidence.parent/f'operator-uri-{day}.log').write_text(result.stderr)
            assert result.returncode==0,result.stderr[-6000:]
            summary=json.loads((out/'summary.json').read_text());csv=(out/'vrps.csv').read_text()
            assert summary['trustAnchorKeyTransitions'][0]['status']=='no_successor',summary
            assert (str(g.SECOND_PREFIX) in csv)==(day==1),csv
            state=json.loads(next((family/'trust').glob('*.json')).read_text())
            assert state['active']['certificate_uris']==[BASE+name+'/ta.cer']
            assert state['uri_scoped_cache']==(day==1)
            proof.append(dict(day=day,operator_uri=name,status='no_successor',vrps=summary['vrps']))
    if evidence:evidence.write_text(json.dumps(proof,indent=2)+'\n')
    return proof


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('binary');parser.add_argument('--evidence',type=Path)
    args=parser.parse_args();print(json.dumps(run(args.binary,args.evidence)))
