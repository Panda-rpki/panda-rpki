"""Signed TAK profile/binding negatives through the actual public CLI."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric import rsa
import generate_repository as g
from test_public_config import make_rsync_wrapper
from test_tak import BASE, START, repository, spki


def run(binary, evidence=None):
    g.STRICT_NAMES = True
    proof = []
    with tempfile.TemporaryDirectory(prefix='panda-tak-security-') as temporary:
        root = Path(temporary)
        keys = {name: rsa.generate_private_key(public_exponent=65537, key_size=2048) for name in ('a', 'b')}
        tal = root/'bootstrap.tal'
        tal.write_text(BASE+'a/ta.cer\n\n'+base64.b64encode(spki(keys['a'])).decode()+'\n')
        for fault in ('wrong-current', 'wrong-sia', 'wrong-issuer', 'explicit-resources',
                      'no-resources', 'wrong-crl', 'wrong-content-type',
                      'empty-ip', 'empty-as', 'both-empty', 'empty-ip-as-inherit'):
            case = root/fault
            publication = case/'repository'
            repository(publication, keys, fault=fault)
            requests = case/'requests.jsonl'
            wrapper = case/'rsync.py'
            make_rsync_wrapper(wrapper, case, requests)
            wrapper.write_text(wrapper.read_text().replace(str(case/'cases/baseline-v1/repository'), str(publication)))
            out = case/'output'
            config = case/'config.toml'
            config.write_text(f'''config-version = 1
mode = "validate"
out = {json.dumps(str(out))}
rrdp-state-dir = {json.dumps(str(case/'state'))}
tak-state-dir = {json.dumps(str(case/'trust'))}
validation-time = {json.dumps(START.isoformat())}
sync-preference = "rsync-only"
rsync-command = {json.dumps(str(wrapper))}
rsync-mirror-root = {json.dumps(str(case/'mirror'))}
[strict]
name = true
cms-der = true
signed-attrs = true
[[anchors]]
id = "security"
tal = {json.dumps(str(tal))}
''')
            result = subprocess.run([binary, 'validate', '--config', str(config)], capture_output=True, text=True, timeout=90)
            assert result.returncode == 0, (fault, result.stderr[-5000:])
            summary = json.loads((out/'summary.json').read_text())
            record = summary['trustAnchorKeyTransitions'][0]
            assert record['status'] == 'ignored' and record['currentTakValid'] is False, (fault, record)
            assert record['error'], (fault, record)
            assert summary['vrps'] == 1, (fault, summary)
            assert '203.0.113.128' not in (out/'vrps.csv').read_text(), fault
            assert BASE+'b/' not in requests.read_text(), ('invalid TAK triggered successor fetch', fault)
            proof.append(dict(fault=fault, status=record['status'], error=record['error'], vrps=summary['vrps']))
    if evidence:
        evidence.write_text(json.dumps(proof, indent=2)+'\n')
    return proof


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--evidence', type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.binary, args.evidence)))
