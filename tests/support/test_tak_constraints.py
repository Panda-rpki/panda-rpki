"""Adjacent operator constraints must survive private TALs and TAK acceptance."""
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
    g.STRICT_NAMES = True
    proof = []
    with tempfile.TemporaryDirectory(prefix='panda-tak-constraints-') as temporary:
        root = Path(temporary)
        keys = {name: rsa.generate_private_key(public_exponent=65537, key_size=2048) for name in ('a', 'b')}
        tal = root/'operator.tal'
        tal.write_text(BASE+'a/ta.cer\n\n'+base64.b64encode(spki(keys['a'])).decode()+'\n')
        constraints = tal.with_suffix('.constraints')
        constraints.write_text('allow 0.0.0.0/0\ndeny 203.0.113.0/24\n')
        active = root/'repository'
        for day, expected in ((0, 'pending'), (30, 'accepted'), (31, 'no_successor')):
            publication = root/('publication-'+str(day))
            repository(publication, keys, number=100+day)
            if active.is_symlink(): active.unlink()
            active.symlink_to(publication, target_is_directory=True)
            wrapper = root/'rsync.py'
            make_rsync_wrapper(wrapper, root, root/'requests.jsonl')
            wrapper.write_text(wrapper.read_text().replace(str(root/'cases/baseline-v1/repository'), str(active)))
            out = root/('output-'+str(day))
            config = root/'config.toml'
            config.write_text(f'''config-version = 1
mode = "validate"
out = {json.dumps(str(out))}
rrdp-state-dir = {json.dumps(str(root/'state'))}
tak-state-dir = {json.dumps(str(root/'trust'))}
validation-time = {json.dumps((START+timedelta(days=day)).isoformat())}
sync-preference = "rsync-only"
rsync-command = {json.dumps(str(wrapper))}
rsync-mirror-root = {json.dumps(str(root/'mirror'))}
[strict]
name = true
cms-der = true
signed-attrs = true
[[anchors]]
id = "constrained"
tal = {json.dumps(str(tal))}
''')
            result = subprocess.run([binary, 'validate', '--config', str(config)], capture_output=True, text=True, timeout=90)
            assert result.returncode == 0, (day, result.stderr[-5000:])
            summary = json.loads((out/'summary.json').read_text())
            record = summary['trustAnchorKeyTransitions'][0]
            assert record['status'] == expected, (day, record)
            assert summary['taConstraintsApplied'] == [dict(id='constrained', path=str(constraints))], summary
            assert summary['vrps'] == 0, ('adjacent policy lost after TAL projection', day, summary)
            proof.append(dict(day=day, status=record['status'], vrps=0, constraints_path=str(constraints)))
    if evidence: evidence.write_text(json.dumps(proof, indent=2)+'\n')
    return proof


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--evidence', type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.binary, args.evidence)))
