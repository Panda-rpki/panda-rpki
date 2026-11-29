"""RFC 9691 final audit regressions using signed repositories and real processes."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import tempfile
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
import generate_repository as g
from test_public_config import make_rsync_wrapper
from test_tak import BASE, START, repository, spki


class Case:
    def __init__(self, root, binary, proof, evidence, *, same_key=False, **options):
        self.root, self.binary, self.proof, self.evidence = root, binary, proof, evidence
        root.mkdir()
        a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.keys = {'a': a, 'b': a if same_key else rsa.generate_private_key(public_exponent=65537, key_size=2048)}
        self.options, self.sequence = options, 100
        self.tal = root/'bootstrap.tal'
        self.tal.write_text(BASE+'a/ta.cer\n\n'+base64.b64encode(spki(a)).decode()+'\n')
        self.other = root/'other.tal'
        self.other.write_text(BASE+'other/ta.cer\n\n'+base64.b64encode(spki(self.keys['b'])).decode()+'\n')
        self.wrapper, self.link = root/'rsync.py', root/'repository'
        make_rsync_wrapper(self.wrapper, root, root/'requests.jsonl')
        self.wrapper.write_text(self.wrapper.read_text().replace(str(root/'cases/baseline-v1/repository'), str(self.link)))

    def state_path(self, name):
        return self.root/'trust'/(hashlib.sha256(name.encode()).hexdigest()+'.json')

    def states(self):
        return {state['anchor_id']: state for path in (self.root/'trust').glob('*.json')
                for state in [json.loads(path.read_text())]}

    def fail_fetch(self, uri, occurrence):
        marker, counter = self.root/'armed', self.root/'counter'
        self.wrapper.write_text(self.wrapper.read_text().replace('source_uri, destination_text = args[-2:]',
            f'''source_uri, destination_text = args[-2:]
if Path({str(marker)!r}).exists() and source_uri == {uri!r}:
    counter = Path({str(counter)!r})
    count = int(counter.read_text()) + 1 if counter.exists() else 1
    counter.write_text(str(count))
    if count == {occurrence}: raise SystemExit('injected TA refresh failure')'''))
        return marker, counter

    def step(self, label, day=0, *, anchors=('first',), extra=None, check=False,
             expected=None, error=False, generate=True, constraints=None):
        self.sequence += 1
        if generate:
            publication = self.root/f'publication-{self.sequence}'
            repository(publication, self.keys, number=self.sequence, **self.options)
            (publication/'other').mkdir()
            shutil.copyfile(publication/'b/ta.cer', publication/'other/ta.cer')
            if self.link.is_symlink(): self.link.unlink()
            self.link.symlink_to(publication, target_is_directory=True)
        out = self.root/label
        values = {'config-version': 1, 'mode': 'validate', 'out': str(out),
                  'rrdp-state-dir': str(self.root/'state'), 'tak-state-dir': str(self.root/'trust'),
                  'validation-time': (START+timedelta(days=day)).isoformat(),
                  'sync-preference': 'rsync-only', 'rsync-command': str(self.wrapper),
                  'rsync-mirror-root': str(self.root/'mirror'), 'ta-refresh-policy': 'require-fresh',
                  'parallel-max-repo-sync-workers-global': 2, 'parallel-phase2-object-workers': 2,
                  'log-format': 'json'}
        values.update(extra or {})
        text = '\n'.join(f'{key} = {json.dumps(value)}' for key, value in values.items())
        text += '\n[strict]\nname = true\ncms-der = true\nsigned-attrs = true\n'
        for name in anchors:
            text += '\n[[anchors]]\nid = '+json.dumps(name)+'\ntal = '+json.dumps(str(self.other if name == 'unrelated' else self.tal))+'\n'
            if constraints: text += 'constraints = '+json.dumps(str(constraints))+'\n'
        config = self.root/(label+'.toml'); config.write_text(text)
        result = subprocess.run([self.binary, 'validate', '--config', str(config)]+(['--check-config'] if check else []),
                                capture_output=True, text=True, timeout=120)
        if self.evidence:
            (self.evidence.parent/(self.root.name+'-'+label+'.log')).write_text(result.stderr)
        assert (result.returncode != 0) == error, (self.root.name, label, result.returncode, result.stderr[-5000:])
        record = dict(case=self.root.name, step=label, day=day, exit=result.returncode)
        if not error and not check:
            summary = json.loads((out/'summary.json').read_text())
            transitions = {row['id']: row for row in summary['trustAnchorKeyTransitions']}
            if expected is not None:
                assert {name: row['status'] for name, row in transitions.items()} == expected, (label, transitions)
            assert summary['vrps'] >= 1, summary
            assert (out/'result-complete.json').is_file()
            states = self.states()
            assert all(not state['in_progress'] for state in states.values()), states
            record.update(transitions=transitions, states=states, vrps=summary['vrps'])
        self.proof.append(record)
        return record


def run(binary, evidence=None):
    proof = []; g.STRICT_NAMES = True
    with tempfile.TemporaryDirectory(prefix='panda-tak-audit-') as temporary:
        root = Path(temporary)
        def case(name, **options): return Case(root/name, binary, proof, evidence, **options)

        wrong = case('wrong-successor-current-uri', current_b_uris=[BASE+'unused/ta.cer'])
        for day in (0, 30):
            wrong.step(f'day-{day}', day, expected={'first': 'ignored'})
            assert wrong.states()['first']['pending'] is None
            assert str(g.SECOND_PREFIX) not in (wrong.root/f'day-{day}'/'vrps.csv').read_text()

        # Initial TAK.current may differ from the local TAL; URI order and
        # duplicate spellings do not change the authenticated URI set.
        current = [BASE+'a/alternate.cer', BASE+'a/ta.cer']
        successor = [BASE+'b/ta.cer', BASE+'b/alternate.cer']
        for same_key in (False, True):
            valid = case('initial-current-'+str(same_key), same_key=same_key,
                         current_a_uris=current, predecessor_uris=list(reversed(current))+[current[0]],
                         successor_uris=successor, current_b_uris=list(reversed(successor)))
            for day, status in ((0, 'pending'), (30, 'accepted')):
                valid.step(f'day-{day}', day, expected={'first': status})
            assert str(g.SECOND_PREFIX) in (valid.root/'day-30/vrps.csv').read_text()

        wrong = case('predecessor-matches-local-but-not-initial', current_a_uris=current)
        for day in (0, 30): wrong.step(f'day-{day}', day, expected={'first': 'ignored'})

        uris = [BASE+'b/expired.cer', BASE+'b/ta.cer']
        expiry = case('expired-first-uri', expired_first=True, successor_uris=uris, current_b_uris=uris)
        for day, status in ((0, 'pending'), (30, 'accepted')):
            expiry.step(f'day-{day}', day, expected={'first': status})
        assert str(g.SECOND_PREFIX) in (expiry.root/'day-30/vrps.csv').read_text()
        requests = (expiry.root/'requests.jsonl').read_text()
        assert all(uri in requests for uri in uris)

        isolated = case('mode-and-corrupt-state'); names = ('first', 'second')
        pending = dict.fromkeys(names, 'pending')
        isolated.step('start', anchors=names, expected=pending)
        original = {name: isolated.state_path(name).read_bytes() for name in names}
        isolated.step('snapshot-error', 1, anchors=names, extra={'rrdp-sync-mode': 'snapshot'}, error=True, generate=False)
        bad = isolated.root/'invalid.constraints'; bad.write_text('invalid constraints')
        isolated.step('constraints-error', 1, anchors=names, constraints=bad, error=True, generate=False)
        assert all(isolated.state_path(name).read_bytes() == original[name] for name in names)
        isolated.state_path('second').write_text('CORRUPT')
        isolated.step('corrupt-second', 1, anchors=names, error=True, generate=False)
        assert isolated.state_path('first').read_bytes() == original['first']
        isolated.state_path('second').write_bytes(original['second'])
        isolated.step('recovered', 1, anchors=names, expected=pending)
        assert all(state['pending']['first_seen'] == int(START.timestamp()) for state in isolated.states().values())
        # Fail publication after successful verification, rather than rejecting
        # the output directory during configuration preflight.
        output = isolated.root/'output-write-error'; output.mkdir()
        (output/'summary.json').mkdir()
        isolated.step('output-write-error', 2, anchors=names, error=True)
        for state in isolated.states().values():
            assert state['pending']['first_seen'] == int(START.timestamp())
            assert state['pending']['last_seen'] == int((START+timedelta(days=2)).timestamp())
            assert state['in_progress'] is False
        isolated.step('boundary', 30, anchors=names, expected=dict.fromkeys(names, 'accepted'))

        independent = case('unrelated-refresh')
        marker, counter = independent.fail_fetch(BASE+'other/ta.cer', 2)
        independent.step('start', anchors=('first', 'unrelated'), expected={'first':'pending','unrelated':'no_successor'})
        independent.step('add-pending', 1, anchors=('first', 'second', 'unrelated'),
                         expected={'first':'pending','second':'pending','unrelated':'no_successor'})
        marker.touch()
        independent.step('boundary', 30, anchors=('first', 'second', 'unrelated'),
                         expected={'first':'accepted','second':'pending','unrelated':'no_successor'})
        assert counter.read_text() == '1', 'unrelated anchor was refreshed a second time'
        assert independent.states()['second']['pending']['first_seen'] == int((START+timedelta(days=1)).timestamp())

        rejected = case('proposed-refresh-failure')
        marker, _ = rejected.fail_fetch(BASE+'b/ta.cer', 3)
        rejected.step('start', expected={'first':'pending'})
        rejected.step('add-pending', 1, anchors=names, expected=pending)
        marker.touch()
        rejected.step('boundary', 30, anchors=names, expected={'first':'cancelled','second':'pending'})
        states = rejected.states()
        assert states['first']['pending'] is None
        assert states['first']['active']['certificate_uris'] == [BASE+'a/ta.cer']
        assert states['second']['pending']['first_seen'] == int((START+timedelta(days=1)).timestamp())

        failed = case('initial-ta-failure-isolated')
        marker, _ = failed.fail_fetch(BASE+'a/ta.cer', 1)
        failed.step('start', anchors=names, expected=pending)
        marker.touch()
        failed.step('one-ta-fails', 1, anchors=names, expected={'first':'no_successor','second':'pending'})
        assert failed.states()['first']['pending'] is None
        assert failed.states()['second']['pending']['first_seen'] == int(START.timestamp())
        marker.unlink()
        failed.step('boundary', 30, anchors=names, expected={'first':'pending','second':'accepted'})

        failed = case('all-initial-tas-fail')
        marker, _ = failed.fail_fetch(BASE+'a/ta.cer', 1)
        failed.step('start', expected={'first':'pending'})
        marker.touch()
        failed.step('all-fail', 1, error=True)
        assert failed.states()['first']['pending'] is None
        assert failed.states()['first']['in_progress'] is False
        marker.unlink()
        failed.step('recovered-after-boundary', 30, expected={'first':'pending'})

        config = case('tak-state-directory')
        file = config.root/'file'; file.write_text('ordinary file')
        existing = config.root/'existing'; existing.mkdir()
        for label, path, error in [('file', file, True), ('file-parent', file/'child', True),
                                   ('new-directory', config.root/'new', False), ('existing-directory', existing, False)]:
            config.step(label, check=True, extra={'tak-state-dir':str(path)}, error=error, generate=False)
    if evidence: evidence.write_text(json.dumps(proof, ensure_ascii=False, indent=2)+'\n')
    return proof


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary'); parser.add_argument('--evidence', type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.binary, args.evidence), ensure_ascii=False))
