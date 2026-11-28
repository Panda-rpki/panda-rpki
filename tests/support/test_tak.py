"""Synthetic signed PKI only; authentic historical TAKs have separate Rust tests.

Exercise the public CLI, real CMS/manifest/CRL processing, separate processes,
and durable state. No shortened acceptance period or injected verification result.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import generate_repository as g
from test_public_config import make_rsync_wrapper

BASE = 'rsync://127.0.0.1:873/custom/'
START = datetime(2026, 6, 1, tzinfo=timezone.utc)


def spki(key):
    return key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def takey(name, keys, uris=None):
    return g.seq(g.seq(g.tlv(0x0c, '测试 TAK'.encode())),
                 g.seq(*(g.tlv(0x16, uri.encode()) for uri in (uris or [BASE+name+'/ta.cer']))), spki(keys[name]))


def repository(path, keys, successor=True, bad_binding=False, duplicate=False, number=1, fault=None,
               current_a_uris=None, current_b_uris=None, successor_uris=None, predecessor_uris=None,
               expired_first=False):
    """All data signed; both roots have different payloads to detect early leaks."""
    work = path/'work'; work.mkdir(parents=True)
    for index, name in enumerate(('a', 'b')):
        repo = path/name; repo.mkdir()
        key = keys[name]; subject = x509.Name([g.common_name('TA '+name)])
        uri = BASE+name+'/'
        cert = g.sign_cert(subject, subject, key.public_key(), key, 1, True, key,
            ip_ext=g.ip_resources([g.CHILD_PREFIX]), as_ext=g.as_resources([g.TEST_ASN]),
            ca_repository=uri, manifest_uri=uri+'root.mft', notify_uri=g.RRDP_URI)
        (repo/'ta.cer').write_bytes(cert.public_bytes(Encoding.DER))
        if name == 'b' and expired_first:
            expired = g.sign_cert(subject, subject, key.public_key(), key, 1, True, key,
                ip_ext=g.ip_resources([g.CHILD_PREFIX]), as_ext=g.as_resources([g.TEST_ASN]),
                ca_repository=uri, manifest_uri=uri+'root.mft', notify_uri=g.RRDP_URI,
                not_after=START-timedelta(days=1))
            (repo/'expired.cer').write_bytes(expired.public_bytes(Encoding.DER))
        (repo/'root.crl').write_bytes(g.make_crl(subject, key, 1).public_bytes(Encoding.DER))

        def signed(filename, content, oid, inherit=True):
            ee_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            tak_fault = fault if name == 'a' and filename == 'root.tak' else None
            issuer_key = keys['b'] if tak_fault == 'wrong-issuer' else key
            if tak_fault == 'explicit-resources': inherit = False
            ip = None if tak_fault == 'no-resources' else (g.ip_inherit() if inherit else g.ip_resources([g.CHILD_PREFIX]))
            asn = g.as_resources(None) if inherit and tak_fault != 'no-resources' else None
            if tak_fault == 'empty-ip': ip, asn = g.seq(), None
            if tak_fault == 'empty-as': ip, asn = None, g.seq()
            if tak_fault == 'both-empty': ip, asn = g.seq(), g.seq()
            if tak_fault == 'empty-ip-as-inherit': ip = g.seq()
            ee = g.sign_cert(x509.Name([g.common_name('EE '+filename)]), subject,
                ee_key.public_key(), issuer_key, x509.random_serial_number(), False, ee_key, issuer_key,
                ip_ext=ip, as_ext=asn,
                signed_object_uri=uri+('other.tak' if tak_fault == 'wrong-sia' else filename),
                crl_uri=uri+('other.crl' if tak_fault == 'wrong-crl' else 'root.crl'),
                ca_issuer_uri=uri+('expired.cer' if name == 'b' and expired_first else 'ta.cer'))
            if tak_fault == 'wrong-content-type': oid = g.OID_ROA_ECONTENT
            g.write_cms(content, oid, ee, ee_key, repo/filename, work)

        prefix = g.CHILD_PREFIX if name=='a' else g.SECOND_PREFIX
        signed('valid.roa', g.roa_content(prefix, prefix.prefixlen), g.OID_ROA_ECONTENT, False)
        content = takey('b' if name == 'a' and fault == 'wrong-current' else name, keys,
                        current_a_uris if name == 'a' else current_b_uris)
        if name=='a' and successor: content += g.tlv(0xa1, takey('b', keys, successor_uris))
        if name=='b': content += g.tlv(0xa0, takey('b' if bad_binding else 'a', keys, predecessor_uris))
        signed('root.tak', g.seq(content), '1.2.840.113549.1.9.16.1.50')
        if duplicate and name=='a':
            # A second valid object at its own SIA still prohibits rollover.
            signed('other.tak', g.seq(content), '1.2.840.113549.1.9.16.1.50')
        members = [(p.name, p.read_bytes()) for p in sorted(repo.iterdir()) if not p.name.endswith('.cer')]
        signed('root.mft', g.manifest_content(number*2+index, members), g.OID_MANIFEST_ECONTENT)


def run(binary, evidence=None):
    proof = []
    g.STRICT_NAMES = True
    with tempfile.TemporaryDirectory(prefix='panda-tak-') as temporary:
        base=Path(temporary)
        for same_key in (False, True):
            family=base/('uri' if same_key else 'key'); family.mkdir()
            a=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            keys={'a':a,'b':a if same_key else rsa.generate_private_key(public_exponent=65537,key_size=2048)}
            for variant, options in [('valid',{}),('withdraw',{'successor':False}),
                                     ('binding',{'bad_binding':True}),('duplicate',{'duplicate':True})]:
                repository(family/variant, keys, **options)
            # Distinct root certificates sharing a key intentionally tie under TA tiebreaker selection.
            tal=family/'bootstrap.tal'
            tal.write_text(BASE+'a/ta.cer\n\n'+base64.b64encode(spki(a)).decode()+'\n')
            active=family/'repository'; active.symlink_to(family/'valid',target_is_directory=True)
            wrapper=family/'rsync.py'
            make_rsync_wrapper(wrapper,family,family/'requests.jsonl')
            wrapper.write_text(wrapper.read_text().replace(str(family/'cases/baseline-v1/repository'),str(active)))
            for manual in (False, True):
                root=family/('manual' if manual else 'auto'); root.mkdir()
                state=root/'state'; durable=root/'trust'
                sequence = 0
                def step(label, day, variant='valid', expected='pending', remove_db=False):
                    nonlocal sequence
                    sequence += 1
                    publication = root/('publication-'+label)
                    options = dict(withdraw={'successor':False}, binding={'bad_binding':True}, duplicate={'duplicate':True}).get(variant,{})
                    repository(publication, keys, number=sequence+100, **options)
                    active.unlink(); active.symlink_to(publication,target_is_directory=True)
                    if remove_db and state.exists(): shutil.rmtree(state)
                    out=root/label; config=root/'validate.toml'
                    stamp=START+timedelta(days=day)
                    fixed='ta = '+json.dumps(str(family/'valid/a/ta.cer'))+'\n' if manual else ''
                    config.write_text(f'''config-version = 1
mode = "validate"
out = {json.dumps(str(out))}
rrdp-state-dir = {json.dumps(str(state))}
tak-state-dir = {json.dumps(str(durable))}
ccr-out = {json.dumps(str(out/'result.ccr'))}
validation-time = {json.dumps(stamp.isoformat())}
sync-preference = "rsync-only"
rsync-command = {json.dumps(str(wrapper))}
rsync-mirror-root = {json.dumps(str(root/'mirror'))}
parallel-max-repo-sync-workers-global = 2
parallel-phase2-object-workers = 2
log-format = "json"
[strict]
name = true
cms-der = true
signed-attrs = true
[[anchors]]
id = "stable"
tal = {json.dumps(str(tal))}
{fixed}''')
                    result=subprocess.run([binary,'validate','--config',str(config)],capture_output=True,text=True,timeout=90)
                    assert result.returncode==0,(same_key,manual,label,result.stderr[-6000:])
                    summary=json.loads((out/'summary.json').read_text())
                    record=summary['trustAnchorKeyTransitions'][0]
                    assert record['status']==expected,(same_key,manual,label,record,result.stderr[-6000:])
                    if expected in ('pending','accepted','ready_manual'):
                        rows=[json.loads(line) for line in result.stderr.splitlines() if line.startswith('{')]
                        first=next(row for row in rows if row.get('event')=='validation_summary')
                        assert first['fields']['vrps']==0,('current payload processed before successor',label,first)
                        assert any(row.get('event')=='tak_successor_deferred' for row in rows)
                    assert summary['vrps']==1,(label,summary)
                    csv=(out/'vrps.csv').read_text()
                    accepted=expected=='accepted' or label=='after-db-reset'
                    assert ('203.0.113.128' in csv)==accepted,(label,csv)
                    proof.append(dict(same_key=same_key,manual=manual,step=label,status=expected,day=day,vrps=1))
                step('start',0)
                step('restart-before-boundary',29)
                step('bad-predecessor',30,'binding','ignored')
                step('withdraw',31,'withdraw','no_successor')
                step('duplicate',32,'duplicate','ignored')
                step('new-period',33)
                step('before',62.99999)
                step('boundary',63,expected='ready_manual' if manual else 'accepted')
                if not manual:
                    step('after-db-reset',64,expected='no_successor',remove_db=True)
                    assert tal.read_text().startswith(BASE+'a/ta.cer')
    if evidence:
        evidence.write_text(json.dumps(proof,ensure_ascii=False,indent=2)+'\n')
    return proof


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary'); parser.add_argument('--evidence',type=Path)
    args=parser.parse_args()
    print(json.dumps(run(args.binary,args.evidence),ensure_ascii=False))
