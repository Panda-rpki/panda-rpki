"""Same/new-key rollover and production sync counters over HTTPS RRDP."""
from __future__ import annotations
import argparse,base64,functools,hashlib,http.server,json,ssl,subprocess,tempfile,threading
from pathlib import Path
from datetime import timedelta
from cryptography.hazmat.primitives.asymmetric import rsa
import generate_repository as g
from test_public_config import free_port,make_rsync_wrapper
from test_tak import BASE,START,repository,spki


def write_config(config, values, tal):
    config.write_text(
        "\n".join(f"{key} = {json.dumps(value)}" for key, value in values.items())
        + '\n[strict]\nname = true\ncms-der = true\nsigned-attrs = true\n[[anchors]]\nid = "stable"\ntal = '
        + json.dumps(str(tal)) + "\n"
    )


def check_tls_rejections(binary, tls, base, family, config_values, tal, requests):
    mismatch = base / "hostname-mismatch"
    g.make_https_certificates(mismatch, server_hostname="wrong-host.example")
    proof = []
    for case, certificate_error in (
        ("untrusted-ca", "UnknownIssuer"),
        ("hostname-mismatch", "NotValidForName"),
    ):
        certs = (mismatch if case == "hostname-mismatch" else base) / "certs"
        tls.load_cert_chain(certs / "rrdp-server.pem", certs / "rrdp-server.key")
        output = family / case
        values = dict(config_values, out=str(output))
        values["rrdp-state-dir"] = str(family / f"{case}-state")
        values["rsync-mirror-root"] = str(family / f"{case}-mirror")
        if case == "hostname-mismatch":
            values["http-root-cert"] = [str(certs / "rrdp-ca.pem")]
        else:
            del values["http-root-cert"]
        config = family / f"{case}.toml"
        write_config(config, values, tal)
        before = len(requests)
        result = subprocess.run(
            [binary, "validate", "--config", str(config)],
            capture_output=True, text=True, timeout=90,
        )
        assert result.returncode == 0, result.stderr[-6000:]
        assert len(requests) == before, (case, requests[before:])
        failures = [
            json.loads(line) for line in result.stderr.splitlines()
            if '"event":"rrdp_sync_failed"' in line
        ]
        diagnostic = next(
            (event for event in failures
             if event["fields"]["notify_uri"] == g.RRDP_URI
             and certificate_error in event["fields"]["error"]),
            None,
        )
        assert diagnostic is not None, (case, failures)
        summary = json.loads((output / "summary.json").read_text())
        assert summary["rrdp_snapshot_repositories"] == 0, (case, summary)
        assert summary["vrps"] == 1, (case, summary)
        proof.append({"case": case, "diagnostic": diagnostic})
    tls.load_cert_chain(base / "certs/rrdp-server.pem", base / "certs/rrdp-server.key")
    return proof


def run(binary,evidence=None):
    proof=[];g.STRICT_NAMES=True
    with tempfile.TemporaryDirectory(prefix='panda-tak-rrdp-') as temporary:
        base=Path(temporary);port=free_port();g.RRDP_HOST='127.0.0.1';g.RRDP_PORT=port
        g.RRDP_URI=f'https://127.0.0.1:{port}/rrdp/notification.xml'
        g.make_https_certificates(base)
        active=base/'active';active.mkdir();repo_link=base/'repository'
        requests=[]
        class Handler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self):requests.append(self.path);super().do_GET()
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',port),functools.partial(Handler,directory=str(active)))
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(base/'certs/rrdp-server.pem',base/'certs/rrdp-server.key')
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        wrapper=base/'rsync.py';make_rsync_wrapper(wrapper,base,base/'rsync.log')
        wrapper.write_text(wrapper.read_text().replace(str(base/'cases/baseline-v1/repository'),str(repo_link)))
        try:
            for same_key in (False,True):
                family=base/('uri' if same_key else 'key');family.mkdir()
                a=rsa.generate_private_key(public_exponent=65537,key_size=2048)
                keys={'a':a,'b':a if same_key else rsa.generate_private_key(public_exponent=65537,key_size=2048)}
                tal=family/'bootstrap.tal';tal.write_text(BASE+'a/ta.cer\n\n'+base64.b64encode(spki(a)).decode()+'\n')
                previous = {}
                session='11111111-2222-4333-8444-'+('555555555555' if same_key else '666666666666')
                for number,(day,expected) in enumerate([(0,'pending'),(1,'pending'),(30,'accepted'),(31,'no_successor')],1):
                    root=family/f'publication-{number}';repository(root,keys,number=number+100)
                    if repo_link.is_symlink():repo_link.unlink()
                    repo_link.symlink_to(root,target_is_directory=True)
                    files=[(BASE+name+'/'+path.name,path) for name in ('a','b') for path in sorted((root/name).iterdir())]
                    snapshot=(f'<snapshot xmlns="http://www.ripe.net/rpki/rrdp" version="1" session_id="{session}" serial="{number}">'+''.join(g.publish(uri,path) for uri,path in files)+'</snapshot>').encode()
                    http_root=active/'rrdp';http_root.mkdir(exist_ok=True)
                    (http_root/'snapshot.xml').write_bytes(snapshot)
                    delta_reference = ''
                    published_updates = sum(path.read_bytes() != previous.get(uri) for uri,path in files) if previous else 0
                    if previous:
                        updates = ''.join(g.publish(uri,path).replace('<publish uri=',
                            f'<publish hash="{hashlib.sha256(previous[uri]).hexdigest()}" uri=')
                            for uri,path in files if path.read_bytes() != previous[uri])
                        delta=(f'<delta xmlns="http://www.ripe.net/rpki/rrdp" version="1" session_id="{session}" serial="{number}">'+updates+'</delta>').encode()
                        (http_root/f'delta-{number}.xml').write_bytes(delta)
                        delta_reference=f'<delta serial="{number}" uri="https://127.0.0.1:{port}/rrdp/delta-{number}.xml" hash="{hashlib.sha256(delta).hexdigest()}"/>'
                    (http_root/'notification.xml').write_text(f'<notification xmlns="http://www.ripe.net/rpki/rrdp" version="1" session_id="{session}" serial="{number}"><snapshot uri="https://127.0.0.1:{port}/rrdp/snapshot.xml" hash="{hashlib.sha256(snapshot).hexdigest()}"/>{delta_reference}</notification>')
                    previous={uri:path.read_bytes() for uri,path in files}
                    out=family/f'run-{number}';config=family/'validate.toml'
                    values={'config-version':1,'mode':'validate','out':str(out),'rrdp-state-dir':str(family/'state'),
                        'validation-time':(START+timedelta(days=day)).isoformat(),'sync-preference':'rrdp-then-rsync',
                        'http-root-cert':[str(base/'certs/rrdp-ca.pem')],'rsync-command':str(wrapper),
                        'rsync-mirror-root':str(family/'mirror'),'rsync-scope':'publication-point',
                        'log-format':'json','http-timeout-secs':2,'require-complete':True}
                    write_config(config, values, tal)
                    tls_rejections = None
                    if not same_key and number == 1:
                        tls_rejections = check_tls_rejections(
                            binary, tls, base, family, values, tal, requests
                        )
                    before=len(requests)
                    result=subprocess.run([binary,'validate','--config',str(config)],capture_output=True,text=True,timeout=90)
                    assert result.returncode==0,(same_key,day,result.stderr[-6000:])
                    summary=json.loads((out/'summary.json').read_text());record=summary['trustAnchorKeyTransitions'][0]
                    assert record['status']==expected,(day,record)
                    assert record['currentTakValid'] and summary['vrps']==1
                    assert ('203.0.113.128' in (out/'vrps.csv').read_text())==(day>=30)
                    assert ('/rrdp/snapshot.xml' if day==0 else f'/rrdp/delta-{number}.xml') in requests[before:]
                    counters={key:summary[key] for key in ('rrdp_snapshot_repositories','rrdp_delta_repositories','rrdp_delta_updates','rrdp_noop_repositories')}
                    assert counters==dict(rrdp_snapshot_repositories=int(day==0),rrdp_delta_repositories=int(day!=0),
                                          rrdp_delta_updates=published_updates,rrdp_noop_repositories=int(day!=31)),(day,counters)
                    # Only exact TA bootstrap fetches use rsync, never a PP fallback.
                    assert 'rrdp_failed_fallback_rsync' not in result.stderr
                    proof.append(dict(same_key=same_key,day=day,status=expected,requests=requests[before:],counters=counters))
                    if tls_rejections is not None:
                        proof[-1]["tls_rejections"] = tls_rejections
        finally:server.shutdown();server.server_close();thread.join(timeout=5)
    if evidence:evidence.write_text(json.dumps(proof,indent=2)+'\n')
    return proof


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('binary');parser.add_argument('--evidence',type=Path)
    args=parser.parse_args();print(json.dumps(run(args.binary,args.evidence)))
