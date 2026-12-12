"""Local self-signed CA, with a renewable TLS server leaf. No network calls."""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


def run(*args, quiet=False):
    return subprocess.run(['openssl', *map(str, args)], check=True,
                          stdout=subprocess.DEVNULL if quiet else None,
                          stderr=subprocess.DEVNULL if quiet else None)


def valid_host(host):
    try:
        return 'IP', str(ipaddress.ip_address(host))
    except ValueError:
        if len(host) > 253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label) for label in host.split('.')):
            raise ValueError('PUBLIC_HOST: use an IP or DNS name without scheme/port')
        return 'DNS', host.lower()


def ensure(root, host, force=False):
    kind, host = valid_host(host)
    ca, tls = root/'ca', root/'tls'
    ca.mkdir(mode=0o700, exist_ok=True); tls.mkdir(mode=0o750, exist_ok=True)
    os.chmod(ca, 0o700); os.chown(tls, 0, 65532); os.chmod(tls, 0o750)
    ca_key, ca_cert = ca/'ca.key', ca/'ca.crt'
    if ca_key.exists() != ca_cert.exists():
        raise RuntimeError('Incomplete CA: restore both files from backup; refusing to replace trust anchor')
    if not ca_key.exists():
        if (tls/'server.crt').exists():
            raise RuntimeError('Existing TLS certificate without CA; restore CA backup')
        with tempfile.TemporaryDirectory(dir=ca) as tmp:
            p=Path(tmp)
            run('req','-x509','-newkey','rsa:3072','-nodes','-sha256','-days','3650',
                '-subj','/CN=AWG Monitor local CA','-addext','basicConstraints=critical,CA:TRUE,pathlen:0',
                '-addext','keyUsage=critical,keyCertSign,cRLSign', '-keyout',p/'key','-out',p/'crt',quiet=True)
            os.chmod(p/'key',0o600); os.chmod(p/'crt',0o644)
            os.replace(p/'key',ca_key); os.replace(p/'crt',ca_cert)
    # Refuse to issue leaves when CA cannot cover a full certificate lifetime.
    run('x509','-in',ca_cert,'-checkend',str(366*86400),'-noout',quiet=True)
    crt,key=tls/'server.crt',tls/'server.key'
    checkflag='-verify_ip' if kind=='IP' else '-verify_hostname'
    if not force and crt.exists() and key.exists():
        try:
            run('x509','-in',crt,'-checkend',str(30*86400),'-noout',quiet=True)
            run('verify','-CAfile',ca_cert,'-purpose','sslserver',checkflag,host,crt,quiet=True)
            import ssl
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(crt,key)
            return False
        except (subprocess.CalledProcessError, OSError):
            pass
    with tempfile.TemporaryDirectory(dir=ca) as tmp:
        p=Path(tmp)
        (p/'ext').write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={kind}:{host}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
        run('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=AWG Monitor','-keyout',p/'key','-out',p/'csr',quiet=True)
        run('x509','-req','-in',p/'csr','-CA',ca_cert,'-CAkey',ca_key,'-set_serial','0x'+os.urandom(16).hex(),'-days','365','-sha256','-extfile',p/'ext','-out',p/'crt',quiet=True)
        run('verify','-CAfile',ca_cert,'-purpose','sslserver',checkflag,host,p/'crt')
        for source,target in [(p/'key',key),(p/'crt',crt)]:
            os.chown(source,0,65532); os.chmod(source,0o640); os.replace(source,target)
    return True

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--root',type=Path,default=Path('/opt/awg-monitor')); p.add_argument('--host'); p.add_argument('--force',action='store_true'); a=p.parse_args()
    host=a.host or json.loads((a.root/'app/web.json').read_text())['public_host']
    print('renewed' if ensure(a.root,host,a.force) else 'unchanged')
