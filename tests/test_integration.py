"""Local integration: mock Docker's AWG output, use actual SQLite and TLS HTTP.
Run as root on disposable Linux for UID/GID and read-only permission check.
No running Docker engine or VPN is needed.
"""
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from tls import ensure,valid_host


def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


@unittest.skipUnless(os.geteuid()==0,'root required for UID/GID and certificate filesystem tests')
class Integration(unittest.TestCase):
    def test_https_migration_and_auth(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp); r.chmod(0o755)
            app=r/'app'; data=r/'data'; app.mkdir(); data.mkdir(); shutil.copytree(ROOT/'web/static',app/'static')
            cdir=r/'collector'; cdir.mkdir(); shutil.copy(ROOT/'collector/collector.py',cdir/'collector.py')
            cfg={'container':'amnezia-awg2','interface':'awg0','clients_table':'/opt/amnezia/awg/clientsTable','interval':10,'threshold':180,'retention_days':90,'raw_hours':48}
            (cdir/'collector.json').write_text(json.dumps(cfg)); c=load_module('collector_test',cdir/'collector.py')
            # Old v1.0 schema, then v1.1 migration using the actual collector main().
            db=sqlite3.connect(data/'stats.sqlite'); db.executescript('''CREATE TABLE peers(key TEXT PRIMARY KEY,name TEXT,endpoint TEXT,ip TEXT,hs INTEGER,rx INTEGER,tx INTEGER,seen INTEGER,generation TEXT,present INTEGER,down REAL,up REAL);CREATE TABLE samples(ts INTEGER,key TEXT,rx INTEGER,tx INTEGER,span INTEGER);CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT);'''); db.close()
            c.DB=data/'stats.sqlite'
            with patch.object(c,'loop',lambda db:None): c.main()
            db=sqlite3.connect(c.DB); now=int(time.time()); hs=now-20
            def dump(rx,tx): return f'private\tpublic\t51820\t0\npeer\tpsk\t192.0.2.1:1234\t10.8.1.2/32\t{hs}\t{rx}\t{tx}\t25\n'
            with patch.object(c,'docker',return_value=dump(100,200)),patch.object(c.subprocess,'check_output',return_value='container started'),patch.object(c.time,'time',return_value=now-10): c.collect(db,{'peer':'=test client'})
            with patch.object(c,'docker',return_value=dump(200,500)),patch.object(c.subprocess,'check_output',return_value='container started'),patch.object(c.time,'time',return_value=now): c.collect(db,{'peer':'=test client'})
            old=now-3*86400
            with db: db.execute('INSERT INTO samples VALUES(?,?,?,?,?)',(old,'peer',1000,2000,10))
            c.compact(db,now); c.compact(db,now)
            self.assertEqual(db.execute('SELECT rx,tx,span FROM hourly').fetchone(),(1000,2000,10)); self.assertEqual(db.execute('SELECT COUNT(*) FROM samples').fetchone()[0],1)
            # Keep writer open so WAL and SHM remain available; web may only read.
            for f in data.iterdir(): os.chown(f,0,65532); f.chmod(0o640)
            os.chown(data,0,65532); data.chmod(0o2750)
            self.assertTrue(ensure(r,'127.0.0.1')); ca=(r/'ca/ca.crt').read_bytes(); self.assertFalse(ensure(r,'127.0.0.1')); self.assertTrue(ensure(r,'127.0.0.1',True)); self.assertEqual(ca,(r/'ca/ca.crt').read_bytes())
            with socket.socket() as s: s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
            salt=b'test-salt'; password='test-password-123'; login='admin'
            (app/'web.json').write_text(json.dumps({**cfg,'public_host':'127.0.0.1','port':port,'timezone':'UTC','login':login,'salt':salt.hex(),'hash':hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000).hex(),'session_timeout':3600,'max_login_attempts':3,'login_block_seconds':60}))
            env={**os.environ,'AWG_APP':str(app),'AWG_DATA':str(data),'AWG_TLS':str(r/'tls'),'AWG_INTERNAL_PORT':str(port),'PYTHONDONTWRITEBYTECODE':'1'}
            def unprivileged(): os.setgroups([]); os.setgid(65532); os.setuid(65532)
            shutil.copy(ROOT/'web/web.py',app/'web.py')
            for path in [app,*app.rglob('*')]:
                os.chown(path,0,65532); path.chmod(0o750 if path.is_dir() else 0o640)
            check=subprocess.run([sys.executable,'-c','import os,sys; sys.exit(0 if not os.access(sys.argv[1], os.W_OK) else 1)',str(data/'stats.sqlite')],preexec_fn=unprivileged)
            self.assertEqual(check.returncode,0)
            proc=subprocess.Popen([sys.executable,str(app/'web.py')],env=env,preexec_fn=unprivileged,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            ctx=ssl.create_default_context(cafile=str(r/'ca/ca.crt')); origin=f'https://127.0.0.1:{port}'
            def request(method,path,body=None,headers=None):
                conn=http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=4)
                try:
                    conn.request(method,path,body,headers or {}); resp=conn.getresponse(); return resp.status,dict(resp.getheaders()),resp.read()
                finally: conn.close()
            try:
                for _ in range(50):
                    try: self.assertEqual(request('GET','/login')[0],200); break
                    except OSError: time.sleep(.1)
                else: self.fail('server failed to start')
                self.assertEqual(request('GET','/api/stats')[0],401)
                h={'Content-Type':'application/x-www-form-urlencoded','Origin':origin}
                self.assertEqual(request('POST','/login',urlencode({'login':login,'password':password}),{'Content-Type':h['Content-Type'],'Origin':'https://evil.example'})[0],403)
                status,headers,_=request('POST','/login',urlencode({'login':login,'password':password}),h); self.assertEqual(status,303)
                cookie=headers['Set-Cookie']; self.assertIn('Secure',cookie); self.assertIn('HttpOnly',cookie); self.assertIn('SameSite=Strict',cookie)
                auth={'Cookie':cookie.split(';')[0]}
                status,_,body=request('GET','/api/stats?period=week&key=peer',headers=auth); self.assertEqual(status,200,body); result=json.loads(body); peer=result['peers'][0]; self.assertEqual((peer['up_bytes'],peer['down_bytes']),(1100,2300)); self.assertEqual(peer['name'],'=test client'); self.assertTrue(result['aggregated'])
                status,_,body=request('GET','/api/export.csv?period=week',headers=auth); self.assertEqual(status,200); self.assertIn(b"'=test client",body)
                self.assertEqual(request('POST','/logout',headers={**auth,'Origin':origin})[0],303); self.assertEqual(request('GET','/api/stats',headers=auth)[0],401)
                for _ in range(3): self.assertEqual(request('POST','/login',urlencode({'login':login,'password':'wrong'}),h)[0],303)
                self.assertEqual(request('POST','/login',urlencode({'login':login,'password':password}),h)[0],429)
            finally:
                proc.terminate(); output=proc.communicate(timeout=10)[0]; db.close()
                if proc.returncode not in (-15,0): print(output.decode(),file=sys.stderr)


class HostValidation(unittest.TestCase):
    def test_host(self):
        self.assertEqual(valid_host('192.0.2.1'),('IP','192.0.2.1'))
        self.assertEqual(valid_host('VPN.Example.org'),('DNS','vpn.example.org'))
        with self.assertRaises(ValueError): valid_host('https://vpn.example.org:8088')

if __name__=='__main__': unittest.main()
