"""Read-only HTTPS dashboard. Python standard library only."""
import csv
import hashlib
import hmac
import io
import json
import logging
import os
import secrets
import sqlite3
import ssl
import threading
import time
from datetime import datetime
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from zoneinfo import ZoneInfo

APP = Path(os.environ.get('AWG_APP', '/app'))
DATA = Path(os.environ.get('AWG_DATA', '/data'))
TLS = Path(os.environ.get('AWG_TLS', '/tls'))
CFG = json.loads((APP/'web.json').read_text())
ZONE = ZoneInfo(CFG['timezone'])
SALT = bytes.fromhex(CFG['salt'])
EXPECTED = bytes.fromhex(CFG['hash'])
HOST = CFG['public_host']
AUTHORITY = (f'[{HOST}]' if ':' in HOST else HOST) + (f":{CFG['port']}" if CFG['port'] != 443 else '')
ORIGIN = 'https://' + AUTHORITY
LOCK = threading.Lock()
SESSIONS = {}
ATTEMPTS = {}
COOKIE = '__Host-awg_session'
PERIODS = ('today','day','week','month')
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')


def stats(period, key=None):
    now = int(time.time())
    start = int(datetime.now(ZONE).replace(hour=0,minute=0,second=0,microsecond=0).timestamp()) if period=='today' else now-{'day':1,'week':7,'month':30}[period]*86400
    # Rollups retain complete hours; a boundary hour is included approximately.
    db = sqlite3.connect((DATA/'stats.sqlite').as_uri()+'?mode=ro', uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        db.execute('BEGIN')
        last = db.execute("SELECT v FROM meta WHERE k='last_ok'").fetchone()
        last = int(last[0]) if last else 0
        rolled = db.execute('SELECT 1 FROM hourly WHERE hour+3600>? LIMIT 1',(start,)).fetchone()
        unit = 3600 if rolled else 60
        bucket = max(unit, ((now-start)//120//unit+1)*unit)
        cte = '''WITH history AS (
            SELECT ts AS t,key,rx,tx,span,rx*8.0/span AS peak_up,tx*8.0/span AS peak_down FROM samples WHERE ts>?
            UNION ALL SELECT hour AS t,key,rx,tx,span,peak_up,peak_down FROM hourly WHERE hour+3600>?
        )'''
        totals = {r['key']:dict(r) for r in db.execute(cte+''' SELECT key,SUM(rx) AS up_bytes,SUM(tx) AS down_bytes,MAX(peak_up) AS peak_up,MAX(peak_down) AS peak_down,SUM(span) AS observed FROM history GROUP BY key''',(start,start))}
        peers=[]
        for p in db.execute('SELECT key,name,endpoint,ip,hs,rx,tx,seen,present,down,up FROM peers ORDER BY hs DESC'):
            p=dict(p); p.update(totals.get(p['key'],{})); peers.append(p)
        chart=[dict(r) for r in db.execute(cte+''' SELECT (t / ?) * ? AS t,SUM(tx)*8.0/? AS down,SUM(rx)*8.0/? AS up FROM history WHERE (? IS NULL OR key=?) GROUP BY 1 ORDER BY 1''',(start,start,bucket,bucket,bucket,bucket,key,key))]
        return {'now':now,'last':last,'interval':CFG['interval'],'threshold':CFG['threshold'],'start':start,'bucket':bucket,'timezone':CFG['timezone'],'peers':peers,'chart':chart,'retention':CFG['retention_days'],'aggregated':bool(rolled)}
    finally:
        db.close()


def csv_data(data):
    def safe(s):
        s=str(s)
        return "'"+s if s.lstrip().startswith(('=','+','-','@')) or s.startswith(('\t','\r','\n')) else s
    out=io.StringIO(); w=csv.writer(out)
    fields=['name','ip','endpoint','hs','present','down_bytes','up_bytes','peak_down','peak_up','observed']
    w.writerow(fields)
    for p in data['peers']:
        w.writerow([safe(p.get(k,'')) if k in ('name','ip','endpoint') else p.get(k,'') for k in fields])
    return out.getvalue().encode('utf-8-sig')


def token_from(headers):
    try:
        c=SimpleCookie(); c.load(headers.get('Cookie','')); return c[COOKIE].value if COOKIE in c else ''
    except CookieError:
        return ''


def session_ok(token):
    with LOCK:
        return SESSIONS.get(token,0)>time.monotonic()


def allow_attempt(ip):
    now=time.monotonic(); window=CFG['login_block_seconds']; limit=CFG['max_login_attempts']
    with LOCK:
        for k,(_,end) in list(ATTEMPTS.items()):
            if end<=now: ATTEMPTS.pop(k,None)
        count,end=ATTEMPTS.get(ip,(0,now+window))
        if count>=limit or (ip not in ATTEMPTS and len(ATTEMPTS)>=4096): return False
        ATTEMPTS[ip]=(count+1,end); return True


def new_session(ip):
    now=time.monotonic()
    with LOCK:
        ATTEMPTS.pop(ip,None)
        for t,expiry in list(SESSIONS.items()):
            if expiry<=now: SESSIONS.pop(t,None)
        if len(SESSIONS)>=256: SESSIONS.pop(min(SESSIONS,key=SESSIONS.get))
        token=secrets.token_urlsafe(32); SESSIONS[token]=now+CFG['session_timeout']; return token


class Handler(BaseHTTPRequestHandler):
    server_version='AWG Monitor'; sys_version=''
    def log_message(self,*_): pass  # do not log client identities, URL queries or credentials
    def reply(self,status,body=b'',ctype='text/plain; charset=utf-8',headers=()):
        self.send_response(status); self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(len(body)))
        for k,v in {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}.items(): self.send_header(k,v)
        for k,v in headers: self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)
    def redirect(self,path,headers=()): self.reply(303,headers=(('Location',path),*headers))
    def valid_host(self):
        return self.headers.get('Host','').lower() == AUTHORITY.lower()
    def valid_origin(self):
        return self.headers.get('Origin')==ORIGIN and self.headers.get('Sec-Fetch-Site','same-origin')=='same-origin'
    def static(self,file,ctype): self.reply(200,(APP/'static'/file).read_bytes(),ctype+'; charset=utf-8')
    def do_GET(self):
        if not self.valid_host(): return self.reply(400,b'Use configured PUBLIC_HOST and PORT')
        url=urlsplit(self.path)
        if url.path=='/style.css': return self.static('style.css','text/css')
        if url.path=='/login': return self.static('login.html','text/html')
        if not session_ok(token_from(self.headers)):
            return self.reply(401,b'Authentication required') if url.path.startswith('/api/') else self.redirect('/login')
        if url.path in ('/api/stats','/api/export.csv'):
            q=parse_qs(url.query); period=q.get('period',['today'])[0]; key=q.get('key',[None])[0]
            if period not in PERIODS or (key is not None and len(key)>128): return self.reply(400,b'Invalid query')
            try:
                d=stats(period,key)
                if url.path.endswith('.csv'):
                    return self.reply(200,csv_data(d),'text/csv; charset=utf-8',(('Content-Disposition','attachment; filename="awg-stats.csv"'),))
                return self.reply(200,json.dumps(d,ensure_ascii=False).encode(),'application/json; charset=utf-8')
            except sqlite3.Error as e:
                logging.error('SQLite error: %s',e); return self.reply(503,b'Database not ready')
        if url.path=='/': return self.static('index.html','text/html')
        if url.path=='/app.js': return self.static('app.js','application/javascript')
        return self.reply(404,b'Not found')
    def do_POST(self):
        # Read bounded request body before responding, including rejected requests.
        try: length=int(self.headers.get('Content-Length','0'))
        except ValueError: return self.reply(400,b'Invalid body')
        if not 0<=length<=8192 or self.headers.get('Transfer-Encoding'): return self.reply(400,b'Invalid body')
        body=self.rfile.read(length)
        if not self.valid_host() or not self.valid_origin(): return self.reply(403,b'Invalid origin')
        if self.path=='/logout':
            with LOCK: SESSIONS.pop(token_from(self.headers),None)
            return self.redirect('/login',(('Set-Cookie',f'{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0'),))
        if self.path!='/login': return self.reply(404,b'Not found')
        if self.headers.get_content_type()!='application/x-www-form-urlencoded': return self.reply(415,b'Invalid content type')
        if not length: return self.reply(400,b'Invalid body')
        ip=self.client_address[0]
        if not allow_attempt(ip): return self.reply(429,'Слишком много попыток. Попробуйте позже.'.encode(),headers=(('Retry-After',str(CFG['login_block_seconds'])),))
        try:
            form=parse_qs(body.decode(),max_num_fields=4); user=form.get('login',[''])[0]; pwd=form.get('password',[''])[0]
        except (ValueError,UnicodeError): return self.reply(400,b'Invalid body')
        good_hash=hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',pwd.encode(),SALT,600000),EXPECTED)
        if not (good_hash and hmac.compare_digest(user.encode(),CFG['login'].encode())):
            return self.redirect('/login?error=1')
        token=new_session(ip)
        return self.redirect('/',(('Set-Cookie',f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={CFG['session_timeout']}"),))


class Server(ThreadingHTTPServer):
    daemon_threads=True
    slots=threading.BoundedSemaphore(16)
    def get_request(self):
        sock,addr=super().get_request(); sock.settimeout(10); return sock,addr
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False): return self.shutdown_request(request)
        try: super().process_request(request,address)
        except BaseException: self.slots.release(); raise
    def process_request_thread(self,request,address):
        try:
            with self.context.wrap_socket(request,server_side=True) as tls:
                self.finish_request(tls,address)
        except (OSError,ValueError): pass
        finally:
            self.shutdown_request(request); self.slots.release()


def main():
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(TLS/'server.crt',TLS/'server.key')
    server=Server(('0.0.0.0',int(os.environ.get('AWG_INTERNAL_PORT','8080'))),Handler); server.context=context
    logging.info('HTTPS started'); server.serve_forever()

if __name__=='__main__': main()
