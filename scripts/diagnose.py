"""Executed inside web container as its actual unprivileged user."""
import json, socket, ssl, sqlite3, time
from pathlib import Path
cfg=json.loads(Path('/app/web.json').read_text()); host=cfg['public_host']
authority=(f'[{host}]' if ':' in host else host)+(f":{cfg['port']}" if cfg['port']!=443 else '')
with sqlite3.connect('file:/data/stats.sqlite?mode=ro',uri=True,timeout=5) as db:
    print('Clients:',db.execute('SELECT COUNT(*) FROM peers WHERE present=1').fetchone()[0])
    print('Samples:',db.execute('SELECT COUNT(*) FROM samples').fetchone()[0])
    print('Hourly:',db.execute('SELECT COUNT(*) FROM hourly').fetchone()[0])
    last=db.execute("SELECT v FROM meta WHERE k='last_ok'").fetchone(); age=int(time.time())-int(last[0]) if last else 10**9
    print('Last sample:',age,'sec ago')
    if age>max(30,cfg['interval']*3): raise RuntimeError('Stale collector')
# CA certificate is public, mounted as part of tls directory; hostname verification enabled.
context=ssl.create_default_context(cafile='/tls/ca.crt')
with socket.create_connection(('127.0.0.1',8080),timeout=5) as sock, context.wrap_socket(sock,server_hostname=host) as tls:
    tls.sendall(f'GET /login HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n'.encode()); response=tls.makefile('rb').readline()
    if b' 200 ' not in response: raise RuntimeError(response)
    print('HTTPS:',tls.version(),response.decode().strip())
