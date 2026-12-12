import json, os, sqlite3, subprocess, time, sys, signal
from pathlib import Path
BASE=Path(__file__).resolve().parent
cfg=json.loads((BASE/'collector.json').read_text())
DB=BASE/'data'/'stats.sqlite'

def docker(*args):
    return subprocess.check_output(['docker','exec',cfg['container'],*args],text=True,timeout=15,stderr=subprocess.PIPE)

def names():
    try:
        table=json.loads(docker('cat',cfg['clients_table']))
        return {x['clientId']:(x.get('userData') or {}).get('clientName') or 'Без имени' for x in table}
    except Exception as e:
        print('clientsTable:',type(e).__name__,file=sys.stderr,flush=True)
        return None

def collect(db, name_map):
    raw=docker('awg','show',cfg['interface'],'dump')
    now=int(time.time())
    rows=raw.splitlines()
    if not rows or len(rows[0].split('\t'))<4: raise ValueError('Unexpected AWG dump')
    peers=[]
    for line in rows[1:]:
        f=line.split('\t')
        if len(f)<8: raise ValueError('Unexpected peer row')
        key,_,endpoint,ip,hs,rx,tx,_=f[:8]
        peers.append((key,endpoint,ip,int(hs),int(rx),int(tx)))
    # Container identity helps detect restarts even if new counters exceed old counters.
    generation=subprocess.check_output(['docker','inspect','--format','{{.Id}} {{.State.StartedAt}}',cfg['container']],text=True,timeout=10).strip()
    with db:
        existing={r[0] for r in db.execute('SELECT key FROM peers WHERE present=1')}
        db.execute('UPDATE peers SET present=0')
        for key,endpoint,ip,hs,rx,tx in peers:
            old=db.execute('SELECT name,rx,tx,seen,generation,present FROM peers WHERE key=?',(key,)).fetchone()
            name=(name_map or {}).get(key) or (old[0] if old else 'Unknown '+key[:8])
            dr=dt=0; span=0
            # present was reset above; check previous timestamp instead.
            if old and key in existing and old[4]==generation and 0<now-old[3]<=max(60,cfg['interval']*3) and rx>=old[1] and tx>=old[2]:
                dr,dt,span=rx-old[1],tx-old[2],now-old[3]
            db.execute('INSERT INTO peers VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET name=excluded.name,endpoint=excluded.endpoint,ip=excluded.ip,hs=excluded.hs,rx=excluded.rx,tx=excluded.tx,seen=excluded.seen,generation=excluded.generation,present=1,down=excluded.down,up=excluded.up',(key,name,endpoint,ip,hs,rx,tx,now,generation,1,dt*8/span if span else None,dr*8/span if span else None))
            if span:
                db.execute('INSERT INTO samples VALUES(?,?,?,?,?)',(now,key,dr,dt,span))
        db.execute('INSERT INTO meta VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v',('last_ok',str(now)))


def compact(db, now):
    # Only complete UTC hours; insert and delete in the same transaction.
    cutoff=((now-cfg.get('raw_hours',48)*3600)//3600)*3600
    retention=now-cfg['retention_days']*86400
    with db:
        db.execute('DELETE FROM samples WHERE ts<?',(retention,))
        db.execute('''INSERT INTO hourly(hour,key,rx,tx,span,peak_up,peak_down)
            SELECT (ts/3600)*3600,key,SUM(rx),SUM(tx),SUM(span),MAX(rx*8.0/span),MAX(tx*8.0/span)
            FROM samples WHERE ts<? GROUP BY (ts/3600)*3600,key
            ON CONFLICT(hour,key) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx,
            span=span+excluded.span,peak_up=MAX(peak_up,excluded.peak_up),peak_down=MAX(peak_down,excluded.peak_down)''',(cutoff,))
        db.execute('DELETE FROM samples WHERE ts<?',(cutoff,))
        db.execute('DELETE FROM hourly WHERE hour+3600<=?',(retention,))
        db.execute('DELETE FROM peers WHERE present=0 AND seen<? AND NOT EXISTS(SELECT 1 FROM hourly WHERE hourly.key=peers.key) AND NOT EXISTS(SELECT 1 FROM samples WHERE samples.key=peers.key)',(retention,))

def main():
    DB.parent.mkdir(exist_ok=True)
    db=sqlite3.connect(DB,timeout=15)
    db.executescript('''PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
    CREATE TABLE IF NOT EXISTS peers(key TEXT PRIMARY KEY,name TEXT,endpoint TEXT,ip TEXT,hs INTEGER,rx INTEGER,tx INTEGER,seen INTEGER,generation TEXT,present INTEGER,down REAL,up REAL);
    CREATE TABLE IF NOT EXISTS samples(ts INTEGER,key TEXT,rx INTEGER,tx INTEGER,span INTEGER);
    CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts);
    CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);
    CREATE INDEX IF NOT EXISTS samples_key_ts ON samples(key,ts);
    CREATE TABLE IF NOT EXISTS hourly(hour INTEGER,key TEXT,rx INTEGER,tx INTEGER,span INTEGER,peak_up REAL,peak_down REAL,PRIMARY KEY(hour,key));
    CREATE INDEX IF NOT EXISTS hourly_key ON hourly(key,hour);''')
    def stop(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM,stop)
    try:
        loop(db)
    finally:
        db.close()

def loop(db):
    name_map=None; next_names=0; next_compact=0
    while True:
        start=time.monotonic()
        try:
            if start>=next_names:
                new=names()
                if new is not None: name_map=new
                next_names=start+30
            collect(db,name_map)
            if start>=next_compact:
                compact(db,int(time.time()))
                next_compact=start+300
        except Exception as e:
            print('Collection failed:',type(e).__name__,str(e) if isinstance(e,sqlite3.Error) else 'see container/interface configuration',file=sys.stderr,flush=True)
        time.sleep(max(0.2,cfg['interval']-(time.monotonic()-start)))
    

if __name__=='__main__':
    main()
