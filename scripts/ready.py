import sqlite3, sys, time
from pathlib import Path
path=Path('/opt/awg-monitor/data/stats.sqlite')
started=int(sys.argv[1]); deadline=time.monotonic()+90
while time.monotonic()<deadline:
    try:
        with sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=1) as db:
            row=db.execute("SELECT v FROM meta WHERE k='last_ok'").fetchone()
            db.execute('SELECT COUNT(*) FROM hourly').fetchone()
            if row and int(row[0])>=started: sys.exit(0)
    except (sqlite3.Error,ValueError): pass
    time.sleep(1)
sys.exit('Collector did not produce fresh data')
