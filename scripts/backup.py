import os, sqlite3, sys
from datetime import datetime, timezone
from pathlib import Path
root=Path('/opt/awg-monitor')
source=root/'data/stats.sqlite'
if not source.exists(): sys.exit('Database does not exist')
folder=root/'backups'; folder.mkdir(mode=0o700,exist_ok=True)
os.umask(0o077)
out=folder/('stats-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.sqlite')
try:
    with sqlite3.connect(source.as_uri()+'?mode=ro',uri=True,timeout=10) as src, sqlite3.connect(out) as dst:
        src.backup(dst)
        if dst.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise RuntimeError('Backup integrity check failed')
except BaseException:
    out.unlink(missing_ok=True); raise
print(out)
