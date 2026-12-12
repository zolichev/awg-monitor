"""Validate settings, preserve existing credentials on update, write runtime config."""
import getpass, hashlib, ipaddress, json, os, re, secrets
from pathlib import Path
from zoneinfo import ZoneInfo
from tls import valid_host


def atomic_json(path, data, group=0):
    p=path.with_name(path.name+'.tmp'); p.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n'); os.chown(p,0,group); os.chmod(p,0o640 if group else 0o600); p.replace(path)


def password_hash(password):
    if len(password)<12: raise ValueError('Password must have at least 12 characters')
    salt=secrets.token_bytes(32)
    return {'salt':salt.hex(),'hash':hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000).hex()}


def prompt():
    a=getpass.getpass('Password (minimum 12 characters): '); b=getpass.getpass('Repeat password: ')
    if a!=b: raise ValueError('Passwords do not match')
    return a


def main():
    r=Path('/opt/awg-monitor'); e=os.environ
    common={k.lower():int(e[k]) for k in ('INTERVAL','THRESHOLD','RETENTION_DAYS','RAW_HOURS')}
    port=int(e['PORT']); bind=str(ipaddress.ip_address(e['BIND'])); _,host=valid_host(e['PUBLIC_HOST']); ZoneInfo(e['TIMEZONE'])
    if not (1<=port<=65535 and 2<=common['interval']<=3600 and common['threshold']>=1 and 30<=common['retention_days']<=3650 and 24<=common['raw_hours']<common['retention_days']*24): raise ValueError('Invalid numeric settings')
    sec={k.lower():int(e[k]) for k in ('SESSION_TIMEOUT','MAX_LOGIN_ATTEMPTS','LOGIN_BLOCK_SECONDS')}
    if not (60<=sec['session_timeout']<=604800 and 1<=sec['max_login_attempts']<=100 and 10<=sec['login_block_seconds']<=86400): raise ValueError('Invalid auth settings')
    if not e['LOGIN'].strip() or len(e['LOGIN'])>128: raise ValueError('Invalid login')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/@-]*',e['IMAGE']): raise ValueError('Invalid image reference')
    web=r/'app/web.json'; old=json.loads(web.read_text()) if web.exists() else {}
    pw=e.get('PASSWORD','')
    if pw: auth=password_hash(pw)
    elif old.get('login')==e['LOGIN'] and all(k in old for k in ('salt','hash')): auth={k:old[k] for k in ('salt','hash')}
    else: auth=password_hash(prompt())
    atomic_json(r/'collector.json',{**common,**{k.lower():e[k] for k in ('CONTAINER','INTERFACE','CLIENTS_TABLE')}})
    atomic_json(web,{**common,**sec,**auth,'timezone':e['TIMEZONE'],'login':e['LOGIN'],'public_host':host,'port':port},65532)
    publish=f'[{bind}]:{port}:8080' if ':' in bind else f'{bind}:{port}:8080'
    p=r/'.env'; p.write_text(f'IMAGE={e["IMAGE"]}\nPUBLISH={publish}\n'); p.chmod(0o600)

if __name__=='__main__': main()
