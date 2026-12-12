#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run: sudo bash install.sh'; exit 1; }
SRC=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=/opt/awg-monitor
umask 077
for cmd in docker python3 systemctl openssl flock; do command -v "$cmd" >/dev/null || { echo "Missing: $cmd"; exit 1; }; done
docker compose version >/dev/null || { echo 'Docker Compose v2 plugin required'; exit 1; }
[[ -f $SRC/config.env ]] || { echo 'Copy config.env.example to config.env and edit PUBLIC_HOST'; exit 1; }
# config.env is executable Bash. Only run from a trusted checkout.
set -a
source "$SRC/config.env.example"
source "$SRC/config.env"
set +a
[[ -n $PUBLIC_HOST ]] || { echo 'Set PUBLIC_HOST to the public IP or DNS name in config.env'; exit 1; }
[[ $IMAGE =~ ^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$ ]] || { echo 'Invalid IMAGE'; exit 1; }
docker info >/dev/null
docker exec "$CONTAINER" awg show "$INTERFACE" >/dev/null || { echo 'Check VPN container and interface'; exit 1; }
docker pull "$IMAGE"
exec 9>/run/lock/awg-monitor.lock
flock -x 9
install -d -m 0700 "$ROOT" "$ROOT/scripts" "$ROOT/backups"
install -d -m 0750 "$ROOT/app" "$ROOT/app/static" "$ROOT/tls"
install -d -m 2750 "$ROOT/data"
chown root:65532 "$ROOT/app" "$ROOT/app/static" "$ROOT/data" "$ROOT/tls"
chmod 2750 "$ROOT/data"
# Back up v1.0 or a previous v1.1 before migration. Never delete existing history.
if [[ -f $ROOT/data/stats.sqlite ]]; then python3 "$SRC/scripts/backup.py"; fi
python3 "$SRC/scripts/configure.py"
unset PASSWORD
python3 "$SRC/scripts/tls.py" --root "$ROOT"
install -m 0640 -o root -g 65532 "$ROOT/ca/ca.crt" "$ROOT/tls/ca.crt"
# Shut down old web before touching database permissions or replacing files.
if docker inspect awg-monitor-web >/dev/null 2>&1; then docker rm -f awg-monitor-web >/dev/null; fi
systemctl stop awg-monitor-collector.service 2>/dev/null || true
install -m 0600 "$SRC/collector/collector.py" "$ROOT/collector.py"
install -m 0640 -o root -g 65532 "$SRC/web/web.py" "$ROOT/app/web.py"
install -m 0640 -o root -g 65532 "$SRC/scripts/diagnose.py" "$ROOT/app/diagnose.py"
for f in "$SRC"/web/static/*; do install -m 0640 -o root -g 65532 "$f" "$ROOT/app/static/"; done
for f in "$SRC"/scripts/*.py; do install -m 0600 "$f" "$ROOT/scripts/"; done
install -m 0600 "$SRC/docker-compose.yml" "$ROOT/docker-compose.yml"
install -m 0600 "$SRC/VERSION" "$ROOT/VERSION"
find "$ROOT/data" -maxdepth 1 -type f -exec chown root:65532 {} + -exec chmod 0640 {} +
install -m 0644 "$SRC/collector/collector.service" /etc/systemd/system/awg-monitor-collector.service
install -m 0644 "$SRC/scripts/awg-monitor-cert.service" /etc/systemd/system/awg-monitor-cert.service
install -m 0644 "$SRC/scripts/awg-monitor-cert.timer" /etc/systemd/system/awg-monitor-cert.timer
install -m 0755 "$SRC/scripts/awg-monitor" /usr/local/bin/awg-monitor
systemctl daemon-reload
started=$(date +%s)
systemctl enable --now awg-monitor-collector.service
if ! python3 "$ROOT/scripts/ready.py" "$started"; then journalctl -u awg-monitor-collector.service -n 30 --no-pager >&2; exit 1; fi
docker compose --project-directory "$ROOT" -p awg-monitor -f "$ROOT/docker-compose.yml" up -d
ok=0
for _ in {1..15}; do
 if docker exec awg-monitor-web python /app/diagnose.py; then ok=1; break; fi
 sleep 2
done
if [[ $ok != 1 ]]; then docker logs --tail 50 awg-monitor-web >&2 || true; docker stop awg-monitor-web >/dev/null || true; echo 'Web readiness failed; web stopped' >&2; exit 1; fi
systemctl enable --now awg-monitor-cert.timer
python3 - <<'PY'
import json
from pathlib import Path
c=json.loads(Path('/opt/awg-monitor/app/web.json').read_text()); h=c['public_host']; h=f'[{h}]' if ':' in h else h
print(f"\nHTTPS: https://{h}:{c['port']}\nCA to trust: /opt/awg-monitor/ca/ca.crt\nManagement: sudo awg-monitor status")
PY
openssl x509 -in "$ROOT/ca/ca.crt" -noout -fingerprint -sha256
