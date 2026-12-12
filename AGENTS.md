# Instructions for coding agents

AWG Monitor is a read-only monitoring service for AmneziaWG 2.0. Target Ubuntu 24.04, Python 3.9+ stdlib, Docker Compose v2. README is in Russian; user-facing changes should update it and CHANGELOG.md.

- Keep collector on host (systemd root for docker exec/inspect), web in container UID/GID 65532. Never mount Docker socket, AWG private config or CA private key into web. Do not modify/restart VPN.
- Preserve v1.0 schema and existing SQLite history. Rollups must be transactional and idempotent. Include migration tests for schema changes. Respect download/upload direction, missing samples and counter resets.
- Keep TLS enabled. Use local self-signed CA, SAN for configured host, leaf renewal without changing CA. Never commit credentials, private keys, runtime config, databases or real user addresses. No hardcoded default password.
- Do not weaken read-only DB, origin checking, cookie flags or file permissions to fix bugs. No external frontend CDN. Keep user-supplied values escaped via textContent and parameterized SQL.
- Run Bash syntax checks, Python compile, Node syntax checks, `sudo python3 -m unittest discover -s tests -v` on disposable Linux. Docker/systemd integration requires target-like environment; disclose untested parts. Never run install/uninstall on the developer host without explicit permission.
- Prefer small independent changes and meaningful tests. `config.env.example` is canonical user configuration; `config.env` is local and ignored by Git.
