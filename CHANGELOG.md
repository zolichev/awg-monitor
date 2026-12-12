# Changelog

## 1.1.0

- Source tree and Docker Compose deployment, separate config, README and AGENTS.md.
- Correct systemd Group=root; verify collector freshness and unprivileged SQLite reads during install.
- Built-in HTTPS: local self-signed CA, SAN leaf certificates, daily renewal timer; CA preserved on updates.
- Form login, PBKDF2 password hashes, bounded in-memory sessions, logout, origin validation, rate limiting, worker cap.
- v1.0 database migration and backup; transactional hourly rollups, client charts, CSV export.
- Management CLI and data-preserving uninstall. Integration tests and CI workflow.

## 1.0

- Initial single-file installer, collector, SQLite, HTTP Basic Auth dashboard.
