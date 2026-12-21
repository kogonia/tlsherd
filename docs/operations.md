# Operations runbooks

## Backup

Back up both parts together; they reference each other.

```sh
# 1. database
pg_dump --format=custom --file=tlsherd-$(date +%F).dump "$TLSHERD_DATABASE_URL"
# 2. certificate store (contains private keys: encrypt the archive)
sudo tar --create --gzip --file=tlsherd-data-$(date +%F).tar.gz -C /var/lib/tlsherd .
```

Take them while the server is idle or stopped for a consistent pair; certificate files are
immutable and only added, so a data-dir copy that is *newer* than the database is safe. Also
keep `/etc/tlsherd/server.env` and the server TLS key in your secret store. Agents need no
backup: they re-enroll (a new key is issued after approval).

## Restore

1. Stop `tlsherd-server`.
2. Recreate an empty database and restore: `pg_restore --clean --if-exists --dbname="$TLSHERD_DATABASE_URL" tlsherd-YYYY-MM-DD.dump`
   (or `createdb` + `pg_restore --dbname=...` for a fresh instance).
3. Restore the data dir: `sudo tar --extract --gzip --file=tlsherd-data-….tar.gz -C /var/lib/tlsherd && sudo chown -R tlsherd:tlsherd /var/lib/tlsherd`.
4. Start the server and check `/readyz`, **Domains** (current versions present) and
   **Events**. Agents keep working if their IP and key are unchanged; otherwise they appear in
   the enrollment queue as identity changes: accept them *linking the existing server*.

## Rollback

### Bad certificate deployed

1. **Domains → domain → Versions → Roll back** on the last known good version and give a reason
   (or `POST /api/v1/domains/{id}/rollback {"version": N, "reason": "..."}`).
2. Agents pick the old version up on their next poll (`poll_interval`; default 12 h). To speed
   up, lower `poll_interval` in the agent schedule config, or restart `tlsherd-agent` on the hosts.
   Outside the maintenance window the agent only stages the files unless the installed
   certificate is within `urgent_threshold` of expiry, the fingerprint is already on disk
   (rollback), or the current version is marked **Deploy ASAP** (upload checkbox or
   **Mark ASAP** on the version). ASAP clears automatically once every assigned server has
   applied successfully.
3. Watch **Events** (`agent_apply_failed`, `agent_verify_failed`, `agent_post_check_mismatch`) and
   **Monitor → Check now** to confirm that endpoints serve the expected fingerprint.

### Agent-side failure

The agent snapshots the active files before every install, and automatically restores them when
install, pre-start validation, or restart fails, then reports the failure (check the event
details). Manual recovery on a host: `<cert_root>/<fqdn>/backups/<timestamp>/` holds the previous
files and `<cert_root>/<fqdn>/versions/<fingerprint>/` every installed version; point `current`
back and reload the service.

### Bad schedule config

In **Servers → Schedule configuration** use **Force from defaults** (with confirmation), or fix
**Agent defaults**. Agents adopt the new document on the next poll; previous schedule is
`config.cfg.prev` under `TLSHERD_AGENT_DIR`.

### Bad local service config

Edit **Servers → Agent local config** and save for the agent to pull, or fix
`$TLSHERD_AGENT_DIR/agent.local.cfg` on the host (default `/var/lib/tlsherd-agent/agent.local.cfg`).
The previous file is `agent.local.cfg.prev` (copy it back over the active file and
restart the agent).

### Compromised agent key or host

**Servers → server → Revoke all keys** (or **Rotate agent key**), then delete the server if the
host is gone. Rotate the certificates that host could read.

## Operator cheat sheet

| Task | Where |
| --- | --- |
| First admin password | Server logs (WARN) → Account page |
| Accept agent | **Enrollments** |
| Domain without group | **Domains** (groups optional; assign later) |
| Upload domain cert | Domain page; cert file may be leaf-only or fullchain. Same leaf with a new chain is a new version. **Resubmit** reinstalls the current bytes. |
| Fingerprint / leaf SHA-256 | Fingerprint is the bundle id for new uploads; leaf SHA-256 matches `openssl x509 -fingerprint -sha256` |
| CA / partner client pin / our mTLS client | **Managed certs** (kinds: `ca`, `allowed_client`, `mtls_client`) |
| Link CA to domain(s) (one CA per domain; leaf must match) | Managed cert → Linked domains; link/upload confirms `ca_mismatch` |
| Notify on managed cert expiry | Notification account → Include managed + allow all / managed_cert scope / domain·group of a linked domain |
| Deploy our mTLS client to hosts | Managed cert (`mtls_client`) → Servers assignment (same install/restart as domains) |
| Probe partner host with client cert | **Monitor** → dial address + mTLS client cert; optional per-endpoint interval |
| Global probe interval / timeout / expiring window | **Settings → Monitor** |
| Host nginx/haproxy/… | **Servers → Agent local config** or edit `agent.local.cfg` — see [Agent guide](agent.md) |
| Poll / maintenance window | **Agent defaults** or per-server schedule config |
| Clear a stuck event | **Events → Dismiss** (events do not auto-expire) |
| Deploy new cert outside window | Upload with **Deploy ASAP**, or **Mark ASAP** on current version |
| Auto-accept agent IP changes | **Settings → General → Allow IP change** |
| Notification delivery status | **Events** filter `notification.sent` / `notification.failed` / `notification.skipped` |
| Agent binary version | **Servers** Version column (stamped at build; unstamped = `unknown`) |
| Preview agent actions | `tlsherd-agent --once --dry-run` on the host |
