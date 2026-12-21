# Ansible: install tlsherd-agent on many hosts

Runs the same steps as a manual host setup (binary, dirs, `agent.local.cfg`,
systemd unit) over SSH as a **non-root** user with **`become` (sudo)**.

## Prerequisites

- Control machine: Ansible 2.14+ (collections not required beyond ansible-core)
- Targets: Linux systemd hosts with outbound HTTPS to GitHub Releases (or mirror)
- A way to become root on the host (see below) for: `/usr/local/bin`,
  `/var/lib/tlsherd-agent`, `/etc/tlsherd`, `/etc/systemd/system`, and the cert
  root (default `/cert`)

### Privilege escalation

The playbook sets `become: true`. Default method is **sudo**. If the host has no
`sudo` binary, Ansible fails with `sudo: not found` during fact gathering.

| Situation | Inventory vars | Run |
| --- | --- | --- |
| Non-root + sudo installed | (defaults) | `--ask-become-pass` if needed |
| Non-root, **no sudo** | `ansible_become_method=su` | `--ask-become-pass` (root password) |
| SSH as root | `ansible_user=root` + `ansible_become=false` | no become |

Prefer installing `sudo` on managed hosts when you can; `su` works but needs the
root password on every run unless you use other auth.

## Quick start

```sh
cd deploy/ansible
cp inventory.example.ini inventory.ini
# edit inventory.ini — list hosts under [tlsherd_agents], set become method
# edit group_vars/tlsherd_agents.yml — server URL / version / cert root

ansible-playbook -i inventory.ini install-agent.yml
# if sudo/su needs a password:
ansible-playbook -i inventory.ini install-agent.yml --ask-become-pass
```

One-off overrides:

```sh
ansible-playbook -i inventory.ini install-agent.yml \
  -e tlsherd_agent_version=v0.1.2 \
  -e tlsherd_server_url=https://tlsherd.domain.com:8444 \
  -e tlsherd_cert_root=/cert
```

Limit to a subset:

```sh
ansible-playbook -i inventory.ini install-agent.yml --limit web1.example.com
```

## What it installs

| Path | Source |
| --- | --- |
| `/usr/local/bin/tlsherd-agent` | GitHub Release `tlsherd-agent-linux-{amd64\|arm64}` |
| `/etc/tlsherd/agent.env` | `templates/agent.env.j2` (`TLSHERD_SERVER_URL`, cert root, …) |
| `/var/lib/tlsherd-agent/agent.local.cfg` | `templates/agent.local.cfg.j2` (nginx + systemd defaults) |
| `/etc/systemd/system/tlsherd-agent.service` | `templates/tlsherd-agent.service.j2` |
| cert root dir | created if missing (`tlsherd_cert_root`, default `/cert`) |

Unlike a hand-written unit with `-s` / `-d` flags, the playbook uses
`EnvironmentFile=/etc/tlsherd/agent.env` (same pattern as `deploy/tlsherd-agent.service`).
`ReadWritePaths` includes your cert root so `ProtectSystem=full` still allows installs.

Optional CA for the server TLS cert:

```yaml
# group_vars or -e
tlsherd_ca_file_src: files/ca.pem   # path relative to this playbook dir, or absolute
```

## After install

1. Accept pending enrollments in the tlsherd UI.
2. Assign domains to each server.
3. Optionally dry-run on one host: `sudo tlsherd-agent --once --dry-run`

## Notes

- Re-running the playbook upgrades the binary (same version URL with `force: true`)
  and refreshes env/unit; the service is restarted when those change.
- `agent.local.cfg` is written only when missing (`force: false`) so later UI
  pushes are not overwritten by the playbook defaults.
- Architecture is detected from `ansible_architecture` (`x86_64` → `amd64`,
  `aarch64` → `arm64`). Override with `tlsherd_agent_arch`.
- For `restart.type=docker`, use the docker unit from `deploy/` and adjust the
  playbook/template separately (needs `docker.sock`).
