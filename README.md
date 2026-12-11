# fail2ban-success-reset

Reset pending SSH failure counts after a successful login, while counting failures over an exact, persistent rolling window.

[繁體中文](docs/README.zh-TW.md) · [Design](docs/design.md) · [Security](SECURITY.md) · [GPLv3](LICENSE)

Fail2Ban normally counts failures within `findtime`; a successful login does not clear the source IP's pending failure count. This extension adds that behavior to an existing `sshd` jail, keeps individual failure events in SQLite, and leaves firewall enforcement and existing bans with Fail2Ban.

## Default policy

| Event | Result |
| --- | --- |
| The same IP accumulates 10 detected failures in the last 30 days | Permanently ban SSH through the existing jail actions |
| That IP successfully authenticates to any SSH account before reaching the threshold | Reset its pending failure count |
| An individual failure becomes more than 30 days old | Stop counting it |
| A source matches existing `ignoreip` / `ignoreself` rules | Keep ignoring it |
| Fail2Ban restarts | Retain pending counters and success markers |
| A source is already banned or has a ban queued | Do not automatically unban or cancel the ticket |

The window is **30 × 24 hours**, not a calendar month. A reset applies to the **source IP across SSH accounts**, not to one username. Sources sharing a public IP share the same counter.

## Compatibility

Tested with **Ubuntu 24.04, Fail2Ban 1.0.2, and the system Python 3.12**. This is an independent extension using internal Fail2Ban filter and failure-manager interfaces. The installer refuses other Fail2Ban versions; re-test and adapt before expanding support. It is not an upstream Fail2Ban feature.

Use an existing, enabled `sshd` jail with the standard `sshd` filter and a working banning action. Backend, port, firewall and notification actions, ignore rules, and other jails are preserved by the installer. No private network is automatically whitelisted.

## Install

Install Fail2Ban using your distribution, configure its SSH jail, and review this repository before running code as root. Use the **system Python** that can import the distribution's `fail2ban` package; do not install an unrelated PyPI package.

```bash
git clone https://github.com/hsin-labs/fail2ban-success-reset.git
cd fail2ban-success-reset

# Stage and validate without changing services or firewall rules.
bash scripts/install.sh --check

# Back up, install, validate, and restart only the Fail2Ban sshd jail.
sudo bash scripts/install.sh
```

To choose a different threshold at installation, use `--maxretry N`. The default is 10.

The installer creates:

```text
/etc/fail2ban/action.d/success-reset.py
/etc/fail2ban/jail.d/99-success-reset.local
```

It stages the effective configuration, preserves existing SSH actions explicitly, validates the result, backs up the two managed files, and verifies the runtime settings. It does not rewrite `jail.local`, restart SSH itself, or edit the native ban database. A jail restart can briefly remove and reapply native firewall rules; existing bans are restored by Fail2Ban.

Pending events are stored in `/var/lib/fail2ban/sshd-success-reset.sqlite3`, mode `0600`. The SQLite database and its WAL files contain IPs, usernames, and log matches; keep them private. New installation follows the jail's saved log/journal position rather than separately replaying a whole month of historical logs.

## Inspect and tune

```bash
sudo fail2ban-client get sshd findtime    # 2592000
sudo fail2ban-client get sshd maxretry    # 10
sudo fail2ban-client get sshd bantime     # -1
sudo fail2ban-client set sshd action success-reset counters
sudo fail2ban-client set sshd action success-reset counters '{"ip":"192.0.2.10"}'

# Change only maxretry, using a hot reload and retaining existing counters.
sudo bash scripts/set-maxretry.sh 20
```

The custom `counters` method is read-only, despite using Fail2Ban's `set ... action` command interface. A successful reset is logged by Fail2Ban as:

```text
[sshd] Successful login from 192.0.2.10: reset 3 pending failures
```

All addresses in documentation and test fixtures are reserved examples or loopback addresses. Apply your own allowlist in your normal Fail2Ban configuration before deploying. See [Security](SECURITY.md) for the implications of an IP-wide success reset.

## Roll back

The installer prints the exact command for a root-owned backup directory under `/var/backups/fail2ban-success-reset.*`. Run the **backup copy** of `rollback.sh` shown in that output. Installation errors trigger an automatic restore attempt.

Rollback restores or removes the two managed files and restarts the SSH jail. It retains the counter database for review and leaves Fail2Ban's native ban database intact. Changing the policy does not automatically release sources banned under an earlier threshold.

## Test

```bash
make check
make test
```

Unit tests cover reset semantics, exact expiry, the tenth-failure threshold, replay protection, persistence, IPv6, and allowlists. Configuration tests cover preserving custom actions and ports, repeat installation, and conflicting drop-ins. Integration tests launch an unprivileged Fail2Ban daemon with temporary files and a **file-only ban action**, testing reload, restart, counters, and native ban restoration without touching the host firewall.

GitHub Actions runs the checks on Ubuntu 24.04. Installation and root rollback are validated by configuration checks and code review; the CI integration daemon does not exercise the real production firewall. The publication check detects common credential patterns and runtime artifacts, and still requires manual review before publishing.

## License

Copyright (C) 2026 meteor260 and contributors. Licensed under **GPL-3.0-only**; see [LICENSE](LICENSE). Fail2Ban is an external dependency licensed under GPL-2.0-or-later. No Fail2Ban source code or production configuration is bundled here.
