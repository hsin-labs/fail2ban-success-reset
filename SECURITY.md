# Security

## Supported configuration

The current compatibility target is Ubuntu 24.04, Fail2Ban 1.0.2, and the distribution's Python 3.12. Re-test internal API compatibility before upgrading Fail2Ban. This project does not replace SSH keys, account security, or the native firewall.

## IP-wide reset behavior

A successful authentication to **any** SSH account resets pending failures for that source IP. Users behind the same NAT share a counter. Someone with valid credentials can also reset a source IP's pending count while trying other accounts. Deploy only where that policy matches your access model. Already queued or installed bans are not automatically undone.

Existing ignore rules are retained. The installer does not assume that private networks are trustworthy and does not add a network to `ignoreip`.

## Private runtime data

Never publish private keys, access tokens, passwords, live authentication logs, ban lists, host-specific allowlists, or SQLite databases. Counter databases contain IPs, usernames, and matched log lines. The default database is root-owned with mode `0600`; keep its WAL and backups private too.

Examples use documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, or loopback. Replace them locally; do not commit your production configuration.

## Reporting a vulnerability

Use the repository's GitHub **Security → Report a vulnerability** feature if the maintainers have enabled private reporting. If that option is unavailable, open an issue requesting a private contact without including the exploit details or any runtime data. Do not attach databases or unredacted logs to public issues.

## Before publishing changes

Run `make check`, `make test`, and `python3 scripts/check_public.py --history`, then manually review the exact diff and commit identities. The publication checker is intentionally limited to common credential patterns, runtime artifacts, personal home paths, and non-example IP literals. It does not guarantee detection of every possible secret.
