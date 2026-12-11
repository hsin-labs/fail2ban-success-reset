# Design

## Event flow

The extension is a Python action in the existing `sshd` jail. During action initialization it replaces that filter instance's `failManager` with a compatible persistent manager and wraps `processLine`. Original methods are restored when the action stops. No distribution files are patched.

The original SSH filter still decides which lines are failures and applies its usual ignore rules before adding them. A separate parser uses that same prefix expression to match an anchored `Accepted ... for ... from ... port ...` event. It runs in the same filter thread, avoiding a second success-watcher service and ordering races between jails.

## Persistent counters

The separate SQLite database stores individual event timestamps and weights, the latest success timestamp per IP, and deduplication fingerprints. It uses WAL mode, full synchronous commits, and a process-local lock. SQL queries count only active failures strictly newer than `now - findtime`.

A successful event marks earlier failures inactive. Records remain available for deduplication until their 30-day retention expires. Replayed success events do not clear newer failures. Distinct failures in the same timestamp second still count, which matters for log parsers with one-second resolution.

When a threshold is reached, `toBan` creates a normal Fail2Ban ticket and marks the counted events inactive. The native jail queue, banning actions, and native ban database then own that ticket. The small interval between consuming a counter and persisting a native ban is not a cross-database transaction; an abrupt process crash during that handoff can lose that one pending ticket. A successful login never removes a native ban or an already queued ticket.

## Reload and deployment

`clearAllParams` and `reload` keep the Python action alive across Fail2Ban 1.0.2 reloads. They preserve the persistent manager while the native filter updates `findtime` and `maxretry`. Changing the counter database path requires a jail restart. Incremental ban-time behavior is disabled because observer-generated retry adjustments are not additional authentication events.

The configuration preparer uses Fail2Ban's own readers to resolve the current enabled SSH jail, preserves all existing actions except an older copy of this extension, and appends exactly one extension action. It does not write ignore rules, port, backend, or other jails. Re-reading the staged result detects later drop-ins that override the requested policy.

The installer uses a jail restart so the Python module is loaded afresh. Threshold-only updates use a reload. Root installation and firewall integration are deliberately separate from the unprivileged integration test daemon.

## Scope

- Only Fail2Ban 1.0.2 with the standard SSH filter is currently supported.
- Counts follow events recognized by that filter, not a normalized count of human login sessions. Some rejection messages can count separately.
- The reset key is the source IP across usernames.
- Native bans, manual bans, and ban lifetimes are not changed by success events.
- Durability requires retaining the counter database and its WAL files consistently; do not copy a live SQLite main file alone as a backup.
