# Changelog

## Unreleased

- Add a successful-SSH-login reset for pending per-IP failures.
- Count individual failures in a durable, exact 30-day rolling window.
- Default to ten failures and permanent native SSH bans.
- Preserve existing SSH actions, ignore rules, ports, backends, and native bans.
- Provide staged installation checks, rollback, threshold reloads, and isolated tests.

Initial compatibility target: Ubuntu 24.04, Fail2Ban 1.0.2, Python 3.12.
