# Contributing

Use the distribution packages on Ubuntu 24.04 so the tests import the same Fail2Ban 1.0.2 interfaces as production. No third-party Python test framework is required.

```bash
make check
make test
```

Keep fixture addresses within the reserved documentation ranges. Use synthetic accounts, logs, and temporary databases. Do not submit production configuration or operational incident dumps.

Changes to the filter hook, persistent manager, or action lifecycle need regression tests through the native SSH filter and the isolated daemon. Configuration changes should preserve existing ignore rules, firewall/notification actions, and nondefault SSH ports. Run the tests without root; the integration ban action writes only a temporary marker file.

This repository uses GPL-3.0-only. Add `SPDX-License-Identifier: GPL-3.0-only` to new source files. Use a GitHub noreply commit email if you do not want to publish your email address in Git history.

CI uses read-only repository permissions, no repository secrets, and a commit-pinned checkout action with persisted Git credentials disabled. Dependency updates should preserve the full SHA pin. See GitHub's [secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use).
