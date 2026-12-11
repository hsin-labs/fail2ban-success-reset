#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail

maxretry=${1:-}
if [[ $# -ne 1 || ! $maxretry =~ ^[1-9][0-9]{0,5}$ ]]; then
    printf 'Usage: sudo bash scripts/set-maxretry.sh N (1..999999)\n' >&2
    exit 2
fi
[[ $EUID -eq 0 ]] || { printf 'Run with sudo.\n' >&2; exit 1; }
[[ $(/usr/bin/fail2ban-client --version) == 'Fail2Ban v1.0.2' ]] || {
    printf 'Re-test before using another Fail2Ban version.\n' >&2; exit 1;
}
target=/etc/fail2ban/jail.d/99-success-reset.local
/usr/bin/fail2ban-client set sshd action success-reset counters
stage=$(mktemp -d -t fail2ban-success-reset-threshold.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
/usr/bin/python3 - "$target" "$stage/policy" "$maxretry" <<'PY'
from pathlib import Path
import re, sys
source, destination, value = sys.argv[1:]
text = Path(source).read_text()
text, count = re.subn(r'(?m)^maxretry\s*=\s*\d+\s*$', 'maxretry = ' + value, text)
if count != 1:
    raise SystemExit('Expected exactly one maxretry setting; inspect the policy first.')
Path(destination).write_text(text)
PY
backup=$(mktemp -p /etc/fail2ban/jail.d .success-reset-before-threshold.XXXXXXXX)
cp -p -- "$target" "$backup"
recover() {
    local status=$1
    trap - ERR
    cp -p -- "$backup" "$target"
    if ! /usr/bin/fail2ban-client reload sshd; then
        printf 'Configuration restored, but reload failed; inspect the service.\n' >&2
    fi
    exit "$status"
}
trap 'recover "$?"' ERR
install -o root -g root -m 644 "$stage/policy" "$target"
/usr/bin/fail2ban-client -t
/usr/bin/fail2ban-client reload sshd
[[ $(/usr/bin/fail2ban-client get sshd maxretry) == "$maxretry" ]]
/usr/bin/fail2ban-client set sshd action success-reset counters
trap - ERR
printf 'maxretry is now %s. Existing counters and bans retained.\nBackup: %s\n' "$maxretry" "$backup"
