#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail

[[ $EUID -eq 0 ]] || { printf 'Run this backup copy with sudo.\n' >&2; exit 1; }
backup_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ ! -f $backup_dir/prepared || $backup_dir != /var/backups/fail2ban-success-reset.* ]]; then
    printf 'Use the rollback.sh in the backup directory printed by the installer.\n' >&2
    exit 1
fi
plugin=/etc/fail2ban/action.d/success-reset.py
policy=/etc/fail2ban/jail.d/99-success-reset.local
if [[ -f $backup_dir/plugin.previous ]]; then
    cp -a -- "$backup_dir/plugin.previous" "$plugin"
else
    rm -f -- "$plugin"
fi
if [[ -f $backup_dir/policy.previous ]]; then
    cp -a -- "$backup_dir/policy.previous" "$policy"
else
    rm -f -- "$policy"
fi
/usr/bin/fail2ban-client -t
/usr/bin/fail2ban-client reload --restart sshd
printf 'Previous sshd configuration restored. Counter and native ban databases retained.\n'
