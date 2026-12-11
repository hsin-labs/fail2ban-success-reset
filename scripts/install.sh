#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(dirname -- "$script_dir")
check_only=false
maxretry=10
while (($#)); do
    case "$1" in
        --check) check_only=true; shift ;;
        --maxretry)
            [[ $# -ge 2 ]] || { printf 'Missing --maxretry value\n' >&2; exit 2; }
            maxretry=$2; shift 2 ;;
        *) printf 'Usage: %s [--check] [--maxretry N]\n' "$0" >&2; exit 2 ;;
    esac
done
if [[ ! $maxretry =~ ^[1-9][0-9]{0,5}$ ]]; then
    printf 'maxretry must be between 1 and 999999\n' >&2
    exit 2
fi
if ! "$check_only" && [[ $EUID -ne 0 ]]; then
    printf 'Run the installer with sudo, or use --check without service changes.\n' >&2
    exit 1
fi

stage_dir=$(mktemp -d -t fail2ban-success-reset-check.XXXXXXXX)
trap 'rm -rf -- "$stage_dir"' EXIT
/usr/bin/python3 "$script_dir/prepare_config.py" \
    --destination "$stage_dir/config" --maxretry "$maxretry"
/usr/bin/fail2ban-client -c "$stage_dir/config" -t
if "$check_only"; then
    printf 'Configuration check passed. No service or firewall changes.\n'
    exit 0
fi
systemctl is-active --quiet fail2ban
/usr/bin/fail2ban-client ping
backup_dir=$(mktemp -d -p /var/backups fail2ban-success-reset.XXXXXXXX)
chmod 700 "$backup_dir"
plugin=/etc/fail2ban/action.d/success-reset.py
policy=/etc/fail2ban/jail.d/99-success-reset.local
if [[ -e $plugin ]]; then cp -a -- "$plugin" "$backup_dir/plugin.previous"; fi
if [[ -e $policy ]]; then cp -a -- "$policy" "$backup_dir/policy.previous"; fi
install -o root -g root -m 700 "$script_dir/rollback.sh" "$backup_dir/rollback.sh"
touch "$backup_dir/prepared"

recover() {
    local status=$1
    trap - ERR
    printf '\nInstallation failed; restoring the previous SSH jail configuration.\n' >&2
    if ! bash "$backup_dir/rollback.sh"; then
        printf 'Automatic restore needs attention: %s/rollback.sh\n' "$backup_dir" >&2
    fi
    exit "$status"
}
trap 'recover "$?"' ERR
install -o root -g root -m 644 "$repo_dir/action.d/success-reset.py" "$plugin"
install -o root -g root -m 644 "$stage_dir/config/jail.d/99-success-reset.local" "$policy"
/usr/bin/fail2ban-client -t
printf 'Restarting only the sshd jail; retaining native bans and existing ignore rules...\n'
/usr/bin/fail2ban-client reload --restart sshd
[[ $(/usr/bin/fail2ban-client get sshd findtime) == 2592000 ]]
[[ $(/usr/bin/fail2ban-client get sshd maxretry) == "$maxretry" ]]
[[ $(/usr/bin/fail2ban-client get sshd bantime) == -1 ]]
/usr/bin/fail2ban-client set sshd action success-reset counters
trap - ERR
printf '\nInstalled: %s failures in 30 days; successful SSH login resets pending counts.\n' "$maxretry"
printf 'Existing ignore rules and SSH actions were retained; no whitelist was added.\n'
printf 'Rollback: sudo bash %s/rollback.sh\n' "$backup_dir"
