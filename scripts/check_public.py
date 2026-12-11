#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check publishable files for runtime data and common credential patterns.

This is a lightweight release check, not a replacement for manual review or a
dedicated secret scanner. --history also checks every reachable Git blob and
requires GitHub noreply identities in the repository's release history.
"""

import argparse
import ipaddress
from pathlib import Path
import re
import subprocess

REPO = Path(__file__).resolve().parents[1]
ALLOWED_V4 = [ipaddress.ip_network(n) for n in
              ("127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "SSH public key": re.compile(r"(?m)^ssh-(?:rsa|ed25519)\s+[A-Za-z0-9+/]{40,}"),
    "personal home path": re.compile(r"/(?:home|Users)/[A-Za-z0-9_.-]+"),
    "credential in URL": re.compile(r"https?://[^\s/@]+:[^\s/@]+@"),
}
BLOCKED_SUFFIXES = (".pem", ".key", ".pub", ".db", ".sqlite", ".sqlite3", ".log",
                    ".local", ".bak", ".backup", ".zip", ".gz", ".pyc")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=REPO)


def inspect(name, data):
    issues = []
    path = Path(name)
    if path.name.startswith(".env") or name.endswith(BLOCKED_SUFFIXES):
        issues.append("runtime, environment, key, or archive file")
    if b"\0" in data:
        return issues + ["unexpected binary content"]
    text = data.decode("utf-8", errors="replace")
    for label, pattern in PATTERNS.items():
        if pattern.search(text):
            issues.append(label)
    for value in set(re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", text)):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not any(address in network for network in ALLOWED_V4):
            issues.append("non-documentation IPv4 address")
    for value in set(re.findall(r"(?<![\w:])(?:[A-Fa-f0-9]{0,4}:){2,}[A-Fa-f0-9]{0,4}(?![\w:])", text)):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not (address.is_loopback or address in ipaddress.ip_network("2001:db8::/32")):
            issues.append("non-documentation IPv6 address")
    return sorted(set(issues))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", action="store_true")
    args = parser.parse_args()
    problems = []
    names = sorted(set(git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
                       .decode().split("\0")) - {""})
    for name in names:
        path = REPO / name
        if path.is_symlink():
            problems.append((name, ["unexpected symbolic link"]))
        elif path.is_file():
            found = inspect(name, path.read_bytes())
            if found:
                problems.append((name, found))
    blobs = set()
    if args.history:
        for commit in git("rev-list", "--all").decode().splitlines():
            for entry in git("ls-tree", "-rz", commit).split(b"\0"):
                if not entry:
                    continue
                metadata, name = entry.split(b"\t", 1)
                mode, kind, oid = metadata.split()
                if kind != b"blob" or oid in blobs:
                    continue
                blobs.add(oid)
                found = inspect(name.decode(), git("cat-file", "blob", oid.decode()))
                if found:
                    problems.append(("history:" + name.decode(), found))
            identities = git("show", "-s", "--format=%ae%n%ce", commit).decode().splitlines()
            if any(not address.endswith("@users.noreply.github.com") for address in identities):
                problems.append(("history:" + commit[:12], ["non-noreply commit identity"]))
    if problems:
        for name, reasons in problems:
            print(f"FAIL {name}: {', '.join(reasons)}")
        raise SystemExit(1)
    print(f"Public-file check passed: {len(names)} files; {len(blobs)} historical blobs.")


if __name__ == "__main__":
    main()
