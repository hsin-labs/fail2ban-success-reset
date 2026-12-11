# SPDX-License-Identifier: GPL-3.0-only
"""Run a separate, unprivileged Fail2Ban daemon with a file-only ban action."""

import datetime
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
CLIENT = "/usr/bin/fail2ban-client"


def main():
    with tempfile.TemporaryDirectory(prefix="f2b-success-reset-test-") as temp:
        root = Path(temp)
        conf = root / "config"
        shutil.copytree("/etc/fail2ban", conf,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        logfile = root / "auth.log"
        logfile.touch()
        marker = root / "bans.txt"
        socket = root / "socket"
        pidfile = root / "pid"
        database = root / "counters.sqlite3"
        shutil.copy2(HERE / "action.d/success-reset.py", conf / "action.d/success-reset.py")
        shutil.copy2(HERE / "config/99-success-reset.local.example", conf / "jail.d/99-success-reset.local")
        (conf / "fail2ban.local").write_text(
            "[Definition]\nlogtarget = " + str(root / "server.log") +
            "\nloglevel = INFO\ndbfile = " + str(root / "native.sqlite3") + "\n"
        )
        (conf / "jail.local").write_text(
            "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 198.51.100.0/24 203.0.113.7\n"
            "[sshd]\nenabled = true\nbackend = polling\n"
            "logpath = " + str(logfile) + "\nbanaction = lab-marker\n"
        )
        policy = conf / "jail.d/99-success-reset.local"
        policy.write_text(policy.read_text().replace(
            "action = %(known/action)s\n         success-reset.py[actname=success-reset]",
            "action = lab-marker\n"
            "         success-reset.py[actname=success-reset,database=" +
            str(database) + "]"
        ))
        # Exercise the deployed 5 -> 10 hot reload, with pending counts intact.
        policy.write_text(policy.read_text().replace("maxretry = 10", "maxretry = 5"))
        (conf / "action.d/lab-marker.conf").write_text(
            "[Definition]\nactionstart =\nactionstop =\nactioncheck =\n"
            "actionban = /bin/echo <ip> >> " + str(marker) +
            "\nactionunban =\n"
        )

        def client(*args, timeout=15):
            result = subprocess.run(
                [CLIENT, "-c", str(conf), "-s", str(socket), "-p", str(pidfile), *args],
                text=True, capture_output=True, timeout=timeout
            )
            if result.returncode:
                raise AssertionError(result.stdout + result.stderr)
            return result.stdout.strip()

        def until(check, description):
            end = time.monotonic() + 12
            while time.monotonic() < end:
                if check():
                    return
                time.sleep(0.1)
            raise AssertionError("Timed out: " + description)

        def count(ip="192.0.2.10"):
            # fail2ban-client prints Python repr; use ast, never eval.
            import ast
            output = client("set", "sshd", "action", "success-reset",
                            "counters", json.dumps({"ip": ip}))
            return ast.literal_eval(output)["failures"]

        event = 0

        def line(message):
            nonlocal event
            event += 1
            stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
            with logfile.open("a") as f:
                f.write(f"{stamp} lab sshd[{1000 + event}]: {message}\n")

        def failure(ip="192.0.2.10"):
            line(f"Failed password for alice from {ip} port 1234 ssh2")

        started = False
        try:
            client("-t")
            client("-x", "start")
            started = True
            until(lambda: count() == 0, "plugin startup")
            for _ in range(3):
                failure()
            until(lambda: count() == 3, "three password failures")
            line("Accepted password for alice from 192.0.2.10 port 1234 ssh2")
            until(lambda: count() == 0, "success reset")
            failure()
            failure()
            until(lambda: count() == 2, "recount from one")
            policy.write_text(policy.read_text().replace("maxretry = 5", "maxretry = 10"))
            client("reload", "sshd")
            assert client("get", "sshd", "maxretry") == "10", "Threshold was not updated"
            assert count() == 2, "Reload lost the counter"
            client("stop")
            started = False
            client("-x", "start")
            started = True
            until(lambda: count() == 2, "persistent counter after daemon restart")
            line("Accepted publickey for bob from 192.0.2.10 port 1234 ssh2: RSA abc")
            until(lambda: count() == 0, "public-key success after restart")
            for _ in range(11):
                failure("198.51.100.99")
            for _ in range(9):
                failure("192.0.2.20")
            until(lambda: count("192.0.2.20") == 9, "nine failures without a ban")
            assert not marker.exists(), "Source was banned before the tenth failure"
            failure("192.0.2.20")
            until(lambda: marker.exists() and "192.0.2.20" in marker.read_text(),
                  "tenth-failure ban through the configured action")
            assert count("198.51.100.99") == 0, "LAN whitelist was counted"
            assert "198.51.100.99" not in marker.read_text(), "LAN source was banned"
            assert "192.0.2.10" not in marker.read_text(), "Success source was banned"
            assert "192.0.2.20" in client("get", "sshd", "banip")
            client("stop")
            started = False
            client("-x", "start")
            started = True
            until(lambda: "192.0.2.20" in client("get", "sshd", "banip"),
                  "native ban restoration after daemon restart")
            contents = (root / "server.log").read_text()
            assert "Failed to process line" not in contents, contents
            assert "ERROR" not in contents, contents
            print("PASS: isolated daemon startup, password/publickey resets, reload,")
            print("      durable counters, LAN whitelist, threshold action, and ban restoration.")
            print("      Ban action wrote only to a temporary file; no firewall was changed.")
        except Exception:
            log = root / "server.log"
            if log.exists():
                print(log.read_text()[-14000:])
            raise
        finally:
            if started:
                client("stop")


if __name__ == "__main__":
    main()
