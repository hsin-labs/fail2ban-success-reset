# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fail2ban.client.filterreader import FilterReader
from fail2ban.server.failmanager import FailManagerEmpty
from fail2ban.server.jail import Jail
from fail2ban.server.mytime import MyTime
from fail2ban.server.ticket import FailTicket

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("success_reset", HERE / "action.d/success-reset.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
NOW = 1700000000.0
DAY = 86400
IP = "192.0.2.10"


class CounterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.clock = patch.object(MyTime, "time", return_value=NOW)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.path = str(Path(self.temp.name) / "counts.sqlite3")
        self.manager = module.PersistentFailures(self.path, 30 * DAY, 10)
        self.addCleanup(lambda: self.manager.close())

    def fail(self, when, ip=IP):
        return self.manager.addFailure(FailTicket(ip, when, matches=[str(when)]))

    def test_success_resets_and_other_ip_is_independent(self):
        for n in range(3):
            self.fail(NOW - 20 + n)
        self.fail(NOW - 10, "192.0.2.20")
        self.assertEqual(self.manager.reset_on_success(IP, NOW - 5), 3)
        self.assertEqual(self.fail(NOW - 1), 1)
        self.assertEqual(self.manager.count("192.0.2.20"), 1)

    def test_slow_attempts_ban_at_ten_across_29_days(self):
        for n, days in enumerate((29, 26, 23, 20, 17, 14, 11, 8, 5, 0), 1):
            self.assertEqual(self.fail(NOW - days * DAY), n)
            if n < 10:
                with self.assertRaises(FailManagerEmpty):
                    self.manager.toBan()
        ticket = self.manager.toBan()
        self.assertEqual(str(ticket.getID()), IP)
        self.assertEqual(ticket.getRetry(), 10)
        self.assertEqual(self.manager.count(IP), 0)

    def test_exact_window_expires_individual_events(self):
        for n in range(9):
            self.fail(NOW - 29 * DAY + n)
        with patch.object(MyTime, "time", return_value=NOW + 2 * DAY):
            self.assertEqual(self.fail(NOW + 2 * DAY), 1)
            with self.assertRaises(FailManagerEmpty):
                self.manager.toBan()

    def test_replay_cannot_restore_reset_failures_or_erase_new_failures(self):
        self.fail(NOW - 20)
        self.manager.reset_on_success(IP, NOW - 10)
        self.assertEqual(self.fail(NOW - 20), 0)
        self.assertEqual(self.fail(NOW - 1), 1)
        self.manager.reset_on_success(IP, NOW - 10)
        self.assertEqual(self.manager.count(IP), 1)
        self.assertEqual(self.fail(NOW - 1), 1)

    def test_restart_retains_counter_success_and_replay_protection(self):
        self.fail(NOW - 20)
        self.manager.reset_on_success(IP, NOW - 10)
        self.fail(NOW - 2)
        self.manager.close()
        self.manager = module.PersistentFailures(self.path, 30 * DAY, 10)
        self.assertEqual(self.manager.count(IP), 1)
        self.assertEqual(self.fail(NOW - 20), 1)
        self.assertEqual(self.fail(NOW - 2), 1)

    def test_ipv6_and_private_sources_are_separate_keys(self):
        self.assertEqual(self.fail(NOW, "2001:db8::1"), 1)
        self.assertEqual(self.fail(NOW, "203.0.113.5"), 1)
        self.manager.reset_on_success("2001:db8::1", NOW)
        self.assertEqual(self.manager.count("2001:db8::1"), 0)
        self.assertEqual(self.manager.count("203.0.113.5"), 1)

    def test_same_second_order_and_replayed_success(self):
        self.manager.addFailure(FailTicket(IP, NOW, matches=["first failure"]))
        self.manager.reset_on_success(IP, NOW, event="first success")
        self.manager.addFailure(FailTicket(IP, NOW, matches=["second failure"]))
        self.assertEqual(self.manager.count(IP), 1)
        self.manager.reset_on_success(IP, NOW, event="first success")
        self.assertEqual(self.manager.count(IP), 1)
        self.manager.reset_on_success(IP, NOW, event="second success")
        self.assertEqual(self.manager.count(IP), 0)


class FilterTests(unittest.TestCase):
    def setUp(self):
        self.clock = patch.object(MyTime, "time", return_value=NOW)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.jail = Jail("sshd", backend="polling")
        core = self.jail.filter
        reader = FilterReader("sshd", "sshd", {}, basedir="/etc/fail2ban")
        reader.read()
        reader.applyAutoOptions("systemd")
        reader.getOptions({})
        opts = reader.getCombined()
        core.setUseDns("no")
        core.prefRegex = opts["prefregex"]
        for regex in opts["failregex"].splitlines():
            if regex:
                core.addFailRegex(regex)
        core.setFindTime(30 * DAY)
        core.setMaxRetry(10)
        core.addIgnoreIP("198.51.100.0/24")
        core.addIgnoreIP("203.0.113.7")
        self.action = module.Action(
            self.jail, "success-reset",
            database=str(Path(self.temp.name) / "counts.sqlite3")
        )
        self.addCleanup(self.action.stop)
        self.step = 0

    def line(self, message, pid=123):
        self.step += 1
        timestamp = NOW - 50 + self.step / 1000
        line = ("", str(timestamp) + " ", f"host sshd[{pid}]: {message}")
        self.jail.filter.processLineAndAdd(line, timestamp)
        self.assertEqual(self.jail.filter._errors, 0)

    def failure(self, ip=IP, user="alice", pid=123):
        self.line(f"Failed password for {user} from {ip} port 1234 ssh2", pid)

    def test_actual_sshd_filter_success_password_then_recount(self):
        for _ in range(3):
            self.failure()
        self.assertEqual(self.action.counters(IP)["failures"], 3)
        self.line(f"Accepted password for alice from {IP} port 1234 ssh2")
        self.assertEqual(self.action.counters(IP)["failures"], 0)
        for _ in range(9):
            self.failure(pid=456)
        self.assertFalse(self.jail.hasFailTickets)
        self.failure(pid=456)
        self.assertTrue(self.jail.hasFailTickets)
        self.assertEqual(self.jail.getFailTicket().getRetry(), 10)

    def test_publickey_success_resets_across_accounts_and_connections(self):
        self.failure(pid=100)
        self.line(f"Accepted publickey for bob from {IP} port 1234 ssh2: RSA abc", 200)
        self.assertEqual(self.action.counters(IP)["failures"], 0)
        self.failure(pid=300)
        self.assertEqual(self.action.counters(IP)["failures"], 1)

    def test_whitelist_is_never_counted_or_queued(self):
        for ip in ("198.51.100.99", "203.0.113.7"):
            for _ in range(11):
                self.failure(ip)
            self.assertEqual(self.action.counters(ip)["failures"], 0)
        self.assertFalse(self.jail.hasFailTickets)

    def test_embedded_success_text_and_partial_auth_do_not_reset(self):
        self.failure()
        self.line(f"Invalid user Accepted password for x from {IP} port 1234")
        self.assertGreaterEqual(self.action.counters(IP)["failures"], 1)
        before = self.action.counters(IP)["failures"]
        self.line(f"Partial password for alice from {IP} port 1234 ssh2")
        self.assertEqual(self.action.counters(IP)["failures"], before)

    def test_ipv6_success_is_supported(self):
        ip = "2001:db8::10"
        self.failure(ip)
        self.line(f"Accepted keyboard-interactive/pam for alice from {ip} port 1 ssh2")
        self.assertEqual(self.action.counters(ip)["failures"], 0)

    def test_reload_keeps_the_hook_and_counters(self):
        self.failure()
        self.action.reload()
        self.assertEqual(self.action.counters(IP)["failures"], 1)
        self.line(f"Accepted password for alice from {IP} port 1 ssh2")
        self.assertEqual(self.action.counters(IP)["failures"], 0)

    def test_success_after_threshold_does_not_cancel_queued_ban(self):
        for _ in range(10):
            self.failure()
        self.line(f"Accepted password for alice from {IP} port 1 ssh2")
        self.assertTrue(self.jail.hasFailTickets)


if __name__ == "__main__":
    unittest.main(verbosity=2)
