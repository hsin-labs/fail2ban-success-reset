# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

from fail2ban.client.jailsreader import JailsReader

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("prepare_config", REPO / "scripts/prepare_config.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "existing"
        self.config.mkdir()
        stock = Path("/etc/fail2ban")
        shutil.copy2(stock / "jail.conf", self.config / "jail.conf")
        for directory in ("filter.d", "action.d"):
            shutil.copytree(stock / directory, self.config / directory,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (self.config / "jail.d").mkdir()
        (self.root / "auth.log").touch()
        (self.config / "action.d/marker.conf").write_text(
            "[Definition]\nactionban = /bin/true\nactionunban = /bin/true\n"
        )
        self.base = (
            "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 198.51.100.0/24\n"
            "[sshd]\nenabled = true\nbackend = polling\nport = 2222\n"
            f"logpath = {self.root / 'auth.log'}\n"
            'action = marker[actname=firewall, port="2222"]\n'
            '         marker[actname=audit, mode="text"]\n'
        )
        (self.config / "jail.local").write_text(self.base)

    def read(self, config):
        reader = JailsReader(basedir=str(config))
        self.assertTrue(reader.read())
        self.assertTrue(reader.getOptions("sshd", ignoreWrong=False))
        return reader, reader.jails[0].options

    def test_preserves_whitelist_backend_port_and_all_existing_actions(self):
        destination = self.root / "stage"
        prepare.stage_config(self.config, destination)
        reader, options = self.read(destination)
        self.assertEqual(options["ignoreip"], "127.0.0.1/8 ::1 198.51.100.0/24")
        self.assertEqual(options["backend"], "polling")
        self.assertEqual(reader.get("sshd", "port"), "2222")
        self.assertIn('marker[actname=firewall, port="2222"]', options["action"])
        self.assertIn('marker[actname=audit, mode="text"]', options["action"])
        self.assertEqual(options["action"].count("success-reset.py["), 1)
        self.assertEqual(options["maxretry"], 10)
        self.assertEqual((self.config / "jail.local").read_text(), self.base)
        self.assertFalse((self.config / "jail.d" / prepare.POLICY_NAME).exists())

    def test_second_install_does_not_duplicate_plugin_or_actions(self):
        first, second = self.root / "first", self.root / "second"
        prepare.stage_config(self.config, first)
        prepare.stage_config(first, second)
        _, options = self.read(second)
        self.assertEqual(options["action"].count("success-reset.py["), 1)
        self.assertEqual(options["action"].count("actname=firewall"), 1)
        self.assertEqual(options["action"].count("actname=audit"), 1)

    def test_refuses_disabled_jail_and_empty_actions(self):
        (self.config / "jail.local").write_text(self.base.replace("enabled = true", "enabled = false"))
        with self.assertRaises(ValueError):
            prepare.stage_config(self.config, self.root / "disabled")
        with self.assertRaises(ValueError):
            prepare.render_policy("success-reset.py[actname=success-reset]")

    def test_later_overrides_are_detected(self):
        (self.config / "jail.d/zz-override.local").write_text("[sshd]\nmaxretry = 7\n")
        with self.assertRaisesRegex(ValueError, "later configuration"):
            prepare.stage_config(self.config, self.root / "override")

    def test_custom_threshold_and_invalid_values(self):
        destination = self.root / "custom"
        prepare.stage_config(self.config, destination, maxretry=20)
        _, options = self.read(destination)
        self.assertEqual(options["maxretry"], 20)
        for value in (0, -1, 1000000):
            with self.assertRaises(ValueError):
                prepare.render_policy("marker", value)

    def test_rejects_action_name_collision(self):
        with self.assertRaisesRegex(ValueError, "already uses"):
            prepare.render_policy("marker[actname=success-reset]")

    def test_example_extends_existing_actions(self):
        shutil.copy2(REPO / "config/99-success-reset.local.example",
                     self.config / "jail.d" / prepare.POLICY_NAME)
        _, options = self.read(self.config)
        self.assertIn("actname=firewall", options["action"])
        self.assertIn("actname=audit", options["action"])
        self.assertIn("success-reset.py[", options["action"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
