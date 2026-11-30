"""Findings from the 2026-11-30 audit: null passwords, string service lists, mixed id types."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from iotaudit.audit import audit, quarantine_list

BASE = {"id": "kds-9", "model": "KDS-200", "firmware": "9.9.9"}


def rules(**extra):
    return [f["rule"] for f in audit([dict(BASE, **extra)])]


class Hardening(unittest.TestCase):
    def test_null_or_whitespace_password_is_blank(self):
        for pw in (None, "", "   "):
            with self.subTest(pw=pw):
                self.assertIn("blank-password", rules(credentials={"username": "admin", "password": pw}))

    def test_missing_password_key_is_blank(self):
        self.assertIn("blank-password", rules(credentials={"username": "admin"}))

    def test_real_password_is_not_blank(self):
        self.assertNotIn("blank-password", rules(credentials={"username": "chef", "password": "x7!kQ"}))

    def test_password_is_default_false_alone_is_not_blank(self):
        r = rules(credentials={"password_is_default": False})
        self.assertNotIn("blank-password", r)
        self.assertNotIn("default-password-flag", r)

    def test_devices_without_ids_stay_distinct(self):
        bad = {"model": "KDS-200", "firmware": "1.0", "credentials": {"username": "admin", "password": ""}}
        self.assertEqual(quarantine_list(audit([bad, dict(bad)])), ["#0", "#1"])

    def test_snmp_v1_and_v2c_and_tftp_are_insecure(self):
        for svc in ("snmpv1", "snmpv2c", "tftp", "rlogin"):
            with self.subTest(svc=svc):
                self.assertIn("insecure-service", rules(services=[svc]))

    def test_services_as_a_string_is_an_error_not_a_pass(self):
        r = rules(services="telnet")
        self.assertIn("invalid-field", r)

    def test_credentials_not_an_object(self):
        for bad in ("admin:admin", [], 0, False):
            with self.subTest(bad=bad):
                self.assertIn("invalid-field", rules(credentials=bad))

    def test_model_must_be_a_string(self):
        for bad in (["KDS-200"], {"m": 1}, 7):
            with self.subTest(bad=bad):
                self.assertIn("invalid-field", rules(model=bad))

    def test_missing_model_message_is_readable(self):
        f = [x for x in audit([{"id": "x", "firmware": "1.0"}]) if x["rule"] == "unknown-model"][0]
        self.assertNotIn("None", f["message"])

    def test_non_object_entry_fails_closed(self):
        f = audit(["kds-1"])
        self.assertEqual(f[0]["rule"], "invalid-entry")
        self.assertEqual(f[0]["severity"], "error")

    def test_quarantine_handles_mixed_id_types(self):
        findings = [{"rule": "x", "severity": "error", "device": 7},
                    {"rule": "x", "severity": "error", "device": "kds-1"}]
        self.assertEqual(quarantine_list(findings), ["7", "kds-1"])


class Cli(unittest.TestCase):
    def test_malformed_input_is_exit_2(self):
        for content in ("{oops", json.dumps({"id": "not-a-list"})):
            with self.subTest(content=content):
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
                    fh.write(content)
                try:
                    env = dict(os.environ, PYTHONPATH=os.path.join(os.path.dirname(__file__), "..", "src"))
                    r = subprocess.run([sys.executable, "-m", "iotaudit.cli", fh.name],
                                       capture_output=True, text=True, env=env)
                finally:
                    os.unlink(fh.name)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
