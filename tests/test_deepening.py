import unittest

from iotaudit.audit import audit, quarantine_list


def dev(**over):
    base = {"id": "d1", "model": "acme-kds", "firmware": "3.1.0",
            "credentials": {"username": "kitchen", "password": "s3cret"}, "services": ["https"]}
    base.update(over)
    return base


def rules(devices):
    return [f["rule"] for f in audit(devices)]


class UnknownModelTests(unittest.TestCase):
    def test_unknown_model_is_flagged_not_silently_passed(self):
        self.assertIn("unknown-model", rules([dev(model="mystery-fryer")]))

    def test_missing_model_is_flagged(self):
        d = dev(); del d["model"]
        self.assertIn("unknown-model", rules([d]))

    def test_known_model_is_not_flagged_unknown(self):
        self.assertNotIn("unknown-model", rules([dev()]))

    def test_eol_model_is_not_double_reported_as_unknown(self):
        r = rules([dev(model="oldco-sensor")])
        self.assertIn("eol-device", r)
        self.assertNotIn("unknown-model", r)


class CredentialAndServiceTests(unittest.TestCase):
    def test_blank_password_is_an_error(self):
        f = [x for x in audit([dev(credentials={"username": "chef", "password": ""})])
             if x["rule"] == "blank-password"]
        self.assertEqual(f[0]["severity"], "error")

    def test_no_credentials_block_is_not_a_blank_password(self):
        self.assertNotIn("blank-password", rules([dev(credentials={})]))

    def test_newly_listed_cleartext_services(self):
        for svc in ("tftp", "rlogin", "snmpv2c"):
            self.assertIn("insecure-service", rules([dev(services=[svc])]), svc)


class QuarantineTests(unittest.TestCase):
    def test_only_devices_with_errors_are_quarantined(self):
        findings = audit([
            dev(id="ok"),
            dev(id="weak", credentials={"username": "admin", "password": "admin"}),
            dev(id="warn-only", services=["http"]),
        ])
        self.assertEqual(quarantine_list(findings), ["weak"])


if __name__ == "__main__":
    unittest.main()
