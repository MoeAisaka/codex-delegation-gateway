import importlib.util
import json
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).parents[1] / "bin" / "update-quota-state.py"
SPEC = importlib.util.spec_from_file_location("update_quota_state", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)


class ProviderAuthSnapshotTests(unittest.TestCase):
    def test_usable_snapshot_contains_only_bounded_fields(self):
        now = 1_800_000_000_000
        sensitive_key = "to" + "ken"
        report = {
            "auth": {
                "oauth": {
                    "providers": [{
                        "provider": "claude-cli",
                        "status": "ok",
                        "expiresAt": now + 60_000,
                        "profiles": [{"profileId": "private-profile", sensitive_key: "secret-value"}],
                        "label": "private@example.invalid",
                    }]
                }
            }
        }
        result = MODULE.provider_auth_snapshot(report, "claude-cli", now)
        self.assertEqual(set(result), {"usable", "status", "expiresAt", "checkedAtMs"})
        self.assertTrue(result["usable"])
        encoded = json.dumps(result)
        self.assertNotIn("private-profile", encoded)
        self.assertNotIn("secret-value", encoded)
        self.assertNotIn("example.invalid", encoded)

    def test_expired_and_missing_profiles_fail_closed(self):
        now = 1_800_000_000_000
        expired = MODULE.provider_auth_snapshot({
            "auth": {"oauth": {"providers": [{
                "provider": "claude-cli", "status": "expired", "expiresAt": now - 1,
            }]}}
        }, "claude-cli", now)
        self.assertFalse(expired["usable"])
        self.assertEqual(expired["status"], "expired")

        missing = MODULE.provider_auth_snapshot({}, "claude-cli", now)
        self.assertFalse(missing["usable"])
        self.assertEqual(missing["status"], "missing")
        self.assertIsNone(missing["expiresAt"])

    def test_stdout_receipt_excludes_auth_and_quota_details(self):
        payload = {
            "schemaVersion": 2,
            "healthy": True,
            "source": "codex_app_server",
            "providerAuth": {"claude-cli": {"password": "do-not-log"}},
            "codex": {"remainingWeeklyPercent": 75},
        }
        receipt = MODULE.stdout_receipt(payload)
        self.assertEqual(receipt, {
            "schemaVersion": 2,
            "healthy": True,
            "source": "codex_app_server",
        })
        encoded = json.dumps(receipt)
        self.assertNotIn("do-not-log", encoded)
        self.assertNotIn("remainingWeeklyPercent", encoded)


if __name__ == "__main__":
    unittest.main()
