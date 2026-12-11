import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from src.browser_audit import _host, _result, discover_profiles


class BrowserAuditTests(unittest.TestCase):
    def test_host_normalizes_url(self):
        self.assertEqual(_host("https://Login.Example.com/path"), "login.example.com")

    def test_result_contains_counts_not_secrets(self):
        result = _result(Path("/tmp/Default"), 3, Counter({"example.com": 3}))
        self.assertEqual(result["saved_login_records"], 3)
        self.assertEqual(result["sites"][0]["site"], "example.com")
        serialized = str(result).lower()
        self.assertNotIn("password_value", serialized)
        self.assertNotIn("username_value", serialized)

    def test_chromium_profile_discovery(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Default").mkdir()
            (root / "Default" / "Login Data").touch()
            (root / "Profile 1").mkdir()
            (root / "Profile 1" / "Login Data").touch()
            (root / "Guest Profile").mkdir()
            found = discover_profiles("Chrome", [root])
            self.assertEqual({p.name for p in found}, {"Default", "Profile 1"})


if __name__ == "__main__":
    unittest.main()
