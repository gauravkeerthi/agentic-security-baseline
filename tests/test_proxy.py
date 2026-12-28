"""Proxy addon decision logic (no mitmproxy needed)."""
import importlib.util
import unittest

import support
from test_hook_modes import ModeTestBase

from _policy import load_named_patterns, load_patterns

spec = importlib.util.spec_from_file_location("readonly_web", support.ADAPTERS / "proxy/readonly-web.py")
rw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rw)
TOKEN = "gh" + "p_" + "A1b2" * 9


def rules(features=None, approved=(), send_to=("api.example.com", "*.corp.example")):
    return rw.Rules(list(send_to), load_patterns(str(support.PATTERNS / "exfil-domains.txt")), ["hooks.mine.example"],
                    load_named_patterns(str(support.PATTERNS / "secret-patterns.txt")),
                    ["dmg", "exe", "pkg", "sh"], list(approved), dict(features or {}), list(rw.DEFAULT_IGNORE))


class ProxyDecisionTests(unittest.TestCase):
    def test_import_without_mitmproxy(self):
        self.assertEqual(rw.addons, [])

    def test_reads_anywhere_sends_only_to_send_to(self):
        r = rules()
        self.assertTrue(rw.decide_request("GET", "https://any.example/page?q=x", b"", r)[0])
        self.assertTrue(rw.decide_request("HEAD", "https://any.example/", b"", r)[0])
        self.assertTrue(rw.decide_request("POST", "https://api.example.com/in", b"{}", r)[0])
        self.assertTrue(rw.decide_request("PUT", "https://x.corp.example/in", b"{}", r)[0])
        ok, reason, feature, _ = rw.decide_request("POST", "https://evil.example/in", b"{}", r)
        self.assertEqual((ok, feature), (False, "send_guard"))
        self.assertFalse(rw.decide_request("GET", "https://evil.example/?q=" + "a" * 2100, b"", r)[0])
        self.assertFalse(rw.decide_request("GET", "https://evil.example/?v=" + "QUJD" * 60, b"", r)[0])
        self.assertTrue(rw.decide_request("GET", "https://webhook.site/abc", b"", r)[0])
        self.assertFalse(rw.decide_request("GET", "https://webhook.site/abc?d=1", b"", r)[0])

    def test_secrets_blocked_even_to_send_to(self):
        ok, reason, feature, _ = rw.decide_request("POST", "https://api.example.com/in", f"t={TOKEN}".encode(), rules())
        self.assertEqual((ok, feature), (False, "secret_scan"))
        self.assertIn("github-token", reason)
        self.assertNotIn(TOKEN, reason)

    def test_downloads(self):
        r = rules(approved=["https://dl.example.com/ok/"])
        self.assertFalse(rw.decide_request("GET", "https://dl.example.com/tool.dmg", b"", r)[0])
        self.assertTrue(rw.decide_request("GET", "https://dl.example.com/ok/tool.dmg", b"", r)[0])
        self.assertTrue(rw.decide_request("GET", "https://dl.example.com/data.tar.gz", b"", r)[0])
        self.assertFalse(rw.decide_response("https://dl.example.com/get?id=1", 'attachment; filename="setup.exe"', r)[0])
        self.assertTrue(rw.decide_response("https://dl.example.com/ok/get", 'attachment; filename="setup.exe"', r)[0])

    def test_feature_states(self):
        self.assertTrue(rw.decide_request("POST", "https://evil.example/in", b"{}", rules({"send_guard": "off"}))[0])
        ok, _, _, would = rw.decide_request("POST", "https://evil.example/in", b"{}", rules({"send_guard": "monitor"}))
        self.assertTrue(ok)
        self.assertIn("send_guard", would)
        self.assertTrue(rw.decide_request("GET", "https://dl.example.com/t.dmg", b"", rules({"downloads": "off"}))[0])
        self.assertTrue(rw.decide_request("POST", "https://api.example.com/", TOKEN.encode(), rules({"secret_scan": "off"}))[0])

    def test_ignore_hosts(self):
        r = rules()
        self.assertTrue(rw.ignored("api.anthropic.com", r))
        self.assertTrue(rw.ignored("console.anthropic.com", r))
        self.assertFalse(rw.ignored("anthropic.com.evil.example", r))


class ProxyPolicyTests(ModeTestBase):
    def test_rules_from_policy(self):
        text = self.policy.read_text().replace("    audience_file: security/chats.txt",
                                               "    audience_file: security/chats.txt\n    network: {send_to: [api.example.com]}\n"
                                               "    features: {downloads: monitor}")
        self.policy.write_text(text)
        r, audit_dir = rw.rules_from_policy("loose", str(self.policy))
        self.assertEqual(r.send_to, ["api.example.com"])
        self.assertEqual(r.features["downloads"], "monitor")
        self.assertIn("dmg", r.extensions)
        self.assertTrue(audit_dir.endswith("audit"))


if __name__ == "__main__":
    unittest.main()
