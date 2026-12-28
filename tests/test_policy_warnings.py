"""Deprecation warnings surface in --explain and audit.sh, not only in validate."""
import json
import unittest

import support
from test_hook_modes import ModeTestBase

HOOK = str(support.TOOLS / "policy-hook.py")


class WarningSurfaceTests(ModeTestBase):
    def test_explain_prints_deprecations(self):
        text = self.policy.read_text().replace("    audience_file: security/chats.txt",
                                               "    audience_file: security/chats.txt\n    network: {allowed_domains: ['*']}")
        self.policy.write_text(text)
        p = support.run(["python3", HOOK, "--agent", "loose", "--policy", str(self.policy), "--explain"],
                        stdin=json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}))
        self.assertIn("allowed_domains is deprecated", p.stderr)
        self.assertIn("SEND ANYWHERE", p.stderr)


if __name__ == "__main__":
    unittest.main()
