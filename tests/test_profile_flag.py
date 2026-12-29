"""--profile: resolve a named agents: block for an agent while its audit log stays its own."""
import json
import os
import unittest

import support
from test_hook_modes import ModeTestBase, hook, HOOK


class ProfileFlagTests(ModeTestBase):
    def test_own_block_allow_list_denies_without_profile(self):
        # strict is allow-list: an unlisted command is a core deny.
        self.bash("deny", "strict", "echo hi")

    def test_profile_selects_block_and_keeps_agent_name(self):
        d = self.bash("allow", "strict", "echo hi", profile="paired")
        self.assertEqual(d.decision, "allow")
        rec = self.audit("strict")[-1]
        self.assertEqual(rec["agent"], "strict")   # logged under the agent, not the profile
        self.assertEqual(rec["mode"], "deny-list")  # but decided by the paired block

    def test_profile_write_roots_expand_to_agent_name(self):
        # paired write_roots are agents/{agent}: with the profile, {agent} is the runtime name.
        (self.root / "agents/strict").mkdir(exist_ok=True)
        self.want("allow", "strict", "Write", {"file_path": str(self.root / "agents/strict/x.md"), "content": "x"},
                  profile="paired")
        self.want("deny", "strict", "Write", {"file_path": str(self.root / "agents/loose/x.md"), "content": "x"},
                  profile="paired")

    def test_unknown_profile_denies(self):
        d = self.bash("deny", "strict", "echo hi", profile="nope")
        self.assertIn("profile 'nope' is not defined", d.reason)

    def test_unattended_unlisted_agent_with_profile(self):
        # Without a profile an unlisted unattended agent is refused; naming one is explicit enough.
        self.bash("deny", "newbot", "echo hi", unattended=True)
        self.bash("allow", "newbot", "echo hi", unattended=True, profile="paired")

    def test_env_and_cli(self):
        call = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo hi"}, "cwd": str(self.root)})
        base = ["python3", HOOK, "--agent", "strict", "--policy", str(self.policy), "--explain"]
        self.assertEqual(support.run(base, stdin=call).returncode, 2)
        self.assertEqual(support.run(base + ["--profile", "paired"], stdin=call).returncode, 0)
        self.assertEqual(support.run(base, stdin=call, env={"AGENT_PROFILE": "paired"}).returncode, 0)


if __name__ == "__main__":
    unittest.main()
