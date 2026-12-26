import tempfile
import unittest
from pathlib import Path

import support
from _policy import PolicyError, load_policy, load_yaml_text


class PolicyValidationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.policy = support.make_fleet(self._tmp.name)
        self.text = self.policy.read_text(encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, text: str) -> Path:
        self.policy.write_text(text, encoding="utf-8")
        return self.policy

    def test_fixture_loads(self):
        pol = load_policy(str(self.policy))
        self.assertEqual(sorted(pol.agent_names), ["analyst", "publisher", "researcher", "scheduler"])

    PUBLISHER_LEGS = ("    untrusted_input: false\n    sensitive_access: true\n"
                      "    external_actions: true\n    human_gate_for_actions: true\n")

    def test_three_legs_without_gate_rejected(self):
        self.assertIn(self.PUBLISHER_LEGS, self.text)
        three = "    untrusted_input: true\n    sensitive_access: true\n    external_actions: true\n"
        with self.assertRaisesRegex(PolicyError, "three legs"):
            load_policy(str(self.write(self.text.replace(self.PUBLISHER_LEGS, three))))

    def test_three_legs_with_gate_accepted(self):
        gated = self.PUBLISHER_LEGS.replace("untrusted_input: false", "untrusted_input: true")
        pol = load_policy(str(self.write(self.text.replace(self.PUBLISHER_LEGS, gated))))
        self.assertTrue(pol.agent("publisher").human_gate)
        self.assertTrue(all(pol.agent("publisher").legs.values()))

    def test_missing_leg_rejected(self):
        text = self.text.replace("    untrusted_input: false             # reads only", "    # untrusted_input removed; reads only", 1)
        with self.assertRaisesRegex(PolicyError, "untrusted_input"):
            load_policy(str(self.write(text)))

    def test_wildcard_domains_require_two_false_legs(self):
        text = self.text.replace("allowed_domains: [api.example-tickets.com, graph.microsoft.com]", 'allowed_domains: ["*"]')
        with self.assertRaisesRegex(PolicyError, r"\['\*'\]"):
            load_policy(str(self.write(text)))

    def test_unknown_key_rejected(self):
        text = self.text.replace("  tools_deny: []", "  tool_deny: []")
        with self.assertRaisesRegex(PolicyError, "unknown key"):
            load_policy(str(self.write(text)))

    def test_version_must_be_1(self):
        with self.assertRaisesRegex(PolicyError, "version"):
            load_policy(str(self.write(self.text.replace("version: 1", "version: 2"))))

    def test_missing_pattern_file_rejected(self):
        text = self.text.replace("exfil-domains.txt", "no-such-file.txt")
        with self.assertRaisesRegex(PolicyError, "not found"):
            load_policy(str(self.write(text)))

    def test_lists_replace_and_mappings_merge(self):
        pol = load_policy(str(self.policy))
        researcher = pol.agent("researcher")
        self.assertEqual(researcher.caps["web_fetches"], 1000)  # agent override
        self.assertEqual(researcher.caps["writes"], 500)  # merged from defaults
        self.assertNotIn("Skill", researcher.tools_allow)  # list replaced, not appended
        self.assertEqual(pol.agent("publisher").ask, ["send", "publish", "transition"])

    def test_agent_placeholder_and_home_expanded(self):
        ac = load_policy(str(self.policy)).agent("scheduler")
        self.assertTrue(ac.audit_log.endswith("/audit/scheduler.jsonl"))
        self.assertNotIn("~", ac.stop_file)

    def test_duplicate_keys_rejected(self):
        with self.assertRaises(PolicyError):
            load_yaml_text("a: 1\na: 2")


if __name__ == "__main__":
    unittest.main()
