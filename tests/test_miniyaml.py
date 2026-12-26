import unittest

import support  # noqa: F401  (sets sys.path)
import _miniyaml

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

EXAMPLE = support.REPO / "policy" / "agent-policy.example.yaml"


class MiniYamlTests(unittest.TestCase):
    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_example_parses_identically_to_pyyaml(self):
        text = EXAMPLE.read_text(encoding="utf-8")
        self.assertEqual(_miniyaml.loads(text), yaml.safe_load(text))

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_fixture_parses_identically_to_pyyaml(self):
        text = (support.FIXTURES / "policy.yaml").read_text(encoding="utf-8").replace("@ROOT@", "/r").replace("@PATTERNS@", "/p")
        self.assertEqual(_miniyaml.loads(text), yaml.safe_load(text))

    def test_fixture_policy_structure(self):
        text = (support.FIXTURES / "policy.yaml").read_text(encoding="utf-8").replace("@ROOT@", "/r").replace("@PATTERNS@", "/p")
        doc = _miniyaml.loads(text)
        self.assertEqual(doc["version"], 1)
        self.assertEqual(set(doc["agents"]), {"researcher", "analyst", "publisher", "scheduler"})
        self.assertEqual(doc["agents"]["researcher"]["network"]["allowed_domains"], ["*"])
        self.assertEqual(doc["agents"]["researcher"]["caps"], {"web_fetches": 1000})
        self.assertTrue(doc["agents"]["researcher"]["shell"]["allow"][0].startswith("^git "))
        self.assertIn("\\w", doc["agents"]["researcher"]["shell"]["allow"][0])

    def test_subset_features(self):
        self.assertEqual(_miniyaml.loads("a: [1, 'x', {k: v, n: [a, b]}]"), {"a": [1, "x", {"k": "v", "n": ["a", "b"]}]})
        self.assertEqual(_miniyaml.loads("k:\n- 1\n- b: 2\n  c: null\nj: no"), {"k": [1, {"b": 2, "c": None}], "j": False})
        self.assertEqual(_miniyaml.loads("x: 'it''s'  # c\ny: \"a\\tb\"\nz: don't"), {"x": "it's", "y": "a\tb", "z": "don't"})

    def test_rejects_unsupported(self):
        for bad in ("a: &x 1", "a: *x", "a: !!str 1", "a: |\n  x", "a: [1,\n  2]", "---\na: 1", "a: 1.5",
                    "a: 0755", "a: 1\na: 2", "a:\n\t- x", "a: 'open"):
            with self.subTest(bad=bad), self.assertRaises(_miniyaml.MiniYAMLError):
                _miniyaml.loads(bad)


if __name__ == "__main__":
    unittest.main()
