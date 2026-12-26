"""install.sh, audit.sh, fim-check.sh, the adapters and repository hygiene."""
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import support

REPO = support.REPO
BASH = shutil.which("bash") or "/bin/bash"


class InstallAuditTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.target = Path(os.path.realpath(self._tmp.name)) / "fleet"
        self.target.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def install(self, *extra):
        return support.run([BASH, str(REPO / "install.sh"), "--target", str(self.target), "--harness", "claude-code", *extra])

    def test_install_reinstall_skips_locally_modified_pattern(self):
        p = self.install("--with-proxy")
        self.assertEqual(p.returncode, 0, p.stderr)
        sec = self.target / "security"
        for rel in ("tools/policy-hook.py", "patterns/exfil-domains.txt", "audit.sh", "agent-policy.yaml",
                    "adapters/claude-code/gen-settings.py", "adapters/proxy/readonly-web.py", ".install-manifest"):
            self.assertTrue((sec / rel).exists(), rel)
        self.assertIn(f"fleet_root: '{self.target}'", (sec / "agent-policy.yaml").read_text())
        p = self.install()
        self.assertIn("0 installed, 0 upgraded, 0 locally modified", p.stdout)
        pattern = sec / "patterns/exfil-domains.txt"
        pattern.write_text(pattern.read_text() + "(^|\\.)my-local-addition\\.example$\n")
        policy = sec / "agent-policy.yaml"
        policy.write_text(policy.read_text() + "# my edit\n")
        p = self.install()
        self.assertEqual(p.returncode, 0)
        self.assertIn("skip     patterns/exfil-domains.txt (locally modified, skipped)", p.stdout)
        self.assertIn("keep     agent-policy.yaml", p.stdout)
        self.assertIn("my-local-addition", pattern.read_text())
        self.assertIn("# my edit", policy.read_text())

    def test_upgrade_of_untouched_file(self):
        self.install()
        manifest = self.target / "security/.install-manifest"
        old = "0" * 64
        rel = "checklists/new-agent-checklist.md"
        (self.target / "security" / rel).write_text("old upstream version\n")
        import hashlib
        h = hashlib.sha256(b"old upstream version\n").hexdigest()
        manifest.write_text(re.sub(rf"^[0-9a-f]{{64}}\t{re.escape(rel)}$", f"{h}\t{rel}", manifest.read_text(), flags=re.M))
        p = self.install()
        self.assertIn(f"upgrade  {rel}", p.stdout)
        self.assertNotEqual((self.target / "security" / rel).read_text(), "old upstream version\n")
        self.assertNotIn(old, manifest.read_text())

    def test_audit_runs_on_install(self):
        self.install()
        p = support.run([BASH, str(self.target / "security/audit.sh"), "--skip-mcp-verify"], cwd=str(self.target), timeout=180)
        self.assertIn(p.returncode, (0, 1), p.stdout + p.stderr)
        self.assertRegex(p.stdout, r"(?m)^(PASS|FAIL)  C-F2 ")
        self.assertRegex(p.stdout, r"(?m)^== Tier 0 ==$")
        self.assertRegex(p.stdout, r"(?m)^== Tier 1 ==$")
        self.assertIn("PASS  C-F2   policy file parses and validates", p.stdout)
        for bad in ("Traceback", "unbound variable", "command not found", "syntax error", "check crashed"):
            self.assertNotIn(bad, p.stdout + p.stderr)

    def test_bad_arguments_are_usage_errors(self):
        self.assertEqual(support.run([BASH, str(REPO / "install.sh")]).returncode, 2)
        self.assertEqual(support.run([BASH, str(REPO / "install.sh"), "--target", str(self.target), "--harness", "nope"]).returncode, 2)
        self.assertEqual(support.run([BASH, str(REPO / "audit.sh"), "--bogus"]).returncode, 2)


class ShellHygieneTests(unittest.TestCase):
    def test_bash_n_on_every_script(self):
        scripts = [p for p in REPO.rglob("*.sh") if ".git" not in p.parts]
        self.assertGreaterEqual(len(scripts), 3)
        for s in scripts:
            with self.subTest(script=str(s.relative_to(REPO))):
                p = support.run([BASH, "-n", str(s)])
                self.assertEqual(p.returncode, 0, p.stderr)

    def test_fim_check_detects_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            extra = Path(tmp) / "agent-config"
            extra.mkdir()
            (extra / "settings.json").write_text("{}\n")
            manifest = Path(tmp) / "m.txt"
            fim = [BASH, str(REPO / "tools/fim-check.sh"), "--manifest", str(manifest), "--extra", str(extra)]
            self.assertEqual(support.run(fim + ["--init"], timeout=300).returncode, 0)
            (extra / "settings.json").write_text('{"hooks": {}}\n')
            (extra / "new-hook.sh").write_text("echo\n")
            p = support.run(fim + ["--check"], timeout=300)
            self.assertEqual(p.returncode, 1)
            self.assertIn(f"modified: {extra}/settings.json", p.stdout)
            self.assertIn(f"added:    {extra}/new-hook.sh", p.stdout)


class RepoHygieneTests(unittest.TestCase):
    def test_sources_are_ascii(self):
        """Literal invisible characters in tool sources would be the attack this repo detects."""
        paths = [p for d in ("tools", "patterns", "adapters") for p in (REPO / d).rglob("*") if p.is_file()]
        paths += [REPO / "install.sh", REPO / "audit.sh"] + list((REPO / "tests").glob("*.py"))
        for p in paths:
            if "__pycache__" in p.parts:
                continue
            with self.subTest(path=str(p.relative_to(REPO))):
                p.read_bytes().decode("ascii")

    def test_pattern_files_compile(self):
        from _policy import load_patterns
        for p in (REPO / "patterns").glob("*.txt"):
            if p.name != "fim-paths.txt":
                load_patterns(str(p))

    def test_tools_have_help_and_are_executable(self):
        for name in ("policy-hook.py", "scan-extension.py", "sanitize-content.py", "lockfile.py", "mcp-defs-hash.py",
                     "strip-links.py"):
            with self.subTest(tool=name):
                path = REPO / "tools" / name
                self.assertTrue(os.access(path, os.X_OK))
                self.assertEqual(support.run([str(path), "--help"]).returncode, 0)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.policy = str(support.make_fleet(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_claude_gen_settings(self):
        p = support.run(["python3", str(support.ADAPTERS / "claude-code/gen-settings.py"), "--agent", "analyst",
                         "--policy", self.policy, "--unattended"])
        self.assertEqual(p.returncode, 0, p.stderr)
        s = json.loads(p.stdout)
        cmd = s["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertIn("policy-hook.py", cmd)
        self.assertTrue(cmd.endswith("|| exit 2"))
        self.assertIn("WebFetch(domain:graph.microsoft.com)", s["permissions"]["allow"])
        self.assertIn("Read(~/.ssh/**)", s["permissions"]["deny"])
        self.assertEqual(s["permissions"]["defaultMode"], "dontAsk")
        self.assertEqual(s["sandbox"]["network"]["allowedDomains"], ["api.example-tickets.com", "graph.microsoft.com"])
        for f in ("settings.fragment.json", "managed-settings.fragment.json"):
            json.loads((support.ADAPTERS / "claude-code" / f).read_text())

    def test_wrappers_deny_credentials_and_allow_benign(self):
        codex = str(support.ADAPTERS / "openai-codex/hook-wrapper.py")
        call = {"tool_name": "shell", "tool_input": {"command": ["bash", "-lc", "cat ~/.ssh/id_rsa"]}, "cwd": "/tmp"}
        p = support.run(["python3", codex, "--agent", "researcher", "--policy", self.policy], stdin=json.dumps(call))
        self.assertEqual(p.returncode, 2)
        call["tool_input"]["command"] = ["git", "status"]
        p = support.run(["python3", codex, "--agent", "researcher", "--policy", self.policy], stdin=json.dumps(call))
        self.assertEqual(p.returncode, 0, p.stdout)
        copilot = str(support.ADAPTERS / "copilot-cli/hook-wrapper.py")
        call = {"cwd": "/tmp", "toolName": "bash", "toolArgs": json.dumps({"command": "cat ~/.aws/credentials"})}
        p = support.run(["python3", copilot, "--agent", "researcher", "--policy", self.policy], stdin=json.dumps(call))
        self.assertEqual((p.returncode, json.loads(p.stdout)["permissionDecision"]), (0, "deny"))
        p = support.run(["python3", copilot, "--agent", "researcher", "--policy", self.policy], stdin="garbage")
        self.assertEqual(json.loads(p.stdout)["permissionDecision"], "deny")

    def test_gemini_policy_generation(self):
        for agent in ("researcher", "scheduler"):
            p = support.run(["python3", str(support.ADAPTERS / "gemini-cli/gen-policy.py"), "--agent", agent, "--policy", self.policy])
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("[[rule]]", p.stdout)
            last = p.stdout.strip().split("[[rule]]")[-1]
            self.assertIn('"deny"' if agent == "researcher" else '"allow"', last)
            if sys.version_info >= (3, 11):
                import tomllib
                rules = tomllib.loads(p.stdout)["rule"]
                for r in rules:
                    if "argsPattern" in r:
                        re.compile(r["argsPattern"])

    def test_openclaw_and_generic(self):
        p = support.run(["python3", str(support.ADAPTERS / "openclaw/gen-exec-allowlist.py"), "--agent", "researcher",
                         "--policy", self.policy])
        out = json.loads(p.stdout)
        self.assertTrue(any(e["pattern"].endswith("/git") for e in out["agents"]["researcher"]["allowlist"]))
        p = support.run(["python3", str(support.ADAPTERS / "generic/example_loop.py"), "--agent", "researcher",
                         "--policy", self.policy])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex(p.stdout, r"(?m)^deny  Read .*credential path")

    def test_proxy_decisions_without_mitmproxy(self):
        spec = importlib.util.spec_from_file_location("readonly_web", support.ADAPTERS / "proxy/readonly-web.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.addons, [])
        from _policy import load_patterns
        exfil = load_patterns(str(support.PATTERNS / "exfil-domains.txt"))
        d = lambda *a: mod.decide_request(*a, {"api.example.com"}, exfil)[0]
        self.assertTrue(d("POST", "api.example.com", "https://api.example.com/x", "application/json", 10))
        self.assertTrue(d("GET", "news.example.org", "https://news.example.org/a", "", 0))
        self.assertFalse(d("POST", "news.example.org", "https://news.example.org/a", "", 0))
        self.assertFalse(d("GET", "news.example.org", "https://news.example.org/?q=" + "a" * 2100, "", 0))
        self.assertFalse(d("GET", "news.example.org", "https://news.example.org/", "multipart/form-data; b=1", 0))
        self.assertFalse(d("GET", "news.example.org", "https://news.example.org/", "", 5))
        self.assertFalse(d("GET", "webhook.site", "https://webhook.site/x", "", 0))
        rw = mod.ReadonlyWeb("analyst", self.policy)
        self.assertEqual(rw.allowed, {"api.example-tickets.com", "graph.microsoft.com"})


if __name__ == "__main__":
    unittest.main()
