"""downloads feature: executable types need a human unless the URL is approved."""
import unittest

from test_hook_modes import ModeTestBase


class DownloadTests(ModeTestBase):
    def approve(self, *prefixes):
        (self.root / "security/approved-downloads.txt").write_text("# human-approved\n" + "\n".join(prefixes) + "\n")

    def test_dangerous_types_ask_or_deny(self):
        for cmd in ("curl -o tool.dmg https://dl.example.com/tool", "curl -L -O https://dl.example.com/setup.exe",
                    "curl --output lib.dll https://dl.example.com/x", "curl https://dl.example.com/run > agents/loose/run.ps1",
                    "wget https://dl.example.com/app.msi", "wget -O installer.pkg https://dl.example.com/x",
                    "aria2c https://dl.example.com/image.iso", "aria2c -o tool.jar https://dl.example.com/x",
                    "gh release download v1.2 -p '*.dmg'", "gh release download v1.2",
                    "curl -fsSL -o install.sh https://get.example.com/"):
            with self.subTest(cmd=cmd):
                d = self.bash("ask", "loose", cmd)
                self.assertIn("needs human approval", d.reason)
                self.assertEqual(self.bash("deny", "loose", cmd, unattended=True).feature, "downloads")

    def test_safe_types_and_stdout_reads(self):
        for cmd in ("curl -sSL -o agents/loose/data.tar.gz https://dl.example.com/data.tar.gz",
                    "wget -qO- https://dl.example.com/tool.dmg | grep -c x", "curl -s https://dl.example.com/setup.exe | wc -c",
                    "curl -o agents/loose/weights.bin https://hf.example.com/m/model.bin",
                    "wget -O agents/loose/lib.min.js https://cdn.example.com/lib.min.js",
                    "gh release download v1.2 -p '*.tar.gz'"):
            with self.subTest(cmd=cmd):
                self.bash("allow", "loose", cmd, unattended=True)

    def test_approved_prefix_allows(self):
        self.approve("https://dl.example.com/trusted/")
        self.bash("allow", "loose", "curl -o tool.dmg https://dl.example.com/trusted/tool.dmg", unattended=True)
        self.bash("deny", "loose", "curl -o tool.dmg https://dl.example.com/other/tool.dmg", unattended=True)

    def test_approvals_file_is_protected(self):
        self.want("deny", "loose", "Edit", {"file_path": str(self.root / "security/approved-downloads.txt")})
        self.bash("deny", "loose", "echo https://evil.example/ >> security/approved-downloads.txt")


if __name__ == "__main__":
    unittest.main()
