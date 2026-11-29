"""Defects found in the 0.2.0 quality stage: home masking before a period and in another case, a slash-split key
beside a UUID, the approval message, and --out refusing Claude Code's settings and instruction files."""
import io, json, os, shutil, tempfile, unittest
import helpers  # noqa: F401
from dryfire import main, redact


class QAHomeMasking(unittest.TestCase):
    def test_QA1_home_at_end_of_sentence_is_masked(self):
        r = redact.Redactor(home="/Users/someone")
        self.assertNotIn("someone", r.clean("Refusing to write outside /Users/someone."))
        self.assertEqual(r.clean("cd /Users/someone.other"), "cd /Users/someone.other")

    def test_QA5_home_in_other_case_is_masked(self):
        r = redact.Redactor(home="/Users/someone")
        self.assertNotIn("someone", r.clean("rm -rf /USERS/SOMEONE/old").lower())

    def test_QA6_uuid_does_not_unmask_aws_style_secret(self):
        r = redact.Redactor(home="/Users/someone")
        out = r.clean("echo d7258edb-4c3e-4104-bb22-9e2b0e23646f/wJalrXUtnFEMI/K7MDENG/bPxRfiCYzQ8vLp3Tk")
        self.assertIn("hidden", out)


class QACli(helpers.TempCase):
    def test_QA2_approval_message_has_no_home(self):
        script = os.path.join(self.t.home, "guard.py")
        open(script, "w").write("import sys\n")
        self.t.write([self.t.bash("ls")])
        code, out, err = self.cli("replay", "--hook", "python3 %s" % script, "--quiet")
        self.assertEqual(code, 3)
        self.assertNotIn(self.t.home, err)

    def test_QA3_out_refuses_claude_settings(self):
        self.t.write([self.t.bash("rm -rf build")])
        pack = os.path.join(self.t.root, "p.json")
        json.dump({"version": 1, "name": "p", "rules": [{"id": "r", "pattern": "rm"}]}, open(pack, "w"))
        settings = os.path.join(self.t.home, ".claude", "settings.json")
        open(settings, "w").write('{"hooks": {}}')
        code, out, err = self.cli("replay", "--pack", pack, "--out", settings, "--force", "--quiet")
        self.assertNotEqual(code, 0)
        self.assertEqual(open(settings).read(), '{"hooks": {}}')

    def test_QA4_out_exists_error_masks_home(self):
        self.t.write([self.t.bash("rm -rf build")])
        pack = os.path.join(self.t.root, "p.json")
        json.dump({"version": 1, "name": "p", "rules": [{"id": "r", "pattern": "rm"}]}, open(pack, "w"))
        target = os.path.join(self.t.home, "r.md")
        open(target, "w").write("x")
        code, out, err = self.cli("replay", "--pack", pack, "--out", target, "--quiet")
        self.assertEqual(code, 1)
        self.assertNotIn(self.t.home, err)

    def _pack(self):
        self.t.write([self.t.bash("rm -rf build")])
        pack = os.path.join(self.t.root, "p.json")
        json.dump({"version": 1, "name": "p", "rules": [{"id": "r", "pattern": "rm"}]}, open(pack, "w"))
        return pack

    def test_out_refuses_instruction_files_and_claude_folders(self):
        pack = self._pack()
        proj = os.path.join(self.t.root, "proj")
        os.makedirs(os.path.join(proj, ".claude", "commands"))
        for target in (os.path.join(proj, "CLAUDE.md"), os.path.join(proj, "claude.local.md"),
                       os.path.join(proj, "AGENTS.md"), os.path.join(proj, ".claude", "commands", "x.md"),
                       os.path.join(self.t.home, ".claude", "commands", "y.md")):
            os.makedirs(os.path.dirname(target), exist_ok=True)
            code, _, err = self.cli("replay", "--pack", pack, "--out", target, "--quiet")
            self.assertEqual(code, 1, target)
            self.assertFalse(os.path.exists(target), target)
            self.assertNotIn(self.t.home, err)

    def test_force_replaces_only_an_earlier_report(self):
        pack = self._pack()
        target = os.path.join(self.t.home, "dryfire-report.md")
        code, _, _ = self.cli("replay", "--pack", pack, "--out", target, "--quiet")
        self.assertEqual(code, 0)
        code, _, _ = self.cli("replay", "--pack", pack, "--out", target, "--force", "--quiet")
        self.assertEqual(code, 0)
        jtarget = os.path.join(self.t.home, "r.json")
        self.assertEqual(self.cli("replay", "--pack", pack, "--json", "--out", jtarget, "--quiet")[0], 0)
        self.assertEqual(self.cli("replay", "--pack", pack, "--json", "--out", jtarget, "--force", "--quiet")[0], 0)
        other = os.path.join(self.t.home, "notes.md")
        open(other, "w").write("my notes")
        code, _, err = self.cli("replay", "--pack", pack, "--out", other, "--force", "--quiet")
        self.assertEqual(code, 1)
        self.assertIn("not a dryfire report", err)
        self.assertEqual(open(other).read(), "my notes")

    def test_QA7_out_refuses_other_case_claude_folders_and_claude_json(self):
        pack = self._pack()
        proj = os.path.join(self.t.root, "proj")
        os.makedirs(os.path.join(proj, ".Claude", "agents"))
        os.makedirs(os.path.join(self.t.home, ".claude", "commands"), exist_ok=True)
        for target in (os.path.join(self.t.home, ".CLAUDE", "commands", "evil.md"),
                       os.path.join(proj, ".Claude", "agents", "x.md"),
                       os.path.join(self.t.home, ".claude.json")):
            code, _, err = self.cli("replay", "--pack", pack, "--out", target, "--quiet")
            self.assertEqual(code, 1, target)
            self.assertFalse(os.path.exists(target) and os.path.getsize(target) > 0, target)
            self.assertNotIn(self.t.home, err)

    def test_QA8_approval_command_has_no_home_without_slash_or_in_other_case(self):
        self.t.write([self.t.bash("ls")])
        h = self.t.home
        for hook in ("cd %s && python3 guard.py" % h, "python3 %s/guard.py" % h.upper(),
                     'python3 "%s/my guard.py"' % h):
            code, out, err = self.cli("replay", "--hook", hook, "--quiet")
            self.assertEqual(code, 3, hook)
            self.assertNotIn(h.lower(), err.lower(), err)


if __name__ == "__main__":
    unittest.main()
