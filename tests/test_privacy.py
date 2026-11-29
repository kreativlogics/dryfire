"""0.2.0: tool names stay readable, UUID-bearing paths stay readable, and the home folder is masked in every
path form Claude Code writes it in (M1-M3)."""

import unittest

import helpers  # noqa: F401  (puts the plugin scripts on sys.path)
from dryfire import redact

UUID = "d7258edb-4c3e-4104-bb22-9e2b0e23646f"
CONNECTOR = "87978ad3-68c4-40eb-9cc2-957cf3154594"


class ToolNameTest(unittest.TestCase):
    def setUp(self):
        self.r = redact.Redactor(home="/Users/someone")

    def test_mcp_tool_name_with_connector_uuid_is_kept(self):
        name = "mcp__%s__addOrEditJiraIssueComment" % CONNECTOR
        self.assertEqual(self.r.clean(name), name)

    def test_plain_tool_names_are_kept(self):
        for name in ("Bash", "mcp__ccd_session_mgmt__archive_session", "mcp__Claude_Browser__computer",
                     "mcp__plugin_x_y__doThing2"):
            self.assertEqual(self.r.clean(name), name)

    def test_a_real_secret_next_to_a_uuid_is_still_masked(self):
        tok = helpers.fake("github")
        out = self.r.clean("mcp__%s__x %s" % (CONNECTOR, tok))
        self.assertNotIn(helpers.secret_core("github"), out)
        self.assertIn(CONNECTOR, out)

    def test_high_entropy_part_glued_to_a_uuid_is_masked(self):
        blob = "Zq8" + "Xv2Lm9Rt4Kp7Wn3Bc6Hy1Fd5Gs0Jx" + "Ue"
        out = self.r.clean("%s_%s" % (UUID, blob))
        self.assertIn("hidden", out)


class UuidPathTest(unittest.TestCase):
    def setUp(self):
        self.r = redact.Redactor(home="/Users/someone")

    def test_scratch_path_with_session_uuid_and_slug_stays_readable(self):
        text = "S=/private/tmp/claude-501/-Users-someone-Sites-kl/%s/scratchpad; rm -rf $S/x" % UUID
        out = self.r.clean(text)
        self.assertNotIn("hidden", out)
        self.assertIn(UUID, out)
        self.assertIn("scratchpad", out)

    def test_transcript_path_stays_readable(self):
        out = self.r.clean("cat ~/.claude/projects/-Users-someone-Sites-kl/%s.jsonl" % UUID)
        self.assertNotIn("hidden", out)


class HomeFormsTest(unittest.TestCase):
    def setUp(self):
        self.r = redact.Redactor(home="/Users/someone")

    def test_home_path(self):
        self.assertEqual(self.r.clean("cat /Users/someone/x"), "cat ~/x")
        self.assertEqual(self.r.clean("cd /Users/someone"), "cd ~")

    def test_slug_form_in_projects_and_tmp(self):
        for text in ("cat ~/.claude/projects/-Users-someone-Sites-kl/a.jsonl",
                     "ls /private/tmp/claude-501/-Users-someone-Sites-kl/%s/scratchpad" % UUID,
                     "ls /tmp/claude-501/-Users-someone/x"):
            out = self.r.clean(text)
            self.assertNotIn("someone", out, text)
            self.assertIn("-Users-~", out, text)

    def test_other_home_with_the_same_prefix_is_left_alone(self):
        for text in ("cd /Users/someone.else/x", "cd /Users/someoneelse/x", "ls -Users-someoneelse-x"):
            self.assertEqual(self.r.clean(text), text)

    def test_home_with_a_dot_has_a_slug_with_a_dash(self):
        r = redact.Redactor(home="/home/jo.doe")
        out = r.clean("ls ~/.claude/projects/-home-jo-doe-src-app/")
        self.assertNotIn("jo-doe", out)
        self.assertEqual(r.clean("cd /home/jo.doe/src"), "cd ~/src")

    def test_keeping_home_keeps_every_form(self):
        k = self.r.keeping_home()
        self.assertIn("-Users-someone-", k.clean("ls /tmp/-Users-someone-Sites/x"))

    def test_redact_home_off(self):
        r = redact.Redactor(home="/Users/someone", redact_home=False)
        self.assertIn("-Users-someone-", r.clean("ls /tmp/-Users-someone-Sites/x"))


if __name__ == "__main__":
    unittest.main()
