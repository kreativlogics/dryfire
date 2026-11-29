"""0.2.0: the header says how much history was found (M4), and a hook never runs without an OS sandbox unless the
user's own settings say so (M10)."""

import datetime
import json
import os
import unittest
from unittest import mock

import helpers
from dryfire import main, sandbox

DENY_RM = helpers.py_hook("if 'rm -rf' in c:\n    sys.stderr.write('no rm -rf')\n    sys.exit(2)")
PACK = {"version": 1, "name": "draft", "rules": [
    {"id": "rm", "pattern": r"rm\s+-rf", "reason": "No rm -rf"}]}
SHORT = "Claude Code keeps transcripts 30 days unless cleanupPeriodDays is raised"


def ts(days_ago):
    d = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_ago, minutes=5)
    return d.strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Case(helpers.TempCase):
    def world(self, oldest_days_ago):
        t = self.t
        t.write([t.user(), t.bash("git status", ts=ts(oldest_days_ago)), t.bash("rm -rf build", ts=ts(0))])
        self.pack = os.path.join(t.root, "pack.json")
        with open(self.pack, "w") as fh:
            json.dump(PACK, fh)

    def replay(self, *extra):
        return self.cli("replay", "--quiet", *extra)


class HistoryTest(Case):
    def test_ten_days_with_the_deep_preset_says_so(self):
        self.world(9)
        code, out, err = self.replay("--pack", self.pack, "--preset", "deep")
        self.assertEqual(code, 0, err)
        self.assertIn("History: 10 of the 365 days asked (", out)
        self.assertIn(SHORT, out)

    def test_a_full_window_has_no_short_history_line(self):
        self.world(29)
        code, out, err = self.replay("--pack", self.pack, "--window-days", "30")
        self.assertEqual(code, 0, err)
        self.assertIn("History: 30 of the 30 days asked (", out)
        self.assertNotIn(SHORT, out)

    def test_json_carries_the_history(self):
        self.world(9)
        code, out, _ = self.replay("--pack", self.pack, "--window-days", "30", "--json")
        h = json.loads(out)["history"]
        self.assertEqual((h["days_found"], h["days_asked"]), (10, 30))


@mock.patch.object(sandbox, "os_sandbox_available", lambda: False)
class NoOsSandboxTest(Case):
    def setUp(self):
        Case.setUp(self)
        self.world(1)
        self.assertEqual(self.cli("approve", "--hook", DENY_RM)[0], 0)

    def test_hook_replay_refuses_and_names_the_setting(self):
        code, out, err = self.replay("--hook", DENY_RM)
        self.assertEqual(code, main.EXIT_SANDBOX)
        self.assertIn("/dryfire:config set sandbox env", err)
        self.assertNotIn("would have blocked", out)

    def test_the_env_flag_alone_does_not_loosen_auto(self):
        self._sandbox_set = True  # keep the test helper from writing the setting
        code, _, err = self.replay("--hook", DENY_RM, "--sandbox", "env")
        self.assertEqual(code, main.EXIT_SANDBOX)

    def test_rule_packs_still_run(self):
        code, out, err = self.replay("--pack", self.pack)
        self.assertEqual(code, 0, err)
        self.assertIn("pack draft would have blocked 1 of 2", out)

    def test_users_env_setting_runs_and_the_header_warns(self):
        self.cfgtool("set", "sandbox", "env")
        code, out, err = self.replay("--hook", DENY_RM)
        self.assertEqual(code, 0, err)
        self.assertIn("would have blocked 1 of 2", out)
        self.assertIn("Sandbox: none (env only). This hook ran with your files and network.", out)

    def test_required_still_refuses_with_the_env_flag(self):
        self.cfgtool("set", "sandbox", "required")
        code, _, _ = self.replay("--hook", DENY_RM, "--sandbox", "env")
        self.assertEqual(code, main.EXIT_SANDBOX)


if __name__ == "__main__":
    unittest.main()
