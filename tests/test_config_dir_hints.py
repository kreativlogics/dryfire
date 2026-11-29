"""0.2.0: detect reads settings under $CLAUDE_CONFIG_DIR (M5), and checkrein errors name the fix (M6)."""

import json
import os
import unittest

import helpers
from dryfire.adapters import checkrein


class ConfigDirTest(helpers.TempCase):
    def setUp(self):
        helpers.TempCase.setUp(self)
        self.cfgdir = os.path.join(self.t.root, "relocated-config")
        os.makedirs(self.cfgdir)
        with open(os.path.join(self.cfgdir, "settings.json"), "w") as fh:
            json.dump({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": "my-guard --strict"}]}]}}, fh)

    def test_hook_in_config_dir_settings_is_listed_with_an_id(self):
        code, out, err = self.cli("detect", "--json", env_extra={"CLAUDE_CONFIG_DIR": self.cfgdir})
        self.assertEqual(code, 0, err)
        hooks = json.loads(out)["hooks"]
        self.assertEqual(len(hooks), 1)
        self.assertTrue(hooks[0]["id"].startswith("settings:config-dir#"), hooks[0])

    def test_without_the_variable_it_is_not_read(self):
        code, out, _ = self.cli("detect", "--json")
        self.assertEqual(json.loads(out)["hooks"], [])

    def test_config_dir_equal_to_dot_claude_is_not_listed_twice(self):
        settings = os.path.join(self.t.home, ".claude", "settings.json")
        with open(settings, "w") as fh:
            json.dump({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": "g"}]}]}}, fh)
        code, out, _ = self.cli("detect", "--json",
                                env_extra={"CLAUDE_CONFIG_DIR": os.path.join(self.t.home, ".claude")})
        ids = [h["id"] for h in json.loads(out)["hooks"]]
        self.assertEqual(ids, ["settings:user#0.0"])


class CheckreinHintTest(helpers.TempCase):
    def setUp(self):
        helpers.TempCase.setUp(self)
        self.t.write([self.t.user(), self.t.bash("ls")])

    def test_doctor_names_the_install_and_checkout_commands(self):
        code, out, _ = self.cfgtool("doctor")
        self.assertIn("info checkrein: not installed. " + checkrein.INSTALL_HINT, out)
        self.assertIn("/plugin install checkrein@checkrein", out)
        self.assertIn("--checkrein ~/src/checkrein", out)

    def test_replay_checkrein_not_installed_names_the_fix(self):
        code, _, err = self.cli("replay", "--quiet", "--checkrein")
        self.assertEqual(code, 1)
        self.assertIn("/plugin install checkrein@checkrein", err)
        self.assertIn("--checkrein ~/src/checkrein", err)

    def test_replay_checkrein_wrong_folder_says_what_folder_is_needed(self):
        code, _, err = self.cli("replay", "--quiet", "--checkrein", os.path.join(self.t.root, "nope"))
        self.assertEqual(code, 1)
        self.assertIn("plugins/checkrein", err)


class ApprovalMessageTest(helpers.TempCase):
    def test_paths_under_home_paste_as_tilde(self):
        from dryfire import main
        self.assertEqual(main._paste_word("/Users/x/src/checkrein", "/Users/x"), "~/src/checkrein")
        self.assertEqual(main._paste_word("/Users/x/My Code/a", "/Users/x"), '"$HOME/My Code/a"')
        self.assertEqual(main._paste_word("python3 /Users/x/g.py", "/Users/x"), '"python3 $HOME/g.py"')
        self.assertEqual(main._paste_word('a"$b /Users/x/c', "/Users/x"), '"a\\"\\$b $HOME/c"')
        self.assertEqual(main._paste_word("/Users/xy/a", "/Users/x"), "/Users/xy/a")

    def test_default_data_folder_is_left_out(self):
        self.t.write([self.t.user(), self.t.bash("ls")])
        hook = helpers.py_hook("sys.exit(0)")
        code, _, err = self.cli("replay", "--quiet", "--hook", hook)
        self.assertIn("--data", err)  # The test's own data folder is not the default one.
        from dryfire import main
        import io
        out, err2 = io.StringIO(), io.StringIO()
        code = main.main(["replay", "--quiet", "--project", self.t.project_dir, "--hook", hook], out, err2)
        self.assertEqual(code, main.EXIT_UNAPPROVED)
        self.assertNotIn("--data", err2.getvalue())


if __name__ == "__main__":
    unittest.main()
