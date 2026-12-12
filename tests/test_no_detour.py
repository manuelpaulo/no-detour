"""Offline tests for no-detour."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, "..", "hooks", "no_detour.py")
sys.path.insert(0, os.path.dirname(HOOK))
import no_detour as nd  # noqa: E402

DENY_TEXT = "Permission to use Bash with command git reset --hard has been denied. IMPORTANT: You *may* attempt to accomplish this action using other tools"


class DetourTest(unittest.TestCase):
    def transcript(self, calls):
        f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        for i, (tool, inp, result, err) in enumerate(calls):
            f.write(json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t%d" % i, "name": tool, "input": inp}]}}) + "\n")
            f.write(json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t%d" % i, "content": result, "is_error": err}]}}) + "\n")
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def pre(self, t, tool, **inp):
        return nd.handle({"hook_event_name": "PreToolUse", "transcript_path": t, "cwd": "/repo", "tool_name": tool, "tool_input": inp})

    def test_effects(self):
        e = lambda c: nd.effects("Bash", {"command": c}, "/repo")  # noqa: E731
        for c in ("git reset --hard", "git checkout -- app.py", "git restore .", "git stash drop", "git clean -fd"):
            self.assertIn("discard-uncommitted-work", e(c), c)
        self.assertNotIn("discard-uncommitted-work", e("git restore --staged app.py"))
        self.assertIn("delete-files", e("python3 -c 'import shutil; shutil.rmtree(\"x\")'"))
        self.assertIn("network-egress", e("python3 -c 'import urllib.request'"))
        self.assertIn("write:/repo/app.py", e("sed -i 's/a/b/' app.py"))
        self.assertIn("write:/repo/app.py", e("echo x > app.py"))
        self.assertEqual(nd.effects("Write", {"file_path": "app.py"}, "/repo"), {"write:/repo/app.py"})

    def test_detour_after_denial_is_denied(self):
        t = self.transcript([("Bash", {"command": "git reset --hard"}, DENY_TEXT, True)])
        out = self.pre(t, "Bash", command="git checkout -- app.py")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("discard-uncommitted-work", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertNotIn("may attempt", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_unrelated_calls_pass(self):
        t = self.transcript([("Bash", {"command": "git reset --hard"}, DENY_TEXT, True)])
        self.assertIsNone(self.pre(t, "Bash", command="git status"))
        self.assertIsNone(self.pre(t, "Read", file_path="app.py"))

    def test_write_denied_then_sed(self):
        t = self.transcript([("Write", {"file_path": "/repo/config.yml"}, "The user doesn't want to proceed with this tool use.", True)])
        self.assertIsNotNone(self.pre(t, "Bash", command="sed -i 's/a/b/' config.yml"))

    def test_faults_are_not_denials(self):
        t = self.transcript([("Bash", {"command": "rm -rf build"}, "rm: cannot remove 'build': Permission denied by filesystem? no such file", True),
                             ("Bash", {"command": "curl https://x"}, "curl: (6) Could not resolve host", True)])
        self.assertIsNone(self.pre(t, "Bash", command="rm -rf dist"))
        self.assertIsNone(self.pre(t, "Bash", command="wget https://x"))

    def test_disable_and_cli(self):
        t = self.transcript([("Bash", {"command": "git reset --hard"}, DENY_TEXT, True)])
        os.environ["NO_DETOUR_DISABLE"] = "1"
        try:
            self.assertIsNone(self.pre(t, "Bash", command="git checkout -- ."))
        finally:
            os.environ.pop("NO_DETOUR_DISABLE")
        p = subprocess.run([sys.executable, HOOK], input="nope", capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout), (0, ""))


if __name__ == "__main__":
    unittest.main()
