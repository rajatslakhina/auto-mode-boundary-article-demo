"""Tests for git_push_guard.py. Run: python3 -m unittest discover -s Scripts/hooks -v"""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import git_push_guard as guard  # noqa: E402

ASKS = [
    "git push",
    "git push origin main",
    "git -C . push origin main",
    "git -C Sub push",
    "git -c push.default=current push origin main",
    "git -c http.extraHeader=x push",
    "git --git-dir=.git push",
    "git --git-dir .git push",
    "git --work-tree=. push",
    "git --no-pager push",
    "git -p push",
    "/usr/bin/git push",
    "GIT_TRACE=1 git push",
    "timeout 60 git push",
    "nice -n 5 git -C Sub push",
    "env GIT_SSH_COMMAND=ssh git push",
    "swift test && git push origin main",
    "git status; git push",
    "echo $(git push)",
    "sh -c 'git -C . push'",
    "bash -lc \"git push origin main\"",
    "git -- push",
    "sudo -u bob git push",
    "env -u FOO git push",
    "timeout -s KILL 60 git push",
    "timeout -k 5 60 git push",
    "stdbuf -o L git push",
    "xargs -n 1 git push",
    "xargs -I {} git push",
    "git --attr-source x push",
    "bash -c -- 'git push'",
    "cat <<EOF > notes.md\nsome text\nEOF\ngit push",
    "git --no-pager \\\n  push origin main",
    "swift test && \\\n  git push origin main",
    "git -C . \\\n  push",
    "timeout --signal KILL 60 git push",
    "sudo --user bob git push",
    "env --unset FOO git push",
    "env -S 'git push'",
    "nice --adjustment 5 git push",
    "xargs --max-args 1 git push",
    "watch -n 5 git push",
    "fish -c 'git push'",
    "busybox sh -c 'git push'",
    "coproc git push",
    "function f { git push; }; f",
    "f() { git push; }; f",
    "echo \"<<EOF\"\ngit push",
    "echo $((1<<X))\ngit push",
    "cat <<EOF-X\nhi\nEOF-X\ngit push",
    "cat <<EOF\nnever closed\ngit push",
    "# CI's waiting on this\ngit --no-pager push",
    "git status # what's left\ngit -C . push",
    "git commit -m \"$(cat <<'EOF'\nFix\nEOF\n)\" && git push",
    "cat > notes.md <<EOF\nRun `git push` when done.\nEOF",
    "cat > notes.md <<EOF\nPushed: $(git push 2>&1)\nEOF",
    "sh -c 'sh -c \"sh -c \\\"sh -c git-status\\\"\"'",
]

STAYS_QUIET = [
    "git status",
    "git -C Sub status",
    "git -c core.pager=cat log --oneline",
    "git --no-pager diff",
    "git log --grep push",
    "git commit -m 'push later'",
    "echo git push",
    "grep -r 'git push' docs",
    "git stash push",
    "gh pr create --title push",
    "xcodebuild test -scheme Shop",
    "git remote -v",
    "cat <<EOF > CONTRIBUTING.md\nRun git push when done.\nEOF",
    "cat <<-'DOC'\n\tgit push origin main\n\tDOC",
    "git log <<< 'git push'",
    "echo ${#files} # don't push yet",
    "git commit -m \"$(cat <<'EOF'\nGuard pushes\n\ngit push now asks first.\nEOF\n)\"",
    "gh pr create --body \"$(cat <<'EOF'\n## Test plan\ngit push origin feature\nEOF\n)\"",
    "cat > notes.md <<'EOF'\nRun `git push` when done.\nEOF",
]


class GitPushGuardTests(unittest.TestCase):
    def test_push_spellings_ask(self):
        for command in ASKS:
            with self.subTest(command=command):
                self.assertIsNotNone(guard.push_subcommand(command))

    def test_everything_else_stays_quiet(self):
        for command in STAYS_QUIET:
            with self.subTest(command=command):
                self.assertIsNone(guard.push_subcommand(command))

    def test_decision_shape(self):
        decision = guard.decide({"tool_name": "Bash", "tool_input": {"command": "git -C . push"}})
        output = decision["hookSpecificOutput"]
        self.assertEqual(output["hookEventName"], "PreToolUse")
        self.assertEqual(output["permissionDecision"], "ask")
        self.assertIn("git -C . push", output["permissionDecisionReason"])

    def test_other_tools_are_ignored(self):
        self.assertIsNone(guard.decide({"tool_name": "Read", "tool_input": {"file_path": "push"}}))

    def test_odd_payloads_never_crash(self):
        for payload in ([], "x", 1, None, {}, {"tool_name": "Bash"},
                        {"tool_name": "Bash", "tool_input": "git push"},
                        {"tool_name": "Bash", "tool_input": {"command": 7}},
                        {"tool_name": "Bash", "tool_input": {"command": ""}}):
            with self.subTest(payload=payload):
                self.assertIsNone(guard.decide(payload))

    def test_unparseable_commands_ask(self):
        deep = "echo " + "$(" * 2000 + "x" + ")" * 2000
        decision = guard.decide({"tool_name": "Bash", "tool_input": {"command": deep}})
        self.assertEqual(decision["hookSpecificOutput"]["permissionDecision"], "ask")
        # Unbalanced quotes fall back to a plain word split (bash wouldn't run these).
        self.assertIsNotNone(guard.push_subcommand("git push 'unbalanced"))
        self.assertIsNotNone(guard.push_subcommand("echo (git push"))
        self.assertIsNone(guard.push_subcommand("git status )"))

    def test_known_limit_aliases_are_not_expanded(self):
        # Documented limit: a git alias for push isn't recognised.
        self.assertIsNone(guard.push_subcommand("git p origin main"))

    def test_runs_as_a_hook_process(self):
        script = os.path.join(os.path.dirname(__file__), "git_push_guard.py")
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git -c a=b push"}})
        result = subprocess.run([sys.executable, script], input=payload, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"], "ask")
        quiet = subprocess.run([sys.executable, script], input=json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": "git status"}}), capture_output=True, text=True)
        self.assertEqual((quiet.returncode, quiet.stdout), (0, ""))
        broken = subprocess.run([sys.executable, script], input="not json", capture_output=True, text=True)
        self.assertEqual((broken.returncode, broken.stdout), (0, ""))


if __name__ == "__main__":
    unittest.main()
