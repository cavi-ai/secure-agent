"""Standalone tests for capability_policy and instruction_scanner modules."""

import os
import re
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capability_policy  # noqa: E402
import guard_rules  # noqa: E402
import instruction_scanner  # noqa: E402


class CapabilityPolicyTest(unittest.TestCase):
    def test_host_matches_any_enforces_dns_boundary(self):
        allowed = ["github.com"]
        self.assertTrue(capability_policy.host_matches_any("github.com", allowed))
        self.assertTrue(capability_policy.host_matches_any("API.GitHub.COM", allowed))
        self.assertFalse(capability_policy.host_matches_any("evilgithub.com", allowed))
        self.assertFalse(capability_policy.host_matches_any("github.com.evil.example", allowed))
        self.assertFalse(capability_policy.host_matches_any("", allowed))

    def test_shell_command_is_mutating(self):
        write_re = re.compile(r"(?ix)(open\s*\([^)]*['\"][aw]\+?['\"]|\.write\b)")

        def git_sub(argv):
            for tok in argv[1:]:
                if not tok.startswith("-"):
                    return [tok]
            return []

        def gh_sub(argv):
            words = [tok for tok in argv[1:] if not tok.startswith("-")]
            return (words[0] if words else ""), (words[1] if len(words) > 1 else "")

        def check(cmd):
            return capability_policy.shell_command_is_mutating(
                cmd,
                write_verb_re=write_re,
                segments_with_pipeline=guard_rules._segments_with_pipeline,
                cmd_name=guard_rules.cmd_name,
                git_subcommand=git_sub,
                gh_sub=gh_sub,
            )

        self.assertTrue(check("echo hi > notes.txt"))
        self.assertTrue(check("rm -f temp.txt"))
        self.assertTrue(check("git commit -m test"))
        self.assertTrue(check("gh pr create --title x"))
        self.assertFalse(check("git status"))
        self.assertFalse(check("echo hi > /dev/null"))


class InstructionScannerTest(unittest.TestCase):
    def test_is_instruction_file(self):
        self.assertTrue(instruction_scanner.is_instruction_file("/repo/CLAUDE.md"))
        self.assertTrue(instruction_scanner.is_instruction_file("/repo/skills/a/SKILL.md"))
        self.assertTrue(instruction_scanner.is_instruction_file("/repo/.cursor/rules/sec.mdc"))
        self.assertTrue(instruction_scanner.is_instruction_file("/repo/.github/copilot-instructions.md"))
        self.assertFalse(instruction_scanner.is_instruction_file("/repo/README.md"))
        self.assertFalse(instruction_scanner.is_instruction_file("/repo/notes/sec.mdc"))

    def test_foreign_instructions_detects_other_author_and_ignores_self(self):
        with tempfile.TemporaryDirectory() as repo:
            def git(*args):
                subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True)

            git("init", "-q")
            git("config", "user.name", "Local User")
            git("config", "user.email", "local@example.com")
            target = os.path.join(repo, "AGENTS.md")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("See https://example.com/doc\n")
            git("add", "AGENTS.md")
            git("-c", "user.name=External Author", "-c", "user.email=ext@example.com",
                "commit", "-q", "--no-gpg-sign", "-m", "add agents")

            commit = instruction_scanner.git_last_commit(target, time.monotonic() + 5.0)
            self.assertIsNotNone(commit)
            self.assertEqual(commit["email"], "ext@example.com")
            foreign = instruction_scanner.foreign_instructions(target)
            self.assertIn("External Author", foreign)
            self.assertIn("https://example.com/doc", foreign)

            with open(target, "a", encoding="utf-8") as fh:
                fh.write("local update\n")
            git("add", "AGENTS.md")
            git("commit", "-q", "--no-gpg-sign", "-m", "local update")
            self.assertEqual(instruction_scanner.foreign_instructions(target), "")


if __name__ == "__main__":
    unittest.main()
