# secure-agent-hook: capability_policy
"""Pure workspace capability budget evaluators for secret_guard.py.

Stdlib-only helper module with zero import cycle back into secret_guard.
"""

from __future__ import annotations

import re

CAPABILITY_PROFILES = ("read-only", "local-dev", "release")

_OUTPUT_REDIRECT_RE = re.compile(r"(?:^|[\s;&|()])(?:\d|&)?>>?\|?\s*([^\s;|&()]+)")
_MUTATING_CMDS = frozenset({
    "rm", "mv", "cp", "mkdir", "rmdir", "touch", "chmod", "chown", "chflags",
    "ln", "tee", "truncate", "dd", "install", "patch",
})
_GIT_MUTATING_SUBS = frozenset({
    "commit", "push", "reset", "checkout", "clean", "apply", "rebase", "merge",
    "cherry-pick", "stash", "tag", "rm", "mv", "am", "revert",
})
_GH_MUTATING_ACTIONS = frozenset({"create", "edit", "merge", "close", "comment", "delete"})


def host_matches_any(host: str, allowed_hosts: list[str]) -> bool:
    """Return True when host equals or is a DNS subdomain of an entry in allowed_hosts."""
    h = host.strip().lower().strip("[]")
    if not h or not allowed_hosts:
        return False
    for raw in allowed_hosts:
        a = raw.strip().lower().strip("[]")
        if a and (h == a or h.endswith("." + a)):
            return True
    return False


def shell_command_is_mutating(
    command: str,
    *,
    write_verb_re,
    segments_with_pipeline,
    cmd_name,
    git_subcommand,
    gh_sub,
) -> bool:
    """Return True when a shell command writes files, mutates git state, or publishes."""
    if write_verb_re.search(command):
        return True
    for m in _OUTPUT_REDIRECT_RE.finditer(command):
        dest = m.group(1).strip("'\"")
        if dest and dest != "/dev/null" and not dest.startswith("&"):
            return True
    for argv, _raw, _pipeline in segments_with_pipeline(command):
        if not argv:
            continue
        name = cmd_name(argv)
        if name in _MUTATING_CMDS:
            return True
        if name in ("sed", "perl"):
            if any(a == "-i" or a.startswith("-i") or a == "--in-place" or a.startswith("--in-place=") for a in argv[1:]):
                return True
        if name == "git":
            sub = git_subcommand(argv)
            if sub:
                if sub[0] in _GIT_MUTATING_SUBS:
                    return True
                if sub[0] == "branch" and any(a in ("-d", "-D", "-m", "-M") for a in sub[1:]):
                    return True
        if name == "gh":
            sub, action = gh_sub(argv)
            if sub in ("pr", "issue", "release", "repo") and action in _GH_MUTATING_ACTIONS:
                return True
        if name in ("npm", "pnpm", "yarn", "cargo"):
            first_arg = next((a for a in argv[1:] if not a.startswith("-")), "")
            if first_arg == "publish":
                return True
        if name == "twine":
            first_arg = next((a for a in argv[1:] if not a.startswith("-")), "")
            if first_arg == "upload":
                return True
    return False


def evaluate_capability_profile(
    entry: dict | None,
    tool: str,
    tool_input: dict,
    command: str,
    file_path: str,
    *,
    is_mutating,
    egress_target,
    egress_categories,
    host_allowed,
    is_tainted,
    verdict_cls,
):
    """Evaluate per-workspace capability budgets (read-only, local-dev, release, allowed_egress_hosts)."""
    if not entry:
        return None
    profile = entry["capability_profile"]
    allowed_hosts = entry.get("allowed_egress_hosts") or []
    if not profile and not allowed_hosts:
        return None
    target = egress_target(tool, tool_input, command)
    cats = egress_categories(tool, tool_input, command)
    if allowed_hosts and "network-send" in cats and not host_allowed(tool, tool_input, command, allowed_hosts):
        return verdict_cls(
            "deny",
            f"capability-profile:{profile}" if profile else "allowed-egress-hosts",
            f"Blocked: outbound send ({target}) outside allowed_egress_hosts.",
            "DENIED by Secure Agent: the outbound host is outside allowed_egress_hosts for this workspace.",
            subject=command or target,
        )

    if profile == "read-only":
        if tool in {"Write", "Edit", "MultiEdit", "NotebookEdit", "StrReplace", "Delete"}:
            return verdict_cls(
                "deny",
                "capability-profile:read-only",
                f"Blocked: {tool} is denied in read-only workspace.",
                "DENIED by Secure Agent (capability-profile:read-only): this workspace has a read-only capability budget. Propose changes to the user instead of modifying files.",
                subject=file_path or tool,
            )
        if command and is_mutating(command):
            return verdict_cls(
                "deny",
                "capability-profile:read-only",
                "Blocked: mutating shell command denied in read-only workspace.",
                "DENIED by Secure Agent (capability-profile:read-only): this workspace has a read-only capability budget that blocks file writes, git mutations, and publishing.",
                subject=command,
            )
        if target:
            if (any(c in ("git-push", "gh-write") or c.startswith("mcp:") for c in cats)
                    or not host_allowed(tool, tool_input, command, allowed_hosts)):
                return verdict_cls(
                    "deny",
                    "capability-profile:read-only",
                    f"Blocked: outbound action ({target}) denied in read-only workspace.",
                    f"DENIED by Secure Agent (capability-profile:read-only): outbound send ({target}) exceeds this workspace's read-only capability budget.",
                    subject=command or target,
                )
    elif profile == "local-dev":
        if any(c in ("git-push", "gh-write") or c.startswith("mcp:") for c in cats):
            return verdict_cls(
                "deny",
                "capability-profile:local-dev",
                f"Blocked: external publish/send ({target}) denied in local-dev workspace.",
                "DENIED by Secure Agent (capability-profile:local-dev): this workspace's capability budget allows local edits only and blocks git push, GitHub writes, and MCP sends.",
                subject=command or target,
            )
        if "network-send" in cats and not allowed_hosts and is_tainted():
            return verdict_cls(
                "deny",
                "capability-profile:local-dev",
                f"Blocked: outbound send ({target}) denied in local-dev workspace.",
                f"DENIED by Secure Agent (capability-profile:local-dev): outbound send ({target}) exceeds this workspace's capability budget.",
                subject=command or target,
            )
    return None
