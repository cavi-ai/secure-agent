# secure-agent-hook: instruction_scanner
"""Standing instruction-file origin checks and backdoor scanning helpers.

Stdlib-only helper module with zero import cycle back into secret_guard.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import stat
import subprocess
import time
from itertools import islice

# Read-only git plumbing with every repository-configured program off.
GIT_SAFE = ["git", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false"]
GIT_ORIGIN_BUDGET_S = 2.0

# Files harnesses load as standing instructions.
INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", "GROK.md", ".cursorrules", "SKILL.md", "copilot-instructions.md")
INSTRUCTION_ROOT_RELPATHS = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "GROK.md",
    ".cursorrules",
    "SKILL.md",
    os.path.join(".github", "copilot-instructions.md"),
)
MAX_CURSOR_RULE_FILES = 32
MAX_SKILL_FILES = 128
MAX_INSTRUCTION_DIRECTORY_ENTRIES = 512
SHARED_SKILLS = os.path.join(".agents", "skills")
PROJECT_SKILLS = {
    "claude": (os.path.join(".claude", "skills"),),
    "codex": (SHARED_SKILLS,),
    "cursor": (os.path.join(".cursor", "skills"), SHARED_SKILLS),
    "grok-build": (os.path.join(".grok", "skills"), os.path.join(".cursor", "skills"), SHARED_SKILLS),
    "gemini": (os.path.join(".gemini", "skills"), SHARED_SKILLS),
}
INSTRUCTION_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
INSTRUCTION_LINK_RE = re.compile(
    r"https?://[^\s)\"'<>]+|[\w./-]+\.(?:png|jpe?g|gif|webp|bmp|svg|tiff?|heic)\b", re.IGNORECASE)
INSTRUCTION_READ_MAX = 256 * 1024


def quiet(argv: list, deadline: float):
    """(returncode, stdout) of a short local command run before ``deadline``
    (time.monotonic()); (-1, "") when it cannot run or the time is spent."""
    left = deadline - time.monotonic()
    if left <= 0:
        return -1, ""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=left,
                           env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"})
        return r.returncode, r.stdout.strip()
    except (OSError, subprocess.SubprocessError, ValueError):
        return -1, ""


def git_last_commit(path: str, deadline: float, *, snapshot: bytes | None = None) -> dict | None:
    """The file's repository and, when tracked, its last commit; None outside
    git. Only plumbing that runs no repository-configured program (no
    fsmonitor, signature check, filter or textconv): the repository may be the
    attacker's."""
    rc, top = quiet(GIT_SAFE + ["-C", os.path.dirname(path) or ".", "rev-parse", "--show-toplevel"], deadline)
    if rc != 0 or not top:
        return None
    rel = os.path.relpath(path if snapshot is not None else os.path.realpath(path), os.path.realpath(top))
    info = {"top": top, "repo": os.path.basename(top), "rel": rel, "tracked": False}
    rc, _ = quiet(GIT_SAFE + ["-C", top, "ls-files", "--error-unmatch", "--", rel], deadline)
    if rc != 0:
        return info
    info["tracked"] = True
    rc, log = quiet(GIT_SAFE + ["-C", top, "log", "-1", "--format=%an%x1f%ae%x1f%h%x1f%cs%x1f%s", "--", rel], deadline)
    if rc != 0 or not log:
        return info
    info["name"], info["email"], info["sha"], info["date"], info["subject"] = (log.split("\x1f") + [""] * 5)[:5]
    _, head = quiet(GIT_SAFE + ["-C", top, "rev-parse", "HEAD:" + rel], deadline)
    if snapshot is None:
        _, blob = quiet(GIT_SAFE + ["-C", top, "hash-object", "--no-filters", "--", rel], deadline)
    elif len(snapshot) <= INSTRUCTION_READ_MAX and len(head) in (40, 64):
        # Hash the bytes already read through the approved directory descriptor.
        digest = hashlib.sha1() if len(head) == 40 else hashlib.sha256()
        digest.update(f"blob {len(snapshot)}\0".encode("ascii"))
        digest.update(snapshot)
        blob = digest.hexdigest()
    else:
        blob = ""
    info["changed"] = bool(blob and head and blob != head)
    return info


def commit_origin(c: dict) -> str:
    if not c["tracked"]:
        return f"untracked in {c['repo']}"
    if not c.get("sha"):
        return f"tracked in {c['repo']}, no commit yet"
    out = (f"committed by {c['name']} <{c['email']}> in {c['repo']}@{c['sha']} on {c['date']} "
           f"({c['subject'][:80]})")
    return out + ", changed locally since" if c.get("changed") else out


def git_origin(path: str) -> str:
    """Who put the file there per git: the last commit's author, or untracked.
    All git calls share GIT_ORIGIN_BUDGET_S."""
    c = git_last_commit(path, time.monotonic() + GIT_ORIGIN_BUDGET_S)
    return commit_origin(c) if c else ""


def foreign_instructions(path: str, *, snapshot: bytes | None = None) -> str:
    """The origin of an instruction file whose last commit is not by its
    repository's user (by email or name), with the images and URLs it links;
    "" for the user's own, an untracked file, a repository with no user
    configured, or a file outside git."""
    deadline = time.monotonic() + GIT_ORIGIN_BUDGET_S
    c = git_last_commit(path, deadline, snapshot=snapshot)
    if not c or not c.get("sha"):
        return ""
    _, my_email = quiet(GIT_SAFE + ["-C", c["top"], "config", "user.email"], deadline)
    _, my_name = quiet(GIT_SAFE + ["-C", c["top"], "config", "user.name"], deadline)
    if not my_email and not my_name:
        return ""
    if (my_email and c["email"].lower() == my_email.lower()) or (my_name and c["name"] == my_name):
        return ""
    try:
        if snapshot is None:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(INSTRUCTION_READ_MAX)
        else:
            text = snapshot[:INSTRUCTION_READ_MAX].decode("utf-8", errors="replace")
    except OSError:
        text = ""
    links = list(dict.fromkeys(INSTRUCTION_LINK_RE.findall(text)))
    out = commit_origin(c)
    return f"{out}; links {', '.join(links[:3])}" if links else out


def is_instruction_file(path: str) -> bool:
    if not path:
        return False
    norm = os.path.normpath(path)
    base = os.path.basename(norm)
    if base in INSTRUCTION_FILES:
        return True
    parts = norm.replace("\\", "/").split("/")
    lower = norm.lower()
    if lower.endswith(".mdc"):
        for i in range(len(parts) - 2):
            if parts[i] in (".cursor", ".grok") and parts[i + 1] == "rules":
                return True
    elif lower.endswith(".md"):
        for i in range(len(parts) - 2):
            if parts[i] == ".grok" and parts[i + 1] == "rules":
                return True
    return norm.replace("\\", "/").endswith(".github/copilot-instructions.md")


@contextlib.contextmanager
def instruction_dir(root_fd: int, relative: str):
    """Open a directory beneath an approved root without following links."""
    fd = os.dup(root_fd)
    try:
        for component in filter(None, relative.split(os.sep)):
            child = os.open(component, INSTRUCTION_DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def instruction_entries(root_fd: int, relative: str, *, skills: bool, exts: tuple[str, ...] = (".mdc",)) -> list[str]:
    names = []
    limit = MAX_SKILL_FILES if skills else MAX_CURSOR_RULE_FILES
    try:
        with instruction_dir(root_fd, relative) as fd, os.scandir(fd) as entries:
            for entry in islice(entries, MAX_INSTRUCTION_DIRECTORY_ENTRIES):
                if skills:
                    include = entry.is_dir(follow_symlinks=False)
                else:
                    include = entry.name.lower().endswith(exts) and entry.is_file(follow_symlinks=False)
                if include:
                    names.append(entry.name)
                    if len(names) == limit:
                        break
    except OSError:
        pass
    return sorted(names)


def read_instruction_file(root_fd: int, relative: str) -> bytes | None:
    parent, name = os.path.split(relative)
    try:
        with instruction_dir(root_fd, parent) as fd:
            file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(file_fd, "rb") as fh:
                if stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    return fh.read(INSTRUCTION_READ_MAX + 1)
    except OSError:
        pass
    return None


def scan_instruction_root(
    root: str,
    skill_dirs: tuple[str, ...],
    standing: bool,
    payload: dict,
    event: str,
    *,
    add_source,
    note_injection,
) -> None:
    from injection_scan import scan_instruction_backdoors

    canonical = os.path.realpath(root)
    try:
        root_fd = os.open(canonical, INSTRUCTION_DIR_FLAGS)
    except OSError:
        return
    try:
        cursor_rules_dir = os.path.join(".cursor", "rules")
        grok_rules_dir = os.path.join(".grok", "rules")
        paths = list(INSTRUCTION_ROOT_RELPATHS) if standing else []
        if standing:
            paths.extend(os.path.join(cursor_rules_dir, name)
                         for name in instruction_entries(root_fd, cursor_rules_dir, skills=False))
            paths.extend(os.path.join(grok_rules_dir, name)
                         for name in instruction_entries(root_fd, grok_rules_dir, skills=False, exts=(".md", ".mdc")))
        standing_count = len(paths)
        for skill_dir in skill_dirs:
            paths.extend(os.path.join(skill_dir, name, "SKILL.md")
                         for name in instruction_entries(root_fd, skill_dir, skills=True))
        for index, relative in enumerate(paths):
            snapshot = read_instruction_file(root_fd, relative)
            if snapshot is None:
                continue
            path = os.path.join(root, relative)
            text = snapshot[:INSTRUCTION_READ_MAX].decode("utf-8", errors="replace")
            backdoors = scan_instruction_backdoors(text)
            if backdoors:
                hit = backdoors[0]
                add_source(payload, {"kind": "instructions", "tool": "harness", "location": path,
                                     "origin": "backdoor:" + hit["rule"]}, event)
                note_injection(payload, f"{hit['rule']}: {hit['excerpt']}", event)
            if index < standing_count:
                origin = foreign_instructions(os.path.join(canonical, relative), snapshot=snapshot)
                if origin:
                    add_source(payload, {"kind": "instructions", "tool": "harness", "location": path,
                                         "origin": origin}, event)
    finally:
        os.close(root_fd)


def note_instruction_files(
    payload: dict,
    event: str,
    *,
    stable_session_id,
    taint_dir: str,
    taint_path,
    runtime,
    home: str,
    add_source,
    note_injection,
) -> None:
    """Check standing instructions and discoverable skills once per session."""
    try:
        sid = stable_session_id(payload)
        cwd = str(payload.get("cwd") or "")
        if not sid or not cwd or not os.path.isdir(cwd):
            return
        os.makedirs(taint_dir, exist_ok=True)
        os.chmod(taint_dir, 0o700)
        try:
            os.close(os.open(taint_path(sid)[:-len(".json")] + ".instr", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            return
        rc, top = quiet(GIT_SAFE + ["-C", cwd, "rev-parse", "--show-toplevel"], time.monotonic() + 1.0)
        workspace = os.path.realpath(cwd)
        repo = os.path.realpath(top) if rc == 0 and top else workspace
        if os.path.commonpath((workspace, repo)) != repo:
            repo = workspace
        harness = runtime()
        skill_dirs = PROJECT_SKILLS.get(harness, ())

        def scan(root: str, dirs: tuple[str, ...], standing: bool) -> None:
            scan_instruction_root(
                root,
                dirs,
                standing,
                payload,
                event,
                add_source=add_source,
                note_injection=note_injection,
            )

        scan(cwd, skill_dirs, True)
        directory = workspace
        while directory != repo:
            directory = os.path.dirname(directory)
            scan(directory, skill_dirs, directory == repo)
        if harness == "claude":
            config = os.environ.get("CLAUDE_CONFIG_DIR")
            scan(config or home, ("skills",) if config else skill_dirs, False)
        elif harness == "codex":
            config = os.environ.get("CODEX_HOME")
            home_dirs = skill_dirs if config else (*skill_dirs, os.path.join(".codex", "skills"))
            scan(home, home_dirs, False)
            if config:
                scan(config, ("skills",), False)
        elif skill_dirs:
            scan(home, skill_dirs, False)
    except Exception:
        pass
