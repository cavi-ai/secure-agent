#!/usr/bin/env python3
# secure-agent-hook: activity_log
"""PostToolUse hook: logs agent tool activity to activity.jsonl for the daemon to tail."""

from __future__ import annotations

import datetime
import json
import os
import re
import sys


def app_running(socket_connected: bool = False) -> bool:
    """Check desktop and standalone leases, then the socket when neither lease exists."""
    try:
        import fcntl
        import stat
    except ImportError:
        return False

    def lease(path, owner_only=False):
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return "missing"
        except OSError:
            return "invalid"
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or (owner_only and info.st_mode & 0o077):
                return "invalid"
            try:
                fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return "held"
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            return "free"
        except OSError:
            return "invalid"
        finally:
            os.close(descriptor)

    directory = os.path.join(os.path.expanduser("~"), ".config", "secure-agent")
    desktop = lease(os.path.join(directory, "menubar.lock"))
    if desktop == "held":
        return True
    if desktop == "invalid":
        return False
    sock = os.environ.get("SECURE_AGENT_SOCK") or os.path.join(directory, "daemon.sock")
    headless = lease(sock + ".headless.lock", owner_only=True)
    if headless == "held":
        return True
    if desktop != "missing" or headless != "missing":
        return False
    if socket_connected:
        return True
    import socket
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(0.1)
            connection.connect(sock)
        return True
    except OSError:
        return False

# The one redaction rule set for every hook log; daemon/internal/redact holds
# the daemon's copy and daemon/internal/redact/testdata/cases.json is the
# contract both satisfy. Patterns are ASCII-only, as in Go. Order: private-key
# blocks, then credential shapes, then context rules, so a value the token
# rules already masked stays masked. Unlike the daemon, a BEGIN marker with no
# END masks the marker alone, keeping the command's paths for the daemon's
# classifier.
_A = re.ASCII

# An existing mask, such as the firewall's [REDACTED:<pattern id>], optionally
# quoted and followed only by punctuation ('"}' in JSON). A context rule keeps
# it and its label.
_MASK = re.compile(r"['\"]?\[REDACTED(?::[^\]\s]*)?\][^A-Za-z0-9]*", _A)
_PORT_PATH = re.compile(r"[0-9]+/", _A)


def _is_mask(v: str) -> bool:
    return _MASK.fullmatch(v) is not None


def _is_mask_or_port_path(v: str) -> bool:
    return _is_mask(v) or _PORT_PATH.match(v) is not None


# (pattern, replacement, keep): keep(value of the last group) leaves a match
# unmasked.
REDACT_RULES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", _A | re.S),
     "[REDACTED:private-key]", None),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", _A), "[REDACTED:private-key]", None),
    (re.compile(r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*", _A), "Bearer [REDACTED]", None),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b", _A), "[REDACTED]", None),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b", _A), "[REDACTED]", None),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b", _A), "[REDACTED]", None),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b", _A), "[REDACTED]", None),
    (re.compile(r"\bglpat-[A-Za-z0-9\-_]{16,}\b", _A), "[REDACTED]", None),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b", _A), "[REDACTED]", None),
    (re.compile(r"(\bsecurity\s+[a-z-]*password\b[^|;&\n]*?\s-w)\s+('[^']*'|\"[^\"]*\"|[^\s-]\S*)", _A),
     r"\1 [REDACTED]", _is_mask),
    (re.compile(r"(?i)(\s--?password(?:-phrase)?)\s+('[^']*'|\"[^\"]*\"|[^\s-]\S*)", _A),
     r"\1 [REDACTED]", _is_mask),
    (re.compile(r"(?i)\b((?:[a-z0-9]+_)*(?:password|passwd|secret|token|api[_-]?key|aws_secret_access_key)"
                r"\w*\s*[:=]\s*)('[^']*'|\"[^\"]*\"|\S+)", _A), r"\1[REDACTED]", _is_mask),
    (re.compile(r"://[^/\s:@]+:([^@\s]+)@", _A), "://[REDACTED]@", _is_mask_or_port_path),
]

# Cap logged command length — multi-MB heredocs would grow the daemon-tailed
# log without bound.
MAX_CMD_CHARS = 2000

def redact_str(s: str) -> str:
    res = s
    for pat, repl, keep in REDACT_RULES:
        if keep is None:
            res = pat.sub(repl, res)
        else:
            res = pat.sub(lambda m: m.group(0) if keep(m.group(m.re.groups)) else m.expand(repl), res)
    return res

def session_id(payload: dict | None = None) -> str:
    """Stable id for this harness session.

    Claude Code passes the session id in the hook JSON payload as
    ``session_id`` (and exposes ``CLAUDE_SESSION_ID`` only to the agent's own
    environment, NOT to hook subprocesses). Reading it from the payload is what
    makes the handshake id match the transcript's ``sessionId`` — the join the
    session resolver depends on. The env vars are the fallback when the payload has no id.

    The sentinel file is keyed on this id, so a stable id means exactly one
    handshake per session (hooks spawn once per tool call). Without a stable
    id the fallback is a fresh per-invocation uuid, which cannot group a run.
    """
    if payload:
        v = payload.get("conversation_id") or payload.get("session_id") or payload.get("sessionId")
        if v:
            return str(v)[:64]
    for var in ("CLAUDE_SESSION_ID", "SECURE_AGENT_SESSION_ID"):
        v = os.environ.get(var)
        if v:
            return v[:64]
    global _SESSION_ID
    if _SESSION_ID:
        return _SESSION_ID
    import uuid
    _SESSION_ID = uuid.uuid4().hex
    return _SESSION_ID

_SESSION_ID = ""


def normalize_payload(payload: dict) -> dict:
    """Map Grok Build hook fields to the names shared by the guard and logger."""
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)
    for name, alias in (
        ("hook_event_name", "hookEventName"),
        ("tool_name", "toolName"),
        ("session_id", "sessionId"),
        ("tool_use_id", "toolUseId"),
    ):
        if not out.get(name) and out.get(alias):
            out[name] = out[alias]
    for name, alias in (
        ("tool_input", "toolInput"),
        ("tool_response", "toolResponse"),
        ("tool_result", "toolResult"),
        ("tool_output", "toolOutput"),
    ):
        if out.get(name) is None and alias in out:
            out[name] = out[alias]
    if not out.get("hook_event_name") and out.get("event"):
        out["hook_event_name"] = out["event"]
    if not out.get("session_id") and out.get("conversation_id"):
        out["session_id"] = out["conversation_id"]
    if not out.get("tool_use_id"):
        call_id = out.get("call_id") or out.get("callId")
        if call_id:
            out["tool_use_id"] = call_id
    root = out.get("workspaceRoot")
    roots = out.get("workspace_roots")
    if not roots and isinstance(root, str) and root:
        out["workspace_roots"] = [root]
    if not out.get("cwd"):
        if isinstance(root, str) and root:
            out["cwd"] = root
        elif isinstance(roots, list) and roots and isinstance(roots[0], str) and roots[0]:
            out["cwd"] = roots[0]
    return out


_GROK_ENV_VARS = ("GROK_SESSION_ID", "GROK_BUILD", "GROK_HOOK_EVENT", "GROK_AGENT")
_GROK_PAYLOAD_KEYS = ("toolName", "toolInput", "hookEventName", "workspaceRoot", "sessionId")
_ANCESTOR_GROK_CACHE: bool | None = None


def _script_is_grok_build() -> bool:
    for candidate in (__file__, sys.argv[0] if sys.argv else ""):
        if not candidate:
            continue
        norm = candidate.replace("\\", "/")
        if "/grok-build/" in norm or "/.grok/" in norm:
            return True
    return False


def _ancestor_is_grok_agents() -> bool:
    """Bounded, cached ancestor-process check for grok-agents (runs at most once)."""
    global _ANCESTOR_GROK_CACHE
    if _ANCESTOR_GROK_CACHE is not None:
        return _ANCESTOR_GROK_CACHE
    result = False
    try:
        pid = os.getppid()
        seen: set[int] = set()
        if os.path.isdir("/proc"):
            for _ in range(6):
                if pid <= 1 or pid in seen:
                    break
                seen.add(pid)
                with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as fh:
                    comm = fh.read().strip()
                if os.path.basename(comm).lower().startswith("grok-agents"):
                    result = True
                    break
                with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as fh:
                    stat_line = fh.read()
                rparen = stat_line.rfind(")")
                if rparen < 0:
                    break
                fields = stat_line[rparen + 2:].split()
                if len(fields) < 2:
                    break
                pid = int(fields[1])
        else:
            import ctypes
            import struct
            used_proc_pidinfo = False
            try:
                libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
                proc_pidinfo = libc.proc_pidinfo
                proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
                proc_pidinfo.restype = ctypes.c_int
                buf = ctypes.create_string_buffer(136)  # sizeof(struct proc_bsdinfo)
                cur = pid
                verified_any = False
                for _ in range(6):
                    if cur <= 1 or cur in seen:
                        break
                    seen.add(cur)
                    n = proc_pidinfo(cur, 3, 0, buf, 136)  # PROC_PIDTBSDINFO = 3
                    if n != 136:
                        break
                    raw = buf.raw
                    pbi_pid, pbi_ppid = struct.unpack_from("<II", raw, 12)
                    if pbi_pid != cur:
                        break
                    verified_any = True
                    # pbi_comm follows twelve 32-bit fields in sys/proc_info.h.
                    comm = raw[48:64].split(b"\x00", 1)[0].decode("utf-8", errors="replace").lower()
                    if os.path.basename(comm).startswith("grok-agents"):
                        result = True
                        break
                    cur = pbi_ppid
                used_proc_pidinfo = verified_any
            except Exception:
                used_proc_pidinfo = False
            if not used_proc_pidinfo:
                import subprocess
                out = subprocess.run(
                    ["/bin/ps", "-axo", "pid=,ppid=,comm="],
                    capture_output=True, text=True, timeout=1.0,
                )
                if out.returncode == 0 and out.stdout:
                    table: dict[int, tuple[int, str]] = {}
                    for line in out.stdout.splitlines():
                        parts = line.strip().split(None, 2)
                        if len(parts) < 3:
                            continue
                        try:
                            row_pid = int(parts[0])
                            row_ppid = int(parts[1])
                        except ValueError:
                            continue
                        table[row_pid] = (row_ppid, os.path.basename(parts[2].strip()).lower())
                    cur = pid
                    seen_ps: set[int] = set()
                    for _ in range(6):
                        if cur <= 1 or cur in seen_ps or cur not in table:
                            break
                        seen_ps.add(cur)
                        row_ppid, comm = table[cur]
                        if comm.startswith("grok-agents"):
                            result = True
                            break
                        cur = row_ppid
    except Exception:
        result = False
    _ANCESTOR_GROK_CACHE = result
    return result


# Harness name by explicit env, Grok Build signals, payload shape, or
# ``transcript_path``. Canonical ID for Grok Build / legacy Cursor payloads is
# "grok-build"; the daemon aliases "cursor" -> "grok-build".
def detect_harness(payload: dict | None = None) -> str:
    env_harness = os.environ.get("SECURE_AGENT_HARNESS", "")
    if env_harness:
        return env_harness
    if any(os.environ.get(var) for var in _GROK_ENV_VARS):
        return "grok-build"
    if _script_is_grok_build():
        return "grok-build"
    if payload:
        if any(payload.get(key) for key in _GROK_PAYLOAD_KEYS):
            return "grok-build"
        if payload.get("cursor_version") or payload.get("conversation_id"):
            return "grok-build"
        tp = str(payload.get("transcript_path") or "")
        if ".claude/projects" in tp:
            return "claude"
        if payload.get("session_id"):
            has_claude_env = bool(os.environ.get("CLAUDE_SESSION_ID") or os.environ.get("CLAUDE_CODE_ENTRYPOINT"))
            has_codex_env = bool(os.environ.get("CODEX_SESSION_ID") or ".codex/" in tp)
            has_cursor_env = bool(os.environ.get("CURSOR_TRACE_ID"))
            if not has_claude_env and not has_codex_env and not has_cursor_env:
                if _ancestor_is_grok_agents():
                    return "grok-build"
            return "claude"
    return "claude" if os.environ.get("CLAUDE_SESSION_ID") else ""


def _git_field(workspace: str, *args: str) -> str:
    """Best-effort git probe with a hard timeout; never fails the hook."""
    import subprocess
    try:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        out = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-c", "protocol.file.allow=user", "-C", workspace, *args],
            capture_output=True, text=True, timeout=2, env=env,
        )
        if out.returncode == 0:
            return out.stdout.strip()[:256]
    except Exception:
        pass
    return ""


def maybe_handshake(payload: dict, sid: str, log_path: str) -> None:
    """Emit one session_start line per session so the daemon can register the
    authoritative session record (harness, workspace, repo, branch, harness
    pid). Sentinel files make hooks — spawned once per tool call — cheap.
    """
    home = os.path.expanduser("~")
    seen_dir = os.path.join(home, ".local", "state", "secure-agent", "sessions_seen")
    safe_sid = re.sub(r"[^A-Za-z0-9._-]", "_", sid)
    if safe_sid in ("", ".", ".."):
        import hashlib
        safe_sid = "_" + hashlib.sha256(sid.encode("utf-8", "replace")).hexdigest()[:16]
    sentinel = os.path.join(seen_dir, safe_sid)
    if os.path.exists(sentinel):
        return
    try:
        os.makedirs(seen_dir, exist_ok=True)
        fd = os.open(sentinel, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
    except FileExistsError:
        return
    except Exception as e:
        sys.stderr.write(f"activity_log handshake error: {e}\n")
        return
    try:
        import time
        cutoff = time.time() - 7 * 86400
        pruned = 0
        with os.scandir(seen_dir) as it:
            for entry in it:
                if pruned >= 64:
                    break
                if entry.name == safe_sid:
                    continue
                try:
                    if entry.stat(follow_symlinks=False).st_mtime < cutoff:
                        os.unlink(entry.path)
                        pruned += 1
                except OSError:
                    continue
    except OSError:
        pass
    workspace = payload.get("cwd") or os.getcwd()
    harness = detect_harness(payload)
    repo = _git_field(workspace, "rev-parse", "--show-toplevel")
    branch = _git_field(workspace, "rev-parse", "--abbrev-ref", "HEAD") if repo else ""
    rec = {
        "type": "session_start",
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "session_id": sid,
        "harness": harness,
        "workspace": workspace,
        "repo": os.path.basename(repo) if repo else "",
        "branch": branch,
        "pid": os.getppid() or 0,
    }
    try:
        with open(log_path, "a") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception as e:
        try:
            os.unlink(sentinel)
        except OSError:
            pass
        sys.stderr.write(f"activity_log handshake error: {e}\n")


def log_payload(payload: dict) -> None:
    tool = payload.get("tool_name") or payload.get("tool") or "unknown"
    pid = payload.get("pid") or os.getppid() or os.getpid()
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()

    cmd = ""
    tool_input = payload.get("tool_input") or {}
    if isinstance(tool_input, dict):
        cmd = tool_input.get("command") or tool_input.get("file_path") or tool_input.get("path") or ""

    if cmd:
        cmd = redact_str(str(cmd))[:MAX_CMD_CHARS]

    sid = session_id(payload)
    rec = {
        "ts": ts,
        "tool": tool,
        "pid": pid,
        "session_id": sid,
        "command": cmd,
    }

    target_path = os.environ.get("SECURE_AGENT_ACTIVITY_LOG")
    if not target_path:
        home = os.path.expanduser("~")
        target_path = os.path.join(home, ".local", "state", "secure-agent", "activity.jsonl")

    try:
        logdir = os.path.dirname(target_path)
        os.makedirs(logdir, exist_ok=True)
        try:
            os.chmod(logdir, 0o700)
        except OSError:
            pass
        maybe_handshake(payload, sid, target_path)
        with open(target_path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        try:
            os.chmod(target_path, 0o600)
        except OSError:
            pass
    except Exception as e:
        sys.stderr.write(f"activity_log error: {e}\n")


def main():
    if not app_running():
        return
    import time
    t0 = time.monotonic()
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return
        payload = json.loads(raw)
    except Exception:
        return

    if time.monotonic() - t0 >= 0.1 and not app_running():
        return
    if isinstance(payload, dict):
        log_payload(normalize_payload(payload))

if __name__ == "__main__":
    main()
