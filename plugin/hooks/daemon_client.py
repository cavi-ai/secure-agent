#!/usr/bin/env python3
# secure-agent-hook: daemon_client
"""Daemon Unix-socket RPC client and session taint-record persistence for secret_guard."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import select
import socket as _socket
import time


class DeadlineSocket(_socket.socket):
    """Unix stream socket enforcing an absolute monotonic deadline and owner liveness."""

    def __init__(self, *args, deadline: float, is_inactive=None, **kwargs):
        self._deadline = deadline
        self._is_inactive = is_inactive
        super().__init__(*args, **kwargs)

    def budget(self) -> None:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("shell check deadline")
        self.settimeout(left)

    def sendall(self, *args, **kwargs):
        self.budget()
        return super().sendall(*args, **kwargs)

    def recv_into(self, *args, **kwargs):
        while True:
            if self._is_inactive is not None and self._is_inactive(socket_connected=True):
                raise InterruptedError("hook owner stopped")
            left = self._deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("shell check deadline")
            if select.select([self], [], [], min(left, 0.2))[0]:
                self.budget()
                return super().recv_into(*args, **kwargs)


def shell_check_query(payload: dict, sock_path: str, *, is_inactive=None, timeout_s: float = 6.0):
    """One HTTP exchange bounded by body size and an absolute deadline."""
    body = json.dumps(payload).encode("utf-8")
    if len(body) > 32768:
        return None
    deadline = time.monotonic() + timeout_s
    with DeadlineSocket(_socket.AF_UNIX, _socket.SOCK_STREAM,
                        deadline=deadline, is_inactive=is_inactive) as sock:
        sock.budget()
        sock.connect(sock_path)
        client = http.client.HTTPConnection("localhost")
        client.sock = sock
        try:
            client.request("POST", "/guard/shell-check", body=body,
                           headers={"Content-Type": "application/json", "Connection": "close"})
            response = client.getresponse()
            if response.status != 200:
                return None
            data = response.read(8193)
            if len(data) > 8192:
                return None
            return json.loads(data.decode("utf-8"))
        finally:
            client.close()


def observe_shell_request(payload: dict, sock_path: str, *, timeout_s: float = 0.1) -> str:
    """Fire-and-forget shell review notification over the daemon Unix socket.

    Returns "" on HTTP 202 acceptance, or a short status token otherwise.
    """
    body = json.dumps(payload).encode("utf-8")
    if len(body) > 32768:
        return "evidence_too_large"
    request = ("POST /guard/shell-review HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nConnection: close\r\n"
               f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
    try:
        with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as sock:
            deadline = time.monotonic() + timeout_s
            sock.settimeout(timeout_s)
            sock.connect(sock_path)
            sock.settimeout(max(0.000001, deadline - time.monotonic()))
            sock.sendall(request)
            # Read only a bounded status line; never interpret a model or
            # permission response. A slow/broken daemon cannot hold the hook.
            sock.settimeout(max(0.000001, deadline - time.monotonic()))
            response = sock.recv(256)
            if response.startswith(b"HTTP/1.1 202 ") or response.startswith(b"HTTP/1.0 202 "):
                return ""
            return "not_accepted"
    except Exception:
        return "transport_unavailable"


def guard_query(payload: dict, sock_path: str, deadline_s: float, *, is_inactive=None):
    """POST /guard/decision over sock_path; return decision dict or None if unreachable."""
    if deadline_s <= 0:
        return {"verdict": "deny", "scope": "once", "reason": "timeout"}
    body_bytes = json.dumps(payload).encode("utf-8")
    header = ("POST /guard/decision HTTP/1.1\r\nHost: localhost\r\n"
              "Content-Type: application/json\r\nConnection: close\r\n"
              f"Content-Length: {len(body_bytes)}\r\n\r\n").encode("ascii")
    s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    s.settimeout(deadline_s)
    try:
        s.connect(sock_path)
    except OSError:
        s.close()
        return None  # daemon down
    try:
        s.sendall(header + body_bytes)
        chunks = []
        deadline = time.monotonic() + deadline_s
        while True:
            if is_inactive is not None and is_inactive(socket_connected=True):
                return None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"verdict": "deny", "scope": "once", "reason": "timeout"}
            s.settimeout(min(remaining, 0.2))
            try:
                b = s.recv(4096)
            except _socket.timeout:
                continue
            if not b:
                break
            chunks.append(b)
    except (OSError, _socket.timeout):
        return {"verdict": "deny", "scope": "once", "reason": "timeout"}
    finally:
        s.close()
    raw = b"".join(chunks)
    i = raw.find(b"\r\n\r\n")
    if i < 0:
        return {"verdict": "deny", "scope": "once", "reason": "timeout"}
    try:
        return json.loads(raw[i + 4:].decode())
    except ValueError:
        return {"verdict": "deny", "scope": "once", "reason": "timeout"}


def stable_session_id(payload: dict, environ=None) -> str:
    """The harness-supplied session id, or "" when only the per-invocation fallback exists."""
    v = payload.get("conversation_id") or payload.get("session_id") or payload.get("sessionId")
    if v:
        return str(v)[:64]
    env = os.environ if environ is None else environ
    for var in ("CLAUDE_SESSION_ID", "SECURE_AGENT_SESSION_ID"):
        if env.get(var):
            return env[var][:64]
    return ""


def taint_path(taint_dir: str, sid: str) -> str:
    return os.path.join(taint_dir, hashlib.sha256(sid.encode("utf-8")).hexdigest()[:32] + ".json")


@contextlib.contextmanager
def taint_lock(taint_dir: str):
    """Acquire an exclusive flock around session taint directory mutations."""
    os.makedirs(taint_dir, exist_ok=True)
    os.chmod(taint_dir, 0o700)
    lock_path = taint_dir.rstrip(os.sep) + ".lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def prune_taint(taint_dir: str, max_age_s: float, now_ts: float | None = None) -> None:
    """Remove expired taint, temp, and instruction marker files under taint_dir."""
    cutoff = (time.time() if now_ts is None else now_ts) - max_age_s
    try:
        names = os.listdir(taint_dir)
    except OSError:
        return
    for name in names:
        if not name.endswith((".json", ".tmp", ".instr")):
            continue
        p = os.path.join(taint_dir, name)
        try:
            if os.path.getmtime(p) < cutoff:
                os.unlink(p)
        except OSError:
            continue


def sources_of(rec: dict) -> list:
    sources = rec.get("sources")
    return [s for s in sources if isinstance(s, dict)] if isinstance(sources, list) else []


def can_add_source(rec: dict, inp: dict, max_sources: int) -> bool:
    sources = sources_of(rec)
    if "source" in rec and rec.get("source") == "unreadable":
        return False
    return len(sources) < max_sources and not any(
        s.get("kind") == inp["kind"] and s.get("location") == inp["location"] for s in sources)


def taint_of(payload: dict, taint_dir: str, max_age_s: float, *, environ=None, now_ts: float | None = None):
    """The session's taint record, or None; fresh unreadable records fail closed."""
    sid = stable_session_id(payload, environ=environ)
    if not sid:
        return None
    path = taint_path(taint_dir, sid)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return {"source": "unreadable"}
    now_val = time.time() if now_ts is None else now_ts
    if st.st_mtime < now_val - max_age_s:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
        return rec if isinstance(rec, dict) else {"source": "unreadable"}
    except Exception:
        return {"source": "unreadable"}


def write_taint_record(path: str, rec: dict | None, initial_record: dict | None = None) -> None:
    """Create a fresh taint record exclusively or atomically replace an existing one."""
    if rec is None:
        if initial_record is None:
            raise ValueError("initial_record is required when creating a taint record")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(initial_record, fh)
        return
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(rec, fh)
    os.replace(tmp, path)
