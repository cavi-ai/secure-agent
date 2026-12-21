#!/usr/bin/env python3
"""Isolated live-app harness: builds and runs compiled secure-agentd against synthetic state."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[3]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _run_git(cwd: Path, *args: str) -> str:
    res = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {cwd}: {res.stderr.strip()}")
    return res.stdout.strip()


def _init_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(["git", "init", "-b", "main", str(path)], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"git init failed: {res.stderr.strip()}")
    _run_git(path, "config", "user.email", "audit@example.invalid")
    _run_git(path, "config", "user.name", "LiveAudit")
    _run_git(path, "config", "commit.gpgsign", "false")
    (path / "README.md").write_text("# audit fixture repo\n", encoding="utf-8")
    (path / "test_value.py").write_text("def test_value():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    _run_git(path, "add", "README.md", "test_value.py")
    _run_git(path, "commit", "-m", "initial commit")


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str) -> None:
        super().__init__("localhost")
        self.sock_path = sock_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)


class LiveAppHarness:
    """Ephemeral isolated environment running a compiled secure-agentd binary."""

    def __init__(self, binary: Path | None = None, work_dir: Path | None = None) -> None:
        self._owns_tmp = work_dir is None
        self._tmp_obj = tempfile.TemporaryDirectory(prefix="sa-live-app-") if work_dir is None else None
        self.root = Path(self._tmp_obj.name) if self._tmp_obj else Path(work_dir)
        # macOS limits AF_UNIX sun_path to 104 bytes; keep the socket under /tmp.
        self.sock_dir = Path("/tmp") / f"sa-live-{os.getpid()}"
        self.sock_path = self.sock_dir / "d.sock"
        self.home_dir = self.root / "home"
        self.repos_dir = self.home_dir / "repos"
        self.worktrees_dir = self.home_dir / "worktrees"
        self.db_path = self.root / "events.db"
        self.config_path = self.root / "config.yaml"
        self.bin_path = binary or (self.root / "secure-agentd")
        self._built_bin = binary is None
        self.proc: subprocess.Popen[bytes] | None = None
        self._dummy_proc: subprocess.Popen[bytes] | None = None
        self.dummy_pid: int = 0
        self.port: int = 0
        self.console_token: str = ""

    def __enter__(self) -> "LiveAppHarness":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def build_daemon(self) -> None:
        if not self._built_bin:
            return
        res = subprocess.run(
            ["go", "build", "-o", str(self.bin_path), "./daemon/cmd/secure-agentd"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"go build secure-agentd failed:\n{res.stderr}")

    def prepare_fixtures(self) -> None:
        if self.sock_dir.exists():
            shutil.rmtree(self.sock_dir, ignore_errors=True)
        self.sock_dir.mkdir(parents=True, exist_ok=True)
        self.home_dir.mkdir(parents=True, exist_ok=True)
        (self.home_dir / ".local/state/secure-agent").mkdir(parents=True, exist_ok=True)
        (self.home_dir / ".local/state/secure-agent/activity.jsonl").write_text("", encoding="utf-8")
        self.repos_dir.mkdir(parents=True, exist_ok=True)
        self.worktrees_dir.mkdir(parents=True, exist_ok=True)

        alpha = self.repos_dir / "repo-alpha"
        _init_repo(alpha)
        # Enrolled checkout without a CI journal must never show a pass.
        policy = [{
            "root": str(alpha.resolve()), "project_id": "alpha", "worktree_id": "primary",
            "policy_id": "checks-v1", "journal": str((self.root / "ci.jsonl").resolve()),
            "receipt_archive": str((self.root / "archive.jsonl").resolve()),
            "public_key": "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
            "required": [{"id": "unit", "definition_id": "suite-v1",
                          "environment_id": "runner", "tests": ["first", "second"]}],
        }]
        (self.root / "integrity.json").write_text(json.dumps(policy), encoding="utf-8")

        wt_safe = self.worktrees_dir / "alpha-merged-safe"
        _run_git(alpha, "branch", "feat/merged-safe")
        _run_git(alpha, "worktree", "add", str(wt_safe), "feat/merged-safe")

        wt_prune = self.worktrees_dir / "alpha-missing-dir"
        _run_git(alpha, "branch", "feat/missing-dir")
        _run_git(alpha, "worktree", "add", str(wt_prune), "feat/missing-dir")
        shutil.rmtree(wt_prune)

        wt_dirty = self.worktrees_dir / "alpha-local-work"
        _run_git(alpha, "worktree", "add", "-b", "feat/local-work", str(wt_dirty))
        (wt_dirty / "untracked.txt").write_text("uncommitted local work\n", encoding="utf-8")

        wt_open = self.worktrees_dir / "alpha-open-branch"
        _run_git(alpha, "worktree", "add", "-b", "feat/open-branch", str(wt_open))
        (wt_open / "feature.txt").write_text("feature commit\n", encoding="utf-8")
        _run_git(wt_open, "add", "feature.txt")
        _run_git(wt_open, "commit", "-m", "wip feature")

        # Clutter fixtures must not change the candidate covered by CI.
        with (alpha / ".git/info/exclude").open("a", encoding="utf-8") as excludes:
            excludes.write("\n/.tmp/\n/.quarantine/\n")
        for name in (".tmp", ".quarantine"):
            d = alpha / name
            d.mkdir(parents=True, exist_ok=True)
            (d / "artifact.bin").write_bytes(b"x" * 262144)

        for idx in (1, 2):
            dead_repo = self.repos_dir / f"repo-deleted-{idx}"
            _init_repo(dead_repo)
            orphan = self.worktrees_dir / f"orphan-{idx}"
            _run_git(dead_repo, "worktree", "add", "-b", f"feat/orphan-{idx}", str(orphan))
            shutil.rmtree(dead_repo)

        self.config_path.write_text(
            f"""agents:
  - name: claude
    match: ["sa-live-dummy"]
net_sample_interval_ms: 5000
socket_path: "{self.sock_path}"
db_path: "{self.db_path}"
jsonl_path: "{self.root / 'events.jsonl'}"
openclaw_home: "{self.home_dir / 'empty-openclaw'}"
hermes_home: "{self.home_dir / 'empty-hermes'}"
proxy_enabled: true
proxy_port: 0
file_telemetry_enabled: false
firewall:
  registry:
    salt_ref: "{self.root / 'fw-salt'}"
worktrees:
  roots:
    - "{self.repos_dir}"
    - "{self.worktrees_dir}"
  stale_days: 14
""",
            encoding="utf-8",
        )

    def publish_retry(self) -> None:
        """Sign the two test fixture outcomes with the real producer and retain both."""
        producer = self.root / "secure-agent-receipt"
        subprocess.run(["go", "build", "-o", producer, "./daemon/cmd/secure-agent-receipt"], cwd=REPO_ROOT, check=True)
        key = self.root / "fixture-key.pem"
        # Public RFC 8032 test vector 1 seed in PKCS#8. For this fixture only.
        key_der = bytes.fromhex("302e020100300506032b657004220420"
                                "9d61b19deffd5a60ba844af492ec2cc4"
                                "4449c5697b326919703bac031cae7f60")
        key.write_bytes(b"-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(key_der) + b"\n-----END PRIVATE KEY-----\n")
        alpha = self.repos_dir / "repo-alpha"
        assert not _run_git(alpha, "status", "--porcelain"), "Expected a clean retry candidate"
        head = _run_git(alpha, "rev-parse", "HEAD")
        now = datetime.now(timezone.utc)
        for attempt in (1, 2):
            receipt = {
                "project_id": "alpha", "policy_id": "checks-v1", "candidate": head, "id": "unit",
                "definition_id": "suite-v1", "environment_id": "runner", "run_id": "build", "attempt": attempt,
                "finished_at": _iso(now - timedelta(seconds=3 - attempt)), "expires_at": _iso(now + timedelta(hours=1)),
                "conclusion": "passed", "passed": ["first"] if attempt == 1 else ["first", "second"],
                "skipped": ["second"] if attempt == 1 else [], "failed": [],
            }
            subprocess.run([producer, key, self.root / "ci.jsonl"],
                           input=json.dumps(receipt), text=True, check=True)
        subprocess.run([producer, "retain", (self.root / "integrity.json").resolve(), "primary"], check=True)

    def _daemon_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["HOME"] = str(self.home_dir)
        env["SECURE_AGENT_INTEGRITY_POLICY"] = str((self.root / "integrity.json").resolve())
        for key in ("HERMES_HOME", "HERMES_STATE_DIR", "OPENCLAW_HOME", "OPENCLAW_STATE_DIR"):
            env.pop(key, None)
        return env

    def init_schema(self) -> str:
        log_file = open(self.root / "init.log", "wb")
        proc = subprocess.Popen(
            [str(self.bin_path), "-config", str(self.config_path)],
            env=self._daemon_env(),
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        dummy_started = ""
        try:
            deadline = time.time() + 15.0
            while time.time() < deadline:
                if self.sock_path.exists() and (self.root / "console-token").exists() and self.db_path.exists():
                    if self.dummy_pid <= 0:
                        break
                    try:
                        conn = _UnixHTTPConnection(str(self.sock_path))
                        conn.request("GET", "/status")
                        status = json.loads(conn.getresponse().read().decode("utf-8"))
                        match = next((a for a in (status.get("agents") or []) if int(a.get("pid") or 0) == self.dummy_pid), None)
                        if match and match.get("started_at"):
                            dummy_started = str(match["started_at"])
                            break
                    except OSError:
                        pass
                if proc.poll() is not None:
                    raise RuntimeError("secure-agentd exited early during schema init:\n" + (self.root / "init.log").read_text())
                time.sleep(0.1)
            else:
                raise TimeoutError("Timed out initializing secure-agentd schema")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            log_file.close()
        return dummy_started

    def seed_db(self, dummy_started_at: str = "") -> None:
        now = datetime.now(timezone.utc)
        conn = sqlite3.connect(self.db_path)
        for tbl in (
            "flags", "events", "incidents", "sessions", "rollup_hourly",
            "cleanup_log", "audit", "egress_episodes", "advisor_verdicts",
            "finding_reviews", "finding_review_members", "monitor_runs",
        ):
            conn.execute(f"DELETE FROM {tbl}")

        live_pid = self.dummy_pid if self.dummy_pid > 0 else 91001
        live_started = dummy_started_at or _iso(now - timedelta(minutes=35))
        sessions = [
            ("sess-claude-01", "claude", str(self.repos_dir / "repo-alpha"), "repo-alpha", "feat/open-branch", live_pid, live_started, "", live_started, "", _iso(now - timedelta(minutes=1)), "active", "pid+transcript", "hook"),
            ("sess-codex-02", "codex", "/tmp/demo-api-service", "demo-api-service", "fix/auth-token", 91002, _iso(now - timedelta(hours=2)), "", _iso(now - timedelta(hours=2)), "", _iso(now - timedelta(minutes=4)), "active", "pid+transcript", "hook"),
            ("sess-cursor-03", "cursor", "/tmp/demo-frontend", "demo-frontend", "main", 91003, _iso(now - timedelta(hours=4)), "", _iso(now - timedelta(hours=4)), "", _iso(now - timedelta(minutes=18)), "idle", "transcript", "transcript"),
            ("sess-opencode-04", "opencode", "/tmp/demo-scripts", "demo-scripts", "chore/cleanup", 91004, _iso(now - timedelta(days=1)), "", _iso(now - timedelta(days=1)), _iso(now - timedelta(hours=20)), _iso(now - timedelta(hours=20)), "ended", "transcript", "transcript"),
        ]
        conn.executemany(
            """INSERT INTO sessions (id, harness, workspace, repo, branch, root_pid, root_started_at, parent_id, started_at, ended_at, last_seen_at, status, confidence, origin)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            sessions,
        )

        def add_flag(fid, rule, sev, mins_ago, pid, agent, sid, ws, evidence):
            ts = _iso(now - timedelta(minutes=mins_ago))
            proc = json.dumps({"exe": f"/usr/local/bin/{agent}", "name": agent, "args0": agent, "ppid": 1})
            conn.execute(
                """INSERT INTO flags (id, rule, severity, ts, pid, agent, session_id, workspace, evidence, acknowledged, ack_reason, process, repeats, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, 1, ?)""",
                (fid, rule, sev, ts, pid, agent, sid, ws, json.dumps(evidence), proc, ts),
            )

        add_flag("flag-legacy-unknown", "proxy-secret-leak", 3, 2, 91001, "claude", "sess-claude-01", str(self.repos_dir / "repo-alpha"),
                 [{"kind": "text", "label": "proxy payload pattern matched api.example.com", "text": "proxy payload pattern matched api.example.com"}])
        add_flag("flag-proxy-blocked", "proxy-secret-leak", 3, 5, 91002, "codex", "sess-codex-02", "/tmp/demo-api-service",
                 [{"kind": "violation", "label": "api.openai.com:443", "sub": "payload inspection", "ts": _iso(now - timedelta(minutes=5)),
                   "payload": {"layer": "fingerprint", "field": "auth-header", "verdict": "leak", "request_action": "block", "finding_action": "block"}}])
        add_flag("flag-proxy-observed", "proxy-secret-leak", 3, 9, 91001, "claude", "sess-claude-01", str(self.repos_dir / "repo-alpha"),
                 [{"kind": "violation", "label": "hooks.slack.com:443", "sub": "payload inspection", "ts": _iso(now - timedelta(minutes=9)),
                   "payload": {"layer": "pattern", "field": "body", "verdict": "leak", "request_action": "would-block", "finding_action": "would-block"}}])
        t_read = _iso(now - timedelta(minutes=12))
        t_conn = _iso(now - timedelta(minutes=11, seconds=50))
        add_flag("flag-read-model", "sensitive-read-then-connect", 3, 11, 91001, "claude", "sess-claude-01", str(self.repos_dir / "repo-alpha"),
                 [{"kind": "read", "label": "/tmp/audit/.aws/credentials", "sub": "agent tool read", "rule": "aws-creds", "ts": t_read, "pid": 91001},
                  {"kind": "connect", "label": "api.anthropic.com:443", "sub": "egress", "ts": t_conn, "pid": 91001}])
        add_flag("flag-keychain-cli", "keychain-security-cli", 3, 25, 91002, "codex", "sess-codex-02", "/tmp/demo-api-service",
                 [{"kind": "keychain", "label": "security find-generic-password", "sub": "cli", "ts": _iso(now - timedelta(minutes=25)), "pid": 91002}])
        add_flag("flag-tcc-tamper", "tcc-tamper", 3, 20, 91001, "claude", "sess-claude-01", str(self.repos_dir / "repo-alpha"),
                 [{"kind": "tcc", "label": "kTCCServiceSystemPolicyAllFiles", "sub": "tcc write", "ts": _iso(now - timedelta(minutes=20)), "pid": 91001}])
        add_flag("flag-monitor-stopped-legacy", "monitor-stopped", 3, 15, 0, "secure-agentd", "", "",
                 [{"kind": "monitor-run", "label": "no-record", "sub": "no ending recorded", "ts": _iso(now - timedelta(minutes=15)),
                   "text": f"Monitor run pid 23120 started at {_iso(now - timedelta(minutes=30))} and ended with no ending recorded."}])

        inc_report = {
            "id": "inc-audit-01",
            "flag_id": "flag-proxy-blocked",
            "pid": 91002,
            "agent": "codex",
            "timestamp": _iso(now - timedelta(minutes=5)),
            "rule": "proxy-secret-leak",
            "session_id": "sess-codex-02",
            "subject": "api.openai.com:443",
            "aggregate_count": 2,
            "last_flag_at": _iso(now - timedelta(minutes=2)),
            "summary": "Outbound request attempted to send a registered API key to api.openai.com:443.",
            "risk": "CRITICAL",
            "touched_files": ["/tmp/audit/.env"],
            "connections": ["api.openai.com:443"],
            "rotate_list": [{"id": "rot-1", "category": "ENV_SECRETS", "name": "OPENAI_API_KEY", "path": "/tmp/audit/.env", "risk": "CRITICAL", "description": "Matched proxy header.", "action": "Rotate key"}],
        }
        conn.execute(
            """INSERT INTO incidents (id, flag_id, pid, risk, report_json, created_at, status, rule, session_id, subject, aggregate_count, last_flag_at, flag_ids)
               VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)""",
            ("inc-audit-01", "flag-proxy-blocked", 91002, "CRITICAL", json.dumps(inc_report), _iso(now - timedelta(minutes=5)),
             "proxy-secret-leak", "sess-codex-02", "api.openai.com:443", 2, _iso(now - timedelta(minutes=2)), json.dumps(["flag-proxy-blocked", "flag-legacy-unknown"])),
        )

        ev_rows = [
            (9, _iso(now - timedelta(minutes=1)), live_pid, "", "sess-claude-01", "", "api.anthropic.com", 443, "proxy-untrusted-egress: refused", "", "", 0, "", 0, 0, 0.0, None, "", 1),
        ]
        for j in range(12):
            ts = _iso(now - timedelta(minutes=j * 5))
            ev_rows.append((14, ts, live_pid, "/usr/local/bin/claude", "sess-claude-01", str(self.repos_dir / "repo-alpha"), "api.anthropic.com", 443, "claude-opus-4-6", "ModelCall", "ok", 310, "claude-opus-4-6", 8000, 1200, 0.95, f"call-{j}", "anthropic", 1))
        conn.executemany(
            """INSERT INTO events (kind, ts, pid, exe_path, session_id, path, remote_host, remote_port, detail, tool, tool_status, duration_ms, model, tokens_in, tokens_out, cost_usd, call_id, provider, record)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ev_rows,
        )
        conn.executemany(
            "INSERT INTO cleanup_log (ts, action, path, repo, bytes, detail) VALUES (?, ?, ?, ?, ?, ?)",
            [(_iso(now - timedelta(hours=3)), "remove:worktree", "/tmp/old-wt-1", str(self.repos_dir / "repo-alpha"), 52428800, "removed merged worktree")],
        )
        now_ns = int(now.timestamp() * 1_000_000_000)
        hour_ns = 3600 * 1_000_000_000
        min_ns = 60 * 1_000_000_000
        episodes = [
            (
                "ep-custom-vendor", "claude", "/usr/local/bin/claude", "claude", str(self.repos_dir / "repo-alpha"),
                "telemetry.custom-vendor.example", "tcp", 443, 8, now_ns - 6 * hour_ns, now_ns - 10 * min_ns,
                json.dumps([15 * min_ns, 20 * min_ns, 18 * min_ns, 22 * min_ns]), json.dumps(["sess-claude-01"]),
            ),
            (
                "ep-aws-ec2", "cursor", "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/node", "cursor", "/tmp/demo-frontend",
                "ec2-34-225-159-174.compute-1.amazonaws.com", "tcp", 443, 71, now_ns - 20 * hour_ns, now_ns - 5 * min_ns,
                json.dumps([28 * min_ns, 30 * min_ns, 31 * min_ns, 29 * min_ns]), json.dumps(["sess-cursor-03"]),
            ),
            (
                "ep-cloudflare-v6", "openclaw", "/tmp/cache/corepack/pnpm-native", "openclaw", str(self.home_dir),
                "2606:4700::6810:822", "tcp", 443, 6, now_ns - 12 * hour_ns, now_ns - 30 * min_ns,
                json.dumps([10 * min_ns, 11 * min_ns, 9 * min_ns, 10 * min_ns]), json.dumps(["sess-opencode-04"]),
            ),
        ]
        conn.executemany(
            """INSERT INTO egress_episodes (id, agent, exe_path, harness, workspace, host, protocol, port, count, first_seen_ns, last_seen_ns, intervals_json, session_ids_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            episodes,
        )
        conn.commit()
        conn.close()

    def start(self) -> str:
        try:
            return self._start()
        except BaseException:
            self.stop()
            raise

    def _start(self) -> str:
        self.build_daemon()
        self.prepare_fixtures()
        dummy_src = self.root / "sa_live_dummy.go"
        dummy_bin = self.root / "sa-live-dummy"
        dummy_src.write_text('package main\n\nimport "time"\n\nfunc main() { time.Sleep(time.Hour) }\n', encoding="utf-8")
        res = subprocess.run(["go", "build", "-o", str(dummy_bin), str(dummy_src)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"go build sa-live-dummy failed:\n{res.stderr}")
        self._dummy_proc = subprocess.Popen(
            [str(dummy_bin)],
            cwd=str(self.repos_dir / "repo-alpha"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.dummy_pid = self._dummy_proc.pid
        dummy_started_at = self.init_schema()
        self.seed_db(dummy_started_at=dummy_started_at)

        self._daemon_log_file = open(self.root / "daemon.log", "wb")
        self.proc = subprocess.Popen(
            [str(self.bin_path), "-config", str(self.config_path)],
            env=self._daemon_env(),
            stdout=self._daemon_log_file,
            stderr=subprocess.STDOUT,
        )

        deadline = time.time() + 15.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("secure-agentd died on startup:\n" + (self.root / "daemon.log").read_text())
            try:
                conn = _UnixHTTPConnection(str(self.sock_path))
                conn.request("GET", "/status")
                resp = conn.getresponse()
                status = json.loads(resp.read().decode("utf-8"))
                port = int(status.get("proxy_port") or 0)
                if port > 0:
                    self.port = port
                    break
            except OSError:
                pass
            time.sleep(0.15)
        if self.port <= 0:
            raise TimeoutError("Timed out waiting for secure-agentd proxy_port")

        # Give the process scanner a moment to observe the live dummy process + RSS.
        scan_deadline = time.time() + 5.0
        while time.time() < scan_deadline and self.dummy_pid > 0:
            try:
                conn = _UnixHTTPConnection(str(self.sock_path))
                conn.request("GET", "/status")
                resp = conn.getresponse()
                status = json.loads(resp.read().decode("utf-8"))
                agents = status.get("agents") or []
                if any(int(a.get("pid") or 0) == self.dummy_pid for a in agents):
                    break
            except OSError:
                pass
            time.sleep(0.2)

        self.console_token = (self.root / "console-token").read_text().strip()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/dashboard/", method="GET")
        with urllib.request.urlopen(req, timeout=10) as r:
            if r.status != 200:
                raise RuntimeError(f"/dashboard/ returned {r.status}")
        return f"http://127.0.0.1:{self.port}/dashboard/#ct={self.console_token}"

    def stop(self) -> None:
        if self._dummy_proc is not None and self._dummy_proc.poll() is None:
            self._dummy_proc.terminate()
            try:
                self._dummy_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._dummy_proc.kill()
                self._dummy_proc.wait()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if hasattr(self, "_daemon_log_file") and not self._daemon_log_file.closed:
            self._daemon_log_file.close()
        if self.sock_dir.exists():
            shutil.rmtree(self.sock_dir, ignore_errors=True)
        if self._tmp_obj is not None:
            self._tmp_obj.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true", help="Keep isolated secure-agentd running until Ctrl-C")
    parser.add_argument("--binary", type=Path, default=None, help="Prebuilt secure-agentd binary")
    args = parser.parse_args()

    harness = LiveAppHarness(binary=args.binary)
    url = harness.start()
    print(f"CONSOLE_URL={url}", flush=True)
    if args.serve:
        stop_requested = False

        def _handle(signum, frame):
            nonlocal stop_requested
            stop_requested = True

        signal.signal(signal.SIGINT, _handle)
        signal.signal(signal.SIGTERM, _handle)
        try:
            while not stop_requested and harness.proc and harness.proc.poll() is None:
                time.sleep(0.25)
        finally:
            harness.stop()
    else:
        harness.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
