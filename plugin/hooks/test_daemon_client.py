#!/usr/bin/env python3
"""Real Unix-socket RPC and taint-persistence contract tests for daemon_client.py."""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import daemon_client  # noqa: E402


def _serve_once(sock_path: str, handler):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(4)
    received = []

    def loop():
        try:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(2.0)
                buf = bytearray()
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                head, _, rest = bytes(buf).partition(b"\r\n\r\n")
                length = 0
                for line in head.decode("ascii", "replace").split("\r\n"):
                    if line.lower().startswith("content-length:"):
                        length = int(line.split(":", 1)[1].strip())
                while len(rest) < length:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    rest += chunk
                received.append((head.decode("ascii", "replace"), rest[:length].decode("utf-8", "replace")))
                reply = handler(head, rest[:length])
                if reply is not None:
                    conn.sendall(reply)
        finally:
            srv.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return received, t


class DaemonClientSocketTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="sa-dc-")
        self.sock_path = os.path.join(self.tmp.name, "daemon.sock")

    def tearDown(self):
        self.tmp.cleanup()

    def test_guard_query_roundtrip_unreachable_timeout_and_inactive(self):
        self.assertIsNone(daemon_client.guard_query({"tool": "Read"}, self.sock_path, 1.0))
        self.assertEqual(
            daemon_client.guard_query({"tool": "Read"}, self.sock_path, 0.0),
            {"verdict": "deny", "scope": "once", "reason": "timeout"},
        )

        body = json.dumps({"verdict": "allow", "scope": "session"}).encode("utf-8")
        received, t = _serve_once(
            self.sock_path,
            lambda _h, _b: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n" + body,
        )
        res = daemon_client.guard_query({"tool": "Read", "session_id": "s1"}, self.sock_path, 2.0)
        t.join(timeout=2.0)
        self.assertEqual(res, {"verdict": "allow", "scope": "session"})
        self.assertEqual(json.loads(received[0][1]), {"tool": "Read", "session_id": "s1"})

        sock2 = os.path.join(self.tmp.name, "malformed.sock")
        _, t2 = _serve_once(sock2, lambda _h, _b: b"HTTP/1.1 200 OK\r\n\r\nnot-json")
        res2 = daemon_client.guard_query({"tool": "Read"}, sock2, 2.0)
        t2.join(timeout=2.0)
        self.assertEqual(res2, {"verdict": "deny", "scope": "once", "reason": "timeout"})

        sock3 = os.path.join(self.tmp.name, "inactive.sock")
        srv3 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv3.bind(sock3)
        srv3.listen(2)
        try:
            def accept_hold():
                conn, _ = srv3.accept()
                time.sleep(0.3)
                conn.close()
            t3 = threading.Thread(target=accept_hold, daemon=True)
            t3.start()
            res3 = daemon_client.guard_query(
                {"tool": "Read"}, sock3, 2.0, is_inactive=lambda socket_connected=False: socket_connected
            )
            t3.join(timeout=2.0)
            self.assertIsNone(res3)
        finally:
            srv3.close()

    def test_shell_check_query_status_and_size_bounds(self):
        self.assertIsNone(daemon_client.shell_check_query({"command": "x" * 40000}, self.sock_path))

        payload = {"verdict": "allow", "mode": "block", "observation_id": "0" * 32}
        raw = json.dumps(payload).encode("utf-8")
        _, t = _serve_once(
            self.sock_path,
            lambda _h, _b: (
                f"HTTP/1.1 200 OK\r\nContent-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
            ),
        )
        got = daemon_client.shell_check_query({"command": "ls"}, self.sock_path)
        t.join(timeout=2.0)
        self.assertEqual(got, payload)

        sock2 = os.path.join(self.tmp.name, "err.sock")
        _, t2 = _serve_once(sock2, lambda _h, _b: b"HTTP/1.1 500 Error\r\nContent-Length: 2\r\n\r\n{}")
        self.assertIsNone(daemon_client.shell_check_query({"command": "ls"}, sock2))
        t2.join(timeout=2.0)

    def test_observe_shell_request_codes(self):
        self.assertEqual(daemon_client.observe_shell_request({"command": "x" * 40000}, self.sock_path), "evidence_too_large")
        self.assertEqual(daemon_client.observe_shell_request({"command": "ls"}, self.sock_path), "transport_unavailable")

        _, t = _serve_once(self.sock_path, lambda _h, _b: b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual(daemon_client.observe_shell_request({"command": "ls"}, self.sock_path), "")
        t.join(timeout=2.0)

        sock2 = os.path.join(self.tmp.name, "reject.sock")
        _, t2 = _serve_once(sock2, lambda _h, _b: b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual(daemon_client.observe_shell_request({"command": "ls"}, sock2), "not_accepted")
        t2.join(timeout=2.0)


class DaemonClientTaintTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="sa-taint-")
        self.taint_dir = os.path.join(self.tmp.name, "taint")

    def tearDown(self):
        self.tmp.cleanup()

    def test_session_id_and_taint_lifecycle(self):
        self.assertEqual(daemon_client.stable_session_id({}, environ={}), "")
        self.assertEqual(daemon_client.stable_session_id({"sessionId": "abc"}, environ={}), "abc")
        self.assertEqual(daemon_client.stable_session_id({}, environ={"CLAUDE_SESSION_ID": "env-sid"}), "env-sid")

        payload = {"session_id": "sess-1"}
        sid = daemon_client.stable_session_id(payload, environ={})
        path = daemon_client.taint_path(self.taint_dir, sid)
        with daemon_client.taint_lock(self.taint_dir):
            self.assertIsNone(daemon_client.taint_of(payload, self.taint_dir, 604800))
            rec0 = {"ts": "2026-12-17T00:00:00Z", "source": "web", "sources": [{"kind": "web", "location": "https://a.test"}]}
            daemon_client.write_taint_record(path, None, rec0)
            loaded = daemon_client.taint_of(payload, self.taint_dir, 604800)
            self.assertEqual(loaded, rec0)
            self.assertTrue(daemon_client.can_add_source(loaded, {"kind": "web", "location": "https://b.test"}, 2))
            self.assertFalse(daemon_client.can_add_source(loaded, {"kind": "web", "location": "https://a.test"}, 2))
            loaded["sources"].append({"kind": "web", "location": "https://b.test"})
            daemon_client.write_taint_record(path, loaded)
            self.assertEqual(len(daemon_client.sources_of(daemon_client.taint_of(payload, self.taint_dir, 604800))), 2)

        # Corrupt fresh file fails closed; expired file returns None and prunes.
        bad_payload = {"session_id": "bad"}
        bad_path = daemon_client.taint_path(self.taint_dir, "bad")
        with daemon_client.taint_lock(self.taint_dir):
            with open(bad_path, "w", encoding="utf-8") as fh:
                fh.write("{corrupt")
        self.assertEqual(daemon_client.taint_of(bad_payload, self.taint_dir, 604800), {"source": "unreadable"})
        stale_ts = time.time() - 700000
        os.utime(bad_path, (stale_ts, stale_ts))
        self.assertIsNone(daemon_client.taint_of(bad_payload, self.taint_dir, 604800))
        daemon_client.prune_taint(self.taint_dir, 604800)
        self.assertFalse(os.path.exists(bad_path))


if __name__ == "__main__":
    unittest.main()
