#!/usr/bin/env python3
"""Live-app end-to-end browser gate against compiled secure-agentd (zero mocks)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

from harness import LiveAppHarness


def _find_chrome() -> str:
    env_bin = os.environ.get("CHROME_BIN")
    if env_bin and os.path.exists(env_bin):
        return env_bin
    for candidate in (
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        shutil.which("google-chrome"),
        shutil.which("chromium"),
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    raise RuntimeError("No Chrome/Chromium binary found (set CHROME_BIN)")


class CDPClient:
    """Minimal stdlib RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str) -> None:
        if not ws_url.startswith("ws://"):
            raise ValueError(f"Expected ws:// URL, got {ws_url}")
        rest = ws_url[5:]
        hostport, path = rest.split("/", 1)
        host, port_s = hostport.split(":")
        self.sock = socket.create_connection((host, int(port_s)), timeout=15)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET /{path} HTTP/1.1\r\n"
            f"Host: {hostport}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake closed unexpectedly")
            buf += chunk
        header_end = buf.index(b"\r\n\r\n") + 4
        headers = buf[:header_end].decode("latin1")
        if "101 " not in headers.splitlines()[0]:
            raise RuntimeError(f"WebSocket handshake failed: {headers}")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        header_map = {}
        for line in headers.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                header_map[k.strip().lower()] = v.strip()
        if header_map.get("sec-websocket-accept") != expected_accept:
            raise RuntimeError(f"Invalid Sec-WebSocket-Accept from CDP: got={header_map.get('sec-websocket-accept')!r}, want={expected_accept!r}, headers={headers!r}")
        self._rx = bytearray(buf[header_end:])
        self._next_id = 1
        self.events: list[dict] = []

    def close(self) -> None:
        self.sock.close()

    def _read_exact(self, n: int) -> bytes:
        while len(self._rx) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("CDP WebSocket closed")
            self._rx.extend(chunk)
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out

    def _recv_frame(self) -> tuple[int, bytes]:
        while True:
            b0, b1 = self._read_exact(2)
            fin = (b0 & 0x80) != 0
            opcode = b0 & 0x0F
            masked = (b1 & 0x80) != 0
            length = b1 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask_key = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise EOFError("CDP WebSocket close frame")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if not fin:
                chunks = [payload]
                while not fin:
                    nb0, nb1 = self._read_exact(2)
                    fin = (nb0 & 0x80) != 0
                    nl = nb1 & 0x7F
                    if nl == 126:
                        (nl,) = struct.unpack("!H", self._read_exact(2))
                    elif nl == 127:
                        (nl,) = struct.unpack("!Q", self._read_exact(8))
                    nm = self._read_exact(4) if (nb1 & 0x80) else b""
                    np = self._read_exact(nl)
                    if nm:
                        np = bytes(b ^ nm[i % 4] for i, b in enumerate(np))
                    chunks.append(np)
                payload = b"".join(chunks)
            return opcode, payload

    def _send_frame(self, opcode: int, data: bytes) -> None:
        mask = os.urandom(4)
        length = len(data)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def call(self, method: str, params: dict | None = None) -> dict:
        cid = self._next_id
        self._next_id += 1
        msg = json.dumps({"id": cid, "method": method, "params": params or {}}).encode("utf-8")
        self._send_frame(0x1, msg)
        while True:
            opcode, payload = self._recv_frame()
            if opcode != 0x1:
                continue
            obj = json.loads(payload.decode("utf-8"))
            if obj.get("id") == cid:
                if "error" in obj:
                    raise RuntimeError(f"CDP {method} error: {obj['error']}")
                return obj.get("result", {})
            if "method" in obj:
                self.events.append(obj)

    def eval(self, expr: str):
        res = self.call(
            "Runtime.evaluate",
            {"expression": expr, "awaitPromise": True, "returnByValue": True},
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception during eval: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")


def _wait_for(cdp: CDPClient, predicate_js: str, timeout: float = 10.0, desc: str = "condition") -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cdp.eval(predicate_js):
            return
        time.sleep(0.1)
    raise AssertionError(f"Timed out waiting for {desc}")


def _set_viewport(cdp: CDPClient, width: int, height: int) -> None:
    cdp.call(
        "Emulation.setDeviceMetricsOverride",
        {"width": width, "height": height, "deviceScaleFactor": 2, "mobile": False},
    )


def run_checks(console_url: str) -> list[str]:
    chrome = _find_chrome()
    user_data = tempfile.TemporaryDirectory(prefix="sa-live-chrome-")
    proc = subprocess.Popen(
        [
            chrome,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--remote-debugging-port=0",
            "--remote-allow-origins=*",
            f"--user-data-dir={user_data.name}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    cdp: CDPClient | None = None
    try:
        port_file = Path(user_data.name) / "DevToolsActivePort"
        deadline = time.time() + 10.0
        while time.time() < deadline and not port_file.exists():
            time.sleep(0.1)
        if not port_file.exists():
            raise RuntimeError("Chrome did not write DevToolsActivePort")
        debug_port = int(port_file.read_text().splitlines()[0].strip())

        with urllib.request.urlopen(f"http://127.0.0.1:{debug_port}/json/list", timeout=5) as r:
            targets = json.loads(r.read().decode("utf-8"))
        page_target = next(t for t in targets if t.get("type") == "page")
        cdp = CDPClient(page_target["webSocketDebuggerUrl"])
        cdp.call("Page.enable")
        cdp.call("Runtime.enable")
        cdp.call("Network.enable")

        _set_viewport(cdp, 1280, 800)
        cdp.call("Page.navigate", {"url": console_url})
        _wait_for(cdp, "document.readyState === 'complete' && document.querySelectorAll('#attention-list .need').length > 0", 12.0, "Home Needs you cards")

        results: list[str] = []

        # 0. PR 2 signal clarity: monitor-stopped excluded, no detector boilerplate, structured rules show real risk + facts
        signal_state = cdp.eval("""(() => {
          const cards = [...document.querySelectorAll('#attention-list .need')].map(el => ({
            id: el.dataset.id || el.dataset.flagId || '',
            text: el.textContent || ''
          }));
          const bodyText = document.body.innerText || '';
          const keychainCard = cards.find(c => c.id === 'flag-keychain-cli' || c.text.toLowerCase().includes('keychain'));
          const tccCard = cards.find(c => c.id === 'flag-tcc-tamper' || c.text.toLowerCase().includes('privacy permissions') || c.text.toLowerCase().includes('tcc'));
          return {
            hasMonitorStoppedText: bodyText.includes('Monitor run pid') || cards.some(c => c.id.includes('monitor-stopped') || c.text.toLowerCase().includes('ended with no ending recorded')),
            hasLegacyBoilerplate: bodyText.includes('The detector reported this finding'),
            keychainOk: !!keychainCard && !keychainCard.text.toLowerCase().includes('risk unknown') && keychainCard.text.toLowerCase().includes('keychain'),
            tccOk: !!tccCard && !tccCard.text.toLowerCase().includes('risk unknown') && (tccCard.text.toLowerCase().includes('tcc') || tccCard.text.toLowerCase().includes('privacy permissions')),
            cardCount: cards.length
          };
        })()""")
        assert not signal_state["hasMonitorStoppedText"], f"monitor-stopped leaked into UI banner/attention queue: {signal_state}"
        assert not signal_state["hasLegacyBoilerplate"], f"Legacy boilerplate appeared on Home: {signal_state}"
        assert signal_state["keychainOk"] and signal_state["tccOk"], f"Structured rule cards lacked concrete risk or factual copy: {signal_state}"
        results.append(f"PASS  Signal clarity verified across {signal_state['cardCount']} Home alerts (zero monitor-stopped banner, zero boilerplate)")

        # 1. Home masthead integrity & zero horizontal overflow at 1280x800 and 960x800
        for w in (1280, 960):
            _set_viewport(cdp, w, 800)
            head_info = cdp.eval("""(async () => {
              window.scrollTo(0, 0);
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const btn = document.getElementById('btn-sidebar-toggle').getBoundingClientRect();
              const title = document.getElementById('page-title').getBoundingClientRect();
              const overlap = !(btn.right <= title.left || btn.left >= title.right || btn.bottom <= title.top || btn.top >= title.bottom);
              return {
                ok: !overlap && document.documentElement.scrollWidth <= window.innerWidth,
                overlap, scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth
              };
            })()""")
            assert head_info["ok"], f"Masthead overlap/overflow at {w}x800: {head_info}"
        _set_viewport(cdp, 1280, 800)
        results.append("PASS  Home masthead toggle clear of title and zero horizontal overflow at 1280x800 and 960x800")

        # 2. First AND last More menus inside Needs you must stay 0px clipped vs viewport AND scroll box
        for which, label in ((0, "first"), (-1, "last")):
            box = cdp.eval(f"""(async () => {{
              const items = [...document.querySelectorAll('#attention-list details.act-more')];
              const det = items.at({which});
              const queue = document.querySelector('.home-review-body');
              det.scrollIntoView({{ block: 'center' }});
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              det.querySelector('summary').click();
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const mr = det.querySelector('.act-menu').getBoundingClientRect();
              const qr = queue.getBoundingClientRect();
              const popoverOpen = det.querySelector('.act-menu').matches(':popover-open');
              return {{
                open: det.open,
                popoverOpen,
                left: mr.left, right: mr.right, top: mr.top, bottom: mr.bottom,
                vw: window.innerWidth, vh: window.innerHeight,
                qLeft: qr.left, qBottom: qr.bottom
              }};
            }})()""")
            assert box["open"] and box["popoverOpen"], f"{label} More menu did not open as top-layer popover: {box}"
            assert box["left"] >= 0 and box["right"] <= box["vw"], f"{label} More menu horizontally clipped: {box}"
            assert box["top"] >= 0 and box["bottom"] <= box["vh"], f"{label} More menu vertically clipped: {box}"
            results.append(f"PASS  {label} Needs-you More menu unclipped in top-layer popover")
        cdp.eval("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))")

        # 3. System -> Worktrees: actionable missing repos, visible row Prune, orphan trash
        cdp.eval("document.querySelector('[data-tab=\"system\"]').click()")
        cdp.eval("document.getElementById('worktrees-container') && document.querySelector('[data-action=\"worktrees-reload\"]')?.click()")
        _wait_for(cdp, "document.querySelectorAll('#worktrees-errors [data-action=\"worktrees-trash-all-orphans\"]').length > 0 && document.querySelectorAll('#worktrees-container details.wt-row.wt-prune').length > 0", 12.0, "Worktrees scan & missing-repo actions")

        wt_state = cdp.eval("""(() => {
          const errors = document.getElementById('worktrees-errors');
          const pruneDetails = document.querySelector('#worktrees-container details.wt-row.wt-prune');
          const summaryPrune = pruneDetails.querySelector(':scope > summary [data-action="worktree-prune"]');
          return {
            hasTrashAll: !!errors.querySelector('[data-action="worktrees-trash-all-orphans"]'),
            hasTrashRepo: errors.querySelectorAll('[data-action="worktrees-trash-repo-orphans"]').length >= 2,
            hasHideRepo: errors.querySelectorAll('[data-action="worktree-hide"]').length >= 2,
            pruneClosed: pruneDetails.open === false,
            summaryPruneVisible: !!summaryPrune && summaryPrune.getBoundingClientRect().width > 0
          };
        })()""")
        assert all(wt_state.values()), f"Worktrees actionable controls failed: {wt_state}"
        results.append("PASS  Worktrees shows actionable orphan cleanup and visible summary Prune")

        # Click summary Prune and confirm real POST /worktrees/remove without opening details
        cdp.eval("document.querySelector('#worktrees-container details.wt-row.wt-prune > summary [data-action=\"worktree-prune\"]').click()")
        _wait_for(cdp, "!document.getElementById('confirm-layer').hidden", 5.0, "prune confirm modal")
        cdp.eval("document.getElementById('confirm-ok').click()")
        _wait_for(cdp, "document.querySelectorAll('#worktrees-container details.wt-row.wt-prune').length === 0", 8.0, "prune row removed cleanly")
        results.append("PASS  Summary Prune button removed missing-dir entry via live daemon")

        # Click Move all orphan folders to Trash and confirm real POST /worktrees/trash clears errors
        cdp.eval("document.querySelector('#worktrees-errors [data-action=\"worktrees-trash-all-orphans\"]').click()")
        _wait_for(cdp, "!document.getElementById('confirm-layer').hidden", 5.0, "orphan trash confirm modal")
        cdp.eval("document.getElementById('confirm-ok').click()")
        _wait_for(cdp, "document.getElementById('worktrees-errors').hidden === true", 10.0, "missing-repo errors cleared after trashing orphans")
        results.append("PASS  Move all orphan folders to Trash cleared deleted-repo warnings via live daemon")

        # 4. System -> Clutter: no triple-repeated .tmp / .quarantine names
        cdp.eval("document.getElementById('system-tab-clutter').click()")
        _wait_for(cdp, "document.querySelectorAll('#clutter-container .cl-row').length >= 2", 8.0, "Clutter rows loaded")
        triple = cdp.eval("""(() => {
          return [...document.querySelectorAll('#clutter-container .cl-row')].some(row => {
            const k = row.querySelector('.cl-kind')?.textContent?.trim();
            const b = row.querySelector('.wt-branch')?.textContent?.trim();
            const p = row.querySelector('.wt-path')?.textContent?.trim();
            return k && b === k && p === k;
          });
        })()""")
        assert not triple, "Clutter row repeated kind/branch/path three times"
        results.append("PASS  Clutter rows deduplicate kind and path labels")

        # 5. Agent tab: setup/empty block must not clip above .agent-thread top at 1280x800 and 960x800
        cdp.eval("document.querySelector('[data-tab=\"agent\"]').click()")
        _wait_for(cdp, "!document.getElementById('tab-agent').hidden", 5.0, "Agent tab visible")
        _wait_for(cdp, "!!document.querySelector('#agent-thread .agent-off, #agent-thread .empty')", 8.0, "Agent thread off/empty state rendered")
        for w in (1280, 960):
            _set_viewport(cdp, w, 800)
            clip_info = cdp.eval("""(async () => {
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const thread = document.querySelector('.agent-thread');
              const empty = thread?.querySelector('.agent-off, .empty');
              if (!thread || !empty) return { ok: false, reason: 'missing agent-thread setup/empty state' };
              thread.scrollTop = 0;
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const tr = thread.getBoundingClientRect();
              const er = empty.getBoundingClientRect();
              const h3 = empty.querySelector('h3');
              const h3Top = h3 ? h3.getBoundingClientRect().top : er.top;
              const copyBtn = empty.querySelector('[data-action="agent-copy"]');
              let copyReachable = true;
              if (copyBtn) {
                thread.scrollTop = thread.scrollHeight;
                await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
                const cr = copyBtn.getBoundingClientRect();
                const trAfter = thread.getBoundingClientRect();
                copyReachable = cr.height > 0 && cr.top >= trAfter.top - 1 && cr.bottom <= trAfter.bottom + 1;
                thread.scrollTop = 0;
              }
              return {
                ok: er.top >= tr.top - 1 && h3Top >= tr.top - 1 && copyReachable && document.documentElement.scrollWidth <= window.innerWidth,
                emptyTop: er.top, h3Top, threadTop: tr.top, copyReachable,
                scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth
              };
            })()""")
            assert clip_info["ok"], f"Agent clipped/overflowed at {w}x800: {clip_info}"
        results.append("PASS  Agent tab has zero top clipping or horizontal overflow at 1280x800 and 960x800")

        # 6. Zero uncaught JS exceptions and zero HTTP >= 400 responses
        bad_http = []
        js_errors = []
        for ev in cdp.events:
            m = ev.get("method")
            p = ev.get("params", {})
            if m == "Network.responseReceived":
                status = p.get("response", {}).get("status", 0)
                if status >= 400:
                    bad_http.append((status, p.get("response", {}).get("url")))
            elif m == "Runtime.exceptionThrown":
                js_errors.append(p.get("exceptionDetails", {}).get("text"))
            elif m == "Runtime.consoleAPICalled" and p.get("type") == "error":
                js_errors.append(str(p.get("args")))
        assert not bad_http, f"HTTP errors during live audit: {bad_http}"
        assert not js_errors, f"Console/JS errors during live audit: {js_errors}"
        results.append("PASS  zero console errors and zero HTTP >= 400 responses")
        return results
    finally:
        if cdp is not None:
            try:
                cdp.close()
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        user_data.cleanup()


def main() -> int:
    with LiveAppHarness() as harness:
        url = f"http://127.0.0.1:{harness.port}/dashboard/#ct={harness.console_token}"
        results = run_checks(url)
    for line in results:
        print(line)
    print(f"live-app gate: {len(results)} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
