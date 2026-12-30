#!/usr/bin/env python3
"""Live-app end-to-end browser gate against compiled secure-agentd (zero mocks)."""
from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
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
        shutil.which("google-chrome-stable"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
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


def _wait_for(cdp: CDPClient, predicate_js: str, timeout: float = 10.0, desc: str = "condition", diag_js: str | None = None) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cdp.eval(predicate_js):
            return
        time.sleep(0.1)
    extra = ""
    if diag_js:
        try:
            extra += f"\nDOM diag: {cdp.eval(diag_js)}"
        except Exception as exc:
            extra += f"\nDOM diag failed: {exc}"
    bad_http = [
        (ev.get("params", {}).get("response", {}).get("status"), ev.get("params", {}).get("response", {}).get("url"))
        for ev in cdp.events
        if ev.get("method") == "Network.responseReceived" and ev.get("params", {}).get("response", {}).get("status", 0) >= 400
    ]
    js_errs = [
        ev.get("params", {}).get("exceptionDetails", {}).get("text")
        for ev in cdp.events
        if ev.get("method") == "Runtime.exceptionThrown"
    ]
    if bad_http:
        extra += f"\nHTTP >= 400: {bad_http}"
    if js_errs:
        extra += f"\nJS exceptions: {js_errs}"
    raise AssertionError(f"Timed out waiting for {desc}{extra}")


def _set_viewport(cdp: CDPClient, width: int, height: int) -> None:
    cdp.call(
        "Emulation.setDeviceMetricsOverride",
        {"width": width, "height": height, "deviceScaleFactor": 2, "mobile": False},
    )


def _stop_chrome(proc: subprocess.Popen, browser_ws: str | None) -> None:
    try:
        if proc.poll() is not None:
            return
        if browser_ws is None:
            proc.terminate()
        else:
            try:
                with closing(CDPClient(browser_ws)) as browser:
                    browser.call("Browser.close")
            except EOFError:
                # Chrome can close the socket before replying.
                pass
            except OSError:
                proc.terminate()
    finally:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_checks(console_url: str, *, db_path: Path, harness: LiveAppHarness, dummy_proc: subprocess.Popen | None = None) -> list[str]:
    chrome = _find_chrome()
    user_data = tempfile.TemporaryDirectory(prefix="sa-live-chrome-")
    chrome_args = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--remote-debugging-port=0",
        "--remote-allow-origins=*",
        f"--user-data-dir={user_data.name}",
    ]
    if sys.platform.startswith("linux"):
        chrome_args.extend(["--no-sandbox", "--disable-dev-shm-usage"])
    chrome_args.append("about:blank")
    proc = subprocess.Popen(
        chrome_args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    cdp: CDPClient | None = None
    browser_ws: str | None = None
    try:
        port_file = Path(user_data.name) / "DevToolsActivePort"
        deadline = time.time() + 10.0
        while time.time() < deadline and not port_file.exists():
            time.sleep(0.1)
        if not port_file.exists():
            raise RuntimeError("Chrome did not write DevToolsActivePort")
        port, browser_path = port_file.read_text().splitlines()
        debug_port = int(port)
        browser_ws = f"ws://127.0.0.1:{debug_port}{browser_path}"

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
            hasDetectorBoilerplate: bodyText.includes('The detector reported this finding'),
            keychainOk: !!keychainCard && !keychainCard.text.toLowerCase().includes('risk unknown') && keychainCard.text.toLowerCase().includes('keychain'),
            tccOk: !!tccCard && !tccCard.text.toLowerCase().includes('risk unknown') && (tccCard.text.toLowerCase().includes('tcc') || tccCard.text.toLowerCase().includes('privacy permissions')),
            cardCount: cards.length
          };
        })()""")
        assert not signal_state["hasMonitorStoppedText"], f"monitor-stopped leaked into UI banner/attention queue: {signal_state}"
        assert not signal_state["hasDetectorBoilerplate"], f"Detector boilerplate appeared on Home: {signal_state}"
        assert signal_state["keychainOk"] and signal_state["tccOk"], f"Structured rule cards lacked concrete risk or factual copy: {signal_state}"
        results.append(f"PASS  Signal clarity verified across {signal_state['cardCount']} Home alerts (zero monitor-stopped banner, zero boilerplate)")

        # 1. 4-tab navigation & Live hierarchy check at 1280x800 and 960x800
        nav_info = cdp.eval("""(() => {
          const tabs = [...document.querySelectorAll('.sidebar .tab-btn')].map(b => ({
            tab: b.dataset.tab, label: (b.querySelector('span')?.textContent || '').trim()
          }));
          return {
            tabs,
            hasMonitoringNav: !!document.querySelector('.sidebar .tab-btn[data-tab="monitoring"]'),
            hasAgentNav: !!document.querySelector('.sidebar .tab-btn[data-tab="agent"]'),
            hasSessionsNav: !!document.querySelector('.sidebar .tab-btn[data-tab="sessions"]'),
            hasAttentionSummary: !!document.querySelector('#attention-summary, .attention-overview'),
            hasTrends: !!document.getElementById('home-trends'),
            postureBannerHiddenOnLive: getComputedStyle(document.getElementById('posture-banner')).display === 'none',
            spendOpen: !!document.getElementById('home-spend')?.open
          };
        })()""")
        assert [t["tab"] for t in nav_info["tabs"]] == ["home", "sessions", "protection", "models", "system"], f"Expected 5 primary tabs, got: {nav_info}"
        assert [t["label"] for t in nav_info["tabs"]] == ["Live", "Sessions", "Rules & Secrets", "Local Models", "Clean"], f"Unexpected tab labels: {nav_info}"
        assert nav_info["hasSessionsNav"], f"Sessions nav button missing: {nav_info}"
        assert not (nav_info["hasMonitoringNav"] or nav_info["hasAgentNav"]), f"Removed nav buttons remained: {nav_info}"
        assert not (nav_info["hasAttentionSummary"] or nav_info["hasTrends"]), f"Cut Home widgets remained: {nav_info}"
        assert nav_info["postureBannerHiddenOnLive"], f"Redundant posture banner was visible on Live: {nav_info}"
        assert not nav_info["spendOpen"], f"Usage group should start collapsed: {nav_info}"
        results.append("PASS  5-tab nav (Live, Sessions, Rules & Secrets, Local Models, Clean) and decluttered Live layout verified")

        for w in (1280, 960):
            _set_viewport(cdp, w, 800)
            head_info = cdp.eval(f"""(async () => {{
              window.scrollTo(0, 0);
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const mast = document.querySelector('.masthead').getBoundingClientRect();
              const btn = document.getElementById('btn-sidebar-toggle').getBoundingClientRect();
              const title = document.getElementById('page-title').getBoundingClientRect();
              const review = document.querySelector('.home-review').getBoundingClientRect();
              const agents = document.querySelector('.session-daily-panel').getBoundingClientRect();
              const tabW = document.getElementById('tab-home').clientWidth;
              const heroFirst = tabW >= 820 ? review.left < agents.left : review.top < agents.top;
              window.scrollTo(0, 320);
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const mastScrolled = document.querySelector('.masthead').getBoundingClientRect();
              const btnScrolled = document.getElementById('btn-sidebar-toggle').getBoundingClientRect();
              window.scrollTo(0, 0);
              const overlap = !(btn.right <= title.left || btn.left >= title.right || btn.bottom <= title.top || btn.top >= title.bottom);
              return {{
                ok: !overlap && heroFirst && mastScrolled.top <= 1 && btnScrolled.top >= mastScrolled.top - 1 && btnScrolled.bottom <= mastScrolled.bottom + 1 && document.documentElement.scrollWidth <= window.innerWidth,
                overlap, heroFirst, mastTop: mast.top, mastScrolledBottom: mastScrolled.bottom, btnScrolledBottom: btnScrolled.bottom,
                scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth
              }};
            }})()""")
            assert head_info["ok"], f"Sticky masthead/hero layout check failed at {w}x800: {head_info}"
        _set_viewport(cdp, 1280, 800)
        results.append("PASS  Sticky masthead non-overlapping and Needs-you hero first at 1280x800 and 960x800")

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

        # 3. Sessions sidebar tab AND View all sessions drill-down: liveOnly off by default and >= 4 sessions rendered
        cdp.eval("document.querySelector('.sidebar .tab-btn[data-tab=\"sessions\"]').click()")
        _wait_for(cdp, "!document.getElementById('tab-sessions').hidden && document.querySelectorAll('#session-rail [data-action=\"select-session\"]').length >= 4", 8.0, "Sessions sidebar tab populated")
        sess_state = cdp.eval("""(() => {
          const tabBtn = document.querySelector('.sidebar .tab-btn[data-tab="sessions"]');
          const tabBadge = document.getElementById('tab-badge-sessions');
          const boardBadge = document.getElementById('subtab-badge-board');
          return {
            selected: tabBtn?.getAttribute('aria-selected') === 'true' && tabBtn?.classList.contains('active'),
            liveOnlyChecked: !!document.getElementById('session-live-only')?.checked,
            renderedCount: document.querySelectorAll('#session-rail [data-action="select-session"]').length,
            tabBadgeHidden: !!tabBadge?.hidden,
            tabBadgeText: (tabBadge?.textContent || '').trim(),
            boardBadgeText: (boardBadge?.textContent || '').trim()
          };
        })()""")
        assert sess_state["selected"], f"Sessions sidebar tab did not activate: {sess_state}"
        assert not sess_state["liveOnlyChecked"] and sess_state["renderedCount"] >= 4, f"Sessions tab still hid ended/idle sessions: {sess_state}"
        assert not sess_state["tabBadgeHidden"] and sess_state["tabBadgeText"] == sess_state["boardBadgeText"], f"Sessions sidebar badge mismatch: {sess_state}"
        results.append(f"PASS  Sessions sidebar tab opened active with liveOnly=false, {sess_state['renderedCount']} sessions, and badge={sess_state['tabBadgeText']}")
        cdp.eval("""document.querySelector('#session-rail [data-id="sess-claude-01"][data-action="select-session"]').click()""")
        _wait_for(cdp, """!!document.querySelector('#session-detail [data-view="results"]')""", 5.0, "Session results control")
        cdp.eval("""document.querySelector('#session-detail [data-view="results"]').click()""")
        _wait_for(cdp, """document.querySelector('#session-detail [data-session-part^="integrity:"]')?.textContent.includes('Independent evidence unavailable')""", 8.0, "Incomplete integrity evidence")
        integrity = cdp.eval("""(() => {
          const panel = document.querySelector('#session-detail [data-session-part^="integrity:"]');
          panel.querySelector('summary').click();
          return panel.querySelector('details').open && panel.innerText.includes('Unverified')
            && panel.innerText.includes('Receipt archive unavailable or out of sync')
            && panel.innerText.includes('suite-v1') && panel.scrollWidth <= panel.clientWidth + 1;
        })()""")
        assert integrity, "Missing CI evidence must open as unverified with the correct suite"
        _set_viewport(cdp, 375, 800)
        assert cdp.eval("""(() => {
          const panel = document.querySelector('#session-detail [data-session-part^="integrity:"]');
          return panel.clientWidth > 0 && panel.scrollWidth <= panel.clientWidth + 1 && panel.querySelector('details').open;
        })()"""), "Project evidence clipped or closed on a narrow viewport"
        _set_viewport(cdp, 1280, 800)
        results.append("PASS  Project integrity identifies missing CI evidence and opens check details")
        test_file = harness.repos_dir / "repo-alpha" / "test_value.py"
        original = test_file.read_bytes()
        test_file.write_text("def test_value():\n    pass\n", encoding="utf-8")
        # Wait through one real monitoring interval. No manual refresh or
        # database write should be necessary to expose a removed assertion.
        _wait_for(cdp, """(() => {
          const panel = document.querySelector('#session-detail [data-session-part^="integrity:"]');
          return panel?.innerText.includes('Review required') && panel.innerText.includes('assertions removed')
            && panel.innerText.includes('base line 2') && panel.innerText.includes('Independent evidence unavailable');
        })()""", 75.0, "Removed assertion in live session results")
        results.append("PASS  Live workspace changes expose the removed assertion and original line")
        test_file.write_bytes(original)
        harness.publish_retry()
        _wait_for(cdp, """document.querySelector('#session-detail [data-session-part^="integrity:"] summary')
          ?.textContent.includes('2 of 2 passed · 2 attempts')""", 75.0, "Signed retry history",
          """document.querySelector('#session-detail [data-session-part^="integrity:"]')?.innerText""")
        cdp.eval("""(() => {
          const check = document.querySelector('#session-detail [data-session-part^="integrity:"] details');
          if (!check.open) check.querySelector('summary').click();
        })()""")
        for width in (375, 1280):
            _set_viewport(cdp, width, 800)
            assert cdp.eval("""(() => {
              const panel = document.querySelector('#session-detail [data-session-part^="integrity:"]');
              return panel.innerText.includes('Run build · attempt 2') && panel.innerText.includes('attempt 1 · incomplete')
                && panel.innerText.includes('1 passed, 0 failed, 1 skipped') && panel.scrollWidth <= panel.clientWidth + 1;
            })()"""), f"Prior skip or current retry missing at {width}px"
        results.append("PASS  Signed retry retains the earlier skipped test at desktop and narrow widths")

        cdp.eval("document.querySelector('.sidebar .tab-btn[data-tab=\"home\"]').click()")
        _wait_for(cdp, "!document.getElementById('tab-home').hidden", 5.0, "Back on Live tab")
        cdp.eval("document.querySelector('[data-action=\"recent-work-all\"]').click()")
        _wait_for(cdp, "!document.getElementById('tab-sessions').hidden && document.querySelectorAll('#session-rail [data-action=\"select-session\"]').length >= 4", 8.0, "Sessions drill-down populated")
        results.append("PASS  View all sessions drill-down from Live opened Sessions tab")

        # 4. Rules & Secrets tab: defaults to Rules & permissions, verifies all subviews & human-first Recurring activity
        cdp.eval("document.querySelector('[data-tab=\"protection\"]').click()")
        _wait_for(cdp, "!document.getElementById('protection-nav').hidden", 5.0, "Rules & Secrets nav visible")
        default_rules = cdp.eval("!document.getElementById('protection-rules').hidden && document.getElementById('protection-traffic').hidden")
        assert default_rules, "Rules & Secrets must default to Rules & permissions (not Traffic)"
        for view in ("sources", "audit", "traffic", "rules"):
            cdp.eval(f"document.querySelector('[data-protection-view=\"{view}\"]').click()")
            _wait_for(cdp, f"!document.getElementById('protection-{view}').hidden", 5.0, f"Rules & Secrets subview {view}")
        cdp.eval("document.querySelector('[data-protection-view=\"traffic\"]').click()")
        _wait_for(cdp, "document.querySelectorAll('#recurring-egress-container .egress-episode').length >= 1", 8.0, "Recurring activity episodes loaded")
        traffic_state = cdp.eval("""(() => {
          const text = document.getElementById('recurring-egress-container')?.innerText || '';
          const fold = document.querySelector('#recurring-egress-container details.egress-carriers-fold');
          const candidates = ['ep-aws-ec2', 'ep-cloudflare-v6'].map(id =>
            document.querySelector(`[data-egress-episode-id="${id}"]`));
          const tech = [...document.querySelectorAll('#recurring-egress-container details.egress-tech')];
          return {
            hasCustom: text.includes('telemetry.custom-vendor.example'),
            hasBoilerplate: text.includes('Not assessed yet. Connection timing alone does not establish intent.'),
            hasCarriersFold: !!fold,
            candidatesVisible: candidates.every(card => card?.getClientRects().length
              && card.querySelector('.badge')?.textContent === 'Needs review'
              && card.querySelector('.egress-guidance')?.textContent.startsWith('Recurring connection')),
            techClosed: tech.length >= 1 && tech.every(d => d.open === false)
          };
        })()""")
        assert traffic_state["hasCustom"] and not traffic_state["hasBoilerplate"] and not traffic_state["hasCarriersFold"] and traffic_state["candidatesVisible"] and traffic_state["techClosed"], f"Recurring activity UX check failed: {traffic_state}"

        custom = "[data-egress-episode-id='ep-custom-vendor']"
        carrier = "[data-egress-episode-id='ep-cloudflare-v6']"
        cdp.eval(f"document.querySelector(\"{carrier} [data-action='expect-egress'][data-kind='destination']\").click()")
        _wait_for(cdp, "!document.getElementById('confirm-layer').hidden", 5.0, "Expect carrier confirmation")
        cdp.eval("document.getElementById('confirm-ok').click()")
        _wait_for(cdp, f"!!document.querySelector(\".egress-carriers-fold {carrier} [data-action='view-egress-expectation']\")", 8.0, "Expected carrier grouped")
        assert cdp.eval("document.querySelector('.egress-carriers-fold > summary').textContent === 'Cloud & CDN connections (1)'")
        results.append("PASS  Cloud review candidates stay visible and an expected carrier joins the cloud connections group")

        cdp.eval(f"""(() => {{
          const fold = document.querySelector('.egress-carriers-fold');
          if (!fold.open) fold.querySelector('summary').click();
          document.querySelector("{custom} .egress-tech > summary").click();
          const summary = document.querySelector("{carrier} .egress-tech > summary");
          summary.click();
          summary.focus();
        }})()""")
        with sqlite3.connect(db_path) as conn:
            conn.execute("UPDATE egress_episodes SET count = count + 1")
        # Trigger the console's regular full refresh without moving browser focus.
        cdp.eval("document.getElementById('btn-retry-connection').click()")
        _wait_for(cdp, f"document.querySelector(\"{custom} .egress-freq\").textContent.startsWith('9 calls') && document.querySelector(\"{carrier} .egress-freq\").textContent.startsWith('7 calls')", 8.0, "Updated episode counts")
        assert cdp.eval(f"""document.querySelector('.egress-carriers-fold').open
          && document.querySelector("{custom} .egress-tech").open
          && document.querySelector("{carrier} .egress-tech").open
          && document.activeElement === document.querySelector("{carrier} .egress-tech > summary")"""), "Recurring traffic refresh lost disclosure state or focus"
        results.append("PASS  Recurring traffic refresh preserves primary and grouped details and keyboard focus")

        cdp.eval(f"document.querySelector(\"{custom} [data-action='expect-egress'][data-kind='destination']\").click()")
        _wait_for(cdp, "!document.getElementById('confirm-layer').hidden", 5.0, "Expect destination confirmation")
        cdp.eval("document.getElementById('confirm-ok').click()")
        _wait_for(cdp, f"!!document.querySelector(\"{custom} [data-action='view-egress-expectation']\")", 8.0, "Saved expectation loaded")
        assert cdp.eval(f"""document.querySelector("{custom} .badge").textContent === 'Expected'
          && document.querySelector("{custom} .egress-guidance").textContent.includes('suppresses repeat review prompts')"""), "Expected connection misstates the expectation rule"
        results.append("PASS  Saved traffic expectation reports suppression of repeat review prompts")

        cdp.eval("document.querySelector('[data-protection-view=\"rules\"]').click()")
        _wait_for(cdp, "!document.getElementById('protection-rules').hidden", 5.0, "Rules & Secrets rules view")
        results.append("PASS  Rules & Secrets defaults to Rules & permissions and renders human-first Recurring activity")

        cdp.eval("document.querySelector('[data-protection-view=\"rules\"]').click()")
        for width in (1280, 640):
            _set_viewport(cdp, width, 800)
            policy_position = cdp.eval("""(async () => {
              await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
              window.scrollTo(0, 0);
              document.querySelector('[data-action="permission-broader"]').click();
              await new Promise(resolve => requestAnimationFrame(resolve));
              const heading = document.getElementById('broader-policies-title');
              const masthead = document.querySelector('.masthead').getBoundingClientRect();
              return {
                focused: document.activeElement === heading,
                clearance: heading.getBoundingClientRect().top - masthead.bottom
              };
            })()""")
            assert policy_position["focused"] and policy_position["clearance"] >= -1, f"Policy heading obscured at {width}px: {policy_position}"
        _set_viewport(cdp, 1280, 800)
        results.append("PASS  Broader policies receives focus below the masthead at desktop and narrow widths")

        cdp.eval("document.getElementById('protection-tab-firewall').click()")
        _wait_for(cdp, "!document.getElementById('protection-firewall')?.hidden", 5.0, "Firewall & Sandbox subtab active")

        active_shield_ok = cdp.eval("""(() => {
          const btn = document.getElementById('btn-active-shield');
          return !!btn && btn.getClientRects().length > 0 && (btn.textContent.includes('Active Shield') || btn.textContent.includes('Vendor keys blocking'));
        })()""")
        assert active_shield_ok, "Active Shield button must be visible inside Firewall & Sandbox"
        results.append("PASS  Active Shield control is visible inside Firewall & Sandbox")

        iso_ok = cdp.eval("""(() => {
          const panel = document.getElementById('protection-isolation-panel');
          const rows = [...(panel?.querySelectorAll('.mute-row') || [])];
          return !!panel && panel.getClientRects().length > 0
            && rows.length === 2
            && rows[0].querySelector('code').textContent === 'secure-agent run --sandbox -- claude'
            && rows[1].querySelector('code').textContent.startsWith('secure-agent mcp-proxy ')
            && rows.every(row => row.querySelector('[data-action="agent-copy"]')?.dataset.text
                 === row.querySelector('code').textContent);
        })()""")
        assert iso_ok, "Session sandbox & MCP proxy panel must be visible inside Firewall & Sandbox"
        results.append("PASS  Session sandbox and MCP proxy commands are visible inside Firewall & Sandbox")

        cdp.eval("document.querySelector('.sidebar .tab-btn[data-tab=\"models\"]').click()")
        _wait_for(cdp, "!document.getElementById('tab-models')?.hidden && (document.getElementById('models-inference-container')?.textContent || '').includes('Loaded models')", 6.0, "Local Models inline inference loaded")
        results.append("PASS  Local Models tab renders live inference inline")
        cdp.eval("document.querySelector('[data-action=\"models-check-servers\"]').click()")
        _wait_for(cdp, "!!document.querySelector('#models-services-container [data-action=\"local-services-copy\"]')", 8.0, "Local Models inline hardening profiles")
        results.append("PASS  Local Models loads hardening profiles from the live daemon")

        cdp.eval("document.querySelector('.sidebar .tab-btn[data-tab=\"system\"]').click()")
        _wait_for(cdp, "!document.getElementById('tab-system')?.hidden", 5.0, "Clean tab active")
        cdp.eval("document.querySelector('[data-system-subtab=\"resources\"]').click()")
        _wait_for(cdp, "!document.getElementById('sub-resources').hidden && !!document.querySelector('[data-action=\"edit-resource-policy\"]')", 8.0, "Resource history and policy entry")
        cdp.eval("document.querySelector('[data-action=\"edit-resource-policy\"]').click()")
        _wait_for(cdp, "!!document.querySelector('#drawer [data-action=\"policy-cancel\"]')", 5.0, "Resource policy editor")
        cdp.eval("document.querySelector('#drawer [data-action=\"policy-cancel\"]').click()")
        results.append("PASS  Clean Resources opens resource history and the resource policy editor")

        # 5. Clean tab -> Worktrees: actionable missing repos, visible row Prune, orphan trash
        _wait_for(cdp, "!document.getElementById('drawer')?.classList.contains('open')", 5.0, "drawer closed")
        cdp.eval("document.querySelector('[data-tab=\"system\"]').click()")
        cdp.eval("document.querySelector('[data-system-subtab=\"worktrees\"]').click()")
        _wait_for(
            cdp,
            "document.querySelectorAll('#worktrees-errors [data-action=\"worktrees-trash-all-orphans\"]').length > 0 && document.querySelectorAll('#worktrees-container details.wt-row.wt-prune').length > 0",
            30.0,
            "Worktrees scan & missing-repo actions",
            diag_js="JSON.stringify({ hidden: document.getElementById('system-worktrees')?.hidden, tabHidden: document.getElementById('tab-system')?.hidden, errors: document.getElementById('worktrees-errors')?.innerHTML?.slice(0, 400), container: document.getElementById('worktrees-container')?.innerText?.slice(0, 400) })",
        )

        wt_state = cdp.eval("""(() => {
          const errors = document.getElementById('worktrees-errors');
          const pruneDetails = document.querySelector('#worktrees-container details.wt-row.wt-prune');
          const summaryPrune = pruneDetails.querySelector(':scope > summary [data-action="worktree-prune"]');
          const subtabs = [...document.querySelectorAll('#tab-system [data-system-subtab]')].map(b => b.dataset.systemSubtab);
          return {
            cleanSubtabsOk: JSON.stringify(subtabs) === JSON.stringify(['worktrees', 'clutter', 'resources']),
            hasTrashAll: !!errors.querySelector('[data-action="worktrees-trash-all-orphans"]'),
            hasTrashRepo: errors.querySelectorAll('[data-action="worktrees-trash-repo-orphans"]').length >= 2,
            hasHideRepo: errors.querySelectorAll('[data-action="worktree-hide"]').length >= 2,
            pruneClosed: pruneDetails.open === false,
            summaryPruneVisible: !!summaryPrune && summaryPrune.getBoundingClientRect().width > 0
          };
        })()""")
        assert all(wt_state.values()), f"Clean -> Worktrees actionable controls/subtabs failed: {wt_state}"
        results.append("PASS  Clean shows Worktrees, Clutter and Resources, orphan cleanup, and visible summary Prune")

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

        # 6. Clean -> Clutter: no triple-repeated .tmp / .quarantine names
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

        # 7. Live agent metrics, proxy refusal, Terminate isolation & row height
        cdp.eval("document.querySelector('.tab-btn[data-tab=\"home\"]').click()")
        _wait_for(cdp, "document.querySelectorAll('#session-daily .session-daily-row').length >= 4", 8.0, "Live agent rows rendered")
        _wait_for(cdp, "!!document.querySelector('#session-daily .session-daily-row .session-daily-metrics')", 8.0, "Live agent RSS metric rendered")
        agent_layout = """(async () => {
          await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
          const rows = [...document.querySelectorAll('#session-daily .session-daily-row')];
          const first = rows[0];
          const status = first?.querySelector('.session-daily-status')?.dataset.status || '';
          const metricsEl = first?.querySelector('.session-daily-metrics');
          const proxyEl = first?.querySelector('.session-daily-proxy');
          const idEl = first?.querySelector('.session-daily-identity');
          const timeEl = first?.querySelector('time');
          const killEl = first?.querySelector('.session-daily-kill[data-action="kill"]');
          const resEl = first?.querySelector('.session-daily-results');
          const metrics = metricsEl?.textContent?.trim() || '';
          const proxy = proxyEl?.dataset.proxy || '';
          const firstHasKill = !!killEl;
          const otherRowsHaveKill = rows.slice(1).some(r => r.querySelector('.session-daily-kill'));
          const maxCardHeight = Math.max(...rows.map(r => r.querySelector('.session-daily-card').getBoundingClientRect().height));
          const rowR = first.getBoundingClientRect();
          const idR = idEl.getBoundingClientRect();
          const mR = metricsEl?.getBoundingClientRect();
          const pR = proxyEl?.getBoundingClientRect();
          const tR = timeEl.getBoundingClientRect();
          const kR = killEl?.getBoundingClientRect();
          const resR = resEl.getBoundingClientRect();
          const metricsUnclipped = !!mR && mR.width > 0 && mR.right <= idR.right + 1;
          const proxyUnclipped = !pR || (pR.width >= 36 && pR.right <= idR.right + 1
            && (pR.right <= tR.left + 1 || pR.top >= tR.bottom - 1));
          const actionsOk = !!kR && kR.right <= rowR.right + 1 && resR.right <= rowR.right + 1 && (kR.bottom <= resR.top + 1 || kR.right <= resR.left + 1);
          return { status, metrics, proxy, firstHasKill, otherRowsHaveKill, maxCardHeight, metricsUnclipped, proxyUnclipped, actionsOk, idW: idR.width, mR, pR, tLeft: tR.left };
        })()"""
        agent_state = cdp.eval(agent_layout)
        assert agent_state["status"] == "active", f"First Live agent row should be active: {agent_state}"
        assert any(u in agent_state["metrics"] for u in ("KB", "MB", "GB")), f"Live agent row missing RSS metric: {agent_state}"
        assert not agent_state["proxy"], f"Live agent row treated a proxy refusal as coverage: {agent_state}"
        assert agent_state["firstHasKill"] and not agent_state["otherRowsHaveKill"], f"Terminate button isolation failed: {agent_state}"
        assert agent_state["maxCardHeight"] <= 74, f"Live agent card exceeded 74px height: {agent_state}"
        assert agent_state["metricsUnclipped"], f"Live agent RAM metric clipped: {agent_state}"
        assert agent_state["actionsOk"], f"Live agent Terminate/Results clipped or overlapping: {agent_state}"
        results.append("PASS  Live agent row shows unclipped RSS and live-only Terminate without attributing coverage to a refusal")
        _set_viewport(cdp, 320, 800)
        narrow_state = cdp.eval(agent_layout)
        assert narrow_state["metricsUnclipped"] and narrow_state["proxyUnclipped"] and narrow_state["actionsOk"], f"Live agent row clipped at 320px: {narrow_state}"
        _set_viewport(cdp, 1280, 800)
        results.append("PASS  Live agent metrics and controls fit at 320px")

        focus_restored = cdp.eval("""(() => {
          const button = document.querySelector('#session-daily .session-daily-kill');
          const row = button.closest('.session-daily-row');
          button.focus({preventScroll: true});
          // Invalidate the render cache to exercise the same replacement as a telemetry change.
          row._saHash = '';
          document.querySelector('[data-action="recent-work-refresh"]').click();
          const focused = document.activeElement;
          return !button.isConnected && focused.dataset.action === 'kill'
            && focused.dataset.session === button.dataset.session
            && focused.dataset.pid === button.dataset.pid && focused.dataset.started === button.dataset.started;
        })()""")
        assert focus_restored, "Refreshing a changed live row lost focus on Terminate"
        results.append("PASS  Terminate keeps keyboard focus when its live row is rebuilt")

        # 8. Live Terminate round-trip actually kills the isolated dummy process
        if dummy_proc is not None:
            kill_pid = dummy_proc.pid
            cdp.eval(f"document.querySelector('#session-daily .session-daily-kill[data-pid=\"{kill_pid}\"]').click()")
            _wait_for(cdp, "!document.getElementById('confirm-layer').hidden", 5.0, "terminate confirm modal")
            cdp.eval("document.getElementById('confirm-ok').click()")
            deadline = time.time() + 8.0
            while time.time() < deadline and dummy_proc.poll() is None:
                time.sleep(0.1)
            assert dummy_proc.poll() is not None, f"Dummy process PID {kill_pid} still alive after Terminate"
            results.append(f"PASS  Live Terminate button stopped isolated process PID {kill_pid} via POST /kill")

        # Follow the menubar's credential handoffs in the already-open console.
        _set_viewport(cdp, 720, 800)
        cdp.call("Page.navigate", {"url": console_url + "&tab=agent%2Fqueue"})
        # Reload exposes the new time origin and hash before the DOM is parsed.
        queue_visible = ("document.readyState !== 'loading' && location.hash === '#agent/queue'"
                         " && document.querySelector('#session-ended').hidden"
                         " && document.querySelector('#agent-recommendations').getClientRects().length > 0"
                         " && !document.querySelector('#agent-recommendations .loading')")
        _wait_for(cdp, queue_visible, desc="Agent review queue")
        previous_document = cdp.eval("performance.timeOrigin")
        cdp.call("Page.reload")
        _wait_for(cdp, f"performance.timeOrigin > {previous_document} && {queue_visible}", desc="Agent review queue after reload")
        cdp.call("Page.navigate", {"url": console_url + "&tab=agent%2Fchat"})
        _wait_for(cdp, "location.hash === '#agent/chat' && document.querySelector('#session-ended').hidden"
                       " && document.querySelector('#agent-side').hidden"
                       " && document.querySelector('#agent-composer').getClientRects().length > 0", desc="Agent chat after review queue")
        cdp.call("Page.navigate", {"url": console_url + "&tab=monitoring"})
        _wait_for(cdp, "location.hash === '#monitoring' && document.querySelector('#session-ended').hidden"
                       " && document.querySelector('#monitoring-summary').getClientRects().length > 0", desc="Monitoring coverage")
        results.append("PASS  Menubar handoffs open the review queue, Agent chat and Monitoring")

        # 9. Zero uncaught JS exceptions and zero HTTP >= 400 responses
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
        try:
            if cdp is not None:
                cdp.close()
        finally:
            try:
                _stop_chrome(proc, browser_ws)
            finally:
                user_data.cleanup()


def main() -> int:
    with LiveAppHarness() as harness:
        url = f"http://127.0.0.1:{harness.port}/dashboard/#ct={harness.console_token}"
        results = run_checks(url, db_path=harness.db_path, harness=harness,
                             dummy_proc=harness._dummy_proc)
    for line in results:
        print(line)
    print(f"live-app gate: {len(results)} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
