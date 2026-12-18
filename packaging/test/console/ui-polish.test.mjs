import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const webDist = new URL('../../../daemon/internal/api/web_dist/', import.meta.url);
const readWeb = (name) => readFileSync(new URL(name, webDist), 'utf8');

function parseColor(raw) {
  const value = raw.trim();
  if (value.startsWith('#')) {
    const hex = value.slice(1);
    return [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  }
  const hsl = value.match(/^hsla?\(\s*([\d.]+)[,\s]+([\d.]+)%[,\s]+([\d.]+)%/);
  assert.ok(hsl, `Expected hex or hsl color, got: ${value}`);
  const h = Number(hsl[1]) / 360;
  const s = Number(hsl[2]) / 100;
  const l = Number(hsl[3]) / 100;
  if (s === 0) return [l, l, l];
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s;
  const p = 2 * l - q;
  const hue2rgb = (t) => {
    let u = t;
    if (u < 0) u += 1;
    if (u > 1) u -= 1;
    if (u < 1 / 6) return p + (q - p) * 6 * u;
    if (u < 1 / 2) return q;
    if (u < 2 / 3) return p + (q - p) * (2 / 3 - u) * 6;
    return p;
  };
  return [hue2rgb(h + 1 / 3), hue2rgb(h), hue2rgb(h - 1 / 3)];
}

function luminance(rgb) {
  const [r, g, b] = rgb.map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(fg, bg) {
  const [l1, l2] = [luminance(fg), luminance(bg)].sort((a, b) => b - a);
  return (l1 + 0.05) / (l2 + 0.05);
}

function extractTokens(css, selector) {
  const start = css.indexOf(selector);
  assert.ok(start >= 0, `Missing block ${selector}`);
  const open = css.indexOf('{', start);
  const close = css.indexOf('}', open);
  const body = css.slice(open + 1, close);
  const tokens = {};
  for (const match of body.matchAll(/^\s*(--[a-z0-9-]+):\s*([^;]+);/gm)) {
    tokens[match[1]] = match[2].trim();
  }
  return tokens;
}

function sliceApp(app, startMarker, endMarker) {
  const start = app.indexOf(startMarker);
  const end = app.indexOf(endMarker, start);
  assert.ok(start >= 0 && end > start, `Unable to locate slice ${startMarker} .. ${endMarker}`);
  return app.slice(start, end);
}

function makeFakeElement(id = '', extras = {}) {
  const listeners = new Map();
  const attrs = new Map();
  return {
    id,
    tagName: 'DIV',
    hidden: false,
    disabled: false,
    value: '',
    textContent: '',
    innerHTML: '',
    className: '',
    attributes: attrs,
    _listeners: listeners,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatch(type, event = {}) {
      const ev = {
        type,
        target: this,
        defaultPrevented: false,
        propagationStopped: false,
        preventDefault() { this.defaultPrevented = true; },
        stopPropagation() { this.propagationStopped = true; },
        ...event,
      };
      for (const fn of [...(listeners.get(type) || [])]) fn(ev);
      return ev;
    },
    setAttribute(name, val) { attrs.set(name, String(val)); },
    getAttribute(name) { return attrs.has(name) ? attrs.get(name) : null; },
    contains(el) { return el === this; },
    closest() { return null; },
    querySelectorAll() { return []; },
    focus() { if (this._doc) this._doc.activeElement = this; },
    blur() { if (this._doc && this._doc.activeElement === this) this._doc.activeElement = null; },
    select() { this._selected = true; },
    click() { this.clicks = (this.clicks || 0) + 1; },
    ...extras,
  };
}

function makeDoc(byId = {}, selectorAll = {}) {
  const docListeners = new Map();
  const doc = {
    activeElement: null,
    getElementById(id) { return byId[id] || null; },
    querySelectorAll(sel) { return selectorAll[sel] || []; },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatch(type, event = {}) {
      const ev = {
        type,
        defaultPrevented: false,
        propagationStopped: false,
        preventDefault() { this.defaultPrevented = true; },
        stopPropagation() { this.propagationStopped = true; },
        ...event,
      };
      for (const fn of [...(docListeners.get(type) || [])]) fn(ev);
      return ev;
    },
  };
  for (const el of Object.values(byId)) {
    if (el && typeof el === 'object') el._doc = doc;
  }
  return doc;
}

test('CSS tokens meet WCAG AA contrast (>= 4.5:1) in dark and light themes and avoid hardcoded dark resource panels', () => {
  const css = readWeb('style.css');
  const dark = extractTokens(css, ':root {');
  const light = { ...dark, ...extractTokens(css, ':root[data-theme="light"] {') };

  for (const [themeName, tokens] of [['dark', dark], ['light', light]]) {
    for (const bgKey of ['--bg-0', '--bg-1', '--bg-2']) {
      const bg = parseColor(tokens[bgKey]);
      for (const fgKey of ['--tx-1', '--tx-2', '--tx-3', '--brand', '--ok', '--warn', '--bad']) {
        const ratio = contrastRatio(parseColor(tokens[fgKey]), bg);
        assert.ok(ratio >= 4.5, `${themeName} ${fgKey} on ${bgKey} contrast ${ratio.toFixed(2)} < 4.5`);
      }
    }
  }

  for (const rule of ['.resource-posture > div', '.resource-episode-body', '.resource-activity-row']) {
    const idx = css.indexOf(rule);
    assert.ok(idx >= 0, `Missing ${rule}`);
    const block = css.slice(idx, css.indexOf('}', idx) + 1);
    assert.doesNotMatch(block, /hsl\(223/, `${rule} must not hardcode dark hsl(223 ...)`);
  }

  assert.match(css, /\.drawer-body\s*\{[^}]*overscroll-behavior:\s*contain/);
  assert.match(css, /\.confirm-message\s*\{[^}]*overscroll-behavior:\s*contain/);
  assert.match(css, /@media \(forced-colors:\s*active\)/);
  assert.doesNotMatch(css, /\.pattern-flag-link:focus-visible\s*\{[^}]*outline:\s*none/);
  assert.doesNotMatch(css, /\.act-menu-item:focus-visible\s*\{[^}]*outline:\s*none/);
});

test('saDialog defaults focus to Cancel on destructive confirmations and OK on non-destructive/input dialogs', async () => {
  const confirmSrc = readWeb('confirm-dialog.js');

  const okBtn = makeFakeElement('confirm-ok');
  const cancelBtn = makeFakeElement('confirm-cancel');
  const inputEl = makeFakeElement('confirm-input');
  const layer = makeFakeElement('confirm-layer', {
    hidden: true,
    contains(el) { return el === okBtn || el === cancelBtn || el === inputEl; },
    querySelectorAll() { return [okBtn, cancelBtn, inputEl]; },
  });
  const doc = makeDoc({
    'confirm-layer': layer,
    'confirm-title': makeFakeElement('confirm-title'),
    'confirm-message': makeFakeElement('confirm-message'),
    'confirm-input': inputEl,
    'confirm-ok': okBtn,
    'confirm-cancel': cancelBtn,
  });
  const ctx = vm.createContext({
    document: doc,
    window: {},
    sessionEnded: false,
    Promise,
    Array,
    Object,
  });
  vm.runInContext(confirmSrc, ctx);
  const dialog = ctx.createConfirmDialog({ isSessionEnded: () => ctx.sessionEnded });
  ctx.window.saConfirm = dialog.confirm;
  ctx.window.saPrompt = dialog.prompt;

  // Destructive default: Cancel receives focus.
  const p1 = ctx.window.saConfirm('Delete worktree?');
  assert.equal(doc.activeElement, cancelBtn);
  cancelBtn.dispatch('click');
  assert.equal(await p1, false);

  // Explicit focusCancel: false focuses OK even when danger is true.
  const p2 = ctx.window.saConfirm('Delete worktree?', { focusCancel: false });
  assert.equal(doc.activeElement, okBtn);
  okBtn.dispatch('click');
  assert.equal(await p2, true);

  // Non-destructive dialog focuses OK by default.
  const p3 = ctx.window.saConfirm('Apply update?', { danger: false });
  assert.equal(doc.activeElement, okBtn);
  okBtn.dispatch('click');
  assert.equal(await p3, true);

  // Prompt with input focuses input.
  const p4 = ctx.window.saPrompt('Enter name:');
  assert.equal(doc.activeElement, inputEl);
  cancelBtn.dispatch('click');
  assert.equal(await p4, null);
});

test('Saved views and the search shortcut restore keyboard focus', () => {
  const app = readWeb('app.js');
  const savedViewsSrc = readWeb('saved-views.js');
  const slice = sliceApp(app, '  // ---------- global search ----------', '  // ---------- export ----------');

  const btnViews = makeFakeElement('btn-views', { isConnected: true });
  const viewInput = makeFakeElement('view-name', { tagName: 'INPUT' });
  const viewsPop = makeFakeElement('views-pop', {
    hidden: true,
    contains(el) { return el === viewsPop || el === viewInput; },
  });
  const globalSearchEl = makeFakeElement('global-search', { tagName: 'INPUT' });
  const otherInput = makeFakeElement('other-input', { tagName: 'INPUT' });
  const confirmLayer = makeFakeElement('confirm-layer', { hidden: true });
  const doc = makeDoc({
    'btn-views': btnViews,
    'views-pop': viewsPop,
    'global-search': globalSearchEl,
    'confirm-layer': confirmLayer,
  });

  let renders = 0;
  let suppressed = 0;
  const ctx = vm.createContext({
    document: doc,
    window: {},
    sessionEnded: false,
    renderAll() { renders++; },
    eventFreshness: { suppressNext() { suppressed++; } },
  });
  vm.runInContext(savedViewsSrc, ctx);
  const viewsCtrl = ctx.createSavedViews({
    getRouteKey: () => 'overview',
    getFilters: () => ({ flags: {}, events: {} }),
    showToast() {},
    storage: null,
  });
  viewsCtrl.bind();
  ctx.setViewsOpen = viewsCtrl.setOpen;
  vm.runInContext(slice, ctx);

  // Saved views toggle & Escape focus restoration
  btnViews.dispatch('click');
  assert.equal(viewsPop.hidden, false);
  assert.equal(btnViews.getAttribute('aria-expanded'), 'true');
  doc.activeElement = viewInput;
  const escViews = doc.dispatch('keydown', { key: 'Escape' });
  assert.equal(escViews.defaultPrevented, true);
  assert.equal(viewsPop.hidden, true);
  assert.equal(btnViews.getAttribute('aria-expanded'), 'false');
  assert.equal(doc.activeElement, btnViews);

  // Typing '/' while inside an input does NOT hijack focus
  doc.activeElement = otherInput;
  const slashInInput = doc.dispatch('keydown', { key: '/' });
  assert.equal(slashInInput.defaultPrevented, false);
  assert.equal(doc.activeElement, otherInput);

  // A single character does not move focus anywhere in the console.
  doc.activeElement = btnViews;
  const slashGlobal = doc.dispatch('keydown', { key: '/' });
  assert.equal(slashGlobal.defaultPrevented, false);
  assert.equal(doc.activeElement, btnViews);

  const ctrlK = doc.dispatch('keydown', { key: 'k', ctrlKey: true });
  assert.equal(ctrlK.defaultPrevented, true);
  assert.equal(doc.activeElement, globalSearchEl);
  assert.equal(globalSearchEl._selected, true);

  // Escape in non-empty search clears and re-renders; second Escape restores focus.
  globalSearchEl.value = 'claude';
  globalSearchEl.dispatch('input');
  assert.equal(ctx.window.globalSearchTerm(), 'claude');
  renders = 0;
  suppressed = 0;
  globalSearchEl.dispatch('keydown', { key: 'Escape' });
  assert.equal(globalSearchEl.value, '');
  assert.equal(ctx.window.globalSearchTerm(), '');
  assert.equal(renders, 1);
  assert.equal(suppressed, 1);
  assert.equal(doc.activeElement, globalSearchEl);

  globalSearchEl.dispatch('keydown', { key: 'Escape' });
  assert.equal(doc.activeElement, btnViews);

  // Cmd+K focuses global search
  doc.activeElement = btnViews;
  globalSearchEl._selected = false;
  const cmdK = doc.dispatch('keydown', { key: 'k', metaKey: true });
  assert.equal(cmdK.defaultPrevented, true);
  assert.equal(doc.activeElement, globalSearchEl);
  assert.equal(globalSearchEl._selected, true);
});

test('Subtabs role="tablist" supports ArrowRight, ArrowLeft, Home, and End navigation skipping hidden tabs', () => {
  const app = readWeb('app.js');
  const slice = sliceApp(app, "  document.querySelectorAll('.subtabs[role=\"tablist\"]').forEach", '  // Tab badges:');

  const tab1 = makeFakeElement('t1');
  const tab2Hidden = makeFakeElement('t2', { hidden: true });
  const tab3 = makeFakeElement('t3');
  const tab4 = makeFakeElement('t4');
  const tablist = makeFakeElement('subtabs', {
    querySelectorAll(sel) {
      return sel === '.subtab-btn[role="tab"]' ? [tab1, tab2Hidden, tab3, tab4] : [];
    },
  });
  const doc = makeDoc({}, { '.subtabs[role="tablist"]': [tablist] });
  for (const t of [tab1, tab2Hidden, tab3, tab4]) t._doc = doc;

  const ctx = vm.createContext({ document: doc });
  vm.runInContext(slice, ctx);

  doc.activeElement = tab1;
  tablist.dispatch('keydown', { key: 'ArrowRight' });
  assert.equal(doc.activeElement, tab3);
  assert.equal(tab3.clicks, 1);

  tablist.dispatch('keydown', { key: 'End' });
  assert.equal(doc.activeElement, tab4);
  assert.equal(tab4.clicks, 1);

  tablist.dispatch('keydown', { key: 'ArrowRight' });
  assert.equal(doc.activeElement, tab1);
  assert.equal(tab1.clicks, 1);

  tablist.dispatch('keydown', { key: 'ArrowLeft' });
  assert.equal(doc.activeElement, tab4);
  assert.equal(tab4.clicks, 2);

  tablist.dispatch('keydown', { key: 'Home' });
  assert.equal(doc.activeElement, tab1);
  assert.equal(tab1.clicks, 2);
});

test('CSS centers sidebar and icon buttons and sets drawer heading line-height', () => {
  const css = readWeb('style.css');
  assert.match(css, /\.sidebar-controls \.btn\s*\{[^}]*justify-content:\s*center[^}]*box-shadow:\s*var\(--sh-1\)/);
  assert.match(css, /\.btn-icon\s*\{[^}]*justify-content:\s*center/);
  assert.match(css, /\.drawer-head h3\s*\{[^}]*line-height:\s*1\.3/);
});

test('consoleAuth translates request timeout aborts into descriptive AbortError messages', async () => {
  const ctx = vm.createContext({ AbortController, DOMException, Headers, setTimeout, clearTimeout });
  vm.runInContext(readWeb('console-auth.js'), ctx);
  const auth = ctx.createConsoleAuth({
    token: 'tok',
    fetchImpl: (_, init) => new Promise((_, reject) => {
      init.signal.addEventListener('abort', () => reject(new DOMException('Fetch is aborted', 'AbortError')));
    }),
  });
  await assert.rejects(auth.fetch('/incidents?id=x', { timeoutMs: 5 }), (err) => {
    assert.equal(err.name, 'AbortError');
    assert.match(err.message, /timed out/i);
    assert.doesNotMatch(err.message, /Fetch is aborted/);
    return true;
  });
});

test('telemetry-refresh retries /snapshot once on timeout AbortError without flashing unreachable', async () => {
  let snapshotAttempts = 0;
  const connStates = [];
  const failures = [];
  const ctx = {
    window: { SA: {} },
    URLSearchParams,
    sessionEnded: false,
    handoffGeneration: 0,
    reviewCursor: '',
    timelineSession: null,
    booted: true,
    PANELS: [['flags']],
    SLOW_ONLY: new Set(),
    eventHistoryPage: { loading: false },
    telemetryData: { status: { uptime: 'prior' }, flags: [], events: [] },
    isFlagsFiltered: () => false,
    isEventsFiltered: () => false,
    homeGroupOpen: () => false,
    parseUptimeSec: () => 10,
    syncHistoryViews() {},
    sparkIngestEvents() {},
    renderReportHealth() {},
    renderSnapshotHealth() {},
    reconcileRetriage() {},
    loadSpend() {},
    noteEndpointFailure() {},
    reportSucceeded() {},
    reportFailed: (k, msg) => failures.push([k, msg]),
    showToast() {},
    resetEventFreshness() {},
    fillFamilyDrawer() {},
    markDirty() {},
    renderAll() {},
    openConsoleContext: async () => {},
    isConsoleReport: () => true,
    setConnState: (s) => connStates.push(s),
    apiFetch: async (path) => {
      if (path === '/snapshot') {
        snapshotAttempts++;
        if (snapshotAttempts === 1) throw new DOMException('Request timed out — Secure Agent may be busy', 'AbortError');
        return { ok: true, status: 200, json: async () => ({ status: { uptime: '10s' }, flags: [], events: [] }) };
      }
      return { ok: true, status: 200, json: async () => ([]) };
    },
  };
  vm.createContext(ctx);
  vm.runInContext(readWeb('telemetry-store.js'), ctx);
  ctx.telemetryStore = ctx.createTelemetryStore(ctx.telemetryData);
  vm.runInContext(readWeb('report-health.js'), ctx);
  ctx.reportHealth = ctx.createConsoleReportHealth();
  const trCtx = vm.createContext({ URLSearchParams });
  vm.runInContext(readWeb('telemetry-refresh.js'), trCtx);
  const refresh = trCtx.createTelemetryRefresh({ store: ctx.telemetryStore, state: ctx, actions: ctx });

  await refresh.fetchTelemetry({ slow: false });
  assert.equal(snapshotAttempts, 2);
  assert.deepEqual(failures, []);
  assert.deepEqual(connStates, ['ok']);
});
