import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDist = path.resolve(__dirname, '../../../daemon/internal/api/web_dist');

function readWeb(name) {
  return readFileSync(path.join(webDist, name), 'utf8');
}

function makeEl(id, doc, extra = {}) {
  const attrs = new Map();
  const listeners = new Map();
  const el = {
    id,
    value: '',
    hidden: false,
    open: false,
    isConnected: true,
    innerHTML: '',
    textContent: '',
    dataset: {},
    classList: {
      _set: new Set(),
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      contains(c) { return this._set.has(c); },
    },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    removeAttribute(k) { attrs.delete(k); },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatch(type, init = {}) {
      const ev = {
        type,
        target: el,
        currentTarget: el,
        defaultPrevented: false,
        propagationStopped: false,
        preventDefault() { this.defaultPrevented = true; },
        stopPropagation() { this.propagationStopped = true; },
        ...init,
      };
      for (const fn of listeners.get(type) || []) fn(ev);
      return ev;
    },
    focus() { doc.activeElement = el; },
    select() { el._selected = true; },
    querySelectorAll() { return []; },
    ...extra,
  };
  return el;
}

function makePaletteHarness({ commands, hasClosedBy = false, onClose } = {}) {
  let renderedOptions = [];
  const doc = {
    activeElement: null,
    body: { tagName: 'BODY' },
    getElementById(id) { return elements[id] || null; },
  };
  const trigger = makeEl('btn-cmd-palette', doc);
  const searchEl = makeEl('global-search', doc);
  const dialog = makeEl('cmd-palette', doc, {
    showModalCalls: 0,
    closeCalls: 0,
    showModal() { this.showModalCalls++; this.open = true; },
    close() { this.closeCalls++; this.open = false; this.dispatch('close'); },
    getBoundingClientRect() { return { left: 200, right: 800, top: 100, bottom: 500 }; },
  });
  const input = makeEl('cmd-palette-input', doc);
  const closeBtn = makeEl('cmd-palette-close', doc);
  const list = makeEl('cmd-palette-list', doc, {
    querySelectorAll(sel) {
      if (sel === '.cmd-palette-item[role="option"]') return renderedOptions;
      return [];
    },
  });

  // Track innerHTML updates on list so keyboard navigation sees option elements.
  Object.defineProperty(list, 'innerHTML', {
    get() { return this._html || ''; },
    set(val) {
      this._html = String(val);
      renderedOptions = [];
      const re = /id="(cmd-opt-\d+)"[^>]*data-cmd-id="([^"]*)"/g;
      let m;
      while ((m = re.exec(this._html)) !== null) {
        const opt = makeEl(m[1], doc, {
          dataset: { cmdId: m[2] },
          scrollIntoView() {},
        });
        opt.setAttribute('aria-selected', 'false');
        renderedOptions.push(opt);
      }
    },
  });

  const elements = {
    'btn-cmd-palette': trigger,
    'global-search': searchEl,
    'cmd-palette': dialog,
    'cmd-palette-input': input,
    'cmd-palette-close': closeBtn,
    'cmd-palette-list': list,
  };

  const FakeDialog = function HTMLDialogElement() {};
  if (hasClosedBy) FakeDialog.prototype.closedBy = '';

  const ctx = vm.createContext({
    document: doc,
    window: {},
    HTMLDialogElement: FakeDialog,
  });
  vm.runInContext(readWeb('lib.js'), ctx);
  vm.runInContext(readWeb('cmd-palette.js'), ctx);
  const palette = ctx.window.createCommandPalette({ getCommands: commands, onClose });
  return { doc, trigger, searchEl, dialog, input, closeBtn, list, palette, getOptions: () => renderedOptions };
}

test('command palette opens via showModal, renders escaped grouped options, filters, and handles empty state', () => {
  const ran = [];
  const cmds = [
    { id: 'tab:home', label: 'Live', group: 'Navigation', meta: 'Tab', keywords: 'overview', run: () => ran.push('home') },
    { id: 'tab:sessions', label: 'Sessions', group: 'Navigation', meta: 'Tab', keywords: 'agents', run: () => ran.push('sessions') },
    { id: 'session:xss', label: '<img src=x onerror=alert(1)>', group: 'Live agents', meta: 'Claude & "Co"', keywords: 'danger', run: () => ran.push('xss') },
  ];
  const h = makePaletteHarness({ commands: () => cmds });
  h.doc.activeElement = h.trigger;

  assert.equal(h.palette.open(h.trigger), true);
  assert.equal(h.dialog.showModalCalls, 1);
  assert.equal(h.dialog.open, true);
  assert.equal(h.doc.activeElement, h.input);
  assert.equal(h.input.getAttribute('aria-expanded'), 'true');
  assert.equal(h.input.getAttribute('aria-activedescendant'), 'cmd-opt-0');
  assert.match(h.list.innerHTML, /<li class="cmd-palette-group" role="presentation">Navigation<\/li>/);
  assert.match(h.list.innerHTML, /<li class="cmd-palette-group" role="presentation">Live agents<\/li>/);
  assert.match(h.list.innerHTML, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(h.list.innerHTML, /Claude &amp; &quot;Co&quot;/);
  assert.doesNotMatch(h.list.innerHTML, /<img /);

  // Filter by keyword
  h.input.value = 'overview';
  h.input.dispatch('input');
  assert.equal(h.getOptions().length, 1);
  assert.equal(h.getOptions()[0].dataset.cmdId, 'tab:home');

  // Empty state clears aria-activedescendant
  h.input.value = 'zzzz-no-match';
  h.input.dispatch('input');
  assert.equal(h.list.innerHTML, '<li class="cmd-palette-empty" role="presentation">No matching commands</li>');
  assert.equal(h.input.getAttribute('aria-activedescendant'), null);
});

test('command palette keyboard navigation cycles options, Enter runs and closes, Escape restores focus', () => {
  const ran = [];
  let closes = 0;
  let h;
  const cmds = [
    { id: 'a', label: 'Alpha', group: 'Actions', meta: '1', run: () => ran.push('a') },
    { id: 'b', label: 'Beta', group: 'Actions', meta: '2', run: () => { ran.push('b'); h.searchEl.focus(); } },
    { id: 'c', label: 'Gamma', group: 'Actions', meta: '3', run: () => ran.push('c') },
  ];
  h = makePaletteHarness({ commands: () => cmds, onClose: () => closes++ });
  h.doc.activeElement = h.trigger;
  h.palette.open(h.trigger);

  for (const key of ['ArrowUp', 'ArrowDown', 'Enter', 'Escape']) {
    assert.equal(h.input.dispatch('keydown', { key, isComposing: true }).defaultPrevented, false);
  }
  assert.equal(h.input.getAttribute('aria-activedescendant'), 'cmd-opt-0');
  assert.equal(h.dialog.open, true);
  assert.deepEqual(ran, []);

  h.input.dispatch('keydown', { key: 'ArrowUp' });
  assert.equal(h.input.getAttribute('aria-activedescendant'), 'cmd-opt-2');
  assert.equal(h.getOptions()[2].getAttribute('aria-selected'), 'true');

  h.input.dispatch('keydown', { key: 'ArrowDown' });
  assert.equal(h.input.getAttribute('aria-activedescendant'), 'cmd-opt-0');

  h.input.dispatch('keydown', { key: 'ArrowDown' });
  assert.equal(h.input.getAttribute('aria-activedescendant'), 'cmd-opt-1');

  // Enter runs command 'b' which moves focus to global-search — opener focus must NOT steal it back.
  const enter = h.input.dispatch('keydown', { key: 'Enter' });
  assert.equal(enter.defaultPrevented, true);
  assert.deepEqual(ran, ['b']);
  assert.equal(h.dialog.open, false);
  assert.equal(h.doc.activeElement, h.searchEl);
  assert.equal(closes, 1);

  // Escape closes and restores focus to opener.
  h.doc.activeElement = h.trigger;
  h.palette.open(h.trigger);
  const esc = h.input.dispatch('keydown', { key: 'Escape' });
  assert.equal(esc.defaultPrevented, true);
  assert.equal(h.dialog.open, false);
  assert.equal(h.doc.activeElement, h.trigger);
  assert.equal(closes, 2);
});

test('command palette backdrop click fallback closes only when closedBy is missing and click is outside rect', () => {
  const h = makePaletteHarness({ commands: () => [{ id: 'a', label: 'Alpha', group: 'G', run() {} }], hasClosedBy: false });
  h.palette.open(h.trigger);

  // Click inside dialog bounds stays open
  h.dialog.dispatch('click', { target: h.dialog, clientX: 400, clientY: 300 });
  assert.equal(h.dialog.open, true);

  // Click on backdrop outside bounds closes and restores focus
  h.dialog.dispatch('click', { target: h.dialog, clientX: 50, clientY: 50 });
  assert.equal(h.dialog.open, false);
  assert.equal(h.doc.activeElement, h.trigger);

  // Close button works regardless of closedBy
  const hNative = makePaletteHarness({ commands: () => [{ id: 'a', label: 'Alpha', group: 'G', run() {} }], hasClosedBy: true });
  hNative.palette.open(hNative.trigger);
  hNative.dialog.dispatch('click', { target: hNative.dialog, clientX: 50, clientY: 50 });
  assert.equal(hNative.dialog.open, true);
  hNative.closeBtn.dispatch('click');
  assert.equal(hNative.dialog.open, false);
  assert.equal(hNative.doc.activeElement, hNative.trigger);
});

test('app.js Cmd+K opens #cmd-palette when present with showModal', () => {
  const app = readWeb('app.js');
  const start = app.indexOf('  // ---------- global search ----------');
  const end = app.indexOf('  // ---------- export ----------');
  assert.ok(start >= 0 && end > start);
  const slice = app.slice(start, end);

  const listeners = [];
  let openedWith = null;
  let openState = false;
  const searchEl = { addEventListener() {}, focus() { doc.activeElement = searchEl; }, select() {} };
  const triggerEl = { id: 'btn-cmd-palette' };
  const paletteDialog = { showModal() {} };
  const doc = {
    activeElement: triggerEl,
    getElementById(id) {
      if (id === 'global-search') return searchEl;
      if (id === 'cmd-palette') return paletteDialog;
      return null;
    },
    addEventListener(type, fn) { if (type === 'keydown') listeners.push(fn); },
  };
  const ctx = vm.createContext({
    document: doc,
    window: {
      cmdPalette: {
        isOpen: () => openState,
        open: (el) => { openedWith = el; openState = true; },
        close: () => { openState = false; },
      },
    },
    sessionEnded: false,
    renderAll() {},
    eventFreshness: { suppressNext() {} },
  });
  vm.runInContext(slice, ctx);

  let prevented = false;
  listeners[0]({
    key: 'k',
    metaKey: true,
    ctrlKey: false,
    altKey: false,
    shiftKey: false,
    isComposing: false,
    defaultPrevented: false,
    preventDefault() { prevented = true; },
  });
  assert.equal(prevented, true);
  assert.equal(openedWith, triggerEl);
  assert.equal(openState, true);
});

test('index.html meets strict CSP and DOM contract for command palette, notifications, and sidebar agents', () => {
  const htmlSrc = readWeb('index.html');
  assert.doesNotMatch(htmlSrc, /\sstyle=/i);
  assert.doesNotMatch(htmlSrc, /\sonclick=/i);
  assert.doesNotMatch(htmlSrc, /<script(?![^>]*\ssrc=)/i);

  assert.match(htmlSrc, /id="btn-cmd-palette"[^>]*aria-keyshortcuts="Control\+K Meta\+K"/);
  assert.match(htmlSrc, /<dialog id="cmd-palette" class="cmd-palette" closedby="any" aria-labelledby="cmd-palette-title">/);
  assert.match(htmlSrc, /<button type="button" class="btn btn-ghost btn-icon notify-btn" id="btn-notify" popovertarget="notify-popover" aria-label="Notifications"/);
  assert.match(htmlSrc, /<div id="notify-popover" class="notify-popover" popover="auto" aria-labelledby="notify-pop-title">/);
  // Panel popover must NOT declare role="menu" or aria-haspopup.
  const notifyBtnTag = htmlSrc.match(/<button[^>]*id="btn-notify"[^>]*>/)[0];
  const notifyPopTag = htmlSrc.match(/<div[^>]*id="notify-popover"[^>]*>/)[0];
  assert.doesNotMatch(notifyBtnTag, /aria-haspopup|role="menu"/);
  assert.doesNotMatch(notifyPopTag, /aria-haspopup|role="menu"/);

  assert.match(htmlSrc, /id="btn-refresh"[^>]*aria-label="Refresh telemetry"/);
  assert.match(htmlSrc, /<section class="sidebar-agents" id="sidebar-agents" aria-labelledby="sidebar-agents-title" hidden>/);
  assert.match(htmlSrc, /<script src="cmd-palette\.js"><\/script>\s*<script src="app\.js"><\/script>/);
});

test('sidebar live agents quick-list caps at 6, hides when empty, excludes ended and infra, and escapes text', () => {
  const app = readWeb('app.js');
  const start = app.indexOf('  function liveSidebarSessions(');
  const end = app.indexOf('  function currentThemeMode(');
  assert.ok(start >= 0 && end > start);
  const fnSlice = app.slice(start, end);

  const section = { hidden: true };
  const list = { innerHTML: '', contains: () => false };
  const doc = { getElementById: (id) => id === 'sidebar-agents' ? section : id === 'sidebar-agents-list' ? list : null };
  const telemetryData = { sessions: [] };
  const ctx = vm.createContext({
    document: doc,
    telemetryData,
    recentWorkStatusRank: (s) => s === 'active' ? 0 : s === 'idle' ? 1 : 2,
    recentWorkActivity: (s) => ({ ms: Date.parse(s.last_seen_at || '') || 0 }),
  });
  vm.runInContext(readWeb('lib.js'), ctx);
  ctx.patchList = (container, items, opts) => { container.innerHTML = items.map(opts.html).join(''); };
  vm.runInContext(fnSlice + '\nthis.renderSidebarAgents = renderSidebarAgents;', ctx);

  ctx.renderSidebarAgents();
  assert.equal(section.hidden, true);
  assert.equal(list.innerHTML, '');

  telemetryData.sessions = [
    ...Array.from({ length: 8 }, (_, i) => ({
      id: `s-${i}`,
      harness: 'claude',
      status: i === 0 ? 'idle' : 'active',
      repo: i === 7 ? 'repo<xss>' : `repo-${i}`,
      last_seen_at: `2026-12-24T00:0${i}:00Z`,
    })),
    { id: 'ended-1', harness: 'claude', status: 'ended', repo: 'done', last_seen_at: '2026-12-24T01:00:00Z' },
    { id: 'infra-1', harness: 'ollama', status: 'active', repo: 'infra', last_seen_at: '2026-12-24T01:00:00Z' },
  ];

  ctx.renderSidebarAgents();
  assert.equal(section.hidden, false);
  const rows = list.innerHTML.match(/class="sidebar-agent-row"/g) || [];
  assert.equal(rows.length, 6);
  assert.doesNotMatch(list.innerHTML, /ended-1/);
  assert.doesNotMatch(list.innerHTML, /infra-1/);
  assert.match(list.innerHTML, /data-action="goto-session"/);
  assert.match(list.innerHTML, /repo&lt;xss&gt;/);
  assert.doesNotMatch(list.innerHTML, /<xss>/);
});

test('notification popover ring buffer records up to 20 newest-first, clears unread on open, and supports Clear', () => {
  const app = readWeb('app.js');
  const start = app.indexOf('  const NOTIFY_MAX = 20;');
  const end = app.indexOf('  function showToast(');
  assert.ok(start >= 0 && end > start);
  const slice = app.slice(start, end);

  let isOpen = false;
  const dot = { hidden: true };
  const list = { innerHTML: '' };
  const listeners = { pop: [], clear: [] };
  const pop = {
    matches: (sel) => sel === ':popover-open' && isOpen,
    addEventListener: (t, fn) => listeners.pop.push([t, fn]),
  };
  const clearBtn = {
    addEventListener: (t, fn) => listeners.clear.push([t, fn]),
  };
  const doc = {
    getElementById: (id) => ({
      'notify-pop-list': list,
      'notify-dot': dot,
      'notify-popover': pop,
      'btn-notify-clear': clearBtn,
    })[id] || null,
  };
  const ctx = vm.createContext({ document: doc, Date });
  vm.runInContext(readWeb('lib.js'), ctx);
  vm.runInContext(slice + '\nthis.recordNotification = recordNotification;', ctx);

  assert.equal(list.innerHTML, '<li class="notify-pop-empty">No recent notifications</li>');
  assert.equal(dot.hidden, true);

  for (let i = 1; i <= 25; i++) ctx.recordNotification(`msg-${i}`, i === 25 ? 'danger' : 'info');
  assert.equal(dot.hidden, false);
  const items = list.innerHTML.match(/class="notify-pop-item /g) || [];
  assert.equal(items.length, 20);
  assert.ok(list.innerHTML.indexOf('msg-25') < list.innerHTML.indexOf('msg-6'));
  assert.doesNotMatch(list.innerHTML, />msg-5</);
  assert.match(list.innerHTML, /notify-pop-danger/);
  ctx.recordNotification('Incomplete identity', 'warn');
  assert.match(list.innerHTML, /^<li class="notify-pop-item notify-pop-warning"><span class="notify-pop-msg">Incomplete identity<\/span>/);

  // Opening popover marks read
  isOpen = true;
  listeners.pop.find(([t]) => t === 'toggle')[1]({ newState: 'open' });
  assert.equal(dot.hidden, true);

  // Clear empties log
  listeners.clear.find(([t]) => t === 'click')[1]();
  assert.equal(list.innerHTML, '<li class="notify-pop-empty">No recent notifications</li>');
  assert.equal(dot.hidden, true);
});
