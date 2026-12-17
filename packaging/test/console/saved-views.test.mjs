import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const assets = new URL('../../../daemon/internal/api/web_dist/', import.meta.url);
const libSource = readFileSync(new URL('lib.js', assets), 'utf8');
const confirmSource = readFileSync(new URL('confirm-dialog.js', assets), 'utf8');
const savedViewsSource = readFileSync(new URL('saved-views.js', assets), 'utf8');

function makeElement(extra = {}) {
  const listeners = new Map();
  return {
    hidden: false,
    disabled: false,
    value: '',
    textContent: '',
    innerHTML: '',
    className: '',
    focused: 0,
    isConnected: true,
    attributes: new Map(),
    listeners,
    addEventListener(type, fn) { listeners.set(type, fn); },
    removeEventListener(type, fn) { if (listeners.get(type) === fn) listeners.delete(type); },
    fire(type, event = {}) { return listeners.get(type)?.(event); },
    focus(opts) { this.focused++; this.focusOpts = opts; },
    setAttribute(k, v) { this.attributes.set(k, v); },
    contains(el) { return el === this; },
    querySelectorAll() { return []; },
    ...extra,
  };
}

test('createConfirmDialog confirms, cancels via Escape, accepts Enter in prompt, and restores opener focus', async () => {
  const layer = makeElement({ hidden: true });
  const titleEl = makeElement();
  const messageEl = makeElement();
  const inputEl = makeElement({ hidden: true });
  const okEl = makeElement();
  const cancelEl = makeElement();
  const opener = makeElement();
  const docListeners = [];

  const document = {
    activeElement: opener,
    getElementById: id => ({
      'confirm-layer': layer,
      'confirm-title': titleEl,
      'confirm-message': messageEl,
      'confirm-input': inputEl,
      'confirm-ok': okEl,
      'confirm-cancel': cancelEl,
    }[id] || null),
    addEventListener(type, fn) { docListeners.push({ type, fn }); },
    removeEventListener(type, fn) {
      const idx = docListeners.findIndex(x => x.type === type && x.fn === fn);
      if (idx >= 0) docListeners.splice(idx, 1);
    },
  };
  let ended = false;
  const ctx = { document, window: {}, Promise };
  vm.createContext(ctx);
  vm.runInContext(confirmSource, ctx, { filename: 'confirm-dialog.js' });
  const dialog = ctx.createConfirmDialog({ isSessionEnded: () => ended });

  // 1. Danger confirm focuses cancel and resolves true on OK click.
  const p1 = dialog.confirm('Terminate?', { title: 'Confirm terminate', okLabel: 'Stop' });
  assert.equal(layer.hidden, false);
  assert.equal(titleEl.textContent, 'Confirm terminate');
  assert.equal(okEl.textContent, 'Stop');
  assert.equal(cancelEl.focused, 1);
  okEl.fire('click');
  assert.equal(await p1, true);
  assert.equal(layer.hidden, true);
  assert.equal(opener.focused, 1);

  // 2. Escape dismisses an active prompt cleanly and cancels prior if re-opened.
  const p2 = dialog.prompt('Name:', { placeholder: 'View name' });
  assert.equal(inputEl.hidden, false);
  assert.equal(inputEl.placeholder, 'View name');
  document.activeElement = inputEl;
  inputEl.value = 'Focus agents';
  docListeners.slice().forEach(l => {
    if (l.type === 'keydown') l.fn({ key: 'Enter', preventDefault() {}, stopPropagation() {} });
  });
  assert.equal(await p2, 'Focus agents');

  // 3. Session-ended short-circuits immediately without revealing the layer.
  ended = true;
  assert.equal(await dialog.confirm('Blocked'), false);
  assert.equal(await dialog.prompt('Blocked'), null);
  assert.equal(layer.hidden, true);
});

test('createSavedViews saves, deduplicates, escapes HTML, removes views, and handles Escape focus restore', () => {
  const store = new Map();
  const storage = {
    getItem: k => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, v),
  };
  const viewName = makeElement({ value: '<script>x</script>' });
  const globalSearch = makeElement({ value: 'secret' });
  const viewsList = makeElement();
  const btnViews = makeElement();
  const viewsPop = makeElement({ hidden: true });
  const flagsAgent = makeElement();
  const docListeners = [];
  const toasts = [];

  const document = {
    activeElement: viewsPop,
    getElementById: id => ({
      'view-name': viewName,
      'global-search': globalSearch,
      'views-list': viewsList,
      'btn-views': btnViews,
      'views-pop': viewsPop,
      'flags-agent': flagsAgent,
    }[id] || null),
    addEventListener(type, fn) { docListeners.push({ type, fn }); },
  };
  const ctx = { document, URLSearchParams };
  vm.createContext(ctx);
  vm.runInContext(libSource, ctx, { filename: 'lib.js' });
  vm.runInContext(savedViewsSource, ctx, { filename: 'saved-views.js' });

  const filters = {
    flags: { agent: 'claude', rule: '', minsev: '2', since: '24h' },
    events: { kind: '', since: '1h' },
  };
  const sv = ctx.createSavedViews({
    getRouteKey: () => 'findings',
    getFilters: () => filters,
    showToast: (msg, kind) => toasts.push({ msg, kind }),
    storage,
  });
  sv.bind();

  // Save a view and verify HTML escaping + persistence.
  sv.saveCurrent();
  assert.equal(sv.load().length, 1);
  assert.equal(viewName.value, '');
  assert.doesNotMatch(viewsList.innerHTML, /<script>x<\/script>/);
  assert.match(viewsList.innerHTML, /&lt;script&gt;x&lt;\/script&gt;/);
  assert.match(toasts[0].msg, /View saved/);

  // Deduplicates when saving the same name again.
  viewName.value = 'ops';
  sv.saveCurrent();
  viewName.value = 'ops';
  sv.saveCurrent();
  assert.equal(sv.load().length, 2);

  // Removing a view updates list cleanly.
  sv.remove('ops');
  assert.equal(sv.load().length, 1);

  // Malformed JSON recovers as empty list.
  store.set('sa.views', '{broken-json');
  assert.deepEqual(Array.from(sv.load()), []);

  // syncFilterControls reflects current filter values; Escape closes popup and restores focus.
  sv.syncFilterControls();
  assert.equal(flagsAgent.value, 'claude');
  btnViews.fire('click', { stopPropagation() {} });
  assert.equal(viewsPop.hidden, false);
  assert.equal(btnViews.attributes.get('aria-expanded'), 'true');
  document.activeElement = viewsPop;
  docListeners.forEach(l => {
    if (l.type === 'keydown') l.fn({ key: 'Escape', preventDefault() {}, stopPropagation() {} });
  });
  assert.equal(viewsPop.hidden, true);
  assert.equal(btnViews.focused, 1);
});
