import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const web = new URL('../../../daemon/internal/api/web_dist/', import.meta.url);
const readWeb = name => readFileSync(new URL(name, web), 'utf8');

function makeNode(extra = {}) {
  return {
    innerHTML: '',
    textContent: '',
    value: '',
    listeners: {},
    addEventListener(ev, fn) { this.listeners[ev] = fn; },
    ...extra,
  };
}

function loadNotifyPanel(runtime, deps) {
  const ctx = vm.createContext({
    document: deps.document,
    window: {},
    URLSearchParams,
  });
  vm.runInContext(readWeb('lib.js'), ctx, { filename: 'lib.js' });
  vm.runInContext(readWeb('panel-notify-rules.js'), ctx, { filename: 'panel-notify-rules.js' });
  return ctx.createNotifyRulesPanel(runtime, deps);
}

test('createNotifyRulesPanel preserves add-form across re-renders and posts rule/scope updates', async () => {
  const calls = [];
  const toasts = [];
  let refreshed = 0;
  let addForm = null;
  let insertions = 0;

  const rulesList = makeNode();
  const scopesList = makeNode({
    parentNode: {
      insertBefore(node) {
        insertions++;
        addForm = node;
      },
    },
  });
  const notifyPop = makeNode();
  const ruleSelect = makeNode({ value: 'proxy-secret-leak' });
  const pathInput = makeNode({ value: '  /work/prod  ' });
  const modeSelect = makeNode({ value: 'never' });

  const fakeDoc = {
    getElementById(id) {
      if (id === 'notify-rules-list') return rulesList;
      if (id === 'notify-scopes-list') return scopesList;
      if (id === 'notify-pop') return notifyPop;
      if (id === 'notify-scope-add-form') return addForm;
      if (id === 'notify-scope-rule') return ruleSelect;
      if (id === 'notify-scope-path') return pathInput;
      if (id === 'notify-scope-mode') return modeSelect;
      return null;
    },
    createElement() { return makeNode(); },
  };

  let telemetry = {
    notifyCfg: {
      overrides: { 'proxy-secret-leak': false },
      scopes: [{ rule: 'keychain-access', workspace: '/work/a', notify: true }],
    },
  };

  const panel = loadNotifyPanel({
    apiFetch: async (path, init) => {
      calls.push({ path, body: JSON.parse(init.body) });
      return { ok: true, text: async () => '' };
    },
    showToast: (msg, type) => toasts.push({ msg, type }),
    getTelemetryData: () => telemetry,
  }, {
    document: fakeDoc,
    patchList: (list, rows, opts) => { list.innerHTML = rows.length ? rows.map(opts.html).join('') : opts.empty; },
    refreshTelemetry: () => { refreshed++; },
  });

  panel.bind();
  panel.render();
  assert.equal(insertions, 1);
  assert.match(rulesList.innerHTML, /data-notify-rule="proxy-secret-leak"/);
  assert.match(scopesList.innerHTML, /\/work\/a/);

  // Re-rendering leaves the existing add-form element untouched.
  panel.render();
  assert.equal(insertions, 1);

  await panel.addScope();
  assert.deepEqual(calls.at(-1), {
    path: '/notify/rules',
    body: { rule: 'proxy-secret-leak', workspace: '/work/prod', notify: false },
  });
  assert.equal(refreshed, 1);

  await panel.removeScope('keychain-access', '/work/a');
  assert.deepEqual(calls.at(-1), {
    path: '/notify/rules',
    body: { rule: 'keychain-access', workspace: '/work/a', notify: null },
  });

  // Change event on #notify-pop updates rule override via POST /notify/rules.
  await notifyPop.listeners.change({
    target: {
      closest(sel) {
        return sel === 'select[data-notify-rule]'
          ? { dataset: { notifyRule: 'tcc-tamper' }, value: 'always' }
          : null;
      },
    },
  });
  assert.deepEqual(calls.at(-1), {
    path: '/notify/rules',
    body: { rule: 'tcc-tamper', notify: true },
  });

  // Blank workspace path refuses request with informational toast.
  pathInput.value = '   ';
  const before = calls.length;
  await panel.addScope();
  assert.equal(calls.length, before);
  assert.equal(toasts.at(-1).type, 'info');
});
