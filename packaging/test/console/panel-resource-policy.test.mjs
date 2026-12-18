import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const web = new URL('../../../daemon/internal/api/web_dist/', import.meta.url);
const readWeb = name => readFileSync(new URL(name, web), 'utf8');

function loadResourcePolicyPanel(runtime, deps) {
  const ctx = vm.createContext({
    document: {},
    window: {},
    URLSearchParams,
    harnessMeta: name => ({ key: name }),
  });
  vm.runInContext(readWeb('lib.js'), ctx, { filename: 'lib.js' });
  vm.runInContext(readWeb('panel-resource-policy.js'), ctx, { filename: 'panel-resource-policy.js' });
  return ctx.createResourcePolicyPanel(runtime, deps);
}

function makeFakeRow({ isDefault, fields, steps }) {
  const fieldEls = new Map(Object.entries(fields).map(([k, v]) => [k, { value: String(v) }]));
  const stepEls = steps.map(s => {
    const stepRow = {
      querySelector(sel) {
        if (sel === '[data-step-after]') return { value: String(s.after_seconds) };
        if (sel === '[data-step-nice]') return { value: String(s.nice ?? 10) };
        return null;
      },
    };
    return {
      dataset: { stepAction: s.action },
      closest(sel) { return sel === '.resource-policy-step' ? stepRow : null; },
    };
  });
  return {
    dataset: { policyDefault: isDefault ? 'true' : 'false' },
    querySelector(sel) {
      const m = sel.match(/^\[data-policy-field="([^"]+)"\]$/);
      return m ? (fieldEls.get(m[1]) || null) : null;
    },
    querySelectorAll(sel) {
      return sel === '[data-step-enabled]:checked' ? stepEls : [];
    },
  };
}

test('createResourcePolicyPanel normalizes snapshots, validates paths, gates terminate, and saves PUT payload', async () => {
  const calls = [];
  const toasts = [];
  let confirms = 0;
  let confirmResult = false;
  let refreshed = 0;
  let closed = 0;
  let mode = null;
  const saveBtn = { disabled: false, listeners: {}, addEventListener(ev, fn) { this.listeners[ev] = fn; } };
  const cancelBtn = { listeners: {}, addEventListener(ev, fn) { this.listeners[ev] = fn; } };
  const rows = [];
  const drawerBody = {
    innerHTML: '',
    querySelectorAll(sel) {
      if (sel === '[data-policy-row]') return rows;
      if (sel === '[data-policy-field="cwd_prefix"]') return [];
      return [];
    },
  };
  const drawerFoot = {
    querySelector(sel) {
      if (sel === '[data-action="policy-save"]') return saveBtn;
      if (sel === '[data-action="policy-cancel"]') return cancelBtn;
      return null;
    },
  };

  const telemetry = {
    resources: {
      control: {
        mode: 'observe',
        max_rss_bytes: 512 * 1024 * 1024,
        max_cpu_percent: 80,
        sustain_seconds: 15,
        cooldown_seconds: 60,
        interventions: [{ action: 'notify', after_seconds: 0 }],
        workspace_overrides: [
          {
            cwd_prefix: '/work/app',
            mode: 'prompt',
            max_rss_bytes: 1024 * 1024 * 1024,
            max_cpu_percent: 90,
            sustain_seconds: 30,
            cooldown_seconds: 120,
            interventions: [{ action: 'lower_priority', after_seconds: 15, nice: 12 }],
          },
        ],
      },
      sessions: [{ key: 'codex|/work/other', workspace: '/work/other' }],
    },
  };

  const panel = loadResourcePolicyPanel({
    drawer: {
      body: drawerBody,
      foot: drawerFoot,
      seq: () => 4,
      mode: () => mode,
      setMode: next => { mode = next; },
      open: () => {},
      close: () => { closed++; mode = null; },
    },
    apiFetch: async (path, init) => {
      calls.push({ path, init });
      return { ok: true, text: async () => '' };
    },
    showToast: (msg, type) => toasts.push({ msg, type }),
    confirm: async () => { confirms++; return confirmResult; },
    getTelemetryData: () => telemetry,
  }, {
    refreshTelemetry: () => { refreshed++; },
    getSelectedResourceKey: () => 'codex|/work/other',
  });

  panel.openEditor();
  assert.equal(mode, 'policy');
  assert.match(drawerBody.innerHTML, /value="512"/);
  assert.match(drawerBody.innerHTML, /value="\/work\/app"/);

  // Relative workspace override must be rejected without calling confirm or PUT.
  rows.splice(
    0,
    rows.length,
    makeFakeRow({
      isDefault: true,
      fields: { mode: 'observe', max_rss_mb: 512, max_cpu_percent: 80, sustain_seconds: 15, cooldown_seconds: 60 },
      steps: [{ action: 'notify', after_seconds: 0 }],
    }),
    makeFakeRow({
      isDefault: false,
      fields: { cwd_prefix: 'relative/repo', mode: 'terminate', max_rss_mb: 1024, max_cpu_percent: 90, sustain_seconds: 30, cooldown_seconds: 120 },
      steps: [{ action: 'lower_priority', after_seconds: 20, nice: 8 }],
    }),
  );
  await panel.savePolicy();
  assert.equal(confirms, 0);
  assert.equal(calls.length, 0);
  assert.deepEqual(toasts.at(-1), { msg: 'Workspace paths must be absolute.', type: 'danger' });

  // Terminate mode asks confirmation; declining aborts before PUT.
  rows[1] = makeFakeRow({
    isDefault: false,
    fields: { cwd_prefix: '/abs/repo', mode: 'terminate', max_rss_mb: 1024, max_cpu_percent: 90, sustain_seconds: 30, cooldown_seconds: 120 },
    steps: [{ action: 'lower_priority', after_seconds: 20, nice: 8 }],
  });
  await panel.savePolicy();
  assert.equal(confirms, 1);
  assert.equal(calls.length, 0);

  // Accepting confirmation issues PUT /resources/policy and closes drawer.
  confirmResult = true;
  await panel.savePolicy();
  assert.equal(confirms, 2);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, '/resources/policy');
  assert.equal(calls[0].init.method, 'PUT');
  const sent = JSON.parse(calls[0].init.body);
  assert.equal(sent.max_rss_mb, 512);
  assert.deepEqual(sent.workspace_overrides, [{
    cwd_prefix: '/abs/repo',
    mode: 'terminate',
    max_rss_mb: 1024,
    max_cpu_percent: 90,
    sustain_seconds: 30,
    cooldown_seconds: 120,
    interventions: [{ action: 'lower_priority', after_seconds: 20, nice: 8 }],
  }]);
  assert.equal(closed, 1);
  assert.equal(refreshed, 1);
  assert.equal(saveBtn.disabled, true);

  // Failed PUT keeps the drawer open and re-enables the save button in finally.
  panel.openEditor();
  saveBtn.disabled = false;
  panel.apiFail = true;
  rows[1] = makeFakeRow({
    isDefault: false,
    fields: { cwd_prefix: '/abs/repo', mode: 'observe', max_rss_mb: 1024, max_cpu_percent: 90, sustain_seconds: 30, cooldown_seconds: 120 },
    steps: [],
  });
  const panelFail = loadResourcePolicyPanel({
    drawer: {
      body: drawerBody,
      foot: drawerFoot,
      seq: () => 5,
      mode: () => mode,
      setMode: next => { mode = next; },
      open: () => {},
      close: () => { closed++; mode = null; },
    },
    apiFetch: async () => ({ ok: false, text: async () => 'bad budget' }),
    showToast: (msg, type) => toasts.push({ msg, type }),
    confirm: async () => true,
    getTelemetryData: () => telemetry,
  }, {});
  panelFail.openEditor();
  saveBtn.disabled = false;
  await panelFail.savePolicy();
  assert.equal(saveBtn.disabled, false);
  assert.equal(mode, 'policy');
  assert.deepEqual(toasts.at(-1), { msg: 'Resource policy save failed: bad budget', type: 'danger' });
});

test('createResourcePolicyPanel killOrphans confirms and reports partial failures cleanly', async () => {
  const calls = [];
  const toasts = [];
  let refreshed = 0;
  const telemetry = {
    status: {
      agents: [
        { pid: 101, name: 'codex', is_orphan: true, started_at: '2026-12-17T00:00:00Z' },
        { pid: 102, name: 'codex', is_orphan: false },
        { pid: 103, name: 'codex', is_orphan: true },
      ],
    },
  };
  const panel = loadResourcePolicyPanel({
    drawer: {},
    apiFetch: async (path, init) => {
      calls.push({ path, body: JSON.parse(init.body) });
      return { ok: calls.length === 1 };
    },
    showToast: (msg, type) => toasts.push({ msg, type }),
    confirm: async () => true,
    getTelemetryData: () => telemetry,
  }, {
    refreshTelemetry: () => { refreshed++; },
    harnessMeta: name => ({ key: name }),
  });

  await panel.killOrphans('codex');
  assert.deepEqual(calls, [
    { path: '/kill', body: { pid: 101, started_at: '2026-12-17T00:00:00Z' } },
    { path: '/kill', body: { pid: 103 } },
  ]);
  assert.equal(toasts.some(t => t.type === 'danger' && t.msg.includes('103')), true);
  assert.equal(toasts.at(-1).type, 'warning');
  assert.equal(refreshed, 1);
});
