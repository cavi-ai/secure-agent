import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const web = new URL('../../../daemon/internal/api/web_dist/', import.meta.url);
const lib = readFileSync(new URL('lib.js', web), 'utf8');
const app = readFileSync(new URL('app.js', web), 'utf8');

function loadOverview(policyState, telemetryData) {
  const el = { innerHTML: '' };
  const ctx = vm.createContext({
    window: { SA: {} },
    document: { getElementById: id => (id === 'policy-summary' ? el : null) },
    policyState,
    telemetryData,
  });
  vm.runInContext(lib, ctx, { filename: 'lib.js' });
  const start = app.indexOf('  function renderPolicyOverview() {');
  const end = app.indexOf('  window.revokeScope =', start);
  assert.ok(start >= 0 && end > start, 'renderPolicyOverview block found');
  vm.runInContext(app.slice(start, end), ctx, { filename: 'app.js' });
  return { ctx, el };
}

const parseTiles = markup => [...markup.matchAll(/<div class="policy-kpi"(?: data-state="([^"]*)")?><span>([^<]*)<\/span><strong>([^<]*)<\/strong><small>([^<]*)<\/small><\/div>/g)]
  .map(([, state, label, value, sub]) => ({ state: state || '', label, value, sub }));

test('renderPolicyOverview renders 4 grouped sentence-case KPI tiles with loaded counts', () => {
  const { ctx, el } = loadOverview(
    {
      scopes: [{ id: 's1' }, { id: 's2' }],
      pathAllows: [{ id: 'p1' }],
      guardRules: [{ id: 'g1' }, { id: 'g2' }],
      mutes: [{ id: 'm1' }],
      expected: [{ id: 'e1' }, { id: 'e2' }, { id: 'e3' }],
    },
    {
      status: {
        uninspected_egress: 4,
        firewall_stats: {
          vendor: { mode: 'block', blocked: 2, would_block: 1 },
          other: { mode: 'monitor', blocked: 0, would_block: 3 },
        },
      },
      expectedEgress: [{ id: 'x1' }, { id: 'x2' }, { id: 'x3', revoked_at: '2026-01-01T00:00:00Z' }],
      allowlist: [{ agent: 'claude', host: 'api.example.com' }],
    },
  );
  ctx.renderPolicyOverview();
  assert.equal(ctx.window.SA.renderPolicyOverview, ctx.renderPolicyOverview);
  assert.deepEqual(parseTiles(el.innerHTML), [
    { state: 'ok', label: 'Network', value: '2 expected', sub: '4 uninspected · 1 allowed' },
    { state: 'brand', label: 'Files &amp; permissions', value: '2', sub: '1 file exceptions' },
    { state: 'ok', label: 'Secrets &amp; firewall', value: '1 blocking', sub: '2 blocked · 4 monitor hits' },
    { state: '', label: 'Exceptions', value: '6', sub: '2 guard · 1 muted · 3 reads' },
  ]);
});

test('renderPolicyOverview shows em-dash for unloaded policy lists and warn for monitor-only firewall rules', () => {
  const { ctx, el } = loadOverview(
    { scopes: null, pathAllows: null, guardRules: null, mutes: null, expected: null },
    { status: { firewall_stats: { vendor: { mode: 'monitor', blocked: 0, would_block: 0 } } } },
  );
  ctx.renderPolicyOverview();
  assert.deepEqual(parseTiles(el.innerHTML), [
    { state: '', label: 'Network', value: '0 expected', sub: '0 uninspected · — allowed' },
    { state: '', label: 'Files &amp; permissions', value: '—', sub: '— file exceptions' },
    { state: 'warn', label: 'Secrets &amp; firewall', value: 'Monitor', sub: '1 rules' },
    { state: '', label: 'Exceptions', value: '—', sub: '— guard · — muted · — reads' },
  ]);
});

test('renderPolicyOverview distinguishes partial reports from loaded empty reports', () => {
  const policyState = { guardRules: [], mutes: null, expected: [{ id: 'e1' }] };
  const { ctx, el } = loadOverview(policyState, { allowlist: [] });
  ctx.renderPolicyOverview();
  let [network, , , exceptions] = parseTiles(el.innerHTML);
  assert.equal(network.sub, '0 uninspected · 0 allowed');
  assert.equal(exceptions.value, '—');
  assert.equal(exceptions.sub, '0 guard · — muted · 1 reads');

  Object.assign(policyState, { mutes: [], expected: [] });
  ctx.renderPolicyOverview();
  exceptions = parseTiles(el.innerHTML)[3];
  assert.equal(exceptions.value, '0');
});
