import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

function install(ctx, file, factory, methods) {
  const moduleContext = vm.createContext({ URLSearchParams });
  vm.runInContext(readFileSync(new URL('../../../daemon/internal/api/web_dist/' + file, import.meta.url), 'utf8'), moduleContext);
  const module = moduleContext[factory]({ store: ctx.telemetryStore, state: ctx, actions: ctx });
  for (const method of methods) ctx[method] = module[method];
  return module;
}
function response(body, status = 200) {
  return { status, ok: status === 200, json: async () => body,
    clone: () => ({ json: async () => status === 403 ? { error: 'console token required' } : body }) };
}
function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}
function fixture(fetch) {
  const requests = [], renders = [], connections = [], failures = [], retries = [];
  let stops = 0, ended = 0;
  const ctx = {
    window: { SA: {} }, URLSearchParams,
    sessionEnded: false, SS_TOKEN_KEY: 'fixture', consoleToken: 'fixture', cancelDialog: null,
    protectionContext: null, protectionContextGeneration: 0,
    resetPolicyState() { ctx.policyReset = true; },
    pendingConsoleContext: null, handoffGeneration: 0, openConsoleContext: async () => {},
    sessionWorkbench: { invalidate() { ctx.workbenchInvalidated = true; } },
    reviewResult: null, reviewResultSeq: 0, drawerReviewResult: null, drawerMode: null, closeDrawer() {},
    resetPolicyState() { ctx.policyReset = true; },
    historyScopes: { flags: null, events: null }, timelineSession: null,
    reviewCursor: '', sinceParam: () => '',
    filters: { flags: { agent: 'all', rule: 'all', minsev: 'all', since: 'all' }, events: { kind: 'all', since: 'all' } },
    sessionStorage: { removeItem() {} },
    liveUpdates: { stop: () => stops++ }, sparkTimer: 1,
    clearInterval() {}, clearTimeout() {},
    setTimeout: fn => { retries.push(fn); return 2; },
    showSessionEnded: () => ended++,
    apiFetch: path => { requests.push(path); return fetch(path); },
    telemetryData: { status: { uptime: 'prior' }, flags: [], events: [], guardPending: [{ id: 'prior' }], costs: { refreshing: true } },
    failedEndpoints: new Set(), noteEndpointFailure: key => failures.push(key),
    parseUptimeSec: () => 1, showToast() {}, resetEventFreshness() {},
    renderReportHealth() {}, renderSnapshotHealth() {}, loadSpend() {}, sparkIngestEvents() {}, reconcileRetriage() {},
    isFlagsFiltered: () => false, isEventsFiltered: () => false, homeGroupOpen: () => false,
    flagsQuery: () => '/flags?fixture', eventsQuery: () => '/events?fixture',
    setConnState: state => connections.push(state),
    booted: true, PANELS: [['flags'], ['notify'], ['resources'], ['audit']], SLOW_ONLY: new Set(['resources', 'audit']),
    markDirty: (...panels) => renders.push(panels), renderAll: () => renders.push('all'),
    fillFamilyDrawer() {}, renderNow: panels => renders.push(panels),
    spendDayGen: 0, resetSpendDay() {}, spendGen: 0, spendPollTimer: 2, spendPolls: 0, SPEND_POLLS: 30, SPEND_POLL_MS: 2000,
    spendCardPath: () => '/costs?card'
  };
  vm.createContext(ctx);
  vm.runInContext(readFileSync(new URL('../../../daemon/internal/api/web_dist/telemetry-store.js', import.meta.url), 'utf8'), ctx);
  ctx.telemetryStore = ctx.createTelemetryStore(ctx.telemetryData);
  vm.runInContext(readFileSync(new URL('../../../daemon/internal/api/web_dist/event-history.js', import.meta.url), 'utf8'), ctx);
  ctx.eventHistoryPage = ctx.createEventHistoryPage();
  const authContext = vm.createContext({ AbortController, DOMException, Headers, setTimeout, clearTimeout });
  vm.runInContext(readFileSync(new URL('../../../daemon/internal/api/web_dist/console-auth.js', import.meta.url), 'utf8'), authContext);
  ctx.consoleAuth = authContext.createConsoleAuth({ token: 'fixture', fetchImpl: ctx.apiFetch, onRejected: () => ctx.endSession() });
  ctx.apiFetch = ctx.consoleAuth.fetch;
  vm.runInContext(readFileSync(new URL('../../../daemon/internal/api/web_dist/report-health.js', import.meta.url), 'utf8'), ctx);
  vm.runInContext(readFileSync(new URL('../../../daemon/internal/api/web_dist/telemetry-validation.js', import.meta.url), 'utf8'), ctx);
  ctx.reportHealth = ctx.createConsoleReportHealth();
  const lifecycle = install(ctx, 'console-lifecycle.js', 'createConsoleLifecycle', ['endSession', 'clearProtectionContext', 'reportSucceeded', 'reportFailed']);
  ctx.window.viewEgressExpectation = ctx.viewEgressExpectation = lifecycle.viewEgressExpectation;
  install(ctx, 'history-controller.js', 'createHistoryController', ['eventsHistoryScope', 'syncHistoryViews']);
  install(ctx, 'telemetry-refresh.js', 'createTelemetryRefresh', ['fetchTelemetry']);
  return { ctx, requests, renders, connections, failures, retries, stops: () => stops, ended: () => ended };
}
const snapshot = () => response({ status: { uptime: 'new' }, flags: [], events: [] });

test('session expiry clears review feedback and closes its evidence or permissions drawer', () => {
  for (const mode of ['review-result', 'permissions']) {
    const f = fixture(async () => snapshot());
    f.ctx.reviewResult = { receipt: { id: 'prior-session' } };
    f.ctx.drawerReviewResult = f.ctx.reviewResult;
    f.ctx.drawerMode = mode;
    let closed = 0;
    f.ctx.closeDrawer = () => closed++;
    f.ctx.endSession();
    assert.equal(f.ctx.reviewResult, null);
    assert.equal(f.ctx.drawerReviewResult, null);
    assert.equal(f.ctx.reviewResultSeq, 1);
    assert.equal(closed, 1);
    assert.equal(f.ctx.sessionEnded, true);
    assert.equal(f.ctx.policyReset, true);
  }
});

test('snapshot recovery clears its failure only after the replacement data is published', async () => {
  const guard = deferred();
  const f = fixture(path => path === '/snapshot' ? Promise.resolve(snapshot()) : guard.promise);
  f.ctx.reportHealth.success('snapshot');
  f.ctx.reportHealth.failure('snapshot', 'HTTP 503');
  const prior = f.ctx.telemetryData.status;
  const read = f.ctx.fetchTelemetry({ slow: false });
  await new Promise(setImmediate);
  assert.equal(f.ctx.telemetryData.status, prior);
  assert.equal(f.ctx.telemetryStore.lastSnapshotAt, 0);
  assert.equal(f.ctx.reportHealth.failures(['snapshot'])[0].error, 'HTTP 503');
  guard.resolve(response([]));
  await read;
  assert.equal(f.ctx.telemetryData.status.uptime, 'new');
  assert.ok(f.ctx.telemetryStore.lastSnapshotAt > 0);
  assert.equal(f.ctx.reportHealth.failures(['snapshot']).length, 0);
});

test('failed or foreign page navigation retains rows and only a successful page advances the cursor', async () => {
  let mode = 'first';
  const f = fixture(async path => path === '/snapshot' ? snapshot() : path.startsWith('/events?')
    ? mode === 'failed' ? response({}, 503) : response({ session_id: mode === 'foreign' ? 'b' : 'a',
      rows: [{ id: mode === 'first' ? '3' : '2', event: { session_id: mode === 'foreign' ? 'b' : 'a', kind: 0 } }],
      has_earlier: true, next_cursor: mode === 'first' ? 'older' : 'oldest' }) : response([]));
  f.ctx.timelineSession = 'a'; f.ctx.isEventsFiltered = () => true;
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.eventsView[0].record_id, '3');
  for (mode of ['failed', 'foreign']) {
    assert.equal(f.ctx.requestEventHistoryPage(f.ctx.eventHistoryPage, 'earlier'), true);
    await f.ctx.fetchTelemetry({ slow: false });
    assert.equal(f.ctx.telemetryData.eventsView[0].record_id, '3');
    assert.equal(f.ctx.eventHistoryPage.cursor, '');
    assert.match(f.ctx.eventHistoryPage.error, /current page is retained/);
    assert.equal(f.ctx.reportHealth.failures(['events'])[0].state, 'stale');
  }
  mode = 'earlier'; f.ctx.requestEventHistoryPage(f.ctx.eventHistoryPage, 'earlier');
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.eventsView[0].record_id, '2');
  assert.equal(f.ctx.eventHistoryPage.cursor, 'older');
  assert.equal(f.ctx.reportHealth.failures(['events']).length, 0);
});

test('record handoff waits for valid telemetry and opens once', async () => {
  let available = false;
  const f = fixture(async path => path === '/snapshot' ? (available ? snapshot() : response({}, 503)) : response([]));
  const target = { route: 'sessions', session: 'durable', flag: 'specific' };
  f.ctx.pendingConsoleContext = target;
  const opened = [];
  f.ctx.openConsoleContext = async (context, generation) => opened.push([context, generation]);
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(opened.length, 0);
  assert.equal(f.ctx.pendingConsoleContext, target);
  available = true;
  f.ctx.handoffGeneration = 2;
  await f.ctx.fetchTelemetry({ slow: false });
  await f.ctx.fetchTelemetry({ slow: false });
  assert.deepEqual(opened, [[target, 2]]);
  assert.equal(f.ctx.pendingConsoleContext, null);
});

test('a late session Events response cannot populate a different scope without a new fetch generation', async () => {
  const pending = deferred();
  const f = fixture(path => path === '/snapshot' ? Promise.resolve(snapshot())
    : path.startsWith('/events?') ? pending.promise : Promise.resolve(response([])));
  f.ctx.timelineSession = 'a';
  f.ctx.isEventsFiltered = () => true;
  const read = f.ctx.fetchTelemetry({ slow: false });
  while (!f.requests.some(path => path.startsWith('/events?'))) await new Promise(resolve => setImmediate(resolve));
  f.ctx.timelineSession = 'b';
  f.ctx.syncHistoryViews();
  pending.resolve(response([{ kind: 0, ts: '2026-10-08T12:00:00Z', session_id: 'a', path: '/workspace/a.go' }]));
  await read;
  assert.equal(f.ctx.telemetryData.eventsView, null);
});

test('superseded telemetry cannot consume a newer record handoff', async () => {
  const old = deferred();
  let first = true;
  const f = fixture(async path => path === '/snapshot' ? (first ? (first = false, old.promise) : snapshot()) : response([]));
  f.ctx.pendingConsoleContext = { session: 'old' };
  const opened = [];
  f.ctx.openConsoleContext = async context => opened.push(context.session);
  const pending = f.ctx.fetchTelemetry({ slow: false });
  f.ctx.pendingConsoleContext = { session: 'new' };
  await f.ctx.fetchTelemetry({ slow: false });
  old.resolve(snapshot());
  await pending;
  assert.deepEqual(opened, ['new']);
});

test('paginated reviews refresh without replacing the resource response', async () => {
  const resources = {host:{total_memory_bytes:123},sessions:[]};
  const page = {reviews:[],degraded:false};
  const f = fixture(async path => path === '/snapshot' ? snapshot() : path === '/resources' ? response(resources)
    : path.startsWith('/reviews?') ? response(page) : response([]));
  f.ctx.reviewCursor = 'cursor';
  await f.ctx.fetchTelemetry({slow:true});
  assert.deepEqual(f.ctx.telemetryData.resources,resources);
  assert.deepEqual(f.ctx.telemetryData.reviews,page);
});

test('open finding history loads reviewed exposure independently of the pending snapshot', async () => {
  const reviewed = { id: 'reviewed', acknowledged: true, explain: { assessment: { risk: 'critical', residual_risk: 'model-exposure', review_state: 'reviewed' } } };
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : path.startsWith('/flags?') ? response([reviewed]) : response([]));
  f.ctx.homeGroupOpen = group => group === 'findings';
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.flagsView[0]?.id, 'reviewed');
  assert.equal(f.ctx.telemetryData.flagsView[0]?.explain.assessment.residual_risk, 'model-exposure');
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.flagsView[0]?.id, 'reviewed', 'snapshot refresh must not replace history with the pending-only list');
});

// Literal shapes from the GET handlers, not generated by the validator.
const slowReports = [
  { key: 'resources', path: '/resources', field: 'resources', good: { sessions: [{ key: 'saved', samples: [] }] }, bad: { sessions: {} }, empty: { sessions: [] } },
  { key: 'fleet', path: '/fleet', field: 'fleet', good: { hostname: 'saved', agents: [] }, bad: [null], empty: [] },
  { key: 'audit', path: '/audit?limit=50', field: 'audit', good: [{ action: 'saved' }], bad: {}, empty: [] },
  { key: 'firewall sources', path: '/firewall/sources', field: 'sources', good: [{ source: '/saved' }], bad: {}, empty: [] },
  { key: 'activity rollup', path: '/stats/rollup?hours=168', field: 'rollup', good: [{ agent: 'saved' }], bad: [null], empty: [] },
  { key: 'uninspected egress', path: '/egress/uninspected?hours=24&limit=200', field: 'uninspected', good: [{ host: 'saved.example' }], bad: {}, empty: [] },
  { key: 'notification rules', path: '/notify/rules', field: 'notifyCfg', good: { overrides: { saved: true }, scopes: [] }, bad: { scopes: {} }, empty: { overrides: {}, scopes: [] } },
  { key: 'allowlist', path: '/allowlist', field: 'allowlist', good: [{ agent: 'saved', host: 'saved.example' }], bad: [null], empty: [] },
  { key: 'resource episodes', path: '/resources/episodes', field: 'episodes', good: [{ session: { key: 'saved' } }], bad: {}, empty: [] },
  { key: 'recurring egress', path: '/egress/episodes', field: 'egressEpisodes', good: { episodes: [{ id: 'saved', observed: {} }] }, bad: { episodes: {} }, empty: { episodes: [] } },
  { key: 'expected egress', path: '/expected-egress', field: 'expectedEgress', good: { rules: [{ id: 'saved' }] }, bad: { rules: {} }, empty: { rules: [] } },
];

for (const report of slowReports) {
  test(`malformed ${report.key} preserves last-good data until a valid empty response recovers`, async () => {
    let mode = 'good';
    const f = fixture(async path => {
      if (path === '/snapshot') return snapshot();
      if (path === '/guard/pending') return response([]);
      const selected = slowReports.find(row => row.path === path);
      return response(selected === report ? report[mode] : selected.empty);
    });
    await f.ctx.fetchTelemetry();
    const saved = f.ctx.telemetryData[report.field];
    mode = 'bad';
    await assert.doesNotReject(f.ctx.fetchTelemetry());
    assert.equal(f.ctx.telemetryData[report.field], saved);
    const failures = f.ctx.reportHealth.failures([report.key]);
    assert.equal(failures[0]?.state, 'stale');
    assert.equal(failures[0]?.error, 'Invalid response');
    assert.equal(f.ctx.telemetryData.connected, true);
    assert.equal(f.ctx.reportHealth.failures(slowReports.filter(row => row !== report).map(row => row.key)).length, 0);
    mode = 'empty';
    await f.ctx.fetchTelemetry();
    assert.equal(f.ctx.reportHealth.failures([report.key]).length, 0);
    assert.deepEqual(f.ctx.telemetryData[report.field], report.empty.episodes || report.empty.rules || report.empty);
  });
}

test('first-load malformed slow report is unavailable while healthy sibling reports publish', async () => {
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : path === '/guard/pending' ? response([])
    : path === '/resources' ? response({ control: { pending: {} } })
    : response(slowReports.find(row => row.path === path).good));
  await f.ctx.fetchTelemetry();
  assert.equal(f.ctx.telemetryData.resources, undefined);
  assert.equal(f.ctx.reportHealth.failures(['resources'])[0]?.state, 'unavailable');
  assert.equal(f.ctx.telemetryData.audit[0].action, 'saved');
  assert.equal(f.ctx.telemetryData.connected, true);
});

test('a guard endpoint 403 ends the session even when the snapshot succeeds', async () => {
  const f = fixture(async path => path === '/snapshot' ? snapshot() : response(null, 403));
  const prior = f.ctx.telemetryData.status;
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.sessionEnded, true);
  assert.equal(f.stops(), 1);
  assert.equal(f.ended(), 1);
  assert.equal(f.ctx.workbenchInvalidated, true);
  assert.equal(f.ctx.telemetryData.status, prior);
  assert.equal(f.renders.length, 0);
});

test('authentication failure ends the session before a slower sibling request returns', async () => {
  const waiting = deferred();
  const f = fixture(path => path === '/snapshot' ? waiting.promise : Promise.resolve(response(null, 403)));
  const refresh = f.ctx.fetchTelemetry({ slow: false });
  await new Promise(setImmediate);
  try {
    assert.equal(f.ctx.sessionEnded, true);
    assert.equal(f.stops(), 1);
  } finally {
    waiting.resolve(snapshot());
    await refresh;
  }
});

test('an overlapping refresh cannot publish its response after session expiry', async () => {
  const oldSnapshot = deferred(), oldGuard = deferred();
  let calls = 0;
  const f = fixture(path => {
    if (++calls <= 2) return path === '/snapshot' ? oldSnapshot.promise : oldGuard.promise;
    return Promise.resolve(path === '/snapshot' ? response(null, 403) : response([]));
  });
  const prior = f.ctx.telemetryData.status;
  const old = f.ctx.fetchTelemetry({ slow: false });
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.sessionEnded, true);
  const renderCount = f.renders.length, connectionCount = f.connections.length;
  oldSnapshot.resolve(snapshot());
  oldGuard.resolve(response([{ id: 'late' }]));
  await old;
  assert.equal(f.ctx.telemetryData.status, prior);
  assert.equal(f.ctx.telemetryData.guardPending[0].id, 'prior');
  assert.equal(f.renders.length, renderCount);
  assert.equal(f.connections.length, connectionCount);
  assert.equal(f.stops(), 1);
});

test('a slow telemetry endpoint 403 also ends the session', async () => {
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : path.startsWith('/audit?') ? response(null, 403) : response([]));
  await f.ctx.fetchTelemetry();
  assert.equal(f.ctx.sessionEnded, true);
  assert.equal(f.stops(), 1);
  assert.equal(f.connections.length, 0);
  assert.equal(f.renders.length, 0);
});

test('filtered history authentication failure prevents the next history request', async () => {
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : path.startsWith('/flags?') ? response(null, 403) : response([]));
  f.ctx.isFlagsFiltered = f.ctx.isEventsFiltered = () => true;
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.sessionEnded, true);
  assert.equal(f.requests.includes('/events?fixture'), false);
  assert.equal(f.connections.length, 0);
});

function enableSpend(f) {
  install(f.ctx, 'spend-controller.js', 'createSpendController', ['loadSpend', 'resetSpendDay', 'loadSpendDay', 'selectSpendDay']);
}

const spendReports = [
  { key: 'spend', path: '/costs?since=24h&by=repo&cached=1', field: 'costs',
    good: { total: { calls: 2, cost_usd: 12 }, rows: [{ key: 'saved', calls: 2, cost_usd: 12 }] },
    bad: { total: [] }, empty: { total: { calls: 0, cost_usd: 0 }, rows: [] } },
  { key: 'spend card', path: '/costs?card', field: 'costsCard',
    good: { total: { calls: 2, cost_usd: 12 }, rows: [{ key: 'saved', calls: 2, cost_usd: 12 }] },
    bad: { total: { calls: 0, cost_usd: 0 }, rows: [null] }, empty: { total: { calls: 0, cost_usd: 0 }, rows: [] } },
  { key: 'spend plans', path: '/costs/plans', field: 'costPlans',
    good: { plans: [{ home: 'saved', windows: [{ used_percent: 25, window_minutes: 300 }] }] },
    bad: { plans: [{ windows: [null] }] }, empty: { plans: [] } },
];
for (const report of spendReports) {
  test(`malformed ${report.key} retains last-good results until valid empty recovery`, async () => {
    let mode = 'good';
    const f = fixture(async path => {
      const selected = spendReports.find(row => row.path === path);
      return response(selected === report ? report[mode] : selected.empty);
    });
    enableSpend(f);
    await f.ctx.loadSpend(false);
    const saved = f.ctx.telemetryData[report.field];
    mode = 'bad';
    await assert.doesNotReject(f.ctx.loadSpend(false));
    assert.equal(f.ctx.telemetryData[report.field], saved);
    const failed = f.ctx.reportHealth.failures([report.key])[0];
    assert.equal(failed?.state, 'stale');
    assert.equal(failed?.error, 'Invalid response');
    assert.equal(f.ctx.reportHealth.failures(spendReports.filter(row => row !== report).map(row => row.key)).length, 0);
    mode = 'empty';
    await f.ctx.loadSpend(false);
    assert.deepEqual(f.ctx.telemetryData[report.field], report.empty);
    assert.equal(f.ctx.reportHealth.failures([report.key]).length, 0);
    assert.equal(f.retries.length, 1, 'failed refresh schedules one bounded retry before valid recovery');
  });
}

test('first-load malformed spend reports remain unavailable while a bounded retry is scheduled', async () => {
  const f = fixture(async path => response(path === '/costs/plans' ? [] : { total: 'bad', refreshing: true }));
  enableSpend(f);
  f.ctx.telemetryData.costs = null;
  await f.ctx.loadSpend(false);
  for (const report of spendReports) {
    assert.equal(f.ctx.reportHealth.failures([report.key])[0]?.state, 'unavailable');
    assert.ok(f.ctx.telemetryData[report.field] == null);
  }
  assert.equal(f.retries.length, 1);
  assert.equal(f.ctx.telemetryData.spendRefresh.delayed, true);
});

test('valid refreshing spend cache retains its bounded retry cadence', async () => {
  const f = fixture(async path => response(path === '/costs/plans' ? { plans: [] }
    : { total: { calls: 1, cost_usd: 1 }, rows: null, refreshing: true }));
  enableSpend(f);
  await f.ctx.loadSpend(false);
  assert.equal(f.ctx.telemetryData.costs.total.cost_usd, 1);
  assert.equal(f.ctx.spendPolls, 1);
  assert.equal(f.retries.length, 1);
  assert.equal(f.ctx.reportHealth.failures(['spend', 'spend card', 'spend plans']).length, 0);
});

test('spend responses arriving after shutdown cannot render or arm another retry', async () => {
  const waiting = deferred();
  const f = fixture(() => waiting.promise);
  enableSpend(f);
  const prior = f.ctx.telemetryData.costs;
  const load = f.ctx.loadSpend(false);
  const rendersBeforeShutdown = f.renders.length;
  f.ctx.endSession();
  waiting.resolve(response({ refreshing: true, total: 99 }));
  await load;
  assert.equal(f.ctx.telemetryData.costs, prior);
  assert.equal(f.renders.length, rendersBeforeShutdown);
  assert.equal(f.retries.length, 0);
});

test('a spend endpoint 403 ends the session without waiting for snapshot polling', async () => {
  const f = fixture(async () => response(null, 403));
  enableSpend(f);
  await f.ctx.loadSpend(false);
  assert.equal(f.ctx.sessionEnded, true);
  assert.equal(f.stops(), 1);
  assert.equal(f.retries.length, 0);
});

test('ordinary endpoint failure retains prior data without ending the session', async () => {
  const f = fixture(async path => path === '/snapshot' ? snapshot() : response(null, 503));
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.sessionEnded, false);
  assert.equal(f.ctx.telemetryData.guardPending[0].id, 'prior');
  assert.deepEqual(f.failures, ['guard decisions']);
  assert.deepEqual(f.connections, ['ok']);
});

test('an older full refresh cannot replace fast state but still supplies its slow reports', async () => {
  const oldSnapshot = deferred(), oldResources = deferred();
  let snapshotReads = 0, guardReads = 0;
  const f = fixture(path => {
    if (path === '/snapshot') return ++snapshotReads === 1 ? oldSnapshot.promise : Promise.resolve(snapshot());
    if (path === '/guard/pending') return Promise.resolve(response([{ id: ++guardReads === 1 ? 'old' : 'new' }]));
    if (path === '/resources') return oldResources.promise;
    return Promise.resolve(response(path.startsWith('/audit?') ? [{ id: 'slow-report' }] : []));
  });
  const old = f.ctx.fetchTelemetry();
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.status.uptime, 'new', 'fast guard refresh cannot wait for resources');
  oldSnapshot.resolve(response({ status: { uptime: 'old' }, flags: [{ id: 'old' }], events: [] }));
  oldResources.resolve(response({ host: { state: 'fresh-slow' } }));
  await old;
  assert.equal(f.ctx.telemetryData.status.uptime, 'new');
  assert.equal(f.ctx.telemetryData.guardPending[0].id, 'new');
  assert.equal(f.ctx.telemetryData.flags.length, 0);
  assert.equal(f.ctx.telemetryData.resources.host.state, 'fresh-slow');
  assert.equal(f.ctx.telemetryData.audit[0].id, 'slow-report');
  assert.deepEqual(f.connections, ['ok']);
  assert.ok(f.renders.some(panels => panels.includes('resources') && panels.includes('audit')));
});

test('a newer full refresh owns slow reports even when an old report arrives last', async () => {
  const oldAudit = deferred(), auditStarted = deferred();
  let auditReads = 0;
  const f = fixture(path => {
    if (path === '/snapshot') return Promise.resolve(snapshot());
    if (path.startsWith('/audit?')) {
      if (++auditReads === 1) { auditStarted.resolve(); return oldAudit.promise; }
      return Promise.resolve(response([{ id: 'new' }]));
    }
    return Promise.resolve(response([]));
  });
  const old = f.ctx.fetchTelemetry();
  await auditStarted.promise;
  await f.ctx.fetchTelemetry();
  oldAudit.resolve(response([{ id: 'old' }]));
  await old;
  assert.equal(f.ctx.telemetryData.audit[0].id, 'new');
});

test('filtered results from an older refresh cannot replace the current history', async () => {
  const oldFlags = deferred(), flagsStarted = deferred();
  let flagReads = 0;
  const f = fixture(path => {
    if (path === '/snapshot') return Promise.resolve(snapshot());
    if (path.startsWith('/flags?')) {
      if (++flagReads === 1) { flagsStarted.resolve(); return oldFlags.promise; }
      return Promise.resolve(response([{ id: 'new' }]));
    }
    return Promise.resolve(response([]));
  });
  f.ctx.isFlagsFiltered = () => true;
  const old = f.ctx.fetchTelemetry({ slow: false });
  await flagsStarted.promise;
  await f.ctx.fetchTelemetry({ slow: false });
  oldFlags.resolve(response([{ id: 'old' }]));
  await old;
  assert.equal(f.ctx.telemetryData.flagsView[0].id, 'new');
});

test('an obsolete endpoint error cannot replace a newer successful connection', async () => {
  const oldSnapshot = deferred();
  let snapshots = 0;
  const f = fixture(path => path === '/snapshot'
    ? (++snapshots === 1 ? oldSnapshot.promise : Promise.resolve(snapshot()))
    : Promise.resolve(response([])));
  const old = f.ctx.fetchTelemetry({ slow: false });
  await f.ctx.fetchTelemetry({ slow: false });
  oldSnapshot.resolve(response(null, 503));
  await old;
  assert.equal(f.ctx.telemetryData.connected, true);
  assert.deepEqual(f.connections, ['ok']);
  assert.deepEqual(f.failures, []);
});

test('authentication rejection from an obsolete refresh remains terminal', async () => {
  const oldSnapshot = deferred();
  let snapshots = 0;
  const f = fixture(path => path === '/snapshot'
    ? (++snapshots === 1 ? oldSnapshot.promise : Promise.resolve(snapshot()))
    : Promise.resolve(response([])));
  const old = f.ctx.fetchTelemetry({ slow: false });
  await f.ctx.fetchTelemetry({ slow: false });
  oldSnapshot.resolve(response(null, 403));
  await old;
  assert.equal(f.ctx.sessionEnded, true);
  assert.equal(f.stops(), 1);
});


test('guard request failure is visible without discarding last-good decisions', async () => {
  let fail = false;
  const f = fixture(async path => {
    if (path === '/snapshot') return snapshot();
    if (fail) throw new Error('timeout');
    return response([{ id: 'saved' }]);
  });
  await f.ctx.fetchTelemetry({ slow: false });
  fail = true;
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.guardPending[0].id, 'saved');
  assert.equal(f.ctx.reportHealth.failures(['guard decisions'])[0].state, 'stale');
  assert.equal(f.ctx.telemetryData.connected, true);
});

test('first-load failure is unavailable and only valid JSON clears it', async () => {
  let mode = 'http';
  const f = fixture(async path => {
    if (path === '/snapshot') return snapshot();
    if (mode === 'http') return response(null, 503);
    if (mode === 'invalid') return { status: 200, ok: true, json: async () => { throw new SyntaxError('bad JSON'); } };
    if (mode === 'null') return response(null);
    return response([]);
  });
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.reportHealth.failures(['guard decisions'])[0].state, 'unavailable');
  mode = 'invalid';
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.reportHealth.failures(['guard decisions'])[0].state, 'unavailable');
  mode = 'null';
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.reportHealth.failures(['guard decisions']).length, 1);
  mode = 'good';
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.reportHealth.failures(['guard decisions']).length, 0);
  assert.equal(f.ctx.telemetryData.guardPending.length, 0);
});

test('late obsolete failures cannot make a newer successful report stale', async () => {
  const oldGuard = deferred();
  let guards = 0;
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : (++guards === 1 ? oldGuard.promise : response([])));
  const old = f.ctx.fetchTelemetry({ slow: false });
  await f.ctx.fetchTelemetry({ slow: false });
  oldGuard.resolve(response(null, 503));
  await old;
  assert.equal(f.ctx.reportHealth.failures(['guard decisions']).length, 0);
});

test('obsolete success cannot clear the current failure', async () => {
  const oldGuard = deferred();
  let guards = 0;
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : (++guards === 1 ? oldGuard.promise : response(null, 503)));
  const old = f.ctx.fetchTelemetry({ slow: false });
  await f.ctx.fetchTelemetry({ slow: false });
  oldGuard.resolve(response([]));
  await old;
  assert.equal(f.ctx.reportHealth.failures(['guard decisions'])[0].state, 'unavailable');
});

test('slow report failure remains visible through a healthy fast refresh', async () => {
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : path.startsWith('/audit?') ? response(null, 503) : response([]));
  await f.ctx.fetchTelemetry();
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.reportHealth.failures(['audit'])[0].state, 'unavailable');
  assert.equal(f.ctx.telemetryData.connected, true);
});


test('a failed refresh preserves the last-success timestamp in its notice', async () => {
  let clock = 100, fail = false;
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : fail ? response(null, 503) : response([]));
  f.ctx.reportHealth = f.ctx.createConsoleReportHealth({ now: () => clock });
  await f.ctx.fetchTelemetry({ slow: false });
  fail = true;
  clock = 200;
  await f.ctx.fetchTelemetry({ slow: false });
  const failures = f.ctx.reportHealth.failures(['guard decisions']);
  assert.equal(failures[0].lastSuccessAt, 100);
  assert.match(f.ctx.consoleReportHealthText(failures, ms => `time-${ms}`), /Stale.*time-100.*HTTP 503/);
});

test('an obsolete spend response cannot clear a newer spend failure', async () => {
  const old = deferred();
  let cardReads = 0;
  const f = fixture(async path => path === '/costs?card'
    ? (++cardReads === 1 ? old.promise : response(null, 503)) : response({}));
  enableSpend(f);
  const first = f.ctx.loadSpend(false);
  await f.ctx.loadSpend(false);
  old.resolve(response({ total: { cost_usd: 100 } }));
  await first;
  assert.equal(f.ctx.reportHealth.failures(['spend card'])[0].state, 'unavailable');
  assert.equal(f.ctx.telemetryData.costsCard, undefined);
});


test('a failed new spend view is unavailable instead of claiming old-view data is retained', async () => {
  const f = fixture(async () => response(null, 503));
  f.ctx.reportHealth.success('spend card');
  f.ctx.telemetryData.costsCard = { total: { cost_usd: 100 } };
  Object.assign(f.ctx, { spendBySel: { value: 'provider' }, spendSinceSel: { value: '7d' },
    SPEND_BY: ['repo', 'provider'], SPEND_SINCE: ['24h', '7d'] });
  f.ctx.document = { getElementById: id => id === 'spend-by' ? f.ctx.spendBySel : null };
  const overview = readFileSync(new URL('../../../daemon/internal/api/web_dist/tab-overview.js', import.meta.url), 'utf8');
  vm.runInContext(overview, f.ctx);
  install(f.ctx, 'spend-controller.js', 'createSpendController', ['onSpendView']).onSpendView();
  enableSpend(f);
  await f.ctx.loadSpend(false);
  assert.equal(f.ctx.telemetryData.costsCard, null);
  assert.equal(f.ctx.reportHealth.failures(['spend card'])[0].state, 'unavailable');
});


test('a malformed snapshot cannot partially replace the last-good status and findings', async () => {
  let bad = false;
  const f = fixture(async path => path === '/snapshot'
    ? response(bad ? { status: { uptime: 'corrupt' }, flags: { error: 'wrong shape' } }
      : { status: { uptime: 'good' }, flags: [{ id: 'saved' }], events: [] }) : response([]));
  await f.ctx.fetchTelemetry({ slow: false });
  bad = true;
  await assert.doesNotReject(f.ctx.fetchTelemetry({ slow: false }));
  assert.equal(f.ctx.telemetryData.status.uptime, 'good');
  assert.equal(f.ctx.telemetryData.flags[0].id, 'saved');
  assert.equal(f.ctx.reportHealth.failures(['snapshot'])[0].state, 'stale');
  assert.equal(f.ctx.telemetryData.connected, false);
  assert.equal(f.connections.at(-1), 'invalid-response');
});

for (const body of [{}, [], { status: [] }, { status: { uptime: 7 } },
  { status: { uptime: 'bad', agents: {} } }, { status: { uptime: 'bad', trees: [null] } },
  { status: { uptime: 'bad' }, events: [null] }, { status: { uptime: 'bad' }, sessions: {} },
  { status: { uptime: 'bad' }, posture: { items: {} } }]) {
  test(`invalid hot snapshot is unavailable and retains prior state: ${JSON.stringify(body)}`, async () => {
    const f = fixture(async path => path === '/snapshot' ? response(body) : response([]));
    await assert.doesNotReject(f.ctx.fetchTelemetry({ slow: false }));
    assert.equal(f.ctx.telemetryData.status.uptime, 'prior');
    assert.equal(f.ctx.reportHealth.failures(['snapshot'])[0].state, 'unavailable');
  });
}

test('malformed guard decisions preserve the pending decisions and warn independently', async () => {
  const f = fixture(async path => path === '/snapshot' ? snapshot() : response({ error: 'not a list' }));
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.guardPending[0].id, 'prior');
  assert.equal(f.ctx.reportHealth.failures(['guard decisions'])[0].state, 'unavailable');
  assert.equal(f.ctx.telemetryData.connected, true);
});

test('malformed filtered findings leave the selected view unavailable without discarding core findings', async () => {
  const f = fixture(async path => path === '/snapshot'
    ? response({ status: { uptime: 'good' }, flags: [{ id: 'saved' }], events: [] })
    : path.startsWith('/flags?') ? response([null]) : response([]));
  f.ctx.isFlagsFiltered = () => true;
  await assert.doesNotReject(f.ctx.fetchTelemetry({ slow: false }));
  assert.equal(f.ctx.telemetryData.flagsView, null);
  assert.equal(f.ctx.telemetryData.flags[0].id, 'saved');
  assert.equal(f.ctx.reportHealth.failures(['flags'])[0].state, 'unavailable');
});

test('a valid snapshot recovers after rejection and accepts absent or null optional fields', async () => {
  let bad = true;
  const f = fixture(async path => path === '/snapshot'
    ? response(bad ? { status: { uptime: 'bad' }, flags: {} }
      : { status: { uptime: 'good', agents: null, future_field: { enabled: true } }, flags: [], events: null }) : response([]));
  await assert.doesNotReject(f.ctx.fetchTelemetry({ slow: false }));
  bad = false;
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.status.uptime, 'good');
  assert.equal(f.ctx.reportHealth.failures(['snapshot']).length, 0);
  assert.equal(f.ctx.telemetryData.connected, true);
});


test('guard rows without usable decision IDs cannot replace actionable pending decisions', async () => {
  for (const rows of [[null], [{}], [{ id: '' }], [{ id: 5 }]]) {
    const f = fixture(async path => path === '/snapshot' ? snapshot() : response(rows));
    await f.ctx.fetchTelemetry({ slow: false });
    assert.equal(f.ctx.telemetryData.guardPending[0].id, 'prior');
    assert.equal(f.ctx.reportHealth.failures(['guard decisions'])[0].state, 'unavailable');
  }
});

test('malformed filtered events leave the selected view unavailable and retain core events', async () => {
  const f = fixture(async path => path === '/snapshot'
    ? response({ status: { uptime: 'good' }, flags: [], events: [{ kind: 8, ts: '2026-10-05T00:00:00Z', pid: 1 }] })
    : path.startsWith('/events?') ? response({ error: 'not a list' }) : response([]));
  f.ctx.isEventsFiltered = () => true;
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.eventsView, null);
  assert.equal(f.ctx.telemetryData.events[0].kind, 8);
  assert.equal(f.ctx.reportHealth.failures(['events'])[0].state, 'unavailable');
  assert.equal(f.ctx.telemetryData.connected, true);
});


for (const kind of ['flags', 'events']) {
  test(`failed ${kind} refresh preserves last-good results for the active filter`, async () => {
    let fail = false;
    const f = fixture(async path => path === '/snapshot'
      ? response({ status: { uptime: 'good' }, flags: [{ id: 'broad' }], events: [{ kind: 5, pid: 2 }] })
      : path.startsWith('/' + kind + '?') ? fail ? response(null, 503) : response([{ id: 'filtered', kind: 8, pid: 1 }]) : response([]));
    f.ctx[kind === 'flags' ? 'isFlagsFiltered' : 'isEventsFiltered'] = () => true;
    await f.ctx.fetchTelemetry({ slow: false });
    fail = true;
    await f.ctx.fetchTelemetry({ slow: false });
    assert.equal(f.ctx.telemetryData[kind + 'View'][0].id, 'filtered');
    assert.equal(f.ctx.reportHealth.failures([kind])[0].state, 'stale');
    assert.equal(f.ctx.telemetryData.connected, true);
  });

  test(`changing ${kind} filters clears foreign results before the new request completes`, async () => {
    const pending = deferred();
    let changed = false;
    const f = fixture(async path => path === '/snapshot' ? snapshot()
      : path.startsWith('/' + kind + '?') ? changed ? pending.promise : response([{ id: 'old-query', kind: 8, pid: 1 }]) : response([]));
    f.ctx[kind === 'flags' ? 'isFlagsFiltered' : 'isEventsFiltered'] = () => true;
    await f.ctx.fetchTelemetry({ slow: false });
    changed = true;
    f.ctx.filters[kind][kind === 'flags' ? 'agent' : 'kind'] = kind === 'flags' ? 'codex' : '5';
    const next = f.ctx.fetchTelemetry({ slow: false });
    const clearedImmediately = f.ctx.telemetryData[kind + 'View'] === null;
    pending.resolve(response(null, 503));
    await next;
    assert.equal(clearedImmediately, true);
    assert.equal(f.ctx.telemetryData[kind + 'View'], null);
    assert.equal(f.ctx.reportHealth.failures([kind])[0].state, 'unavailable');
  });
}

test('relative-window URL timestamps do not invalidate last-good results for the same selected window', async () => {
  let reads = 0, queryClock = 0;
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : path.startsWith('/flags?') ? ++reads === 1 ? response([{ id: 'window-result' }]) : response(null, 503) : response([]));
  f.ctx.isFlagsFiltered = () => true;
  f.ctx.filters.flags.since = '1h';
  f.ctx.flagsQuery = () => '/flags?since=' + ++queryClock;
  await f.ctx.fetchTelemetry({ slow: false });
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(queryClock, 2);
  assert.equal(f.ctx.telemetryData.flagsView[0].id, 'window-result');
  assert.equal(f.ctx.reportHealth.failures(['flags'])[0].state, 'stale');
});

test('a successful empty filtered result recovers from an unavailable first load', async () => {
  let fail = true;
  const f = fixture(async path => path === '/snapshot' ? snapshot()
    : path.startsWith('/flags?') ? fail ? response(null, 503) : response([]) : response([]));
  f.ctx.isFlagsFiltered = () => true;
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.flagsView, null);
  fail = false;
  await f.ctx.fetchTelemetry({ slow: false });
  assert.equal(f.ctx.telemetryData.flagsView.length, 0);
  assert.equal(f.ctx.reportHealth.failures(['flags']).length, 0);
});

test('clearing a filter restores live results and rejects a late filtered result', async () => {
  const pending = deferred();
  const f = fixture(async path => path === '/snapshot'
    ? response({ status: { uptime: 'good' }, flags: [{ id: 'live' }], events: [] })
    : path.startsWith('/flags?') ? pending.promise : response([]));
  let filtered = true;
  f.ctx.isFlagsFiltered = () => filtered;
  const old = f.ctx.fetchTelemetry({ slow: false });
  await new Promise(setImmediate);
  filtered = false;
  await f.ctx.fetchTelemetry({ slow: false });
  pending.resolve(response([{ id: 'filtered' }]));
  await old;
  assert.equal(f.ctx.telemetryData.flagsView[0].id, 'live');
  assert.equal(f.ctx.reportHealth.failures(['flags']).length, 0);
});


test('changing a filter after applying a saved view updates the active query and search', () => {
  const f = fixture(async () => response([]));
  let change;
  const select = { value: 'all', addEventListener: (_event, fn) => { change = fn; } };
  const searchBox = { value: '' };
  const queries = [];
  const fetchOpts = [];
  let appliedSearch = '';
  let viewsClosed = 0;
  Object.assign(f.ctx, { window: {}, URLSearchParams, sinceParam: () => '',
    document: { getElementById: id => id === 'flags-agent' ? select : id === 'global-search' ? searchBox : null },
    loadViews: () => [{ name: 'saved', flags: { agent: 'claude' }, search: 'AWS-Key' }],
    closeViews() { viewsClosed++; },
    setGlobalSearch(v) { appliedSearch = String(v || '').trim().toLowerCase(); searchBox.value = v || ''; },
    syncFilterControls() { select.value = f.ctx.filters.flags.agent; }, suppressFresh() {},
    fetchTelemetry: opts => { fetchOpts.push(opts); queries.push(f.ctx.flagsQuery()); } });
  const history = install(f.ctx, 'history-controller.js', 'createHistoryController', ['flagsQuery', 'eventsQuery']);
  f.ctx.window.applyView = history.applyView;
  history.bindFilters();
  f.ctx.window.applyView('saved');
  assert.equal(viewsClosed, 1);
  assert.equal(searchBox.value, 'AWS-Key');
  assert.equal(appliedSearch, 'aws-key');
  assert.equal(fetchOpts.at(-1)?.slow, false);
  select.value = 'codex';
  change();
  assert.equal(fetchOpts.at(-1)?.slow, false);
  assert.match(queries.at(-1), /agent=codex/);
  assert.equal(f.ctx.filters.flags.agent, 'codex');
});

function enableDaySelection(f) {
  vm.runInContext(readFileSync(new URL('../../../daemon/internal/api/web_dist/lib.js', import.meta.url), 'utf8'), f.ctx);
  vm.runInContext(readFileSync(new URL('../../../daemon/internal/api/web_dist/tab-overview.js', import.meta.url), 'utf8'), f.ctx);
  install(f.ctx, 'spend-controller.js', 'createSpendController', ['resetSpendDay', 'loadSpendDay', 'selectSpendDay']);
  f.ctx.telemetryData.costsCard = { by: 'day', since: '2026-10-07T04:00:00.000Z', until: '2026-10-10T12:00:00.000Z', rows: [
    { key: '2026-10-08', calls: 2, cost_usd: 8 }, { key: '2026-10-09', calls: 3, cost_usd: 9 }] };
  f.ctx.telemetryData.costsCardTZ = -240;
}
function dayResponse(path, cost) {
  const q = new URLSearchParams(path.split('?')[1]);
  return response({ by: 'repo', since: q.get('since'), until: q.get('until'), total: { calls: 2, cost_usd: cost }, rows: [{ key: 'fixture-repo', calls: 2, cost_usd: cost }] });
}
for (const race of ['new selection', 'clear', 'auth replacement']) {
  test('delayed day response cannot publish after ' + race, async () => {
    const old = deferred();
    let oldPath;
    const f = fixture(path => { if (!oldPath) { oldPath = path; return old.promise; } return Promise.resolve(dayResponse(path, 9)); });
    enableDaySelection(f);
    f.ctx.selectSpendDay('2026-10-08');
    await new Promise(resolve => setImmediate(resolve));
    if (race === 'new selection') f.ctx.selectSpendDay('2026-10-09');
    else if (race === 'clear') f.ctx.resetSpendDay();
    else f.ctx.handoffGeneration++;
    old.resolve(dayResponse(oldPath, 8));
    await new Promise(resolve => setImmediate(resolve));
    if (race === 'new selection') {
      assert.equal(f.ctx.telemetryData.spendDay, '2026-10-09');
      assert.equal(f.ctx.telemetryData.spendDayReport.total.cost_usd, 9);
    } else assert.equal(f.ctx.telemetryData.spendDayReport, null);
    const q = new URLSearchParams(oldPath.split('?')[1]);
    assert.equal(q.get('since'), '2026-10-08T04:00:00.000Z');
    assert.equal(q.get('until'), '2026-10-09T04:00:00.000Z');
    assert.equal(q.get('tz'), '-240');
  });
}

test('a different-range report cannot claim to be the selected day and refresh retains selection', async () => {
  let wrong = true;
  const f = fixture(path => Promise.resolve(wrong ? response({by:'repo',since:'2026-10-07T04:00:00Z',until:'2026-10-10T12:00:00Z',total:{calls:8,cost_usd:50},rows:[]}) : dayResponse(path,8)));
  enableDaySelection(f);
  f.ctx.selectSpendDay('2026-10-08');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(f.ctx.telemetryData.spendDayReport, null);
  assert.match(f.ctx.telemetryData.spendDayRefresh.error, /does not match/);
  wrong = false;
  await f.ctx.loadSpendDay();
  assert.equal(f.ctx.telemetryData.spendDay, '2026-10-08');
  assert.equal(f.ctx.telemetryData.spendDayReport.total.cost_usd, 8);
});


function inspectionUI(f) {
  const ctx=f.ctx;
  ctx.telemetryData.expectedEgress=[];
  const targets=new Map();
  const target=id=>{
    if(!targets.has(id))targets.set(id,{dataset:{expectedEgressRule:id},focus(){ctx.document.activeElement=this;},scrollIntoView(){}});
    return targets.get(id);
  };
  const fallback={focus(){ctx.document.activeElement=this;},scrollIntoView(){}};
  const container={querySelectorAll:()=>ctx.telemetryData.expectedEgress.filter(rule=>!rule.revoked_at).map(rule=>target(rule.id)),querySelector:()=>fallback};
  ctx.document={activeElement:null,getElementById:()=>container};
  ctx.switchTab=()=>{};
}

test('a full refresh started before bounded expectation inspection cannot overwrite its newer exact rule', async()=>{
  const old=deferred(),started=deferred();let reads=0;
  const f=fixture(path=>{
    if(path==='/snapshot')return Promise.resolve(snapshot());
    if(path==='/expected-egress'){
      if(++reads===1){started.resolve();return old.promise;}
      return Promise.resolve(response({rules:[{id:'exact',rationale:'new direct read'}]}));
    }
    return Promise.resolve(response([]));
  });
  inspectionUI(f);
  const full=f.ctx.fetchTelemetry();await started.promise;
  await f.ctx.viewEgressExpectation('exact','origin');
  old.resolve(response({rules:[{id:'old'}]}));await full;
  assert.equal(reads,2,'one full-refresh read and one bounded missing-rule read');
  assert.equal(f.ctx.telemetryData.expectedEgress[0].id,'exact');
  assert.equal(f.ctx.telemetryData.expectedEgress[0].rationale,'new direct read');
  assert.equal(f.ctx.document.activeElement.dataset.expectedEgressRule,'exact');
});

test('a newer full refresh owns expectation data when an older bounded inspection read finishes last', async()=>{
  const old=deferred(),started=deferred();let reads=0;
  const f=fixture(path=>{
    if(path==='/snapshot')return Promise.resolve(snapshot());
    if(path==='/expected-egress'){
      if(++reads===1){started.resolve();return old.promise;}
      return Promise.resolve(response({rules:[{id:'exact',rationale:'fresh full refresh'}]}));
    }
    return Promise.resolve(response([]));
  });
  inspectionUI(f);
  const direct=f.ctx.viewEgressExpectation('exact','origin');await started.promise;
  await f.ctx.fetchTelemetry();
  old.resolve(response({rules:[{id:'obsolete'}]}));await direct;
  assert.equal(reads,2);
  assert.equal(f.ctx.telemetryData.expectedEgress[0].id,'exact');
  assert.equal(f.ctx.telemetryData.expectedEgress[0].rationale,'fresh full refresh');
  assert.equal(f.ctx.document.activeElement.dataset.expectedEgressRule,'exact');
});
