import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const assets = new URL('../../../daemon/internal/api/web_dist/', import.meta.url);
function render(status, posture = {}) {
  const nodes = new Map(['coverage-center', 'coverage-list', 'badge-coverage-count', 'coverage-title', 'monitoring-diagnostics', 'monitoring-diagnostic-list'].map(id => [id, {hidden: false, innerHTML: '', dataset: {}, textContent: ''}]));
  const ctx = {window: {SA: {t: {status, posture}}}, document: {getElementById: id => nodes.get(id)}};
  vm.createContext(ctx);
  for (const name of ['lib.js', 'session-layout.js', 'session-workbench.js', 'tab-findings.js']) vm.runInContext(readFileSync(new URL(name, assets), 'utf8'), ctx);
  ctx.renderCoverage();
  return nodes;
}

const harnesses = {proxy_enabled: false, coverage: {harnesses: [
  {name: 'codex', trace_supported: true, trace_last_seen: '2026-10-05T12:00:00Z', guard_supported: false},
  {name: '<unknown>', trace_supported: false, guard_supported: false},
]}};

test('session observations alone do not open the home warning panel', () => {
  const path = (state, last_seen = '') => ({supported: true, state, last_seen, detail: 'This session only'});
  const nodes = render({coverage: {sessions: [
    {session_id: 'a', harness: 'claude', workspace: '/work/observed', guard: path('observed', '2026-10-09T12:00:00Z'), trace: path('observed'), payload: path('off')},
    {session_id: 'b', harness: 'claude', workspace: '/work/<silent>', guard: path('not-observed'), trace: path('not-observed'), payload: path('off')},
  ]}});
  assert.equal(nodes.get('coverage-center').hidden, true);
});

test('the monitoring-gap panel stays hidden while harnesses exist but no gap does', () => {
  const nodes = render(harnesses, {coverage_count: 0, coverage_items: []});
  assert.equal(nodes.get('coverage-center').hidden, true);
});

test('coverage distinguishes harness capabilities and activity from payload inspection', () => {
  const nodes = render(harnesses, {coverage_count: 1, coverage_items: [{kind: 'collector_silent', title: 'Silent', detail: 'No events'}]});
  assert.equal(nodes.get('coverage-center').hidden, false);
  const html = nodes.get('monitoring-diagnostic-list').innerHTML;
  assert.match(html, /<details class="coverage-harness"[^>]*><summary>Per-agent coverage<\/summary>/);
  assert.match(html, /codex/);
  assert.match(html, /Trace: activity observed/);
  assert.match(html, /Guard: not supported/);
  assert.match(html, /Payload inspection is off/);
  assert.match(html, /&lt;unknown&gt;/);
  assert.doesNotMatch(html, /<unknown>/);
});

test('storage loss opens diagnostics instead of a hook setup instruction', () => {
  const nodes = render({}, {coverage_count: 1, coverage_items: [{kind: 'storage_loss', title: 'Evidence could not be saved', detail: 'One write failed'}]});
  const html = nodes.get('coverage-list').innerHTML;
  assert.match(html, /data-action="monitoring-diagnostics"/);
  assert.doesNotMatch(html, /Check Setup/);
});

test('loss warnings open diagnostics without sending the operator to permissions', () => {
  const nodes = render({}, {coverage_items: [
    {kind:'event_loss', id:'event-bus', title:'Telemetry was dropped'},
    {kind:'collector_silent', id:'eslogger', title:'File monitoring evidence was lost'},
  ]});
  const html = nodes.get('coverage-list').innerHTML;
  assert.equal((html.match(/data-action="monitoring-diagnostics"/g) || []).length, 2);
  assert.doesNotMatch(html, /Check Setup/);
});


test('observed hook receipts do not open the home warning panel', () => {
  const h={available:true,since:'2026-10-15T13:00:00Z',rejected:0,harnesses:[{harness:'codex',accepted:3,last_received_at:'2026-10-15T13:59:00Z'}]};
  const nodes=render({hook_ingestion:h},{coverage_count:0,coverage_items:[]});
  assert.equal(nodes.get('coverage-center').hidden,true);
  assert.equal(nodes.get('coverage-center').dataset.gap,'false');
  assert.equal(nodes.get('coverage-title').textContent,'Monitoring');
});

test('historical losses and disabled features stay outside home warnings', () => {
  const nodes=render({}, {coverage_count:0,coverage_items:[
    {kind:'storage_loss',title:'Earlier loss',monitoring_state:'historical'},
    {kind:'collector_disabled',title:'File monitoring off',monitoring_state:'disabled'},
  ]});
  assert.equal(nodes.get('coverage-center').hidden,true);
  assert.equal(nodes.get('coverage-center').dataset.gap,'false');
});

test('harness coverage status suffix and tooltip use singular and plural forms', () => {
  const ctx = { window: {} };
  vm.createContext(ctx);
  vm.runInContext(readFileSync(new URL('lib.js', assets), 'utf8'), ctx);
  assert.equal(ctx.harnessCoverageStatusSuffix(0, 1), ' — seeing 0/1 harness');
  assert.equal(ctx.harnessCoverageStatusSuffix(1, 1), ' — seeing 1/1 harness');
  assert.equal(ctx.harnessCoverageStatusSuffix(1, 2), ' — seeing 1/2 harnesses');
  assert.equal(
    ctx.harnessCoverageTitle(0, 1),
    'The daemon is running but seeing no harness activity — hooks may not be registered',
  );
  assert.equal(ctx.harnessCoverageTitle(1, 1), '1 of 1 running harness has attributed activity');
  assert.equal(ctx.harnessCoverageTitle(1, 2), '1 of 2 running harnesses have attributed activity');
});
