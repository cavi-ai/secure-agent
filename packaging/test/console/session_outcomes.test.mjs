import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const web = new URL('../../../daemon/internal/api/web_dist/', import.meta.url);
const ctx = { Date, window: { SA: {} } };
vm.createContext(ctx);
for (const file of ['lib.js', 'tab-overview.js', 'session-layout.js', 'session-workbench.js']) vm.runInContext(readFileSync(new URL(file, web), 'utf8'), ctx);
const at = '2026-10-09T12:00:00Z';
const evidence = Object.fromEntries(['reviews', 'interventions', 'incidents'].map(k => [k, { available: true, at_limit: false, limit: 100 }]));

function canonicalFollowUpData() {
  const sources = { ...structuredClone(evidence), guards: { available: true, at_limit: false, limit: 200 } };
  const review = id => ({ id, revision: 2, context: { rule: id }, decision: { action: 'acknowledge', revision: 1 }, evidence_available: true, evidence_flag_available: true, evidence_flag_id: id + '-flag' });
  const process = id => ({ id, kind: 'pause', requested_at: at, status: 'applied', verification: 'pending', limits: [] });
  const guard = id => ({ id, session_id: 'own', rule_id: 'credentials', verdict: 'allow', scope: 'exact', at, scope_ids: [id + '-scope'] });
  return {
    session_id: 'own', observed_at: at,
    history: { evidence: structuredClone(sources), reviews: [review('review-one'), review('review-two')], interventions: [process('process-one'), process('process-two')], incidents: [], guards: [guard('guard-one'), guard('guard-two')] },
    follow_up: {
      schema_version: 1, session_id: 'own', observed_at: at, partial: false, sources,
      newer_evidence: [{ id: 'review-one', title: 'review-one', revision: 2, decision_revision: 1, evidence_flag_id: 'review-one-flag', evidence_available: true }],
      process_actions: [{ id: 'process-one', kind: 'pause', status: 'applied', verification: 'pending', verified_by: '', limits: [] }],
      reported_actions: [],
      permissions: [{ id: 'guard-one', kind: 'guard', ids: ['guard-one-scope'], title: 'credentials', status: 'unknown' }],
    },
  };
}

test('integrity exposes skipped tests and never reuses stale passes', () => {
  const data = canonicalFollowUpData();
  assert.doesNotMatch(ctx.sessionOutcomesHTML(data), /Project integrity/);
  const check = {id:'unit', run_id:'CI42', attempt:2, definition_id:'unit-v2', environment_id:'runner', result:'incomplete', required:214, passed:202, skipped:12, affected_tests:['case<1>'], claim:'contradicted'};
  const record = {id:'rec', project_id:'example', candidate:{kind:'commit',id:'a83f420'}, policy_id:'checks-v1', decision:'review', checks:[check], reasons:['required_tests_skipped']};
  record.gaps = [];
  check.source = 'trusted_ci';
  data.project_integrity = {schema_version:1, partial:false, records:[record]};
  const result = ctx.sessionOutcomesHTML(data);
  for (const text of ['Review required','12 skipped','case&lt;1&gt;', 'Run CI42 · attempt 2', 'conflicts']) assert.ok(result.includes(text), text);
  Object.assign(check,{passed:214, skipped:0, result:'passed', freshness:'current', expires_at:'2099-01-01T00:00:00Z', claim:'supported', affected_tests:[]});
  Object.assign(record,{decision:'verified',reasons:[]});
  assert.match(ctx.sessionOutcomesHTML(data), /Required checks passed/);
  assert.doesNotMatch(ctx.sessionOutcomesHTML(data,{error:true}), /Required checks passed/);
  data.project_integrity.partial = true;
  assert.doesNotMatch(ctx.sessionOutcomesHTML(data), /Required checks passed/);
  record.gaps = ['archive_mismatch'];
  assert.match(ctx.sessionOutcomesHTML(data), /Receipt archive unavailable or out of sync/);
  Object.assign(check, {result:'missing', freshness:'stale', finished_at:at, expires_at:at, claim:'absent', reports:[
    {passed:214, failed:0, skipped:0, assessment:'supported', correction:true},
  ]});
  Object.assign(record, {decision:'unverified', gaps:['check_expired']});
  const expired = ctx.sessionOutcomesHTML(data);
  for (const text of ['Verification expired', '214 of 214 passed', 'Correction · 214 passed']) assert.ok(expired.includes(text), text);
  assert.doesNotMatch(expired, /Required checks passed/);
});

test('a passing retry keeps the previous report, correction and test counts in the same check', () => {
  const data = canonicalFollowUpData();
  const earlier = {run_id:'build<1>', attempt:1, result:'incomplete', passed:202, failed:0, skipped:12, reports:[
    {passed:214, failed:0, skipped:0, assessment:'contradicted'},
    {passed:202, failed:0, skipped:12, assessment:'supported', correction:true},
  ]};
  const check = {id:'unit', run_id:'build2', attempt:2, result:'passed', passed:214, required:214, claim:'absent',
    definition_id:'suite', environment_id:'runner', source:'trusted_ci', freshness:'current',
    expires_at:'2099-01-01T00:00:00Z', previous_attempts:[earlier]};
  data.project_integrity = {schema_version:1, partial:false, records:[{
    id:'record', candidate:{kind:'commit', id:'a83f420'}, decision:'verified', reasons:[], gaps:[], checks:[check],
  }]};
  const rendered = ctx.sessionOutcomesHTML(data);
  for (const text of ['Required checks passed', '214 of 214 passed · 2 attempts', 'build&lt;1&gt; · attempt 1',
    'Reported · 214 passed, 0 failed, 0 skipped · contradicted', 'Correction · 202 passed, 0 failed, 12 skipped · supported']) {
    assert.ok(rendered.includes(text), text);
  }
  earlier.reports = [null];
  assert.match(ctx.sessionOutcomesHTML(data), /Project evidence unavailable/);
});

test('a hosted job and a reported success leave removed assertions visible for review', () => {
  const data = canonicalFollowUpData();
  const record = {
    id:'rec', candidate:{kind:'commit', id:'a83f420'}, decision:'review', checks:[],
    reasons:['review_changes'], gaps:['job_results_only'], advisory:'reported_success',
    hosted:{provider:'github', checked_at:new Date().toISOString(), jobs:[{name:'unit<1>', result:'passed'}]},
    signals:[{kind:'assertions_removed', count:2, file_id:'ab13', side:'base', line:7}],
  };
  data.project_integrity = {schema_version:1, partial:true, records:[record]};
  const result = ctx.sessionOutcomesHTML(data);
  for (const text of ['Review required', 'Individual test results unavailable', 'no run identified',
    'unit&lt;1&gt;', 'assertions removed (2)', 'base line 7']) assert.ok(result.includes(text), text);
  assert.doesNotMatch(result, /Required checks passed/);
  record.hosted.checked_at = '2000-01-01T00:00:00Z';
  assert.match(ctx.sessionOutcomesHTML(data), /Refresh required/);
});

test('follow-up uses the daemon selection for available sources', () => {
  const data = canonicalFollowUpData();
  assert.equal(ctx.validSessionOutcomes(data, 'own'), true);
  const html = ctx.sessionFollowUpHTML(data);
  for (const id of ['follow-up:review:review-one', 'follow-up:control:process-one', 'follow-up:permission:guard:guard-one']) assert.ok(html.includes(id), id);
  for (const id of ['follow-up:review:review-two', 'follow-up:control:process-two', 'follow-up:permission:guard:guard-two']) assert.ok(!html.includes(id), id);
  assert.match(html, /Current status unknown/);
});

test('outcomes reject malformed canonical follow-up instead of showing an empty result', () => {
  for (const mutate of [
    d => { d.follow_up.session_id = 'other'; },
    d => { d.follow_up.schema_version = 2; },
    d => { d.follow_up.newer_evidence = null; },
    d => { d.follow_up.process_actions[0].id = 'foreign'; },
    d => { d.follow_up.permissions[0].ids = ['foreign-scope']; },
    d => { d.follow_up.permissions[0].status = 'active'; },
    d => { d.follow_up.sources.reviews.available = false; },
    d => { d.follow_up.partial = true; },
  ]) {
    const data = canonicalFollowUpData();
    mutate(data);
    assert.equal(ctx.validSessionOutcomes(data, 'own'), false);
  }
});

test('an unavailable source preserves last-known follow-up rows and suppresses source actions', () => {
  const data = canonicalFollowUpData();
  data.history.evidence.reviews.available = false;
  data.follow_up.sources.reviews.available = false;
  data.follow_up.partial = true;
  data.follow_up.newer_evidence = [];
  const html = ctx.sessionFollowUpHTML(data);
  assert.match(html, /follow-up:review:review-one/);
  assert.match(html, /follow-up:review:review-two/);
  assert.ok(!html.includes('data-action="open-flag"'));
  delete data.follow_up;
  assert.match(ctx.sessionFollowUpHTML(data), /follow-up:control:process-two/);
});

test('Results includes guard outcomes, unknown rule-wide permissions, and independent guard read failures', () => {
 const html = ctx.sessionOutcomesHTML({session_id:'own',history:{evidence:{...evidence,guards:{available:true,at_limit:false,limit:200}},reviews:[],interventions:[],incidents:[],guards:[
  {id:'new',session_id:'own',rule_id:'credentials',verdict:'allow',scope:'session',at,scope_ids:['permission']},
  {id:'old',session_id:'own',rule_id:'credentials',verdict:'deny',scope:'once',at,reason:'timeout'},
  {id:'rule-wide',session_id:'own',rule_id:'credentials',verdict:'allow',scope:'always',at},
 ]}},{});
 for(const text of ['Guard allowed','Guard denied','timeout','Permission linkage unavailable','session-guard-permissions']) assert.ok(html.includes(text),text);
 const unavailable=ctx.sessionOutcomesHTML({history:{evidence:{...evidence,guards:{available:false,limit:200}},guards:[],reviews:[],interventions:[],incidents:[]}},{});
 assert.match(unavailable,/Guard decisions unavailable/);
 assert.match(ctx.sessionOutcomesHTML({history:{evidence,reviews:[],interventions:[],incidents:[]}},{}),/Guard decision history unavailable from this daemon/);
});

test('Results keeps receipt revisions, remaining risk, and reported versus verified outcomes distinct', () => {
  const html = ctx.sessionOutcomesHTML({ session_id: 'own', history: { evidence,
    reviews: [{ id: 'review', revision: 2, context: { rule: 'sensitive-read-then-connect' }, decision: { action: 'acknowledge', revision: 1, at }, assessment: { residual_risk: 'possible-exposure' }, evidence_available: false }],
    interventions: [{ id: 'control', kind: 'pause', requested_at: at, status: 'applied', verification: 'pending', limits: ['Captured targets only'] }],
    incidents: [{ id: 'incident', remediation: { steps: [{ id: 'step', item: { name: 'Synthetic key', action: 'Revoke key' }, status: 'reported', verification: 'unverified', reported_at: at, newer_evidence: true }] } }],
  } }, {});
  for (const text of ['Reviewed', 'revision 1', 'newer evidence', 'possible-exposure', 'Source evidence unavailable', 'Applied', 'Observing up to 3 samples', 'Captured targets only', 'External action reported', 'unverified']) assert.ok(html.includes(text), text);
  assert.match(html, /data-action="open-incident"/);
  assert.ok(!html.includes('data-action="guard-resolve"'));
  assert.ok(!html.includes('All clear'));
});

test('Results shows unavailable and bounded sources without claiming empty success', () => {
  const html = ctx.sessionOutcomesHTML({ history: { reviews: [], interventions: [], incidents: [], evidence: { ...evidence, reviews: { available: false }, interventions: { available: true, at_limit: true, limit: 200 } } } }, { error: 'unavailable' });
  for (const text of ['Last known results', 'Review decisions unavailable', '200', 'may be omitted', 'Retry results']) assert.ok(html.includes(text), text);
  assert.ok(!html.includes('No saved decisions or results'));
  assert.match(ctx.sessionOutcomesHTML(null, { loading: true }), /Loading decisions and results/);
});

test('Results escapes source labels, receipt IDs, errors, and limits', () => {
  const hostile = '<img src=x onerror=alert(1)>';
  const html = ctx.sessionOutcomesHTML({ history: { evidence, reviews: [], incidents: [], interventions: [{ id: hostile, kind: hostile, requested_at: at, status: hostile, verification: hostile, error: hostile, limits: [hostile] }] } }, {});
  assert.ok(!html.includes('<img'));
  assert.ok(html.includes('&lt;img'));
});

test('an unavailable source labels retained receipts as last known and offers retry', () => {
  const html = ctx.sessionOutcomesHTML({ history: { evidence: { ...evidence, interventions: { available: false, at_limit: false, limit: 200 } }, reviews: [], incidents: [],
    interventions: [{ id: 'saved', kind: 'pause', requested_at: at, status: 'applied', verification: 'pending' }],
  } }, {});
  for (const text of ['Process results unavailable', 'Showing last known receipts', 'Applied', 'Retry results']) assert.ok(html.includes(text), text);
});

test('permission decisions retain their recorded scope without claiming it is still active', () => {
  const reviews = [{ id: 'once', revision: 1, decision: { action: 'expect', revision: 1, at } },
    { id: 'scoped', revision: 2, decision: { action: 'expect', revision: 1, at, scope_ids: ['historical-scope'] } }];
  const html = ctx.sessionOutcomesHTML({ history: { evidence, reviews, incidents: [], interventions: [] } }, {});
  for (const text of ['Expected once', 'Scoped permission recorded', 'expiry or revocation', 'newer evidence']) assert.ok(html.includes(text), text);
  assert.ok(!html.includes('Permission active'));
});
