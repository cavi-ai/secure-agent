// tab-egress.js unit tests — evaluated on top of lib.js in a fresh VM
// context, the way the browser loads the classic scripts.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const webDist = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../daemon/internal/api/web_dist'
);
const ctx = {};
vm.runInNewContext(readFileSync(path.join(webDist, 'lib.js'), 'utf8'), ctx, { filename: 'lib.js' });
vm.runInContext(readFileSync(path.join(webDist, 'tab-egress.js'), 'utf8'), ctx, { filename: 'tab-egress.js' });
const { groupUninspected, identityLabel } = ctx;

test('recurring egress card puts readable summary first and hides raw paths in details', () => {
  const html = ctx.egressEpisodeHTML({ id: 'episode-1', candidate: true, observed: {
    id: 'episode-1', host: 'api.example.com', port: 443, protocol: 'tcp', count: 5,
    first_seen: '2026-09-25T10:00:00Z', last_seen: '2026-09-25T12:00:00Z',
    intervals: [1800000000000, 1830000000000, 1770000000000, 1800000000000],
    session_ids: ['session-123456'], scope_complete: true,
    scope: { agent: 'claude', exe_path: '/Applications/Claude', harness: 'claude', workspace: '/work/repo' }
  }, advisor_inference: { possible_purpose: 'Periodic update check', confidence: 'medium' } });
  assert.match(html, /<span class="harness-chip" title="Claude Code">/);
  assert.match(html, /<strong>api\.example\.com<\/strong>/);
  assert.match(html, /<span class="egress-ws" title="\/work\/repo">repo<\/span>/);
  assert.doesNotMatch(html, /Claude Code → api\.example\.com/);
  assert.match(html, /about every 30–31 min/);
  assert.match(html, /Advisor inference/);
  assert.match(html, /Periodic update check/);
  assert.match(html, /data-action="filter-session" data-session="session-123456"/);
  assert.match(html, /<details class="egress-tech"><summary>Technical details<\/summary>/);
  assert.match(html, /First <time datetime="2026-09-25T10:00:00Z"/);
  assert.match(html, /Last <time datetime="2026-09-25T12:00:00Z"/);
  assert.match(html, /data-kind="destination"/);
  assert.match(html, /data-kind="scope"/);
});

test('egressFriendlyHost classifies AWS EC2, Cloudflare IPv6, Google Cloud, and leaves unknown hosts verbatim', () => {
  assert.equal(ctx.egressFriendlyHost('ec2-34-225-159-174.compute-1.amazonaws.com').label, 'AWS (EC2)');
  assert.equal(ctx.egressFriendlyHost('ec2-34-225-159-174.compute-1.amazonaws.com').isCarrier, true);
  assert.equal(ctx.egressFriendlyHost('2606:4700::6810:822').label, 'Cloudflare');
  assert.equal(ctx.egressFriendlyHost('2606:4700::6810:822').isCarrier, true);
  for (const host of ['104.16.0.0', '104.23.255.255', '104.24.0.0', '104.27.255.255']) {
    assert.equal(ctx.egressFriendlyHost(host).label, 'Cloudflare');
  }
  for (const host of ['104.15.255.255', '104.28.0.0', '104.31.255.255']) {
    assert.equal(ctx.egressFriendlyHost(host).isCarrier, false);
    assert.equal(ctx.egressFriendlyHost(host).label, host);
  }
  assert.equal(ctx.egressFriendlyHost('2607:f8b0:4004:800::200e').label, 'Google Cloud');
  assert.equal(ctx.egressFriendlyHost('telemetry.custom-vendor.example').isCarrier, false);
  assert.equal(ctx.egressFriendlyHost('api.openai.com').label, 'OpenAI API');
});

test('ambiguous scope has an exact choice only; expected activity has no approval choices', () => {
  const observed = { id: 'e', host: '203.0.113.1', port: 443, protocol: 'tcp', count: 5,
    intervals: [1800000000000], scope_complete: false, scope: { agent: 'codex' } };
  const candidate = ctx.egressEpisodeHTML({ id: 'e', candidate: true, observed });
  assert.match(candidate, /data-kind="destination"/);
  assert.doesNotMatch(candidate, /data-kind="scope"/);
  assert.doesNotMatch(candidate, /Not assessed yet/);
  const expected = ctx.egressEpisodeHTML({ id: 'e', expected: true, expected_rule_id: 'rule-1', candidate: false, observed });
  assert.doesNotMatch(expected, /data-action="expect-egress"/);
  assert.match(expected, /data-action="revoke-expected-egress" data-id="rule-1"/);
  assert.match(expected, /class="harness-label">Codex<\/span>/);
});

test('episode host and advisor text are escaped in the card', () => {
  const html = ctx.egressEpisodeHTML({ id: 'e', candidate: true, observed: {
    id: 'e', host: '<img src=x onerror=1>', port: 443, protocol: 'tcp', count: 5,
    intervals: [1800000000000], scope_complete: false, scope: { agent: 'claude' }
  }, advisor_inference: { possible_purpose: '<script>alert(1)</script>' } });
  assert.doesNotMatch(html, /<(?:img|script)(?=[\s/>])/i);
  assert.match(html, /&lt;img/);
  assert.match(html, /&lt;script&gt;/);
});

test('episode scope escapes once and remains readable', () => {
  const html = ctx.egressEpisodeHTML({ id: 'e', observed: {
    host: 'api.example.com', count: 5, scope: { agent: 'claude', workspace: '/work/R&D <client>' }
  } });
  assert.match(html, /\/work\/R&amp;D &lt;client&gt;/);
  assert.doesNotMatch(html, /&amp;amp;|&amp;lt;/);
});

test('expected-egress rule names the entire scope and escapes it; revoke targets rule ID', () => {
  const html = ctx.expectedEgressRuleHTML({ id: 'rule-1', kind: 'scope', agent: 'claude',
    exe_path: '/Applications/Claude', harness: 'claude', workspace: '<script>work</script>', rationale: 'Routine task' });
  assert.match(html, /All destinations/);
  assert.match(html, /\/Applications\/Claude/);
  assert.match(html, /&lt;script&gt;work/);
  assert.doesNotMatch(html, /<script(?=[\s/>])/i);
  assert.match(html, /data-action="revoke-expected-egress" data-id="rule-1"/);
});

const rows = [
  { agent: 'openclaw', host: '2607:6bc0::10', count: 94, first_seen: '2026-09-23T12:00:00Z', identity: { kind: 'ipv6', org: 'Anthropic', class: 'vendor' } },
  { agent: 'openclaw', host: '160.79.104.10', count: 25, first_seen: '2026-09-23T11:00:00Z', identity: { kind: 'ipv4', org: 'Anthropic', class: 'vendor' } },
  { agent: 'claude', host: '160.79.104.10', count: 4, identity: { kind: 'ipv4', org: 'Anthropic', class: 'vendor' } },
  { agent: 'cursor', host: '2606:4700::1', count: 56, infra: 'Cloudflare', identity: { kind: 'ipv6', org: 'Cloudflare', class: 'cloud' } },
  { agent: 'claude', host: '34.120.1.1', count: 7, identity: { kind: 'ipv4', org: 'Google Cloud', class: 'cloud' } },
  { agent: 'claude', host: 'api.statsig.com', count: 6, identity: { kind: 'hostname', name: 'api.statsig.com', org: 'Statsig', class: 'telemetry' } },
  { agent: 'claude', host: 'telemetry.example.com', count: 5, identity: { kind: 'hostname', name: 'telemetry.example.com' } },
  { agent: 'claude', host: '203.0.113.7', count: 2 },
  { agent: 'cursor-ide', host: '52.21.130.202', count: 1, agent_kind: 'infra', identity: { kind: 'ipv4', org: 'AWS', class: 'cloud' } },
];

test('groupUninspected splits carriers, infra apps, vendors and unknowns', () => {
  const { unknown, vendors, carriers, apps } = groupUninspected(rows);
  assert.deepEqual(Array.from(carriers, e => e.host), ['2606:4700::1']);
  assert.deepEqual(Array.from(apps, e => e.host), ['52.21.130.202']);
  assert.deepEqual(Array.from(unknown, e => e.host), ['34.120.1.1', 'api.statsig.com', 'telemetry.example.com', '203.0.113.7']);
  assert.deepEqual(Array.from(vendors, g => `${g.agent}|${g.org}`), ['openclaw|Anthropic', 'claude|Anthropic']);
});

test('only vendor-class rows without infra roll up; cloud and telemetry stay unknown', () => {
  const { vendors } = groupUninspected(rows);
  for (const g of vendors) {
    assert.equal(g.org, 'Anthropic');
    for (const e of g.rows) {
      assert.equal(e.infra, undefined);
      assert.equal(e.identity.class, 'vendor');
    }
  }
});

test('identityLabel names the org, marks telemetry, adds a differing reverse name', () => {
  assert.equal(identityLabel(rows[4]), 'Google Cloud');
  assert.equal(identityLabel(rows[5]), 'Statsig · telemetry');
  assert.equal(identityLabel({ host: '34.1.2.3', identity: { org: 'Azure', class: 'cloud', name: 'vm.example.net' } }), 'Azure · vm.example.net');
  assert.equal(identityLabel({ host: '203.0.113.7' }), '');
});

test('vendor rollup sums counts per (agent, org), busiest first, earliest first_seen', () => {
  const { vendors } = groupUninspected(rows);
  const oc = vendors[0];
  assert.equal(oc.count, 119);
  assert.equal(oc.rows.length, 2);
  assert.equal(oc.rows[0].host, '2607:6bc0::10');
  assert.equal(oc.first_seen, '2026-09-23T11:00:00Z');
  assert.equal(vendors[1].count, 4);
});

test('groupUninspected tolerates no rows', () => {
  const g = groupUninspected(undefined);
  assert.equal(g.unknown.length + g.vendors.length + g.carriers.length + g.apps.length, 0);
});

test('the Egress tab paints no badge for coverage observations or recurring connections', () => {
  const badge = {};
  const container = { querySelector: () => null };
  ctx.document = { getElementById: id => id === 'firewall-container' ? container : badge };
  ctx.patchList = () => {};
  const painted = [];
  ctx.window = { SA: {
    t: { status: { uninspected_egress: 11 }, posture: {
      needs_you: 0, items: [], coverage_items: [{ kind: 'uninspected_egress' }]
    } },
    setTabBadge: (id, n) => painted.push([id, n]),
    reducedMotion: true,
  } };
  ctx.renderFirewall();
  ctx.window.SA.t.posture.items = [{ kind: 'guard_pending' }];
  ctx.renderFirewall();
  assert.deepEqual(painted.filter(([id]) => id === 'egress'), []);
  assert.equal(typeof ctx.egressAttentionCount, 'undefined');
});

test('infrastructure-only endpoint list presents coverage without implying findings', () => {
  const container = { querySelectorAll: () => [] };
  const title = {}, summary = {};
  ctx.document = { getElementById: id => ({
    'endpoints-container': container, 'endpoints-title': title, 'endpoints-summary': summary,
  })[id] };
  ctx.window = { SA: { t: { status: {}, uninspected: Array.from({ length: 200 }, (_, i) => ({
    agent: 'claude', host: `104.16.0.${i}`, count: 1, infra: 'Cloudflare',
  })) } } };
  let rendered;
  ctx.patchList = (_container, parts) => { rendered = parts; };
  ctx.renderEndpoints();
  assert.equal(title.textContent, 'Connection coverage · last 24 h');
  assert.match(summary.textContent, /200 endpoints shown · 200 known infrastructure/);
  assert.match(summary.textContent, /not a security finding/);
  assert.equal(rendered.length, 1);
  assert.equal(rendered[0].key, 'carriers', 'infrastructure evidence stays available');
});

test('foldRules: rules with any hit stay listed, all-zero rules fold', () => {
  const stats = {
    'b-key': { would_block: 0, blocked: 0, legit: 3 },
    'a-key': { would_block: 2, blocked: 0, legit: 0 },
    'z-key': { would_block: 0, blocked: 0, legit: 0 },
    'c-key': { would_block: 0, blocked: 0, legit: 0, mode: 'block' },
  };
  assert.deepEqual(JSON.parse(JSON.stringify(ctx.foldRules(stats))), { hit: ['a-key', 'b-key'], quiet: ['c-key', 'z-key'] });
  assert.deepEqual(JSON.parse(JSON.stringify(ctx.foldRules(undefined))), { hit: [], quiet: [] });
});

test('uninspectedParts: one keyed part per endpoint, vendor rollups, carriers', () => {
  const parts = ctx.uninspectedParts(rows, true);
  const keys = parts.map(p => p.key);
  assert.equal(new Set(keys).size, keys.length);
  assert.ok(keys.includes('vendor:openclaw|Anthropic'));
  assert.ok(keys.includes('ep:claude|34.120.1.1'));
  assert.ok(keys.includes('carriers'));
  assert.ok(!keys.includes('ep:cursor-ide|52.21.130.202'), 'an infra app is not an agent row');
  const apps = parts.find(p => p.key === 'infra-apps');
  assert.ok(apps, 'infra apps get their own part');
  assert.equal(apps.count, 1);
  assert.match(apps.html, /^<details class="infra-group" data-key="infra-apps">/);
  assert.match(apps.html, /from cursor-ide\)/);
  for (const p of parts) {
    const html = p.html.trim();
    assert.ok(html.startsWith('<div') || html.startsWith('<details'), p.key);
  }
  const vendor = parts.find(p => p.key === 'vendor:openclaw|Anthropic').html;
  assert.match(vendor, /^<div class="egress-vendor">/);
  assert.match(vendor, /data-action="bulk-allow" data-agent="openclaw"/);
  assert.ok(keys.indexOf('agent:claude') < keys.indexOf('ep:claude|34.120.1.1'));
});

test('an expectation clears the episodes it covers before the daemon answers', () => {
  const scope = { agent: 'claude', exe_path: '/Applications/Claude', harness: 'claude', workspace: '/work/a' };
  const ep = (id, host, port, s = scope) => ({ id, candidate: true, expected: false,
    observed: { id, host, port, protocol: 'tcp', recurring: true, scope_complete: true, scope: s } });
  const t = {
    egressEpisodes: [
      ep('e1', 'api.example.com', 443),
      ep('e2', 'api.example.com', 443, { ...scope, workspace: '/work/b' }),
      ep('e3', 'cdn.example.com', 443),
      ep('e4', 'api.example.com', 443, { ...scope, agent: 'codex' }),
    ],
  };
  const ids = rows => rows.filter(r => r.expected && !r.candidate).map(r => r.id);

  const dest = ctx.egressAfterExpect(t, 'e1', 'destination');
  assert.deepEqual(ids(dest.egressEpisodes), ['e1', 'e2'], 'same agent, host, protocol and port');

  const broad = ctx.egressAfterExpect(t, 'e1', 'scope');
  assert.deepEqual(ids(broad.egressEpisodes), ['e1', 'e3'], 'same agent and complete scope');

  const gone = ctx.egressAfterExpect(t, 'missing', 'destination');
  assert.equal(gone.egressEpisodes, t.egressEpisodes);
});


test('View expectation uses only the served rule ID and exact episode, escaping both', () => {
  const observed = {host:'same.example.com',recurring:true};
  const served = ctx.egressEpisodeHTML({id:'episode"<&',expected:true,expected_rule_id:'rule"<&',observed});
  assert.match(served, /data-action="view-egress-expectation" data-id="rule&quot;&lt;&amp;" data-episode-id="episode&quot;&lt;&amp;"/);
  assert.match(served, /data-egress-episode-id="episode&quot;&lt;&amp;" tabindex="-1"/);
  for (const row of [{id:'pending',expected:true,observed}, {id:'candidate',expected:false,expected_rule_id:'r',observed}]) {
    assert.doesNotMatch(ctx.egressEpisodeHTML(row), /view-egress-expectation/);
  }
});

test('selected expectation is a named exact target while retaining scope, rationale and revoke semantics', () => {
  const html = ctx.expectedEgressRuleHTML({id:'r',kind:'scope',agent:'claude',exe_path:'/bin/cli',harness:'claude',workspace:'/work',rationale:'Weekly task'}, true);
  assert.match(html, /class="expected-egress-row is-context-target" data-expected-egress-rule="r" tabindex="-1" role="group" aria-label="Saved expectation" aria-current="true"/);
  assert.match(html, /All destinations · claude · \/bin\/cli · claude · \/work/);
  assert.match(html, /Weekly task/);
  assert.match(html, /data-action="revoke-expected-egress" data-id="r"/);
});

test('context feedback distinguishes exact availability, revoked rules, loading, failed reads and missing origins', () => {
  const context = {ruleId:'exact',episodeId:'origin',phase:'rules',status:'ready'};
  assert.match(ctx.protectionContextHTML(context, [{id:'other',host:'same'}], []), /no longer available/);
  assert.match(ctx.protectionContextHTML(context, [{id:'exact',revoked_at:'now'}], []), /was revoked/);
  assert.match(ctx.protectionContextHTML({...context,status:'loading'}, [], []), /Loading the saved expectation/);
  assert.match(ctx.protectionContextHTML({...context,status:'error'}, [], []), /could not be loaded/);
  assert.match(ctx.protectionContextHTML(context, [{id:'exact'}], []), /scope and rationale/);
  assert.match(ctx.protectionContextHTML({...context,phase:'traffic'}, [], []), /original activity is no longer available/);
  assert.match(ctx.protectionContextHTML({...context,phase:'traffic'}, [], [{id:'origin',observed:{recurring:true}}]), /Returned to the original activity/);
});


test('expectation renderer reconciles stable harness and exact-rule keys without replacing its container', () => {
  const focused = {isConnected:true,dataset:{}};
  const container = {contains:()=>true,querySelectorAll:()=>[list],set innerHTML(_value){throw new Error('Container rebuilt');}};
  const list = {dataset:{expectedHarness:'claude'}};
  const rules = [{id:'one',harness:'claude',kind:'destination',host:'api.example.com',port:443,agent:'claude',rationale:'Work'}];
  const calls=[];
  ctx.document = {activeElement:focused,getElementById:id=>id==='expected-egress-container'?container:{}};
  focused.closest=()=>null;
  ctx.window={SA:{t:{expectedEgress:rules,egressEpisodes:[]},protectionContext:{ruleId:'one',episodeId:'origin',phase:'rules',status:'ready'}}};
  ctx.patchList=(target,items,opts)=>calls.push({target,parts:items.map(item=>({key:opts.key(item),html:opts.html(item)}))});
  ctx.renderExpectedEgressRules();
  ctx.window.SA.t.expectedEgress=rules.map(rule=>({...rule}));
  ctx.renderExpectedEgressRules();
  assert.deepEqual(calls[0].parts,calls[2].parts,'refresh retains keyed harness shells');
  assert.deepEqual(calls[1].parts,calls[3].parts,'unchanged exact rules retain the same keyed markup');
  assert.equal(calls[1].parts[0].key,'one');
  assert.equal(ctx.document.activeElement,focused);
});

test('updated selected rule restores existing non-destructive focus without scrolling', () => {
  const focusCalls=[];
  const previous = {isConnected:true,dataset:{},closest:()=>({dataset:{expectedEgressRule:'one'}})};
  const replacement = {dataset:{expectedEgressRule:'one'},querySelectorAll:()=>[],focus:options=>focusCalls.push(options)};
  const list = {dataset:{expectedHarness:'claude'}};
  const container = {contains:()=>true,querySelectorAll:selector=>selector==='[data-expected-harness]'?[list]:[replacement],querySelector:()=>null};
  ctx.document={activeElement:previous,getElementById:id=>id==='expected-egress-container'?container:{}};
  ctx.window={SA:{t:{expectedEgress:[{id:'one',harness:'claude'}]},protectionContext:{ruleId:'one',phase:'rules'}}};
  ctx.patchList=target=>{if(target===list)previous.isConnected=false;};
  ctx.renderExpectedEgressRules();
  assert.equal(focusCalls.length,1);
  assert.equal(focusCalls[0].preventScroll,true);
  previous.isConnected=true;container.contains=()=>false;
  ctx.renderExpectedEgressRules();
  assert.equal(focusCalls.length,1,'refresh must not steal outside focus');
});
