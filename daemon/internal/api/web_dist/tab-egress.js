// Protection → Traffic and Secret sources: where traffic went (uninspected
// endpoints), firewall rules, watched sources, and the uninspected drill-down
// drawer.

// Firewall diff: the stats of the last render, so a rule whose blocked or
// would-block counts grew since then (a fresh interception) can flash.
let firewallStatsSeen = null;

function renderFirewall() {
  const SA = window.SA;

  const container = document.getElementById('firewall-container');
  const badge = document.getElementById('badge-firewall-mode');
  const s = SA.t.status;
  const stats = (s && s.firewall_stats) ? s.firewall_stats : {};
  const uninspected = (s && s.uninspected_egress) ? s.uninspected_egress : 0;
  const rules = Object.keys(stats).sort();

  const anyBlock = rules.some(r => stats[r].mode === 'block');
  badge.textContent = anyBlock ? 'enforcing' : 'monitor';
  badge.className = 'badge' + (anyBlock ? ' badge-ok' : '');
  const monitorVendors = monitorVendorKeyIDs(stats);
  const shieldBtn = document.getElementById('btn-active-shield');
  if (shieldBtn) {
    const hasVendorRules = rules.some(r => stats[r].type === 'vendor-key');
    if (!hasVendorRules) {
      shieldBtn.disabled = true;
      shieldBtn.className = 'btn btn-ghost btn-sm';
      shieldBtn.textContent = 'No vendor-key rules reported';
      shieldBtn.title = '';
    } else if (monitorVendors.length === 0) {
      shieldBtn.disabled = true;
      shieldBtn.className = 'btn btn-ghost btn-sm active-shield-on';
      shieldBtn.textContent = 'Vendor keys blocking';
      shieldBtn.title = 'All vendor-key secret rules are already in block mode';
    } else {
      shieldBtn.disabled = false;
      shieldBtn.className = 'btn btn-primary btn-sm';
      shieldBtn.textContent = 'Active Shield: block vendor keys';
      shieldBtn.title = 'Switch all vendor-key secret rules from monitor to block';
    }
  }

  if (rules.length === 0 && uninspected === 0) {
    container.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-shield"/></svg><span>No egress inspected yet — traffic is scanned as your agents run</span></div>`;
    firewallStatsSeen = stats;
    return;
  }

  const parts = [];
  const vendor = vendorKeyPromoteHTML(monitorVendors);
  if (vendor) parts.push({ key: 'vendor', html: vendor });
  // Egress suggestions: recurring uninspected endpoints the user can approve
  // into the vendor allowlist with one click (drives the blind spot to zero).
  const suggestions = SA.t.suggestions || [];
  if (suggestions.length > 0) {
    const vis = inspectionVisible(SA.t.status, SA.t.audit);
    suggestions.forEach(sg => parts.push({ key: `sg:${sg.agent}|${sg.host}`, html: html`
      <div class="fw-rule fw-suggestion">
        <div class="fw-rule-main">
          <span class="fw-rule-id">${sg.host}</span>${identityLabel(sg) ? raw(html` <span class="fw-metric dim">${identityLabel(sg)}</span>`) : ''}
          <div class="fw-metrics">
            <span class="fw-metric dim">${sg.agent} · seen <b>${sg.count}×</b> uninspected</span>
            ${vis.advisor && sg.assessment ? raw(html`<span class="advisor-chip adv-${sg.assessment}" title="${sg.rationale}">advisor: ${sg.assessment}</span>`) : ''}
          </div>
        </div>
        <button class="btn btn-ghost btn-sm" data-action="allow-host" data-agent="${sg.agent}" data-host="${sg.host}"><svg class="icon"><use href="#i-shield"/></svg><span>Allow for ${sg.agent}</span></button>
      </div>` }));
  }
  // A rule whose blocked/would-block counters grew since the last render
  // just intercepted something — flash its row once.
  const grew = r => {
    const st = stats[r];
    const prev = firewallStatsSeen ? firewallStatsSeen[r] : null;
    return !SA.reducedMotion && firewallStatsSeen !== null &&
      !!prev && ((st.blocked || 0) > (prev.blocked || 0) || (st.would_block || 0) > (prev.would_block || 0));
  };
  // Rules with hits stay listed; the rest fold into one collapsed row. The
  // fold's outer <details> is a stable shell (constant hash below) so a
  // change to one quiet rule never rebuilds the rows of every other one —
  // its summary text is patched directly and its rows reconcile through
  // their own keyed patchList, so an unchanged Promote button keeps focus.
  const { hit, quiet } = foldRules(stats);
  for (const r of hit) parts.push({ key: 'rule:' + r, html: fwRuleHTML(r, stats[r], grew(r)) });
  if (quiet.length > 0) {
    parts.push({ key: 'rules-quiet', html: html`<details class="fw-fold" data-key="rules-quiet"><summary></summary><div class="fw-fold-rows"></div></details>` });
  }
  // User-approved (agent, host) allowlist entries — collapsed by default, grouped by agent.
  const allowlist = SA.t.allowlist || [];
  if (allowlist.length > 0) {
    parts.push({ key: 'allowlist-fold', html: html`<details class="fw-fold" data-key="allowlist-fold"><summary></summary><div class="fw-fold-rows mute-list"></div></details>` });
  }
  patchList(container, parts, { key: p => p.key, html: p => p.html,
    hash: p => (p.key === 'rules-quiet' || p.key === 'allowlist-fold') ? p.key : p.html,
    empty: html`<div class="empty"><svg class="icon"><use href="#i-shield"/></svg><span>No egress inspected yet — traffic is scanned as your agents run</span></div>` });
  const fold = container.querySelector('details[data-key="rules-quiet"]');
  if (fold) {
    fold.querySelector('summary').textContent = `${quiet.length} rule${quiet.length === 1 ? '' : 's'} with no hits in 24 h`;
    patchList(fold.querySelector('.fw-fold-rows'), quiet.map(r => ({ key: r, html: fwRuleHTML(r, stats[r], false) })), { key: p => p.key, html: p => p.html });
  }
  const allowFold = container.querySelector('details[data-key="allowlist-fold"]');
  if (allowFold) {
    const byAgent = new Map();
    for (const p of allowlist) {
      const a = p.agent || 'all';
      if (!byAgent.has(a)) byAgent.set(a, []);
      byAgent.get(a).push(p);
    }
    const agentCount = byAgent.size;
    allowFold.querySelector('summary').textContent = `Allowed endpoints (${allowlist.length} across ${agentCount} agent${agentCount === 1 ? '' : 's'})`;
    const grouped = [...byAgent.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([agent, entries]) => {
      const rows = entries.map(p => html`
        <div class="mute-row">
          <span class="mute-pair"><code>${p.host}</code></span>
          <button class="source-remove" title="Remove — the endpoint goes back to uninspected" data-action="allowlist-remove" data-agent="${p.agent}" data-host="${p.host}"><svg class="icon"><use href="#i-close"/></svg></button>
        </div>`).join('');
      return {
        key: `allow:${agent}`,
        html: html`<div class="allowlist-group"><div class="mute-head">${agent} · ${entries.length}</div>${raw(rows)}</div>`,
      };
    });
    patchList(allowFold.querySelector('.fw-fold-rows'), grouped, { key: p => p.key, html: p => p.html });
  }
  firewallStatsSeen = stats;
  SA.renderPolicyOverview?.();
}

// Split rule ids into those with any would-block, blocked or legit hit and
// the quiet ones (every counter 0), each sorted. Pure.
function foldRules(stats) {
  const hit = [];
  const quiet = [];
  for (const r of Object.keys(stats || {}).sort()) {
    const st = stats[r] || {};
    ((st.would_block || 0) + (st.blocked || 0) + (st.legit || 0) > 0 ? hit : quiet).push(r);
  }
  return { hit, quiet };
}

// One firewall rule: its counters and the Promote (or Demote) action.
function fwRuleHTML(r, st, flash) {
  const action = st.mode === 'block'
    ? html`<span class="mode-chip block">blocking</span><button class="btn btn-ghost btn-sm" data-action="demote" data-rule="${r}" title="Back to monitor-only — blocking is reversible"><svg class="icon"><use href="#i-arrow"/></svg><span>Demote to monitor</span></button>`
    : html`<span class="mode-chip monitor">monitor</span><button class="btn btn-primary btn-sm" data-action="promote" data-rule="${r}"><svg class="icon"><use href="#i-arrow"/></svg><span>Promote to block</span></button>`;
  return html`
      <div class="fw-rule${flash ? ' fw-flash' : ''}">
        <div class="fw-rule-main">
          <span class="fw-rule-id">${r}</span>
          <div class="fw-metrics">
            <span class="fw-metric"><b>${st.would_block || 0}</b> would-block</span>
            <span class="fw-metric"><b>${st.blocked || 0}</b> blocked</span>
            <span class="fw-metric dim"><b>${st.legit || 0}</b> legit</span>
          </div>
        </div>
        ${raw(action)}
      </div>`;
}

// Where traffic went: the uninspected endpoints, inline as Protection →
// Traffic's first panel. Same rows, rollups and actions as the drill-down drawer; one
// node per endpoint, so an Allow drops only its row and an open disclosure
// or a focused button survives a refresh.
function renderEndpoints() {
  const SA = window.SA;
  const container = document.getElementById('endpoints-container');
  const title = document.getElementById('endpoints-title');
  const summary = document.getElementById('endpoints-summary');
  if (!container) return;
  const rows = SA.t.uninspected || [];
  const parts = uninspectedParts(rows, inspectionVisible(SA.t.status, SA.t.audit).advisor);
  // Describe the displayed coverage sample, including infrastructure. These
  // observations do not establish a security finding or a pending decision.
  const n = parts.reduce((sum, part) => sum + (part.count || 0), 0);
  const grouped = groupUninspected(rows);
  const infra = grouped.carriers.length + grouped.apps.length;
  const breakdown = document.getElementById('endpoints-breakdown');
  if (breakdown) {
    const unkN = grouped.unknown.length;
    const venN = grouped.vendors.reduce((sum, g) => sum + g.rows.length, 0);
    const carN = grouped.carriers.length;
    const appN = grouped.apps.length;
    const total = unkN + venN + carN + appN;
    breakdown.hidden = total === 0;
    if (total > 0) {
      const pct = x => ((x / total) * 100).toFixed(1);
      breakdown.innerHTML = html`<div class="endpoints-bar" role="img" aria-label="Endpoint coverage breakdown">
          <span class="seg unknown" data-w="${pct(unkN)}"></span>
          <span class="seg vendors" data-w="${pct(venN)}"></span>
          <span class="seg carriers" data-w="${pct(carN)}"></span>
          <span class="seg apps" data-w="${pct(appN)}"></span>
        </div>
        <div class="endpoints-legend">
          <span><i class="sw unknown"></i>Unknown (${unkN})</span>
          <span><i class="sw vendors"></i>Vendor APIs (${venN})</span>
          <span><i class="sw carriers"></i>Cloud/CDN (${carN})</span>
          <span><i class="sw apps"></i>Infra apps (${appN})</span>
        </div>`;
      applyInlineMetrics(breakdown);
    }
  }
  if (title) title.textContent = 'Connection coverage · last 24 h';
  if (summary) summary.textContent = `${n} endpoint${n === 1 ? '' : 's'} shown${infra ? ` · ${infra} known infrastructure` : ''}. Connection coverage alone is not a security finding.`;
  const opened = new Set([...container.querySelectorAll('details[data-key][open]')].map(d => d.dataset.key));
  patchList(container, parts, {
    key: p => p.key, html: p => p.html,
    empty: html`<div class="empty"><svg class="icon"><use href="#i-globe"/></svg><span>No uninspected endpoints in the last 24h — the blind spot is closed</span></div>`,
  });
  for (const d of container.querySelectorAll('details[data-key]')) if (opened.has(d.dataset.key)) d.open = true;
}

function egressIntervalText(intervals) {
  const minutes = (intervals || []).map(n => Math.round(Number(n) / 60000000000)).filter(n => n > 0);
  if (!minutes.length) return 'interval unknown';
  const low = Math.min(...minutes), high = Math.max(...minutes);
  return low === high ? `about every ${low} min` : `about every ${low}–${high} min`;
}

function egressFriendlyHost(host) {
  const h = String(host || '').trim();
  const low = h.toLowerCase();
  if (!h) return { label: 'Unknown destination', detail: '', isCarrier: false };
  if (low.startsWith('2606:4700:') || /^104\.(1[6-9]|2[0-7])\./.test(low) || /^172\.(6[4-9]|7[01])\./.test(low) || /(^|\.)cloudflare\.com$/.test(low)) {
    return { label: 'Cloudflare', detail: h, isCarrier: true };
  }
  if (/\.compute(-\d+)?\.amazonaws\.com$/.test(low)) return { label: 'AWS (EC2)', detail: h, isCarrier: true };
  if (/\.amazonaws\.com$/.test(low)) return { label: 'AWS', detail: h, isCarrier: true };
  if (low.startsWith('2607:f8b0:') || /\.googleusercontent\.com$/.test(low) || /\.1e100\.net$/.test(low)) {
    return { label: 'Google Cloud', detail: h, isCarrier: true };
  }
  if (/\.cloudfront\.net$/.test(low)) return { label: 'CloudFront', detail: h, isCarrier: true };
  if (/\.fastly\.net$/.test(low)) return { label: 'Fastly', detail: h, isCarrier: true };
  if (/\.akamaitechnologies\.com$/.test(low)) return { label: 'Akamai', detail: h, isCarrier: true };
  if (low === 'api.openai.com') return { label: 'OpenAI API', detail: h, isCarrier: false };
  if (low === 'api.anthropic.com') return { label: 'Anthropic API', detail: h, isCarrier: false };
  if (/(^|\.)github\.com$/.test(low)) return { label: 'GitHub', detail: h, isCarrier: false };
  if (low === 'registry.npmjs.org') return { label: 'npm', detail: h, isCarrier: false };
  return { label: h, detail: h, isCarrier: false };
}

function egressShortWorkspace(ws) {
  const parts = String(ws || '').replace(/[\\/]+$/, '').split(/[\\/]/).filter(Boolean);
  return parts.length ? parts[parts.length - 1] : '';
}

function egressEpisodeHTML(row, selected = false) {
  const o = row.observed || {};
  const s = o.scope || {};
  const id = row.id || o.id || '';
  const host = o.host || '';
  const friendly = egressFriendlyHost(host);
  const destination = `${host || 'unknown destination'}${o.port ? ':' + Number(o.port) : ''} · ${o.protocol || 'protocol unknown'}`;
  const rawAgent = s.harness || s.agent || '';
  const agentMeta = rawAgent ? harnessMeta(rawAgent) : null;
  const agentLabel = agentMeta ? agentMeta.label : (s.agent || 'Agent');
  const wsShort = egressShortWorkspace(s.workspace);
  const scope = [s.agent, s.exe_path, s.harness, s.workspace].filter(Boolean).join(' · ');
  const calls = Number(o.count) || 0;
  const freq = `${calls} ${calls === 1 ? 'call' : 'calls'} · ${egressIntervalText(o.intervals)}`;
  const links = (o.session_ids || []).slice(0, 3).map(sid =>
    raw(html`<button type="button" class="btn btn-ghost btn-sm" data-action="filter-session" data-session="${sid}">Session ${String(sid).slice(0, 8)}</button>`));
  const revoke = row.expected && row.expected_rule_id
    ? html`<button type="button" class="btn btn-ghost btn-sm" data-action="revoke-expected-egress" data-id="${row.expected_rule_id}">Remove rule</button>` : '';
  const inspect = row.expected && row.expected_rule_id
    ? html`<button type="button" class="btn btn-ghost btn-sm" data-action="view-egress-expectation" data-id="${row.expected_rule_id}" data-episode-id="${id}">View rule</button>` : '';
  const inference = row.advisor_inference;
  let guidanceHTML;
  if (inference && inference.possible_purpose) {
    guidanceHTML = html`<p class="egress-guidance"><span class="egress-advisor-tag">Advisor inference${inference.confidence ? ' · ' + String(inference.confidence) : ''}</span> ${inference.possible_purpose}</p>`;
  } else if (row.expected) {
    guidanceHTML = html`<p class="egress-guidance">An expectation rule suppresses repeat review prompts for this connection.</p>`;
  } else {
    guidanceHTML = html`<p class="egress-guidance">Recurring connection from ${agentLabel}${wsShort ? ' in ' + wsShort : ''} to ${friendly.label}. Mark it expected if you recognize this service, or inspect the session first.</p>`;
  }
  const expectButtons = row.candidate
    ? html`<button type="button" class="btn btn-primary btn-sm" data-action="expect-egress" data-episode-id="${id}" data-kind="destination">Mark destination expected</button>${o.scope_complete ? raw(html`<button type="button" class="btn btn-ghost btn-sm" data-action="expect-egress" data-episode-id="${id}" data-kind="scope" title="Expect all recurring destinations from ${scope}">Expect all from ${agentLabel}</button>`) : ''}`
    : '';
  const times = [o.first_seen ? html`First ${raw(localTimestampHTML(o.first_seen))}` : '', o.last_seen ? html`Last ${raw(localTimestampHTML(o.last_seen))}` : ''].filter(Boolean).join(' · ');
  const techRows = [
    html`<dt>Destination</dt><dd>${destination}</dd>`,
    s.exe_path || s.agent ? html`<dt>Process</dt><dd>${s.exe_path || s.agent}</dd>` : '',
    s.workspace ? html`<dt>Workspace</dt><dd>${s.workspace}</dd>` : '',
    times ? html`<dt>Window</dt><dd>${raw(times)}</dd>` : '',
  ].filter(Boolean).join('');
  const badgeCls = row.expected ? ' badge-ok' : row.candidate ? ' badge-warn' : '';
  const badgeText = row.expected ? 'Expected' : row.candidate ? 'Needs review' : 'Observed';
  return html`<article class="egress-episode${selected ? ' is-context-target' : ''}" data-egress-episode-id="${id}" tabindex="-1">
    <div class="egress-episode-head">
      <div class="egress-episode-title">${rawAgent ? raw(harnessChipHTML(rawAgent, { label: true })) : ''}<strong>${friendly.label}</strong></div>
      <div class="egress-episode-meta"><span class="egress-freq">${freq}</span>${wsShort ? raw(html`<span class="egress-ws" title="${s.workspace}">${wsShort}</span>`) : ''}<span class="badge${badgeCls}">${badgeText}</span></div>
    </div>
    ${raw(guidanceHTML)}
    <div class="egress-episode-actions">${raw(expectButtons)}${raw(inspect)}${raw(revoke)}${links}${!inference ? raw(html`<button type="button" class="btn btn-ghost btn-sm" data-action="assess-egress-episode" data-id="${id}">Ask advisor</button>`) : ''}</div>
    <details class="egress-tech"><summary>Technical details</summary><dl class="egress-tech-grid">${raw(techRows)}</dl></details>
  </article>`;
}

// egressAfterExpect: the episodes and attention queue once an expectation of
// kind 'destination' or 'scope' is saved from episodeId. The episodes it
// covers read expected and leave the decisions; the next reload names the
// rule.
function egressAfterExpect(t, episodeId, kind) {
  const rows = t.egressEpisodes || [];
  const row = rows.find(r => r.id === episodeId);
  if (!row) return { egressEpisodes: rows, posture: t.posture };
  const o = row.observed || {};
  const s = o.scope || {};
  const covers = r => {
    const ro = r.observed || {};
    const rs = ro.scope || {};
    if (rs.agent !== s.agent) return false;
    return kind === 'scope'
      ? !!ro.scope_complete && rs.exe_path === s.exe_path && rs.harness === s.harness && rs.workspace === s.workspace
      : ro.host === o.host && ro.protocol === o.protocol && ro.port === o.port;
  };
  const ids = new Set(rows.filter(covers).map(r => r.id));
  return {
    egressEpisodes: rows.map(r => ids.has(r.id) ? { ...r, expected: true, candidate: false } : r),
  };
}

// Context is an exact server ID, never a host- or scope-derived association.
function protectionContextHTML(context, rules, episodes) {
  if (!context) return '';
  const rule = (rules || []).find(rule => rule.id === context.ruleId);
  const origin = (episodes || []).find(row => row.id === context.episodeId && row.observed?.recurring);
  let message, unavailable = false;
  if (context.phase === 'traffic') {
    unavailable = !origin;
    message = origin ? 'Returned to the original activity.' : 'The original activity is no longer available. Recurring connections remain below.';
  } else if (rule && !rule.revoked_at) {
    message = 'Saved expectation for this activity. Its scope and rationale are shown below.';
  } else if (context.status === 'loading') {
    message = 'Loading the saved expectation…';
  } else {
    unavailable = true;
    message = context.status === 'error' ? 'The saved expectation could not be loaded. Return to traffic to continue.'
      : rule?.revoked_at ? 'This expectation was revoked.' : 'This expectation is no longer available.';
  }
  return html`<div class="protection-context${unavailable ? ' protection-context-unavailable' : ''}" tabindex="-1" role="status"><p>${message}</p>${context.phase === 'rules' ? raw('<button type="button" class="btn btn-ghost btn-sm" data-action="back-egress-context">Back to traffic</button>') : ''}</div>`;
}

function renderEgressEpisodes() {
  const SA = window.SA;
  const container = document.getElementById('recurring-egress-container');
  const badge = document.getElementById('badge-recurring-egress');
  if (!container) return;
  const rows = (SA.t.egressEpisodes || []).filter(row => row.observed && row.observed.recurring);
  if (badge) badge.textContent = rows.filter(row => row.candidate).length;
  const context = SA.protectionContext?.phase === 'traffic' ? SA.protectionContext : null;
  const focused = container.contains(document.activeElement) ? document.activeElement : null;
  const focusedEpisode = focused?.closest('[data-egress-episode-id]')?.dataset.egressEpisodeId;
  const existingFold = container.querySelector('.egress-carriers-fold');
  const openEpisodes = new Set([...container.querySelectorAll('.egress-tech[open]')]
    .map(details => details.closest('[data-egress-episode-id]').dataset.egressEpisodeId));

  const primary = [];
  const carriers = [];
  for (const row of rows) {
    if (!row.candidate && egressFriendlyHost(row.observed.host).isCarrier) carriers.push(row);
    else primary.push(row);
  }
  const foldCarriers = primary.length > 0 && carriers.length > 0 && !carriers.some(row => row.id === context?.episodeId);
  const episodePart = row => ({ key: 'episode:' + row.id, html: egressEpisodeHTML(row, context?.episodeId === row.id) });
  const parts = [];
  if (context) parts.push({ key: 'context', html: protectionContextHTML(context, SA.t.expectedEgress, rows) });
  parts.push(...(foldCarriers ? primary : rows).map(episodePart));
  if (foldCarriers) {
    parts.push({
      key: 'recurring-carriers',
      html: '<details class="egress-carriers-fold" data-key="recurring-carriers"><summary></summary><div class="egress-carriers-rows"></div></details>',
    });
  }
  patchList(container, parts, {key:p => p.key, html:p => p.html,
    empty:'<div class="empty"><span>No recurring connection pattern observed yet</span></div>'});
  const fold = container.querySelector('.egress-carriers-fold');
  if (fold) {
    fold.querySelector('summary').textContent = `Cloud & CDN connections (${carriers.length})`;
    patchList(fold.querySelector('.egress-carriers-rows'), carriers.map(episodePart), { key: p => p.key, html: p => p.html });
    if (!existingFold && carriers.some(row => openEpisodes.has(row.id))) fold.open = true;
  }
  const cards = [...container.querySelectorAll('article[data-egress-episode-id]')];
  for (const card of cards) {
    if (openEpisodes.has(card.dataset.egressEpisodeId)) card.querySelector('.egress-tech').open = true;
  }
  if (focused && document.activeElement !== focused) {
    const target = cards.find(card => card.dataset.egressEpisodeId === focusedEpisode);
    if (target && fold?.contains(target)) fold.open = true;
    const control = focused.matches('.egress-tech > summary') ? target?.querySelector('.egress-tech > summary')
      : target && [...target.querySelectorAll('[data-action]')].find(node => node.dataset.action === focused.dataset.action
        && node.dataset.kind === focused.dataset.kind && node.dataset.session === focused.dataset.session);
    (control || target || container.querySelector('.protection-context'))?.focus({preventScroll:true});
  }
}

function renderExpectedEgressRules() {
  const SA = window.SA;
  const container = document.getElementById('expected-egress-container');
  const badge = document.getElementById('badge-expected-egress');
  if (!container) return;
  const rules = (SA.t.expectedEgress || []).filter(rule => !rule.revoked_at);
  if (badge) badge.textContent = rules.length;
  SA.renderPolicyOverview?.();
  const context = SA.protectionContext?.phase === 'rules' ? SA.protectionContext : null;
  const focused = container.contains(document.activeElement) ? document.activeElement : null;
  const focusedRule = focused?.closest('[data-expected-egress-rule]')?.dataset.expectedEgressRule;
  const focusedAction = focused?.dataset.action;
  const groups = new Map();
  for (const rule of rules) {
    const harness = rule.harness || rule.agent || 'all';
    if (!groups.has(harness)) groups.set(harness, []);
    groups.get(harness).push(rule);
  }
  const parts = [...groups.keys()].sort((a,b) => a.localeCompare(b)).map(harness => ({key:'harness:' + harness,
    html:html`<section class="policy-harness-group"><div class="policy-harness-title">${harness === 'all' ? 'All harnesses' : raw(harnessChipHTML(harness, {label:true}))}</div><div class="policy-list" data-expected-harness="${harness}"></div></section>`}));
  if (!rules.length) parts.push({key:'empty',html:'<div class="empty"><span>No expected connections saved</span></div>'});
  if (context) parts.unshift({key:'context',html:protectionContextHTML(context, SA.t.expectedEgress, SA.t.egressEpisodes)});
  patchList(container, parts, {key:p => p.key,html:p => p.html});
  for (const list of container.querySelectorAll('[data-expected-harness]')) {
    patchList(list, groups.get(list.dataset.expectedHarness) || [], {key:rule => rule.id,
      html:rule => expectedEgressRuleHTML(rule, context?.ruleId === rule.id)});
  }
  if (focused && !focused.isConnected) {
    const target = focusedRule ? [...container.querySelectorAll('[data-expected-egress-rule]')].find(node => node.dataset.expectedEgressRule === focusedRule) : null;
    const action = target && [...target.querySelectorAll('[data-action]')].find(node => node.dataset.action === focusedAction);
    (action || target || container.querySelector('.protection-context'))?.focus({preventScroll:true});
  }
}

function expectedEgressRuleHTML(rule, selected = false) {
  const scope = rule.kind === 'scope'
    ? `All destinations · ${rule.agent} · ${rule.exe_path} · ${rule.harness} · ${rule.workspace}`
    : `${rule.host}:${rule.port} · ${rule.protocol} · ${rule.agent}`;
  return html`<div class="expected-egress-row${selected ? ' is-context-target' : ''}" data-expected-egress-rule="${rule.id}" tabindex="-1" role="group" aria-label="Saved expectation"${selected ? raw(' aria-current="true"') : ''}><span><strong>${scope}</strong><span>${rule.rationale || 'Marked expected by the operator'}</span></span>
    <button type="button" class="btn btn-ghost btn-sm" data-action="revoke-expected-egress" data-id="${rule.id}">Revoke</button></div>`;
}

// The uninspected list as keyed parts, one root element each: per agent a
// head (with its bulk-allow buttons) then one row per endpoint, the vendor
// API rollups, the CDN/cloud carriers and the infra apps. Pure but for
// fmtAge's clock.
function uninspectedParts(rows, advisorOn) {
  const { unknown, vendors, carriers, apps } = groupUninspected(rows);
  const parts = [];
  for (const [agent, list] of unknownByAgent(unknown)) {
    parts.push({ key: 'agent:' + agent, html: html`<div class="egress-agent-lead"><div class="egress-agent-head">${raw(agentHeadInnerHTML(agent, list))}</div>${raw(bulkAllowHTML(agent, list))}</div>` });
    for (const e of list) parts.push({ key: `ep:${e.agent}|${e.host}`, html: egressRowHTML(e, advisorOn), count: 1 });
  }
  if (vendors.length > 0) {
    parts.push({ key: 'vendors', html: html`<div class="egress-agent-lead"><div class="egress-agent-head">${raw(VENDOR_HEAD_HTML)}</div></div>` });
    for (const g of vendors) parts.push({ key: `vendor:${g.agent}|${g.org}`, html: html`<div class="egress-vendor">${raw(vendorRollupHTML(g, advisorOn))}</div>`, count: g.rows.length });
  }
  if (carriers.length > 0) parts.push({ key: 'carriers', html: carriersHTML(carriers), count: carriers.length });
  if (apps.length > 0) parts.push({ key: 'infra-apps', html: infraAppsHTML(apps, advisorOn), count: apps.length });
  return parts;
}

// Unknown endpoints grouped by agent, most-used first within an agent.
function unknownByAgent(unknown) {
  const byAgent = new Map();
  for (const e of unknown) {
    if (!byAgent.has(e.agent)) byAgent.set(e.agent, []);
    byAgent.get(e.agent).push(e);
  }
  for (const list of byAgent.values()) list.sort((a, b) => (b.count || 0) - (a.count || 0));
  return [...byAgent.entries()];
}

// An agent's head: its name and the endpoint count.
function agentHeadInnerHTML(agent, list) {
  return html`<span class="egress-agent-name">${agent}</span><span class="fw-metric dim">${list.length} uninspected endpoint${list.length === 1 ? '' : 's'}</span>`;
}

// One bulk decision per host-suffix family that has two or more hosts.
function bulkAllowHTML(agent, list) {
  const bulkGroups = {};
  for (const e of list) (bulkGroups[hostSuffix(e.host)] = bulkGroups[hostSuffix(e.host)] || []).push(e);
  const bulkButtons = Object.entries(bulkGroups)
    .filter(([, g]) => g.length >= 2)
    .sort((a, b) => b[1].length - a[1].length)
    .map(([suffix, g]) =>
      html`<button class="btn btn-ghost btn-sm" data-action="bulk-allow" data-agent="${agent}" data-hosts="${g.map(e => e.host).join(',')}"><svg class="icon"><use href="#i-shield"/></svg><span>Allow all ${g.length} ${suffix} hosts</span></button>`).join('');
  return bulkButtons ? html`<div class="bulk-allow">${raw(bulkButtons)}</div>` : '';
}

const VENDOR_HEAD_HTML = html`<span class="egress-agent-name">Vendor APIs</span><span class="fw-metric dim">the agent's own model or tooling vendor, reached without the proxy — decide: Allow it, or Route the agent through the proxy</span>`;

// CDN/cloud carriers: one routing note per org, collapsed.
function carriersHTML(infra) {
  const infraByOrg = {};
  for (const e of infra) {
    (infraByOrg[e.infra] = infraByOrg[e.infra] || { endpoints: 0, hits: 0 });
    infraByOrg[e.infra].endpoints += 1;
    infraByOrg[e.infra].hits += e.count || 0;
  }
  const orgRows = Object.entries(infraByOrg)
    .sort((a, b) => b[1].endpoints - a[1].endpoints)
    .map(([org, v]) => html`<div class="mute-row"><span class="mute-pair">${org}</span><span class="fw-metric dim">${v.endpoints} endpoint${v.endpoints === 1 ? '' : 's'} · ${v.hits}× in 24h</span></div>`).join('');
  return html`<details class="infra-group" data-key="carriers"><summary>Known cloud/CDN infrastructure (${infra.length} endpoint${infra.length === 1 ? '' : 's'}) — these are the agents' own API carriers (Anthropic, OpenAI, GitHub, AWS…); nothing to decide, shown for completeness</summary>${raw(orgRows)}</details>`;
}

// Infra apps (IDEs, the Claude app, model servers): their endpoints,
// collapsed and not counted in the egress warning — they are not agents.
function infraAppsHTML(apps, advisorOn) {
  const names = [...new Set(apps.map(e => e.agent))].sort().join(', ');
  return html`<details class="infra-group" data-key="infra-apps"><summary>Infrastructure apps (${apps.length} endpoint${apps.length === 1 ? '' : 's'} from ${names}) — IDEs, the Claude app and model servers are not agents and are not counted in the egress warning</summary>${apps.map(e => raw(egressRowHTML(e, advisorOn)))}</details>`;
}

function renderSources() {
  const SA = window.SA;

  const list = document.getElementById('sources-list');
  const badge = document.getElementById('badge-sources-count');
  const sources = SA.t.sources || [];

  badge.textContent = sources.length;

  if (sources.length === 0) {
    list.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-key"/></svg><span>No secret files watched yet — add the credential files whose keys must never leave</span></div>`;
    return;
  }

  list.innerHTML = sources.map(s => {
    const isUser = s.origin === 'user';
    const remove = isUser
      ? html`<button class="source-remove" title="Stop watching" data-action="remove-source" data-source="${s.source}"><svg class="icon"><use href="#i-close"/></svg></button>`
      : html`<span class="origin-chip config">CONFIG</span>`;
    return html`
      <div class="source-item">
        <svg class="icon source-ico"><use href="#i-key"/></svg>
        <span class="source-path">${s.source}</span>
        ${isUser ? raw('<span class="origin-chip user">USER</span>') : ''}
        ${raw(remove)}
      </div>
    `;
  }).join('');
}

// Dim label naming who a host is: the org (with "· telemetry" for analytics
// endpoints) and the reverse name when it differs from the host.
function identityLabel(e) {
  const id = (e && e.identity) || {};
  const parts = [];
  if (id.org) parts.push(id.class === 'telemetry' ? `${id.org} · telemetry` : id.org);
  if (id.name && id.name !== e.host) parts.push(id.name);
  return parts.join(' · ');
}

// Split uninspected rows four ways: CDN/cloud carriers (infra set), infra
// apps (agent_kind infra: IDEs, the Claude app, model servers), the agents'
// own vendor APIs (identity.class vendor, no infra) rolled up per (agent,
// org), and the rest — cloud and telemetry hosts included, since those can
// front anyone. Pure — unit-tested in packaging/test/console.
function groupUninspected(rows) {
  const unknown = [];
  const carriers = [];
  const apps = [];
  const byKey = new Map();
  for (const e of rows || []) {
    if (e.infra) { carriers.push(e); continue; }
    if (e.agent_kind === 'infra') { apps.push(e); continue; }
    const org = e.identity && e.identity.class === 'vendor' && e.identity.org;
    if (!org) { unknown.push(e); continue; }
    const key = e.agent + '|' + org;
    let g = byKey.get(key);
    if (!g) {
      g = { agent: e.agent, org, rows: [], count: 0, first_seen: '' };
      byKey.set(key, g);
    }
    g.rows.push(e);
    g.count += e.count || 0;
    if (e.first_seen && (!g.first_seen || Date.parse(e.first_seen) < Date.parse(g.first_seen))) g.first_seen = e.first_seen;
  }
  const vendors = [...byKey.values()];
  for (const g of vendors) g.rows.sort((a, b) => (b.count || 0) - (a.count || 0));
  vendors.sort((a, b) => b.count - a.count);
  apps.sort((a, b) => (b.count || 0) - (a.count || 0));
  return { unknown, vendors, carriers, apps };
}

// One (agent, vendor) rollup: a single decision row, the endpoints behind a
// <details>.
function vendorRollupHTML(g, advisorOn) {
  const first = g.first_seen ? fmtAge(g.first_seen, Date.now()) : '';
  const n = g.rows.length;
  const facts = [
    html`${n} endpoint${n === 1 ? '' : 's'}`,
    html`<b>${g.count}×</b> in 24h`,
    first ? html`first seen ${first} ago` : '',
  ].filter(Boolean).join(' · ');
  const agent = g.agent;
  return html`<div class="fw-rule egress-row">
    <div class="fw-rule-main">
      <span class="fw-rule-id">${agent} → ${g.org}</span>
      <div class="fw-metrics"><span class="fw-metric dim">${raw(facts)}</span></div>
    </div>
    <div class="egress-actions">
      <button class="btn btn-primary btn-sm" data-action="bulk-allow" data-agent="${agent}" data-hosts="${g.rows.map(e => e.host).join(',')}" title="Mark these ${g.org} endpoints expected for ${agent}; they leave this list"><svg class="icon"><use href="#i-shield"/></svg><span>Allow all for ${agent}</span></button>
      <button class="btn btn-ghost btn-sm" data-action="endpoint-detail" data-host="${g.rows[0].host}" data-agent="${agent}" title="Identify the busiest endpoint and see every connection to it"><svg class="icon"><use href="#i-activity"/></svg><span>Evidence</span></button>
    </div>
  </div>
  <details class="infra-group" data-key="${`vendor:${g.agent}|${g.org}`}"><summary>${n} ${g.org} endpoint${n === 1 ? '' : 's'} for ${agent}</summary>${g.rows.map(e => raw(egressRowHTML(e, advisorOn)))}</details>`;
}

function fillUninspected(bodyEl) {
  const SA = window.SA;
  // A refill (after allow, remove, or an advisor verdict) must not snap shut a
  // disclosure the operator opened or jump the scroll position.
  const opened = new Set([...bodyEl.querySelectorAll('details[data-key][open]')].map(d => d.dataset.key));
  const scroll = bodyEl.scrollTop;

  const rows = SA.t.uninspected || [];
  if (rows.length === 0) {
    bodyEl.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-globe"/></svg><span>No uninspected endpoints in the last 24h — the blind spot is closed</span></div>`;
    return;
  }
  const vis = inspectionVisible(SA.t.status, SA.t.audit);
  const advisorOn = vis.advisor;
  // Split actionable unknowns from the agents' own vendor APIs and CDN/cloud
  // carriers: 130 Cloudflare IPs is one routing note, not 130 rows to review.
  const { unknown, vendors, carriers: infra, apps } = groupUninspected(rows);

  // Frame the job: these are connections the agents made that bypassed the
  // inspection proxy, so the operator's decision is "is this expected for
  // this agent?" — not "do you know what 160.79.104.10 is?".
  let markup = html`<div class="uninspected-expl">
    <b>What this is:</b> these agents connected directly to the internet, bypassing the inspection proxy — usually an app with pinned TLS certs or tooling that ignores the proxy environment.
    <br><b>What to do:</b> for each endpoint, <b>Allow</b> it if it's expected for that agent (future connections stop asking), or <b>Route</b> the agent through the proxy to inspect it instead. ${raw(advisorOn ? 'Not sure? <b>Ask the advisor</b> for a plain-English read.' : '<b>Advisor is off</b> — enable it in Settings for automatic endpoint guidance.')}
  </div>`;

  if (unknown.length === 0) {
    markup += html`<div class="empty"><svg class="icon"><use href="#i-globe"/></svg><span>No unknown endpoints — everything unrouted is a known vendor API, a cloud/CDN carrier or an infrastructure app (below)</span></div>`;
  }

  // Group by agent so the operator reads "cursor is reaching 12 hosts"
  // rather than twelve loose rows.
  markup += unknownByAgent(unknown).map(([agent, list]) => html`<div class="egress-agent-group">
      <div class="egress-agent-head">${raw(agentHeadInnerHTML(agent, list))}</div>
      ${raw(bulkAllowHTML(agent, list))}
      ${list.map(e => raw(egressRowHTML(e, advisorOn)))}
    </div>`).join('');

  if (vendors.length > 0) {
    markup += html`<div class="egress-agent-group">
      <div class="egress-agent-head">${raw(VENDOR_HEAD_HTML)}</div>
      ${vendors.map(g => raw(vendorRollupHTML(g, advisorOn)))}
    </div>`;
  }

  if (infra.length > 0) markup += carriersHTML(infra);
  if (apps.length > 0) markup += infraAppsHTML(apps, advisorOn);
  bodyEl.innerHTML = markup;
  for (const d of bodyEl.querySelectorAll('details[data-key]')) if (opened.has(d.dataset.key)) d.open = true;
  bodyEl.scrollTop = scroll;
}

// One uninspected endpoint as a decision row: what/who/when on the left, the
// advisor's read in the middle, and the concrete actions on the right.
function egressRowHTML(e, advisorOn) {
  const first = e.first_seen ? fmtAge(e.first_seen, Date.now()) : '';
  const last = e.last_seen ? fmtAge(e.last_seen, Date.now()) : '';
  const idLabel = identityLabel(e);
  const facts = [
    html`<b>${e.count || 0}×</b> in 24h`,
    last ? html`last ${last} ago` : '',
    first ? html`first seen ${first} ago` : '',
    e.session_id ? html`session ${String(e.session_id).slice(0, 8)}` : '',
  ].filter(Boolean).join(' · ');

  let advisor;
  if (e.assessment) {
    advisor = html`<span class="advisor-chip adv-${e.assessment}" title="${e.rationale || ''}">advisor: ${e.assessment}</span>`;
    if (e.rationale) advisor += html`<div class="egress-advice">${e.rationale}</div>`;
  } else if (advisorOn) {
    advisor = html`<button class="btn btn-ghost btn-sm" data-action="assess-host" data-agent="${e.agent}" data-host="${e.host}"><svg class="icon"><use href="#i-agent"/></svg><span>Ask the advisor</span></button>`;
  } else {
    advisor = html`<span class="fw-metric dim">advisor off</span>`;
  }

  return html`<div class="fw-rule egress-row">
    <div class="fw-rule-main">
      <span class="fw-rule-id">${e.host}</span>${idLabel ? raw(html` <span class="fw-metric dim">${idLabel}</span>`) : ''}
      <div class="fw-metrics"><span class="fw-metric dim">${raw(facts)}</span></div>
      ${raw(advisor)}
    </div>
    <div class="egress-actions">
      <button class="btn btn-primary btn-sm" data-action="allow-host" data-agent="${e.agent}" data-host="${e.host}" title="Mark this endpoint expected for ${e.agent}; it leaves this list"><svg class="icon"><use href="#i-shield"/></svg><span>Allow</span></button>
      <button class="btn btn-ghost btn-sm" data-action="endpoint-detail" data-host="${e.host}" data-agent="${e.agent}" title="Identify this endpoint and see every connection to it"><svg class="icon"><use href="#i-activity"/></svg><span>Evidence</span></button>
    </div>
  </div>`;
}
