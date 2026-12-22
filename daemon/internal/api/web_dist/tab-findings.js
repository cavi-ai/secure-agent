// Home: the decisions waiting on the operator and the findings history. Both
// lists render one row per thing from a view; a row's detail body renders
// only while the row is open.

function coveragePathLabel(p) {
  return ({observed: 'activity observed', 'not-observed': 'not observed', unsupported: 'not supported', unattributed: 'session identity unresolved', stale: 'last-known data; refresh failed', off: 'proxy off'})[(p || {}).state] || 'unknown';
}

function renderCoverage() {
  const status = window.SA.t.status || {};
  const p = window.SA.t.posture || {};
  const panel = document.getElementById('coverage-center');
  const list = document.getElementById('coverage-list');
  const badge = document.getElementById('badge-coverage-count');
  if (!panel || !list) return;
  const items = (p.coverage_items || []).filter(monitoringItemActive);
  const harnesses = (status.coverage && status.coverage.harnesses) || [];
  const sessions = (status.coverage && status.coverage.sessions) || [];
  const probes = (status.coverage && status.coverage.probes) || [];
  const hooks = hookMonitoringModel(status.hook_ingestion,window.SA.t.sessions,window.SA.postureHealth);
  const hookSetup = hooks.available;
  const showHooks=hookSetup || hooks.rows.length>0;
  panel.hidden = items.length === 0;
  const monitoringIssue=items.length>0;
  panel.dataset.gap=String(monitoringIssue);
  const title=document.getElementById('coverage-title');
  if(title) title.textContent=monitoringIssue?'Monitoring needs attention':'Monitoring';
  if (badge) badge.textContent = items.length ? Number(p.coverage_count) || items.length : sessions.length ? `${sessions.length} sessions` : showHooks ? hooks.rows.length ? `${hooks.rows.length} runtime${hooks.rows.length===1?'':'s'}` : 'Hook diagnostics' : '0 sessions';
  const markup = items.map(it => {
    const hookIssue = ['hook_evidence_gap','hook_delivery_unknown'].includes(it.kind);
    const host = hookIssue && hooks.rows.flatMap(row=>row.reports).find(row => 'hook-gap:'+row.report.forwarder_id === it.id || 'hook-unknown:'+row.report.forwarder_id === it.id);
    const action = hookIssue
      ? html`<button type="button" class="btn btn-ghost btn-sm" ${host ? raw(html`data-action="hook-delivery-inspect" data-id="${host.report.forwarder_id}"`) : raw('data-action="hook-setup"')}>${host ? 'Inspect delivery' : 'Hook setup and verification'}</button>`
      : it.kind === 'uninspected_egress'
      ? '<button type="button" class="btn btn-ghost btn-sm" data-action="open-uninspected">Review endpoints</button>'
      : it.kind === 'collector_down' && it.id === 'eslogger'
        ? '<button type="button" class="btn btn-ghost btn-sm" data-action="open-fda">Open permissions</button>'
        : ['event_loss', 'storage_loss', 'storage_read_failure'].includes(it.kind) || it.id === 'eslogger'
          ? '<button type="button" class="btn btn-ghost btn-sm" data-action="monitoring-diagnostics">Inspect monitoring</button>'
        : '<span class="coverage-guidance">Check Setup &amp; Permissions in the menu bar</span>';
    return html`<div class="coverage-row"><span><strong>${it.title}</strong><span>${it.detail || ''}</span></span>${raw(action)}</div>`;
  }).join('');
  renderCoverageContent(list, markup);
  const diagnostics = document.getElementById('monitoring-diagnostics');
  if (diagnostics) diagnostics.hidden = !showHooks && !sessions.length && !probes.length && !harnesses.length;
  const diagnosticsHTML = (showHooks ? html`<details class="coverage-diagnostics" data-hook-disclosure="monitoring"><summary>Hook monitoring details</summary>${raw(hookMonitoringHTML(hooks))}</details>` : '') + (hookSetup ? '<button type="button" class="link-btn" data-action="hook-setup">Hook setup and verification</button>' : '') + (sessions.length ? html`<details class="coverage-harness" data-coverage-disclosure="sessions"><summary>Per-session coverage · ${sessions.length}</summary>${sessions.map(s => {
    const path = (name, p = {}) => {
      p = p || {};
      return html`<span>${name}: ${coveragePathLabel(p)}${p.last_seen ? ` · ${p.last_seen}` : ''}</span><span class="coverage-guidance">${p.detail || ''}</span>`;
    };
    return raw(html`<details class="coverage-session" data-coverage-disclosure="${JSON.stringify(s.session_id ? ['session', s.session_id] : ['unresolved', s.harness || '', s.workspace || ''])}" data-session-id="${s.session_id || ''}"><summary>${s.workspace || s.harness || 'Unresolved session'} · Guard: ${coveragePathLabel(s.guard)}</summary><div class="coverage-row"><span><strong>${s.harness || ''}${s.session_id ? '' : ' · session identity unresolved'}</strong>${raw(path('Trace', s.trace))}${raw(path('Guard', s.guard))}${raw(path('Payload inspection', s.payload))}</span></div></details>`);
  })}<p class="coverage-guidance">Observations belong to each session. An installed-hook check and activity in another session do not prove this session is protected.</p>${status.coverage.sessions_truncated ? raw('<p class="coverage-guidance">More sessions are running than this list can show. Coverage for the remaining sessions is not shown.</p>') : ''}</details>` : '')
  + (probes.length ? html`<details class="coverage-harness" data-coverage-disclosure="probes"><summary>Installed hook checks</summary>${probes.map(p => raw(html`<div class="coverage-row"><span><strong>${p.harness} · ${p.state}</strong><span>${p.hook_path}</span><span>Checked ${p.checked_at}</span><span>${p.detail}</span></span></div>`))}</details>` : '')
  + (harnesses.length ? html`<details class="coverage-harness" data-coverage-disclosure="agents"><summary>Per-agent coverage</summary>${harnesses.map(h => {
    const trace = !h.trace_supported ? 'not supported' : h.trace_last_seen ? 'activity observed in 24h' : 'supported; no activity observed in 24h';
    const guard = !h.guard_supported ? 'not supported' : h.hook_last_seen ? 'hook activity observed in 24h' : 'supported; no hook activity observed in 24h';
    return raw(html`<div class="coverage-row"><span><strong>${h.name}</strong><span>Trace: ${trace} · Guard: ${guard}</span></span></div>`);
  })}<p class="coverage-guidance">${status.proxy_enabled
    ? 'Payload inspection covers connections routed through the proxy; review Egress for coverage.'
    : 'Payload inspection is off (proxy disabled).'} Recent harness activity does not prove every current session is guarded.</p></details>` : '');
  renderCoverageContent(document.getElementById('monitoring-diagnostic-list'), diagnosticsHTML);
}

function renderCoverageContent(list, markup) {
  if (!list || list.coverageHTML === markup) return;
  const disclosures = '[data-hook-disclosure], [data-coverage-disclosure]';
  const key = el => el?.dataset.hookDisclosure ? 'hook:' + el.dataset.hookDisclosure : el?.dataset.coverageDisclosure ? 'coverage:' + el.dataset.coverageDisclosure : null;
  const open=new Set([...(list.querySelectorAll?.(disclosures) || [])].filter(el=>el.open).map(key));
  const focused=document.activeElement;
  const action=focused?.closest?.('[data-action]');
  const focusKey=action && list.contains?.(action) ? JSON.stringify(action.dataset) : null;
  const summaryKey=focused?.matches?.('summary') && key(focused.parentElement);
  list.innerHTML=markup;
  list.coverageHTML=markup;
  for(const el of list.querySelectorAll?.(disclosures) || []) if(open.has(key(el))) el.open=true;
  const replacement=focusKey ? [...(list.querySelectorAll?.('[data-action]') || [])].find(el=>JSON.stringify(el.dataset)===focusKey)
    : summaryKey ? [...(list.querySelectorAll?.(disclosures) || [])].find(el=>key(el)===summaryKey)?.querySelector('summary') : null;
  replacement?.focus({preventScroll:true});
}

// ---------- shared row parts ----------

const PATTERN_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// homeContext: one render's lookups — flags, patterns, routine groups and
// incidents by id — with the clock and the advisor state.
function homeContext(SA) {
  const status = SA.t.status || {};
  const health = status.advisor_health || null;
  return {
    SA, now: Date.now(),
    flags: new Map((SA.t.flags || []).map(f => [f.id, f])),
    patterns: new Map((SA.t.patterns || []).map(p => [p.key, p])),
    routine: new Map((SA.t.routine || []).map(r => [r.key, r])),
    incidents: new Map((SA.t.incidents || []).map(i => [i.id, i])),
    advisor: inspectionVisible(status, SA.t.audit).advisor
      ? { offline: !!(health && health.circuit_open), error: (health && health.last_error) || 'model server unreachable' }
      : null,
  };
}

// clockText: "14:03" for today, else "Oct 6".
function clockText(iso, nowMs) {
  const t = new Date(iso);
  if (!iso || isNaN(t)) return '';
  const pad = n => String(n).padStart(2, '0');
  if (t.toDateString() === new Date(nowMs || Date.now()).toDateString()) return pad(t.getHours()) + ':' + pad(t.getMinutes());
  return `${PATTERN_MONTHS[t.getMonth()]} ${t.getDate()}`;
}

// riskOf: a row's risk — the served assessment with its review state, else
// the legacy disposition. An unknown risk at detector severity 3 is critical.
function riskOf(a, legacy, severity) {
  const d = assessmentDisplay(a, legacy);
  const review = a && { reviewed: 'Reviewed', 'closed-reported': 'Closure reported' }[a.review_state];
  const critical = a
    ? a.risk === 'critical' || (a.risk === 'unknown' && (Number(severity) >= 3 || (legacy || {}).state === 'critical'))
    : (legacy || {}).state === 'critical';
  return { cls: DISPOSITION_CLASS[d.state] || 'disp-warning', text: [d.text, review].filter(Boolean).join(' · '), critical };
}

// retriageItem: Re-run advisor as a menu item — a spinner label while the
// model re-reads, disabled while the advisor is offline; null when it is off.
function retriageItem(ctx, id) {
  if (!ctx.advisor) return null;
  if (ctx.SA.pendingRetriage && ctx.SA.pendingRetriage.has(id)) return { label: 'Advisor re-reading…', attrs: '', disabled: true };
  if (ctx.advisor.offline) return { label: 'Advisor offline', attrs: '', disabled: true, title: `Advisor offline — verdicts paused (${ctx.advisor.error})` };
  return { label: 'Re-run advisor', attrs: html`data-action="retriage" data-id="${id}"`, title: 'Ask the local model to re-read this flag' };
}

// bodyHTML: a row's detail — the lead sentence, the parts in between, the
// actions, and the raw evidence behind a closed Details.
function bodyHTML(attrs, b) {
  return html`<div class="row-body" ${raw(attrs)}>`
    + (b.lead ? html`<p class="body-lead">${b.lead}</p>` : '')
    + (b.parts || '')
    + (b.actions ? html`<div class="body-actions">${raw(b.actions)}</div>` : '')
    + (b.evidence ? html`<details class="body-evidence"><summary>${b.evidenceLabel || 'Evidence'}</summary>${raw(b.evidence)}</details>` : '')
    + '</div>';
}

function evidenceChainHTML(f) {
  const chain = buildEvidenceChain(f);
  return chain.length ? html`<div class="chain">${chain.map((n, j) => raw((j > 0 ? '<span class="chain-link" aria-hidden="true"></span>' : '')
    + html`<div class="chain-node ${n.cls}"><span class="cn-icon"><svg class="icon"><use href="#${n.icon}"/></svg></span>`
    + html`<span class="cn-body"><span class="cn-label">${n.label}</span><span class="cn-sub">${n.sub}</span></span></div>`))}</div>` : '';
}

// findingFactsHTML: the raw facts behind an explained flag — rule, file,
// destinations, pid, session, timestamps — as a definition list.
function findingFactsHTML(f) {
  const ex = f.explain;
  const c = ex.context || {};
  const s = ex.subject || {};
  const dest = (ex.egress || []).map(e => {
    const addr = e.port ? (e.host.includes(':') ? `[${e.host}]:${e.port}` : `${e.host}:${e.port}`) : e.host;
    return e.org ? `${addr} (${e.org})` : addr;
  }).join(', ');
  const facts = [
    ['Rule', f.rule], ['Matched rule', s.rule], ['File', s.path], ['Destinations', dest],
    ['PID', f.pid], ['Session', f.session_id || c.session_id], ['Raised', f.ts],
    ['Tool', c.tool ? c.tool + (c.tool_at ? ' at ' + c.tool_at : '') : ''], ['Model', c.model],
  ].filter(([, v]) => v !== undefined && v !== null && v !== '');
  return html`<dl class="finding-facts">${facts.map(([k, v]) => raw(html`<dt>${k}</dt><dd>${k === 'File'
    ? raw(html`<button type="button" class="file-link" data-action="open-file" data-path="${v}">${v}</button>`)
    : v}</dd>`))}</dl>`;
}

// ---------- detail bodies, shared by both lists ----------

// flagActionItems: an explained flag's served actions plus What to do,
// Re-run advisor and the session link; an unexplained flag gets the
// console's own Dismiss, mutes and Kill.
function flagActionItems(f, ctx) {
  const retriage = retriageItem(ctx, f.id);
  const session = f.session_id ? { label: 'View session in timeline', attrs: html`data-action="filter-session" data-session="${f.session_id}"` } : null;
  if (f.explain) {
    return explainActionItems(f, [{ label: 'What to do', attrs: html`data-action="open-plan" data-subject="flag:${f.id}"` }, retriage, session].filter(Boolean));
  }
  const agent = f.agent || '';
  const host = flagHost(f);
  return [
    { label: 'Dismiss', attrs: html`data-action="dismiss-flag" data-id="${f.id}"`, title: 'Mark reviewed — this flag leaves the list; the rule keeps watching', bar: true },
    retriage, session,
    f.advisor && f.advisor.assessment === 'benign' && host
      ? { label: 'Mute rule+host', attrs: html`data-action="mute-flag" data-rule="${f.rule}" data-host="${host}" data-agent="${agent}"`, title: `Stop flagging ${f.rule} for ${host} — reversible` } : null,
    isKeychainRule(f.rule)
      ? { label: 'Dismiss this flag class', attrs: html`data-action="mute-rule" data-rule="${f.rule}" data-agent="${agent}"`, title: `Stop flagging ${f.rule}${f.agent ? ' for ' + f.agent : ' entirely'} — reversible from the muted list below` } : null,
    { label: `Kill ${f.agent || 'agent'}`, attrs: html`data-action="kill" data-pid="${Number(f.pid) || 0}"`, kind: 'danger', title: `Terminate the agent process tree (pid ${Number(f.pid) || 0})` },
  ].filter(Boolean);
}

function isKeychainRule(rule) {
  return rule === 'keychain-access' || rule === 'keychain-security-cli';
}

// flagBodyHTML: the served sentence, chips and assessment, then the evidence
// chain and facts behind Evidence. actions: false when the row carries them.
function flagBodyHTML(f, ctx, actions = true) {
  const l = explainLines(f, ctx.now);
  const bar = actions ? actionBarHTML(flagActionItems(f, ctx)) : '';
  if (!l) {
    const lines = (f.evidence || []).map(ev => html`<div>${typeof ev === 'string' ? ev
      : ev.text || (ev.sub ? (ev.label || '') + ' (' + ev.sub + ')' : ev.label)}</div>`).join('');
    const a = ctx.advisor && f.advisor && f.advisor.assessment;
    return bodyHTML(html`data-flag-id="${f.id}"`, {
      lead: isKeychainRule(f.rule) ? 'Apps read the keychain to load their own credentials; this is usually routine.' : '',
      parts: a ? html`<p class="body-note"><span class="advisor-chip adv-${a}" title="${f.advisor.rationale || ''}">advisor: ${a}</span></p>` : '',
      actions: bar, evidence: evidenceChainHTML(f) + (lines ? html`<div class="flag-evidence">${raw(lines)}</div>` : ''),
    });
  }
  const ex = f.explain;
  return bodyHTML(html`data-flag-id="${f.id}"`, {
    lead: l.what,
    parts: factChipsHTML(f, l.who)
      + (ex.assessment ? assessmentHTML(ex.assessment) : html`<p class="body-verdict">${l.verdict}</p>`)
      + labelsLineHTML(ex.labels),
    actions: bar,
    evidence: evidenceChainHTML(f) + findingFactsHTML(f) + html`<div class="body-marks">${raw(markButtonsHTML('flag:' + f.id))}</div>`,
  });
}

// Served pattern action ids the console performs.
const PATTERN_CONSOLE_ACTIONS = ['block-firewall', 'expect', 'expect-file', 'review-local', 'inspect-file', 'allow-host', 'mute-rule-host', 'mute-class', 'dismiss-all', 'kill'];

function patternActionLabel(p, a) {
  const agent = p.agent || 'agent';
  if (a.id === 'kill') return `Kill ${agent}`;
  const host = a.body && typeof a.body.host === 'string' ? a.body.host : '';
  if (a.id === 'allow-host' && host.includes(':')) return `Allow this address for ${agent}`;
  return a.label || a.id;
}

// patternActionItems: the served actions, recommended first. The click
// handler reads the request from the served pattern (key + action id +
// host). A pattern dismissed in place keeps its choices, disabled.
function patternActionItems(p) {
  const acts = assessmentActions(p.actions, p.assessment).filter(a => a && PATTERN_CONSOLE_ACTIONS.includes(a.id))
    .map(a => (p.dismissed ? { ...a, disabled: true } : a));
  const attrs = a => {
    const host = a.body && typeof a.body.host === 'string' ? a.body.host : '';
    return html`data-action="explain-act" data-pattern-key="${p.key}" data-action-id="${a.id}"`
      + (host ? html` data-host="${host}"` : '');
  };
  return actionItems(acts, [], attrs, a => patternActionLabel(p, a));
}

// patternBodyHTML: the served summary, its processes, the cadence strip
// (count, window, 24 bars, the cadence phrase, open count), the assessment,
// the actions and the covered flags behind Details.
function patternBodyHTML(p, ctx, actions = true) {
  const d = assessmentDisplay(p.assessment, p.disposition);
  const count = Number(p.count) || 0;
  const open = p.dismissed ? 0 : Number(p.unacked) || 0;
  const covered = new Set(p.flag_ids || []);
  const rows = (ctx.SA.t.flags || []).filter(f => covered.has(f.id));
  const cap = cappedList(rows, 10, null, 'pattern:' + p.key, ctx.SA.expanded);
  const row = f => {
    const t = new Date(f.ts);
    const at = isNaN(t) ? String(f.ts || '') : t.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    return html`<li><button type="button" class="pattern-flag-link" data-action="open-flag" data-id="${f.id}" aria-label="View security flag ${f.id}">`
      + html`<span>${at}</span><span>pid ${Number(f.pid) || 0}</span>`
      + html`${f.session_id ? raw(html`<span>session ${sessionShort(f.session_id)}</span>`) : ''}<code>${f.id}</code><span aria-hidden="true">↗</span></button></li>`;
  };
  const procs = patternProcessesText(p.processes);
  const cadence = [`${count}×`, patternWindowText(p, ctx.now), p.cadence].filter(Boolean).join(' · ');
  return bodyHTML(html`data-pattern-key="${p.key}"`, {
    lead: p.summary,
    parts: (procs ? html`<p class="body-note pattern-processes">${procs}</p>` : '')
      + html`<div class="pattern-cadence"><span class="pattern-bars" role="img" aria-label="Flags per bucket over the window, oldest first">${raw(patternBarsHTML(p.hourly))}</span>`
      + html`<span class="pattern-cadence-text">${cadence} · <b class="pattern-open">${open} open</b></span></div>`
      + (p.assessment ? assessmentHTML(p.assessment) : html`<p class="body-verdict">${(d.text || '') + (d.why ? ': ' + d.why : '')}</p>`),
    actions: actions ? actionBarHTML(patternActionItems(p)) : '',
    evidenceLabel: `Individual flags (${Number(p.flags ?? count) || 0})`,
    evidence: rows.length ? html`<ul class="pattern-flag-list">${cap.shown.map(f => raw(row(f)))}</ul>${raw(cap.more)}`
      : '<p class="pattern-flags-note">None of them is open in the loaded window.</p>',
  });
}

const ROUTINE_CONSOLE_ACTIONS = ['expect-all', 'dismiss-all'];

// routineActionItems: Treat as routine and Dismiss all, read by the click
// handler from the served group (key + action id).
function routineActionItems(rg) {
  const acts = assessmentActions(rg.actions, rg.assessment).filter(a => a && ROUTINE_CONSOLE_ACTIONS.includes(a.id));
  const attrs = a => html`data-action="routine-act" data-routine-key="${rg.key}" data-action-id="${a.id}"`;
  return actionItems(acts, [], attrs, a => a.label || a.id);
}

// routineBodyHTML: the reader, the file area, the agents and the busiest
// destinations as chips, the assessment and the actions.
function routineBodyHTML(rg, actions = true) {
  const dests = rg.destinations || [];
  const more = (Number(rg.destination_count) || 0) - dests.length;
  const chips = [
    rg.reader ? html`<span class="fact"><svg class="icon"><use href="#i-terminal"/></svg>${rg.reader}</span>` : '',
    html`<span class="fact fact-file"><svg class="icon"><use href="#i-doc"/></svg>${rg.area}${rg.files > 1 ? ` · ${Number(rg.files)} files` : ''}</span>`,
    html`<span class="fact"><svg class="icon"><use href="#i-agent"/></svg>${(rg.agents || []).join(', ')}</span>`,
    ...dests.map(x => html`<span class="fact fact-dest" title="${x.host} · cited by ${Number(x.count)} flag${Number(x.count) === 1 ? '' : 's'}"><svg class="icon"><use href="#i-globe"/></svg>${x.org || x.host}</span>`),
    more > 0 ? html`<span class="fact">+${more} more</span>` : '',
  ].filter(Boolean).join('');
  return bodyHTML(html`data-routine-key="${rg.key}"`, {
    lead: rg.summary,
    parts: html`<div class="facts">${raw(chips)}</div>${raw(assessmentHTML(rg.assessment))}`,
    actions: actions ? actionBarHTML(routineActionItems(rg)) : '',
  });
}

function incidentActionItems(inc) {
  const status = (inc.workflow || {}).status || 'open';
  return [
    { label: 'View report', attrs: html`data-action="open-incident" data-id="${inc.id}"`, bar: true },
    status === 'open' ? { label: 'Dismiss', attrs: html`data-action="incident-status" data-id="${inc.id}" data-status="acknowledged" title="Remove from Needs you; keep the report and monitoring"`, bar: true } : null,
    status !== 'resolved' ? { label: 'Report resolved', attrs: html`data-action="incident-status" data-id="${inc.id}" data-status="resolved"` } : null,
  ].filter(Boolean);
}

// incidentBodyHTML: the summary, the advisor's narrative and the reported
// resolution, the workflow actions, and the secrets to rotate as evidence.
function incidentBodyHTML(inc, ctx, actions = true) {
  const wf = inc.workflow || {};
  const rotate = (inc.rotate_list || []).map(item => html`<div class="rotate-item-row"><span class="rk"><svg class="icon"><use href="#i-key"/></svg>`
    + html`<strong>${item.name}</strong> (${item.category})</span></div>`).join('');
  return bodyHTML(html`data-incident-id="${inc.id}"`, {
    lead: inc.summary,
    parts: payloadOutcomeHTML(inc.payload_outcomes || (inc.rule === 'proxy-secret-leak' ? { unknown: inc.aggregate_count || 1 } : null))
      + (ctx.advisor && inc.advisor_narrative ? html`<p class="body-note">${inc.advisor_narrative}</p>` : '')
      + (wf.resolution_note ? html`<p class="body-note">Reported resolution: ${wf.resolution_note}</p>` : ''),
    actions: actions ? actionBarHTML(incidentActionItems(inc)) : '',
    evidenceLabel: inc.remediation && (inc.remediation.steps || []).length ? 'Remediation steps' : 'Secrets to rotate',
    evidence: incidentRemediationHTML(inc.id, inc.remediation, actions) || rotate,
  });
}

// ---------- needs you: the daemon's queue ----------

// needsItems: the queue flattened to one list, each item carrying its group;
// highest priority first, served order within a priority.
function needsItems(posture) {
  const out = [];
  for (const g of (posture && posture.groups) || []) {
    for (const it of g.items || []) out.push({ ...it, group: g });
  }
  return out.map((it, i) => [it, i]).sort((a, b) => (b[0].priority - a[0].priority) || (a[1] - b[1])).map(x => x[0]);
}

// needView: one queue item as a row — what, why, the kind word and clock,
// its choices (one or two on the row, the rest under More) and the detail
// body when the item has one.
function needView(item, ctx) {
  const g = item.group || {};
  const id = item.id;
  const a = item.assessment || (item.review || {}).assessment;
  const v = { key: `${item.kind}:${item.id}`, kind: item.kind, agent: g.agent || '', sev: 'sev-bad', word: a ? assessmentDisplay(a).text : 'critical', assessment: a,
    what: item.detail || item.title || '', why: '', at: '', items: [], body: null };
  switch (item.kind) {
    case 'hook': {
      const f = item.hook_finding;
      return { ...v, sev: 'sev-warn', word: 'hook repair', what: item.title || 'Hook needs repair', why: f ? f.detail : item.detail || '',
        at: f ? f.last_at : '', body: f ? () => hookFindingBodyHTML(f, item.session_id) : null,
        items: item.session_id ? [{ label: 'Inspect session hooks', attrs: html`data-action="session-current" data-session="${item.session_id}"`, bar: true }] : [] };
    }
    case 'hook_delivery': {
      const row = item.hook_delivery;
      if (!validHookForwarder(row)) return { ...v, sev:'sev-warn', word:'hook delivery', what:'Delivery evidence unavailable' };
      return { ...v, sev:'sev-warn', word:'hook delivery', what:item.title || 'Hook delivery needs attention', why:item.detail || '', at:row.received_at,
        body:() => hookForwardersHTML([row],false), items:[{label:'Inspect delivery',attrs:html`data-action="hook-delivery-inspect" data-id="${row.report.forwarder_id}"`,bar:true}] };
    }
    case 'review': {
      const r = item.review;
      if (!r) return v;
      const c = r.context || {};
      const attrs = action => html`data-action="review-decision" data-id="${id}" data-revision="${Number(r.revision)}" data-decision="${action}"`;
      return { ...v, agent: r.agent || v.agent, what: (c.resources || []).join(', ') || item.title,
        why: (r.assessment || {}).reason || '', at: r.last_seen,
        items: r.evidence_available && validReviewRevision(r.revision) ? [
          { label: 'Mark reviewed', title: 'Records this evidence revision as reviewed; risk and control outcomes stay unchanged.', attrs: attrs('acknowledge'), bar: true },
          { label: 'Report closure', attrs: attrs('close_reported') },
          ...reviewPermissionItems(r),
        ] : [], body: () => reviewHTML(r, ctx.SA.reviewDrafts && ctx.SA.reviewDrafts.get(r.id), false) };
    }
    case 'guard': {
      const workspace = String(item.workspace || '').split('/').filter(Boolean).pop() || '';
      const a = (verdict, scope, expiry, kind) => html`data-action="guard-resolve" data-id="${id}" data-verdict="${verdict}" data-scope="${scope}"${expiry ? raw(html` data-expiry="${expiry}"`) : ''}${kind ? raw(' data-category="kind"') : ''}`;
      const facts = guardFactsHTML(item);
      const headline = guardHeadline(item, v.agent) || v.what;
      return { ...v, sev: 'sev-warn', word: 'access request', facts, what: headline, whatTitle: item.path || headline,
        why: [`${v.agent || 'The agent'} is paused until you answer`, (item.available_scopes || []).some(s => s.kind !== 'once') ? 'Future access requires a chosen limit' : 'Identity incomplete; once only', workspace].filter(Boolean).join(' · '),
        items: [
          { label: 'Deny', attrs: a('deny', 'once'), kind: 'danger-solid', keyHint: 'D', keyShortcut: 'd Enter', bar: true },
          { label: 'Allow once', attrs: a('allow', 'once'), kind: 'secondary', keyHint: 'A', keyShortcut: 'a', bar: true },
          ...(item.session_id ? [{ label:'Inspect session',attrs:html`data-action="guard-inspect" data-id="${id}"`,bar:true }] : []),
          ...(item.available_scopes || []).filter(s => s.kind !== 'once').map(s => ({label:guardChoiceLabel(s,item.categories),attrs:a('allow',s.kind,s.expiry,s.category === true)})),
        ],
        body: () => facts + html`<p>Once answers only this request. Future access requires a separate confirmation.</p><p>${item.scopeText || item.scope_text || ''}</p>${item.advisor ? raw('<p>Advisor interpretation; not proof of intent or safety.</p>' + advisorAdviceHTML(item.advisor)) : ''}` };
    }
    case 'resource':
      return { ...v, sev: 'sev-warn', word: 'resource',
        why: [g.label, g.rssBytes ? `${fmtRSS(g.rssBytes)} memory` : '', g.cpuPercent ? `${fmtCPU(g.cpuPercent)} CPU` : '',
          g.processCount ? `${Number(g.processCount)} process${Number(g.processCount) === 1 ? '' : 'es'}` : ''].filter(Boolean).join(' · '),
        items: [
          { label: 'Keep running', attrs: html`data-action="resource-control" data-id="${id}" data-decision="dismiss"`, bar: true },
          { label: `Apply ${String(item.action).replaceAll('_', ' ')}`, attrs: html`data-action="resource-control" data-id="${id}" data-decision="apply" data-intervention="${item.action}"`, kind: 'danger', bar: true },
        ] };
    case 'incident': {
      const inc = ctx.incidents.get(item.id);
      const rule = inc?.rule || item.rule;
      const status = inc?.workflow?.status || item.status || 'open';
      const risk = String(inc?.risk || '').toLowerCase();
      const rawSubject = inc?.subject || inc?.touched_files?.[0] || item.subject || '';
      const subjectLabel = rawSubject ? String(rawSubject).split('/').filter(Boolean).pop() || String(rawSubject) : '';
      const secretLabel = inc?.rotate_list?.[0]?.name || '';
      const repeatCount = Number(inc?.aggregate_count) || 0;
      const sessionId = inc?.session_id || item.session_id || '';
      const chips = [
        secretLabel ? { kind: 'secret', text: secretLabel } : null,
        subjectLabel ? { kind: 'target', text: subjectLabel, title: String(rawSubject) } : null,
        repeatCount > 1 ? { kind: 'count', text: `${repeatCount}×` } : null,
        sessionId ? { kind: 'session', text: `session ${sessionShort(sessionId)}` } : null,
      ].filter(Boolean);
      return { ...v,
        what: rule ? ruleTitle(rule) : 'Security incident needs review',
        why: [harnessMeta(inc?.agent || v.agent).label, capFirst(status)].filter(Boolean).join(' · '),
        chips,
        word: risk ? `${capFirst(risk)} risk` : item.title || 'Incident',
        sev: risk === 'high' ? 'sev-warn' : v.sev, at: (inc && (inc.last_flag_at || inc.timestamp)) || item.ts || '',
        items: incidentActionItems(inc || {id: item.id, workflow: {status: item.status || 'open'}}) };
    }
    case 'flag': {
      const f = ctx.flags.get(item.id);
      if (!f) return { ...v, word: a ? v.word : item.disposition?.text || 'needs review',
        why: 'Evidence is outside the current event view. Dismiss marks this flag reviewed; the rule keeps watching.',
        items: [
          { label: 'View evidence', attrs: html`data-action="open-flag" data-id="${id}"`, bar: true },
          { label: 'Dismiss', attrs: html`data-action="dismiss-flag" data-id="${id}"`, title: 'Mark reviewed; the rule keeps watching', bar: true },
        ] };
      const l = explainLines(f, ctx.now);
      const plan = { label: 'What to do', attrs: html`data-action="open-plan" data-subject="flag:${id}"` };
      const assessment = (f.explain || {}).assessment || a;
      return { ...v, assessment, word: assessment ? assessmentDisplay(assessment).text : v.word,
        what: (l && l.what) || v.what, why: assessment ? '' : (l && (l.why || l.state)) || '', at: f.ts,
        items: f.explain ? leadOnly(explainActionItems(f, [retriageItem(ctx, f.id)].filter(Boolean)), plan) : flagActionItems(f, ctx),
        body: () => flagBodyHTML(f, ctx, false) };
    }
    case 'pattern': {
      const p = ctx.patterns.get(item.id);
      if (!p) return v;
      return { ...v, what: `${p.title || item.title} — ${Number(p.count) || 0}×`, why: p.summary || '', at: p.last,
        items: leadOnly(patternActionItems(p)), body: () => patternBodyHTML(p, ctx, false) };
    }
    case 'routine': {
      const rg = ctx.routine.get(item.id);
      if (!rg) return v;
      return { ...v, what: item.title || 'Recurring read', why: rg.summary || '',
        items: leadOnly(routineActionItems(rg)), body: () => routineBodyHTML(rg, false) };
    }
    default:
      return v;
  }
}

const GUARD_VERBS = {
  read: 'read', write: 'write', edit: 'edit', multiedit: 'edit',
  bash: 'run', shell: 'run', exec: 'run',
  grep: 'search', glob: 'search', ls: 'list',
  fetch: 'fetch', webfetch: 'fetch', websearch: 'search',
};

function shortGuardResource(path, workspace) {
  const p = String(path || '').trim();
  if (!p) return '';
  const ws = String(workspace || '').trim().replace(/\/+$/, '');
  if (ws && p.startsWith(ws + '/')) {
    const wsBase = ws.split('/').filter(Boolean).pop();
    const rel = p.slice(ws.length + 1);
    return wsBase ? `${wsBase}/${rel}` : rel;
  }
  const parts = p.split('/').filter(Boolean);
  if (parts.length > 2) return parts.slice(-2).join('/');
  return p;
}

// guardHeadline: subject-first decision headline when agent and resource are
// known (e.g. "Claude Code wants to read api-service/.env"); empty otherwise
// so the caller falls back to the served title/detail.
function guardHeadline(item, agent) {
  const who = String(agent || '').trim();
  const resource = shortGuardResource(item && item.path, item && item.workspace);
  if (!who || !resource) return '';
  const label = harnessMeta(who).label || who;
  const verb = GUARD_VERBS[String((item && item.tool) || '').trim().toLowerCase()] || 'access';
  return `${label} wants to ${verb} ${resource}`;
}

// handleGuardDecisionKeydown: keyboard shortcuts for focused guard decision
// cards — D denies, A allows once, Enter invokes the safe primary default
// (Deny) when focus is on the card itself rather than another control.
function handleGuardDecisionKeydown(e) {
  if (!e || e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return false;
  const target = e.target;
  if (!target || typeof target.closest !== 'function') return false;
  if (target.isContentEditable || target.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"])')) return false;
  const confirmLayer = typeof document !== 'undefined' ? document.getElementById('confirm-layer') : null;
  if (confirmLayer && !confirmLayer.hidden) return false;
  const card = target.closest('.need-row[data-kind="guard"]');
  if (!card) return false;
  const key = String(e.key || '');
  let selector = '';
  if (key === 'd' || key === 'D') selector = '[data-action="guard-resolve"][data-verdict="deny"][data-scope="once"]';
  else if (key === 'a' || key === 'A') selector = '[data-action="guard-resolve"][data-verdict="allow"][data-scope="once"]';
  else if (key === 'Enter' && !target.closest('button, a, summary, [role="button"], details')) {
    selector = '[data-action="guard-resolve"][data-verdict="deny"][data-scope="once"]';
  }
  if (!selector) return false;
  const btn = card.querySelector(selector);
  if (!btn || btn.disabled) return false;
  e.preventDefault();
  btn.click();
  return true;
}

// guardFactsHTML: the recorded request. Fields the hook did not report are
// omitted rather than shown as "Unknown"; the executable row always stays,
// because an unverified process identity is itself decision-relevant.
function guardFactsHTML(item) {
  const rows = [['Operation', item.tool], ['Resource', item.path], ['Workspace', item.workspace], ['Matched rule', item.rule || item.rule_id]]
    .filter(([, value]) => value);
  rows.push(['Executable path', item.reader_exe || 'Not verified']);
  return html`<dl class="finding-facts guard-request-facts">${rows.map(([term, value]) => raw(html`<dt>${term}</dt><dd>${value}</dd>`))}</dl>`;
}

// needRowHTML: one decision — the agent, what it wants or did, why, the kind
// and clock; the row's choices; the detail body when available.
function needRowHTML(v, open, nowMs) {
  const dom = 'need-' + v.key.replace(/[^A-Za-z0-9_-]/g, '_');
  const clock = clockText(v.at, nowMs);
  const meta = html`<span class="need-meta"><span class="need-badge">${v.word}</span>${clock ? ' · ' + clock : ''}</span>`;
  const chipsHTML = (v.chips && v.chips.length)
    ? html`<span class="need-chips">${v.chips.map(c => raw(html`<span class="need-chip" data-chip-kind="${c.kind}"${c.title ? raw(html` title="${c.title}"`) : ''}>${c.text}</span>`))}</span>`
    : '';
  const inner = html`${raw(harnessChipHTML(v.agent))}<span class="need-what" title="${v.whatTitle || v.what}">${v.what}</span>`
    + html`<span class="need-why">${v.why}</span>${raw(chipsHTML)}${raw(meta)}`;
  const [kind, ...id] = v.key.split(':');
  const selected = !!v.selected;
  const head = html`<button type="button" class="need-head" data-action="select-attention" data-need-kind="${kind}" data-need-id="${id.join(':')}" aria-pressed="${selected}">${raw(inner)}</button>`;
  const lead = (v.items || []).find(i => i.bar);
  return html`<li class="need need-row ${v.sev}${v.assessment ? ' need-assessed' : ''}${selected ? ' is-selected' : ''}" data-kind="${v.kind}" data-need-key="${v.key}">${raw(head)}`
    + (v.assessment ? html`<div class="need-assessment">${raw(assessmentHTML(v.assessment))}</div>` : '')
    + (v.facts ? html`<div class="guard-request-summary">${raw(v.facts)}<p>Allow once covers only this request. Inspecting the session does not answer it, and the timeout keeps running.</p></div>` : '')
    + (lead && lead.title ? html`<p class="need-consequence">${lead.title}</p>` : '')
    + html`<div class="need-actions">${raw(actionBarHTML(v.items))}</div></li>`;
}

function attentionSummaryHTML(posture, stale) {
  if (!validAttentionSummary(posture)) return '<p>Attention breakdown unavailable. Review the retained queue and monitoring details below.</p>';
  const titles = { decisions: 'Waiting for your decision', security: 'Security review', monitoring: 'Monitoring problems', other: 'Other attention' };
  return html`${stale ? raw('<p role="status">Last known attention breakdown; current counts and requests may have changed. Refresh telemetry before relying on these observations.</p>') : ''}<div class="attention-summary-grid">${posture.attention_summary.buckets.map(b => {
    const first = b.first;
    const inspect = !stale && first ? html`<button type="button" class="link-btn" data-action="select-attention" data-need-kind="${first.kind}" data-need-id="${first.id}">${b.kind === 'decisions' ? 'Review request' : b.kind === 'security' ? 'Review evidence' : 'Inspect issue'}</button>` : '';
    const gaps = b.coverage_count && !stale ? '<button type="button" class="link-btn" data-action="view-monitoring">View monitoring</button>' : '';
    const total = b.count + b.coverage_count;
    const count = b.kind === 'monitoring' ? `${total} current problem${total === 1 ? '' : 's'}` : `${b.count} queued item${b.count === 1 ? '' : 's'}`;
    return raw(html`<article class="attention-summary-card"><h3>${titles[b.kind]}</h3><p>${count}</p>${first ? raw(html`<p>${first.title}</p>`) : ''}${raw(inspect)}${raw(gaps)}</article>`);
  })}</div><p>Zero queued items is not a safety verdict.</p>`;
}

function renderAttentionSummary(SA) {
  const el = document.getElementById('attention-summary');
  if (!el) return;
  const health = SA.postureHealth || {};
  const stale = !!health.error || !health.lastSnapshotAt || Date.now() - health.lastSnapshotAt > 120000;
  const panel = el.closest?.('.attention-overview');
  if (panel) panel.hidden = !stale && SA.t.posture?.state === 'all-clear' && validAttentionSummary(SA.t.posture)
    && SA.t.posture.needs_you === 0 && SA.t.posture.coverage_count === 0;
  const markup = attentionSummaryHTML(SA.t.posture, stale);
  if (el._summaryHTML === markup) return;
  const focused = document.activeElement;
  const key = el.contains(focused) && focused.dataset.action ? JSON.stringify(focused.dataset) : null;
  el.innerHTML = markup; el._summaryHTML = markup;
  if (key) {
    const replacement = [...el.querySelectorAll('[data-action]')].find(button => JSON.stringify(button.dataset) === key);
    (replacement || document.getElementById('attention-summary-title'))?.focus({preventScroll:true});
  }
}

// The queue scrolls inside its own pane. Keep its reading anchor and keyboard
// successor without resizing or translating the page around a dismissal.
function beginAttentionContinuity() {
  const list = document.getElementById('attention-list');
  if (!list) return () => {};
  const pane = list.closest?.('.home-review-body');
  const rows = () => Array.from(list.children);
  const focused = document.activeElement;
  const focusedRow = focused?.closest?.('#attention-list > li');
  const focusedKey = focusedRow?.dataset.needKey;
  const focusedIndex = focusedRow ? rows().indexOf(focusedRow) : -1;
  const identity = el => JSON.stringify(Object.entries(el.dataset).sort(([a], [b]) => a.localeCompare(b)));
  const choice = focusedRow && focused.dataset.action ? identity(focused) : null;
  const bounds = pane?.getBoundingClientRect();
  const anchor = bounds && [focusedRow, ...rows()].find(row => {
    if (!row) return false;
    const box = row.getBoundingClientRect();
    return box.bottom > bounds.top && box.top < bounds.bottom;
  });
  const anchorKey = anchor?.dataset.needKey;
  const anchorTop = anchor?.getBoundingClientRect().top;
  return () => {
    if (anchorKey && pane) {
      const retained = rows().find(row => row.dataset.needKey === anchorKey);
      if (retained) pane.scrollTop += retained.getBoundingClientRect().top - anchorTop;
    }
    if (!focusedRow || focused.isConnected) return;
    const remaining = rows();
    const sameRow = remaining.find(row => row.dataset.needKey === focusedKey);
    const replacement = sameRow && choice && Array.from(sameRow.querySelectorAll('[data-action]'))
      .find(el => identity(el) === choice && !el.disabled);
    if (replacement) {
      for (let part = replacement.closest('details'); part; part = part.parentElement?.closest('details')) part.open = true;
    }
    const next = replacement || sameRow?.querySelector('.need-head')
      || remaining[Math.min(focusedIndex, remaining.length - 1)]?.querySelector('.need-head')
      || document.getElementById('session-daily-title');
    next?.focus({preventScroll:true});
  };
}

function renderAttention() {
  const finish = beginAttentionContinuity();
  try { renderAttentionContent(); } finally { finish(); }
}

function renderAttentionContent() {
  const SA = window.SA;
  const result = document.getElementById('review-result');
  if (result) {
    result.hidden = !SA.reviewResult;
    const markup = SA.reviewResult ? reviewResultHTML(SA.reviewResult) : '';
    if (result.innerHTML !== markup) result.innerHTML = markup;
  }
  const panel = document.getElementById('attention-center');
  const list = document.getElementById('attention-list');
  const badge = document.getElementById('badge-attention-count');
  if (!list) return;
  renderAttentionSummary(SA);
  SA.reconcileAttention?.();
  renderCoverage();
  // The daemon serves the queue on /posture; needs_you counts its items, the
  // same set the menubar shows.
  const count = attentionCount(SA.t.posture);
  if (badge) badge.textContent = count;
  const title = document.getElementById('needs-title-label');
  if (title) title.textContent = count === 1 ? 'One item needs you' : `${count} items need you`;
  SA.setTabBadge('home', count);
  if (panel) panel.hidden = count === 0;
  const empty = document.getElementById('attention-empty');
  if (empty) {
    empty.hidden = count !== 0;
    const health = SA.postureHealth || {};
    const current = SA.t.posture && !health.error && health.lastSnapshotAt && Date.now() - health.lastSnapshotAt <= 120000;
    const markup = current ? '<strong>Nothing waiting for review</strong><p>Retained findings remain available in history below.</p>'
      : '<strong>Current queue unavailable</strong><p>Refresh telemetry before relying on the last loaded report.</p>';
    if (empty.innerHTML !== markup) empty.innerHTML = markup;
  }
  const ctx = homeContext(SA);
  const views = needsItems(SA.t.posture).map(it => ({ ...needView(it, ctx), selected: SA.attentionKey === `${it.kind}:${it.id}` }));
  // Selection is presentation state, not new queue content. Patch it in
  // place so opening the inspector retains the actual opener node.
  patchList(list, views, { key: v => v.key, html: v => needRowHTML({ ...v, selected:false }, SA.expanded.has('need:' + v.key), ctx.now) });
  const selected = views.find(v => v.selected)?.key;
  for (const row of list.children) {
    const active = row.dataset.needKey === selected;
    row.classList.toggle('is-selected', active);
    row.querySelector('.need-head')?.setAttribute('aria-pressed', String(active));
  }
}

// ---------- findings history ----------

function flagRow(f, ctx) {
  const ex = f.explain || {};
  const legacy = ex.disposition || (f.severity >= 3 ? { state: 'critical', text: 'Act now' } : { state: 'warning', text: 'Needs a look' });
  const l = explainLines(f, ctx.now);
  return { kind: 'flag', key: f.id, at: f.ts, agent: f.agent, title: f.title || ruleTitle(f.rule),
    sub: (ex.subject || {}).display || (l && l.what) || '', count: 1, hourly: null,
    risk: riskOf(ex.assessment, legacy, f.severity),
    reviewed: !!f.acknowledged || (ex.disposition || {}).state === 'acknowledged',
    flagIds: [f.id], body: () => flagBodyHTML(f, ctx) };
}

function reviewRow(r, ctx) {
  const c = r.context || {};
  return { kind: 'review', key: r.id, at: r.last_seen, agent: r.agent,
    title: (c.resources || []).join(', ') || ruleTitle(c.rule), sub: `evidence revision ${Number(r.revision)}`,
    count: Number(r.count) || 0, hourly: null, risk: riskOf(r.assessment, null, r.severity),
    reviewed: r.review_state !== 'unreviewed', selectable: !!r.evidence_available,
    flagIds: [], review: { id: r.id, revision: r.revision },
    body: () => reviewHTML(r, ctx.SA.reviewDrafts && ctx.SA.reviewDrafts.get(r.id)) };
}

function patternRow(p, ctx) {
  return { kind: 'pattern', key: p.key, at: p.last, agent: p.agent, title: p.title || ruleTitle(p.rule),
    sub: (p.subject || {}).label || '', count: Number(p.count) || 0, hourly: p.hourly,
    risk: riskOf(p.assessment, p.disposition, 0), reviewed: !!p.dismissed || !(Number(p.unacked) > 0),
    flagIds: p.flag_ids || [], body: () => patternBodyHTML(p, ctx) };
}

function routineRow(rg) {
  return { kind: 'routine', key: rg.key, at: '', agent: (rg.agents || [])[0] || '', title: rg.summary || 'Recurring read',
    sub: '', count: Number(rg.count) || 0, hourly: null, risk: riskOf(rg.assessment, rg.disposition, 0),
    reviewed: (rg.disposition || {}).state === 'acknowledged' || (rg.assessment || {}).review_state === 'reviewed',
    flagIds: rg.flag_ids || [], body: () => routineBodyHTML(rg) };
}

function incidentRow(inc, ctx) {
  const risk = String(inc.risk || '').toUpperCase();
  const status = (inc.workflow || {}).status || 'open';
  return { kind: 'incident', key: inc.id, at: inc.timestamp, agent: inc.agent || '',
    title: [inc.rule, inc.subject].filter(Boolean).join(' — '), sub: '', count: Number(inc.aggregate_count) || 1, hourly: null,
    risk: { cls: risk === 'CRITICAL' ? 'disp-critical' : risk === 'HIGH' ? 'disp-warning' : 'disp-acknowledged',
      text: [inc.risk, status === 'resolved' ? 'closure reported' : status].filter(Boolean).join(' · '), critical: risk === 'CRITICAL' },
    reviewed: true, flagIds: [], body: () => incidentBodyHTML(inc, ctx) };
}

// byUrgency: critical first, then the newest.
function byUrgency(a, b) {
  return (Number(b.risk.critical) - Number(a.risk.critical)) || (Date.parse(b.at) || 0) - (Date.parse(a.at) || 0);
}

function logKey(row) { return row.kind + ':' + row.key; }

// logRowHTML: one history row — a select box and a head over the columns
// (when, agent, finding, count, 24 h bars, risk); the body while open. The
// checkbox state is painted after patching, so ticking never rebuilds a row.
function logRowHTML(row, open, nowMs) {
  const rk = logKey(row);
  const dom = 'log-' + rk.replace(/[^A-Za-z0-9_-]/g, '_');
  const when = clockText(row.at, nowMs);
  const count = row.count > 1 ? row.count + '×' : '1';
  const finding = html`${row.title}${row.sub ? raw(html` <span class="c-sub-text">· ${row.sub}</span>`) : ''}`;
  const bars = row.hourly ? html`<span class="pattern-bars log-bars${row.risk.critical ? ' crit' : ''}" aria-hidden="true">${raw(patternBarsHTML(row.hourly))}</span>` : '';
  return html`<li class="log-row${row.risk.critical ? ' crit' : ''}${open ? ' open' : ''}" data-row-key="${rk}">`
    + html`<div class="log-line"><input type="checkbox" class="log-check" data-action="history-select" data-row-key="${rk}" aria-label="Select: ${row.title}"${row.reviewed || row.selectable === false ? ' disabled' : ''}>`
    + html`<button type="button" class="log-head" data-action="toggle-row" data-key="log:${rk}" aria-expanded="${open}" aria-controls="${dom}">`
    + html`<span class="c-when">${when}</span>`
    + html`<span class="c-agent">${raw(harnessChipHTML(row.agent))}<span>${row.agent || ''}</span></span>`
    + html`<span class="c-finding"><span class="c-title" title="${row.title + (row.sub ? ' · ' + row.sub : '')}">${raw(finding)}</span>`
    + html`<span class="c-sub">${[row.agent, row.count > 1 ? count : '', when, row.risk.text].filter(Boolean).join(' · ')}</span></span>`
    + html`<span class="c-count">${count}</span><span class="c-bars">${raw(bars)}</span>`
    + html`<span class="c-verdict"><i class="vdot ${row.risk.cls}" aria-hidden="true"></i><span class="c-verdict-text">${row.risk.text}</span></span>`
    + '<svg class="icon log-chev" aria-hidden="true"><use href="#i-arrow"/></svg></button></div>'
    + html`<div class="log-detail" id="${dom}"${open ? '' : ' hidden'}>${open ? raw(row.body()) : ''}</div></li>`;
}

// patchLog: a capped history list patched row by row; extra parts follow.
function patchLog(container, rows, capKey, SA, nowMs, extra) {
  const cap = cappedList(rows, 50, null, capKey, SA.expanded);
  const parts = cap.shown.map(r => ({ key: logKey(r), html: logRowHTML(r, SA.expanded.has('log:' + logKey(r)), nowMs) }));
  if (cap.more) parts.push({ key: 'more', html: html`<li class="log-more">${raw(cap.more)}</li>` });
  patchList(container, parts.concat(extra || []), { key: p => p.key, html: p => p.html });
  return cap.shown;
}

function renderIncidents() {
  const SA = window.SA;
  const container = document.getElementById('incidents-container');
  const badge = document.getElementById('badge-incidents-count');
  const incidents = scopedBySession(SA.t.incidents || [], SA.timelineSession, SA.timelinePids);
  badge.textContent = incidents.length;
  if (incidents.length === 0) {
    container.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-incident"/></svg><span>No incidents — nothing to contain right now</span></div>`;
    return;
  }
  const ctx = homeContext(SA);
  patchLog(container, incidents.map(inc => incidentRow(inc, ctx)).sort(byUrgency), 'history-incidents', SA, ctx.now);
}

function renderAudit() {
  const SA = window.SA;

  const panel = document.getElementById('audit-panel');
  if (panel) panel.hidden = false;

  const container = document.getElementById('audit-container');
  const badge = document.getElementById('badge-audit-count');
  const audit = SA.t.audit || [];

  badge.textContent = audit.length;

  if (audit.length === 0) {
    container.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-history"/></svg><span>No policy changes yet — promotions and secret registrations are logged here</span></div>`;
    return;
  }

  patchList(container, audit, { key: a => `${a.ts}|${a.action}|${a.rule || ''}|${a.detail || ''}`, html: a => {
    const timeStr = new Date(a.ts).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    let label = html`${a.detail || ''}`;
    let cls = '';
    if (a.action === 'rule-mode') {
      label = html`${a.rule}: ${a.from_mode} → ${a.to_mode}`;
      cls = a.to_mode === 'block' ? 'ok' : '';
    } else if (a.action === 'fingerprint-ingest') {
      cls = 'tool';
    } else if (a.action === 'fingerprint-reload') {
      label = label || 'fingerprints reloaded';
      cls = 'tool';
    }
    const actionLabel = a.action.replace(/-/g, ' ').toUpperCase();
    return html`
      <div class="audit-item">
        <div class="audit-head">
          <span class="event-kind ${cls}">${actionLabel}</span>
          <span class="audit-t">${timeStr}</span>
        </div>
        <div class="audit-dtl">${raw(label)}</div>
      </div>
    `;
  } });
}

function renderFlags() {
  const SA = window.SA;
  const container = document.getElementById('flags-list');
  const badge = document.getElementById('badge-flags-count');

  // Seed the filter dropdowns from the unfiltered flags so options don't
  // vanish once a filter narrows the view.
  const allPatterns = SA.t.patterns || [];
  [...(SA.t.flags || []), ...allPatterns].forEach(f => {
    if (f.agent) SA.seenAgents.add(f.agent);
    if (f.rule) SA.seenRules.add(f.rule);
  });
  SA.syncSelect('flags-agent', SA.seenAgents);
  SA.syncSelect('flags-rule', SA.seenRules);

  if (SA.t.flagsView === null) {
    badge.textContent = '—';
    container.innerHTML = '<div class="loading">Finding history has not loaded yet.</div>';
    return;
  }

  // A covered flag appears only in its pattern's row.
  const selected = id => {
    const v = (document.getElementById(id) || {}).value || 'all';
    return v === 'all' ? '' : v;
  };
  const term = SA.globalSearchTerm();
  const scopedFlags = scopedBySession(SA.t.flagsView || [], SA.timelineSession, SA.timelinePids);
  const reviewPage = SA.t.reviews || { reviews: [] };
  const reviews = (reviewPage.reviews || []).filter(r => (!SA.timelineSession || r.context.session_id === SA.timelineSession)
    && (!selected('flags-agent') || r.agent === selected('flags-agent')) && (!selected('flags-rule') || r.context.rule === selected('flags-rule'))
    && matchesSearch(term, r.agent, r.context.rule, r.context.resources, r.context.destinations, r.context.workspace)
    && (selected('flags-severity') !== '3' || r.assessment.risk === 'critical' || (r.assessment.risk === 'unknown' && r.severity >= 3))
    && (!selected('flags-window') || Date.parse(r.last_seen) >= Date.now() - ({ '1h': 3600000, '24h': 86400000, '7d': 604800000 }[selected('flags-window')] || Infinity)));
  const representedReviews = new Set(reviewPage.degraded ? [] : reviews.map(r => r.id));
  const represented = new Set(scopedFlags.filter(f => f.review_id && representedReviews.has(f.review_id)).map(f => f.id));
  const patterns = patternsInView(allPatterns.filter(p => !(p.flag_ids || []).some(id => represented.has(id))), {
    term, agent: selected('flags-agent'), rule: selected('flags-rule'),
    session: SA.timelineSession, pids: SA.timelinePids, flags: scopedFlags, filtered: SA.isFlagsFiltered(),
  });
  const flagEvidenceSearch = ev => (Array.isArray(ev) ? ev : []).map(item => (typeof item === 'string'
    ? item
    : (item && (item.text || [item.label, item.sub].filter(Boolean).join(' '))) || ''));
  const flags = uncoveredFlags(scopedFlags.filter(f => !represented.has(f.id)
    && matchesSearch(term, f.agent, f.rule, flagEvidenceSearch(f.evidence), f.session_id, f.workspace)), patterns);
  const agentSel = selected('flags-agent');
  const routines = (SA.sessionScopeOn() || SA.isFlagsFiltered() || selected('flags-rule')) ? [] : (SA.t.routine || []).filter(rg =>
    !(rg.flag_ids || []).some(id => represented.has(id)) && (!agentSel || (rg.agents || []).includes(agentSel))
    && matchesSearch(term, rg.reader, rg.area, rg.summary, (rg.agents || []).join(' ')));
  const total = patterns.length + flags.length + routines.length + reviews.length;
  SA.paintSessionChip('flags-session-filter', 'flags-session-filter-id', total);
  badge.textContent = total;

  if (total === 0 && !reviewPage.next && !SA.reviewCursor) {
    historyOpenRows = new Map();
    paintHistoryBulk(SA);
    const msg = SA.sessionScopeOn()
      ? html`No flags for ${SA.sessionScopeTag()} in the loaded window`
      : SA.isFlagsFiltered() ? 'No flags match the current filter' : 'No findings in the loaded window';
    container.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-alert"/></svg><span>${raw(msg)}</span></div>`;
    return;
  }

  const ctx = homeContext(SA);
  const rows = reviews.map(r => reviewRow(r, ctx)).concat(patterns.map(p => patternRow(p, ctx)), flags.map(f => flagRow(f, ctx)), routines.map(routineRow)).sort(byUrgency);
  // Muted (rule, host, agent) pairs follow the rows, so the quiet is
  // deliberate and reversible.
  const mutes = SA.t.mutes || [];
  const extra = mutes.length ? [{ key: 'mutes', html: '<li class="mute-list"></li>' }] : [];
  if (reviewPage.degraded) extra.unshift({ key: 'review-degraded', html: '<li><p role="alert">Review storage is degraded. Original findings remain available.</p></li>' });
  if (reviewPage.next) extra.push({ key: 'review-next', html: html`<li><button class="btn btn-ghost" data-action="review-page" data-after="${reviewPage.next}">Next reviews</button></li>` });
  if (SA.reviewCursor) extra.push({ key: 'review-first', html: '<li><button class="btn btn-ghost" data-action="review-page">First reviews</button></li>' });
  const shown = patchLog(container, rows, 'history', SA, ctx.now, extra);
  const muteList = Array.from(container.children).find(el => el._saKey === 'mutes');
  if (muteList) {
    patchList(muteList, [{ key: 'head', html: '<div class="mute-head">Muted</div>' }]
      .concat(mutes.map(m => ({ key: `${m.rule}|${m.host}|${m.agent || ''}`, html: muteRowHTML(m) }))),
    { key: p => p.key, html: p => p.html });
  }

  // Selection lives on the visible open rows only.
  historyOpenRows = new Map(shown.filter(r => !r.reviewed && r.selectable !== false).map(r => [logKey(r), r]));
  for (const k of Array.from(SA.historySelected)) if (!historyOpenRows.has(k)) SA.historySelected.delete(k);
  for (const c of container.querySelectorAll('.log-check')) c.checked = SA.historySelected.has(c.dataset.rowKey);
  paintHistoryBulk(SA);
}

// The visible open history rows a selection can hold, keyed by logKey.
// renderFlags replaces them on every paint.
let historyOpenRows = new Map();
function selectableHistoryRows() { return historyOpenRows; }

// paintHistoryBulk: the selection bar and the header checkbox follow the
// visible open rows and the selection.
function paintHistoryBulk(SA) {
  const bulk = document.getElementById('flags-bulk');
  const all = document.getElementById('flags-select-all');
  const n = SA.historySelected.size;
  if (bulk) {
    bulk.hidden = n === 0;
    bulk.innerHTML = n === 0 ? '' : html`<span>${n} selected</span>`
      + html`<button type="button" class="btn btn-ghost btn-sm" data-action="history-bulk-review">Mark reviewed</button>`
      + html`<button type="button" class="btn btn-ghost btn-sm" data-action="history-bulk-clear">Clear</button>`;
  }
  if (all) {
    const open = historyOpenRows.size;
    all.disabled = open === 0;
    all.checked = open > 0 && n === open;
    all.indeterminate = n > 0 && n < open;
  }
}

// muteRowHTML: one disposition in the Muted list — rule, host, and the agent
// when the mute is scoped to one ("all agents" is implied when it is not).
function muteRowHTML(m) {
  const agent = m.agent ? ` · ${m.agent}` : '';
  return html`
      <div class="mute-row">
        <span class="mute-pair">${m.rule} · ${m.host === '*' ? 'all hosts' : m.host}${agent}</span>
        <button class="source-remove" title="Unmute" data-action="unmute" data-rule="${m.rule}" data-host="${m.host}" data-agent="${m.agent || ''}"><svg class="icon"><use href="#i-close"/></svg></button>
      </div>`;
}

// ---------- optimistic review ----------

// reviewedAfterOptimistic: the state once these flag ids were reviewed — the
// flags leave the live list and read reviewed in history, the patterns they
// sat in drop their open counts, routine groups they fully cover leave, and
// so do their queue items, until the next snapshot reconciles.
function reviewedAfterOptimistic(t, ids) {
  const done = new Set(ids || []);
  const covered = list => (list || []).length > 0 && list.every(id => done.has(id));
  return {
    routine: (t.routine || []).filter(r => !covered(r.flag_ids)),
    patterns: (t.patterns || []).map(p => {
      const n = (p.flag_ids || []).filter(id => done.has(id)).length;
      return n ? patternAfterDismiss(p, n) : p;
    }),
    flags: (t.flags || []).filter(f => !done.has(f.id)),
    flagsView: t.flagsView === null ? null : (t.flagsView || []).map(f => done.has(f.id) ? reviewedFlag(f) : f),
    posture: mapPostureAttention(t.posture, it => ((it.kind === 'flag' && done.has(it.id))
      || (it.kind === 'routine' && covered(((t.routine || []).find(r => r.key === it.id) || {}).flag_ids))) ? null : it),
  };
}

// routineAfterOptimistic: reviewedAfterOptimistic for a routine group's
// served ids, with the group and its queue item gone even when the ids were
// capped.
function routineAfterOptimistic(t, key, ids) {
  const next = reviewedAfterOptimistic(t, ids);
  return { ...next, routine: next.routine.filter(r => r.key !== key),
    posture: mapPostureAttention(next.posture, it => (it.kind === 'routine' && it.id === key ? null : it)) };
}

// ---------- patterns: a repeating finding as one row ----------

// uncoveredFlags: the flags no pattern covers (flag_ids). Handed the
// patterns in view, so a flag is hidden only behind a row that shows.
function uncoveredFlags(flags, patterns) {
  const covered = new Set();
  for (const p of patterns || []) for (const id of p.flag_ids || []) covered.add(id);
  return (flags || []).filter(f => !covered.has(f.id));
}

// patternsInView: the patterns the Flags filters admit — the search over
// agent, rule, title, subject and summary; the agent and rule selects; the
// session or pid scope, by the pattern's capped sessions / pids or by any
// of its flag_ids among the loaded scoped flags (opts.flags).
function patternsInView(patterns, opts) {
  const o = opts || {};
  const scoped = new Set((o.flags || []).map(f => f.id));
  const coversScoped = p => (p.flag_ids || []).some(id => scoped.has(id));
  return (patterns || []).filter(p => {
    if (o.filtered && (!(p.flag_ids || []).length || !(p.flag_ids || []).every(id => scoped.has(id)))) return false;
    if (o.agent && p.agent !== o.agent) return false;
    if (o.rule && p.rule !== o.rule) return false;
    if (o.session) {
      if (!(p.sessions || []).includes(o.session) && !coversScoped(p)) return false;
    } else if (o.pids && o.pids.length && !(p.pids || []).some(pid => o.pids.includes(pid)) && !coversScoped(p)) {
      return false;
    }
    return matchesSearch(o.term, p.agent, p.rule, p.title, (p.subject || {}).label, p.summary);
  });
}

// patternAfterDismiss: the pattern once n of its open flags were
// acknowledged. A served dismiss-all carries at most the newest 500 ids, so
// the open count drops by n and the pattern reads dismissed only at 0; the
// next /snapshot reconciles.
function patternAfterDismiss(p, n) {
  const unacked = Math.max(0, (Number(p.unacked) || 0) - (Number(n) || 0));
  if (unacked > 0) return { ...p, unacked };
  return { ...p, unacked: 0, dismissed: true, ...(p.assessment ? { assessment: { ...p.assessment, review_state: 'reviewed' } } : {}), disposition: { state: 'acknowledged', text: 'Reviewed', why: p.title || '' } };
}

// The attention queue and finding rows are different snapshots. A local
// dismissal must update both atomically until the daemon's next snapshot.
function patternAfterOptimisticDismiss(t, key, submitted) {
  const p = (t.patterns || []).find(x => x.key === key);
  if (!p) return t;
  const ids = new Set(submitted || p.flag_ids || []);
  const updated = patternAfterDismiss(p, submitted ? submitted.length : p.unacked);
  return {
    patterns: (t.patterns || []).map(x => x.key === key ? updated : x),
    flags: (t.flags || []).filter(f => !ids.has(f.id)),
    flagsView: t.flagsView === null ? null : (t.flagsView || []).map(f => ids.has(f.id) ? reviewedFlag(f) : f),
    posture: mapPostureAttention(t.posture, it => ((it.kind === 'flag' && ids.has(it.id))
      || (it.kind === 'pattern' && it.id === key && updated.dismissed)) ? null : it),
  };
}

// patternWindowText: "03:00→03:08" in local time; a day other than today
// leads with its date.
function patternWindowText(p, nowMs) {
  const pad = n => String(n).padStart(2, '0');
  const first = new Date(p.first), last = new Date(p.last);
  if (isNaN(first) || isNaN(last)) return '';
  const hm = d => pad(d.getHours()) + ':' + pad(d.getMinutes());
  const day = d => `${PATTERN_MONTHS[d.getMonth()]} ${d.getDate()} `;
  const today = new Date(nowMs || Date.now()).toDateString();
  const a = (first.toDateString() === today ? '' : day(first)) + hm(first);
  const b = (last.toDateString() === first.toDateString() ? '' : day(last)) + hm(last);
  return a === b ? a : `${a}→${b}`;
}

// patternBarsHTML: 24 bars, heights as classes h0..h8 relative to the
// busiest bucket (a non-empty bucket is at least h1).
function patternBarsHTML(hourly) {
  const h = Array.from({ length: 24 }, (_, i) => Math.max(0, Number((hourly || [])[i]) || 0));
  const max = Math.max(1, ...h);
  return h.map(n => html`<i class="h${n ? Math.max(1, Math.round(n / max * 8)) : 0}"></i>`).join('');
}
