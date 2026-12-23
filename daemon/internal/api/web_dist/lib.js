// Secure Agent console — pure logic. No DOM access in this file.
//
// Loaded as a classic script before app.js (top-level functions become page
// globals), and unit-tested under `node --test` by evaluating the file in a
// fresh VM context (packaging/test/console/lib.test.mjs). Keep it free of
// window/document references so both consumers work.

function escapeHTML(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Markup fragments made by raw(). The brand is a private field of a class
// only this closure can construct, so no parsed or copied object carries it.
const htmlFragments = (() => {
  class Fragment {
    #markup;
    constructor(markup) { this.#markup = markup; }
    static markup(value) { return typeof value === 'object' && value !== null && #markup in value ? value.#markup : undefined; }
  }
  return { wrap: markup => new Fragment(markup), markup: Fragment.markup };
})();

// raw(markup) marks already-built markup for html``. null/undefined → ''.
function raw(markup) {
  return htmlFragments.wrap(markup === null || markup === undefined ? '' : String(markup));
}

// html`…${value}…` returns a string. Each value renders as escapeHTML(value),
// except raw() markup and arrays of only raw() markup, which join unescaped.
function html(strings, ...values) {
  let out = strings[0];
  values.forEach((value, i) => {
    const fragment = htmlFragments.markup(value);
    if (fragment !== undefined) out += fragment;
    else if (Array.isArray(value) && value.every(v => htmlFragments.markup(v) !== undefined)) out += value.map(v => htmlFragments.markup(v)).join('');
    else out += escapeHTML(value);
    out += strings[i + 1];
  });
  return out;
}

// applyInlineMetrics: the console CSP (style-src 'self') drops style
// attributes parsed from markup, so renderers carry sizes in data attributes
// (data-left / data-w / data-h in percent, data-harness-color) and callers apply them
// here after each innerHTML assignment — CSSOM writes from script are
// allowed under that policy. Touches only the subtree it is handed.
function applyInlineMetrics(root) {
  if (!root) return;
  root.querySelectorAll('[data-left]').forEach(el => el.style.setProperty('left', el.dataset.left + '%'));
  root.querySelectorAll('[data-w]').forEach(el => el.style.setProperty('width', el.dataset.w + '%'));
  root.querySelectorAll('[data-h]').forEach(el => el.style.setProperty('height', el.dataset.h + '%'));
  root.querySelectorAll('[data-harness-color]').forEach(el => el.style.setProperty('--harness-color', el.dataset.harnessColor));
}

// patchList: keyed reconcile of a container's children, so a re-render keeps
// every node whose markup did not change — focus, <details> open state,
// scroll and hover survive. opts: key(item) → string; html(item) → one root
// element; hash(item) → the content that drives the markup (default: the
// html); empty → the markup for zero items. A changed item is rebuilt and
// swapped in place (a replaced <details> keeps its open state); a missing key
// is removed; order is enforced by moving nodes, which keeps identity. Key and
// hash ride on the nodes as properties, so the serialized markup is exactly
// what the renderer wrote. Touches only the container it is handed.
function patchList(container, items, opts) {
  if (!container) return;
  if (!items.length) {
    const empty = opts.empty || '';
    if (container._saEmpty !== empty) {
      container.innerHTML = empty;
      container._saEmpty = empty;
    }
    return;
  }
  container._saEmpty = undefined;
  const keyed = items.map(item => [String(opts.key(item)), item]);
  const wanted = new Set(keyed.map(k => k[0]));
  const old = new Map();
  for (const n of Array.from(container.childNodes)) {
    if (n.nodeType === 1 && n._saKey !== undefined && wanted.has(n._saKey) && !old.has(n._saKey)) old.set(n._saKey, n);
    else n.remove();
  }
  const box = container.ownerDocument.createElement('div');
  let at = container.firstChild;
  for (const [key, item] of keyed) {
    let node = old.get(key);
    old.delete(key);
    if (node && opts.hash && node._saHash === String(opts.hash(item))) {
      if (node === at) at = node.nextSibling;
      else container.insertBefore(node, at);
      continue;
    }
    const markup = opts.html(item);
    const hash = opts.hash ? String(opts.hash(item)) : markup;
    if (!node || node._saHash !== hash) {
      box.innerHTML = markup.trim();
      applyInlineMetrics(box);
      const fresh = box.firstElementChild;
      if (!fresh) continue;
      fresh._saKey = key;
      fresh._saHash = hash;
      if (node) {
        if (node.tagName === 'DETAILS' && fresh.tagName === 'DETAILS') fresh.open = node.open;
        if (node === at) at = fresh;
        node.replaceWith(fresh);
      }
      node = fresh;
    }
    if (node === at) at = node.nextSibling;
    else container.insertBefore(node, at);
  }
}

// fmtTime: deterministic local HH:MM:SS. toLocaleTimeString varies by locale
// (zero-padding, a "24:00" midnight quirk in some), which can re-wrap the
// 68px timeline column — build the string by hand instead.
function fmtTime(d) {
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

// Absolute record times include the user's timezone; the recorded value stays
// available to assistive technology and in the tooltip.
function localTimestampHTML(value) {
  if ((typeof value !== 'string' && typeof value !== 'number') || (typeof value === 'string' && !value.trim())) return 'Time unavailable';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return 'Time unavailable';
  const recorded = typeof value === 'string' ? value : date.toISOString();
  const label = date.toLocaleString(undefined, {year:'numeric',month:'short',day:'numeric',hour:'numeric',minute:'2-digit',timeZoneName:'short'});
  return html`<time datetime="${recorded}" title="${recorded}">${label}</time>`;
}

// fmtDayClock: deterministic local "Fri 3:10 PM", built by hand like
// fmtTime.
function fmtDayClock(d) {
  const h = d.getHours() % 12 || 12;
  const m = String(d.getMinutes()).padStart(2, '0');
  return `${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][d.getDay()]} ${h}:${m} ${d.getHours() < 12 ? 'AM' : 'PM'}`;
}

// eventTime: an Events row's time — HH:MM:SS for today, "Mon DD HH:MM" for
// any other day (local time), so an old row never reads as today's.
const EVENT_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function eventTime(d, now) {
  now = now || new Date();
  if (d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate()) {
    return fmtTime(d);
  }
  const p = (n) => String(n).padStart(2, '0');
  return `${EVENT_MONTHS[d.getMonth()]} ${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

// eventsNewestFirst: rows by ts, newest first (a copy; ties keep their order).
function eventsNewestFirst(events) {
  const t = (e) => { const v = Date.parse(e.ts); return isNaN(v) ? 0 : v; };
  return (events || []).slice().sort((a, b) => t(b) - t(a));
}

// EVENT_KIND_LABELS: the Events row label per event kind
// (daemon/internal/event/event.go); other kinds read "EVENT".
const EVENT_KIND_LABELS = {
  0: 'OPEN', 1: 'WRITE', 2: 'DELETE', 3: 'EXEC', 5: 'CONN', 6: 'CONN',
  8: 'TOOL USE', 9: 'PROXY HIT', 12: 'TOOL', 13: 'TURN', 14: 'MODEL',
};

// eventCostLabel: a model call's cost, else its price class — "plan" and
// "local" have no per-call price; anything else unpriced reads "unpriced".
function eventCostLabel(e) {
  const usd = Number(e.cost_usd) || 0;
  if (usd > 0) return usd < 0.01 ? '$' + usd.toFixed(4) : fmtUSD(usd);
  if (e.price_class === 'plan' || e.price_class === 'local') return e.price_class;
  if (e.price_class === 'priced') return fmtUSD(0);
  return 'unpriced';
}

// eventRow: an Events row's label, CSS class and detail, all from the fields
// /events returns.
function eventRow(e) {
  const hostPort = e.remote_host ? `${e.remote_host}:${e.remote_port}` : '';
  const fallback = e.detail || e.path || hostPort;
  const k = Number(e.kind);
  const cls = (k === 8 || k === 12) ? 'tool' : k === 9 ? 'proxy' : (k === 5 || k === 6) ? 'conn' : '';
  let detail = fallback;
  if (k === 0 || k === 1 || k === 2) detail = e.path || fallback;
  else if (k === 3) detail = e.exe_path || fallback;
  else if (k === 5 || k === 6) detail = hostPort || fallback;
  else if (k === 12) {
    detail = [e.tool, e.tool_status, e.duration_ms ? fmtDurationMs(e.duration_ms) : ''].filter(Boolean).join(' · ');
  } else if (k === 13) detail = '';
  else if (k === 14) {
    detail = [e.model || 'unknown model',
      `${fmtCompact(e.tokens_in)} in / ${fmtCompact(e.tokens_out)} out`, eventCostLabel(e)].join(' · ');
  }
  return { label: EVENT_KIND_LABELS[k] || 'EVENT', cls, detail };
}

// eventWho: the Events row's who column. A trace row (pid 0) names its
// session — the harness and sessionTitle of the session the console holds,
// else the short id; any other row is "agent · PID n", else "PID n".
function eventWho(e, sessions, agentName) {
  if (!Number(e.pid) && e.session_id) {
    const s = sessions && typeof sessions.get === 'function'
      ? sessions.get(e.session_id)
      : (sessions || []).find(x => x && x.id === e.session_id);
    return s
      ? { text: sessionTitle(s), title: `${harnessMeta(s.harness).label} session ${e.session_id}`, harness: s.harness }
      : { text: `session ${sessionShort(e.session_id)}`, title: `session ${e.session_id}`, harness: '' };
  }
  return { text: agentName ? `${agentName} · PID ${e.pid}` : `PID ${e.pid}`, title: `PID ${e.pid}`, harness: '' };
}

// eventKey: a stable identity for a rendered Events row. Trace rows (pid 0)
// share a ts across several calls in one turn (Hermes writes them at one
// timestamp), so the default ts|pid|kind|detail shape collapses them into
// one row: tool_call keys on its own call id, turn and model_call key on
// session + ts + model + tokens. Every other kind keeps the default shape.
function eventKey(e) {
  if (typeof e.record_id === 'string') return 'recorded:' + e.record_id;
  const k = Number(e.kind);
  if (k === 12) return `12|${e.session_id || ''}|${e.call_id || ''}`;
  if (k === 13 || k === 14) {
    return `${k}|${e.session_id || ''}|${e.ts}|${e.model || ''}|${e.tokens_in || 0}|${e.tokens_out || 0}`;
  }
  return `${e.ts}|${e.pid}|${e.kind}|${e.detail || e.path || e.remote_host || ''}`;
}

// createEventFreshness: which timeline rows are new to the user. The first
// render after reset() and a render after suppressNext() mark nothing fresh;
// rendered() records the keys on screen and clears the suppression.
function createEventFreshness() {
  let seen = new Set(), first = true, suppressed = false;
  return {
    isFresh: key => !first && !suppressed && !seen.has(key),
    rendered: keys => { seen = new Set(keys); first = false; suppressed = false; },
    reset: () => { seen = new Set(); first = true; },
    suppressNext: () => { suppressed = true; },
  };
}

// advisorAdviceHTML: the advisor's recommendation on a blocked guard prompt.
// Advisory only — it never resolves the prompt; it informs the human's choice.
// assessment (benign|suspicious|malicious) maps to allow|look|deny.
function advisorAdviceHTML(advice) {
  if (!advice || !advice.rationale) return '';
  const verdict = advice.assessment === 'benign' ? 'allow'
    : advice.assessment === 'malicious' ? 'deny' : 'look';
  const pct = Math.round((Number(advice.confidence) || 0) * 100);
  return html`<span class="advisor-advice ${verdict}">`
    + html`<b>Advisor suggests ${verdict === 'look' ? 'you look first' : verdict}</b>`
    + html`${pct ? ` (${pct}% conf)` : ''} — ${advice.rationale}</span>`;
}

// eventClock: RFC3339 → local HH:MM:SS, '' when unparseable. Shared by the
// endpoint drill-down; the timeline's own helper is local to that builder.
function eventClock(s) {
  const d = Date.parse(s);
  return isNaN(d) ? '' : fmtTime(new Date(d));
}

// endpointIdentityLine: one plain sentence naming what an endpoint is, so an
// operator can decide whether an agent's connection is rightful. Pure.
function endpointIdentityLine(identity) {
  if (!identity) return 'Unknown endpoint';
  const org = identity.org || '';
  const name = identity.name || '';
  const isIP = identity.kind === 'ipv6' || identity.kind === 'ipv4';
  if (isIP && org && name) return `${org} address (${name})`;
  if (isIP && org) return `${org} address`;
  if (isIP && name) return `Resolves to ${name}`;
  if (isIP) return 'No owner identified — may be a private or unroutable address';
  if (org) return `${org} (${name})`;
  return name || 'Unknown endpoint';
}

// endpointDetailHTML: the endpoint evidence drawer. Pure function — the DOM
// tests drive it headless.
function endpointDetailHTML(detail, clickedAgent) {
  if (!detail || !detail.host) {
    return html`<div class="empty"><span>No endpoint data</span></div>`;
  }
  const id = detail.identity || {};
  const kindChip = id.kind === 'ipv6' ? 'IPv6' : id.kind === 'ipv4' ? 'IPv4' : 'hostname';
  const facts = [
    detail.count ? html`<b>${detail.count}×</b> in 7d` : '',
    detail.last_seen ? html`last ${fmtAge(detail.last_seen, Date.now())} ago` : '',
    detail.first_seen ? html`first seen ${fmtAge(detail.first_seen, Date.now())} ago` : '',
  ].filter(Boolean).join(' · ');

  const agents = (detail.agents || []).map(a => {
    const isClicked = clickedAgent && a === clickedAgent;
    return html`<button type="button" class="btn btn-ghost btn-sm${isClicked ? ' active' : ''}" data-action="allow-host" data-agent="${a}" data-host="${detail.host}">Allow for ${a}</button>`;
  }).join('');

  const sessions = (detail.sessions || []).map(s => html`
    <div class="endpoint-session">
      <strong>${s.harness || 'agent'}</strong>
      <span>${s.repo ? `${s.repo}${s.branch ? '@' + s.branch : ''}` : (s.workspace || 'unknown workspace')}</span>
      <span class="endpoint-session-id">${String(s.id || '').slice(0, 8)}</span>
    </div>`).join('') || html`<div class="resource-detail-empty">No session attribution on these connections.</div>`;

  const events = (detail.events || []).slice(0, 20).map(e => html`
    <div class="endpoint-event">
      <span class="endpoint-event-time">${eventClock(e.ts)}</span>
      <span class="endpoint-event-port">:${e.remote_port || ''}</span>
      <span class="endpoint-event-agent">${e.session_id ? 'session ' + String(e.session_id).slice(0, 8) : (e.exe_path ? String(e.exe_path).split('/').pop() : 'agent')}</span>
    </div>`).join('') || html`<div class="resource-detail-empty">No recorded connections.</div>`;

  const allowed = (detail.allowed || []).length
    ? html`<div class="endpoint-allowed">Already trusted for ${(detail.allowed || []).map(a => a.agent).join(', ')} — this endpoint stops being flagged for them.</div>`
    : '';

  return html`
    <div class="endpoint-head">
      <div class="endpoint-host">${detail.host}</div>
      <span class="endpoint-kind">${kindChip}</span>
    </div>
    <p class="endpoint-identity">${endpointIdentityLine(id)}</p>
    ${facts ? raw(html`<p class="endpoint-facts">${raw(facts)}</p>`) : ''}
    ${raw(allowed)}
    <div class="endpoint-actions">${raw(agents)}</div>
    <section class="endpoint-section"><h4>Reached by</h4>${raw(sessions)}</section>
    <section class="endpoint-section"><h4>Recent connections</h4>${raw(events)}</section>`;
}

// fileDetailHTML: the evidence file drawer — facts, the masked excerpt around
// each secret, who touched it, and Reveal / Open. Pure function — the node
// and DOM tests drive it.
function fileDetailHTML(d, nowMs) {
  if (!d || !d.path) {
    return html`<div class="empty"><span>No file data</span></div>`;
  }
  const now = nowMs || Date.now();
  const s = d.subject || {};
  const facts = [
    d.exists ? fmtRSS(d.size) || '0 B' : 'deleted since it was flagged',
    d.exists && d.mod_time ? `modified ${fmtAge(d.mod_time, now)} ago` : '',
    d.exists && !d.owned_by_user ? 'owned by another user' : '',
  ].filter(Boolean).join(' · ');
  const actions = d.exists ? html`
    <button type="button" class="btn btn-ghost btn-sm" data-action="file-reveal" data-path="${d.path}">Reveal in Finder</button>
    <button type="button" class="btn btn-ghost btn-sm" data-action="file-open" data-path="${d.path}">Open in editor</button>` : '';
  const sess = d.session ? html`
    <div class="endpoint-session">
      <strong>${familyTitle(d.session.harness || 'agent')}</strong>
      <span>${d.session.repo ? d.session.repo + (d.session.branch ? '@' + d.session.branch : '') : (d.session.workspace || '')}</span>
      <span class="endpoint-session-id">${sessionShort(d.session.id)}</span>
    </div>` : '';
  const excerpt = d.excerpt
    ? html`<pre class="file-excerpt">${d.excerpt}</pre>`
    : d.excerpt_withheld ? html`<p class="file-withheld">${d.excerpt_withheld}</p>` : '';
  const findings = (d.findings || []).map(f => html`
    <div class="endpoint-event">
      <span class="endpoint-event-time">${fmtAge(f.ts, now)} ago</span>
      <span>${f.kind === 'incident' ? 'Incident · ' + (f.risk || '') : ruleTitle(f.rule)}</span>
      ${f.kind === 'incident'
        ? raw(html`<button type="button" class="btn btn-ghost btn-sm endpoint-event-agent" data-action="open-incident" data-id="${f.id}">Open</button>`)
        : raw(html`<span class="endpoint-event-agent">${f.acknowledged ? 'reviewed' : familyTitle(f.agent || '')}</span>`)}
    </div>`).join('');
  const accesses = (d.accesses || []).map(a => html`
    <div class="endpoint-event">
      <span class="endpoint-event-time">${fmtAge(a.ts, now)} ago</span>
      <span>${String(a.kind || '').replace('file-', '')}</span>
      <span class="endpoint-event-agent">${(a.exe_path ? String(a.exe_path).split('/').pop() + ' · ' : '') + 'session ' + sessionShort(a.session_id)}</span>
    </div>`).join('');
  return html`
    <div class="endpoint-head">
      <div class="endpoint-host">${d.display || d.path}</div>
      ${s.category_label ? raw(html`<span class="endpoint-kind">${s.category_label}</span>`) : ''}
    </div>
    ${s.owner_label ? raw(html`<p class="endpoint-identity">${s.owner_label}</p>`) : ''}
    <p class="endpoint-facts">${facts}</p>
    <div class="endpoint-actions">${raw(actions)}</div>
    ${d.env_variables && d.env_variables.length ? raw(html`<section class="endpoint-section"><h4>Environment variable names</h4><p>Values are never shown.</p><ul>${d.env_variables.map(name => raw(html`<li><code>${name}</code></li>`))}</ul></section>`) : ''}${d.env_withheld ? raw(html`<p>${d.env_withheld}</p>`) : ''}
    ${sess ? raw(html`<section class="endpoint-section"><h4>Session</h4>${raw(sess)}</section>`) : ''}
    ${excerpt ? raw(html`<section class="endpoint-section"><h4>Around the secret</h4>${raw(excerpt)}</section>`) : ''}
    ${findings ? raw(html`<section class="endpoint-section"><h4>Findings</h4>${raw(findings)}</section>`) : ''}
    ${accesses ? raw(html`<section class="endpoint-section"><h4>Agent access</h4>${raw(accesses)}</section>`) : ''}`;
}

// ---------- playbook and advisor plan ----------

const PLAN_STEP_KINDS = {
  'guard-rule': 'Guard rule', config: 'Setting', 'secret-hygiene': 'Secrets',
  'agent-instruction': 'Agent instructions', workflow: 'Workflow',
};

// planSlotHTML: where a surface shows the playbook and the advisor's plan
// for subject ("flag:<id>", "incident:<id>", "file:<path>").
function planSlotHTML(subject) {
  return html`<section class="endpoint-section"><h4>What to do</h4>`
    + html`<div class="plan-slot" data-plan-subject="${subject}"><div class="loading-spinner">Loading the playbook…</div></div></section>`;
}

// labelsLineHTML: the operator's earlier judgments on the same case, "" when
// there are none.
function labelsLineHTML(summary) {
  if (!summary) return '';
  const parts = [];
  if (summary.ok) parts.push(`${summary.ok} as routine`);
  if (summary.not_ok) parts.push(`${summary.not_ok} as not ok`);
  if (!parts.length) return '';
  return html`<p class="finding-labels">You marked similar cases ${parts.join(' and ')}.</p>`;
}

// markButtonsHTML: Mark as routine / Mark as not ok for a subject.
function markButtonsHTML(subject) {
  const routineLabel = String(subject).startsWith('incident:') ? 'Send routine feedback' : 'Mark as routine';
  return html`<button class="btn btn-ghost btn-sm" data-action="mark-label" data-subject="${subject}" data-label="ok">${routineLabel}</button>`
    + html`<button class="btn btn-ghost btn-sm" data-action="mark-label" data-subject="${subject}" data-label="not_ok">Mark as not ok</button>`;
}

function incidentWorkflowHTML(id, workflow = {}) {
  const status = workflow.status || 'open';
  const attrs = raw(html`data-action="incident-status" data-id="${id}"`);
  return html`<p class="plan-status">${status === 'acknowledged' ? 'Dismissed from Needs you' : status === 'resolved' ? 'Reported resolved' : 'Open incident'}</p>`
    + html`<div class="endpoint-actions">`
    + (status === 'open' ? html`<button class="btn btn-ghost btn-sm" ${attrs} data-status="acknowledged" title="Remove from Needs you; keep the report and monitoring">Dismiss</button>` : '')
    + (status !== 'resolved' ? html`<button class="btn btn-ghost btn-sm" ${attrs} data-status="resolved">Report resolved</button>` : '')
    + html`</div>`
    + (workflow.resolution_note ? html`<p>${workflow.resolution_note}</p>` : '');
}

// The generated report starts with identity and summary, then level-two
// evidence sections. Keep the copied Markdown intact while placing decisions
// and the advisor immediately after that introduction.
function incidentRemediationHTML(id, remediation, actions = true) {
  if (!remediation || !(remediation.steps || []).length) return '';
  const rows = remediation.steps.map(step => {
    const item = step.item || {};
    const reported = step.status === 'reported';
    const attrs = raw(html`data-action="incident-remediation" data-id="${id}" data-step-id="${step.id}" data-revision="${remediation.revision}" data-evidence="${remediation.evidence_revision}"`);
    return html`<div class="endpoint-section"><strong>${item.name}</strong>`
      + (item.path ? html`<p class="body-note">${item.path}</p>` : '')
      + html`<p>${item.action}</p><p>${reported ? 'Reported completed' : 'Pending'} · Unverified${reported && step.reported_at ? ` · ${step.reported_at}` : ''}</p>`
      + (step.newer_evidence ? html`<p class="body-note">New evidence since this report; review the incident again.</p>` : '')
      + (actions ? html`<button class="btn btn-ghost btn-sm" ${attrs} data-status="${reported ? 'pending' : 'reported'}">${reported ? 'Mark pending' : 'Report step completed'}</button>` : '') + html`</div>`;
  }).join('');
  return html`<section class="incident-remediation"><h4>Remediation steps</h4><p class="body-note">Reports record work you completed. External credential changes remain unverified; reporting a step does not resolve the incident.</p>${raw(rows)}</section>`;
}

function incidentReportHTML(id, workflow, markdown, remediation) {
  const text = String(markdown || '');
  const split = text.search(/^## /m);
  const intro = split < 0 ? text : text.slice(0, split);
  const evidence = split < 0 ? '' : text.slice(split);
  return html`${raw(linkEvidencePaths(parseMarkdownToHTML(intro)))}<section class="endpoint-section incident-workflow-actions">${raw(incidentWorkflowHTML(id, workflow))}</section>`
    + html`${raw(incidentRemediationHTML(id, remediation))}<div class="endpoint-actions">${raw(markButtonsHTML('incident:' + id))}</div>`
    + html`<p class="body-note">Routine feedback helps the advisor. It does not add an exception or change this incident’s status.</p>`
    + html`${raw(planSlotHTML('incident:' + id))}${raw(linkEvidencePaths(parseMarkdownToHTML(evidence)))}`;
}

// labelsHTML: the What to do drawer's history — summary, similar judgments,
// the suggestion consistent labels earn (its action as the finding's served
// button when offered), and the mark buttons.
function labelsHTML(resp, nowMs) {
  const l = resp && resp.labels;
  if (!l) return '';
  const now = nowMs || Date.now();
  const flag = resp.flag;
  const similar = (l.similar || []).map(x => html`<li>${x.label === 'ok' ? 'Routine' : 'Not ok'} · ${x.source} · `
    + html`${fmtAge(x.created_at, now)} ago${x.pattern ? ' · ' + x.pattern : ''}${x.reason ? ' · ' + x.reason : ''}</li>`).join('');
  let suggestion = '';
  if (l.suggestion) {
    const a = flag && flag.explain && (flag.explain.actions || []).find(x => x.id === l.suggestion.action_id);
    const btn = a && EXPLAIN_CONSOLE_ACTIONS.includes(a.id)
      ? html`<button class="btn btn-primary btn-sm" data-action="explain-act" data-flag-id="${flag.id}" data-action-id="${a.id}"`
        + html`${a.body && typeof a.body.host === 'string' ? raw(html` data-host="${a.body.host}"`) : ''} title="${a.consequence}">${explainActionLabel(flag, a)}</button>`
      : '';
    suggestion = html`<div class="plan-suggestion"><p>${l.suggestion.text}</p>${raw(btn)}</div>`;
  }
  return html`
    <div class="plan-labels">
      <h5>Your history</h5>
      ${raw(labelsLineHTML(l.summary) || html`<p class="plan-status">No earlier judgments on cases like this.</p>`)}
      ${similar ? raw(html`<ul class="plan-list">${raw(similar)}</ul>`) : ''}
      ${raw(suggestion)}
      ${String(resp.subject || '').startsWith('incident:') ? '' : raw(html`<div class="endpoint-actions">${raw(markButtonsHTML(resp.subject))}</div>`)}
    </div>`;
}

// planHTML renders a /advisor/plan response: the advisor's plan when there is
// one (why, prevention, behavior, remediation, recommended actions as
// buttons), the rule's playbook, and the ask button. Pure; everything is
// escaped.
function agentInstructionHTML(subject, action, state = {}) {
  if (!action) return '';
  if (!action.ready) return html`<p class="plan-status">${action.reason || 'Instruction update unavailable.'}</p>`;
  const file = String(action.path || '').split('/').pop();
  if (!['AGENTS.md', 'CLAUDE.md'].includes(file) || !action.instruction || !/^[a-f0-9]{64}$/.test(action.revision || '')) return '';
  const button = action.applied ? html`<p role="status">Already applied</p>`
    : html`<button type="button" class="btn btn-primary btn-sm" data-action="apply-agent-instruction" data-subject="${subject}" data-revision="${action.revision}"${state.busy ? raw(' disabled') : ''}>${state.busy ? 'Applying…' : 'Apply to ' + file}</button>`;
  return html`<div class="plan-instruction" aria-busy="${!!state.busy}"><p>Append this safety rule to <code>${action.path}</code>:</p>`
    + html`<blockquote>${action.instruction}</blockquote><div class="endpoint-actions">${raw(button)}</div>`
    + (state.error ? html`<p class="plan-status" role="alert">${state.error}</p>` : '') + html`</div>`;
}

function planHTML(resp, nowMs, instructionState) {
  if (!resp || !resp.playbook) return '';
  const pb = resp.playbook;
  const p = resp.plan;
  const flag = resp.flag;
  const list = (items, tag) => (items && items.length)
    ? html`<${tag || 'ul'} class="plan-list">${items.map(x => raw(html`<li>${x}</li>`))}</${tag || 'ul'}>` : '';
  let instructionShown = false;
  const steps = items => (items && items.length) ? html`<ul class="plan-list">${items.map(s => {
    let action = '';
    if (s.kind === 'agent-instruction' && !instructionShown) {
      action = agentInstructionHTML(resp.subject, resp.instruction, instructionState);
      instructionShown = !!action;
    }
    return raw(html`<li><span class="plan-kind">${PLAN_STEP_KINDS[s.kind] || s.kind}</span> <strong>${s.step}</strong>. ${s.detail}${raw(action)}</li>`);
  })}</ul>` : '';

  const status = {
    pending: 'The advisor is writing a plan from this finding\'s local context…',
    stale: 'Written before newer evidence arrived. Ask again for an updated plan.',
    disabled: resp.reason || 'The local advisor is off.',
  }[resp.status] || '';

  let advisor = '';
  if (p) {
    const offered = (flag && flag.explain && flag.explain.actions) || [];
    const acts = (p.actions || []).map(id => offered.find(a => a.id === id))
      .filter(a => a && EXPLAIN_CONSOLE_ACTIONS.includes(a.id));
    const buttons = acts.map(a => {
      const host = a.body && typeof a.body.host === 'string' ? a.body.host : '';
      return html`<button class="btn ${a.id === 'kill' ? 'btn-danger' : 'btn-ghost'} btn-sm" data-action="explain-act" data-flag-id="${flag.id}"`
        + html` data-action-id="${a.id}"${host ? raw(html` data-host="${host}"`) : ''} title="${a.consequence}">${explainActionLabel(flag, a)}</button>`;
    }).join('');
    advisor = html`
      <div class="plan-advisor">
        <p class="plan-summary"><span class="plan-risk plan-risk-${p.risk}">${p.risk} risk</span> ${p.summary}</p>
        ${p.why && p.why.length ? raw(html`<h5>Why it happened</h5>${raw(list(p.why))}`) : ''}
        ${p.remediate && p.remediate.length ? raw(html`<h5>Do now</h5>${raw(list(p.remediate, 'ol'))}`) : ''}
        ${p.prevent && p.prevent.length ? raw(html`<h5>Prevent it</h5>${raw(steps(p.prevent))}`) : ''}
        ${p.behavior && p.behavior.length ? raw(html`<h5>Change how you work</h5>${raw(list(p.behavior))}`) : ''}
        ${buttons ? raw(html`<div class="endpoint-actions">${raw(buttons)}</div>`) : ''}
        <p class="plan-meta">Local advisor${p.model ? ' · ' + p.model : ''}${p.created_at ? ' · ' + fmtAge(p.created_at, nowMs || Date.now()) + ' ago' : ''}</p>
      </div>`;
  }

  const playbook = html`
    <p class="plan-why">${pb.why}</p>
    ${pb.now && pb.now.length ? raw(html`<h5>Do now</h5>${raw(list(pb.now, 'ol'))}`) : ''}
    ${pb.prevent && pb.prevent.length ? raw(html`<h5>Prevent it</h5>${raw(steps(pb.prevent))}`) : ''}`;

  const canAsk = resp.advisor_ready && resp.status !== 'pending';
  const ask = html`<button class="btn btn-primary btn-sm" data-action="ask-plan" data-subject="${resp.subject}"${canAsk ? '' : raw(' disabled')}>`
    + html`${p ? 'Ask the advisor again' : 'Ask the advisor for a plan'}</button>`;

  return html`
    <div class="plan">
      ${status ? raw(html`<p class="plan-status plan-status-${resp.status}">${status}</p>`) : ''}
      ${raw(advisor)}
      ${p ? raw(html`<details class="plan-playbook"><summary>Playbook: ${pb.title}</summary>${raw(playbook)}</details>`) : raw(html`<div class="plan-playbook">${raw(playbook)}</div>`)}
      <div class="plan-ask">${raw(ask)}</div>
      ${raw(labelsHTML(resp, nowMs))}
    </div>`;
}

// linkEvidencePaths turns each inline code span holding an absolute path into
// a file-drawer link. Input is parseMarkdownToHTML output, already escaped,
// so the captured text is safe as the attribute and the label.
function linkEvidencePaths(html) {
  return String(html || '').replace(/<code class="md-inline-code">(\/[^<]*)<\/code>/g,
    (_, p) => `<button type="button" class="file-link" data-action="open-file" data-path="${p}">${p}</button>`);
}

// shared by the flag card chip and the timeline filter chip.
function sessionShort(id) {
  return String(id || '').slice(0, 8);
}

// harnessMeta: per-harness identity for the console — display name, brand
// color, and the sprite symbol of its mark (index.html, #logo-*). Needles
// match the harness names the daemon reports by substring, first match wins,
// so "claude-desktop" is listed before "claude", "grok-build-ide" before
// "grok-build", and "cursor-ide" before "cursor". Infra entries (IDEs, local
// model servers) are tracked but shown apart and never counted as agents. Known
// harnesses without a mark keep a text glyph. Colors must match the .hk-<key>
// rules in style.css. Pure: returns data, no DOM.
const HARNESS_TABLE = [
  { needle: 'claude-desktop', key: 'claude-desktop', label: 'Claude', color: '#D97757', logo: 'logo-claude', infra: true },
  { needle: 'claude', key: 'claude', label: 'Claude Code', color: '#D97757', logo: 'logo-claude' },
  { needle: 'grok-build-ide', key: 'grok-build-ide', label: 'Grok Build', color: '#18181B', logo: 'logo-grok', tile: 'light', infra: true },
  { needle: 'grok-build', key: 'grok-build', label: 'Grok Build', color: '#18181B', logo: 'logo-grok', tile: 'light' },
  { needle: 'cursor-ide', key: 'grok-build-ide', label: 'Grok Build', color: '#18181B', logo: 'logo-grok', tile: 'light', infra: true },
  { needle: 'cursor', key: 'grok-build', label: 'Grok Build', color: '#18181B', logo: 'logo-grok', tile: 'light' },
  { needle: 'codex', key: 'codex', label: 'Codex', color: '#10A37F', logo: 'logo-codex' },
  { needle: 'opencode', key: 'opencode', label: 'opencode', color: '#000000', logo: 'logo-opencode' },
  { needle: 'openclaw', key: 'openclaw', label: 'OpenClaw', color: 'hsl(342 62% 62%)', glyph: 'O' },
  { needle: 'antigravity', key: 'agy', label: 'Antigravity', color: '#8E75B2', logo: 'logo-gemini' },
  { needle: 'agy', key: 'agy', label: 'Antigravity', color: '#8E75B2', logo: 'logo-gemini' },
  { needle: 'pi', key: 'pi', label: 'Pi', color: '#6B6BB4', glyph: 'π' },
  { needle: 'buzz', key: 'buzz', label: 'Buzz', color: '#D7D72E', glyph: 'B' },
  { needle: 'ollama', key: 'ollama', label: 'Ollama', color: '#000000', logo: 'logo-ollama', infra: true },
  { needle: 'lm-studio', key: 'lm-studio', label: 'LM Studio', color: '#000000', logo: 'logo-lm-studio', infra: true },
  { needle: 'lmstudio', key: 'lm-studio', label: 'LM Studio', color: '#000000', logo: 'logo-lm-studio', infra: true },
];

function harnessMeta(name) {
  const key = String(name || '').toLowerCase();
  for (const h of HARNESS_TABLE) {
    if (h.key === 'pi' && key !== 'pi') continue;
    if (!key.includes(h.needle)) continue;
    return {
      key: h.key, label: h.label, color: h.color, logo: h.logo || '',
      glyph: h.glyph || '', tile: h.tile || '', infra: !!h.infra, known: true,
    };
  }
  // Unknown harness: deterministic hue from the name, first letter as glyph.
  let h = 2166136261;
  for (const b of key) h = (h ^ b.charCodeAt(0)) >>> 0, h = Math.imul(h, 16777619) >>> 0;
  return {
    key: key.trim() || 'agent', label: String(name || '').trim() || 'agent',
    color: `hsl(${h % 360} 62% 62%)`, logo: '',
    glyph: (name || '?').trim().slice(0, 1).toUpperCase() || '?',
    tile: '', infra: false, known: false,
  };
}

// harnessChipHTML: the harness mark for list rows and group heads. A known
// mark renders white on its brand tile (Grok Build dark on a light tile); the
// tile color comes from the .hk-<key> class because the console CSP
// (style-src 'self') drops inline style attributes. Unknown harnesses keep
// the hashed-hue initial, applied by applyInlineMetrics. opts.label appends
// the display name as text.
function harnessChipHTML(name, opts) {
  const m = harnessMeta(name);
  let mark;
  if (m.logo) {
    mark = html`<span class="harness-tile hk-${m.key}${m.tile === 'light' ? ' light' : ''}" aria-hidden="true">`
      + html`<svg class="harness-logo" aria-hidden="true"><use href="#${m.logo}"/></svg></span>`;
  } else if (m.known) {
    mark = html`<span class="harness-glyph hk-${m.key}" aria-hidden="true">${m.glyph}</span>`;
  } else {
    mark = html`<span class="harness-glyph" data-harness-color="${m.color}" aria-hidden="true">${m.glyph}</span>`;
  }
  const label = opts && opts.label ? html`<span class="harness-label">${m.label}</span>` : '';
  return html`<span class="harness-chip" title="${m.known ? m.label : (name || 'agent')}">${raw(mark)}${raw(label)}</span>`;
}

// filterEventsBySession: the timeline's session drill-down. Client-side over
// the already-fetched window — the events API has no session filter, and the
// loaded window is what the timeline can show anyway.
function filterEventsBySession(events, sessionId) {
  if (!sessionId) return events || [];
  return (events || []).filter(e => e.session_id === sessionId);
}

function filterEventsByPids(events, pids) {
  if (!pids || !pids.length) return events || [];
  const set = new Set(pids.map(Number));
  return (events || []).filter(e => set.has(Number(e.pid)));
}

function scopedBySession(items, sessionId, pids) {
  if (sessionId) return filterEventsBySession(items, sessionId);
  if (pids && pids.length) return filterEventsByPids(items, pids);
  return items || [];
}

// Scope bar under the tabs: names the session (or process family) Events,
// Flags and Incidents are narrowed to, with its counts; '' when unscoped.
function scopeBarHTML({ session, pids, pidLabel, events, flags, returnToSession, machineTraffic, workspacePermissions }) {
  const n = Number(events) || 0;
  const m = Number(flags) || 0;
  const counts = ` · ${n} event${n === 1 ? '' : 's'} · ${m} flag${m === 1 ? '' : 's'}`;
  const clear = raw(html`<button type="button" class="btn btn-ghost btn-sm" data-action="clear-scope">Clear</button>`);
  const back = raw(returnToSession ? html`<button type="button" class="btn btn-ghost btn-sm" data-action="session-investigation-return">Back to session</button>`
    : session ? html`<button type="button" class="btn btn-ghost btn-sm" data-action="filter-session" data-session="${session}">Back to session</button>` : '');
  if (workspacePermissions && returnToSession) return html`<span>Saved permissions · includes other sessions</span><span class="scope-actions">${back}</span>`;
  if (machineTraffic && returnToSession) return html`<span>Machine-wide traffic · not attributed to this session</span><span class="scope-actions">${back}</span>`;
  if (session) return html`<span>Scoped to session <b>${sessionShort(session)}</b>${counts}</span><span class="scope-actions">${back}${clear}</span>`;
  if (pids && pids.length) {
    const k = pids.length;
    return html`<span>Scoped to <b>${pidLabel || 'PID ' + pids[0]}</b> (${k} process${k === 1 ? '' : 'es'})${counts}</span><span class="scope-actions">${back}${clear}</span>`;
  }
  return returnToSession ? html`<span>Evidence filters cleared</span><span class="scope-actions">${back}</span>` : '';
}

// The Attention badge counts what the hero counts: /posture needs_you, which
// the daemon keeps equal to the grouped items.
function attentionCount(posture) {
  return (posture && Number(posture.needs_you)) || 0;
}

// Drawer back-stack: a drawer opened from inside another carries back
// ({ label, reopen }); the head shows "‹ label" before the title and the
// click re-runs the previous opener, so that drawer re-renders from live
// data. Without back the button is removed.
function paintDrawerBack(head, title, back) {
  const old = head.querySelector('#btn-drawer-back');
  if (old) old.remove();
  if (!back) return null;
  const btn = head.ownerDocument.createElement('button');
  btn.type = 'button';
  btn.id = 'btn-drawer-back';
  btn.className = 'btn btn-ghost drawer-back';
  btn.textContent = '‹ ' + back.label;
  btn.title = 'Back to ' + back.label;
  btn.addEventListener('click', () => back.reopen());
  head.insertBefore(btn, title);
  return btn;
}

function filterSessionRows(rows, q) {
  const s = String(q || '').trim().toLowerCase();
  if (!s) return rows || [];
  return (rows || []).filter(r => {
    const label = String((r && r.label) || '').toLowerCase();
    const cwd = String((r && r.root && r.root.cwd) || '').toLowerCase();
    const name = String((r && r.root && r.root.name) || '').toLowerCase();
    return label.includes(s) || cwd.includes(s) || name.includes(s);
  });
}

// groupSessionsByHarness: the Sessions rail, harness-first. One group per
// harness with its live families (active before idle, newest first) and an
// ended tail. A session whose parent_id names another listed session nests
// one level under its top-most listed ancestor, walking up only while the
// ancestor sits in the same group and the same live/ended half. Groups order
// by their most recent live activity; groups with nothing live sink to the
// bottom. Infra (by harness, or by the /status agent kind) never joins the
// rail: it folds into one trailing "Infrastructure" group of RSS totals.
// Pure; the console and the tests both consume it.
function groupSessionsByHarness(sessions, trees, agents) {
  const list = (sessions || []).filter(Boolean);
  const infraKeys = new Set();
  for (const a of agents || []) if (a && a.kind === 'infra') infraKeys.add(harnessMeta(a.name).key);
  const isInfra = (m) => m.infra || infraKeys.has(m.key);
  const statusOf = (s) => (s.status === 'ended' || s.status === 'idle' ? s.status : 'active');
  const isLive = (s) => statusOf(s) !== 'ended';
  const seenOf = (s) => String(s.last_seen_at || '');
  const keyOf = new Map(list.map(s => [s, harnessMeta(s.harness).key]));
  const byId = new Map(list.map(s => [s.id, s]));

  // A parent_id cycle has no top: its members stay top-level.
  const topOf = (s) => {
    let cur = s;
    const visited = new Set([s]);
    for (;;) {
      const p = cur.parent_id ? byId.get(cur.parent_id) : null;
      if (p && visited.has(p)) return s;
      if (!p || keyOf.get(p) !== keyOf.get(s) || isLive(p) !== isLive(s)) return cur;
      visited.add(p);
      cur = p;
    }
  };

  const groups = new Map();
  const families = new Map();
  for (const s of list) {
    const m = harnessMeta(s.harness);
    if (isInfra(m)) continue;
    if (!groups.has(m.key)) groups.set(m.key, { key: m.key, label: m.label, infra: false, live: [], ended: [], lastLive: '', lastSeen: '' });
    const g = groups.get(m.key);
    if (seenOf(s) > g.lastSeen) g.lastSeen = seenOf(s);
    if (isLive(s) && seenOf(s) > g.lastLive) g.lastLive = seenOf(s);
    const top = topOf(s);
    if (!families.has(top)) {
      const fam = { session: top, children: [] };
      families.set(top, fam);
      (isLive(top) ? g.live : g.ended).push(fam);
    }
    if (top !== s) families.get(top).children.push(s);
  }

  const byRecency = (a, b) => (seenOf(b) > seenOf(a) ? 1 : seenOf(b) < seenOf(a) ? -1 : 0);
  const famSeen = (f) => [f.session, ...f.children].map(seenOf).sort().pop();
  const famRank = (f) => ([f.session, ...f.children].some(s => statusOf(s) === 'active') ? 0 : 1);
  for (const g of groups.values()) {
    for (const f of [...g.live, ...g.ended]) f.children.sort(byRecency);
    g.live.sort((a, b) => famRank(a) - famRank(b) || (famSeen(b) > famSeen(a) ? 1 : famSeen(b) < famSeen(a) ? -1 : 0));
    g.ended.sort((a, b) => (famSeen(b) > famSeen(a) ? 1 : famSeen(b) < famSeen(a) ? -1 : 0));
  }
  const ordered = [...groups.values()].sort((a, b) => {
    if (!!a.lastLive !== !!b.lastLive) return a.lastLive ? -1 : 1;
    const ka = a.lastLive || a.lastSeen, kb = b.lastLive || b.lastSeen;
    if (ka !== kb) return kb > ka ? 1 : -1;
    return a.key.localeCompare(b.key);
  });

  // Infra totals: live process trees when the daemon sends them, else the
  // flat /status agent list.
  const infra = new Map();
  const bump = (m, rss) => {
    if (!infra.has(m.key)) infra.set(m.key, { key: m.key, label: m.label, rss: 0 });
    infra.get(m.key).rss += rss;
  };
  if (trees && trees.length) {
    for (const t of trees) {
      const r = (t && t.root) || {};
      const m = harnessMeta(r.name);
      if (isInfra(m) || r.kind === 'infra') bump(m, Number(t.rss_bytes || 0));
    }
  } else {
    for (const a of agents || []) {
      const m = harnessMeta(a && a.name);
      if (a && (isInfra(m) || a.kind === 'infra')) bump(m, Number(a.rss_bytes || 0));
    }
  }
  if (infra.size) {
    const items = [...infra.values()].sort((a, b) => b.rss - a.rss || a.key.localeCompare(b.key));
    ordered.push({
      key: 'infra', label: 'Infrastructure', infra: true, live: [], ended: [],
      items, rss: items.reduce((n, it) => n + it.rss, 0),
    });
  }
  return ordered;
}

// sessionMatchesText: the text filter's fields — repo, branch, repo@branch,
// workspace, and the spawning agent (originAgent and the raw origin),
// case-insensitive. An empty query matches everything.
function sessionMatchesText(s, text) {
  const q = String(text || '').trim().toLowerCase();
  if (!q) return true;
  const repoBranch = s.repo ? `${s.repo}${s.branch ? '@' + s.branch : ''}` : '';
  return [s.id, s.harness, harnessMeta(s.harness).label, s.repo, s.branch, repoBranch, s.workspace, originAgent(s), s.origin]
    .some(f => String(f || '').toLowerCase().includes(q));
}

// applySessionFilters: the rail's filter row over groupSessionsByHarness
// output. opts.harnesses maps a harness key to false when its pill is off;
// opts.text and opts.search intersect on a matching family member; opts.liveOnly drops
// groups with nothing live. The infra group carries totals, not sessions, and
// is never filtered. Pure; returns new group objects.
function applySessionFilters(groups, opts) {
  const o = opts || {};
  const off = o.harnesses || {};
  const keep = (fams) => fams.filter(f => [f.session, ...f.children].some(s => sessionMatchesText(s, o.text) && sessionMatchesText(s, o.search)));
  const out = [];
  for (const g of groups || []) {
    if (g.infra) { out.push(g); continue; }
    if (off[g.key] === false) continue;
    const live = keep(g.live);
    const ended = keep(g.ended);
    if (!live.length && !ended.length) continue;
    if (o.liveOnly && !live.length) continue;
    out.push({ ...g, live, ended });
  }
  return out;
}

// Visible family members include folded children; disclosure state does not
// change which sessions match the operator's filters.
function visibleSessionMembers(groups) {
  return (groups || []).filter(g => !g.infra).flatMap(g =>
    [...g.live, ...g.ended].flatMap(f => [f.session, ...f.children]));
}

function initialSessionId(sessions, persisted) {
  if (sessions.some(s => s.id === persisted)) return persisted;
  const rank = s => s.status === 'ended' ? 2 : s.status === 'idle' ? 1 : 0;
  const seen = s => Date.parse(s.last_seen_at || s.started_at || '') || 0;
  return [...sessions].sort((a, b) => rank(a) - rank(b) || seen(b) - seen(a)
    || String(a.id).localeCompare(String(b.id)))[0]?.id || '';
}

// Keep surviving rows in their previous order; append newly visible rows in
// the server-derived order. Membership changes never reshuffle survivors.
function stableSessionOrder(items, previous, key) {
  const byKey = new Map(items.map(item => [String(key(item)), item]));
  const ordered = [];
  for (const id of previous || []) {
    if (byKey.has(id)) { ordered.push(byKey.get(id)); byKey.delete(id); }
  }
  for (const item of items) if (byKey.delete(String(key(item)))) ordered.push(item);
  return ordered;
}

// familySize: sessions in a list of families, sub-sessions included.
function familySize(fams) {
  return (fams || []).reduce((n, f) => n + 1 + f.children.length, 0);
}

// sessionGroupCounts: the group head's "3 active · 1 idle · 12 ended".
function sessionGroupCounts(g) {
  const c = { active: 0, idle: 0, ended: 0 };
  for (const f of [...(g.live || []), ...(g.ended || [])]) {
    for (const s of [f.session, ...f.children]) {
      c[s.status === 'ended' || s.status === 'idle' ? s.status : 'active']++;
    }
  }
  return ['active', 'idle', 'ended'].filter(k => c[k]).map(k => `${c[k]} ${k}`).join(' · ');
}

// sessionCountStrip: the rail's one-line census — live sessions, harnesses
// with live work, and the daemon's coverage (/status.coverage) when it has a
// live harness count.
function sessionCountStrip(groups, coverage) {
  let n = 0;
  let k = 0;
  for (const g of groups || []) {
    if (g.infra) continue;
    const live = familySize(g.live);
    n += live;
    if (live) k++;
  }
  const parts = [`Sessions ${n}`, `Harnesses ${k}`];
  if (coverage && coverage.harnesses_active > 0) parts.push(`seeing ${coverage.harnesses_seen}/${coverage.harnesses_active}`);
  return parts.join(' · ');
}

function harnessCoverageStatusSuffix(seen, active) {
  return ` — seeing ${seen}/${active} ${active === 1 ? 'harness' : 'harnesses'}`;
}

function harnessCoverageTitle(seen, active) {
  if (seen === 0) {
    return 'The daemon is running but seeing no harness activity — hooks may not be registered';
  }
  return `${seen} of ${active} running ${active === 1 ? 'harness has' : 'harnesses have'} attributed activity`;
}

// harnessPillsHTML: one toggle pill per harness, shared by the Sessions and
// Agents filter rows. harnesses[key] === false renders the pill off.
function harnessPillsHTML(keys, harnesses) {
  const off = harnesses || {};
  if (!keys || !keys.length) return '';
  const all = !Object.values(off).some(value => value === false);
  return html`<button type="button" class="harness-pill${all ? '' : ' off'}" data-action="all-harnesses" aria-pressed="${all}">All</button>` + keys.map(k => {
    const on = off[k] !== false;
    return html`<button type="button" class="harness-pill${on ? '' : ' off'}" data-action="toggle-harness" data-harness="${k}" aria-pressed="${on}" title="${on ? 'Hide' : 'Show'} ${harnessMeta(k).label}">${raw(harnessChipHTML(k, { label: true }))}</button>`;
  }).join('');
}

// Preserve keyboard focus when a filter row is refreshed, including on
// telemetry updates. Dataset identity also distinguishes the All buttons.
function renderFilterPills(container, html) {
  const focused = container.contains(document.activeElement) ? document.activeElement : null;
  const identity = focused && JSON.stringify(focused.dataset);
  if (container._saFilterHTML === html) return;
  container.innerHTML = html;
  container._saFilterHTML = html;
  if (identity) Array.from(container.querySelectorAll('button'))
    .find(button => JSON.stringify(button.dataset) === identity)?.focus({ preventScroll: true });
}

// middleTruncate: keep both ends of a long path — the root says where, the
// tail says which — and elide the middle.
function middleTruncate(str, max) {
  const s = String(str || '');
  if (s.length <= max) return s;
  const keep = max - 1;
  return s.slice(0, Math.ceil(keep / 2)) + '…' + s.slice(s.length - Math.floor(keep / 2));
}

function unactedLast24h(flags, nowMs) {
  const cutoff = nowMs - 24 * 3600e3;
  return (flags || []).filter(f => {
    if (!f || f.acknowledged || (f.severity || 0) < 2) return false;
    const t = Date.parse(f.ts);
    return Number.isFinite(t) && t >= cutoff;
  });
}

// flagHost extracts the egress destination host from a flag's evidence
// (the host a mute/disposition applies to), or '' for hostless rules.
// Structured items (kind "connect") carry it directly; legacy rows from
// older daemons arrive as {kind:"text"} and keep the string fallback.
function flagHost(flag) {
  for (const ev of (flag && flag.evidence) || []) {
    if (ev && ev.kind === 'connect' && ev.label) return String(ev.label).split(':')[0];
    const s = typeof ev === 'string' ? ev : (ev && ev.text) || '';
    const m = s.match(/connected to ([^:\s]+):\d+/) || s.match(/connecting to ([^:\s]+):\d+/);
    if (m) return m[1];
  }
  return '';
}

// ---------- sparkline (rolling events/sec window) ----------

// Age the bucket ring by `steps` seconds (newest bucket is last). Steps
// beyond the window length reset the whole ring.
function advanceBuckets(buckets, steps) {
  const n = Math.min(steps, buckets.length);
  for (let i = 0; i < n; i++) { buckets.shift(); buckets.push(0); }
  return buckets;
}

// Map an event timestamp onto a bucket index. Events older than the window
// clamp into the OLDEST bucket: the shape still reflects "something happened"
// without inventing recency.
function bucketIndexFor(nowMs, tsMs, bucketCount) {
  if (!tsMs) return bucketCount - 1;
  const ageSec = Math.floor((nowMs - tsMs) / 1000);
  return Math.max(0, bucketCount - 1 - ageSec);
}

// Polyline points for the masthead sparkline SVG. Baseline is y=baseY; values
// scale to at most `span` pixels above it. maxFloor keeps a quiet line flat
// instead of amplifying noise.
function sparkPoints(buckets, width, baseY, span, maxFloor) {
  const max = Math.max(maxFloor || 2, ...buckets);
  const n = buckets.length;
  return buckets.map((v, i) => {
    const x = (i / (n - 1)) * width;
    const y = baseY - (v / max) * span;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
}

// ---------- incident report markdown ----------

function parseMarkdownToHTML(md) {
  if (!md) return '';
  // Keep this renderer deliberately small and HTML-free. Markdown is data
  // from local models and incident evidence; escaping happens per text token
  // before any tags are added. No raw HTML, image, or URL rendering.
  const inline = s => String(s).split(/(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*)/g).map(part => {
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2)
      return html`<code class="md-inline-code">${part.slice(1, -1)}</code>`;
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4)
      return html`<strong>${part.slice(2, -2)}</strong>`;
    if (part.startsWith('*') && part.endsWith('*') && part.length > 2)
      return html`<em>${part.slice(1, -1)}</em>`;
    return html`${part}`;
  }).join('');
  const lines = String(md).replace(/\r\n?/g, '\n').split('\n');
  const out = [];
  let paragraph = [];
  let list = null;
  let code = null;
  const flushParagraph = () => {
    if (paragraph.length) out.push(html`<p>${raw(paragraph.map(inline).join('<br>'))}</p>`);
    paragraph = [];
  };
  const flushList = () => {
    if (list) out.push(html`<${list.kind}>${list.items.map(item => raw(html`<li>${raw(inline(item))}</li>`))}</${list.kind}>`);
    list = null;
  };
  for (const line of lines) {
    if (code) {
      if (/^\s*```\s*$/.test(line)) {
        out.push(html`<pre class="md-codeblock"><code>${code.join('\n')}</code></pre>`);
        code = null;
      } else code.push(line);
      continue;
    }
    if (/^\s*```[^`]*$/.test(line)) { flushParagraph(); flushList(); code = []; continue; }
    if (!line.trim()) { flushParagraph(); flushList(); continue; }
    const heading = /^(#{1,3})\s+(.+)$/.exec(line);
    if (heading) {
      flushParagraph(); flushList();
      const level = heading[1].length;
      out.push(html`<h${level}>${raw(inline(heading[2]))}</h${level}>`);
      continue;
    }
    const bullet = /^\s{0,3}[-*]\s+(.+)$/.exec(line);
    const numbered = /^\s{0,3}\d+[.)]\s+(.+)$/.exec(line);
    if (bullet || numbered) {
      flushParagraph();
      const kind = bullet ? 'ul' : 'ol';
      if (list && list.kind !== kind) flushList();
      if (!list) list = { kind, items: [] };
      list.items.push((bullet || numbered)[1]);
      continue;
    }
    if (list && /^\s{2,}\S/.test(line)) {
      list.items[list.items.length - 1] += ' ' + line.trim();
      continue;
    }
    flushList();
    paragraph.push(line);
  }
  if (code) out.push(html`<pre class="md-codeblock"><code>${code.join('\n')}</code></pre>`);
  flushParagraph(); flushList();
  return html`<div class="markdown-view">${raw(out.join(''))}</div>`;
}

// ---------- rollup chart ----------

// rollupSeries shapes hourly rollup points into zero-filled per-bucket totals
// covering exactly `hours` buckets ending at the current UTC hour. Event kinds
// ("event:…") and flag kinds ("flag:sN") are separated so the chart can draw
// activity bars with flag markers.
function rollupSeries(points, hours, nowMs) {
  const HOUR = 3600000;
  const nowHour = Math.floor(nowMs / HOUR);
  const firstHour = nowHour - hours + 1;
  const events = new Array(hours).fill(0);
  const flags = new Array(hours).fill(0);
  const labels = new Array(hours).fill('');
  for (const p of points || []) {
    const h = Math.floor(Date.parse(p.bucket + ':00:00Z') / HOUR);
    const idx = h - firstHour;
    if (isNaN(h) || idx < 0 || idx >= hours) continue;
    if (String(p.kind).startsWith('flag:')) flags[idx] += p.count;
    else events[idx] += p.count;
  }
  for (let i = 0; i < hours; i++) {
    const d = new Date((firstHour + i) * HOUR);
    labels[i] = hours <= 48
      ? String(d.getHours()).padStart(2, '0') + ':00'
      : d.toLocaleDateString([], { month: 'numeric', day: 'numeric' });
  }
  return { labels, events, flags };
}

// Render the flag's evidence items as causal nodes (sensitive read → egress
// connection → …) and append a severity-colored verdict node. Evidence is
// structured daemon-side; only legacy rows (kind "text") render as raw text.
// ---------- evidence chain ----------

const EVIDENCE_ICONS = {
  read:      { icon: 'i-key',    cls: 'cn-read' },
  connect:   { icon: 'i-globe',  cls: 'cn-egress' },
  keychain:  { icon: 'i-key',    cls: 'cn-read' },
  exec:      { icon: 'i-power',  cls: 'cn-read' },
  tcc:       { icon: 'i-alert',  cls: 'cn-read' },
  violation: { icon: 'i-shield', cls: 'cn-read' },
  'untrusted-input': { icon: 'i-alert', cls: 'cn-read' },
  send:      { icon: 'i-globe',  cls: 'cn-egress' },
  text:      { icon: 'i-alert',  cls: '' },
};

function buildEvidenceChain(flag) {
  const nodes = [];
  const ts = (s) => {
    const d = Date.parse(s);
    return isNaN(d) ? '' : fmtTime(new Date(d));
  };
  for (const ev of (flag.evidence || [])) {
    if (typeof ev === 'string') { // pre-structured wire rows
      nodes.push({ icon: 'i-alert', cls: '', label: ev, sub: '' });
      continue;
    }
    const style = EVIDENCE_ICONS[ev.kind] || EVIDENCE_ICONS.text;
    const when = ev.ts ? ` · ${ts(ev.ts)}` : '';
    const sub = ev.kind === 'text' ? '' : (ev.sub || '') + when;
    nodes.push({ icon: style.icon, cls: style.cls, label: ev.label || ev.text || '', sub });
  }
  if (nodes.length === 0) return nodes;
  nodes.push({
    icon: flag.severity >= 3 ? 'i-alert' : 'i-shield',
    cls: flag.severity >= 3 ? 'cn-verdict-bad' : 'cn-verdict-warn',
    label: flag.severity >= 3 ? 'Critical flag raised' : 'Flag raised',
    sub: flag.rule || ''
  });
  return nodes;
}

// ---------- finding card: the daemon's served explanation ----------

const DISPOSITION_CLASS = {
  acknowledged: 'disp-acknowledged',
  'benign-likely': 'disp-benign',
  warning: 'disp-warning',
  critical: 'disp-critical',
};

// fmtGap: read→connect seconds as "3 s" / "2 min" / "1 h". The sign (which
// came first) is in the served sentence, not here.
function fmtGap(sec) {
  const s = Math.abs(Math.round(Number(sec) || 0));
  if (s < 60) return s + ' s';
  if (s < 3600) return Math.round(s / 60) + ' min';
  return Math.round(s / 3600) + ' h';
}

// explainLines: the finding card's lines from flag.explain — who (agent and
// repo@branch, never a pid), meta (read→connect gap and age), what (the
// served sentence), verdict (the one disposition) and its disp-* class. null
// when the daemon did not explain the flag (older daemon, acknowledged, or
// past the 25-flag cap): the caller keeps the raw card. gap_seconds is 0
// without a read item, so there is no gap without a subject.
function explainLines(flag, nowMs) {
  const ex = flag && flag.explain;
  if (!ex) return null;
  const c = ex.context || {};
  const agent = flag.agent || 'agent';
  const who = c.repo ? `${agent} · ${c.repo}${c.branch ? '@' + c.branch : ''}`
    : c.harness && c.harness !== agent ? `${agent} · ${c.harness}` : agent;
  const eg = (ex.egress || [])[0];
  const age = fmtAge(flag.ts, nowMs);
  const meta = [eg && ex.subject ? fmtGap(eg.gap_seconds) + ' gap' : '', age ? age + ' ago' : '']
    .filter(Boolean).join(' · ');
  const d = assessmentDisplay(ex.assessment, ex.disposition);
  const knownAssessment = ex.assessment && ex.assessment.risk && ex.assessment.risk !== 'unknown';
  return {
    who, meta, what: ex.assessment ? (knownAssessment && ex.what ? ex.what : (ex.assessment.reason || ex.what || '')) : ex.what || '',
    verdict: (d.text || '') + (!ex.assessment && d.why ? ': ' + d.why : ''),
    state: d.text || '', why: ex.assessment ? '' : d.why || '',
    cls: DISPOSITION_CLASS[d.state] || 'disp-warning',
  };
}

function assessmentDisplay(a, legacy) {
  if (!a) return legacy || {};
  const labels = { critical: 'Critical risk', high: 'High risk', review: 'Needs review', informational: 'Informational', unknown: 'Risk unknown' };
  return { state: a.risk === 'critical' ? 'critical' : a.risk === 'informational' ? 'benign-likely' : 'warning',
    text: labels[a.risk] || 'Risk unknown', why: a.reason || '' };
}

function assessmentActions(actions, a) {
  return a ? (actions || []).map(x => ({ ...x, recommended: !!a.recommendation_id && x.id === a.recommendation_id })) : (actions || []);
}

function reviewedFlag(f) {
  if (!f.explain) return { ...f, acknowledged: true };
  return { ...f, acknowledged: true, explain: { ...f.explain,
    ...(f.explain.assessment ? { assessment: { ...f.explain.assessment, review_state: 'reviewed' } } : {}),
    disposition: { state: 'acknowledged', text: 'Reviewed', why: f.title || '' } } };
}

function assessmentHTML(a) {
  if (!a) return '';
  const payload = (a.evidence_basis || []).some(b => b === 'fingerprint-payload' || b === 'pattern-payload');
  const reviews = { unreviewed: 'Unreviewed', reviewed: 'Reviewed', 'closed-reported': 'Closure reported' };
  const controls = { unknown: 'Control outcome unknown', blocked: payload ? 'Blocked before forwarding' : 'Blocked', allowed: 'Allowed', 'observed-only': payload ? 'Observed only; delivery unknown' : 'Observed only' };
  const residual = { unknown: 'Exposure unknown', 'possible-exposure': 'Possible exposure', 'model-exposure': 'Model exposure',
    'none-established': 'No exposure established', 'transmission-attempt': 'Transmission attempt', 'external-remediation-required': 'External remediation required' };
  const bases = { 'os-read': 'OS file read', 'os-exec': 'OS command execution', 'os-write': 'OS file write',
    'malware-alert': 'XProtect malware detection', 'proxy-response': 'Inbound proxy response inspection',
    'proxy-policy': 'Proxy egress policy enforcement', 'proxy-coverage': 'Proxy inspection coverage limit',
    'monitor-run': 'Daemon run lifecycle record',
    'model-visible-read': 'Model-visible tool read', 'same-tree-connect': 'Reader or descendant connection',
    'sibling-connect': 'Sibling connection timing', 'legacy-text': 'Legacy text evidence',
    'fingerprint-payload': 'Registered secret fingerprint', 'pattern-payload': 'Typed secret pattern' };
  const facts = [reviews[a.review_state] || 'Review state unknown', residual[a.residual_risk] || 'Exposure unknown', controls[a.control] || 'Control outcome unknown'];
  const limits = [...(a.evidence_basis || []).map(b => bases[b] || b), ...(a.limits || [])];
  const advice = a.advice;
  return html`<div class="finding-assessment"><p class="assessment-state">${facts.join(' · ')}</p>`
    + (limits.length ? html`<details class="assessment-limits"><summary>Evidence and limits</summary><ul>${limits.map(l => raw(html`<li>${l}</li>`))}</ul></details>` : '')
    + (advice ? html`<p class="assessment-advice">Advisor opinion: ${advice.assessment || 'unrated'}${advice.confidence != null ? ` (${Math.round(Number(advice.confidence) * 100)}%)` : ''} · ${advice.rationale || ''}</p>` : '') + html`</div>`;
}

function payloadOutcomeHTML(outcomes) {
  if (!outcomes) return '';
  const count = n => Number.isSafeInteger(n) && n >= 0 ? n : 0;
  return html`<p class="body-note">Recorded payload findings: ${count(outcomes.blocked)} blocked before forwarding; ${count(outcomes.observed_only)} observed only; ${count(outcomes.unknown)} outcome unknown.</p>`
    + html`<details class="assessment-limits"><summary>Control result limits</summary><p>These counts cover recorded findings, not every request. Observation does not establish delivery. Earlier exposure and external credential revocation are not verified.</p></details>`;
}

// A flag's destinations grouped by organization (or host), in served order.
function egressByOrg(flag) {
  const groups = new Map();
  for (const e of ((flag && flag.explain && flag.explain.egress) || [])) {
    const org = e.org || e.name || e.host;
    if (!groups.has(org)) groups.set(org, []);
    groups.get(org).push(e);
  }
  return groups;
}

// factChipsHTML: the entities a finding is about, one chip each — the repo
// context when it says more than the agent, the file (opens its details),
// and each destination organization with its address count. An IPv6
// literal never shows; the full addresses sit in the chip's tooltip.
function factChipsHTML(flag, who) {
  const ex = (flag && flag.explain) || {};
  const chips = [];
  if (who && who !== (flag.agent || 'agent')) {
    chips.push(html`<span class="fact fact-repo"><svg class="icon"><use href="#i-branch"/></svg>${who}</span>`);
  }
  const s = ex.subject;
  if (s && s.display) {
    const icon = s.category === 'keychain' ? 'i-key' : 'i-doc';
    chips.push(String(s.path || '').startsWith('/')
      ? html`<button type="button" class="fact fact-file" data-action="open-file" data-path="${s.path}" title="${s.path}"><svg class="icon"><use href="#${icon}"/></svg>${s.display}</button>`
      : html`<span class="fact fact-file"><svg class="icon"><use href="#${icon}"/></svg>${s.display}</span>`);
  }
  for (const [org, list] of egressByOrg(flag)) {
    const one = list.length === 1 ? list[0].host : '';
    const text = list.length > 1 ? `${org} · ${list.length} addresses`
      : one.includes(':') ? `${org === one ? 'IPv6' : org} address` : org === one ? one : `${org} · ${one}`;
    chips.push(html`<span class="fact fact-dest" title="${list.map(e => e.host).join(', ')}"><svg class="icon"><use href="#i-globe"/></svg>${text}</span>`);
  }
  return chips.length ? html`<div class="facts">${raw(chips.join(''))}</div>` : '';
}

// Served action ids the console performs; each posts the served
// method/path/body on the proxy listener.
const EXPLAIN_CONSOLE_ACTIONS = ['block-firewall', 'expect', 'expect-file', 'review-local', 'inspect-file', 'allow-host', 'allow-path', 'mute-rule-host', 'mute-class', 'open-incident', 'dismiss', 'kill'];

// explainActionLabel: the served label, except where it carries a pid (kill)
// or an IPv6 literal (allow-host) — those stay in Details and the tooltip.
function explainActionLabel(flag, a) {
  const agent = flag.agent || 'agent';
  if (a.id === 'kill') return `Kill ${agent}`;
  const host = a.body && typeof a.body.host === 'string' ? a.body.host : '';
  if (a.id === 'allow-host' && host.includes(':')) {
    const eg = ((flag.explain && flag.explain.egress) || []).find(e => e.host === host);
    const org = eg && (eg.org || eg.name);
    return `Allow this ${org ? org + ' ' : ''}address for ${agent}`;
  }
  return a.label || a.id;
}

// ---------- decision actions: three buttons at most, the rest under More ----------

const ACTION_BAR_MAX = 3;
// Served action ids that stay on the bar: proxy blocking, the exact expectation and the
// dismissal. The recommended action leads it.
const ACTION_BAR_IDS = ['block-firewall', 'expect-all', 'expect', 'expect-file', 'dismiss', 'dismiss-all'];
// Menu order: look first, then decide, then the broad and drastic choices.
const ACTION_ORDER = ['block-firewall', 'expect-all', 'expect', 'expect-file', 'dismiss', 'dismiss-all', 'inspect-file', 'open-incident', 'review-local',
  'console', 'allow-path', 'allow-host', 'mute-rule-host', 'mute-class', 'kill'];
const ACTION_BAR_LABELS = { expect: 'Mark expected', 'expect-file': 'Mark as test file', dismiss: 'Dismiss' };

// actionBarHTML: a decision's choices — the bar items (at most three, in
// order) as buttons, every other one in a More menu, danger last and set
// apart. item: {label, attrs, title, kind: 'primary' | 'ghost' | 'danger',
// bar, disabled}; attrs is markup the caller built from escaped values.
function actionBarHTML(items) {
  const list = (items || []).filter(Boolean);
  const bar = list.filter(i => i.bar).slice(0, ACTION_BAR_MAX);
  const rest = list.filter(i => !bar.includes(i));
  const extra = i => raw(html`${i.title ? raw(html` title="${i.title}"`) : ''}${i.keyShortcut ? raw(html` aria-keyshortcuts="${i.keyShortcut}"`) : ''}${i.disabled ? raw(' disabled') : ''}`);
  const btnCls = i => i.kind === 'secondary' ? 'btn btn-sm' : `btn btn-${i.kind || 'ghost'} btn-sm`;
  const hint = i => i.keyHint ? raw(html` <kbd class="kbd-hint" aria-hidden="true">${i.keyHint}</kbd>`) : '';
  const out = bar.map(i => html`<button class="${btnCls(i)}" ${raw(i.attrs)}${extra(i)}>${i.label}${hint(i)}</button>`);
  if (rest.length) {
    const isDanger = i => i.kind === 'danger' || i.kind === 'danger-solid';
    const entry = i => html`<button class="act-menu-item${isDanger(i) ? ' danger' : ''}" ${raw(i.attrs)}${extra(i)}>${i.label}</button>`;
    const safe = rest.filter(i => !isDanger(i)).map(entry).join('');
    const danger = rest.filter(isDanger).map(entry).join('');
    out.push(html`<details class="act-more"><summary class="btn btn-ghost btn-sm">More</summary>`
      + html`<div class="act-menu">${raw(safe)}${safe && danger ? raw(html`<hr>`) : ''}${raw(danger)}</div></details>`);
  }
  return out.join('');
}

// actionItems: served actions as bar items, recommended first and the rest
// in ACTION_ORDER; extra console items (id 'console') join the menu. attrs
// builds an action's data attributes, label its text.
function actionItems(acts, extra, attrs, label) {
  const rank = id => { const i = ACTION_ORDER.indexOf(id); return i < 0 ? ACTION_ORDER.length : i; };
  const items = acts.map(a => ({
    id: a.id, recommended: !!a.recommended,
    label: a.recommended ? label(a) : ACTION_BAR_LABELS[a.id] || label(a),
    title: a.consequence || '', attrs: a.attrs || attrs(a), disabled: a.disabled,
    kind: a.id === 'kill' ? 'danger' : a.recommended ? 'primary' : 'ghost',
    bar: !!a.recommended || ACTION_BAR_IDS.includes(a.id),
  })).concat((extra || []).map(e => ({ ...e, id: 'console', recommended: false, kind: e.kind || 'ghost', bar: false })));
  return items.sort((x, y) => (Number(y.recommended) - Number(x.recommended)) || (rank(x.id) - rank(y.id)));
}

// leadOnly: the items with exactly one bar button — the recommended item,
// else fallback, else the first item. fallback joins the list either way.
function leadOnly(items, fallback) {
  const list = fallback ? [...items, fallback] : items;
  const lead = list.find(i => i.recommended) || fallback || list[0];
  return list.map(i => ({ ...i, bar: i === lead }));
}

// explainActionsHTML: an explained flag's served actions on an action bar.
function explainActionsHTML(flag, extra) {
  return actionBarHTML(explainActionItems(flag, extra));
}

// explainActionItems: an explained flag's served actions as bar items.
// allow-host collapses to one choice per destination organization; it
// allows each of the organization's hosts exactly, as the served actions
// would one by one. The click handler reads every request from the served
// explanation (flag id + action id + host or organization), never from the
// markup. extra: console items for the menu (re-run advisor, what to do).
function explainActionItems(flag, extra) {
  const ex = flag && flag.explain;
  if (!ex) return [];
  const hostOf = a => (a.body && typeof a.body.host === 'string' ? a.body.host : '');
  const acts = assessmentActions(ex.actions, ex.assessment).filter(a => a && EXPLAIN_CONSOLE_ACTIONS.includes(a.id));
  const orgs = egressByOrg(flag);
  const orgOf = host => { for (const [org, list] of orgs) if (list.some(e => e.host === host)) return org; return host; };
  const allows = new Map();
  for (const a of acts.filter(x => x.id === 'allow-host')) {
    const org = orgOf(hostOf(a));
    if (!allows.has(org)) allows.set(org, []);
    allows.get(org).push(a);
  }
  const agent = flag.agent || 'agent';
  const merged = acts.filter(a => a.id !== 'allow-host').concat([...allows].map(([org, list]) => list.length === 1 ? list[0] : {
    id: 'allow-host', recommended: list.some(a => a.recommended), label: `Allow ${org} for ${agent} · ${list.length} addresses`,
    consequence: `Future connections from ${agent} to these ${list.length} ${org} addresses are trusted and stop being flagged: ${list.map(hostOf).join(', ')}. This finding is marked reviewed.`,
    attrs: html`data-action="explain-allow-org" data-flag-id="${flag.id}" data-org="${org}"`,
  }));
  const attrs = a => html`data-action="explain-act" data-flag-id="${flag.id}" data-action-id="${a.id}"`
    + (hostOf(a) ? html` data-host="${hostOf(a)}"` : '');
  return actionItems(merged, extra, attrs, a => (a.attrs ? a.label : explainActionLabel(flag, a)));
}

// ---------- agent families ----------

// familyTitle: the display name for an agent id — the harness label when the
// id is a known harness ("grok-build-ide" → "Grok Build"), otherwise the id as-is
// ("lm-server", "untagged:node"): it names a process, not a product.
function familyTitle(name) {
  const s = String(name || '').trim();
  if (!s) return 'Unknown';
  const m = harnessMeta(s);
  return m.known ? m.label : s;
}

// capFirst: sentence-case a state word from the daemon ("nominal" → "Nominal").
function capFirst(word) {
  const s = String(word || '');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// processLabel reads a flag's process snapshot as "<harness> via <app>":
// name "claude", launcher "Claude.app › claude-code 2.1.281" reads
// "claude-code 2.1.281 via Claude.app"; a child keeps its own name
// ("bash in claude-code 2.1.281 via Claude.app"). Mirrors the daemon's.
function processLabel(name, launcher) {
  let bundle = '';
  let harness = '';
  for (const raw of String(launcher || '').split(' › ')) {
    const part = raw.trim();
    if (!part) continue;
    if (part.endsWith('.app')) { if (!bundle) bundle = part; } else harness = part;
  }
  const n = String(name || '');
  let label = n;
  if (harness) label = (!n || harness.startsWith(n)) ? harness : n + ' in ' + harness;
  if (bundle && label) label += ' via ' + bundle;
  return label;
}

// patternProcessesText: a pattern's distinct processes, busiest first —
// "claude-code 2.1.281 via Claude.app ×3 · opencode ×1"; '' when none.
function patternProcessesText(processes) {
  return (processes || [])
    .map(p => { const l = processLabel(p.name, p.launcher); return l ? `${l} ×${Number(p.count) || 0}` : ''; })
    .filter(Boolean).join(' · ');
}

// Operator-facing rule titles come from the daemon (flag.title); this table
// is only the fallback for rows from older daemons.
var RULE_TITLES = {
  'proxy-secret-leak': 'Secret leaving in agent traffic',
  'sensitive-read-then-connect': 'Sensitive read near a connection',
  'keychain-access': 'Keychain file access',
  'keychain-security-cli': 'Keychain CLI (security tool)',
  'tcc-tamper': 'Privacy permissions (TCC) tamper',
  'proxy-prompt-injection': 'Prompt injection in a response',
  'secret-in-transcript': 'Secret appeared in an agent transcript',
  'untrusted-egress': 'Data sent after reading untrusted content',
};

const ruleTitleCache = new WeakMap();

function ruleTitle(rule) {
  // Prefer the daemon-served title on any loaded flag carrying this rule.
  const flags = (window.SA && window.SA.t && window.SA.t.flags) || [];
  let byRule = ruleTitleCache.get(flags);
  if (!byRule) {
    byRule = new Map();
    for (const f of flags) {
      if (f && f.rule && f.title && !byRule.has(f.rule)) byRule.set(f.rule, f.title);
    }
    ruleTitleCache.set(flags, byRule);
  }
  return byRule.get(rule) || RULE_TITLES[rule] || String(rule || 'unknown');
}

// hbarsHTML renders a ranked horizontal-bar list — the readable chart for
// "which of these is biggest" without axes or a plotting dependency.
// rows: [{label, value, sub, cls}], value compared against the max.
function hbarsHTML(rows, opts) {
  opts = opts || {};
  const max = Math.max(1, ...rows.map(r => r.value));
  return rows.map(r => hbarRowHTML(r, max, opts.format)).join('');
}

// hbarRowHTML: one hbarsHTML row, its fill scaled against max; fmt formats
// the value (default String).
function hbarRowHTML(r, max, fmt) {
  fmt = fmt || (v => String(v));
  const pct = Math.max(2, (r.value / max) * 100);
  return html`<div class="hbar-row">
      <span class="hbar-label" title="${r.titleAttr || r.label}">${r.label}</span>
      <span class="hbar-track"><span class="hbar-fill ${r.cls || ''}" data-w="${pct.toFixed(1)}"></span></span>
      <span class="hbar-val">${fmt(r.value)}</span>
      ${r.sub ? raw(html`<span class="hbar-sub">${r.sub}</span>`) : ''}
    </div>`;
}


function fmtRSS(n) {
  n = Number(n);
  if (!n || n < 0) return '';
  if (n < 1024) return Math.round(n) + ' B';
  if (n < 1048576) return Math.round(n / 1024) + ' KB';
  if (n < 1073741824) {
    const mb = n / 1048576;
    return (mb >= 10 ? mb.toFixed(0) : mb.toFixed(1)) + ' MB';
  }
  return (n / 1073741824).toFixed(1) + ' GB';
}

// fmtUSD: dollars with two decimals and thousands separators. A non-zero
// amount under a cent reads "<$0.01" so real spend never renders as $0.00.
function fmtUSD(n) {
  n = Number(n) || 0;
  if (n > 0 && n < 0.01) return '<$0.01';
  const [whole, frac] = n.toFixed(2).split('.');
  return '$' + whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + '.' + frac;
}

// topCostRows: the n most expensive /costs rows (cost desc, then calls desc).
// Tolerates a missing report or rows.
function topCostRows(report, n) {
  const rows = report && Array.isArray(report.rows) ? report.rows.slice() : [];
  rows.sort((a, b) => (Number(b.cost_usd) || 0) - (Number(a.cost_usd) || 0)
    || (Number(b.calls) || 0) - (Number(a.calls) || 0));
  return rows.slice(0, n);
}

function fmtCPU(value) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return '';
  const n = Number(value);
  return n.toFixed(1).replace(/\.0$/, '') + '%';
}

// A score of 1 means the session is at the first-slice warning threshold:
// either 4 GiB resident memory or one full CPU core.
function resourceImpact(session) {
  if (!session) return 0;
  const memory = Math.max(0, Number(session.rss_bytes) || 0) / (4 * 1024 ** 3);
  const cpu = Math.max(0, Number(session.cpu_percent) || 0) / 100;
  return Math.max(memory, cpu);
}

function resourceSparkPoints(samples, field, width, height) {
  const values = (samples || [])
    .filter(sample => sample && sample[field] !== null && sample[field] !== undefined && Number.isFinite(Number(sample[field])))
    .map(sample => Number(sample[field]));
  if (!values.length) return '';
  const min = Math.min(...values);
  const max = Math.max(...values);
  const range = max - min;
  return values.map((value, index) => {
    const x = values.length === 1 ? width / 2 : (index / (values.length - 1)) * width;
    const y = range === 0 ? height / 2 : height - ((value - min) / range) * height;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
}

function resourceDiagnosisText(diagnosis) {
  if (!diagnosis) return '';
  const fallbacks = {
    'heavy-memory': 'Heavy memory use',
    'heavy-cpu': 'High CPU use',
    'rapid-growth': 'Memory is growing quickly',
    'idle-heavy': 'Idle session retains substantial memory',
    'runaway-child': 'One child dominates session memory',
    'orphan-drift': 'Detached processes are still consuming resources',
  };
  return html`${diagnosis.summary || fallbacks[diagnosis.code] || 'Resource pressure detected'}`;
}

// familyLabel: a resource family by what it works on, never by pid. The
// family's root pid joins the durable sessions (/sessions): harness · agent
// when an agent spawned the session (originAgent), else harness ·
// repo@branch, else harness · workspace folder (the session's, then the
// family's own), else the harness display name. A numeric folder reads as a
// pid, so it never names a family.
function familyLabel(family, sessions) {
  const f = family || {};
  const pid = Number(f.root_pid) || 0;
  const s = pid ? (sessions || []).find(x => x && Number(x.root_pid) === pid) : null;
  const harness = harnessMeta((s && s.harness) || f.name).label;
  const agent = originAgent(s);
  if (agent) return `${harness} · ${agent}`;
  if (s && s.repo) return `${harness} · ${s.repo}${s.branch ? '@' + s.branch : ''}`;
  const folder = (p) => {
    const l = p && p !== '/' ? cwdLabel(p) : '';
    return /^\d+$/.test(l) ? '' : l;
  };
  const where = folder(s && s.workspace) || folder(f.workspace);
  return where ? `${harness} · ${where}` : harness;
}

// collapseFamilyRows: one Resources harness group's rows with families of
// an identical label folded into { dup: true, key: 'group:<harness>|<label>',
// label, families (by memory), rss_bytes, cpu_percent, process_count } at
// the place of its first member; a row with orchestrated children never
// folds and stays { dup: false, key: <family key>, row }. labelOf(family) →
// the family label. Pure.
function collapseFamilyRows(rows, harness, labelOf) {
  const list = rows || [];
  const labels = new Map();
  const byLabel = new Map();
  for (const r of list) {
    if (r.children.length) continue;
    const l = labelOf(r.family);
    labels.set(r, l);
    if (!byLabel.has(l)) byLabel.set(l, []);
    byLabel.get(l).push(r.family);
  }
  const out = [];
  const placed = new Set();
  for (const r of list) {
    const l = labels.get(r);
    const same = l === undefined ? null : byLabel.get(l);
    if (!same || same.length < 2) {
      out.push({ dup: false, key: String(r.family.key), row: r });
      continue;
    }
    if (placed.has(l)) continue;
    placed.add(l);
    const families = [...same].sort((a, b) => Number(b.rss_bytes || 0) - Number(a.rss_bytes || 0));
    const sum = (k) => families.reduce((n, f) => n + Number(f[k] || 0), 0);
    out.push({
      dup: true, key: `group:${harness}|${l}`, label: l, families,
      rss_bytes: sum('rss_bytes'), cpu_percent: sum('cpu_percent'), process_count: sum('process_count'),
    });
  }
  return out;
}

// cappedList: one pattern for long lists — the first `limit` items, then a
// "Show N more" button (data-action="show-more", data-key=key) that reveals
// the rest in place. expanded is the console's Set of opened list keys, so a
// re-render keeps an opened list whole. renderRow is optional: callers that
// patch rows themselves read shown/hidden/more. Pure.
function cappedList(items, limit, renderRow, key, expanded) {
  const list = items || [];
  const open = !!(expanded && expanded.has(key));
  const shown = open ? list : list.slice(0, Math.max(0, limit));
  const hidden = list.length - shown.length;
  const more = hidden > 0
    ? html`<button type="button" class="btn btn-ghost btn-sm show-more" data-action="show-more" data-key="${key}">Show ${hidden} more</button>`
    : '';
  return { shown, hidden, more, html: (renderRow ? shown.map(renderRow).join('') : '') + more };
}

// resourceNeedsAttention: the families the Resources tab leads with — any
// served diagnosis (heavy memory or CPU, rapid growth, idle retention,
// runaway child, orphan drift; a family within its thresholds carries none),
// never infra, highest resourceImpact first, at most n (default 5).
function resourceNeedsAttention(families, n) {
  const cap = n == null ? 5 : n;
  return (families || [])
    .filter(f => f && f.kind !== 'infra' && (f.diagnoses || []).some(d => d && d.code))
    .sort((a, b) => resourceImpact(b) - resourceImpact(a) || Number(b.rss_bytes || 0) - Number(a.rss_bytes || 0))
    .slice(0, cap);
}

// resourceFamilyGroups: the Resources tab's families by harness. A family
// whose durable session (joined by root pid) has a parent_id resolving to
// another family's session nests under that family's row — one indent: a
// grandchild lands under the top-most family, and a parent_id cycle keeps
// its members top-level. Rows sort by memory; groups by total memory
// (children included). Infra (kind=infra) is one trailing "Infrastructure"
// group that never nests, never parents and never counts as families.
// Group: { key, label, infra, rows: [{ family, children }], families, rss, cpu }.
function resourceFamilyGroups(families, sessions) {
  const list = (families || []).filter(Boolean);
  const byPid = new Map();
  for (const s of sessions || []) {
    if (s && s.root_pid && !byPid.has(Number(s.root_pid))) byPid.set(Number(s.root_pid), s);
  }
  const sessionOf = (f) => byPid.get(Number(f.root_pid)) || null;
  const famBySession = new Map();
  for (const f of list) {
    const s = sessionOf(f);
    if (s && s.id && f.kind !== 'infra') famBySession.set(s.id, f);
  }
  const parentOf = (f) => {
    const s = sessionOf(f);
    const p = s && s.parent_id ? famBySession.get(s.parent_id) : null;
    return p && p !== f ? p : null;
  };
  const topOf = (f) => {
    let cur = f;
    const seen = new Set([f]);
    for (;;) {
      const p = parentOf(cur);
      if (!p) return cur;
      if (seen.has(p)) return f;
      seen.add(p);
      cur = p;
    }
  };
  const rss = (f) => Number(f.rss_bytes || 0);
  const cpu = (f) => Number(f.cpu_percent || 0);
  const byMemory = (a, b) => rss(b) - rss(a);

  const rows = new Map();
  const infra = [];
  for (const f of list) {
    if (f.kind === 'infra') { infra.push({ family: f, children: [] }); continue; }
    const top = topOf(f);
    if (!rows.has(top)) rows.set(top, { family: top, children: [] });
    if (top !== f) rows.get(top).children.push(f);
  }
  const groups = new Map();
  for (const row of rows.values()) {
    row.children.sort(byMemory);
    const s = sessionOf(row.family);
    const m = harnessMeta((s && s.harness) || row.family.name);
    if (!groups.has(m.key)) groups.set(m.key, { key: m.key, label: m.label, infra: false, rows: [], families: 0, rss: 0, cpu: 0 });
    const g = groups.get(m.key);
    g.rows.push(row);
    for (const f of [row.family, ...row.children]) {
      g.families++;
      g.rss += rss(f);
      g.cpu += cpu(f);
    }
  }
  const ordered = [...groups.values()];
  for (const g of ordered) g.rows.sort((a, b) => byMemory(a.family, b.family));
  ordered.sort((a, b) => b.rss - a.rss || a.key.localeCompare(b.key));
  if (infra.length) {
    infra.sort((a, b) => byMemory(a.family, b.family));
    ordered.push({
      key: 'infra', label: 'Infrastructure', infra: true, rows: infra, families: 0,
      rss: infra.reduce((n, r) => n + rss(r.family), 0), cpu: infra.reduce((n, r) => n + cpu(r.family), 0),
    });
  }
  return ordered;
}

function fmtAge(iso, nowMs) {
  const t = Date.parse(iso);
  if (!isFinite(t)) return '';
  const sec = Math.max(0, Math.floor(((nowMs || Date.now()) - t) / 1000));
  if (sec < 60) return sec + 's';
  if (sec < 3600) return Math.floor(sec / 60) + 'm';
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return m ? `${h}h${m}m` : `${h}h`;
}

// relativeActivityTime: compact relative stamp for recent activity rows —
// "just now", "2m ago", "3h ago", or "Sep 9" for older dates.
function relativeActivityTime(iso, nowMs) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return '—';
  const now = nowMs ?? Date.now();
  const sec = Math.max(0, Math.floor((now - t) / 1000));
  if (sec < 60) return 'just now';
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  const d = new Date(t);
  return `${EVENT_MONTHS[d.getMonth()]} ${d.getDate()}`;
}

function isFamilyRoot(a, members) {
  if (a.root_pid) return Number(a.root_pid) === Number(a.pid);
  return !members.some(m => Number(m.pid) === Number(a.ppid));
}

function childrenOf(root, members) {
  const rid = Number(root.pid);
  return (members || []).filter(m => Number(m.pid) !== rid && Number(m.root_pid || m.ppid) === rid);
}

// groupAgentsByHarness: the Agents tab, harness-first like the Sessions
// rail. One group per harness holding its instances (process-tree roots,
// most recent activity first) with their helper processes. Groups order by
// most recent activity. A group is infra when the harness is (IDEs, model
// servers) or the daemon tags a member kind=infra; callers show infra apart
// and never count it as agents. Pure.
function groupAgentsByHarness(agents) {
  const byKey = new Map();
  for (const a of agents || []) {
    if (!a) continue;
    const m = harnessMeta(a.name);
    if (!byKey.has(m.key)) byKey.set(m.key, { key: m.key, label: m.label, infra: m.infra, members: [], lastSeen: '' });
    const g = byKey.get(m.key);
    if (a.kind === 'infra') g.infra = true;
    if (a.last_seen_at && a.last_seen_at > g.lastSeen) g.lastSeen = a.last_seen_at;
    g.members.push(a);
  }
  const newest = (x, y) => (x > y ? -1 : x < y ? 1 : 0);
  const groups = [...byKey.values()].map(g => {
    const pids = new Set(g.members.map(m => Number(m.pid)));
    const childrenByRoot = new Map();
    const roots = [];
    for (const m of g.members) {
      const pid = Number(m.pid);
      const isRoot = m.root_pid ? Number(m.root_pid) === pid : !pids.has(Number(m.ppid));
      if (isRoot) {
        roots.push(m);
      } else {
        const key = Number(m.root_pid || m.ppid);
        let list = childrenByRoot.get(key);
        if (!list) { list = []; childrenByRoot.set(key, list); }
        list.push(m);
      }
    }
    const instances = roots
      .map(root => ({ root, children: childrenByRoot.get(Number(root.pid)) || [] }))
      .sort((x, y) => newest(String(x.root.last_seen_at || ''), String(y.root.last_seen_at || '')));
    return { key: g.key, label: g.label, infra: g.infra, lastSeen: g.lastSeen, instances };
  });
  return groups.sort((a, b) => newest(a.lastSeen, b.lastSeen) || a.key.localeCompare(b.key));
}

// agentGroupTotals: the group head's figures over the instances shown —
// instances, processes, RSS, CPU (null when no process reports it), last
// seen, leftovers.
function agentGroupTotals(g) {
  const t = { instances: g.instances.length, processes: 0, rss: 0, cpu: null, lastSeen: '', orphans: 0 };
  for (const inst of g.instances) {
    for (const a of [inst.root, ...inst.children]) {
      t.processes++;
      t.rss += Number(a.rss_bytes || 0);
      if (a.cpu_percent !== null && a.cpu_percent !== undefined && Number.isFinite(Number(a.cpu_percent))) {
        t.cpu = (t.cpu || 0) + Number(a.cpu_percent);
      }
      if (a.last_seen_at && a.last_seen_at > t.lastSeen) t.lastSeen = a.last_seen_at;
      if (a.is_orphan) t.orphans++;
    }
  }
  return t;
}

// applyAgentFilters: the Agents filter row, the same pill and text state as
// the Sessions rail. Text matches an instance's repo, branch, workspace or
// cwd; helpers ride along with their instance. Infra groups are never
// filtered. Pure; returns new group objects.
function applyAgentFilters(groups, opts) {
  const o = opts || {};
  const off = o.harnesses || {};
  const hit = a => sessionMatchesText(a, o.text) || sessionMatchesText({ workspace: a.cwd }, o.text);
  const out = [];
  for (const g of groups || []) {
    if (g.infra) { out.push(g); continue; }
    if (off[g.key] === false) continue;
    const instances = g.instances.filter(i => [i.root, ...i.children].some(hit));
    if (instances.length) out.push({ ...g, instances });
  }
  return out;
}

function cwdLabel(cwd) {
  if (!cwd) return '';
  const s = String(cwd).replace(/\/+$/, '');
  const i = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\'));
  return i >= 0 ? s.slice(i + 1) : s;
}

// Session-first timeline: a waterfall of tool calls (bars spanning
// start→result), model calls (token rows), and file/network/guard dots on
// the same axis. Pure function — the DOM tests drive it headless.
function sessionWaterfallHTML(events) {
  const toolCalls = (events || []).filter(e => e.kind === 12);
  const modelCalls = (events || []).filter(e => e.kind === 14);
  const dots = (events || []).filter(e => e.kind !== 12 && e.kind !== 13 && e.kind !== 14);
  if (!events || events.length === 0) {
    return html`<div class="empty"><span>No trace events for this session yet</span></div>`;
  }
  const startOf = e => Date.parse(e.ts) || 0;
  const endOf = e => startOf(e) + (Number(e.duration_ms) || 0);
  let lo = Infinity, hi = -Infinity;
  for (const e of events) {
    lo = Math.min(lo, startOf(e));
    hi = Math.max(hi, endOf(e));
  }
  if (hi <= lo) hi = lo + 1000; // degenerate single-instant window
  const span = hi - lo;
  const pct = t => Math.max(0, Math.min(100, (t - lo) / span * 100));
  const wid = (a, b) => Math.max(0.4, (b - a) / span * 100);

  const fmtClock = t => {
    const d = new Date(t);
    return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0') + ':' + String(d.getSeconds()).padStart(2, '0');
  };

  const bars = toolCalls.map(e => {
    const err = e.tool_status === 'error' ? ' error' : '';
    const dur = e.duration_ms ? fmtDurationMs(e.duration_ms) : '';
    return html`<div class="wf-row"><span class="wf-name">${e.tool || 'tool'}<span class="wf-dur">${dur}</span></span><span class="wf-track"><span class="wf-bar${err}" data-left="${pct(startOf(e)).toFixed(2)}" data-w="${wid(startOf(e), endOf(e)).toFixed(2)}"></span></span></div>`;
  }).join('');

  const dotCls = e => {
    if (e.kind === 5 || e.kind === 6) return 'conn';
    if (e.kind === 10 || e.kind === 11) return 'guard';
    return '';
  };
  const dotRow = dots.length
    ? html`<div class="wf-row"><span class="wf-name">file · net · guard</span><span class="wf-track">${dots.map(e => raw(html`<span class="wf-dot ${dotCls(e)}" data-left="${pct(startOf(e)).toFixed(2)}"></span>`))}</span></div>`
    : '';

  const modelRows = modelCalls.map(e => {
    const tok = `${fmtCompact(e.tokens_in || 0)} in · ${fmtCompact(e.tokens_out || 0)} out`;
    const cost = e.cost_usd ? `$${e.cost_usd.toFixed(4)}` : '';
    return html`<div class="wf-model"><span><b>${e.model || 'model'}</b> · ${fmtClock(startOf(e))}</span><span>${tok}${cost ? ' · ' + cost : ''}</span></div>`;
  }).join('');

  return html`<div class="wf">
    <div class="wf-axis"><span>${fmtClock(lo)}</span><span>${fmtClock(hi)}</span></div>
    ${raw(bars)}${raw(dotRow)}${raw(modelRows)}
  </div>`;
}

function fmtDurationMs(ms) {
  ms = Number(ms) || 0;
  if (ms < 1000) return ms + 'ms';
  if (ms < 60000) return (ms / 1000).toFixed(1).replace(/\.0$/, '') + 's';
  return Math.floor(ms / 60000) + 'm ' + Math.round((ms % 60000) / 1000) + 's';
}

function fmtCompact(n) {
  n = Number(n) || 0;
  if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(1) + 'k';
  return String(n);
}

// sessionTitle: what a session is working on — repo@branch, else the
// workspace folder, else the live process tree's folder (a provisional
// session's workspace can be "/"), else the short id — then " · <agent>"
// when an agent spawned it (originAgent). No harness prefix: the rail group
// and the detail head name the harness beside it.
function sessionTitle(s, liveCwd) {
  const work = s.repo
    ? `${s.repo}${s.branch ? '@' + s.branch : ''}`
    : cwdLabel(s.workspace) || cwdLabel(liveCwd) || sessionShort(s.id);
  const agent = originAgent(s);
  return agent ? `${work} · ${agent}` : work;
}

// originAgent: the agent that spawned a session, from its origin
// ("quill (openclaw)" → "quill"); "" for the user's own sessions.
function originAgent(s) {
  return String((s && s.origin) || '').replace(/ \(openclaw\)$/, '');
}

// fmtHHMM: a timestamp's local wall-clock HH:MM; "" when unparseable.
function fmtHHMM(ts) {
  const d = new Date(ts || '');
  if (isNaN(d.getTime())) return '';
  return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
}

// collapseSessionFamilies: one half (live or ended) of a rail harness group
// as rows. Families without sub-sessions whose titles are identical fold into
// one row { dup: true, key: 'group:<harness>|<title>', title, sessions
// (newest start first), status (the most active member's) } at the place of
// its first member; every other family is { dup: false, key: <session id>,
// family }. titleOf(session) → the rail title. Pure.
function collapseSessionFamilies(fams, harness, titleOf) {
  const rank = { active: 0, idle: 1, ended: 2 };
  const statusOf = (s) => (s.status === 'ended' || s.status === 'idle' ? s.status : 'active');
  const list = fams || [];
  const titles = new Map();
  const byTitle = new Map();
  for (const f of list) {
    if (f.children.length) continue;
    const t = titleOf(f.session);
    titles.set(f, t);
    if (!byTitle.has(t)) byTitle.set(t, []);
    byTitle.get(t).push(f.session);
  }
  const rows = [];
  const placed = new Set();
  for (const f of list) {
    const t = titles.get(f);
    const same = t === undefined ? null : byTitle.get(t);
    if (!same || same.length < 2) {
      rows.push({ dup: false, key: String(f.session.id), family: f });
      continue;
    }
    if (placed.has(t)) continue;
    placed.add(t);
    const sessions = [...same].sort((a, b) => {
      const sa = String(a.started_at || ''), sb = String(b.started_at || '');
      return sa !== sb ? (sb > sa ? 1 : -1) : String(a.id).localeCompare(String(b.id));
    });
    const status = sessions.map(statusOf).sort((a, b) => rank[a] - rank[b])[0];
    rows.push({ dup: true, key: `group:${harness}|${t}`, title: t, sessions, status });
  }
  return rows;
}

// matchesSearch: the global-search lens. Free text (already lowercased by the
// caller) matched against the human-visible fields of any row kind — agent,
// rule, host, path, detail, evidence. A missing term matches everything.
function matchesSearch(term, ...fields) {
  if (!term) return true;
  for (const f of fields) {
    if (f == null) continue;
    const s = Array.isArray(f) ? f.join(' ') : String(f);
    if (s.toLowerCase().includes(term)) return true;
  }
  return false;
}

// hostSuffix groups endpoints for bulk decisions: the registrable-ish tail
// (last two labels) for names, the address itself for IPs/short hosts.
// Approximate by design — no public-suffix list ships with the console; the
// button always names exactly what it will allow.
function hostSuffix(host) {
  const h = String(host || '');
  if (!h || h.includes(':') || /^[\d.]+$/.test(h)) return h;
  const parts = h.split('.');
  return parts.length > 2 ? parts.slice(-2).join('.') : h;
}

function sessionRows(agents, trees) {
  if (trees && trees.length) {
    return trees.map(t => {
      const root = t.root || {};
      const children = t.children || [];
      return {
        root,
        children,
        label: cwdLabel(root.cwd) || familyTitle(root.name),
        rss: Number(t.rss_bytes || 0),
        lastSeen: t.last_seen_at || '',
        pids: [Number(root.pid), ...children.map(k => Number(k.pid))],
      };
    });
  }
  const list = agents || [];
  const roots = list.filter(a => isFamilyRoot(a, list));
  const rows = roots.map(root => {
    const children = childrenOf(root, list);
    let rss = Number(root.rss_bytes || 0);
    let lastSeen = root.last_seen_at || '';
    for (const k of children) {
      rss += Number(k.rss_bytes || 0);
      if (k.last_seen_at && k.last_seen_at > lastSeen) lastSeen = k.last_seen_at;
    }
    return {
      root,
      children,
      label: cwdLabel(root.cwd) || familyTitle(root.name),
      rss,
      lastSeen,
      pids: [Number(root.pid), ...children.map(k => Number(k.pid))],
    };
  });
  rows.sort((a, b) => (b.lastSeen || '').localeCompare(a.lastSeen || ''));
  return rows;
}

function sessionStripRows(rows, n) {
  const cap = n == null ? 3 : Number(n);
  return (rows || []).slice(0, cap > 0 ? cap : 0);
}

function sessionNeedsYou(row, flags) {
  const pids = new Set((row && row.pids ? row.pids : []).map(Number));
  let n = 0;
  for (const f of flags || []) {
    if (f.acknowledged) continue;
    if (pids.has(Number(f.pid))) n++;
  }
  return n;
}

function sessionStripHTML(rows, total, now, flags) {
  rows = rows || [];
  if (!rows.length) return '';
  const items = rows.map(row => {
    const need = sessionNeedsYou(row, flags);
    const rss = fmtRSS(row.rss);
    const seen = row.lastSeen ? fmtAge(row.lastSeen, now) : '';
    return html`<button type="button" class="session-strip-row" data-action="goto-tab" data-tab="sessions">
      <span class="session-strip-label">${row.label}</span>
      ${rss ? raw(html`<span class="session-strip-meta">${rss}</span>`) : ''}
      ${seen ? raw(html`<span class="session-strip-meta">${seen}</span>`) : ''}
      ${need ? raw(html`<span class="session-strip-need">${need}</span>`) : ''}
    </button>`;
  }).join('');
  const more = Number(total) > rows.length
    ? html`<button type="button" class="session-strip-more" data-action="goto-tab" data-tab="sessions">View all ${Number(total)}</button>`
    : '';
  return html`<div class="session-strip">${raw(items)}${raw(more)}</div>`;
}

function renderProcessRow(a, now, nested) {
  const abs = a.started_at ? fmtTime(new Date(a.started_at)) : '';
  const age = a.started_at ? fmtAge(a.started_at, now) : '';
  const seenAge = a.last_seen_at ? fmtAge(a.last_seen_at, now) : '';
  const stale = a.last_seen_at
    ? (now - Date.parse(a.last_seen_at)) > 10 * 60 * 1000
    : true;
  const rss = fmtRSS(a.rss_bytes);
  const cwd = a.cwd ? html`<div class="agent-cwd">${a.cwd}</div>` : '';
  const status = a.is_orphan
    ? html`<span class="agent-status orphan">leftover</span>`
    : html`<span class="agent-status live">live</span>`;
  return html`
      <div class="agent-instance${nested ? ' nested' : ''}${a.is_orphan ? ' orphan' : ''}${stale ? ' stale' : ''}">
        <div class="agent-info">
          <div class="agent-name">
            <span class="agent-pid">PID ${a.pid}</span>
            ${raw(status)}
            ${abs ? raw(html`<span class="agent-meta-item" title="started ${a.started_at}">${abs}${age ? ' · ' + age : ''}</span>`) : ''}
            ${raw(seenAge ? html`<span class="agent-meta-item agent-lastseen" title="last event ${a.last_seen_at}">active ${seenAge} ago</span>` : html`<span class="agent-meta-item agent-lastseen">no activity</span>`)}
            ${rss ? raw(html`<span class="agent-meta-item">${rss}</span>`) : ''}
          </div>
          ${raw(cwd)}
        </div>
        <button type="button" class="btn btn-danger btn-sm" data-action="kill" data-pid="${a.pid}" data-started="${a.started_at || ''}" data-family="${a.name || ''}"><svg class="icon"><use href="#i-power"/></svg><span>Terminate</span></button>
      </div>`;
}

function sessionBoardHTML(rows, now, helpOpen) {
  helpOpen = helpOpen || {};
  return rows.map(row => {
    const a = row.root;
    const rss = fmtRSS(row.rss);
    const seenAge = row.lastSeen ? fmtAge(row.lastSeen, now) : '';
    const stale = row.lastSeen ? (now - Date.parse(row.lastSeen)) > 10 * 60 * 1000 : true;
    const open = helpOpen[a.pid] ? raw(' open') : '';
    const helpers = row.children.length
      ? html`<details class="session-helpers"${open} data-pid="${a.pid}"><summary class="session-helpers-sum">${row.children.length} helper${row.children.length === 1 ? '' : 's'}</summary>${row.children.map(c => raw(renderProcessRow(c, now, true)))}</details>`
      : '';
    return html`
      <div class="session-row${a.is_orphan ? ' orphan' : ''}${stale ? ' stale' : ''}">
        <button type="button" class="session-main" data-action="filter-pids" data-pids="${row.pids.join(',')}" data-label="${row.label}" title="${a.cwd || ''}">
          <span class="session-label">${row.label}</span>
          <span class="agent-pid">${a.name} · PID ${a.pid}</span>
          ${raw(seenAge ? html`<span class="agent-meta-item agent-lastseen">active ${seenAge} ago</span>` : html`<span class="agent-meta-item agent-lastseen">no activity</span>`)}
          ${rss ? raw(html`<span class="agent-meta-item">${rss}</span>`) : ''}
        </button>
        <button type="button" class="btn btn-danger btn-sm" data-action="kill" data-pid="${a.pid}" data-started="${a.started_at || ''}" data-family="${a.name || ''}"><svg class="icon"><use href="#i-power"/></svg><span>Terminate</span></button>
        ${raw(helpers)}
      </div>`;
  }).join('');
}

function monitorVendorKeyIDs(stats) {
  return Object.keys(stats || {}).filter(id =>
    stats[id] && stats[id].type === 'vendor-key' && stats[id].mode !== 'block'
  ).sort();
}

function inspectionVisible(status, audit) {
  return {
    fleet: !!(status && status.fleet_configured),
    advisor: !!(status && status.advisor_enabled),
    audit: Array.isArray(audit) && audit.length > 0,
  };
}

function vendorKeyPromoteHTML(ids) {
  if (!ids || !ids.length) return '';
  const n = ids.length;
  return html`<div class="fw-promote-vendor">
    <div class="fw-rule-main">
      <span class="fw-rule-id">Catch secrets</span>
      <div class="fw-metrics"><span class="fw-metric">${n} vendor-key rule${n === 1 ? '' : 's'} still in monitor — they report leaks but do not stop them</span></div>
    </div>
    <button class="btn btn-primary btn-sm" data-action="promote-vendor-keys"><svg class="icon"><use href="#i-arrow"/></svg><span>Promote vendor keys to block</span></button>
  </div>`;
}
// sseNeedsSnapshot: which EventSource kinds must refetch GET /snapshot.
// file/conn/transcript noise only bumps the sparkline — a 400ms snapshot
// after every ES file-open is the leftover hot-path tax.
function sseNeedsSnapshot(kind) {
  return kind === 'exec' || kind === 'guard-prompt' || kind === 'guard-resolved' || kind === 'proxy-hit';
}
// Daemon enumerations, pinned to their Go sources by a drift test in
// daemon/internal/wiregen: api.PostureItemAttentionKinds, api.AttentionBuckets.
const POSTURE_ITEM_ATTENTION_KINDS = { 'guard_pending': 'guard', 'resource_pressure': 'resource' };
const ATTENTION_BUCKETS = ['decisions', 'security', 'monitoring', 'other'];

// attentionItemKind: the group-item kind a /posture headline item belongs to.
function attentionItemKind(kind) {
  return POSTURE_ITEM_ATTENTION_KINDS[kind] || kind;
}
// validAttentionSummary: the daemon's attention summary is used only when its
// buckets, counts and first references agree with this posture's queue.
function validAttentionSummary(p) {
  const s = p?.attention_summary, order = ATTENTION_BUCKETS;
  const count = v => Number.isSafeInteger(v) && v >= 0;
  if (s?.version !== 1 || !Array.isArray(s.buckets) || ![3, 4].includes(s.buckets.length) || !count(p.needs_you) || !count(p.coverage_count)) return false;
  let total = 0;
  for (const [index, b] of s.buckets.entries()) {
    if (!b || b.kind !== order[index] || !count(b.count) || !count(b.coverage_count)
      || (b.kind !== 'monitoring' && b.coverage_count !== 0) || b.coverage_count > p.coverage_count) return false;
    total += b.count;
    if (!b.count) { if (b.first != null) return false; continue; }
    const f = b.first;
    if (!f || typeof f.id !== 'string' || !f.id || typeof f.kind !== 'string' || typeof f.title !== 'string') return false;
    const matches = (p.groups || []).flatMap(g => g.items || []).filter(it => it.kind === f.kind && it.id === f.id);
    if (matches.length !== 1 || matches[0].title !== f.title || (matches[0].session_id || '') !== (f.session_id || '')) return false;
  }
  return total === p.needs_you;
}

// mapPostureAttention: the posture after an optimistic attention change. fn
// maps each group item (null drops it); a dropped item leaves posture.items
// too and needs_you is items.length, so the count, the headline items and
// the groups agree until the next snapshot. state and summary stay the
// daemon's.
function mapPostureAttention(p, fn) {
  if (!p || !p.groups) return p;
  const dropped = new Set();
  const groups = p.groups.map(g => ({
    ...g,
    items: g.items.map(it => {
      const out = fn(it);
      if (!out) dropped.add(it.kind + '|' + it.id);
      return out;
    }).filter(Boolean),
  })).filter(g => g.items.length);
  const items = (p.items || []).filter(it => !dropped.has(attentionItemKind(it.kind) + '|' + it.id));
  return { ...p, groups, items, needs_you: items.length, attention_summary: undefined };
}

// ---------- console navigation ----------
// Primary tabs and their subviews. Old tab ids (menu bar deep
// links, saved views, the stored tab, in-page links) resolve through one
// alias table.
const CONSOLE_TABS = ['home', 'sessions', 'monitoring', 'protection', 'models', 'system', 'agent'];
const PROTECTION_SUBS = ['rules', 'firewall', 'sources', 'traffic', 'audit'];

// The daemon owns current monitoring health. Missing states support older daemons.
function monitoringItemActive(item) {
  if (['historical', 'informational', 'disabled'].includes(item?.monitoring_state)) return false;
  if (item?.monitoring_state === 'active') return true;
  return !['uninspected_egress', 'hook_analysis_limit'].includes(item?.kind);
}
const SESSIONS_SUBS = ['board', 'processes', 'events'];
const SYSTEM_SUBS = ['resources', 'worktrees', 'clutter'];
const TAB_ALIASES = {
  egress: { tab: 'protection', sub: 'traffic' },
  policy: { tab: 'protection', sub: 'rules' },
  overview: { tab: 'home' },
  findings: { tab: 'home', focus: 'attention' },
  agents: { tab: 'sessions', sub: 'processes' },
  resources: { tab: 'system', sub: 'resources' },
  history: { tab: 'system', sub: 'resources' },
  worktrees: { tab: 'system', sub: 'worktrees' },
  cleanup: { tab: 'system', sub: 'clutter' },
  clutter: { tab: 'system', sub: 'clutter' },
  events: { tab: 'sessions', sub: 'events' },
};
// Sessions sub-views that moved to another tab ("#sessions/worktrees").
const SESSIONS_SUB_ALIASES = { resources: 'resources', history: 'resources', worktrees: 'worktrees' };

// isConsoleRoute: whether id (a tab, "sessions/<sub>", an old tab id, with
// or without "#") names a console view.
function isConsoleRoute(id) {
  const head = String(id || '').replace(/^#/, '').split('?')[0].split('/')[0];
  return CONSOLE_TABS.includes(head) || Object.prototype.hasOwnProperty.call(TAB_ALIASES, head);
}

// resolveConsoleRoute: any route → { tab, sub, focus }. Grouped tabs carry
// their sub-view; focus 'attention' scrolls the attention panel into view.
// Unknown → Home.
function resolveConsoleRoute(id) {
  const [head, rest] = String(id || '').replace(/^#/, '').split('?')[0].split('/');
  if (Object.prototype.hasOwnProperty.call(TAB_ALIASES, head)) {
    const a = TAB_ALIASES[head];
    return { tab: a.tab, sub: ['sessions', 'protection', 'system'].includes(a.tab) ? a.sub : '', focus: a.focus || '' };
  }
  if (!CONSOLE_TABS.includes(head)) return { tab: 'home', sub: '', focus: '' };
  if (head === 'sessions' && Object.prototype.hasOwnProperty.call(SESSIONS_SUB_ALIASES, rest)) {
    return { tab: 'system', sub: SESSIONS_SUB_ALIASES[rest], focus: '' };
  }
  if (head === 'protection') return { tab: 'protection', sub: PROTECTION_SUBS.includes(rest) ? rest : 'rules', focus: '' };
  if (head === 'system') return { tab: 'system', sub: SYSTEM_SUBS.includes(rest) ? rest : 'worktrees', focus: '' };
  if (head === 'sessions') return { tab: 'sessions', sub: SESSIONS_SUBS.includes(rest) ? rest : 'board', focus: '' };
  if (head === 'agent') return { tab: 'agent', sub: ['chat', 'queue'].includes(rest) ? rest : '', focus: '' };
  return { tab: head, sub: '', focus: '' };
}

// routeKey: the canonical route stored for tabs and saved views.
function routeKey(r) {
  return r.tab === 'system' ? 'system/' + (r.sub || 'worktrees') : r.tab === 'protection' ? 'protection/' + (r.sub || 'rules') : r.tab === 'sessions' ? 'sessions/' + (r.sub || 'board') : r.tab;
}

// consoleRouteHash: the address-bar form, "#sessions/<sub>" for a sub-view
// and "#sessions" for the board.
function consoleRouteHash(r) {
  if (r.tab === 'protection' || r.tab === 'system') return '#' + routeKey(r);
  if (r.tab === 'agent' && r.sub) return '#agent/' + r.sub;
  return '#' + (r.tab === 'sessions' && r.sub && r.sub !== 'board' ? 'sessions/' + r.sub : r.tab);
}

// A native handoff and its credential-free reload form carry identifiers,
// never API paths or external destinations. At most one detail opens.
function consoleContextFromHash(hash) {
  const raw = String(hash || '').replace(/^#/, '');
  const split = raw.indexOf('?');
  const params = new URLSearchParams(split >= 0 ? raw.slice(split + 1) : raw);
  const route = params.get('tab') || (split >= 0 ? raw.slice(0, split) : raw);
  const flag = params.get('flag') || '';
  const incident = flag ? '' : params.get('incident') || '';
  return { route: isConsoleRoute(route) ? route : '', session: params.get('session') || '',
    flag, incident, file: flag || incident ? '' : params.get('file') || '' };
}

function consoleContextHash(context) {
  const hash = consoleRouteHash(resolveConsoleRoute(context.route));
  const params = new URLSearchParams();
  for (const key of ['session', 'flag', 'incident', 'file']) {
    if (context[key]) params.set(key, context[key]);
  }
  return hash + (params.size ? '?' + params.toString() : '');
}

// consoleBootState: 'ended' when the page has no console token — none in
// the #ct= fragment and none kept for this tab — else 'normal'.
function consoleBootState(hashToken, storedToken) {
  return hashToken || storedToken ? 'normal' : 'ended';
}

// policyListHTML: one read-only Policy list — guard decisions ('guard'),
// file exceptions ('path'), muted flag classes ('mute'). st carries the
// loading and error state; each empty list says what fills it.
function validExpectedPatterns(records) {
  return Array.isArray(records) && records.length <= 10000 && records.every(r => r &&
    ['key', 'agent', 'reader', 'path', 'dest'].every(field => typeof r[field] === 'string' && r[field]) &&
    (r.scope == null || r.scope === '' || r.scope === 'file')) &&
    new Set(records.map(r => r.key)).size === records.length;
}

function decisionScopeTargetLabel(record) {
  const path = String(record.resource_path || '').trim();
  if (path) return record.destination ? `${path} → ${record.destination}` : path;
  return record.category ? `All ${sendKindLabel(record.category)}` : 'All matching commands';
}

function policyListHTML(kind, rows, st) {
  const s = st || {};
  const removal = kind === 'expected' && s.expectedRemoval;
  const saved = removal ? html`<p role="status">Exception removal saved for <code>${removal.path}</code> (${removal.agent}). Remaining exceptions and policies still apply; past activity is unchanged.</p>` : '';
  const label = s.label || { guard: 'Guard decisions', path: 'File exceptions', mute: 'Muted flag classes', expected: 'Expected secret reads', scope: 'Scoped permissions' }[kind];
  const refreshed = rows != null && Number.isFinite(s.lastSuccessAt) ? html` Last successful refresh: ${raw(localTimestampHTML(s.lastSuccessAt))}.` : '';
  const notice = s.hideNotice ? '' : saved + (s.error ? html`<div class="policy-read-status" role="status"><p>${label}: ${rows != null ? 'Refresh failed. Showing last known records; current status is unavailable.' : 'Unavailable. No successful read yet.'}${raw(refreshed)} ${s.error}</p><button type="button" class="btn btn-ghost btn-sm" data-action="policy-refresh-report" data-kind="${kind}"${s.loading ? raw(' disabled') : ''}>${'Refresh ' + label.toLowerCase()}</button></div>`
    : s.loading && rows != null ? html`<p class="policy-read-status" role="status">${'Refreshing ' + label.toLowerCase() + '…'}</p>` : '');
  if (!rows) {
    if (s.error) return notice;
    return html`<div class="loading">Loading…</div>`;
  }
  const EMPTY = {
    guard: 'No legacy guard decisions. Session and timed permissions are listed above.',
    path: 'No file exceptions yet. Always allow this file, on a finding, adds one here.',
    mute: 'No muted flag classes. Stop flagging this, on a finding, adds one here.',
    expected: 'No expected secret reads. Expected, on a read-then-connect finding, adds one here.',
    scope: 'No scoped permissions. Choose a session or timed permission on a recorded finding or guard prompt.',
  };
  if (!rows.length) return notice + (s.error ? '' : html`<div class="empty"><span>${EMPTY[kind]}</span></div>`);
  const row = (main, sub, meta) => html`<div class="policy-row"><div class="policy-row-main">${raw(main)}</div>`
    + html`<div class="policy-row-sub">${raw(sub)}</div>${meta ? raw(html`<span class="policy-row-meta">${raw(meta)}</span>`) : ''}</div>`;
  const when = r => r.created_at ? localTimestampHTML(r.created_at) : '';
  const items = rows.map(r => {
    if (kind === 'scope') {
      const applicability = decisionScopeApplicability(r), mutation = s.scopeMutations?.get(r.id);
      const saved = mutation?.status === 'saved', unconfirmed = mutation?.status === 'unconfirmed';
      const pending = mutation?.status === 'confirming' || mutation?.status === 'saving';
      const lifetime = saved ? 'Revoked' : applicability.label;
      const scopeState = lifetime === 'Revoked' ? 'revoked' : lifetime === 'Expired' ? 'expired'
        : ['Session permission', 'Timed permission'].includes(lifetime) ? 'saved' : 'unknown';
      const expiryMeta = r.expires_at ? html`<span class="policy-time-chip">Expires ${raw(localTimestampHTML(r.expires_at))}</span>`
        : r.kind === 'session' && r.session_id ? html`<span class="policy-time-chip">Session ${sessionShort(r.session_id)}</span>` : '';
      const feedback = saved ? html`<p role="status">Revocation saved. Other permissions may still apply; past access is unchanged.</p>`
        : unconfirmed ? html`<p role="status">Revocation not confirmed. Refresh permissions before trying again.</p><button type="button" class="link-btn" data-action="policy-refresh">Refresh permissions</button>`
        : mutation?.status === 'saving' ? html`<p role="status">Saving revocation…</p>` : '';
      const rawWorkspace = r.workspace || '';
      const wsLabel = rawWorkspace === '/' ? '' : rawWorkspace ? (rawWorkspace.split('/').filter(Boolean).pop() || rawWorkspace) : '';
      const opKind = r.operation.startsWith('guard:') ? r.operation.slice(6) : r.operation === 'read-connect' ? 'egress' : 'other';
      const opLabel = r.operation.startsWith('guard:') ? `Guarded ${r.operation.slice(6)}` : r.operation === 'read-connect' ? 'Read → Connect' : 'Operation unavailable';
      const targetDisplay = decisionScopeTargetLabel(r);
      const workspaceChip = wsLabel
        ? html`<span class="policy-ws-chip" title="${rawWorkspace}">${wsLabel}</span>`
        : rawWorkspace === '/' ? '' : html`<span class="policy-ws-chip policy-ws-muted">Workspace not recorded</span>`;
      const details = html`<details class="policy-row-details"><summary>Details</summary><p>Workspace ${rawWorkspace || 'not recorded'} · executable path ${r.reader_exe || 'Unknown'} (observed, not signature verified)</p><p>Saved ${raw(localTimestampHTML(r.created_at))} · Permission <code>${r.id}</code>${r.session_id ? raw(html` · Session <code>${r.session_id}</code>`) : ''}</p></details>`;
      return row(
        html`<b>${r.agent}</b> <span class="policy-op-pill" data-op="${opKind}">${opLabel}</span> <code class="policy-target-chip">${targetDisplay}</code>`,
        html`<span class="policy-scope-pill" data-scope-state="${scopeState}">${lifetime}</span>${raw(expiryMeta)}${raw(workspaceChip)}${raw(details)}${raw(feedback)}`,
        html`${r.session_id ? raw(html`<button type="button" class="btn btn-ghost btn-sm" data-action="permission-session" data-id="${r.id}">Inspect session</button>`) : ''}${!applicability.revoke || saved || unconfirmed || s.error ? '' : raw(html`<button type="button" class="btn btn-ghost btn-sm" data-action="revoke-scope" data-id="${r.id}"${s.loading || pending ? raw(' disabled') : ''}>Revoke</button>`)}`);
    }
    if (kind === 'guard') {
      return row(html`<span class="policy-decision ${r.decision === 'deny' ? 'deny' : 'allow'}">${r.decision || ''}</span> `
        + html`<b>${r.rule_id || ''}</b> for ${r.agent || ''}`, html`Legacy policy · no expiry · ${r.source || ''}`, when(r));
    }
    if (kind === 'path') {
      return row(html`<code>${r.path || ''}</code>`, html`Legacy policy · includes descendants · no expiry · ${r.rule_id || ''} for ${r.agent || ''}`, when(r));
    }
    if (kind === 'expected') {
      const mutation = s.expectedMutations?.get(r.key);
      const unconfirmed = mutation?.status === 'unconfirmed';
      const feedback = unconfirmed ? html`<p role="status">Removal not confirmed. Refresh exceptions before trying again.</p><button type="button" class="link-btn" data-action="policy-refresh">Refresh exceptions</button>`
        : mutation?.status === 'saving' ? html`<p role="status">Saving exception removal…</p>` : '';
      const remove = s.error || unconfirmed || !validExpectedPatterns([r]) ? ''
        : html`<button type="button" class="btn btn-ghost btn-sm" data-action="forget-expected" data-key="${r.key}" aria-label="${'Remove exception for ' + r.agent + ': ' + r.path}"${s.loading || mutation ? raw(' disabled') : ''}>Remove exception</button>`;
      if (r.scope === 'file') return row(html`<b>Non-secret file</b> <code>${r.path || ''}</code>`,
        html`${r.agent || ''} only · all readers and destinations · ${Number(r.hits) || 0} matches${raw(feedback)}`,
        html`${raw(when(r))} ${raw(remove)}`);
      const legacy = r.dest && r.dest !== String(r.dest).toLowerCase();
      const reader = r.reader === 'tool'  ? 'an agent tool' : (r.reader || '');
      const hits = Number(r.hits) || 0;
      return row(html`<b>${reader}</b> reads <code>${r.path || ''}</code>, then reaches <b>${r.dest || ''}</b>`,
        html`${r.agent || ''} · legacy policy · no expiry · ${legacy ? 'Legacy provider exception is inactive; review an exact host' : hits + ' since the daemon started'}${raw(feedback)}`,
        html`${raw(when(r))} ${raw(remove)}`);
    }
    const scope = html`${r.host === '*' ? 'all hosts' : r.host || ''} · ${r.agent || 'all agents'}`;
    return row(html`<b>${r.title || r.rule || ''}</b>`, scope, '');
  });
  const groups = new Map();
  rows.forEach((r, i) => {
    const harness = String(r.agent || '').trim();
    const key = harness || 'all';
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(items[i]);
  });
  const grouped = [...groups.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([harness, entries]) =>
    html`<section class="policy-harness-group"><div class="policy-harness-title">${harness === 'all' ? 'All harnesses' : raw(harnessChipHTML(harness, { label: true }))}</div>${raw(entries.join(''))}</section>`).join('');
  return html`${raw(notice)}<div class="policy-list" data-policy="${kind}">${raw(grouped)}</div>`;
}
// Durable review actions are revision-bound; none creates a permission.
function permissionChoiceLabel(choice, prefix = 'Expected') {
  return `${prefix} ${choice.kind === 'once' ? 'once' : choice.kind === 'session' ? 'for this session' : choice.expiry === '7d' ? 'for 7 days' : 'for 24 hours'}`;
}
const SEND_KIND_LABELS = {'git-push': 'git pushes', 'gh-write': 'GitHub writes (gh)', 'network-send': 'network sends', 'mcp-send': 'MCP sends'};
// "git pushes", "codex_app MCP sends": what an untrusted-egress kind covers.
function sendKindLabel(kind) {
  if (SEND_KIND_LABELS[kind]) return SEND_KIND_LABELS[kind];
  return String(kind).startsWith('mcp:') ? `${String(kind).slice(4)} MCP sends` : String(kind);
}
// A guard prompt's future choice: "Allow always", or for a kind choice
// "Allow all git pushes for this session".
function guardChoiceLabel(choice, categories) {
  const when = choice.kind === 'session' ? 'for this session' : choice.kind === 'standing' ? 'always' : choice.expiry === '7d' ? 'for 7 days' : 'for 24 hours';
  if (choice.category === true) return `Allow all ${(categories || []).map(sendKindLabel).join(' and ') || 'sends of this kind'} ${when}`;
  return `Allow ${when}`;
}
function validReviewRevision(revision) {
  return Number.isSafeInteger(revision) && revision > 0;
}
function validReviewScope(scope) {
  if (!scope) return false;
  if (scope.kind === 'once' || scope.kind === 'session') return scope.expiry === undefined || scope.expiry === '';
  return scope.kind === 'exact' && (scope.expiry === '24h' || scope.expiry === '7d');
}
function validReviewDecision(revision, action, scope) {
  return validReviewRevision(revision) && (action === 'expect' ? validReviewScope(scope)
    : (action === 'acknowledge' || action === 'close_reported') && scope == null);
}
function reviewPermissionItems(r) {
  if (!validReviewRevision(r.revision) || !r.evidence_available || r.review_state === 'closed_reported' || r.decision && r.decision.action === 'expect' && r.decision.revision === r.revision) return [];
  return (r.available_scopes || [{kind:'once'}]).filter(validReviewScope).map(choice => ({label:permissionChoiceLabel(choice),
    attrs:html`data-action="review-decision" data-id="${r.id}" data-revision="${Number(r.revision)}" data-decision="expect" data-scope="${choice.kind}"${choice.expiry ? raw(html` data-expiry="${choice.expiry}"`) : ''}`}));
}
function validReviewReceipt(receipt, id, revision, action) {
  return !!receipt && receipt.id === id && Number.isSafeInteger(receipt.revision) && receipt.revision > 0 && receipt.revision === revision &&
    ['acknowledge', 'close_reported', 'expect'].includes(receipt.action) && receipt.action === action &&
    typeof receipt.at === 'string' && Number.isFinite(Date.parse(receipt.at)) &&
    (receipt.scope_ids == null || (Array.isArray(receipt.scope_ids) && receipt.scope_ids.length <= 128 &&
      receipt.scope_ids.every(id => typeof id === 'string' && id)));
}
function reviewResultLabel(receipt) {
  return { acknowledge: 'Review recorded', close_reported: 'Closure reported',
    expect: receipt.scope_ids?.length ? 'Scoped permission recorded' : 'Expected once' }[receipt.action];
}
function reviewResultHTML(result, details = false) {
  const d = result.receipt, r = result.review, c = r?.context || {};
  const scopes = d.scope_ids || [];
  const meaning = d.action === 'close_reported' ? 'Closure was reported; remediation has not been verified.'
    : d.action === 'expect' ? scopes.length
      ? `${scopes.length} permission scope${scopes.length === 1 ? '' : 's'} recorded. Matching activity remains subject to firewall and payload checks.`
      : 'This decision records expected activity once. No future permission was created.'
    : 'This records your review of the evidence; it does not establish remediation.';
  const target = (c.resources || []).join(', ') || c.rule || d.id;
  const receipt = html`<p>Decision for evidence revision ${d.revision} · <time datetime="${d.at}">${new Date(d.at).toLocaleString()}</time></p>`;
  if (!details) return html`<div class="panel-head"><h2 id="review-result-title">${reviewResultLabel(d)}</h2><button type="button" class="btn btn-ghost btn-sm" data-action="dismiss-review-result">Dismiss</button></div>
    <div class="panel-body"><p class="review-result-target">${target}</p>${raw(receipt)}<p>${meaning}</p><button type="button" class="btn btn-ghost btn-sm" data-action="open-review-result">View result</button></div>`;
  const links = (r?.source_ids || []).map((id, index) => html`<button type="button" class="btn btn-ghost btn-sm" data-action="open-flag" data-id="${id}">Recorded evidence ${index + 1}</button>`).join('');
  return html`<div class="panel-body"><h3>${reviewResultLabel(d)}</h3><p>${target}</p>${raw(receipt)}<p>${meaning}</p>
    ${scopes.length ? raw(html`<p>Recorded permission IDs: ${scopes.join(', ')}</p>`) : ''}
    ${d.action === 'expect' && scopes.length ? raw(html`<button type="button" class="btn btn-ghost btn-sm" data-action="open-review-result-permissions">View permissions</button>`) : ''}
    ${raw(r ? html`<h4>Evidence before this decision</h4><p>${r.agent || 'Unknown agent'} · ${c.session_id || 'Session unknown'}${c.workspace ? ` · ${c.workspace}` : ''}</p>
      <p>${(c.destinations || []).join(', ') || 'Destination unknown'}</p><p>Recorded risk: ${r.assessment?.risk || 'unknown'}</p><p>${r.assessment?.reason || ''}</p>${raw(assessmentHTML(r.assessment || {}))}${raw(links)}`
      : html`<p>The evidence shown before this decision is unavailable. The server receipt remains.</p>`)}</div>`;
}
function reviewHTML(r, draft, actions = true) {
  actions = actions && validReviewRevision(r.revision);
  const c = r.context || {}, a = r.assessment || {};
  const state = r.review_state || 'unreviewed';
  const action = decision => raw(html`data-action="review-decision" data-id="${r.id}" data-revision="${Number(r.revision)}" data-decision="${decision}"`);
  const links = (r.source_ids || []).map((id, index) => html`<button class="btn btn-ghost btn-sm" data-action="open-flag" data-id="${id}">Recorded evidence ${index + 1}</button>`).join('');
  const incidents = (r.incident_ids || []).map(id => html`<button class="btn btn-ghost btn-sm" data-action="open-incident" data-id="${id}">View report</button>`).join('');
  return html`<article class="finding-item ${a.risk === 'critical' ? 'critical' : ''}">
    <div class="decision-head"><strong>${(c.resources || []).join(', ') || c.rule}</strong><span class="disp-badge">${state.replaceAll('_', ' ')}</span></div>
    <p class="finding-why">${r.agent || 'Unknown agent'} · ${Number(r.count)} occurrences · evidence revision ${Number(r.revision)}${r.reviewed_revision ? ` · reviewed revision ${Number(r.reviewed_revision)}` : ''}</p>
    <p class="finding-why">${(c.destinations || []).join(', ') || 'Destination unknown'} · ${c.session_id || 'Session unknown; this source only'}${c.workspace ? ` · ${c.workspace}` : ''}</p>
    <p>${a.reason || ''}</p>
    ${raw(assessmentHTML(a))}
    <p>Expected once records this review only. Future permissions count matching observed activity as expected; they do not bypass firewall or payload checks. They use the recorded executable path, workspace, file and exact endpoint. Executable signatures are not verified. Revoke under Protection → Rules &amp; permissions.</p>
    ${(r.available_scopes || []).some(s => s.kind !== 'once') ? '' : raw(html`<p>Future permission is unavailable because session, workspace, executable or recipient identity is incomplete or the session has ended.</p>`)}
    ${raw(r.evidence_flag_available ? html`<button class="btn btn-ghost btn-sm" data-action="open-flag" data-id="${r.evidence_flag_id}">View supporting evidence</button>` : html`<p>The source supporting this assessment has expired. The recorded risk remains in history.</p>`)}
    ${draft && draft.conflict ? raw(html`<p role="alert">Evidence changed. Your ${draft.action.replaceAll('_', ' ')} choice is retained. Review the new facts and choose again.</p>`) : ''}
    ${raw(r.evidence_available ? (actions ? html`<div class="attention-actions">${state === 'unreviewed' ? raw(html`<button class="btn btn-primary btn-sm" ${action('acknowledge')}>Mark reviewed</button>`) : ''}${state !== 'closed_reported' ? raw(html`<button class="btn btn-ghost btn-sm" ${action('close_reported')}>Report closure</button>`) : ''}</div>` : '') : html`<p>Source evidence has expired. Risk and review history remain; closure has not been verified.</p>`)}
    ${actions ? raw(html`<div class="attention-actions">${reviewPermissionItems(r).map(item => raw(html`<button class="btn btn-ghost btn-sm" ${raw(item.attrs)}>${item.label}</button>`))}</div>`) : ''}
    <details><summary>Evidence and review history</summary><p>${r.decision ? `${r.decision.action.replaceAll('_', ' ')} · revision ${Number(r.decision.revision)} · ${r.decision.at}` : 'No decision receipt recorded.'}</p>${raw(links)}${raw(incidents)}</details>
  </article>`;
}

// Advance through the displayed queue, retaining selection if it still exists.
function nextAttentionKey(selected, previous, current) {
  const keys = current.map(it => `${it.kind}:${it.id}`);
  if (keys.includes(selected)) return selected;
  const at = previous.indexOf(selected);
  return previous.slice(at + 1).find(key => keys.includes(key)) || keys[0] || '';
}

// createConsoleRuntime defines the shared runtime seam consumed by extracted
// domain panel controllers so panels depend on an explicit contract rather
// than app.js closure globals.
function createConsoleRuntime(deps) {
  if (!deps || typeof deps.apiFetch !== 'function' || typeof deps.markDirty !== 'function') {
    throw new TypeError('createConsoleRuntime requires apiFetch and markDirty callbacks');
  }
  return Object.freeze({
    apiFetch: deps.apiFetch,
    markDirty: deps.markDirty,
    renderNow: typeof deps.renderNow === 'function' ? deps.renderNow : () => {},
    drawer: deps.drawer || { close() {}, open() {} },
    showToast: typeof deps.showToast === 'function' ? deps.showToast : () => {},
    confirm: typeof deps.confirm === 'function' ? deps.confirm : async () => false,
    switchTab: typeof deps.switchTab === 'function' ? deps.switchTab : () => {},
    getActiveTab: typeof deps.getActiveTab === 'function' ? deps.getActiveTab : () => 'home',
    isSessionEnded: typeof deps.isSessionEnded === 'function' ? deps.isSessionEnded : () => false,
    getTelemetryData: typeof deps.getTelemetryData === 'function' ? deps.getTelemetryData : () => ({}),
  });
}
