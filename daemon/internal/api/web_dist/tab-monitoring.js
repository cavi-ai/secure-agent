// Observations belong to durable sessions. Process detections without that
// identity remain inspectable, but never borrow another session's evidence.
function monitoringModel(data, query = '', health = {}) {
  const coverage = data.status?.coverage;
  const source = coverage && coverage.sessions == null && data.status.active_agents === 0 ? [] : coverage?.sessions;
  const available = Array.isArray(source) && source.every(validSessionCoverage);
  const stale = !!health.error || coverage?.sessions_stale === true;
  const sessions = new Map((data.sessions || []).map(s => [s.id, s]));
  const rows = (available ? source : []).map(item => {
    const id = item.session_id?.trim() ? item.session_id : '';
    const session = id ? sessions.get(id) || null : null;
    const workspace = item.workspace?.trim() || '';
    const title = session?.repo || (workspace && workspace !== '/' ? workspace.split('/').filter(Boolean).pop() : '') || 'Workspace not identified';
    return { ...item, id, session, title, key: id ? 'session:' + id : 'process:' + item.root_pid };
  });
  const matches = row => matchesSearch(String(query).trim().toLowerCase(), row.title, row.workspace,
    row.harness, harnessMeta(row.harness).label, row.id, row.root_pid, row.session?.branch);
  return { available, stale, truncated: coverage?.sessions_truncated === true, rows,
    linkedCount: rows.filter(r => r.id).length, unlinkedCount: rows.filter(r => !r.id).length,
    linked: rows.filter(r => r.id && matches(r)), unlinked: rows.filter(r => !r.id && matches(r)),
    issues: (data.posture?.coverage_items || []).filter(monitoringItemActive),
    notes: (data.posture?.coverage_items || []).filter(item => !monitoringItemActive(item)),
    historyIncomplete: data.status?.es_service?.bytes_lost > 0 || data.status?.bus_drops > 0
      || data.status?.storage_health?.failures > 0
      || (data.posture?.coverage_items || []).some(item => item.monitoring_state === 'historical'), health };
}

function monitoringSelection(model, key) {
  return key === null ? model.rows.find(row => row.id) || null : model.rows.find(row => row.key === key) || null;
}

function monitoringPath(path = {}, key, stale = false) {
  if (stale || path.state === 'stale') return { label: 'Last-known observation', tone: 'neutral', detail: 'Refresh before relying on current coverage.' };
  const neutral = (label, detail) => ({ label, detail, tone: 'neutral' });
  if (path.state === 'unsupported' || path.supported === false) return neutral('Not supported', 'This source does not support this observation path.');
  if (path.state === 'observed') return { label: 'Observed', tone: 'observed', detail: {
    guard: 'A guard hook outcome or decision was recorded for this session.',
    trace: 'Tool, turn, or model activity was attributed to this session.',
    payload: 'An inspection finding was attributed to this session.',
  }[key] };
  if (path.state === 'not-observed') return key === 'payload'
    ? neutral('No linked evidence', 'No session-linked inspection finding was recorded. Machine-wide traffic is separate.')
    : neutral('No recent activity', key === 'trace' ? 'No recent activity was recorded. An idle session can be quiet.' : 'No recent guard invocation was recorded for this session.');
  if (path.state === 'unattributed') return neutral('Session not linked', 'No durable session matches this process and its start time.');
  if (path.state === 'off') return neutral('Inspection off', 'Traffic inspection is off. Historical observations do not establish current inspection.');
  return neutral('Unknown', 'This source did not provide a recognized observation state.');
}

function monitoringPathCode(path = {}, stale = false) {
  if (stale || path.state === 'stale') return 'stale';
  if (path.state === 'unsupported' || path.supported === false) return 'unsupported';
  if (['observed', 'not-observed', 'unattributed', 'off'].includes(path.state)) return path.state;
  return 'unknown';
}

function monitoringStateHTML(state, code = '') {
  return html`<span class="monitoring-state ${state.tone}"${raw(code ? ` data-path-state="${escapeHTML(code)}"` : '')}><span aria-hidden="true"></span>${state.label}</span>`;
}

function monitoringRowHTML(row, selected, stale) {
  const state = monitoringPath(row.trace, 'trace', stale);
  const code = row.id ? monitoringPathCode(row.trace, stale) : 'unattributed';
  const sub = row.id
    ? (row.title === 'Workspace not identified' ? `${harnessMeta(row.harness).label} · ${sessionShort(row.id)}` : harnessMeta(row.harness).label)
    : `${harnessMeta(row.harness).label} · Process ${row.root_pid}`;
  return html`<button type="button" class="monitoring-row" data-monitoring-key="${row.key}" aria-pressed="${row.key === selected}" aria-controls="monitoring-detail">
    ${raw(harnessChipHTML(row.harness))}<span class="monitoring-row-name"><strong title="${row.title}">${row.title}</strong><span>${sub}</span></span>
    ${raw(monitoringStateHTML(row.id ? state : { label: 'Not linked', tone: 'neutral' }, code))}</button>`;
}

function monitoringSummaryHTML(model) {
  const linked = model.rows.filter(r => r.id);
  const total = linked.length;
  const pct = n => total > 0 ? Math.round((n / total) * 100) : 0;
  const ratio = key => {
    const obs = linked.filter(r => r[key]?.state === 'observed').length;
    return { obs, total, p: pct(obs) };
  };
  const guard = ratio('guard'), trace = ratio('trace'), payload = ratio('payload');
  const meter = (label, r) => html`<div class="monitoring-meter">
    <div class="monitoring-meter-head"><span>${label}${model.stale ? ' · last known' : ''}</span><b>${r.obs}/${r.total}</b></div>
    <div class="monitoring-meter-track">${model.stale ? '' : raw(html`<span class="monitoring-meter-fill" data-w="${r.p}"></span>`)}</div>
  </div>`;
  return html`<div class="monitoring-kpi"><span>Linked sessions</span><strong>${model.linkedCount}</strong></div>
    <div class="monitoring-kpi"><span>Other detections</span><strong class="${model.unlinkedCount ? 'is-warn' : ''}">${model.unlinkedCount}</strong></div>
    ${raw(meter('Guard observed', guard))}${raw(meter('Activity observed', trace))}${raw(meter('Payload observed', payload))}`;
}

function monitoringDetailHTML(row, model) {
  if (!row) return html`<div class="monitoring-empty"><h2>${model.rows.length ? 'Choose a session or process' : model.available ? 'No sessions detected' : 'No session to show'}</h2>
    <p>${model.available ? 'Select an item to review its own observations and identity.' : 'Sessions appear here once the daemon reports their observations.'}</p></div>`;
  const paths = [['guard', 'File guard', 'shield'], ['trace', 'Recorded activity', 'activity'], ['payload', 'Traffic inspection', 'globe']];
  const identity = row.id ? 'Session linked' : 'Session not linked';
  return html`<header class="monitoring-detail-heading">${raw(harnessChipHTML(row.harness))}<div><h2>${row.title}</h2><p>${harnessMeta(row.harness).label}<span class="monitoring-identity-state" data-linked="${row.id ? 'true' : 'false'}">${identity}</span></p></div></header>
    ${!row.id ? raw('<p class="monitoring-unlinked-note">This is a detected process, not an identified session. Its working directory may belong to a plugin or helper. Session-specific evidence cannot be credited until identity is resolved.</p>') : ''}
    <div class="monitoring-paths">${paths.map(([key, title, icon]) => {
      const source = row[key] || {};
      const path = !row.id && source.supported !== false && source.state !== 'off'
        ? { ...source, state: 'unattributed', last_seen: '' } : source;
      const state = monitoringPath(path, key, model.stale);
      const code = monitoringPathCode(path, model.stale);
      return raw(html`<article class="monitoring-path" data-monitoring-path="${key}" data-path-state="${code}"><svg class="icon" aria-hidden="true"><use href="#i-${icon}"/></svg><h3>${title}</h3><div>${raw(monitoringStateHTML(state, code))}<p>${state.detail || ''}</p>${path.last_seen ? raw(html`<time datetime="${path.last_seen}">Last observed ${new Date(path.last_seen).toLocaleString()}</time>`) : ''}</div></article>`);
    })}</div>
    ${row.id ? raw(html`<button type="button" id="monitoring-open" class="btn btn-primary monitoring-open" data-monitoring-action="open"${model.stale ? ' disabled' : ''}>Open session evidence<svg class="icon" aria-hidden="true"><use href="#i-arrow"/></svg></button>${model.stale ? raw('<p class="monitoring-muted">Refresh observations before opening current session evidence.</p>') : ''}`) : ''}
    <details class="monitoring-identity" id="monitoring-identity"><summary id="monitoring-identity-summary">Identity and technical details</summary><dl>
      ${[['Session', row.id || 'Not identified'], ['Harness', row.harness], ['Workspace', row.workspace && row.workspace !== '/' ? row.workspace : 'Not identified'], ['Root process', String(row.root_pid)], ['Attribution', row.identity_basis || 'unresolved'], ['Branch', row.session?.branch || 'Not recorded']].map(([name, value]) => raw(html`<div><dt>${name}</dt><dd>${value}</dd></div>`))}
      </dl><details id="monitoring-source"><summary id="monitoring-source-summary">Source observation details</summary>${paths.map(([key, title]) => raw(html`<p><strong>${title}</strong> ${row[key]?.detail || 'No detail provided.'}</p>`))}</details></details>
    <p class="monitoring-caveat">An observation does not prove every tool call is guarded. Machine-wide traffic does not establish this session’s inspection.</p>`;
}

function createMonitoringController({ root, data, health, openSession, retry, openTraffic, openDiagnostics }) {
  let selected = null, query = '', current = null, issuesOpen = false;
  const rendered = new Map();
  const element = id => root?.querySelector('#' + id);
  const paint = (id, value) => {
    if (rendered.get(id) === value) return;
    const target = element(id);
    if (!target) return;
    const focused = document.activeElement?.closest('[data-monitoring-key]')?.dataset.monitoringKey;
    const focusedId = target.contains(document.activeElement) ? document.activeElement.id : '';
    const expanded = id === 'monitoring-detail' ? [...target.querySelectorAll('details[open]')].map(details => details.id) : [];
    target.innerHTML = value;
    rendered.set(id, value);
    for (const detailsId of expanded) { const details = element(detailsId); if (details) details.open = true; }
    if (focusedId) element(focusedId)?.focus({ preventScroll: true });
    if (focused) [...target.querySelectorAll('[data-monitoring-key]')].find(el => el.dataset.monitoringKey === focused)?.focus({ preventScroll: true });
  };
  function render() {
    if (!root) return;
    current = monitoringModel(data(), query, health());
    const row = monitoringSelection(current, selected);
    if (selected === null && row) selected = row.key;
    const warning = current.stale || !current.available || current.issues.length > 0;
    const title = current.stale ? 'Observations are stale' : !current.available ? 'Session observations unavailable'
      : current.issues.length ? 'Monitoring needs attention' : 'Session observations';
    // A reported issue explains the gap and carries its own remedy; a retry
    // only helps when nothing explains it.
    const action = current.stale ? 'retry' : current.issues.length ? 'issues' : !current.available ? 'retry' : current.historyIncomplete ? 'diagnostics' : '';
    const actionLabel = { retry: 'Retry', issues: 'Review issues', diagnostics: 'Inspect monitoring' }[action] || '';
    paint('monitoring-notice', html`<div class="monitoring-notice${warning ? ' warning' : ''}" role="status"><svg class="icon" aria-hidden="true"><use href="#i-${warning ? 'alert' : 'activity'}"/></svg><div><strong>${title}</strong><p>${current.stale ? 'Showing last-known data. Refresh before relying on current coverage.' : current.issues.length ? current.issues.slice(0, 2).map(item => item.title).join(' · ') : current.available ? 'Observations describe recorded activity, not a guarantee of protection.' : 'The daemon has not provided a current per-session report.'}</p></div><button type="button" class="link-btn" data-monitoring-action="${action || 'issues'}"${action ? '' : ' hidden'}>${actionLabel || 'Review issues'}</button></div>`);
    element('monitoring-issues').hidden = !current.issues.length || !issuesOpen;
    paint('monitoring-issue-list', current.issues.map(item => html`<li><strong>${item.title}</strong><p>${item.detail || ''}</p>${raw(item.kind === 'uninspected_egress' ? '<button type="button" class="link-btn" data-monitoring-action="traffic">Review machine-wide traffic</button>' : '<button type="button" class="link-btn" data-monitoring-action="diagnostics">Inspect monitoring</button>')}</li>`).join(''));
    const notes = element('monitoring-notes');
    if (notes) {
      notes.hidden = current.notes.length === 0;
      paint('monitoring-note-list', current.notes.map(item => html`<li><strong>${item.title}</strong><p>${item.detail || ''}</p>${raw(item.kind === 'uninspected_egress' ? '<button type="button" class="link-btn" data-action="open-uninspected">Review endpoints</button>' : '<button type="button" class="link-btn" data-monitoring-action="diagnostics">Inspect monitoring</button>')}</li>`).join(''));
    }
    const summaryEl = element('monitoring-summary');
    if (summaryEl) {
      summaryEl.hidden = !current.available;
      if (current.available) {
        paint('monitoring-summary', monitoringSummaryHTML(current));
        if (typeof applyInlineMetrics === 'function' && summaryEl.querySelectorAll) applyInlineMetrics(summaryEl);
      }
    }
    element('monitoring-count').textContent = `Linked sessions · ${current.linkedCount}${current.stale ? ' · last known' : ''}`;
    paint('monitoring-sessions', current.linked.map(item => monitoringRowHTML(item, selected, current.stale)).join('') || html`<p class="monitoring-muted">${query ? 'No linked sessions match your search.' : 'No running session has been linked yet.'}</p>`);
    element('monitoring-other-count').textContent = `Other detections · ${current.unlinkedCount} not linked`;
    paint('monitoring-other-list',current.unlinked.map(item => monitoringRowHTML(item, selected, current.stale)).join('') || '<p class="monitoring-muted">No other detections match.</p>');
    element('monitoring-other').hidden = current.unlinkedCount === 0;
    element('monitoring-truncated').hidden = !current.truncated;
    paint('monitoring-detail', monitoringDetailHTML(row, current));
  }
  root?.addEventListener('input', event => {
    if (event.target.id !== 'monitoring-search') return;
    query = event.target.value;
    render();
  });
  root?.addEventListener('click', event => {
    const button = event.target.closest('button');
    if (!button || !root.contains(button)) return;
    if (button.dataset.monitoringKey) {
      selected = button.dataset.monitoringKey;
      rendered.delete('monitoring-detail');
      element('monitoring-detail')?.querySelectorAll('details').forEach(details => { details.open = false; });
      render();
      if (window.matchMedia('(max-width: 800px)').matches) {
        const sidebar = document.querySelector('.sidebar');
        const inset = sidebar && getComputedStyle(sidebar).position === 'sticky' ? sidebar.getBoundingClientRect().height : 0;
        window.scrollTo({ top: Math.max(0, element('monitoring-detail').getBoundingClientRect().top + window.scrollY - inset - 16), behavior: 'auto' });
      }
    }
    const action = button.dataset.monitoringAction;
    if (action === 'retry') retry();
    if (action === 'issues') {
      const details = element('monitoring-issues');
      issuesOpen = !issuesOpen;
      details.hidden = !issuesOpen;
      details.open = issuesOpen;
      if (issuesOpen) details.querySelector('summary').focus();
    }
    if (action === 'traffic') openTraffic();
    if (action === 'diagnostics') openDiagnostics?.();
    if (action === 'open') {
      const latest = monitoringModel(data(), query, health());
      const row = monitoringSelection(latest, selected);
      if (row?.id && !latest.stale) openSession(row.id);
    }
  });
  return { render };
}
