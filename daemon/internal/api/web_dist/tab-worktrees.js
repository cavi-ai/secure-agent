// Worktrees tab: every git worktree the daemon found, sorted into lanes by
// what removing it would cost, then grouped by repository. The report comes
// from GET /worktrees when the view opens, on Reload (the daemon's saved scan)
// and on Rescan (a new scan). Remove and Prune post /worktrees/remove, which
// inspects the worktree again, refuses anything but a fresh remove and
// answers with the outcome.

// Lanes, in page order. The daemon's verdict decides the lane: remove and
// prune are safe, review is check, keep splits on whether a reason keeps the
// folder (local work) or only informs (not merged yet); a live agent session
// wins over all of them.
const WORKTREE_LANES = [
  { key: 'safe', title: 'Safe to remove', icon: 'shield',
    description: 'Merged, or every commit on a remote and idle. Each folder is checked again before it is deleted.' },
  { key: 'work', title: 'Has local work', icon: 'alert',
    description: 'Removing these loses uncommitted, untracked or unreachable work.' },
  { key: 'check', title: 'Check first', icon: 'alert',
    description: 'Git keeps the commits, but something in the folder needs a look. Removing moves it to the Trash.' },
  { key: 'open', title: 'Not merged yet', icon: 'branch',
    description: 'Git loses nothing, but the branch is still open or was active in the last day.' },
  { key: 'active', title: 'In use', icon: 'activity',
    description: 'An agent is working in these folders.' },
];

function worktreeLane(w) {
  if (w.in_use) return 'active';
  if (w.state === 'remove' || w.state === 'prune') return 'safe';
  if (w.state === 'review') return 'check';
  return (w.reason_kinds || []).includes('keep') ? 'work' : 'open';
}

// Lane counts preserve the searches and stale filter; the stale count
// preserves the selected lane. All counts both filters cleared.
function worktreeLaneCounts(rep, filter, term) {
  const f = filter || {};
  const out = { all: 0, stale: 0 };
  for (const lane of WORKTREE_LANES) out[lane.key] = 0;
  for (const repo of (rep && rep.repos) || []) {
    for (const w of repo.worktrees || []) {
      if (w.state === 'main' || !worktreeMatches(w, repo, f.q)
        || !matchesSearch(term, w.branch, w.path, repo.path, w.state, w.reasons)) continue;
      const lane = worktreeLane(w);
      out.all++;
      if (!f.stale || w.stale) out[lane]++;
      if (w.stale && (!f.state || lane === f.state)) out.stale++;
    }
  }
  return out;
}

function nextWorktreeFilter(filter, state) {
  return { ...filter, state: filter.state === state ? '' : state,
    stale: state ? !!filter.stale : false };
}

// worktreeMatches: the search box keeps rows whose branch, path or
// repository contains the text, ignoring case.
function worktreeMatches(w, repo, q) {
  const needle = String(q || '').trim().toLowerCase();
  if (!needle) return true;
  return [w.branch, w.path, repo && repo.path].some(s => String(s || '').toLowerCase().includes(needle));
}

// worktreeGroups: repositories with the rows the filter keeps, biggest
// first (the list is where disk comes back). filter.state is '' (all) or a
// lane key; filter.stale keeps stale rows only; filter.q is the search text.
// term is the header search box's text (lowercased): a row stays only if its
// branch, path, repository, state or reasons contain it.
function worktreeGroups(rep, filter, term) {
  const f = filter || {};
  const groups = [];
  for (const repo of (rep && rep.repos) || []) {
    const rows = (repo.worktrees || []).filter(w => w.state !== 'main'
      && (!f.state || worktreeLane(w) === f.state) && (!f.stale || w.stale) && worktreeMatches(w, repo, f.q)
      && matchesSearch(term, w.branch, w.path, repo.path, w.state, w.reasons));
    if (rows.length) groups.push({ repo, rows });
  }
  // A repository that could not be read (moved, deleted) comes first: its
  // folders need a decision. Then the biggest.
  return groups.sort((a, b) => (b.repo.error ? 1 : 0) - (a.repo.error ? 1 : 0)
    || (Number(b.repo.size_bytes) || 0) - (Number(a.repo.size_bytes) || 0));
}

// fmtDisk: fmtRSS up to GB, then TB (volumes are terabytes).
function fmtDisk(n) {
  n = Number(n);
  if (n >= 1099511627776) return (n / 1099511627776).toFixed(1) + ' TB';
  return fmtRSS(n) || '0 B';
}

// worktreeDiskHTML: the volumes holding the repositories (used share as a
// bar) and what worktrees occupy. Removable and reclaimed space are the
// tiles above (reclaimTilesHTML).
function worktreeDiskHTML(rep) {
  if (!rep) return '';
  const s = rep.summary || {};
  const vols = (rep.volumes || []).map(v => {
    const total = Number(v.total_bytes) || 0;
    const used = total ? Math.min(100, Math.round((1 - (Number(v.free_bytes) || 0) / total) * 100)) : 0;
    return html`<div class="wt-vol"><span class="wt-vol-name">${v.mount}</span>
      <span class="wt-vol-bar" aria-hidden="true"><i class="wt-vol-used" data-w="${used}"></i></span>
      <span class="wt-vol-free">${fmtDisk(v.free_bytes)} free of ${fmtDisk(total)}</span></div>`;
  }).join('');
  const measuring = rep.sizing ? ' <span class="wt-measuring">measuring…</span>' : '';
  return html`${raw(vols)}
    <div class="wt-disk-stats">
      <span><b>Worktrees</b> ${fmtDisk(s.size_bytes)}${raw(measuring)}</span>
    </div>`;
}

// ---------- reclaimed space: tiles, daily chart, history ----------
// The ledger (GET /cleanup/ledger?days=30) books every cleanup with the
// bytes it gave back; moves to the Trash are recorded separately. The
// ledger does not measure current Trash contents or observe it being emptied.

const RECLAIM_DAYS = 30;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// localDayKey: YYYY-MM-DD of a timestamp in this browser's time zone (the
// daemon's daily series uses the same machine's zone).
function localDayKey(ts) {
  const d = ts instanceof Date ? ts : new Date(ts);
  if (!isFinite(d.getTime())) return '';
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

// fmtDayKey: "Sep 25" from YYYY-MM-DD, parsed by hand (Date.parse reads a
// bare date as UTC); "Today" and "Yesterday" relative to todayKey.
function fmtDayKey(key, todayKey, withWeekday) {
  const [y, m, d] = String(key || '').split('-').map(Number);
  if (!y || !m || !d) return String(key || '');
  if (todayKey && key === todayKey) return 'Today';
  const date = new Date(y, m - 1, d);
  if (todayKey) {
    const [ty, tm, td] = todayKey.split('-').map(Number);
    const yesterday = new Date(ty, tm - 1, td - 1);
    if (localDayKey(yesterday) === key) return 'Yesterday';
  }
  const label = `${MONTHS[m - 1]} ${d}`;
  return withWeekday ? `${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][date.getDay()]}, ${label}` : label;
}

// niceBytesCeil: the axis top for max bytes: 1, 2 or 5 × a power of ten in
// the unit fmtDisk would print max in.
function niceBytesCeil(max) {
  max = Number(max) || 0;
  if (max <= 0) return 0;
  let unit = 1;
  while (max / unit >= 1024 && unit < 1099511627776) unit *= 1024;
  const v = max / unit;
  const mag = Math.pow(10, Math.floor(Math.log10(v)));
  const f = v / mag;
  const nice = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
  return nice * mag * unit;
}

// removableEverywhere: every removable row of every readable repository
// with no removal running, and their bytes.
function removableEverywhere(rep) {
  const rows = [];
  for (const repo of (rep && rep.repos) || []) {
    if (repo.error) continue;
    for (const w of removableRows(repo, rep.removals)) rows.push({ w, repo });
  }
  return { rows, bytes: rows.reduce((n, r) => n + (Number(r.w.size_bytes) || 0), 0) };
}

// reclaimTilesHTML: what the charted days freed, what recorded cleanups
// freed, what Remove can free now, and recorded moves to the Trash. Before
// the ledger loads the report's totals stand in; with neither, the recorded
// tiles read unavailable rather than zero. Remove all lives on the safe lane.
function reclaimTilesHTML(rep, ledger) {
  const totals = (ledger && ledger.totals) || (rep && rep.reclaimed) || null;
  const t = totals || {};
  const daily = (ledger && ledger.daily) || null;
  const freed = daily ? daily.reduce((n, d) => n + (Number(d.bytes) || 0), 0) : Number(t.bytes_30d) || 0;
  const freedCount = daily ? daily.reduce((n, d) => n + (Number(d.count) || 0), 0) : Number(t.count_30d) || 0;
  const known = !!(daily || totals);
  const unavailable = 'cleanup history unavailable';
  const rm = removableEverywhere(rep);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const tile = (cls, label, value, hint) => html`<div class="rc-tile ${cls}">
      <span class="rc-tile-label">${label}</span>
      <span class="rc-tile-value">${value}</span>
      <span class="rc-tile-hint">${hint}</span>
    </div>`;
  return tile('rc-freed', `Freed · last ${daily ? daily.length : RECLAIM_DAYS} days`, known ? fmtDisk(freed) : '—', known ? plural(freedCount, 'cleanup', 'cleanups') : unavailable)
    + tile('rc-alltime', 'Freed · recorded', totals ? fmtDisk(t.bytes) : '—', totals ? plural(Number(t.count) || 0, 'cleanup', 'cleanups') : unavailable)
    + tile('rc-removable', 'Removable now', fmtDisk(rm.bytes), plural(rm.rows.length, 'worktree', 'worktrees') + (rep && rep.sizing ? ' · measuring…' : ''))
    + tile('rc-trash', 'Moved to the Trash', totals ? fmtDisk(t.trashed_bytes) : '—', (totals ? plural(Number(t.trashed_count) || 0, 'recorded cleanup', 'recorded cleanups') : unavailable) + ' · current Trash size is not measured');
}

// reclaimDayText: a day's numbers as the column label and tooltip read
// them: freed with its cleanups, then what went to the Trash.
function reclaimDayText(bytes, count, trashBytes, trashCount) {
  const n = (v, one, many) => `${v} ${v === 1 ? one : many}`;
  const lines = [`${fmtDisk(bytes)} freed by ${n(Number(count) || 0, 'cleanup', 'cleanups')}`];
  if (Number(trashBytes) || Number(trashCount)) lines.push(`${fmtDisk(trashBytes)} moved to the Trash by ${n(Number(trashCount) || 0, 'cleanup', 'cleanups')}`);
  return lines;
}

// reclaimChartHTML: one column per day of the daily series on one byte
// axis: bytes freed at the base, bytes moved to the Trash stacked on top.
// A day with cleanups is a button that opens the history at that day; its
// numbers ride in data attributes for the tooltip and in its label.
function reclaimChartHTML(daily, todayKey) {
  if (!daily || !daily.length) return '';
  const total = d => (Number(d.bytes) || 0) + (Number(d.trashed_bytes) || 0);
  const top = niceBytesCeil(Math.max(...daily.map(total)));
  const cols = daily.map(d => {
    const sum = total(d);
    const count = Number(d.count) || 0;
    const trashCount = Number(d.trashed_count) || 0;
    if (!sum && !count && !trashCount) return '<span class="rc-col" aria-hidden="true"></span>';
    const freedPct = sum ? Math.round((Number(d.bytes) || 0) / sum * 100) : 0;
    const label = `${fmtDayKey(d.day, todayKey)}: ${reclaimDayText(d.bytes, count, d.trashed_bytes, trashCount).join(', ')}`;
    return html`<button type="button" class="rc-col" data-action="reclaim-day" data-day="${d.day}"
        data-freed="${Number(d.bytes) || 0}" data-count="${count}" data-trash="${Number(d.trashed_bytes) || 0}" data-trash-count="${trashCount}" aria-label="${label}">
        <span class="rc-stack${sum ? ' rc-some' : ''}" data-h="${top ? Math.round(sum / top * 1000) / 10 : 0}">
          ${d.trashed_bytes ? raw(html`<i class="rc-seg rc-seg-trash" data-h="${100 - freedPct}"></i>`) : ''}
          ${d.bytes ? raw(html`<i class="rc-seg rc-seg-freed" data-h="${freedPct}"></i>`) : ''}
        </span>
      </button>`;
  }).join('');
  const mid = Math.floor(daily.length / 2);
  const empty = top ? '' : html`<span class="rc-empty">Nothing reclaimed in the last ${daily.length} days</span>`;
  return html`<div class="rc-chart-head">
      <span class="rc-chart-title">Reclaimed per day</span>
      <span class="rc-legend"><span class="rc-key rc-key-freed"></span>Freed<span class="rc-key rc-key-trash"></span>Moved to the Trash</span>
    </div>
    <div class="rc-chart" role="group" aria-label="Space reclaimed per day, last ${daily.length} days">
      <div class="rc-yaxis" aria-hidden="true"><span>${top ? fmtDisk(top) : ''}</span><span>${top ? fmtDisk(top / 2) : ''}</span><span>0</span></div>
      <div class="rc-plot">
        <div class="rc-grid" aria-hidden="true"><i></i><i></i><i></i></div>
        <div class="rc-cols">${raw(cols)}</div>
        ${raw(empty)}
      </div>
      <div class="rc-xaxis" aria-hidden="true"><span>${fmtDayKey(daily[0].day)}</span><span>${fmtDayKey(daily[mid].day)}</span><span>${fmtDayKey(daily[daily.length - 1].day, todayKey)}</span></div>
    </div>`;
}

// History kinds: filter chips over the ledger's actions.
const CLEANUP_KINDS = [['removed', 'Removed'], ['trash', 'Moved to Trash'], ['clean', 'Cleaned'], ['prune', 'Pruned'], ['ask', 'Agent answers']];

function cleanupKind(action) {
  const a = String(action || '');
  if (a === 'worktree-remove') return 'removed';
  if (a === 'worktree-prune') return 'prune';
  if (a.startsWith('trash:')) return 'trash';
  if (a.startsWith('clean:')) return 'clean';
  if (a.startsWith('ask:')) return 'ask';
  return 'other';
}

function cleanupEntryTitle(e) {
  const a = String(e.action || '');
  const rest = a.slice(a.indexOf(':') + 1);
  switch (cleanupKind(a)) {
    case 'removed': return 'Removed worktree';
    case 'prune': return 'Pruned a missing worktree';
    case 'trash': return rest === 'orphan-worktree' ? 'Moved an orphan folder to the Trash' : `Moved ${clutterKindLabel(rest)} to the Trash`;
    case 'clean': return `Ran ${e.detail || rest + ' clean'}`;
    case 'ask': return `Agent answered: ${rest}`;
    default: return a;
  }
}

// cleanupHistoryHTML: the ledger newest first, grouped by local day with
// each day's bytes; filter.kind keeps one kind, filter.day one day.
function cleanupHistoryHTML(ledger, filter, nowMs) {
  const f = filter || {};
  const all = (ledger && ledger.entries) || [];
  const todayKey = localDayKey(new Date(nowMs || Date.now()));
  const entries = all.filter(e => (!f.kind || cleanupKind(e.action) === f.kind) && (!f.day || localDayKey(e.ts) === f.day));
  const trashed = e => cleanupKind(e.action) === 'trash';
  const freed = entries.reduce((n, e) => n + (trashed(e) ? 0 : Number(e.bytes) || 0), 0);
  const toTrash = entries.reduce((n, e) => n + (trashed(e) ? Number(e.bytes) || 0 : 0), 0);
  const chip = (kind, label) => html`<button type="button" class="wt-pill${(f.kind || '') === kind ? ' on' : ''}" data-action="history-kind" data-kind="${kind}" aria-pressed="${(f.kind || '') === kind}">${label}</button>`;
  const chips = chip('', 'All') + CLEANUP_KINDS.map(([k, l]) => chip(k, l)).join('')
    + (f.day ? html`<button type="button" class="wt-pill on hx-day-chip" data-action="history-day" data-day="" aria-label="Show every day">${fmtDayKey(f.day, todayKey, true)} ×</button>` : '');
  const summary = `${entries.length} entr${entries.length === 1 ? 'y' : 'ies'} · ${fmtDisk(freed)} freed`
    + (toTrash ? ` · ${fmtDisk(toTrash)} moved to the Trash` : '');
  const days = [];
  for (const e of entries) {
    const key = localDayKey(e.ts);
    if (!days.length || days[days.length - 1].key !== key) days.push({ key, entries: [], bytes: 0 });
    const day = days[days.length - 1];
    day.entries.push(e);
    if (!trashed(e)) day.bytes += Number(e.bytes) || 0;
  }
  const entryHTML = e => {
    const kind = cleanupKind(e.action);
    const at = new Date(e.ts);
    const repoName = e.repo ? String(e.repo).replace(/\/$/, '').split('/').pop() : '';
    const where = e.repo ? `${worktreePathLabel(e.path, e.repo)} · ${repoName}` : String(e.path || '');
    return html`<li class="hx-entry hx-${kind}">
        <div class="hx-main">
          <span class="hx-title">${cleanupEntryTitle(e)}</span>
          <span class="hx-bytes">${e.bytes ? fmtDisk(e.bytes) : ''}</span>
          <time class="hx-time" datetime="${e.ts}">${isFinite(at.getTime()) ? fmtDayClock(at).split(' ').slice(1).join(' ') : ''}</time>
        </div>
        <div class="hx-path" title="${e.path}">${where}</div>
        ${e.detail && kind !== 'clean' ? raw(html`<p class="hx-detail">${e.detail}</p>`) : ''}
      </li>`;
  };
  const body = days.length
    ? days.map(d => html`<section class="hx-day">
        <div class="hx-day-head"><span>${fmtDayKey(d.key, todayKey, true)}</span><span class="hx-day-bytes">${d.bytes ? fmtDisk(d.bytes) + ' freed' : ''}</span></div>
        <ul class="hx-list">${raw(d.entries.map(entryHTML).join(''))}</ul>
      </section>`).join('')
    : html`<div class="empty"><svg class="icon"><use href="#i-history"/></svg><span>${all.length ? 'Nothing matches this filter.' : 'No cleanups yet. Removing a worktree or clearing clutter books it here.'}</span></div>`;
  const capped = ledger && ledger.limit && all.length >= ledger.limit
    ? html`<p class="hx-note">Showing the newest ${all.length} entries.</p>` : '';
  return html`<div class="hx">
      <div class="harness-pills hx-chips" role="group" aria-label="Filter the history">${raw(chips)}</div>
      <p class="hx-summary">${summary}</p>
      ${raw(body)}
      ${raw(capped)}
    </div>`;
}

// ---------- removal progress (toast) ----------
// The share of a removal done when each phase begins; the delete itself
// has no progress of its own.
const REMOVAL_PHASE_DONE = { waiting: 0.05, checking: 0.15, measuring: 0.3, deleting: 0.5 };

// fmtElapsed: "4s", "1m 12s".
function fmtElapsed(ms) {
  const s = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`;
}

// removalToastModel: the removals of one group as the toast shows them.
// labels maps a path to its branch as the row showed it.
function removalToastModel(paths, removals, labels) {
  const items = (paths || []).map(p => {
    const r = (removals || {})[p] || { path: p, state: 'running' };
    return {
      path: p, label: (labels || {})[p] || r.branch || String(p).split('/').filter(Boolean).pop() || String(p),
      state: r.state || 'running', phase: r.phase || '', step: r.step || 'starting',
      since: r.step_at || r.started_at || '', bytes: Number(r.bytes) || 0, files: Number(r.files) || 0,
      error: r.error || '', rowState: r.row_state || '', reasons: r.reasons || [],
    };
  });
  let removed = 0, failed = 0, unknown = 0, bytes = 0, progress = 0;
  for (const it of items) {
    if (it.state === 'removed') { removed++; bytes += it.bytes; progress += 1; }
    else if (it.state === 'failed') { failed++; progress += 1; }
    else if (it.state === 'unknown') { unknown++; progress += 1; }
    else progress += REMOVAL_PHASE_DONE[it.phase] || 0;
  }
  const total = items.length;
  return { items, total, removed, failed, unknown, running: total - removed - failed - unknown, bytes,
    percent: total ? Math.round(progress / total * 100) : 0 };
}

// removalSizeText: "1.5 GB · 184,203 files" once measured.
function removalSizeText(bytes, files) {
  return [bytes ? fmtDisk(bytes) : '', files ? `${Number(files).toLocaleString('en-US')} files` : ''].filter(Boolean).join(' · ');
}

// removalToastHTML: the progress toast: a title, one bar for the group,
// the running removals with their phase, size and time in it, and what
// failed. Finished, it names what was reclaimed and links the history.
function removalToastHTML(m) {
  const done = m.running === 0;
  const first = m.items[0] || {};
  let title;
  if (!done) title = m.total === 1 ? `Removing ${first.label}` : `Removing ${m.total} worktrees`;
  else if (m.total === 1 && m.removed) title = `Removed ${first.label}`;
  else if (m.total === 1 && m.unknown) title = `Removal outcome unknown for ${first.label}`;
  else if (m.total === 1) title = `Not removed: ${first.label}`;
  else title = `Removed ${m.removed} of ${m.total} worktrees`;
  // A single running removal's phase and size are its item line.
  const sub = done
    ? [m.bytes ? `${fmtDisk(m.bytes)} reclaimed` : '', m.failed && m.total > 1 ? `${m.failed} not removed` : '',
      m.unknown && m.total > 1 ? `${m.unknown} unknown` : ''].filter(Boolean).join(' · ')
    : [m.total === 1 ? '' : `${m.removed + m.failed} of ${m.total} done`, m.unknown ? `${m.unknown} unknown` : '',
      m.total > 1 && m.bytes ? `${fmtDisk(m.bytes)} reclaimed so far` : '',
      m.external ? 'as of the last read; Reload shows the outcome' : ''].filter(Boolean).join(' · ');
  const shown = m.items.filter(it => it.state !== 'removed').sort((a, b) => (a.state === 'running' ? 0 : 1) - (b.state === 'running' ? 0 : 1));
  const cap = 4;
  const itemHTML = it => {
    if (it.state === 'unknown') {
      return html`<li class="rt-item"><span class="rt-label">${it.label}</span><span class="rt-step">Reload to check the outcome.</span></li>`;
    }
    if (it.state === 'failed') {
      const why = it.rowState ? `now ${it.rowState}${it.reasons.length ? ' — ' + it.reasons.join('; ') : ''}` : it.error;
      return html`<li class="rt-item rt-failed"><span class="rt-label">${it.label}</span><span class="rt-step">${why || 'failed'}</span></li>`;
    }
    const size = removalSizeText(it.bytes, it.files);
    return html`<li class="rt-item rt-running rt-${it.phase || 'starting'}">
        <span class="rt-label">${it.label}</span>
        <span class="rt-step">${it.step}${size ? ` · ${size}` : ''}</span>
        <span class="rt-elapsed" data-since="${it.since}"></span>
      </li>`;
  };
  const more = shown.length > cap ? html`<li class="rt-more">and ${shown.length - cap} more</li>` : '';
  const state = done ? (m.unknown ? 'partial' : m.failed ? (m.removed ? 'partial' : 'failed') : 'done') : 'running';
  return html`<div class="rt-head">
      <p class="rt-title" role="status">${title}</p>
      <button type="button" class="btn btn-icon rt-close" data-action="removal-toast-close" title="${done ? 'Close' : 'Hide — the rows keep the progress'}" aria-label="Close"><svg class="icon"><use href="#i-close"/></svg></button>
    </div>
    ${sub ? raw(html`<p class="rt-sub">${sub}</p>`) : ''}
    <span class="rt-bar rt-bar-${state}" role="progressbar" aria-label="Removal progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${m.percent}"><i data-w="${m.percent}"></i></span>
    ${shown.length ? raw(html`<ul class="rt-items">${raw(shown.slice(0, cap).map(itemHTML).join(''))}${raw(more)}</ul>`) : ''}
    ${done ? raw('<button type="button" class="link-btn rt-history" data-action="worktrees-history">View cleanup history</button>') : ''}`;
}

// worktreeSizeLabel: a row's measured size; a walk that hit its bound reads
// as a lower bound.
function worktreeSizeLabel(w) {
  if (!w.size_bytes) return '';
  return (w.size_partial ? '≥' : '') + fmtDisk(w.size_bytes);
}

// worktreePathLabel: a worktree inside its repository reads relative to it.
function worktreePathLabel(path, repoPath) {
  const prefix = String(repoPath || '').replace(/\/$/, '') + '/';
  return String(path || '').startsWith(prefix) ? String(path).slice(prefix.length) : String(path || '');
}

function worktreeIdleLabel(w) {
  if (!w.last_activity) return '—';
  return w.idle_days === 0 ? 'today' : `${w.idle_days}d idle`;
}

// worktreeNoteHTML: the local advisor's note, shown under the reasons. It
// is advice only; the state and the buttons never depend on it. With a path
// it ends in Discuss, which carries the question to the Agent tab.
function worktreeNoteHTML(note, path) {
  if (!note) return '';
  const discuss = path ? html` ${raw(worktreeDiscussHTML(path))}` : '';
  return html`<p class="wt-advice"><b>Saved opinion: ${note.assessment || ''}</b> · ${note.rationale || ''}${raw(discuss)}</p>`;
}

// Advice never grants or blocks removal. Compare structured verdicts only;
// saved prose can describe a different scan and cannot detect a live session.
function worktreeAdviceConflict(w, repo, note) {
  if (!note || !['keep', 'review', 'remove'].includes(note.assessment)) return false;
  const safe = w.state === 'remove' && !repo.error && !worktreeTrashBlock(w);
  return note.assessment === 'remove' ? !safe : safe;
}

// worktreeDiscussHTML: the link that asks the Agent tab about one worktree.
function worktreeDiscussHTML(path) {
  return html`<button type="button" class="link-btn" data-action="worktree-discuss" data-path="${path}">Discuss</button>`;
}

// worktreeAgentChipHTML: the warning on a row an agent is working in.
function worktreeAgentChipHTML(w) {
  if (!w.in_use) return '';
  const who = w.active_agent || 'agent';
  return html`<span class="wt-agent-live" title="${who} is working in this folder; removing it breaks that session">${who} working here</span>`;
}

const WORKTREE_REASON_KINDS = new Set(['keep', 'agent', 'review', 'safe', 'info']);

// worktreeHeadline: the collapsed row's one line — a live session, else the
// selection block, else the first reason that is not a submodule aggregate —
// with its tone (the daemon's reason kind: keep and review warn, safe is
// green, info is plain) and how many other keep or review reasons the fold
// holds.
function worktreeHeadline(w, block) {
  const reasons = w.reasons || [];
  const kinds = w.reason_kinds || [];
  const concerns = reasons.filter((r, i) => kinds[i] === 'keep' || kinds[i] === 'review').length;
  if (w.in_use) return { text: `${w.active_agent || 'Agent'} session active`, tone: 'agent', more: concerns };
  if (block) return { text: block, tone: 'keep', more: Math.max(0, concerns - (reasons.includes(block) ? 1 : 0)) };
  const i = reasons.findIndex(r => !r.startsWith('submodule '));
  if (i < 0) return { text: 'Open to inspect contents', tone: 'info', more: concerns };
  const tone = WORKTREE_REASON_KINDS.has(kinds[i]) ? kinds[i] : 'info';
  const concern = tone === 'keep' || tone === 'review';
  return { text: reasons[i], tone, more: Math.max(0, concerns - (concern ? 1 : 0)) };
}

// worktreeReasonsHTML: the row's reasons as tags toned by the daemon's
// reason_kinds; the agent chip in the header stands for the agent reason.
function worktreeReasonsHTML(w, headline = '') {
  const kinds = w.reason_kinds || [];
  const seen = new Set([headline]);
  const items = (w.reasons || []).map((text, i) => ({ text, kind: WORKTREE_REASON_KINDS.has(kinds[i]) ? kinds[i] : '' }))
    .filter(it => {
      if (seen.has(it.text) || (it.kind === 'agent' && w.in_use)) return false;
      seen.add(it.text);
      // The explicit submodule check below already carries this aggregate.
      return !(Number(w.submodules) > 0 && /^\d+ submodules? with every commit on a remote$/.test(it.text));
    });
  if (!items.length) return '';
  return html`<ul class="wt-reasons wt-reason-tags" role="list">${items.map(it =>
    raw(html`<li class="wt-reason${it.kind ? ' wt-reason-' + it.kind : ''}">${it.text}</li>`))}</ul>`;
}

// worktreeTrashBlock: why a keep or review row cannot be moved to the Trash
// from the console, or ''. The daemon refuses the same rows again.
function worktreeTrashBlock(w) {
  if (w.error) return `could not inspect: ${w.error}`;
  if (w.git_operation) return `a git ${w.git_operation} is in progress; finish or abort it first`;
  if ((w.submodule_local || []).length) return w.submodule_local.join('; ');
  if (w.in_use) return w.active_agent ? `${w.active_agent} is working here` : 'an agent session is live here';
  if (w.locked) return 'it is locked; unlock it first';
  if (w.loose_commits > 0) return 'detached HEAD has commits on no branch; create a branch first';
  if (w.conflicts > 0) return 'a merge or rebase has unresolved conflicts; finish or abort it first';
  if (w.partly_staged > 0) return `${w.partly_staged === 1 ? '1 file has' : w.partly_staged + ' files have'} staged changes that differ from the working copy; commit or unstage them first`;
  return '';
}

// Selection never changes a checker verdict. Both routes retain the same
// blockers, and reviewed Trash needs the facts the daemon checks again.
function worktreeSelectionBlock(w, repo, removal, ask) {
  if (repo.error) return `could not inspect repository: ${repo.error}`;
  if (w.orphan || !['remove', 'review', 'keep'].includes(w.state)) return 'this row cannot be marked for removal';
  if (removal && removal.state === 'running') return 'removal is already running';
  if (removal?.state === 'unknown' && !removal.superseded) return 'Reload to check the removal outcome';
  if (w.verdict_needs_rescan) return 'Rescan to refresh the worktree inspection';
  if (ask && ask.status === 'running') return 'waiting for the owning agent to finish';
  const block = worktreeTrashBlock(w);
  if (block) return block;
  if (w.state !== 'remove' && (!w.head || !Array.isArray(w.reasons) || !w.reasons.length)) return 'inspection details are missing; rescan first';
  return '';
}

function worktreeSelectionApproval(w, repo, rep) {
  if (worktreeSelectionBlock(w, repo, (rep.removals || {})[w.path], (rep.asks || {})[w.path])) return null;
  // Sizes and advisor notes may arrive later without changing approval.
  // Keep the property order stable for exact comparisons after a refresh.
  return Object.freeze({ path: w.path, repo: repo.path, head: w.head || '', state: w.state,
    removal_identity: w.removal_identity || '',
    can_remove_reviewed: w.can_remove_reviewed === true,
    branch: w.branch || '', detached: !!w.detached, reasons: Object.freeze([...(w.reasons || [])]),
    error: w.error || '', git_operation: w.git_operation || '', submodules: Number(w.submodules) || 0,
    submodule_local: Object.freeze([...(w.submodule_local || [])]),
    in_use: !!w.in_use, active_agent: w.active_agent || '', locked: !!w.locked,
    loose_commits: Number(w.loose_commits) || 0, conflicts: Number(w.conflicts) || 0,
    partly_staged: Number(w.partly_staged) || 0, changed: Number(w.changed) || 0,
    untracked: Number(w.untracked) || 0, ignored: Number(w.ignored) || 0,
    last_activity: w.last_activity || '', idle_days: w.idle_days == null ? null : w.idle_days });
}

function worktreeDeletesPermanently(w) {
  return w.state === 'remove' || w.can_remove_reviewed === true;
}

function worktreeSelectHTML(w, repo, removal, ask, state = {}) {
  const ineligible = w.orphan || !['remove', 'review', 'keep'].includes(w.state);
  const block = ineligible ? '' : worktreeSelectionBlock(w, repo, removal, ask);
  if (ineligible || block) {
    const reason = w.orphan ? 'Orphan folder — manage in its row actions'
      : !['remove', 'review', 'keep'].includes(w.state) ? 'Not eligible for batch removal'
      : block;
    return html`<label class="wt-checkbox wt-checkbox-disabled" title="${reason}"><input type="checkbox" class="wt-select-disabled" disabled aria-label="Not eligible: ${reason}"></label>`;
  }
  const marked = !!(state.selected && state.selected.has(w.path));
  return html`<label class="wt-checkbox"><input type="checkbox" class="wt-select" data-action="worktree-select" data-path="${w.path}" aria-label="Select ${w.branch || w.path.split('/').pop()} for removal"${marked ? ' checked' : ''}${state.selectionBusy ? ' disabled' : ''}></label>`;
}

function worktreeSelectionSize(rows) {
  const known = rows.filter(w => Number(w.size_bytes) > 0);
  const bytes = known.reduce((sum, w) => sum + Number(w.size_bytes), 0);
  const unknown = rows.length - known.length;
  const partial = known.some(w => w.size_partial);
  if (!known.length) return 'size unknown';
  return `${partial || unknown ? 'at least ' : 'estimated '}${fmtDisk(bytes)}${partial ? ' (partial measurement)' : ''}`
    + (unknown ? `; ${unknown} size${unknown === 1 ? '' : 's'} unknown` : '');
}

function worktreeSelectionHTML(rep, state, groups) {
  const selected = state.selected || new Map();
  const pending = state.pendingRemovalSelections ? state.pendingRemovalSelections.size : 0;
  const visible = groups.flatMap(g => g.rows.map(w => ({ w, repo: g.repo })));
  const eligible = visible.filter(({ w, repo }) => !worktreeSelectionBlock(w, repo, (rep.removals || {})[w.path], (rep.asks || {})[w.path]));
  if (!selected.size && !eligible.length && !pending) return '';
  const rows = (rep.repos || []).flatMap(repo => (repo.worktrees || []).filter(w => selected.has(w.path)));
  const deletes = rows.filter(worktreeDeletesPermanently);
  const trashes = rows.filter(w => !worktreeDeletesPermanently(w));
  const hidden = selected.size - visible.filter(({ w }) => selected.has(w.path)).length;
  const disabled = state.selectionBusy ? ' disabled' : '';
  return html`<div class="wt-selection" role="group" aria-label="Worktree removal selection">
    <div class="wt-selection-summary" role="status"><strong>${selected.size} selected</strong>
      <span>${deletes.length ? 'Reclaim estimate: ' + worktreeSelectionSize(deletes).replace(/^estimated /, '') : 'Select worktrees to review their removal'}${trashes.length ? ` · ${trashes.length} to Trash (${worktreeSelectionSize(trashes)})` : ''}${hidden ? ` · ${hidden} hidden by filters` : ''}${pending ? ` · ${pending} pending removal${pending === 1 ? '' : 's'}` : ''}</span>
    </div>
    <p class="wt-selection-hint">${trashes.length ? 'Moving to Trash does not free disk space until it is emptied.' : 'Each worktree is inspected again before removal.'}</p>
    <div class="wt-selection-actions">
      <button type="button" class="btn btn-sm" data-action="worktrees-select-visible"${disabled || !eligible.length ? ' disabled' : ''}>Select shown${eligible.length ? ' ' + eligible.length : ''}</button>
      <button type="button" class="btn btn-sm" data-action="worktrees-clear-selection"${disabled || (!selected.size && !pending) ? ' disabled' : ''}${pending ? raw(' title="Clear marks and cancel restoring marks after failures; removals already started continue"') : ''}>Clear selection</button>
      <button type="button" class="btn btn-primary" data-action="worktrees-remove-selected"${disabled || !selected.size ? ' disabled' : ''}>Review ${selected.size || ''} removal${selected.size === 1 ? '' : 's'}</button>
    </div>
  </div>`;
}

function worktreeSelectionConfirm(rows) {
  const lines = [`Remove ${rows.length} selected worktree${rows.length === 1 ? '' : 's'}? ${worktreeSelectionSize(rows.map(r => r.size))}.`];
  for (const [state, title] of [['remove', 'Checked deletion'], ['trash', 'Move to Trash']]) {
    const group = rows.filter(r => (worktreeDeletesPermanently(r.approval) ? 'remove' : 'trash') === state);
    if (!group.length) continue;
    lines.push('', `${title} (${group.length}):`);
    for (const { approval: w, size } of group) {
      lines.push(`${w.branch || '(detached)'} — ${worktreeSelectionSize([size])}`, w.path, `Repository: ${w.repo}`,
        `Reasons: ${w.reasons.join('; ') || 'none reported'}`);
      if (state === 'trash' && w.last_activity && w.idle_days === 0) lines.push('Active in the last 24 hours; check that its work is no longer needed.');
    }
  }
  lines.push('', 'Checked deletion permanently deletes the folder, including ignored files; each worktree is checked again before deletion.',
    'Reviewed folders move to the Trash and are unregistered. Uncommitted changes, untracked and ignored files go with the folder.',
    'Branches and commits stay in git; stashes stay in git. Files in the Trash remain until it is emptied; putting them back does not register the worktree again. Moving to Trash does not free disk space until it is emptied.');
  return lines.join('\n');
}

function worktreeSelectionReviewHTML(rows) {
  const deletes = rows.filter(r => worktreeDeletesPermanently(r.approval));
  const trashes = rows.filter(r => !worktreeDeletesPermanently(r.approval));
  const group = (items, title, explanation) => !items.length ? '' : html`<section class="wt-confirm-group">
    <h4>${title}<span>${items.length}</span></h4><p>${explanation}</p>
    <ul>${items.map(({ approval: w, size }) => raw(html`<li><div><strong>${w.branch || '(detached)'}</strong><span>${worktreeSelectionSize([size])}</span></div>
      <code>${w.path}</code><p>${w.reasons.join('; ')}</p>
      ${Number(w.submodules) > 0 ? raw(html`<p>Includes ${Number(w.submodules)} inspected submodules. No local-only commits or stashes were found.</p>`) : ''}</li>`))}</ul>
    </section>`;
  return html`<div class="wt-confirm"><p class="wt-confirm-total"><strong>${rows.length} worktree${rows.length === 1 ? '' : 's'} selected</strong>${deletes.length ? raw(html`<span>Reclaim estimate: ${worktreeSelectionSize(deletes.map(r => r.size)).replace(/^estimated /, '')}</span>`) : ''}</p>
    ${raw(group(deletes, 'Checked deletion', 'Permanently deletes these folders, including ignored .tmp scratch files and build output. Branches and committed work stay in git. Each folder is checked again before deletion.'))}
    ${raw(group(trashes, 'Move to Trash', 'Moves these folders with their uncommitted, untracked and ignored files. This does not free disk space until Trash is emptied.'))}
    <p class="wt-confirm-note">Branches and commits stay in git. Files in Trash remain until it is emptied; putting them back does not register the worktree again.</p>
  </div>`;
}

// Checker reasons that name files living only in the folder.
const WORKTREE_LOCAL_REASON = /uncommitted change|untracked file|ignored files|scratch files|unresolved conflict/;

// worktreeTrashConfirm: the dialog before a keep or review row's folder goes
// to the Trash, built from the row alone.
function worktreeTrashConfirm(w) {
  const local = (w.reasons || []).filter(r => WORKTREE_LOCAL_REASON.test(r));
  const stays = w.branch ? `branch ${w.branch}, its commits and stashes` : 'its commits and stashes';
  return [
    `Move ${w.path} to the Trash and unregister the worktree?`,
    `Goes with it: ${local.length ? local.join('; ') : 'the folder and its ignored files'}`,
    `Stays in git: ${stays}.`,
    ...(w.last_activity && w.idle_days === 0 ? ['It was active in the last 24 hours; an agent may still be using it.'] : []),
    'Its files stay in the Trash until you empty it; putting them back does not register the worktree again.',
  ].join('\n');
}

// worktreeAskHTML: the latest request to the worktree's owning agent.
function worktreeAskHTML(ask) {
  if (!ask) return '';
  let text;
  if (ask.status === 'running') text = `waiting for ${ask.harness}'s answer as of the last read; Reload shows it`;
  else if (ask.status === 'answered' && ask.verdict !== 'none') {
    text = `${ask.verdict}${ask.detail ? ' — ' + ask.detail : ''}${ask.cost_usd ? ` (session $${Number(ask.cost_usd).toFixed(2)})` : ''}`;
  } else text = `${ask.status}${ask.detail ? ' — ' + ask.detail : ''}`;
  return html`<p class="wt-ask wt-ask-${ask.status}"><b>Asked ${ask.harness}:</b> ${text}</p>`;
}

// worktreeRemovalHTML: a removal's step while it runs (with the size being
// deleted once measured and a mark per phase passed), or why it did not
// remove the worktree.
function worktreeRemovalHTML(rm) {
  if (!rm || rm.superseded || rm.state === 'removed') return '';
  if (rm.state === 'unknown') {
    return '<p class="wt-removal" role="status"><b>Removal outcome unknown.</b> Reload to check the outcome.</p>';
  }
  if (rm.state === 'running') {
    const at = Object.keys(REMOVAL_PHASE_DONE).indexOf(rm.phase);
    const marks = Object.keys(REMOVAL_PHASE_DONE).map((p, i) => raw(html`<i class="${i <= at ? 'on' : ''}"></i>`));
    const size = removalSizeText(rm.bytes, rm.files);
    return html`<p class="wt-removal wt-removal-running" role="status"><span class="wt-steps" aria-hidden="true">${marks}</span><b>Removing…</b> ${rm.step || 'starting'}${size ? ` · ${size}` : ''}</p>`;
  }
  const text = rm.row_state
    ? html`<b>Not removed:</b> it is now ${rm.row_state}${(rm.reasons || []).length ? ' — ' + rm.reasons.join('; ') : ''}`
    : html`<b>Removal failed:</b> ${rm.error || 'unknown error'}`;
  return html`<p class="wt-removal wt-removal-failed" role="alert">${raw(text)}</p>`;
}

// One queue row: selection and a concise fact in its summary; inspection,
// resolution and supporting actions inside the disclosure.
function worktreeRowHTML(w, repo, note, ask, removal, askable, selectionState, sizing) {
  const branch = w.branch || '';
  const label = branch || w.path.split('/').filter(Boolean).pop() || '(detached)';
  const block = worktreeSelectionBlock(w, repo, removal, ask);
  let action = '';
  let quickAction = '';
  if (w.orphan) {
    // Git no longer records this folder: open it, link it to the repository
    // that still records it (moved repo), or move it to the Trash.
    action = html`<button type="button" class="btn btn-sm" data-action="worktree-reveal" data-path="${w.path}">Open folder</button>`
      + (w.reconnect ? html`<button type="button" class="btn btn-sm" data-action="worktree-reconnect" data-path="${w.path}" data-repo="${w.reconnect}">Reconnect</button>` : '')
      + (w.in_use
        ? html`<button type="button" class="btn btn-sm" disabled title="${'Cannot move to Trash: ' + worktreeTrashBlock({ in_use: true, active_agent: w.active_agent })}">Move to Trash</button>`
        : html`<button type="button" class="btn btn-danger btn-sm" data-action="worktree-trash-orphan" data-path="${w.path}">Move to Trash</button>`);
    if (!w.in_use) {
      quickAction = html`<button type="button" class="btn btn-danger btn-sm wt-row-quick-action" data-action="worktree-trash-orphan" data-path="${w.path}">Move to Trash</button>`;
    }
  } else if (w.state === 'remove') {
    action = removal && removal.state === 'running'
      ? '<button type="button" class="btn btn-danger btn-sm" disabled>Removing…</button>'
      : block ? '' : html`<button type="button" class="btn btn-danger-solid btn-sm" data-action="worktree-remove" data-path="${w.path}" data-branch="${branch}" title="Permanently delete this folder after a fresh check">${removal?.state === 'failed' && !removal.superseded ? 'Try again' : 'Delete permanently'}</button>`;
  } else if (w.state === 'prune') {
    quickAction = html`<button type="button" class="btn btn-sm wt-row-quick-action" data-action="worktree-prune" data-repo="${repo.path}">Prune</button>`;
  } else if (w.state === 'review' || w.state === 'keep') {
    const busy = ask && ask.status === 'running' ? ' disabled' : '';
    const unsure = 'Not confirmed safe' + ((w.reasons || []).length ? ': ' + w.reasons.join('; ') : '') + '. Moves the folder to the Trash; the branch stays in git';
    action = (block ? ''
      : w.can_remove_reviewed === true
      ? html`<button type="button" class="btn btn-danger btn-sm" data-action="worktree-remove" data-path="${w.path}" data-branch="${w.branch || ''}">Review permanent deletion…</button>`
      : html`<button type="button" class="btn btn-warn-outline btn-sm" data-action="worktree-review-trash" data-path="${w.path}" title="${unsure}">Review Trash move…</button>`)
      + (askable ? html`<button type="button" class="btn btn-primary btn-sm" data-action="worktree-ask" data-path="${w.path}" title="Ask active ${askable} agent"${busy}>Ask ${askable}</button>` : '');
  }
  if (worktreeAdvisable(w)) action += html`<button type="button" class="btn btn-sm" data-action="worktree-advise" data-path="${w.path}" title="Refresh the saved second opinion; no agent is resumed">Ask advisor</button>`;
  const discuss = w.orphan || w.state === 'prune' || w.state === 'main' ? '' : worktreeDiscussHTML(w.path);
  // Every folder still on disk opens in Finder; orphans carry Open folder
  // in their actions already.
  const open = w.orphan || w.state === 'prune' ? ''
    : html`<button type="button" class="btn btn-ghost btn-sm wt-open" data-action="worktree-reveal" data-path="${w.path}" title="Show in Finder" aria-label="Show ${branch || w.path} in Finder"><svg class="icon"><use href="#i-folder"/></svg></button>`;
  const selection = worktreeSelectHTML(w, repo, removal, ask, selectionState);
  const headline = worktreeHeadline(w, ['remove', 'keep', 'review'].includes(w.state) ? block : '');
  const reason = headline.text;
  const expanded = !!(selectionState && selectionState.expanded && selectionState.expanded.has(w.path));
  const submodules = Number(w.submodules) || 0;
  const conflict = worktreeAdviceConflict(w, repo, note);
  const idle = w.last_activity ? html`<span class="wt-idle">${worktreeIdleLabel(w)}</span>` : '';
  const sizeLabel = worktreeSizeLabel(w);
  let sizeHTML = '';
  if (sizeLabel) {
    sizeHTML = html`<span class="wt-size">${sizeLabel}</span>`;
  } else if (w.state !== 'main') {
    sizeHTML = sizing && w.state !== 'prune'
      ? '<span class="wt-size wt-measuring"><span class="wt-spinner" aria-hidden="true"></span>Measuring…</span>'
      : '<span class="wt-size">Size unavailable</span>';
  }
  return html`<details class="wt-row wt-${w.state} wt-in-${worktreeLane(w)}" data-path="${w.path}"${expanded ? ' open' : ''}>
    <summary class="wt-main">
      <span class="wt-select-slot">${raw(selection)}</span>
      <div class="wt-identity">
        <div class="wt-title"><span class="wt-branch">${label}</span></div>
        <span class="wt-subtitle wt-tone-${headline.tone}">Scan: ${reason}${headline.more ? raw(html` <span class="wt-more">+${headline.more} more</span>`) : ''}</span>
        ${conflict ? raw('<span class="wt-advice-conflict">Saved advice differs</span>') : ''}
      </div>
      <div class="wt-facts">
        ${raw(sizeHTML)}${raw(idle)}
        ${raw(quickAction)}<span class="wt-inspect-label">Inspect <svg class="icon wt-disclosure" aria-hidden="true"><use href="#i-arrow"/></svg></span>
      </div>
    </summary>
    <div class="wt-inspection">
      <div class="wt-inspection-header"><button type="button" class="wt-path" data-action="copy-path" data-path="${w.path}" title="${w.path} — click to copy">${worktreePathLabel(w.path, repo.path)}</button>
      <div class="wt-inspection-meta">${raw(worktreeAgentChipHTML(w))}${w.stale ? raw('<span class="wt-stale">stale</span>') : ''}</div></div>
      <section class="wt-scan-checks"><h5>Scan checks</h5>
      ${!w.in_use && w.state !== 'prune' ? raw('<p class="wt-session-fact">No active session detected by this scan.</p>') : ''}
      ${submodules ? raw(html`<p class="wt-submodules"><svg class="icon" aria-hidden="true"><use href="#i-branch"/></svg><strong>Submodules</strong><span>${submodules} populated · ${w.error ? 'inspection incomplete' : 'checked recursively'}${!w.error && !(w.submodule_local || []).length ? ' · no local-only commits or stashes found' : ''}</span></p>`) : ''}
      ${raw(worktreeReasonsHTML(w, reason))}
      ${raw(w.can_remove_reviewed === true ? '<p class="wt-review-hint">Review the ignored scratch files before deleting this folder. Its branch and committed source stay in git.</p>' : w.state === 'keep' || w.state === 'review' ? '<p class="wt-review-hint">Review the files before proceeding. Reviewed folders move to Trash; space is freed only when Trash is emptied.</p>' : '')}
      ${block && !w.orphan && w.state !== 'prune' ? raw(html`<p class="wt-resolve">${block === reason ? '' : block}${w.state !== 'main' ? raw(html` <button type="button" class="link-btn" data-action="worktree-reveal" data-path="${w.path}">Open folder to resolve</button>`) : ''}</p>`) : ''}
      </section>
      <div class="wt-actions">${raw(open)}${raw(action)}${raw(discuss)}</div>
      ${note || ask ? raw(html`<section class="wt-saved-advice"><h5>Saved advice</h5><p class="wt-advice-context">${conflict ? 'This opinion differs from the scan above. ' : ''}A saved second opinion does not detect live sessions or authorize removal. Ask advisor to refresh it.</p>${raw(worktreeNoteHTML(note, ''))}${raw(worktreeAskHTML(ask))}</section>`) : ''}
    </div>
    ${raw(worktreeRemovalHTML(removal))}
  </details>`;
}

// removableRows: the rows eligible for automatic removal.
function removableRows(repo, removals) {
  return ((repo && repo.worktrees) || []).filter(w => {
    const removal = removals?.[w.path];
    return w.state === 'remove' && !w.orphan && !w.verdict_needs_rescan
      && removal?.state !== 'running' && !(removal?.state === 'unknown' && !removal.superseded);
  });
}

// worktreeAdvisable: a row the local advisor can write a note for (git still
// records it and it is not main or prune).
function worktreeAdvisable(w) {
  return !w.orphan && (w.state === 'keep' || w.state === 'review' || w.state === 'remove');
}

// worktreeGroupAsksHTML: Ask advisor about all (a group with a keep, review
// or remove row) and Discuss all (a group with a non-main row), beside Hide
// repo.
function worktreeGroupAsksHTML(g) {
  // The daemon asks about every row of the repository, not the rows a filter
  // leaves visible: count and offer from all of them.
  const all = g.repo.worktrees || [];
  const advisable = all.filter(worktreeAdvisable).length;
  const discussable = all.filter(w => w.state !== 'main').length;
  const repo = g.repo.path;
  return (advisable
      ? html`<button type="button" class="link-btn wt-group-ask" data-action="worktree-advise-all" data-repo="${repo}" title="Ask the local advisor for a note on each keep, review and remove worktree of this repository, one at a time">Ask advisor about all ${advisable}</button>` : '')
    + (discussable
      ? html`<button type="button" class="link-btn wt-group-ask" data-action="worktree-discuss-all" data-repo="${repo}" title="Ask the Agent tab about this repository's worktrees">Discuss all ${discussable}</button>` : '');
}

// worktreeGroupAskText: the toast after a group ask the advisor took. The
// daemon names the rows it covers and how many it left out (40 at a time).
function worktreeGroupAskText(res) {
  const n = Number(res && res.rows) || 0;
  const skipped = Number(res && res.skipped) || 0;
  return `Asking the advisor about ${n} worktree${n === 1 ? '' : 's'}, one at a time — Reload shows each note under its row once it answers`
    + (skipped ? ` (${skipped} more not asked: 40 at a time)` : '');
}

// worktreeGroupHTML: one repository block with its rows, the group asks and a
// Hide button (withOptions false leaves them to the repository's first block
// on the page). advice, asks and removals map a worktree path to its advisor
// note, latest ask and latest removal.
function worktreeGroupHTML(g, advice, asks, removals, askable, selectionState, { withOptions = true, sizing = false } = {}) {
  const meta = [g.repo.default_branch, g.repo.source].filter(Boolean).join(' · ');
  const name = String(g.repo.path || '').replace(/\/$/, '').split('/').pop() || g.repo.path;
  return html`<section class="wt-repo">
    <div class="wt-repo-head">
      <div class="wt-repo-identity">
        <h4 class="wt-repo-name">${name}</h4>
        <span class="wt-repo-path" title="${g.repo.path}">${g.repo.path}</span>
      </div>
      <div class="wt-repo-facts">
        ${meta ? raw(html`<span class="wt-repo-meta">${meta}</span>`) : ''}
        ${g.repo.size_bytes ? raw(html`<span class="wt-repo-size">${fmtDisk(g.repo.size_bytes)}</span>`) : ''}
      </div>
      ${g.repo.error
        ? raw(html`<span class="wt-repo-error">${g.repo.error} — the folders below still point to it</span>`)
        : withOptions ? raw(html`<details class="wt-repo-options"><summary>Repository options</summary><div class="wt-repo-actions">${raw(worktreeGroupAsksHTML(g))}<button type="button" class="link-btn wt-hide" data-action="worktree-hide" data-repo="${g.repo.path}">Hide repo</button></div></details>`) : ''}
    </div>
    ${g.rows.map(w => raw(worktreeRowHTML(w, g.repo, (advice || {})[w.path], (asks || {})[w.path], (removals || {})[w.path], (askable || {})[w.path], selectionState, sizing)))}
  </section>`;
}

// worktreeLanesHTML: one section per lane that has rows, in lane order, each
// holding its rows grouped by repository; a repository's options sit on its
// first block. The safe lane carries Remove all when two or more rows across
// repositories are removable.
function worktreeLanesHTML(groups, rep, selectionState = {}) {
  const shown = new Set();
  return WORKTREE_LANES.map(lane => {
    const laneGroups = groups.map(g => ({ repo: g.repo, rows: g.rows.filter(w => worktreeLane(w) === lane.key) }))
      .filter(g => g.rows.length);
    if (!laneGroups.length) return '';
    const n = laneGroups.reduce((sum, g) => sum + g.rows.length, 0);
    let removeAll = '';
    let pruneAll = '';
    if (lane.key === 'safe') {
      const rm = removableEverywhere(rep);
      if (rm.rows.length >= 2) {
        const size = rm.bytes ? ` · ${fmtDisk(rm.bytes)}` : '';
        removeAll = html`<button type="button" class="btn btn-sm rc-remove-all" data-action="worktrees-remove-removable"${selectionState.selectionBusy ? ' disabled' : ''}>Review ${rm.rows.length} deletions${size}</button>`;
      }
      const pruneCount = ((rep && rep.repos) || []).reduce(
        (sum, repo) => sum + (repo.worktrees || []).filter(w => w.state === 'prune').length,
        0,
      );
      if (pruneCount >= 1) {
        pruneAll = html`<button type="button" class="btn btn-sm wt-prune-all" data-action="worktrees-prune-all">Prune ${pruneCount} eligible</button>`;
      }
    }
    const headingActions = (pruneAll || removeAll)
      ? html`<div class="wt-lane-heading-actions">${raw(pruneAll)}${raw(removeAll)}</div>`
      : '';
    return html`<section class="wt-lane wt-lane-${lane.key}" aria-labelledby="wt-lane-${lane.key}">
      <div class="wt-lane-heading"><svg class="icon" aria-hidden="true"><use href="#i-${lane.icon}"/></svg>
        <div><h3 id="wt-lane-${lane.key}">${lane.title} <span class="wt-lane-count">${n}</span></h3><p>${lane.description}</p></div>${raw(headingActions)}</div>
      ${laneGroups.map(g => {
        const first = !shown.has(g.repo.path);
        shown.add(g.repo.path);
        return raw(worktreeGroupHTML(g, rep.advice, rep.asks, rep.removals, rep.askable, selectionState, { withOptions: first, sizing: rep.sizing }));
      })}
    </section>`;
  }).join('');
}

// worktreeFilterHTML: one pill per lane with its count, then stale.
function worktreeFilterHTML(counts, filter) {
  const f = filter || {};
  const pill = (state, label, n) => {
    const on = (f.state || '') === state && (!!state || !f.stale);
    return html`<button type="button" class="wt-pill${on ? ' on' : ''}" data-action="worktree-filter" data-state="${state}" aria-pressed="${!!on}">${label} <b>${n}</b></button>`;
  };
  return pill('', 'All', counts.all)
    + WORKTREE_LANES.map(l => pill(l.key, l.title, counts[l.key])).join('')
    + html`<button type="button" class="wt-pill${f.stale ? ' on' : ''}" data-action="worktree-stale" aria-pressed="${!!f.stale}">Stale <b>${counts.stale}</b></button>`;
}

// worktreesSummaryText: the scan line under the header. A cached scan
// names its age; sizes the daemon is still measuring say Reload shows them.
// shown is the rows the panel filter and the header search leave visible;
// fewer than the report holds adds "N shown" (the counts above stay the
// report's).
function worktreesSummaryText(rep, nowMs, shown) {
  if (!rep) return '';
  const s = rep.summary || {};
  const age = rep.cached && fmtAge(rep.generated_at, nowMs);
  const when = rep.cached ? (age ? `scanned ${age} ago` : 'cached scan') : `scanned in ${(Number(rep.duration_ms || 0) / 1000).toFixed(1)}s`;
  const n = (v, one, many) => `${v || 0} ${v === 1 ? one : many}`;
  const hidden = shown != null && shown < worktreeLaneCounts(rep).all ? ` · ${shown} shown` : '';
  return `${n(s.repos, 'repo', 'repos')} · ${n(s.worktrees, 'worktree', 'worktrees')} · stale after ${rep.stale_days || 0} idle days · ${when}${hidden}`
    + (rep.sizing || rep.refreshing ? ' · sizes still being measured; Reload shows them' : '');
}

// worktreesReadingText: what the summary line adds while a report read runs.
function worktreesReadingText(state) {
  return !state || !state.loading ? '' : state.loadingRefresh ? ' · rescanning…' : ' · reloading…';
}

// Selection changes retain the list, disclosure state, and focused checkbox.
function renderWorktreeSelection() {
  const state = window.SA.worktrees;
  const container = document.getElementById('worktrees-container');
  if (!container || !state.report) return;
  for (const checkbox of container.querySelectorAll('input.wt-select')) {
    checkbox.checked = state.selected.has(checkbox.dataset.path);
  }
  const groups = worktreeGroups(state.report, state.filter, window.SA.globalSearchTerm?.() || '');
  const markup = worktreeSelectionHTML(state.report, state, groups);
  const bar = container.querySelector('.wt-selection');
  if (bar) bar.outerHTML = markup;
  else container.insertAdjacentHTML('beforeend', markup);
}

// worktreeMissingRepos returns missing/errored repositories that still have
// orphan worktree folders pointing at them.
function worktreeMissingRepos(rep) {
  return ((rep && rep.repos) || []).filter(r => r.error && (r.worktrees || []).some(w => w.orphan));
}

// worktreeErrorsHTML renders actionable orphan cleanup controls for missing
// repositories alongside any other scan errors.
function worktreeErrorsHTML(rep) {
  const missing = worktreeMissingRepos(rep);
  const rawErrors = (rep && rep.errors) || [];
  if (!missing.length) {
    return rawErrors.map(e => html`<li>${e}</li>`).join('');
  }
  const missingPaths = missing.map(r => r.path);
  const allOrphans = missing.flatMap(r => (r.worktrees || []).filter(w => w.orphan));
  const trashableAll = allOrphans.filter(w => !w.in_use);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const head = html`<li class="wt-errors-head"><span><strong>${plural(missing.length, 'moved or deleted repository', 'moved or deleted repositories')}</strong> (${plural(allOrphans.length, 'orphan folder', 'orphan folders')})</span>`
    + (trashableAll.length ? html`<button type="button" class="btn btn-danger btn-sm" data-action="worktrees-trash-all-orphans">Move all ${trashableAll.length} orphan ${trashableAll.length === 1 ? 'folder' : 'folders'} to Trash</button>` : '')
    + html`</li>`;
  const repoItems = missing.map(r => {
    const orphans = (r.worktrees || []).filter(w => w.orphan);
    const trashable = orphans.filter(w => !w.in_use);
    return html`<li class="wt-error-item"><span class="wt-error-text">${r.path}: ${r.error}; ${plural(orphans.length, 'folder still points', 'folders still point')} to it</span>`
      + html`<span class="wt-error-actions">`
      + (trashable.length ? html`<button type="button" class="btn btn-danger btn-sm" data-action="worktrees-trash-repo-orphans" data-repo="${r.path}">Move ${trashable.length === 1 ? 'orphan' : trashable.length + ' orphans'} to Trash</button>` : '')
      + html`<button type="button" class="btn btn-ghost btn-sm" data-action="worktree-hide" data-repo="${r.path}">Hide repo</button>`
      + html`</span></li>`;
  }).join('');
  const extraErrors = rawErrors
    .filter(e => !missingPaths.some(p => e.startsWith(p + ': ')))
    .map(e => html`<li>${e}</li>`)
    .join('');
  return head + repoItems + extraErrors;
}

function renderWorktrees() {
  const SA = window.SA;
  const container = document.getElementById('worktrees-container');
  const pills = document.getElementById('worktree-pills');
  const summary = document.getElementById('worktrees-summary');
  const disk = document.getElementById('worktrees-disk');
  const errors = document.getElementById('worktrees-errors');
  const reclaim = document.getElementById('worktrees-reclaim');
  if (!container) return;
  const state = SA.worktrees;
  const rep = state.report;
  if (reclaim) {
    const ledger = state.ledger;
    reclaim.innerHTML = rep || ledger
      ? html`<div class="rc-tiles">${raw(reclaimTilesHTML(rep, ledger))}</div>${raw(ledger ? reclaimChartHTML(ledger.daily, localDayKey(new Date())) : '')}`
      : '';
    reclaim.classList.toggle('rc-reloading', !!state.ledgerLoading && !!ledger);
    applyInlineMetrics(reclaim);
  }

  if (!rep) {
    container.innerHTML = state.loading
      ? '<div class="loading">Scanning worktrees… the first scan reads every repository and can take a minute.</div>'
      : html`<div class="empty"><svg class="icon"><use href="#i-branch"/></svg><span>${state.error || 'No scan yet.'}</span></div>`;
    if (pills) renderFilterPills(pills, '');
    if (summary) summary.textContent = '';
    if (disk) disk.innerHTML = '';
    if (errors) errors.hidden = true;
    return;
  }
  const term = SA.globalSearchTerm ? SA.globalSearchTerm() : '';
  const counts = worktreeLaneCounts(rep, state.filter, term);
  const groups = worktreeGroups(rep, state.filter, term);
  const shown = groups.reduce((n, g) => n + g.rows.length, 0);
  if (pills) renderFilterPills(pills, worktreeFilterHTML(counts, state.filter));
  if (summary) summary.textContent = worktreesSummaryText(rep, undefined, shown) + worktreesReadingText(state);
  if (disk) {
    disk.innerHTML = worktreeDiskHTML(rep);
    applyInlineMetrics(disk);
  }
  if (errors) {
    const errHTML = worktreeErrorsHTML(rep);
    errors.hidden = !errHTML;
    errors.innerHTML = errHTML;
  }
  const emptyFiltered = worktreeLaneCounts(rep).all > 0
    ? '<span>No worktree matches this filter.</span><button type="button" class="btn btn-ghost btn-sm" data-action="worktree-filter" data-state="">Show all</button>'
    : '<span>No linked worktrees found. Add a repository above if one is missing.</span>';
  container.innerHTML = (groups.length
    ? worktreeLanesHTML(groups, rep, state)
    : html`<div class="empty"><svg class="icon"><use href="#i-branch"/></svg>${raw(emptyFiltered)}</div>`)
    + worktreeSelectionHTML(rep, state, groups);
}

// ---------- clutter ----------
// .tmp and .quarantine folders, build output, tool and app caches from
// GET /cleanup, grouped by project (machine-wide caches under "This
// machine"), biggest first. Move to Trash and tool clean post
// /cleanup/trash and /cleanup/clean; the daemon re-checks each request.

const CLUTTER_KINDS = [
  ['tmp', '.tmp'], ['quarantine', '.quarantine'], ['repo-cache', 'Build output'],
  ['tool-cache', 'Tool caches'], ['app-cache', 'App caches'],
];

function clutterKindLabel(kind) {
  const k = CLUTTER_KINDS.find(([id]) => id === kind);
  return k ? k[1] : kind;
}

// clutterGroups: items the filter keeps, grouped by project, biggest group
// first; items keep the daemon's biggest-first order. term is the header
// search box's text (lowercased): an item stays only if its path, project or
// kind contains it.
function clutterGroups(rep, filter, term) {
  const f = filter || {};
  const byProject = new Map();
  for (const it of (rep && rep.items) || []) {
    if (f.kind && it.kind !== f.kind) continue;
    if (!matchesSearch(term, it.path, it.project, it.kind, clutterKindLabel(it.kind))) continue;
    const key = it.project || '';
    if (!byProject.has(key)) byProject.set(key, { project: key, items: [], bytes: 0 });
    const g = byProject.get(key);
    g.items.push(it);
    g.bytes += Number(it.size_bytes) || 0;
  }
  return [...byProject.values()].sort((a, b) => b.bytes - a.bytes);
}

function clutterItemHTML(it, project, maxBytes = 0) {
  const size = it.size_bytes ? (it.size_partial ? '≥' : '') + fmtDisk(it.size_bytes) : '';
  const sizePct = maxBytes > 0 && Number(it.size_bytes) > 0 ? Math.max(4, Math.min(100, (Number(it.size_bytes) / maxBytes) * 100)).toFixed(1) : '';
  const idle = it.last_touched ? (it.idle_days === 0 ? 'today' : `${it.idle_days}d idle`) : '—';
  const label = project ? worktreePathLabel(it.path, project) : it.path;
  let action = '';
  if (it.action === 'trash') {
    action = html`<button type="button" class="btn btn-danger btn-sm" data-action="clutter-trash" data-path="${it.path}">Move to Trash</button>`;
    if (it.can_remove) {
      const busy = window.SA && window.SA.clutter.removing && window.SA.clutter.removing.has(it.path);
      action = html`<button type="button" class="btn btn-danger btn-sm" data-action="clutter-remove" data-path="${it.path}"${busy ? ' disabled' : ''}>${busy ? 'Deleting…' : 'Delete cache'}</button>` + (busy ? '' : action);
    }
  } else if (it.action === 'clean') {
    action = html`<button type="button" class="btn btn-sm" data-action="clutter-clean" data-name="${it.name}" title="${it.command || ''}">Run ${it.command || 'clean'}</button>`;
  }
  const notes = [it.note].filter(Boolean).map(n => html`<li>${n}</li>`).join('');
  const kindLabel = clutterKindLabel(it.kind);
  const branch = it.name && it.name !== kindLabel && it.name !== label
    ? html`<span class="wt-branch">${it.name}</span>`
    : '';
  return html`<div class="wt-row cl-row cl-${it.kind}" data-path="${it.path}">
    <div class="wt-main">
      <span class="wt-state cl-kind">${kindLabel}</span>
      ${raw(branch)}
      <span class="wt-path" title="${it.path}">${label}</span>
      ${sizePct ? raw(html`<span class="cl-size-bar" aria-hidden="true"><i data-w="${sizePct}"></i></span>`) : ''}<span class="wt-size">${size}</span>
      <span class="wt-idle">${idle}</span>
      ${raw(action)}
    </div>
    ${notes ? raw(html`<ul class="wt-reasons">${raw(notes)}</ul>`) : ''}
  </div>`;
}

// CLUTTER_GROUP_ROWS caps the rows a project shows until expanded: a
// machine holds thousands of build folders.
const CLUTTER_GROUP_ROWS = 8;

// clutterPlanHTML: the local advisor's plan for a project: a summary and
// its steps, as text.
function clutterPlanHTML(plan) {
  if (!plan) return '';
  const steps = String(plan.suggested_action || '').split('\n').filter(Boolean).map(s => html`<li>${s}</li>`).join('');
  return html`<div class="wt-advice cl-plan"><b>Advisor:</b> ${plan.rationale || ''}${steps ? raw(html`<ol>${raw(steps)}</ol>`) : ''}</div>`;
}

function clutterGroupHTML(g, expanded, advice) {
  const title = g.project || 'This machine';
  const key = g.project || 'machine';
  const open = expanded && expanded.has(g.project);
  const shown = open ? g.items : g.items.slice(0, CLUTTER_GROUP_ROWS);
  const more = g.items.length - shown.length;
  const maxItemBytes = Math.max(0, ...shown.map(it => Number(it.size_bytes) || 0));
  return html`<section class="wt-repo">
    <div class="wt-repo-head">
      <span class="wt-repo-path" title="${title}">${title}</span>
      <span class="wt-repo-meta">${g.items.length} item${g.items.length === 1 ? '' : 's'}</span>
      ${g.bytes ? raw(html`<span class="wt-repo-size">${fmtDisk(g.bytes)}</span>`) : ''}
      <button type="button" class="link-btn wt-hide" data-action="clutter-advise" data-project="${key}">Ask advisor</button>
    </div>
    ${raw(clutterPlanHTML((advice || {})[key]))}
    ${shown.map(it => raw(clutterItemHTML(it, g.project, maxItemBytes)))}
    ${more > 0 ? raw(html`<button type="button" class="link-btn cl-more" data-action="clutter-more" data-project="${g.project}">Show ${more} more</button>`) : ''}
  </section>`;
}

function clutterPillsHTML(rep, filter, chartKinds = []) {
  const f = filter || {};
  const kinds = rep?.kinds || [];
  const total = kinds.reduce((n, k) => n + (Number(k.bytes) || 0), 0);
  const pill = (kind, label, bytes, index = -1) => {
    const swatch = index < 0 ? '' : html`<span class="cl-swatch cl-seg-${index % 5}" aria-hidden="true"></span>`;
    return html`<button type="button" class="wt-pill${(f.kind || '') === kind ? ' on' : ''}" data-action="clutter-filter" data-kind="${kind}" aria-pressed="${(f.kind || '') === kind}">${raw(swatch)}${label} <b>${fmtDisk(bytes)}</b></button>`;
  };
  return pill('', 'All', total) + kinds.map(k => pill(k.kind, clutterKindLabel(k.kind), k.bytes, chartKinds.indexOf(k))).join('');
}

function clutterSummaryText(rep) {
  if (!rep) return '';
  const items = rep.items || [];
  const clearable = items.filter(it => it.action !== 'none').reduce((n, it) => n + (Number(it.size_bytes) || 0), 0);
  let text = `${items.length} item${items.length === 1 ? '' : 's'} · ${fmtDisk(clearable)} clearable`;
  if (rep.sizing) text += ' · measuring…';
  else if (rep.refreshing) text += ' · refreshing…';
  const r = rep.reclaimed;
  if (r && r.trashed_count) text += ` · ${fmtDisk(r.trashed_bytes)} moved to the Trash by recorded cleanups`;
  return text;
}

function renderClutter() {
  const SA = window.SA;
  const container = document.getElementById('clutter-container');
  const pills = document.getElementById('clutter-pills');
  const summary = document.getElementById('clutter-summary');
  const breakdown = document.getElementById('clutter-breakdown');
  if (!container) return;
  const state = SA.clutter;
  const rep = state.report;
  if (!rep) {
    container.innerHTML = state.loading
      ? '<div class="loading">Looking for clutter…</div>'
      : html`<div class="empty"><svg class="icon"><use href="#i-server"/></svg><span>${state.error || 'No inventory yet.'}</span></div>`;
    if (pills) pills.innerHTML = '';
    if (summary) summary.textContent = '';
    if (breakdown) breakdown.hidden = true;
    return;
  }
  const kinds = (rep.kinds || []).filter(k => Number(k.bytes) > 0);
  const showBreakdown = !!breakdown && kinds.length >= 2;
  if (pills) pills.innerHTML = clutterPillsHTML(rep, state.filter, showBreakdown ? kinds : []);
  if (summary) summary.textContent = clutterSummaryText(rep) + (state.loading ? ' · rescanning…' : '');
  if (breakdown) {
    breakdown.hidden = !showBreakdown;
    if (showBreakdown) {
      const totalBytes = kinds.reduce((n, k) => n + Number(k.bytes), 0);
      breakdown.innerHTML = html`<div class="cl-bar" role="img" aria-label="Storage by category">${raw(kinds.map((k, i) => html`<span class="cl-seg cl-seg-${i % 5}" data-w="${((Number(k.bytes) / totalBytes) * 100).toFixed(1)}" title="${clutterKindLabel(k.kind)}: ${fmtDisk(k.bytes)}"></span>`).join(''))}</div>`;
      applyInlineMetrics(breakdown);
    } else {
      breakdown.innerHTML = '';
    }
  }
  const term = SA.globalSearchTerm ? SA.globalSearchTerm() : '';
  const groups = clutterGroups(rep, state.filter, term);
  container.innerHTML = groups.length
    ? groups.map(g => clutterGroupHTML(g, state.expanded, rep.advice)).join('')
    : html`<div class="empty"><svg class="icon"><use href="#i-server"/></svg><span>${term && (rep.items || []).length ? 'No clutter matches the search.' : 'Nothing to clear.'}</span></div>`;
  applyInlineMetrics(container);
}
