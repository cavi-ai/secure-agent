// Overview tab: session strip, activity, events, posture.

function renderActivity() {
  const SA = window.SA;

  const svg = document.getElementById('activity-chart');
  if (!svg) return;
  const hours = Number(document.getElementById('activity-window')?.value || 24);
  const s = rollupSeries(SA.t.rollup, hours, Date.now()); // lib.js
  const max = Math.max(1, ...s.events.map((v, i) => v + s.flags[i]));
  const totalEvents = s.events.reduce((a, b) => a + b, 0);
  const totalFlags = s.flags.reduce((a, b) => a + b, 0);
  let peakVal = 0, peakLabel = '';
  for (let i = 0; i < hours; i++) {
    const v = s.events[i] + s.flags[i];
    if (v > peakVal) { peakVal = v; peakLabel = s.labels[i]; }
  }
  const W = 1200, H = 96, bw = W / hours;
  let bars = '<g class="act-grid" aria-hidden="true">';
  for (const frac of [0.25, 0.5, 0.75, 1]) {
    const y = (H - frac * (H - 14)).toFixed(1);
    bars += html`<line x1="0" y1="${y}" x2="${W}" y2="${y}"/>`;
  }
  bars += html`<line x1="0" y1="${H}" x2="${W}" y2="${H}" class="act-base"/>`;
  if (peakVal > 0) bars += html`<text x="6" y="12" class="act-axis">peak ${peakVal}/hr</text>`;
  bars += '</g>';
  for (let i = 0; i < hours; i++) {
    const evH = (s.events[i] / max) * (H - 14);
    const flH = (s.flags[i] / max) * (H - 14);
    const x = (i * bw).toFixed(1);
    if (s.events[i] > 0) {
      bars += html`<rect x="${x}" y="${(H - evH).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${evH.toFixed(1)}" rx="1.5" class="act-ev"><title>${s.labels[i]} — ${s.events[i]} events${s.flags[i] ? `, ${s.flags[i]} flags` : ''}</title></rect>`;
    }
    if (s.flags[i] > 0) {
      bars += html`<rect x="${x}" y="${(H - evH - flH).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${flH.toFixed(1)}" rx="1.5" class="act-fl"><title>${s.labels[i]} — ${s.flags[i]} flags</title></rect>`;
    }
    if (s.events[i] === 0 && s.flags[i] === 0) {
      bars += html`<rect x="${x}" y="${H - 2}" width="${Math.max(1, bw - 1).toFixed(1)}" height="2" class="act-zero"/>`;
    }
  }
  svg.innerHTML = bars;
  const metrics = document.getElementById('activity-metrics');
  if (metrics) {
    metrics.textContent = peakVal > 0
      ? `${totalEvents} events · ${totalFlags} flags · peak ${peakVal} (${peakLabel})`
      : `${totalEvents} events · ${totalFlags} flags`;
  }
  const trendsFact = document.getElementById('home-trends-fact');
  if (trendsFact) trendsFact.textContent = `${totalEvents} events · ${totalFlags} flags`;
}

function resourceActivityMarkers(activities, samples, width, height) {
  if (!activities.length || !samples.length) return '';
  const times = samples.map(sample => new Date(sample.at).getTime()).filter(Number.isFinite);
  if (!times.length) return '';
  const start = Math.min(...times);
  const end = Math.max(...times);
  const span = Math.max(1, end - start);
  return activities.slice(-24).map(activity => {
    const at = new Date(activity.at).getTime();
    if (!Number.isFinite(at) || at < start || at > end) return '';
    const x = Math.max(2, Math.min(width - 2, ((at - start) / span) * width));
    const kind = String(activity.kind || 'activity').replace(/[^a-z0-9-]/gi, '');
    return html`<g class="resource-activity-marker kind-${kind}"><line x1="${x.toFixed(1)}" x2="${x.toFixed(1)}" y1="2" y2="${height - 2}"/><circle cx="${x.toFixed(1)}" cy="5" r="2.4"/><title>${activity.summary || 'Recorded activity'}</title></g>`;
  }).join('');
}

function resourceActivityLabel(kind) {
  const labels = { 'process-start': 'START', process: 'PROCESS', tool: 'TOOL', model: 'MODEL', turn: 'TURN', file: 'FILE', network: 'NETWORK', guard: 'GUARD', security: 'SECURITY' };
  return labels[kind] || 'ACTIVITY';
}

// The machine strip: headroom, memory (agents / other / available on one
// stacked bar), CPU and swap as four compact tiles, pressure and thermal as
// chips on the right. Same numbers the tall host block carried.
function headroomHintText(host) {
  host = host || {};
  let text = 'The score is the tightest limit, not free RAM. It is the lowest of memory still available, CPU still idle, swap still free, and thermal headroom. Under 15 is critical. Under 50 is constrained. 50 or more is ample. Critical pressure is separate: available memory under 10%, or swap at least 80% full.';
  const why = {
    memory: ' Right now the score is memory still available.',
    cpu: ' Right now the score is CPU still idle.',
    swap: ' Right now the score is swap still free. A full swap file can make this critical while plenty of RAM is still available.',
    thermal: ' Right now the score is the thermal cap.',
  };
  return text + (why[host.headroom_limiter] || '');
}

function resourceHostContextHTML(host) {
  if (!host || !Number(host.total_memory_bytes)) return '';
  const total = Number(host.total_memory_bytes);
  const available = Number(host.available_memory_bytes || 0);
  const memoryKnown = String(host.memory_pressure || 'unknown') !== 'unknown';
  const agentPercent = Math.max(0, Math.min(100, Number(host.agent_memory_percent || 0)));
  const otherPercent = Math.max(0, Math.min(100 - agentPercent,
    Number(host.non_agent_memory_bytes || 0) / total * 100));
  const availablePercent = Math.max(0, 100 - agentPercent - otherPercent);
  const capacity = String(host.capacity || 'unknown');
  const pressure = capFirst(host.memory_pressure || 'unknown');
  const thermal = capFirst(host.thermal_state || 'unknown');
  const cpuUnavailable = host.system_cpu_percent === null || host.system_cpu_percent === undefined;
  const cpuAttributionUnavailable = host.agent_cpu_percent === null || host.agent_cpu_percent === undefined
    || host.non_agent_cpu_percent === null || host.non_agent_cpu_percent === undefined;
  const cpu = cpuUnavailable ? 'Unavailable' : `${Number(host.system_cpu_percent).toFixed(1)}% total`;
  const cpuSplit = cpuUnavailable ? '' : cpuAttributionUnavailable
    ? 'attribution unavailable'
    : `${Number(host.agent_cpu_percent).toFixed(1)}% agents · ${Number(host.non_agent_cpu_percent).toFixed(1)}% other`;
  const swap = Number(host.swap_total_bytes || 0)
    ? `${fmtRSS(host.swap_used_bytes) || '0 B'} / ${fmtRSS(host.swap_total_bytes)}`
    : 'Not configured';
  const memory = memoryKnown
    ? html`<div class="resource-host-bar" role="img" aria-label="Memory: ${agentPercent.toFixed(1)} percent agents, ${otherPercent.toFixed(1)} percent other, ${availablePercent.toFixed(1)} percent available">
        <span class="resource-host-segment agent" data-w="${agentPercent.toFixed(1)}"></span>
        <span class="resource-host-segment other" data-w="${otherPercent.toFixed(1)}"></span>
        <span class="resource-host-segment available" data-w="${availablePercent.toFixed(1)}"></span>
      </div>
      <div class="resource-host-legend"><span><i class="agent"></i>Agents ${agentPercent.toFixed(1)}%</span><span><i class="other"></i>Other ${otherPercent.toFixed(1)}%</span><span><i class="available"></i>${fmtRSS(available) || '0 B'} available of ${fmtRSS(total)}</span></div>`
    : '<b>Unavailable</b>';
  return html`<section class="machine-strip capacity-${capacity}" aria-label="Whole-machine resource pressure">
    <div class="machine-tile machine-headroom">
      <div class="machine-eyebrow-row"><span class="resource-eyebrow">Machine headroom</span><details class="headroom-hint"><summary aria-label="What machine headroom means">?</summary><p class="headroom-hint-box">${headroomHintText(host)}</p></details></div>
      <b>${Number(host.headroom_score || 0)} / 100</b><small>${capacity}</small>
    </div>
    <div class="machine-tile machine-memory"><span class="resource-eyebrow">Memory</span>${raw(memory)}</div>
    <div class="machine-tile"><span class="resource-eyebrow">CPU</span><b>${cpu}</b>${cpuSplit ? raw(html`<small>${cpuSplit}</small>`) : ''}</div>
    <div class="machine-tile"><span class="resource-eyebrow">Swap</span><b>${swap}</b></div>
    <div class="machine-chips"><span class="machine-chip">${pressure} pressure</span><span class="machine-chip">${thermal} thermal</span></div>
  </section>`;
}

function resourceFlightRecorderHTML(snapshot) {
  const episodes = snapshot.episodes || [];
  return html`<section class="resource-flight-recorder">
    <div class="resource-flight-head"><div><span class="resource-eyebrow">Local history</span><h3>Pressure flight recorder</h3></div><span>${episodes.length ? `${episodes.length} recent episode${episodes.length === 1 ? '' : 's'}` : 'No pressure captured yet'}</span></div>
    <p class="resource-flight-intro">When a session crosses a diagnostic threshold, secure-agent keeps a bounded ten-minute prelude and the highest-impact processes for post-mortem review.</p>
    <div class="resource-episode-list">${raw(episodes.map((episode, index) => {
      const session = episode.session || {};
      const label = cwdLabel(session.workspace) || familyTitle(session.name);
      const diagnoses = session.diagnoses || [];
      const primary = diagnoses[0] || {};
      const processes = [...(session.processes || [])].sort((a, b) => Number(b.rss_bytes || 0) - Number(a.rss_bytes || 0));
      const visibleProcesses = processes.slice(0, 10);
      const omittedCount = Math.max(0, Number(session.process_count || processes.length) - visibleProcesses.length);
      const activities = episode.activities || [];
      const correlations = episode.correlations || [];
      const correlation = correlations[0];
      const host = episode.host;
      const hostAtCapture = host ? html`<div class="resource-episode-host"><span class="resource-eyebrow">Host at capture</span><strong>${fmtRSS(host.available_memory_bytes) || 'Unavailable'} available</strong><span>${capFirst(host.memory_pressure || 'unknown')} pressure · ${capFirst(host.thermal_state || 'unknown')} thermal · headroom ${Number(host.headroom_score || 0)} / 100</span></div>` : '';
      const drivers = visibleProcesses.map(process => {
        const share = session.rss_bytes ? Math.round(Number(process.rss_bytes || 0) / Number(session.rss_bytes) * 100) : 0;
        return html`<div class="resource-episode-process"><span><b>${process.name || 'process'}</b> · PID ${Number(process.pid || 0)}${process.is_orphan ? ' · leftover' : ''}</span><span>${fmtRSS(process.rss_bytes) || '—'} · ${share}%</span></div>`;
      }).join('');
      const evidence = diagnoses.flatMap(d => d.evidence || []).map(item => html`<li>${item}</li>`).join('');
      const memoryPoints = resourceSparkPoints(session.samples, 'rss_bytes', 220, 38);
      const cpuPoints = resourceSparkPoints(session.samples, 'cpu_percent', 220, 38);
      const activityMarkers = resourceActivityMarkers(activities, session.samples || [], 220, 38);
      const activityRows = activities.slice(-8).map(activity => html`
        <div class="resource-activity-row">
          <time>${fmtTime(new Date(activity.at))}</time>
          <span class="resource-activity-kind kind-${activity.kind || 'activity'}">${resourceActivityLabel(activity.kind)}</span>
          <span><b>${activity.process || `PID ${Number(activity.pid || 0)}`}</b> · ${activity.summary || 'Recorded activity'}</span>
        </div>`).join('');
      const activityOmitted = Math.max(0, activities.length - 8);
      const age = episode.captured_at ? fmtAge(episode.captured_at, Date.now()) : '';
      return html`<details class="resource-episode severity-${episode.severity || 'warning'}">
        <summary><span><b>${label}</b><small>${primary.summary || (episode.diagnosis_codes || []).join(', ') || 'Resource pressure'}</small></span><span class="resource-episode-metrics"><b>${fmtRSS(session.rss_bytes) || '—'}</b><b>${fmtCPU(session.cpu_percent) || '—'}</b><time>${age ? `${age} ago` : 'recorded'}</time></span></summary>
        <div class="resource-episode-body">
          ${raw(hostAtCapture)}
          <div><span class="resource-eyebrow">What drove it</span><div class="resource-episode-processes">${raw(drivers || '<span>No process breakdown recorded</span>')}${omittedCount ? raw(html`<small>${omittedCount} lower-impact process${omittedCount === 1 ? '' : 'es'} omitted</small>`) : ''}</div></div>
          <div><span class="resource-eyebrow">Evidence</span>${evidence ? raw(html`<ul>${raw(evidence)}</ul>`) : raw('<p>No additional evidence recorded.</p>')}<svg class="resource-episode-spark" viewBox="0 0 220 38" preserveAspectRatio="none" role="img" aria-label="Resource trend and nearby activity before capture">${memoryPoints ? raw(html`<polyline class="resource-spark-memory" points="${memoryPoints}"/>`) : ''}${cpuPoints ? raw(html`<polyline class="resource-spark-cpu" points="${cpuPoints}"/>`) : ''}${raw(activityMarkers)}</svg></div>
          <div class="resource-episode-context">
            <div class="resource-context-head"><span class="resource-eyebrow">What happened nearby</span>${correlation ? raw('<span class="resource-correlation-badge">Observed correlation</span>') : ''}</div>
            ${correlation ? raw(html`<strong>${correlation.summary}</strong><p>Timing evidence can narrow an investigation, but does not prove which action caused the resource change.</p>`) : raw('<p>No matching activity was recorded during this pressure window.</p>')}
            <div class="resource-activity-list">${raw(activityRows || '<span>No bounded activity references were available.</span>')}</div>
            <div class="resource-context-actions">${activityOmitted ? raw(html`<small>${activityOmitted} earlier activities omitted from this view</small>`) : raw('<span></span>')}<small>${episode.activity_status === 'settling' ? 'Activity context is still settling' : 'Scoped to this captured process lifetime'}</small></div>
          </div>
        </div>
      </details>`;
    }).join('') || '<div class="resource-detail-empty">The recorder is armed. Episodes appear here when a session becomes heavy, grows rapidly, or leaves resource-holding processes behind.</div>')}</div>
  </section>`;
}

// Samples inside the last hour: the 60-minute sparklines.
function resourceLastHour(samples, now) {
  return (samples || []).filter(sample => {
    const t = Date.parse(sample && sample.at);
    return !Number.isFinite(t) || t >= now - 3600e3;
  });
}

function resourceProcessCount(f) {
  const n = Number(f.process_count || 0);
  return `${n} process${n === 1 ? '' : 'es'}`;
}

// A family's pending controls: the approval pair, Resume when paused, the
// last intervention error. Shared by the attention card and the drawer foot.
function resourceControlHTML(f) {
  const c = f.control || {};
  const approval = c.pending_id ? html`<span class="resource-approval">
      <button type="button" class="btn btn-danger btn-sm" data-action="resource-control" data-id="${c.pending_id}" data-decision="apply" data-intervention="${c.next_action || ''}">Apply ${String(c.next_action || 'intervention').replaceAll('_', ' ')}</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="resource-control" data-id="${c.pending_id}" data-decision="dismiss">Keep running</button>
    </span>` : '';
  const resume = c.paused ? html`<button type="button" class="btn btn-primary btn-sm" data-action="resource-control" data-session="${f.key}" data-decision="resume">Resume session</button>` : '';
  const error = c.last_error ? html`<details class="resource-control-error"><summary>The last action did not complete${c.paused ? '; the session is still paused' : ''}.</summary><p>${c.last_error}</p></details>` : '';
  return approval + resume + error + (c.result ? resourceOutcomeHTML(c.result) : '');
}

function resourceOutcomeHTML(r) {
  const application = {requested:'Requested',applied:'Applied',partial:'Partially applied',failed:'Failed',cancelled:'Cancelled',unknown:'Application unknown'}[r.status] || 'Application unknown';
  const verification = r.verification === 'verified' && r.verified_by === 'captured-family-absent'
    ? 'Captured family absent' : r.verification === 'observed' ? 'Resource samples observed'
      : r.verification === 'pending' ? 'Observing up to 3 samples / 15 seconds' : 'Verification unknown';
  const samples = [r.before, ...(r.after || [])].filter(Boolean).map((s,i) => {
    const metrics = [s.rss_bytes != null ? `Memory ${fmtRSS(s.rss_bytes) || '0 B'}` : 'Family memory unavailable', s.cpu_percent != null ? `CPU ${fmtCPU(s.cpu_percent) || '0%'}` : '', s.host_capacity ? `Host ${s.host_capacity}` : '', s.host_available_bytes != null ? `Available ${fmtRSS(s.host_available_bytes) || '0 B'}` : '', s.host_cpu_percent != null ? `Host CPU ${s.host_cpu_percent}%` : ''].filter(Boolean).join(' · ');
    return html`<li>${i ? `After ${i}` : 'Before'} · ${metrics}</li>`;
  }).join('');
  return html`<details class="resource-action-result"><summary>${String(r.kind || 'intervention').replaceAll('_',' ')} · ${application} · ${verification}</summary>${r.error ? raw(html`<p>${r.error}</p>`) : ''}<ul>${raw(samples)}${(r.limits || []).map(l => raw(html`<li>${l}</li>`))}</ul></details>`;
}

function resourceViewFamilyHTML(f) {
  return html`<button type="button" class="btn btn-ghost btn-sm" data-action="view-family" data-key="${f.key}">View family</button>`;
}

// One needs-attention card: name, memory · CPU · processes, the diagnosis,
// the reclaim estimate, pending controls, View family.
function resourceAttentionCardHTML(f, sessions) {
  const diagnoses = f.diagnoses || [];
  const primary = diagnoses[0] || {};
  const reclaim = fmtRSS(f.estimated_reclaim_bytes);
  const c = f.control || {};
  const state = c.state && c.state !== 'healthy' ? html`<span class="resource-control-state">${c.state}</span>` : '';
  const policy = c.policy_source === 'workspace'
    ? html`<span class="resource-policy-source">workspace policy · ${c.policy_scope || f.workspace || ''}</span>` : '';
  return html`<article class="resource-session-card needs-attention-card pressure-${primary.severity || 'warning'}" data-key="${f.key}">
    <div class="family-name">${raw(harnessChipHTML(f.name))}<strong>${familyLabel(f, sessions)}</strong></div>
    <div class="family-metrics"><b>${fmtRSS(f.rss_bytes) || '—'}</b> memory · <b>${fmtCPU(f.cpu_percent) || '—'}</b> CPU · ${resourceProcessCount(f)}</div>
    <p class="resource-diagnosis">${raw(resourceDiagnosisText(primary))}${diagnoses.length > 1 ? raw(html` <small>+${diagnoses.length - 1} more</small>`) : ''}</p>
    <div class="resource-session-foot">
      ${reclaim ? raw(html`<span class="resource-reclaim">up to ${reclaim} reclaimable</span>`) : ''}
      ${raw(state)}${raw(policy)}${raw(resourceControlHTML(f))}
      ${raw(resourceViewFamilyHTML(f))}
    </div>
  </article>`;
}

function resourceAttentionHTML(families, sessions) {
  const cards = families.map(f => resourceAttentionCardHTML(f, sessions)).join('');
  return html`<section class="needs-attention" aria-label="Families that need attention">
    <h3 class="family-section-head">Needs attention${families.length ? raw(html`<span>${families.length}</span>`) : ''}</h3>
    ${cards ? raw(html`<div class="needs-attention-cards">${raw(cards)}</div>`) : raw('<div class="needs-attention-empty">Every family is within its thresholds.</div>')}
  </section>`;
}

// One compact family row: name, memory, CPU, processes, the 60-minute RSS
// sparkline, View family. nested indents an orchestrated child.
function resourceFamilyRowHTML(f, sessions, nested, now) {
  const points = resourceSparkPoints(resourceLastHour(f.samples, now), 'rss_bytes', 120, 24);
  const primary = (f.diagnoses || [])[0];
  const n = Number(f.process_count || 0);
  return html`<div class="family-row${nested ? ' nested' : ''}${primary ? ` pressure-${primary.severity || 'warning'}` : ''}">
    <span class="family-name" title="${f.workspace || ''}"><strong>${familyLabel(f, sessions)}</strong></span>
    <span class="resource-metric"><b>${fmtRSS(f.rss_bytes) || '—'}</b><small>memory</small></span>
    <span class="resource-metric"><b>${fmtCPU(f.cpu_percent) || '—'}</b><small>CPU</small></span>
    <span class="resource-metric"><b>${n}</b><small>process${n === 1 ? '' : 'es'}</small></span>
    <svg class="resource-spark" viewBox="0 0 120 24" preserveAspectRatio="none" role="img" aria-label="Memory over the last hour">${points ? raw(html`<polygon class="resource-spark-area" points="0,24 ${points} 120,24"/><polyline class="resource-spark-memory" points="${points}"/>`) : ''}</svg>
    ${raw(resourceViewFamilyHTML(f))}
  </div>`;
}

// A folded family row (collapseFamilyRows): "label ×N" with summed memory,
// CPU and processes; open, it lists each family as a nested row.
function resourceFamilyDupHTML(d, sessions, open, now) {
  const n = Number(d.process_count || 0);
  const kids = open
    ? html`<div class="family-children">${d.families.map(f => raw(resourceFamilyRowHTML(f, sessions, true, now)))}</div>` : '';
  return html`<div class="family-branch family-dup${open ? ' open' : ''}">
    <div class="family-row">
      <span class="family-name"><button type="button" class="family-dup-toggle" data-action="toggle-family-dup" data-key="${d.key}" aria-expanded="${open}"><strong>${d.label}</strong><span class="family-dup-count">×${d.families.length}</span><svg class="icon"><use href="#i-arrow"/></svg></button></span>
      <span class="resource-metric"><b>${fmtRSS(d.rss_bytes) || '—'}</b><small>memory</small></span>
      <span class="resource-metric"><b>${fmtCPU(d.cpu_percent) || '—'}</b><small>CPU</small></span>
      <span class="resource-metric"><b>${n}</b><small>process${n === 1 ? '' : 'es'}</small></span>
    </div>${raw(kids)}
  </div>`;
}

// resourceFamilyGroupCounts: a harness group's head text — family count,
// total memory and CPU.
function resourceFamilyGroupCounts(g) {
  const n = g.infra ? g.rows.length : g.families;
  return `${n} ${g.infra ? 'tracked' : n === 1 ? 'family' : 'families'} · ${fmtRSS(g.rss) || '—'} · ${fmtCPU(g.cpu) || '—'} CPU`;
}

// One harness group's shell (resourceFamilyGroups): mark, name and
// resourceFamilyGroupCounts in the head, an empty body that
// resourceFamilyGroupRows fills through patchList; open by default only when
// a family in it needs attention.
function resourceFamilyGroupHTML(g, sessions, flagged, totalRss = 0) {
  const open = g.rows.some(r => [r.family, ...r.children].some(f => flagged.has(f.key)));
  const head = g.infra ? '<span class="family-group-title">Infrastructure</span>' : harnessChipHTML(g.key, { label: true });
  const pct = totalRss > 0 && g.rss > 0 ? Math.max(4, Math.min(100, (g.rss / totalRss) * 100)).toFixed(1) : '';
  return html`<details class="family-group${g.infra ? ' infra' : ''}" data-harness="${g.key}"${open ? raw(' open') : ''}>
    <summary class="family-group-head">${raw(head)}${pct ? raw(html`<span class="family-mem-bar" title="Memory share"><span class="family-mem-fill" data-w="${pct}"></span></span>`) : ''}<span class="family-group-counts">${resourceFamilyGroupCounts(g)}</span></summary>
    <div class="family-group-body"></div>
  </details>`;
}

// resourceFamilyGroupRows: a harness group's body as patchList items keyed
// by family key, or by group:<harness>|<label> for families with an
// identical label folded into one expandable row; dupOpen maps a folded
// row's key to its expanded state (unset: open while it holds a family that
// needs attention).
function resourceFamilyGroupRows(g, sessions, flagged, now, dupOpen) {
  const branch = r => {
    const kids = r.children.length
      ? html`<div class="family-children">${r.children.map(c => raw(resourceFamilyRowHTML(c, sessions, true, now)))}</div>` : '';
    return html`<div class="family-branch">${raw(resourceFamilyRowHTML(r.family, sessions, false, now))}${raw(kids)}</div>`;
  };
  const folded = g.infra
    ? g.rows.map(r => ({ dup: false, row: r }))
    : collapseFamilyRows(g.rows, g.key, f => familyLabel(f, sessions));
  return folded.map(x => {
    if (!x.dup) return { key: String(x.row.family.key), html: branch(x.row) };
    const set = dupOpen && Object.prototype.hasOwnProperty.call(dupOpen, x.key);
    return { key: x.key, html: resourceFamilyDupHTML(x, sessions, set ? !!dupOpen[x.key] : x.families.some(f => flagged.has(f.key)), now) };
  });
}

function resourcePolicyLineHTML(control) {
  const limits = [
    control.max_rss_bytes ? `${fmtRSS(control.max_rss_bytes)} memory` : '',
    control.max_cpu_percent ? `${fmtCPU(control.max_cpu_percent)} CPU` : ''
  ].filter(Boolean).join(' · ');
  const ladder = (control.interventions || []).map(step => String(step.action || '').replaceAll('_', ' ')).join(' → ');
  const overrides = (control.workspace_overrides || []).length;
  const pending = (control.pending || []).length;
  return html`<div class="resource-policy"><span><b>${control.mode || 'observe'}</b> machine policy${limits ? ` · ${limits}` : ' · budgets disabled'}${control.sustain_seconds ? ` · ${Number(control.sustain_seconds)}s grace` : ''}${ladder ? ` · ${ladder}` : ''} · ${overrides} workspace override${overrides === 1 ? '' : 's'}</span><span><span>${pending} approval${pending === 1 ? '' : 's'} pending</span><button type="button" class="btn btn-ghost btn-sm" data-action="edit-resource-policy">Edit policy</button></span></div>`;
}

// Resources tab, top to bottom: the machine strip, needs attention (at most
// five), families grouped by harness with orchestrated children nested and
// infrastructure trailing, then the policy line. Keyed through patchList so
// a group's open state survives the 30s reconcile. View family opens the
// family drawer (app.js) instead of leaving the tab.
function renderResourceMissionControl() {
  const SA = window.SA;
  const container = document.getElementById('resource-board');
  const observed = document.getElementById('resource-observed');
  if (!container) return;
  const snapshot = SA.t.resources;
  if (!snapshot) return;

  if (observed) {
    const age = snapshot.observed_at ? fmtAge(snapshot.observed_at, Date.now()) : '';
    observed.textContent = age ? `${age} ago` : 'Live';
  }

  const families = snapshot.sessions || [];
  if (SA.selectedResourceKey && !families.some(f => f.key === SA.selectedResourceKey)) {
    SA.clearResourceSelection();
  }
  const parts = [];
  let rowsOf = null;
  const strip = resourceHostContextHTML(snapshot.host);
  if (strip) parts.push({ key: 'strip', html: strip });
  if (!families.length) {
    parts.push({ key: 'empty', html: '<div class="empty"><svg class="icon"><use href="#i-activity"/></svg><span>No attributed agent resource use right now</span></div>' });
  } else {
    const sessions = SA.t.sessions || [];
    const now = Date.now();
    const attention = resourceNeedsAttention(families, 5);
    const flagged = new Set(attention.map(f => f.key));
    const groups = resourceFamilyGroups(families, sessions);
    const count = groups.reduce((n, g) => n + g.families, 0);
    const infra = groups.filter(g => g.infra).reduce((n, g) => n + g.rows.length, 0);
    const totalRss = groups.reduce((n, g) => n + g.rss, 0);
    parts.push({ key: 'attention', html: resourceAttentionHTML(attention, sessions) });
    parts.push({ key: 'families-head', html: html`<h3 class="family-section-head">Families by harness<span>${count} ${count === 1 ? 'family' : 'families'}${infra ? ` · ${infra} infrastructure` : ''}</span></h3>` });
    // A group's shell hashes by key alone: its counts change in place and
    // its body reconciles per row, so a metric update rebuilds only the rows
    // that changed.
    for (const g of groups) parts.push({ key: 'group:' + g.key, group: g, shell: 'group:' + g.key, html: resourceFamilyGroupHTML(g, sessions, flagged, totalRss) });
    rowsOf = g => resourceFamilyGroupRows(g, sessions, flagged, now, SA.familyDupOpen);
  }
  parts.push({ key: 'policy', html: resourcePolicyLineHTML(snapshot.control || {}) });
  const results = (snapshot.interventions || []).slice(-5).reverse();
  if (results.length) parts.push({key:'results',html:html`<section aria-label="Recent intervention results"><h3 class="family-section-head">Recent intervention results</h3>${results.map(r => raw(resourceOutcomeHTML(r)))}</section>`});
  patchList(container, parts, { key: p => p.key, html: p => p.html, hash: p => p.shell || p.html });
  const rowOpts = { key: r => r.key, html: r => r.html };
  const totalGroupRss = parts.reduce((n, p) => n + (p.group ? p.group.rss : 0), 0);
  for (const p of parts) {
    if (!p.group || !rowsOf) continue;
    const node = Array.from(container.children).find(n => n._saKey === p.key);
    if (!node) continue;
    const counts = node.querySelector('.family-group-counts');
    const text = resourceFamilyGroupCounts(p.group);
    if (counts && counts.textContent !== text) counts.textContent = text;
    const fill = node.querySelector('.family-mem-fill');
    if (fill && totalGroupRss > 0) fill.dataset.w = p.group.rss > 0 ? Math.max(4, Math.min(100, (p.group.rss / totalGroupRss) * 100)).toFixed(1) : '0';
    patchList(node.querySelector('.family-group-body'), rowsOf(p.group), rowOpts);
  }
  applyInlineMetrics(container);
}

// Family drawer (app.js openFamilyDrawer): the inspector View family opens
// beside the board. Keyed sections for patchList, so the 30s refill keeps
// the unchanged ones; the process table's Show more rides in ctx.expanded.
// ctx: { sessions, events, flags, expanded, now }.
function familyDrawerSections(f, ctx) {
  const c = ctx || {};
  const now = c.now || Date.now();
  const procs = [...(f.processes || [])].sort((a, b) => Number(b.rss_bytes || 0) - Number(a.rss_bytes || 0));
  const pids = new Set(procs.map(p => Number(p.pid)).filter(Number.isFinite));
  if (f.root_pid) pids.add(Number(f.root_pid));
  const nameOf = new Map(procs.map(p => [Number(p.pid), p.name]));
  const ws = f.workspace && f.workspace !== '/' ? f.workspace : '';
  const head = html`<div class="family-drawer-head">${raw(harnessChipHTML(f.name, { label: true }))}${ws ? raw(html`<button type="button" class="sd-path" data-action="copy-path" data-path="${ws}" title="${ws} — click to copy">${middleTruncate(ws, 48)}</button>`) : ''}</div>`;

  const samples = resourceLastHour(f.samples, now);
  const memPoints = resourceSparkPoints(samples, 'rss_bytes', 480, 56);
  const cpuPoints = resourceSparkPoints(samples, 'cpu_percent', 480, 56);
  const diagnoses = f.diagnoses || [];
  const evidence = diagnoses.flatMap(d => d.evidence || []);
  const reclaim = fmtRSS(f.estimated_reclaim_bytes);
  const usage = html`<section class="family-drawer-section">
    <h4>Memory and CPU <small>last 60 min</small></h4>
    <div class="family-drawer-now"><span><b>${fmtRSS(f.rss_bytes) || '—'}</b> memory</span><span><b>${fmtCPU(f.cpu_percent) || '—'}</b> CPU</span>${reclaim ? raw(html`<span><b>${reclaim}</b> reclaimable</span>`) : ''}</div>
    <svg class="family-drawer-spark" viewBox="0 0 480 56" preserveAspectRatio="none" role="img" aria-label="Memory and CPU over the last hour">${memPoints ? raw(html`<polygon class="resource-spark-area" points="0,56 ${memPoints} 480,56"/><polyline class="resource-spark-memory" points="${memPoints}"/>`) : ''}${cpuPoints ? raw(html`<polyline class="resource-spark-cpu" points="${cpuPoints}"/>`) : ''}</svg>
    ${diagnoses.length ? diagnoses.map(d => raw(html`<p class="resource-diagnosis">${raw(resourceDiagnosisText(d))}</p>`)) : raw('<p class="resource-diagnosis quiet">Within current thresholds</p>')}
    ${evidence.length ? raw(html`<ul class="family-drawer-evidence">${evidence.map(item => raw(html`<li>${item}</li>`))}</ul>`) : ''}
  </section>`;

  const orphan = p => !!p.is_orphan || (Number(p.pid) !== Number(f.root_pid) && !pids.has(Number(p.ppid)));
  const row = p => html`<tr class="family-proc-row${orphan(p) ? ' orphan' : ''}">
      <td>${p.name || 'process'}${orphan(p) ? raw(' <span class="agent-status orphan">leftover</span>') : ''}</td>
      <td>${Number(p.pid || 0)}</td><td>${fmtRSS(p.rss_bytes) || '—'}</td><td>${fmtCPU(p.cpu_percent) || '—'}</td><td>${p.started_at ? fmtAge(p.started_at, now) : '—'}</td>
    </tr>`;
  const cap = cappedList(procs, 12, null, 'family-procs:' + f.key, c.expanded);
  const table = html`<section class="family-drawer-section">
    <h4>Processes <small>${procs.length}</small></h4>
    <table class="family-drawer-procs"><thead><tr><th>Name</th><th>PID</th><th>Memory</th><th>CPU</th><th>Age</th></tr></thead><tbody>${cap.shown.map(p => raw(row(p)))}</tbody></table>
    ${raw(cap.more)}
  </section>`;

  const kinds = { 8: 'TOOL USE', 9: 'PROXY HIT', 5: 'NET CONN' };
  const recent = filterEventsByPids(c.events, [...pids]).slice(0, 30);
  const eventRow = e => {
    const detail = e.detail || e.path || (e.remote_host ? `${e.remote_host}:${e.remote_port}` : '');
    return html`<div class="family-event"><time>${fmtTime(new Date(e.ts))}</time><span class="event-kind">${kinds[e.kind] || 'EVENT'}</span><span><b>${nameOf.get(Number(e.pid)) || 'process'}</b> ${detail}</span></div>`;
  };
  const activity = html`<section class="family-drawer-section">
    <h4>Recent activity <small>${recent.length}</small></h4>
    ${recent.length ? raw(html`<div class="family-drawer-events">${recent.map(e => raw(eventRow(e)))}</div>`) : raw('<p class="family-drawer-empty">No events from these processes in the loaded window.</p>')}
    <button type="button" class="link-btn" data-action="family-events" data-key="${f.key}">Open in Events</button>
  </section>`;

  const found = (c.flags || []).filter(fl => fl && !fl.acknowledged && pids.has(Number(fl.pid)));
  const findingRow = fl => {
    const sev = fl.severity >= 3 ? 's3' : fl.severity === 2 ? 's2' : 's1';
    const age = fl.ts ? fmtAge(fl.ts, now) : '';
    return html`<div class="family-finding"><span class="sev ${sev}">●</span><span>${fl.title || ruleTitle(fl.rule)}</span>${age ? raw(html`<time>${age} ago</time>`) : ''}</div>`;
  };
  const findings = html`<section class="family-drawer-section">
    <h4>Findings <small>${found.length}</small></h4>
    ${raw(found.length ? found.map(findingRow).join('') + '<button type="button" class="link-btn" data-action="goto-tab" data-tab="home" data-group="findings">Open Findings</button>' : '<p class="family-drawer-empty">No open findings for these processes.</p>')}
  </section>`;

  return [
    { key: 'head', html: head }, { key: 'usage', html: usage }, { key: 'procs', html: table },
    { key: 'activity', html: activity }, { key: 'findings', html: findings },
  ];
}

// The drawer foot: pending controls, Terminate orphans (N), Terminate family
// (the root's process tree through the existing /kill confirm).
function familyDrawerFootHTML(f, label) {
  const orphans = Number(f.orphan_count || 0);
  return resourceControlHTML(f)
    + (orphans > 0 ? html`<button type="button" class="btn btn-danger btn-sm" data-action="kill-family-orphans" data-key="${f.key}"><svg class="icon"><use href="#i-power"/></svg><span>Terminate orphans (${orphans})</span></button>` : '')
    + html`<button type="button" class="btn btn-danger btn-sm" data-action="kill" data-pid="${Number(f.root_pid || 0)}" data-started="${f.root_started_at || ''}" data-family="${label || ''}"><svg class="icon"><use href="#i-power"/></svg><span>Terminate family</span></button>`;
}

// History tab: the pressure flight recorder on its own page. It was stacked
// under the live resource view where a single episode (host at capture, the
// process breakdown, evidence, a sparkline and nearby activity) opened inline
// and buried everything else.
function renderResourceHistory() {
  const SA = window.SA;
  const board = document.getElementById('history-board');
  const observed = document.getElementById('history-observed');
  if (!board) return;
  // Episodes moved off /resources onto /resources/episodes (the hot payload
  // dropped ~0.5 MB of historical detail no live view rendered).
  const snapshot = { episodes: SA.t.episodes || [] };
  if (observed) {
    const episodes = snapshot.episodes.length;
    observed.textContent = episodes ? `${episodes} episode${episodes === 1 ? '' : 's'}` : 'None yet';
  }
  board.innerHTML = resourceFlightRecorderHTML(snapshot);
}

// Findings-by-rule chart: one bar per rule, ranked by count in the window.
// The point is shape — "is one rule dominating?" — not exact values.
function renderChartFlags() {
  const SA = window.SA;
  const el = document.getElementById('chart-flags');
  const total = document.getElementById('chart-flags-total');
  if (!el) return;
  const flags = SA.t.flagsView || [];
  if (total) total.textContent = flags.length;
  if (!flags.length) {
    el.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-alert"/></svg><span>No findings in the window</span></div>`;
    return;
  }
  const byRule = {};
  for (const f of flags) {
    byRule[f.rule] = byRule[f.rule] || { n: 0, crit: 0 };
    byRule[f.rule].n++;
    if ((f.severity || 0) >= 3) byRule[f.rule].crit++;
  }
  const rows = Object.entries(byRule)
    .sort((a, b) => b[1].n - a[1].n)
    .map(([rule, v]) => ({
      label: ruleTitle(rule),
      value: v.n,
      cls: v.crit > 0 ? 'crit' : 'warn',
      sub: v.crit > 0 ? `${v.crit} critical` : '',
      titleAttr: rule,
    }));
  el.innerHTML = hbarsHTML(rows);
  applyInlineMetrics(el);
}

// memoryRowsByFamily: one memory row per live process family. Durable
// sessions group by root pid; each family counts its tree's RSS once, however
// many sessions share it. Sessions without a live root are dropped. A family
// is infra when its tree root is (sessions carry no kind). Rows are ranked by
// RSS, largest first. Pure.
function memoryRowsByFamily(sessions, trees) {
  const byRoot = {};
  for (const t of trees || []) if (t && t.root) byRoot[Number(t.root.pid)] = t;
  const families = new Map();
  for (const s of sessions || []) {
    const pid = Number(s && s.root_pid) || 0;
    if (!pid || !byRoot[pid]) continue;
    if (!families.has(pid)) families.set(pid, []);
    families.get(pid).push(s);
  }
  const rows = [];
  for (const [pid, fam] of families) {
    const t = byRoot[pid];
    const label = familyLabel({ root_pid: pid, name: t.root.name, workspace: t.root.cwd }, fam);
    rows.push({
      pid,
      label: fam.length > 1 ? `${label} · ${fam.length} sessions` : label,
      rss: Number(t.rss_bytes || 0),
      infra: t.root.kind === 'infra',
    });
  }
  return rows.filter(r => r.rss > 0).sort((a, b) => b.rss - a.rss);
}

// Memory-by-family chart: resident memory per live process family, ranked.
// Uses the durable session rows grouped onto live tree RSS; falls back to the
// process-tree families when the daemon predates the session spine. Rows are
// keyed by family root pid, so an unchanged row keeps its node.
function renderChartMemory() {
  const SA = window.SA;
  const el = document.getElementById('chart-memory');
  const total = document.getElementById('chart-mem-total');
  if (!el) return;
  const trees = (SA.t.status && SA.t.status.trees) || [];
  let families = memoryRowsByFamily(SA.t.sessions || [], trees);

  if (!families.length) {
    // Legacy fallback: process-tree families.
    families = trees.map(t => ({
      pid: t.root && t.root.pid,
      label: familyLabel({ root_pid: t.root && t.root.pid, name: t.root && t.root.name, workspace: t.root && t.root.cwd }, []),
      rss: Number(t.rss_bytes || 0),
      infra: !!(t.root && t.root.kind === 'infra'),
    })).filter(s => s.rss > 0);
  }
  if (total) total.textContent = families.filter(f => !f.infra).length;
  if (!families.length) {
    el.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-agent"/></svg><span>No attributed sessions yet</span></div>`;
    return;
  }
  const top = families.sort((a, b) => b.rss - a.rss).slice(0, 8);
  const max = Math.max(1, ...top.map(f => f.rss));
  const fmt = v => fmtRSS(v) || '0 B';
  patchList(el, top, {
    key: f => f.pid,
    html: f => hbarRowHTML({ label: f.label, value: f.rss, cls: f.infra ? 'infra' : '', sub: f.infra ? 'infra' : '' }, max, fmt),
  });
  applyInlineMetrics(el);
}

// Spend: the stat-strip tile (24h total, by repo, from SA.t.costs) and the
// Spend card (SA.t.costsCard: the dimension and window its controls chose),
// headed by one plan-headroom line per SA.t.costPlans entry. Plan and
// unpriced calls are counted, never priced. While the daemon recomputes an
// old report it answered from its usage cache (spendUpdating), the card head
// says so and the tile's line ends "updating".
function syncSpendDayGuidance() {
  const guidance = document.getElementById('spend-day-guidance');
  const showDayGuidance = document.getElementById('spend-by')?.value === 'day';
  if (guidance) guidance.hidden = !showDayGuidance;
  return showDayGuidance;
}

function renderSpend() {
  const SA = window.SA;
  const showDayGuidance = syncSpendDayGuidance();
  const report = SA.t.costs;
  const total = (report && report.total) || {};
  const num = document.getElementById('count-spend');
  const hint = document.getElementById('hint-spend');
  if (num) num.textContent = Number(total.calls) ? fmtUSD(total.cost_usd) : '—';
  if (hint) hint.textContent = [spendHintText(total), spendUpdating(report) ? 'updating…' : ''].filter(Boolean).join(' · ');
  const spendFact = document.getElementById('home-spend-fact');
  if (spendFact) {
    const cardTotal = (SA.t.costsCard && SA.t.costsCard.total) || total;
    const calls = Number(cardTotal.calls || 0);
    spendFact.textContent = calls ? `${fmtUSD(cardTotal.cost_usd)} · ${calls} call${calls === 1 ? '' : 's'}` : (spendHintText(total) || '—');
  }
  const notice = document.getElementById('spend-cache');
  if (notice) {
    const state = SA.t.spendRefresh || {};
    const saved = [report, SA.t.costsCard].some(r => r && (!r.refreshing || r.generated_at || Number(r.total && r.total.calls)))
      || !!(SA.t.costPlans && SA.t.costPlans.plans && SA.t.costPlans.plans.length);
    const text = state.delayed ? (saved ? 'Refresh delayed · showing saved usage' : 'Usage is taking longer to load · retrying…')
      : state.loading ? 'Refreshing usage…' : spendCacheText([report, SA.t.costsCard]);
    notice.textContent = text;
    notice.hidden = !text;
  }

  const el = document.getElementById('spend-card');
  if (!el) return;
  let plansEl = el.firstElementChild;
  let body = plansEl && plansEl.nextElementSibling;
  if (el.childElementCount !== 2 || plansEl.className !== 'spend-plans' || body.className !== 'spend-body') {
    el.innerHTML = '<div class="spend-plans"></div><div class="spend-body"></div>';
    plansEl = el.firstElementChild;
    body = plansEl.nextElementSibling;
  }
  const plans = SA.t.costPlans && Array.isArray(SA.t.costPlans.plans) ? SA.t.costPlans.plans : [];
  patchList(plansEl, spendPlanItems(plans), { key: i => i.key, html: i => i.html });

  const card = SA.t.costsCard;
  if (!card || (card.refreshing && !card.generated_at && !Number(card.total && card.total.calls))) {
    body.innerHTML = html`<div class="empty"><span>Refreshing usage…</span></div>`;
    return;
  }
  const rows = Array.isArray(card.rows) ? card.rows : [];
  if (!rows.some(row => Number(row.calls) > 0 || Number(row.cost_usd) > 0)) {
    body.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-activity"/></svg><span>No model calls in this window.</span></div>`;
    return;
  }
  // Keyed through patchList so the slow refresh keeps unchanged rows and
  // the day bars' horizontal scroll.
  const day = card.by === 'day';
  const cls = day ? 'spend-bars' : 'spend-list';
  let wrap = body.firstElementChild;
  if (!wrap || body.childElementCount !== (day ? 2 : 1) || wrap.className !== cls) {
    body.innerHTML = html`<div class="${cls}"${day ? raw(' role="group" aria-label="Daily usage dates" aria-describedby="spend-day-guidance"') : ''}></div>${day ? raw('<div class="spend-day-inspector"></div>') : ''}`;
    wrap = body.firstElementChild;
  }
  if (day) {
    if (showDayGuidance) wrap.setAttribute('aria-describedby', 'spend-day-guidance');
    else wrap.removeAttribute('aria-describedby');
  }
  const left = wrap.scrollLeft;
  const focusedDay = wrap.contains(document.activeElement) ? document.activeElement.dataset.day : null;
  const items = day ? spendDayItems(rows, SA.t.spendDay) : spendListItems(rows, 8, { by: card.by, expanded: SA.expanded });
  patchList(wrap, items, { key: i => i.key, html: i => i.html });
  if (focusedDay) Array.from(wrap.children).find(node => node.dataset.day === focusedDay)?.focus({ preventScroll: true });
  wrap.scrollLeft = left;
  if (day) {
    const inspector = wrap.nextElementSibling;
    const selected = rows.find(row => row.key === SA.t.spendDay);
    const html = selected ? spendDayDetailHTML(selected, card, SA.t.costsCardTZ, SA.t.spendDayReport, SA.t.spendDayRefresh, SA.expanded) : '';
    patchSpendDayInspector(inspector, html);
  }
}

// A refreshed breakdown may replace or reorder its rows. Restore only focus
// already owned by this inspector, using repository identity rather than position.
function patchSpendDayInspector(inspector, html) {
  if (inspector._saMarkup === html) return;
  const active = document.activeElement;
  const owned = inspector.contains(active);
  const repo = owned ? active.closest('[data-spend-repo]')?.dataset.spendRepo : undefined;
  const action = owned ? active.dataset.action : undefined;
  inspector.innerHTML = html;
  inspector._saMarkup = html;
  if (!owned) return;
  const rows = Array.from(inspector.querySelectorAll('[data-spend-repo]'));
  const target = repo !== undefined ? rows.find(node => node.dataset.spendRepo === repo)
    : Array.from(inspector.querySelectorAll('[data-action]')).find(node => node.dataset.action === action);
  (target || inspector.querySelector('[data-action="reset-spend-day"]')
    || document.querySelector('[data-action="select-spend-day"][aria-pressed="true"]')
    || document.querySelector('[data-action="select-spend-day"]'))?.focus({ preventScroll: true });
}

// Match the server's fixed-offset day buckets, including truncated boundary
// days. Do not use local Date midnights: across DST they differ from /costs.
function spendDayWindow(day, report, tzMinutes) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(day || '')) || !report) return null;
  const midnight = Date.parse(`${day}T00:00:00Z`);
  if (!Number.isFinite(midnight) || new Date(midnight).toISOString().slice(0, 10) !== day) return null;
  const tz = Number(tzMinutes);
  if (tzMinutes === undefined || tzMinutes === null || !Number.isInteger(tz) || Math.abs(tz) > 840) return null;
  const start = midnight - tz * 60000;
  const end = start + 86400000;
  const since = Math.max(start, Date.parse(report.since));
  const until = Math.min(end, Date.parse(report.until));
  if (!Number.isFinite(since) || !Number.isFinite(until) || since >= until) return null;
  return { since: new Date(since).toISOString(), until: new Date(until).toISOString(), tz, partial: since !== start || until !== end };
}

function spendOffsetLabel(tz) {
  const minutes = Math.abs(tz);
  return `UTC${tz < 0 ? '−' : '+'}${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
}

function spendDayRangeText(day, range) {
  if (!range) return 'Time range unavailable';
  if (!range.partial) return `Day grouped at ${spendOffsetLabel(range.tz)}`;
  const clock = timestamp => {
    const local = new Date(Date.parse(timestamp) + range.tz * 60000).toISOString();
    // The exclusive end at next midnight is the end of the selected day.
    if (local.slice(0, 10) !== day && local.slice(11, 19) === '00:00:00') return '24:00';
    const time = local.slice(11, 19);
    return time.endsWith(':00') ? time.slice(0, 5) : time;
  };
  return `Partial day · ${clock(range.since)}–${clock(range.until)} · ${spendOffsetLabel(range.tz)}`;
}

function spendDayDetailHTML(row, card, tz, report, state, expanded) {
  state = state || {};
  const range = spendDayWindow(row.key, card, tz);
  // Never show a saved breakdown belonging to another day or report window.
  const matching = range && report && Date.parse(report.since) === Date.parse(range.since)
    && Date.parse(report.until) === Date.parse(range.until) && report.by === 'repo';
  const available = matching && (!report.refreshing || report.generated_at || Number(report.total && report.total.calls));
  const status = !range ? 'Day breakdown unavailable: chart time range is missing.'
    : state.error ? `Day breakdown unavailable: ${state.error}`
    : state.delayed ? (available ? 'Refresh delayed · showing saved breakdown' : 'Day breakdown unavailable · refresh delayed')
    : state.loading || (matching && report.refreshing) ? (available ? spendCacheText([report]) || 'Refreshing day breakdown…' : 'Loading day breakdown…')
    : !available ? 'Day breakdown unavailable.' : '';
  const rows = available && Array.isArray(report.rows) ? report.rows : [];
  const breakdown = available ? html`<h4>By repository</h4><div class="spend-list">${raw(spendListItems(rows, 8, { by: 'repo', expanded, dayDetail: true }).map(item => item.html).join('') || '<p>No model calls recorded for this day.</p>')}</div>` : '';
  return html`<section class="spend-day-detail" aria-label="Selected day usage">
    <div class="spend-day-detail-head"><h3>${row.key}</h3><button type="button" class="btn btn-ghost btn-sm" data-action="reset-spend-day">Clear selection</button></div>
    <p class="spend-day-range">${spendDayRangeText(row.key, range)}</p>
    <p class="spend-day-summary"><strong>${spendRowCost(row)}</strong> · ${spendHintText(row) || '0 calls'}${Number(row.local_calls) ? ` · ${Number(row.local_calls)} local` : ''}</p>
    ${status ? raw(html`<p class="spend-day-status" role="status">${status}</p>`) : ''}${raw(breakdown)}
  </section>`;
}

function spendRowCost(row, compact) {
  const calls = Number(row.calls) || 0;
  if (calls && Number(row.plan_calls) === calls) return 'plan';
  if (!Number(row.cost_usd) && calls && Number(row.unpriced_calls) === calls) return 'unpriced';
  if (!Number(row.cost_usd) && calls && Number(row.local_calls) === calls) return 'local';
  return compact ? fmtUSDCompact(row.cost_usd) : fmtUSD(row.cost_usd);
}

// spendUpdating: whether a /costs report is shown while the daemon
// recomputes it, including a cold cache with no computed result yet.
function spendUpdating(r, nowMs) {
  return !!(r && r.refreshing);
}

// spendCacheText: the Spend card's notice while spendUpdating holds for a
// shown report — "Updating usage cache… (cached 3h ago)", the oldest one's
// age; '' when it holds for none.
function spendCacheText(reports, nowMs) {
  const shown = (reports || []).filter(r => spendUpdating(r, nowMs));
  if (!shown.length) return '';
  const at = Math.min(...shown.map(r => Date.parse(r.generated_at)).filter(isFinite));
  return 'Refreshing usage…' + (isFinite(at) ? ` · saved ${fmtAge(new Date(at).toISOString(), nowMs)} ago` : '');
}

// spendHintText: the stat-strip line under the 24h spend — "N calls", then
// " · P on plans" and " · U unpriced" when non-zero; '' with no calls.
function spendHintText(total) {
  const t = total || {};
  const calls = Number(t.calls) || 0;
  if (!calls) return '';
  const plan = Number(t.plan_calls) || 0;
  const unpriced = Number(t.unpriced_calls) || 0;
  return `${calls} call${calls === 1 ? '' : 's'}`
    + (plan ? ` · ${plan} on plans` : '')
    + (unpriced ? ` · ${unpriced} unpriced` : '');
}

// planWindowLabel: a rate-limit window's length — 10080 min "weekly", 300
// "5-hour", else "<n>h".
function planWindowLabel(minutes) {
  const m = Number(minutes) || 0;
  if (m === 10080) return 'weekly';
  if (m === 300) return '5-hour';
  return `${Math.round((m / 60) * 10) / 10}h`;
}

// planLineText: one /costs/plans entry as "Codex Pro · codex · weekly 52%
// used · resets Fri 3:10 PM" (local time), one clause per window.
function planLineText(p) {
  const cap = s => { s = String(s || ''); return s ? s[0].toUpperCase() + s.slice(1) : ''; };
  const sharing = Array.isArray(p.homes) && p.homes.length > 1 ? `shared by ${p.homes.length} homes` : String(p.home || '');
  const parts = [[cap(p.harness), cap(p.plan_type)].filter(Boolean).join(' '), sharing];
  if (p.harness === 'codex' && !p.account_key) parts.push('Account unverified — may overlap a shared account');
  for (const w of Array.isArray(p.windows) ? p.windows : []) {
    const reset = Date.parse(w.resets_at);
    parts.push(`${planWindowLabel(w.window_minutes)} ${Math.round(Number(w.used_percent) || 0)}% used`
      + (isNaN(reset) ? '' : ` · resets ${fmtDayClock(new Date(reset))}`));
  }
  return parts.filter(Boolean).join(' · ');
}

function planObservationHTML(value) {
  const unavailable = 'Observation time unavailable';
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(value)
    || Number(value.slice(0, 4)) <= 1) return unavailable;
  const date = new Date(value);
  const calendar = new Date(value.slice(0, 19).toUpperCase() + 'Z');
  if (!isFinite(date.getTime()) || !isFinite(calendar.getTime()) || calendar.toISOString().slice(0, 19) !== value.slice(0, 19).toUpperCase()) return unavailable;
  const text = `${EVENT_MONTHS[date.getMonth()]} ${date.getDate()}, ${date.getFullYear()} ${fmtDayClock(date).slice(4)}`;
  return html`Observed <time datetime="${date.toISOString()}">${text}</time>`;
}

// spendPlanItems: the Spend card's plan-headroom lines as patchList items
// { key: "plan:<home>", html } — the line, then one bar per window filled to
// used_percent. No items for an empty list.
function spendPlanItems(plans) {
  const unverified = p => p.harness === 'codex' && !p.account_key;
  return [...(plans || [])].sort((a, b) => Number(unverified(a)) - Number(unverified(b))).map(p => {
    const bars = (Array.isArray(p.windows) ? p.windows : []).map(w => {
      const pct = Math.min(100, Math.max(0, Number(w.used_percent) || 0));
      const cls = pct >= 90 ? ' crit' : pct >= 75 ? ' warn' : '';
      return html`<span class="hbar-track" title="${planWindowLabel(w.window_minutes)}"><span class="hbar-fill${cls}" data-w="${pct.toFixed(1)}"></span></span>`;
    }).join('');
    const line = html`<div class="spend-plan${unverified(p) ? ' spend-plan-unverified' : ''}">
      <span class="spend-plan-text">${planLineText(p)} · ${raw(planObservationHTML(p.seen_at))}</span>${raw(bars)}
    </div>`;
    return { key: `plan:${p.account_key ? p.account_key + ':' + (p.limit_id || '') : p.home_path || p.home}`,
      html: unverified(p) ? html`<details class="spend-plan-history"><summary>Unverified quota observation · ${p.home || p.harness}</summary>${raw(line)}</details>` : line };
  });
}

// spendListItems: the Spend card's repo/provider/model list as patchList
// items { key: "<by>:<row key>", html } — the top n rows by cost (key,
// harness chip, calls, cost), then the Show more button (list key "spend").
// opts: { by, expanded }. A by=provider "(unknown)" row says the provider
// was not recorded; a row whose calls are all on plans reads "plan" where
// the cost goes.
function spendListItems(rows, n, opts) {
  opts = opts || {};
  const list = rows || [];
  const row = r => {
    const calls = Number(r.calls) || 0;
    const unknown = opts.by === 'provider' && r.key === '(unknown)';
    const label = [r.key, spendRowCost(r), spendHintText(r), Number(r.local_calls) ? `${Number(r.local_calls)} local` : ''].filter(Boolean).join(' · ');
    const focus = opts.dayDetail ? html` data-spend-repo="${r.key}" tabindex="-1" role="group" aria-label="${label}"` : '';
    return html`<div class="spend-row"${raw(focus)}>
      <span class="spend-key" title="${r.key}">${r.key}</span>
      ${unknown ? raw('<span class="spend-hint">provider not recorded</span>') : ''}
      ${r.harness ? raw(harnessChipHTML(r.harness)) : ''}
      <span class="spend-calls">${calls} call${calls === 1 ? '' : 's'}</span>
      <span class="spend-cost">${spendRowCost(r)}</span>
      ${Number(r.unpriced_calls) ? raw(html`<span class="spend-hint">${Number(r.unpriced_calls)} unpriced</span>`) : ''}
    </div>`;
  };
  const cap = cappedList(topCostRows({ rows: list }, list.length), n, null, 'spend', opts.expanded);
  const items = cap.shown.map(r => ({ key: `${opts.by}:${r.key}`, html: row(r) }));
  if (cap.more) items.push({ key: 'more:spend', html: cap.more });
  return items;
}

// spendDayItems: the Spend card's by=day view as patchList items
// { key: "day:<YYYY-MM-DD>", html } — one column per row in ascending key
// order, bar height by share of the costliest day, a "Mon 23" label and the
// cost under the bar; calls in the title.
function spendDayItems(rows, selectedDay) {
  const list = [...(rows || [])].sort((a, b) => {
    const x = String(a.key), y = String(b.key);
    return x < y ? -1 : x > y ? 1 : 0;
  });
  const max = Math.max(0, ...list.map(r => Number(r.cost_usd) || 0));
  return list.map(r => {
    const cost = Number(r.cost_usd) || 0;
    const pct = max > 0 ? (cost / max) * 100 : 0;
    const label = spendDayLabel(r.key);
    const title = `${r.key} · ${spendRowCost(r)} · ${spendHintText(r) || '0 calls'}${Number(r.local_calls) ? ` · ${Number(r.local_calls)} local` : ''}`;
    return { key: `day:${r.key}`, html: html`<button type="button" class="spend-day" data-action="select-spend-day" data-day="${r.key}" aria-pressed="${r.key === selectedDay}" aria-label="${title}" title="${title}">
      <span class="spend-day-track"><span class="spend-day-bar" data-h="${pct.toFixed(1)}"></span></span>
      <span class="spend-day-cost">${spendRowCost(r, true)}</span>
      <span class="spend-day-label">${label}</span>
    </button>` };
  });
}

// spendDayLabel: "2026-09-23" → "Wed 23"; anything else as given.
function spendDayLabel(key) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(key || ''));
  if (!m) return String(key || '');
  const day = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]))).getUTCDay();
  return `${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][day]} ${Number(m[3])}`;
}

// fmtUSDCompact: a cost that fits under a day bar — "$0", "$0.42", "$677",
// "$1.2k".
function fmtUSDCompact(v) {
  const n = Number(v) || 0;
  if (n >= 1000) return `$${(n / 1000).toFixed(1)}k`;
  if (n >= 10) return `$${Math.round(n)}`;
  if (n > 0) return `$${n.toFixed(2)}`;
  return '$0';
}

function renderSessionStrip() {
  const SA = window.SA;
  const panel = document.getElementById('session-strip-panel');
  const el = document.getElementById('session-strip');
  if (!el) return;
  const agents = (SA.t.status && SA.t.status.agents) ? SA.t.status.agents : [];
  const trees = SA.t.status && SA.t.status.trees;
  const all = sessionRows(agents, trees);
  const top = sessionStripRows(all, 3);
  if (!top.length) {
    if (panel) panel.hidden = true;
    el.innerHTML = '';
    return;
  }
  if (panel) panel.hidden = false;
  el.innerHTML = sessionStripHTML(top, all.length, Date.now(), SA.t.flags);
}

// The banner summarises and links to the review queue on Home, which lists
// every item with its action; the banner itself lists none.
function renderPosture() {
  const SA = window.SA;

  const banner = document.getElementById('posture-banner');
  const stateEl = document.getElementById('posture-state');
  const summaryEl = document.getElementById('posture-summary');
  const advisorEl = document.getElementById('posture-advisor');
  const healthEl = document.getElementById('posture-health');
  const retryEl = document.getElementById('posture-retry');
  const reviewEl = document.getElementById('posture-review');
  const p = SA.t.posture;
  if (!banner) return;
  const view = consolePosturePresentation(p, SA.postureHealth);

  banner.dataset.state = view.state;
  // Announce escalations only (not every re-render): the screen-reader
  // equivalent of the eye catching a banner turn red.
  const prevState = banner.dataset.announcedState || '';
  const nextState = view.state;
  if (nextState !== prevState && (nextState === 'critical' || nextState === 'attention')) {
    (window.saAnnounce || function(){})((nextState === 'critical' ? 'Urgent review: ' : 'Attention: ') + view.summary);
  }
  banner.dataset.announcedState = nextState;
  stateEl.textContent = view.title;
  summaryEl.textContent = view.summary;
  summaryEl.title = view.summary;
  if (healthEl) {
    healthEl.textContent = view.health;
    healthEl.hidden = !view.health;
  }
  if (retryEl) retryEl.hidden = !view.retry;
  if (reviewEl) {
    reviewEl.textContent = view.review;
    reviewEl.hidden = !view.review;
  }

  // The fatigue reducer: when the local advisor has triaged the critical
  // flags and some read benign, say so at the one-glance level.
  const vis = inspectionVisible(SA.t.status, SA.t.audit);
  const criticals = vis.advisor
    ? (SA.t.flags || []).filter(f => f.severity >= 3 && f.advisor && f.advisor.assessment)
    : [];
  const benignCount = criticals.filter(f => f.advisor.assessment === 'benign').length;
  if (advisorEl) {
    advisorEl.textContent = criticals.length > 0
      ? `Advisor opinion: ${benignCount} of ${criticals.length} triaged critical flags may be benign. Evidence and risk are unchanged.`
      : '';
    advisorEl.title = advisorEl.textContent;
    advisorEl.hidden = !criticals.length;
  }
}

function renderEvents() {
  const SA = window.SA;

  const container = document.getElementById('events-container');
  const allEvents = SA.t.eventsView || [];
  const note = document.getElementById('events-scope-note');
  if (note) {
    note.hidden = !SA.timelineSession;
    note.textContent = SA.timelineSession ? 'Up to 200 matching retained events per page. Pages follow recording order; event times may differ. Activity outside recorded coverage is unknown.' : '';
  }
  const controls = document.getElementById('events-history-controls');
  const page = SA.eventHistoryPage;
  if (controls) {
    controls.hidden = !SA.timelineSession || !page?.paged;
    if (page) {
      const busy = page.loading || !!page.pending;
      controls.querySelector('[data-action="event-history-newer"]').disabled = busy || !page.trail.length;
      controls.querySelector('[data-action="event-history-earlier"]').disabled = busy || !page.next;
      controls.querySelector('[data-action="event-history-latest"]').disabled = busy || !page.cursor;
      document.getElementById('events-history-page').textContent = `${busy ? 'Loading · ' : ''}Page ${page.trail.length + 1} · ${allEvents.length} records${!page.next && page.paged ? ' · End of retained records' : ''}`;
      const error = document.getElementById('events-history-error');
      error.hidden = !page.error; error.textContent = page.error;
    }
  }
  let events = allEvents;
  if (SA.timelineSession) events = filterEventsBySession(allEvents, SA.timelineSession);
  else if (SA.timelinePids && SA.timelinePids.length) events = filterEventsByPids(allEvents, SA.timelinePids);
  const term = SA.globalSearchTerm ? SA.globalSearchTerm() : '';
  if (term) events = events.filter(e => matchesSearch(term, e.path, e.remote_host, e.detail, e.exe_path, e.session_id));
  events = eventsNewestFirst(events);

  const chip = document.getElementById('session-filter');
  if (chip) SA.paintSessionChip('session-filter', 'session-filter-id', events.length);

  if (events.length === 0) {
    const msg = SA.isEventsFiltered() && SA.t.eventsView === null
      ? SA.timelineSession ? 'Session events have not loaded yet.' : 'Filtered events have not loaded yet.'
      : SA.timelineSession
      ? 'No retained events match this session and the selected filters.'
      : (SA.timelinePids && SA.timelinePids.length)
        ? `No events for ${SA.timelinePidLabel || 'this session'} in the loaded window`
      : SA.isEventsFiltered() ? 'No events match the current filter' : 'No system events logged';
    container.innerHTML = html`<div class="empty"><svg class="icon"><use href="#i-activity"/></svg><span>${msg}</span></div>`;
    SA.eventFreshness.rendered([]);
    return;
  }

  const now = new Date();
  const sessionById = new Map((SA.t.sessions || []).filter(Boolean).map(s => [s.id, s]));
  const statusAgents = SA.t.status && SA.t.status.agents;
  const agentByPid = Array.isArray(statusAgents)
    ? new Map(statusAgents.map(a => [Number(a.pid), a.name || '']))
    : null;
  const resolveAgent = pid => {
    const n = Number(pid);
    if (!n) return '';
    return agentByPid ? (agentByPid.get(n) || '') : (SA.agentNameFor ? SA.agentNameFor(pid) : '');
  };
  const row = (e, freshCls) => {
    const { label, cls, detail } = eventRow(e);
    // eventTime (lib.js): locale-proof HH:MM:SS today, "Mon DD HH:MM" on
    // another day, so a backfilled row cannot pass for a live one.
    const timeStr = eventTime(new Date(e.ts), now);
    // A bare PID is the ambiguous-process complaint: a trace row names its
    // session, any other row prefixes the agent name the tagged tree gives.
    const who = eventWho(e, sessionById, resolveAgent(e.pid));
    const mark = who.harness ? harnessChipHTML(who.harness) : '';

    return html`
      <div class="timeline-item${freshCls}">
        <span class="t">${timeStr}</span>
        <span class="event-kind ${cls}" data-kind="${e.kind}">${label}</span>
        <span class="pid" title="${who.title}">${raw(mark)}${who.text}</span>
        <span class="dtl">${detail}</span>
      </div>
    `;
  };
  // Animate only rows new to the container — the initial page load never
  // animates. The hash leaves the fresh class out, so a row seen once keeps
  // its node (and does not re-animate) on the next render. The newest 50
  // rows show, then Show more: a live row pushes the oldest visible one out.
  const cap = cappedList(events, 50, null, 'events', SA.expanded);
  const items = cap.hidden ? [...cap.shown, { more: cap.more }] : cap.shown;
  patchList(container, items, {
    key: e => (e.more !== undefined ? 'show-more' : eventKey(e)),
    hash: e => (e.more !== undefined ? e.more : row(e, '')),
    html: e => (e.more !== undefined ? html`<div class="list-more">${raw(e.more)}</div>`
      : row(e, !SA.reducedMotion && SA.eventFreshness.isFresh(eventKey(e))
        ? (e.kind === 9 ? ' fresh-sev' : ' fresh') : '')),
  });
  applyInlineMetrics(container);

  SA.eventFreshness.rendered(events.map(eventKey));
}
