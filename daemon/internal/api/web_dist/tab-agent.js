// Agent tab: chat with the system agent — a model on the local Ollama —
// its proposals and saved plans, the dispatches that ran them, and the
// harnesses it routes to. State, fetches and actions live in app.js; the
// builders here are pure (data in, escaped HTML out) and unit-tested.

const AGENT_RUN_BADGE = { running: 'badge-amber', done: 'badge-ok', failed: 'badge-rose', timeout: 'badge-rose', opened: 'badge-ok', manual: 'badge-amber' };
const AGENT_PLAN_BADGE = { saved: '', running: 'badge-amber', opened: 'badge-ok', manual: 'badge-amber', done: 'badge-ok', failed: 'badge-rose' };

// The config the off state offers to copy.
const AGENT_CONFIG_SNIPPET = 'system_agent:\n  enabled: true';

// Shortcuts only prepare a draft. They never send chat or execute a command.
function agentQuickPrompt(id) {
  const prompts = {
    ssh: 'Check my SSH setup. Explain what needs attention and propose a read-only local command for my review. Do not display private keys or secrets.',
    signing: 'Check my Git identity and commit signing setup. Explain any gaps and propose a read-only local command for my review. Do not display credentials.',
    security: 'Help me review the security of this machine. Start with a read-only check and explain any proposed changes before I approve them.'
  };
  return Object.hasOwn(prompts, id) ? prompts[id] : '';
}

function agentPendingRecommendations(rows) {
  return (rows || []).filter(m => (m.review_state || 'pending') === 'pending' && !m.local_run_id && !m.plan_id);
}

// agentHarnessLabel: the harness's display name from /agent/status, else
// the console's harness table.
function agentHarnessLabel(status, id) {
  const h = ((status && status.harnesses) || []).find(x => x.id === id);
  return h ? h.label : harnessMeta(id).label || id || '';
}

function agentBackendName(status) {
  if (!status) return 'Local model';
  const rawBackend = String(status.backend || status.provider || '').trim();
  if (rawBackend && rawBackend.toLowerCase() !== 'ollama') return rawBackend;
  if (status.ollama_version || String(status.endpoint || '').includes(':11434') || (!rawBackend && !status.endpoint)) return 'Ollama';
  return 'Local model';
}

function agentLocalLabelText(status) {
  const b = agentBackendName(status);
  return b.toLowerCase().startsWith('local ') ? `${b} · no harness` : `Local ${b} · no harness`;
}

// agentStateText: the one-line state beside the chat title.
function agentStateText(status) {
  if (!status) return 'Loading…';
  if (!status.enabled) return 'Off';
  const backend = agentBackendName(status);
  if (!status.reachable) return `${backend} is not answering at ${status.endpoint}`;
  if (status.reason) return status.reason;
  const ver = backend === 'Ollama' ? (status.ollama_version || '') : (status.backend_version || status.ollama_version || '');
  return `${status.model} on ${backend} ${ver}`.trim() + ' · stays on this machine';
}

// Show the advisor's current work separately from interactive chat.
function advisorVerdictSignature(v) {
  return v ? JSON.stringify([v.created_at || '', v.assessment || '', v.suggested_action || '', v.rationale || '']) : '';
}

function advisorRetriageIsActive(health, id) {
  return !!(health && health.enabled && !health.circuit_open && health.active_kind === 'flag' && health.active_subject === id
    && ['preparing', 'answering', 'inspecting'].includes(health.state));
}

function advisorStateText(health, now = Date.now()) {
  if (!health || !health.enabled) return 'Advisor off';
  const queue = `${Math.max(0, Number(health.queue_depth) || 0)} queued`;
  if (health.state === 'paused' || health.circuit_open) {
    const retry = Date.parse(health.retry_at);
    return 'Advisor paused after failed requests' + (Number.isFinite(retry) ? ` · retry in ${Math.max(0, Math.ceil((retry - now) / 1000))}s` : '') + ` · ${queue}`;
  }
  const elapsed = Math.max(0, Math.floor((Number(health.elapsed_ms) || 0) / 1000));
  const timeout = Number(health.timeout_ms);
  const timing = `${elapsed}s` + (Number.isFinite(timeout) && timeout > 0 ? ` of ${Math.ceil(timeout / 1000)}s limit` : '');
  const tools = { inspect_current_evidence: 'finding evidence', inspect_session_activity: 'session activity', inspect_operator_history: 'operator history', classify_current_evidence: 'local classification' };
  if (health.state === 'preparing') return `Advisor preparing evidence · ${timing} · ${queue}`;
  if (health.state === 'inspecting') return `Advisor inspecting ${tools[health.active_tool] || 'recorded evidence'} · ${timing} · ${queue}`;
  if (health.state === 'answering') {
    const kinds = { flag: 'flag', incident: 'incident', plan: 'plan', host: 'destination', guard: 'blocked access', worktree: 'worktree', project: 'cleanup', egress: 'egress' };
    return `Advisor reviewing ${kinds[health.active_kind] || 'evidence'} · waiting for local model · ${timing} · ${queue}`;
  }
  return `Advisor idle · ${queue}` + (health.last_duration_ms ? ` · last review ${Math.round(health.last_duration_ms / 1000)}s` : '');
}

// agentOffHTML: what the tab shows while system_agent.enabled is false.
function agentOffHTML() {
  return html`<div class="agent-off">
    <h3>Secure Agent chat is off</h3>
    <p>Chat directly with your local Ollama agent. It can propose an exact local command for your review; nothing runs until you confirm it. Harness handoff is a separate, optional section.</p>
    <p>Open the Secure Agent menu bar app, then Settings → Secure Agent → Chat and turn on Enable chat. Return here to start a conversation.</p>
    <p>For a headless install, add this to <code>~/.config/secure-agent/config.yaml</code>; the daemon applies it within seconds:</p>
    <pre class="agent-snippet">${AGENT_CONFIG_SNIPPET}</pre>
    <div><button type="button" class="btn btn-ghost btn-sm" data-action="agent-copy" data-text="${AGENT_CONFIG_SNIPPET}"><svg class="icon"><use href="#i-copy"/></svg><span>Copy</span></button></div>
  </div>`;
}

// User input stays literal. Model replies use the same escaped Markdown
// renderer as incident reports; it never treats model-supplied HTML as DOM.
function agentTextHTML(text, markdown = false) {
  return html`<div class="agent-bubble${markdown ? ' agent-bubble-markdown' : ''}">${markdown
    ? raw(parseMarkdownToHTML(text || '')) : text || ''}</div>`;
}

// A model reply can propose one exact local command. The server accepts only
// this message id for execution; the command is never taken from the click.
function agentSpinnerHTML() {
  return '<svg class="agent-spinner" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="7"/></svg>';
}

function agentLocalCommandHTML(m, run, activity = {}) {
  const a = m.local_command;
  if (!a) return '';
  const mode = a.mode === 'terminal' ? 'Terminal' : 'Headless';
  const reviewing = activity.actionRequests?.has(m.id);
  const running = run?.status === 'running';
  const labels = { running: 'Running locally', done: 'Completed', failed: 'Failed', timeout: 'Timed out', opened: 'Opened in Terminal', manual: 'Terminal required' };
  const label = run ? (labels[run.status] || 'Run recorded') : m.local_run_id ? 'Run recorded' : reviewing ? 'Confirming command' : 'Awaiting approval';
  const badge = run ? (AGENT_RUN_BADGE[run.status] || '') : '';
  const exit = run && ['done', 'failed', 'timeout'].includes(run.status) ? ` · exit ${Number(run.exit_code)}` : '';
  return html`<div class="agent-proposal agent-local-action"${m.local_run_id ? raw(html` data-local-run="${Number(m.local_run_id)}"`) : ''}>
    <div class="agent-proposal-head"><svg class="icon"><use href="#i-terminal"/></svg><b>Shell command · ${mode}</b><span class="badge ${badge}">${running || reviewing ? raw(agentSpinnerHTML()) : ''}${label}${exit}</span></div>
    <div class="agent-plan-meta">${a.workdir} · runs on this machine</div>
    <pre class="agent-run-output">${a.command}</pre>
    ${run?.detail ? raw(html`<div class="agent-run-detail">${run.detail}</div>`) : ''}
    ${run?.output ? raw(html`<details class="agent-task agent-inline-output" open><summary>Output</summary><pre class="agent-run-output">${run.output}</pre></details>`) : ''}
    <div class="agent-actions">${m.local_run_id
      ? raw(html`<span class="agent-saved">Started as run #${Number(m.local_run_id)}</span>`)
      : raw(html`<button type="button" class="btn btn-primary btn-sm" data-action="agent-run-local" data-message="${Number(m.id)}"${reviewing ? ' disabled' : ''}>Review and run</button><span class="agent-approval-note">Nothing runs until you confirm.</span>`)}</div>
  </div>`;
}

function agentRecommendationHTML(m, status) {
  const state = m.review_state || 'pending';
  const command = m.local_command;
  const flags = (m.flag_ids || []).slice(0, 8).map(id => html`<button type="button" class="link-btn" data-action="open-flag" data-id="${id}">${id.slice(0, 12)}</button>`).join(', ');
  const harnessOptions = agentHarnessOptionsHTML(status, '');
  let primaryAction = '';
  if (state === 'pending' && m.classifier_triaged) {
    primaryAction = html`<button type="button" class="btn btn-primary btn-sm" data-action="agent-escalate-analysis" data-message="${Number(m.id)}">Analyze with full model</button>`;
  } else if (state === 'pending' && command && !m.local_run_id) {
    primaryAction = html`<button type="button" class="btn btn-primary btn-sm" data-action="agent-run-local" data-message="${Number(m.id)}">Review and run locally</button>`;
  }
  return html`<article class="agent-recommendation" data-message="${Number(m.id)}">
    <div class="agent-plan-head"><b>Activity analysis</b><span class="badge ${state === 'saved' ? 'badge-ok' : ''}">${state}</span></div>
    <div class="agent-plan-meta">${new Date(m.ts).toLocaleString()}${flags ? raw(html` · Flags: ${raw(flags)}`) : ''}</div>
    ${raw(agentTextHTML(m.content, true))}
    ${command ? raw(html`<div class="agent-proposal agent-local-action"><b>Proposed local command · ${command.mode}</b><pre class="agent-run-output">${command.command}</pre><div class="agent-plan-meta">${command.workdir}</div></div>`) : raw('<p class="agent-plan-reason">No executable command proposed. Review the suggested steps or save them for later delegation.</p>')}
    <div class="agent-actions">
      ${raw(primaryAction)}
      ${m.local_run_id ? raw(html`<span class="agent-saved">Started as run #${Number(m.local_run_id)}</span>`) : ''}
      ${m.plan_id ? raw(html`<span class="agent-saved">Saved as plan #${Number(m.plan_id)}</span>`) : ''}
      ${state === 'pending' ? raw(html`<label>Save for later delegation <select class="select select-sm agent-recommendation-harness">${raw(harnessOptions)}</select></label>
        <input class="input agent-workdir agent-recommendation-workdir" type="text" aria-label="Folder for a future harness plan" placeholder="Folder (default: home)">
        <button type="button" class="btn btn-ghost btn-sm" data-action="agent-save-recommendation" data-message="${Number(m.id)}">Save plan</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="agent-dismiss-recommendation" data-message="${Number(m.id)}">Dismiss</button>`) : ''}
    </div>
  </article>`;
}

// agentHarnessBlock: why a harness cannot be dispatched now ('' when it
// can), from /agent/status.
function agentHarnessBlock(status, id) {
  const h = ((status && status.harnesses) || []).find(x => x.id === id);
  if (!h) return 'Unknown harness';
  return h.ready ? '' : (h.reason || 'Not available now');
}

// agentProposalHTML: work a reply hands to a harness. Saved → the plan id
// and its dispatch button; not saved → Save plan and a dispatch in the
// proposed mode (app.js saves it first). A harness that cannot run now
// keeps its dispatch disabled with the reason.
function agentProposalHTML(m, status) {
  const p = m.proposal;
  if (!p) return '';
  const steps = (p.steps || []).length
    ? html`<ol class="agent-steps">${p.steps.map(s => raw(html`<li>${s}</li>`))}</ol>` : '';
  const mode = p.mode === 'headless' ? 'Headless' : 'Terminal';
  const verb = p.mode === 'headless' ? 'Run headless' : 'Open in terminal';
  const block = agentHarnessBlock(status, p.harness);
  const dis = block ? html` disabled title="${block}"` : '';
  let actions;
  if (m.plan_id) {
    actions = html`<span class="agent-saved">Saved as plan #${Number(m.plan_id)}</span>
      <button type="button" class="btn btn-primary btn-sm" data-action="agent-dispatch" data-plan="${Number(m.plan_id)}" data-mode="${p.mode}"${raw(dis)}>${verb}</button>`;
  } else {
    actions = html`<button type="button" class="btn btn-ghost btn-sm" data-action="agent-save-proposal" data-message="${Number(m.id)}">Save plan</button>
      <button type="button" class="btn btn-primary btn-sm" data-action="agent-dispatch-proposal" data-message="${Number(m.id)}" data-mode="${p.mode}"${raw(dis)}>${verb}</button>`;
  }
  return html`<div class="agent-proposal">
    <div class="agent-proposal-head">${raw(harnessChipHTML(p.harness, { label: false }))}<b>${p.title}</b><span class="badge">${mode}</span></div>
    <div class="agent-plan-meta">${agentHarnessLabel(status, p.harness)} · <code>${p.workdir}</code></div>
    ${block ? raw(html`<div class="agent-plan-reason">${block}</div>`) : ''}
    ${raw(steps)}
    <details class="agent-task"><summary>Task the harness receives</summary><pre>${p.task}</pre></details>
    <div class="agent-actions">${raw(actions)}</div>
  </div>`;
}

// agentWorktreeCardHTML: the question Discuss sent about one worktree, as a
// compact card: the ask, the branch, and every fact the model was given
// under a disclosure.
function agentWorktreeCardHTML(m) {
  const content = String(m.content || '');
  const ask = (/^[^?\n]*\?/.exec(content) || [content.split('\n')[0]])[0];
  const branch = (/^branch: (.*)$/m.exec(content) || [])[1] || '';
  return html`<div class="agent-msg user"><div class="agent-proposal agent-worktree-card">
    <div class="agent-proposal-head"><svg class="icon"><use href="#i-branch"/></svg><b>${ask}</b></div>
    ${branch ? raw(html`<div class="agent-msg-meta">branch ${branch}</div>`) : ''}
    <details class="agent-task"><summary>Facts sent</summary><pre>${content}</pre></details>
  </div></div>`;
}

// agentMessageHTML: one chat turn. A chat turn is always local Ollama.
function agentMessageHTML(m, status, runs, activity) {
  if (m.role === 'note') {
    return html`<div class="agent-msg note"><span>${m.content}</span></div>`;
  }
  if (m.role === 'user' && m.origin === 'worktree') return agentWorktreeCardHTML(m);
  if (m.role === 'user') {
    const route = [m.harness ? 'legacy harness selection (chat stayed on Ollama)' : '', m.workdir || ''].filter(Boolean).join(' · ');
    return html`<div class="agent-msg user">${raw(agentTextHTML(m.content))}${route ? raw(html`<div class="agent-msg-meta">${route}</div>`) : ''}</div>`;
  }
  const skills = (m.skills || []).length
    ? html`<div class="agent-msg-meta">skills: ${raw(m.skills.map(s => html`<button type="button" class="link-btn" data-action="agent-skill" data-skill="${s}">${s}</button>`).join(', '))}</div>` : '';
  const u = m.usage;
  const stats = u ? [
    u.model || '',
    u.prompt_tokens ? `${Number(u.prompt_tokens)} input tokens` : '',
    u.completion_tokens ? `${Number(u.completion_tokens)} output tokens` : '',
    u.prompt_tokens_per_second ? `${Number(u.prompt_tokens_per_second).toFixed(1)} input tokens/s` : '',
    u.output_tokens_per_second ? `${Number(u.output_tokens_per_second).toFixed(1)} output tokens/s` : '',
    u.elapsed_ms ? `${(Number(u.elapsed_ms) / 1000).toFixed(1)}s reply` : '',
    u.read_tool_calls ? `${Number(u.read_tool_calls)} read tool calls`
      : u.tool_calls ? `${Number(u.tool_calls)} tool requests (not executed)` : 'no model tool calls',
  ].filter(Boolean).join(' · ') : '';
  return html`<div class="agent-msg assistant">${raw(agentTextHTML(m.content, true))}${stats ? raw(html`<div class="agent-msg-meta">${stats}</div>`) : ''}${raw(skills)}${raw(agentLocalCommandHTML(m, (runs || []).find(r => r.id === m.local_run_id), activity))}${raw(agentProposalHTML(m, status))}</div>`;
}

// agentThreadItems: the chat as patchList items, with a pending line while
// the model answers.
function agentThreadItems(chat, status, runs, activity = {}) {
  const items = ((chat && chat.messages) || []).filter(m => m.origin !== 'analysis')
    .map(m => ({ key: 'm' + m.id, html: agentMessageHTML(m, status, runs, activity) }));
  if (activity.sending || (chat && chat.chatting)) {
    const work = chat && chat.work;
    const tools = { inspect_snapshot: 'findings snapshot', inspect_skill: 'built-in procedure', inspect_finding: 'finding evidence', inspect_session_activity: 'related session activity' };
    const progress = work && work.state === 'inspecting' ? `Inspecting ${tools[work.active_tool] || 'recorded evidence'}…`
      : work && work.state === 'preparing' ? 'Preparing skills and snapshot…' : 'Waiting for local Ollama…';
    const label = activity.sending ? 'Sending your message…' : progress;
    const timing = work && Number(work.elapsed_ms) > 0 ? ` · ${Math.floor(Number(work.elapsed_ms) / 1000)}s · ${Number(work.tool_calls) || 0} read calls` : '';
    // Keep the animated shell stable while renderAgent updates its text.
    items.push({ key: 'pending', label: label + timing, html: html`<div class="agent-msg agent-pending" role="status" aria-live="polite">${raw(agentSpinnerHTML())}<span class="agent-pending-label"></span><span class="agent-working-dots" aria-hidden="true"><span class="agent-activity-dot"></span><span class="agent-activity-dot"></span><span class="agent-activity-dot"></span></span></div>` });
  }
  return items;
}

// History establishes a baseline. Later renders identify only newly accepted
// message IDs, even when old content changes or previously seen history returns.
function agentMessageArrivals(chat, seen) {
  if (!chat || !Array.isArray(chat.messages)) return { seen, arrived: new Set() };
  const keys = chat.messages.filter(m => m.origin !== 'analysis').map(m => 'm' + m.id);
  const arrived = new Set(seen ? keys.filter(key => !seen.has(key)) : []);
  return { seen: new Set([...(seen || []), ...keys]), arrived };
}

function agentUnreadMessageKeys(items, arrived, unread, follow) {
  if (follow) return new Set();
  const present = new Set(items.filter(item => item.key !== 'pending').map(item => item.key));
  return new Set([...unread, ...arrived].filter(key => present.has(key)));
}

// agentEmptyThreadHTML: an enabled agent before the first message.
function agentEmptyThreadHTML(status) {
  const ready = status && status.enabled && !status.reason;
  return html`<div class="agent-welcome"><svg class="icon"><use href="#i-chat"/></svg>
    <h3>${ready ? 'What would you like to take care of?' : 'Your local agent'}</h3>
    <p>${ready ? 'Ask about your machine, check your setup, or choose a quick command below.'
      : (status && status.reason) || 'Connecting to local Ollama…'}</p>
    <span>Private chat on this machine. Never paste a secret.</span></div>`;
}

// agentPlanHTML: one saved plan, whether its harness can run now, and
// its dispatch buttons.
function agentPlanHTML(p, status) {
  const running = p.status === 'running';
  const blocked = !p.ready || running;
  const why = running ? 'This plan is running' : (p.reason || '');
  const dis = blocked ? html` disabled title="${why}"` : '';
  const reason = !p.ready && p.reason ? html`<div class="agent-plan-reason">${p.reason}</div>` : '';
  const steps = (p.steps || []).length ? ` · ${p.steps.length} step${p.steps.length === 1 ? '' : 's'}` : '';
  return html`<div class="agent-plan" data-plan="${Number(p.id)}">
    <div class="agent-plan-head">${raw(harnessChipHTML(p.harness, { label: false }))}<b>${p.title}</b>
      <span class="badge ${AGENT_PLAN_BADGE[p.status] || ''}">${p.status}</span></div>
    <div class="agent-plan-meta">#${Number(p.id)} · ${agentHarnessLabel(status, p.harness)} · ${p.mode} · <code>${p.workdir}</code>${p.model ? ' · ' + p.model : ''}${steps} · ${p.source}</div>
    ${raw(reason)}
    <details class="agent-task"><summary>Task</summary><pre>${p.task}</pre></details>
    <div class="agent-actions">
      <button type="button" class="btn btn-ghost btn-sm" data-action="agent-dispatch" data-plan="${Number(p.id)}" data-mode="headless"${raw(p.harness === 'pi' ? ' disabled title="Pi has no built-in sandbox; use Terminal"' : dis)}>Run headless</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="agent-dispatch" data-plan="${Number(p.id)}" data-mode="terminal"${raw(dis)}>Open in terminal</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="agent-plan-delete" data-plan="${Number(p.id)}"${running ? ' disabled' : ''}>Delete</button>
    </div>
  </div>`;
}

// agentRunCommand: the shell command a manual terminal dispatch leaves for
// the operator ("sh '<script>'"), or ''.
function agentRunCommand(r) {
  const m = /(sh '[^']+'|sh \S+)$/.exec((r && r.detail) || '');
  return r && r.status === 'manual' && m ? m[1] : '';
}

// agentRunHTML: one dispatch — status, what it printed, and the command
// that ran.
function agentRunHTML(r, status, nowMs) {
  const age = fmtAge(r.ts, nowMs);
  const exit = r.status === 'failed' && r.exit_code ? ` · exit ${Number(r.exit_code)}` : '';
  const manual = agentRunCommand(r);
  const detail = r.detail ? html`<div class="agent-run-detail">${r.detail}${manual
    ? raw(html` <button type="button" class="btn btn-ghost btn-sm" data-action="agent-copy" data-text="${manual}"><svg class="icon"><use href="#i-copy"/></svg><span>Copy</span></button>`) : ''}</div>` : '';
  return html`<div class="agent-run" data-run="${Number(r.id)}">
    <div class="agent-plan-head">${raw(harnessChipHTML(r.harness, { label: false }))}<b>${r.title}</b>
      <span class="badge ${AGENT_RUN_BADGE[r.status] || ''}">${r.status}</span>${age ? raw(html`<span class="agent-age">${age} ago</span>`) : ''}</div>
    <div class="agent-plan-meta">${r.harness === 'local' ? 'Direct Ollama action' : raw(html`plan #${Number(r.plan_id)} · ${agentHarnessLabel(status, r.harness)}`)} · ${r.mode} · ${r.model} · <code>${r.workdir}</code>${exit}</div>
    ${raw(detail)}
    ${r.output ? raw(html`<details class="agent-task"><summary>Output</summary><pre class="agent-run-output">${r.output}</pre></details>`) : ''}
    <details class="agent-task"><summary>Command</summary><pre>${r.command}</pre>
      <button type="button" class="btn btn-ghost btn-sm" data-action="agent-copy" data-text="${r.command}"><svg class="icon"><use href="#i-copy"/></svg><span>Copy</span></button></details>
  </div>`;
}

// agentHarnessesHTML: the models in use and each harness's readiness.
function agentHarnessesHTML(status) {
  if (!status) return '<div class="loading">Loading…</div>';
  const rows = (status.harnesses || []).map(h => html`<div class="agent-harness">
      ${raw(harnessChipHTML(h.id, { label: true }))}
      ${h.ready ? raw('<span class="badge badge-ok">ready</span>') : raw(html`<span class="agent-harness-reason">${h.reason || ''}</span>`)}
    </div>`).join('');
  const models = status.enabled
    ? html`<div class="agent-models">
        <span><b>Chat</b> ${status.model || '—'}</span>
        <span><b>Harness</b> ${status.harness_model || '—'}</span>
        <span><b>Ollama</b> ${status.reachable ? (status.ollama_version || 'up') : 'down'} · <code>${status.endpoint}</code></span>
      </div>` : '';
  return models + rows;
}

// agentSkillsHTML: the procedures the agent follows; each opens in the
// drawer.
function agentSkillsHTML(status) {
  const skills = (status && status.skills) || [];
  if (!skills.length) return '';
  return html`<div class="agent-skills">${skills.map(s => raw(html`<button type="button" class="agent-skill" data-action="agent-skill" data-skill="${s.id}" title="${s.summary}"><b>${s.id}</b><span>${s.title}</span></button>`))}</div>`;
}

// agentHarnessOptionsHTML: the composer's route-to dropdown.
function agentHarnessOptionsHTML(status, selected) {
  return ((status && status.harnesses) || []).map(h => html`<option value="${h.id}"${h.id === selected ? ' selected' : ''}>${h.label}${h.ready ? '' : ' (plan for later)'}</option>`).join('');
}

// agentDispatchMessage: the confirmation before a dispatch.
function agentDispatchMessage(plan, mode, status) {
  const label = agentHarnessLabel(status, plan.harness);
  const model = plan.model || (status && status.harness_model) || 'the harness model';
  if (mode === 'terminal') {
    if (plan.harness === 'pi') return `Open Pi runner in a terminal in ${plan.workdir}, on ${model} from local Ollama? Pi has no built-in sandbox. Its shell tool and extensions are disabled, but its file tools can edit anywhere your account can. Review this plan before opening.`;
    return `Open ${label} in a terminal in ${plan.workdir}, on ${model} from your local Ollama, with this plan's task as its first message? You approve each step there.`;
  }
  return `Run ${label} headless in ${plan.workdir}, on ${model} from your local Ollama? It works with its own sandbox and approvals on and your secure-agent hooks active; it can edit files in that folder. The answer shows under Runs.`;
}

function agentResourceText(status) {
  const r = status?.resources || {}, m = status?.residency || {};
  const memory = !m.available ? 'Model memory unavailable' : !m.loaded ? 'Model unloaded'
    : `${(Number(m.bytes || 0) / 1024**3).toFixed(1)} GB reported`;
  return `${r.active ? 'Working' : 'Idle'} · ${memory} · ${Math.max(0, Number(r.queued) || 0)} queued`;
}
function agentClassifierText(c) {
  if (!c?.configured) return 'Classifier off';
  if (c.state === 'unavailable') return 'Classifier unavailable · advisor continues without its hint';
  if (c.state === 'connected') return `Classifier connected · ${Number(c.attempts) || 0} routing requests · quality not evaluated`;
  return 'Classifier configured · availability not yet checked';
}
function agentMemoryHTML(memory, query = '') {
  if (!memory) return '<p class="agent-history-empty">Open History to load retained facts.</p>';
  const term = query.toLowerCase().trim();
  const facts = (memory.facts || []).filter(f => !term || [f.summary, ...(f.references || [])].join(' ').toLowerCase().includes(term));
  const cards = facts.slice(0, 20).map(f => html`<article class="agent-memory-item"><p>${f.summary}</p><small>${f.at || ''} · ${(f.references || []).join(' · ')}</small></article>`).join('');
  const sessions = (memory.sessions || []).filter(s => s.closed_at).slice(0, 10).map(s => {
    const lines = (s.summary || []).map(line => html`${line}`).join('<br>');
    return html`<article class="agent-memory-item"><strong>Session ${Number(s.id)}</strong><small>${s.scope || ''} · ${s.closed_at}</small><p>${lines ? raw(lines) : 'No recorded outcomes retained.'}</p></article>`;
  }).join('');
  return html`<p class="agent-history-empty">Recorded facts for this project. Historical checks must be repeated before removal. Showing ${Math.min(20, facts.length)} of ${facts.length} matching facts.</p>${raw(cards || '<p class="agent-history-empty">No retained facts match.</p>')}<h4>Recent closed sessions</h4>${raw(sessions || '<p class="agent-history-empty">No closed sessions.</p>')}`;
}
