// Agent panel & dock controller wired through a shared consoleRuntime seam.
function createAgentPanel(runtime) {
  // Agent tab: the system agent's status, chat, plans and runs load when
  // the tab opens and after each action. While the model answers or a
  // headless run is in flight, the busy part is re-read every
  // AGENT_POLL_MS (tab open only); when it settles, everything once more.
  const AGENT_POLL_MS = 1500;
  const AGENT_POLL_LIMIT = 1200;
  const AGENT_TIMEOUT_MS = 15000;
  const agentState = {
    status: null, chat: null, memory: null, plans: null, runs: null,
    recommendations: null, skills: null, error: '', sendError: '', sending: false, analyzing: false,
    actionRequests: new Set(), readVersion: {}, polls: 0, lastCount: 0,
    seenMessageKeys: null, unreadMessageKeys: new Set(), reading: null, restoreReading: false,
  };
  // Literal paths: the proxy's console allow-list test reads them from here.
  const AGENT_PATHS = {
    memory: '/agent/memory',
    status: '/agent/status',
    chat: '/agent/chat',
    plans: '/agent/plans',
    runs: '/agent/runs',
    recommendations: '/agent/recommendations',
  };
  let agentPollTimer = null;
  let agentDockOpen = false;
  let agentDockOpener = null;
  let agentActivePane = '';

  const matchMedia = typeof window !== 'undefined' && window.matchMedia ? q => window.matchMedia(q) : null;
  const agentReducedMotion = matchMedia ? matchMedia('(prefers-reduced-motion: reduce)') : null;
  agentReducedMotion?.addEventListener('change', event => {
    if (!event.matches) return;
    const thread = document.getElementById('agent-thread');
    thread?.getAnimations?.({ subtree: true }).forEach(animation => {
      if (animation.id === 'agent-message-arrival') animation.cancel();
    });
  });

  // Agent dock: the Agent tab's conversation (#agent-chat) moved beside the
  // current page, so asking about a worktree does not navigate away. It and
  // the inspector drawer share the right edge: one is open at a time.
  const agentDockNarrow = matchMedia ? matchMedia('(max-width: 900px)') : null;
  // Below 900px the dock covers the page instead of narrowing it.
  function syncAgentDockInert() {
    const app = document.querySelector('.app');
    if (app && !runtime.isSessionEnded()) app.inert = agentDockOpen && !!(agentDockNarrow && agentDockNarrow.matches);
  }
  agentDockNarrow?.addEventListener('change', syncAgentDockInert);

  function captureAgentThreadReading() {
    const thread = document.getElementById('agent-thread');
    if (!thread?.getClientRects().length || !thread.clientHeight) return null;
    const bounds = thread.getBoundingClientRect();
    const anchor = Array.from(thread.children).find(node => node._saKey && node.getBoundingClientRect().bottom > bounds.top);
    return {
      top: thread.scrollTop,
      follow: thread.scrollHeight - thread.scrollTop - thread.clientHeight < 80,
      anchor: anchor?._saKey,
      offset: anchor ? anchor.getBoundingClientRect().top - bounds.top : 0,
    };
  }

  function restoreAgentThreadReading(reading) {
    const thread = document.getElementById('agent-thread');
    if (!thread?.getClientRects().length || !thread.clientHeight) return;
    if (!reading || reading.follow) thread.scrollTop = thread.scrollHeight;
    else {
      thread.scrollTop = reading.top;
      const anchor = Array.from(thread.children).find(node => node._saKey === reading.anchor);
      if (anchor) thread.scrollTop += anchor.getBoundingClientRect().top - thread.getBoundingClientRect().top - reading.offset;
    }
    agentState.reading = captureAgentThreadReading();
    agentState.restoreReading = false;
  }

  function updateAgentJumpLatest(reading) {
    const button = document.getElementById('agent-jump-latest');
    if (!button) return;
    const messages = (agentState.chat?.messages || []).filter(message => message.origin !== 'analysis');
    const empty = !agentState.status?.enabled || !messages.length;
    if (empty || reading?.follow) agentState.unreadMessageKeys.clear();
    const count = agentState.unreadMessageKeys.size;
    button.textContent = count ? `${count} new message${count === 1 ? '' : 's'} · Jump to latest` : 'Jump to latest';
    button.hidden = empty || !reading || reading.follow;
  }

  function jumpToLatestAgentMessage() {
    const thread = document.getElementById('agent-thread');
    if (!thread?.getClientRects().length || !thread.clientHeight) return;
    thread.scrollTop = thread.scrollHeight;
    const input = document.getElementById('agent-input');
    if (input?.isConnected && !input.disabled && input.getClientRects().length) input.focus({ preventScroll: true });
    agentState.unreadMessageKeys.clear();
    agentState.reading = captureAgentThreadReading();
    updateAgentJumpLatest(agentState.reading);
    restoreAgentThreadReading({ follow: true });
  }

  document.getElementById('agent-thread')?.addEventListener('scroll', () => {
    if (agentState.restoreReading) return;
    const reading = captureAgentThreadReading();
    if (!reading) return;
    agentState.reading = reading;
    updateAgentJumpLatest(reading);
  }, { passive: true });

  function openAgentDock() {
    const dock = document.getElementById('agent-dock');
    const chat = document.getElementById('agent-chat');
    const body = document.getElementById('agent-dock-body');
    if (runtime.getActiveTab() === 'agent' || !dock || !chat || !body) {
      runtime.switchTab('agent');
      return;
    }
    runtime.drawer.close();
    agentState.reading = captureAgentThreadReading() || agentState.reading;
    agentState.restoreReading = true;
    if (!agentDockOpen) agentDockOpener = document.activeElement;
    if (chat.parentElement !== body) body.appendChild(chat);
    dock.hidden = false;
    agentDockOpen = true;
    document.body.classList.add('agent-docked');
    syncAgentDockInert();
    runtime.markDirty('agent');
    restoreAgentThreadReading(agentState.reading);
    loadAgent();
    const input = document.getElementById('agent-input');
    if (input) input.focus({ preventScroll: true });
  }

  // restoreFocus returns focus to what opened the dock (Close, Escape); a
  // move to the Agent tab focuses there instead.
  function closeAgentDock(restoreFocus = false) {
    if (!agentDockOpen) return;
    const dock = document.getElementById('agent-dock');
    const chat = document.getElementById('agent-chat');
    const layout = document.querySelector('#tab-agent .agent-layout');
    agentState.reading = captureAgentThreadReading() || agentState.reading;
    agentState.restoreReading = true;
    if (chat && layout) layout.insertBefore(chat, layout.firstChild);
    if (dock) dock.hidden = true;
    agentDockOpen = false;
    document.body.classList.remove('agent-docked');
    syncAgentDockInert();
    restoreAgentThreadReading(agentState.reading);
    const opener = agentDockOpener;
    agentDockOpener = null;
    if (restoreFocus && opener && opener.isConnected) opener.focus({ preventScroll: true });
  }

  document.addEventListener('keydown', e => {
    const dock = document.getElementById('agent-dock');
    if (e.key !== 'Escape' || e.defaultPrevented || runtime.isSessionEnded() || !agentDockOpen || !dock || !dock.contains(document.activeElement)) return;
    // Escape while writing a message keeps the panel.
    const a = document.activeElement;
    if (a?.matches?.('textarea, input') && a.value) return;
    e.preventDefault();
    closeAgentDock(true);
  });

  const agentComposer = document.getElementById('agent-composer');
  const agentInput = document.getElementById('agent-input');
  const agentHarnessSelect = document.getElementById('agent-harness');
  const agentWorkdirInput = document.getElementById('agent-workdir');
  const agentHandoffInput = document.getElementById('agent-handoff-input');
  const agentHandoffWorkdir = document.getElementById('agent-handoff-workdir');

  function setAgentPanel(pane, toggle = false) {
    if (pane === 'history') loadAgent(['memory']);
    if (pane && !['queue', 'history', 'tools'].includes(pane)) return;
    // The queue, history and tools live in the Agent tab: show it.
    if (pane && agentDockOpen) runtime.switchTab('agent');
    if (toggle && pane === agentActivePane) pane = '';
    const previous = agentActivePane;
    agentActivePane = pane;
    const side = document.getElementById('agent-side');
    if (!side) return;
    side.hidden = !pane;
    document.getElementById('agent-workspace')?.classList.toggle('has-inspector', !!pane);
    side.querySelectorAll('[data-agent-pane]').forEach(el => { el.hidden = el.dataset.agentPane !== pane; });
    document.querySelectorAll('[data-action="agent-panel"]').forEach(el => {
      el.setAttribute('aria-expanded', String(el.dataset.panel === pane));
    });
    const title = document.getElementById('agent-panel-title');
    if (pane && title) {
      title.textContent = ({ queue: 'Review queue', history: 'History', tools: 'Tools' })[pane];
      title.focus({ preventScroll: true });
    } else if (previous) {
      document.querySelector(`[data-action="agent-panel"][data-panel="${previous}"]`)?.focus({ preventScroll: true });
    }
  }

  document.getElementById('agent-side')?.addEventListener('keydown', e => {
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); setAgentPanel(''); }
  });
  try { if (agentWorkdirInput) agentWorkdirInput.value = sessionStorage.getItem('sa.agent-workdir') || ''; } catch { /* private mode */ }

  async function agentFetch(path, opts = {}) {
    const init = { timeoutMs: AGENT_TIMEOUT_MS, method: opts.method || 'GET' };
    if (opts.body !== undefined) {
      init.headers = { 'Content-Type': 'application/json' };
      init.body = JSON.stringify(opts.body);
    }
    const r = await runtime.apiFetch(path, init);
    const text = await r.text();
    if (!r.ok) throw new Error(text.trim() || String(r.status));
    try { return JSON.parse(text); } catch { return null; }
  }

  let agentControllerController;
  function agentControllerControllerModule() {
    return agentControllerController ||= createAgentController({
      state: {
        get AGENT_PATHS() { return AGENT_PATHS; },
        get agentInput() { return agentInput; },
        get agentState() { return agentState; },
        get agentWorkdirInput() { return agentWorkdirInput; },
      },
      actions: {
        get agentFetch() { return agentFetch; },
        get fillAgentHarnesses() { return fillAgentHarnesses; },
        get followAgent() { return followAgent; },
        get loadAgent() { return loadAgent; },
        get markDirty() { return runtime.markDirty; },
        get renderNow() { return runtime.renderNow; },
        get showToast() { return runtime.showToast; },
        window: { saConfirm: (...args) => runtime.confirm(...args) },
      },
    });
  }

  function agentBusy(...args) { return agentControllerControllerModule().agentBusy(...args); }
  function loadAgent(...args) { return agentControllerControllerModule().loadAgent(...args); }
  function sendAgentMessage(...args) { return agentControllerControllerModule().sendAgentMessage(...args); }
  function runLocalAgentAction(...args) { return agentControllerControllerModule().runLocalAgentAction(...args); }

  function stopPolling() {
    if (agentPollTimer) {
      clearTimeout(agentPollTimer);
      agentPollTimer = null;
    }
    agentState.polls = 0;
  }

  function followAgent(wasBusy) {
    if (runtime.isSessionEnded()) return;
    if (!agentBusy()) {
      agentState.polls = 0;
      if (wasBusy) loadAgent(['chat', 'plans', 'runs', 'recommendations']);
      return;
    }
    if (agentPollTimer || (runtime.getActiveTab() !== 'agent' && !agentDockOpen) || agentState.polls >= AGENT_POLL_LIMIT) return;
    agentState.polls++;
    agentPollTimer = setTimeout(() => {
      agentPollTimer = null;
      if (runtime.isSessionEnded()) return;
      loadAgent(agentState.chat && agentState.chat.chatting ? ['chat'] : ['runs']);
    }, AGENT_POLL_MS);
  }

  // The harness picker belongs only to the separate handoff form.
  function fillAgentHarnesses() {
    if (!agentHarnessSelect || !agentState.status) return;
    let pick = agentHarnessSelect.value;
    try { pick = pick || sessionStorage.getItem('sa.agent-harness') || ''; } catch { /* private mode */ }
    const hs = agentState.status.harnesses || [];
    if (!hs.some(h => h.id === pick)) pick = (hs.find(h => h.ready) || hs[0] || {}).id || '';
    agentHarnessSelect.innerHTML = agentHarnessOptionsHTML(agentState.status, pick);
  }

  document.getElementById('agent-memory-query')?.addEventListener('input', () => {
    const el = document.getElementById('agent-memory');
    if (el) el.innerHTML = agentMemoryHTML(agentState.memory, document.getElementById('agent-memory-query').value);
  });

  function renderAgent() {
    const st = agentState.status;
    const telemetry = runtime.getTelemetryData();
    const enabled = !!(st && st.enabled);
    const runtimeEl = document.getElementById('agent-runtime');
    if (runtimeEl) runtimeEl.hidden = !st?.resources;
    const resource = document.getElementById('agent-resource-state');
    if (resource) resource.textContent = agentResourceText(st);
    const sessionLabel = document.getElementById('agent-session-state');
    if (sessionLabel) sessionLabel.textContent = st?.session?.id && !st.session.closed_at
      ? `Session ${Number(st.session.id)} · ${Number(st.session.messages) || 0} of 8 turns · rotates after 30 minutes idle`
      : 'Fresh session · instructions and relevant retained facts load with your message';
    const stop = document.getElementById('agent-stop');
    if (stop) stop.disabled = !agentBusy() && !st?.resources?.active;
    const pause = document.getElementById('agent-pause');
    if (pause) {
      pause.dataset.control = st?.resources?.background_paused ? 'resume' : 'pause';
      pause.textContent = st?.resources?.background_paused ? 'Resume background review' : 'Pause background review';
    }
    const classifier = document.getElementById('agent-classifier-state');
    if (classifier) classifier.textContent = agentClassifierText(st?.classifier);
    const policy = document.getElementById('agent-resource-policy');
    if (policy) policy.textContent = st?.resources
      ? `Ollama requests: ${Number(st.resources.context_tokens)} context tokens; idle expiry ${Number(st.resources.idle_seconds)} seconds. Background inference remaining: ${Math.ceil((Number(st.resources.background_remaining_ms) || 0) / 1000)} seconds. MLX reports a dynamic maximum context. Other apps can independently use a shared server.`
      : 'Resource controls unavailable.';
    const memoryEl = document.getElementById('agent-memory');
    if (memoryEl) memoryEl.innerHTML = agentMemoryHTML(agentState.memory, document.getElementById('agent-memory-query')?.value || '');

    const stateEl = document.getElementById('agent-state');
    if (stateEl) stateEl.textContent = agentState.error || agentStateText(st);
    const localLabel = document.getElementById('agent-local-label');
    if (localLabel && typeof agentLocalLabelText === 'function') {
      localLabel.innerHTML = html`<span class="agent-local-dot" aria-hidden="true"></span>${agentLocalLabelText(st)}`;
    }
    const dockStateEl = document.getElementById('agent-dock-state');
    if (dockStateEl) dockStateEl.textContent = agentState.error || agentStateText(st);
    const advisorStateEl = document.getElementById('advisor-state');
    if (advisorStateEl) advisorStateEl.textContent = advisorStateText(telemetry.status && telemetry.status.advisor_health);
    const unavailable = !enabled || !!(st && st.reason) || agentBusy();
    const feedback = document.getElementById('agent-feedback');
    if (feedback) { feedback.hidden = !agentState.sendError; feedback.textContent = agentState.sendError; }
    const workspace = document.getElementById('agent-workspace');
    if (workspace) workspace.dataset.agentReady = String(enabled && st.reachable && !st.reason);
    if (agentComposer) {
      agentComposer.classList.toggle('off', !enabled);
      agentComposer.querySelectorAll('textarea, select, input, button').forEach(el => { el.disabled = !enabled; });
      const send = document.getElementById('agent-send');
      if (send) {
        send.disabled = unavailable;
        const sendHTML = agentState.sending ? agentSpinnerHTML() + ' Sending…' : (agentBusy() ? agentSpinnerHTML() + ' Working…' : 'Send <span class="agent-send-key" aria-hidden="true">↵</span>');
        if (send.innerHTML !== sendHTML) send.innerHTML = sendHTML;
      }
      agentComposer.setAttribute('aria-busy', String(agentBusy()));
    }
    document.querySelectorAll('.agent-quick').forEach(el => { el.disabled = unavailable; });
    const analyzeBtn = document.getElementById('agent-analyze');
    if (analyzeBtn) analyzeBtn.title = !enabled ? 'Enable the local system agent in Settings' : (st && st.reason) || (agentBusy() ? 'The agent is already working' : 'Review recorded flags and actions with local Ollama');
    const thread = document.getElementById('agent-thread');
    if (thread && st && !enabled) {
      agentState.unreadMessageKeys.clear();
      agentState.reading = { top: 0, follow: true };
      updateAgentJumpLatest(agentState.reading);
      if (thread._saEmpty !== 'off') { thread.innerHTML = agentOffHTML(); thread._saEmpty = 'off'; }
    } else if (thread) {
      const items = agentThreadItems(agentState.chat, st, agentState.runs, agentState);
      const reading = (agentState.restoreReading ? agentState.reading : captureAgentThreadReading()) || agentState.reading;
      const follow = agentState.lastCount === 0 || !reading || reading.follow;
      patchList(thread, items, { key: i => i.key, html: i => i.html, empty: agentEmptyThreadHTML(st) });
      const pending = items.find(item => item.key === 'pending');
      const pendingLabel = thread.querySelector('.agent-pending-label');
      if (pendingLabel && pending && pendingLabel.textContent !== pending.label) pendingLabel.textContent = pending.label;
      const arrivals = agentMessageArrivals(agentState.chat, agentState.seenMessageKeys);
      agentState.seenMessageKeys = arrivals.seen;
      agentState.unreadMessageKeys = agentUnreadMessageKeys(items, arrivals.arrived, agentState.unreadMessageKeys, follow);
      updateAgentJumpLatest(reading);
      if (arrivals.arrived.size && !(agentReducedMotion && agentReducedMotion.matches)) {
        const motion = getComputedStyle(thread);
        const duration = parseFloat(motion.getPropertyValue('--agent-message-enter')) || 160;
        const easing = motion.getPropertyValue('--ease').trim() || 'ease-out';
        items.forEach((item, index) => {
          const node = thread.children[index];
          if (arrivals.arrived.has(item.key) && node && node.animate) {
            node.animate([{ opacity: 0.35, transform: 'translateY(4px)' }, { opacity: 1, transform: 'translateY(0)' }],
              { id: 'agent-message-arrival', duration, easing });
          }
        });
      }
      restoreAgentThreadReading(follow ? { follow: true } : reading);
      agentState.lastCount = items.length;
    }
    const plans = agentState.plans;
    const recommendations = agentPendingRecommendations(agentState.recommendations);
    const recommendationsEl = document.getElementById('agent-recommendations');
    if (recommendationsEl && agentState.recommendations) {
      patchList(recommendationsEl, recommendations, {
        key: m => m.id,
        html: m => agentRecommendationHTML(m, st),
        empty: '<div class="agent-queue-empty"><svg class="icon"><use href="#i-shield"/></svg><h4>No actions waiting</h4><p>Choose Analyze activity below the conversation to turn recorded flags and actions into recommendations.</p></div>',
      });
    }
    const recommendationsBadge = document.getElementById('badge-agent-recommendations');
    if (recommendationsBadge) recommendationsBadge.textContent = recommendations.filter(m => (m.review_state || 'pending') === 'pending').length;
    document.querySelectorAll('[data-action="agent-escalate-analysis"]').forEach(el => {
      el.disabled = unavailable || agentState.analyzing;
    });
    const plansEl = document.getElementById('agent-plans');
    if (plansEl && plans) {
      patchList(plansEl, plans, {
        key: p => p.id,
        html: p => agentPlanHTML(p, st),
        empty: '<p class="agent-history-empty">Saved handoff plans will appear here.</p>',
      });
    }
    const badge = document.getElementById('badge-agent-plans');
    if (badge) badge.textContent = plans ? plans.length : 0;
    const runsEl = document.getElementById('agent-runs');
    if (runsEl && agentState.runs) {
      const now = Date.now();
      patchList(runsEl, agentState.runs, {
        key: r => r.id,
        html: r => agentRunHTML(r, st, now),
        empty: '<p class="agent-history-empty">Completed and running commands will appear here.</p>',
      });
    }
    const hEl = document.getElementById('agent-harnesses');
    if (hEl) hEl.innerHTML = agentHarnessesHTML(st);
    const sEl = document.getElementById('agent-skills');
    if (sEl) sEl.innerHTML = agentSkillsHTML(st);
  }

  async function saveAgentRequest() {
    const text = agentHandoffInput ? agentHandoffInput.value.trim() : '';
    if (!text) { runtime.showToast("Write the request first — it becomes the plan's task", 'info'); return; }
    const workdir = (agentHandoffWorkdir && agentHandoffWorkdir.value.trim()) || (agentState.status && agentState.status.home) || '';
    try {
      const res = await agentFetch('/agent/plans', {
        method: 'POST',
        body: { harness: agentHarnessSelect.value, mode: 'terminal', workdir, task: text },
      });
      if (agentHandoffInput) agentHandoffInput.value = '';
      runtime.showToast(`Saved as plan #${res.plan.id} — dispatch it from Plans`, 'success');
      setAgentPanel('history');
      const plansPanel = document.getElementById('agent-plans-panel');
      if (plansPanel) plansPanel.open = true;
      loadAgent(['plans']);
    } catch (err) {
      runtime.showToast('Not saved: ' + (err.message || err), 'danger');
    }
  }

  async function analyzeAgentActivity(flagIds, escalate = false) {
    if (agentState.analyzing) return;
    if (flagIds && flagIds.length && typeof window !== 'undefined' && window.location) window.location.hash = 'agent';
    if (agentActivePane !== 'queue') setAgentPanel('queue');
    const body = escalate ? { flag_ids: flagIds, escalate: true } : flagIds?.length ? { flag_ids: flagIds } : {};
    agentState.analyzing = true;
    runtime.markDirty('agent');
    try {
      const res = await agentFetch('/agent/analyze', { method: 'POST', body });
      runtime.showToast(
        res && res.escalated === false
          ? 'Local classifier triaged recorded activity. Choose Analyze with full model in the review queue.'
          : 'Local model is reviewing recorded activity; the result will appear in the queue',
        'info'
      );
      await loadAgent(res && res.escalated === false ? ['chat', 'recommendations'] : ['chat']);
    } catch (err) {
      runtime.showToast('Analysis not started: ' + (err.message || err), 'danger');
    } finally {
      agentState.analyzing = false;
      runtime.markDirty('agent');
    }
  }

  function escalateAnalysis(messageId) {
    const recommendation = agentState.recommendations?.find(m => m.id === messageId && m.classifier_triaged);
    if (recommendation) return analyzeAgentActivity(recommendation.flag_ids || [], true);
  }

  async function saveAgentRecommendation(messageId) {
    const card = document.querySelector(`#agent-recommendations [data-message="${Number(messageId)}"]`);
    const harness = card && card.querySelector('.agent-recommendation-harness')?.value;
    const workdir = card && card.querySelector('.agent-recommendation-workdir')?.value.trim() || (agentState.status && agentState.status.home);
    if (!harness || !workdir) { runtime.showToast('Choose a harness and folder for the saved plan', 'info'); return; }
    try {
      const res = await agentFetch('/agent/plans', { method: 'POST', body: { message_id: messageId, harness, workdir, mode: 'terminal' } });
      runtime.showToast(`Saved as plan #${res.plan.id}; no harness was started`, 'success');
      setAgentPanel('history');
      const plansPanel = document.getElementById('agent-plans-panel');
      if (plansPanel) plansPanel.open = true;
      loadAgent(['recommendations', 'plans']);
    } catch (err) {
      runtime.showToast('Plan not saved: ' + (err.message || err), 'danger');
    }
  }

  async function dismissAgentRecommendation(messageId) {
    try {
      await agentFetch('/agent/recommendations', { method: 'POST', body: { message_id: messageId, state: 'dismissed' } });
      loadAgent(['recommendations']);
    } catch (err) {
      runtime.showToast('Recommendation not dismissed: ' + (err.message || err), 'danger');
    }
  }

  async function saveAgentProposal(messageId) {
    try {
      const res = await agentFetch('/agent/plans', { method: 'POST', body: { message_id: messageId } });
      runtime.showToast(`Saved as plan #${res.plan.id}`, 'success');
      loadAgent(['chat', 'plans']);
    } catch (err) {
      runtime.showToast('Not saved: ' + (err.message || err), 'danger');
    }
  }

  // dispatchAgent confirms, then (for a reply's proposal) saves it as a
  // plan, then dispatches it.
  async function dispatchAgent({ planId, messageId, mode }) {
    let plan = planId ? (agentState.plans || []).find(p => p.id === planId) : null;
    if (!plan && messageId) {
      const m = ((agentState.chat && agentState.chat.messages) || []).find(x => x.id === messageId);
      plan = m && m.proposal ? { ...m.proposal } : null;
    }
    if (!plan) return;
    const ok = await runtime.confirm(agentDispatchMessage(plan, mode, agentState.status), {
      title: mode === 'terminal' ? 'Open in terminal' : 'Run headless',
      okLabel: mode === 'terminal' ? 'Open' : 'Run',
      danger: false,
    });
    if (!ok) return;
    try {
      if (!planId) {
        const saved = await agentFetch('/agent/plans', { method: 'POST', body: { message_id: messageId } });
        planId = saved.plan.id;
      }
      const res = await agentFetch('/agent/dispatch', { method: 'POST', body: { plan_id: planId, mode } });
      const run = (res && res.run) || {};
      const label = agentHarnessLabel(agentState.status, run.harness);
      const said = {
        running: `${label} is running headless — its answer shows under Runs`,
        opened: `${label} opened in Terminal`,
        manual: 'Run the command under Runs in a terminal',
      };
      runtime.showToast(said[run.status] || 'Dispatched', run.status === 'manual' ? 'info' : 'success');
      setAgentPanel('history');
    } catch (err) {
      runtime.showToast('Not dispatched: ' + (err.message || err), 'danger');
    }
    loadAgent(['chat', 'plans', 'runs']);
  }

  async function deleteAgentPlan(planId) {
    const ok = await runtime.confirm(`Delete plan #${planId}? Its runs stay listed.`, { title: 'Delete plan', okLabel: 'Delete' });
    if (!ok) return;
    try {
      await agentFetch('/agent/plans?id=' + encodeURIComponent(planId), { method: 'DELETE' });
      loadAgent(['plans']);
    } catch (err) {
      runtime.showToast('Not deleted: ' + (err.message || err), 'danger');
    }
  }

  async function clearAgentChat() {
    const ok = await runtime.confirm(
      'Close this session? Recorded outcomes are summarized for future sessions. Plans and runs stay.',
      { title: 'Start a new session', okLabel: 'New session' }
    );
    if (!ok) return;
    try {
      await agentFetch('/agent/chat', { method: 'DELETE' });
      loadAgent(['chat', 'status', 'memory']);
    } catch (err) {
      runtime.showToast('Not cleared: ' + (err.message || err), 'danger');
    }
  }

  async function showAgentSkill(id) {
    try {
      if (!agentState.skills) agentState.skills = await agentFetch('/agent/skills');
      const s = (agentState.skills || []).find(x => x.id === id);
      if (!s) return;
      runtime.drawer.open({
        title: s.title,
        icon: 'doc',
        body: html`<div class="panel-body"><p>${s.summary}</p><pre class="agent-skill-body">${s.body}</pre></div>`,
      });
    } catch (err) {
      runtime.showToast("Couldn't load the skill: " + (err.message || err), 'danger');
    }
  }

  // Discuss: the daemon writes the question from the worktree's fresh facts
  // (a repository's, from its cached report) and the local model answers in
  // the conversation, docked beside the page. target is {path} or {repo}.
  async function discussWorktreeTarget(target) {
    let escalated = true;
    try {
      const res = await agentFetch('/agent/worktree', { method: 'POST', body: target });
      escalated = !res || res.escalated !== false;
      const chat = agentState.chat || (agentState.chat = { messages: [] });
      if (res && res.message && res.message.id) {
        agentState.readVersion.chat = (agentState.readVersion.chat || 0) + 1;
        if (!(chat.messages || []).some(m => m.id === res.message.id)) chat.messages = [...(chat.messages || []), res.message];
      }
      if (res && res.reply && res.reply.id) {
        if (!(chat.messages || []).some(m => m.id === res.reply.id)) chat.messages = [...(chat.messages || []), res.reply];
      }
      if (res && res.message && res.message.id) {
        chat.chatting = escalated;
      }
    } catch (err) {
      runtime.showToast(err.message || String(err), 'danger');
      return;
    }
    openAgentDock();
    if (!escalated) loadAgent(['chat']);
  }

  function applyQuickPrompt(command) {
    const prompt = agentQuickPrompt(command);
    if (!prompt || !agentInput || !agentState.status?.enabled || agentState.status.reason || agentBusy()) return;
    agentInput.value = [agentInput.value.trim(), prompt].filter(Boolean).join('\n\n').slice(0, 8000);
    agentInput.focus();
  }

  async function runControl(action) {
    try {
      await agentFetch('/agent/control', { method: 'POST', body: { action } });
      await loadAgent(['status', 'chat']);
    } catch (err) {
      runtime.showToast('Control unavailable: ' + (err.message || err), 'danger');
    }
  }

  async function forgetMemory() {
    if (!await runtime.confirm(
      'Forget all retained facts and session summaries? Conversation records, plans and runs stay.',
      { title: 'Forget retained facts', okLabel: 'Forget', danger: true }
    )) return;
    try {
      await agentFetch('/agent/memory', { method: 'DELETE' });
      await loadAgent(['memory', 'status']);
    } catch (err) {
      runtime.showToast('Memory not cleared: ' + (err.message || err), 'danger');
    }
  }

  if (agentComposer) {
    agentComposer.addEventListener('submit', e => { e.preventDefault(); sendAgentMessage(); });
    agentInput?.addEventListener('keydown', e => {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendAgentMessage(); }
    });
    agentHarnessSelect?.addEventListener('change', () => {
      try { sessionStorage.setItem('sa.agent-harness', agentHarnessSelect.value); } catch { /* private mode */ }
    });
    agentWorkdirInput?.addEventListener('change', () => {
      try { sessionStorage.setItem('sa.agent-workdir', agentWorkdirInput.value.trim()); } catch { /* private mode */ }
    });
  }

  return {
    state: agentState,
    isDockOpen: () => agentDockOpen,
    openDock: openAgentDock,
    closeDock: closeAgentDock,
    setPanel: setAgentPanel,
    render: renderAgent,
    load: loadAgent,
    busy: agentBusy,
    stopPolling,
    fetch: agentFetch,
    jumpToLatest: jumpToLatestAgentMessage,
    captureReading: captureAgentThreadReading,
    restoreReading: restoreAgentThreadReading,
    updateJumpLatest: updateAgentJumpLatest,
    discussWorktreeTarget,
    sendMessage: sendAgentMessage,
    runLocalAction: runLocalAgentAction,
    saveRequest: saveAgentRequest,
    analyzeActivity: analyzeAgentActivity,
    escalateAnalysis,
    saveRecommendation: saveAgentRecommendation,
    dismissRecommendation: dismissAgentRecommendation,
    saveProposal: saveAgentProposal,
    dispatch: dispatchAgent,
    deletePlan: deleteAgentPlan,
    clearChat: clearAgentChat,
    showSkill: showAgentSkill,
    applyQuickPrompt,
    runControl,
    forgetMemory,
  };
}
