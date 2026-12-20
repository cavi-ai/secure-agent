// Render scheduler for the console dashboard: coalesces dirty panels into one
// frame, throttles repeat renders per panel, and holds updates while the user
// interacts with a panel control.
function createRenderScheduler(opts = {}) {
  const doc = opts.doc || (typeof document !== 'undefined' ? document : null);
  const win = opts.win || (typeof window !== 'undefined' ? window : null);
  const now = opts.now || Date.now;
  const raf = opts.raf || (win && typeof win.requestAnimationFrame === 'function' ? fn => win.requestAnimationFrame(fn) : null);
  const setTimer = opts.setTimer || ((fn, ms) => setTimeout(fn, ms));
  const onError = opts.onError || ((name, err) => console.error(`render panel "${name}" failed:`, err));
  const panels = opts.panels || [];
  const panelView = opts.panelView || {};
  const panelOnScreen = opts.panelOnScreen || (() => true);
  const isBooted = opts.isBooted || (() => true);
  const isEnded = opts.isEnded || (() => false);

  const PANEL_EL = {
    resources: 'resource-board', history: 'history-board', sessions: 'session-rail', agents: 'agents-container',
    fleet: 'fleet-container', endpoints: 'endpoints-container', 'recurring-egress': 'recurring-egress-container', firewall: 'firewall-container', sources: 'sources-list', incidents: 'incidents-container',
    audit: 'audit-container', flags: 'flags-list', attention: 'attention-list', 'expected-egress': 'expected-egress-container', events: 'events-container',
    worktrees: 'worktrees-container', clutter: 'clutter-container', notify: 'notify-pop', agent: 'agent-side'
  };
  const SLOW_ONLY = new Set(['resources', 'history', 'fleet', 'audit', 'sources', 'activity', 'spend', 'recurring-egress', 'expected-egress']);
  const PANEL_MIN_MS = opts.panelMinMs ?? 250;
  const FOCUS_HOLD_MS = opts.focusHoldMs ?? 3000;
  const dirtyPanels = new Set();
  const renderCounts = {};
  const lastRenderAt = {};
  let renderQueued = false;
  let trailingTimer = null;
  let interacting = false;
  let focusAt = 0;

  function renderPanel(name, fn) {
    lastRenderAt[name] = now();
    renderCounts[name] = (renderCounts[name] || 0) + 1;
    try { fn(); } catch (err) { onError(name, err); }
  }

  function markDirty(...names) {
    names.forEach(n => dirtyPanels.add(n));
    scheduleDirty();
  }

  function scheduleDirty() {
    if (renderQueued) return;
    renderQueued = true;
    let done = false;
    const run = () => { if (done) return; done = true; renderQueued = false; renderDirty(); };
    if (raf) raf(run);
    setTimer(run, raf ? 100 : 16);
  }

  // ms this panel must still wait, -1 for "until the pointer is up", 0 = go.
  function panelHold(name) {
    if (!panelView[name]) return 0;
    if (interacting) return -1;
    const el = PANEL_EL[name] && doc && doc.getElementById(PANEL_EL[name]);
    const a = doc && doc.activeElement;
    if (el && a && el.contains(a) && typeof a.matches === 'function' && a.matches('button, select, input, textarea, summary')) {
      const left = FOCUS_HOLD_MS - (now() - focusAt);
      if (left > 0) return left;
    }
    return 0;
  }

  function renderDirty() {
    if (!isBooted() || isEnded()) return;
    const ts = now();
    let wait = Infinity;
    for (const [name, fn] of panels) {
      if (!dirtyPanels.has(name)) continue;
      if (!panelOnScreen(name)) continue;
      const hold = panelHold(name);
      if (hold) { if (hold > 0) wait = Math.min(wait, hold); continue; }
      const since = ts - (lastRenderAt[name] || 0);
      if (since < PANEL_MIN_MS) { wait = Math.min(wait, PANEL_MIN_MS - since); continue; }
      dirtyPanels.delete(name);
      renderPanel(name, fn);
    }
    if (wait !== Infinity && !trailingTimer) {
      trailingTimer = setTimer(() => { trailingTimer = null; renderDirty(); }, wait);
    }
  }

  // User-initiated: render these panels now, visible or not.
  function renderNow(names) {
    for (const [name, fn] of panels) if (names.includes(name)) { dirtyPanels.delete(name); renderPanel(name, fn); }
  }

  function bindInputListeners() {
    if (!doc) return;
    doc.querySelector('main')?.addEventListener('pointerdown', () => { interacting = true; });
    const releasePointer = () => { if (interacting) { interacting = false; scheduleDirty(); } };
    doc.addEventListener('pointerup', releasePointer);
    doc.addEventListener('pointercancel', releasePointer);
    win?.addEventListener('blur', releasePointer);
    doc.addEventListener('focusin', () => { focusAt = now(); });
    doc.addEventListener('focusout', () => scheduleDirty());
  }

  return {
    PANEL_EL,
    SLOW_ONLY,
    dirtyPanels,
    renderCounts,
    renderPanel,
    markDirty,
    scheduleDirty,
    panelHold,
    renderDirty,
    renderNow,
    bindInputListeners,
  };
}
