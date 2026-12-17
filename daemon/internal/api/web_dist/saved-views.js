// Saved views: named browser-local filter and tab snapshots stored under
// localStorage (UI convenience only; never stores secrets or fleet policy).
function createSavedViews({
  getRouteKey,
  getFilters,
  showToast,
  storage,
  viewsKey = 'sa.views',
}) {
  const viewStorage = () => storage === undefined ? globalThis.localStorage : storage;

  function load() {
    try { return JSON.parse(viewStorage()?.getItem(viewsKey) || '[]') || []; } catch { return []; }
  }

  function persist(views) {
    try { viewStorage()?.setItem(viewsKey, JSON.stringify(views)); } catch { /* private mode */ }
  }

  function snapshot(name) {
    const filters = getFilters();
    return {
      name,
      tab: getRouteKey(),
      search: (document.getElementById('global-search') || {}).value || '',
      flags: { ...filters.flags },
      events: { ...filters.events },
    };
  }

  function render() {
    const list = document.getElementById('views-list');
    if (!list) return;
    const views = load();
    list.innerHTML = views.length
      ? views.map(v => html`<div class="view-row">
          <button class="view-load" data-action="apply-view" data-name="${v.name}" title="Apply ${v.name}">${v.name}</button>
          <span class="view-tab">${v.tab || 'overview'}</span>
          <button class="source-remove" data-action="remove-view" data-name="${v.name}" title="Delete view"><svg class="icon"><use href="#i-close"/></svg></button>
        </div>`).join('')
      : '<div class="notify-scope-empty">No saved views yet</div>';
  }

  function saveCurrent() {
    const nameEl = document.getElementById('view-name');
    const name = ((nameEl && nameEl.value) || '').trim();
    if (!name) { showToast('Give the view a name.', 'info'); return; }
    const views = load().filter(v => v.name !== name);
    views.push(snapshot(name));
    persist(views);
    if (nameEl) nameEl.value = '';
    render();
    showToast(`View saved: ${name}`, 'success');
  }

  function remove(name) {
    persist(load().filter(v => v.name !== name));
    render();
  }

  function syncFilterControls() {
    const filters = getFilters();
    const set = (id, val) => { const el = document.getElementById(id); if (el) el.value = val; };
    set('flags-agent', filters.flags.agent);
    set('flags-rule', filters.flags.rule);
    set('flags-severity', filters.flags.minsev);
    set('flags-window', filters.flags.since);
    set('event-filter', filters.events.kind);
    set('event-window', filters.events.since);
  }

  function setOpen(open, { restoreFocus = false } = {}) {
    const btnViews = document.getElementById('btn-views');
    const viewsPop = document.getElementById('views-pop');
    if (!btnViews || !viewsPop) return;
    if (open) render();
    viewsPop.hidden = !open;
    btnViews.setAttribute('aria-expanded', String(open));
    if (!open && restoreFocus) btnViews.focus({ preventScroll: true });
  }

  function bind() {
    const btnViews = document.getElementById('btn-views');
    const viewsPop = document.getElementById('views-pop');
    if (!btnViews || !viewsPop) return;
    btnViews.addEventListener('click', (e) => {
      e.stopPropagation();
      setOpen(viewsPop.hidden);
    });
    document.addEventListener('click', (e) => {
      if (!viewsPop.hidden && !e.target.closest?.('.views-wrap')) setOpen(false);
    });
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape' || viewsPop.hidden) return;
      const active = document.activeElement;
      if (!viewsPop.contains(active) && active !== btnViews) return;
      e.preventDefault();
      e.stopPropagation();
      setOpen(false, { restoreFocus: true });
    }, true);
  }

  return {
    load,
    persist,
    snapshot,
    saveCurrent,
    remove,
    render,
    syncFilterControls,
    setOpen,
    bind,
  };
}
