// Per-rule and per-workspace notification preferences panel wired through createConsoleRuntime.
const DEFAULT_NOTIFY_RULES = [
  ['proxy-secret-leak', 'Secret leaving in agent traffic'],
  ['sensitive-read-then-connect', 'Sensitive read near a connection'],
  ['keychain-access', 'Keychain file access'],
  ['keychain-security-cli', 'Keychain CLI (security tool)'],
  ['tcc-tamper', 'Privacy permissions (TCC) tamper'],
  ['proxy-prompt-injection', 'Prompt injection in a response'],
  ['secret-in-transcript', 'Secret appeared in an agent transcript'],
];

function createNotifyRulesPanel(runtime, deps = {}) {
  const {
    rules = DEFAULT_NOTIFY_RULES,
    refreshTelemetry = () => {},
  } = deps;
  const doc = () => deps.document || document;
  const patch = (...args) => (deps.patchList || patchList)(...args);
  let bound = false;

  function render() {
    const d = doc();
    const list = d.getElementById('notify-rules-list');
    if (!list) return;
    const data = runtime.getTelemetryData?.() || {};
    const overrides = (data.notifyCfg && data.notifyCfg.overrides) || {};
    const curOf = rule => rule in overrides ? (overrides[rule] ? 'always' : 'never') : 'default';
    patch(list, rules, {
      key: ([rule]) => rule,
      hash: ([rule]) => curOf(rule),
      html: ([rule, label]) => {
        const cur = curOf(rule);
        return html`<div class="notify-rule-row">
        <span class="notify-rule-name" title="${rule}">${label}</span>
        <select class="select select-sm" data-notify-rule="${rule}" aria-label="Notifications for ${label}">
          <option value="default"${cur === 'default' ? ' selected' : ''}>Default</option>
          <option value="always"${cur === 'always' ? ' selected' : ''}>Always</option>
          <option value="never"${cur === 'never' ? ' selected' : ''}>Never</option>
        </select>
      </div>`;
      },
    });
    renderScopes();
  }

  function renderScopes() {
    const d = doc();
    const list = d.getElementById('notify-scopes-list');
    if (!list) return;
    const data = runtime.getTelemetryData?.() || {};
    const scopes = (data.notifyCfg && data.notifyCfg.scopes) || [];
    patch(list, scopes, {
      key: s => s.rule + '|' + s.workspace,
      hash: s => s.notify,
      html: s => html`<div class="notify-rule-row">
        <span class="notify-rule-name" title="${s.workspace}">${s.rule} <span class="notify-scope-path">${s.workspace}</span></span>
        <span class="notify-scope-mode ${s.notify ? 'on' : 'off'}">${s.notify ? 'page' : 'quiet'}</span>
        <button class="source-remove" title="Remove this scope" data-action="notify-scope-remove" data-rule="${s.rule}" data-workspace="${s.workspace}"><svg class="icon"><use href="#i-close"/></svg></button>
      </div>`,
      empty: '<div class="notify-scope-empty">No workspace scopes yet</div>',
    });
    ensureScopeAddForm();
  }

  function ensureScopeAddForm() {
    const d = doc();
    if (d.getElementById('notify-scope-add-form')) return;
    const list = d.getElementById('notify-scopes-list');
    if (!list || !list.parentNode) return;
    const form = d.createElement('div');
    form.className = 'notify-scope-add';
    form.id = 'notify-scope-add-form';
    form.innerHTML = html`
        <select class="select select-sm" id="notify-scope-rule" aria-label="Rule for the workspace scope">
          ${rules.map(([rule, label]) => raw(html`<option value="${rule}">${label}</option>`))}
        </select>
        <input class="input input-sm" id="notify-scope-path" aria-label="Workspace path for notification scope" placeholder="repo path, e.g. ~/work/prod" autocomplete="off" spellcheck="false">
        <select class="select select-sm" id="notify-scope-mode" aria-label="Scope action">
          <option value="always">Page</option>
          <option value="never">Quiet</option>
        </select>
        <button class="btn btn-ghost btn-sm" data-action="notify-scope-add" title="Add this workspace scope"><svg class="icon"><use href="#i-arrow"/></svg><span>Add</span></button>`;
    list.parentNode.insertBefore(form, list.nextSibling);
  }

  async function setScope(rule, workspace, notify) {
    try {
      const res = await runtime.apiFetch('/notify/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rule, workspace, notify }),
      });
      if (!res.ok) throw new Error(await res.text());
      runtime.showToast(notify === null ? `Scope removed: ${rule} in ${workspace}`
        : notify ? `${rule}: always pages in ${workspace}`
        : `${rule}: quiet in ${workspace}`, 'success');
      refreshTelemetry();
    } catch (err) {
      runtime.showToast(`Failed to update workspace scope: ${err.message || err}`, 'danger');
    }
  }

  async function addScope() {
    const d = doc();
    const rule = (d.getElementById('notify-scope-rule') || {}).value;
    const workspace = ((d.getElementById('notify-scope-path') || {}).value || '').trim();
    const mode = (d.getElementById('notify-scope-mode') || {}).value;
    if (!rule || !workspace) { runtime.showToast('Pick a rule and enter a workspace path.', 'info'); return; }
    await setScope(rule, workspace, mode === 'always');
  }

  async function removeScope(rule, workspace) {
    await setScope(rule, workspace, null);
  }

  function bind() {
    if (bound) return;
    const notifyPop = doc().getElementById('notify-pop');
    if (!notifyPop) return;
    bound = true;
    notifyPop.addEventListener('change', async e => {
      const sel = e.target.closest('select[data-notify-rule]');
      if (!sel) return;
      const rule = sel.dataset.notifyRule;
      const v = sel.value;
      const body = v === 'default' ? { rule, notify: null } : { rule, notify: v === 'always' };
      try {
        const res = await runtime.apiFetch('/notify/rules', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        if (!res.ok) throw new Error(await res.text());
        runtime.showToast(v === 'default' ? `${rule}: back to the default policy`
          : v === 'always' ? `${rule}: will always notify`
          : `${rule}: notifications off`, 'success');
        refreshTelemetry();
      } catch (err) {
        runtime.showToast(`Failed to update notification rule: ${err.message || err}`, 'danger');
      }
    });
  }

  return {
    render,
    renderScopes,
    ensureScopeAddForm,
    addScope,
    removeScope,
    setScope,
    bind,
  };
}
