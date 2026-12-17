// Resource policy editor drawer and leftover process cleanup wired through createConsoleRuntime.
function createResourcePolicyPanel(runtime, deps = {}) {
  const {
    refreshTelemetry = () => {},
    getSelectedResourceKey = () => '',
    familyByKey = () => null,
    familyLabel = () => 'agent',
    harnessMeta: harnessMetaFn = name => (typeof harnessMeta === 'function' ? harnessMeta(name) : { key: name }),
  } = deps;
  let draft = null;

  function fromSnapshot(policy) {
    return {
      cwd_prefix: policy.cwd_prefix || '',
      mode: policy.mode || 'observe',
      max_rss_mb: Math.round(Number(policy.max_rss_bytes || 0) / (1024 * 1024)),
      max_cpu_percent: Number(policy.max_cpu_percent || 0),
      sustain_seconds: Number(policy.sustain_seconds || 0),
      cooldown_seconds: Number(policy.cooldown_seconds || 0),
      interventions: (policy.interventions || []).map(step => ({
        action: step.action, after_seconds: Number(step.after_seconds || 0), nice: Number(step.nice || 0),
      })),
    };
  }

  function fieldsHTML(policy, index, isDefault) {
    const selected = mode => policy.mode === mode ? ' selected' : '';
    const step = action => (policy.interventions || []).find(item => item.action === action);
    const intervention = (action, label, defaultAfter, extra = '') => {
      const current = step(action);
      return html`<label class="resource-policy-step"><input type="checkbox" data-step-enabled data-step-action="${action}"${current ? ' checked' : ''}><span>${label}</span><input class="input" type="number" min="0" step="1" data-step-after value="${Number(current?.after_seconds ?? defaultAfter)}" aria-label="${label} delay in seconds">${raw(extra)}</label>`;
    };
    return html`<div class="resource-policy-editor-row${isDefault ? ' default' : ''}" data-policy-row data-policy-index="${index}" data-policy-default="${isDefault ? 'true' : 'false'}">
      ${isDefault ? '' : raw(html`<label class="resource-policy-field resource-policy-path">Workspace path<input class="input" data-policy-field="cwd_prefix" value="${policy.cwd_prefix || ''}" placeholder="Absolute project path" spellcheck="false"></label>`)}
      <label class="resource-policy-field">Action<select class="select" data-policy-field="mode"><option value="observe"${selected('observe')}>Observe</option><option value="prompt"${selected('prompt')}>Ask first</option><option value="terminate"${selected('terminate')}>Terminate</option></select></label>
      <label class="resource-policy-field">Memory (MiB)<input class="input" type="number" min="0" step="1" data-policy-field="max_rss_mb" value="${Number(policy.max_rss_mb || 0)}"></label>
      <label class="resource-policy-field">CPU (%)<input class="input" type="number" min="0" step="1" data-policy-field="max_cpu_percent" value="${Number(policy.max_cpu_percent || 0)}"></label>
      <label class="resource-policy-field">Grace (sec)<input class="input" type="number" min="0" step="1" data-policy-field="sustain_seconds" value="${Number(policy.sustain_seconds || 0)}"></label>
      <label class="resource-policy-field">Cooldown (sec)<input class="input" type="number" min="0" step="1" data-policy-field="cooldown_seconds" value="${Number(policy.cooldown_seconds || 0)}"></label>
      <div class="resource-policy-ladder"><span class="resource-policy-ladder-title">Intervention ladder <small>seconds after grace</small></span>
        ${raw(intervention('notify', 'Notify', 0))}
        ${raw(intervention('lower_priority', 'Lower priority', 30, html`<input class="input resource-policy-nice" type="number" min="1" max="19" step="1" data-step-nice value="${Number(step('lower_priority')?.nice || 10)}" aria-label="Nice value">`))}
        ${raw(intervention('pause', 'Pause', 60))}
        ${raw(intervention('terminate', 'Terminate', 120))}
      </div>
      ${isDefault ? '' : raw(html`<button type="button" class="btn btn-ghost btn-sm" data-action="remove-resource-override" data-index="${index}">Remove</button>`)}
    </div>`;
  }

  function renderEditor(overrideDraft) {
    if (overrideDraft) draft = overrideDraft;
    const body = runtime.drawer?.body;
    if (!body || !draft) return;
    body.innerHTML = html`<p class="resource-policy-intro">Set machine-wide budgets, then add complete policies for specific workspace trees. The most specific matching path wins.</p>
      <section class="resource-policy-section"><div class="resource-policy-section-head"><h4>Machine default</h4></div>${raw(fieldsHTML(draft.default, -1, true))}</section>
      <section class="resource-policy-section"><div class="resource-policy-section-head"><h4>Workspace overrides</h4><span><button type="button" class="btn btn-ghost btn-sm" data-action="add-resource-override" data-source="current">Add current workspace</button><button type="button" class="btn btn-ghost btn-sm" data-action="add-resource-override" data-source="manual">Add path</button></span></div>
      <div id="resource-policy-overrides">${raw(draft.overrides.map((p, i) => fieldsHTML(p, i, false)).join('') || '<div class="resource-detail-empty">No workspace overrides. Every session uses the machine default.</div>')}</div></section>
      <p class="resource-policy-danger">Terminate mode applies every enabled intervention automatically. Pause stops the full attributed session until resumed; terminate ends it.</p>`;
  }

  function readEditor() {
    const body = runtime.drawer?.body;
    if (!body || !draft) return draft;
    const read = row => {
      const value = name => row.querySelector(`[data-policy-field="${name}"]`)?.value || '';
      return {
        ...(row.dataset.policyDefault === 'true' ? {} : { cwd_prefix: value('cwd_prefix').trim() }),
        mode: value('mode'),
        max_rss_mb: Number(value('max_rss_mb')),
        max_cpu_percent: Number(value('max_cpu_percent')),
        sustain_seconds: Number(value('sustain_seconds')),
        cooldown_seconds: Number(value('cooldown_seconds')),
        interventions: Array.from(row.querySelectorAll('[data-step-enabled]:checked')).map(enabled => {
          const stepRow = enabled.closest('.resource-policy-step');
          return {
            action: enabled.dataset.stepAction,
            after_seconds: Number(stepRow.querySelector('[data-step-after]').value),
            ...(enabled.dataset.stepAction === 'lower_priority' ? { nice: Number(stepRow.querySelector('[data-step-nice]').value) } : {}),
          };
        }),
      };
    };
    const rows = Array.from(body.querySelectorAll('[data-policy-row]'));
    return { default: read(rows[0]), overrides: rows.slice(1).map(read) };
  }

  function openEditor() {
    const data = runtime.getTelemetryData?.() || {};
    const control = (data.resources && data.resources.control) || {};
    draft = {
      default: fromSnapshot(control),
      overrides: (control.workspace_overrides || []).map(fromSnapshot),
    };
    runtime.drawer.setMode('policy');
    runtime.drawer.open({
      title: 'Resource policy editor',
      icon: 'activity',
      variant: 'resource-policy',
      foot: html`<button type="button" class="btn btn-ghost" data-action="policy-cancel">Cancel</button>`
        + html`<button type="button" class="btn btn-primary" data-action="policy-save">Save and apply</button>`,
      onClose: () => { draft = null; runtime.drawer.setMode(null); },
    });
    renderEditor();
    const foot = runtime.drawer.foot;
    foot?.querySelector('[data-action="policy-cancel"]')?.addEventListener('click', runtime.drawer.close);
    foot?.querySelector('[data-action="policy-save"]')?.addEventListener('click', savePolicy);
  }

  function addOverride(source) {
    draft = readEditor();
    if (!draft) return;
    const data = runtime.getTelemetryData?.() || {};
    const selectedKey = getSelectedResourceKey();
    const selected = (data.resources?.sessions || []).find(s => s.key === selectedKey);
    const path = source === 'current' && selected ? (selected.workspace || '') : '';
    if (source === 'current' && !path) {
      runtime.showToast('Select a session with a workspace first.', 'info');
      return;
    }
    if (path && draft.overrides.some(p => p.cwd_prefix === path)) {
      runtime.showToast('That workspace already has an override.', 'info');
      return;
    }
    draft.overrides.push({ ...draft.default, cwd_prefix: path });
    renderEditor();
    const paths = runtime.drawer?.body?.querySelectorAll('[data-policy-field="cwd_prefix"]');
    if (paths && paths.length) paths[paths.length - 1].focus();
  }

  function removeOverride(index) {
    draft = readEditor();
    if (!draft) return;
    draft.overrides.splice(Number(index), 1);
    renderEditor();
  }

  async function savePolicy() {
    const mine = runtime.drawer.seq();
    const current = readEditor();
    if (!current) return;
    const invalid = current.overrides.find(p => !p.cwd_prefix.startsWith('/'));
    if (invalid) {
      runtime.showToast('Workspace paths must be absolute.', 'danger');
      return;
    }
    const body = { ...current.default, workspace_overrides: current.overrides };
    if ([body, ...body.workspace_overrides].some(p => p.mode === 'terminate') &&
        !await runtime.confirm('Terminate mode will automatically apply the enabled intervention ladder to entire agent sessions. Save this policy?', { title: 'Enable terminate mode', okLabel: 'Save policy' })) return;
    if (mine !== runtime.drawer.seq() || runtime.drawer.mode() !== 'policy') return;
    const foot = runtime.drawer.foot;
    const saveBtn = foot?.querySelector('[data-action="policy-save"]');
    if (saveBtn) saveBtn.disabled = true;
    try {
      const res = await runtime.apiFetch('/resources/policy', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error((await res.text()).trim() || 'save failed');
      if (mine === runtime.drawer.seq() && runtime.drawer.mode() === 'policy') runtime.drawer.close();
      runtime.showToast('Resource policy saved and applied.', 'success');
      refreshTelemetry({ slow: true });
    } catch (err) {
      runtime.showToast(`Resource policy save failed: ${err.message || err}`, 'danger');
    } finally {
      if (mine === runtime.drawer.seq() && runtime.drawer.mode() === 'policy') {
        const b = runtime.drawer.foot?.querySelector('[data-action="policy-save"]');
        if (b) b.disabled = false;
      }
    }
  }

  function killOrphans(family) {
    const data = runtime.getTelemetryData?.() || {};
    const agents = (data.status && data.status.agents) ? data.status.agents : [];
    return killLeftovers(agents.filter(a => harnessMetaFn(a.name).key === family && a.is_orphan), family);
  }

  function killFamilyOrphans(key) {
    const fam = familyByKey(key);
    if (!fam) return;
    const data = runtime.getTelemetryData?.() || {};
    return killLeftovers((fam.processes || []).filter(p => p.is_orphan), familyLabel(fam, data.sessions));
  }

  async function killLeftovers(orphans, family) {
    if (orphans.length === 0) return;
    if (!await runtime.confirm(`Terminate ${orphans.length} leftover ${family} process${orphans.length === 1 ? '' : 'es'}?`, { title: 'Clean up leftovers', okLabel: 'Terminate' })) return;
    let killed = 0;
    let failed = 0;
    for (const a of orphans) {
      const body = { pid: a.pid };
      if (a.started_at) body.started_at = a.started_at;
      try {
        const res = await runtime.apiFetch('/kill', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        if (!res.ok) {
          failed++;
          runtime.showToast(`Failed to terminate PID ${a.pid}.`, 'danger');
        } else {
          killed++;
        }
      } catch (err) {
        failed++;
        runtime.showToast(`Error terminating PID ${a.pid}: ${err}`, 'danger');
      }
    }
    if (killed > 0 && failed === 0) {
      runtime.showToast(`Leftover ${family} processes terminated.`, 'success');
    } else if (killed > 0) {
      runtime.showToast(`Terminated ${killed} leftover ${family} process${killed === 1 ? '' : 'es'}; ${failed} failed.`, 'warning');
    }
    refreshTelemetry();
  }

  return {
    fromSnapshot,
    fieldsHTML,
    renderEditor,
    readEditor,
    openEditor,
    addOverride,
    removeOverride,
    savePolicy,
    killOrphans,
    killFamilyOrphans,
    killLeftovers,
  };
}
