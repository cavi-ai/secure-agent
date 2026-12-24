// Verifies command palette dialog interaction, notification popover lifecycle,
// and sidebar live agents quick-list rendering under the daemon CSP.
(() => {
  const {data, ready, idle, route, scenarios, wait} = window.DomTest;
  ready().then(async () => {
    const probe = {};
    const trigger = document.getElementById('btn-cmd-palette');
    const dialog = document.getElementById('cmd-palette');
    const input = document.getElementById('cmd-palette-input');
    if (scenarios.has('palettephone')) {
      const bounds = trigger.getBoundingClientRect();
      const target = document.elementFromPoint(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
      target?.closest('button')?.click();
      probe.phoneOk = innerWidth <= 540 && trigger.contains(target) && bounds.height >= 44
        && dialog.open && document.activeElement === input;
      document.body.dataset.paletteNotify = JSON.stringify(probe);
      return;
    }

    try {
      const list = document.getElementById('cmd-palette-list');
      trigger.focus();
      trigger.click();
      await idle();
      const opened = dialog.open && input.getAttribute('role') === 'combobox';
      const initialCount = list.querySelectorAll('.cmd-palette-item[role="option"]').length;
      input.value = 'Local Models';
      input.dispatchEvent(new Event('input', {bubbles: true}));
      await idle();
      const filteredCount = list.querySelectorAll('.cmd-palette-item[role="option"]').length;
      input.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true, cancelable: true}));
      await idle();
      const closed = !dialog.open && document.activeElement === trigger;
      probe.paletteOk = opened && initialCount >= 5 && filteredCount === 1 && closed;
      probe.palette = {opened, initialCount, filteredCount, closed};

      const tab = name => document.querySelector(`.tab-btn[data-tab="${name}"]`);
      tab('sessions').click();
      document.querySelector('[data-subtab="events"]').click();
      tab('home').click();
      trigger.click();
      list.querySelector('[data-cmd-id="tab:sessions"]').click();
      probe.subviewOk = tab('sessions').getAttribute('aria-selected') === 'true'
        && document.querySelector('[data-subtab="events"]').getAttribute('aria-selected') === 'true';

      // 2. Notification popover
      const notifyBtn = document.getElementById('btn-notify');
      const notifyPop = document.getElementById('notify-popover');
      const notifyDot = document.getElementById('notify-dot');
      const notifyList = document.getElementById('notify-pop-list');
      const clearBtn = document.getElementById('btn-notify-clear');
      const noMenuRole = !notifyBtn.hasAttribute('aria-haspopup') && !notifyPop.hasAttribute('role');
      document.getElementById('btn-refresh').click();
      await idle();
      const dotShown = !notifyDot.hidden && notifyBtn.getAttribute('aria-label') === 'Notifications (unread)';
      const loggedCount = notifyList.querySelectorAll('.notify-pop-item').length;
      notifyBtn.click();
      await idle();
      const popOpened = notifyPop.matches(':popover-open');
      const dotCleared = notifyDot.hidden && notifyBtn.getAttribute('aria-label') === 'Notifications';
      clearBtn.click();
      await idle();
      const emptyShown = !!notifyList.querySelector('.notify-pop-empty');
      notifyPop.hidePopover();
      probe.notifyOk = noMenuRole && dotShown && loggedCount >= 1 && popOpened && dotCleared && emptyShown;
      probe.notify = {noMenuRole, dotShown, loggedCount, popOpened, dotCleared, emptyShown};

      // 3. Sidebar live agents
      const sidebarAgents = document.getElementById('sidebar-agents');
      const agentRows = sidebarAgents.querySelectorAll('.sidebar-agent-row[data-action="goto-session"]');
      const visible = !sidebarAgents.hidden && agentRows.length > 0 && agentRows.length <= 6;
      const hasState = Array.from(agentRows).every(row => {
        const dot = row.querySelector('.sidebar-agent-dot');
        return dot && (dot.dataset.state === 'active' || dot.dataset.state === 'idle');
      });
      probe.sidebarOk = visible && hasState;
      probe.sidebar = {hidden: sidebarAgents.hidden, count: agentRows.length, hasState};

      const sidebarRow = id => sidebarAgents.querySelector(`.sidebar-agent-row[data-session-id="${id}"]`);
      const agent = data['/sessions'].find(session => session.id === 'sess-claude-1');
      const other = data['/sessions'].find(session => session.id === 'sess-codex-3');
      const focused = sidebarRow(agent.id);
      focused.focus();
      window.__sse.emit('session', {...other, status: 'ended'});
      const removed = await wait(() => !sidebarRow(other.id));
      const retained = sidebarRow(agent.id) === focused && document.activeElement === focused;
      window.__sse.emit('session', {...agent, status: 'idle'});
      const changed = await wait(() => sidebarRow(agent.id)?.querySelector('.sidebar-agent-dot').dataset.state === 'idle');
      probe.sidebarFocusOk = removed && retained && changed && document.activeElement === sidebarRow(agent.id);

      let rejectSnapshot;
      route('/snapshot', () => new Promise(resolve => {
        rejectSnapshot = () => resolve(new Response('{"error":"console token required"}', {status: 403}));
      }));
      document.getElementById('btn-refresh').click();
      if (await wait(() => !!rejectSnapshot)) {
        trigger.focus();
        trigger.click();
        const paletteWasOpen = dialog.open;
        rejectSnapshot();
        probe.recoveryOk = paletteWasOpen && await wait(() => !dialog.open
          && document.body.classList.contains('is-paused')
          && document.activeElement.id === 'console-reconnect');
      }
    } catch (err) {
      probe.error = String(err && err.stack || err);
    }
    document.body.dataset.paletteNotify = JSON.stringify(probe);
  });
})();
