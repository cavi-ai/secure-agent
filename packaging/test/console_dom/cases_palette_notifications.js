// Verifies command palette dialog interaction, notification popover lifecycle,
// and sidebar live agents quick-list rendering under the daemon CSP.
(() => {
  const {ready, idle} = window.DomTest;
  ready().then(async () => {
    const probe = {};
    try {
      // 1. Command palette
      const trigger = document.getElementById('btn-cmd-palette');
      const dialog = document.getElementById('cmd-palette');
      const input = document.getElementById('cmd-palette-input');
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

      // 2. Notification popover
      const notifyBtn = document.getElementById('btn-notify');
      const notifyPop = document.getElementById('notify-popover');
      const notifyDot = document.getElementById('notify-dot');
      const notifyList = document.getElementById('notify-pop-list');
      const clearBtn = document.getElementById('btn-notify-clear');
      const noMenuRole = !notifyBtn.hasAttribute('aria-haspopup') && !notifyPop.hasAttribute('role');
      document.getElementById('btn-refresh').click();
      await idle();
      const dotShown = notifyDot.hidden === false;
      const loggedCount = notifyList.querySelectorAll('.notify-pop-item').length;
      notifyBtn.click();
      await idle();
      const popOpened = notifyPop.matches(':popover-open');
      const dotCleared = notifyDot.hidden === true;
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
    } catch (err) {
      probe.error = String(err && err.stack || err);
    }
    document.body.dataset.paletteNotify = JSON.stringify(probe);
  });
})();
