// Command palette: modal <dialog> quick switcher for tabs, live agents, and
// console actions. Supports closedby="any" light dismiss with a backdrop click
// fallback for browsers without closedBy on HTMLDialogElement.
function createCommandPalette({ getCommands = () => [], onClose } = {}) {
  const esc = (v) => (typeof escapeHTML === 'function'
    ? escapeHTML(v)
    : String(v ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;'));

  let dialog = null;
  let input = null;
  let list = null;
  let closeBtn = null;
  let opener = null;
  let bound = false;
  let filtered = [];
  let activeIndex = 0;
  let sessionActive = false;
  let suppressCloseRestore = false;

  function ensureRefs() {
    if (!dialog) dialog = document.getElementById('cmd-palette');
    if (!input) input = document.getElementById('cmd-palette-input');
    if (!list) list = document.getElementById('cmd-palette-list');
    if (!closeBtn) closeBtn = document.getElementById('cmd-palette-close');
    return !!(dialog && input && list);
  }

  function isOpen() {
    return !!(dialog && dialog.open);
  }

  function filterCommands(query) {
    const all = Array.isArray(getCommands()) ? getCommands() : [];
    const q = String(query || '').trim().toLowerCase();
    if (!q) return all.slice();
    return all.filter((cmd) => {
      const hay = [cmd.label, cmd.group, cmd.meta, cmd.keywords]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }

  function syncActive() {
    if (!input || !list) return;
    const options = list.querySelectorAll('.cmd-palette-item[role="option"]');
    if (!options.length) {
      input.removeAttribute('aria-activedescendant');
      return;
    }
    if (activeIndex < 0) activeIndex = 0;
    if (activeIndex >= options.length) activeIndex = options.length - 1;
    let activeEl = null;
    options.forEach((el, i) => {
      const selected = i === activeIndex;
      el.setAttribute('aria-selected', selected ? 'true' : 'false');
      if (selected) activeEl = el;
    });
    if (activeEl) {
      input.setAttribute('aria-activedescendant', activeEl.id);
      if (typeof activeEl.scrollIntoView === 'function') {
        activeEl.scrollIntoView({ block: 'nearest' });
      }
    }
  }

  function render() {
    if (!ensureRefs()) return;
    filtered = filterCommands(input.value);
    if (!filtered.length) {
      list.innerHTML = '<li class="cmd-palette-empty" role="presentation">No matching commands</li>';
      input.removeAttribute('aria-activedescendant');
      activeIndex = 0;
      return;
    }
    if (activeIndex >= filtered.length) activeIndex = 0;
    if (activeIndex < 0) activeIndex = 0;

    // Group items while preserving first-seen group order, and assign stable
    // sequential option IDs so aria-activedescendant matches DOM order.
    const groups = [];
    const byGroup = new Map();
    for (const cmd of filtered) {
      const name = String(cmd.group || 'Commands');
      let bucket = byGroup.get(name);
      if (!bucket) {
        bucket = [];
        byGroup.set(name, bucket);
        groups.push([name, bucket]);
      }
      bucket.push(cmd);
    }

    const ordered = [];
    const parts = [];
    let optIdx = 0;
    for (const [groupName, items] of groups) {
      parts.push(`<li class="cmd-palette-group" role="presentation">${esc(groupName)}</li>`);
      for (const cmd of items) {
        const selected = optIdx === activeIndex;
        parts.push(
          `<li class="cmd-palette-item" role="option" id="cmd-opt-${optIdx}" aria-selected="${selected ? 'true' : 'false'}" data-cmd-id="${esc(cmd.id)}">` +
          `<span class="cmd-palette-label">${esc(cmd.label)}</span>` +
          `<span class="cmd-palette-meta">${esc(cmd.meta || '')}</span>` +
          `</li>`
        );
        ordered.push(cmd);
        optIdx++;
      }
    }
    filtered = ordered;
    list.innerHTML = parts.join('');
    syncActive();
  }

  function finalizeClose({ restoreFocus = true } = {}) {
    if (!sessionActive) return;
    sessionActive = false;
    const prev = opener;
    const shouldRestore = restoreFocus && !suppressCloseRestore;
    opener = null;
    suppressCloseRestore = false;
    if (input) {
      input.value = '';
      input.removeAttribute('aria-activedescendant');
      input.setAttribute('aria-expanded', 'false');
    }
    if (shouldRestore && prev && prev.isConnected && typeof prev.focus === 'function') {
      prev.focus({ preventScroll: true });
    }
    if (typeof onClose === 'function') onClose();
  }

  function close({ restoreFocus = true } = {}) {
    if (!ensureRefs() || !dialog.open) return;
    suppressCloseRestore = !restoreFocus;
    if (typeof dialog.close === 'function') dialog.close();
    else dialog.open = false;
    // In minimal DOM mocks where dialog.close() does not dispatch 'close':
    if (!dialog.open && sessionActive) {
      finalizeClose({ restoreFocus });
    }
  }

  function runCommand(cmd) {
    if (!cmd || typeof cmd.run !== 'function') return;
    const prev = opener;
    close({ restoreFocus: false });
    cmd.run();
    const active = document.activeElement;
    if ((!active || active === document.body) && prev && prev.isConnected && typeof prev.focus === 'function') {
      prev.focus({ preventScroll: true });
    }
  }

  function open(triggerEl) {
    if (!ensureRefs()) return false;
    if (typeof dialog.showModal !== 'function') return false;
    bind();
    opener = triggerEl || document.activeElement || null;
    sessionActive = true;
    suppressCloseRestore = false;
    input.value = '';
    input.setAttribute('aria-expanded', 'true');
    activeIndex = 0;
    render();
    if (!dialog.open) dialog.showModal();
    if (typeof input.focus === 'function') input.focus({ preventScroll: true });
    return true;
  }

  function bind() {
    if (bound || !ensureRefs()) return;
    bound = true;

    input.addEventListener('input', () => {
      activeIndex = 0;
      render();
    });

    input.addEventListener('keydown', (e) => {
      if (e.isComposing) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (!filtered.length) return;
        activeIndex = (activeIndex + 1) % filtered.length;
        syncActive();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (!filtered.length) return;
        activeIndex = (activeIndex - 1 + filtered.length) % filtered.length;
        syncActive();
      } else if (e.key === 'Enter') {
        if (!filtered.length) return;
        e.preventDefault();
        runCommand(filtered[activeIndex]);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        close({ restoreFocus: true });
      }
    });

    list.addEventListener('click', (e) => {
      const item = e.target?.closest?.('.cmd-palette-item[data-cmd-id]');
      if (!item) return;
      const cmd = filtered.find((c) => c.id === item.dataset.cmdId);
      if (cmd) runCommand(cmd);
    });

    list.addEventListener('mouseover', (e) => {
      const item = e.target?.closest?.('.cmd-palette-item[data-cmd-id]');
      if (!item) return;
      const idx = filtered.findIndex((c) => c.id === item.dataset.cmdId);
      if (idx >= 0 && idx !== activeIndex) {
        activeIndex = idx;
        syncActive();
      }
    });

    if (closeBtn) {
      closeBtn.addEventListener('click', () => close({ restoreFocus: true }));
    }

    dialog.addEventListener('close', () => {
      finalizeClose({ restoreFocus: true });
    });

    // Mandatory fallback for browsers without HTMLDialogElement.prototype.closedBy.
    const hasClosedBy = typeof HTMLDialogElement !== 'undefined' && 'closedBy' in HTMLDialogElement.prototype;
    if (!hasClosedBy) {
      dialog.addEventListener('click', (e) => {
        if (!dialog.open || e.target !== dialog) return;
        if (typeof dialog.getBoundingClientRect !== 'function') return;
        const rect = dialog.getBoundingClientRect();
        const outside = e.clientX < rect.left || e.clientX > rect.right
          || e.clientY < rect.top || e.clientY > rect.bottom;
        if (outside) close({ restoreFocus: true });
      });
    }
  }

  return { open, close, isOpen, bind, refresh: render };
}

if (typeof window !== 'undefined') window.createCommandPalette = createCommandPalette;
