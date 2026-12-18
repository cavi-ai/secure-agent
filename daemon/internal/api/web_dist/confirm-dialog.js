// Confirmation / prompt dialog card stacked above the drawer, so prompts
// opened from inside another overlay never discard the underlying UI state.
function createConfirmDialog({ isSessionEnded = () => false } = {}) {
  const confirmLayer = document.getElementById('confirm-layer');
  const confirmTitleEl = document.getElementById('confirm-title');
  const confirmMessageEl = document.getElementById('confirm-message');
  const confirmInputEl = document.getElementById('confirm-input');
  const confirmOkEl = document.getElementById('confirm-ok');
  const confirmCancelEl = document.getElementById('confirm-cancel');
  let cancelDialog = null;

  function open({ title, message, messageHTML, okLabel, withInput, placeholder, danger, focusCancel }) {
    if (isSessionEnded()) return Promise.resolve(withInput ? null : false);
    if (cancelDialog) cancelDialog();
    const opener = document.activeElement;
    if (!confirmLayer) {
      const text = withInput ? window.prompt(message, '') : null;
      return Promise.resolve(withInput ? text : window.confirm(message));
    }
    confirmTitleEl.textContent = title || 'Confirm';
    confirmMessageEl.textContent = message || '';
    // HTML comes only from escaped, local renderers; ordinary dialogs keep
    // their text-only message path.
    if (messageHTML) confirmMessageEl.innerHTML = messageHTML;
    confirmOkEl.textContent = okLabel || 'Confirm';
    confirmOkEl.className = 'btn ' + (danger === false ? 'btn-primary' : 'btn-danger');
    confirmInputEl.hidden = !withInput;
    confirmInputEl.value = '';
    if (withInput) confirmInputEl.placeholder = placeholder || '';
    confirmLayer.hidden = false;
    const shouldFocusCancel = focusCancel ?? (danger !== false);
    (withInput ? confirmInputEl : shouldFocusCancel ? confirmCancelEl : confirmOkEl).focus();

    return new Promise((resolve) => {
      const keyHandler = (e) => {
        if (confirmLayer.hidden) return;
        if (e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
          cancelHandler();
          return;
        }
        if (e.key === 'Enter' && withInput && document.activeElement === confirmInputEl) {
          e.preventDefault();
          okHandler();
          return;
        }
        if (e.key === 'Tab') {
          const controls = Array.from(confirmLayer.querySelectorAll('button, input, select, textarea, a[href], [tabindex="0"]'))
            .filter(el => !el.disabled && !el.hidden && (!el.getClientRects || el.getClientRects().length));
          if (!controls.length) return;
          const first = controls[0], last = controls[controls.length - 1];
          if (e.shiftKey && (!confirmLayer.contains(document.activeElement) || document.activeElement === first)) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && (!confirmLayer.contains(document.activeElement) || document.activeElement === last)) {
            e.preventDefault();
            first.focus();
          }
        }
      };
      const finish = (value) => {
        confirmOkEl.removeEventListener('click', okHandler);
        confirmCancelEl.removeEventListener('click', cancelHandler);
        document.removeEventListener('keydown', keyHandler);
        confirmLayer.hidden = true;
        cancelDialog = null;
        if (opener?.isConnected) opener.focus({ preventScroll: true });
        resolve(value);
      };
      const okHandler = () => finish(withInput ? (confirmInputEl.value || '') : true);
      const cancelHandler = () => finish(withInput ? null : false);
      cancelDialog = cancelHandler;
      confirmOkEl.addEventListener('click', okHandler, { once: true });
      confirmCancelEl.addEventListener('click', cancelHandler, { once: true });
      document.addEventListener('keydown', keyHandler);
    });
  }

  return {
    open,
    confirm: (message, opts = {}) => open({ message, danger: true, ...opts }),
    prompt: (message, opts = {}) => open({ message, withInput: true, danger: false, ...opts }),
    getCancel: () => cancelDialog,
    setCancel: fn => { cancelDialog = fn; },
    cancel: () => { if (cancelDialog) cancelDialog(); },
  };
}
