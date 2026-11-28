// Owns the console's stream and refresh timers. Delta handlers still own
// telemetry and rendering; stopping this controller ends all future delivery.
function createConsoleLiveUpdates({ refresh, connectStream, handlers = {}, timers = globalThis }) {
  let started = false, stopped = false;
  let source = null, slowTimer = null, pollTimer = null;
  let guardTimer = null, flagTimer = null;
  let initialRefresh = null, reconcilePending = false;
  let failures = 0;

  const refreshFull = () => { if (!stopped) return refresh(); };
  // Polling fallback: the fast set every two seconds (the 30 s slow timer
  // keeps the rest), and never a new cycle over an unfinished one — a newer
  // cycle supersedes the older, so overlapping slow cycles never publish.
  let polling = false;
  const pollFast = () => {
    if (stopped || polling) return;
    polling = true;
    new Promise(resolve => resolve(refresh({ slow: false }))).finally(() => { polling = false; });
  };
  const stopPolling = () => {
    if (pollTimer !== null) timers.clearInterval(pollTimer);
    pollTimer = null;
  };
  const startPolling = () => {
    if (!stopped && pollTimer === null) pollTimer = timers.setInterval(pollFast, 2000);
  };
  // Guard decisions coalesce for 400ms from the first frame of a burst.
  const scheduleGuard = () => {
    if (stopped || guardTimer !== null) return;
    guardTimer = timers.setTimeout(() => {
      guardTimer = null;
      if (!stopped) refresh({ slow: false });
    }, 400);
  };
  // Flag patterns reconcile two seconds after the last frame of a burst.
  const scheduleFlag = () => {
    if (stopped) return;
    if (flagTimer !== null) timers.clearTimeout(flagTimer);
    flagTimer = timers.setTimeout(() => {
      flagTimer = null;
      if (!stopped) refresh({ slow: false });
    }, 2000);
  };

  return {
    start() {
      if (started || stopped) return;
      started = true;
      const first = refreshFull();
      if (first && typeof first.then === 'function') {
        const settled = () => { initialRefresh = null; };
        initialRefresh = Promise.resolve(first).then(settled, settled);
      }
      if (stopped) return;
      slowTimer = timers.setInterval(refreshFull, 30000);
      if (!connectStream) { startPolling(); return; }
      openStream();
    },
    stop() {
      if (stopped) return;
      stopped = true;
      timers.clearInterval(slowTimer);
      stopPolling();
      timers.clearTimeout(guardTimer);
      timers.clearTimeout(flagTimer);
      if (source) source.close();
    }
  };

  function openStream() {
    if (stopped) return;
    source = connectStream();
    source.onopen = () => {
      if (stopped) return;
      failures = 0;
      stopPolling();
      // Reconcile the snapshot-to-subscription window without superseding
      // the initial refresh if stream headers arrived first.
      if (!initialRefresh) { refreshFull(); return; }
      if (reconcilePending) return;
      reconcilePending = true;
      initialRefresh.then(() => {
        reconcilePending = false;
        refreshFull();
      });
    };
    source.onerror = () => {
      if (stopped) return;
      failures++;
      // CONNECTING streams reconnect themselves; fall back only when
      // hard-closed or after more than five consecutive failures.
      if (source.closed || failures > 5) startPolling();
    };
    for (const kind of ['event', 'flag', 'incident', 'session', 'posture', 'review']) {
      source.addEventListener(kind, message => {
        if (stopped) return;
        if (handlers[kind]) handlers[kind](message);
        if (kind === 'flag') scheduleFlag();
      });
    }
    for (const kind of ['guard-prompt', 'guard-resolved']) source.addEventListener(kind, scheduleGuard);
  }
}

// The console stream uses the same token header as the other API requests.
// Its server sends LF-delimited frames with JSON on one data line.
function connectConsoleStream(fetchStream, timers = globalThis) {
  const controller = new AbortController();
  const listeners = new Map();
  let retryTimer;
  let backoffMs = 1000;
  const maxBackoffMs = 30000;
  const source = {
    closed: false,
    addEventListener(kind, handler) { listeners.set(kind, handler); },
    close() {
      source.closed = true;
      controller.abort();
      timers.clearTimeout(retryTimer);
    }
  };

  async function connect() {
    let retryDelay = backoffMs;
    try {
      const response = await fetchStream('/events/stream', {
        headers: { Accept: 'text/event-stream' },
        credentials: 'omit',
        signal: controller.signal
      });
      if (source.closed) return;
      const isStream = response.headers.get('content-type')?.startsWith('text/event-stream');
      if (!response.ok || !response.body || !isStream) {
        const permanentClose = [401, 403, 404, 503].includes(response.status) || (response.ok && (!response.body || !isStream));
        if (permanentClose) {
          source.close();
          source.onerror?.();
          return;
        }
        throw new Error(`HTTP ${response.status}`);
      }
      backoffMs = 1000;
      retryDelay = 1000;
      source.onopen?.();
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      try {
        while (!source.closed) {
          const { value, done } = await reader.read();
          if (done || source.closed) break;
          buffer += decoder.decode(value, { stream: true });
          // Normalize CRLF/CR to LF before scanning for blank-line boundaries,
          // holding any trailing CR so split CR|LF across chunks merges cleanly.
          buffer = buffer.endsWith('\r')
            ? buffer.slice(0, -1).replace(/\r\n?/g, '\n') + '\r'
            : buffer.replace(/\r\n?/g, '\n');
          if (buffer.length > 1024 * 1024) {
            buffer = '';
            break;
          }
          let end;
          while (!source.closed && (end = buffer.indexOf('\n\n')) !== -1) {
            const frame = buffer.slice(0, end);
            buffer = buffer.slice(end + 2);
            let event = 'message';
            const dataLines = [];
            for (const line of frame.split('\n')) {
              if (!line || line.startsWith(':')) continue;
              const colon = line.indexOf(':');
              const field = colon === -1 ? line : line.slice(0, colon);
              let val = colon === -1 ? '' : line.slice(colon + 1);
              if (val.startsWith(' ')) val = val.slice(1);
              if (field === 'event') event = val || 'message';
              else if (field === 'data') dataLines.push(val);
            }
            if (dataLines.length) listeners.get(event)?.({ data: dataLines.join('\n') });
          }
        }
      } finally {
        void reader.cancel().catch(() => {});
        reader.releaseLock();
      }
    } catch {
      // An interrupted stream is retried without replaying any mutations.
    }
    if (source.closed) return;
    source.onerror?.();
    backoffMs = Math.min(backoffMs * 2, maxBackoffMs);
    retryTimer = timers.setTimeout(connect, retryDelay);
  }

  void connect();
  return source;
}
