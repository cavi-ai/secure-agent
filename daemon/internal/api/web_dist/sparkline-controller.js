// Sparkline event-rate tracker and KPI counter tweening controller.
function createSparklineController(opts = {}) {
  const doc = opts.doc || (typeof document !== 'undefined' ? document : null);
  const win = opts.win || (typeof window !== 'undefined' ? window : null);
  const now = opts.now || (() => Date.now());
  const perfNow = opts.perfNow || (() => (typeof performance !== 'undefined' ? performance.now() : now()));
  const raf = opts.raf || (win && typeof win.requestAnimationFrame === 'function' ? fn => win.requestAnimationFrame(fn) : fn => requestAnimationFrame(fn));
  const cancelRaf = opts.cancelRaf || (win && typeof win.cancelAnimationFrame === 'function' ? id => win.cancelAnimationFrame(id) : id => cancelAnimationFrame(id));
  const setIntervalFn = opts.setIntervalFn || ((fn, ms) => setInterval(fn, ms));
  const clearIntervalFn = opts.clearIntervalFn || (id => clearInterval(id));
  const advanceBucketsFn = opts.advanceBuckets || advanceBuckets;
  const bucketIndexForFn = opts.bucketIndexFor || bucketIndexFor;
  const sparkPointsFn = opts.sparkPoints || sparkPoints;
  const eventKeyFn = opts.eventKey || eventKey;
  const reducedMotion = opts.reducedMotion ?? !!(win && win.matchMedia && win.matchMedia('(prefers-reduced-motion: reduce)').matches);

  const SPARK_BUCKETS = opts.bucketCount ?? 60;
  const sparkBuckets = new Array(SPARK_BUCKETS).fill(0);
  let sparkLastTick = Math.floor(now() / 1000);
  const countedEventKeys = new Set();
  const kpiPrev = {};
  const kpiRaf = {};
  let timer = null;

  function advance() {
    const nowSec = Math.floor(now() / 1000);
    const steps = nowSec - sparkLastTick;
    if (steps <= 0) return;
    advanceBucketsFn(sparkBuckets, steps);
    sparkLastTick = nowSec;
  }

  function draw() {
    const line = doc && doc.getElementById('spark-line');
    const rate = doc && doc.getElementById('spark-rate');
    if (!line) return;
    line.setAttribute('points', sparkPointsFn(sparkBuckets, 120, 26, 24, 2));
    if (rate) rate.textContent = `${sparkBuckets[SPARK_BUCKETS - 1]}/s`;
  }

  function bump(n, tsMs) {
    advance();
    sparkBuckets[bucketIndexForFn(now(), tsMs, SPARK_BUCKETS)] += (n || 1);
    draw();
  }

  function ingestEvents(events) {
    (events || []).forEach(e => {
      const k = eventKeyFn(e);
      if (countedEventKeys.has(k)) return;
      countedEventKeys.add(k);
      bump(1, Date.parse(e.ts) || 0);
    });
    if (countedEventKeys.size > 500) {
      const arr = Array.from(countedEventKeys);
      arr.slice(0, arr.length - 300).forEach(k => countedEventKeys.delete(k));
    }
  }

  function start() {
    stop();
    timer = setIntervalFn(() => { advance(); draw(); }, 1000);
    return timer;
  }

  function stop() {
    if (timer !== null) {
      clearIntervalFn(timer);
      timer = null;
    }
  }

  function setKpi(id, val) {
    const el = doc && doc.getElementById(id);
    if (!el) return;
    if (kpiRaf[id]) {
      cancelRaf(kpiRaf[id]);
      delete kpiRaf[id];
    }
    const prev = kpiPrev[id];
    kpiPrev[id] = val;
    if (prev === undefined || prev === val || reducedMotion) {
      el.textContent = val;
      return;
    }
    const cls = val > prev ? 'bump-up' : 'bump-down';
    el.classList.remove('bump-up', 'bump-down');
    void el.offsetWidth;
    el.classList.add(cls);
    const startMs = perfNow(), dur = 400, from = prev, to = val;
    (function tick(ts) {
      const p = Math.min(1, (ts - startMs) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(from + (to - from) * eased);
      if (p < 1) {
        kpiRaf[id] = raf(tick);
      } else {
        delete kpiRaf[id];
      }
    })(startMs);
  }

  return {
    get timer() { return timer; },
    set timer(v) { timer = v; },
    countedEventKeys,
    advance,
    bump,
    draw,
    ingestEvents,
    start,
    stop,
    setKpi,
    buckets: () => sparkBuckets.slice(),
  };
}
