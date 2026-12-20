import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const webDist = new URL('../../../daemon/internal/api/web_dist/', import.meta.url);

function loadModules(globals = {}) {
  const ctx = vm.createContext({
    Date,
    Math,
    Set,
    Array,
    console: { error() {} },
    setTimeout: globals.setTimeout || (() => 1),
    clearTimeout: globals.clearTimeout || (() => {}),
    setInterval: globals.setInterval || (() => 1),
    clearInterval: globals.clearInterval || (() => {}),
    requestAnimationFrame: globals.requestAnimationFrame || null,
    cancelAnimationFrame: globals.cancelAnimationFrame || (() => {}),
    ...globals,
  });
  for (const file of ['lib.js', 'render-scheduler.js', 'sparkline-controller.js']) {
    vm.runInContext(readFileSync(new URL(file, webDist), 'utf8'), ctx, { filename: file });
  }
  return ctx;
}

function makeFakeDoc() {
  const listeners = new Map();
  const elements = new Map();
  return {
    activeElement: null,
    listeners,
    elements,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    emit(type) {
      for (const fn of listeners.get(type) || []) fn();
    },
    querySelector(sel) {
      return elements.get(sel) || null;
    },
    getElementById(id) {
      return elements.get('#' + id) || null;
    },
  };
}

test('createRenderScheduler keeps hidden panels dirty until visible and isolates throws', () => {
  const ctx = loadModules();
  let visible = false;
  let nowMs = 1000;
  const calls = [];
  const errors = [];
  const sched = ctx.createRenderScheduler({
    panels: [
      ['hidden-ok', () => calls.push('hidden-ok')],
      ['boom', () => { calls.push('boom'); throw new Error('panel fail'); }],
      ['after-boom', () => calls.push('after-boom')],
    ],
    panelView: { 'hidden-ok': 'home', boom: 'home', 'after-boom': 'home' },
    panelOnScreen: () => visible,
    isBooted: () => true,
    isEnded: () => false,
    now: () => nowMs,
    doc: makeFakeDoc(),
    win: { addEventListener() {} },
    raf: null,
    setTimer: () => 1,
    onError: (name, err) => errors.push([name, err.message]),
  });

  sched.dirtyPanels.add('hidden-ok');
  sched.renderDirty();
  assert.deepEqual(calls, []);
  assert.equal(sched.dirtyPanels.has('hidden-ok'), true);

  visible = true;
  sched.dirtyPanels.add('boom');
  sched.dirtyPanels.add('after-boom');
  sched.renderDirty();
  assert.deepEqual(calls, ['hidden-ok', 'boom', 'after-boom']);
  assert.equal(sched.dirtyPanels.size, 0);
  assert.deepEqual(errors, [['boom', 'panel fail']]);
});

test('createRenderScheduler throttles rapid marks onto one trailing timer and honors renderNow', () => {
  const ctx = loadModules();
  let nowMs = 1000;
  let renders = 0;
  const timers = [];
  const sched = ctx.createRenderScheduler({
    panels: [['p', () => { renders++; }]],
    panelView: { p: 'home' },
    panelOnScreen: () => false,
    now: () => nowMs,
    doc: makeFakeDoc(),
    win: { addEventListener() {} },
    raf: null,
    setTimer: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
  });

  sched.dirtyPanels.add('p');
  sched.renderNow(['p']);
  assert.equal(renders, 1);
  assert.equal(sched.dirtyPanels.has('p'), false);

  const visibleSched = ctx.createRenderScheduler({
    panels: [['p', () => { renders++; }]],
    panelView: { p: 'home' },
    panelOnScreen: () => true,
    now: () => nowMs,
    doc: makeFakeDoc(),
    win: { addEventListener() {} },
    raf: null,
    setTimer: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
  });
  visibleSched.dirtyPanels.add('p');
  visibleSched.renderDirty();
  assert.equal(renders, 2);

  nowMs += 50;
  visibleSched.dirtyPanels.add('p');
  visibleSched.renderDirty();
  visibleSched.dirtyPanels.add('p');
  visibleSched.renderDirty();
  assert.equal(renders, 2);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].ms, 200);

  nowMs += 200;
  timers[0].fn();
  assert.equal(renders, 3);
  assert.equal(visibleSched.dirtyPanels.size, 0);
});

test('createRenderScheduler holds renders during pointerdown and active control focus', () => {
  const ctx = loadModules();
  let nowMs = 5000;
  const doc = makeFakeDoc();
  const mainEl = makeFakeDoc();
  const win = makeFakeDoc();
  const control = { matches: () => true };
  const panelEl = { contains: node => node === control };
  doc.elements.set('main', mainEl);
  doc.elements.set('#flags-list', panelEl);
  let renders = 0;

  const sched = ctx.createRenderScheduler({
    panels: [['flags', () => { renders++; }]],
    panelView: { flags: 'home' },
    panelOnScreen: () => true,
    now: () => nowMs,
    doc,
    win,
    raf: null,
    setTimer: () => 1,
  });
  sched.bindInputListeners();

  mainEl.emit('pointerdown');
  sched.dirtyPanels.add('flags');
  sched.renderDirty();
  assert.equal(renders, 0);
  doc.emit('pointerup');
  sched.renderDirty();
  assert.equal(renders, 1);

  nowMs += 500;
  doc.activeElement = control;
  doc.emit('focusin');
  sched.dirtyPanels.add('flags');
  sched.renderDirty();
  assert.equal(renders, 1);

  nowMs += 3001;
  sched.renderDirty();
  assert.equal(renders, 2);
});

test('createSparklineController deduplicates events, draws SVG points, and updates KPI with reducedMotion', () => {
  const ctx = loadModules();
  let nowMs = 100000;
  const line = { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } };
  const rate = { textContent: '' };
  const kpi = { textContent: '' };
  const doc = makeFakeDoc();
  doc.elements.set('#spark-line', line);
  doc.elements.set('#spark-rate', rate);
  doc.elements.set('#count-flags', kpi);

  const spark = ctx.createSparklineController({
    doc,
    win: {},
    now: () => nowMs,
    reducedMotion: true,
    setIntervalFn: () => 99,
    clearIntervalFn: () => {},
  });
  const ev = { ts: new Date(nowMs).toISOString(), kind: 9, pid: 10, path: '/tmp/a' };
  spark.ingestEvents([ev, ev]);
  assert.equal(spark.buckets()[59], 1);
  assert.ok(line.attrs.points && line.attrs.points.length > 0);
  assert.equal(rate.textContent, '1/s');

  nowMs += 2000;
  spark.advance();
  spark.draw();
  assert.equal(spark.buckets()[57], 1);
  assert.equal(spark.buckets()[59], 0);
  assert.equal(rate.textContent, '0/s');

  spark.setKpi('count-flags', 7);
  assert.equal(kpi.textContent, 7);
  spark.setKpi('count-flags', 12);
  assert.equal(kpi.textContent, 12);
});
