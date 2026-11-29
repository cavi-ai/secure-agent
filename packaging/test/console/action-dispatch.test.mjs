import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../daemon/internal/api/web_dist');

function loadDispatcher() {
  const ctx = {};
  vm.runInNewContext(readFileSync(path.join(web, 'action-dispatch.js'), 'utf8'), ctx);
  return ctx.createActionDispatcher;
}

test('createActionDispatcher merges groups and dispatches with full context', () => {
  const createActionDispatcher = loadDispatcher();
  const seen = [];
  const dispatcher = createActionDispatcher([
    {
      'open-flag': ({ e, el, d, back }) => {
        e.preventDefault();
        seen.push({ id: d.id, tag: el.tagName, back: back() });
      },
    },
    {
      'clear-filter': ({ d }) => {
        seen.push({ cleared: d.name });
      },
    },
  ]);

  let prevented = false;
  const fakeEvent = { preventDefault() { prevented = true; } };
  assert.equal(dispatcher.has('open-flag'), true);
  assert.equal(dispatcher.has('missing'), false);
  assert.deepEqual(Array.from(dispatcher.actions()), ['open-flag', 'clear-filter']);

  assert.equal(dispatcher.dispatch('open-flag', {
    e: fakeEvent,
    el: { tagName: 'BUTTON' },
    d: { id: 'f-1' },
    back: () => 'home',
  }), true);
  assert.equal(prevented, true);
  assert.deepEqual(seen, [{ id: 'f-1', tag: 'BUTTON', back: 'home' }]);

  assert.equal(dispatcher.dispatch('unknown-action', { e: fakeEvent, d: {} }), false);
});

test('createActionDispatcher rejects duplicate action names across groups', () => {
  const createActionDispatcher = loadDispatcher();
  assert.throws(
    () => createActionDispatcher([{ 'dup-act': () => {} }, { 'dup-act': () => {} }]),
    /Duplicate action handler: dup-act/
  );
  assert.throws(
    () => createActionDispatcher([{ bad: 'not-a-fn' }]),
    /Action handler must be a function: bad/
  );
});
