'use strict';

// createActionDispatcher builds a lookup table from grouped handler maps
// (rejecting duplicate action registrations) and dispatches click actions by
// name with { e, el, d, back }.
function createActionDispatcher(groups) {
  const list = Array.isArray(groups) ? groups : [groups];
  const handlers = new Map();
  for (const group of list) {
    if (!group || typeof group !== 'object') continue;
    for (const [action, handler] of Object.entries(group)) {
      if (handlers.has(action)) {
        throw new Error(`Duplicate action handler: ${action}`);
      }
      if (typeof handler !== 'function') {
        throw new TypeError(`Action handler must be a function: ${action}`);
      }
      handlers.set(action, handler);
    }
  }
  return {
    dispatch(action, ctx) {
      const fn = handlers.get(action);
      if (!fn) return false;
      fn(ctx);
      return true;
    },
    has(action) {
      return handlers.has(action);
    },
    actions() {
      return [...handlers.keys()];
    },
  };
}
