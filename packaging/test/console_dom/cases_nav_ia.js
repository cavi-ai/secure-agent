(() => {
  // Five-section navigation: every console route lights exactly one owning
  // section, the page heading names that section, and the nav fits narrow
  // viewports (an iframe exercises widths below Chrome's 500px window minimum).
  const {ready, idle, realFetch} = window.DomTest;
  const params = new URLSearchParams(location.search);
  const width = Number(params.get('navwidth'));
  if (window.parent === window && width && !params.has('navchild')) {
    const frame = document.createElement('iframe');
    frame.width = String(width); frame.height = '900'; frame.frameBorder = '0';
    frame.src = `harness.html?navia&navchild&navwidth=${width}`;
    window.addEventListener('message', event => {
      if (event.source === frame.contentWindow && event.data?.navIA) document.body.dataset.navIa = JSON.stringify(event.data.navIA);
    });
    document.addEventListener('DOMContentLoaded', () => document.body.prepend(frame), {once:true});
    return;
  }
  const settle = async () => {
    await idle();
    if (location.protocol === 'file:') await new Promise(resolve => setTimeout(resolve, 50));
    else await realFetch('/__console_frame_checkpoint');
  };
  const expected = {
    'home': ['home', 'Live'],
    'sessions/board': ['sessions', 'Sessions'],
    'sessions/events': ['sessions', 'Sessions'],
    'monitoring': ['sessions', 'Monitoring'],
    'protection/rules': ['protection', 'Rules & Secrets'],
    'protection/firewall': ['protection', 'Rules & Secrets'],
    'protection/traffic': ['protection', 'Rules & Secrets'],
    'models': ['models', 'Local Models'],
    'system/clutter': ['system', 'Clean'],
    'worktrees': ['system', 'Clean'],
  };
  ready().then(async () => {
    const probe = {viewport:innerWidth, routes:{}};
    try {
      const tabs = [...document.querySelectorAll('.tab-btn')];
      probe.sections = JSON.stringify(tabs.map(b => [b.dataset.tab, b.textContent.trim().replace(/\s+\d+$/, '')]))
        === JSON.stringify([
          ['home', 'Live'],
          ['sessions', 'Sessions'],
          ['protection', 'Rules & Secrets'],
          ['models', 'Local Models'],
          ['system', 'Clean'],
        ]);
      probe.lit = true;
      for (const [route, [tab, title]] of Object.entries(expected)) {
        window.SA.switchTab(route); await settle();
        const active = [...document.querySelectorAll('.tab-btn[aria-selected="true"]')].map(b => b.dataset.tab);
        const heading = document.getElementById('page-title')?.textContent;
        probe.routes[route] = {active, heading};
        probe.lit &&= active.length === 1 && active[0] === tab && heading === title;
      }
      window.SA.switchTab('home'); await settle();
      probe.navFits = tabs.every(b => { const r = b.getBoundingClientRect(); return r.width > 0 && r.left >= 0 && r.right <= innerWidth + 1; })
        && document.documentElement.scrollWidth <= innerWidth;
    } catch (error) { probe.error = error.message; }
    if (window.parent !== window) window.parent.postMessage({navIA:probe}, '*');
    else document.body.dataset.navIa = JSON.stringify(probe);
  });
})();
