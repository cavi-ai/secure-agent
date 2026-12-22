(() => {
  // Live queue scroll cues and the off-Live attention banner, measured in the
  // rendered console: the queue shows an edge shadow only toward hidden items,
  // and leaving Live hides a routine banner but keeps an urgent one visible.
  const {ready, idle, realFetch, openTab, data} = window.DomTest;
  const frame = () => realFetch('/__console_frame_checkpoint', {cache:'no-store'});
  const settle = async () => {
    await idle(); await frame();
    document.getAnimations().forEach(a => { if (a.effect?.getComputedTiming().endTime !== Infinity) a.finish(); });
    await frame();
  };
  const paint = (state, count) => {
    const items = Array.from({length:count}, (_, n) => ({kind:'flag', id:'queue-' + n, priority:2,
      title:'Review recorded access ' + n, detail:'Retained evidence', rule:'credential-access'}));
    const posture = {...window.SA.t.posture, state, needs_you:count, summary:`${count} items need you`, items,
      groups:count ? [{key:'session:queue', agent:'codex', workspace:'/workspace', items}] : [], coverage_count:0, coverage_items:[]};
    data['/posture'] = posture; window.SA.t.posture = posture; renderPosture(); renderAttention();
  };
  const opacity = (el, pseudo) => Number(getComputedStyle(el, pseudo).opacity);
  const shown = id => !!document.getElementById(id)?.getClientRects().length;
  ready().then(async () => {
    const probe = {viewport:innerWidth};
    try {
      openTab('home'); paint('attention', 12); await settle();
      const queue = document.querySelector('.home-review-body');
      queue.scrollTop = 0; await settle();
      probe.overflowing = queue.scrollHeight > queue.clientHeight;
      probe.shadowBelowOnly = opacity(queue, '::after') > 0.9 && opacity(queue, '::before') < 0.1;
      queue.scrollTop = queue.scrollHeight; await settle();
      probe.shadowAboveOnly = opacity(queue, '::before') > 0.9 && opacity(queue, '::after') < 0.1;
      paint('attention', 1); await settle();
      probe.noShadowWhenFits = queue.scrollHeight <= queue.clientHeight
        && opacity(queue, '::before') < 0.1 && opacity(queue, '::after') < 0.1;

      openTab('system'); paint('attention', 3); await settle();
      probe.attentionHiddenOffLive = !shown('posture-banner') && !!document.getElementById('tab-badge-home');
      paint('critical', 3); await settle();
      const banner = document.getElementById('posture-banner');
      probe.criticalShownOffLive = shown('posture-banner') && shown('posture-review') && shown('posture-summary');
      probe.criticalAdvisorHidden = !shown('posture-advisor');
      probe.criticalCompact = banner.getBoundingClientRect().height <= 72;
    } catch (error) { probe.error = error.message; }
    document.body.dataset.liveQueue = JSON.stringify(probe);
  });
})();
