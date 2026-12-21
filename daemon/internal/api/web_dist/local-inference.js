// Live local-model activity distinguishes residency, sockets and routed requests.
function createLocalInference({request,drawer,generation,ended}) {
  let active=null, timer=null;
  const text=value=>String(value??'Not reported');
  const current=state=>active===state && !ended() && state.generation===generation() && state.seq===drawer.seq();
  const stateName=value=>String(value||'unknown').replaceAll('_',' ');
  function valid(report) {
    const string=value=>typeof value==='string';
    return report && Number.isFinite(Date.parse(report.generated_at)) && report.coverage?.requests==='routed_only'
      && ['discovery','connections'].every(key=>string(report.coverage[key]))
      && typeof report.coverage.truncated==='boolean' && Number.isInteger(report.coverage.pending_endpoints)
      && Array.isArray(report.servers) && report.servers.length<=128 && report.servers.every(s=>string(s.endpoint)&&string(s.runtime)&&string(s.metadata)&&Array.isArray(s.loaded_models)&&s.loaded_models.length<=128&&s.loaded_models.every(m=>string(m.name)))
      && Array.isArray(report.connections) && report.connections.length<=2048 && report.connections.every(c=>Number.isInteger(c.pid)&&string(c.endpoint))
      && Array.isArray(report.requests) && report.requests.length<=192 && report.requests.every(r=>string(r.id)&&string(r.state)&&string(r.endpoint))
      && Array.isArray(report.gateways) && report.gateways.length<=4 && report.gateways.every(g=>string(g.listen)&&string(g.upstream)&&string(g.state));
  }
  function bodyHTML(state) {
    let body='<p class="policy-effect">Loaded models, connected apps and observed requests are separate signals. Request tracking covers configured gateways; direct traffic can contain inference that this view cannot identify.</p>';
    if(state.error) body+=html`<p role="alert" class="models-alert">${text(state.error)}</p>`;
    if(state.report && !state.error) {
      const report=state.report, coverage=report.coverage;
      const serverCount=report.servers.length;
      const modelCount=report.servers.reduce((n,s)=>n+s.loaded_models.length,0);
      const clientCount=report.connections.length;
      const gwCount=report.gateways.length;
      body+=html`<div class="models-kpi-strip">`
        + html`<div class="models-kpi"><span class="models-kpi-val">${serverCount}</span><span class="models-kpi-label">Server${serverCount===1?'':'s'}</span></div>`
        + html`<div class="models-kpi"><span class="models-kpi-val">${modelCount}</span><span class="models-kpi-label">Loaded model${modelCount===1?'':'s'}</span></div>`
        + html`<div class="models-kpi"><span class="models-kpi-val">${clientCount}</span><span class="models-kpi-label">Client${clientCount===1?'':'s'}</span></div>`
        + html`<div class="models-kpi"><span class="models-kpi-val">${gwCount}</span><span class="models-kpi-label">Gateway${gwCount===1?'':'s'}</span></div>`
        + `</div>`;
      body+=html`<div class="models-coverage-line"><span class="models-status-pill" data-state="${coverage.discovery}">Discovery: ${stateName(coverage.discovery)}</span><span class="models-status-pill" data-state="${coverage.connections}">Connections: ${stateName(coverage.connections)}</span></div>`;
      if(coverage.truncated)body+='<p role="status" class="policy-effect">Observation limits were reached. Coverage is partial.</p>';
      if(coverage.pending_endpoints)body+=html`<p role="status" class="policy-effect">${text(coverage.pending_endpoints)} endpoint candidates await another metadata batch.</p>`;
      if(coverage.unclassified_listeners)body+=html`<p role="status" class="policy-effect">${text(coverage.unclassified_listeners)} other listeners remain unclassified. Add a model endpoint to the monitoring configuration to select it explicitly.</p>`;
      body+='<div class="models-grid">';
      body+='<section class="panel"><div class="panel-head"><h3>Loaded models</h3><span class="badge">'+serverCount+'</span></div><div class="panel-body">';
      if(!report.servers.length)body+='<div class="empty"><span>No model servers identified in the current observations.</span></div>';
      for(const server of report.servers) {
        body+=html`<article class="models-card"><div class="models-card-head"><strong><code>${text(server.endpoint)}</code></strong><span class="models-runtime-pill">${text(server.runtime)}</span></div><p class="models-meta">Metadata: ${stateName(server.metadata)}${Date.parse(server.observed_at)>0?` · observed ${text(new Date(server.observed_at).toLocaleString())}`:''}</p>`;
        body+=server.loaded_models.length?html`<div class="models-chip-row">${server.loaded_models.map(m=>raw(html`<span class="models-chip">${text(m.name)}</span>`))}</div>`:'<p class="models-meta">No loaded models reported.</p>';
        body+='</article>';
      }
      body+='</div></section><section class="panel"><div class="panel-head"><h3>Connected clients</h3><span class="badge">'+clientCount+'</span></div><div class="panel-body">';
      body+='<p class="policy-effect">A connection can be idle and does not prove inference.</p>';
      body+=report.connections.length?report.connections.map(c=>html`<div class="mute-row"><span><strong>${text(c.process||'App not identified')}</strong> <span class="models-meta">PID ${text(c.pid)}</span></span><code>${text(c.endpoint)}</code></div>`).join(''):'<div class="empty"><span>No client connections observed in the latest sample.</span></div>';
      const running=report.requests.filter(r=>!r.ended_at), recent=report.requests.filter(r=>r.ended_at).slice(-20).reverse();
      const requestRow=r=>html`<article class="models-card"><div class="models-card-head"><strong>${text(r.model||'Model not identified')}</strong><span class="models-status-pill" data-state="${r.state}">${stateName(r.state)}</span></div><p class="models-meta">${text(r.endpoint)} · ${r.pid?`PID ${text(r.pid)}`:'Client not attributed'}${r.session_id?` · Session ${text(r.session_id)}`:''}</p><p class="models-meta">Execution: ${stateName(r.execution)}${Number.isInteger(r.input_tokens)?` · In ${text(r.input_tokens)}`:''}${Number.isInteger(r.output_tokens)?` · Out ${text(r.output_tokens)}`:''}${r.usage_parsing==='partial'?' · Usage parsing incomplete':''}</p></article>`;
      body+='</div></section><section class="panel"><div class="panel-head"><h3>Requests in progress</h3><span class="badge">'+running.length+'</span></div><div class="panel-body">';
      body+=running.length?running.map(requestRow).join(''):'<div class="empty"><span>No requests in progress through configured gateways.</span></div>';
      if(recent.length)body+=html`<details class="fw-fold"><summary>Recent requests in this daemon run (${recent.length})</summary><div class="fw-fold-rows">${recent.map(r=>raw(requestRow(r)))}</div></details>`;
      body+='</div></section><section class="panel"><div class="panel-head"><h3>Gateways</h3><span class="badge">'+gwCount+'</span></div><div class="panel-body">';
      body+=report.gateways.length?report.gateways.map(g=>html`<article class="models-card"><div class="models-card-head"><strong><code>${text(g.listen)} → ${text(g.upstream)}</code></strong><span class="models-status-pill" data-state="${g.state}">${stateName(g.state)}</span></div><p class="models-meta">Gateway authentication does not isolate the direct backend.</p></article>`).join(''):'<div class="empty"><span>No gateway configured. Configure local_inference.gateways to enable request tracking.</span></div>';
      body+='</div></section></div>';
    } else if(!state.error)body+='<p role="status" class="policy-effect">Loading local inference activity…</p>';
    return body;
  }
  function paint(state) {
    const body=bodyHTML(state);
    if(drawer.body && current(state)) {
      const scroll=drawer.body.scrollTop;drawer.body.innerHTML=body;drawer.body.scrollTop=scroll;
    } else {
      drawer.setMode('local-inference');
      drawer.open({title:'Local inference',icon:'activity',back:state.back,body,foot:'<button type="button" class="btn btn-ghost" data-action="local-inference-refresh">Refresh activity</button>'});
      state.seq=drawer.seq();
    }
  }
  async function load(state) {
    if(!current(state) || state.busy)return;
    state.busy=true;
    try {
      const response=await request('/local-inference');
      if(!response.ok)throw new Error('Local inference monitoring is unavailable. Check that it is enabled and the daemon is running.');
      const report=await response.json();if(!current(state))return;
      if(!valid(report))throw new Error('Local inference observations are incomplete. Refresh before relying on this view.');
      state.report=report;state.error='';
    } catch(error) {if(current(state))state.error=error.message?.startsWith('Local inference')?error.message:'Local inference monitoring is unavailable.';}
    finally {
      state.busy=false;
      if(current(state)) {paint(state);timer=setTimeout(()=>load(state),5000);}
    }
  }
  async function open({back}={}) {
    clearTimeout(timer);
    const state=active={back,generation:generation(),report:null,error:'',busy:false};
    paint(state);drawer.afterClose?.(()=>clearTimeout(timer));await load(state);
  }
  async function renderInline(container, onBadge) {
    if(!container)return;
    const state={report:null,error:'',busy:true};
    container.innerHTML=bodyHTML(state);
    try {
      const response=await request('/local-inference');
      if(!response.ok)throw new Error('Local inference monitoring is unavailable. Check that it is enabled and the daemon is running.');
      const report=await response.json();
      if(!valid(report))throw new Error('Local inference observations are incomplete. Refresh before relying on this view.');
      state.report=report;state.error='';
      onBadge?.(report.servers.length);
    } catch(error) {
      state.error=error.message?.startsWith('Local inference')?error.message:'Local inference monitoring is unavailable.';
      onBadge?.(0);
    } finally {
      state.busy=false;
      container.innerHTML=bodyHTML(state);
    }
  }
  return {open,renderInline,refresh:()=>{clearTimeout(timer);return active&&current(active)?load(active):undefined;}};
}
