"use strict";
const $ = (sel) => document.querySelector(sel);
const main = $("#main");
const state = {view:"overview",data:null,filter:"all",q:"",kind:"",offset:0,incident:null,replay:0,timer:null};
const labels = {overview:"Overview",incidents:"Incidents",events:"Event log",rules:"Detection rules",evidence:"Evidence ledger",ingest:"Import telemetry",detail:"Incident detail"};
const kinds = ["auth.failure","auth.success","identity.privilege_grant","data.read","network.egress","endpoint.process","system.info"];
const esc = (value="") => String(value).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const time = (value) => new Date(value).toISOString().slice(11,19);
const fullTime = (value) => value.replace("T"," ").replace(".000Z","Z");
const number = (value) => new Intl.NumberFormat("en-US").format(value);
const badge = (severity) => `<span class="tag ${esc(severity)}"><i></i>${esc(severity)}</span>`;
const no = (message) => `<div class="empty">${esc(message)}</div>`;
const action = (label, attrs='', css='') => `<button class="button ${css}" ${attrs}>${esc(label)}</button>`;
const fmt = value=>esc(fullTime(value));
let requestCount=0, lastRendered=0;
async function api(path,options) {
  if(window.blackveilDemoAPI) return window.blackveilDemoAPI(path,options);
  const result=await fetch(path,options);
  let payload;
  try { payload=await result.json(); } catch { throw new Error("Invalid API response"); }
  if (!result.ok) throw new Error(payload.error||`HTTP ${result.status}`);
  return payload;
}
function toast(message,error=false){
  const el=$("#toast"); el.textContent=message; el.className="toast"+(error?" error":"");
  clearTimeout(toast.timer); toast.timer=setTimeout(()=>{el.className="";el.textContent="";},3500);
}
function hero(title,sub,actions="",eyebrow=""){
  return `<div class="hero"><div>${eyebrow?`<div class="eyebrow">${esc(eyebrow)}</div>`:""}<h1>${esc(title)}</h1><p>${esc(sub)}</p></div><div class="top-actions">${actions}</div></div>`;
}
function panel(title,sub,body,extra=""){
  return `<section class="panel"><div class="panel-head"><div><h2>${esc(title)}</h2>${sub?`<p>${esc(sub)}</p>`:""}</div>${extra}</div>${body}</section>`;
}
function metric(label, value, meta, danger = false) {
  return `<article class="metric">
    <div class="metric-top">${esc(label)}</div>
    <div class="metric-value ${danger ? "danger" : ""}">${esc(value)}</div>
    <div class="metric-meta">${esc(meta)}</div>
  </article>`;
}
function integrity(ledger,withHash=true){
  return `<div class="integrity ${ledger.valid?"":"bad"}"><div class="integrity-info"><span class="integrity-icon">${ledger.valid?"✓":"!"}</span><div><strong>${ledger.valid?(window.blackveilDemoAPI?"Synthetic ledger snapshot verified":"Evidence chain verified"):"Evidence integrity check failed"}</strong><small>${number(ledger.count)} ledger records · SHA-256 hash chain${ledger.valid?"":" · Sequence "+ledger.failed_sequence}</small></div></div>${withHash?`<span class="hash mono">HEAD ${esc(ledger.head.slice(0,16))}…</span>`:""}</div>`;
}
function incidentTable(incidents){
  if(!incidents.length)return no("No incidents match this view.");
  return `<div class="table-scroll"><table class="table"><thead><tr><th>Investigation</th><th>Severity</th><th>Score</th><th>Actor</th><th>Findings</th><th>Last activity (UTC)</th><th></th></tr></thead><tbody>${incidents.map(i=>`<tr class="clickable" data-incident="${esc(i.id)}"><td><button class="cell-title text-button" data-incident="${esc(i.id)}">${esc(i.title)}</button><span class="cell-sub mono">${esc(i.id)}</span></td><td>${badge(i.severity)}</td><td><span class="score ${esc(i.severity)}">${i.score}</span><span class="cell-sub">/ 100</span></td><td class="mono">${esc(i.actor)}</td><td>${i.signals.length}</td><td class="mono">${esc(time(i.last_seen))}</td><td class="arrow">›</td></tr>`).join("")}</tbody></table></div>`;
}
function drawChart(hourly){
  const canvas=$("#activity-chart"); if(!canvas)return;
  const rect=canvas.getBoundingClientRect(), dpr=window.devicePixelRatio||1;
  if(!rect.width||!rect.height)return;
  canvas.width=Math.round(rect.width*dpr); canvas.height=Math.round(rect.height*dpr);
  const c=canvas.getContext("2d"); c.scale(dpr,dpr);
  const w=rect.width,h=rect.height,padL=32,padR=8,padT=14,padB=26;
  const plotH=h-padT-padB,plotW=w-padL-padR;
  const max=Math.max(10,Math.ceil(Math.max(0,...hourly.map(x=>x.count))/20)*20);
  c.font="10px ui-monospace, monospace";c.textBaseline="middle";
  for(let j=0;j<=4;j++){const value=max*(4-j)/4,y=padT+plotH*j/4;c.strokeStyle="#343538";c.beginPath();c.moveTo(padL,y);c.lineTo(w-padR,y);c.stroke();c.fillStyle="#77787b";c.textAlign="right";c.fillText(Math.round(value),padL-8,y);}
  const step=plotW/Math.max(hourly.length,1),bw=Math.max(3,Math.min(step*.53,48));
  hourly.forEach((v,index)=>{
    const x=padL+index*step+step/2,rh=plotH*v.count/max,y=padT+plotH-rh;
    c.fillStyle="#b79974";
    c.fillRect(x-bw/2,y,bw,rh);
    if(hourly.length<=8||index%Math.ceil(hourly.length/8)===0){c.textBaseline="top";c.textAlign="center";c.fillStyle="#77787b";c.fillText(v.time.slice(-5),x,h-padB+8);}
    if(hourly.length<=8){c.textBaseline="bottom";c.fillStyle="#a19fa0";c.textAlign="center";c.fillText(v.count,x,y-3);}
  });
}
function overview(d) {
  const critical = d.critical > 0;
  const signals = d.signals.slice(0, 4).map(s => `
    <div class="signal-row">
      <span class="signal-dot ${esc(s.severity)}"></span>
      <div><b>${esc(s.title)}</b><p>${esc(s.actor)} · ${esc(s.rule_id)}</p></div>
      <span class="time">${esc(time(s.timestamp))}</span>
    </div>`).join("");

  main.innerHTML = hero(
    "Overview",
    "Security events and investigations in the current dataset.",
    action("Import telemetry", 'data-view="ingest"')
  ) + `
    <div class="metric-grid">
      ${metric("Events", number(d.events_total), `${d.actors} identities / ${d.hosts} hosts`)}
      ${metric("Rule matches", d.signals_total, "Across all events")}
      ${metric("Investigations", d.incidents_total, "Correlated activity")}
      ${metric("Critical", d.critical, critical ? "Needs review" : "No critical cases", critical)}
    </div>
    ${panel("Investigation queue", "Sorted by triage score", incidentTable(d.incidents),
       action("View all", 'data-view="incidents"'))}
    <div class="grid-2">
      ${panel("Event volume", "Hourly counts (UTC)", '<div class="panel-body"><div class="chart-wrap"><canvas id="activity-chart" role="img" aria-label="Hourly event count bar chart"></canvas></div></div>', '<span class="legend"><i></i>Events</span>')}
      ${panel("Recent rule matches", "", `<div class="panel-body signal-card-list">${signals || no("No detections yet.")}</div>`, action("View rules", 'data-view="rules"'))}
    </div>
    ${integrity(d.ledger)}
  `;
  requestAnimationFrame(() => drawChart(d.hourly));
}
function incidents(d){
  const filtered=state.filter==="all"?d.incidents:d.incidents.filter(x=>x.severity===state.filter);
  main.innerHTML=hero("Investigations","Review findings grouped by identity and time window.",action("Evidence ledger",'data-view="evidence"'))+
    `<div class="controls severity-filter">${["all","critical","high","medium","low"].map(s=>action(s[0].toUpperCase()+s.slice(1),`data-filter="${s}"`,state.filter===s?"active":"")).join("")}<span class="subtle">${filtered.length} investigations</span></div>`+
    panel("Incident queue","",incidentTable(filtered));
}
function eventTable(events){
  if(!events.length)return no("No matching events.");
  return `<div class="table-scroll"><table class="table"><thead><tr><th>Timestamp (UTC)</th><th>Event type</th><th>Actor</th><th>Host</th><th>Source</th><th>Resource</th><th>Bytes out</th></tr></thead><tbody>${events.map(e=>`<tr><td class="mono">${fmt(e.timestamp)}<span class="cell-sub">${esc(e.id)}</span></td><td><span class="cell-title">${esc(e.kind)}</span></td><td class="mono">${esc(e.actor)}</td><td>${esc(e.host)}</td><td class="mono">${esc(e.source)}</td><td class="wrap">${esc(e.resource)}</td><td class="mono">${number(e.bytes_out)}</td></tr>`).join("")}</tbody></table></div>`;
}
async function events(ticket){
  main.innerHTML=hero("Event log","Search normalized telemetry.",action("Import",'data-view="ingest"'))+
    `<form id="event-search" class="controls"><input class="field search" name="q" placeholder="Search actor, host, resource, IP…" value="${esc(state.q)}" aria-label="Search events"><select class="field" name="kind" aria-label="Event type"><option value="">All event types</option>${kinds.map(k=>`<option value="${k}" ${state.kind===k?"selected":""}>${k}</option>`).join("")}</select><button class="button primary">Search</button></form><div id="event-results" class="panel"><div class="loading">Loading events…</div></div>`;
  const query=new URLSearchParams({q:state.q,kind:state.kind,offset:state.offset,limit:50});
  const d=await api("/api/events?"+query);
  if(ticket!==requestCount)return;
  $("#event-results").innerHTML=`<div class="panel-head"><div><h2>Event stream</h2><p>${number(d.total)} matching records</p></div><span class="tag">UTC</span></div>${eventTable(d.events)}<div class="pagination"><span>${d.total?d.offset+1:0}–${Math.min(d.offset+d.events.length,d.total)} of ${number(d.total)}</span><div class="buttons"><button class="button" data-page="-1" ${d.offset===0?"disabled":""}>Previous</button><button class="button" data-page="1" ${d.offset+50>=d.total?"disabled":""}>Next</button></div></div>`;
}
async function rules(ticket){
  const d=await api("/api/rules");if(ticket!==requestCount)return;
  main.innerHTML=hero("Detection rules","Active rules, thresholds and ATT&CK references.")+
    `<div class="rule-grid">${d.rules.map(r=>`<article class="panel rule-card"><div class="row-between"><span class="rule-id mono">${esc(r.id)}</span>${badge(r.severity)}</div><h2>${esc(r.name)}</h2><p>${esc(r.description)}</p><div class="condition"><b>Logic:</b> ${esc(r.condition)}</div><div class="row-between"><span class="technique">${esc(r.technique)}</span><span class="tag">+${r.weight} SCORE</span></div></article>`).join("")}</div>`;
}
async function evidence(ticket){
  const d=await api("/api/evidence");if(ticket!==requestCount)return;
  main.innerHTML=hero("Evidence ledger","SHA-256 chain and append history.",action(window.blackveilDemoAPI?"Refresh snapshot":"Re-verify",'id="verify"',"primary"))+
  integrity(d.verification)+panel("Ledger head","Latest 40 append-only records · newest first",`<div class="table-scroll"><table class="table"><thead><tr><th>Sequence</th><th>Event ID</th><th>Timestamp</th><th>Previous hash</th><th>Record hash</th></tr></thead><tbody>${d.entries.map(r=>`<tr><td class="mono">#${r.seq}</td><td>${esc(r.id)}</td><td class="mono">${fmt(r.timestamp)}</td><td class="hash-col" title="${esc(r.prev_hash)}">${esc(r.prev_hash.slice(0,19))}…</td><td class="hash-col" title="${esc(r.hash)}">${esc(r.hash.slice(0,19))}…</td></tr>`).join("")}</tbody></table></div>`)+
  `<p class="subtle">A valid chain detects modifications relative to its stored hashes. It does not replace an independently retained signed checkpoint or prove that source telemetry was truthful.</p>`;
}
function ingest(){
  if(window.blackveilDemoAPI){
    main.innerHTML=hero("Import telemetry","Read-only demo")+
      panel("Run the full workstation","The static demo contains a synthetic incident dataset.",'<div class="detail-body"><p class="form-help">To ingest authorized telemetry, clone the repository and run <code>python -m blackveil.server</code>. The local backend provides atomic validation, durable storage, and independent evidence verification.</p></div>');
    return;
  }
  main.innerHTML=hero("Import telemetry","Add JSON Lines events to the ledger.")+
    panel("New batch","Maximum 1,000 events or 2 MiB per request.",`<div class="detail-body"><p class="form-help">Paste one JSON object per line, or choose a JSONL file. Each record requires a unique ID, timezone-aware timestamp, actor, host, source, and supported event kind. The batch is validated atomically before it is committed.</p><form id="ingest-form"><div class="controls"><input type="file" id="file" class="field" accept=".jsonl,.ndjson,.txt" aria-label="JSONL file">${action("Load example",'id="example" type="button"')}</div><textarea class="field textarea" id="jsonl" placeholder="Paste JSON Lines here" aria-label="JSON Lines" required></textarea><div class="controls"><button class="button primary" type="submit">Validate and ingest</button><span id="ingest-feedback" class="subtle" role="status"></span></div></form></div>`);
}
async function detail(ticket){
  const i=await api("/api/incidents/"+encodeURIComponent(state.incident));
  if(ticket!==requestCount)return;
  state.currentIncident=i;state.replay=0;
  const steps=i.signals.map(s=>esc(s.title));
  main.innerHTML=`<div class="controls">${action("← Investigations",'data-view="incidents"')}</div>
  <div class="hero"><div><div class="eyebrow mono">${esc(i.id)}</div><div class="detail-heading"><h1>${esc(i.title)}</h1>${badge(i.severity)}</div><p>Actor ${esc(i.actor)} · ${i.signals.length} findings · ${i.evidence.length} linked events</p></div><a class="button primary" href="/api/incidents/${encodeURIComponent(i.id)}/export" download>↓ Export evidence</a></div>
  <div class="detail-grid">
    ${panel("Incident sequence","Observed findings, in time order",`<div class="detail-body"><div class="chain">${steps.flatMap((s,j)=>[`<span class="chain-step">${s}</span>`,j<steps.length-1?'<span class="chain-arrow">→</span>':""]).join("")}</div></div>`)}
    ${panel("Case details","",`<div class="detail-body"><div class="detail-stat"><span>Triage score</span><b class="score ${esc(i.severity)}">${i.score} / 100</b></div><div class="detail-stat"><span>First observed</span><b class="mono">${fmt(i.first_seen)}</b></div><div class="detail-stat"><span>Last observed</span><b class="mono">${fmt(i.last_seen)}</b></div><div class="detail-stat"><span>Hosts</span><b>${i.hosts.map(esc).join(", ")}</b></div></div>`)}
  </div>
  <div class="detail-grid">
    ${panel("Findings","Rule matches and related events",`<div class="detail-body timeline">${i.signals.map(s=>`<div class="timeline-item"><span class="timeline-time">${esc(time(s.timestamp))}</span><span class="timeline-dot"></span><div><b>${esc(s.title)} · ${esc(s.rule_id)}</b><p>${esc(s.summary)}</p><p>${esc(s.technique)} · ${s.evidence_ids.length} linked events · +${s.weight} weight</p></div></div>`).join("")}</div>`)}
    ${panel("Replay","Linked source events",`<div class="detail-body"><div class="replay-controls"><button class="button" id="play">▶ Play</button><button class="button" id="prev" aria-label="Previous event">‹</button><input type="range" min="0" max="${i.evidence.length-1}" value="0" id="replay-slider" aria-label="Replay event position"><button class="button" id="next" aria-label="Next event">›</button></div><div id="replay" class="replay-event"></div><div id="replay-count" class="subtle"></div></div>`)}
  </div>
  <div class="panel"><div class="panel-head"><div><h2>Linked source events</h2><p>Normalized evidence backing this reconstructed incident.</p></div></div>${eventTable(i.evidence)}</div>
  <div class="panel"><div class="panel-head"><div><h2>Analyst next steps</h2><p>Suggested verification actions, not automated response.</p></div></div><div class="detail-body"><ul class="recommendations">${i.recommendations.map(r=>`<li>${esc(r)}</li>`).join("")}</ul></div></div>`;
  updateReplay();
}
function stopReplay(){if(state.timer){clearInterval(state.timer);state.timer=null;}if($("#play"))$("#play").textContent="▶ Play";}
function updateReplay(){
  const i=state.currentIncident;if(!i||!$("#replay"))return;
  state.replay=Math.max(0,Math.min(i.evidence.length-1,state.replay));const e=i.evidence[state.replay];
  $("#replay").innerHTML=`<span class="mono">${fmt(e.timestamp)} · ${esc(e.id)}</span><b>${esc(e.kind)}</b><p>${esc(e.actor)} @ ${esc(e.host)} · ${esc(e.source)}</p><p>${esc(e.resource)}${e.bytes_out?" · "+number(e.bytes_out)+" bytes":""}</p>`;
  $("#replay-count").textContent=`Event ${state.replay+1} of ${i.evidence.length}`;$("#replay-slider").value=state.replay;
  $("#prev").disabled=state.replay===0;$("#next").disabled=state.replay===i.evidence.length-1;
}
async function render(){
  const ticket=++requestCount;
  stopReplay();
  $("#crumb").textContent=labels[state.view]||"Overview";
  document.querySelectorAll(".nav-item").forEach(b=>{const active=b.dataset.view===(state.view==="detail"?"incidents":state.view);b.classList.toggle("active",active);if(active)b.setAttribute("aria-current","page");else b.removeAttribute("aria-current");});
  main.innerHTML='<div class="loading">Loading workspace…</div>';
  try{
    const d=await api("/api/dashboard");
    if(ticket!==requestCount)return;
    state.data=d;$("#incident-count").textContent=d.incidents_total;$("#engine-status").textContent=window.blackveilDemoAPI?"Read-only snapshot":"Online";
    if(state.view==="overview")overview(d);
    else if(state.view==="incidents")incidents(d);
    else if(state.view==="events")await events(ticket);
    else if(state.view==="rules")await rules(ticket);
    else if(state.view==="evidence")await evidence(ticket);
    else if(state.view==="ingest")ingest();
    else if(state.view==="detail")await detail(ticket);
    lastRendered=ticket;
  }catch(e){if(ticket===requestCount){main.innerHTML=`<div class="error">Unable to load workspace: ${esc(e.message)}. Start the BlackVeil server and refresh.</div>`;$("#engine-status").textContent="Connection unavailable";}}
}
function navigate(view,id=null){
  state.view=view;state.incident=id;
  if(view==="events"){state.offset=0;state.q="";state.kind="";}
  render();
  window.scrollTo({top:0,behavior:"instant"});
}
document.addEventListener("click",e=>{
  const el=e.target.closest("button,a,[data-incident]");if(!el)return;
  if(el.dataset.view){e.preventDefault();navigate(el.dataset.view);return;}
  if(el.dataset.incident){navigate("detail",el.dataset.incident);return;}
  if(el.dataset.filter){state.filter=el.dataset.filter;incidents(state.data);return;}
  if(el.dataset.page){state.offset=Math.max(0,state.offset+Number(el.dataset.page)*50);render();return;}
  if(el.id==="refresh"||el.id==="verify"){render();toast("Refreshing local telemetry");return;}
  if(el.id==="example"){
    const example={id:"custom-"+Date.now(),timestamp:new Date().toISOString(),kind:"network.egress",actor:"test.analyst",host:"sandbox",source:"192.0.2.55",resource:"203.0.113.55",bytes_out:62914560,metadata:{environment:"synthetic"}};
    $("#jsonl").value=JSON.stringify(example);return;
  }
  if(el.id==="prev"||el.id==="next"){stopReplay();state.replay+=el.id==="next"?1:-1;updateReplay();return;}
  if(el.id==="play"){
    if(state.timer){stopReplay();return;}
    if(state.replay===state.currentIncident.evidence.length-1)state.replay=0;
    updateReplay();el.textContent="Ⅱ Pause";state.timer=setInterval(()=>{if(state.replay>=state.currentIncident.evidence.length-1){stopReplay();return;}state.replay++;updateReplay();},850);
  }
});
document.addEventListener("input",e=>{if(e.target.id==="replay-slider"){stopReplay();state.replay=Number(e.target.value);updateReplay();}});
document.addEventListener("change",async e=>{if(e.target.id==="file"&&e.target.files[0]){const file=e.target.files[0];if(file.size>2*1024*1024){toast("File exceeds 2 MiB",true);return;}$("#jsonl").value=await file.text();}});
document.addEventListener("submit",async e=>{
  e.preventDefault();if(e.target.id==="event-search"){const form=new FormData(e.target);state.q=String(form.get("q"));state.kind=String(form.get("kind"));state.offset=0;render();return;}
  if(e.target.id==="ingest-form"){
    const submit=e.target.querySelector('button[type="submit"]');submit.disabled=true;$("#ingest-feedback").textContent="Validating…";
    try{const raw=$("#jsonl").value.trim();if(new Blob([raw]).size>2*1024*1024)throw new Error("Batch exceeds 2 MiB");const entries=raw.split(/\r?\n/).filter(Boolean).map((line,n)=>{try{return JSON.parse(line);}catch{throw new Error(`Invalid JSON at line ${n+1}`);}});const d=await api("/api/ingest",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({events:entries})});toast(`Ingested ${d.inserted} new events · ${d.duplicates} duplicates`);navigate("overview");}
    catch(err){$("#ingest-feedback").textContent=err.message;toast(err.message,true);submit.disabled=false;}
  }
});
window.addEventListener("resize",()=>{if(state.view==="overview"&&state.data&&lastRendered===requestCount)drawChart(state.data.hourly);});
render();
