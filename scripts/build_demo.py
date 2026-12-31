"""Generate a dependency-free, read-only GitHub Pages demo from the engine."""
from pathlib import Path
from tempfile import TemporaryDirectory
from collections import Counter
import json
from blackveil.demo import demo_events
from blackveil.detection import RULES
from blackveil.store import Store
from blackveil.server import iso_hour

ROOT=Path(__file__).resolve().parents[1]
with TemporaryDirectory() as tmp:
    store=Store(Path(tmp)/"demo.sqlite")
    store.ingest(demo_events())
    events,signals,incidents,ledger=store.snapshot()
    hourly=Counter(iso_hour(e["timestamp"]) for e in events)
    dashboard={"events_total":len(events),"signals_total":len(signals),"incidents_total":len(incidents),"critical":sum(i["severity"]=="critical" for i in incidents),"actors":len({e["actor"] for e in events}),"hosts":len({e["host"] for e in events}),"hourly":[{"time":k,"count":v} for k,v in sorted(hourly.items())],"kind_counts":dict(Counter(e["kind"] for e in events)),"incidents":incidents,"signals":signals[-8:][::-1],"ledger":ledger}
    dataset={"dashboard":dashboard,"events":events,"rules":RULES,"ledger":store.ledger()}
payload=json.dumps(dataset,ensure_ascii=True,separators=(",",":")).replace("<","\\u003c")
adapter='''
window.blackveilDemoAPI=async function(path,options){
  if(options&&options.method==="POST")throw Error("Read-only demo. Run the local backend to ingest.");
  const url=new URL(path,"https://blackveil.invalid"),p=url.pathname,q=url.searchParams,d=BLACKVEIL_DEMO;
  if(p==="/api/dashboard")return d.dashboard;
  if(p==="/api/incidents")return {incidents:d.dashboard.incidents};
  if(p.startsWith("/api/incidents/")){
    const id=p.split("/")[3],i=d.dashboard.incidents.find(x=>x.id===id);
    if(!i)throw Error("Incident not found");
    return i;
  }
  if(p==="/api/rules")return {rules:d.rules};
  if(p==="/api/evidence")return {verification:d.dashboard.ledger,entries:d.ledger.slice(-40).reverse()};
  if(p==="/api/events"){
    const search=(q.get("q")||"").toLowerCase(),kind=q.get("kind")||"",offset=Number(q.get("offset")||"0"),limit=Number(q.get("limit")||"50");
    const events=d.events.filter(e=>(!search||JSON.stringify(e).toLowerCase().includes(search))&&(!kind||e.kind===kind)).sort((a,b)=>b.timestamp.localeCompare(a.timestamp)||b.id.localeCompare(a.id));
    return {total:events.length,events:events.slice(offset,offset+limit),offset,limit};
  }
  throw Error("Unsupported demo endpoint");
};
document.addEventListener("click",e=>{
  const a=e.target.closest("a[href*='/export']");
  if(!a)return;
  e.preventDefault();
  const id=a.getAttribute("href").split("/")[3],incident=BLACKVEIL_DEMO.dashboard.incidents.find(x=>x.id===id);
  const blob=new Blob([JSON.stringify({format:"blackveil-evidence-v1",incident,ledger_verification:BLACKVEIL_DEMO.dashboard.ledger,ledger:BLACKVEIL_DEMO.ledger},null,2)],{type:"application/json"});
  const link=document.createElement("a"),url=URL.createObjectURL(blob);
  link.href=url;link.download=id+"-evidence.json";link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
},true);
'''
html=(ROOT/"web/index.html").read_text()
html=html.replace('<link rel="stylesheet" href="/style.css">',"<style>"+(ROOT/"web/style.css").read_text()+"</style>")
html=html.replace('  <link rel="icon" href="/favicon.svg" type="image/svg+xml">\n','')
html=html.replace('  <script defer src="/app.js"></script>\n','')
html=html.replace("Local dataset","Synthetic dataset · read-only")
html=html.replace('href="/" data-view="overview" aria-label="BlackVeil home"','href="#" data-view="overview" aria-label="BlackVeil home"')
script="<script>const BLACKVEIL_DEMO="+payload+";\n"+adapter+"\n"+(ROOT/"web/app.js").read_text()+"\n</script>"
html=html.replace("</body>",script+"</body>")
(ROOT/"docs/index.html").write_text(html)
print("Generated docs/index.html")
