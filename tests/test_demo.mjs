// Validate the generated static adapter and dataset without a browser.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../docs/index.html", import.meta.url),"utf8");
const embedded=html.split("<script>")[1].split("</script>")[0];
const adapter=embedded.slice(0,embedded.indexOf('"use strict";'));
const context=vm.createContext({window:{},document:{addEventListener(){}},URL,console});
vm.runInContext(adapter,context);
const api=context.window.blackveilDemoAPI;
const dashboard=await api("/api/dashboard");
assert.equal(dashboard.events_total,448);
assert.equal(dashboard.incidents.length,4);
assert.equal(dashboard.incidents[0].score,100);
const search=await api("/api/events?q=svc.backup&kind=auth.failure&offset=0&limit=2");
assert.equal(search.total,7);
assert.equal(search.events.length,2);
const ledger=await api("/api/evidence");
assert.equal(ledger.verification.valid,true);
assert.equal(ledger.entries.length,40);
assert.equal((await api("/api/rules")).rules.length,5);
assert.equal((await api("/api/incidents/"+dashboard.incidents[0].id)).evidence.length,12);
await assert.rejects(()=>api("/api/ingest",{method:"POST"}),/Read-only/);
console.log("Static demo adapter assertions passed.");

// Exercise the view renderer with a minimal document stub. This is not a
// browser layout test, but catches failures when templating the demo views.
const elements = new Map();
const fakeDocument = {
  addEventListener() {},
  querySelectorAll() { return []; },
  querySelector(selector) {
    if (!elements.has(selector)) elements.set(selector, { innerHTML: "", textContent: "", value: "", disabled: false });
    return elements.get(selector);
  }
};
const viewContext = vm.createContext({
  window: { addEventListener() {}, scrollTo() {} },
  document: fakeDocument,
  URL, URLSearchParams, console,
  requestAnimationFrame() {}, setTimeout, clearTimeout, setInterval, clearInterval
});
vm.runInContext(embedded, viewContext);
await new Promise(resolve => setTimeout(resolve, 0));
assert.match(elements.get("#main").innerHTML, /Investigation queue/);
assert.match(elements.get("#main").innerHTML, /Suspected account compromise/);
vm.runInContext(`navigate("detail","${dashboard.incidents[0].id}")`, viewContext);
await new Promise(resolve => setTimeout(resolve, 0));
assert.match(elements.get("#main").innerHTML, /Incident sequence/);
assert.match(elements.get("#replay-count").textContent, /Event 1 of 12/);
vm.runInContext('navigate("events")', viewContext);
await new Promise(resolve => setTimeout(resolve, 0));
assert.match(elements.get("#event-results").innerHTML, /448 matching records/);
console.log("Static workbench renderer assertions passed.");
