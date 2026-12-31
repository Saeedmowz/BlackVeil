"""Dependency-free HTTP API for a local analysis workstation."""
from argparse import ArgumentParser
from collections import Counter
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote
import json
import mimetypes
from .store import Store
from .demo import demo_events
from .detection import RULES

WEB=Path(__file__).resolve().parents[1]/"web"
MAX_BODY=2*1024*1024
def iso_hour(s):
    return datetime.fromisoformat(s.replace("Z","+00:00")).strftime("%H:00")

def make_handler(store):
    class Handler(BaseHTTPRequestHandler):
        server_version="BlackVeil/1.0"
        def send(self,status,body,ctype="application/json",headers=None):
            if not isinstance(body,bytes):
                body=json.dumps(body,ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type",ctype)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'")
            for key,value in (headers or {}).items(): self.send_header(key,value)
            self.end_headers()
            self.wfile.write(body)
        def authorized_local_request(self):
            # Refuse unexpected Host headers to reduce local DNS-rebinding risk.
            host=self.headers.get("Host","")
            try:
                parsed=urlsplit("//"+host)
                if parsed.hostname not in {"localhost","127.0.0.1","::1"} or parsed.username or parsed.path or parsed.query or parsed.fragment:
                    return False
            except ValueError:
                return False
            origin=self.headers.get("Origin")
            return not origin or origin=="http://"+host
        def do_GET(self):
            if not self.authorized_local_request():
                return self.send(403,{"error":"local workstation only"})
            path=urlsplit(self.path).path
            params=parse_qs(urlsplit(self.path).query)
            if path=="/api/health":
                return self.send(200,{"status":"ok","version":"1.0.0"})
            if path=="/api/rules":
                return self.send(200,{"rules":RULES})
            if path.startswith("/api/"):
                events,signals,incidents,ledger=store.snapshot()
                if path=="/api/dashboard":
                    bins=Counter(iso_hour(e["timestamp"]) for e in events)
                    if events:
                        days={e["timestamp"][:10] for e in events}
                        if len(days)>1:
                            bins=Counter(e["timestamp"][:13].replace("T"," ") + ":00" for e in events)
                    return self.send(200,{"events_total":len(events),"signals_total":len(signals),"incidents_total":len(incidents),"critical":sum(i["severity"]=="critical" for i in incidents),"actors":len({e["actor"] for e in events}),"hosts":len({e["host"] for e in events}),"hourly":[{"time":k,"count":v} for k,v in sorted(bins.items())][-24:],"kind_counts":dict(Counter(e["kind"] for e in events)),"incidents":incidents,"signals":signals[-8:][::-1],"ledger":ledger})
                if path=="/api/incidents":
                    return self.send(200,{"incidents":incidents})
                if path.startswith("/api/incidents/"):
                    parts=path.strip("/").split("/")
                    incident=next((i for i in incidents if len(parts)>=3 and i["id"]==parts[2]),None)
                    if not incident: return self.send(404,{"error":"incident not found"})
                    if len(parts)==4 and parts[3]=="export":
                        bundle=store.export(incident["id"])
                        return self.send(200,bundle,headers={"Content-Disposition":f'attachment; filename="{incident["id"]}-evidence.json"'})
                    if len(parts)==3: return self.send(200,incident)
                if path=="/api/events":
                    query=params.get("q",[""])[0].casefold()
                    kind=params.get("kind",[""])[0]
                    if query: events=[e for e in events if query in json.dumps(e,ensure_ascii=False).casefold()]
                    if kind: events=[e for e in events if e["kind"]==kind]
                    try:
                        limit=max(1,min(200,int(params.get("limit",["50"])[0])))
                        offset=max(0,int(params.get("offset",["0"])[0]))
                    except ValueError: return self.send(400,{"error":"invalid pagination"})
                    events=sorted(events,key=lambda e:(e["timestamp"],e["id"]),reverse=True)
                    return self.send(200,{"total":len(events),"events":events[offset:offset+limit],"offset":offset,"limit":limit})
                if path=="/api/evidence":
                    rows=store.ledger()
                    return self.send(200,{"verification":ledger,"entries":rows[-40:][::-1]})
                return self.send(404,{"error":"endpoint not found"})
            target=(WEB/unquote(path.lstrip("/") or "index.html")).resolve()
            if not target.is_relative_to(WEB) or not target.is_file():
                return self.send(404,{"error":"not found"})
            return self.send(200,target.read_bytes(),mimetypes.guess_type(target)[0] or "application/octet-stream")
        def do_POST(self):
            if not self.authorized_local_request():
                return self.send(403,{"error":"local workstation only"})
            if urlsplit(self.path).path!="/api/ingest":
                return self.send(404,{"error":"endpoint not found"})
            # No permissive CORS. JSON-only requests prevent ordinary cross-origin forms.
            if self.headers.get_content_type()!="application/json":
                return self.send(415,{"error":"application/json required"})
            try:
                size=int(self.headers.get("Content-Length","0"))
                if size<1 or size>MAX_BODY: return self.send(413,{"error":"invalid request body size"})
                raw=json.loads(self.rfile.read(size))
                if isinstance(raw,dict): raw=raw.get("events",[raw])
                result=store.ingest(raw)
                return self.send(201,result)
            except (ValueError, TypeError, RecursionError, UnicodeError) as e:
                return self.send(400,{"error":str(e)})
    return Handler

def main():
    p=ArgumentParser(description="Run the BlackVeil SOC workstation")
    p.add_argument("--host",default="127.0.0.1")
    p.add_argument("--port",type=int,default=8080)
    p.add_argument("--db",default="blackveil.sqlite3")
    p.add_argument("--empty",action="store_true",help="Do not seed synthetic events")
    args=p.parse_args()
    store=Store(args.db)
    if not args.empty and not store.ledger():
        store.ingest(demo_events())
    print(f"BlackVeil is running at http://{args.host}:{args.port}",flush=True)
    try: ThreadingHTTPServer((args.host,args.port),make_handler(store)).serve_forever()
    except KeyboardInterrupt: pass
if __name__=="__main__":
    main()
