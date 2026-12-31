"""SQLite persistence and append-only SHA-256 evidence ledger."""
from contextlib import contextmanager
import json
import sqlite3
from .models import normalize, canonical, digest
from .detection import detect, correlate
GENESIS="0"*64

class Store:
    def __init__(self, path):
        self.path=str(path)
        with self.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL, payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_events_timestamp ON events(timestamp);
            """)
    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.path, timeout=10)
        db.row_factory=sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()
    def ingest(self, raw_events):
        if not isinstance(raw_events,list) or not 1<=len(raw_events)<=1000:
            raise ValueError("batch must contain 1–1000 events")
        normalized=[normalize(e) for e in raw_events]
        count=0
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            last=db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            previous=last["hash"] if last else GENESIS
            for e in normalized:
                payload=canonical(e)
                existing=db.execute("SELECT payload FROM events WHERE id=?",(e["id"],)).fetchone()
                if existing:
                    if existing["payload"] != payload:
                        raise ValueError(f"conflicting event id: {e['id']}")
                    continue
                row_hash=digest({"prev_hash":previous,"event":e})
                db.execute("INSERT INTO events(id,timestamp,payload,prev_hash,hash) VALUES(?,?,?,?,?)",
                           (e["id"],e["timestamp"],payload,previous,row_hash))
                previous=row_hash
                count+=1
        return {"inserted":count,"duplicates":len(normalized)-count}
    def ledger(self):
        with self.connect() as db:
            rows=db.execute("SELECT seq,id,timestamp,payload,prev_hash,hash FROM events ORDER BY seq").fetchall()
        return [{"seq":r["seq"],"id":r["id"],"timestamp":r["timestamp"],"event":json.loads(r["payload"]),"prev_hash":r["prev_hash"],"hash":r["hash"]} for r in rows]
    def snapshot(self):
        ledger=self.ledger()
        events=[r["event"] for r in ledger]
        signals=detect(events)
        incidents=correlate(signals,events)
        return events,signals,incidents,verify_ledger(ledger)
    def export(self, incident_id):
        ledger=self.ledger()
        events=[r["event"] for r in ledger]
        incidents=correlate(detect(events),events)
        incident=next((i for i in incidents if i["id"]==incident_id),None)
        if not incident:
            return None
        return {"format":"blackveil-evidence-v1","incident":incident,"ledger_verification":verify_ledger(ledger),"ledger":ledger}

def verify_ledger(ledger):
    previous=GENESIS
    next_seq=1
    for r in ledger:
        if r["seq"] != next_seq or r["id"] != r["event"]["id"] or r["timestamp"] != r["event"]["timestamp"] or r["prev_hash"]!=previous or digest({"prev_hash":previous,"event":r["event"]})!=r["hash"]:
            return {"valid":False,"count":len(ledger),"failed_sequence":r["seq"],"head":previous}
        previous=r["hash"]
        next_seq+=1
    return {"valid":True,"count":len(ledger),"failed_sequence":None,"head":previous}
