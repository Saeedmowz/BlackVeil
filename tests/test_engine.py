import copy,json,sqlite3,tempfile,unittest
from pathlib import Path
from blackveil.models import normalize
from blackveil.demo import demo_events
from blackveil.detection import detect,correlate
from blackveil.store import Store,verify_ledger

def one(**overrides):
    return dict(id="e-1",timestamp="2026-12-30T08:00:00Z",kind="auth.failure",actor="analyst",host="host",source="192.0.2.2",**overrides)

class DetectionTest(unittest.TestCase):
    def setUp(self):
        self.events=list(map(normalize,demo_events()))
    def test_demo_reconstructs_expected_incidents(self):
        signals=detect(self.events)
        incidents=correlate(signals,self.events)
        self.assertEqual(len(self.events),448)
        self.assertEqual(len(signals),10)
        self.assertEqual([i["score"] for i in incidents],[100,70,30,22])
        self.assertEqual(incidents[0]["actor"],"svc.backup")
        self.assertEqual(len(incidents[0]["signals"]),5)
        self.assertTrue(all(s["evidence_ids"] for s in signals))
    def test_input_order_does_not_change_results(self):
        self.assertEqual(detect(self.events),detect(list(reversed(self.events))))
    def test_false_positive_guard_ignores_public_reads(self):
        ev=[normalize(dict(one(),id=str(x),kind="data.read",metadata={"classification":"public"})) for x in range(9)]
        self.assertEqual(detect(ev),[])
    def test_failure_burst_window(self):
        ev=[normalize(dict(one(),id=str(x),timestamp=f"2026-12-30T08:{x*6:02d}:00Z")) for x in range(5)]
        self.assertEqual(detect(ev),[])
    def test_dedup_rule_weight(self):
        events=[normalize(dict(one(),id=str(x),kind="network.egress",bytes_out=60*1024*1024)) for x in range(4)]
        self.assertEqual(correlate(detect(events),events)[0]["score"],30)
    def test_actor_isolation(self):
        ev=[normalize(dict(one(),id=str(x),actor=str(x))) for x in range(7)]
        self.assertEqual(detect(ev),[])
    def test_session_separation(self):
        ev=[normalize(dict(one(),id="a",kind="network.egress",bytes_out=60*1024*1024)),normalize(dict(one(),id="b",kind="network.egress",bytes_out=60*1024*1024,timestamp="2026-12-30T09:00:00Z"))]
        self.assertEqual(len(correlate(detect(ev),ev)),2)
    def test_validation(self):
        for change in [{"timestamp":"2026-12-30T08:00:00"},{"bytes_out":-1},{"kind":"unknown"},{"metadata":[]},{"bytes_out":True},{"actor":"\x00"}]:
            with self.subTest(change=change),self.assertRaises(ValueError):normalize(dict(one(),**change))
    def test_timestamp_normalized_utc(self):
        self.assertEqual(normalize(dict(one(),timestamp="2026-12-30T18:00:00+10:00"))["timestamp"],"2026-12-30T08:00:00.000Z")

class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.db=Path(self.tmp.name)/"test.sqlite"
        self.store=Store(self.db)
    def tearDown(self):self.tmp.cleanup()
    def test_duplicate_and_chain(self):
        self.assertEqual(self.store.ingest([one()]),{"inserted":1,"duplicates":0})
        self.assertEqual(self.store.ingest([one()]),{"inserted":0,"duplicates":1})
        self.assertTrue(verify_ledger(self.store.ledger())["valid"])
    def test_invalid_batch_atomic(self):
        with self.assertRaises(ValueError):self.store.ingest([one(),dict(one(),id="bad",bytes_out=-1)])
        self.assertEqual(self.store.ledger(),[])
    def test_id_conflict_rolls_back(self):
        self.store.ingest([one()])
        with self.assertRaises(ValueError):self.store.ingest([dict(one(),id="new"),dict(one(),actor="someone-else")])
        self.assertEqual(len(self.store.ledger()),1)
    def test_tamper_detected(self):
        self.store.ingest([one(),dict(one(),id="e-2")])
        with sqlite3.connect(self.db) as db:
            data=json.loads(db.execute("SELECT payload FROM events WHERE seq=1").fetchone()[0])
            data["actor"]="altered"
            db.execute("UPDATE events SET payload=? WHERE seq=1",(json.dumps(data),))
        self.assertFalse(verify_ledger(self.store.ledger())["valid"])
    def test_deleted_middle_detected(self):
        self.store.ingest([one(),dict(one(),id="e-2"),dict(one(),id="e-3")])
        ledger=self.store.ledger()
        self.assertFalse(verify_ledger([ledger[0],ledger[2]])["valid"])
    def test_export_verifies(self):
        self.store.ingest(demo_events())
        _,_,incidents,_=self.store.snapshot()
        bundle=self.store.export(incidents[0]["id"])
        self.assertEqual(bundle["incident"]["id"],incidents[0]["id"])
        self.assertTrue(verify_ledger(bundle["ledger"])["valid"])
        self.assertIsNone(self.store.export("missing"))
