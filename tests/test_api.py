import http.client,json,tempfile,threading,unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from blackveil.server import make_handler
from blackveil.store import Store
from blackveil.demo import demo_events

class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.store=Store(Path(cls.tmp.name)/"api.sqlite")
        cls.store.ingest(demo_events())
        cls.server=ThreadingHTTPServer(("127.0.0.1",0),make_handler(cls.store))
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join();cls.tmp.cleanup()
    def request(self,path,method="GET",body=None,content_type="application/json"):
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=5)
        try:
            conn.request(method,path,body=body,headers={"Content-Type":content_type})
            response=conn.getresponse()
            payload=response.read()
            return response.status,dict(response.getheaders()),payload
        finally:conn.close()
    def test_dashboard(self):
        status,headers,body=self.request("/api/dashboard")
        self.assertEqual(status,200)
        self.assertEqual(json.loads(body)["events_total"],448)
        self.assertIn("Content-Security-Policy",headers)
    def test_search_and_pagination(self):
        status,_,body=self.request("/api/events?q=svc.backup&kind=auth.failure&limit=2")
        self.assertEqual(status,200)
        data=json.loads(body)
        self.assertEqual(data["total"],7)
        self.assertEqual(len(data["events"]),2)
    def test_frontend(self):
        status,_,body=self.request("/")
        self.assertEqual(status,200)
        self.assertIn(b"BlackVeil",body)
    def test_traversal_denied(self):
        self.assertEqual(self.request("/%2e%2e/blackveil/store.py")[0],404)
    def test_reject_non_json(self):
        self.assertEqual(self.request("/api/ingest","POST","x","text/plain")[0],415)
    def test_untrusted_host_denied(self):
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=5)
        try:
            conn.request("GET","/api/dashboard",headers={"Host":"untrusted.example"})
            self.assertEqual(conn.getresponse().status,403)
        finally:conn.close()
    def test_cross_origin_ingest_denied(self):
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=5)
        try:
            conn.request("POST","/api/ingest",body="[]",headers={"Content-Type":"application/json","Origin":"https://untrusted.example"})
            self.assertEqual(conn.getresponse().status,403)
        finally:conn.close()
    def test_invalid_ingest(self):
        self.assertEqual(self.request("/api/ingest","POST",'{"events":[{}]}')[0],400)
    def test_export_download(self):
        _,_,body=self.request("/api/incidents")
        incident=json.loads(body)["incidents"][0]
        status,headers,body=self.request("/api/incidents/"+incident["id"]+"/export")
        self.assertEqual(status,200)
        self.assertIn("attachment",headers["Content-Disposition"])
        self.assertTrue(json.loads(body)["ledger_verification"]["valid"])
