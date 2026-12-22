import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.request import urlopen, Request
from urllib.error import HTTPError

from server import Handler

class TestLocalHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
        cls.base=f"http://127.0.0.1:{cls.server.server_port}"
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
    def get(self,path):
        return urlopen(self.base+path,timeout=5)
    def post(self,path,payload,origin=None):
        headers={"Content-Type":"application/json"}
        if origin: headers["Origin"]=origin
        return urlopen(Request(self.base+path,data=json.dumps(payload).encode(),headers=headers),timeout=5)
    def test_dashboard_assets(self):
        for asset in ("/","/style.css","/app.js"):
            with self.get(asset) as r:
                self.assertEqual(r.status,200)
                self.assertGreater(len(r.read()),100)
                self.assertEqual(r.headers["Cache-Control"],"no-store")
    def test_audit_sample(self):
        with self.get("/api/example/huawei_weak") as r: payload=json.load(r)
        with self.post("/api/audit",payload) as r:
            result=json.load(r)
            self.assertEqual(result["counts"]["FAIL"],6)
            self.assertEqual(result["score"],25.0)
    def test_exports(self):
        with self.get("/api/example/cisco_hardened") as r: payload=json.load(r)
        for suffix in ("csv","json"):
            with self.post("/api/export/"+suffix,payload) as r:
                self.assertIn("attachment",r.headers["Content-Disposition"])
                self.assertGreater(len(r.read()),500)
        try: import reportlab
        except ImportError: return
        with self.post("/api/export/pdf",payload) as r:
            self.assertTrue(r.read(4)==b"%PDF")
    def test_cross_origin_rejected(self):
        with self.assertRaises(HTTPError) as e:
            self.post("/api/audit",{"text":"hostname LAB","vendor":"cisco"},origin="https://example.org")
        self.assertEqual(e.exception.code,403)
    def test_plan_export_and_compare(self):
        with self.get("/api/example/huawei_weak") as r: before=json.load(r)
        with self.get("/api/example/huawei_hardened") as r: after=json.load(r)
        with self.post("/api/export/plan",before) as r:
            data=r.read()
            self.assertIn(b"MGMT-07",data)
            self.assertIn(b"P1",data)
        with self.post("/api/compare",{"before":before["text"],"after":after["text"],"vendor":"huawei"}) as r:
            result=json.load(r)
            self.assertEqual(result["resolved"],6)
            self.assertEqual(result["regressed"],0)
    def test_empty_input(self):
        with self.assertRaises(HTTPError) as e:
            self.post("/api/audit",{"text":"","vendor":"cisco"})
        self.assertEqual(e.exception.code,400)

if __name__=="__main__": unittest.main()
