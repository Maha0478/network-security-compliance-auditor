"""Local-only, dependency-free dashboard server. No remote connections or storage."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import json
from urllib.parse import urlparse

from netsec.audit import audit, MAX_BYTES
from netsec.report import csv_bytes, pdf_bytes, remediation_csv_bytes
from netsec.comparison import compare, plan

ROOT=Path(__file__).resolve().parent
EXAMPLES={p.stem:p for p in (ROOT/"examples").glob("*.cfg")}
ASSETS={"/":("index.html","text/html; charset=utf-8"),"/style.css":("style.css","text/css; charset=utf-8"),"/app.js":("app.js","application/javascript; charset=utf-8")}

class Handler(BaseHTTPRequestHandler):
    def send_data(self, status, data, mime, filename=None):
        self.send_response(status)
        self.send_header("Content-Type",mime)
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if filename:
            self.send_header("Content-Disposition",f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)
    def send_json(self,status,obj):
        self.send_data(status,json.dumps(obj,ensure_ascii=False).encode(),"application/json; charset=utf-8")
    def allowed_host(self):
        port=self.server.server_port
        return self.headers.get("Host") in (f"127.0.0.1:{port}",f"localhost:{port}")
    def do_GET(self):
        if not self.allowed_host():
            self.send_json(403,{"error":"Only the local dashboard host is accepted."}); return
        path=urlparse(self.path).path
        if path in ASSETS:
            name,mime=ASSETS[path]
            self.send_data(200,(ROOT/"web"/name).read_bytes(),mime)
        elif path.startswith("/api/example/") and path.split("/")[-1] in EXAMPLES:
            part=path.split("/")[-1]
            self.send_json(200,{"text":EXAMPLES[part].read_text(encoding="utf-8"),"vendor":part.split("_")[0]})
        else:
            self.send_json(404,{"error":"Not found."})
    def do_POST(self):
        if not self.allowed_host() or self.headers.get("Origin") not in (None,f"http://127.0.0.1:{self.server.server_port}",f"http://localhost:{self.server.server_port}"):
            self.send_json(403,{"error":"Local requests only."}); return
        if self.path not in ("/api/audit","/api/export/csv","/api/export/pdf","/api/export/json","/api/compare","/api/export/plan"):
            self.send_json(404,{"error":"Not found."}); return
        try:
            if self.headers.get_content_type()!="application/json":
                raise ValueError("JSON request required.")
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=MAX_BYTES*(14 if self.path=="/api/compare" else 7):
                raise ValueError("Request exceeds input limit.")
            payload=json.loads(self.rfile.read(n))
            if not isinstance(payload,dict):
                raise ValueError("Invalid request.")
            if self.path == "/api/compare":
                self.send_json(200,compare(payload.get("before"),payload.get("after"),payload.get("vendor","auto")))
                return
            result=audit(payload.get("text"),payload.get("vendor","auto"))
            if self.path == "/api/export/plan":
                self.send_data(200,remediation_csv_bytes(result),"text/csv; charset=utf-8","netsec-remediation-plan.csv")
                return
            result["plan"]=plan(result)
            if self.path.endswith("/csv"):
                self.send_data(200,csv_bytes(result),"text/csv; charset=utf-8","netsec-audit.csv")
            elif self.path.endswith("/pdf"):
                self.send_data(200,pdf_bytes(result),"application/pdf","netsec-audit.pdf")
            elif self.path.endswith("/json"):
                self.send_data(200,json.dumps(result,indent=2,ensure_ascii=False).encode(),"application/json","netsec-audit.json")
            else:
                self.send_json(200,result)
        except (ValueError,UnicodeError,TypeError) as e:
            self.send_json(400,{"error":str(e)})
        except RuntimeError as e:
            self.send_json(503,{"error":str(e)})
    def log_message(self, *args):
        # Do not log submitted configurations or request body.
        pass

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--port",type=int,default=8765)
    args=p.parse_args()
    server=ThreadingHTTPServer(("127.0.0.1",args.port),Handler)
    print(f"Open http://127.0.0.1:{server.server_port} in your browser. Ctrl+C to stop.",flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__=="__main__":
    main()
