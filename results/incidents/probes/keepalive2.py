import http.client, json, sys, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
n = int(sys.argv[1]); target = sys.argv[2]; recycle = int(sys.argv[3])
got = [0]
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0)); got[0] += 1
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
srv = ThreadingHTTPServer(("0.0.0.0", 9999), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(c, m, p, b=None):
    c.request(m, p, json.dumps(b).encode() if b is not None else None, {"Content-Type": "application/json"} if b is not None else {})
    r = c.getresponse(); r.read(); return r.status
c = http.client.HTTPConnection("orion", 1026, timeout=5)
print("sub", req(c, "POST", "/ngsi-ld/v1/subscriptions", {"id": "urn:ngsi-ld:Subscription:ka2", "type": "Subscription", "entities": [{"type": "KaProbe2"}], "notification": {"endpoint": {"uri": target, "accept": "application/json"}}}))
print("ent", req(c, "POST", "/ngsi-ld/v1/entities", {"id": "urn:ngsi-ld:KaProbe2:1", "type": "KaProbe2", "v": {"type": "Property", "value": 0}}))
for i in range(n):
    if recycle and i % recycle == 0:
        c.close(); c = http.client.HTTPConnection("orion", 1026, timeout=5)
    try:
        st = req(c, "PATCH", "/ngsi-ld/v1/entities/urn:ngsi-ld:KaProbe2:1/attrs", {"v": {"type": "Property", "value": i}})
    except Exception as e:
        print("broker failed at PATCH #", i, repr(e)); break
time.sleep(1)
print("done", i + 1, "patches; notifications received", got[0])
try:
    c = http.client.HTTPConnection("orion", 1026, timeout=5); print("cleanup", req(c, "DELETE", "/ngsi-ld/v1/subscriptions/urn:ngsi-ld:Subscription:ka2"), req(c, "DELETE", "/ngsi-ld/v1/entities/urn:ngsi-ld:KaProbe2:1"))
except Exception as e: print("cleanup failed", e)
