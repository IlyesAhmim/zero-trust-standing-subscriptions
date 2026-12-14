import sys, time, json, threading, http.client
sys.path.insert(0, "/home/postdoc/Bureau/IEEE transactions/TDSC_submission/artifact")
from benchmark import consumer
from security.service import HttpClient
hub = consumer.start(); hub.clear()
c = hub.add(consumer.Consumer("bench"))
cl = HttpClient()
cl.json("POST", "http://127.0.0.1:18030/admin/reset", {"log": False})
print(cl.json("POST", "http://127.0.0.1:18030/admin/allow", {"sid": "b1", "endpoint": c.endpoint, "v": 1})[:2])
body = json.dumps({"id": "n", "type": "Notification", "data": [{"id": "e", "type": "T", "sendTs": {"type": "Property", "value": 1.0}}]}).encode()
rate = float(sys.argv[1]); dur = float(sys.argv[2]); conc = int(sys.argv[3])
errors = {"refused": 0, "other": 0}; lat = []
lock = threading.Lock()
def worker(k):
    t_next = time.time() + k / rate
    end = time.time() + dur
    while t_next < end:
        d = t_next - time.time()
        if d > 0: time.sleep(d)
        t0 = time.time()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", 18030, timeout=5)
            conn.request("POST", "/notify/b1", body, {"Content-Type": "application/json", "Connection": "close"})
            r = conn.getresponse(); r.read(); conn.close()
            with lock: lat.append((time.time() - t0) * 1000)
        except ConnectionRefusedError:
            with lock: errors["refused"] += 1
        except Exception as e:
            with lock: errors["other"] += 1
        t_next += conc / rate
ths = [threading.Thread(target=worker, args=(k,)) for k in range(conc)]
[t.start() for t in ths]; [t.join() for t in ths]
time.sleep(0.5)
lat.sort()
print(f"rate={rate} sent={len(lat)} errors={errors} p50={lat[len(lat)//2]:.2f}ms p99={lat[int(len(lat)*0.99)]:.2f}ms received={len(c.arrivals)}")
