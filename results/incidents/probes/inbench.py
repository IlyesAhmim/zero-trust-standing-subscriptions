import time, json, threading, http.client, sys, socket, errno
rate = float(sys.argv[1]); dur = float(sys.argv[2]); conc = int(sys.argv[3])
body = json.dumps({"id": "n", "type": "Notification", "data": []}).encode()
errs = {}; ok = [0]; lock = threading.Lock()
def worker(k):
    t_next = time.time() + k / rate; end = time.time() + dur
    while t_next < end:
        d = t_next - time.time()
        if d > 0: time.sleep(d)
        try:
            c = http.client.HTTPConnection("nep", 18030, timeout=5)
            c.request("POST", "/notify/unknown-sid", body, {"Content-Type": "application/json", "Connection": "close"})
            r = c.getresponse(); r.read(); c.close()
            with lock: ok[0] += 1
        except Exception as e:
            with lock: errs[type(e).__name__ + str(getattr(e, 'errno', ''))] = errs.get(type(e).__name__ + str(getattr(e, 'errno', '')), 0) + 1
        t_next += conc / rate
ths = [threading.Thread(target=worker, args=(k,)) for k in range(conc)]
[t.start() for t in ths]; [t.join() for t in ths]
print("rate", rate, "ok", ok[0], "errors", errs)
