import sys, time, json, collections
sys.path.insert(0, "/home/postdoc/Bureau/IEEE transactions/TDSC_submission/artifact")
from benchmark import harness, consumer, loadgen
from config.config import HOST_PEP_URL
harness.configure_arm("A2-uc"); harness.clean_broker_subscriptions()
farm = consumer.spawn_farm(18031, "24-31")
s = consumer.RemoteConsumer(18031, "s", token=None)
harness.provision_policy("p", {"uid":"p","permission":[{"target":"TrafficFlowObserved","assignee":"consumer-sentinel","constraint":[]}]})
harness.grant("consumer-sentinel", "TrafficFlowObserved", "p", "http://host.docker.internal:18031/")
gw = harness.token("gateway-eroad-01"); tok = harness.token("consumer-sentinel")
print(harness.subscribe(HOST_PEP_URL, tok, "urn:ngsi-ld:Subscription:cc", "TrafficFlowObserved", s.endpoint))
loadgen.provision(HOST_PEP_URL, gw, 5)
loadgen.run(HOST_PEP_URL, gw, {"kind":"constant","rate":20}, 2, entities=5, workers=2); time.sleep(0.5)
print("before", len(s.fetch()["arrivals"]))
farm.kill(); farm.wait()
loadgen.run(HOST_PEP_URL, gw, {"kind":"constant","rate":20}, 2, entities=5, workers=2)
farm = consumer.spawn_farm(18031, "24-31"); s = consumer.RemoteConsumer(18031, "s", token=None)
import os, threading
def rearm():
    time.sleep(10)
    code = ("import urllib.request,json;r=urllib.request.Request('http://orion:1026/ngsi-ld/v1/subscriptions/urn:ngsi-ld:Subscription:cc',"
            "data=json.dumps({%s}).encode(),method='PATCH',headers={'Content-Type':'application/json'});print(urllib.request.urlopen(r).status)" % os.environ.get("PATCHBODY", "'isActive': True"))
    print("rearm at +10s ->", harness.sh(["docker","exec","ztdt-ctl","python","-c",code], check=False))
threading.Thread(target=rearm, daemon=True).start()
t_r = time.time()
loadgen.run(HOST_PEP_URL, gw, {"kind":"constant","rate":20}, 30, entities=5, workers=2); time.sleep(0.5)
c = collections.Counter(int(a[0]-t_r) for a in s.fetch()["arrivals"] if a[0] > t_r)
print("after restart per second:", [c.get(i,0) for i in range(31)])
st, body = harness.broker_exec("/ngsi-ld/v1/subscriptions/urn:ngsi-ld:Subscription:cc")
n = json.loads(body).get("notification", {}); print({k: n.get(k) for k in ("status","timesSent","timesFailed","lastErrorReason")})
farm.terminate()
