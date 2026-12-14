import sys, time, json, os
sys.path.insert(0, "/home/postdoc/Bureau/IEEE transactions/TDSC_submission/artifact")
from benchmark import harness, consumer, loadgen
from config.config import HOST_PEP_URL
harness.configure_arm("A4-full"); harness.clean_broker_subscriptions()
farm = consumer.spawn_farm(18031, "24-31")
s = consumer.RemoteConsumer(18031, "s", token=None)
harness.provision_policy("p", {"uid":"p","permission":[{"target":"TrafficFlowObserved","assignee":"consumer-sentinel","constraint":[]}]})
harness.grant("consumer-sentinel", "TrafficFlowObserved", "p", "http://host.docker.internal:18031/")
gw = harness.token("gateway-eroad-01"); tok = harness.token("consumer-sentinel")
print(harness.subscribe(HOST_PEP_URL, tok, "urn:ngsi-ld:Subscription:gc", "TrafficFlowObserved", s.endpoint))
loadgen.provision(HOST_PEP_URL, gw, 5)
def burst(n):
    loadgen.run(HOST_PEP_URL, gw, {"kind":"constant","rate":20}, n, entities=5, workers=2); time.sleep(0.5)
    return len(s.fetch()["arrivals"])
print("before", burst(2))
harness.sh(["docker","kill","ztdt-nep"]); burst(2); harness.sh(["docker","start","ztdt-nep"]); time.sleep(1.5)
print("health", harness.CLIENT.json("GET","http://127.0.0.1:18030/health")[1])
t_r = time.time()
loadgen.run(HOST_PEP_URL, gw, {"kind":"constant","rate":20}, 30, entities=5, workers=2); time.sleep(0.5)
arr = [a[0]-t_r for a in s.fetch()["arrivals"] if a[0] > t_r]
import collections
c = collections.Counter(int(x) for x in arr)
print("after restart per second:", [c.get(i,0) for i in range(31)])
st, body = harness.broker_exec("/ngsi-ld/v1/subscriptions/urn:ngsi-ld:Subscription:gc")
print(st, json.dumps(json.loads(body).get("notification"), indent=0)[:600] if st == 200 else body[:300])
print("gate stats", harness.CLIENT.json("GET","http://127.0.0.1:18030/admin/stats")[1].get("counters"))
farm.terminate()
