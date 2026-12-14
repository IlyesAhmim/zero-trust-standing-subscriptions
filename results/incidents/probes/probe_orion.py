import sys, time, json, datetime
sys.path.insert(0, ".")
from benchmark import harness, consumer, loadgen
from config.config import HOST_PEP_URL
harness.configure_arm("A1-ac")
harness.clean_broker_subscriptions()
hub = consumer.start(); hub.clear()
gw = harness.token("gateway-eroad-01"); ctok = harness.token("consumer-analytics")
harness.provision_policy("p", harness.load_policy("usage_policy_purpose.json"))
harness.grant("consumer-analytics", "TrafficFlowObserved", "p", "http://host.docker.internal:18029/notify/")
loadgen.provision(HOST_PEP_URL, gw, 5)
lease = hub.add(consumer.Consumer("lease")); thin = hub.add(consumer.Consumer("thin"))
iso = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
exp = time.time() + 3.0
print("lease sub", harness.subscribe(HOST_PEP_URL, ctok, "urn:ngsi-ld:Subscription:lease", "TrafficFlowObserved", lease.endpoint, {"expiresAt": iso(exp)}))
print("thin sub", harness.subscribe(HOST_PEP_URL, ctok, "urn:ngsi-ld:Subscription:thin", "TrafficFlowObserved", thin.endpoint,
      {"notification": {"endpoint": {"uri": thin.endpoint, "accept": "application/json"}, "attributes": ["sendTs"]}}))
t0 = time.time()
rows = loadgen.run(HOST_PEP_URL, gw, {"kind": "constant", "rate": 20}, 6.0, entities=5, workers=2)
time.sleep(0.5)
la = [a[0] - exp for a in lease.arrivals]
print("lease arrivals", len(la), "last after expiry (s):", max(la) if la else None, "n after expiry", sum(1 for x in la if x > 0))
st, body = harness.broker_exec("/ngsi-ld/v1/subscriptions/urn:ngsi-ld:Subscription:thin")
print("thin sub GET", st, body[:600])
print("thin arrivals", len(thin.arrivals), "bytes", thin.arrivals[0][7] if thin.arrivals else None)
# timesSent responsiveness
for i in range(3):
    st, body = harness.broker_exec("/ngsi-ld/v1/subscriptions/urn:ngsi-ld:Subscription:thin")
    d = json.loads(body); print("timesSent", d.get("notification", {}).get("timesSent"), "arrivals", len(thin.arrivals))
    loadgen.run(HOST_PEP_URL, gw, {"kind": "constant", "rate": 20}, 1.0, entities=5, workers=2); time.sleep(0.3)
