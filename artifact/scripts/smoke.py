"""End-to-end smoke test of one arm: subscribe, ingest, revoke, observe stop."""
import sys, time, json
sys.path.insert(0, ".")
from benchmark import harness, consumer, loadgen
from config.config import HOST_PEP_URL, HOST_CTL_URL

arm = sys.argv[1] if len(sys.argv) > 1 else "A4-full"
harness.configure_arm(arm)
harness.clean_broker_subscriptions()
hub = consumer.start()
hub.clear()
gw = harness.token("gateway-eroad-01")
ctok = harness.token("consumer-analytics")
stok = harness.token("consumer-sentinel")
policy = harness.load_policy("usage_policy_purpose.json")
harness.provision_policy("p-purpose", policy)
for subj in ("consumer-analytics", "consumer-sentinel"):
    harness.grant(subj, "TrafficFlowObserved", "p-purpose", "http://host.docker.internal:18029/notify/")
c = hub.add(consumer.Consumer("analytics", token=ctok))
s = hub.add(consumer.Consumer("sentinel", token=stok))
base = HOST_PEP_URL if arm != "A0-open" else harness.open_broker_url()
print("provisioned", loadgen.provision(base, gw if arm != "A0-open" else None, 10))
for cons, tok, sid in ((c, ctok, "urn:ngsi-ld:Subscription:smoke-a"), (s, stok, "urn:ngsi-ld:Subscription:smoke-s")):
    cons.sid = sid
    st, body = harness.subscribe(base, tok if arm != "A0-open" else None, sid, "TrafficFlowObserved", cons.endpoint)
    print("subscribe", cons.name, st, body)
print("broker subs", harness.broker_subscription_ids())
res = loadgen.run(base, gw if arm != "A0-open" else None, {"kind": "constant", "rate": 20}, 3.0, entities=10, workers=2)
print("ingest statuses", {r[3] for r in res}, len(res))
time.sleep(0.5)
print("arrivals", len(c.arrivals), len(s.arrivals), "traces", len(c.traces), c.traces[:2])
t_cmd = time.time()
st, body, _ = harness.ADMIN.json("POST", f"{HOST_CTL_URL}/admin/revoke_grant", {"subject": "consumer-analytics", "asset": "TrafficFlowObserved", "t_cmd": t_cmd})
print("revoke", st, body)
res = loadgen.run(base, gw if arm != "A0-open" else None, {"kind": "constant", "rate": 20}, 3.0, entities=10, workers=2)
time.sleep(1.0)
after = [a for a in c.arrivals if a[0] > t_cmd]
print("after revoke: analytics", len(after), "sentinel", len([a for a in s.arrivals if a[0] > t_cmd]))
print("broker subs", harness.broker_subscription_ids())
for e in harness.events():
    if e.get("kind") not in ("grant",):
        print(" ", json.dumps(e)[:200])
st, body = harness.subscribe(base, ctok, "urn:ngsi-ld:Subscription:smoke-a2", "TrafficFlowObserved", c.endpoint)
print("resubscribe after revoke ->", st, body)
