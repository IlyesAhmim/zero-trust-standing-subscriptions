import sys, time, json
sys.path.insert(0, ".")
from benchmark import harness, loadgen
from benchmark.exp_security import insert_broker_subscription
from config.config import HOST_PEP_URL
targets = sys.argv[1:]
harness.configure_arm("A4-full")
harness.clean_broker_subscriptions()
gw = harness.token("gateway-eroad-01")
loadgen.provision(HOST_PEP_URL, gw, 10)
for i, t in enumerate(targets):
    print(insert_broker_subscription(f"urn:ngsi-ld:Subscription:probe{i}", t).strip())
for i in range(3):
    rows = loadgen.run(HOST_PEP_URL, gw, {"kind": "constant", "rate": 20}, 1.5, entities=10, workers=4)
    time.sleep(1)
    print("round", i, "statuses", sorted({r[3] for r in rows}), "broker up", harness.broker_ready(), flush=True)
