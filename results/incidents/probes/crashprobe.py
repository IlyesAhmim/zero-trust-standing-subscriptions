import sys, time, json
sys.path.insert(0, ".")
from benchmark import harness, loadgen
from benchmark.exp_security import insert_broker_subscription
from config.config import HOST_PEP_URL
variant = sys.argv[1]
harness.configure_arm("A4-full")
harness.clean_broker_subscriptions()
gw = harness.token("gateway-eroad-01")
loadgen.provision(HOST_PEP_URL, gw, 5)
print(insert_broker_subscription("urn:ngsi-ld:Subscription:probe", f"http://ztdt-probe:8080/{variant}").strip())
for i in range(3):
    rows = loadgen.run(HOST_PEP_URL, gw, {"kind": "constant", "rate": 20}, 2.0, entities=5, workers=2)
    time.sleep(1)
    print(variant, "round", i, "statuses", sorted({r[3] for r in rows}), "broker up", harness.broker_ready())
