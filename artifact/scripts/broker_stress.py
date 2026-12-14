"""Broker stress probe used to characterise incident I1 (results/incidents/README.md).

Usage: python scripts/broker_stress.py <arm> <rate> [entities] [workers]
Env: EGRESS=1 (attach broker to egress), DELAY=<s> (slow consumer), CNAME=<consumer name>.
"""
import sys, time, subprocess, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from benchmark import harness, consumer, loadgen
from config.config import HOST_PEP_URL
def counters(c):
    out = subprocess.run(["docker","exec",c,"cat","/proc/net/netstat","/proc/net/snmp"],capture_output=True,text=True).stdout.splitlines()
    vals={}
    for i in range(0,len(out)-1,2):
        k=out[i].split(); v=out[i+1].split()
        if k and v and k[0]==v[0]:
            for a,b in zip(k[1:],v[1:]): vals[k[0]+a]=int(b)
    return vals
keys=["TcpExt:TCPReqQFullDrop","TcpExt:TCPReqQFullDoCookies","Tcp:EstabResets","TcpExt:TCPAbortOnClose","Tcp:InErrs","TcpExt:LockDroppedIcmps","TcpExt:ListenOverflows","TcpExt:ListenDrops","Tcp:OutRsts","Tcp:AttemptFails","Tcp:ActiveOpens","Tcp:PassiveOpens","TcpExt:TW","TcpExt:TWRecycled","TcpExt:TCPTimeWaitOverflow","TcpExt:PAWSEstab","TcpExt:TCPAbortOnData","TcpExt:SyncookiesSent"]
harness.configure_arm(sys.argv[1]); harness.clean_broker_subscriptions()
import os
if os.environ.get("EGRESS"): print("egress", harness.set_broker_egress(True))
farm = consumer.spawn_farm(18029, "24-31")
v = consumer.RemoteConsumer(18029, os.environ.get("CNAME", "v"), token=harness.token("consumer-analytics"))
if os.environ.get("DELAY"): v.set(delay=float(os.environ["DELAY"]))
harness.provision_policy("p", harness.load_policy("usage_policy_purpose.json"))
harness.grant("consumer-analytics", "TrafficFlowObserved", "p", "http://host.docker.internal:18029/")
tok = harness.token("consumer-analytics"); gw = harness.token("gateway-eroad-01")
print(harness.subscribe(HOST_PEP_URL, tok, "urn:ngsi-ld:Subscription:diag", "TrafficFlowObserved", v.endpoint)); T_SUB = time.time()
N=int(sys.argv[3]) if len(sys.argv)>3 else 20
loadgen.provision(HOST_PEP_URL, gw, N)
before = {c: counters(c) for c in ("ztdt-nep","ztdt-orion")}
rows = loadgen.run(HOST_PEP_URL, gw, {"kind":"poisson","rate":float(sys.argv[2])}, 15, entities=N, workers=int(sys.argv[4]) if len(sys.argv)>4 else 8)
time.sleep(1)
after = {c: counters(c) for c in ("ztdt-nep","ztdt-orion")}
for c in before:
    print(c, {k: after[c].get(k,0)-before[c].get(k,0) for k in keys if after[c].get(k,0)-before[c].get(k,0)})
import json
st, body = harness.broker_exec("/ngsi-ld/v1/subscriptions/urn:ngsi-ld:Subscription:diag")
try:
    sub = json.loads(body); n = sub.get("notification", {})
    print("timesSent", n.get("timesSent"), "status", n.get("status"), "lastFailure", n.get("lastFailure"))
except Exception as e: print("sub", st, body[:200])
ok = sum(1 for r in rows if r[3]==204)
arr = v.fetch()["arrivals"]
got = set(round(a[5], 6) for a in arr if a[5])
t_first = min(r[1] for r in rows)
miss = sorted(r[1] - t_first for r in rows if round(r[1], 6) not in got)
print("missing", len(miss), "at offsets (s):", [round(x, 2) for x in miss[:40]])
print("subscription created at offset", round(T_SUB - t_first, 3))
for wait in ():
    time.sleep(wait)
    arr = v.fetch()["arrivals"]
    lags = sorted(a[0]-a[5] for a in arr if a[5])
    print("sent", len(rows), "ok", ok, "received", len(arr), "after +%ds"%wait, "lag p50 %.1fms p99 %.1fms max %.1fms" % (lags[len(lags)//2]*1e3, lags[int(len(lags)*.99)]*1e3, lags[-1]*1e3))
farm.terminate()
