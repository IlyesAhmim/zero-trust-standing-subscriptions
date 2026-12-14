"""
EXP-C: cost of the plane on the ingestion path and on the notification path.

Arms (one subscription, the sentinel, is active in every arm so that the broker
does notification work everywhere):

``A0-open``      clients and notifications talk to the broker directly;
``A1-ac``        requests cross the PEP (token cache on: steady state);
``A1-nocache``   the PEP introspects every token at the IdP (cache-miss path);
``A4-full``      PEP on requests and gate on notifications (the full plane);
``A5-thin``      PEP on requests, thin notifications (``sendTs`` only) and one
                 authorised fetch per notified entity through the PEP: the
                 end-to-end latency is then send -> fetched data at the consumer.

For each (arm, offered rate) the open-loop generator runs a warm-up then a
measurement window. Reported per run: client latency from the *scheduled* send
time (no coordinated omission), service time, achieved throughput, errors, the
PEP's per-stage decomposition (a sample), end-to-end notification latency
(consumer arrival - send time embedded in the update), and container CPU/memory
sampled once per second.

The repetition is the run; requests inside a run are correlated and are not
treated as independent observations by the analysis.
"""
import argparse
import json
import os
import random
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark import consumer, harness, loadgen  # noqa: E402
from config.config import HOST_PEP_ADMIN_URL, HOST_PEP_URL  # noqa: E402

ASSET = "TrafficFlowObserved"
PORT = 18031
SENTINEL = "consumer-sentinel"


def run_one(arm, rate, rep, args, order):
    base_arm = "A1-ac" if arm == "A1-nocache" else arm
    cfg = harness.configure_arm(base_arm, record_stages=True, cache=(arm != "A1-nocache"),
                                slots=args.slots)
    harness.clean_broker_subscriptions()
    harness.CLIENT.json("POST", f"http://127.0.0.1:{PORT}/admin/clear", {})
    open_arm = arm == "A0-open"
    base = harness.open_broker_url() if open_arm else HOST_PEP_URL
    gw = None if open_arm else harness.token("gateway-eroad-01")
    stok = harness.token(SENTINEL)
    policy = {"uid": "policy:cost", "permission": [{"target": ASSET, "assignee": SENTINEL,
              "action": "use", "constraint": [{"leftOperand": "purpose", "operator": "eq",
                                              "rightOperand": "trafficAnalytics"}]}]}
    harness.provision_policy("policy:cost", policy)
    harness.grant(SENTINEL, ASSET, "policy:cost", f"http://host.docker.internal:{PORT}/notify/")
    sentinel = consumer.RemoteConsumer(PORT, "sentinel", token=None,
                                       sid=f"urn:ngsi-ld:Subscription:cost-{order}")
    thin = bool(cfg.get("thin"))
    if thin:
        sentinel.set(fetch_token=stok)
    loadgen.provision(base, gw, args.entities)
    status, body = harness.subscribe(base, None if open_arm else stok, sentinel.sid, ASSET,
                                     sentinel.endpoint, thin=thin)
    if status != 201:
        raise RuntimeError(f"subscription refused: {status} {body}")

    spec = ({"kind": "mmpp", "lambdas": [float(x) for x in args.mmpp.split(",")],
             "transitions": [[0.998, 0.002, 0.0], [0.001, 0.998, 0.001], [0.0, 0.002, 0.998]]}
            if rate == "mmpp" else {"kind": "poisson", "rate": float(rate)})
    seed = args.seed + rep
    total = args.warmup + args.duration
    t_start = time.time() + 1.5
    sampler = harness.StatsSampler(interval=1.0).start()
    handle = loadgen.run_async(base, gw, spec, total, t_start, seed=seed,
                               entities=args.entities, workers=args.workers,
                               processes=args.processes)
    rows = loadgen.collect(handle, timeout=total + 120)
    time.sleep(1.0)
    samples = sampler.stop()
    t_measure = t_start + args.warmup
    t_end = t_start + total

    measured = [r for r in rows if r[0] >= t_measure]
    lat = sorted((r[2] - r[0]) * 1000 for r in measured if r[3] in (200, 204))
    svc = sorted((r[2] - r[1]) * 1000 for r in measured if r[3] in (200, 204))
    errors = sum(1 for r in measured if r[3] not in (200, 204))
    fetched = sentinel.fetch()
    arrivals = fetched["arrivals"]
    if thin:
        # Data reaches the consumer when its fetch completes.
        fetches = [f for f in fetched.get("fetches", []) if f[5] and f[5] >= t_measure]
        e2e = sorted((f[1] - f[5]) * 1000 for f in fetches if f[2] == 200)
        arrivals = [(f[1], None, None, None, 1, f[5]) for f in fetches if f[2] == 200]
    else:
        e2e = sorted((a[0] - a[5]) * 1000 for a in arrivals if a[5] and a[5] >= t_measure)
    sent_measured = sum(1 for r in measured if r[3] in (200, 204))
    # Deliveries are matched on the *actual* send time embedded in the update;
    # the denominator therefore counts updates actually sent in the window.
    sent_in_window = sum(1 for r in rows if r[1] >= t_measure and r[3] in (200, 204))
    delivered = sum(1 for a in arrivals if a[5] and a[5] >= t_measure)

    status, body, _ = harness.ADMIN.json("GET", f"{HOST_PEP_ADMIN_URL}/admin/records")
    stages = [r for r in (body or {}).get("records", [])
              if r.get("wall", 0) >= t_measure and r.get("method") == "PATCH"]
    random.Random(order).shuffle(stages)
    record = {
        "run_id": f"{arm}-r{rate}-rep{rep}", "order": order, "arm": arm, "rate": rate,
        "rep": rep, "seed": seed, "spec": spec, "cfg": cfg,
        "params": {k: v for k, v in vars(args).items() if k not in ("arms", "rates")},
        "t_start": t_start, "t_measure": t_measure, "t_end": t_end,
        "latency_ms": lat, "service_ms": svc, "e2e_ms": e2e,
        "sent": len(measured), "ok": sent_measured, "errors": errors,
        "achieved_rps": sent_measured / args.duration,
        "delivered": delivered, "sent_in_window": sent_in_window,
        "delivery_ratio": delivered / sent_in_window if sent_in_window else None,
        "stages_sample": stages[:args.stage_sample],
        "stages_count": len(stages),
        "cache_hits": sum(1 for r in stages if r.get("cache_hit")),
        "stats": [s for s in samples if t_measure <= s["t"] <= t_end],
    }
    return record


def _q(values, q):
    return values[min(len(values) - 1, int(q * (len(values) - 1)))] if values else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arms", default="A0-open,A1-ac,A1-nocache,A4-full,A5-thin")
    parser.add_argument("--rates", default="20,100,400")
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--warmup", type=float, default=10.0)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--entities", type=int, default=50)
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--processes", type=int, default=1)
    parser.add_argument("--slots", type=int, default=8)
    parser.add_argument("--mmpp", default="5,10,20")
    parser.add_argument("--stage-sample", type=int, default=3000)
    parser.add_argument("--seed", type=int, default=31000)
    parser.add_argument("--shuffle-seed", type=int, default=11)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    farm = consumer.spawn_farm(PORT, cpus=os.environ.get("ZTDT_FARM_CPUS", "24-31"))
    cells = [(arm, rate, rep) for arm in args.arms.split(",")
             for rate in args.rates.split(",") for rep in range(args.reps)]
    random.Random(args.shuffle_seed).shuffle(cells)
    with open(os.path.join(args.out, "plan.json"), "w") as handle:
        json.dump({"cells": cells, "args": vars(args), "versions": harness.versions(),
                   "started": time.time()}, handle, indent=1)
    try:
        for order, (arm, rate, rep) in enumerate(cells):
            path = os.path.join(args.out, f"{order:04d}_{arm}_r{rate}_rep{rep}.json")
            if os.path.exists(path):
                continue
            def attempt():
                try:
                    return run_one(arm, rate, rep, args, order)
                except Exception as error:  # noqa: BLE001
                    return {"run_id": f"{arm}-r{rate}-rep{rep}", "order": order, "arm": arm,
                            "rate": rate, "rep": rep, "failed": repr(error)}
            record = harness.run_guarded(attempt, path)
            with open(path, "w") as handle:
                json.dump(record, handle)
            lat = record.get("latency_ms") or []
            e2e = record.get("e2e_ms") or []
            print(f"[{order + 1}/{len(cells)}] {arm:11s} rate={rate:>5} rep={rep} "
                  f"ok={record.get('ok')} err={record.get('errors')} "
                  f"p50={_fmt(_q(lat, .5))} p99={_fmt(_q(lat, .99))} "
                  f"e2e50={_fmt(_q(e2e, .5))} e2e99={_fmt(_q(e2e, .99))} "
                  f"deliv={record.get('delivery_ratio')} {record.get('failed', '')}", flush=True)
    finally:
        farm.terminate()


def _fmt(value):
    return "-" if value is None else f"{value:.2f}"


if __name__ == "__main__":
    main()
