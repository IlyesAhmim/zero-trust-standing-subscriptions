"""
EXP-S: scalability.

``sweep``    offered ingestion rate vs achieved throughput, latency and CPU, for the
             open broker, the PEP, and the full plane (one subscription active).
``fanout``   N consumers each holding one subscription on the same entity type, a
             fixed update rate: N x rate notifications/s cross the broker (direct)
             or the gate. Measures end-to-end notification latency, delivered
             ratio and component CPU. Consumers do not send traces here, so that
             the notification path alone is loaded.
``revoke``   M standing subscriptions held by S subjects; one subject holding k of
             them is revoked (policy change). Measures the time to gate-commit and
             to confirmed broker removal of all k, as a function of k and M.
"""
import argparse
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark import consumer, harness, loadgen  # noqa: E402
from config.config import HOST_CTL_URL, HOST_NEP_ADMIN_URL, HOST_PEP_URL  # noqa: E402

ASSET = "TrafficFlowObserved"
FARM_PORTS = (18031, 18032, 18033, 18034)


def _q(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q * (len(values) - 1)))] if values else None


def _policy(uid, subject):
    return {"uid": uid, "permission": [{"target": ASSET, "assignee": subject, "action": "use",
            "constraint": [{"leftOperand": "purpose", "operator": "eq",
                            "rightOperand": "trafficAnalytics"}]}]}


def _setup_consumers(n, base, open_arm, order):
    """Create n consumers across the farms, grant and subscribe each."""
    handles = []
    for port in FARM_PORTS:
        harness.CLIENT.json("POST", f"http://127.0.0.1:{port}/admin/clear", {})
    for index in range(n):
        subject = f"consumer-scale-{index:03d}"
        port = FARM_PORTS[index % len(FARM_PORTS)]
        harness.provision_policy(f"policy:scale-{index}", _policy(f"policy:scale-{index}", subject))
        harness.grant(subject, ASSET, f"policy:scale-{index}",
                      f"http://host.docker.internal:{port}/notify/")
        tok = harness.token(subject)
        cons = consumer.RemoteConsumer(port, f"c{index:03d}", token=None,
                                       sid=f"urn:ngsi-ld:Subscription:s{order}-{index:03d}")
        status, body = harness.subscribe(base, None if open_arm else tok, cons.sid, ASSET,
                                         cons.endpoint)
        if status != 201:
            raise RuntimeError(f"subscription {index} refused: {status} {body}")
        handles.append(cons)
    return handles


def run_load(arm, rate, n_consumers, args, order, label):
    cfg = harness.configure_arm(arm, record_stages=False, slots=args.slots)
    harness.clean_broker_subscriptions()
    open_arm = arm == "A0-open"
    base = harness.open_broker_url() if open_arm else HOST_PEP_URL
    gw = None if open_arm else harness.token("gateway-eroad-01")
    loadgen.provision(base, gw, args.entities)
    cons = _setup_consumers(n_consumers, base, open_arm, order)
    spec = {"kind": "poisson", "rate": float(rate)}
    total = args.warmup + args.duration
    t_start = time.time() + 1.5
    sampler = harness.StatsSampler(interval=1.0).start()
    handle = loadgen.run_async(base, gw, spec, total, t_start, seed=args.seed + order,
                               entities=args.entities, workers=args.workers,
                               processes=args.processes)
    rows = loadgen.collect(handle, timeout=total + 300)
    time.sleep(2.0)
    samples = sampler.stop()
    t_measure, t_end = t_start + args.warmup, t_start + total
    measured = [r for r in rows if r[0] >= t_measure]
    ok = [r for r in measured if r[3] in (200, 204)]
    e2e, delivered = [], 0
    for c in cons:
        arr = c.fetch()["arrivals"]
        mine = [a for a in arr if a[5] and a[5] >= t_measure]
        delivered += len(mine)
        e2e.extend((a[0] - a[5]) * 1000 for a in mine)
    random.Random(order).shuffle(e2e)
    gate = harness.ADMIN.json("GET", f"{HOST_NEP_ADMIN_URL}/admin/stats")[1] if cfg["gate"] else None
    return {
        "label": label, "arm": arm, "rate": rate, "consumers": n_consumers, "order": order,
        "cfg": cfg, "params": {k: v for k, v in vars(args).items()},
        "t_measure": t_measure, "t_end": t_end,
        "sent": len(measured), "ok": len(ok), "errors": len(measured) - len(ok),
        "achieved_rps": len(ok) / args.duration,
        "latency_ms": sorted((r[2] - r[0]) * 1000 for r in ok),
        "service_ms": sorted((r[2] - r[1]) * 1000 for r in ok),
        "expected_deliveries": sum(1 for r in rows if r[1] >= t_measure and r[3] in (200, 204)) * n_consumers,
        "delivered": delivered,
        "e2e_ms_sample": e2e[:20000], "e2e_n": len(e2e),
        "e2e_p50": _q(e2e, .5), "e2e_p99": _q(e2e, .99),
        "gate_stats": {k: v for k, v in (gate or {}).items() if k != "subs"},
        "stats": [s for s in samples if t_measure <= s["t"] <= t_end],
    }


def run_revoke(m_total, k_victim, args, order):
    """M subscriptions in total, k of them held by the victim; revoke the victim.
    The per-grant cap on live subscriptions (default 8) is lifted here, so that
    one grant can hold up to 100 subscriptions (stress configuration)."""
    cfg = harness.configure_arm("A4-full", slots=args.slots, extra_modes={"max_subs": 0})
    harness.clean_broker_subscriptions()
    gw = harness.token("gateway-eroad-01")
    loadgen.provision(HOST_PEP_URL, gw, 5)
    others = m_total - k_victim
    subjects = max(1, min(64, others))
    victim = "consumer-analytics"
    harness.provision_policy("policy:rv", _policy("policy:rv", "*"))
    endpoint = "http://host.docker.internal:18031/notify/void"
    harness.grant(victim, ASSET, "policy:rv", "http://host.docker.internal:18031/")
    tokens = {victim: harness.token(victim)}
    for index in range(subjects):
        subject = f"consumer-scale-{index:03d}"
        harness.grant(subject, ASSET, "policy:rv", "http://host.docker.internal:18031/")
        tokens[subject] = harness.token(subject)
    t0 = time.time()
    for index in range(k_victim):
        status, body = harness.subscribe(HOST_PEP_URL, tokens[victim],
                                         f"urn:ngsi-ld:Subscription:v{order}-{index:05d}",
                                         ASSET, endpoint)
        if status != 201:
            raise RuntimeError(f"victim subscription refused: {status} {body}")
    for index in range(others):
        subject = f"consumer-scale-{index % subjects:03d}"
        status, body = harness.subscribe(HOST_PEP_URL, tokens[subject],
                                         f"urn:ngsi-ld:Subscription:o{order}-{index:05d}",
                                         ASSET, endpoint)
        if status != 201:
            raise RuntimeError(f"subscription refused: {status} {body}")
    setup_s = time.time() - t0
    since = len(harness.events())
    t_cmd = time.time()
    harness.ADMIN.json("POST", f"{HOST_CTL_URL}/admin/revoke_grant",
                        {"subject": victim, "asset": ASSET, "t_cmd": t_cmd})
    deadline = time.time() + 120
    while time.time() < deadline:
        ev = harness.events(since)
        if sum(1 for e in ev if e.get("kind") == "revoked") >= k_victim:
            break
        time.sleep(0.2)
    ev = harness.events(since)
    commits = [e["t_commit"] for e in ev if e.get("kind") == "gate_block" and e.get("t_commit")]
    confirms = [e["t"] for e in ev if e.get("kind") == "revoked"]
    attempts = [e.get("attempts", 0) for e in ev if e.get("kind") == "revoked"]
    remaining = [s for s in (harness.broker_subscription_ids() or []) if f":v{order}-" in s]
    return {
        "label": "revoke", "order": order, "M": m_total, "k": k_victim, "cfg": cfg,
        "setup_s": setup_s, "t_cmd": t_cmd,
        "gate_commit_last_ms": (max(commits) - t_cmd) * 1000 if commits else None,
        "gate_commit_first_ms": (min(commits) - t_cmd) * 1000 if commits else None,
        "confirmed_last_ms": (max(confirms) - t_cmd) * 1000 if confirms else None,
        "confirmed_count": len(confirms), "retries": sum(attempts),
        "victim_left_at_broker": len(remaining),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("part", choices=["sweep", "fanout", "revoke"])
    parser.add_argument("--arms", default="A0-open,A1-ac,A4-full")
    parser.add_argument("--rates", default="200,400,800,1200,1600")
    parser.add_argument("--consumers", default="1,10,50,100")
    parser.add_argument("--fanout-rate", type=float, default=10.0)
    parser.add_argument("--fanout-arms", default="A2-uc,A4-full")
    parser.add_argument("--revoke-grid", default="100:1,100:10,100:50,1000:1,1000:10,1000:100")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--warmup", type=float, default=10.0)
    parser.add_argument("--duration", type=float, default=40.0)
    parser.add_argument("--entities", type=int, default=50)
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--processes", type=int, default=2)
    parser.add_argument("--slots", type=int, default=8)
    parser.add_argument("--seed", type=int, default=47000)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    farms = [consumer.spawn_farm(port, cpus=os.environ.get("ZTDT_FARM_CPUS", "24-31")) for port in FARM_PORTS]
    if args.part == "sweep":
        cells = [(arm, rate, 1) for arm in args.arms.split(",") for rate in args.rates.split(",")]
    elif args.part == "fanout":
        cells = [(arm, args.fanout_rate, int(n)) for arm in args.fanout_arms.split(",")
                 for n in args.consumers.split(",")]
    else:
        cells = [tuple(map(int, item.split(":"))) for item in args.revoke_grid.split(",")]
    cells = [(c, rep) for c in cells for rep in range(args.reps)]
    random.Random(5).shuffle(cells)
    with open(os.path.join(args.out, "plan.json"), "w") as handle:
        json.dump({"part": args.part, "cells": cells, "args": vars(args),
                   "versions": harness.versions(), "started": time.time()}, handle, indent=1)
    try:
        for order, (cell, rep) in enumerate(cells):
            name = "_".join(str(x) for x in cell)
            path = os.path.join(args.out, f"{order:04d}_{args.part}_{name}_rep{rep}.json")
            if os.path.exists(path):
                continue
            def attempt():
                try:
                    if args.part == "revoke":
                        result = run_revoke(cell[0], cell[1], args, order)
                    else:
                        result = run_load(cell[0], cell[1], cell[2], args, order, args.part)
                    result["rep"] = rep
                    return result
                except Exception as error:  # noqa: BLE001
                    return {"cell": cell, "rep": rep, "order": order, "failed": repr(error)}
            record = harness.run_guarded(attempt, path)
            with open(path, "w") as handle:
                json.dump(record, handle)
            if args.part == "revoke":
                print(f"[{order + 1}/{len(cells)}] M={cell[0]} k={cell[1]} "
                      f"gate_last={record.get('gate_commit_last_ms')} "
                      f"conf_last={record.get('confirmed_last_ms')} "
                      f"left={record.get('victim_left_at_broker')} {record.get('failed', '')}",
                      flush=True)
            else:
                print(f"[{order + 1}/{len(cells)}] {cell} ok={record.get('ok')} "
                      f"err={record.get('errors')} rps={record.get('achieved_rps')} "
                      f"p99={_q(record.get('latency_ms') or [], .99)} "
                      f"e2e99={record.get('e2e_p99')} deliv={record.get('delivered')}/"
                      f"{record.get('expected_deliveries')} {record.get('failed', '')}",
                      flush=True)
    finally:
        for farm in farms:
            farm.terminate()


if __name__ == "__main__":
    main()
