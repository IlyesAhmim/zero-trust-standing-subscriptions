"""
EXP-F: robustness under component failures.

Each fault is injected on a timer relative to the event time t0 of a run of the
exposure experiment (same setup, same metrics). Faults:

``delete_down``    the control plane cannot reach the broker (fault proxy
                   disabled) from t0-0.5 s to t0+D, so the revocation DELETE fails;
``delete_slow``    200 ms added to every control-plane -> broker exchange;
``ctl_crash``      as delete_down, and the control plane is killed at t0+0.5 s and
                   restarted (state recovered from its SQLite store);
``gate_crash``     the gate is killed at t0 and restarted at t0+2 s (no event);
``broker_restart`` policy change at t0, broker restarted at t0+2 s: the revoked
                   subscription must not come back, the sentinel's must;
``idp_outage``     the identity provider is stopped from t0 to t0+4 s; a client
                   with a cached token and a client with a new token keep calling;
``slow_consumer``  the victim answers every notification 200 ms late (no event);
                   the sentinel's latency shows whether one slow consumer delays
                   others (direct delivery vs gate with per-subscription cap).
``gate_link``      policy change at t0 while the control plane cannot reach the
                   gate's administration (fault proxy disabled from t0-0.5 s to
                   t0+D): the block fails; it is retried until acknowledged
                   (v2.1) or dropped (``A3-noretry``, the v2.0 executor).

The lease baseline (``A2-lease``) is added to ``delete_down``: it needs no
DELETE at all.
"""
import argparse
import json
import os
import random
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark import consumer, exp_exposure, harness  # noqa: E402
from config.config import HOST_PEP_URL  # noqa: E402

PLAN = {
    "delete_down": [("A2-legacy", "purpose"), ("A2-uc", "purpose"), ("A4-full", "purpose"),
                    ("A2-lease", "purpose")],
    "delete_slow": [("A2-uc", "purpose"), ("A4-full", "purpose")],
    "ctl_crash": [("A2-uc", "purpose"), ("A4-full", "purpose")],
    "gate_crash": [("A4-full", "none")],
    "broker_restart": [("A4-full", "policy")],
    "idp_outage": [("A1-ac", "none")],
    "slow_consumer": [("A2-uc", "none"), ("A4-full", "none")],
    "gate_link": [("A3-gate", "policy"), ("A3-noretry", "policy"), ("A4-full", "policy")],
}
MODES = {"gate_link": {"gate_via_proxy": True}}


def docker(*args):
    return harness.sh(["docker", *args], check=False)


def probe_requests(tok_holder, stop, log, label):
    """Issue a read every 100 ms through the PEP and record statuses."""
    from security.service import HttpClient
    client = HttpClient(timeout=3.0)
    while not stop.is_set():
        t = time.time()
        status, _, _ = client.request("GET", f"{HOST_PEP_URL}/ngsi-ld/v1/entities?type=TrafficFlowObserved&limit=1",
                                      None, {"Authorization": f"Bearer {tok_holder['tok']}"})
        log.append((label, t, status))
        stop.wait(0.1)


def hooks_for(fault, args):
    if fault == "delete_down":
        return [(-0.5, "broker unreachable", lambda: harness.proxy_enabled(False)),
                (args.down, "broker reachable", lambda: harness.proxy_enabled(True))]
    if fault == "delete_slow":
        return [(-1.0, "add 200 ms", lambda: (harness.toxic("lat_d", "latency", {"latency": 200}),
                                               harness.toxic("lat_u", "latency", {"latency": 200},
                                                             stream="upstream")))]
    if fault == "ctl_crash":
        return [(-0.5, "broker unreachable", lambda: harness.proxy_enabled(False)),
                (0.5, "kill ctl", lambda: docker("kill", "ztdt-ctl")),
                (1.0, "start ctl", lambda: docker("start", "ztdt-ctl")),
                (args.down, "broker reachable", lambda: harness.proxy_enabled(True))]
    if fault == "gate_crash":
        return [(0.0, "kill gate", lambda: docker("kill", "ztdt-nep")),
                (2.0, "start gate", lambda: docker("start", "ztdt-nep"))]
    if fault == "broker_restart":
        return [(2.0, "restart broker", lambda: docker("restart", "-t", "2", "ztdt-orion"))]
    if fault == "gate_link":
        return [(-0.5, "gate unreachable", lambda: harness.proxy_enabled(False, "nep_admin")),
                (args.down, "gate reachable", lambda: harness.proxy_enabled(True, "nep_admin"))]
    if fault == "idp_outage":
        return [(0.0, "kill idp", lambda: docker("kill", "ztdt-idp")),
                (4.0, "start idp", lambda: docker("start", "ztdt-idp"))]
    return []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--faults", default=",".join(PLAN))
    parser.add_argument("--rate", type=int, default=20)
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--down", type=float, default=3.0)
    parser.add_argument("--out", required=True)
    parser.add_argument("--warmup", type=float, default=4.0)
    parser.add_argument("--observe", type=float, default=8.0)
    parser.add_argument("--drain", type=float, default=1.0)
    parser.add_argument("--window", type=float, default=2.0)
    parser.add_argument("--liveness", type=float, default=2.0)
    parser.add_argument("--burst", type=float, default=4.0)
    parser.add_argument("--entities", type=int, default=20)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--slots", type=int, default=8)
    parser.add_argument("--seed", type=int, default=59000)
    parser.add_argument("--process", default="poisson")
    parser.add_argument("--farm-cpus", default=os.environ.get("ZTDT_FARM_CPUS", "24-31"))
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    cells = [(fault, arm, scenario, rep) for fault in args.faults.split(",")
             for arm, scenario in PLAN[fault] for rep in range(args.reps)]
    random.Random(13).shuffle(cells)
    farms = [consumer.spawn_farm(port, cpus=args.farm_cpus)
             for port in (exp_exposure.VICTIM_PORT, exp_exposure.SENTINEL_PORT)]
    with open(os.path.join(args.out, "plan.json"), "w") as handle:
        json.dump({"cells": cells, "args": vars(args), "versions": harness.versions(),
                   "started": time.time()}, handle, indent=1)
    try:
        for order, (fault, arm, scenario, rep) in enumerate(cells):
            path = os.path.join(args.out, f"{order:04d}_{fault}_{arm}_rep{rep}.json")
            if os.path.exists(path):
                continue
            probe_log, stop = [], threading.Event()
            extra_hooks = []
            if fault == "idp_outage":
                cached, fresh = {"tok": None}, {"tok": None}

                def start_cached():
                    harness.grant("consumer-readonly", "TrafficFlowObserved", None,
                                  "http://host.docker.internal:18031/notify/")
                    cached["tok"] = harness.token("consumer-sentinel")
                    fresh["tok"] = harness.token("consumer-readonly")   # minted, not yet presented
                    threading.Thread(target=probe_requests, args=(cached, stop, probe_log, "cached"),
                                     daemon=True).start()

                def start_fresh():
                    threading.Thread(target=probe_requests, args=(fresh, stop, probe_log, "new"),
                                     daemon=True).start()
                extra_hooks += [(-1.5, "start cached-token probe", start_cached),
                                (1.0, "start new-token probe", start_fresh)]
            def attempt():
                try:
                    return exp_exposure.run_one(
                        arm, scenario, args.rate, rep, args, order,
                        hooks=hooks_for(fault, args) + extra_hooks,
                        victim_delay=0.2 if fault == "slow_consumer" else 0.0,
                        modes=MODES.get(fault))
                except Exception as error:  # noqa: BLE001
                    return {"fault": fault, "arm": arm, "scenario": scenario, "rep": rep,
                            "failed": repr(error)}
            try:
                record = harness.run_guarded(attempt, path)
            finally:
                stop.set()
                harness.proxy_enabled(True)
                harness.proxy_enabled(True, "nep_admin")
                harness.clear_toxics()
                for name in ("ztdt-ctl", "ztdt-nep", "ztdt-idp", "ztdt-orion"):
                    docker("start", name)
                harness.wait_healthy()
            record["fault"] = fault
            record["probes"] = probe_log
            with open(path, "w") as handle:
                json.dump(record, handle)
            m = record.get("metrics", {})
            print(f"[{order + 1}/{len(cells)}] {fault:14s} {arm:10s} rep={rep} exp={m.get('exposure')} "
                  f"stop={m.get('stop_ms')} conf={m.get('confirmed_ms')} "
                  f"sentinel={m.get('sentinel_ratio')} {record.get('failed', '')}", flush=True)
    finally:
        for farm in farms:
            farm.terminate()


if __name__ == "__main__":
    main()
