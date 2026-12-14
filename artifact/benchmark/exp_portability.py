"""
EXP-P: portability check on a second NGSI-LD broker (Scorpio).

The security plane is run unchanged in front of the Scorpio broker
(``deploy/docker-compose.scorpio.yml``: same containers, networks and
addresses, Scorpio in place of Orion-LD and PostgreSQL in place of MongoDB).
The run procedure, the arms and the metrics are those of EXP-X
(``exp_exposure.run_one``); only the broker differs. Scorpio's readiness is
probed on the subscription endpoint (it has no ``/version``), and its store is
emptied through the API only.

Must be run while the main deployment is down (same container names); the
script brings the Scorpio deployment up and down itself.

    python benchmark/exp_portability.py --out ../results/raw/portability_scorpio
"""
import argparse
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark import consumer, exp_exposure, harness  # noqa: E402

COMPOSE = ["docker", "compose", "-f", os.path.join(harness.DEPLOY_DIR,
                                                   "docker-compose.scorpio.yml")]


def broker_exec(path, method="GET"):
    """harness.broker_exec with an explicit Accept header (Scorpio requires it)."""
    code = ("import urllib.request,sys;"
            f"r=urllib.request.Request('http://orion:9090{path}',method='{method}',"
            "headers={'Accept':'application/json'});"
            "\ntry:\n r=urllib.request.urlopen(r,timeout=5);print(r.status);print(r.read().decode())"
            "\nexcept urllib.error.HTTPError as e:\n print(e.code);print(e.read().decode())")
    out = harness.sh(["docker", "exec", "ztdt-ctl", "python", "-c", code], check=False)
    status, _, body = out.partition("\n")
    return int(status or 0), body


def configure_toxiproxy():
    """As harness.configure_toxiproxy, with the broker on Scorpio's port."""
    api = "http://127.0.0.1:18474"
    for name, listen, upstream in (("orion_ctl", "0.0.0.0:21026", "orion:9090"),
                                   ("nep_admin", "0.0.0.0:28040", "nep:18040")):
        harness.CLIENT.request("DELETE", f"{api}/proxies/{name}")
        status, _, _ = harness.CLIENT.json("POST", f"{api}/proxies", {
            "name": name, "listen": listen, "upstream": upstream, "enabled": True})
        if status not in (200, 201):
            raise RuntimeError(f"toxiproxy configuration failed ({name}: {status})")


def scorpio_ready():
    status, _ = broker_exec("/ngsi-ld/v1/subscriptions?limit=1")
    return status == 200


def scorpio_version():
    out = harness.sh(["docker", "inspect", "-f", "{{.Config.Image}} {{.Image}}", "ztdt-orion"],
                     check=False)
    return {"broker": "Scorpio", "image": out}


def clean():
    for sid in harness.broker_subscription_ids() or []:
        harness.broker_exec(f"/ngsi-ld/v1/subscriptions/{sid}", method="DELETE")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arms", default="A1-ac,A2-uc,A3-gate,A4-full")
    parser.add_argument("--scenarios", default="policy,purpose")
    parser.add_argument("--rates", default="20")
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--warmup", type=float, default=4.0)
    parser.add_argument("--observe", type=float, default=8.0)
    parser.add_argument("--drain", type=float, default=1.0)
    parser.add_argument("--window", type=float, default=2.0)
    parser.add_argument("--liveness", type=float, default=2.0)
    parser.add_argument("--burst", type=float, default=4.0)
    parser.add_argument("--entities", type=int, default=20)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--slots", type=int, default=8)
    parser.add_argument("--seed", type=int, default=20261007)
    parser.add_argument("--process", default="poisson")
    parser.add_argument("--farm-cpus", default=os.environ.get("ZTDT_FARM_CPUS", "24-31"))
    parser.add_argument("--keep-up", action="store_true")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)

    # The harness is used as is, pointed at the Scorpio deployment.
    harness.COMPOSE = COMPOSE
    harness.broker_ready = scorpio_ready
    harness.versions = scorpio_version
    harness.clean_broker_subscriptions = clean
    harness.broker_exec = broker_exec
    harness.configure_toxiproxy = configure_toxiproxy
    harness.up(build=True)

    for port in (exp_exposure.VICTIM_PORT, exp_exposure.SENTINEL_PORT):
        exp_exposure.FARMS[port] = consumer.spawn_farm(port, cpus=args.farm_cpus)
    cells = [(arm, sc, int(rate), rep) for arm in args.arms.split(",")
             for sc in args.scenarios.split(",") for rate in args.rates.split(",")
             for rep in range(args.reps)]
    random.Random(17).shuffle(cells)
    with open(os.path.join(args.out, "plan.json"), "w") as handle:
        json.dump({"cells": cells, "args": vars(args), "versions": scorpio_version(),
                   "started": time.time()}, handle, indent=1)
    try:
        for order, (arm, scenario, rate, rep) in enumerate(cells):
            path = os.path.join(args.out, f"{order:04d}_{scenario}_{arm}_l{rate}_r{rep}.json")
            if os.path.exists(path):
                continue
            try:
                record = exp_exposure.run_one(arm, scenario, rate, rep, args, order)
            except Exception as error:  # noqa: BLE001
                record = {"run_id": f"{scenario}-{arm}-l{rate}-rep{rep}", "order": order,
                          "arm": arm, "scenario": scenario, "rate": rate, "rep": rep,
                          "failed": repr(error)}
            record["broker"] = "scorpio"
            with open(path, "w") as handle:
                json.dump(record, handle)
            m = record.get("metrics", {})
            print(f"[{order + 1}/{len(cells)}] {scenario:8s} {arm:10s} rep={rep} "
                  f"exp={m.get('exposure')} gate={m.get('gate_commit_ms')} "
                  f"ack={m.get('delete_ack_ms')} conf={m.get('confirmed_ms')} "
                  f"valid={m.get('valid')} {record.get('failed', '')}", flush=True)
    finally:
        for process in exp_exposure.FARMS.values():
            process.terminate()
        if not args.keep_up:
            harness.down()


if __name__ == "__main__":
    main()
