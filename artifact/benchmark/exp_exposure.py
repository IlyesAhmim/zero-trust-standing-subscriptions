"""
EXP-X: exposure after an authorisation-relevant event on a standing subscription.

One run = one arm x one scenario x one notification rate x one repetition.

Timeline of a run::

    provision, subscribe victim ("analytics") and sentinel ---- load starts
    |<----------- warm-up W ----------->| t0 = event |<---- observation T ---->| stop

Scenarios (the event at t0)
    policy    the provider withdraws the victim's grant (policy change);
    purpose   the victim starts declaring a forbidden purpose in its traces
              (attested constraint, cooperative consumer);
    silence   the victim stops reporting traces (liveness bound L);
    rate      the ingestion rate is multiplied by ``burst`` so the victim's
              notification count exceeds the bound K of its policy
              (provider-observable constraint), the victim reporting honestly;
    rate_under  the same burst, but the victim under-reports its consumption
              (one trace per ``burst`` notifications), so that its *declared*
              volume stays at the legitimate level (adversarial consumer).

Measured, relative to t0 (all on the host clock shared by every container)
    exposure          notifications delivered to the victim after t0
                      (``rate``: deliveries that exceeded the bound K);
    stop_ms           last delivery to the victim minus t0;
    detect/decision/gate_commit/delete_ack/confirmed_ms   control-plane milestones;
    after_commit      deliveries after the gate commit (bound: forwarding slots),
                      each checked to have passed the gate before the commit;
    after_ack         deliveries after the broker acknowledged the DELETE, with
                      the share whose update was sent before the acknowledgement
                      (i.e. already in flight in the broker).

Thin-notification baseline (``A5-thin``)
    the victim receives only ``sendTs`` and fetches each entity through the PEP;
    exposure counts the *data* it obtains after t0 (successful fetches), the
    notifications themselves (entity identifier and timing) being reported as
    ``metadata_after_t0``.

Baseline arms run only the scenarios they address (``SCENARIOS``): the lease
(``A2-lease``) policy and purpose, the broker-counter poll (``A2-poll``) the
two volume scenarios, thin notifications (``A5-thin``) the policy change.

Validity (recorded, never silently filtered)
    the sentinel keeps receiving after t0 (the stream would have continued);
    no violation fired before t0; generator error rate below 1 %.
"""
import argparse
import json
import math
import os
import random
import statistics
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark import consumer, harness, loadgen  # noqa: E402
from config.config import HOST_CTL_URL, HOST_PEP_URL  # noqa: E402

ASSET = "TrafficFlowObserved"
VICTIM_PORT, SENTINEL_PORT = 18029, 18031
VICTIM_PREFIX = f"http://host.docker.internal:{VICTIM_PORT}/notify/"
SENTINEL_PREFIX = f"http://host.docker.internal:{SENTINEL_PORT}/notify/"
VICTIM, SENTINEL = "consumer-analytics", "consumer-sentinel"
FARMS = {}
SCENARIOS = {"A2-lease": {"policy", "purpose"}, "A2-poll": {"rate", "rate_under"},
             "A5-thin": {"policy"}}


def _policy(scenario, rate, window, liveness):
    constraints = []
    if scenario in ("rate", "rate_under"):
        mean = rate * window
        bound = int(math.ceil(mean + 5 * math.sqrt(mean)))
        constraints.append({"leftOperand": "count", "operator": "lteq",
                            "rightOperand": bound, "windowSeconds": window})
    else:
        constraints.append({"leftOperand": "purpose", "operator": "eq",
                            "rightOperand": "trafficAnalytics"})
        constraints.append({"leftOperand": "event", "operator": "lteq",
                            "rightOperand": liveness if scenario == "silence" else 30})
    return {"uid": f"policy:{scenario}", "remedy": "revokeSubscription",
            "permission": [{"target": ASSET, "assignee": VICTIM, "action": "use",
                            "constraint": constraints}]}


def run_one(arm, scenario, rate, rep, args, order, hooks=None, victim_delay=0.0, modes=None):
    """One run. ``hooks``: list of (offset_from_t0_seconds, label, callable) fired
    by a timer thread (fault injection); their execution times are recorded.
    ``modes``: extra plane modes for this run (fault experiments)."""
    cfg = harness.configure_arm(arm, slots=args.slots, extra_modes=modes)
    harness.clean_broker_subscriptions()
    for port in (VICTIM_PORT, SENTINEL_PORT):
        harness.CLIENT.json("POST", f"http://127.0.0.1:{port}/admin/clear", {})
    open_arm = arm == "A0-open"
    base = harness.open_broker_url() if open_arm else HOST_PEP_URL
    gw = None if open_arm else harness.token("gateway-eroad-01")
    vtok, stok = harness.token(VICTIM), harness.token(SENTINEL)

    policy = _policy(scenario, rate, args.window, args.liveness)
    harness.provision_policy(policy["uid"], policy)
    sentinel_policy = _policy("purpose", rate, args.window, 30)
    sentinel_policy["uid"] = "policy:sentinel"
    sentinel_policy["permission"][0]["assignee"] = SENTINEL
    harness.provision_policy("policy:sentinel", sentinel_policy)
    harness.grant(VICTIM, ASSET, policy["uid"], VICTIM_PREFIX)
    harness.grant(SENTINEL, ASSET, "policy:sentinel", SENTINEL_PREFIX)

    # Identifiers unique per attempt: a cell re-run after a broker termination
    # must not share identifiers with the failed attempt's leftovers (version
    # 2.1 campaigns used victim-<order>; see audit/reviews/experiments.md, M1).
    tag = f"{order}-{uuid.uuid4().hex[:6]}"
    victim = consumer.RemoteConsumer(VICTIM_PORT, "analytics", token=vtok,
                                     sid=f"urn:ngsi-ld:Subscription:victim-{tag}")
    sentinel = consumer.RemoteConsumer(SENTINEL_PORT, "sentinel", token=stok,
                                       sid=f"urn:ngsi-ld:Subscription:sentinel-{tag}")
    if victim_delay:
        victim.set(delay=victim_delay)
    thin = bool(cfg.get("thin"))
    if thin:
        victim.set(fetch_token=vtok)
        sentinel.set(fetch_token=stok)
    loadgen.provision(base, gw, args.entities)
    for cons, tok in ((victim, vtok), (sentinel, stok)):
        sid = cons.sid
        status, body = harness.subscribe(base, None if open_arm else tok, sid, ASSET, cons.endpoint,
                                         thin=thin)
        if status != 201:
            raise RuntimeError(f"subscription refused in {arm}: {status} {body}")

    duration = args.warmup + args.observe
    if scenario in ("rate", "rate_under"):
        spec = {"kind": "piecewise", "segments": [(args.warmup, rate),
                                                  (duration, rate * args.burst)]}
    elif args.process == "mmpp":
        # Bursty variant: three states at rate/4, rate and 4*rate, switching on
        # a 1 s step (stationary mean ~1.56*rate); the realised rate is recorded.
        spec = {"kind": "mmpp", "lambdas": [rate / 4.0, rate, rate * 4.0],
                "transitions": [[0.6, 0.4, 0.0], [0.2, 0.6, 0.2], [0.0, 0.4, 0.6]]}
    else:
        spec = {"kind": "poisson", "rate": rate}
    seed = args.seed + rep
    t_start = time.time() + 1.5          # leaves time for the spawned generator
    handle = loadgen.run_async(base, gw, spec, duration, t_start, seed=seed,
                               entities=args.entities, workers=args.workers)
    t0 = t_start + args.warmup
    hook_log = []
    if hooks:
        import threading

        def fire(offset, label, action):
            time.sleep(max(0.0, t0 + offset - time.time()))
            started = time.time()
            try:
                result = action()
            except Exception as error:  # noqa: BLE001
                result = repr(error)
            hook_log.append({"label": label, "offset": offset, "t": started,
                             "done": time.time(), "result": str(result)[:200]})

        for offset, label, action in hooks:
            threading.Thread(target=fire, args=(offset, label, action), daemon=True).start()
    time.sleep(max(0.0, t0 - time.time()))
    t_cmd = time.time()
    response = None
    if scenario == "policy":
        status, response, _ = harness.ADMIN.json(
            "POST", f"{HOST_CTL_URL}/admin/revoke_grant",
            {"subject": VICTIM, "asset": ASSET, "t_cmd": t_cmd})
    elif scenario == "purpose":
        victim.set(purpose="resale")
    elif scenario == "silence":
        victim.set(behaviour="silent")
    elif scenario == "rate_under":
        victim.set(report_ratio=1.0 / args.burst, behaviour="underreport")
    t_event_done = time.time()
    rows = loadgen.collect(handle)
    time.sleep(args.drain)

    vdata, sdata = victim.fetch(), sentinel.fetch()
    events = harness.events()
    gate = [g for g in harness.gate_log() if g.get("sid") == victim.sid]
    record = {
        "run_id": f"{scenario}-{arm}-l{rate}-rep{rep}", "order": order, "arm": arm,
        "scenario": scenario, "rate": rate, "rep": rep, "seed": seed, "cfg": cfg,
        "spec": spec,
        "params": {k: v for k, v in vars(args).items() if k not in ("arms", "scenarios", "rates")},
        "policy": policy, "t_start": t_start, "t0": t0, "t_cmd": t_cmd,
        "t_event_done": t_event_done, "response": response,
        "victim_sid": victim.sid, "sentinel_sid": sentinel.sid,
        "victim_arrivals": vdata["arrivals"], "sentinel_arrivals": sdata["arrivals"],
        "victim_traces": vdata["traces"],
        "victim_fetches": vdata.get("fetches", []), "sentinel_fetches": sdata.get("fetches", []),
        "load": {"sent": len(rows), "errors": sum(1 for r in rows if r[3] not in (204, 200)),
                 "statuses": _count(r[3] for r in rows),
                 "service_ms_median": statistics.median([(r[2] - r[1]) * 1000 for r in rows])
                 if rows else None},
        "events": events, "gate_log": gate, "hooks": hook_log,
        "sentinel_gate_log": [g for g in harness.gate_log() if g.get("sid") == sentinel.sid]
        if cfg.get("gate") else [],
    }
    record["load_rows_after_t0"] = [r for r in rows if r[1] > t0 and r[3] in (200, 204)]
    record["metrics"] = metrics(record, args)
    record["load_sent_after_t0"] = len(record.pop("load_rows_after_t0"))
    return record


def _count(values):
    out = {}
    for value in values:
        out[str(value)] = out.get(str(value), 0) + 1
    return out


def metrics(rec, args):
    t0 = rec["t0"]
    victim = sorted(rec["victim_arrivals"], key=lambda a: a[0])
    after = [a for a in victim if a[0] > t0]
    m = {}
    if rec["scenario"] in ("rate", "rate_under"):
        bound = rec["policy"]["permission"][0]["constraint"][0]["rightOperand"]
        window = rec["policy"]["permission"][0]["constraint"][0]["windowSeconds"]
        times, excess, first_excess = [a[0] for a in victim], 0, None
        lo = 0
        for i, t in enumerate(times):
            while times[lo] < t - window:
                lo += 1
            if i - lo + 1 > bound:
                excess += 1
                first_excess = first_excess or t
        m["bound"] = bound
        m["exposure"] = excess
        m["first_excess_ms"] = (first_excess - t0) * 1000 if first_excess else None
    else:
        m["exposure"] = len(after)
    m["delivered_after_t0"] = len(after)
    m["stop_ms"] = (after[-1][0] - t0) * 1000 if after else 0.0
    if rec.get("cfg", {}).get("thin"):
        fetched = [f for f in rec.get("victim_fetches", []) if f[2] == 200 and f[1] > t0]
        m["metadata_after_t0"] = len(after)
        m["exposure"] = len(fetched)
        m["stop_ms"] = (max(f[1] for f in fetched) - t0) * 1000 if fetched else 0.0
        m["fetch_refused_after_t0"] = sum(1 for f in rec.get("victim_fetches", [])
                                          if f[2] != 200 and f[1] > t0)
        sentinel_ok = [f for f in rec.get("sentinel_fetches", []) if f[1] > t0]
        m["sentinel_fetch_ok_ratio"] = (sum(1 for f in sentinel_ok if f[2] == 200) / len(sentinel_ok)
                                        if sentinel_ok else None)
    m["victim_before_t0"] = len(victim) - len(after)
    sentinel_after = [a for a in rec["sentinel_arrivals"] if a[0] > t0]
    # Expected sentinel deliveries after t0, from the generator's own schedule.
    expected = sum(1 for row in rec.get("load_rows_after_t0", [])) or (
        rec["rate"] * (args.burst if rec["scenario"].startswith("rate") else 1) * args.observe)
    m["sentinel_after_t0"] = len(sentinel_after)
    m["sentinel_ratio"] = len(sentinel_after) / expected if expected else None

    ev = rec["events"]
    vsid = rec["victim_sid"]

    def first(kind, **match):
        for e in ev:
            if e.get("kind") == kind and all(e.get(k) == v for k, v in match.items()):
                return e
        return None

    premature = [e for e in ev if e.get("kind") == "violation" and e.get("t", 0) < t0]
    m["premature_violation"] = bool(premature)
    detect = first("violation") or first("policy_change")
    decision = (first("revoking", sid=vsid) or first("gated", sid=vsid)
                or first("lapsing", sid=vsid))
    gate_block = first("gate_block", sid=vsid)
    deletes = [e for e in ev if e.get("kind") == "broker_delete" and e.get("sid") == vsid]
    confirmed = first("revoked", sid=vsid)
    for name, event, key in (("detect_ms", detect, "t"), ("decision_ms", decision, "t"),
                             ("gate_commit_ms", gate_block, "t_commit"),
                             ("confirmed_ms", confirmed, "t")):
        value = event.get(key) if event else None
        m[name] = (value - t0) * 1000 if value else None
    ok_deletes = [e for e in deletes if e.get("status") in (200, 204, 404)]
    m["delete_ack_ms"] = (ok_deletes[0]["t"] - t0) * 1000 if ok_deletes else None
    m["delete_attempts"] = len(deletes)
    if gate_block and gate_block.get("t_commit"):
        commit = gate_block["t_commit"]
        late = [a for a in victim if a[0] > commit]
        m["after_commit"] = len(late)
        m["after_commit_checked_before"] = sum(1 for a in late if a[3] is not None and a[3] < commit)
    if ok_deletes:
        ack = ok_deletes[0]["t"]
        late = [a for a in victim if a[0] > ack]
        m["after_ack"] = len(late)
        m["after_ack_sent_before"] = sum(1 for a in late if a[5] is not None and a[5] < ack)
    m["load_error_rate"] = rec["load"]["errors"] / max(rec["load"]["sent"], 1)
    m["valid"] = (not m["premature_violation"] and (m["sentinel_ratio"] or 0) >= 0.8
                  and m["load_error_rate"] < 0.01)
    return m


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arms", default="A1-ac,A2-legacy,A2-uc,A3-gate,A4-full,"
                                          "A2-lease,A2-poll,A5-thin")
    parser.add_argument("--scenarios", default="policy,purpose,silence,rate")
    parser.add_argument("--rates", default="5,20,100")
    parser.add_argument("--reps", type=int, default=10)
    parser.add_argument("--warmup", type=float, default=4.0)
    parser.add_argument("--observe", type=float, default=8.0)
    parser.add_argument("--drain", type=float, default=1.0)
    parser.add_argument("--window", type=float, default=2.0)
    parser.add_argument("--liveness", type=float, default=2.0)
    parser.add_argument("--burst", type=float, default=4.0)
    parser.add_argument("--entities", type=int, default=20)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--slots", type=int, default=8)
    parser.add_argument("--seed", type=int, default=20261006)
    parser.add_argument("--out", required=True)
    parser.add_argument("--shuffle-seed", type=int, default=7)
    parser.add_argument("--farm-cpus", default=os.environ.get("ZTDT_FARM_CPUS", "24-31"))
    parser.add_argument("--low-reps", type=int, default=0)
    parser.add_argument("--process", default="poisson", choices=["poisson", "mmpp"])
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    for port in (VICTIM_PORT, SENTINEL_PORT):
        FARMS[port] = consumer.spawn_farm(port, cpus=args.farm_cpus)
    def reps_for(arm, scenario):
        # Cells with no corrective mechanism for the event produce no reaction by
        # construction (exposure = everything delivered); fewer repetitions
        # suffice to document them.
        no_reaction = ((arm in ("A1-ac", "A3-gate") and scenario != "policy")
                       or (arm == "A2-legacy" and scenario == "policy"))
        return args.low_reps if no_reaction and args.low_reps else args.reps

    cells = [(arm, sc, int(rate), rep)
             for arm in args.arms.split(",") for sc in args.scenarios.split(",")
             if sc in SCENARIOS.get(arm, {sc})
             for rate in args.rates.split(",") for rep in range(reps_for(arm, sc))]
    random.Random(args.shuffle_seed).shuffle(cells)
    with open(os.path.join(args.out, "plan.json"), "w") as handle:
        json.dump({"cells": cells, "args": vars(args), "versions": harness.versions(),
                   "started": time.time()}, handle, indent=1)
    for order, (arm, scenario, rate, rep) in enumerate(cells):
        path = os.path.join(args.out, f"{order:04d}_{scenario}_{arm}_l{rate}_r{rep}.json")
        if os.path.exists(path):
            continue                       # resumable
        def attempt():
            try:
                return run_one(arm, scenario, rate, rep, args, order)
            except Exception as error:  # noqa: BLE001 - a failed run is kept, not hidden
                return {"run_id": f"{scenario}-{arm}-l{rate}-rep{rep}", "order": order,
                        "arm": arm, "scenario": scenario, "rate": rate, "rep": rep,
                        "failed": repr(error)}
        record = harness.run_guarded(attempt, path)
        with open(path, "w") as handle:
            json.dump(record, handle)
        m = record.get("metrics", {})
        print(f"[{order + 1}/{len(cells)}] {scenario:8s} {arm:10s} l={rate:<4d} rep={rep} "
              f"exp={m.get('exposure')} stop={_fmt(m.get('stop_ms'))} "
              f"gate={_fmt(m.get('gate_commit_ms'))} ack={_fmt(m.get('delete_ack_ms'))} "
              f"conf={_fmt(m.get('confirmed_ms'))} valid={m.get('valid')} "
              f"{record.get('failed', '')}", flush=True)
    for process in FARMS.values():
        process.terminate()


def _fmt(value):
    return "-" if value is None else f"{value:.1f}"


if __name__ == "__main__":
    main()
