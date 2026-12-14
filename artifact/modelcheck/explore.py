"""
Bounded exhaustive exploration of the revocation protocol (state-space search).

The explorer drives the *same* ``Registry`` class the control plane runs
(``security/control/registry.py``) and composes it with abstract models of the
broker, the gate, the executor and the environment. It enumerates every state
reachable within the budgets below; it is a bounded exploration of a finite
abstraction, not a proof for unbounded numbers of subscriptions or events.

Model
    * Pending actions (gate updates, broker calls, creation outcomes, retries,
      a reconciliation's apply step) form a *set* and execute in any order
      (they are issued by concurrent threads over separate connections). Two
      identical pending actions have the same effect on the registry, the
      broker and the gate (all idempotent), so merging them removes no
      reachable state of these components.
    * The executor of version 2.1 retries a gate update until the gate
      acknowledges it, which in the model is a pending action that is simply
      not executed yet. With ``gate_loss`` (the version-2.0 executor) a gate
      update can instead be lost, within the failure budget.
    * Broker operations fail within the failure budget: a creation can be
      refused, or succeed while its response is lost (the registry is told it
      failed); a DELETE can fail.
    * Reconciliation is atomic in the main configurations; in the code it reads
      the broker's subscriptions, then applies the result. A dedicated
      configuration (``two_step``, smaller budgets) explores that race: the
      snapshot is applied later, after any interleaving.
    * Environment (within budgets): consumers subscribe; a usage violation or a
      policy change (grant withdrawn) for subject ``a``; an insider inserts a
      subscription directly into the broker; an owner deletes its subscription;
      the control plane crashes and recovers from its persisted registry; the
      gate crashes and re-synchronises from the control plane.

Authorised set
    ``Gamma`` = pairs (subject, asset) holding a grant and not blocked.

Safety properties, checked in every reachable state
    P1  revoked => absent         a subscription the registry records as REVOKED
                                  is not present at the broker.
    P2  gate stays shut           once the latest gate update of a non-live
                                  subscription has been applied, it is not
                                  allowed at the gate.
    P2G gate converges to Gamma   (gate mode) every subscription allowed at the
                                  gate that is not live, is doomed, or belongs
                                  to a pair outside Gamma has a newer block
                                  pending (so the executor's retry closes it).
    P3  no live blocked           no ACTIVE subscription, and no PENDING one that
                                  is not doomed, for a blocked pair.
    P4  orphans not delivered     (gate mode) a broker subscription unknown to
                                  the registry is never allowed at the gate.
    P5  delivery is accounted for every subscription that can deliver and is not
                                  live (or is doomed, or outside Gamma) has an
                                  action pending that removes its delivery path,
                                  or is PENDING/ABORTED (reconciliation, always
                                  enabled, closes it). All modes.
    P6  no collateral block       (gate mode) a live, non-doomed subscription of
                                  a pair in Gamma whose gate updates have all
                                  been applied is allowed at the gate.

Recoverability
    L1  from every reachable state, executing pending actions with successful
        broker operations (and reconciliation) reaches a state in which no
        subscription outside Gamma, or not live, can deliver and no revocation
        is in progress (AG EF quiescent). Eventual stop follows under *strong*
        fairness of the executor (a pending action that is enabled infinitely
        often eventually executes successfully), not weak fairness.

Usage::

    python -m modelcheck.explore                 # all configurations
    python -m modelcheck.explore --out report.json
"""
import argparse
import copy
import hashlib
import json
import os
import sys
import time
from array import array
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security.control.registry import (ABORTED, ACTIVE, CLOSED, CLOSING, GATED,  # noqa: E402
                                       LIVE_STATES, PENDING, REVOKED, REVOKING, Registry, Sub)


def copy_registry(reg):
    """Field-by-field copy of a Registry (equivalent to deepcopy, faster):
    containers are copied, immutable values shared."""
    new = Registry.__new__(Registry)
    new.modes = reg.modes                      # never mutated during exploration
    new.retry_base, new.retry_max = reg.retry_base, reg.retry_max
    new.grants = dict(reg.grants)
    new.granted = dict(reg.granted)
    new.blocks = dict(reg.blocks)
    new.endpoints = {k: list(v) for k, v in reg.endpoints.items()}
    subs = {}
    for sid, sub in reg.subs.items():
        copy_ = Sub.__new__(Sub)
        for name in Sub.__slots__:
            setattr(copy_, name, getattr(sub, name))
        copy_.times = dict(sub.times)
        subs[sid] = copy_
    new.subs = subs
    return new

ASSET = "x"
ENDPOINT = "http://consumer/"
REMOVING = ("gate_block", "broker_delete", "broker_verify", "retry", "created")
CTL_ACTIONS = ("gate_allow", "gate_block", "broker_delete", "broker_verify", "retry",
               "created", "reconcile_apply")


def sid_name(index):
    return f"urn:ngsi-ld:Subscription:s{index}"


ORPHAN = "urn:ngsi-ld:Subscription:orphan"
LABELS = {}          # interned transition labels (memory)


class World:
    __slots__ = ("reg", "broker", "gate", "pending", "budget")

    def __init__(self, reg, broker, gate, pending, budget):
        self.reg = reg
        self.broker = broker
        self.gate = gate
        self.pending = pending
        self.budget = budget

    def key(self):
        return (self.reg.snapshot(), tuple(sorted(self.broker)),
                tuple(sorted(self.gate.items())), tuple(sorted(self.pending, key=repr)),
                tuple(sorted(self.budget.items())))

    def digest(self):
        return hashlib.blake2b(repr(self.key()).encode(), digest_size=16).digest()

    def clone(self):
        return World(copy_registry(self.reg), set(self.broker), dict(self.gate),
                     set(self.pending), dict(self.budget))


def normalise(actions):
    """Keep only actions with an effect on the modelled components."""
    out = set()
    for action in actions:
        kind = action[0]
        if kind in ("event", "invalidate"):
            continue
        if kind == "retry":
            out.add(("retry", action[1]))
        elif kind == "gate_allow":
            out.add(("gate_allow", action[1], action[5]))
        else:
            out.add(tuple(action))
    return out


def initial(modes, subjects, budgets):
    reg = Registry(modes)
    for subject in subjects:
        reg.grant(subject, ASSET, "p")
        reg.register_endpoint(subject, ENDPOINT)
    return World(reg, set(), {}, set(), dict(budgets))


def apply_gate(world, sid, allowed, version, versions):
    current = world.gate.get(sid)
    if versions and current is not None:
        if current[1] > version or (current[1] == version and not current[0]):
            return
    world.gate[sid] = (allowed, version if versions else 0)


def gamma(reg):
    return {pair for pair in reg.grants if pair not in reg.blocks}


def live(sub):
    return sub.state in LIVE_STATES and sub.trigger is None


def successors(world, cfg, system_only=False):
    """Yield (label, next_world, is_success_system_step)."""
    versions = cfg["versions"]
    # --- pending actions (any order) ---
    for action in sorted(world.pending, key=repr):
        kind = action[0]
        base = world.clone()
        base.pending.discard(action)
        if kind == "create":
            sid = action[1]
            ok = base.clone()
            ok.broker.add(sid)
            ok.pending.add(("created", sid, True))
            yield f"broker creates {sid}", ok, True
            if base.budget["fail"] > 0 and not system_only:
                bad = base.clone()
                bad.budget["fail"] -= 1
                bad.pending.add(("created", sid, False))
                yield f"broker refuses {sid}", bad, False
                lost = base.clone()
                lost.budget["fail"] -= 1
                lost.broker.add(sid)
                lost.pending.add(("created", sid, False))
                yield f"broker creates {sid} but the response is lost", lost, False
        elif kind == "created":
            _, sid, ok = action
            base.pending |= normalise(base.reg.created(sid, ok))
            yield f"ctl learns created({sid},{ok})", base, True
        elif kind in ("gate_allow", "gate_block"):
            _, sid, version = action
            applied = base.clone()
            apply_gate(applied, sid, kind == "gate_allow", version, versions)
            yield f"gate {kind[5:]} {sid} v{version}", applied, True
            if cfg["gate_loss"] and base.budget["fail"] > 0 and not system_only:
                lost = base.clone()
                lost.budget["fail"] -= 1
                yield f"gate update {kind[5:]} {sid} v{version} lost", lost, False
        elif kind == "broker_delete":
            sid = action[1]
            ok = base.clone()
            existed = sid in ok.broker
            ok.broker.discard(sid)
            ok.pending |= normalise(ok.reg.delete_done(sid, 204 if existed else 404))
            yield f"broker deletes {sid}", ok, True
            if base.budget["fail"] > 0 and not system_only:
                bad = base.clone()
                bad.budget["fail"] -= 1
                bad.pending |= normalise(bad.reg.delete_done(sid, 0))
                yield f"broker DELETE {sid} fails", bad, False
        elif kind == "broker_verify":
            sid = action[1]
            base.pending |= normalise(base.reg.verify_done(sid, sid in base.broker))
            yield f"read-back {sid}", base, True
        elif kind == "retry":
            sid = action[1]
            base.pending |= normalise(base.reg.retry_due(sid))
            yield f"retry {sid}", base, True
        elif kind == "reconcile_apply":
            snapshot = set(action[1])
            for sid in sorted(snapshot):
                sub = base.reg.subs.get(sid)
                if sub is not None and sub.state == PENDING:
                    base.pending |= normalise(base.reg.created(sid, True))
            base.pending |= normalise(base.reg.reconcile(snapshot))
            yield "reconcile: apply snapshot", base, True
    # --- reconciliation ---
    if cfg["two_step"]:
        # Step 1: snapshot the broker (one snapshot at a time); step 2 above.
        if not any(a[0] == "reconcile_apply" for a in world.pending):
            nxt = world.clone()
            nxt.pending.add(("reconcile_apply", tuple(sorted(nxt.broker))))
            yield "reconcile: read the broker", nxt, True
    else:
        nxt = world.clone()
        for sid in sorted(nxt.broker):
            sub = nxt.reg.subs.get(sid)
            if sub is not None and sub.state == PENDING:
                nxt.pending |= normalise(nxt.reg.created(sid, True))
        nxt.pending |= normalise(nxt.reg.reconcile(set(nxt.broker)))
        if nxt.digest() != world.digest():
            yield "reconcile", nxt, True
    if system_only:
        return
    yield from environment(world, cfg)


def environment(world, cfg):
    reg = world.reg
    if world.budget["sids"] > 0:
        index = len(reg.subs) + 1
        sid = sid_name(index)
        for subject in cfg["subjects"]:
            nxt = world.clone()
            decision, actions = nxt.reg.bind(sid, subject, ASSET, ENDPOINT, token=sid)
            nxt.budget["sids"] -= 1
            if decision["ok"]:
                nxt.pending |= normalise(actions)
                nxt.pending.add(("create", sid))
            yield (f"{subject} subscribes {sid} "
                   f"({'ok' if decision['ok'] else decision['reason']})"), nxt, False
    if world.budget["trigger"] > 0:
        subject = cfg["subjects"][0]
        nxt = world.clone()
        nxt.budget["trigger"] -= 1
        target = next((s for s in sorted(nxt.reg.subs)
                       if nxt.reg.subs[s].state == ACTIVE and nxt.reg.subs[s].owner == subject),
                      None)
        nxt.pending |= normalise(nxt.reg.trigger(subject, ASSET, "violation", sid=target))
        yield f"usage violation of {subject}", nxt, False
        nxt = world.clone()
        nxt.budget["trigger"] -= 1
        nxt.pending |= normalise(nxt.reg.revoke_grant(subject, ASSET))
        yield f"provider withdraws {subject}'s grant", nxt, False
    if world.budget["orphan"] > 0:
        nxt = world.clone()
        nxt.budget["orphan"] -= 1
        nxt.broker.add(ORPHAN)
        yield "insider inserts a subscription at the broker", nxt, False
    if world.budget["owner_delete"] > 0:
        for sid in sorted(reg.subs):
            sub = reg.subs[sid]
            if sub.state == ACTIVE:
                nxt = world.clone()
                nxt.budget["owner_delete"] -= 1
                _, actions = nxt.reg.owner_delete(sid, sub.owner)
                nxt.pending |= normalise(actions)
                yield f"owner deletes {sid}", nxt, False
    if world.budget["crash"] > 0:
        nxt = world.clone()
        nxt.budget["crash"] -= 1
        nxt.pending = {a for a in nxt.pending if a[0] not in CTL_ACTIONS}
        nxt.pending |= normalise(nxt.reg.recover())
        yield "control plane crashes and restarts", nxt, False
    if world.budget["gate_crash"] > 0 and reg.modes.get("gate"):
        nxt = world.clone()
        nxt.budget["gate_crash"] -= 1
        # The restarted gate knows nothing, then re-synchronises from the
        # control plane (ctl.gate_entry): allowed iff live and not doomed.
        nxt.gate = {sid: (live(sub), sub.gver) for sid, sub in nxt.reg.subs.items()}
        yield "gate crashes and re-synchronises", nxt, False


def deliverable(world, sid):
    if sid not in world.broker:
        return False
    if world.reg.modes.get("gate"):
        entry = world.gate.get(sid)
        return bool(entry and entry[0])
    return True


def violations(world):
    reg, found = world.reg, []
    gate_mode = bool(reg.modes.get("gate"))
    authorised = gamma(reg)
    pending_on = {}
    for action in world.pending:
        if len(action) > 1 and isinstance(action[1], str):
            pending_on.setdefault(action[1], []).append(action)
    for sid, sub in reg.subs.items():
        mine = pending_on.get(sid, [])
        entry = world.gate.get(sid)
        outside = (sub.owner, sub.asset) not in authorised
        if sub.state == REVOKED and sid in world.broker:
            found.append(f"P1 {sid} recorded REVOKED but present at the broker")
        if gate_mode and not live(sub):
            latest_pending = any(a[0] == "gate_block" for a in mine)
            if not latest_pending and entry is not None and entry[0]:
                found.append(f"P2 {sid} in {sub.state} but allowed at the gate")
        if gate_mode and entry is not None and entry[0] and (not live(sub) or outside):
            if not any(a[0] == "gate_block" and a[2] > entry[1] for a in mine):
                found.append(f"P2G {sid} ({sub.state}) allowed at the gate outside Gamma, "
                             f"no newer block pending")
        if (sub.owner, sub.asset) in reg.blocks:
            if sub.state == ACTIVE or (sub.state == PENDING and sub.trigger is None):
                found.append(f"P3 {sid} {sub.state} although ({sub.owner},{sub.asset}) is blocked")
        if gate_mode and live(sub) and not outside and not any(
                a[0] in ("gate_allow", "gate_block") for a in mine):
            if entry is None or not entry[0]:
                found.append(f"P6 {sid} live and authorised but shut at the gate")
    for sid in world.broker:
        sub = reg.subs.get(sid)
        if sub is None:
            if gate_mode and deliverable(world, sid):
                found.append(f"P4 orphan {sid} allowed at the gate")
            continue
        if deliverable(world, sid):
            unauthorised = not live(sub) or (sub.owner, sub.asset) not in authorised
            accounted = any(a[0] in REMOVING for a in pending_on.get(sid, []))
            # PENDING and ABORTED subscriptions present at the broker are
            # closed by reconciliation (always enabled), the others need an
            # action of their own.
            if unauthorised and not accounted and sub.state not in (PENDING, ABORTED):
                found.append(f"P5 {sid} ({sub.state}) deliverable, unauthorised, nothing pending")
    return found


def quiescent_safe(world):
    if any(a[0] not in ("create", "reconcile_apply") for a in world.pending):
        return False
    reg = world.reg
    authorised = gamma(reg)
    for sid, sub in reg.subs.items():
        if sub.state in (REVOKING, CLOSING):
            return False
        if deliverable(world, sid) and (not live(sub) or (sub.owner, sub.asset) not in authorised):
            return False
    for sid in world.broker:
        if sid not in reg.subs and deliverable(world, sid) \
                and reg.modes.get("binding") == "required":
            return False
    return True


def explore(modes, budgets, subjects=("a",), versions=True, gate_loss=False, two_step=False,
            limit=60_000_000, order="bfs"):
    """Enumerate the reachable states. ``order="bfs"`` gives shortest
    counterexamples; ``order="dfs"`` keeps only the current path in memory
    (for large budgets), with valid but not necessarily shortest traces."""
    cfg = {"versions": versions, "gate_loss": gate_loss, "subjects": list(subjects),
           "two_step": two_step}
    start = initial(modes, subjects, budgets)
    seen = {start.digest(): 0}
    parent = [None]                      # index -> (parent index, label)
    good = bytearray([1 if quiescent_safe(start) else 0])
    src, dst = array("I"), array("I")    # successful system edges (for L1)
    queue = deque([(0, start)])
    pop = queue.popleft if order == "bfs" else queue.pop
    first = {}                           # property -> (state index, message); BFS: shortest
    edges = 0
    started = time.time()
    while queue:
        index, world = pop()
        for problem in violations(world):
            first.setdefault(problem.split()[0], (index, problem))
        for label, nxt, success in successors(world, cfg):
            edges += 1
            digest = nxt.digest()
            target = seen.get(digest)
            if target is None:
                target = len(parent)
                seen[digest] = target
                parent.append((index, LABELS.setdefault(label, label)))
                good.append(1 if quiescent_safe(nxt) else 0)
                queue.append((target, nxt))
                if len(parent) > limit:
                    raise RuntimeError("state limit reached")
                if len(parent) % 2_000_000 == 0:
                    print(f"      ... {len(parent)} states, queue {len(queue)}, "
                          f"{time.time() - started:.0f}s", file=sys.stderr, flush=True)
            if success and _is_system(label):
                src.append(index)
                dst.append(target)
    states = len(parent)
    # L1: backward reachability over successful system steps to quiescent states.
    reverse = {}
    for s, d in zip(src, dst):
        reverse.setdefault(d, []).append(s)
    frontier = deque(i for i in range(states) if good[i])
    while frontier:
        node = frontier.popleft()
        for s in reverse.get(node, ()):
            if not good[s]:
                good[s] = 1
                frontier.append(s)
    stuck = [i for i in range(states) if not good[i]]
    return {
        "states": states, "edges": edges, "seconds": round(time.time() - started, 2),
        "safety_violations": {code: {"message": msg, "trace": _trace(parent, i)}
                              for code, (i, msg) in sorted(first.items())},
        "safety_ok": not first,
        "l1_ok": not stuck,
        "l1_stuck_states": len(stuck),
        "l1_counterexample": _trace(parent, stuck[0]) if stuck else None,
    }


def _is_system(label):
    environment = ("subscribes", "usage violation", "provider withdraws", "insider",
                   "owner deletes", "crashes", "fails", "refuses", "lost")
    return not any(e in label for e in environment)


def _trace(parent, index):
    steps = []
    while parent[index] is not None:
        index, label = parent[index]
        steps.append(label)
    return list(reversed(steps))


FULL = {"gate": True, "revocation": "confirmed", "usage_control": True, "binding": "required",
        "scope": "subject_asset", "block_resubscribe": True, "max_subs": 8}
CONFIGS = [
    # name, modes, options
    ("full (gate + confirmed, subject x asset)", FULL, {}),
    ("broker only (confirmed, no gate)", dict(FULL, gate=False), {}),
    ("gate only", dict(FULL, revocation="gate_only"), {}),
    ("legacy (version 1 behaviour)", {"gate": False, "revocation": "legacy", "usage_control": True,
                                      "binding": "optional", "scope": "id",
                                      "block_resubscribe": False}, {}),
    ("full, gate updates WITHOUT versions", FULL, {"versions": False}),
    ("gate only, gate updates can be lost (v2.0 executor)", dict(FULL, revocation="gate_only"),
     {"gate_loss": True}),
    ("full, gate updates can be lost (v2.0 executor)", FULL, {"gate_loss": True}),
    ("full, two subjects", FULL, {"subjects": ("a", "b"), "small": True}),
    ("full, reconciliation read then applied later", FULL, {"two_step": True, "small": True}),
    ("broker only, reconciliation read then applied later", dict(FULL, gate=False),
     {"two_step": True, "small": True}),
]
#: Budget profiles. Each profile is explored exhaustively for every
#: configuration; together they cover each kind of fault in combination with
#: broker failures and with the triggers. "all" combines every fault kind and is
#: explored depth-first for the main configurations (larger state space).
BASE = {"sids": 2, "trigger": 1, "fail": 0, "orphan": 0, "crash": 0, "owner_delete": 0,
        "gate_crash": 0}
PROFILES = {
    "failures": dict(BASE, fail=2),
    "crash": dict(BASE, fail=1, crash=1),
    "gate crash": dict(BASE, fail=1, gate_crash=1),
    "insider + owner": dict(BASE, fail=1, orphan=1, owner_delete=1),
    "all": dict(BASE, fail=1, orphan=1, owner_delete=1, crash=1, gate_crash=1),
}
SMALL_PROFILES = ("failures", "crash", "insider + owner")
BIG_CONFIGS = ("full (gate + confirmed, subject x asset)", "broker only (confirmed, no gate)",
               "gate only")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=None)
    parser.add_argument("--only", default=None, help="substring of the configurations to run")
    parser.add_argument("--profiles", default=None, help="comma-separated profile names")
    parser.add_argument("--no-big", action="store_true", help="skip the 'all' profile")
    parser.add_argument("--merge", nargs="+", default=None,
                        help="merge partial reports into --out and exit")
    args = parser.parse_args()
    if args.merge:
        merged = {"profiles": PROFILES, "asset": ASSET, "results": {}}
        for path in args.merge:
            with open(path, encoding="utf-8") as handle:
                merged["results"].update(json.load(handle).get("results", {}))
        expected = []
        for name, _, options in CONFIGS:
            for profile in (SMALL_PROFILES if options.get("small") else tuple(PROFILES)):
                if profile == "all" and name not in BIG_CONFIGS:
                    continue
                expected.append(f"{name} [{profile}]")
        merged["missing"] = [label for label in expected if label not in merged["results"]]
        merged["complete"] = not merged["missing"]
        if merged["missing"]:
            print("MISSING:", "; ".join(merged["missing"]), file=sys.stderr)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(merged, handle, indent=1)
        print(f"merged {len(merged['results'])} results into {args.out}")
        return
    report = {"profiles": PROFILES, "asset": ASSET, "results": {}}
    if args.out and os.path.exists(args.out):
        with open(args.out, encoding="utf-8") as handle:
            report["results"] = json.load(handle).get("results", {})   # resumable
    for name, modes, options in CONFIGS:
        if args.only and args.only not in name:
            continue
        subjects = options.get("subjects", ("a",))
        profiles = SMALL_PROFILES if options.get("small") else tuple(PROFILES)
        if args.profiles:
            profiles = [p for p in profiles if p in args.profiles.split(",")]
        for profile in profiles:
            if profile == "all" and (args.no_big or name not in BIG_CONFIGS):
                continue
            label = f"{name} [{profile}]"
            if label in report["results"]:
                continue
            result = explore(modes, PROFILES[profile], subjects=subjects,
                             versions=options.get("versions", True),
                             gate_loss=options.get("gate_loss", False),
                             two_step=options.get("two_step", False),
                             order="dfs" if profile == "all" else "bfs")
            result.update(configuration=name, profile=profile, subjects=list(subjects),
                          budgets=PROFILES[profile], modes=modes,
                          options={k: v for k, v in options.items() if k != "subjects"})
            report["results"][label] = result
            print(f"{label:75s} states={result['states']:9d} "
                  f"safety={'OK' if result['safety_ok'] else 'VIOLATED'} "
                  f"L1={'OK' if result['l1_ok'] else 'VIOLATED'} ({result['seconds']}s)", flush=True)
            for code, v in result["safety_violations"].items():
                print(f"    {v['message']}", flush=True)
                print("      trace:", " -> ".join(v["trace"]), flush=True)
            if not result["l1_ok"]:
                print(f"    L1: {result['l1_stuck_states']} states cannot recover; e.g.",
                      " -> ".join(result["l1_counterexample"]), flush=True)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as handle:
                    json.dump(report, handle, indent=1)


if __name__ == "__main__":
    main()
