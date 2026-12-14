"""
Control plane of the security architecture (version 2).

One service hosting the policy-side components of the plane, all off the data
path:

* PAP  -- policy store: ODRL usage policies, grants (subject, asset) -> policy,
          registered consumer endpoints; the administrator's API;
* PTP  -- compiles a policy and partitions it by observability
          (:func:`security.usage.ptp.partition`);
* uPDP -- evaluates the *attested* part of a policy over consumer traces, and
          the liveness rule that turns silence into a violation;
* registry -- the subscription state machine (:mod:`security.control.registry`);
* PxP  -- executes the registry's actions: gate block/allow (retried until the
          gate acknowledges them), broker DELETE with retries and read-back
          verification; and a reconciliation sweep that compares the broker's
          subscriptions with the registry.

State is persisted in SQLite so that a crash during a revocation resumes it.
Every route except ``/health`` requires the plane key (version 2.1; version 2.0
left them open on the consumer-facing network).

All timestamps are ``time.time()``: every component runs on one host and reads
the same clock, inside containers included.
"""
import collections
import heapq
import itertools
import json
import logging
import os
import sqlite3
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from config.config import (CTL_DB_PATH, CTL_PORT, DEFAULT_MODES, GATE_RETRY_BASE,
                           GATE_RETRY_MAX, LIVENESS_INTERVAL, NEP_NOTIFY_BASE, NEP_URL,
                           ORION_URL, PEP_URL, RECONCILE_INTERVAL, REVOKE_RETRY_BASE,
                           REVOKE_RETRY_MAX)
from security.control.registry import ACTIVE, LIVE_STATES, PENDING, Registry
from security.service import (HttpClient, JsonRequestHandler, key_ok, new_capability,
                              plane_headers, serve_forever)
from security.usage import ptp

logger = logging.getLogger("ctl")

# Broker calls may go through a fault-injection proxy (toxiproxy) in some runs.
BROKER_URL = os.environ.get("ZTDT_CTL_ORION_URL", ORION_URL)
# Gate administration through the fault-injection proxy (mode "gate_via_proxy"),
# used only by the experiment that cuts the control plane -> gate link.
NEP_PROXY_URL = os.environ.get("ZTDT_CTL_NEP_PROXY_URL", NEP_URL)


def _iso(moment):
    """NGSI-LD DateTime (UTC, milliseconds)."""
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(moment)) + f".{int(moment % 1 * 1000):03d}Z"


class Store:
    """SQLite persistence of the registry, the policies and the audit log."""

    def __init__(self, path):
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS subs (sid TEXT PRIMARY KEY, v TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, v TEXT)")
        self.lock = threading.Lock()

    def save_sub(self, sub):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO subs VALUES (?, ?)",
                            (sub.sid, json.dumps(sub.to_dict())))

    def save_kv(self, key, value):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (key, json.dumps(value)))

    def load(self):
        with self.lock:
            kv = {k: json.loads(v) for k, v in self.db.execute("SELECT k, v FROM kv")}
            subs = [json.loads(v) for (v,) in self.db.execute("SELECT v FROM subs")]
        return kv, subs

    def append_event(self, event):
        with self.lock:
            self.db.execute("INSERT INTO events (v) VALUES (?)", (json.dumps(event),))

    def clear(self):
        with self.lock:
            for table in ("kv", "subs", "events"):
                self.db.execute(f"DELETE FROM {table}")


class ControlPlane:
    """Glue between the registry (decisions) and the outside world (actions)."""

    def __init__(self, db_path=CTL_DB_PATH):
        self.lock = threading.RLock()
        self.registry = Registry(DEFAULT_MODES, REVOKE_RETRY_BASE, REVOKE_RETRY_MAX)
        self.policies = {}          # uid -> ODRL document
        self.trace_policies = {}    # sid -> CompiledPolicy (attested part)
        self.last_trace = {}        # sid -> time of the last trace (liveness)
        self.timers = []            # heap of (due, seq, kind, argument)
        self.timer_seq = itertools.count()
        self.events = []
        self.store = Store(db_path)
        # Accept is explicit: Orion-LD defaults it, Scorpio answers 406 without
        # it (found by the portability check, version 2.1.1).
        self.broker = HttpClient(timeout=3.0, headers={"Accept": "application/json"})
        self.peers = HttpClient(timeout=3.0, headers=plane_headers())
        # Latest unacknowledged gate update per subscription: sid ->
        # [kind, version, payload, attempts]. Retried until acknowledged; a
        # newer version supersedes an older one.
        self.gate_outbox = {}
        self.outbox_lock = threading.Lock()
        self.poll_history = {}      # (subject, asset) -> deque of (t, delivered total)
        self.poll_rules = {}        # sid -> rules decided from the broker counter
        self.pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="pxp")
        self.timer_cv = threading.Condition()
        self._restore()

    # ------------------------------------------------------------ persistence
    def _restore(self):
        kv, subs = self.store.load()
        if not kv and not subs:
            return
        data = kv.get("registry", {})
        data["subs"] = subs
        self.registry.load_dict(data)
        self.registry.modes.update(kv.get("modes", {}))
        self.policies = kv.get("policies", {})
        for sub in self.registry.subs.values():
            if sub.state == ACTIVE and sub.policy in self.policies:
                self._install_trace_policy(sub)
        for (subject, asset), (_, until) in self.registry.granted.items():
            if until is not None:
                self._schedule(until, "expire_grant", (subject, asset))
        actions = self.registry.recover()
        self._log({"kind": "recover", "t": time.time(), "subs": len(subs),
                   "reissued": sum(1 for a in actions if a[0] == "broker_delete")})
        self._execute(actions)

    def _persist_meta(self):
        meta = self.registry.to_dict()
        meta.pop("subs")
        self.store.save_kv("registry", meta)
        self.store.save_kv("modes", self.registry.modes)
        self.store.save_kv("policies", self.policies)

    def _persist_subs(self, sids):
        for sid in set(sids):
            sub = self.registry.subs.get(sid)
            if sub is not None:
                self.store.save_sub(sub)

    # ---------------------------------------------------------------- actions
    def _log(self, event):
        self.events.append(event)
        self.store.append_event(event)

    def _execute(self, actions):
        """Carry out registry actions. Gate actions run synchronously, first:
        they are what stops delivery; broker actions run on the PxP pool."""
        touched = []
        for action in actions:
            kind = action[0]
            if kind == "event":
                self._log(action[1])
                if action[1].get("sid"):
                    touched.append(action[1]["sid"])
            elif kind == "gate_allow":
                _, sid, owner, asset, policy, version = action
                self._gate_allow(sid, owner, asset, policy, version)
                touched.append(sid)
            elif kind == "gate_block":
                self._gate_block(action[1], action[2])
                touched.append(action[1])
            elif kind == "broker_delete":
                touched.append(action[1])
                self.pool.submit(self._broker_delete, action[1])
            elif kind == "broker_verify":
                self.pool.submit(self._broker_verify, action[1])
            elif kind == "retry":
                self._schedule(time.time() + action[2], "retry", action[1])
            elif kind == "invalidate":
                self.pool.submit(self._invalidate, action[1], action[2])
        return touched

    def _apply(self, method, *args, **kwargs):
        """Run one registry transition atomically, persist, then act."""
        with self.lock:
            result = getattr(self.registry, method)(*args, **kwargs)
            if isinstance(result, tuple):
                decision, actions = result
            else:
                decision, actions = None, result
            sids = [a[1] for a in actions if a[0] in ("gate_allow", "gate_block",
                                                       "broker_delete", "retry")]
            sids += [a[1]["sid"] for a in actions if a[0] == "event" and a[1].get("sid")]
            if args and isinstance(args[0], str) and args[0] in self.registry.subs:
                sids.append(args[0])
            self._persist_subs(sids)
            if method in ("grant", "revoke_grant", "reinstate", "trigger", "register_endpoint"):
                self._persist_meta()
        self._execute(actions)
        return decision, actions

    def gate_entry(self, sub):
        """What the gate must know about one subscription (allow or resync)."""
        rules = []
        if sub.policy in self.policies and self.registry.modes.get("usage_control", True):
            rules, _, _ = ptp.partition(self.policies[sub.policy], gate_available=True)
        return {"sid": sub.sid, "token": sub.token, "owner": sub.owner, "asset": sub.asset,
                "endpoint": sub.endpoint, "rules": rules, "v": sub.gver,
                "since": self.registry.grant_time(sub.owner, sub.asset) or sub.times.get("bind"),
                "quota": self.registry.modes.get("quota", "withhold"),
                "allowed": sub.state in LIVE_STATES and sub.trigger is None}

    def _gate_allow(self, sid, owner, asset, policy, version):
        sub = self.registry.subs.get(sid)
        payload = self.gate_entry(sub)
        payload["v"] = version
        self._gate_send(sid, "allow", version, payload)

    def _gate_block(self, sid, version):
        self._gate_send(sid, "block", version, {"sid": sid, "reason": "revoked", "v": version})

    def _gate_send(self, sid, kind, version, payload):
        """Send a gate update; on failure keep it in the outbox and retry with
        back-off until the gate acknowledges it (version 2.0 sent it once: a
        lost block left a gated-only stream running while recorded as stopped)."""
        with self.outbox_lock:
            current = self.gate_outbox.get(sid)
            if current is not None and current[1] > version:
                return                      # superseded by a newer update
            attempts = current[3] if current is not None and current[1] == version else 0
            self.gate_outbox[sid] = [kind, version, payload, attempts]
        t_send = time.time()
        gate = NEP_PROXY_URL if self.registry.modes.get("gate_via_proxy") else NEP_URL
        status, body, _ = self.peers.json("POST", f"{gate}/admin/{kind}", payload)
        if status == 200 and isinstance(body, dict):
            with self.outbox_lock:
                current = self.gate_outbox.get(sid)
                if current is not None and current[1] <= version:
                    del self.gate_outbox[sid]
            if kind == "block":
                self._log({"kind": "gate_block", "sid": sid, "t_send": t_send, "status": status,
                           "t_commit": body.get("t_commit"), "stale": body.get("stale", False),
                           "attempt": attempts, "t": time.time()})
            return
        with self.outbox_lock:
            current = self.gate_outbox.get(sid)
            if current is None or current[1] != version:
                return
            current[3] += 1
            delay = min(GATE_RETRY_MAX, GATE_RETRY_BASE * (2 ** (current[3] - 1)))
        self._log({"kind": "gate_error", "op": kind, "sid": sid, "status": status,
                   "attempt": attempts, "t": time.time()})
        if not self.registry.modes.get("gate_retry", True):
            # Ablation (version-2.0 executor): a failed gate update is dropped.
            with self.outbox_lock:
                self.gate_outbox.pop(sid, None)
            return
        self._schedule(time.time() + delay, "gate_retry", sid)

    def _gate_retry(self, sid):
        with self.outbox_lock:
            current = self.gate_outbox.get(sid)
            if current is None:
                return
            kind, version, payload, _ = current
        self._gate_send(sid, kind, version, payload)

    def _broker_delete(self, sid):
        t_send = time.time()
        status, _, _ = self.broker.request(
            "DELETE", f"{BROKER_URL}/ngsi-ld/v1/subscriptions/{urllib.parse.quote(sid, safe=':')}", timeout=2.0)
        t_ack = time.time()
        self._log({"kind": "broker_delete", "sid": sid, "status": status,
                   "t_send": t_send, "t": t_ack})
        self._apply("delete_done", sid, status, now=t_ack)

    def _broker_verify(self, sid):
        status, _, _ = self.broker.request(
            "GET", f"{BROKER_URL}/ngsi-ld/v1/subscriptions/{urllib.parse.quote(sid, safe=':')}", timeout=2.0)
        t = time.time()
        if status == 0 or status >= 500:
            # Inconclusive read-back: treat as still present and retry.
            self._apply("verify_done", sid, True, now=t)
            return
        self._apply("verify_done", sid, status != 404, now=t)

    def _invalidate(self, subject, asset):
        # The PEP's grant cache also expires on its own (GRANT_CACHE_TTL).
        for attempt in range(5):
            status, _, _ = self.peers.json("POST", f"{PEP_URL}/admin/invalidate",
                                           {"subject": subject, "asset": asset})
            if status == 200:
                return
            time.sleep(0.05 * (2 ** attempt))

    # ----------------------------------------------------------------- timers
    def _schedule(self, due, kind, argument):
        with self.timer_cv:
            heapq.heappush(self.timers, (due, next(self.timer_seq), kind, argument))
            self.timer_cv.notify()

    def timer_loop(self):
        while True:
            with self.timer_cv:
                while not self.timers or self.timers[0][0] > time.time():
                    timeout = (self.timers[0][0] - time.time()) if self.timers else None
                    self.timer_cv.wait(timeout)
                due, _, kind, argument = heapq.heappop(self.timers)
            try:
                if kind == "retry":
                    self._apply("retry_due", argument)
                elif kind == "gate_retry":
                    self.pool.submit(self._gate_retry, argument)
                elif kind == "expire_grant":
                    subject, asset = argument
                    until = self.registry.granted.get((subject, asset), (None, None))[1]
                    if until is not None and until <= time.time() + 1e-3:
                        self._apply("trigger", subject, asset, "permission expired",
                                    now=time.time(), kind="violation")
            except Exception:  # noqa: BLE001
                logger.exception("timer %s on %s failed", kind, argument)

    def validity(self, policy_uid):
        """Validity period (s) of a policy's permission (elapsedTime), or None."""
        if policy_uid not in self.policies:
            return None
        _, _, timers = ptp.partition(self.policies[policy_uid], gate_available=True)
        return min((t["seconds"] for t in timers), default=None)

    # ------------------------------------------------------------- usage (uPDP)
    def _install_trace_policy(self, sub):
        if sub.policy not in self.policies:
            return
        _, trace_policy, timers = ptp.partition(
            self.policies[sub.policy], gate_available=bool(self.registry.modes.get("gate")),
            broker_counter=self.registry.modes.get("count_source") == "broker")
        self.trace_policies[sub.sid] = trace_policy
        self.last_trace[sub.sid] = time.time()
        if trace_policy.poll_rules:
            self.poll_rules[sub.sid] = trace_policy.poll_rules
            history = self.poll_history.setdefault((sub.owner, sub.asset), collections.deque())
            history.append((sub.times.get("active") or time.time(), None))
        # Validity periods are enforced per grant (expire_grant timers).

    def on_trace(self, trace):
        """Evaluate one identity-checked trace (relayed by the PEP)."""
        t_rx = time.time()
        sid = trace.get("subscription_id")
        sub = self.registry.subs.get(sid)
        if sub is None:
            return 404, {"error": "unknown_subscription"}
        if sub.owner != trace.get("subject"):
            # A consumer may only report on its own subscriptions.
            self._log({"kind": "trace_refused", "sid": sid, "subject": trace.get("subject"),
                       "t": t_rx})
            return 403, {"error": "not_owner"}
        policy = self.trace_policies.get(sid)
        self.last_trace[sid] = t_rx
        if policy is None or sub.state != ACTIVE:
            return 200, {"compliant": True, "governed": policy is not None}
        if not self.registry.modes.get("usage_control", True):
            return 200, {"compliant": True, "governed": False}
        with self.lock:   # rule state (windows) is shared by concurrent traces
            started = time.perf_counter()
            compliant, reason = policy.evaluate(trace, now=t_rx)
            updp_ms = (time.perf_counter() - started) * 1000.0
        if compliant:
            return 200, {"compliant": True, "governed": True, "updp_ms": updp_ms}
        self._log({"kind": "violation", "source": "trace", "sid": sid, "reason": reason,
                   "t_trace": trace.get("emitted_at"), "t_rx": t_rx, "updp_ms": updp_ms,
                   "t": time.time()})
        self._apply("trigger", sub.owner, sub.asset, reason, now=time.time(), sid=sid,
                    kind="violation")
        return 200, {"compliant": False, "reason": reason}

    def liveness_loop(self):
        while True:
            time.sleep(LIVENESS_INTERVAL)
            if not self.registry.modes.get("usage_control", True):
                continue
            now = time.time()
            for sid, policy in list(self.trace_policies.items()):
                sub = self.registry.subs.get(sid)
                if sub is None or sub.state != ACTIVE:
                    continue
                for rule in policy.rules:
                    if rule.operand != "event":
                        continue
                    silence = now - self.last_trace.get(sid, now)
                    if silence > float(rule.value):
                        reason = f"no trace for {silence:.2f}s, bound is {rule.value}s"
                        self._log({"kind": "violation", "source": "liveness", "sid": sid,
                                   "reason": reason, "t": now})
                        self._apply("trigger", sub.owner, sub.asset, reason, now=now,
                                    sid=sid, kind="violation")
                        break

    def on_gate_violation(self, payload):
        sid = payload.get("sid")
        sub = self.registry.subs.get(sid)
        if sub is None:
            return 404, {"error": "unknown_subscription"}
        self._log({"kind": "violation", "source": "gate", "sid": sid,
                   "reason": payload.get("reason"), "t_gate": payload.get("t"),
                   "t": time.time()})
        # Reports are re-sent by the gate until acknowledged; a repeated report
        # finds the subscription already revoking and changes nothing.
        if self.registry.modes.get("usage_control", True):
            self._apply("trigger", sub.owner, sub.asset, payload.get("reason"),
                        now=time.time(), sid=sid, kind="violation")
        return 200, {"ok": True}

    # ------------------------------------------------------- baselines (EXP-X)
    def lease_loop(self):
        """Lease baseline: renew the expiry of every authorised subscription."""
        while True:
            modes = self.registry.modes
            period = float(modes.get("renew_s", 0.5))
            time.sleep(period)
            if modes.get("revocation") != "lease":
                continue
            until = _iso(time.time() + float(modes.get("lease_s", 2.0)))
            for sid, sub in list(self.registry.subs.items()):
                if sub.state != ACTIVE:
                    continue
                quoted = urllib.parse.quote(sid, safe=":")
                status, _, _ = self.broker.json(
                    "PATCH", f"{BROKER_URL}/ngsi-ld/v1/subscriptions/{quoted}",
                    {"expiresAt": until}, timeout=1.0)
                if status not in (200, 204):
                    self._log({"kind": "renew_error", "sid": sid, "status": status,
                               "t": time.time()})

    def poll_loop(self):
        """Polling baseline: decide count constraints from the broker's
        per-subscription delivery counter (``timesSent``), without a gate."""
        while True:
            time.sleep(float(self.registry.modes.get("poll_s", 0.25)))
            if self.registry.modes.get("count_source") != "broker":
                continue
            grants = collections.defaultdict(list)
            for sid in list(self.poll_rules):
                sub = self.registry.subs.get(sid)
                if sub is not None and sub.state == ACTIVE:
                    grants[(sub.owner, sub.asset)].append(sid)
            for grant, sids in grants.items():
                total, ok = 0, True
                for sid in sids:
                    quoted = urllib.parse.quote(sid, safe=":")
                    status, body, _ = self.broker.json(
                        "GET", f"{BROKER_URL}/ngsi-ld/v1/subscriptions/{quoted}", timeout=1.0)
                    if status != 200 or not isinstance(body, dict):
                        ok = False
                        break
                    total += int((body.get("notification") or {}).get("timesSent") or 0)
                if not ok:
                    continue
                now = time.time()
                history = self.poll_history.setdefault(grant, collections.deque())
                history.append((now, total))
                for rule in self.poll_rules[sids[0]]:
                    horizon = now - rule["window"] if rule["window"] else float("-inf")
                    base = 0
                    for t, value in history:
                        if t <= horizon:
                            base = value or 0
                        else:
                            break
                    while len(history) > 2 and history[1][0] <= horizon:
                        history.popleft()
                    if total - base > rule["max"]:
                        reason = (f"broker counter: {total - base} notifications exceed "
                                  f"{rule['max']} per {rule['window']}s")
                        self._log({"kind": "violation", "source": "poll", "sid": sids[0],
                                   "reason": reason, "t": now})
                        self._apply("trigger", grant[0], grant[1], reason, now=now,
                                    sid=sids[0], kind="violation")
                        break

    # ------------------------------------------------------------ reconciliation
    def reconcile_once(self):
        ids, failed, offset = [], [], 0
        while True:
            status, body, _ = self.broker.json(
                "GET", f"{BROKER_URL}/ngsi-ld/v1/subscriptions?limit=1000&offset={offset}",
                timeout=5.0)
            if status != 200 or not isinstance(body, list):
                return None
            ids.extend(s.get("id") for s in body if s.get("id"))
            failed.extend(s.get("id") for s in body
                          if (s.get("notification") or {}).get("status") == "failed")
            if len(body) < 1000:
                break
            offset += 1000
        # Orion-LD stops notifying a subscription whose notification failed (its
        # status becomes "failed") and does not resume by itself (observed with
        # 1.13.0-PRE-1885, results/incidents I4). A live subscription the registry
        # holds as ACTIVE is re-armed; if its endpoint is still down the broker
        # simply fails again.
        if self.registry.modes.get("rearm", True):
            for sid in failed:
                sub = self.registry.subs.get(sid)
                if sub is not None and sub.state == ACTIVE:
                    status, _, _ = self.broker.json(
                        "PATCH", f"{BROKER_URL}/ngsi-ld/v1/subscriptions/{urllib.parse.quote(sid, safe=':')}",
                        {"isActive": True}, timeout=3.0)
                    self._log({"kind": "rearm", "sid": sid, "status": status, "t": time.time()})
        # Subscriptions created through the PEP but whose creation is still in
        # flight are PENDING; a PENDING subscription present at the broker is
        # treated as created.
        with self.lock:
            pending = [sid for sid in ids
                       if sid in self.registry.subs and self.registry.subs[sid].state == PENDING
                       and time.time() - self.registry.subs[sid].times.get("bind", 0) > 2.0]
        for sid in pending:
            self._apply("created", sid, True, now=time.time())
        self._apply("reconcile", set(ids), now=time.time())
        return len(ids)

    def reconcile_loop(self):
        while True:
            time.sleep(RECONCILE_INTERVAL)
            if not self.registry.modes.get("reconcile", True):
                continue
            try:
                self.reconcile_once()
            except Exception:  # noqa: BLE001
                logger.exception("reconciliation failed")

    # ------------------------------------------------------------------ admin
    def reset(self, modes=None):
        with self.lock:
            self.registry = Registry(DEFAULT_MODES, REVOKE_RETRY_BASE, REVOKE_RETRY_MAX)
            if modes:
                self.registry.modes.update(modes)
            self.policies = {}
            self.trace_policies = {}
            self.last_trace = {}
            self.events = []
            self.poll_history = {}
            self.poll_rules = {}
            self.store.clear()
        with self.timer_cv:
            self.timers = []
        with self.outbox_lock:
            self.gate_outbox = {}


PLANE = None


class ControlHandler(JsonRequestHandler):

    def handle_request(self, method, path, body, headers):
        route = path.split("?")[0]
        query = dict(urllib.parse.parse_qsl(path.split("?", 1)[1])) if "?" in path else {}
        payload = {}
        if method in ("POST", "PUT", "PATCH") and body:
            try:
                payload = json.loads(body)
            except ValueError:
                return 400, {"error": "invalid_json"}
        reg = PLANE.registry

        if route == "/health":
            return 200, {"status": "up"}
        if not key_ok(headers):
            # Plane-internal and administrator routes: authenticated callers only
            # (PEP, gate, administrator). Version 2.0 accepted any caller.
            return 401, {"error": "plane_key_required"}

        # ---- PEP-facing ---------------------------------------------------
        if route == "/bind" and method == "POST":
            sid = payload["sid"]
            token = new_capability()
            decision, _ = PLANE._apply("bind", sid, payload["subject"], payload["asset"],
                                       payload["endpoint"], now=time.time(), token=token)
            if decision["ok"]:
                decision["notify_uri"] = (f"{NEP_NOTIFY_BASE}/{token}" if reg.modes.get("gate")
                                          else payload["endpoint"])
                if reg.modes.get("revocation") == "lease":
                    decision["expires_at"] = _iso(time.time() + float(reg.modes.get("lease_s", 2.0)))
            return 200, decision
        if route == "/created" and method == "POST":
            sid = payload["sid"]
            PLANE._apply("created", sid, bool(payload.get("ok")), now=time.time())
            sub = reg.subs.get(sid)
            if sub is not None and sub.state == ACTIVE:
                PLANE._install_trace_policy(sub)
            return 200, {"state": sub.state if sub else None}
        if route == "/owner" and method == "GET":
            sub = reg.subs.get(query.get("sid", ""))
            return 200, {"owner": sub.owner if sub else None,
                         "state": sub.state if sub else None}
        if route == "/owned" and method == "GET":
            return 200, {"sids": reg.owned(query.get("subject", ""))}
        if route == "/authz" and method == "GET":
            subject, asset = query.get("subject", ""), query.get("asset", "")
            return 200, {"grant": reg.has_grant(subject, asset),
                         "blocked": reg.is_blocked(subject, asset)}
        if route == "/owner_delete" and method == "POST":
            decision, _ = PLANE._apply("owner_delete", payload["sid"], payload["subject"],
                                       now=time.time())
            return 200, decision
        if route == "/traces" and method == "POST":
            return PLANE.on_trace(payload)
        if route == "/trust_collapse" and method == "POST":
            subject = payload["subject"]
            # Every asset the subject holds a grant on, not only those it has
            # subscriptions on (version 2.0).
            assets = ({s.asset for s in reg.subs.values() if s.owner == subject}
                      | {a for (s, a) in reg.grants if s == subject})
            for asset in sorted(assets):
                PLANE._apply("trigger", subject, asset, "trust_collapse", now=time.time(),
                             kind="trust")
            return 200, {"assets": sorted(assets)}

        # ---- gate-facing --------------------------------------------------
        if route == "/gate/violation" and method == "POST":
            return PLANE.on_gate_violation(payload)
        if route == "/gate/started" and method == "POST":
            # A (re)started gate has synchronised: re-arm what failed meanwhile.
            threading.Thread(target=PLANE.reconcile_once, daemon=True).start()
            return 200, {"ok": True}
        if route == "/gate/state" and method == "GET":
            with PLANE.lock:
                entries = [PLANE.gate_entry(sub) for sub in reg.subs.values()
                           if reg.modes.get("gate")]
            return 200, {"entries": entries}

        # ---- administrator (PAP) ------------------------------------------
        if route == "/admin/policy" and method == "POST":
            try:
                ptp.translate(payload["document"])
            except ValueError as error:
                return 400, {"error": str(error)}
            with PLANE.lock:
                PLANE.policies[payload["uid"]] = payload["document"]
                PLANE._persist_meta()
            return 201, {"uid": payload["uid"]}
        if route == "/admin/grant" and method == "POST":
            now = time.time()
            validity = PLANE.validity(payload.get("policy"))
            PLANE._apply("grant", payload["subject"], payload["asset"], payload.get("policy"),
                         now=now, validity=validity)
            if validity:
                PLANE._schedule(now + validity, "expire_grant",
                                (payload["subject"], payload["asset"]))
            return 200, {"ok": True, "valid_until": now + validity if validity else None}
        if route == "/admin/endpoint" and method == "POST":
            decision, _ = PLANE._apply("register_endpoint", payload["subject"], payload["prefix"])
            return (200, decision) if decision["ok"] else (400, decision)
        if route == "/admin/revoke_grant" and method == "POST":
            t_rx = time.time()
            PLANE._log({"kind": "policy_change", "subject": payload["subject"],
                        "asset": payload["asset"], "t_cmd": payload.get("t_cmd"), "t": t_rx})
            PLANE._apply("revoke_grant", payload["subject"], payload["asset"], now=t_rx)
            return 200, {"ok": True, "t_rx": t_rx}
        if route == "/admin/reinstate" and method == "POST":
            PLANE._apply("reinstate", payload["subject"], payload["asset"])
            return 200, {"ok": True}
        if route == "/admin/trigger" and method == "POST":
            PLANE._apply("trigger", payload["subject"], payload["asset"],
                         payload.get("reason", "manual"), now=time.time(),
                         sid=payload.get("sid"), kind=payload.get("kind", "violation"))
            return 200, {"ok": True}
        if route == "/admin/config" and method == "POST":
            with PLANE.lock:
                reg.modes.update(payload)
                PLANE._persist_meta()
            return 200, {"modes": reg.modes}
        if route == "/admin/reset" and method == "POST":
            PLANE.reset(payload.get("modes"))
            return 200, {"ok": True, "modes": PLANE.registry.modes}
        if route == "/admin/reconcile" and method == "POST":
            return 200, {"broker_subscriptions": PLANE.reconcile_once()}
        if route == "/admin/events" and method == "GET":
            since = int(query.get("since", 0))
            return 200, {"events": PLANE.events[since:], "next": len(PLANE.events)}
        if route == "/admin/state" and method == "GET":
            with PLANE.lock:
                return 200, reg.to_dict()
        return 404, {"error": "not_found"}


def main():
    global PLANE  # noqa: PLW0603
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s ctl | %(message)s")
    PLANE = ControlPlane()
    for loop in (PLANE.timer_loop, PLANE.liveness_loop, PLANE.reconcile_loop,
                 PLANE.lease_loop, PLANE.poll_loop):
        threading.Thread(target=loop, daemon=True).start()
    serve_forever(ControlHandler, CTL_PORT)


if __name__ == "__main__":
    main()
