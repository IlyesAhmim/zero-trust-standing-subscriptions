"""
Notification Enforcement Point (NEP): a provider-side gate on the notification path.

In NGSI-LD the broker pushes notifications to an endpoint named in the
subscription. When the gate is enabled, the PEP rewrites that endpoint to
``/n/<capability>`` on this service, where ``<capability>`` is a random 128-bit
token the control plane issued for that subscription and the control plane
records the consumer's real endpoint; the broker therefore delivers every
notification to the gate, which decides, per notification, whether it may
leave the provider.

Why it bounds exposure deterministically
    The gate acknowledges each notification to the broker at once and queues
    it. Forwarding workers take notifications from the queue; at most ``k``
    (``ZTDT_NEP_SID_CAP``) notifications of one subscription are processed at a
    time. Processing a notification means: read the authorisation state of the
    subscription under the state lock (the *check*), then send it once. A block
    commits under the same lock. Every POST the gate sends is preceded by its
    own check (a send that fails on a stale keep-alive connection is re-checked
    before it is sent again). Hence a notification sent after a block commits
    was checked before the commit by a worker still busy with it at the commit
    instant: at most ``k`` notifications per subscription can reach the
    consumer after the commit, whatever the arrival process and however long
    the queue; queued notifications are checked when dequeued.

    The bound holds only if the broker cannot reach consumers by another path,
    which the deployment enforces by placing the broker on an internal network
    with no route out (``deploy/docker-compose.yml``), and only for
    notifications the gate accepted: it accepts them only from the broker's
    address, under a known capability, and only if the body names the bound
    subscription and carries entities of the bound type.

Why it acknowledges before forwarding
    Orion-LD 1.12.0 terminated (fatal internal error or segmentation fault)
    under load when notification receivers answered a few milliseconds late
    (``results/incidents``). Decoupling the broker from the consumer's response
    time makes the gate a bulkhead: a slow or hostile consumer slows its own
    queue, not the broker.

What it can decide on its own
    Provider-observable usage constraints of a grant are checked before release:
    ``count`` per window over all subscriptions of the grant (version 2.0
    counted per subscription, so several subscriptions multiplied the quota),
    and the validity period, anchored to the grant. A notification that would
    exceed a count bound is withheld (``quota = withhold``; the consumer did
    nothing wrong) or the grant is blocked and revoked (``quota = revoke``). An
    expired validity blocks the grant's subscriptions locally and is reported to
    the control plane, which revokes them.

Durability (version 2.1)
    Count windows, local blocks and unacknowledged violation reports are
    appended to a journal (``ZTDT_NEP_STATE``), reloaded at start. A local block
    keeps the subscription's version, and an ``allow`` carrying a version that
    is not newer than the gate's is refused, so a control plane that re-sends
    its last ``allow`` after a restart cannot lift it. Reports are re-sent until
    the control plane acknowledges them.

Endpoints
    data port (``NEP_PORT``, broker-facing)
        ``POST /n/<capability>``    one notification (from the broker only)
        ``GET  /health``
    administration port (``NEP_ADMIN_PORT``, plane key required)
        ``POST /admin/allow``       enable a subscription (+ rules)
        ``POST /admin/block``       disable it; returns t_commit
        ``GET  /admin/log``         delivery log (``?since=<seq>``)
        ``GET  /admin/stats``
        ``POST /admin/reset``       forget everything (between runs)
"""
import collections
import json
import logging
import os
import queue
import sys
import threading
import time

from config.config import (CTL_URL, NEP_ADMIN_PORT, NEP_BROKER_ADDRS, NEP_FORWARD_SLOTS,
                           NEP_PORT, NEP_SID_CAP, NEP_STATE_PATH)
from security.service import (STALE, HttpClient, JsonRequestHandler, SharedPool, key_ok,
                              plane_headers, serve_forever, serve_in_thread)

logger = logging.getLogger("nep")

DEFAULT_CONTEXT = "https://uri.etsi.org/ngsi-ld/default-context/"


class Journal:
    """Append-only record of the gate state that must survive a restart.

    One JSON object per line: ``w`` an admission counted in a grant's window,
    ``b`` a local block, ``p`` a violation report to deliver, ``r`` a report
    acknowledged. Written without fsync: it survives a crash or restart of the
    gate process or container (page cache), not a crash of the host.
    """

    def __init__(self, path):
        self.path = path
        self.handle = None
        try:
            directory = os.path.dirname(path)
            if directory:
                os.makedirs(directory, exist_ok=True)
            self.handle = open(path, "a", encoding="utf-8")
        except OSError as error:
            logger.warning("gate journal disabled (%s): %s", path, error)

    def write(self, **record):
        if self.handle is None:
            return
        self.handle.write(json.dumps(record, separators=(",", ":")) + "\n")
        self.handle.flush()

    def load(self):
        windows, blocks, reports = collections.defaultdict(list), {}, {}
        if self.handle is None or not os.path.exists(self.path):
            return windows, blocks, reports
        with open(self.path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue          # a torn last line after a crash
                kind = record.get("k")
                if kind == "w":
                    windows[(record["o"], record["a"])].append(record["t"])
                elif kind == "b":
                    blocks[record["sid"]] = (record["v"], record["r"], record["t"])
                elif kind == "p":
                    reports[record["sid"]] = record["payload"]
                elif kind == "r":
                    reports.pop(record["sid"], None)
        return windows, blocks, reports

    def size(self):
        try:
            return os.path.getsize(self.path)
        except OSError:
            return 0

    def rewrite(self, windows, blocks, reports):
        """Compact: replace the journal by the current state."""
        if self.handle is None:
            return
        temporary = self.path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            for (owner, asset), times in windows.items():
                for t in times:
                    handle.write(json.dumps({"k": "w", "o": owner, "a": asset, "t": t}) + "\n")
            for sid, (version, reason, t) in blocks.items():
                handle.write(json.dumps({"k": "b", "sid": sid, "v": version, "r": reason,
                                         "t": t}) + "\n")
            for sid, payload in reports.items():
                handle.write(json.dumps({"k": "p", "sid": sid, "payload": payload}) + "\n")
        self.handle.close()
        os.replace(temporary, self.path)
        self.handle = open(self.path, "a", encoding="utf-8")

    def clear(self):
        self.rewrite({}, {}, {})


class GateState:
    """Authorisation state of every subscription the gate knows about."""

    def __init__(self, slots, queue_size=20000):
        self.lock = threading.Lock()
        self.subs = {}          # sid -> entry (see _admin_allow)
        self.tokens = {}        # capability -> sid
        self.windows = collections.defaultdict(collections.deque)   # grant -> admissions
        self.local_blocks = {}  # sid -> (version, reason, t)
        self.reports = {}       # sid -> violation report awaiting acknowledgement
        self.queue = queue.Queue(maxsize=queue_size)
        self.slot_count = slots
        self.generation = 0
        self.busy = {}          # sid -> notifications in flight
        self.backlog = {}       # sid -> parked notifications
        self.sid_cap = NEP_SID_CAP
        self.backlog_cap = int(os.environ.get("ZTDT_NEP_BACKLOG_CAP", "1000"))
        self.synced_at = None
        self.seq = 0
        self.log = []           # delivery records
        self.log_enabled = True
        self.in_flight = 0
        self.max_in_flight = 0
        self.journal = Journal(NEP_STATE_PATH)
        self.counters = {}
        self._zero()

    def _zero(self):
        self.counters = {name: 0 for name in (
            "received", "forwarded", "dropped_blocked", "dropped_unknown", "dropped_quota",
            "dropped_rule", "dropped_mismatch", "forward_errors", "dropped_overflow",
            "parked", "dropped_backlog", "refused_source", "stale_resend", "worker_errors")}

    def start_workers(self, slots):
        """(Re)start the forwarding workers; older ones retire on their next item."""
        with self.lock:
            self.generation += 1
            self.slot_count = slots
            generation = self.generation
        for _ in range(slots):
            threading.Thread(target=_worker, args=(generation,), daemon=True).start()

    def reset(self, slots=None):
        with self.lock:
            self.subs.clear()
            self.tokens.clear()
            self.windows.clear()
            self.local_blocks.clear()
            self.reports.clear()
            self.backlog.clear()
            self.log = []
            self.seq = 0
            self.max_in_flight = 0
            self._zero()
            self.journal.clear()
        while True:
            try:
                self.queue.get_nowait()
            except queue.Empty:
                break
        if slots and slots != self.slot_count:
            self.start_workers(slots)


STATE = GateState(NEP_FORWARD_SLOTS)
CLIENT = SharedPool(timeout=5.0)
CTL = HttpClient(timeout=5.0, headers=plane_headers())


# ------------------------------------------------------------------ decisions
def _check_rules(entry, now):
    """Evaluate the provider-observable rules of the subscription's grant for
    one more notification. Called under the state lock. Returns ``(ok, reason,
    kind)``; when ``ok`` the grant's window already includes this notification
    (check-and-increment)."""
    grant = (entry["owner"], entry["asset"])
    counted = False
    for rule in entry["rules"]:
        if rule["operand"] == "count":
            counted = True
            window = STATE.windows[grant]
            if rule["window"]:
                horizon = now - rule["window"]
                while window and window[0] < horizon:
                    window.popleft()
            if len(window) + 1 > rule["max"]:
                return False, (f"count {len(window) + 1} exceeds {rule['max']} per "
                               f"{rule['window']}s for the grant"), "quota"
        elif rule["operand"] == "elapsedTime":
            if now - entry["since"] > rule["seconds"]:
                return False, f"permission expired after {rule['seconds']}s", "expiry"
    if counted:
        STATE.windows[grant].append(now)
        STATE.journal.write(k="w", o=grant[0], a=grant[1], t=now)
    return True, "", None


def _block_grant_locally(entry, reason, moment, sid):
    """Under the state lock: block every subscription of the grant at the gate,
    persistently, and queue a violation report for the control plane."""
    grant = (entry["owner"], entry["asset"])
    for other_sid, other in STATE.subs.items():
        if (other["owner"], other["asset"]) == grant and other["allowed"]:
            other["allowed"] = False
            other["block_reason"] = reason
            other["t_commit"] = moment
            STATE.local_blocks[other_sid] = (other["v"], reason, moment)
            STATE.journal.write(k="b", sid=other_sid, v=other["v"], r=reason, t=moment)
    report = {"sid": sid, "reason": reason, "t": moment}
    STATE.reports[sid] = report
    STATE.journal.write(k="p", sid=sid, payload=report)


def _body_matches(entry, document):
    """The notification names the bound subscription and carries only entities
    of the bound type (compact term or its default-context expansion)."""
    if not isinstance(document, dict) or document.get("subscriptionId") != entry["sid"]:
        return False
    accepted = (entry["asset"], DEFAULT_CONTEXT + str(entry["asset"]))
    for item in document.get("data") or []:
        kind = item.get("type") if isinstance(item, dict) else None
        if kind not in accepted:
            return False
    return True


def _admit(sid, document):
    """The per-notification check, under the state lock. Returns
    ``(decision, reason, entry, t_check, seq)``."""
    with STATE.lock:
        t_check = time.time()
        STATE.seq += 1
        seq = STATE.seq
        entry = STATE.subs.get(sid)
        reason = ""
        if entry is None:
            decision, reason = "drop_unknown", "unknown_subscription"
            STATE.counters["dropped_unknown"] += 1
        elif not entry["allowed"]:
            decision, reason = "drop_blocked", entry.get("block_reason", "blocked")
            STATE.counters["dropped_blocked"] += 1
        elif not _body_matches(entry, document):
            decision, reason = "drop_mismatch", "body does not match the bound subscription"
            STATE.counters["dropped_mismatch"] += 1
        else:
            ok, reason, kind = _check_rules(entry, t_check)
            if ok:
                decision = "forward"
            elif kind == "quota" and entry.get("quota", "withhold") == "withhold":
                decision = "drop_quota"
                STATE.counters["dropped_quota"] += 1
            else:
                decision = "drop_rule"
                STATE.counters["dropped_rule"] += 1
                _block_grant_locally(entry, reason, t_check, sid)
                _REPORTS.set()
        endpoint = entry["endpoint"] if entry else None
    return decision, reason, endpoint, t_check, seq


def _worker(generation):
    """Forwarding worker.

    Takes a notification, and processes it only if its subscription has fewer
    than ``k`` (``sid_cap``) notifications in flight; otherwise parks it in that
    subscription's backlog. A worker that finishes a notification continues
    with its subscription's backlog. A slow consumer therefore holds at most
    ``k`` workers (a bulkhead). A failure while processing one notification
    is contained: the worker survives and releases its slot.
    """
    while True:
        item = STATE.queue.get()
        if generation != STATE.generation:
            STATE.queue.put(item)
            return
        sid = item[0]
        with STATE.lock:
            if STATE.busy.get(sid, 0) >= STATE.sid_cap:
                parked = STATE.backlog.setdefault(sid, [])
                if len(parked) >= STATE.backlog_cap:
                    # A consumer that cannot keep up loses its own notifications;
                    # it cannot make the gate's memory grow without bound.
                    STATE.counters["dropped_backlog"] += 1
                else:
                    parked.append(item)
                    STATE.counters["parked"] += 1
                continue
            STATE.busy[sid] = STATE.busy.get(sid, 0) + 1
        while item is not None:
            try:
                _process(item)
            except Exception:  # noqa: BLE001 - one bad notification must not kill a worker
                logger.exception("forwarding failed for %s", sid)
                with STATE.lock:
                    STATE.counters["worker_errors"] += 1
            with STATE.lock:
                queue_of_sid = STATE.backlog.get(sid)
                if queue_of_sid:
                    item = queue_of_sid.pop(0)          # stays counted in busy[sid]
                else:
                    item = None
                    STATE.busy[sid] -= 1


def _process(item):
    """Check one notification under the state lock, then send it once."""
    sid, body, content_type, t_in = item
    try:
        document = json.loads(body)
    except (ValueError, TypeError):
        document = None
    records = []
    with STATE.lock:
        STATE.in_flight += 1
        STATE.max_in_flight = max(STATE.max_in_flight, STATE.in_flight)
    try:
        for attempt in (0, 1):
            decision, reason, endpoint, t_check, seq = _admit(sid, document)
            record = {"seq": seq, "sid": sid, "t_in": t_in, "t_check": t_check,
                      "decision": decision}
            if decision != "forward" and reason:
                record["reason"] = reason
            records.append(record)
            if decision != "forward":
                break
            status, _, _ = CLIENT.request("POST", endpoint, body, {
                "Content-Type": content_type, "X-ZTDT-Sid": sid, "X-ZTDT-Seq": str(seq),
                "X-ZTDT-Check": repr(t_check)}, fresh=attempt == 1)
            record["t_out"] = time.time()
            record["status"] = status
            if status != STALE or attempt == 1:
                break
            # Sent on a stale keep-alive connection: it may or may not have
            # arrived. Send again only after a fresh check (counted again).
            with STATE.lock:
                STATE.counters["stale_resend"] += 1
    finally:
        with STATE.lock:
            STATE.in_flight -= 1
            for record in records:
                if record["decision"] == "forward":
                    STATE.counters["forwarded"] += 1
                    if record.get("status", 0) <= 0 or record["status"] >= 400:
                        STATE.counters["forward_errors"] += 1
                if STATE.log_enabled:
                    STATE.log.append(record)


# ------------------------------------------------------------ control plane
_REPORTS = threading.Event()


def _reporter():
    """Deliver violation reports to the control plane until acknowledged."""
    delay = 0.05
    while True:
        _REPORTS.wait(timeout=1.0)
        _REPORTS.clear()
        with STATE.lock:
            pending = list(STATE.reports.items())
        failed = False
        for sid, report in pending:
            status, _, _ = CTL.json("POST", f"{CTL_URL}/gate/violation", report)
            if status in (200, 404):
                with STATE.lock:
                    if STATE.reports.get(sid) is report:
                        del STATE.reports[sid]
                        STATE.journal.write(k="r", sid=sid)
            else:
                failed = True
                logger.error("could not report violation on %s (status %s); will retry",
                             sid, status)
        if failed:
            time.sleep(delay)
            delay = min(1.0, delay * 2)
            _REPORTS.set()
        else:
            delay = 0.05


def _compactor():
    while True:
        time.sleep(5.0)
        if STATE.journal.size() > 8 * 1024 * 1024:
            with STATE.lock:
                STATE.journal.rewrite(STATE.windows, STATE.local_blocks, STATE.reports)


def _sync_from_control_plane():
    """On start, fetch the authorisation state from the control plane.

    A restarted gate knows no subscription and drops everything (fail closed).
    With the resync, delivery resumes as soon as the control plane answers;
    local blocks recorded in the journal at a version not older than the
    control plane's are kept.
    """
    while True:
        status, body, _ = CTL.json("GET", f"{CTL_URL}/gate/state")
        if status == 200 and isinstance(body, dict):
            with STATE.lock:
                for entry in body.get("entries", []):
                    current = STATE.subs.get(entry["sid"])
                    if current is not None and current.get("v", 0) > entry.get("v", 0):
                        continue
                    _install(entry, allowed=bool(entry.get("allowed")))
                STATE.synced_at = time.time()
            logger.info("synchronised %d subscriptions from the control plane",
                        len(body.get("entries", [])))
            CTL.json("POST", f"{CTL_URL}/gate/started", {})
            _REPORTS.set()
            return
        time.sleep(0.5)


def _install(payload, allowed):
    """Under the state lock: record a subscription's gate entry."""
    sid = payload["sid"]
    token = payload.get("token")
    if token:
        STATE.tokens[token] = sid
    version = int(payload.get("v", 0))
    local = STATE.local_blocks.get(sid)
    entry = {"sid": sid, "token": token, "owner": payload.get("owner"),
             "asset": payload.get("asset"), "endpoint": payload.get("endpoint"),
             "allowed": allowed, "v": version, "rules": payload.get("rules") or [],
             "since": payload.get("since") or time.time(),
             "quota": payload.get("quota", "withhold")}
    if local is not None and local[0] >= version:
        entry["allowed"] = False
        entry["block_reason"], entry["t_commit"] = local[1], local[2]
    STATE.subs[sid] = entry
    return entry


# ---------------------------------------------------------------- handlers
class GateHandler(JsonRequestHandler):
    """Broker-facing data port: notifications only."""

    def handle_request(self, method, path, body, headers):
        route = path.split("?")[0]
        if method == "POST" and route.startswith("/n/"):
            if NEP_BROKER_ADDRS and self.client_address[0] not in NEP_BROKER_ADDRS:
                with STATE.lock:
                    STATE.counters["refused_source"] += 1
                return 403, {"error": "not_the_broker"}
            return self._notify(route[3:], body, headers)
        if method == "GET" and route == "/health":
            return 200, {"status": "up"}
        return 404, {"error": "not_found"}

    def _notify(self, token, body, headers):
        t_in = time.time()
        sid = STATE.tokens.get(token)
        if sid is None:
            with STATE.lock:
                STATE.counters["dropped_unknown"] += 1
            return 200, None
        item = (sid, body, headers.get("Content-Type", "application/json"), t_in)
        try:
            STATE.queue.put_nowait(item)
            with STATE.lock:
                STATE.counters["received"] += 1
        except queue.Full:
            with STATE.lock:
                STATE.counters["dropped_overflow"] += 1
        # Acknowledged either way and with no body: a refusal here is a provider
        # decision, not a delivery failure for the broker to handle.
        return 200, None


class GateAdminHandler(JsonRequestHandler):
    """Administration port: control plane and operator, plane key required."""

    def handle_request(self, method, path, body, headers):
        route = path.split("?")[0]
        if method == "GET" and route == "/health":
            return 200, {"status": "up", "subs": len(STATE.subs), "slots": STATE.slot_count,
                         "sid_cap": STATE.sid_cap, "synced_at": STATE.synced_at}
        if not key_ok(headers):
            return 401, {"error": "plane_key_required"}
        try:
            payload = json.loads(body or b"{}") if method == "POST" else {}
        except ValueError:
            return 400, {"error": "invalid_json"}
        if route == "/admin/allow":
            return self._allow(payload)
        if route == "/admin/block":
            return self._block(payload)
        if route == "/admin/log":
            since = int(path.split("since=")[1].split("&")[0]) if "since=" in path else 0
            with STATE.lock:
                rows = [r for r in STATE.log if r["seq"] > since]
            return 200, {"log": rows}
        if route == "/admin/stats":
            with STATE.lock:
                return 200, {"counters": dict(STATE.counters), "slots": STATE.slot_count,
                             "queue": STATE.queue.qsize(), "max_in_flight": STATE.max_in_flight,
                             "reports_pending": len(STATE.reports),
                             "subs": {sid: {k: v for k, v in e.items() if k != "token"}
                                      for sid, e in STATE.subs.items()}}
        if route == "/admin/reset":
            if payload.get("sid_cap"):
                STATE.sid_cap = int(payload["sid_cap"])
            STATE.reset(slots=payload.get("slots"))
            STATE.log_enabled = payload.get("log", True)
            return 200, {"ok": True, "slots": STATE.slot_count, "sid_cap": STATE.sid_cap}
        return 404, {"error": "not_found"}

    @staticmethod
    def _allow(payload):
        version = int(payload.get("v", 0))
        with STATE.lock:
            sid = payload["sid"]
            current = STATE.subs.get(sid)
            # A newer update already arrived, or a block (from the control plane
            # or local) holds at this version: this allow is stale. Allow and
            # block never share a version, so at equal versions a block wins.
            if current is not None and (current["v"] > version or
                                        (current["v"] == version and not current["allowed"])):
                return 200, {"ok": False, "stale": True, "t_commit": time.time()}
            owner = STATE.tokens.get(payload.get("token"))
            if owner is not None and owner != sid:
                return 409, {"error": "capability_in_use"}
            _install(payload, allowed=True)
        return 200, {"ok": True, "t_commit": time.time()}

    @staticmethod
    def _block(payload):
        version = int(payload.get("v", 0))
        with STATE.lock:
            sid = payload["sid"]
            entry = STATE.subs.get(sid)
            t_commit = time.time()
            if entry is None:
                # Remember the block (tombstone) so that a late allow is refused.
                STATE.subs[sid] = {"sid": sid, "token": None, "owner": None, "asset": None,
                                   "endpoint": None, "allowed": False, "v": version,
                                   "rules": [], "since": t_commit, "quota": "withhold",
                                   "block_reason": payload.get("reason", "revoked"),
                                   "t_commit": t_commit}
                already = None
            elif entry["v"] > version:
                return 200, {"ok": False, "stale": True, "t_commit": t_commit}
            else:
                already = not entry["allowed"]
                entry["allowed"] = False
                entry["v"] = version
                entry.setdefault("block_reason", payload.get("reason", "revoked"))
                entry.setdefault("t_commit", t_commit)
        return 200, {"ok": True, "t_commit": t_commit, "already": already}


def restore():
    """Reload the journal (windows per grant, local blocks, pending reports)."""
    windows, blocks, reports = STATE.journal.load()
    with STATE.lock:
        for grant, times in windows.items():
            STATE.windows[grant] = collections.deque(sorted(times))
        STATE.local_blocks.update(blocks)
        STATE.reports.update(reports)
        STATE.journal.rewrite(STATE.windows, STATE.local_blocks, STATE.reports)
    logger.info("journal: %d grant windows, %d local blocks, %d pending reports",
                len(windows), len(blocks), len(reports))


def main():
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s nep | %(message)s")
    restore()
    STATE.start_workers(STATE.slot_count)
    for loop in (_reporter, _compactor, _sync_from_control_plane):
        threading.Thread(target=loop, daemon=True).start()
    serve_in_thread(GateAdminHandler, NEP_ADMIN_PORT, workers=16)
    serve_forever(GateHandler, NEP_PORT)


if __name__ == "__main__":
    main()
