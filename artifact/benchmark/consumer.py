"""
Emulated data consumers (host side).

One HTTP server receives notifications for any number of named consumers at
``/notify/<name>``. Every arrival is timestamped with the host clock, which is
the clock of every container as well. Each consumer may report a usage trace per
notification, in one of three behaviours:

``cooperative``  reports every consumption truthfully (declared purpose);
``silent``       stops reporting (exercises the liveness rule);
``lying``        keeps reporting a compliant purpose whatever it really does
                 (the case usage control by traces cannot detect);
``underreport``  reports only a fraction ``report_ratio`` of its consumptions,
                 so that its declared volume stays at the legitimate level.

A consumer with a ``fetch_token`` receives thin notifications and fetches each
notified entity through the PEP (thin-notification baseline); each fetch is
recorded as (t_start, t_done, status, sid, entity id, notification sendTs).

The recorded series are what the exposure metrics are computed from: the
arrival time of each notification, the subscription it belongs to, the gate's
sequence number and check time when it crossed the gate, and the send time the
workload generator embedded in the entity (``sendTs``), which gives the
end-to-end ingestion-to-consumer latency.
"""
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import os
import sys

from config.config import (CONSUMER_NOTIFY_BASE, CONSUMER_NOTIFY_HOST, CONSUMER_PORT,
                           HOST_PEP_URL)
from security.service import HttpClient, JsonRequestHandler, serve_forever, serve_in_thread

logger = logging.getLogger(__name__)


class Consumer:
    def __init__(self, name, token=None, behaviour="cooperative", purpose="trafficAnalytics"):
        self.name = name
        self.token = token
        self.behaviour = behaviour
        self.purpose = purpose
        self.report = token is not None
        self.arrivals = []          # tuples, see NotificationHandler
        self.traces = []            # (t_sent, status, purpose, sid)
        self.sid = None
        self.report_ratio = 1.0
        self._credit = 0.0
        self.delay = 0.0          # seconds before answering (slow consumer)
        self.fetch_token = None   # thin notifications: fetch each entity with it
        self.fetches = []

    @property
    def endpoint(self):
        return f"{CONSUMER_NOTIFY_BASE}/{self.name}"


class Hub:
    """All consumers served by this process."""

    def __init__(self):
        self.consumers = {}
        self.lock = threading.Lock()
        self.unknown = 0
        self.trace_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="trace")
        self.fetch_pool = ThreadPoolExecutor(max_workers=32, thread_name_prefix="fetch")
        self.client = HttpClient(timeout=5.0)

    def add(self, consumer):
        with self.lock:
            self.consumers[consumer.name] = consumer
        return consumer

    def clear(self):
        with self.lock:
            self.consumers.clear()
            self.unknown = 0

    def _send_trace(self, consumer, sid, t_consumed):
        if consumer.behaviour == "silent":
            return
        if consumer.behaviour == "underreport":
            # Deterministic thinning: one trace per 1/report_ratio consumptions.
            with self.lock:
                consumer._credit += consumer.report_ratio
                if consumer._credit < 1.0:
                    return
                consumer._credit -= 1.0
        purpose = consumer.purpose if consumer.behaviour != "lying" else "trafficAnalytics"
        t_sent = time.time()
        status, _, _ = self.client.json("POST", f"{HOST_PEP_URL}/traces", {
            "subscription_id": sid, "target": "TrafficFlowObserved", "operation": "read",
            "purpose": purpose, "emitted_at": t_consumed},
            headers={"Authorization": f"Bearer {consumer.token}"})
        consumer.traces.append((t_sent, status, purpose, sid))


    def _fetch(self, consumer, sid, entity_id, send_ts):
        import urllib.parse
        t_start = time.time()
        status, _, _ = self.client.request(
            "GET", f"{HOST_PEP_URL}/ngsi-ld/v1/entities/{urllib.parse.quote(entity_id, safe=':')}",
            None, {"Authorization": f"Bearer {consumer.fetch_token}"})
        consumer.fetches.append((t_start, time.time(), status, sid, entity_id, send_ts))


HUB = Hub()


class NotificationHandler(JsonRequestHandler):
    """Arrival record: (t_arrival, sid, nep_seq, nep_check, n_entities,
    min_send_ts, notification_id, bytes, body_subscription_id). ``sid`` is the
    gate's header when present, else the body's subscriptionId."""

    def handle_request(self, method, path, body, headers):
        t_arrival = time.time()
        route = path.split("?")[0]
        if method == "GET" and route == "/health":
            return 200, {"status": "up"}
        if route.startswith("/admin/"):
            return _admin(method, route, path, body)
        if not route.startswith("/notify/"):
            return 404, {"error": "not_found"}
        name = route[len("/notify/"):]
        consumer = HUB.consumers.get(name)
        if consumer is None:
            with HUB.lock:
                HUB.unknown += 1
            return 200, None
        try:
            payload = json.loads(body or b"{}")
        except ValueError:
            payload = {}
        data = payload.get("data") or []
        send_ts = []
        for entity in data:
            value = entity.get("sendTs")
            if isinstance(value, dict):
                value = value.get("value")
            if isinstance(value, (int, float)):
                send_ts.append(float(value))
        sid = headers.get("X-ZTDT-Sid") or payload.get("subscriptionId")
        seq = headers.get("X-ZTDT-Seq")
        check = headers.get("X-ZTDT-Check")
        consumer.arrivals.append((t_arrival, sid, int(seq) if seq else None,
                                  float(check) if check else None, len(data),
                                  min(send_ts) if send_ts else None,
                                  payload.get("id"), len(body), payload.get("subscriptionId")))
        if consumer.report and consumer.token:
            HUB.trace_pool.submit(HUB._send_trace, consumer, sid or consumer.sid, t_arrival)
        if consumer.fetch_token:
            for entity in data:
                value = entity.get("sendTs")
                value = value.get("value") if isinstance(value, dict) else value
                HUB.fetch_pool.submit(HUB._fetch, consumer, sid, entity.get("id"),
                                      value if isinstance(value, (int, float)) else None)
        if consumer.delay:
            time.sleep(consumer.delay)
        return 200, None


def _admin(method, route, path, body):
    """Control API of a consumer farm process (see :class:`RemoteConsumer`)."""
    payload = json.loads(body or b"{}") if method == "POST" else {}
    query = dict(p.split("=", 1) for p in path.split("?", 1)[1].split("&")) if "?" in path else {}
    if route == "/admin/add":
        HUB.add(Consumer(payload["name"], token=payload.get("token"),
                         behaviour=payload.get("behaviour", "cooperative")))
        HUB.consumers[payload["name"]].sid = payload.get("sid")
        return 200, {"ok": True}
    if route == "/admin/set":
        consumer = HUB.consumers[payload["name"]]
        for key in ("behaviour", "purpose", "report_ratio", "sid", "token", "delay",
                    "fetch_token"):
            if key in payload:
                setattr(consumer, key, payload[key])
        consumer.report = consumer.token is not None
        return 200, {"ok": True, "t": time.time()}
    if route == "/admin/arrivals":
        consumer = HUB.consumers.get(query.get("name", ""))
        if consumer is None:
            return 404, {"error": "unknown"}
        return 200, {"arrivals": consumer.arrivals, "traces": consumer.traces[-5000:],
                     "fetches": consumer.fetches, "unknown": HUB.unknown}
    if route == "/admin/clear":
        HUB.clear()
        return 200, {"ok": True}
    return 404, {"error": "not_found"}


class RemoteConsumer:
    """Handle on a consumer hosted by a separate farm process.

    Receiving several hundred notifications per second while reporting traces
    is enough work for the consumer's interpreter lock to delay the timestamps
    of the process it lives in, and to slow its responses to the gate. Each
    measured consumer therefore runs in its own process, pinned by the harness.
    """

    def __init__(self, port, name, token=None, behaviour="cooperative", sid=None):
        self.port, self.name, self.token, self.sid = port, name, token, sid
        self.client = HttpClient(timeout=10.0)
        self.base = f"http://127.0.0.1:{port}"
        self.client.json("POST", f"{self.base}/admin/add", {
            "name": name, "token": token, "behaviour": behaviour, "sid": sid})

    @property
    def endpoint(self):
        return f"http://{CONSUMER_NOTIFY_HOST}:{self.port}/notify/{self.name}"

    def set(self, **fields):
        status, body, _ = self.client.json("POST", f"{self.base}/admin/set",
                                           dict(fields, name=self.name))
        return body.get("t") if isinstance(body, dict) else None

    def fetch(self):
        status, body, _ = self.client.json("GET", f"{self.base}/admin/arrivals?name={self.name}",
                                           timeout=30)
        return body if status == 200 else {"arrivals": [], "traces": [], "fetches": []}


def farm_main(port):
    """Entry point of a consumer farm process."""
    serve_forever(NotificationHandler, port)


def spawn_farm(port, cpus="16-31"):
    """Start a farm process pinned to the given CPUs; returns the Popen."""
    import subprocess
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    process = subprocess.Popen(
        ["taskset", "-c", cpus, sys.executable, "-c",
         f"import sys; sys.path.insert(0, {root!r}); from benchmark import consumer; "
         f"consumer.farm_main({port})"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client = HttpClient(timeout=1.0)
    for _ in range(100):
        if client.request("GET", f"http://127.0.0.1:{port}/health")[0] == 200:
            return process
        time.sleep(0.05)
    raise RuntimeError(f"consumer farm on {port} did not start")


SERVER = None


def start(port=CONSUMER_PORT):
    global SERVER  # noqa: PLW0603
    if SERVER is None:
        SERVER = serve_in_thread(NotificationHandler, port, host="0.0.0.0")
    return HUB
