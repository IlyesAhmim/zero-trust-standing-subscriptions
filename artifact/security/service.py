"""
Shared HTTP plumbing for the security-plane services.

Each component (IdP, PEP, NEP, control plane) is a ``ThreadingHTTPServer``.
This module holds the request-handler base class, a keep-alive HTTP client used
for every service-to-service call, and the run/stop helpers.

Version 2 replaces the per-request ``urllib`` connection of version 1 by
persistent HTTP/1.1 connections (one per thread and upstream). In version 1
every forwarded request opened a new TCP connection to the broker, so the
measured "interposition" cost of the enforcement point was largely a connection
set-up cost that a production proxy does not pay.
"""
import http.client
import json
import logging
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logger = logging.getLogger(__name__)


class JsonRequestHandler(BaseHTTPRequestHandler):
    """Base handler that reads and writes JSON and keeps the access log quiet.

    Subclasses implement ``handle_request(method, path, body, headers)`` and
    return ``(status, payload)`` or ``(status, payload, extra_headers)``.
    ``payload`` may be a dict/list (serialised as JSON), raw bytes, or None.
    """

    protocol_version = "HTTP/1.1"
    server_version = "zeroTrustDT/2.0"
    # An idle keep-alive connection holds a worker of the fixed pool; release it.
    timeout = 15
    # Headers and body used to leave in two small segments; on a keep-alive
    # connection Nagle's algorithm then held the body until the peer's delayed
    # ACK (40 ms on Linux). Observed as 40 ms per gate update when the control
    # plane revoked 100 subscriptions in sequence. TCP_NODELAY plus a single
    # write per response removes the stall.
    disable_nagle_algorithm = True

    def log_message(self, fmt, *args):
        return

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _respond(self, status, payload, extra_headers=None):
        content_type = "application/json"
        if payload is None:
            body = b""
        elif isinstance(payload, (bytes, bytearray)):
            body = bytes(payload)
        else:
            body = json.dumps(payload).encode()
        self.send_response(status)
        headers = dict(extra_headers or {})
        content_type = headers.pop("Content-Type", content_type)
        if body or status not in (204, 304):
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name, value)
        # end_headers() would flush the headers on their own; append the body
        # to the header buffer and flush once.
        self._headers_buffer.append(b"\r\n")
        if body:
            self._headers_buffer.append(body)
        self.wfile.write(b"".join(self._headers_buffer))
        self._headers_buffer = []

    def _dispatch(self, method):
        body = self._read_body()
        try:
            result = self.handle_request(method, self.path, body, self.headers)
        except Exception:  # noqa: BLE001 - a component fault must not kill the server
            logger.exception("Unhandled error while serving %s %s", method, self.path)
            result = (500, {"error": "internal_error"})
        if len(result) == 3:
            status, payload, extra = result
        else:
            (status, payload), extra = result, None
        try:
            self._respond(status, payload, extra)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):      # noqa: N802
        self._dispatch("GET")

    def do_POST(self):     # noqa: N802
        self._dispatch("POST")

    def do_PATCH(self):    # noqa: N802
        self._dispatch("PATCH")

    def do_PUT(self):      # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self):   # noqa: N802
        self._dispatch("DELETE")

    def handle_request(self, method, path, body, headers):
        raise NotImplementedError


class _Server(ThreadingHTTPServer):
    """HTTP server with a fixed pool of worker threads and a large backlog.

    The standard library's ``ThreadingHTTPServer`` starts one thread per
    connection and listens with a backlog of 5. The broker opens one connection
    per notification, so at several hundred notifications per second thread
    creation alone saturated a one-CPU container and the short backlog refused
    connections. A fixed pool of daemon workers (``workers``, default
    ``ZTDT_WORKERS`` or 256) bounds both.
    """

    request_queue_size = 4096
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *args, workers=None, **kwargs):
        super().__init__(*args, **kwargs)
        import os
        import queue
        self._queue = queue.SimpleQueue()
        count = workers or int(os.environ.get("ZTDT_WORKERS", "256"))
        for _ in range(count):
            threading.Thread(target=self._work, daemon=True).start()

    def _work(self):
        while True:
            request, client_address = self._queue.get()
            self.process_request_thread(request, client_address)

    def process_request(self, request, client_address):
        self._queue.put((request, client_address))


def serve_in_thread(handler_class, port, host="0.0.0.0", workers=None):
    """Start an HTTP server on a daemon thread and return it."""
    server = _Server((host, port), handler_class, workers=workers)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    logger.debug("%s listening on %s:%d", handler_class.__name__, host, port)
    return server


def serve_forever(handler_class, port, host="0.0.0.0", workers=None):
    """Run an HTTP server in the foreground (container entry points)."""
    server = _Server((host, port), handler_class, workers=workers)
    logger.info("%s listening on %s:%d", handler_class.__name__, host, port)
    server.serve_forever()


def stop_server(server):
    if server is None:
        return
    server.shutdown()
    server.server_close()


def _connect_nodelay(conn):
    """Open the connection if needed, with Nagle's algorithm disabled."""
    if conn.sock is None:
        conn.connect()
        conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


class HttpClient:
    """Keep-alive HTTP/1.1 client with one connection per thread and upstream.

    ``request`` returns ``(status, body_bytes, headers)``. A request that fails
    on a *reused* connection (the peer closed an idle keep-alive connection) is
    retried once on a fresh one; a failure on a fresh connection is reported as
    status 0 so that callers can fail closed.
    """

    def __init__(self, timeout=10.0, headers=None):
        self.timeout = timeout
        self.headers = dict(headers or {})      # sent with every request
        self._local = threading.local()

    def _connection(self, netloc, fresh=False):
        pool = getattr(self._local, "pool", None)
        if pool is None:
            pool = self._local.pool = {}
        conn = pool.get(netloc)
        if conn is None or fresh:
            if conn is not None:
                conn.close()
            host, _, port = netloc.partition(":")
            conn = http.client.HTTPConnection(host, int(port or 80), timeout=self.timeout)
            pool[netloc] = conn
            return conn, True
        return conn, False

    def request(self, method, url, body=None, headers=None, timeout=None):
        parts = urllib.parse.urlsplit(url)
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        if self.headers:
            headers = dict(self.headers, **(headers or {}))
        conn, fresh = self._connection(parts.netloc)
        if timeout is not None:
            conn.timeout = timeout
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
        for attempt in (0, 1):
            try:
                _connect_nodelay(conn)
                conn.request(method, target or "/", body=body, headers=headers or {})
                response = conn.getresponse()
                data = response.read()
                if response.getheader("Connection", "").lower() == "close":
                    conn.close()
                return response.status, data, dict(response.getheaders())
            except (http.client.RemoteDisconnected, BrokenPipeError,
                    ConnectionResetError, http.client.BadStatusLine,
                    http.client.CannotSendRequest, http.client.ResponseNotReady) as error:
                conn.close()
                if fresh or attempt == 1:
                    return 0, json.dumps({"error": type(error).__name__}).encode(), {}
                conn, fresh = self._connection(parts.netloc, fresh=True)
            except (socket.timeout, TimeoutError, OSError, ValueError,
                    http.client.HTTPException) as error:
                # ValueError: invalid URL or non-ASCII header; never propagate.
                conn.close()
                return 0, json.dumps({"error": type(error).__name__}).encode(), {}
        return 0, b"{}", {}

    def json(self, method, url, payload=None, headers=None, timeout=None):
        """JSON convenience wrapper, mirroring :func:`http_json`."""
        hdrs = dict(headers or {})
        data = None
        if payload is not None:
            if isinstance(payload, (bytes, bytearray)):
                data = bytes(payload)
                hdrs.setdefault("Content-Type", "application/json")
            else:
                data = json.dumps(payload).encode()
                is_ld = isinstance(payload, dict) and "@context" in payload
                hdrs["Content-Type"] = "application/ld+json" if is_ld else "application/json"
        status, raw, resp_headers = self.request(method, url, data, hdrs, timeout)
        try:
            decoded = json.loads(raw) if raw else None
        except ValueError:
            decoded = raw.decode(errors="replace")
        return status, decoded, resp_headers


#: Status returned by :meth:`SharedPool.request` when a request failed on a
#: reused keep-alive connection: the request may or may not have reached the
#: peer, and it was not re-sent. The caller decides whether to send again.
STALE = -1


class SharedPool:
    """Persistent HTTP/1.1 connections shared by all threads, per upstream.

    Used by the gate to forward notifications: its handler threads are short
    lived (one per broker connection), so thread-local connections would be
    re-opened for every notification and leave the gate's ephemeral ports in
    TIME_WAIT. Connections are checked out and back in.

    A request is sent at most once. Version 2.0 re-sent a request that failed on
    a reused connection, although the peer may already have received it; for
    the gate that meant up to two deliveries per authorisation check. A failure
    on a reused connection now returns :data:`STALE` (after dropping the idle
    connections to that peer); the gate re-checks the authorisation before it
    sends again, so every POST it sends is preceded by its own check.
    """

    def __init__(self, timeout=5.0, per_upstream=32):
        self.timeout = timeout
        self.per_upstream = per_upstream
        self._idle = {}
        self._lock = threading.Lock()

    def request(self, method, url, body=None, headers=None, fresh=False):
        parts = urllib.parse.urlsplit(url)
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        conn = None
        if not fresh:
            with self._lock:
                idle = self._idle.setdefault(parts.netloc, [])
                conn = idle.pop() if idle else None
        reused = conn is not None
        if conn is None:
            host, _, port = parts.netloc.partition(":")
            conn = http.client.HTTPConnection(host, int(port or 80), timeout=self.timeout)
        try:
            _connect_nodelay(conn)
            conn.request(method, target or "/", body=body, headers=headers or {})
            response = conn.getresponse()
            data = response.read()
            keep = response.getheader("Connection", "").lower() != "close"
        except (http.client.HTTPException, OSError, ValueError) as error:
            # ValueError covers UnicodeEncodeError from a non-ASCII target.
            conn.close()
            if reused:
                # The peer went away (e.g. restarted): every idle connection to
                # it is stale. Drop them; do not re-send on our own.
                with self._lock:
                    for stale in self._idle.pop(parts.netloc, []):
                        stale.close()
                return STALE, json.dumps({"error": type(error).__name__}).encode(), {}
            return 0, json.dumps({"error": type(error).__name__}).encode(), {}
        if keep:
            with self._lock:
                idle = self._idle.setdefault(parts.netloc, [])
                if len(idle) < self.per_upstream:
                    idle.append(conn)
                    conn = None
        if conn is not None:
            conn.close()
        return response.status, data, dict(response.getheaders())


#: Process-wide client used by :func:`http_json`.
CLIENT = HttpClient()


def http_json(method, url, payload=None, headers=None, timeout=10):
    """Perform an HTTP request and decode a JSON response.

    Returns ``(status, decoded_body)``; status 0 means the peer was unreachable.
    """
    status, decoded, _ = CLIENT.json(method, url, payload, headers, timeout)
    return status, decoded


def new_capability():
    """Unguessable path token (128 bits) under which the gate receives the
    notifications of one subscription. Version 2.0 used ``sha256(sid)[:8]``:
    unkeyed, 32 bits and computable by anyone who knows (or chooses) the
    subscription identifier, so notifications could be forged for, and tokens
    collided with, another subscription. The path stays short and alphanumeric
    (Orion-LD 1.12.0 was unstable with long notification paths, results/incidents)."""
    import secrets
    return secrets.token_hex(16)


def key_ok(headers):
    """True when a request carries the plane key (constant-time comparison).
    An unconfigured (empty) key refuses everything: fail closed."""
    import hmac
    from config.config import PLANE_KEY, PLANE_KEY_HEADER
    supplied = headers.get(PLANE_KEY_HEADER, "") if headers is not None else ""
    return bool(PLANE_KEY) and hmac.compare_digest(supplied.encode(), PLANE_KEY.encode())


def plane_headers():
    """Headers that authenticate a plane-internal call."""
    from config.config import PLANE_KEY, PLANE_KEY_HEADER
    return {PLANE_KEY_HEADER: PLANE_KEY}


def now():
    """Wall-clock time in seconds. All components run on one host and read the
    same kernel clock (CLOCK_REALTIME), including inside containers, so these
    timestamps are directly comparable across processes."""
    return time.time()
