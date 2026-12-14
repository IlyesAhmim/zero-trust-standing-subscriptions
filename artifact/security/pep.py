"""
Policy Enforcement Point (version 2).

A transparent reverse proxy in front of the context broker; the only ingress to
the broker in the evaluated deployment (the broker sits on an internal network).

Request path (every request)
    extract bearer token -> validate (cache, else IdP introspection; fail closed)
    -> contextual trust (consumer requests) -> attribute-based decision (PDP,
    deny-overrides) -> for consumers, the current grant on the asset -> forward.
    Each stage is timed with a monotonic clock (E2).

Subscription lifecycle (new in version 2)
    ``POST /subscriptions``   the subscription is *bound* at the control plane
        before it reaches the broker: the subject must hold a grant on the
        entity type, must not be blocked on it, and must notify an endpoint it
        registered; the control plane attaches the usage policy of the grant.
        With the gate enabled, the notification endpoint is rewritten to the
        gate, so that the broker never notifies a consumer directly.
    ``GET/DELETE /subscriptions/{id}``  owner only; DELETE is executed by the
        control plane (so the registry and the gate stay consistent).
    ``GET /subscriptions``    filtered to the caller's own subscriptions.
    ``PATCH /subscriptions/{id}`` refused to consumers by the policy set.

Trace relay
    ``POST /traces``: the token is validated like any request token (cache or
    introspection); the trace is bound to the token's subject; the control
    plane further checks that the subject owns the subscription it reports on.

Version 2.1 (after independent review)
    * administration on a separate port, plane key required (version 2.0 served
      ``/admin/*`` on the consumer-facing port before any token check);
    * a consumer request whose asset (entity type) cannot be determined is
      refused (fail closed; version 2.0 forwarded it), the query string is
      parsed rather than searched for ``type=``, and the path is decoded;
    * consumer-supplied JSON-LD contexts (``@context``, ``Link``,
      ``jsonldContext``) are refused: the asset is a compact term whose
      expansion must be the provider's;
    * gateways may only create entities whose identifier embeds their type
      (the deployment's naming convention that the asset check relies on);
    * cached grant decisions expire after ``GRANT_CACHE_TTL``.
"""
import json
import logging
import re
import sys
import threading
import time
import urllib.parse
import uuid

from config.config import (CTL_URL, DEFAULT_MODES, GRANT_CACHE_TTL, IDP_URL,
                           NGSI_LD_CORE_CONTEXT, ORION_URL, PEP_ADMIN_PORT, PEP_PORT,
                           PEP_TOKEN_CACHE_ENABLED, TRUST_ON_INGESTION)
from security.control.registry import valid_sid
from security.pdp import CONSTRAIN, DENY, PolicyDecisionPoint
from security.service import (HttpClient, JsonRequestHandler, key_ok, plane_headers,
                              serve_forever, serve_in_thread)
from security.trust import TrustAlgorithm

logger = logging.getLogger("pep")

SUBSCRIPTIONS = "/ngsi-ld/v1/subscriptions"
FORWARDED_HEADERS = ("Content-Type", "Accept", "Link", "NGSILD-Tenant")


class EnforcementState:
    def __init__(self):
        self.pdp = PolicyDecisionPoint()
        self.trust = TrustAlgorithm()
        self.modes = dict(DEFAULT_MODES)
        self.enabled = True
        self.cache_enabled = PEP_TOKEN_CACHE_ENABLED
        self.record_stages = False
        self.records = []
        self.token_cache = {}
        self.grant_cache = {}       # (subject, asset) -> (grant, blocked, fetched_at)
        self.counters = {"requests": 0, "refused": 0}
        self.lock = threading.Lock()

    def reset(self):
        with self.lock:
            self.records = []
            self.token_cache.clear()
            self.grant_cache.clear()
            self.counters = {"requests": 0, "refused": 0}
        self.trust.reset()


STATE = EnforcementState()
UPSTREAM = HttpClient(timeout=10.0)
PLANE = HttpClient(timeout=5.0, headers=plane_headers())
# Introspection is on the request path: an unreachable IdP must turn into a fast
# refusal (fail closed), not into a request that hangs for the default timeout.
IDENTITY = HttpClient(timeout=1.0)


def _bearer(headers):
    value = headers.get("Authorization", "")
    return value[7:].strip() if value.startswith("Bearer ") else ""


_TERM = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,127}$")
ENTITIES = "/ngsi-ld/v1/entities"
CORE_CONTEXTS = (None, NGSI_LD_CORE_CONTEXT, [NGSI_LD_CORE_CONTEXT])


def _asset_of(path):
    """Entity type a consumer request is about, or None if it cannot be
    determined (the caller then refuses). A query must name exactly one compact
    type; a request by identifier relies on the deployment's naming convention
    ``urn:ngsi-ld:<Type>:<local id>``, which the PEP enforces at ingestion."""
    parts = urllib.parse.urlsplit(path)
    route = urllib.parse.unquote(parts.path)
    query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    if route == ENTITIES:
        types = query.get("type", [])
        if len(types) == 1 and _TERM.match(types[0]):
            return types[0]
        return None
    marker = ENTITIES + "/urn:ngsi-ld:"
    if route.startswith(marker):
        kind = route[len(marker):].split(":")[0]
        return kind if _TERM.match(kind) else None
    return None


def _entity_ids_match_types(body):
    """Ingestion check: every created entity's identifier embeds its type."""
    try:
        document = json.loads(body or b"null")
    except ValueError:
        return False
    items = document if isinstance(document, list) else [document]
    for item in items:
        if not isinstance(item, dict):
            return False
        kind, identifier = item.get("type"), item.get("id")
        if not isinstance(kind, str) or not _TERM.match(kind):
            return False
        if not isinstance(identifier, str) or not identifier.startswith(f"urn:ngsi-ld:{kind}:"):
            return False
    return True


class PolicyEnforcementHandler(JsonRequestHandler):

    def handle_request(self, method, path, body, headers):
        route = path.split("?")[0]
        if route == "/health":
            return 200, {"status": "up"}
        if method == "POST" and route == "/traces":
            return self._relay_trace(body, headers)
        return self._enforce(method, path, body, headers)

    # ---------------------------------------------------------------- pipeline
    def _enforce(self, method, path, body, headers):
        arrival = time.perf_counter()
        rec = {"method": method, "path": path, "wall": time.time()}
        with STATE.lock:
            STATE.counters["requests"] += 1

        if not STATE.enabled:
            status, payload, hdrs = self._forward(method, path, body, headers)
            rec.update(decision="bypass", security_ms=0.0,
                       total_ms=(time.perf_counter() - arrival) * 1000.0)
            self._record(rec)
            return status, payload, hdrs

        stage = time.perf_counter()
        token = _bearer(headers)
        rec["extract_ms"] = (time.perf_counter() - stage) * 1000.0
        if not token:
            return self._refuse(rec, arrival, 401, "missing_token")

        stage = time.perf_counter()
        claims, cache_hit, reason = self._validate(token)
        rec["validate_ms"] = (time.perf_counter() - stage) * 1000.0
        rec["cache_hit"] = cache_hit
        if claims is None:
            return self._refuse(rec, arrival, 401, f"invalid_token:{reason}")
        subject = claims["sub"]
        roles = claims.get("roles", [])
        is_consumer = "gateway" not in roles

        stage = time.perf_counter()
        region = "trusted"
        if is_consumer or TRUST_ON_INGESTION:
            origin = headers.get("X-Forwarded-For") or self.client_address[0]
            score, region, _ = STATE.trust.evaluate(
                subject=subject, operation_path=path, method=method, origin=origin,
                auth_strength=1.0 if claims.get("grant") == "client_credentials" else 0.7)
            rec["trust_score"] = score
        rec["trust_ms"] = (time.perf_counter() - stage) * 1000.0
        rec["trust_region"] = region

        stage = time.perf_counter()
        decision, reason = STATE.pdp.evaluate(roles, path.split("?")[0], method, region)
        rec["pdp_ms"] = (time.perf_counter() - stage) * 1000.0
        rec["decision"] = decision
        if decision == DENY:
            if region == "denied":
                threading.Thread(target=PLANE.json, daemon=True, args=(
                    "POST", f"{CTL_URL}/trust_collapse", {"subject": subject})).start()
            return self._refuse(rec, arrival, 403, reason)
        if decision == CONSTRAIN and method not in ("GET", "HEAD"):
            return self._refuse(rec, arrival, 403, f"constrained:{reason}")

        route = path.split("?")[0]
        if is_consumer and (headers.get("Link") or b"jsonldContext" in (body or b"")):
            return self._refuse(rec, arrival, 400, "custom_context_refused")
        if not is_consumer and method == "POST" and route in (ENTITIES, "/ngsi-ld/v1/entityOperations/create",
                                                             "/ngsi-ld/v1/entityOperations/upsert"):
            if not _entity_ids_match_types(body):
                return self._refuse(rec, arrival, 400, "entity_id_must_embed_type")
        if is_consumer and route.startswith(SUBSCRIPTIONS):
            rec["security_ms"] = (time.perf_counter() - arrival) * 1000.0
            result = self._subscriptions(method, path, body, headers, subject, rec)
            rec["total_ms"] = (time.perf_counter() - arrival) * 1000.0
            rec["status"] = result[0]
            self._record(rec)
            return result

        if is_consumer and STATE.modes.get("binding") == "required":
            stage = time.perf_counter()
            asset = _asset_of(path)
            ok, why = self._grant_ok(subject, asset)
            rec["grant_ms"] = (time.perf_counter() - stage) * 1000.0
            if not ok:
                return self._refuse(rec, arrival, 403, why)

        rec["security_ms"] = (time.perf_counter() - arrival) * 1000.0
        stage = time.perf_counter()
        status, payload, hdrs = self._forward(method, path, body, headers)
        rec["upstream_ms"] = (time.perf_counter() - stage) * 1000.0
        rec["total_ms"] = (time.perf_counter() - arrival) * 1000.0
        rec["status"] = status
        self._record(rec)
        return status, payload, hdrs

    def _validate(self, token):
        if STATE.cache_enabled:
            cached = STATE.token_cache.get(token)
            if cached and cached["exp"] > time.time():
                return cached, True, ""
        status, result, _ = IDENTITY.json("POST", f"{IDP_URL}/oauth2/introspect", {"token": token})
        if status != 200 or not isinstance(result, dict):
            return None, False, "idp_unreachable"     # fail closed
        if not result.get("active"):
            return None, False, result.get("reason", "inactive")
        if STATE.cache_enabled:
            with STATE.lock:
                STATE.token_cache[token] = result
        return result, False, ""

    def _grant_ok(self, subject, asset):
        if asset is None:
            return False, "asset_undetermined"               # fail closed
        key = (subject, asset)
        cached = STATE.grant_cache.get(key)
        if cached is None or time.time() - cached[2] > GRANT_CACHE_TTL:
            query = urllib.parse.urlencode({"subject": subject, "asset": asset})
            status, body, _ = PLANE.json("GET", f"{CTL_URL}/authz?{query}")
            if status != 200 or not isinstance(body, dict):
                return False, "control_plane_unreachable"   # fail closed
            cached = (bool(body.get("grant")), bool(body.get("blocked")), time.time())
            with STATE.lock:
                STATE.grant_cache[key] = cached
        grant, blocked, _ = cached
        if not grant:
            return False, "no_grant"
        if blocked:
            return False, "blocked"
        return True, ""

    def _forward(self, method, path, body, headers, override_body=None):
        fwd = {name: headers.get(name) for name in FORWARDED_HEADERS if headers.get(name)}
        data = override_body if override_body is not None else (body or None)
        if data is None:
            fwd.pop("Content-Type", None)
        status, raw, resp_headers = UPSTREAM.request(method, f"{ORION_URL}{path}", data, fwd)
        extra = {}
        for name in ("Location", "Content-Type", "NGSILD-Results-Count"):
            for key, value in resp_headers.items():
                if key.lower() == name.lower():
                    extra[name] = value
        if status == 0:
            return 502, {"error": "broker_unreachable"}, None
        return status, raw, extra

    def _refuse(self, rec, arrival, status, reason):
        rec.setdefault("decision", DENY)
        rec["reason"] = reason
        rec["status"] = status
        rec["security_ms"] = (time.perf_counter() - arrival) * 1000.0
        rec["total_ms"] = rec["security_ms"]
        with STATE.lock:
            STATE.counters["refused"] += 1
        self._record(rec)
        return status, {"error": reason}

    @staticmethod
    def _record(rec):
        if STATE.record_stages:
            with STATE.lock:
                STATE.records.append(rec)

    # ----------------------------------------------------------- subscriptions
    def _subscriptions(self, method, path, body, headers, subject, rec):
        route = path.split("?")[0]
        sid = route[len(SUBSCRIPTIONS) + 1:] if len(route) > len(SUBSCRIPTIONS) + 1 else ""
        governed = STATE.modes.get("binding") == "required"

        if method == "POST" and not sid:
            return self._create_subscription(path, body, headers, subject, rec)

        if method == "GET" and not sid:
            status, raw, hdrs = self._forward(method, path, body, headers)
            if status != 200:
                return status, raw, hdrs
            owned = self._owned(subject)
            try:
                items = json.loads(raw)
            except ValueError:
                return 502, {"error": "bad_broker_response"}
            return 200, [s for s in items if s.get("id") in owned]

        owner, state = self._owner(sid)
        if governed and owner != subject:
            return 403 if owner else 404, {"error": "not_owner" if owner else "not_found"}

        if method == "DELETE":
            if not governed:
                return self._forward(method, path, body, headers)
            status, decision, _ = PLANE.json("POST", f"{CTL_URL}/owner_delete",
                                             {"sid": sid, "subject": subject})
            if status == 200 and isinstance(decision, dict) and decision.get("ok"):
                return 204, None
            return 409, {"error": (decision or {}).get("reason", "refused")}
        return self._forward(method, path, body, headers)

    def _create_subscription(self, path, body, headers, subject, rec):
        try:
            document = json.loads(body or b"{}")
        except ValueError:
            return 400, {"error": "invalid_json"}
        if not isinstance(document, dict):
            return 400, {"error": "invalid_subscription"}
        if document.get("@context") not in CORE_CONTEXTS or "jsonldContext" in document:
            return 400, {"error": "custom_context_refused"}
        entities = document.get("entities") or []
        types = sorted({e.get("type") for e in entities if isinstance(e, dict)})
        if len(types) != 1 or not isinstance(types[0], str) or not _TERM.match(types[0]):
            # One asset per subscription keeps the binding unambiguous.
            return 400, {"error": "exactly_one_entity_type_required"}
        endpoint = ((document.get("notification") or {}).get("endpoint") or {}).get("uri", "")
        sid = document.get("id") or f"urn:ngsi-ld:Subscription:{uuid.uuid4()}"
        if not valid_sid(sid):
            return 400, {"error": "invalid_subscription_id"}
        document["id"] = sid

        stage = time.perf_counter()
        status, decision, _ = PLANE.json("POST", f"{CTL_URL}/bind", {
            "sid": sid, "subject": subject, "asset": types[0], "endpoint": endpoint})
        rec["bind_ms"] = (time.perf_counter() - stage) * 1000.0
        if status != 200 or not isinstance(decision, dict):
            return 503, {"error": "control_plane_unreachable"}       # fail closed
        if not decision.get("ok"):
            return 403, {"error": decision.get("reason", "refused")}
        document["notification"]["endpoint"]["uri"] = decision["notify_uri"]
        if decision.get("expires_at"):
            # Lease baseline: the control plane sets (and renews) the expiry.
            document["expiresAt"] = decision["expires_at"]

        data = json.dumps(document).encode()
        fwd_headers = {k: v for k, v in headers.items() if k in FORWARDED_HEADERS}
        fwd_headers["Content-Type"] = ("application/ld+json" if "@context" in document
                                       else "application/json")
        stage = time.perf_counter()
        status, raw, hdrs = self._forward("POST", path, data, fwd_headers, override_body=data)
        rec["upstream_ms"] = (time.perf_counter() - stage) * 1000.0
        stage = time.perf_counter()
        PLANE.json("POST", f"{CTL_URL}/created", {"sid": sid, "ok": status == 201})
        rec["created_ms"] = (time.perf_counter() - stage) * 1000.0
        if status == 201:
            return 201, None, {"Location": f"{SUBSCRIPTIONS}/{sid}"}
        return status, raw, hdrs

    def _owner(self, sid):
        query = urllib.parse.urlencode({"sid": sid})
        status, body, _ = PLANE.json("GET", f"{CTL_URL}/owner?{query}")
        if status != 200 or not isinstance(body, dict):
            return None, None
        return body.get("owner"), body.get("state")

    def _owned(self, subject):
        query = urllib.parse.urlencode({"subject": subject})
        status, body, _ = PLANE.json("GET", f"{CTL_URL}/owned?{query}")
        return set(body.get("sids", [])) if status == 200 and isinstance(body, dict) else set()

    # ----------------------------------------------------------------- traces
    def _relay_trace(self, body, headers):
        token = _bearer(headers)
        claims = self._validate(token)[0] if token else None
        if claims is None:
            return 401, {"error": "invalid_token"}
        try:
            trace = json.loads(body or b"{}")
        except ValueError:
            return 400, {"error": "invalid_trace"}
        trace["subject"] = claims["sub"]
        trace["relayed_at"] = time.time()
        status, payload, _ = PLANE.json("POST", f"{CTL_URL}/traces", trace)
        return (status or 503), payload if isinstance(payload, dict) else {"status": status}



class PepAdminHandler(JsonRequestHandler):
    """Administration port of the PEP (plane key required)."""

    def handle_request(self, method, path, body, headers):
        route = path.split("?")[0]
        if route == "/health":
            return 200, {"status": "up", "enforcing": STATE.enabled, "modes": STATE.modes}
        if not key_ok(headers):
            return 401, {"error": "plane_key_required"}
        try:
            payload = json.loads(body or b"{}") if method == "POST" else {}
        except ValueError:
            return 400, {"error": "invalid_json"}
        if route == "/admin/config" and method == "POST":
            with STATE.lock:
                for key, value in payload.items():
                    if key == "enabled":
                        STATE.enabled = bool(value)
                    elif key == "cache":
                        STATE.cache_enabled = bool(value)
                        STATE.token_cache.clear()
                    elif key == "record_stages":
                        STATE.record_stages = bool(value)
                    else:
                        STATE.modes[key] = value
            return 200, {"modes": STATE.modes, "enabled": STATE.enabled,
                         "cache": STATE.cache_enabled, "record_stages": STATE.record_stages}
        if route == "/admin/invalidate" and method == "POST":
            with STATE.lock:
                STATE.grant_cache.pop((payload.get("subject"), payload.get("asset")), None)
            return 200, {"ok": True}
        if route == "/admin/records" and method == "GET":
            with STATE.lock:
                records, STATE.records = STATE.records, []
            return 200, {"records": records, "counters": STATE.counters}
        if route == "/admin/reset" and method == "POST":
            STATE.reset()
            return 200, {"ok": True}
        return 404, {"error": "not_found"}


def main():
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s pep | %(message)s")
    serve_in_thread(PepAdminHandler, PEP_ADMIN_PORT, workers=16)
    serve_forever(PolicyEnforcementHandler, PEP_PORT)


if __name__ == "__main__":
    main()
