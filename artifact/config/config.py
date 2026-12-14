"""
Central configuration for the zeroTrustDT project (version 2).

Every value is a *deployment* parameter, overridable through an environment
variable of the same name prefixed with ``ZTDT_``. None of it is a scientific
result. The trust weights in ``TRUST_WEIGHTS`` are an example configuration and
have not been calibrated against labelled operational data.

Version 2 runs every component of the security plane in its own container (see
``deploy/docker-compose.yml``); the host only runs the workload generator, the
emulated data consumers and the experiment harness. The service URLs below are
therefore given twice: as seen from inside the deployment (container names) and
as seen from the host (published loopback ports).
"""
import os

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MEASURES_FOLDER = os.environ.get("ZTDT_MEASURES", os.path.join(PROJECT_FOLDER, "measures"))
POLICIES_FOLDER = os.path.join(PROJECT_FOLDER, "policies")


def _env(name, default):
    """Read ``ZTDT_<name>`` from the environment, typed like ``default``."""
    raw = os.environ.get(f"ZTDT_{name}")
    if raw is None:
        return default
    if isinstance(default, bool):
        return raw.lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        return int(raw)
    if isinstance(default, float):
        return float(raw)
    return raw


# --- Ports -------------------------------------------------------------------
# Chosen in the 18000 range so that they do not collide with services that
# already run on the measurement host (a FIWARE PEP proxy holds 1027 there).
ORION_PORT = 1026          # internal only; published solely in the open arm
IDP_PORT = _env("IDP_PORT", 18005)
PEP_PORT = _env("PEP_PORT", 18027)
CTL_PORT = _env("CTL_PORT", 18028)
NEP_PORT = _env("NEP_PORT", 18030)
# Administration listeners of the gate and of the PEP: separate ports with their
# own worker pools, so that control traffic (e.g. a gate block) never queues
# behind data traffic, and data ports expose no administrative route.
NEP_ADMIN_PORT = _env("NEP_ADMIN_PORT", 18040)
PEP_ADMIN_PORT = _env("PEP_ADMIN_PORT", 18041)
CONSUMER_PORT = _env("CONSUMER_PORT", 18029)
OPEN_ORION_PORT = _env("OPEN_ORION_PORT", 18026)   # host port of the open arm

# --- URLs as seen from inside the deployment -----------------------------------
ORION_URL = _env("ORION_URL", f"http://orion:{ORION_PORT}")
IDP_URL = _env("IDP_URL", f"http://idp:{IDP_PORT}")
CTL_URL = _env("CTL_URL", f"http://ctl:{CTL_PORT}")
NEP_URL = _env("NEP_URL", f"http://nep:{NEP_ADMIN_PORT}")
PEP_URL = _env("PEP_URL", f"http://pep:{PEP_ADMIN_PORT}")
# The broker pushes to the gate under this name when the gate is in use.
NEP_NOTIFY_BASE = _env("NEP_NOTIFY_BASE", f"http://nep:{NEP_PORT}/n")

# --- URLs as seen from the host (experiment harness) ---------------------------
HOST_PEP_URL = _env("HOST_PEP_URL", f"http://127.0.0.1:{PEP_PORT}")
HOST_IDP_URL = _env("HOST_IDP_URL", f"http://127.0.0.1:{IDP_PORT}")
HOST_CTL_URL = _env("HOST_CTL_URL", f"http://127.0.0.1:{CTL_PORT}")
HOST_NEP_URL = _env("HOST_NEP_URL", f"http://127.0.0.1:{NEP_PORT}")
HOST_NEP_ADMIN_URL = _env("HOST_NEP_ADMIN_URL", f"http://127.0.0.1:{NEP_ADMIN_PORT}")
HOST_PEP_ADMIN_URL = _env("HOST_PEP_ADMIN_URL", f"http://127.0.0.1:{PEP_ADMIN_PORT}")
HOST_OPEN_ORION_URL = _env("HOST_OPEN_ORION_URL", f"http://127.0.0.1:{OPEN_ORION_PORT}")
# Consumers run on the host; containers reach them through the host gateway.
CONSUMER_NOTIFY_HOST = _env("NOTIFY_HOST", "host.docker.internal")
CONSUMER_NOTIFY_BASE = f"http://{CONSUMER_NOTIFY_HOST}:{CONSUMER_PORT}/notify"

NGSI_LD_CORE_CONTEXT = "https://uri.etsi.org/ngsi-ld/v1/ngsi-ld-core-context.jsonld"

# --- Plane authentication ------------------------------------------------------
# Every administrative and plane-internal route (control plane, gate and PEP
# administration, gate <-> control plane) requires this key in the
# ``X-ZTDT-Key`` header. It is generated per deployment by the harness
# (``deploy/plane.env``, never archived). An empty key refuses every such call
# (fail closed). A production deployment would use mutual TLS instead.
PLANE_KEY = _env("PLANE_KEY", "")
PLANE_KEY_HEADER = "X-ZTDT-Key"

# --- Identity -------------------------------------------------------------------
# HS256 signing secret. A development value: a production deployment uses an
# asymmetric key held only by the IdP.
TOKEN_SECRET = _env("TOKEN_SECRET", "zeroTrustDT-development-secret-do-not-use-in-production")
TOKEN_TTL_SECONDS = _env("TOKEN_TTL", 3600)

# Registered OAuth 2.0 clients: client_id -> (client_secret, roles).
REGISTERED_CLIENTS = {
    "gateway-eroad-01": ("gw-secret", ["gateway"]),
    "consumer-analytics": ("dc-secret", ["consumer"]),
    "consumer-sentinel": ("sn-secret", ["consumer"]),
    "consumer-mallory": ("ml-secret", ["consumer"]),
    "consumer-readonly": ("ro-secret", ["reader"]),
    "admin-provider": ("ad-secret", ["admin"]),
}
# Scale experiments register additional consumers consumer-scale-000 ...
for _index in range(_env("SCALE_CONSUMERS", 256)):
    REGISTERED_CLIENTS[f"consumer-scale-{_index:03d}"] = (f"sc-secret-{_index:03d}", ["consumer"])

# Validated tokens are cached at the PEP until expiry. E2 measures both paths;
# the cache can be switched off to obtain a large cache-miss sample.
PEP_TOKEN_CACHE_ENABLED = _env("PEP_TOKEN_CACHE", True)

# --- Trust algorithm -------------------------------------------------------------
# T(s,t) = sum_i w_i * x_i(s,t), with sum(w_i) = 1 and x_i in [0,1].
# EXAMPLE CONFIGURATION, NOT CALIBRATED.
TRUST_WEIGHTS = {
    "auth_strength": 0.20,
    "rate_conformity": 0.25,
    "operation_risk": 0.20,
    "context_conformity": 0.15,
    "anomaly": 0.20,
}
TRUST_REGIONS = [
    (0.75, "trusted"),
    (0.50, "limited"),
    (0.25, "suspicious"),
    (0.00, "denied"),
]
ACTUATION_PATH_MARKER = "/actuation"
# The trust algorithm is evaluated on consumer requests only; the high-rate
# ingestion path carries a token check and a policy decision (asymmetric
# enforcement). Set to True to evaluate it on every request.
TRUST_ON_INGESTION = _env("TRUST_ON_INGESTION", False)

# --- Enforcement modes (runtime-configurable through /admin/config) -------------
# gate:        rewrite notification endpoints to the Notification Enforcement
#              Point (NEP), so that every notification crosses a provider-side
#              check before reaching the consumer.
# binding:     "required"  -> a subscription needs a grant and a usage policy
#              "optional"  -> legacy behaviour: an unbound subscription is
#                             forwarded and is not governed.
# revocation:  "confirmed" -> revoke = gate block, broker DELETE with retries,
#                             verified by a read-back; never assumed.
#              "legacy"    -> mark revoked first, one DELETE, no retry.
#              "none"      -> no corrective action (access control only).
# scope:       "subject_asset" -> all subscriptions of the subject on the asset
#              "id"            -> only the subscription named by the trigger
# block_resubscribe: refuse new subscriptions on a revoked (subject, asset).
# quota:       what the gate does with a notification that would exceed a
#              provider-observable count bound of the grant:
#              "withhold" -> drop it (the bound is enforced; the consumer did
#                            nothing wrong, so nothing is revoked);
#              "revoke"   -> drop it, block the grant and revoke (v2.0 behaviour).
# max_subs:    live subscriptions allowed per (subject, asset) grant; bounds
#              the post-commit residual, which is per subscription.
DEFAULT_MODES = {
    "gate": _env("GATE", False),
    "binding": _env("BINDING", "required"),
    "revocation": _env("REVOCATION", "confirmed"),
    "scope": _env("SCOPE", "subject_asset"),
    "block_resubscribe": _env("BLOCK_RESUBSCRIBE", True),
    "usage_control": _env("USAGE_CONTROL", True),
    "quota": _env("QUOTA", "withhold"),
    "max_subs": _env("MAX_SUBS", 8),
}

# Revocation retries: exponential back-off, first delay and ceiling (seconds).
REVOKE_RETRY_BASE = _env("REVOKE_RETRY_BASE", 0.05)
REVOKE_RETRY_MAX = _env("REVOKE_RETRY_MAX", 2.0)
# Period of the reconciliation sweep between registry and broker (seconds).
RECONCILE_INTERVAL = _env("RECONCILE_INTERVAL", 2.0)
# Period of the liveness sweep for attested (trace-based) constraints.
LIVENESS_INTERVAL = _env("LIVENESS_INTERVAL", 0.25)
# Retries of gate updates (allow/block) that were not acknowledged: exponential
# back-off, first delay and ceiling (seconds). Retried until acknowledged.
GATE_RETRY_BASE = _env("GATE_RETRY_BASE", 0.02)
GATE_RETRY_MAX = _env("GATE_RETRY_MAX", 1.0)
# Lifetime of a cached grant decision at the PEP (request path). Invalidations
# are pushed by the control plane; the TTL bounds staleness if one is lost.
GRANT_CACHE_TTL = _env("GRANT_CACHE_TTL", 5.0)
# Number of forwarding workers of the gate (global concurrency). The bound on
# notifications that can reach a consumer after a block commits is per
# subscription: ZTDT_NEP_SID_CAP (k, default 2) notifications in flight per
# subscription, hence at most k x (live subscriptions of the grant <= max_subs).
NEP_FORWARD_SLOTS = _env("NEP_FORWARD_SLOTS", 8)
NEP_SID_CAP = _env("NEP_SID_CAP", 2)
# Addresses from which the gate accepts notifications (the broker's address on
# the data network); empty accepts any source (unit tests only).
NEP_BROKER_ADDRS = [a for a in _env("NEP_BROKER_ADDRS", "").split(",") if a]
# Journal of the gate (count windows per grant, local blocks, unacknowledged
# violation reports), so that a restarted gate forgets neither.
NEP_STATE_PATH = _env("NEP_STATE", "/data/nep.journal")

# Persistent state of the control plane (SQLite), inside the ctl container.
CTL_DB_PATH = _env("CTL_DB", "/data/ctl.sqlite3")

# --- Experiment defaults -------------------------------------------------------------
MMPP_LAMBDAS = [5, 10, 20]
MMPP_TRANSITIONS = [
    [0.998, 0.002, 0.000],
    [0.001, 0.998, 0.001],
    [0.000, 0.002, 0.998],
]
DEFAULT_NB_ENTITIES = 50
ENTITY_TYPE = "TrafficFlowObserved"
