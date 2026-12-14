"""
Experiment harness: controls the deployment and configures each arm.

Arms (configurations of the same deployment):

``A0-open``     no security plane; clients and notifications talk to the broker
                directly (the broker is reached on its egress-network address).
``A1-ac``       request-time Zero-Trust access control only: the PEP authorises
                each request, subscriptions are authorised once at creation; no
                corrective action on standing subscriptions.
``A2-uc``       A1 + usage control with *confirmed* broker revocation
                (DELETE + retries + read-back), scope subject x asset, no gate.
``A2-legacy``   A2 with the version-1 behaviour (ablation): revocation recorded
                before it happens, one DELETE, id scope, no re-subscription block.
``A3-gate``     A1 + provider-side notification gate (NEP) that blocks
                notifications of revoked grants; no broker revocation.
``A4-full``     A2 + gate: gate block first, then confirmed broker revocation;
                provider-observable constraints enforced preventively at the gate.

Baselines suggested by the independent review (version 2.1):

``A2-lease``    A2 where every subscription carries an expiry (``expiresAt``,
                lease 2 s) renewed every 0.5 s while authorised; revoking = no
                longer renewing (no DELETE at all).
``A2-poll``     A2 where count constraints are decided from the broker's own
                per-subscription delivery counter (``timesSent``), polled every
                0.25 s, instead of from traces (provider-observable, no gate).
``A5-thin``     A1 with thin notifications (only ``sendTs``) and per-fetch
                authorisation: the consumer fetches each notified entity through
                the PEP, so a policy change stops data at the next fetch.
``A3-noretry``  A3 with a failed gate update dropped instead of retried (the
                version-2.0 executor; ablation for the gate-link fault).
"""
import json
import logging
import os
import subprocess
import threading
import time

from config.config import (HOST_CTL_URL, HOST_IDP_URL, HOST_NEP_ADMIN_URL, HOST_NEP_URL,
                           HOST_PEP_ADMIN_URL, HOST_PEP_URL, PLANE_KEY_HEADER, POLICIES_FOLDER,
                           REGISTERED_CLIENTS)
from security.service import HttpClient

logger = logging.getLogger(__name__)

DEPLOY_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "deploy")
COMPOSE = ["docker", "compose", "-f", os.path.join(DEPLOY_DIR, "docker-compose.yml")]
PLANE_ENV = os.path.join(DEPLOY_DIR, "plane.env")
#: Unauthenticated client: what consumers, gateways and attackers use.
CLIENT = HttpClient(timeout=10.0)


def plane_key(create=False):
    """The deployment's plane key (``deploy/plane.env``); generated on demand."""
    if not os.path.exists(PLANE_ENV):
        if not create:
            return ""
        import secrets
        with open(PLANE_ENV, "w", encoding="utf-8") as handle:
            handle.write(f"ZTDT_PLANE_KEY={secrets.token_hex(32)}\n")
        os.chmod(PLANE_ENV, 0o600)
    with open(PLANE_ENV, encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("ZTDT_PLANE_KEY="):
                return line.strip().split("=", 1)[1]
    return ""


#: The operator's client (experiment harness): carries the plane key.
ADMIN = HttpClient(timeout=10.0, headers={PLANE_KEY_HEADER: plane_key()})

ARMS = {
    "A0-open":   {"pep": False, "gate": False, "revocation": "none", "usage_control": False,
                  "binding": "optional", "scope": "subject_asset", "block_resubscribe": False},
    "A1-ac":     {"pep": True, "gate": False, "revocation": "none", "usage_control": False,
                  "binding": "required", "scope": "subject_asset", "block_resubscribe": False},
    "A2-uc":     {"pep": True, "gate": False, "revocation": "confirmed", "usage_control": True,
                  "binding": "required", "scope": "subject_asset", "block_resubscribe": True},
    "A2-legacy": {"pep": True, "gate": False, "revocation": "legacy", "usage_control": True,
                  "binding": "optional", "scope": "id", "block_resubscribe": False},
    "A3-gate":   {"pep": True, "gate": True, "revocation": "gate_only", "usage_control": False,
                  "binding": "required", "scope": "subject_asset", "block_resubscribe": False},
    "A4-full":   {"pep": True, "gate": True, "revocation": "confirmed", "usage_control": True,
                  "binding": "required", "scope": "subject_asset", "block_resubscribe": True},
    "A2-lease":  {"pep": True, "gate": False, "revocation": "lease", "usage_control": True,
                  "binding": "required", "scope": "subject_asset", "block_resubscribe": True,
                  "modes": {"lease_s": 2.0, "renew_s": 0.5}},
    "A2-poll":   {"pep": True, "gate": False, "revocation": "confirmed", "usage_control": True,
                  "binding": "required", "scope": "subject_asset", "block_resubscribe": True,
                  "modes": {"count_source": "broker", "poll_s": 0.25}},
    "A5-thin":   {"pep": True, "gate": False, "revocation": "none", "usage_control": False,
                  "binding": "required", "scope": "subject_asset", "block_resubscribe": False,
                  "thin": True},
    "A3-noretry": {"pep": True, "gate": True, "revocation": "gate_only", "usage_control": False,
                   "binding": "required", "scope": "subject_asset", "block_resubscribe": False,
                   "modes": {"gate_retry": False}},
}


def sh(args, check=True, capture=True, timeout=600):
    result = subprocess.run(args, check=False, capture_output=capture, text=True,
                            timeout=timeout)
    if check and result.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(args)}\n{result.stderr}")
    return result.stdout.strip() if capture else ""


# ------------------------------------------------------------------ deployment
def up(build=True):
    ADMIN.headers[PLANE_KEY_HEADER] = plane_key(create=True)
    if not sh(["docker", "network", "ls", "-q", "-f", "name=^ztdt_egress$"]):
        sh(["docker", "network", "create", "ztdt_egress"])
    args = COMPOSE + ["up", "-d"] + (["--build"] if build else [])
    sh(args, timeout=1200)
    wait_healthy()
    configure_toxiproxy()


def down(volumes=True):
    sh(COMPOSE + ["down"] + (["-v"] if volumes else []), check=False)
    sh(["docker", "network", "rm", "ztdt_egress"], check=False)


def wait_healthy(timeout=120):
    deadline = time.time() + timeout
    targets = {"pep": f"{HOST_PEP_URL}/health", "idp": f"{HOST_IDP_URL}/health",
               "ctl": f"{HOST_CTL_URL}/health", "nep": f"{HOST_NEP_URL}/health",
               "nep-admin": f"{HOST_NEP_ADMIN_URL}/health",
               "pep-admin": f"{HOST_PEP_ADMIN_URL}/health"}
    while time.time() < deadline:
        ok = all(CLIENT.request("GET", url, timeout=2)[0] in (200, 404)
                 for url in targets.values())
        if ok and broker_ready():
            return True
        time.sleep(1)
    raise RuntimeError("deployment did not become healthy")


def broker_exec(path, method="GET"):
    """Call the broker from inside the data plane (the host has no route)."""
    code = ("import urllib.request,sys;"
            f"r=urllib.request.Request('http://orion:1026{path}',method='{method}');"
            "\ntry:\n r=urllib.request.urlopen(r,timeout=5);print(r.status);print(r.read().decode())"
            "\nexcept urllib.error.HTTPError as e:\n print(e.code);print(e.read().decode())")
    out = sh(["docker", "exec", "ztdt-ctl", "python", "-c", code], check=False)
    status, _, body = out.partition("\n")
    return int(status or 0), body


def broker_ready():
    status, _ = broker_exec("/version")
    return status == 200


def container_ip(container, network):
    out = sh(["docker", "inspect", "-f",
              "{{json .NetworkSettings.Networks}}", container])
    nets = json.loads(out)
    return nets.get(network, {}).get("IPAddress") or None


def set_broker_egress(connected):
    """Attach or detach the broker from the egress network (direct notifications)."""
    current = container_ip("ztdt-orion", "ztdt_egress")
    if connected and not current:
        sh(["docker", "network", "connect", "ztdt_egress", "ztdt-orion"])
    elif not connected and current:
        sh(["docker", "network", "disconnect", "ztdt_egress", "ztdt-orion"])
    return container_ip("ztdt-orion", "ztdt_egress")


def open_broker_url():
    ip = set_broker_egress(True)
    return f"http://{ip}:1026"


def configure_toxiproxy():
    """Two fault-injection proxies: control plane -> broker (every run) and
    control plane -> gate administration (only with mode gate_via_proxy)."""
    api = "http://127.0.0.1:18474"
    for name, listen, upstream in (("orion_ctl", "0.0.0.0:21026", "orion:1026"),
                                   ("nep_admin", "0.0.0.0:28040", "nep:18040")):
        CLIENT.request("DELETE", f"{api}/proxies/{name}")
        status, _, _ = CLIENT.json("POST", f"{api}/proxies", {
            "name": name, "listen": listen, "upstream": upstream, "enabled": True})
        if status not in (200, 201):
            raise RuntimeError(f"toxiproxy configuration failed ({name}: {status})")


def toxic(name, kind, attributes, stream="downstream"):
    api = "http://127.0.0.1:18474"
    return CLIENT.json("POST", f"{api}/proxies/orion_ctl/toxics", {
        "name": name, "type": kind, "stream": stream, "toxicity": 1.0,
        "attributes": attributes})[0]


def clear_toxics():
    api = "http://127.0.0.1:18474"
    for name in ("orion_ctl", "nep_admin"):
        status, body, _ = CLIENT.json("GET", f"{api}/proxies/{name}/toxics")
        for item in body or []:
            CLIENT.request("DELETE", f"{api}/proxies/{name}/toxics/{item['name']}")
        CLIENT.json("POST", f"{api}/proxies/{name}", {"enabled": True})


def proxy_enabled(enabled, name="orion_ctl"):
    CLIENT.json("POST", f"http://127.0.0.1:18474/proxies/{name}", {"enabled": enabled})


# ------------------------------------------------------------- broker watchdog
RESTART_LOG = os.path.join(os.path.dirname(os.path.dirname(DEPLOY_DIR)), "results", "raw",
                           "broker_restarts.log")
BROKER_RESTARTS = []


def ensure_broker():
    """Restart the broker if it has terminated, and log it.

    Orion-LD (also the pre-release used here) terminated a few times under the
    campaign's load (results/incidents). A run that starts with the broker down
    would only record a failure; the harness therefore restarts it *between*
    runs, logs the restart, and the next run records that it followed one.
    A run during which the broker terminates is kept as failed.
    """
    if broker_ready():
        return False
    state = sh(["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}} {{.State.FinishedAt}}",
                "ztdt-orion"], check=False)
    sh(["docker", "start", "ztdt-orion"], check=False)
    for _ in range(60):
        if broker_ready():
            break
        time.sleep(1)
    entry = f"{time.strftime('%Y-%m-%d %H:%M:%S')} broker restarted (was: {state})"
    BROKER_RESTARTS.append(entry)
    os.makedirs(os.path.dirname(RESTART_LOG), exist_ok=True)
    with open(RESTART_LOG, "a", encoding="utf-8") as handle:
        handle.write(entry + "\n")
    return True


def broker_crashed():
    """True if the broker container is not running (it has no restart policy,
    so a crash leaves it exited until ensure_broker)."""
    state = sh(["docker", "inspect", "-f", "{{.State.Status}}", "ztdt-orion"], check=False)
    return state.strip() != "running"


def run_guarded(run, path, attempts=3):
    """Execute one experiment run (``run()`` returns its record). If the broker
    terminated during the run (Orion-LD 1.13.0-PRE segmentation faults,
    results/incidents I5 and I7), the attempt is kept in ``failed_attempts/``
    next to ``path``, the broker is restarted and the same cell is run again,
    up to ``attempts`` times. Every record carries its attempt number."""
    record = None
    for attempt in range(attempts):
        record = run()
        crashed = broker_crashed()
        record["attempt"] = attempt
        record["broker_crashed_during_run"] = crashed
        if not crashed:
            return record
        folder = os.path.join(os.path.dirname(path), "failed_attempts")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, f"{os.path.basename(path)}.attempt{attempt}"), "w",
                  encoding="utf-8") as handle:
            json.dump(record, handle)
        ensure_broker()
    return record


# ---------------------------------------------------------------------- arms
def _admin_ok(method, url, payload=None):
    status, body, _ = ADMIN.json(method, url, payload)
    if status != 200:
        raise RuntimeError(f"administration call refused: {method} {url} -> {status} {body}")
    return body


def configure_arm(arm, record_stages=False, cache=True, slots=None, extra_modes=None):
    cfg = ARMS[arm]
    restarted = ensure_broker()
    modes = {k: cfg[k] for k in ("gate", "revocation", "usage_control", "binding", "scope",
                                 "block_resubscribe")}
    modes.update(cfg.get("modes", {}))
    modes.update(extra_modes or {})
    set_broker_egress(not cfg["gate"])
    _admin_ok("POST", f"{HOST_CTL_URL}/admin/reset", {"modes": modes})
    _admin_ok("POST", f"{HOST_PEP_ADMIN_URL}/admin/reset", {})
    _admin_ok("POST", f"{HOST_PEP_ADMIN_URL}/admin/config",
              dict(modes, enabled=cfg["pep"], cache=cache, record_stages=record_stages))
    reset = {"log": True}
    if slots:
        reset["slots"] = slots
    _admin_ok("POST", f"{HOST_NEP_ADMIN_URL}/admin/reset", reset)
    clear_toxics()
    return dict(cfg, broker_restarted_before_run=restarted)


def token(client_id):
    secret, _ = REGISTERED_CLIENTS[client_id]
    status, body, _ = CLIENT.json("POST", f"{HOST_IDP_URL}/oauth2/token", {
        "grant_type": "client_credentials", "client_id": client_id,
        "client_secret": secret})
    if status != 200:
        raise RuntimeError(f"token refused for {client_id}: {status} {body}")
    return body["access_token"]


def load_policy(name, overrides=None):
    with open(os.path.join(POLICIES_FOLDER, name), encoding="utf-8") as handle:
        document = json.load(handle)
    for constraint in document["permission"][0].get("constraint", []):
        if overrides and constraint["leftOperand"] in overrides:
            constraint.update(overrides[constraint["leftOperand"]])
    return document


def provision_policy(uid, document):
    status, body, _ = ADMIN.json("POST", f"{HOST_CTL_URL}/admin/policy",
                                 {"uid": uid, "document": document})
    if status != 201:
        raise RuntimeError(f"policy refused: {status} {body}")


def grant(subject, asset, policy, endpoint_prefix):
    _admin_ok("POST", f"{HOST_CTL_URL}/admin/grant",
              {"subject": subject, "asset": asset, "policy": policy})
    _admin_ok("POST", f"{HOST_CTL_URL}/admin/endpoint",
              {"subject": subject, "prefix": endpoint_prefix})


def subscribe(base, tok, sid, entity_type, endpoint, extra=None, thin=False):
    document = {"id": sid, "type": "Subscription", "entities": [{"type": entity_type}],
                "notification": {"endpoint": {"uri": endpoint, "accept": "application/json"}}}
    if thin:
        # Thin notification: the update's timestamp only; the consumer fetches
        # the entity through the PEP.
        document["notification"]["attributes"] = ["sendTs"]
    if extra:
        document.update(extra)
    headers = {"Authorization": f"Bearer {tok}"} if tok else {}
    status, body, _ = CLIENT.json("POST", f"{base}/ngsi-ld/v1/subscriptions", document, headers)
    return status, body


def events(since=0):
    status, body, _ = ADMIN.json("GET", f"{HOST_CTL_URL}/admin/events?since={since}")
    return body.get("events", []) if status == 200 else []


def gate_log():
    status, body, _ = ADMIN.json("GET", f"{HOST_NEP_ADMIN_URL}/admin/log?since=0")
    return body.get("log", []) if status == 200 else []


def broker_subscription_ids():
    status, body = broker_exec("/ngsi-ld/v1/subscriptions?limit=1000")
    try:
        return [s["id"] for s in json.loads(body)] if status == 200 else None
    except ValueError:
        return None


def clean_broker_subscriptions():
    """Remove every subscription, through the API and in the broker's store.

    Orion-LD 1.13.0-PRE persists subscriptions lazily; a subscription deleted
    through the API could stay in its MongoDB collection, invisible to the API,
    and be reloaded (and notified) after a broker restart (incident I6). Between
    runs no subscription may exist, so the collection is emptied as well.
    """
    for sid in broker_subscription_ids() or []:
        broker_exec(f"/ngsi-ld/v1/subscriptions/{sid}", method="DELETE")
    sh(["docker", "exec", "ztdt-mongo", "mongo", "orion", "--quiet", "--eval",
        "db.csubs.deleteMany({})"], check=False)


def versions():
    info = {}
    status, body = broker_exec("/version")
    try:
        info["orion"] = json.loads(body)
    except ValueError:
        info["orion"] = body
    # Only the deployment's images (the host's other images are not recorded).
    keep = ("ztdt-plane", "fiware/orion-ld", "mongo:4.4", "ghcr.io/shopify/toxiproxy",
            "python:3.12-slim", "postgis/postgis", "scorpiobroker/")
    info["images"] = [line for line in sh(["docker", "images", "--format",
                                           "{{.Repository}}:{{.Tag}} {{.ID}} {{.Digest}}"]).splitlines()
                      if line.startswith(keep)]
    info["docker"] = sh(["docker", "version", "--format", "{{.Server.Version}}"])
    info["kernel"] = sh(["uname", "-r"])
    info["cpu"] = sh(["bash", "-c", "LC_ALL=C lscpu | grep 'Model name'"], check=False)
    return info


class StatsSampler:
    """Samples ``docker stats`` of the deployment's containers periodically."""

    def __init__(self, interval=1.0):
        self.interval = interval
        self.samples = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self._stop.is_set():
            t = time.time()
            out = sh(["docker", "stats", "--no-stream", "--format",
                      "{{.Name}};{{.CPUPerc}};{{.MemUsage}};{{.NetIO}}"], check=False)
            for line in out.splitlines():
                name, cpu, mem, net = (line.split(";") + ["", "", ""])[:4]
                if name.startswith("ztdt-"):
                    self.samples.append({"t": t, "name": name, "cpu": _pct(cpu),
                                         "mem_mib": _mib(mem.split("/")[0]),
                                         "net": net.strip()})
            self._stop.wait(self.interval)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=10)
        return self.samples


def _pct(text):
    try:
        return float(text.strip().rstrip("%"))
    except ValueError:
        return None


def _mib(text):
    text = text.strip()
    units = {"KiB": 1 / 1024, "MiB": 1.0, "GiB": 1024.0, "B": 1 / (1024 * 1024)}
    for unit, factor in units.items():
        if text.endswith(unit):
            try:
                return float(text[: -len(unit)]) * factor
            except ValueError:
                return None
    return None
