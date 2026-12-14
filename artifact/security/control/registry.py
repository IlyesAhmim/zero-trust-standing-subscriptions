"""
Subscription authorisation registry: the state machine of the control plane.

A subscription is a standing authorisation. Version 1 treated its revocation as
an *action* (one DELETE, assumed to succeed). This module treats it as a
*state*, with explicit transitions, so that the plane never believes a stream
is stopped when it has not observed it stopped.

The module is deliberately pure: every method mutates the registry's own data
and returns a list of *actions* (tuples) for an executor to carry out. The
service (``ctl.py``) executes them against the gate and the broker and feeds the
outcomes back as events; the model checker (``modelcheck/explore.py``) feeds
back every possible outcome instead, exhaustively. Both drive this same code.

States of a subscription::

    PENDING  --created(ok)-->  ACTIVE  --trigger-->  REVOKING  --verified-->  REVOKED
       |                         |                      ^  |
       |--created(fail)--> ABORTED                      |  +--delete/verify failed--> (retry)
       |                      |  +--owner delete--> CLOSING --verified--> CLOSED
       |                      +--found at the broker (reconcile)--^
       +--created(ok) after a trigger, a block or a withdrawn grant --> REVOKING

A trigger that finds a subscription still PENDING (its creation in flight)
blocks it at the gate at once and marks it; its creation outcome then revokes
it (version 2.1; version 2.0 left it deliverable until the creation outcome).

Actions::

    ("gate_allow", sid, owner, asset, policy, v) enable delivery of sid at the gate
    ("gate_block", sid, v)                       disable delivery of sid at the gate

Gate actions carry a per-subscription version ``v``. They are executed by
concurrent threads and can reach the gate out of order (an ``allow`` issued at
binding overtaken by the ``block`` of a racing revocation); the gate applies an
update only if its version is not older than the one it holds, and remembers a
block even for a subscription it has not seen yet. Without versions the model
checker exhibits the reordering in which the gate ends up allowing a revoked
subscription (``modelcheck/explore.py --no-versions``).
    ("broker_delete", sid)                       DELETE the subscription at the broker
    ("broker_verify", sid)                       read it back (expect 404)
    ("retry", sid, delay_seconds)                schedule another broker_delete
    ("invalidate", subject, asset)               tell the PEP its grant cache is stale
    ("event", dict)                              append to the audit/measurement log

Every gate action is retried by the executor until the gate acknowledges it
(version 2.1); the model checker shows that without this the gate-only
configuration cannot recover from one lost block.
"""
import re

PENDING = "PENDING"
ACTIVE = "ACTIVE"
REVOKING = "REVOKING"
REVOKED = "REVOKED"
CLOSING = "CLOSING"
CLOSED = "CLOSED"
ABORTED = "ABORTED"
GATED = "GATED"      # gate-only mode: delivery disabled at the gate, broker untouched
LAPSING = "LAPSING"  # lease baseline: no longer renewed, expires at the broker

LIVE_STATES = (PENDING, ACTIVE)
TERMINAL_STATES = (REVOKED, CLOSED, ABORTED, GATED, LAPSING)

_SID = re.compile(r"^urn:ngsi-ld:Subscription:[A-Za-z0-9._~:-]{1,128}$")
_ENDPOINT = re.compile(r"^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$")


def valid_sid(sid):
    """Subscription identifiers end up in URLs of broker calls: ASCII URN only."""
    return isinstance(sid, str) and bool(_SID.match(sid))


def valid_endpoint(uri):
    """A notification endpoint the gate can forward to: http(s), ASCII host and
    path, no query, no user info. Version 2.0 accepted any suffix after a
    registered prefix; a non-ASCII suffix made the gate's HTTP client raise in a
    forwarding worker, which then died holding its slot."""
    return isinstance(uri, str) and len(uri) <= 512 and bool(_ENDPOINT.match(uri))


class Sub:
    """One registered subscription."""

    __slots__ = ("sid", "owner", "asset", "policy", "endpoint", "state",
                 "attempts", "times", "trigger", "gver", "token")

    def __init__(self, sid, owner, asset, policy, endpoint, state=PENDING, token=None):
        self.sid = sid
        self.owner = owner
        self.asset = asset
        self.policy = policy
        self.endpoint = endpoint
        self.state = state
        self.attempts = 0
        self.times = {}
        self.trigger = None
        self.gver = 0
        self.token = token

    def next_gver(self):
        self.gver += 1
        return self.gver

    def to_dict(self):
        return {name: getattr(self, name) for name in self.__slots__}

    @classmethod
    def from_dict(cls, data):
        sub = cls(data["sid"], data["owner"], data["asset"], data["policy"],
                  data["endpoint"], data["state"])
        sub.attempts = data.get("attempts", 0)
        sub.times = dict(data.get("times") or {})
        sub.trigger = data.get("trigger")
        sub.gver = data.get("gver", 0)
        sub.token = data.get("token")
        return sub

    def key(self):
        return (self.sid, self.owner, self.asset, self.policy, self.state, self.gver,
                self.trigger is not None)


class Registry:
    """Grants, blocks and subscriptions, with their transition rules.

    Args:
        modes (dict): enforcement modes, see ``config.DEFAULT_MODES``.
        retry_base (float): first retry delay of a failed revocation, seconds.
        retry_max (float): ceiling of the exponential back-off, seconds.
    """

    def __init__(self, modes, retry_base=0.05, retry_max=2.0):
        self.modes = dict(modes)
        self.retry_base = retry_base
        self.retry_max = retry_max
        self.grants = {}      # (subject, asset) -> policy uid
        self.granted = {}     # (subject, asset) -> (granted_at, valid_until or None)
        self.blocks = {}      # (subject, asset) -> reason
        self.endpoints = {}   # subject -> list of permitted endpoint prefixes
        self.subs = {}        # sid -> Sub

    # ------------------------------------------------------------ provisioning
    def grant(self, subject, asset, policy, now=0.0, validity=None):
        """Grant ``subject`` the use of ``asset`` under ``policy``.

        ``validity`` (seconds, from the policy's ``elapsedTime``) is anchored to
        the grant, not to a subscription: version 2.0 restarted it at every
        subscription, so deleting and re-subscribing extended it indefinitely.
        """
        self.grants[(subject, asset)] = policy
        self.granted[(subject, asset)] = (now, now + validity if validity else None)
        return [("event", {"kind": "grant", "subject": subject, "asset": asset,
                           "policy": policy, "t": now,
                           "valid_until": self.granted[(subject, asset)][1]})]

    def grant_time(self, subject, asset):
        return self.granted.get((subject, asset), (None, None))[0]

    def register_endpoint(self, subject, prefix):
        if not valid_endpoint(prefix):
            return {"ok": False, "reason": "invalid_endpoint_prefix"}, []
        self.endpoints.setdefault(subject, [])
        if prefix not in self.endpoints[subject]:
            self.endpoints[subject].append(prefix)
        return {"ok": True}, []

    def reinstate(self, subject, asset):
        """Lift a block; an administrator's decision, never automatic."""
        self.blocks.pop((subject, asset), None)
        return [("event", {"kind": "reinstate", "subject": subject, "asset": asset}),
                ("invalidate", subject, asset)]

    # ----------------------------------------------------------------- binding
    def bind(self, sid, subject, asset, endpoint, now=0.0, token=None):
        """Decide whether a subscription may be created, and bind its policy.

        Returns ``(decision, actions)`` where ``decision`` is a dict carrying
        ``ok`` and, when refused, ``reason``. ``token`` is the gate capability
        the executor generated for this subscription (random, 128 bits).
        """
        required = self.modes.get("binding", "required") == "required"
        policy = self.grants.get((subject, asset))
        if sid in self.subs:
            return {"ok": False, "reason": "duplicate_id"}, []
        if required:
            if not valid_sid(sid):
                return {"ok": False, "reason": "invalid_id"}, []
            if policy is None:
                return {"ok": False, "reason": "no_grant"}, []
            if self.modes.get("block_resubscribe", True) and (subject, asset) in self.blocks:
                return {"ok": False, "reason": "blocked"}, []
            valid_until = self.granted.get((subject, asset), (None, None))[1]
            if valid_until is not None and now > valid_until:
                return {"ok": False, "reason": "grant_expired"}, []
            # Fail closed: a subject with no registered endpoint may not
            # subscribe at all (version 2.0 skipped the check in that case).
            allowed = self.endpoints.get(subject) or []
            if not valid_endpoint(endpoint) or not any(endpoint.startswith(p) for p in allowed):
                return {"ok": False, "reason": "endpoint_not_registered"}, []
            live = sum(1 for s in self.subs.values()
                       if s.owner == subject and s.asset == asset and s.state in LIVE_STATES)
            cap = self.modes.get("max_subs")
            if cap and live >= int(cap):
                return {"ok": False, "reason": "too_many_subscriptions"}, []
        sub = Sub(sid, subject, asset, policy, endpoint, token=token or sid)
        sub.times["bind"] = now
        self.subs[sid] = sub
        actions = [("event", {"kind": "bind", "sid": sid, "subject": subject,
                              "asset": asset, "policy": policy, "t": now})]
        if self.modes.get("gate"):
            actions.insert(0, ("gate_allow", sid, subject, asset, policy, sub.next_gver()))
        return {"ok": True, "policy": policy}, actions

    def created(self, sid, ok, now=0.0):
        """Outcome of the broker's creation of a bound subscription."""
        sub = self.subs.get(sid)
        if sub is None or sub.state != PENDING:
            return []
        if not ok:
            sub.state = ABORTED
            actions = [("event", {"kind": "abort", "sid": sid, "t": now})]
            if self.modes.get("gate"):
                actions.insert(0, ("gate_block", sid, sub.next_gver()))
            return actions
        sub.times["active"] = now
        required = self.modes.get("binding") == "required"
        blocked = (sub.owner, sub.asset) in self.blocks
        withdrawn = required and (sub.owner, sub.asset) not in self.grants
        corrective = self.modes.get("revocation", "confirmed") != "none"
        if corrective and (sub.trigger is not None or (required and (blocked or withdrawn))):
            # A revocation raced the creation: the subscription was bound before
            # the trigger and reached the broker after it. It must not survive.
            sub.trigger = sub.trigger or self.blocks.get((sub.owner, sub.asset), "grant_withdrawn")
            return self._start_revocation(sub, now, raced=True)
        sub.state = ACTIVE
        return [("event", {"kind": "active", "sid": sid, "t": now})]

    # --------------------------------------------------------------- triggers
    def trigger(self, subject, asset, reason, now=0.0, sid=None, kind="violation"):
        """A usage violation, a policy change or a trust collapse.

        Scope ``subject_asset`` acts on every live subscription of the subject on
        the asset and blocks re-subscription; scope ``id`` acts on ``sid`` only.
        """
        revocation = self.modes.get("revocation", "confirmed")
        actions = [("event", {"kind": "trigger", "trigger": kind, "subject": subject,
                              "asset": asset, "sid": sid, "reason": reason, "t": now})]
        if revocation == "none":
            return actions
        if kind == "violation" and not self.modes.get("usage_control", True):
            return actions
        scope = self.modes.get("scope", "subject_asset")
        # The legacy ablation (version 1) knew only created subscriptions.
        live = (ACTIVE,) if revocation == "legacy" else LIVE_STATES
        if scope == "subject_asset":
            if self.modes.get("block_resubscribe", True):
                self.blocks[(subject, asset)] = reason
                actions.append(("invalidate", subject, asset))
            targets = [s for s in self.subs.values()
                       if s.owner == subject and s.asset == asset and s.state in live]
        else:
            if sid is None:
                return actions
            target = self.subs.get(sid)
            targets = [target] if target is not None and target.state in live else []
        for sub in sorted(targets, key=lambda s: s.sid):
            if sub.state == PENDING:
                # Creation still in flight: shut the gate now, revoke on the
                # creation outcome (created) or on reconciliation.
                if sub.trigger is None:
                    sub.trigger = reason
                    sub.times["decision"] = now
                    if self.modes.get("gate"):
                        actions.append(("gate_block", sub.sid, sub.next_gver()))
                    actions.append(("event", {"kind": "doomed", "sid": sub.sid, "t": now}))
                continue
            sub.trigger = reason
            actions.extend(self._start_revocation(sub, now))
        return actions

    def revoke_grant(self, subject, asset, now=0.0):
        """Policy change: the provider withdraws a consumer's permission."""
        self.grants.pop((subject, asset), None)
        self.granted.pop((subject, asset), None)
        actions = [("invalidate", subject, asset)]
        actions.extend(self.trigger(subject, asset, "policy_change", now, kind="policy"))
        return actions

    def _start_revocation(self, sub, now, raced=False):
        revocation = self.modes.get("revocation", "confirmed")
        sub.times["decision"] = now
        actions = []
        if self.modes.get("gate"):
            actions.append(("gate_block", sub.sid, sub.next_gver()))
        if revocation == "lease":
            # Lease baseline: the subscription was created with an expiry
            # (expiresAt) that the control plane keeps renewing while it is
            # authorised; revoking means no longer renewing it.
            sub.state = LAPSING
            actions.append(("event", {"kind": "lapsing", "sid": sub.sid, "t": now}))
            return actions
        if revocation == "gate_only":
            # The notification-path alternative: stop delivery at the gate and
            # leave the standing subscription at the broker.
            sub.state = GATED
            actions.append(("event", {"kind": "gated", "sid": sub.sid, "t": now}))
            return actions
        if revocation == "legacy":
            # Version-1 behaviour, kept as an ablation: the subscription is
            # recorded as revoked before anything has been done to it.
            sub.state = REVOKED
            actions.append(("broker_delete", sub.sid))
        else:
            sub.state = REVOKING
            sub.attempts = 0
            actions.append(("broker_delete", sub.sid))
        actions.append(("event", {"kind": "revoking", "sid": sub.sid, "raced": raced,
                                  "t": now}))
        return actions

    # ------------------------------------------------------- broker feedback
    def delete_done(self, sid, status, now=0.0):
        """Outcome of a broker DELETE: 204 removed, 404 already absent."""
        sub = self.subs.get(sid)
        if sub is None:
            return []
        sub.times.setdefault("delete_acks", 0)
        if sub.state not in (REVOKING, CLOSING):
            return []          # legacy: the state was already final, nothing waits
        if status in (200, 204, 404):
            sub.times["delete_ack"] = now
            return [("broker_verify", sid)]
        return self._schedule_retry(sub, now, f"delete_status_{status}")

    def verify_done(self, sid, exists, now=0.0):
        """Outcome of the read-back that confirms a removal."""
        sub = self.subs.get(sid)
        if sub is None or sub.state not in (REVOKING, CLOSING):
            return []
        if exists:
            return self._schedule_retry(sub, now, "still_present")
        sub.times["confirmed"] = now
        sub.state = REVOKED if sub.state == REVOKING else CLOSED
        return [("event", {"kind": sub.state.lower(), "sid": sid, "t": now,
                           "attempts": sub.attempts})]

    def _schedule_retry(self, sub, now, why):
        sub.attempts += 1
        delay = min(self.retry_max, self.retry_base * (2 ** (sub.attempts - 1)))
        return [("event", {"kind": "retry", "sid": sub.sid, "why": why,
                           "attempt": sub.attempts, "t": now}),
                ("retry", sub.sid, delay)]

    def retry_due(self, sid):
        """A scheduled retry fires."""
        sub = self.subs.get(sid)
        if sub is None or sub.state not in (REVOKING, CLOSING):
            return []
        return [("broker_delete", sid)]

    # ------------------------------------------------------------ owner ops
    def owner_of(self, sid):
        sub = self.subs.get(sid)
        return sub.owner if sub else None

    def owner_delete(self, sid, subject, now=0.0):
        sub = self.subs.get(sid)
        if sub is None:
            return {"ok": False, "reason": "unknown_subscription"}, []
        if sub.owner != subject:
            return {"ok": False, "reason": "not_owner"}, []
        if sub.state != ACTIVE:
            return {"ok": False, "reason": f"state_{sub.state}"}, []
        sub.state = CLOSING
        actions = [("broker_delete", sid)]
        if self.modes.get("gate"):
            actions.insert(0, ("gate_block", sid, sub.next_gver()))
        return {"ok": True}, actions

    # ---------------------------------------------------------- reconciliation
    def reconcile(self, broker_ids, now=0.0):
        """Compare the broker's subscriptions with the registry.

        * a subscription the registry has never bound (created around the PEP)
          is deleted: it is ungoverned by construction;
        * a subscription the registry holds as REVOKING/CLOSING is deleted again;
        * one it holds as REVOKED/CLOSED but which reappeared (e.g. a database
          restore) goes back to REVOKING: the registry's belief was refuted;
        * one it holds as ABORTED (its creation was reported failed, e.g. timed
          out, but the broker did create it) is closed: version 2.0 ignored it,
          and without the gate it delivered indefinitely.
        """
        actions = []
        governed = self.modes.get("binding") == "required"
        for sid in sorted(broker_ids):
            pending = self.subs.get(sid)
            if pending is not None and pending.state == PENDING:
                continue      # its creation outcome is handled by created()
            sub = self.subs.get(sid)
            if sub is None:
                if governed:
                    actions.append(("event", {"kind": "orphan", "sid": sid, "t": now}))
                    actions.append(("broker_delete", sid))
                continue
            if sub.state in (REVOKED, CLOSED) and self.modes.get("revocation") == "confirmed":
                sub.state = REVOKING if sub.state == REVOKED else CLOSING
                actions.append(("event", {"kind": "reappeared", "sid": sid, "t": now}))
                actions.append(("broker_delete", sid))
            elif sub.state in (REVOKING, CLOSING):
                actions.append(("broker_delete", sid))
            elif sub.state == ABORTED and governed:
                sub.state = CLOSING
                sub.attempts = 0
                actions.append(("event", {"kind": "aborted_present", "sid": sid, "t": now}))
                if self.modes.get("gate"):
                    actions.append(("gate_block", sid, sub.next_gver()))
                actions.append(("broker_delete", sid))
        return actions

    def recover(self):
        """Actions to re-issue after a restart from persisted state."""
        actions = []
        for sub in sorted(self.subs.values(), key=lambda s: s.sid):
            if sub.state in (REVOKING, CLOSING):
                if self.modes.get("gate"):
                    actions.append(("gate_block", sub.sid, sub.gver))
                actions.append(("broker_delete", sub.sid))
            elif sub.state in (ACTIVE, PENDING) and self.modes.get("gate"):
                if sub.trigger is not None:
                    # A PENDING subscription doomed by a trigger: its latest
                    # gate update is a block. Re-sending an allow at that
                    # version (version 2.1 before the fix) re-opened the gate
                    # if the block had been lost with the crash; found by the
                    # state-space exploration.
                    actions.append(("gate_block", sub.sid, sub.gver))
                else:
                    actions.append(("gate_allow", sub.sid, sub.owner, sub.asset, sub.policy,
                                    sub.gver))
            elif sub.state in (GATED, REVOKED, CLOSED, ABORTED) and self.modes.get("gate"):
                actions.append(("gate_block", sub.sid, sub.gver))
        for subject, asset in sorted(self.blocks):
            actions.append(("invalidate", subject, asset))
        return actions

    # ------------------------------------------------------------ inspection
    def is_blocked(self, subject, asset):
        return (subject, asset) in self.blocks

    def has_grant(self, subject, asset):
        return (subject, asset) in self.grants

    def owned(self, subject):
        return sorted(s.sid for s in self.subs.values()
                      if s.owner == subject and s.state in LIVE_STATES)

    def snapshot(self):
        """Hashable abstraction of the whole registry (model checking)."""
        return (tuple(sorted(self.grants.items())),
                tuple(sorted(self.blocks)), tuple(sorted(self.endpoints.items(), key=repr)),
                tuple(sorted(s.key() for s in self.subs.values())))

    def to_dict(self):
        return {"grants": [[s, a, p] for (s, a), p in self.grants.items()],
                "granted": [[s, a, t, u] for (s, a), (t, u) in self.granted.items()],
                "blocks": [[s, a, r] for (s, a), r in self.blocks.items()],
                "endpoints": self.endpoints,
                "subs": [s.to_dict() for s in self.subs.values()]}

    def load_dict(self, data):
        self.grants = {(s, a): p for s, a, p in data.get("grants", [])}
        self.granted = {(s, a): (t, u) for s, a, t, u in data.get("granted", [])}
        self.blocks = {(s, a): r for s, a, r in data.get("blocks", [])}
        self.endpoints = {k: list(v) for k, v in (data.get("endpoints") or {}).items()}
        self.subs = {d["sid"]: Sub.from_dict(d) for d in data.get("subs", [])}
