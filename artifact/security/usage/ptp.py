"""
Policy Translation Point.

Compiles an ODRL usage policy into an executable rule set that the usage Policy
Decision Point evaluates over a stream of consumption traces. The compiled form
is the "CEP program" of the architecture: a list of stateful conditions, each
holding whatever it needs to decide on the next event without re-reading the
whole history.

Four ODRL constraint families are supported, chosen because they are the ones
the threat model actually needs:

``count`` over a window
    frequency and volume bounds, which answer T9 (excessive extraction);
``purpose``
    purpose limitation, which answers T8 (prohibited use);
``elapsedTime``
    temporal validity of the permission;
``event``
    liveness, i.e. the absence of traces treated as a violation (T11).

Anything else in the policy document is rejected at compile time rather than
silently ignored, so that a policy cannot appear to be enforced when it is not.
"""
import json
import logging
import time

logger = logging.getLogger(__name__)

SUPPORTED_OPERANDS = {"count", "purpose", "elapsedTime", "event"}

#: Where each constraint family can be decided (version 2).
#:
#: ``observable``  the provider can decide it from what it delivers, without any
#:                 cooperation of the consumer: the number of notifications in a
#:                 window, the validity period of the permission. With the gate
#:                 in place these are checked *before* a notification is released,
#:                 so enforcement is preventive.
#: ``attested``    only the consumer knows: the purpose it uses the data for, and
#:                 whether it is still reporting at all. These are decided from the
#:                 consumer's own traces, so they detect a violation that a
#:                 *cooperative* consumer reports, and say nothing about a consumer
#:                 that lies.
OBSERVABILITY = {
    "count": "observable",
    "elapsedTime": "observable",
    "purpose": "attested",
    "event": "attested",
}


class CompiledRule:
    """One executable condition derived from an ODRL constraint.

    Attributes:
        operand (str): The ODRL left operand this rule enforces.
        operator (str): The ODRL operator, e.g. ``lteq`` or ``eq``.
        value: The right operand, already coerced to its natural type.
        window_seconds (float | None): Length of the sliding window for
            ``count`` rules.
        events (list[float]): Timestamps observed inside the window.
        started_at (float): Time at which evaluation began.
        last_event (float): Time of the most recent trace.
    """

    def __init__(self, operand, operator, value, window_seconds=None):
        self.operand = operand
        self.operator = operator
        self.value = value
        self.window_seconds = window_seconds
        self.events = []
        self.started_at = time.time()
        self.last_event = self.started_at

    def evaluate(self, trace, now=None):
        """Test one trace against this rule.

        Args:
            trace (dict): A consumption trace, carrying at least ``operation``
                and optionally ``purpose``.
            now (float | None): Wall-clock time; defaults to ``time.time()``.

        Returns:
            tuple[bool, str]: ``(True, "")`` when the rule still holds, or
            ``(False, reason)`` when this trace violates it.
        """
        moment = time.time() if now is None else now
        self.last_event = moment

        if self.operand == "count":
            self.events.append(moment)
            if self.window_seconds:
                cutoff = moment - self.window_seconds
                self.events = [t for t in self.events if t >= cutoff]
            observed = len(self.events)
            if self.operator in ("lteq", "lt") and observed > self.value:
                return False, (f"count {observed} exceeds {self.value} "
                               f"per {self.window_seconds}s window")
            return True, ""

        if self.operand == "purpose":
            declared = trace.get("purpose")
            if self.operator == "eq" and declared != self.value:
                return False, f"purpose {declared!r} is not the permitted {self.value!r}"
            if self.operator == "neq" and declared == self.value:
                return False, f"purpose {declared!r} is forbidden"
            return True, ""

        if self.operand == "elapsedTime":
            elapsed = moment - self.started_at
            if self.operator in ("lteq", "lt") and elapsed > self.value:
                return False, f"permission expired after {self.value}s"
            return True, ""

        return True, ""

    def check_liveness(self, now=None):
        """Test whether the absence of traces has itself become a violation.

        Only ``event`` rules are live-checked. A consumer that stops reporting
        while continuing to receive data is indistinguishable from one that has
        stopped consuming, so silence beyond the declared interval is treated as
        a violation rather than as compliance.

        Args:
            now (float | None): Wall-clock time; defaults to ``time.time()``.

        Returns:
            tuple[bool, str]: ``(True, "")`` when alive, ``(False, reason)``
            when the silence exceeds the bound.
        """
        if self.operand != "event":
            return True, ""
        moment = time.time() if now is None else now
        silence = moment - self.last_event
        if silence > self.value:
            return False, f"no trace for {silence:.1f}s, bound is {self.value}s"
        return True, ""


class CompiledPolicy:
    """An ODRL policy translated into executable rules.

    Attributes:
        uid (str): Policy identifier.
        target (str): The asset the policy applies to.
        assignee (str): The subject the permission is granted to.
        action (str): The permitted action.
        rules (list[CompiledRule]): The compiled constraints.
        remedy (str): The corrective action the PxP applies on violation.
    """

    def __init__(self, uid, target, assignee, action, rules, remedy):
        self.uid = uid
        self.target = target
        self.assignee = assignee
        self.action = action
        self.rules = rules
        self.remedy = remedy

    def applies_to(self, trace):
        """Test whether this policy governs a given trace.

        Args:
            trace (dict): A consumption trace.

        Returns:
            bool: True when the trace's subject and target match the policy.
        """
        if self.assignee not in ("*", trace.get("subject")):
            return False
        return self.target in ("*", trace.get("target"))

    def evaluate(self, trace, now=None):
        """Evaluate every rule of the policy against one trace.

        Args:
            trace (dict): A consumption trace.
            now (float | None): Wall-clock time.

        Returns:
            tuple[bool, str]: Compliance and, when violated, the reason.
        """
        for rule in self.rules:
            compliant, reason = rule.evaluate(trace, now=now)
            if not compliant:
                return False, reason
        return True, ""

    def check_liveness(self, now=None):
        """Run the liveness check of every ``event`` rule.

        Args:
            now (float | None): Wall-clock time.

        Returns:
            tuple[bool, str]: Compliance and, when violated, the reason.
        """
        for rule in self.rules:
            alive, reason = rule.check_liveness(now=now)
            if not alive:
                return False, reason
        return True, ""

    def reset(self):
        """Restart every rule's window and timers."""
        now = time.time()
        for rule in self.rules:
            rule.events.clear()
            rule.started_at = now
            rule.last_event = now


def translate(document):
    """Compile an ODRL policy document into an executable policy.

    Args:
        document (dict): A parsed ODRL policy with a single ``permission``
            entry, as produced by the Policy Administration Point.

    Returns:
        CompiledPolicy: The executable form.

    Raises:
        ValueError: If the document declares a constraint this Policy
            Translation Point cannot enforce. Failing loudly is deliberate: a
            silently dropped constraint would make the plane claim a guarantee
            it does not provide.
    """
    permissions = document.get("permission") or []
    if not permissions:
        raise ValueError("policy carries no permission")
    permission = permissions[0]

    rules = []
    for constraint in permission.get("constraint", []):
        operand = constraint.get("leftOperand")
        if operand not in SUPPORTED_OPERANDS:
            raise ValueError(f"unsupported ODRL leftOperand {operand!r}; "
                             f"supported: {sorted(SUPPORTED_OPERANDS)}")
        rules.append(CompiledRule(
            operand=operand,
            operator=constraint.get("operator", "eq"),
            value=constraint.get("rightOperand"),
            window_seconds=constraint.get("windowSeconds"),
        ))

    compiled = CompiledPolicy(
        uid=document.get("uid", "policy:unnamed"),
        target=permission.get("target", "*"),
        assignee=permission.get("assignee", "*"),
        action=permission.get("action", "use"),
        rules=rules,
        remedy=document.get("remedy", "revokeSubscription"),
    )
    logger.info("Translated policy %s into %d executable rule(s)", compiled.uid, len(rules))
    return compiled


def partition(document, gate_available, broker_counter=False):
    """Split a policy by where each of its constraints is observable.

    Args:
        document (dict): The ODRL policy document.
        gate_available (bool): Whether notifications cross the provider-side gate.

    Returns:
        tuple[list[dict], CompiledPolicy, list[dict]]: ``gate_rules`` (executable
        at the gate, serialisable), ``trace_policy`` (the attested part, evaluated
        over traces) and ``timers`` (validity periods the control plane enforces
        on its own clock). Without a gate, a ``count`` constraint can only be
        decided from traces, i.e. it degrades to an attested constraint; the
        returned policy says so in ``degraded``. With ``broker_counter`` (the
        polling baseline), a ``count`` constraint is instead decided from the
        broker's per-subscription delivery counter (``timesSent``), polled by
        the control plane: ``trace_policy.poll_rules``.
    """
    compiled = translate(document)
    gate_rules, trace_rules, timers, degraded, poll_rules = [], [], [], [], []
    for rule in compiled.rules:
        if rule.operand == "count":
            if gate_available:
                gate_rules.append({"operand": "count", "max": int(rule.value),
                                   "window": float(rule.window_seconds or 0)})
            elif broker_counter:
                poll_rules.append({"operand": "count", "max": int(rule.value),
                                   "window": float(rule.window_seconds or 0)})
            else:
                trace_rules.append(rule)
                degraded.append("count")
        elif rule.operand == "elapsedTime":
            timers.append({"operand": "elapsedTime", "seconds": float(rule.value)})
            if gate_available:
                gate_rules.append({"operand": "elapsedTime", "seconds": float(rule.value)})
        else:
            trace_rules.append(rule)
    trace_policy = CompiledPolicy(compiled.uid, compiled.target, compiled.assignee,
                                  compiled.action, trace_rules, compiled.remedy)
    trace_policy.degraded = degraded
    trace_policy.poll_rules = poll_rules
    return gate_rules, trace_policy, timers


def translate_file(path):
    """Compile an ODRL policy stored on disk.

    Args:
        path (str): Path to the policy JSON document.

    Returns:
        CompiledPolicy: The executable form.
    """
    with open(path, encoding="utf-8") as handle:
        return translate(json.load(handle))
