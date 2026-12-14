"""
Policy Decision Point for access control.

Evaluates an access request against an attribute-based policy set and the
subject's current trust score, and returns one of three decisions:

``permit``
    the request is forwarded unchanged;
``constrain``
    the request is forwarded with reduced privileges, which in this
    architecture means read-only;
``deny``
    the request never reaches the Context Manager.

The policy set is a JSON document loaded from ``policies/``; it plays the role
of the Policy Administration Point's database.

Policies are combined with **deny-overrides**, the conservative XACML combining
algorithm: every matching prohibition is evaluated before any permission, and a
single matching deny refuses the request whatever else the set says. An implicit
final deny closes the set, so the absence of a matching policy is a refusal
rather than a permission.

The alternative, first-match-wins, was tried first and rejected: a prohibition
placed after a broader permission never fires, which silently disabled the
actuation prohibition (T5) while the policy set still appeared to contain it.
That failure mode is exactly what SR10 - policy consistency - exists to prevent,
so the combining algorithm is part of the architecture, not an implementation
detail.
"""
import fnmatch
import json
import logging
import os

from config.config import POLICIES_FOLDER

logger = logging.getLogger(__name__)

#: Decisions, in the order of decreasing privilege.
PERMIT = "permit"
CONSTRAIN = "constrain"
DENY = "deny"

#: Trust regions in which a request may be forwarded at all.
_REGION_PRIVILEGE = {
    "trusted": PERMIT,
    "limited": CONSTRAIN,
    "suspicious": DENY,
    "denied": DENY,
}


class PolicyDecisionPoint:
    """Evaluates access requests against a policy set.

    Args:
        policy_file (str | None): Path to the policy JSON. Defaults to
            ``policies/access_policies.json``.
    """

    def __init__(self, policy_file=None):
        self.policy_file = policy_file or os.path.join(POLICIES_FOLDER, "access_policies.json")
        self.policies = []
        self.decisions = 0
        self.load()

    def load(self):
        """Read the policy set from disk.

        Returns:
            int: The number of policies loaded.
        """
        with open(self.policy_file, encoding="utf-8") as handle:
            document = json.load(handle)
        self.policies = document.get("policies", [])
        logger.info("Loaded %d access policies from %s",
                    len(self.policies), os.path.basename(self.policy_file))
        return len(self.policies)

    def evaluate(self, roles, path, method, trust_region):
        """Decide whether a request may proceed.

        The trust region acts as a ceiling on the policy's own decision: a
        policy may permit an operation that a degraded trust region then
        reduces to read-only or refuses outright. This is what makes the
        authorisation adaptive rather than static.

        Args:
            roles (list[str]): Roles carried by the validated token.
            path (str): Requested resource path.
            method (str): HTTP verb.
            trust_region (str): Region returned by the trust algorithm.

        Returns:
            tuple[str, str]: The decision and a short reason, suitable for the
            audit log and for the experiment result files.
        """
        self.decisions += 1
        ceiling = _REGION_PRIVILEGE.get(trust_region, DENY)
        if ceiling == DENY:
            return DENY, f"trust_region:{trust_region}"

        matching = [policy for policy in self.policies
                    if _matches(policy, roles, path, method)]

        # Deny-overrides: a single matching prohibition refuses the request,
        # whatever permissions the set also contains.
        for policy in matching:
            if policy.get("effect", DENY) == DENY:
                return DENY, f"policy:{policy.get('id', '?')}"

        for policy in matching:
            if ceiling == CONSTRAIN and method not in ("GET", "HEAD"):
                return CONSTRAIN, f"trust_region:{trust_region}"
            return PERMIT, f"policy:{policy.get('id', '?')}"

        return DENY, "no_matching_policy"


def _matches(policy, roles, path, method):
    """Test whether a policy applies to a request.

    Args:
        policy (dict): One entry of the policy set.
        roles (list[str]): Roles carried by the token.
        path (str): Requested resource path.
        method (str): HTTP verb.

    Returns:
        bool: True when every declared condition of the policy is satisfied.
    """
    required_roles = policy.get("roles", ["*"])
    if "*" not in required_roles and not set(required_roles) & set(roles):
        return False

    allowed_methods = policy.get("methods", ["*"])
    if "*" not in allowed_methods and method not in allowed_methods:
        return False

    for pattern in policy.get("resources", ["*"]):
        if fnmatch.fnmatch(path, pattern):
            return True
    return False
