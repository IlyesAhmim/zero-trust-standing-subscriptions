"""
Regression tests for the security plane.

Each test here corresponds to a defect found while running the experiments, and
exists so that the defect cannot come back unnoticed. They are deliberately
narrow: the point is not coverage, it is that the four mechanisms which failed
silently once now fail loudly.

Run with::

    ./.venv/bin/python -m unittest discover tests -v
"""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.config import POLICIES_FOLDER, TOKEN_SECRET  # noqa: E402
from security import tokens  # noqa: E402
from security.pdp import CONSTRAIN, DENY, PERMIT, PolicyDecisionPoint  # noqa: E402
from security.trust import TrustAlgorithm  # noqa: E402
from security.usage import ptp  # noqa: E402


class TokenTests(unittest.TestCase):
    """The JWT implementation must reject what it claims to reject."""

    def test_round_trip(self):
        token = tokens.mint("alice", ["consumer"], TOKEN_SECRET, 60)
        valid, claims = tokens.verify(token, TOKEN_SECRET)
        self.assertTrue(valid)
        self.assertEqual(claims["sub"], "alice")
        self.assertEqual(claims["roles"], ["consumer"])

    def test_expired_is_refused(self):
        token = tokens.mint("alice", [], TOKEN_SECRET, ttl_seconds=-1)
        valid, reason = tokens.verify(token, TOKEN_SECRET)
        self.assertFalse(valid)
        self.assertEqual(reason, "expired")

    def test_forged_signature_is_refused(self):
        token = tokens.mint("alice", [], "the-wrong-secret", 60)
        valid, reason = tokens.verify(token, TOKEN_SECRET)
        self.assertFalse(valid)
        self.assertEqual(reason, "bad_signature")

    def test_malformed_is_refused(self):
        valid, reason = tokens.verify("not.a.jwt.at.all", TOKEN_SECRET)
        self.assertFalse(valid)
        self.assertEqual(reason, "malformed")


class PolicyCombiningTests(unittest.TestCase):
    """F1: a prohibition must fire wherever it sits in the policy set.

    Under first-match-wins, the actuation prohibition sat after a broader
    consumer permission and never fired. The policy set looked correct and the
    deployment was not.
    """

    def setUp(self):
        self.pdp = PolicyDecisionPoint()

    def test_actuation_is_denied_despite_a_preceding_permission(self):
        decision, reason = self.pdp.evaluate(
            ["consumer"], "/ngsi-ld/v1/entities/urn:x/actuation", "GET", "trusted")
        self.assertEqual(decision, DENY, f"actuation permitted, reason={reason}")

    def test_gateway_may_ingest(self):
        decision, _ = self.pdp.evaluate(
            ["gateway"], "/ngsi-ld/v1/entities/urn:x/attrs", "PATCH", "trusted")
        self.assertEqual(decision, PERMIT)

    def test_unmatched_request_is_denied(self):
        decision, reason = self.pdp.evaluate(["stranger"], "/anything", "GET", "trusted")
        self.assertEqual(decision, DENY)
        self.assertEqual(reason, "no_matching_policy")

    def test_degraded_trust_constrains_a_write(self):
        decision, _ = self.pdp.evaluate(
            ["gateway"], "/ngsi-ld/v1/entities/urn:x/attrs", "PATCH", "limited")
        self.assertEqual(decision, CONSTRAIN)

    def test_suspicious_trust_denies_outright(self):
        decision, _ = self.pdp.evaluate(
            ["consumer"], "/ngsi-ld/v1/entities", "GET", "suspicious")
        self.assertEqual(decision, DENY)


class TrustAlgorithmTests(unittest.TestCase):
    """F2 and F3: the rate feature must survive burstiness and not self-poison."""

    @staticmethod
    def _drive(algorithm, count, interval, start):
        """Issue a run of requests at a fixed interval.

        Args:
            algorithm (TrustAlgorithm): The algorithm under test.
            count (int): Number of requests.
            interval (float): Seconds between requests.
            start (float): Time of the first request.

        Returns:
            tuple[float, str, dict]: The last evaluation's result.
        """
        result = None
        for index in range(count):
            result = algorithm.evaluate(
                "gw", "/ngsi-ld/v1/entities/x/attrs", "PATCH", "10.0.0.1",
                now=start + index * interval)
        return result

    def test_weights_must_sum_to_one(self):
        with self.assertRaises(ValueError):
            TrustAlgorithm(weights={"auth_strength": 0.5, "anomaly": 0.2})

    def test_bursty_source_within_its_envelope_stays_trusted(self):
        """F3: an MMPP state change is not an attack.

        The traffic model switches rate by a factor of four by construction.
        Reading that as an attack refused every request from a legitimate
        gateway.
        """
        algorithm = TrustAlgorithm()
        now = time.time()
        self._drive(algorithm, 40, 0.20, now)              # ~5/s baseline
        _, region, _ = self._drive(algorithm, 40, 0.05, now + 9)   # ~20/s, 4x
        self.assertEqual(region, "trusted")

    def test_large_burst_degrades_privilege(self):
        algorithm = TrustAlgorithm()
        now = time.time()
        self._drive(algorithm, 40, 0.20, now)
        _, region, features = self._drive(algorithm, 150, 0.01, now + 9)
        self.assertNotEqual(region, "trusted")
        self.assertLess(features["rate_conformity"], 0.5)

    def test_baseline_does_not_absorb_a_sustained_burst(self):
        """F2: the baseline must not converge on the deviation."""
        algorithm = TrustAlgorithm()
        now = time.time()
        self._drive(algorithm, 40, 0.20, now)
        _, _, early = self._drive(algorithm, 40, 0.01, now + 9)
        _, _, late = self._drive(algorithm, 200, 0.01, now + 12)
        self.assertLessEqual(late["rate_conformity"], early["rate_conformity"] + 0.05,
                             "conformity recovered during a sustained burst: the "
                             "baseline is absorbing the deviation")

    def test_anomaly_score_lowers_trust(self):
        algorithm = TrustAlgorithm()
        now = time.time()
        self._drive(algorithm, 30, 0.20, now)
        algorithm.report_anomaly("gw", 1.0)
        _, _, features = self._drive(algorithm, 1, 0.20, now + 7)
        self.assertEqual(features["anomaly"], 0.0)

    def test_actuation_is_the_most_sensitive_operation(self):
        algorithm = TrustAlgorithm()
        _, _, features = algorithm.evaluate(
            "gw", "/ngsi-ld/v1/entities/x/actuation", "GET", "10.0.0.1")
        self.assertEqual(features["operation_risk"], 0.0)


class PolicyTranslationTests(unittest.TestCase):
    """The PTP must refuse what it cannot enforce, rather than drop it."""

    def test_unsupported_constraint_is_refused(self):
        with self.assertRaises(ValueError):
            ptp.translate({
                "uid": "policy:test",
                "permission": [{"target": "T", "assignee": "a", "action": "use",
                                "constraint": [{"leftOperand": "spatialCoordinates",
                                                "operator": "eq",
                                                "rightOperand": "somewhere"}]}],
            })

    def test_policy_without_permission_is_refused(self):
        with self.assertRaises(ValueError):
            ptp.translate({"uid": "policy:empty"})

    def test_purpose_violation_is_detected(self):
        policy = ptp.translate_file(
            os.path.join(POLICIES_FOLDER, "usage_policy_purpose.json"))
        compliant, _ = policy.evaluate({"subject": "consumer-analytics",
                                        "target": "TrafficFlowObserved",
                                        "purpose": "trafficAnalytics"})
        self.assertTrue(compliant)
        compliant, reason = policy.evaluate({"subject": "consumer-analytics",
                                             "target": "TrafficFlowObserved",
                                             "purpose": "resale"})
        self.assertFalse(compliant)
        self.assertIn("resale", reason)

    def test_count_bound_is_enforced_over_its_window(self):
        policy = ptp.translate({
            "uid": "policy:rate", "remedy": "revokeSubscription",
            "permission": [{"target": "T", "assignee": "a", "action": "use",
                            "constraint": [{"leftOperand": "count", "operator": "lteq",
                                            "rightOperand": 3, "windowSeconds": 10}]}],
        })
        trace = {"subject": "a", "target": "T"}
        now = time.time()
        for offset in range(3):
            compliant, _ = policy.evaluate(trace, now=now + offset * 0.1)
            self.assertTrue(compliant)
        compliant, reason = policy.evaluate(trace, now=now + 0.4)
        self.assertFalse(compliant)
        self.assertIn("exceeds", reason)

    def test_silence_becomes_a_violation(self):
        policy = ptp.translate({
            "uid": "policy:liveness",
            "permission": [{"target": "T", "assignee": "a", "action": "use",
                            "constraint": [{"leftOperand": "event", "operator": "lteq",
                                            "rightOperand": 5}]}],
        })
        now = time.time()
        policy.evaluate({"subject": "a", "target": "T"}, now=now)
        self.assertTrue(policy.check_liveness(now=now + 1)[0])
        alive, reason = policy.check_liveness(now=now + 9)
        self.assertFalse(alive)
        self.assertIn("no trace", reason)

    def test_shipped_policies_compile(self):
        for name in ("usage_policy_purpose.json", "usage_policy_rate.json"):
            with self.subTest(policy=name):
                compiled = ptp.translate_file(os.path.join(POLICIES_FOLDER, name))
                self.assertGreater(len(compiled.rules), 0)
                self.assertEqual(compiled.remedy, "revokeSubscription")


class AccessPolicySetTests(unittest.TestCase):
    """The shipped access-control policy set must be well formed."""

    def test_policy_file_is_valid(self):
        path = os.path.join(POLICIES_FOLDER, "access_policies.json")
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertIn("policies", document)
        for policy in document["policies"]:
            with self.subTest(policy=policy.get("id")):
                self.assertIn("id", policy)
                self.assertIn(policy.get("effect"), ("permit", "deny"))
                self.assertIsInstance(policy.get("resources", []), list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
