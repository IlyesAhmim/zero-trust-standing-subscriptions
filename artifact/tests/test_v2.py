"""
Unit tests of the version-2 mechanisms (no deployment needed).

Each test pins a property claimed in the paper, a defect found in version 1, or
a defect of version 2.0 found by the independent review (``audit/reviews``),
named in the test's docstring.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config.config as cfg  # noqa: E402
from security.control.registry import (ABORTED, ACTIVE, CLOSING, GATED, PENDING,  # noqa: E402
                                       REVOKED, REVOKING, Registry, valid_endpoint)
from security.usage import ptp  # noqa: E402

cfg.PLANE_KEY = "unit-test-key"

FULL = {"gate": True, "revocation": "confirmed", "usage_control": True,
        "binding": "required", "scope": "subject_asset", "block_resubscribe": True,
        "max_subs": 8}
LEGACY = {"gate": False, "revocation": "legacy", "usage_control": True,
          "binding": "optional", "scope": "id", "block_resubscribe": False}


def sid(name):
    return f"urn:ngsi-ld:Subscription:{name}"


S1, S2, S3, S9 = sid("s1"), sid("s2"), sid("s3"), sid("s9")


def kinds(actions):
    return [a[0] for a in actions]


class BindingTests(unittest.TestCase):

    def setUp(self):
        self.reg = Registry(FULL)
        self.reg.grant("alice", "T", "p1")
        self.reg.register_endpoint("alice", "http://alice/")

    def test_subscription_without_grant_is_refused(self):
        decision, _ = self.reg.bind(S1, "bob", "T", "http://bob/")
        self.assertEqual(decision["reason"], "no_grant")

    def test_unregistered_endpoint_is_refused(self):
        decision, _ = self.reg.bind(S1, "alice", "T", "http://exfiltration/")
        self.assertEqual(decision["reason"], "endpoint_not_registered")

    def test_subject_without_registered_endpoint_is_refused(self):
        """v2.0 review M6: registration failed open for a subject with no prefix."""
        self.reg.grant("carol", "T", "p1")
        decision, _ = self.reg.bind(S1, "carol", "T", "http://anywhere/")
        self.assertEqual(decision["reason"], "endpoint_not_registered")

    def test_non_ascii_endpoint_is_refused(self):
        """v2.0 review M6: a non-ASCII suffix killed a gate worker."""
        decision, _ = self.reg.bind(S1, "alice", "T", "http://alice/é")
        self.assertEqual(decision["reason"], "endpoint_not_registered")
        self.assertFalse(valid_endpoint("http://alice/ x"))
        self.assertFalse(valid_endpoint("http://user@alice/"))
        self.assertTrue(valid_endpoint("http://host.docker.internal:18029/notify/v"))

    def test_invalid_subscription_id_is_refused(self):
        decision, _ = self.reg.bind("urn:ngsi-ld:Subscription:a b", "alice", "T", "http://alice/")
        self.assertEqual(decision["reason"], "invalid_id")

    def test_binding_attaches_the_grant_policy_and_opens_the_gate(self):
        decision, actions = self.reg.bind(S1, "alice", "T", "http://alice/n", token="cap")
        self.assertTrue(decision["ok"])
        self.assertEqual(self.reg.subs[S1].policy, "p1")
        self.assertEqual(self.reg.subs[S1].token, "cap")
        self.assertEqual(actions[0][0], "gate_allow")

    def test_live_subscriptions_per_grant_are_capped(self):
        """v2.0 review M3: |S(c,a)| was unbounded, and so was k|S(c,a)|."""
        reg = Registry(dict(FULL, max_subs=2))
        reg.grant("alice", "T", "p1")
        reg.register_endpoint("alice", "http://alice/")
        self.assertTrue(reg.bind(S1, "alice", "T", "http://alice/")[0]["ok"])
        self.assertTrue(reg.bind(S2, "alice", "T", "http://alice/")[0]["ok"])
        self.assertEqual(reg.bind(S3, "alice", "T", "http://alice/")[0]["reason"],
                         "too_many_subscriptions")

    def test_validity_is_anchored_to_the_grant(self):
        """v2.0 review M4: validity restarted with every subscription."""
        reg = Registry(FULL)
        reg.grant("alice", "T", "p1", now=100.0, validity=10.0)
        reg.register_endpoint("alice", "http://alice/")
        self.assertTrue(reg.bind(S1, "alice", "T", "http://alice/", now=105.0)[0]["ok"])
        self.assertEqual(reg.bind(S2, "alice", "T", "http://alice/", now=111.0)[0]["reason"],
                         "grant_expired")

    def test_legacy_mode_accepts_unbound_subscriptions(self):
        reg = Registry(LEGACY)
        decision, _ = reg.bind("s1", "bob", "T", "http://bob/")
        self.assertTrue(decision["ok"])
        self.assertIsNone(reg.subs["s1"].policy)


class RevocationTests(unittest.TestCase):

    def setUp(self):
        self.reg = Registry(FULL)
        self.reg.grant("alice", "T", "p1")
        self.reg.register_endpoint("alice", "http://alice/")
        for s in (S1, S2):
            self.reg.bind(s, "alice", "T", "http://alice/")
            self.reg.created(s, True)

    def test_revocation_is_not_assumed(self):
        actions = self.reg.trigger("alice", "T", "violation", sid=S1)
        self.assertEqual(self.reg.subs[S1].state, REVOKING)
        self.assertIn("gate_block", kinds(actions))
        self.assertIn("broker_delete", kinds(actions))
        # the gate block precedes the broker action
        self.assertLess(kinds(actions).index("gate_block"), kinds(actions).index("broker_delete"))

    def test_scope_covers_every_subscription_of_the_subject_on_the_asset(self):
        self.reg.trigger("alice", "T", "violation", sid=S1)
        self.assertEqual(self.reg.subs[S2].state, REVOKING)

    def test_failed_delete_is_retried_with_backoff(self):
        self.reg.trigger("alice", "T", "violation", sid=S1)
        first = self.reg.delete_done(S1, 0)
        second = self.reg.delete_done(S1, 503)
        delays = [a[2] for a in first + second if a[0] == "retry"]
        self.assertEqual(len(delays), 2)
        self.assertGreater(delays[1], delays[0])
        self.assertEqual(self.reg.subs[S1].state, REVOKING)

    def test_revoked_only_after_read_back(self):
        self.reg.trigger("alice", "T", "violation", sid=S1)
        self.assertEqual(kinds(self.reg.delete_done(S1, 204)), ["broker_verify"])
        self.assertEqual(self.reg.subs[S1].state, REVOKING)
        self.reg.verify_done(S1, exists=True)
        self.assertEqual(self.reg.subs[S1].state, REVOKING)
        self.reg.verify_done(S1, exists=False)
        self.assertEqual(self.reg.subs[S1].state, REVOKED)

    def test_resubscription_is_blocked(self):
        self.reg.trigger("alice", "T", "violation", sid=S1)
        decision, _ = self.reg.bind(S3, "alice", "T", "http://alice/")
        self.assertEqual(decision["reason"], "blocked")

    def test_pending_subscription_is_shut_at_the_gate_on_trigger(self):
        """v2.0 review M3: a PENDING subscription of a blocked (c,a) stayed open."""
        self.reg.bind(S3, "alice", "T", "http://alice/")        # bound, not yet created
        actions = self.reg.trigger("alice", "T", "violation", sid=S1)
        self.assertIn(("gate_block", S3, self.reg.subs[S3].gver), actions)
        self.assertEqual(self.reg.subs[S3].state, PENDING)
        actions = self.reg.created(S3, True)
        self.assertEqual(self.reg.subs[S3].state, REVOKING)
        self.assertIn("broker_delete", kinds(actions))

    def test_pending_subscription_is_revoked_without_re_subscription_block(self):
        reg = Registry(dict(FULL, block_resubscribe=False))
        reg.grant("alice", "T", "p1")
        reg.register_endpoint("alice", "http://alice/")
        reg.bind(S3, "alice", "T", "http://alice/")
        reg.revoke_grant("alice", "T")
        reg.created(S3, True)
        self.assertEqual(reg.subs[S3].state, REVOKING)

    def test_recovery_keeps_a_doomed_pending_subscription_shut(self):
        """Found by the state-space exploration of v2.1: after a crash, recover()
        re-sent an allow at the version of the (lost) block of a doomed
        PENDING subscription."""
        self.reg.bind(S3, "alice", "T", "http://alice/")
        self.reg.trigger("alice", "T", "violation", sid=S1)
        restored = Registry(FULL)
        restored.load_dict(self.reg.to_dict())
        actions = [a for a in restored.recover() if a[1] == S3]
        self.assertEqual(actions, [("gate_block", S3, self.reg.subs[S3].gver)])

    def test_policy_change_revokes_and_removes_the_grant(self):
        self.reg.revoke_grant("alice", "T")
        self.assertFalse(self.reg.has_grant("alice", "T"))
        self.assertEqual(self.reg.subs[S1].state, REVOKING)

    def test_gate_versions_increase(self):
        allow_version = self.reg.subs[S1].gver
        actions = self.reg.trigger("alice", "T", "violation", sid=S1)
        block = [a for a in actions if a[0] == "gate_block" and a[1] == S1][0]
        self.assertGreater(block[2], allow_version)

    def test_reconcile_deletes_orphans_and_refuted_beliefs(self):
        self.reg.trigger("alice", "T", "violation", sid=S1)
        self.reg.delete_done(S1, 204)
        self.reg.verify_done(S1, exists=False)
        actions = self.reg.reconcile({S1, "orphan"})
        self.assertIn(("broker_delete", "orphan"), actions)
        self.assertEqual(self.reg.subs[S1].state, REVOKING)   # it reappeared

    def test_reconcile_closes_an_aborted_subscription_found_at_the_broker(self):
        """v2.0 review M5: a timed-out creation that succeeded was ignored."""
        self.reg.bind(S9, "alice", "T", "http://alice/")
        self.reg.created(S9, False)
        self.assertEqual(self.reg.subs[S9].state, ABORTED)
        actions = self.reg.reconcile({S9})
        self.assertEqual(self.reg.subs[S9].state, CLOSING)
        self.assertIn(("broker_delete", S9), actions)
        self.reg.delete_done(S9, 204)
        self.reg.verify_done(S9, exists=False)
        self.assertEqual(self.reg.subs[S9].state, "CLOSED")

    def test_recover_reissues_pending_revocations_and_invalidations(self):
        self.reg.trigger("alice", "T", "violation", sid=S1)
        restored = Registry(FULL)
        restored.load_dict(self.reg.to_dict())
        actions = restored.recover()
        self.assertIn(("broker_delete", S1), actions)
        self.assertIn(("invalidate", "alice", "T"), actions)

    def test_owner_only_deletion(self):
        decision, _ = self.reg.owner_delete(S1, "mallory")
        self.assertEqual(decision["reason"], "not_owner")

    def test_failed_creation_aborts_and_closes_the_gate(self):
        self.reg.bind(S9, "alice", "T", "http://alice/")
        actions = self.reg.created(S9, False)
        self.assertEqual(self.reg.subs[S9].state, ABORTED)
        self.assertEqual(actions[0][0], "gate_block")


class AblationTests(unittest.TestCase):

    def test_legacy_records_revoked_before_acting(self):
        reg = Registry(LEGACY)
        reg.bind("s1", "bob", "T", "http://bob/")
        reg.created("s1", True)
        reg.trigger("bob", "T", "violation", sid="s1")
        self.assertEqual(reg.subs["s1"].state, REVOKED)          # before any DELETE
        self.assertEqual(reg.delete_done("s1", 0), [])           # and no retry

    def test_gate_only_leaves_the_broker_untouched(self):
        reg = Registry(dict(FULL, revocation="gate_only"))
        reg.grant("a", "T", "p")
        reg.register_endpoint("a", "http://a/")
        reg.bind(S1, "a", "T", "http://a/")
        reg.created(S1, True)
        actions = reg.trigger("a", "T", "policy", kind="policy")
        self.assertEqual(reg.subs[S1].state, GATED)
        self.assertNotIn("broker_delete", kinds(actions))

    def test_access_control_only_takes_no_action(self):
        reg = Registry(dict(FULL, revocation="none", usage_control=False))
        reg.grant("a", "T", "p")
        reg.register_endpoint("a", "http://a/")
        reg.bind(S1, "a", "T", "http://a/")
        reg.created(S1, True)
        reg.revoke_grant("a", "T")
        self.assertEqual(reg.subs[S1].state, ACTIVE)


class PartitionTests(unittest.TestCase):

    def test_constraints_are_split_by_observability(self):
        document = {"uid": "p", "permission": [{"target": "T", "assignee": "a", "constraint": [
            {"leftOperand": "count", "operator": "lteq", "rightOperand": 5, "windowSeconds": 10},
            {"leftOperand": "purpose", "operator": "eq", "rightOperand": "x"},
            {"leftOperand": "elapsedTime", "operator": "lteq", "rightOperand": 60},
            {"leftOperand": "event", "operator": "lteq", "rightOperand": 15}]}]}
        gate_rules, trace_policy, timers = ptp.partition(document, gate_available=True)
        self.assertEqual({r["operand"] for r in gate_rules}, {"count", "elapsedTime"})
        self.assertEqual({r.operand for r in trace_policy.rules}, {"purpose", "event"})
        self.assertEqual(len(timers), 1)
        _, degraded, _ = ptp.partition(document, gate_available=False)
        self.assertIn("count", degraded.degraded)


def notification(sid_, asset="T"):
    return json.dumps({"id": "urn:ngsi-ld:Notification:1", "type": "Notification",
                       "subscriptionId": sid_,
                       "data": [{"id": f"urn:ngsi-ld:{asset}:e1", "type": asset}]}).encode()


class GateTests(unittest.TestCase):
    """The gate's decisions are exercised in-process."""

    def setUp(self):
        from security import nep
        self.nep = nep
        self.tmp = tempfile.mkdtemp()
        nep.STATE.journal = nep.Journal(os.path.join(self.tmp, "j"))
        nep.STATE.reset(slots=4)

    def tearDown(self):
        if self.nep.STATE.journal.handle is not None:
            self.nep.STATE.journal.handle.close()
        self.nep.STATE.journal.handle = None

    def allow(self, sid_, rules=(), v=1, owner="a", asset="T", quota="withhold", token=None):
        return self.nep.GateAdminHandler._allow({
            "sid": sid_, "token": token or f"tok-{sid_[-2:]}", "owner": owner, "asset": asset,
            "endpoint": "http://x/", "rules": list(rules), "v": v, "since": time.time(),
            "quota": quota})

    def admit(self, sid_):
        return self.nep._admit(sid_, json.loads(notification(sid_)))[0]

    def test_count_bound_is_preventive_and_withheld(self):
        self.allow(S1, [{"operand": "count", "max": 3, "window": 10.0}])
        results = [self.admit(S1) for _ in range(5)]
        self.assertEqual(results, ["forward"] * 3 + ["drop_quota"] * 2)
        self.assertTrue(self.nep.STATE.subs[S1]["allowed"])      # withheld, not revoked

    def test_count_is_per_grant_across_subscriptions(self):
        """v2.0 review M4: m subscriptions multiplied the quota by m."""
        rule = [{"operand": "count", "max": 4, "window": 10.0}]
        self.allow(S1, rule)
        self.allow(S2, rule)
        results = [self.admit(s) for s in (S1, S2) * 4]
        self.assertEqual(results.count("forward"), 4)

    def test_quota_revoke_mode_blocks_the_whole_grant_and_reports(self):
        rule = [{"operand": "count", "max": 2, "window": 10.0}]
        self.allow(S1, rule, quota="revoke")
        self.allow(S2, rule, quota="revoke")
        self.assertEqual([self.admit(S1) for _ in range(3)], ["forward", "forward", "drop_rule"])
        self.assertFalse(self.nep.STATE.subs[S2]["allowed"])
        self.assertIn(S1, self.nep.STATE.reports)

    def test_validity_period_blocks(self):
        self.allow(S1, [{"operand": "elapsedTime", "seconds": 0.05}])
        self.assertEqual(self.admit(S1), "forward")
        time.sleep(0.08)
        self.assertEqual(self.admit(S1), "drop_rule")

    def test_body_must_match_the_bound_subscription(self):
        """v2.0 review M2: the gate never looked at the body."""
        self.allow(S1)
        self.assertEqual(self.nep._admit(S1, json.loads(notification(S2)))[0], "drop_mismatch")
        self.assertEqual(self.nep._admit(S1, json.loads(notification(S1, "Other")))[0],
                         "drop_mismatch")
        self.assertEqual(self.nep._admit(S1, None)[0], "drop_mismatch")
        expanded = json.loads(notification(S1))
        expanded["data"][0]["type"] = self.nep.DEFAULT_CONTEXT + "T"
        self.assertEqual(self.nep._admit(S1, expanded)[0], "forward")

    def test_stale_allow_is_ignored_after_block(self):
        self.nep.GateAdminHandler._block({"sid": S1, "v": 2})
        status, body = self.allow(S1, v=1)
        self.assertTrue(body.get("stale"))
        self.assertFalse(self.nep.STATE.subs[S1]["allowed"])

    def test_local_block_survives_a_re_sent_allow_of_the_same_version(self):
        """v2.0 review M4: recover() re-sent allow at the same version and won."""
        self.allow(S1, [{"operand": "elapsedTime", "seconds": 0.0}], v=3)
        time.sleep(0.01)
        self.assertEqual(self.admit(S1), "drop_rule")
        status, body = self.allow(S1, [{"operand": "elapsedTime", "seconds": 0.0}], v=3)
        self.assertTrue(body.get("stale"))
        self.assertFalse(self.nep.STATE.subs[S1]["allowed"])

    def test_journal_restores_windows_blocks_and_reports(self):
        """v2.0 review M4: a restarted gate forgot counts and local blocks."""
        rule = [{"operand": "count", "max": 3, "window": 60.0}]
        self.allow(S1, rule, quota="revoke")
        self.allow(S2, [{"operand": "elapsedTime", "seconds": 0.0}], v=5, owner="b")
        self.admit(S1)
        self.admit(S1)
        time.sleep(0.01)
        self.admit(S2)                                  # local block + report
        windows, blocks, reports = self.nep.STATE.journal.load()
        self.assertEqual(len(windows[("a", "T")]), 2)
        self.assertEqual(blocks[S2][0], 5)
        self.assertIn(S2, reports)
        # restart: fresh state from the journal, then the control plane's allow v5
        state = self.nep.STATE
        state.subs.clear()
        state.windows.clear()
        state.local_blocks.clear()
        state.reports.clear()
        self.nep.restore()
        self.allow(S1, rule, quota="revoke")
        status, body = self.allow(S2, v=5, owner="b")
        self.assertFalse(self.nep.STATE.subs[S2]["allowed"])
        self.assertEqual([self.admit(S1), self.admit(S1)], ["forward", "drop_rule"])

    def test_admin_port_requires_the_plane_key(self):
        """v2.0 review M1: administration was open on the consumer network."""
        handler = self.nep.GateAdminHandler.__new__(self.nep.GateAdminHandler)
        status, _ = handler.handle_request("POST", "/admin/reset", b"{}", {})
        self.assertEqual(status, 401)
        status, _ = handler.handle_request("POST", "/admin/reset", b"{}",
                                           {"X-ZTDT-Key": "wrong"})
        self.assertEqual(status, 401)
        status, _ = handler.handle_request("GET", "/admin/stats", b"",
                                           {"X-ZTDT-Key": cfg.PLANE_KEY})
        self.assertEqual(status, 200)

    def test_data_port_has_no_admin_route_and_checks_the_source(self):
        handler = self.nep.GateHandler.__new__(self.nep.GateHandler)
        handler.client_address = ("172.28.0.99", 5555)
        status, _ = handler.handle_request("POST", "/admin/reset", b"{}",
                                           {"X-ZTDT-Key": cfg.PLANE_KEY})
        self.assertEqual(status, 404)
        original = self.nep.NEP_BROKER_ADDRS
        try:
            self.nep.NEP_BROKER_ADDRS = ["172.28.0.20"]
            status, _ = handler.handle_request("POST", "/n/abc", notification(S1), {})
            self.assertEqual(status, 403)
        finally:
            self.nep.NEP_BROKER_ADDRS = original

    def test_capability_cannot_be_taken_over(self):
        self.allow(S1, token="cap1")
        status, _ = self.allow(S2, token="cap1")
        self.assertEqual(status, 409)
        self.assertEqual(self.nep.STATE.tokens["cap1"], S1)


class PoolTests(unittest.TestCase):
    """v2.0 review M3: SharedPool re-sent a POST after a failure on a reused
    connection without a new check (two deliveries for one check)."""

    def test_failure_on_a_reused_connection_is_not_resent(self):
        from security.service import STALE, JsonRequestHandler, SharedPool, serve_in_thread
        received = []

        class Closing(JsonRequestHandler):
            def handle_request(self, method, path, body, headers):
                received.append(path)
                # Answer as keep-alive, then close: the client's next request
                # on this connection fails.
                self.close_connection = True
                return 200, None

        server = serve_in_thread(Closing, 0, host="127.0.0.1", workers=4)
        port = server.server_address[1]
        try:
            pool = SharedPool(timeout=2.0)
            first = pool.request("POST", f"http://127.0.0.1:{port}/a", b"{}")
            time.sleep(0.05)
            second = pool.request("POST", f"http://127.0.0.1:{port}/b", b"{}")
            self.assertEqual(first[0], 200)
            self.assertEqual(second[0], STALE)
            self.assertEqual(received, ["/a"])
            third = pool.request("POST", f"http://127.0.0.1:{port}/c", b"{}", fresh=True)
            self.assertEqual(third[0], 200)
        finally:
            server.shutdown()
            server.server_close()

    def test_non_ascii_target_does_not_raise(self):
        from security.service import SharedPool
        status, _, _ = SharedPool(timeout=0.5).request("POST", "http://127.0.0.1:9/é", b"{}")
        self.assertEqual(status, 0)


class PepTests(unittest.TestCase):

    def test_asset_is_parsed_not_searched(self):
        """v2.0 review M6: '?xtype=A' was read as type A; no type permitted all."""
        from security.pep import _asset_of
        self.assertEqual(_asset_of("/ngsi-ld/v1/entities?type=T&limit=1"), "T")
        self.assertIsNone(_asset_of("/ngsi-ld/v1/entities?xtype=T"))
        self.assertIsNone(_asset_of("/ngsi-ld/v1/entities?type=T,U"))
        self.assertIsNone(_asset_of("/ngsi-ld/v1/entities?type=T&type=U"))
        self.assertIsNone(_asset_of("/ngsi-ld/v1/entities?idPattern=.*"))
        self.assertEqual(_asset_of("/ngsi-ld/v1/entities/urn%3Angsi-ld%3AT%3Ae1"), "T")

    def test_ingestion_enforces_the_identifier_convention(self):
        from security.pep import _entity_ids_match_types
        self.assertTrue(_entity_ids_match_types(b'{"id":"urn:ngsi-ld:T:1","type":"T"}'))
        self.assertFalse(_entity_ids_match_types(b'{"id":"urn:ngsi-ld:T:1","type":"Secret"}'))
        self.assertFalse(_entity_ids_match_types(b'[{"id":"urn:ngsi-ld:U:1","type":"T"}]'))

    def test_admin_port_requires_the_plane_key(self):
        from security.pep import PepAdminHandler, PolicyEnforcementHandler
        handler = PepAdminHandler.__new__(PepAdminHandler)
        self.assertEqual(handler.handle_request("POST", "/admin/config",
                                                b'{"enabled": false}', {})[0], 401)
        main = PolicyEnforcementHandler.__new__(PolicyEnforcementHandler)
        main.client_address = ("127.0.0.1", 1)
        status, _ = main.handle_request("POST", "/admin/config", b'{"enabled": false}', {})
        self.assertEqual(status, 401)        # treated as an ordinary request: no token


if __name__ == "__main__":
    unittest.main()
