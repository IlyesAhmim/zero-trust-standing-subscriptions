"""
Randomised stress test of Proposition 2 (gate bound after commit) on the gate's real code (no deployment).

The gate's forwarding workers, its check, its admin handlers and its HTTP client
run in-process; consumers are real HTTP servers on loopback that answer after a
random delay and close a random share of keep-alive connections behind the
gate's back (which exercises the re-check-before-resend path). Producers enqueue
notifications for several subscriptions at random instants while blocks commit
at random instants.

Checked for every blocked subscription, in every trial:
  (a) at most k (= sid_cap) deliveries arrive after the block's commit, and each
      of them was checked before the commit;
  (b) no notification checked after the commit was sent;
  (c) every delivery corresponds to its own forward decision (no unchecked send).

``ZTDT_BOUND_TRIALS`` sets the number of trials (default 12, ~1 s each).
"""
import json
import os
import random
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config.config as cfg  # noqa: E402
from security.service import JsonRequestHandler, serve_in_thread  # noqa: E402

cfg.PLANE_KEY = "unit-test-key"


class Sink(JsonRequestHandler):
    """Consumer: records (arrival, sid, seq, check) and misbehaves at random."""
    arrivals = []
    lock = threading.Lock()
    rng = random.Random(1)
    max_delay = 0.004
    close_share = 0.1

    def handle_request(self, method, path, body, headers):
        t = time.time()
        with Sink.lock:
            Sink.arrivals.append((t, headers.get("X-ZTDT-Sid"), int(headers.get("X-ZTDT-Seq")),
                                  float(headers.get("X-ZTDT-Check"))))
            delay = Sink.rng.random() * Sink.max_delay
            close = Sink.rng.random() < Sink.close_share
        time.sleep(delay)
        if close:
            self.close_connection = True       # without telling the client
        return 200, None


class GateBoundTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from security import nep
        cls.nep = nep
        cls.tmp = tempfile.mkdtemp()
        nep.STATE.journal = nep.Journal(os.path.join(cls.tmp, "journal"))
        nep.STATE.start_workers(nep.STATE.slot_count)
        cls.server = serve_in_thread(Sink, 0, host="127.0.0.1", workers=64)
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def trial(self, seed, k):
        nep, rng = self.nep, random.Random(seed)
        nep.STATE.sid_cap = k
        nep.STATE.reset(slots=rng.choice([4, 8, 16]))
        with Sink.lock:
            Sink.arrivals = []
            Sink.max_delay = rng.choice([0.002, 0.01, 0.03])
        sids = [f"urn:ngsi-ld:Subscription:t{seed}-{i}" for i in range(rng.randint(2, 6))]
        for i, sid in enumerate(sids):
            nep.GateAdminHandler._allow({
                "sid": sid, "token": f"c{seed}x{i}", "owner": f"o{i % 2}", "asset": "T",
                "endpoint": f"http://127.0.0.1:{self.port}/n/{i}", "rules": [], "v": 1,
                "since": time.time()})
        duration = 0.8
        stop = time.time() + duration
        blocked = {}

        def produce(sid, rate):
            body = json.dumps({"subscriptionId": sid, "type": "Notification",
                               "data": [{"id": "urn:ngsi-ld:T:e", "type": "T"}]}).encode()
            local = random.Random(hash(sid) ^ seed)
            while time.time() < stop:
                nep.STATE.queue.put((sid, body, "application/json", time.time()))
                time.sleep(local.expovariate(rate))

        def block(sid, at):
            time.sleep(max(0.0, at - time.time()))
            status, reply = nep.GateAdminHandler._block({"sid": sid, "v": 2})
            blocked[sid] = reply["t_commit"]

        threads = [threading.Thread(target=produce, args=(sid, rng.choice([200, 800, 3000])))
                   for sid in sids]
        victims = rng.sample(sids, rng.randint(1, len(sids)))
        threads += [threading.Thread(target=block, args=(sid, time.time() + rng.uniform(0.1, 0.6)))
                    for sid in victims]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        deadline = time.time() + 60

        def busy():
            with nep.STATE.lock:
                return (nep.STATE.queue.qsize() or nep.STATE.in_flight
                        or any(nep.STATE.backlog.values()) or any(nep.STATE.busy.values()))
        while busy() and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(busy(), "gate did not drain")
        time.sleep(0.2)
        with nep.STATE.lock:
            log = list(nep.STATE.log)
        with Sink.lock:
            arrivals = list(Sink.arrivals)
        forwards = {r["seq"]: r for r in log if r["decision"] == "forward"}
        # (c) every delivery has its own forward decision
        seqs = [a[2] for a in arrivals]
        self.assertEqual(len(seqs), len(set(seqs)), "two deliveries for one check")
        for a in arrivals:
            self.assertIn(a[2], forwards)
            self.assertEqual(forwards[a[2]]["sid"], a[1])
            self.assertAlmostEqual(forwards[a[2]]["t_check"], a[3], places=6)
        late_max = 0
        for sid, commit in blocked.items():
            late = [a for a in arrivals if a[1] == sid and a[0] > commit]
            # (a)
            self.assertLessEqual(len(late), k, f"{len(late)} deliveries after commit (k={k})")
            self.assertTrue(all(a[3] < commit for a in late))
            # (b)
            sent_after = [r for r in forwards.values() if r["sid"] == sid and r["t_check"] > commit]
            self.assertEqual(sent_after, [])
            late_max = max(late_max, len(late))
        counters = dict(nep.STATE.counters)
        return (late_max, len(arrivals), counters["stale_resend"], counters["dropped_blocked"],
                Sink.max_delay)

    def test_bound_holds_under_random_schedules(self):
        trials = int(os.environ.get("ZTDT_BOUND_TRIALS", "12"))
        summary = []
        report = os.environ.get("ZTDT_BOUND_REPORT")
        failure = None
        for seed in range(trials):
            k = (1, 2, 3)[seed % 3]
            try:
                summary.append((k,) + self.trial(seed, k))
            except AssertionError as error:        # keep the evidence, then fail
                failure = f"trial {seed} (k={k}): {error}"
                break
        if report:
            with open(report, "w", encoding="utf-8") as handle:
                json.dump({"trials": [dict(zip(("k", "late_max", "delivered", "stale_resend",
                                                "dropped_blocked", "consumer_max_delay_s"), row))
                                      for row in summary]},
                          handle, indent=1)
            if failure:
                with open(report, "a", encoding="utf-8") as handle:
                    handle.write("\n" + json.dumps({"failure": failure}) + "\n")
        self.assertIsNone(failure, failure)
        self.assertTrue(any(row[3] > 0 for row in summary), "stale path never exercised")


if __name__ == "__main__":
    unittest.main()
