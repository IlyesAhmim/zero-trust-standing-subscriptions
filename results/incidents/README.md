# Incidents observed during the campaign (2026-10-05/06)

All logs in this folder are raw `docker logs` of the broker container. Nothing
here is used as a result of the paper; it documents why the deployment uses the
broker build and settings it does, and what was learnt on the way.

## I1 — Orion-LD 1.12.0 terminates under concurrent notification load

**Symptom.** At ~400 entity updates/s with two subscriptions (≈800
notifications/s), `fiware/orion-ld:1.12.0` (the latest *released* tag on
2026-10-05) exited with either

```
X: orionldState.cpp[390]: orionldStateDelayedFreeEnqueue: DFREE: Internal Error
   (the size of orionldState.delayedFreeVec needs to be augmented
   (delayedFreeVecIndex=1000, delayedFreeVecSize=1001))
```

(exit code 1, preceded by `payloadEmptyCheck: payload missing`) or a
segmentation fault (exit code 139). Logs: `2026-10-06_orionld-1.12.0_crash*.log`.

**What was varied (4–6 runs of 15 s each, 400 updates/s, 20 entities, one
subscription, `scratchpad/tcpdiag.py`-style driver now in
`artifact/scripts/broker_stress.py`):**

| Condition | Orion-LD 1.12.0 |
|---|---|
| direct notification to `http://host.docker.internal:18029/notify/v` | stable 6/6 |
| direct, endpoint path 36 characters long | terminated 2/3 |
| direct, endpoint path `/notify/urn:ngsi-ld:Subscription:diag` | terminated 3/4 |
| direct, receiver answers 3 ms late | terminated 1/3 |
| through the gate (sync or async relay, IP literal, short path) | terminated 4/5 to 5/6 |
| `-notificationMode persistent` / `threadpool:2000:8` | terminated 3/3 each |
| without `-experimental` | terminated 1/3 (and lost notifications) |
| single client connection, 3 000 sequential notifying PATCHes | stable |
| 1.11.1 / 1.10.0, through the gate | terminated 2/4 / 4/4 |
| **1.13.0-PRE-1885** (digest `sha256:ee3eec93…`, 2026-09-25), through the gate | **stable 4/4** |
| 1.13.0-PRE-1885, conditions that terminated 1.12.0 (long path, 3 ms late receiver, 800 updates/s) | **stable 9/9** |

We did not determine the root cause inside the broker. The pattern —
concurrency-dependent, sensitive to properties of the *notification receiver*
(its URL, its response time) — means that in 1.12.0 a subscriber could affect
the broker's availability through parameters it controls. We report this as an
observation about one broker build, not as a property of NGSI-LD.

**Decision.** The evaluated deployment uses `fiware/orion-ld:1.13.0-PRE-1885`
pinned by digest. This is a development build; the paper states it as a
threat to validity.

## I2 — Notification connection failures caused by host-name resolution

With 1.12.0 and the gate addressed by its container name (`nep`), 0.4–1 % of
notifications failed with `Connection refused` or `Network is unreachable`
although the gate's kernel counters showed no reset sent and the broker had a
route to the gate. Addressing the gate by a fixed IP (`172.28.0.10`) removed the
failures entirely (0 missing over 6 019 notifications). We attribute it to name
resolution in the broker's concurrent notification path; root cause not
established.

## I3 — Harness defects found and fixed during the pilots

* The gate first ran one thread per broker connection and opened a new
  connection to the consumer per notification: thread creation saturated its
  one-CPU container and left its ephemeral ports in TIME_WAIT. Fixed: fixed
  worker pool, shared persistent connection pool.
* The emulated consumer shared the interpreter lock of the harness; at several
  hundred notifications/s it slowed its own responses. Fixed: consumers run in
  separate, pinned processes.
* The gate's container had `ulimit -n` 1024. Raised to 65 536.
* After a consumer process restart, pooled idle connections were stale and the
  gate lost the first 2–4 notifications of a run. Fixed: purge the pool for that
  upstream and retry on a fresh connection.
* A diagnostic consumer that sent no traces was revoked by the liveness rule
  after 15 s; this first looked like broker loss and was not.

Pilot runs affected by these defects are kept in `results/pilot/` and are not
used in the paper.

## I4 — Orion-LD (1.13.0-PRE-1885) stops notifying a subscription after a failure

After a notification endpoint was unreachable for ~2 s (consumer process
stopped, or gate container restarted), the subscription's notification status
became `failed` and the broker attempted almost no further notification for the
next 30 s, although the endpoint was back (direct mode: 0 deliveries in 30 s;
through the gate: 4). `PATCH /subscriptions/{id}` with `{"isActive": true}`
restored delivery within one second; a PATCH of `description` did not. The
control plane now re-arms ACTIVE subscriptions found in `failed` status during
reconciliation, and a restarted gate asks for an immediate reconciliation after
synchronising its state. With this, delivery through a restarted gate resumed
within the first second (`scratchpad` probe; the fault experiment measures it).
This is a broker behaviour that affects availability for any consumer outage,
with or without the security plane.

## I5 — The pre-release (1.13.0-PRE-1885) also terminated during the v2.0 campaign

After about 2 h 15 of continuous campaign load (537 exposure runs, rates up to
400 updates/s), the broker exited with a segmentation fault (exit code 139) at
2026-10-06 04:13:50 (local time). In the preceding two hours its log shows four
notification failures towards host `(null)` with truncated subscription
identifiers (`''`, `'lytics'`), i.e. corrupted notification state, while the
endpoints were up. Log: `2026-10-06_orionld-1.13.0-PRE_segfault_during_campaign.log`.
It terminated again at 04:20:27 and 04:23:36, in the bursty runs that followed
the restart (restart log: `results/superseded_v2.0/raw/broker_restarts.log`).

Consequences and handling: the 24 exposure runs and 80 bursty runs attempted
while the broker was down failed at subscription time; they are kept in
`results/superseded_v2.0/raw/*/failed_attempts/` and their cells were re-run
after a restart (that campaign was later superseded, see
`results/superseded_v2.0/README.md`).
The harness now restarts a terminated broker *between* runs and logs it in
`results/raw/broker_restarts.log`; each run records
`broker_restarted_before_run`. The security plane was not changed (tags
`v2.0-campaign` and `v2.0.1-campaign` have identical `security/` and `deploy/`).
The pre-release is therefore *more* stable than 1.12.0 under our load, not
stable: a deployment would need a broker watchdog regardless of the security
plane.

## I6 — "Ghost" subscriptions in the broker's store

After the restarts of I5, the broker's MongoDB collection `orion.csubs`
contained a subscription (`sentinel-8`, from a bursty run that had just
finished) that the API no longer listed and answered 404 for. It had been
deleted through the API at the end of its run; its stored notification counter
(566) is consistent with its own run (about 40 updates/s for 14 s), so we have
**no evidence** that it was notified after deletion. Orion-LD flushes its
subscription cache to the store lazily; whether such an entry is reloaded at
the next restart was not observed. If it were, a deleted subscription would
come back and notify its endpoint (failing in arms without egress, and
notification failures preceded the terminations of I1 and I5) — a hypothesis,
not an established cause.

Checks and handling: no exposure or bursty run received any notification from
a subscription other than its own (each arrival records the subscription
identifier); the analysis now marks a run with any such delivery invalid. The
harness empties `orion.csubs` between runs, in addition to deleting
subscriptions through the API. This is also an instance of the failure mode
the reconciliation of the control plane targets: a deleted subscription that
reappears after a broker restart.

## I7 — Terminations after failed notifications, and under burst load (v2.1 development)

During the development of version 2.1 (2026-10-06, 05:10–05:26 local time) the
broker exited with a segmentation fault (exit code 139) three times
(`results/raw/broker_restarts.log`):

1. 05:10:26, in the adversarial suite, about one second after two subscriptions
   that an insider had inserted directly into the broker (case S24) were
   notified towards the plane's administration routes, which answered `401`
   (the broker logs `non 2xx response (401) to notification` for both);
2. 05:16:41, reproducing case 1 on purpose with the same two targets (one of
   three attempts terminated the broker; zero of eight attempts with two
   failing receivers of another kind — a throw-away container answering 401,
   404 or 500, with or without a body — did);
3. 05:25:13, at the start of a 400 updates/s burst in an arm without the gate
   (`A2-poll`, broker notifying consumers directly), with no failing receiver.

We could not isolate a deterministic trigger. Failed notifications preceded
terminations in I1, I5 (corrupted notification state) and here, but the third
case shows that burst load alone suffices. For the security plane this is an
availability limit outside its control: an insider able to create
subscriptions directly at the broker can, at least occasionally, terminate it.

Handling: every experiment now runs each cell under a guard
(`benchmark/harness.py::run_guarded`): if the broker is found terminated after
a run, the attempt is kept in `failed_attempts/` next to the run files, the
broker is restarted (and logged) and the cell is run again, up to three
attempts. The adversarial suite restarts the broker after S24 if needed and
records it in the case's detail.

## Evidence kept for the incidents

* Broker logs: `2026-10-06_orionld-*.log` (I1, I5, and the development
  incidents of I7: `2026-10-06_orionld-1.13.0-PRE_I7_development.log`).
* Probe scripts: `probes/` (`tcpdiag.py`, `keepalive*.py`, `nepbench.py`,
  `inbench.py`, `gatecrash.py`, `consumercrash.py`, `crashprobe*.py`,
  `probe_orion.py`), copied unchanged from the working directory in which they
  were run; they need the deployment of the time (and, for I1, the Orion-LD
  image tag given in the table) and are kept as documentation of what was done.
* The per-condition outcomes of the I1 probes (e.g. "terminated 2/3") and of
  the I7 reproduction were read from the console and the broker's exit status
  when the probes ran and recorded here at the time; their console outputs were
  not saved. They are observations that motivated the choice of the broker
  build, not results of the paper's campaigns. The campaign terminations are
  logged in `results/raw/broker_restarts.log`, and each terminated attempt is
  kept in `results/raw/*/failed_attempts/`.
