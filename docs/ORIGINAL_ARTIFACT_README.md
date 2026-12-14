# zeroTrustDT v2.1 — subscription-lifecycle enforcement for NGSI-LD digital twins

Artifact of the paper *Zero Trust for Standing Subscriptions: Bounding
Post-Revocation Exposure in Publish/Subscribe Digital Twins* (submitted to IEEE
TDSC). It contains the security plane, its containerised deployment, the
experiment harness, the state-space explorer, the unit and stress tests and the
analysis that regenerates every figure, table and number of the paper.

Version 1 of this prototype (folder `code/` of the original project, author
G. Le Tat, MIT licence) is the starting point; `../audit/v1_audit_findings.md`
lists what was changed and why, and `legacy_v1/` keeps its entry points for
reference (not used). Version 2.0 was corrected after an independent review
(`../audit/reviews/`, `../audit/critical_review.md`). **The code that produced
all measurements of the paper is the git tag `v2.1-campaign`.** Later commits
change the analysis, the documentation and the manuscript, and add: the
offline-analysis script and explorer reporting (`scripts/run_offline.sh`,
`modelcheck/explore.py`: budget profiles, merge with completeness check; the
exploration and the stress test were run with these after the campaigns),
the portability check (`benchmark/exp_portability.py`,
`deploy/docker-compose.scorpio.yml`), usability options (subscription
identifiers unique per attempt, `ZTDT_FARM_CPUS`, `ZTDT_RAW`, `ZTDT_HOST_CPUS`),
the restriction of the recorded image inventory to the deployment's images
(`scripts/sanitize_versions.py`, applied to the delivered data). The only
later change to `security/` is one line of `security/control/ctl.py` (tag
`v2.1.1-portability`): the control plane sends `Accept: application/json` to
the broker, which Scorpio requires and Orion-LD already assumed; `config/` and
`deploy/docker-compose.yml` changed in comments and image digests only.

## What runs

| Component | Container | Ports (loopback) | Code | Role |
|---|---|---|---|---|
| IdP | `ztdt-idp` | 18005 | `security/idp.py` | OAuth 2.0 tokens (HS256), introspection |
| PEP | `ztdt-pep` | 18027; admin 18041* | `security/pep.py`, `pdp.py`, `trust.py` | request path; binding, ownership, endpoint rewriting; asset and context checks; trace relay |
| Control plane | `ztdt-ctl` | 18028* | `security/control/{ctl,registry}.py`, `security/usage/ptp.py` | PAP, registry state machine, PTP/uPDP/PxP, retried gate updates, reconciliation, re-arm; SQLite; baselines (lease renewal, counter polling) |
| Gate (NEP) | `ztdt-nep` | 18030 (from the broker only); admin 18040* | `security/nep.py` | notification gate: capabilities, body binding, per-grant quotas, journal |
| Broker | `ztdt-orion` | — (172.28.0.20 on the internal network) | Orion-LD 1.13.0-PRE-1885, digest-pinned | NGSI-LD |
| Database | `ztdt-mongo` | — | MongoDB 4.4 | broker store |
| Fault proxy | `ztdt-toxiproxy` | 18474 (API) | toxiproxy 2.9.0 | control plane → broker and → gate administration |

\* plane key required (`X-ZTDT-Key`). The key is generated per deployment by
`harness.up()` into `deploy/plane.env` (mode 600, git-ignored, never archived);
the harness's `ADMIN` client sends it, its `CLIENT` (used for consumers,
gateways and attackers) does not.

Networks, ports and CPU pinning: `deploy/docker-compose.yml`. The broker is on
internal networks only (attached to an egress bridge only in configurations
without the gate). The security plane uses the Python standard library only.

## Requirements

Linux, Docker ≥ 24 with Compose v2, Python ≥ 3.12 on the host (the campaigns
used Python 3.14.0), ~6 GB free RAM, 32 logical CPUs for the default pinning.
Host-side tools need `matplotlib` and `numpy` (`requirements.txt`, exact
versions):

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
```

The deployment pins services to logical CPUs 2–15 (performance cores of an
Intel i9-13950HX) and host processes to 16–31 (efficiency cores). On another
machine adjust `cpuset` in `deploy/docker-compose.yml`, and set
`ZTDT_HOST_CPUS` (harness and load generator, default `16-23`) and
`ZTDT_FARM_CPUS` (emulated consumers, default `24-31`); `ZTDT_RAW` selects the
output folder of `scripts/run_campaigns.sh` (default `../results/raw`; existing
run files are skipped, so point it to an empty folder to re-measure). Absolute
latencies depend on the host; the measurement host ran with the
`intel_pstate` driver, `powersave` governor and turbo enabled.

Images used (digests): Orion-LD
`fiware/orion-ld@sha256:ee3eec931379eac582a55acd04021183fe9ee700f2ecbd995d817c08971018cb`
(1.13.0-PRE-1885), `mongo@sha256:4be76f674fc4b27859816811b8baa3c51830eb1dbf4ca81a51e26b79edd662ef`
(4.4), `python@sha256:02108f5d322dd89f1c9e552442c25acb0543dfdbc455693a5599624f20d9155d`
(3.12-slim, base of the plane image), `ghcr.io/shopify/toxiproxy@sha256:b44c283298cea49e2defaba1b3028783798346f2a926684e3a345fd8441af3b8`
(2.9.0), TeX Live `texlive/texlive@sha256:a7ae4dfa9d521b5db14446872fa488b839021d1f604d0a3c74461784895f2a67`;
portability check: `scorpiobroker/all-in-one-runner@sha256:eade4574…`,
`postgis/postgis@sha256:44126d87…` (full digests in the compose file).

Credentials: the deployment signs tokens with a development HS256 key and uses
fixed test client secrets (`config/config.py`); they are test values for the
lab deployment, not secrets to protect. The plane key is generated per
deployment and never archived.

## Use

```bash
./.venv/bin/python -m unittest discover tests            # unit tests + gate stress test (~1 min)
./.venv/bin/python -c "from benchmark import harness; harness.up()"   # build + start (creates deploy/plane.env)
./.venv/bin/python scripts/smoke.py A4-full                # one end-to-end check (any arm)
bash scripts/run_campaigns.sh quick                        # functional check of every experiment (~40 min)
bash scripts/run_campaigns.sh                              # all campaigns (~8 h on the measurement host), then scripts/run_offline.sh
./.venv/bin/python -m analysis.make_all                    # figures, tables, LaTeX macros, claims matrix
./.venv/bin/python -c "from benchmark import harness; harness.down()" # stop, remove volumes
```

Results go to `../results/raw/<experiment>/`, one JSON file per run (resumable:
existing run files are skipped; a run during which the broker terminated is
kept in `failed_attempts/` and re-run, see `benchmark/harness.py::run_guarded`).
`scripts/run_offline.sh` writes `../results/stress/` and
`../results/modelcheck/`. `analysis/make_all.py` writes `../figures/*.pdf`,
`../results/derived/*.csv`, `../manuscript/generated/`,
`../supplementary/generated/`, `../audit/claims_evidence_matrix.md` and
`../results/MANIFEST.json` (each output with the SHA-256 of its inputs).

## Experiments

| Script | Paper | Question |
|---|---|---|
| `benchmark/exp_exposure.py` | EXP-X, Figs. exposure, reaction | exposure after policy change / purpose / silence / volume (honest, under-reported); arms A1, A2′, A2, A3, A4 and baselines B1 lease, B2 broker counter, B3 thin notifications; `--process mmpp` for the bursty variant |
| `benchmark/exp_security.py` | EXP-A, Table security | 33 attack and misuse cases (S22–S33 attack the plane itself), v2 vs v1 behaviour |
| `benchmark/exp_faults.py` | EXP-F, Table faults | broker unreachable/slow, control plane killed, gate killed, gate unreachable (with/without retries), broker restarted, IdP outage, slow consumer |
| `benchmark/exp_cost.py` | EXP-C, Fig. cost | ingestion and notification latency, PEP stages, CPU; thin notifications |
| `benchmark/exp_scale.py` | EXP-S | offered-load sweep, fan-out, revocation of k of M subscriptions |
| `tests/test_gate_bound.py` | Sec. V, Prop. 2 | randomised stress test of the gate's post-commit bound on its own code |
| `modelcheck/explore.py` | Sec. V | bounded state-space exploration of the registry: P1–P6, P2Γ, L1, per configuration and budget profile |

Arms (`benchmark/harness.py`): A0 open, A1 access control only, A2′ trace-based
usage control with v1 revocation, A2 confirmed broker revocation, A3 gate only,
A3-noretry (gate updates not retried), A4 full design, A2-lease (B1), A2-poll
(B2), A5-thin (B3).

## Known limits

Bearer tokens (no proof-of-possession), no TLS, single host, Python prototype,
pre-release broker build, MongoDB without journal, uncalibrated trust weights
(not evaluated), attribute-level constraints not implemented. See the paper's
Section VIII and `../results/incidents/README.md`.
