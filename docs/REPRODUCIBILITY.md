# Reproduction

Run commands from the repository root unless a command explicitly changes directory.

## Existing observations

Extract the companion `zero-trust-standing-subscriptions-data.tar.gz` into the
repository root and run `make verify-data`. Every unique input in
`results/MANIFEST.json` must be present and match its SHA-256. The archive has
no enclosing folder: it restores `results/raw/` and the historical
`results/superseded_v2.0/raw/` comparison data.

`make setup && make analysis` uses the versions pinned in the original
`artifact/requirements.txt` and regenerates the analysis. It overwrites the
existing derived results and input manifest. Save a copy first when comparing
outputs. Figure metadata and generation timestamps can change between runs.
`reference/results.tex` retains the original numerical macros.

## New observations

The experiment harness uses Docker and the ports, container names and CPU
allocations in `artifact/deploy/docker-compose.yml`. Start the stack through
`harness.up()` so that it generates its administration key and initializes the
networks and fault proxy. CPU settings must match the host; see the root README.
The full experiments take hours on the original host and were not rerun when
packaging. Existing filenames are skipped by the campaign scripts, so always
choose a new output directory for a fresh campaign.

For analysis of a newly measured campaign without replacing the delivered data,
create a separate output root containing `results/raw/` with the experiment
subfolders. For example, after a campaign into `results/rerun/`:

```bash
mkdir -p rerun-analysis/results
ln -s ../../results/rerun rerun-analysis/results/raw
cd artifact
ZTDT_ROOT="$(realpath ../rerun-analysis)" .venv/bin/python -m analysis.make_all
```

State-space and stress macros require their corresponding reports under that
output root's `results/modelcheck/` and `results/stress/`. They are produced by
`artifact/scripts/run_offline.sh`, whose original CPU pinning should be adapted
before running. No report is synthesized to fill a missing result. A rerun
without older v2.0 observations omits the cross-version stability comparison.

## Experiment map

| Manuscript experiment | Entry point |
| --- | --- |
| EXP-X exposure, honest and under-reporting consumers | `artifact/benchmark/exp_exposure.py` |
| EXP-A adversarial cases | `artifact/benchmark/exp_security.py` |
| EXP-F injected faults | `artifact/benchmark/exp_faults.py` |
| EXP-C performance overhead | `artifact/benchmark/exp_cost.py` |
| EXP-S scale, fan-out and revocation | `artifact/benchmark/exp_scale.py` |
| Scorpio portability | `artifact/benchmark/exp_portability.py` |
| Bounded registry exploration | `artifact/modelcheck/explore.py` |
| Gate concurrency bound | `artifact/tests/test_gate_bound.py` |

Experimental latency values depend on hardware, scheduling, broker version
and workload. The state-space explorer is bounded and does not prove properties
for arbitrary system sizes.
