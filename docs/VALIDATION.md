# Packaging validation — 2026-12-11

These checks were performed on the delivered source copy, without modifying
the original project.

| Check | Observed result |
| --- | --- |
| Existing test suite, Python 3.14.0 | 67 tests passed in 59.272 s, including 12 randomized gate concurrency trials |
| Python syntax | All 61 Python files compile |
| Shell syntax | `bash -n` passed for all 4 shell scripts |
| Original source preservation | All 72 original artifact files match their recorded SHA-256 |
| Offline analysis | Completed using the copied analysis code and existing source data; NumPy 2.5.3, Matplotlib 3.11.2 |
| Generated numerical macros | 1,725 regenerated definitions; no additions, removals or value differences against `reference/results.tex` |
| Data manifest | All 1,744 unique input files match the original manifest |
| Companion archive | Extracted to a temporary directory, then checked using `scripts/verify_data.py`: 0 missing and 0 changed inputs |
| Source package exclusions | No `plane.env`, original per-deployment key, virtual environment, Git history or Python cache included |

The offline analysis ran with `ZTDT_ROOT` pointing to an isolated temporary
output directory; the delivered historical observations and derived results
were preserved. The analysis regenerated 16 manifest output entries. Matching
numerical macros does not establish a byte-identical PDF or prove the exact
source revision of the supplied manuscript.

The existing tests emitted non-failing warnings about unclosed resources and
the default `/data/nep.journal` being unavailable outside a container. The gate
stress tests replace that journal with a temporary one. These warnings were
not hidden or treated as test failures; no code was altered to remove them.

Not performed: Docker deployment, new broker experiments, a full new
state-space exploration, manuscript compilation, Git commits or GitHub push.
Historical reports in `results/stress/` and `results/modelcheck/` are retained
source observations; the packaging test run is described in this file.
