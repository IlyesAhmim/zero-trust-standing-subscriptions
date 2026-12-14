#!/bin/bash
# Analyses that need no deployment: unit tests, randomised stress test of the
# gate's post-commit bound (Proposition 2) on the real gate code, and the
# bounded state-space exploration of the registry (configurations explored in
# parallel, one process per group, then merged). Run after the measurement
# campaigns, so that it does not compete with them for the host.
# Usage: bash scripts/run_offline.sh
set -u
cd "$(dirname "$0")/.."
PY=./.venv/bin/python
OUT=../results
mkdir -p $OUT/stress $OUT/modelcheck/parts
log() { echo "$(date '+%F %T') $*" | tee -a "$OUT/offline.log"; }
log "versions: $(git -C .. describe --always --dirty 2>/dev/null)"
log "unit tests"
taskset -c 0-7 $PY -m unittest discover tests > $OUT/stress/unittest.log 2>&1; log "unit tests exit $?"
log "stress test of the gate bound (100 trials)"
ZTDT_BOUND_TRIALS=100 ZTDT_BOUND_REPORT=$OUT/stress/gate_bound.json \
  taskset -c 0-7 $PY -m unittest tests.test_gate_bound > $OUT/stress/gate_bound.log 2>&1
log "stress exit $?"
log "state-space exploration"
P=$OUT/modelcheck/parts
i=0
# Profiles "failures", "crash", "gate crash", "insider + owner": one process per
# configuration, in parallel on the efficiency cores.
for only in "full (gate" "broker only (confirmed" "gate only" "legacy" "WITHOUT versions" \
            "full, gate updates can be lost" "two subjects" "full, reconciliation read" \
            "broker only, reconciliation read"; do
  i=$((i+1))
  taskset -c $(( (i - 1) % 16 + 16 )) $PY -m modelcheck.explore --only "$only" --no-big \
    --out $P/part$i.json > $P/part$i.log 2>&1 &
done
wait
log "exploration: profile 'all' (depth-first, one configuration at a time)"
for only in "full (gate" "broker only (confirmed" "gate only"; do
  i=$((i+1))
  taskset -c 16-31 $PY -m modelcheck.explore --only "$only" --profiles all \
    --out $P/part$i.json > $P/part$i.log 2>&1
done
$PY -m modelcheck.explore --merge $P/part*.json --out $OUT/modelcheck/explore_report.json
log "exploration done"
