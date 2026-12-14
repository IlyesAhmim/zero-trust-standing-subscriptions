#!/bin/bash
# Run every measurement campaign of the paper, in sequence, on the frozen code
# (exposure with baselines, bursty variant, adversarial suite, faults, cost,
# scale). Offline analyses: scripts/run_offline.sh.
# Resumable: each experiment skips the runs whose result file already exists.
# Usage: bash scripts/run_campaigns.sh [quick]
#   quick -> a few short runs per experiment, to check the chain (not results).
# Environment: ZTDT_RAW output folder (default ../results/raw; quick:
#   ../results/quick); ZTDT_HOST_CPUS CPUs of the harness and load generator
#   (default 16-23); ZTDT_FARM_CPUS CPUs of the emulated consumers (default
#   24-31, read by the experiment scripts).
set -u
cd "$(dirname "$0")/.."
PY=./.venv/bin/python
RAW=${ZTDT_RAW:-../results/raw}
HOST_CPUS=${ZTDT_HOST_CPUS:-16-23}
mkdir -p "$RAW"
log() { echo "$(date '+%F %T') $*" | tee -a "$RAW/campaigns.log"; }

if [ "${1:-}" = "quick" ]; then
  RAW=${ZTDT_RAW:-../results/quick}; mkdir -p "$RAW"
  EXPO="--rates 20 --reps 1 --low-reps 1"; BURST="--reps 2"; COST="--rates 100 --reps 1 --warmup 3 --duration 10"
  SWEEP="--rates 800 --reps 1 --warmup 3 --duration 10"; FAN="--consumers 1,10 --reps 1 --warmup 3 --duration 10"
  REV="--revoke-grid 100:10 --reps 1"; FAULT="--reps 1"
else
  EXPO="--rates 5,20,100 --reps 10 --low-reps 3"; BURST="--reps 20"
  COST="--rates 20,100,400,mmpp --reps 5 --warmup 10 --duration 60"
  SWEEP="--rates 400,800,1600,2400,3200 --reps 3 --warmup 10 --duration 40"
  FAN="--consumers 1,10,50,100,200 --reps 3 --warmup 10 --duration 40"
  REV="--revoke-grid 100:1,100:10,100:50,1000:1,1000:10,1000:100 --reps 3"; FAULT="--reps 5"
fi

log "versions: $(git -C .. describe --always --dirty 2>/dev/null)"
$PY -c "from benchmark import harness; harness.wait_healthy()" || { log "deployment not healthy"; exit 1; }

log "exposure_main"
taskset -c $HOST_CPUS $PY benchmark/exp_exposure.py --scenarios policy,purpose,silence,rate,rate_under $EXPO --out $RAW/exposure_main >> $RAW/exposure_main.log 2>&1
log "exposure_bursty"
taskset -c $HOST_CPUS $PY benchmark/exp_exposure.py --arms A2-uc,A4-full --scenarios silence,policy --rates 40 --process mmpp $BURST --seed 20261106 --out $RAW/exposure_bursty >> $RAW/exposure_bursty.log 2>&1
log "security"
mkdir -p $RAW/security
taskset -c $HOST_CPUS $PY benchmark/exp_security.py --out $RAW/security >> $RAW/security.log 2>&1
log "faults"
taskset -c $HOST_CPUS $PY benchmark/exp_faults.py $FAULT --out $RAW/faults >> $RAW/faults.log 2>&1
log "cost"
taskset -c $HOST_CPUS $PY benchmark/exp_cost.py $COST --out $RAW/cost >> $RAW/cost.log 2>&1
log "scale sweep"
taskset -c $HOST_CPUS $PY benchmark/exp_scale.py sweep $SWEEP --out $RAW/scale/sweep >> $RAW/scale.log 2>&1
log "scale fanout"
taskset -c $HOST_CPUS $PY benchmark/exp_scale.py fanout $FAN --out $RAW/scale/fanout >> $RAW/scale.log 2>&1
log "scale revoke"
taskset -c $HOST_CPUS $PY benchmark/exp_scale.py revoke $REV --out $RAW/scale/revoke >> $RAW/scale.log 2>&1
log "measurement campaigns done"
if [ "${1:-}" != "quick" ]; then
  log "offline analyses (unit tests, gate stress test, state-space exploration)"
  bash scripts/run_offline.sh >> $RAW/offline.out 2>&1
  log "offline analyses done"
fi
# The state-space exploration (modelcheck/explore.py) and the randomised stress
# test of the gate (tests/test_gate_bound.py) do not need the deployment; they
# are run separately by scripts/run_offline.sh.
