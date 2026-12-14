"""
Shared statistics and plotting conventions for the paper's figures and tables.

Statistical unit. A *run* is the independent replicate; the requests or
notifications inside one run are correlated (shared broker state, shared
arrival process) and are never treated as independent observations. Location
and uncertainty of a per-run statistic (median latency of a run, exposure of a
run) are therefore reported across runs: median of the per-run values with a
95 % percentile-bootstrap interval (10 000 resamples, fixed seed). Pooled
distributions (CCDFs) are shown for shape only, with their run count.

Effect sizes: Cliff's delta between two sets of per-run values, and the
difference of medians with its bootstrap interval.
"""
import glob
import json
import math
import os
import random

ROOT = os.environ.get("ZTDT_ROOT") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RESULTS = os.path.join(ROOT, "results")
RAW = os.path.join(RESULTS, "raw")
DERIVED = os.path.join(RESULTS, "derived")
FIGURES = os.path.join(ROOT, "figures")
GENERATED = os.path.join(ROOT, "manuscript", "generated")

ARM_LABEL = {
    "A0-open": "A0 open",
    "A1-ac": "A1 access control",
    "A1-nocache": "A1 no token cache",
    "A2-legacy": "A2′ trace UC, v1 revocation",
    "A2-uc": "A2 trace UC + confirmed revocation",
    "A3-gate": "A3 notification gate",
    "A4-full": "A4 full plane",
    "A2-lease": "B1 lease (expiresAt)",
    "A2-poll": "B2 broker counter (timesSent)",
    "A5-thin": "B3 thin notifications",
    "A3-noretry": "A3 without gate-update retry",
}
ARM_SHORT = {"A0-open": "A0", "A1-ac": "A1", "A1-nocache": "A1-nc", "A2-legacy": "A2′",
             "A2-uc": "A2", "A3-gate": "A3", "A4-full": "A4", "A2-lease": "B1",
             "A2-poll": "B2", "A5-thin": "B3", "A3-noretry": "A3-nr"}
# Grey-scale-safe styles: line style + marker + grey level per arm.
STYLE = {
    "A0-open": dict(color="0.55", linestyle=":", marker="o"),
    "A1-ac": dict(color="0.0", linestyle="--", marker="s"),
    "A1-nocache": dict(color="0.35", linestyle="-.", marker="v"),
    "A2-legacy": dict(color="0.45", linestyle=(0, (1, 1)), marker="x"),
    "A2-uc": dict(color="0.25", linestyle="-.", marker="^"),
    "A3-gate": dict(color="0.6", linestyle="--", marker="D"),
    "A4-full": dict(color="0.0", linestyle="-", marker="*"),
    "A2-lease": dict(color="0.35", linestyle=(0, (3, 1, 1, 1)), marker="P"),
    "A2-poll": dict(color="0.5", linestyle=(0, (5, 2)), marker="h"),
    "A5-thin": dict(color="0.2", linestyle=(0, (2, 2)), marker="<"),
    "A3-noretry": dict(color="0.7", linestyle=":", marker="d"),
}


def load_runs(folder):
    runs = []
    for path in sorted(glob.glob(os.path.join(folder, "0*.json"))):
        with open(path, encoding="utf-8") as handle:
            record = json.load(handle)
        record["_file"] = os.path.relpath(path, ROOT)
        runs.append(record)
    return runs


def quantile(values, q):
    """Linear-interpolation empirical quantile (Hyndman-Fan type 7)."""
    data = sorted(values)
    if not data:
        return float("nan")
    pos = q * (len(data) - 1)
    lo, hi = math.floor(pos), math.ceil(pos)
    return data[lo] + (data[hi] - data[lo]) * (pos - lo)


def median(values):
    return quantile(values, 0.5)


def bootstrap_ci(values, stat=median, n=10000, seed=12345, level=0.95):
    data = list(values)
    if len(data) < 2:
        return (float("nan"), float("nan"))
    rng = random.Random(seed)
    k = len(data)
    stats = sorted(stat([data[rng.randrange(k)] for _ in range(k)]) for _ in range(n))
    tail = (1 - level) / 2
    return quantile(stats, tail), quantile(stats, 1 - tail)


def diff_median_ci(a, b, n=10000, seed=7):
    """Bootstrap CI of median(b) - median(a) (independent resampling)."""
    rng = random.Random(seed)
    diffs = []
    for _ in range(n):
        sa = [a[rng.randrange(len(a))] for _ in a]
        sb = [b[rng.randrange(len(b))] for _ in b]
        diffs.append(median(sb) - median(sa))
    diffs.sort()
    return median(b) - median(a), quantile(diffs, 0.025), quantile(diffs, 0.975)


def cliffs_delta(a, b):
    """P(b > a) - P(b < a) over all pairs."""
    gt = lt = 0
    for x in a:
        for y in b:
            gt += y > x
            lt += y < x
    return (gt - lt) / (len(a) * len(b)) if a and b else float("nan")


def ccdf(values):
    data = sorted(values)
    n = len(data)
    return data, [1.0 - (i + 1) / n for i in range(n)]


def setup_matplotlib():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.family": "serif", "font.size": 7.5, "axes.titlesize": 7.5,
        "axes.labelsize": 7.5, "legend.fontsize": 6.5, "xtick.labelsize": 6.5,
        "ytick.labelsize": 6.5, "lines.linewidth": 1.0, "lines.markersize": 3.5,
        "axes.spines.top": False, "axes.spines.right": False, "pdf.fonttype": 42,
        "ps.fonttype": 42, "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
        "axes.grid": True, "grid.linewidth": 0.3, "grid.alpha": 0.5,
    })
    return plt


def fmt(value, digits=1):
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return "n/a"
    from decimal import ROUND_HALF_UP, Decimal
    quantum = Decimal(1).scaleb(-digits)
    text = str(Decimal(repr(float(value))).quantize(quantum, rounding=ROUND_HALF_UP))
    return text[1:] if text.startswith("-") and float(text) == 0 else text   # no "-0"
