"""
Bursty-traffic variant of the exposure experiment (MMPP arrivals).

Question: is "mean rate x reaction delay" a guarantee? Under a Markov-modulated
arrival process the exposure of the liveness rule (silence) follows the rate the
process happens to be in when the consumer falls silent, not its mean. The
figure plots, per run, the exposure against the mean-rate prediction, and the
gate's post-commit deliveries against its deterministic bound.
"""
import os

from analysis import common as C
from analysis.exposure import milestones, write_csv


def stationary_rate(spec):
    """Mean rate of the Markov-modulated process in its stationary regime."""
    lambdas, matrix = spec.get("lambdas"), spec.get("transitions")
    if not lambdas or not matrix:
        return None
    n = len(lambdas)
    pi = [1.0 / n] * n
    for _ in range(2000):
        pi = [sum(pi[i] * matrix[i][j] for i in range(n)) for j in range(n)]
    return sum(p * l for p, l in zip(pi, lambdas))


def build(folder, figures_dir, derived_dir):
    runs = [r for r in C.load_runs(folder) if "metrics" in r]
    rows = []
    for r in runs:
        m, t0 = r["metrics"], r["t0"]
        live = r["params"]["liveness"]
        warm = r["params"]["warmup"]
        mean_rate = (m["victim_before_t0"] or 0) / warm
        local = sum(1 for a in r["victim_arrivals"] if t0 < a[0] <= t0 + live) / live
        # Realised rate after the event, from the never-revoked sentinel's stream.
        sentinel_after = sum(1 for a in r["sentinel_arrivals"] if t0 < a[0] <= t0 + live + 0.25)
        rows.append({"arm": r["arm"], "scenario": r["scenario"], "rep": r["rep"],
                     "valid": m["valid"], "exposure": m["exposure"],
                     "mean_rate_warmup": mean_rate, "rate_after_t0": local,
                     "prediction_mean": mean_rate * (live + 0.25),   # lambda (L + p), p = sweep
                     "after_commit": milestones(r)["after_commit"], "stop_ms": m["stop_ms"],
                     "sentinel_after": sentinel_after,
                     "stationary_rate": stationary_rate(r.get("spec", {}))})
    write_csv(os.path.join(derived_dir, "bursty_runs.csv"), rows)
    plt = C.setup_matplotlib()
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 1.75), gridspec_kw={"width_ratios": [1.35, 1]})
    ax = axes[0]
    sil = [r for r in rows if r["scenario"] == "silence" and r["valid"]]
    for arm in ("A2-uc", "A4-full"):
        pts = [(r["prediction_mean"], r["exposure"]) for r in sil if r["arm"] == arm]
        if pts:
            st = C.STYLE[arm]
            ax.scatter([p[0] for p in pts], [p[1] for p in pts], s=9, marker=st["marker"],
                       color=st["color"], label=C.ARM_SHORT[arm])
    if sil:
        top = max(max(r["exposure"] for r in sil), max(r["prediction_mean"] for r in sil)) * 1.1
        ax.plot([0, top], [0, top], color="0.6", linestyle=":", label=r"exposure $=\bar\lambda (L+p)$")
    ax.set_xlabel(r"$\bar\lambda (L+p)$ (warm-up rate)"); ax.set_ylabel("exposure")
    low, high = ax.get_ylim()
    ax.set_ylim(low, high * 1.45)   # room for the legend above the data
    ax.set_title("(a) silence, MMPP", loc="left")
    ax.legend(frameon=False, fontsize=5.0, loc="upper left", borderaxespad=0.2)
    ax = axes[1]
    gated = [r for r in rows if r["arm"] == "A4-full" and r.get("after_commit") is not None]
    if gated:
        ax.hist([r["after_commit"] for r in gated], bins=range(0, 5), color="0.4", rwidth=0.8,
                align="left")
    ax.axvline(2, color="0.0", linestyle="--", linewidth=0.8)
    ax.text(2.08, ax.get_ylim()[1] * 0.9, "$k=2$", fontsize=5.5, va="top")
    ax.set_xlabel("deliveries after commit"); ax.set_ylabel("runs")
    ax.set_title("(b) gate, MMPP", loc="left")
    fig.tight_layout(w_pad=1.0)
    fig.savefig(os.path.join(figures_dir, "fig_bursty.pdf"))
    plt.close(fig)
    m = {}
    for arm in ("A2-uc", "A4-full"):
        g = [r for r in sil if r["arm"] == arm]
        if g:
            ratios = [r["exposure"] / r["prediction_mean"] for r in g if r["prediction_mean"]]
            m[f"B{C.ARM_SHORT[arm]}SilRatioMin"] = C.fmt(min(ratios), 2)
            m[f"B{C.ARM_SHORT[arm]}SilRatioMax"] = C.fmt(max(ratios), 2)
            m[f"B{C.ARM_SHORT[arm]}SilExpMin"] = str(min(r["exposure"] for r in g))
            m[f"B{C.ARM_SHORT[arm]}SilExpMax"] = str(max(r["exposure"] for r in g))
            m[f"B{C.ARM_SHORT[arm]}SilRuns"] = str(len(g))
    if gated:
        m["BAfterCommitMax"] = str(max(r["after_commit"] for r in gated))
        m["BAfterCommitRuns"] = str(len(gated))
    g = [r for r in sil if r["arm"] == "A4-full"]
    if g:
        stat = g[0]["stationary_rate"]
        live = 2.0 + 0.25
        local = [r["exposure"] / r["sentinel_after"] for r in g if r["sentinel_after"]]
        m["BStatRate"] = C.fmt(stat, 1)
        m["BWarmRate"] = C.fmt(sum(r["mean_rate_warmup"] for r in g) / len(g), 1)
        m["BA4SilMean"] = C.fmt(sum(r["exposure"] for r in g) / len(g), 1)
        m["BA4SilPredStat"] = C.fmt(stat * live, 1)
        m["BA4SilLocalMin"] = C.fmt(min(local), 2)
        m["BA4SilLocalMax"] = C.fmt(max(local), 2)
    return m
