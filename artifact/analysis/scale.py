"""Scalability experiment (EXP-S): throughput sweep, fan-out, revocation of many subscriptions."""
import os

import matplotlib.ticker

from analysis import common as C
from analysis.exposure import write_csv


EXCLUDED = []
SUSTAINED_RATIO = 0.98    # achieved / offered
SUSTAINED_ERRORS = 0.01   # failed requests / sent


def load(folder):
    """Load runs. Runs that failed to execute are counted in EXCLUDED; runs with
    request errors are KEPT (at the top of a load sweep they are the
    saturation being measured) and carry their error rate."""
    keep = []
    for r in C.load_runs(folder):
        if r.get("failed"):
            EXCLUDED.append(r.get("_file"))
            continue
        keep.append(r)
    return keep


def sweep_rows(runs):
    rows = []
    for r in runs:
        cpu = {}
        for s in r.get("stats", []):
            cpu.setdefault(s["name"].replace("ztdt-", ""), []).append(s["cpu"] or 0.0)
        rows.append({"arm": r["arm"], "rate": float(r["rate"]), "consumers": r["consumers"],
                     "rep": r.get("rep"), "achieved_rps": r["achieved_rps"], "errors": r["errors"],
                     "error_rate": r["errors"] / max(r.get("sent") or 1, 1),
                     "lat_p50": C.quantile(r["latency_ms"], .5), "lat_p99": C.quantile(r["latency_ms"], .99),
                     "e2e_p50": r.get("e2e_p50"), "e2e_p99": r.get("e2e_p99"),
                     "delivered": r["delivered"], "expected": r["expected_deliveries"],
                     "delivery_ratio": r["delivered"] / r["expected_deliveries"] if r["expected_deliveries"] else None,
                     **{f"cpu_{k}": C.median(v) for k, v in cpu.items()}})
    return rows


def _medians(rows, xkey, ykey):
    """(x, median, min, max) of a per-run statistic, per value of x."""
    out = []
    for x, group in sorted(_cells(rows, (xkey,)).items()):
        ys = [r[ykey] for r in group if r.get(ykey) is not None]
        if ys:
            out.append((x[0], C.median(ys), min(ys), max(ys)))
    return out


def _line(ax, pts, style, label, marker=None):
    if not pts:
        return
    xs = [p[0] for p in pts]
    ax.errorbar(xs, [p[1] for p in pts], yerr=[[p[1] - p[2] for p in pts], [p[3] - p[1] for p in pts]],
                marker=marker or style["marker"], color=style["color"], linestyle=style["linestyle"],
                capsize=1.5, elinewidth=0.6, label=label)


def figure(sweep, fanout, revoke, path):
    """Single-column, four panels; medians across runs with min-max whiskers."""
    plt = C.setup_matplotlib()
    fig, axes = plt.subplots(2, 2, figsize=(3.5, 2.9))
    ax = axes[0][0]
    for arm in ("A0-open", "A1-ac", "A4-full"):
        _line(ax, _medians([r for r in sweep if r["arm"] == arm], "rate", "lat_p99"), C.STYLE[arm],
              C.ARM_SHORT[arm])
    ax.set_xlabel("offered updates/s"); ax.set_ylabel("ingestion p99 (ms)"); ax.set_yscale("log")
    plain = matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}")
    ax.yaxis.set_major_formatter(plain); ax.yaxis.set_minor_formatter(plain)
    ax.set_title("(a) offered load", loc="left"); ax.legend(frameon=False, fontsize=5.0)
    ax = axes[0][1]
    for name, style in (("orion", dict(color="0.55", linestyle=":", marker="o")),
                        ("pep", dict(color="0.0", linestyle="--", marker="s")),
                        ("nep", dict(color="0.0", linestyle="-", marker="*"))):
        _line(ax, _medians([r for r in sweep if r["arm"] == "A4-full"], "rate", f"cpu_{name}"), style,
              {"orion": "broker", "pep": "PEP", "nep": "gate"}[name])
    ax.set_xlabel("offered updates/s"); ax.set_ylabel("CPU (% of a core)")
    ax.set_title("(b) CPU, A4", loc="left"); ax.legend(frameon=False, fontsize=5.0)
    ax = axes[1][0]
    for arm, label in (("A2-uc", "direct"), ("A4-full", "gate")):
        _line(ax, _medians([r for r in fanout if r["arm"] == arm], "consumers", "e2e_p99"), C.STYLE[arm],
              label)
    ax.set_xlabel("consumers"); ax.set_ylabel("update-to-consumer p99 (ms)")
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_title("(c) fan-out, 10 upd/s", loc="left"); ax.legend(frameon=False, fontsize=5.0)
    ax = axes[1][1]
    for big_m, shade in zip(sorted({r["M"] for r in revoke}), ("0.0", "0.5")):
        rows = [r for r in revoke if r["M"] == big_m]
        _line(ax, _medians(rows, "k", "gate_commit_last_ms"), dict(color=shade, linestyle="-"),
              f"gate, $M$={big_m}", marker="o")
        _line(ax, _medians(rows, "k", "confirmed_last_ms"), dict(color=shade, linestyle="--"),
              f"confirmed, $M$={big_m}", marker="^")
    ax.set_xlabel("subscriptions revoked $k$"); ax.set_ylabel("time to the last (ms)")
    ax.set_xscale("log"); ax.set_yscale("log")
    low, high = ax.get_ylim()
    ax.set_ylim(low, high * 12)   # room for the legend above the data
    ax.set_title("(d) revoking $k$ of $M$", loc="left")
    ax.legend(frameon=False, fontsize=4.6, loc="upper left", handlelength=1.6, borderaxespad=0.2)
    fig.tight_layout(h_pad=0.5, w_pad=0.6)
    fig.savefig(path)
    plt.close(fig)


def build(folder, figures_dir, derived_dir):
    sweep = sweep_rows(load(os.path.join(folder, "sweep")))
    fanout = sweep_rows(load(os.path.join(folder, "fanout")))
    revoke = [r for r in load(os.path.join(folder, "revoke"))]
    write_csv(os.path.join(derived_dir, "scale_sweep.csv"), sweep)
    write_csv(os.path.join(derived_dir, "scale_fanout.csv"), fanout)
    write_csv(os.path.join(derived_dir, "scale_revoke.csv"),
              [{k: r.get(k) for k in ("M", "k", "rep", "gate_commit_first_ms", "gate_commit_last_ms",
                                      "confirmed_last_ms", "confirmed_count", "retries",
                                      "victim_left_at_broker", "setup_s")} for r in revoke])
    figure(sweep, fanout, revoke, os.path.join(figures_dir, "fig_scale.pdf"))
    m = {"SExcluded": str(len(EXCLUDED))}
    # The run is the unit: per-run statistics are summarised by their median
    # across the repetitions of a cell (version 2.0 kept the last run's value).
    sustained = {}
    for (arm, rate), group in _cells(sweep, ("arm", "rate")).items():
        tag = f"S{C.ARM_SHORT[arm].replace('-', '')}R{int(rate)}"
        achieved = C.median([r["achieved_rps"] for r in group])
        errors = C.median([r["error_rate"] for r in group])
        m[tag + "Pnn"] = C.fmt(C.median([r["lat_p99"] for r in group]), 2)
        m[tag + "Rps"] = C.fmt(achieved, 0)
        m[tag + "ErrPct"] = C.fmt(100 * errors, 2)
        m[tag + "Runs"] = str(len(group))
        if achieved >= SUSTAINED_RATIO * rate and errors <= SUSTAINED_ERRORS:
            sustained[arm] = max(sustained.get(arm, 0), rate)
    for arm, rate in sustained.items():
        m[f"S{C.ARM_SHORT[arm].replace('-', '')}Sustained"] = C.fmt(rate, 0)
    for (arm, n), group in _cells(fanout, ("arm", "consumers")).items():
        tag = f"F{C.ARM_SHORT[arm]}N{n}"
        e2e = [r["e2e_p99"] for r in group if r.get("e2e_p99") is not None]
        m[tag + "EtePnn"] = C.fmt(C.median(e2e), 1) if e2e else "n/a"
        m[tag + "Deliv"] = C.fmt(100 * C.median([r["delivery_ratio"] or 0 for r in group]), 2)
        m[tag + "Runs"] = str(len(group))
    for (big_m, k), group in _cells(revoke, ("M", "k")).items():
        gate = [r["gate_commit_last_ms"] for r in group if r.get("gate_commit_last_ms") is not None]
        conf = [r["confirmed_last_ms"] for r in group if r.get("confirmed_last_ms") is not None]
        m[f"RM{big_m}K{k}Gate"] = C.fmt(C.median(gate), 1) if gate else "n/a"
        m[f"RM{big_m}K{k}Conf"] = C.fmt(C.median(conf), 0) if conf else "n/a"
        m[f"RM{big_m}K{k}Left"] = str(max(r.get("victim_left_at_broker") or 0 for r in group))
        m[f"RM{big_m}K{k}Runs"] = str(len(group))
    return m, sweep, fanout, revoke


def _cells(rows, keys):
    out = {}
    for r in rows:
        out.setdefault(tuple(r[k] for k in keys), []).append(r)
    return out
