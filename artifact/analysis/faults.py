"""Fault-injection experiment (EXP-F): per-fault summary table and delivery timelines."""
import os

from analysis import common as C
from analysis.exposure import milestones, write_csv

LABEL = {"delete_down": "broker unreachable for revocation (3.5 s)",
         "delete_slow": "+200 ms on control plane to broker",
         "ctl_crash": "control plane killed during revocation",
         "gate_crash": "gate killed, restarted after 2 s",
         "broker_restart": "broker restarted after a revocation",
         "idp_outage": "identity provider down for 4 s",
         "slow_consumer": "one consumer answers 200 ms late",
         "gate_link": "control plane cannot reach the gate (3.5 s), policy change"}


def rows_of(runs):
    out = []
    for r in runs:
        if "metrics" not in r:
            out.append({"fault": r.get("fault"), "arm": r.get("arm"), "failed": r.get("failed")})
            continue
        m, t0 = r["metrics"], r["t0"]
        sentinel = r["sentinel_arrivals"]
        lat = sorted((a[0] - a[5]) * 1000 for a in sentinel if a[5] and a[0] > t0)
        gap = 0.0
        times = sorted(a[0] for a in sentinel if a[0] > t0 - 1)
        for x, y in zip(times, times[1:]):
            gap = max(gap, y - x)
        probes = r.get("probes", [])
        during = lambda label: [s for (l, t, s) in probes if l == label and 0.3 < t - t0 < 4.0]
        ms = milestones(r)
        out.append({
            "fault": r["fault"], "arm": r["arm"], "rep": r["rep"], "scenario": r["scenario"],
            "exposure": m["exposure"], "stop_ms": m["stop_ms"], "gate_commit_ms": ms["gate_commit_ms"],
            "confirmed_ms": ms["confirmed_ms"], "delete_attempts": m.get("delete_attempts"),
            "gate_errors": sum(1 for e in r.get("events", []) if e.get("kind") == "gate_error"
                               and e.get("sid") == r.get("victim_sid")),
            "attempt": r.get("attempt", 0),
            "sentinel_ratio": m.get("sentinel_ratio"), "sentinel_max_gap_s": gap,
            "sentinel_e2e_p50": C.quantile(lat, .5) if lat else None,
            "sentinel_e2e_p99": C.quantile(lat, .99) if lat else None,
            "probe_cached_ok": sum(1 for s in during("cached") if s == 200),
            "probe_cached_n": len(during("cached")),
            "probe_new_ok": sum(1 for s in during("new") if s == 200),
            "probe_new_n": len(during("new")),
            "probe_new_401": sum(1 for s in during("new") if s == 401),
        })
    return out


def summary(rows):
    out = []
    for fault in LABEL:
        for arm in sorted({r["arm"] for r in rows if r.get("fault") == fault}):
            g = [r for r in rows if r.get("fault") == fault and r["arm"] == arm and "exposure" in r]
            if not g:
                continue
            item = {"fault": fault, "label": LABEL[fault], "arm": arm, "runs": len(g)}
            for key in ("exposure", "stop_ms", "confirmed_ms", "sentinel_ratio", "sentinel_max_gap_s",
                        "sentinel_e2e_p50", "sentinel_e2e_p99", "delete_attempts", "gate_commit_ms",
                        "gate_errors"):
                vals = [x[key] for x in g if x.get(key) is not None]
                if vals:
                    item[key + "_med"] = C.median(vals)
                    item[key + "_min"] = min(vals)
                    item[key + "_max"] = max(vals)
            for key in ("probe_cached_ok", "probe_cached_n", "probe_new_ok", "probe_new_n", "probe_new_401"):
                item[key] = sum(x.get(key, 0) for x in g)
            out.append(item)
    return out


TIMELINE = (("delete_down", "(a) broker unreachable during a revocation",
              ("A2-legacy", "A2-uc", "A4-full", "A2-lease")),
             ("gate_link", "(b) gate unreachable during a revocation",
              ("A3-gate", "A3-noretry", "A4-full")))


def figure_timeline(runs, path):
    """Cumulative deliveries to the victim around the event, every run of the
    two revocation faults, one line per run, grouped by configuration."""
    plt = C.setup_matplotlib()
    from matplotlib.lines import Line2D
    fig, axes = plt.subplots(2, 1, figsize=(3.5, 3.0), sharex=True)
    for ax, (fault, title, arms) in zip(axes, TIMELINE):
        group = [r for r in runs if r.get("fault") == fault and "metrics" in r]
        hooks = [h for r in group for h in r.get("hooks", [])]
        down = [h["offset"] for h in hooks if "unreachable" in h["label"]]
        back = [h["offset"] for h in hooks if "reachable" in h["label"] and "un" not in h["label"]]
        if down and back:
            ax.axvspan(min(down), max(back), color="0.9", zorder=0)
            ax.text((min(down) + max(back)) / 2, 0.97, "fault", transform=ax.get_xaxis_transform(),
                    ha="center", va="top", fontsize=5.5, color="0.4")
        handles = []
        for arm in arms:
            st = C.STYLE[arm]
            mine = [r for r in group if r["arm"] == arm]
            for r in mine:
                t0 = r["t0"]
                times = sorted(a[0] - t0 for a in r["victim_arrivals"] if a[0] > t0 - 1.0)
                xs = [-1.0] + times + [r["params"]["observe"]]
                ys = [0] + list(range(1, len(times) + 1)) + [len(times)]
                ax.step(xs, ys, where="post", color=st["color"], linestyle=st["linestyle"],
                        linewidth=0.7, alpha=0.8)
            if mine:
                handles.append(Line2D([], [], color=st["color"], linestyle=st["linestyle"],
                                      label=f"{C.ARM_SHORT[arm]} ({len(mine)} runs)"))
        ax.axvline(0, color="0.0", linewidth=0.6)
        ax.set_ylabel("victim deliveries\nsince $t_0-1$ s")
        ax.set_title(title, loc="left")
        ax.legend(handles=handles, frameon=False, fontsize=5.5, loc="upper left",
                  bbox_to_anchor=(0.0, 0.92))
    axes[-1].set_xlabel(r"time after the event $t_0$ (s)")
    fig.tight_layout(h_pad=0.6)
    fig.savefig(path)
    plt.close(fig)


def build(folder, figures_dir, derived_dir):
    runs = C.load_runs(folder)
    rows = rows_of(runs)
    figure_timeline(runs, os.path.join(figures_dir, "fig_faults.pdf"))
    summ = summary(rows)
    write_csv(os.path.join(derived_dir, "faults_runs.csv"), rows)
    write_csv(os.path.join(derived_dir, "faults_summary.csv"), summ)
    m = {}
    names = {"exposure_med": "ExpMed", "exposure_max": "ExpMax", "stop_ms_med": "StopMed",
             "confirmed_ms_med": "ConfMed", "sentinel_ratio_med": "SentinelPct",
             "sentinel_max_gap_s_med": "GapMed", "sentinel_e2e_p99_med": "SentinelPnn",
             "sentinel_e2e_p50_med": "SentinelMed", "delete_attempts_med": "AttemptsMed",
             "gate_commit_ms_med": "GateMed", "gate_errors_med": "GateErrMed"}
    armtag = {"A1-ac": "Ac", "A2-legacy": "Legacy", "A2-uc": "Uc", "A4-full": "Full",
              "A3-gate": "Gate", "A3-noretry": "Noretry", "A2-lease": "Lease"}
    for s in summ:
        tag = "F" + "".join(p.capitalize() for p in s["fault"].split("_")) + armtag.get(s["arm"], "X")
        for key, name in names.items():
            if key in s:
                value = s[key] * 100 if "ratio" in key else s[key]
                m[tag + name] = C.fmt(value, 2 if "gap" in key else
                                      (1 if ("e2e" in key or "gate_commit" in key) else 0))
        m[tag + "Runs"] = str(s["runs"])
        if s["fault"] == "idp_outage":
            m["FIdpCachedOk"] = f"{s['probe_cached_ok']}/{s['probe_cached_n']}"
            m["FIdpNewRefused"] = f"{s['probe_new_401']}/{s['probe_new_n']}"
    return m, rows, summ
