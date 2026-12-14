"""
Cost experiment (EXP-C): latency CCDFs, decomposition, notification path, resources.

Figure fig_cost.pdf (double column, 4 panels):
 (a) ingestion latency CCDF, A0 vs A1 vs A4 at one offered rate (pooled over runs);
 (b) PEP processing time: token-cache hit (A1) vs miss (A1 without cache);
 (c) per-stage decomposition of the PEP decision (A1, cache hit);
 (d) notification end-to-end latency CCDF: direct (A1) vs through the gate (A4).
Per-run medians and p99 are summarised across runs with bootstrap CIs.
"""
import os

from analysis import common as C


def load(folder):
    """Runs with more than 1 % failed requests are excluded from the latency
    statistics and counted (CExcluded, reported in the paper); their files stay
    in the data."""
    runs = [r for r in C.load_runs(folder) if "latency_ms" in r]
    load.excluded = [r["run_id"] for r in runs if r["errors"] > 0.01 * max(r["sent"], 1)]
    return [r for r in runs if r["errors"] <= 0.01 * max(r["sent"], 1)]


load.excluded = []


def per_run(runs):
    rows = []
    for r in runs:
        lat, e2e = r["latency_ms"], r["e2e_ms"]
        stages = r.get("stages_sample") or []
        sec = [s["security_ms"] for s in stages if s.get("security_ms") is not None]
        cpu = {}
        for sample in r.get("stats", []):
            cpu.setdefault(sample["name"], []).append(sample["cpu"] or 0.0)
        rows.append({
            "run": r["run_id"], "arm": r["arm"], "rate": r["rate"], "rep": r["rep"],
            "n": len(lat), "errors": r["errors"], "achieved_rps": r["achieved_rps"],
            "lat_p50": C.quantile(lat, .5), "lat_p99": C.quantile(lat, .99),
            "svc_p50": C.quantile(r["service_ms"], .5),
            "e2e_p50": C.quantile(e2e, .5) if e2e else None,
            "e2e_p99": C.quantile(e2e, .99) if e2e else None,
            "delivery_ratio": r.get("delivery_ratio"),
            "pep_security_p50": C.quantile(sec, .5) if sec else None,
            "cache_hits": r.get("cache_hits"), "stages_count": r.get("stages_count"),
            **{f"cpu_{k.replace('ztdt-', '')}": C.median(v) for k, v in cpu.items()},
        })
    return rows


def summarise(rows):
    out = []
    for arm in ("A0-open", "A1-ac", "A1-nocache", "A4-full", "A5-thin"):
        for rate in sorted({r["rate"] for r in rows}, key=lambda x: (x == "mmpp", float(x) if x != "mmpp" else 0)):
            group = [r for r in rows if r["arm"] == arm and r["rate"] == rate]
            if not group:
                continue
            item = {"arm": arm, "rate": rate, "runs": len(group)}
            for key in ("lat_p50", "lat_p99", "e2e_p50", "e2e_p99", "pep_security_p50",
                        "achieved_rps", "cpu_pep", "cpu_nep", "cpu_orion", "cpu_ctl", "cpu_idp"):
                vals = [g[key] for g in group if g.get(key) is not None]
                if vals:
                    item[key] = C.median(vals)
                    lo, hi = C.bootstrap_ci(vals)
                    item[key + "_lo"], item[key + "_hi"] = lo, hi
            out.append(item)
    return out


def figure(runs, path, rate):
    plt = C.setup_matplotlib()
    fig, axes = plt.subplots(1, 4, figsize=(7.16, 1.9))
    pick = lambda arm: [r for r in runs if r["arm"] == arm and str(r["rate"]) == str(rate)]

    ax = axes[0]
    for arm in ("A0-open", "A1-ac", "A4-full"):
        vals = [v for r in pick(arm) for v in r["latency_ms"]]
        if vals:
            xs, ys = C.ccdf(vals)
            st = C.STYLE[arm]
            ax.step(xs, ys, where="post", color=st["color"], linestyle=st["linestyle"],
                    label=f"{C.ARM_SHORT[arm]}, n={len(vals)}")
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_ylim(1e-4, 1.1)
    ax.set_xlabel("ingestion latency (ms)"); ax.set_ylabel("CCDF")
    ax.set_title("(a) ingestion", loc="left"); ax.legend(frameon=False, fontsize=5.0, loc="lower left")

    ax = axes[1]
    hit = [s["security_ms"] for r in pick("A1-ac") for s in r.get("stages_sample", [])
           if s.get("cache_hit") and s.get("security_ms") is not None]
    miss = [s["security_ms"] for r in pick("A1-nocache") for s in r.get("stages_sample", [])
            if s.get("cache_hit") is False and s.get("security_ms") is not None]
    for vals, label, st in ((hit, "cache hit", C.STYLE["A1-ac"]),
                            (miss, "introspection", C.STYLE["A1-nocache"])):
        if vals:
            xs, ys = C.ccdf(vals)
            ax.step(xs, ys, where="post", color=st["color"], linestyle=st["linestyle"],
                    label=f"{label} (n={len(vals)})")
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_ylim(1e-4, 1.1)
    ax.set_xlabel("PEP processing time (ms)")
    # No legend: the curves leave no free corner; the caption gives the line styles.
    ax.set_title("(b) PEP time", loc="left")
    counts = {"CFigHitN": str(len(hit)), "CFigMissN": str(len(miss))}

    ax = axes[2]
    stages = [s for r in pick("A1-ac") for s in r.get("stages_sample", []) if s.get("cache_hit")]
    for key, label, ls in (("validate_ms", "token", "-"), ("pdp_ms", "PDP", "--"),
                           ("extract_ms", "extraction", ":"), ("trust_ms", "trust (off)", "-.")):
        vals = [s[key] for s in stages if s.get(key) is not None]
        if vals:
            xs, ys = C.ccdf(vals)
            ax.step(xs, ys, where="post", color="0.15", linestyle=ls, label=label)
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_ylim(1e-4, 1.1)
    ax.set_xlabel("stage time (ms)")
    ax.set_title("(c) PEP stages, hit", loc="left")   # line styles in the caption

    ax = axes[3]
    for arm, label in (("A0-open", "A0 open"), ("A1-ac", "A1 direct"), ("A4-full", "A4 gate"),
                       ("A5-thin", "B3 thin+fetch")):
        vals = [v for r in pick(arm) for v in r["e2e_ms"]]
        if vals:
            xs, ys = C.ccdf(vals)
            st = C.STYLE[arm]
            ax.step(xs, ys, where="post", color=st["color"], linestyle=st["linestyle"],
                    label=label)
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_ylim(1e-4, 1.1)
    ax.set_xlabel("update-to-consumer latency (ms)")
    ax.set_title("(d) notification path", loc="left"); ax.legend(frameon=False, fontsize=5.0, loc="lower left")
    fig.tight_layout(w_pad=0.6)
    fig.savefig(path)
    plt.close(fig)
    return counts


KEYS = {"lat_p50": "LatMed", "lat_p99": "LatPnn", "e2e_p50": "EteMed", "e2e_p99": "EtePnn",
        "pep_security_p50": "PepMed", "cpu_pep": "CpuPep", "cpu_nep": "CpuNep",
        "cpu_orion": "CpuOrion", "cpu_idp": "CpuIdp", "achieved_rps": "Rps"}
ARMTAG = {"A0-open": "Open", "A1-ac": "Ac", "A1-nocache": "NoCache", "A4-full": "Full",
          "A5-thin": "Thin"}


def macros(rows, summary):
    m = {"CRuns": str(len(rows)), "CExcluded": str(len(load.excluded))}
    for s in summary:
        tag = f"C{ARMTAG[s['arm']]}R{s['rate']}"
        for key, name in KEYS.items():
            if s.get(key) is not None:
                digits = 2 if key.startswith(("lat", "e2e", "pep")) else 0
                m[tag + name] = C.fmt(s[key], digits)
                if s.get(key + "_lo") is not None and key.startswith(("lat", "e2e")):
                    m[tag + name + "Lo"] = C.fmt(s[key + "_lo"], digits)
                    m[tag + name + "Hi"] = C.fmt(s[key + "_hi"], digits)
    rates = sorted({r["rate"] for r in rows})
    for rate in rates:
        per = lambda arm, key: [r[key] for r in rows if r["arm"] == arm and r["rate"] == rate
                                and r.get(key) is not None]
        for name, a, b, key in (("DiffAc", "A0-open", "A1-ac", "lat_p50"),
                                ("DiffAcPnn", "A0-open", "A1-ac", "lat_p99"),
                                ("DiffGateEte", "A1-ac", "A4-full", "e2e_p50"),
                                ("DiffGateEtePnn", "A1-ac", "A4-full", "e2e_p99"),
                                ("DiffFullIngest", "A0-open", "A4-full", "lat_p50"),
                                ("DiffThinEte", "A1-ac", "A5-thin", "e2e_p50"),
                                ("DiffThinEtePnn", "A1-ac", "A5-thin", "e2e_p99")):
            xa, xb = per(a, key), per(b, key)
            if len(xa) > 1 and len(xb) > 1:
                d, lo, hi = C.diff_median_ci(xa, xb)
                m[f"C{name}R{rate}"] = C.fmt(d, 2)
                m[f"C{name}R{rate}Lo"] = C.fmt(lo, 2)
                m[f"C{name}R{rate}Hi"] = C.fmt(hi, 2)
                m[f"C{name}R{rate}Delta"] = C.fmt(C.cliffs_delta(xa, xb), 2)
    hit = [r["pep_security_p50"] for r in rows if r["arm"] == "A1-ac" and r.get("pep_security_p50")
           and str(r["rate"]) == "100"]
    miss = [r["pep_security_p50"] for r in rows if r["arm"] == "A1-nocache" and r.get("pep_security_p50")
            and str(r["rate"]) == "100"]
    if hit:
        m["CHitMed"] = C.fmt(C.median(hit), 3)
    if miss:
        m["CMissMed"] = C.fmt(C.median(miss), 2)
    return m


def build(folder, figures_dir, derived_dir, rate="400"):
    from analysis.exposure import write_csv
    runs = load(folder)
    rows = per_run(runs)
    summary = summarise(rows)
    write_csv(os.path.join(derived_dir, "cost_runs.csv"), rows)
    write_csv(os.path.join(derived_dir, "cost_summary.csv"), summary)
    counts = figure(runs, os.path.join(figures_dir, "fig_cost.pdf"), rate)
    m = macros(rows, summary)
    m.update(counts)
    return m, rows, summary
