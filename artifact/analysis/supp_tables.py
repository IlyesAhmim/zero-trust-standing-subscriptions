"""LaTeX tables of the supplementary material, generated from the derived data."""
import json
import os

from analysis import common as C
from analysis.security_table import esc

ARM = {"A0-open": "A0", "A1-ac": "A1", "A1-nocache": "A1 (no cache)", "A2-legacy": "A2$'$",
       "A2-uc": "A2", "A3-gate": "A3", "A4-full": "A4", "A2-lease": "B1 lease",
       "A2-poll": "B2 poll", "A5-thin": "B3 thin", "A3-noretry": "A3 no retry"}
SCEN = {"policy": "policy change", "purpose": "purpose", "silence": "silence",
        "rate": "volume (honest)", "rate_under": "volume (under-rep.)"}


def f(value, digits=1):
    return C.fmt(value, digits)


def exposure_cells(cells, path):
    lines = []
    for c in cells:
        ci = (f"[{f(c['exposure_ci_lo'], 0)}, {f(c['exposure_ci_hi'], 0)}]"
              if c.get("exposure_ci_lo") is not None else "--")
        lines.append(" & ".join([SCEN.get(c["scenario"], c["scenario"]), ARM[c["arm"]], str(c["rate"]),
                                 f"{c['valid']}/{c['runs']}", f(c["exposure_median"], 0), ci,
                                 f(c["exposure_max"], 0), f(c["stop_ms_median"], 0),
                                 f(c["gate_commit_ms_median"], 1), f(c["delete_ack_ms_median"], 1),
                                 f(c["confirmed_ms_median"], 1)]) + " \\\\")
    _write(path, lines)


def security_full(report, path):
    lines = []
    v2 = report["arms"].get("A4-full", [])
    v1 = {c["id"]: c for c in report["arms"].get("A2-legacy", [])}
    for case in v2:
        legacy = v1.get(case["id"], {})
        lines.append(f"{case['id']} & {esc(case['title'])} & {esc(case['claimed'])} & "
                     f"{esc(str(case['observed'])[:70])} & {esc(str(legacy.get('observed', '--'))[:70])} \\\\")
    _write(path, lines)


def faults(summary, path):
    lines = []
    for s in summary:
        lines.append(" & ".join([esc(s["label"]), ARM[s["arm"]], str(s["runs"]),
                                 f(s.get("exposure_med"), 0), f(s.get("exposure_max"), 0),
                                 f(s.get("stop_ms_med"), 0), f(s.get("confirmed_ms_med"), 0),
                                 f(100 * s["sentinel_ratio_med"], 1) if s.get("sentinel_ratio_med") is not None else "--",
                                 f(s.get("sentinel_max_gap_s_med"), 2),
                                 f(s.get("sentinel_e2e_p99_med"), 1)]) + " \\\\")
    _write(path, lines)


def cost(summary, path):
    lines = []
    for s in summary:
        def ci(key, d=2):
            if s.get(key) is None:
                return "--"
            return f"{f(s[key], d)} [{f(s.get(key + '_lo'), d)}, {f(s.get(key + '_hi'), d)}]"
        rate = "MMPP$^{\\dagger}$" if s["rate"] == "mmpp" else str(s["rate"])
        lines.append(" & ".join([ARM[s["arm"]], rate, str(s["runs"]), ci("lat_p50"), ci("lat_p99"),
                                 ci("e2e_p50"), ci("e2e_p99"), f(s.get("cpu_pep"), 0), f(s.get("cpu_nep"), 0),
                                 f(s.get("cpu_orion"), 0)]) + " \\\\")
    _write(path, lines)


def scale(sweep, fanout, revoke, path_sweep, path_fanout, path_revoke):
    _write(path_sweep, [" & ".join([ARM[r["arm"]], f(r["rate"], 0), f(r["achieved_rps"], 0), str(r["errors"]),
                                    f(r["lat_p50"], 2), f(r["lat_p99"], 2), f(r.get("e2e_p99"), 2),
                                    f(r.get("cpu_pep"), 0), f(r.get("cpu_nep"), 0), f(r.get("cpu_orion"), 0)]) + " \\\\"
                        for r in sorted(sweep, key=lambda x: (x["arm"], x["rate"]))])
    _write(path_fanout, [" & ".join([ARM[r["arm"]], str(r["consumers"]), f(100 * (r["delivery_ratio"] or 0), 2),
                                     f(r.get("e2e_p50"), 2), f(r.get("e2e_p99"), 2), f(r.get("cpu_nep"), 0),
                                     f(r.get("cpu_orion"), 0)]) + " \\\\"
                         for r in sorted(fanout, key=lambda x: (x["arm"], x["consumers"]))])
    _write(path_revoke, [" & ".join([str(r["M"]), str(r["k"]), f(r.get("gate_commit_last_ms"), 1),
                                     f(r.get("confirmed_last_ms"), 1), str(r.get("retries")),
                                     str(r.get("victim_left_at_broker"))]) + " \\\\"
                         for r in sorted(revoke, key=lambda x: (x["M"], x["k"]))])


def _prop(text):
    """Property codes as in the paper (the explorer writes P2G for P2_Gamma)."""
    return text.replace("P2G", "P2$_\\Gamma$")


def modelcheck(report, path):
    lines = []
    for name, res in report["results"].items():
        safety = "holds" if res["safety_ok"] else "violated: " + ", ".join(sorted(res["safety_violations"]))
        live = "holds" if res["l1_ok"] else f"violated ({res['l1_stuck_states']} states)"
        lines.append(f"{esc(res.get('configuration', name))} & {esc(res.get('profile', ''))} & "
                     f"{res['states']} & {_prop(esc(safety))} & {esc(live)} & {res['seconds']:.0f} \\\\")
    # One shortest counterexample per (configuration, property), across profiles.
    best = {}
    for res in report["results"].values():
        config = res.get("configuration", "")
        for code, v in res["safety_violations"].items():
            key = (config, code)
            if key not in best or len(v["trace"]) < len(best[key][1]):
                best[key] = (v["message"], v["trace"])
        if not res["l1_ok"] and res.get("l1_counterexample"):
            key = (config, "L1")
            if key not in best or len(res["l1_counterexample"]) < len(best[key][1]):
                best[key] = ("no successful continuation reaches a safe quiescent state",
                             res["l1_counterexample"])
    traces = [f"\\item \\textbf{{{esc(config)}}}, {_prop(esc(code))}: {esc(message)}. Trace: "
              + " $\\to$ ".join(esc(step) for step in trace) + "."
              for (config, code), (message, trace) in sorted(best.items())]
    _write(path, lines)
    _write(path.replace(".tex", "_traces.tex"), traces or ["\\item none"])


def _write(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("% generated by artifact/analysis/make_all.py\n")
        handle.write("\n".join(lines) + "\n")
