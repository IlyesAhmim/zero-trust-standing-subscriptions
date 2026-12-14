"""
Exposure experiment (EXP-X): per-run table, per-cell summary, figures, macros.

Input : results/raw/exposure_main/*.json (and exposure_bursty for the MMPP variant)
Output: results/derived/exposure_runs.csv, exposure_cells.csv,
        figures/fig_exposure.pdf, figures/fig_reaction.pdf,
        macros returned to make_all.py.
"""
import csv
import os

from analysis import common as C

SCEN_ORDER = ["policy", "purpose", "silence", "rate", "rate_under"]
SCEN_LABEL = {"policy": "policy change", "purpose": "purpose (attested)",
              "silence": "silence (liveness)", "rate": "volume, honest",
              "rate_under": "volume, under-reported"}
ARM_ORDER = ["A1-ac", "A2-legacy", "A2-uc", "A3-gate", "A4-full", "A2-lease", "A2-poll",
             "A5-thin"]
GATE_ARMS = ("A3-gate", "A4-full")


def overshoot(times, bound, window):
    """Largest number of deliveries in any trailing window, minus the bound."""
    times = sorted(times)
    worst, lo = 0, 0
    for i, t in enumerate(times):
        while times[lo] < t - window:
            lo += 1
        worst = max(worst, i - lo + 1 - bound)
    return worst


def excess(times, bound, window):
    """Deliveries that exceeded ``bound`` in their trailing ``window``."""
    times = sorted(times)
    count, lo = 0, 0
    for i, t in enumerate(times):
        while times[lo] < t - window:
            lo += 1
        if i - lo + 1 > bound:
            count += 1
    return count


def milestones(r):
    """Control-plane milestones of a run, recomputed from its raw events with
    only the events at or after the event instant t0. The run-time metrics
    selected events by subscription identifier only; when a cell was re-run
    after a broker termination, the re-run reuses the identifiers of the failed
    attempt, and the deletion of that attempt's leftover subscription (before
    t0) was taken for the revocation's acknowledgement."""
    t0 = r["t0"]
    ev = [e for e in r.get("events", []) if (e.get("t") or 0) >= t0]
    vsid = r["victim_sid"]

    def first(kind, **match):
        for e in ev:
            if e.get("kind") == kind and all(e.get(k) == v for k, v in match.items()):
                return e
        return None

    out = {}
    detect = first("violation") or first("policy_change")
    decision = first("revoking", sid=vsid) or first("gated", sid=vsid) or first("lapsing", sid=vsid)
    gate_block = first("gate_block", sid=vsid)
    confirmed = first("revoked", sid=vsid)
    for name, event, key in (("detect_ms", detect, "t"), ("decision_ms", decision, "t"),
                             ("gate_commit_ms", gate_block, "t_commit"),
                             ("confirmed_ms", confirmed, "t")):
        value = event.get(key) if event else None
        out[name] = (value - t0) * 1000 if value else None
    deletes = [e for e in ev if e.get("kind") == "broker_delete" and e.get("sid") == vsid]
    ok_deletes = [e for e in deletes if e.get("status") in (200, 204, 404)]
    out["delete_ack_ms"] = (ok_deletes[0]["t"] - t0) * 1000 if ok_deletes else None
    victim = r["victim_arrivals"]
    out["after_commit"] = out["after_commit_checked_before"] = None
    if gate_block and gate_block.get("t_commit"):
        commit = gate_block["t_commit"]
        late = [a for a in victim if a[0] > commit]
        out["after_commit"] = len(late)
        out["after_commit_checked_before"] = sum(1 for a in late if a[3] is not None and a[3] < commit)
    out["after_ack"] = out["after_ack_sent_before"] = None
    if ok_deletes:
        ack = ok_deletes[0]["t"]
        late = [a for a in victim if a[0] > ack]
        out["after_ack"] = len(late)
        out["after_ack_sent_before"] = sum(1 for a in late if a[5] is not None and a[5] < ack)
    stale = [e for e in r.get("events", []) if (e.get("t") or 0) < t0 and e.get("sid") == vsid
             and e.get("kind") in ("broker_delete", "revoked", "gate_block")]
    out["pre_event_victim_events"] = len(stale)
    return out


def load(folder):
    runs = C.load_runs(folder)
    rows = []
    for r in runs:
        if "metrics" not in r:
            rows.append({"run": r.get("run_id"), "arm": r.get("arm"), "scenario": r.get("scenario"),
                         "rate": r.get("rate"), "rep": r.get("rep"), "failed": r.get("failed"),
                         "valid": False, "file": r["_file"]})
            continue
        m = r["metrics"]
        gate_arm = r["arm"] in GATE_ARMS
        release_excess = None
        arrival_overshoot = within_quota_after = None
        if r["scenario"] in ("rate", "rate_under"):
            constraint = r["policy"]["permission"][0]["constraint"][0]
            times = [a[0] for a in r["victim_arrivals"]]
            arrival_overshoot = overshoot(times, constraint["rightOperand"], constraint["windowSeconds"])
            after_t0 = sum(1 for t in times if t > r["t0"])
            within_quota_after = after_t0 - m["exposure"]
        if r["scenario"] in ("rate", "rate_under") and gate_arm:
            # The gate's own notion: the bound applies to release decisions,
            # i.e. to the check times it stamps on each forwarded notification.
            constraint = r["policy"]["permission"][0]["constraint"][0]
            checks = [a[3] for a in r["victim_arrivals"] if a[3] is not None]
            release_excess = excess(checks, constraint["rightOperand"], constraint["windowSeconds"])
        # Deliveries from any subscription other than the run's own (e.g. a
        # subscription left in the broker's store and reloaded after a broker
        # restart, incident I6) would contaminate the counts: such a run is invalid.
        foreign = (sum(1 for a in r["victim_arrivals"] if a[1] and a[1] != r["victim_sid"])
                   + sum(1 for a in r["sentinel_arrivals"] if a[1] and a[1] != r["sentinel_sid"]))
        # Added after the experiments review: the victim's own stream must have
        # been live during the warm-up (it received at least 80 % of what the
        # sentinel received); otherwise "no exposure" would only mean that the
        # stream was already dead (observed in two re-run cells).
        sentinel_before = sum(1 for a in r["sentinel_arrivals"] if a[0] <= r["t0"])
        victim_before = m.get("victim_before_t0") or 0
        victim_live = sentinel_before == 0 or victim_before >= 0.8 * sentinel_before
        rows.append({
            "run": r["run_id"], "order": r["order"], "arm": r["arm"], "scenario": r["scenario"],
            "rate": r["rate"], "rep": r["rep"], "seed": r["seed"],
            "valid": m["valid"] and foreign == 0 and victim_live,
            "victim_live": victim_live, "valid_as_recorded": m["valid"] and foreign == 0,
            "foreign_deliveries": foreign,
            "broker_restarted_before_run": r.get("cfg", {}).get("broker_restarted_before_run", False),
            "exposure": m["exposure"], "delivered_after_t0": m["delivered_after_t0"],
            "stop_ms": m["stop_ms"], **milestones(r),
            "sentinel_ratio": m.get("sentinel_ratio"), "premature": m.get("premature_violation"),
            "load_error_rate": m.get("load_error_rate"), "bound": m.get("bound"),
            "victim_before_t0": m.get("victim_before_t0"), "file": r["_file"],
            "release_excess": release_excess, "arrival_overshoot": arrival_overshoot,
            "within_quota_after_t0": within_quota_after,
            "distinct_after_t0": len({a[6] for a in r["victim_arrivals"] if a[0] > r["t0"]}),
            "metadata_after_t0": m.get("metadata_after_t0"),
            "fetch_refused_after_t0": m.get("fetch_refused_after_t0"),
            "attempt": r.get("attempt", 0),
            "observe_s": r["params"]["observe"], "liveness_s": r["params"]["liveness"],
            "process": r.get("spec", {}).get("kind", "poisson"),
            "realised_rate": (m.get("victim_before_t0") or 0) / r["params"]["warmup"],
        })
    return rows


def write_csv(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    keys = []
    for row in rows:
        for key in row:
            if key not in keys:
                keys.append(key)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def cells(rows):
    out = []
    keys = sorted({(r["scenario"], r["arm"], r["rate"]) for r in rows if r.get("arm")},
                  key=lambda k: (SCEN_ORDER.index(k[0]) if k[0] in SCEN_ORDER else 9,
                                 ARM_ORDER.index(k[1]) if k[1] in ARM_ORDER else 9, k[2]))
    for scenario, arm, rate in keys:
        group = [r for r in rows if (r["scenario"], r["arm"], r["rate"]) == (scenario, arm, rate)]
        valid = [r for r in group if r.get("valid")]
        exp = [r["exposure"] for r in valid]
        stop = [r["stop_ms"] for r in valid]

        def med(key):
            values = [r[key] for r in valid if r.get(key) is not None]
            return C.median(values) if values else None

        # Percentile-bootstrap intervals only from 5 runs up (with 3 runs the
        # interval degenerates to [min, max]).
        lo, hi = C.bootstrap_ci(exp) if len(exp) >= 5 else (None, None)
        out.append({
            "scenario": scenario, "arm": arm, "rate": rate, "runs": len(group),
            "valid": len(valid), "failed": sum(1 for r in group if r.get("failed")),
            "exposure_median": C.median(exp) if exp else None, "exposure_ci_lo": lo,
            "exposure_ci_hi": hi, "exposure_min": min(exp) if exp else None,
            "exposure_max": max(exp) if exp else None,
            "stop_ms_median": C.median(stop) if stop else None,
            "detect_ms_median": med("detect_ms"), "gate_commit_ms_median": med("gate_commit_ms"),
            "delete_ack_ms_median": med("delete_ack_ms"), "confirmed_ms_median": med("confirmed_ms"),
            "after_commit_max": max([r["after_commit"] for r in valid if r.get("after_commit") is not None], default=None),
            "after_ack_max": max([r["after_ack"] for r in valid if r.get("after_ack") is not None], default=None),
            "release_excess_max": max([r["release_excess"] for r in valid
                                       if r.get("release_excess") is not None], default=None),
            "exposure_mean": (sum(exp) / len(exp)) if exp else None,
            "overshoot_max": max([r["arrival_overshoot"] for r in valid
                                  if r.get("arrival_overshoot") is not None], default=None),
            "within_quota_median": med("within_quota_after_t0"),
            "attempts_rerun": sum(1 for r in group if r.get("attempt")),
            "metadata_after_t0_median": med("metadata_after_t0"),
        })
    return out


def figure_exposure(rows, path, rate=20):
    """Exposure per event and configuration (one point per run, median bar),
    symlog scale; each column is labelled with its configuration."""
    plt = C.setup_matplotlib()
    import matplotlib.ticker as mticker
    fig, ax = plt.subplots(figsize=(7.16, 2.05))
    width = 0.115
    for i, scenario in enumerate(SCEN_ORDER):
        present = [a for a in ARM_ORDER if any(
            r.get("valid") and r["arm"] == a and r["scenario"] == scenario and r["rate"] == rate
            for r in rows)]
        for j, arm in enumerate(present):
            vals = [r["exposure"] for r in rows if r.get("valid") and r["arm"] == arm
                    and r["scenario"] == scenario and r["rate"] == rate]
            x = i + (j - (len(present) - 1) / 2) * width
            style = C.STYLE[arm]
            jitter = [x + (k - len(vals) / 2) * 0.006 for k in range(len(vals))]
            ax.scatter(jitter, vals, s=6, marker=style["marker"], color=style["color"],
                       linewidths=0.5, zorder=3)
            ax.hlines(C.median(vals), x - width * 0.42, x + width * 0.42, color="0.0",
                      linewidth=1.0, zorder=4)
            ax.text(x, -0.03, C.ARM_SHORT[arm], transform=ax.get_xaxis_transform(), ha="center",
                    va="top", fontsize=5.3, rotation=0)
    ax.set_yscale("symlog", linthresh=1)
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_xticks(range(len(SCEN_ORDER)))
    ax.set_xticklabels([SCEN_LABEL[s] for s in SCEN_ORDER])
    ax.tick_params(axis="x", length=0, pad=10)
    ax.set_ylabel("deliveries after the event")
    ax.set_ylim(-0.3, None)
    ax.set_xlim(-0.55, len(SCEN_ORDER) - 0.45)
    for i in range(1, len(SCEN_ORDER)):
        ax.axvline(i - 0.5, color="0.85", linewidth=0.5)
    ax.grid(axis="x", visible=False)
    fig.savefig(path)
    plt.close(fig)


def _median_ci(vals):
    lo, hi = C.bootstrap_ci(vals) if len(vals) > 1 else (vals[0], vals[0])
    return C.median(vals), lo, hi


def figure_reaction(rows, path):
    """(a) control-plane milestones after a policy change; (b) exposure after a
    policy change against the rate, per mechanism, with the window and lease
    predictions; (c) exposure of attested constraints against the rate."""
    plt = C.setup_matplotlib()
    import matplotlib.ticker as mticker
    from matplotlib.lines import Line2D
    fig, axes = plt.subplots(1, 3, figsize=(7.16, 2.15), gridspec_kw={"width_ratios": [1.2, 1, 1]})
    valid = [r for r in rows if r.get("valid")]
    rates = sorted({r["rate"] for r in valid if r["scenario"] == "policy"})

    # (a) milestones, grouped by rate, one column of points per configuration
    ax = axes[0]
    marks = (("gate_commit_ms", "o", "0.0", "gate commit"),
             ("delete_ack_ms", "s", "0.45", "DELETE ack"),
             ("confirmed_ms", "^", "0.7", "read-back"))
    arms = ("A2-uc", "A3-gate", "A4-full")
    ticks, labels = [], []
    for g, rate in enumerate(rates):
        for j, arm in enumerate(arms):
            x = g * 4 + j
            for key, marker, shade, _ in marks:
                vals = [r[key] for r in valid if r["arm"] == arm and r["scenario"] == "policy"
                        and r["rate"] == rate and r.get(key) is not None]
                if vals:
                    ax.scatter([x] * len(vals), vals, s=7, marker=marker, color=shade,
                               linewidths=0.4, zorder=3)
            ticks.append(x)
            labels.append(C.ARM_SHORT[arm])
        ax.text(g * 4 + 1, -0.2, f"{rate}/s", transform=ax.get_xaxis_transform(), ha="center",
                va="top", fontsize=6.5)
    ax.set_xticks(ticks)
    ax.set_xticklabels(labels, fontsize=5.8)
    ax.set_yscale("log")
    ax.yaxis.set_major_locator(mticker.FixedLocator([1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000,
                                                     5000]))
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.yaxis.set_minor_formatter(mticker.NullFormatter())
    ax.set_ylabel("ms after the policy change")
    ax.grid(axis="x", visible=False)
    lows = [r[k] for r in valid if r["scenario"] == "policy" for k, *_ in marks
            if r.get(k) is not None]
    ax.set_ylim(min(lows + [2.0]) / 1.9, max(lows + [10.0]) * 1.3)
    ax.legend(handles=[Line2D([], [], linestyle="none", marker=m, color=c, label=l)
                       for _, m, c, l in marks], frameon=False, fontsize=5.2, loc="upper right",
              ncol=1, handletextpad=0.05, borderaxespad=0.1)
    ax.set_title("(a) control-plane milestones", loc="left")

    # (b) policy change: exposure against the rate, per mechanism
    ax = axes[1]
    obs = valid[0].get("observe_s", 8.0) if valid else 8.0
    top = 1.0
    for arm in ("A1-ac", "A2-lease", "A2-uc", "A4-full", "A5-thin"):
        pts = []
        for rate in rates:
            vals = [r["exposure"] for r in valid if r["arm"] == arm and r["scenario"] == "policy"
                    and r["rate"] == rate]
            if vals:
                pts.append((rate,) + _median_ci(vals))
        if pts:
            st = C.STYLE[arm]
            ax.errorbar([p[0] for p in pts], [p[1] for p in pts],
                        yerr=[[p[1] - p[2] for p in pts], [p[3] - p[1] for p in pts]],
                        marker=st["marker"], color=st["color"], linestyle=st["linestyle"],
                        capsize=1.5, elinewidth=0.6, label=C.ARM_SHORT[arm])
            top = max(top, max(p[3] for p in pts))
    if rates:
        xs = [rates[0], rates[-1]]
        ax.plot(xs, [x * obs for x in xs], color="0.75", linewidth=0.7, linestyle=":")
        ax.text(xs[-1], xs[-1] * obs, r" $\lambda T$", fontsize=5.5, va="center", color="0.4")
        ax.plot(xs, [x * 1.75 for x in xs], color="0.75", linewidth=0.7, linestyle="--")
        ax.text(xs[-1], xs[-1] * 1.75, r" $\lambda(\ell-\frac{r}{2})$", fontsize=5.5, va="center",
                color="0.4")
    ax.set_xscale("log")
    ax.set_yscale("symlog", linthresh=1)
    ax.set_ylim(-0.15, top * 4)
    ax.set_xlim(rates[0] / 1.5 if rates else 1, rates[-1] * 2.6 if rates else 100)
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_xlabel(r"update rate $\lambda$ (1/s)")
    ax.set_ylabel("exposure (median, 95% CI)")
    ax.legend(frameon=False, fontsize=5.2, ncol=3, loc="upper left", columnspacing=0.5,
              handletextpad=0.2, borderaxespad=0.2)
    ax.set_title("(b) policy change, per mechanism", loc="left")

    # (c) attested constraints
    ax = axes[2]
    top = 1.0
    for arm in ("A2-uc", "A4-full"):
        for scenario, marker in (("purpose", "o"), ("silence", "s")):
            pts = []
            for rate in sorted({r["rate"] for r in valid if r["scenario"] == scenario}):
                vals = [r["exposure"] for r in valid if r["arm"] == arm
                        and r["scenario"] == scenario and r["rate"] == rate]
                if vals:
                    pts.append((rate,) + _median_ci(vals))
            if pts:
                st = C.STYLE[arm]
                ax.errorbar([p[0] for p in pts], [p[1] for p in pts],
                            yerr=[[p[1] - p[2] for p in pts], [p[3] - p[1] for p in pts]],
                            marker=marker, color=st["color"], linestyle=st["linestyle"],
                            capsize=1.5, elinewidth=0.6,
                            label=f"{C.ARM_SHORT[arm]} {scenario}")
                top = max(top, max(p[3] for p in pts))
    srates = sorted({r["rate"] for r in valid if r["scenario"] == "silence"})
    if srates:
        live = valid[0].get("liveness_s", 2.0)
        sweep = 0.25   # config.LIVENESS_INTERVAL, not overridden in the campaigns
        xs = [srates[0], srates[-1]]
        ax.plot(xs, [x * (live + sweep) for x in xs], color="0.75", linewidth=0.7, linestyle=":")
        ax.text(xs[-1], xs[-1] * (live + sweep), r" $\lambda(L+p)$", fontsize=5.5, va="center",
                color="0.4")
    ax.set_xscale("log")
    ax.set_yscale("symlog", linthresh=1)
    ax.set_ylim(-0.15, top * 4)
    ax.set_xlim(srates[0] / 1.5 if srates else 1, srates[-1] * 2.6 if srates else 100)
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_xlabel(r"update rate $\lambda$ (1/s)")
    ax.legend(frameon=False, fontsize=5.2, ncol=2, loc="upper left", columnspacing=0.5,
              handletextpad=0.2, borderaxespad=0.2)
    ax.set_title("(c) attested constraints", loc="left")
    fig.tight_layout(w_pad=0.8)
    fig.savefig(path)
    plt.close(fig)


def macros(rows, cell_rows):
    m = {}
    valid = [r for r in rows if r.get("valid")]
    if valid:
        m["XObserveS"] = C.fmt(valid[0]["observe_s"], 0)
        m["XLivenessS"] = C.fmt(valid[0]["liveness_s"], 0)
    m["XRuns"] = str(len(rows))
    m["XValid"] = str(len(valid))
    m["XInvalid"] = str(len(rows) - len(valid))
    m["XInvalidLiveness"] = str(sum(1 for r in rows if not r.get("valid") and r.get("premature")))
    m["XInvalidBroker"] = str(sum(1 for r in rows if not r.get("valid") and not r.get("premature")
                                  and (r.get("load_error_rate") or 0) >= 0.01))
    # The sentinel revealed that the stream itself had stopped (the broker
    # stopped notifying both subscriptions) although the broker kept accepting
    # updates.
    m["XInvalidStall"] = str(sum(1 for r in rows if not r.get("valid") and not r.get("premature")
                                 and (r.get("load_error_rate") or 0) < 0.01
                                 and (r.get("sentinel_ratio") or 0) < 0.8))
    m["XFailed"] = str(sum(1 for r in rows if r.get("failed")))

    def cell(scenario, arm, rate):
        for c in cell_rows:
            if (c["scenario"], c["arm"], c["rate"]) == (scenario, arm, rate):
                return c
        return None

    def name(s):
        return "".join(p.capitalize() for p in s.replace("-", "_").split("_"))

    for c in cell_rows:
        key = f"X{name(c['scenario'])}{name(c['arm'])}L{c['rate']}"
        m[key + "Exp"] = C.fmt(c["exposure_median"], 0)
        m[key + "ExpMax"] = C.fmt(c["exposure_max"], 0)
        m[key + "Stop"] = C.fmt(c["stop_ms_median"], 0)
        if c["gate_commit_ms_median"] is not None:
            m[key + "Gate"] = C.fmt(c["gate_commit_ms_median"], 1)
        if c["delete_ack_ms_median"] is not None:
            m[key + "Ack"] = C.fmt(c["delete_ack_ms_median"], 1)
        if c["confirmed_ms_median"] is not None:
            m[key + "Conf"] = C.fmt(c["confirmed_ms_median"], 1)
        if c.get("release_excess_max") is not None:
            m[key + "RelMax"] = C.fmt(c["release_excess_max"], 0)
        if c.get("metadata_after_t0_median") is not None:
            m[key + "Meta"] = C.fmt(c["metadata_after_t0_median"], 0)
        if c.get("exposure_mean") is not None:
            m[key + "Mean"] = C.fmt(c["exposure_mean"], 1)
        if c.get("overshoot_max") is not None:
            m[key + "Over"] = C.fmt(c["overshoot_max"], 0)
        if c.get("within_quota_median") is not None:
            m[key + "Kept"] = C.fmt(c["within_quota_median"], 0)
        if c.get("detect_ms_median") is not None:
            m[key + "Detect"] = C.fmt(c["detect_ms_median"], 0)
        m[key + "N"] = str(c["valid"])
    commits = [r["after_commit"] for r in valid if r.get("after_commit") is not None]
    if commits:
        m["XAfterCommitMax"] = str(max(commits))
        m["XAfterCommitRuns"] = str(len(commits))
        checked = [r for r in valid if r.get("after_commit")]
        m["XAfterCommitAllCheckedBefore"] = "yes" if all(
            r["after_commit_checked_before"] == r["after_commit"] for r in checked) else "no"
    acks = [r for r in valid if r.get("after_ack") is not None]
    if acks:
        m["XAfterAckMax"] = str(max(r["after_ack"] for r in acks))
        m["XAfterAckTotal"] = str(sum(r["after_ack"] for r in acks))
        m["XAfterAckSentBefore"] = str(sum(r["after_ack_sent_before"] or 0 for r in acks))
    # Time from the event to the gate commit (policy change: no detection
    # delay), over every valid gate run of every rate: distribution and tail.
    commits = [r["gate_commit_ms"] for r in valid if r["scenario"] == "policy"
               and r["arm"] in GATE_ARMS and r.get("gate_commit_ms") is not None]
    if commits:
        m["XCommitRuns"] = str(len(commits))
        m["XCommitMed"] = C.fmt(C.median(commits), 1)
        m["XCommitPnn"] = C.fmt(C.quantile(commits, 0.99), 1)
        m["XCommitMax"] = C.fmt(max(commits), 1)
    # The quota is a usage constraint: enforced by the gate in A4 only (A3 has
    # the gate without usage control).
    rel = [r["release_excess"] for r in valid if r.get("release_excess") is not None
           and r["arm"] == "A4-full"]
    if rel:
        m["XReleaseExcessMax"] = str(max(rel))
        m["XReleaseExcessRuns"] = str(len(rel))
    attempts = [r for r in rows if r.get("attempt")]
    m["XRetriedRuns"] = str(len(attempts))
    # Runs whose victim subscription had control-plane events before t0 (the
    # failed attempt's leftover of a re-run), excluded from the milestones.
    m["XPreEventRuns"] = str(sum(1 for r in rows if r.get("pre_event_victim_events")))
    m["XInvalidVictimDead"] = str(sum(1 for r in rows if r.get("valid_as_recorded")
                                      and not r.get("victim_live")))
    # Sensitivity: cell medians with and without the runs of re-run cells.
    reruns = [r for r in rows if r.get("attempt")]
    m["XRerunRuns"] = str(len(reruns))
    diffs = []
    for c in cell_rows:
        keep = [r["exposure"] for r in valid if (r["scenario"], r["arm"], r["rate"]) ==
                (c["scenario"], c["arm"], c["rate"]) and not r.get("attempt")]
        if keep and c["exposure_median"] is not None and len(keep) < c["valid"]:
            diffs.append(abs(C.median(keep) - c["exposure_median"]))
    m["XRerunCells"] = str(len(diffs))
    m["XRerunMaxMedDiff"] = C.fmt(max(diffs, default=0), 1)
    neg = [r for r in valid for k in ("gate_commit_ms", "delete_ack_ms", "confirmed_ms")
           if r.get(k) is not None and r[k] < 0]
    m["XNegativeMilestones"] = str(len(neg))
    # Exposure counts deliveries; the definition counts distinct notifications.
    # Runs in which a notification arrived twice after t0 (same identifier):
    dup = [r for r in valid if r.get("distinct_after_t0") is not None
           and r["distinct_after_t0"] < r["delivered_after_t0"]]
    m["XDuplicateRuns"] = str(len(dup))
    m["XDuplicateMax"] = str(max((r["delivered_after_t0"] - r["distinct_after_t0"] for r in dup),
                                 default=0))
    pol = [r for r in valid if r["scenario"] == "policy" and r["arm"] in ("A2-uc", "A4-full")]
    if pol:
        m["XPolicyZeroShare"] = C.fmt(100.0 * sum(1 for r in pol if r["exposure"] == 0) / len(pol), 0)
        m["XPolicyRuns"] = str(len(pol))
    return m


def _fisher_greater(a, n1, c, n2):
    """P(X >= a) for X ~ Hypergeometric(total n1+n2, successes a+c, draws n1)."""
    from math import comb
    total, k = n1 + n2, a + c
    return sum(comb(n1, x) * comb(n2, k - x) for x in range(a, min(n1, k) + 1)) / comb(total, k)


def broker_terminations(folder):
    """Attempts during which the broker terminated (kept in failed_attempts/),
    per configuration, and the number of completed runs per configuration."""
    import glob
    per_arm = {}
    for path in glob.glob(os.path.join(folder, "failed_attempts", "*.attempt*")):
        name = os.path.basename(path).split(".json")[0]
        for arm in ARM_ORDER:
            if f"_{arm}_" in name:
                per_arm[arm] = per_arm.get(arm, 0) + 1
    return per_arm


def build(folder, figures_dir, derived_dir):
    rows = load(folder)
    cell_rows = cells(rows)
    write_csv(os.path.join(derived_dir, "exposure_runs.csv"), rows)
    write_csv(os.path.join(derived_dir, "exposure_cells.csv"), cell_rows)
    os.makedirs(figures_dir, exist_ok=True)
    figure_exposure(rows, os.path.join(figures_dir, "fig_exposure.pdf"))
    figure_reaction(rows, os.path.join(figures_dir, "fig_reaction.pdf"))
    m = macros(rows, cell_rows)
    crashes = broker_terminations(folder)
    import glob
    names = [os.path.basename(p) for p in glob.glob(os.path.join(folder, "failed_attempts", "*"))]
    m["XCrashBurst"] = str(sum(1 for n in names if "_rate_" in n))

    def tag(arm):
        return "".join(p.capitalize() for p in arm.replace("-", "_").split("_"))
    for arm in ARM_ORDER:
        n_runs = sum(1 for r in rows if r.get("arm") == arm)
        m[f"XCrash{tag(arm)}"] = str(crashes.get(arm, 0))
        m[f"XAttempts{tag(arm)}"] = str(n_runs + crashes.get(arm, 0))
    # Broker terminations in configurations that delete subscriptions at the
    # broker while they are being notified, against those that do not; one-sided
    # Fisher exact test (hypergeometric tail) of "all terminations fall in the
    # deleting group by chance".
    deleting = ("A2-legacy", "A2-uc", "A4-full", "A2-poll")
    c_del = sum(crashes.get(a, 0) for a in deleting)
    n_del = sum(1 for r in rows if r.get("arm") in deleting) + c_del
    c_non = sum(v for a, v in crashes.items() if a not in deleting)
    n_non = sum(1 for r in rows if r.get("arm") not in deleting) + c_non
    m["XCrashDeleting"], m["XAttemptsDeleting"] = str(c_del), str(n_del)
    m["XCrashNonDeleting"], m["XAttemptsNonDeleting"] = str(c_non), str(n_non)
    m["XCrashFisherP"] = C.fmt(_fisher_greater(c_del, n_del, c_non, n_non), 3)
    return m, rows, cell_rows
