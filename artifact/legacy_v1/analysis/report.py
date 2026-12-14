"""
Turns the stored experiment results into what the paper consumes.

Produces two things:

* **figures** in ``analysis/plots/`` - the exposure comparison of E7 and the
  trust trajectory of E4;
* **a LaTeX macro file** in ``analysis/tables/results.tex``, which the
  manuscript ``\\input``s so that every reported number comes from a
  measurement rather than from a value typed into the prose.

The macro file is the integration point. A number that has not been measured
gets a macro that expands to a visible red placeholder, so an unmeasured claim
cannot quietly reach the PDF looking like a result.
"""
import json
import logging
import os
import statistics

from analysis import stats
from config.config import MEASURES_FOLDER, PROJECT_FOLDER

logger = logging.getLogger(__name__)

PLOTS_FOLDER = os.path.join(PROJECT_FOLDER, "analysis", "plots")
TABLES_FOLDER = os.path.join(PROJECT_FOLDER, "analysis", "tables")


def build(quick=False):
    """Regenerate every figure and the LaTeX macro file.

    Args:
        quick (bool): True when the underlying results come from a ``--quick``
            run. The flag is written into the macro file so that the manuscript
            can mark the numbers as provisional.

    Returns:
        dict: The macro values that were written.
    """
    os.makedirs(PLOTS_FOLDER, exist_ok=True)
    os.makedirs(TABLES_FOLDER, exist_ok=True)

    macros = {}
    macros.update(_report_e1_e2())
    macros.update(_interposition(macros))
    macros.update(_report_e7())
    macros.update(_report_e4())
    macros.update(_report_e6())

    _write_macros(macros, quick)
    _plot_ccdf()
    _plot_exposure()
    _plot_trust()
    return macros


# --- E1 / E2 ---------------------------------------------------------------

def _report_e1_e2():
    """Summarise the overhead experiment and its decomposition.

    Returns:
        dict: Macro name to value.
    """
    rows = _read_csv(os.path.join(MEASURES_FOLDER, "e1", "e1_latencies.csv"))
    if not rows:
        return {}

    arms = {"baseline": [], "secured": []}
    for row in rows:
        arms.setdefault(row["arm"], []).append(float(row["latency_ms"]))

    baseline = stats.describe(arms["baseline"])
    secured = stats.describe(arms["secured"])
    if not baseline.get("n") or not secured.get("n"):
        return {}

    test = stats.mann_whitney_u(arms["baseline"], arms["secured"])
    low, high = stats.median_ci(arms["secured"])

    macros = {
        "BaselineMedian": _ms(baseline["median"]),
        "BaselinePNN": _ms(baseline["p99"]),
        "SecuredMedian": _ms(secured["median"]),
        "SecuredPNN": _ms(secured["p99"]),
        "SecuredMedianCILow": _ms(low),
        "SecuredMedianCIHigh": _ms(high),
        "OverheadMedianPct": _pct(stats.overhead_percent(baseline["median"],
                                                         secured["median"])),
        "OverheadPNNPct": _pct(stats.overhead_percent(baseline["p99"], secured["p99"])),
        "OverheadAbsMs": _ms(secured["median"] - baseline["median"]),
        "EOneN": str(baseline["n"] + secured["n"]),
        "EOnePValue": _p_value(test["p_value"]),
        "EOneEffect": f"{test['effect_size']:.2f}",
    }

    stage_rows = _read_csv(os.path.join(MEASURES_FOLDER, "e2", "e2_stages.csv"))
    enforced = [row for row in stage_rows if row.get("decision") == "permit"]
    if enforced:
        macros.update(_decompose(enforced))
    return macros


def _decompose(rows):
    """Summarise the per-stage timings of the enforcement pipeline.

    Args:
        rows (list[dict]): Rows of ``e2_stages.csv`` for permitted requests.

    Returns:
        dict: Macro name to value.
    """
    def column(name, subset):
        return [float(row[name]) for row in subset
                if row.get(name) not in (None, "", "None")]

    hits = [row for row in rows if row.get("cache_hit") == "True"]
    misses = [row for row in rows if row.get("cache_hit") == "False"]

    macros = {}
    for label, key in (("Extract", "extract_ms"), ("Validate", "validate_ms"),
                       ("Trust", "trust_ms"), ("Pdp", "pdp_ms"),
                       ("Security", "security_ms"), ("Upstream", "upstream_ms")):
        values = column(key, rows)
        if values:
            macros[f"Stage{label}Median"] = _ms(statistics.median(values))

    if hits:
        macros["CacheHitMedian"] = _ms(statistics.median(column("security_ms", hits)))
        macros["CacheHitShare"] = _pct(100.0 * len(hits) / len(rows))
    if misses:
        macros["CacheMissMedian"] = _ms(statistics.median(column("security_ms", misses)))
        macros["CacheMissShare"] = _pct(100.0 * len(misses) / len(rows))

    security = column("security_ms", rows)
    validate = column("validate_ms", rows)
    pdp = column("pdp_ms", rows)
    if security and validate:
        macros["ValidateShare"] = _pct(100.0 * sum(validate) / sum(security))
    if security and pdp:
        macros["PdpShare"] = _pct(100.0 * sum(pdp) / sum(security))
    return macros


def _interposition(macros):
    """Separate the cost of deciding from the cost of interposing.

    The plane's added latency is not all decision. The enforcement point is a
    reverse proxy, so an authorised request pays one extra HTTP hop whether or
    not any policy is evaluated. Reporting the total alone would attribute to
    authorisation a cost that belongs to where the enforcement point was placed,
    which is a different engineering decision with a different remedy.

    Args:
        macros (dict): Macros already computed for E1 and E2.

    Returns:
        dict: ``SecurityDecisionMs`` and ``InterpositionMs``, when derivable.
    """
    try:
        overhead = float(macros["OverheadAbsMs"])
        decision = float(macros["CacheHitMedian"])
    except (KeyError, TypeError, ValueError):
        return {}
    return {
        "SecurityDecisionMs": _ms(decision),
        "InterpositionMs": _ms(max(overhead - decision, 0.0)),
        "DecisionShareOfOverhead": _pct(100.0 * decision / overhead) if overhead else "n/a",
    }


# --- E7 --------------------------------------------------------------------

def _report_e7():
    """Summarise the usage-control experiment.

    Returns:
        dict: Macro name to value.
    """
    records = _read_json(os.path.join(MEASURES_FOLDER, "e7", "e7_raw.json"))
    valid = [record for record in records if record.get("valid", True)]
    if not valid:
        return {}

    treatment = [r for r in valid if r["arm"] == "usage_control"]
    control = [r for r in valid if r["arm"] == "access_control_only"]
    if not treatment or not control:
        return {}

    reactions = [r["reaction_ms"] for r in treatment if r.get("reaction_ms")]
    exposure_t = [r["exposure_notifications"] for r in treatment]
    exposure_c = [r["exposure_notifications"] for r in control]

    macros = {
        "ExposureControl": _count(statistics.median(exposure_c)),
        "ExposureUsageControl": _count(statistics.median(exposure_t)),
        "ExposureReductionPct": _pct(
            100.0 * (1.0 - statistics.median(exposure_t) / max(statistics.median(exposure_c), 1))),
        "NotifyRate": f"{statistics.median([r['notify_rate_hz'] for r in valid]):.1f}",
        "ESevenWindow": _count(statistics.median([r["window_s"] for r in valid])),
        "ESevenRuns": str(len(treatment)),
    }

    if reactions:
        low, high = stats.median_ci(reactions)
        macros.update({
            "ReactionMedian": _ms(statistics.median(reactions)),
            "ReactionCILow": _ms(low),
            "ReactionCIHigh": _ms(high),
            "ReactionMax": _ms(max(reactions)),
        })
        for label, key in (("Detect", "detect_ms"), ("Updp", "updp_ms"),
                           ("Ptp", "ptp_ms"), ("Pxp", "pxp_ms")):
            values = [r[key] for r in treatment if r.get(key) is not None]
            if values:
                macros[f"Reaction{label}"] = _ms(statistics.median(values))

        # A violation is only observable when the consumer next acts on the
        # data: the plane sees traces, not notifications. The interval between
        # the violation and that next operation is therefore part of the
        # reaction time and is usually the largest part of it. Reporting the
        # component latencies without it would give a decomposition that does
        # not sum to the total, which is exactly the sort of thing a reviewer
        # checks first.
        waits = [r["reaction_ms"] - (r.get("detect_ms") or 0.0) - (r.get("pxp_ms") or 0.0)
                 for r in treatment if r.get("reaction_ms")]
        if waits:
            macros["ReactionWait"] = _ms(statistics.median(waits))
            macros["ReactionWaitShare"] = _pct(
                100.0 * statistics.median(waits) / statistics.median(reactions))
            macros["ReactionAfterTrace"] = _ms(
                statistics.median(reactions) - statistics.median(waits))

    enforced = sum(1 for r in treatment if r.get("enforced"))
    macros["EnforcementSuccess"] = f"{enforced}/{len(treatment)}"
    return macros


# --- E4 / E6 ---------------------------------------------------------------

def _report_e4():
    """Summarise the trust-adaptation experiment.

    Returns:
        dict: Macro name to value.
    """
    records = _read_json(os.path.join(MEASURES_FOLDER, "e4", "e4_trajectories.json"))
    if not records:
        return {}

    macros = {}
    for deviation in ("rate", "anomaly", "actuation", "combined"):
        subset = [r for r in records if r["deviation"] == deviation]
        if not subset:
            continue
        label = deviation.capitalize()
        before = [r["trust_before"] for r in subset if r.get("trust_before")]
        after = [r["trust_min_after"] for r in subset if r.get("trust_min_after")]
        delays = [r["degradation_delay_ms"] for r in subset
                  if r.get("degradation_delay_ms") is not None]
        if before:
            macros[f"Trust{label}Before"] = f"{statistics.median(before):.2f}"
        if after:
            macros[f"Trust{label}After"] = f"{statistics.median(after):.2f}"
        macros[f"Trust{label}Degraded"] = f"{len(delays)}/{len(subset)}"
        if delays:
            macros[f"Trust{label}Delay"] = _ms(statistics.median(delays))
    return macros


def _report_e6():
    """Summarise the token-misuse experiment.

    Returns:
        dict: Macro name to value.
    """
    rows = _read_csv(os.path.join(MEASURES_FOLDER, "e6", "e6_tokens.csv"))
    if not rows:
        return {}

    rejected = [r for r in rows if r["case"] != "T3_replayed_token"]
    matched = sum(1 for r in rejected if r["matched"] == "True")
    latencies = [float(r["decision_latency_ms"]) for r in rejected
                 if r.get("decision_latency_ms")]

    macros = {
        "TokenCasesRejected": f"{matched}/{len(rejected)}",
        "TokenRejectionLatency": _ms(statistics.median(latencies)) if latencies else None,
    }
    replay = [r for r in rows if r["case"] == "T3_replayed_token"]
    if replay:
        accepted = sum(1 for r in replay if str(r["observed_status"]) == "200")
        macros["ReplayAccepted"] = f"{accepted}/{len(replay)}"
    return {key: value for key, value in macros.items() if value is not None}


# --- figures ---------------------------------------------------------------

def _plot_ccdf():
    """Plot the latency distributions as complementary CDFs, in three panels.

    Follows the presentation of the published baseline evaluation, which reports
    processing time as CCDF curves on log axes: the tail is what matters for a
    twin on an actuation path, and a CCDF shows the tail directly rather than
    burying it in a histogram's last bucket.

    The three panels answer E1 and E2 in turn:
      (a) end-to-end ingestion latency, unsecured against secured;
      (b) the security plane's own processing time, token-cache hit against
          miss, which separates deciding from reaching the Identity Provider;
      (c) the per-stage decomposition, which shows that no single stage of the
          decision is the cost.

    Returns:
        str | None: Path to the figure, or None when there is nothing to plot.
    """
    rows = _read_csv(os.path.join(MEASURES_FOLDER, "e1", "e1_latencies.csv"))
    stages = _read_csv(os.path.join(MEASURES_FOLDER, "e2", "e2_stages.csv"))
    if not rows:
        return None

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        logger.warning("matplotlib is not installed; skipping the CCDF figure")
        return None

    arms = {}
    for row in rows:
        arms.setdefault(row["arm"], []).append(float(row["latency_ms"]))

    permitted = [r for r in stages if r.get("decision") == "permit"]

    def column(subset, key):
        return [float(r[key]) for r in subset
                if r.get(key) not in (None, "", "None")]

    figure, axes = plt.subplots(1, 3, figsize=(7.1, 1.80), dpi=200)

    def draw(axis, series, xlabel, title, logx=True):
        """Draw one panel of CCDF curves.

        Args:
            axis: The matplotlib axis to draw on.
            series (list[tuple]): (label, values, colour, linestyle) per curve.
            xlabel (str): x-axis label.
            title (str): Panel title.
            logx (bool): Log x-axis. False where the values span less than a
                decade, since a log axis then crowds its own minor tick labels
                into an unreadable row and buys nothing.
        """
        for label, values, colour, style in series:
            if not values:
                continue
            xs, ys = stats.ccdf(values)
            axis.step(xs, ys, where="post", color=colour, linestyle=style,
                      linewidth=1.1, label=label)
        if logx:
            axis.set_xscale("log")
        axis.set_yscale("log")
        axis.set_ylim(1e-4, 1.2)
        axis.set_xlabel(xlabel, fontsize=6.5)
        axis.set_title(title, fontsize=6.5, pad=3)
        axis.tick_params(labelsize=5.5)
        axis.grid(True, which="major", linewidth=0.3, alpha=0.4)
        axis.legend(fontsize=5, frameon=False, loc="lower left",
                    handlelength=1.6, borderpad=0.1, labelspacing=0.25)
        axis.spines[["top", "right"]].set_visible(False)

    draw(axes[0], [
        ("unsecured", arms.get("baseline", []), "#1b7837", "-"),
        ("secured", arms.get("secured", []), "#b2182b", "-"),
    ], "end-to-end ingestion latency (ms)", "(a) cost of the plane", logx=False)

    hits = [r for r in permitted if r.get("cache_hit") == "True"]
    misses = [r for r in permitted if r.get("cache_hit") == "False"]
    draw(axes[1], [
        (f"token cache hit (n={len(hits)})", column(hits, "security_ms"),
         "#2166ac", "-"),
        (f"token cache miss (n={len(misses)})", column(misses, "security_ms"),
         "#b2182b", "--"),
    ], "security-plane processing time (ms)", "(b) deciding vs. reaching the IdP")

    draw(axes[2], [
        ("token validation", column(permitted, "validate_ms"), "#b2182b", "-"),
        ("trust evaluation", column(permitted, "trust_ms"), "#762a83", "-"),
        ("policy decision", column(permitted, "pdp_ms"), "#2166ac", "-"),
        ("token extraction", column(permitted, "extract_ms"), "#1b7837", "--"),
    ], "per-stage time (ms)", "(c) decomposition of the decision")

    axes[0].set_ylabel("CCDF", fontsize=6.5)
    figure.tight_layout(pad=0.35, w_pad=0.9)

    path = os.path.join(PLOTS_FOLDER, "fig_ccdf.pdf")
    figure.savefig(path)
    plt.close(figure)
    logger.info("Wrote %s", os.path.relpath(path, PROJECT_FOLDER))
    return path


def _plot_exposure():
    """Plot notifications delivered against time for both arms of E7.

    This is the paper's central figure: the control arm grows without bound
    while the treatment arm plateaus at revocation.

    Returns:
        str | None: Path to the figure, or None when there is nothing to plot.
    """
    records = _read_json(os.path.join(MEASURES_FOLDER, "e7", "e7_raw.json"))
    valid = [r for r in records if r.get("valid", True)]
    if not valid:
        return None

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        logger.warning("matplotlib is not installed; skipping the exposure figure")
        return None

    figure, axes = plt.subplots(figsize=(3.4, 2.3), dpi=200)
    for arm, colour, label in (
            ("access_control_only", "#b2182b", "Access control only"),
            ("usage_control", "#2166ac", "Access + usage control")):
        subset = [r for r in valid if r["arm"] == arm]
        if not subset:
            continue
        window = statistics.median([r["window_s"] for r in subset])
        rate = statistics.median([r["notify_rate_hz"] for r in subset])
        exposure = statistics.median([r["exposure_notifications"] for r in subset])

        if arm == "usage_control":
            reactions = [r["reaction_ms"] for r in subset if r.get("reaction_ms")]
            stop = (statistics.median(reactions) / 1000.0) if reactions else 0.0
            times = [0.0, stop, window]
            counts = [0.0, exposure, exposure]
            axes.axvline(stop, color=colour, linestyle=":", linewidth=0.8)
        else:
            times = [0.0, window]
            counts = [0.0, exposure]
        axes.plot(times, counts, color=colour, linewidth=1.6, label=label)

    axes.axvline(0.0, color="0.35", linestyle="--", linewidth=0.8)
    axes.annotate("violation", xy=(0, 0), xytext=(0.3, 0.88),
                  textcoords="axes fraction", fontsize=6, color="0.35")
    axes.set_xlabel("time since violation (s)", fontsize=7)
    axes.set_ylabel("notifications delivered", fontsize=7)
    axes.tick_params(labelsize=6)
    axes.legend(fontsize=6, frameon=False, loc="center right")
    axes.spines[["top", "right"]].set_visible(False)
    figure.tight_layout(pad=0.3)

    path = os.path.join(PLOTS_FOLDER, "fig_exposure.pdf")
    figure.savefig(path)
    plt.close(figure)
    logger.info("Wrote %s", os.path.relpath(path, PROJECT_FOLDER))
    return path


def _plot_trust():
    """Plot the trust trajectory of E4 for each deviation.

    Returns:
        str | None: Path to the figure, or None when there is nothing to plot.
    """
    records = _read_json(os.path.join(MEASURES_FOLDER, "e4", "e4_trajectories.json"))
    if not records:
        return None

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        logger.warning("matplotlib is not installed; skipping the trust figure")
        return None

    figure, axes = plt.subplots(figsize=(3.4, 2.3), dpi=200)
    colours = {"rate": "#b2182b", "anomaly": "#762a83", "actuation": "#1b7837",
               "combined": "#08519c"}

    for deviation, colour in colours.items():
        subset = [r for r in records if r["deviation"] == deviation]
        if not subset:
            continue
        trajectory = subset[0]["trajectory"]
        points = [(p["time"], p["trust_score"]) for p in trajectory
                  if p.get("trust_score") is not None]
        if not points:
            continue
        deviation_start = next((p["time"] for p in trajectory
                                if p["phase"] == "deviation"), points[0][0])
        axes.plot([t - deviation_start for t, _ in points],
                  [score for _, score in points],
                  color=colour, linewidth=1.2, label=deviation)

    axes.axvline(0.0, color="0.35", linestyle="--", linewidth=0.8)
    axes.axhline(0.75, color="0.55", linestyle=":", linewidth=0.8)
    axes.annotate("read-only threshold", xy=(0, 0.75), xytext=(0.04, 0.60),
                  textcoords="axes fraction", fontsize=5.5, color="0.4")
    axes.set_xlabel("time since deviation (s)", fontsize=7)
    axes.set_ylabel("trust score $T(s,t)$", fontsize=7)
    axes.set_ylim(0.4, 1.02)
    axes.tick_params(labelsize=6)
    axes.legend(fontsize=6, frameon=False, loc="lower left")
    axes.spines[["top", "right"]].set_visible(False)
    figure.tight_layout(pad=0.3)

    path = os.path.join(PLOTS_FOLDER, "fig_trust.pdf")
    figure.savefig(path)
    plt.close(figure)
    logger.info("Wrote %s", os.path.relpath(path, PROJECT_FOLDER))
    return path


# --- output ----------------------------------------------------------------

def _write_macros(macros, quick):
    """Write the LaTeX macro file the manuscript inputs.

    Args:
        macros (dict): Macro name to already-formatted value.
        quick (bool): Whether the results come from a ``--quick`` run.

    Returns:
        str: Path to the file written.
    """
    path = os.path.join(TABLES_FOLDER, "results.tex")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("% Generated by analysis/report.py - do not edit by hand.\n")
        handle.write("% Every value below comes from a measurement in measures/.\n")
        handle.write("% Regenerate with:  python main.py report\n%\n")
        handle.write("% A macro that is absent here expands to a visible red\n"
                     "% placeholder, so an unmeasured number cannot reach the PDF\n"
                     "% looking like a result.\n\n")
        handle.write("\\providecommand{\\Res}[1]{\\textcolor{red}{\\textbf{[#1 "
                     "TO BE MEASURED]}}}\n\n")
        if quick:
            handle.write("% WARNING: produced from a --quick run. Provisional.\n")
            handle.write("\\newcommand{\\ResIsQuick}{}\n\n")
        for name in sorted(macros):
            handle.write(f"\\newcommand{{\\Res{name}}}{{{macros[name]}}}\n")
    logger.info("Wrote %s with %d macro(s)", os.path.relpath(path, PROJECT_FOLDER),
                len(macros))
    return path


def _read_csv(path):
    """Read a CSV file into a list of dictionaries.

    Args:
        path (str): Path to the file.

    Returns:
        list[dict]: Rows, or an empty list when the file does not exist.
    """
    import csv

    if not os.path.exists(path):
        logger.warning("Missing result file %s", os.path.relpath(path, PROJECT_FOLDER))
        return []
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _read_json(path):
    """Read a JSON result file.

    Args:
        path (str): Path to the file.

    Returns:
        list: Parsed content, or an empty list when the file does not exist.
    """
    if not os.path.exists(path):
        logger.warning("Missing result file %s", os.path.relpath(path, PROJECT_FOLDER))
        return []
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _ms(value):
    """Format a millisecond value for the manuscript.

    Args:
        value (float): Duration in milliseconds.

    Returns:
        str: Two significant decimals below 10 ms, one otherwise.
    """
    if value is None:
        return None
    return f"{value:.2f}" if abs(value) < 10 else f"{value:.1f}"


def _pct(value):
    """Format a percentage for the manuscript.

    Args:
        value (float): Percentage.

    Returns:
        str: One decimal place.
    """
    return "n/a" if value != value else f"{value:.1f}"  # noqa: PLR0124 - NaN test


def _count(value):
    """Format a count for the manuscript.

    Args:
        value (float): A count, possibly a median and therefore fractional.

    Returns:
        str: Integer rendering.
    """
    return f"{value:.0f}"


def _p_value(value):
    """Format a p-value for the manuscript.

    Args:
        value (float): Two-sided p-value.

    Returns:
        str: ``<10^{-3}`` below that bound, three decimals otherwise.
    """
    if value != value:  # noqa: PLR0124 - NaN test
        return "n/a"
    return "<10^{-3}" if value < 1e-3 else f"{value:.3f}"
