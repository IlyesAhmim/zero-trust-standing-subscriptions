"""
Statistics for the experiment results.

Implements exactly what the paper's methodology section promises and nothing
more: robust location and dispersion, tail percentiles, a bootstrap confidence
interval on the median, and the Mann-Whitney U test with its rank-biserial
effect size for comparing a secured arm against an unsecured one.

The median is preferred to the mean because the baseline latency distributions
are markedly skewed; tail percentiles are reported because a twin on an
actuation path is governed by its tail, not its average. A rank test is used
rather than a t-test because the two arms are not assumed to share a shape.

Pure standard library, so that reproducing the numbers requires no scientific
stack beyond Python itself.
"""
import math
import random
import statistics


def describe(values):
    """Summarise a sample with the statistics the paper reports.

    Args:
        values (list[float]): Observations, e.g. latencies in milliseconds.

    Returns:
        dict: ``n``, ``mean``, ``median``, ``stdev``, ``p95``, ``p99``,
        ``min`` and ``max``. An empty sample yields ``{"n": 0}``.
    """
    sample = sorted(float(value) for value in values)
    if not sample:
        return {"n": 0}
    return {
        "n": len(sample),
        "mean": statistics.fmean(sample),
        "median": statistics.median(sample),
        "stdev": statistics.stdev(sample) if len(sample) > 1 else 0.0,
        "p95": percentile(sample, 0.95),
        "p99": percentile(sample, 0.99),
        "min": sample[0],
        "max": sample[-1],
    }


def percentile(sorted_values, level):
    """Compute an empirical percentile by linear interpolation.

    Args:
        sorted_values (list[float]): Observations in ascending order.
        level (float): Percentile level in [0, 1].

    Returns:
        float: The interpolated percentile, or ``nan`` for an empty sample.
    """
    if not sorted_values:
        return float("nan")
    if len(sorted_values) == 1:
        return sorted_values[0]
    position = level * (len(sorted_values) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return sorted_values[int(position)]
    weight = position - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def median_ci(values, confidence=0.95, resamples=2000, seed=12345):
    """Bootstrap a confidence interval on the median.

    Args:
        values (list[float]): Observations.
        confidence (float): Confidence level, e.g. 0.95.
        resamples (int): Number of bootstrap resamples.
        seed (int): Seed of the resampling generator, so the interval is
            reproducible.

    Returns:
        tuple[float, float]: Lower and upper bounds. ``(nan, nan)`` for a
        sample of fewer than two observations.
    """
    sample = [float(value) for value in values]
    if len(sample) < 2:
        return float("nan"), float("nan")

    generator = random.Random(seed)
    size = len(sample)
    medians = []
    for _ in range(resamples):
        draw = [sample[generator.randrange(size)] for _ in range(size)]
        medians.append(statistics.median(draw))
    medians.sort()

    tail = (1.0 - confidence) / 2.0
    return percentile(medians, tail), percentile(medians, 1.0 - tail)


def mann_whitney_u(sample_a, sample_b):
    """Compare two independent samples with the Mann-Whitney U test.

    Uses the normal approximation with a tie correction and a continuity
    correction, which is appropriate for the sample sizes these experiments
    produce (hundreds to thousands of observations per arm).

    Args:
        sample_a (list[float]): First sample, e.g. the unsecured arm.
        sample_b (list[float]): Second sample, e.g. the secured arm.

    Returns:
        dict: ``u``, ``z``, ``p_value`` (two-sided), ``effect_size``
        (rank-biserial correlation) and ``n_a`` / ``n_b``. Returns
        ``{"p_value": nan}`` when either sample is empty.
    """
    first = [float(value) for value in sample_a]
    second = [float(value) for value in sample_b]
    n_a, n_b = len(first), len(second)
    if n_a == 0 or n_b == 0:
        return {"p_value": float("nan"), "n_a": n_a, "n_b": n_b}

    combined = sorted([(value, 0) for value in first] + [(value, 1) for value in second])
    ranks = _average_ranks([value for value, _ in combined])

    rank_sum_a = sum(rank for rank, (_, group) in zip(ranks, combined) if group == 0)
    u_a = rank_sum_a - n_a * (n_a + 1) / 2.0
    u_b = n_a * n_b - u_a
    u_statistic = min(u_a, u_b)

    mean_u = n_a * n_b / 2.0
    total = n_a + n_b
    tie_term = sum(size ** 3 - size for size in _tie_group_sizes(
        [value for value, _ in combined]))
    variance = (n_a * n_b / 12.0) * ((total + 1) - tie_term / (total * (total - 1)))

    if variance <= 0:
        return {"u": u_statistic, "z": 0.0, "p_value": 1.0, "effect_size": 0.0,
                "n_a": n_a, "n_b": n_b}

    z_score = (u_statistic - mean_u + 0.5) / math.sqrt(variance)
    p_value = 2.0 * _standard_normal_cdf(-abs(z_score))

    return {
        "u": u_statistic,
        "z": z_score,
        "p_value": min(1.0, p_value),
        "effect_size": 2.0 * u_a / (n_a * n_b) - 1.0,
        "n_a": n_a,
        "n_b": n_b,
    }


def overhead_percent(baseline, secured):
    """Relative overhead of a secured arm over its baseline.

    Args:
        baseline (float): Baseline statistic, e.g. median latency.
        secured (float): Same statistic measured with the security plane on.

    Returns:
        float: ``(secured - baseline) / baseline * 100``, or ``nan`` when the
        baseline is zero.
    """
    if not baseline:
        return float("nan")
    return (secured - baseline) / baseline * 100.0


def ccdf(values):
    """Build the empirical complementary cumulative distribution.

    Args:
        values (list[float]): Observations.

    Returns:
        tuple[list[float], list[float]]: Sorted observations and, for each, the
        probability that an observation exceeds it.
    """
    sample = sorted(float(value) for value in values)
    size = len(sample)
    if size == 0:
        return [], []
    return sample, [1.0 - (index + 1) / size for index in range(size)]


def _average_ranks(sorted_values):
    """Assign ranks to a sorted sample, averaging over ties.

    Args:
        sorted_values (list[float]): Observations in ascending order.

    Returns:
        list[float]: The rank of each observation.
    """
    ranks = [0.0] * len(sorted_values)
    index = 0
    while index < len(sorted_values):
        end = index
        while end + 1 < len(sorted_values) and sorted_values[end + 1] == sorted_values[index]:
            end += 1
        average = (index + end) / 2.0 + 1.0
        for position in range(index, end + 1):
            ranks[position] = average
        index = end + 1
    return ranks


def _tie_group_sizes(sorted_values):
    """Return the size of each group of tied observations.

    Args:
        sorted_values (list[float]): Observations in ascending order.

    Returns:
        list[int]: One size per tie group.
    """
    sizes = []
    index = 0
    while index < len(sorted_values):
        end = index
        while end + 1 < len(sorted_values) and sorted_values[end + 1] == sorted_values[index]:
            end += 1
        sizes.append(end - index + 1)
        index = end + 1
    return sizes


def _standard_normal_cdf(value):
    """Cumulative distribution function of the standard normal law.

    Args:
        value (float): Point at which to evaluate the CDF.

    Returns:
        float: ``P(Z <= value)``.
    """
    return 0.5 * (1.0 + math.erf(value / math.sqrt(2.0)))
