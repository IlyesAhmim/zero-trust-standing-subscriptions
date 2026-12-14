"""
Contextual, score-based trust algorithm.

Implements

    T(s, t) = sum_i w_i * x_i(s, t),   sum_i w_i = 1,   x_i in [0, 1]

over five normalised features, and maps the resulting score onto the trust
regions declared in :mod:`config.config`.

INTEGRITY NOTE
    The weights are an example configuration. They have **not** been calibrated
    against labelled operational data, and no claim about detection quality
    follows from the delays this module produces. The calibration of the weights
    is future work, and the paper says so.

The algorithm is *contextual* rather than singular: it keeps per-subject state
(a request-rate baseline, an origin and hour habit, and the last anomaly score
reported by the twin's detector) so that a subject satisfying every formal
criterion can still see its score fall when its behaviour departs from its own
history.
"""
import logging
import math
import threading
import time

from config.config import TRUST_REGIONS, TRUST_WEIGHTS

logger = logging.getLogger(__name__)

#: Length of the sliding window, in seconds, over which the request rate of a
#: subject is estimated.
RATE_WINDOW_SECONDS = 10.0

#: Length of the short window over which the *current* rate is estimated. The
#: long window feeds the baseline, this one feeds the comparison against it: a
#: fast/slow pair. With one window only, the burst is averaged together with the
#: quiet history that precedes it and disappears into it.
BURST_WINDOW_SECONDS = 2.0

#: Shortest span the rate estimate divides by. Dividing the window's contents by
#: the full window length would dilute a short burst -- 150 requests arriving in
#: three seconds would read as 15/s rather than 50/s -- and a burst diluted is a
#: burst not detected. The estimate therefore uses the span the requests
#: actually occupy, floored here so that two requests in quick succession do not
#: produce an unbounded rate.
MIN_RATE_SPAN_SECONDS = 1.0

#: Number of requests a subject must make before its baseline is considered
#: established. Until then ``rate_conformity`` is held at 1.0 so that a new
#: subject is not penalised for having no history.
BASELINE_MIN_SAMPLES = 20

#: Highest observed/baseline ratio at which the baseline still tracks the
#: subject. Above it the baseline is held, so that a burst cannot be absorbed
#: into the very history it is supposed to be measured against.
BASELINE_UPDATE_MAX_RATIO = 1.2

#: How far above its own mean rate a subject may go before the rate feature
#: penalises it.
#:
#: A cyber-physical source is bursty by construction: the traffic model of the
#: baseline evaluation is a Markov-Modulated Poisson Process whose rate switches
#: between states by a factor of four. Comparing the instantaneous rate against
#: the subject's *mean* therefore reads ordinary burstiness as an attack, and a
#: legitimate gateway is throttled the moment the arrival process enters its
#: high state -- which is what a first version of this code did. The feature
#: must measure departure from the subject's envelope, not from its mean, so
#: the baseline carries a tolerance covering the dynamic range the source is
#: known to have.
BURST_TOLERANCE = 4.0


class SubjectState:
    """Behavioural state accumulated for one subject.

    Attributes:
        request_times (list[float]): Wall-clock times of recent requests, pruned
            to ``RATE_WINDOW_SECONDS``.
        baseline_rate (float | None): Exponentially smoothed request rate that
            the subject exhibited while it was considered well-behaved.
        samples (int): Total number of requests observed.
        seen_origins (set[str]): Origins from which the subject has been seen.
        seen_hours (set[int]): Hours of day at which the subject has been seen.
        anomaly_score (float): Last anomaly score in [0, 1] reported for this
            subject by the twin's Anomaly Detection Model.
    """

    def __init__(self):
        self.request_times = []
        self.baseline_rate = None
        self.samples = 0
        self.seen_origins = set()
        self.seen_hours = set()
        self.anomaly_score = 0.0


class TrustAlgorithm:
    """Maintains and evaluates trust scores for every observed subject.

    The instance is shared between the PEP's worker threads, so all mutation of
    subject state happens under a lock.

    Args:
        weights (dict[str, float] | None): Feature weights. Defaults to
            :data:`config.config.TRUST_WEIGHTS`.
        freeze_baseline_after (int | None): If set, the baseline rate stops
            being updated after this many samples. Experiments that inject a
            behaviour change use it so that the deviation is measured against
            the pre-change baseline rather than being absorbed into it.
    """

    def __init__(self, weights=None, freeze_baseline_after=None):
        self.weights = dict(weights or TRUST_WEIGHTS)
        self.freeze_baseline_after = freeze_baseline_after
        self._subjects = {}
        self._lock = threading.Lock()
        self.history = []

        total = sum(self.weights.values())
        if not math.isclose(total, 1.0, abs_tol=1e-6):
            raise ValueError(f"trust weights must sum to 1, got {total}")

    def report_anomaly(self, subject, score):
        """Record an anomaly score produced by the twin's detector.

        This is the interface through which the Digital Twin's own analytical
        capability feeds the security plane. In the current platform the
        detector is an architectural placeholder, so experiments drive this
        method directly and the paper reports no detection-quality metric.

        Args:
            subject (str): Subject identifier.
            score (float): Anomaly score in [0, 1]; higher is more anomalous.
        """
        with self._lock:
            self._subjects.setdefault(subject, SubjectState()).anomaly_score = _clamp(score)

    def evaluate(self, subject, operation_path, method, origin, auth_strength=1.0, now=None):
        """Compute the current trust score for a subject's request.

        Args:
            subject (str): Subject identifier taken from the validated token.
            operation_path (str): Path of the requested resource.
            method (str): HTTP verb of the request.
            origin (str): Network origin of the request.
            auth_strength (float): Strength in [0, 1] of the authentication that
                produced the token.
            now (float | None): Wall-clock time; defaults to ``time.time()``.

        Returns:
            tuple[float, str, dict]: The score, the name of the trust region it
            falls in, and the individual feature values for traceability.
        """
        moment = time.time() if now is None else now

        with self._lock:
            state = self._subjects.setdefault(subject, SubjectState())
            state.samples += 1
            state.request_times.append(moment)
            cutoff = moment - RATE_WINDOW_SECONDS
            state.request_times = [t for t in state.request_times if t >= cutoff]

            slow_rate = _observed_rate(state.request_times, moment)
            fast_rate = _observed_rate(
                [t for t in state.request_times if t >= moment - BURST_WINDOW_SECONDS],
                moment, span_floor=BURST_WINDOW_SECONDS)
            rate_conformity = self._rate_conformity(state, slow_rate, fast_rate)

            hour = time.localtime(moment).tm_hour
            context_conformity = self._context_conformity(state, origin, hour)
            state.seen_origins.add(origin)
            state.seen_hours.add(hour)

            anomaly_feature = 1.0 - state.anomaly_score

        features = {
            "auth_strength": _clamp(auth_strength),
            "rate_conformity": rate_conformity,
            "operation_risk": _operation_risk(operation_path, method),
            "context_conformity": context_conformity,
            "anomaly": anomaly_feature,
        }
        score = sum(self.weights[name] * value for name, value in features.items())
        region = self.region_of(score)

        self.history.append({"time": moment, "subject": subject, "score": score,
                             "region": region, **features})
        return score, region, features

    def _rate_conformity(self, state, slow_rate, fast_rate):
        """Score how well the observed request rate matches the subject's baseline.

        A rate within the subject's burst envelope, that is at or below
        ``BURST_TOLERANCE`` times its baseline, scores 1.0. Beyond the envelope
        the score decays exponentially, so a tenfold burst is penalised heavily
        while the ordinary variation of a bursty source is not.

        Args:
            state (SubjectState): The subject's accumulated state.
            slow_rate (float): Rate over the long window, which feeds the
                baseline.
            fast_rate (float): Rate over the short window, which is the rate
                actually compared against the baseline.

        Returns:
            float: Conformity in [0, 1].
        """
        if state.samples < BASELINE_MIN_SAMPLES:
            if state.baseline_rate is None:
                state.baseline_rate = slow_rate
            else:
                state.baseline_rate = 0.8 * state.baseline_rate + 0.2 * slow_rate
            return 1.0

        baseline = state.baseline_rate or slow_rate or 1e-6
        observed_rate = fast_rate
        # Two ratios, deliberately distinct. The raw ratio decides whether the
        # baseline may still track the subject; the envelope ratio, which
        # allows for the source's known burstiness, decides the score. Using
        # one for both lets the tolerance widen the update gate as well, and
        # the baseline then chases the very burst it should be measuring.
        raw_ratio = observed_rate / max(baseline, 1e-6)
        ratio = observed_rate / max(baseline * BURST_TOLERANCE, 1e-6)

        # The baseline tracks the subject only while the subject is behaving.
        # Updating it unconditionally lets a sustained burst become the new
        # normal within a few dozen requests, so the very deviation the feature
        # exists to catch is absorbed and the score barely moves. Legitimate
        # drift is still followed, because a rate at or moderately above the
        # baseline keeps updating it.
        frozen = (self.freeze_baseline_after is not None
                  and state.samples > self.freeze_baseline_after)
        if not frozen and raw_ratio <= BASELINE_UPDATE_MAX_RATIO:
            state.baseline_rate = 0.95 * baseline + 0.05 * slow_rate

        if ratio <= 1.0:
            return 1.0
        return _clamp(math.exp(-(ratio - 1.0)))

    @staticmethod
    def _context_conformity(state, origin, hour):
        """Score the conformity of the request's origin and hour to habit.

        The first observation of a subject establishes its habit and scores 1.0.
        Afterwards an unseen origin and an unseen hour each cost half the score.

        Args:
            state (SubjectState): The subject's accumulated state.
            origin (str): Network origin of the request.
            hour (int): Hour of day of the request.

        Returns:
            float: Conformity in [0, 1].
        """
        if not state.seen_origins:
            return 1.0
        score = 1.0
        if origin not in state.seen_origins:
            score -= 0.5
        if hour not in state.seen_hours:
            score -= 0.5
        return _clamp(score)

    @staticmethod
    def region_of(score):
        """Map a trust score onto its region.

        Args:
            score (float): Trust score in [0, 1].

        Returns:
            str: Region name, one of ``trusted``, ``limited``, ``suspicious``
            or ``denied``.
        """
        for threshold, name in TRUST_REGIONS:
            if score >= threshold:
                return name
        return TRUST_REGIONS[-1][1]

    def reset(self):
        """Forget all subject state and trust history."""
        with self._lock:
            self._subjects.clear()
        self.history.clear()


def _operation_risk(path, method):
    """Score the inverse sensitivity of a requested operation.

    Actuation is the only operation with direct physical consequence, so it
    scores lowest; writes score below reads.

    Args:
        path (str): Requested path.
        method (str): HTTP verb.

    Returns:
        float: Inverse risk in [0, 1]; higher means less sensitive.
    """
    from config.config import ACTUATION_PATH_MARKER

    if ACTUATION_PATH_MARKER in path:
        return 0.0
    if method in ("POST", "PATCH", "PUT", "DELETE"):
        return 0.5
    return 1.0


def _observed_rate(request_times, now, span_floor=None):
    """Estimate a request rate from a list of request times.

    Args:
        request_times (list[float]): Request times, ascending.
        now (float): Current wall-clock time.
        span_floor (float | None): Shortest span to divide by. Defaults to
            :data:`MIN_RATE_SPAN_SECONDS`.

    Returns:
        float: Requests per second over the span those requests occupy.
    """
    if not request_times:
        return 0.0
    floor = MIN_RATE_SPAN_SECONDS if span_floor is None else span_floor
    span = max(now - request_times[0], floor)
    return len(request_times) / span


def _clamp(value):
    """Constrain a value to the unit interval.

    Args:
        value (float): Any real number.

    Returns:
        float: ``value`` clipped to [0, 1].
    """
    return max(0.0, min(1.0, float(value)))
