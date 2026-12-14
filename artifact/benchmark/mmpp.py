"""
Markov-Modulated Poisson arrival process.

Reproduces the traffic model of the published baseline evaluation so that the
secured and unsecured arms of E1 remain comparable with it: a three-state Markov
chain whose state selects the arrival rate of a Poisson process, which captures
the bursty, time-varying nature of road traffic events better than a constant
rate.

Implemented on the standard library's ``random`` module rather than on NumPy,
so that the workload generator has no dependency the security plane does not
already have. Seeding is explicit, which is what makes a run reproducible.
"""
import logging
import random

logger = logging.getLogger(__name__)


class MMPP:
    """A three-state Markov-Modulated Poisson Process.

    Args:
        lambdas (list[float]): Arrival rate of each Markov state, in events per
            second.
        transitions (list[list[float]]): Row-stochastic transition matrix. Row
            ``i`` gives the probability of moving from state ``i`` to each
            state at a transition step.
        step_seconds (float): Interval between two transition draws. The
            baseline evaluation uses 1 Hz.
        seed (int | None): Seed of the local random generator. Runs sharing a
            seed produce the same arrival sequence.

    Attributes:
        state (int): Index of the current Markov state.
        transitions_taken (list[tuple[float, float]]): ``(time, lambda)`` pairs
            recording the rate schedule actually followed, so it can be stored
            alongside the delay results.
    """

    def __init__(self, lambdas, transitions, step_seconds=1.0, seed=None):
        if len(lambdas) != len(transitions):
            raise ValueError("lambdas and transitions must describe the same number of states")
        for row in transitions:
            if len(row) != len(lambdas):
                raise ValueError("transition matrix must be square")
            if abs(sum(row) - 1.0) > 1e-6:
                raise ValueError(f"transition row must sum to 1, got {sum(row)}")

        self.lambdas = list(lambdas)
        self.transitions = [list(row) for row in transitions]
        self.step_seconds = step_seconds
        self.random = random.Random(seed)
        self.state = 0
        self.elapsed = 0.0
        self.next_transition = step_seconds
        self.transitions_taken = [(0.0, self.lambdas[0])]

    @property
    def rate(self):
        """Current arrival rate in events per second.

        Returns:
            float: The rate of the current Markov state.
        """
        return self.lambdas[self.state]

    def next_interval(self):
        """Draw the delay until the next arrival, advancing the chain.

        The chain is stepped whenever the accumulated time crosses the next
        transition instant, so the rate schedule follows wall-clock time rather
        than event count.

        Returns:
            float: Inter-arrival delay in seconds.
        """
        while self.elapsed >= self.next_transition:
            self._step()
            self.next_transition += self.step_seconds

        interval = self.random.expovariate(self.rate)
        self.elapsed += interval
        return interval

    def _step(self):
        """Advance the Markov chain by one transition."""
        row = self.transitions[self.state]
        draw = self.random.random()
        cumulative = 0.0
        for index, probability in enumerate(row):
            cumulative += probability
            if draw <= cumulative:
                if index != self.state:
                    self.state = index
                    self.transitions_taken.append((self.elapsed, self.rate))
                return
        self.state = len(row) - 1
