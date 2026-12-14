"""
Main entry point for the zeroTrustDT evaluation.

Runs the experiments that validate the Zero-Trust and usage-control plane over
the NGSI-LD Digital Twin architecture, and turns their results into the figures
and LaTeX macros the paper consumes.

The Context Manager stack must be running first::

    bash infrastructure/run_stack.sh

Then, from the project root::

    python main.py e7                 # the decisive experiment
    python main.py e1 --repetitions 5 # cost of the plane, with its decomposition
    python main.py all --quick        # every experiment, short windows
    python main.py report             # regenerate figures and results.tex

``--quick`` shortens every window so that the whole pipeline can be exercised in
a couple of minutes. Quick runs are marked as such in the result files and must
not be reported as measurements.
"""
import argparse
import logging
import sys

from benchmark.utils import configure_logging
from config.config import DEFAULT_MEASURE_SECONDS, DEFAULT_REPETITIONS, ORION_URL
from security.service import http_json

logger = logging.getLogger("zeroTrustDT")


def check_broker():
    """Verify that the Context Manager is reachable before starting.

    Returns:
        bool: True when Orion-LD answers its version endpoint.
    """
    status, _ = http_json("GET", f"{ORION_URL}/version", timeout=3)
    if status != 200:
        logger.error("Context Manager unreachable at %s. Start it with "
                     "'bash infrastructure/run_stack.sh'.", ORION_URL)
        return False
    return True


def run_e1(args):
    """Run E1 and E2.

    Args:
        args (argparse.Namespace): Parsed command-line arguments.

    Returns:
        dict: The campaign result.
    """
    from benchmark.experiments import e1_e2_overhead

    duration = 20 if args.quick else args.duration
    repetitions = 2 if args.quick else args.repetitions
    return e1_e2_overhead.run_campaign(repetitions=repetitions,
                                       duration_seconds=duration,
                                       nb_entities=args.entities,
                                       warmup_seconds=5 if args.quick else 20)


def run_e4(args):
    """Run E4.

    Args:
        args (argparse.Namespace): Parsed command-line arguments.

    Returns:
        list[dict]: The campaign result.
    """
    from benchmark.experiments import e4_trust

    return e4_trust.run_campaign(repetitions=1 if args.quick else args.repetitions)


def run_e6(args):
    """Run E6.

    Args:
        args (argparse.Namespace): Parsed command-line arguments.

    Returns:
        list[dict]: The campaign result.
    """
    from benchmark.experiments import e6_tokens

    return e6_tokens.run_campaign(repetitions=2 if args.quick else args.repetitions)


def run_e7(args):
    """Run E7.

    Args:
        args (argparse.Namespace): Parsed command-line arguments.

    Returns:
        list[dict]: The campaign result.
    """
    from benchmark.experiments import e7_usage_control

    return e7_usage_control.run_campaign(
        repetitions=2 if args.quick else args.repetitions,
        warmup_seconds=8 if args.quick else 15,
        violation_seconds=10 if args.quick else 20,
        nb_entities=5 if args.quick else 10)


def run_report(args):
    """Regenerate the figures and the LaTeX macro file from the stored results.

    Args:
        args (argparse.Namespace): Parsed command-line arguments.

    Returns:
        dict: Summary of what was produced.
    """
    from analysis import report

    return report.build(quick=args.quick)


def main(argv=None):
    """Parse the command line and dispatch to the requested experiment.

    Args:
        argv (list[str] | None): Argument vector; defaults to ``sys.argv[1:]``.

    Returns:
        int: Process exit status.
    """
    parser = argparse.ArgumentParser(
        prog="zeroTrustDT",
        description="Evaluation of a Zero-Trust and usage-control plane for an "
                    "NGSI-LD Digital Twin.")
    parser.add_argument("experiment",
                        choices=["e1", "e2", "e4", "e6", "e7", "all", "report"],
                        help="experiment to run; 'e2' is produced by 'e1'")
    parser.add_argument("--repetitions", type=int, default=DEFAULT_REPETITIONS,
                        help="independent repetitions per arm (default: %(default)s)")
    parser.add_argument("--duration", type=float, default=DEFAULT_MEASURE_SECONDS,
                        help="E1 measurement window in seconds (default: %(default)s)")
    parser.add_argument("--entities", type=int, default=50,
                        help="number of emulated sensors (default: %(default)s)")
    parser.add_argument("--quick", action="store_true",
                        help="short windows, for exercising the pipeline only; "
                             "results are not measurements")
    parser.add_argument("--verbose", action="store_true", help="debug logging")
    args = parser.parse_args(argv)

    configure_logging(logging.DEBUG if args.verbose else logging.INFO)

    if args.quick:
        logger.warning("QUICK MODE: windows are shortened. The results of this run "
                       "are for pipeline validation and must not be reported.")

    if args.experiment != "report" and not check_broker():
        return 1

    runners = {"e1": run_e1, "e2": run_e1, "e4": run_e4, "e6": run_e6,
               "e7": run_e7, "report": run_report}

    if args.experiment == "all":
        for name in ("e1", "e6", "e4", "e7"):
            logger.info("========== %s ==========", name.upper())
            runners[name](args)
        run_report(args)
    else:
        runners[args.experiment](args)

    logger.info("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
