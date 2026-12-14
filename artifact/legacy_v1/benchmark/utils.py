"""
Shared helpers for the experiment runners.

Logging configuration, NGSI-LD entity construction, token acquisition and the
result-file conventions used across experiments.
"""
import csv
import json
import logging
import os
import time
from datetime import datetime

from config.config import IDP_URL, MEASURES_FOLDER, NGSI_LD_CORE_CONTEXT
from security.service import http_json

logger = logging.getLogger(__name__)


def configure_logging(level=logging.INFO):
    """Install the project-wide logging format.

    Args:
        level (int): Root logging level.
    """
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%H:%M:%S",
    )


def run_stamp():
    """Build a filesystem-safe timestamp identifying one run.

    Returns:
        str: Timestamp of the form ``YYYY-MM-DD_HH-MM-SS``.
    """
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def measures_path(experiment, filename):
    """Resolve, and create if needed, the output path for an experiment file.

    Args:
        experiment (str): Experiment identifier, e.g. ``"e1"``.
        filename (str): File name inside the experiment's directory.

    Returns:
        str: Absolute path to the file.
    """
    directory = os.path.join(MEASURES_FOLDER, experiment)
    os.makedirs(directory, exist_ok=True)
    return os.path.join(directory, filename)


def write_csv(path, rows, fieldnames=None):
    """Write a list of dictionaries to a CSV file.

    Args:
        path (str): Destination path.
        rows (list[dict]): Rows to write. An empty list writes only a header if
            ``fieldnames`` is given, and nothing otherwise.
        fieldnames (list[str] | None): Column order. Inferred from the union of
            the row keys when omitted.

    Returns:
        str | None: The path written, or None when there was nothing to write.
    """
    if not rows and not fieldnames:
        logger.warning("Nothing to write to %s", path)
        return None

    if fieldnames is None:
        seen = {}
        for row in rows:
            for key in row:
                seen[key] = None
        fieldnames = list(seen)

    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    logger.info("Wrote %d row(s) to %s", len(rows), os.path.relpath(path))
    return path


def write_json(path, payload):
    """Write a JSON document with stable formatting.

    Args:
        path (str): Destination path.
        payload (object): JSON-serialisable content.

    Returns:
        str: The path written.
    """
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=False)
        handle.write("\n")
    logger.info("Wrote %s", os.path.relpath(path))
    return path


def get_token(client_id, client_secret, grant_type="client_credentials"):
    """Obtain an access token from the Identity Provider.

    Args:
        client_id (str): Registered client identifier.
        client_secret (str): The client's secret.
        grant_type (str): OAuth 2.0 grant to use.

    Returns:
        str: The access token.

    Raises:
        RuntimeError: If the Identity Provider refuses the request.
    """
    status, payload = http_json("POST", f"{IDP_URL}/oauth2/token", {
        "grant_type": grant_type,
        "client_id": client_id,
        "client_secret": client_secret,
    })
    if status != 200 or not isinstance(payload, dict) or "access_token" not in payload:
        raise RuntimeError(f"token request failed for {client_id}: {status} {payload}")
    return payload["access_token"]


def traffic_entity(index, nb_attributes=5, bytes_per_attribute=5):
    """Build one NGSI-LD traffic-flow entity.

    The shape follows the Smart Data Models ``TrafficFlowObserved`` type used in
    the baseline evaluation, parameterised the same way so that payload size is
    comparable.

    Args:
        index (int): Sensor index, used to build the entity id.
        nb_attributes (int): Number of measurement properties to include.
        bytes_per_attribute (int): Byte length of each property value.

    Returns:
        dict: An NGSI-LD entity ready to be posted to the Context Manager.
    """
    entity = {
        "id": f"urn:ngsi-ld:TrafficFlowObserved:eroad-{index:04d}",
        "type": "TrafficFlowObserved",
        "@context": NGSI_LD_CORE_CONTEXT,
    }
    filler = "x" * max(1, bytes_per_attribute)
    for attribute in range(nb_attributes):
        entity[f"attr{attribute}"] = {"type": "Property", "value": filler}
    return entity


def entity_update(index, nb_attributes=5, bytes_per_attribute=5):
    """Build the attribute fragment used to update an existing entity.

    Args:
        index (int): Sensor index, kept for symmetry with
            :func:`traffic_entity`.
        nb_attributes (int): Number of measurement properties to update.
        bytes_per_attribute (int): Byte length of each property value.

    Returns:
        dict: An NGSI-LD attribute fragment.
    """
    filler = "y" * max(1, bytes_per_attribute)
    fragment = {"@context": NGSI_LD_CORE_CONTEXT}
    for attribute in range(nb_attributes):
        fragment[f"attr{attribute}"] = {"type": "Property", "value": filler}
    return fragment


def wait_for(predicate, timeout=30.0, interval=0.2, description="condition"):
    """Block until a predicate holds or a timeout expires.

    Args:
        predicate (collections.abc.Callable[[], bool]): Condition to test.
        timeout (float): Maximum wait in seconds.
        interval (float): Delay between two evaluations.
        description (str): Text used in the timeout message.

    Returns:
        bool: True when the predicate held, False on timeout.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if predicate():
                return True
        except Exception:  # noqa: BLE001 - a not-yet-ready service may raise
            pass
        time.sleep(interval)
    logger.warning("Timed out waiting for %s", description)
    return False
