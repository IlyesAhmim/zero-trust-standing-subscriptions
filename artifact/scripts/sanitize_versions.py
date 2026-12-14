"""
Restrict the host's Docker image inventory recorded in the raw results to the
images of the deployment.

``harness.versions()`` recorded ``docker images`` of the whole host in every
``plan.json`` and ``security_suite.json``. Images unrelated to this work are
removed from the delivered data (privacy); the deployment's own images are kept
with their identifiers. Run once on ``results/`` before archiving; it prints
what it changed and writes ``results/SANITIZED.txt``.

    python scripts/sanitize_versions.py ../results
"""
import json
import os
import sys

KEEP = ("ztdt-plane", "fiware/orion-ld", "mongo:4.4", "ghcr.io/shopify/toxiproxy",
        "python:3.12-slim", "postgis/postgis", "scorpiobroker/", "texlive/texlive")


def keep(line):
    return line.startswith(KEEP)


def sanitize(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    versions = data.get("versions")
    if not isinstance(versions, dict) or not isinstance(versions.get("images"), list):
        return 0
    before = versions["images"]
    after = [line for line in before if keep(line)]
    if len(after) == len(before):
        return 0
    versions["images"] = after
    versions["images_note"] = "restricted to the deployment's images (scripts/sanitize_versions.py)"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=1)
    return len(before) - len(after)


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "../results"
    log = []
    for folder, _, files in os.walk(root):
        for name in files:
            if name in ("plan.json", "security_suite.json"):
                path = os.path.join(folder, name)
                removed = sanitize(path)
                if removed:
                    log.append(f"{os.path.relpath(path, root)}: {removed} unrelated image entries removed")
    with open(os.path.join(root, "SANITIZED.txt"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(log) + "\n")
    print("\n".join(log) or "nothing to sanitize")


if __name__ == "__main__":
    main()
