"""Verify all inputs recorded in the existing research-data manifest."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    manifest = json.loads((ROOT / "results/MANIFEST.json").read_text())
    expected = {}
    for records in manifest["outputs"].values():
        for record in records:
            name, digest = record["file"], record["sha256"]
            if name in expected and expected[name] != digest:
                raise ValueError(f"Conflicting hashes for {name}")
            expected[name] = digest
    missing, changed = [], []
    for name, digest in sorted(expected.items()):
        path = (ROOT / name).resolve()
        if not path.is_relative_to(ROOT):
            raise ValueError(f"Manifest path escapes repository: {name}")
        if not path.is_file():
            missing.append(name)
            continue
        with path.open("rb") as handle:
            actual = hashlib.file_digest(handle, "sha256").hexdigest()
        if actual != digest:
            changed.append(name)
    print(f"Checked {len(expected)} unique inputs: {len(missing)} missing, {len(changed)} changed.")
    for category, names in (("MISSING", missing), ("CHANGED", changed)):
        for name in names[:20]:
            print(f"{category}: {name}")
        if len(names) > 20:
            print(f"... and {len(names) - 20} more {category.lower()} inputs")
    if missing:
        print("Extract the companion data archive into the repository root first.")
    return 1 if missing or changed else 0


if __name__ == "__main__":
    sys.exit(main())
