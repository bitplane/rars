#!/usr/bin/env python3
"""Compare RAR 3/4 producer prototypes with the same unmodified writer."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from legacy_probe import CASES as LEGACY_CASES, COMMENT, main

CASES = {
    **LEGACY_CASES,
    "encrypted-headers-stored": ["--store", "--password", "probe-password", "--encrypt-headers"],
    "encrypted-headers": ["--password", "probe-password", "--encrypt-headers"],
    "combined": ["--password", "probe-password", "--encrypt-headers", "--solid",
                 "--comment", COMMENT],
    "encrypted-volumes": ["--password", "probe-password", "--encrypt-headers", "--volume-size", "4k"],
}


if __name__ == "__main__":
    main(__doc__, ["rar30", "rar40"], CASES)
