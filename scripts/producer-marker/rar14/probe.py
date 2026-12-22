#!/usr/bin/env python3
"""Compare RAR 1.4 producer prototypes with the same unmodified writer."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from legacy_probe import CASES as LEGACY_CASES, main, manifest, run

# A RAR 1.3/1.4 volume set can't be encrypted.
CASES = {case: options for case, options in LEGACY_CASES.items() if case != "password-volumes"}


if __name__ == "__main__":
    main(__doc__, ["rar14"], CASES, signature=b"RE~^")
