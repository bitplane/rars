#!/usr/bin/env python3
"""Compare RAR 1.5 producer prototypes with the same unmodified writer."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from legacy_probe import CASES, main, manifest, run


if __name__ == "__main__":
    main(__doc__, ["rar15"], CASES)
