#!/usr/bin/env python3
"""Test the library units for all 16 combinations of four optional features.

Use --features none or a comma-separated subset for one configuration. This
selects only rars's own targets, avoiding workspace feature unification. Every
set leaves out cjk-names, which only the default checks turn on. Integration
tests are linted under a few sets, and run only with the default features.
"""
import argparse
import itertools
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ("write", "recovery", "encryption", "parallel")
# No features, every feature alone, and every feature at once, which the
# workspace's tests run, cover each pair of features in all four on/off states.
# The last set runs the tests that need several features without `parallel`.
# Most of the library's tests need `write`, so only two sets have it.
PAIRWISE = {(), *((feature,) for feature in FEATURES), ("write", "recovery", "encryption")}
# Clippy checks a set's unit tests a second time when they also run, so of
# those sets it lints the smallest (with --pairwise it lints every set it
# doesn't run), which compile the fewest helpers the tests lean on: with write
# alone, the writer's `useless_vec` buffers only had to be a Vec with
# encryption on. The workspace clippy run lints them with every feature on.
# Every set still builds with warnings denied.
LINTED = {(), *((feature,) for feature in FEATURES)}
# The sets whose integration tests are linted too: the two that compile out
# most of them, and everything but cjk-names.
LINTED_INTEGRATION = {(), ("write",), FEATURES}


def slow_unit_tests():
    """The library unit tests .config/nextest.toml keeps out of pull requests.

    Every feature set skips them: they run with every feature on in Rust
    checks on master, and on pull requests labelled `full-tests`.
    """
    text = (ROOT / ".config/nextest.toml").read_text()
    return re.findall(r"binary_id\(rars\) & test\(=([^)]+)\)", text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", help="One comma-separated subset, or 'none'")
    parser.add_argument("--pairwise", action="store_true",
                        help="Run the tests only of sets that, with the workspace's tests, cover every pair of "
                             "features in all four on/off states; lint the others' tests without running them")
    parser.add_argument("-j", "--jobs", type=int,
                        help="Parallel cargo jobs (default: CARGO_BUILD_JOBS, else 1)")
    args = parser.parse_args()
    if args.features is None:
        combinations = [tuple(f for f, selected in zip(FEATURES, mask) if selected)
                        for mask in itertools.product((False, True), repeat=len(FEATURES))]
    else:
        requested = args.features.split(",") if args.features != "none" else []
        if len(set(requested)) != len(requested) or set(requested) - set(FEATURES):
            parser.error("features must be distinct names from: " + ", ".join(FEATURES))
        combinations = [tuple(f for f in FEATURES if f in requested)]
    env = dict(os.environ)
    # Resolve an externally supplied relative target before subprocess cwd changes.
    target = Path(env.get("CARGO_TARGET_DIR", ROOT / "target/unit-features")).resolve()
    env["CARGO_TARGET_DIR"] = str(target)
    if args.jobs is not None:
        env["CARGO_BUILD_JOBS"] = str(args.jobs)
    env.setdefault("CARGO_BUILD_JOBS", "1")
    env.setdefault("CARGO_INCREMENTAL", "0")
    env.setdefault("RUST_TEST_THREADS", "2")
    env.setdefault("RAYON_NUM_THREADS", "2")
    if "CARGO_ENCODED_RUSTFLAGS" in env:
        flags = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f") if env["CARGO_ENCODED_RUSTFLAGS"] else []
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([*flags, "-D", "warnings"])
    else:
        env["RUSTFLAGS"] = (env.get("RUSTFLAGS", "") + " -D warnings").strip()
    skips = [arg for name in slow_unit_tests() for arg in ("--skip", name)]
    logs = target / "unit-feature-tests"
    logs.mkdir(parents=True, exist_ok=True)
    for features in combinations:
        name = "-".join(features) or "none"
        flags = ["--features", ",".join(features)] if features else []
        selection = ["--locked", "-p", "rars", "--lib", "--no-default-features", *flags]
        integration = ["--test", "integration"] if features in LINTED_INTEGRATION else []
        # The test profile lints the unit-test target of this subset.
        lint = ["cargo", "clippy", *selection, *integration,
                "--profile", "test", "--", "-D", "warnings"]
        test = ["cargo", "test", *selection, "--profile", "fast-test", "--", "--exact", *skips]
        if args.pairwise and features not in PAIRWISE:
            # A check without code generation finds the compile errors and warnings.
            commands = [lint]
        elif features in LINTED | LINTED_INTEGRATION:
            commands = [lint, test]
        else:
            commands = [test]
        print(f"Testing library units: {name}", flush=True)
        log_path = logs / (name + ".log")
        with log_path.open("w") as log:
            for command in commands:
                log.write("$ " + " ".join(command) + "\n")
                log.flush()
                result = subprocess.run(command, cwd=ROOT, env=env,
                                        stdout=log, stderr=subprocess.STDOUT)
                if result.returncode:
                    break
        if result.returncode:
            print(log_path.read_text()[-16000:])
            raise SystemExit(result.returncode)
        print(f"Passed {name}; log: {log_path}", flush=True)


if __name__ == "__main__":
    main()
