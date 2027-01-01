# Rars build and release recipes. Cargo remains the build system; these are
# short, memorable entry points for the local workflow.

# Everyday checks. The external decoder matrix skips whatever it cannot find,
# so this passes without unrar or 7zz installed; `just gate` is the strict one.
# Tests build with the fast-test profile (Cargo.toml) and run every binary at
# once under cargo-nextest when it is installed, one binary after another under
# cargo test when it is not; `cargo install cargo-nextest --locked` to get it.
# Neither runs doctests here, so they follow. Clippy checks the benches, and only
# the release gate runs them.
check:
    cargo fmt --all -- --check
    cargo fmt --manifest-path scripts/reader-consumer/Cargo.toml -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    if cargo nextest --version >/dev/null 2>&1; then \
        cargo nextest run --workspace --locked --cargo-profile fast-test; \
    else \
        cargo test --workspace --lib --bins --tests --locked --profile fast-test; \
    fi
    cargo test --workspace --locked --profile fast-test --doc

# A minute of timings over three kinds of data, before and after anything that
# touches the encoder. A ratio sweep takes an hour and says nothing about speed;
# this says how long a megabyte costs at each level.
speed *ARGS:
    cargo build --release
    python3 scripts/speed.py {{ ARGS }}

# Build the Python extension into a throwaway virtualenv and run python/tests
# against it. Separate from `check` because it compiles the extension and needs
# to fetch maturin and pytest; `gate` runs it.
python:
    python3 scripts/test-python-bindings.py

# Build the npm package from crates/rars-wasm into npm/ and run its checks
# under Node. Separate from `check` because it needs the wasm32 target,
# wasm-bindgen and Node; `gate` runs it.
npm:
    ./scripts/build-npm.sh
    node scripts/test-npm-package.js

# Regenerate the man pages and shell completions in crates/rars-cli.
# Commit the changes. CI checks generated files. man/unrars.1 is hand-written.
manpages:
    cargo run -p rars-manpages --locked

# What CI runs before a release, including the external decoders and the Python
# bindings. Fails rather than skips when the decoders are missing.
gate:
    ./scripts/release-gate.sh

# Open a release PR: bump the version (patch/minor/major or X.Y.Z) on
# release/vX.Y.Z, push it and open the pull request. Merging it tags vX.Y.Z and
# runs the release workflow, which publishes the Rust crates, Python package,
# npm package, binaries and GitHub release after its gate and an approval.
release level="patch":
    ./scripts/release-pr.sh {{ level }}

# Native Rust and Python coverage, raw counters, production summary and HTML.
# Use --branches --toolchain nightly for instrumented branch outcomes.
coverage *ARGS:
    python3 scripts/coverage.py {{ ARGS }}

# Coverage of the existing npm package and worker tests.
coverage-js *ARGS:
    ./scripts/coverage-js.sh {{ ARGS }}

# Rust WASM source coverage from the real Node engine, using LLVM 23 nightly.
coverage-wasm *ARGS:
    python3 scripts/coverage-wasm.py {{ ARGS }}
