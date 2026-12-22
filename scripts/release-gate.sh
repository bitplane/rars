#!/usr/bin/env bash
set -euo pipefail

package_files=$(cargo package -p rars --list)
if grep -E '(^|/)SFXSRC[.]EXE$|^benches/' <<< "$package_files"; then
    echo 'Unexpected files in the rars crate package' >&2
    exit 1
fi
cli_files=$(cargo package -p rars-cli --list)
for asset in crates/rars-cli/{man/*.1,completions/*,tests/support/test_cli_tty.py}; do
    if ! grep -Fxq "${asset#crates/rars-cli/}" <<< "$cli_files"; then
        echo "Missing from the rars-cli crate: $asset" >&2
        exit 1
    fi
done
if [[ ${1:-} == --package-only ]]; then
    exit 0
fi

# The write matrix in crates/rars-cli/tests/external_decoders.rs skips when it
# cannot find a decoder that reads RAR. A release gate that skips it is the
# blind spot every corruption bug has shipped through, so make absence fatal.
# Install unrar, and the official 7zz from github.com/ip7z/7zip; distribution
# 7zip packages usually ship without the RAR decompressor and are ignored.
export RARS_REQUIRE_EXTERNAL_DECODERS=1

cargo fmt --all -- --check
cargo fmt --manifest-path scripts/reader-consumer/Cargo.toml -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
# `--all-targets` leaves out doctests.
cargo test --workspace --all-targets --locked --profile fast-test
cargo test --workspace --locked --profile fast-test --doc

# The Python package ships from the same tag as the crates, so the gate covers
# it too. This builds the extension into a throwaway virtualenv and runs
# python/tests against it.
python3 scripts/test-python-bindings.py

# The npm package ships from the same tag as the crates, so the gate builds it
# and runs its checks under Node. The Rust suite proves the codec, and these
# prove the boundary the codec is reached through.
#
# Needs the wasm32-unknown-unknown target, wasm-bindgen and Node. Missing tools
# fail here rather than skipping, for the same reason the decoder matrix does.
./scripts/build-npm.sh
node scripts/test-npm-package.js
