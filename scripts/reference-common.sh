# shellcheck shell=bash
# Sourced by the reference-*.sh scripts, from the repository root.

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "missing required command: $1" >&2
    exit 1
  fi
}

run_rars_add() {
  cargo run -p rars-cli --quiet -- a "$@"
}

# The path Wine's programs know a file by.
wine_z_path() {
  local path=$1
  printf 'Z:%s' "${path//\//\\}"
}
