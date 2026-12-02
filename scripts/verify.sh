#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )) || { (( $# == 1 )) && [[ $1 != --static ]]; }; then
  printf 'Usage: bash scripts/verify.sh [--static]\n' >&2
  exit 2
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

bash -n scripts/verify.sh
bash -n scripts/run-qemu-recovery.sh
bash -n scripts/coverage.sh
python3 -B -m unittest scripts.test_workflow_contracts
cargo fmt --all -- --check

if [[ $# -gt 0 ]]; then
  printf '%s\n' 'Static checks passed; compilation and runtime fixtures not run.'
  exit 0
fi

python3 -B -m unittest \
  scripts.test_install \
  scripts.test_validate_recovery_gate \
  scripts.test_validate_recovery_report
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --workspace --locked --offline

check_policy() {
  cargo run --locked --offline -p manyfw -- check --file "$1"
}

check_policy examples/manyfw.toml
check_policy examples/warnings/broad-ports.toml
for fixture in examples/invalid/*.toml; do
  if check_policy "$fixture"; then
    printf 'Expected validation failure for %s\n' "$fixture" >&2
    exit 1
  elif [[ $? -ne 1 ]]; then
    printf 'Unexpected CLI or Cargo failure for %s\n' "$fixture" >&2
    exit 1
  fi
done
