#!/usr/bin/env bash
# Line/region coverage for the shipped crates with cargo-llvm-cov.
#
# Usage: bash scripts/coverage.sh [--html]
# Requires: cargo-llvm-cov and the llvm-tools-preview rustup component.
# Outputs under target/coverage/: summary.txt, lcov.info, and html/ with --html.
# Fails when line coverage drops below MANYFW_COVERAGE_MIN_LINES (default below).
set -euo pipefail

if (( $# > 1 )) || { (( $# == 1 )) && [[ $1 != --html ]]; }; then
  printf 'Usage: bash scripts/coverage.sh [--html]\n' >&2
  exit 2
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

# Baseline when introduced: 79.16% lines. Raise this as coverage improves;
# do not lower it to make a change pass.
min_lines=${MANYFW_COVERAGE_MIN_LINES:-78}
# Measure production code only: exclude test modules, integration tests,
# shared fixtures, and the non-shipped test-harness crate.
ignore='(/tests\.rs$|/tests/|test_support\.rs$|fixtures\.rs$)'
out=target/coverage
mkdir -p "$out"

cargo llvm-cov clean --workspace
# Privileged KVM-only tests stay #[ignore]d; they are not part of coverage.
cargo llvm-cov --workspace --exclude manyfw-test-harness --locked \
  --ignore-filename-regex "$ignore" --no-report

report() {
  cargo llvm-cov report --locked --ignore-filename-regex "$ignore" "$@"
}
report --lcov --output-path "$out/lcov.info"
report --summary-only | tee "$out/summary.txt"
if [[ $# -eq 1 ]]; then
  report --html --output-dir "$out"
  printf 'HTML report: %s/html/index.html\n' "$out"
fi
report --summary-only --fail-under-lines "$min_lines" >/dev/null
printf 'Line coverage meets the %s%% minimum.\n' "$min_lines"
