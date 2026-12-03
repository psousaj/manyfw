#!/usr/bin/env bash
# Release version decisions for .github/workflows/release.yml.
#
#   release-version.sh cargo-version <Cargo.toml>
#       Print [workspace.package].version (the first `version = "X.Y.Z"` line).
#   release-version.sh bump <previous|""> <current>
#       Compare two stable X.Y.Z versions numerically and print one of
#       `major`, `minor`, `patch`, or `unchanged`. An empty previous version
#       counts as a first release (`major`). A lower current version is an
#       error. Prerelease and build suffixes are rejected.
set -euo pipefail

semver_re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

parse() {
    [[ "$1" =~ $semver_re ]] || die "version must be stable X.Y.Z, got: '$1'"
    printf '%s %s %s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
}

case "${1:-}" in
cargo-version)
    [[ $# -eq 2 ]] || die "usage: $0 cargo-version <Cargo.toml>"
    version=$(sed -n '/^\[workspace\.package\]/,/^\[/ s/^version = "\([^"]*\)"$/\1/p' "$2" | head -n1)
    [[ -n "$version" ]] || die "no [workspace.package] version in $2"
    parse "$version" >/dev/null
    printf '%s\n' "$version"
    ;;
bump)
    [[ $# -eq 3 ]] || die "usage: $0 bump <previous|\"\"> <current>"
    read -r cur_major cur_minor cur_patch < <(parse "$3")
    if [[ -z "$2" ]]; then
        echo major
        exit 0
    fi
    read -r prev_major prev_minor prev_patch < <(parse "$2")
    # Base-10 arithmetic; the regex already rejects leading zeros.
    if ((cur_major != prev_major)); then
        ((cur_major > prev_major)) || die "version went down: $2 -> $3"
        echo major
    elif ((cur_minor != prev_minor)); then
        ((cur_minor > prev_minor)) || die "version went down: $2 -> $3"
        echo minor
    elif ((cur_patch != prev_patch)); then
        ((cur_patch > prev_patch)) || die "version went down: $2 -> $3"
        echo patch
    else
        echo unchanged
    fi
    ;;
*)
    die "usage: $0 {cargo-version <Cargo.toml> | bump <previous|\"\"> <current>}"
    ;;
esac
