#!/usr/bin/env python3
"""Release version decisions for .github/workflows/release.yml.

    release_version.py cargo-version <Cargo.toml|->
        Print the exact TOML key workspace.package.version.
    release_version.py bump <previous|""> <current>
        Print major, minor, patch, or unchanged. An empty previous version
        counts as a first release (major). A lower current version fails.
    release_version.py latest-tag
        Read tag names on stdin and print the highest stable vX.Y.Z version
        (without the v), or nothing. Noncanonical tags such as v0.3.01 are
        ignored, using the same rules as the manifest version.
    release_version.py decide <event> <previous Cargo.toml|""> <current Cargo.toml> <latest tag version|"">
        Print `version=`, `bump=`, and `proceed=` lines. A push proceeds only
        when the workspace version went up from the previous main commit; a
        manual dispatch proceeds for the current version. Either way the
        version may not be lower than the latest release tag.

Versions must be stable X.Y.Z without leading zeros; components are compared
as unbounded integers.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - depends on the interpreter
    raise SystemExit("release_version.py needs Python 3.11 or newer (tomllib)") from None

SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


class ReleaseError(Exception):
    pass


def parse(version: str) -> tuple[int, int, int]:
    match = SEMVER.fullmatch(version)
    if match is None:
        raise ReleaseError(f"version must be stable X.Y.Z, got: {version!r}")
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def cargo_version(text: str) -> str:
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ReleaseError(f"Cargo.toml is not valid TOML: {error}") from error
    version = document.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str):
        raise ReleaseError("Cargo.toml has no string workspace.package.version")
    parse(version)
    return version


def bump(previous: str, current: str) -> str:
    new = parse(current)
    if not previous:
        return "major"
    old = parse(previous)
    for kind, old_part, new_part in zip(("major", "minor", "patch"), old, new):
        if new_part > old_part:
            return kind
        if new_part < old_part:
            raise ReleaseError(f"version went down: {previous} -> {current}")
    return "unchanged"


def latest_tag(tags: list[str]) -> str:
    versions = []
    for tag in tags:
        # Validate the name as-is: a tag with any extra character, including
        # Unicode whitespace, is noncanonical and ignored.
        if tag.startswith("v") and SEMVER.fullmatch(tag[1:]):
            versions.append(tag[1:])
    return max(versions, key=parse, default="")


def decide(event: str, previous_manifest: str | None, current_manifest: str, latest: str) -> dict[str, str]:
    version = cargo_version(current_manifest)
    if event == "push":
        if previous_manifest is None:
            raise ReleaseError("push has no previous main manifest; dispatch the release manually")
        if bump(cargo_version(previous_manifest), version) == "unchanged":
            return {"version": version, "bump": "unchanged", "proceed": "false"}
    elif event != "workflow_dispatch":
        raise ReleaseError(f"unsupported release event: {event!r}")
    try:
        kind = bump(latest, version)
    except ReleaseError as error:
        raise ReleaseError(f"Cargo version {version} is older than the latest release {latest}") from error
    return {"version": version, "bump": kind, "proceed": "true"}


def read(path: str) -> str:
    return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")


def main(argv: list[str]) -> int:
    try:
        match argv:
            case ["cargo-version", path]:
                print(cargo_version(read(path)))
            case ["latest-tag"]:
                # Split on "\n" only; str.splitlines() also splits on Unicode
                # separators that are valid inside a Git ref name.
                # Git ref names need not be UTF-8: split raw bytes on LF and
                # keep only ASCII names; anything else cannot be canonical.
                names = sys.stdin.buffer.read().removesuffix(b"\n").split(b"\n")
                latest = latest_tag([name.decode("ascii") for name in names if name.isascii()])
                if latest:
                    print(latest)
            case ["bump", previous, current]:
                print(bump(previous, current))
            case ["decide", event, previous_path, current_path, latest]:
                previous = read(previous_path) if previous_path else None
                for key, value in decide(event, previous, read(current_path), latest).items():
                    print(f"{key}={value}")
            case _:
                print(__doc__, file=sys.stderr)
                return 2
    except (ReleaseError, OSError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
