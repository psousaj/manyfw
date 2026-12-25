#!/usr/bin/env python3
"""Run apply locally and persist only its token-redacted result."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

arguments = sys.argv[1:]
# Passed on to Apply: for scenarios that cut the harness's own SSH connection,
# and for detached launches whose parent may exit while Apply walks its
# ancestors to find that connection.
apply_flags = []
if arguments[:1] == ["--allow-management-change"]:
    apply_flags.append(arguments.pop(0))
if len(arguments) != 3:
    raise SystemExit(
        "usage: redacted-apply.py [--allow-management-change] PLAN TIMEOUT OUTPUT"
    )

plan, timeout, output = arguments
# Apply requires a bound bundle. Operators bind at review time
# (`plan --input X --bind`); suites reuse fixture plans across rollbacks, so
# this test helper re-binds each unbound plan just before Apply on purpose.
bound_descriptor, bound_name = tempfile.mkstemp(
    prefix=f".{Path(plan).name}.", suffix=".bound.json", dir=Path(plan).parent
)
os.close(bound_descriptor)
bound_path = Path(bound_name)
try:
    bound = subprocess.run(
        ["/usr/bin/manyfw", "bind", "--file", plan, "--output", str(bound_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    if bound.returncode:
        print(bound.stderr, file=sys.stderr, end="")
        raise SystemExit(bound.returncode)
    result = subprocess.run(
        ["/usr/bin/manyfw", "apply", "--experimental", "--timeout", timeout,
         "--file", str(bound_path), *apply_flags],
        check=False,
        capture_output=True,
        text=True,
    )
finally:
    bound_path.unlink(missing_ok=True)
if result.returncode:
    print(result.stderr, file=sys.stderr, end="")
    raise SystemExit(result.returncode)
try:
    # OpenRC's `rc-service start` may write status lines to stdout while the
    # service is armed. The production CLI still emits one JSON object; select
    # that object without treating supervisor chatter as CLI output.
    json_start = result.stdout.find("{")
    if json_start < 0:
        raise json.JSONDecodeError("no JSON object in apply output", result.stdout, 0)
    response, end = json.JSONDecoder().raw_decode(result.stdout, json_start)
    if result.stdout[end:].strip():
        raise json.JSONDecodeError("unexpected text after apply JSON", result.stdout, end)
except json.JSONDecodeError as error:
    print(
        f"ManyFW apply did not return JSON (parse error at position {error.pos})",
        file=sys.stderr,
    )
    raise SystemExit(1) from error
response.pop("confirmation_token", None)
output_path = Path(output)
file_descriptor, temporary_name = tempfile.mkstemp(
    prefix=f".{output_path.name}.", suffix=".tmp", dir=output_path.parent
)
temporary_path = Path(temporary_name)
try:
    with os.fdopen(file_descriptor, "w", encoding="utf-8") as temporary_file:
        temporary_file.write(json.dumps(response, indent=2) + "\n")
        temporary_file.flush()
        os.fsync(temporary_file.fileno())
    os.replace(temporary_path, output_path)
finally:
    temporary_path.unlink(missing_ok=True)
