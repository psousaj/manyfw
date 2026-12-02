"""Offline checks that KVM harness CLI calls stay within the CLI's contract."""

import pathlib
import re
import unittest

KVM = pathlib.Path(__file__).resolve().parents[1]
MAX_TIMEOUT = 300  # `manyfw apply --timeout` accepts 1-300 seconds.


class HarnessContractTests(unittest.TestCase):
    def test_apply_timeouts_are_within_cli_bounds(self) -> None:
        patterns = (
            re.compile(r"apply_plan\s+\S+\s+(\d+)"),
            re.compile(r"--timeout[\s=]+(\d+)"),
        )
        offenders = []
        for path in sorted(KVM.rglob("*")):
            if path.suffix not in {".sh", ".py"} or path.name.startswith("test_"):
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for pattern in patterns:
                    for match in pattern.finditer(line):
                        value = int(match.group(1))
                        if not 1 <= value <= MAX_TIMEOUT:
                            offenders.append(f"{path.relative_to(KVM)}:{number}: {value}")
        self.assertEqual(offenders, [], "Apply timeouts outside 1-300 s")


if __name__ == "__main__":
    unittest.main()
