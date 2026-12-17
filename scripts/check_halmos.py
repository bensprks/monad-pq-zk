"""Check Halmos results against the symbolic tests tracked in test/halmos.txt."""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def inventory() -> set[str]:
    # A check removed from the sources must not silently lower the CI bar.
    lines = Path("test/halmos.txt").read_text().splitlines()
    if not lines or len(lines) != len(set(lines)):
        raise ValueError("Empty or duplicate Halmos inventory")
    declared = Counter(
        (str(path), name)
        for path in Path("test").rglob("*.halmos.t.sol")
        for name in re.findall(r"\bfunction\s+(check_\w+)\s*\(", path.read_text())
    )
    reviewed = Counter(
        (path, signature.partition("(")[0])
        for path, _, signature in (line.split(":") for line in lines)
    )
    if declared != reviewed:
        raise ValueError(f"Unreviewed checks: {declared - reviewed}, missing: {reviewed - declared}")
    return set(lines)


def validate(report: dict, expected: set[str]) -> None:
    if report["exitcode"] != 0:
        raise ValueError("Halmos failed")
    seen = set()
    for suite, results in report["test_results"].items():
        for r in results:
            key = f"{suite}:{r['name']}"
            total, success, blocked = r["num_paths"]
            if key in seen:
                raise ValueError(f"Duplicate check: {key}")
            if r["exitcode"] != 0 or r["num_models"] != 0 or r["num_bounded_loops"] != 0:
                raise ValueError(f"Failed or truncated check: {suite} {r}")
            if blocked != 0 or not 1 <= success <= total:
                raise ValueError(f"Incomplete paths: {suite} {r}")
            seen.add(key)
    if seen != expected or not seen:
        raise ValueError(f"Unexpected checks: {seen - expected}, missing: {expected - seen}")


def selftest() -> None:
    suite = "test/T.halmos.t.sol:TSymbolicTest"
    ok = dict(name="check_a(uint32)", exitcode=0, num_paths=[2, 1, 0], num_bounded_loops=0, num_models=0)
    expected = {f"{suite}:{ok['name']}"}

    def report(*results):
        return dict(exitcode=0, test_results={suite: list(results)})

    validate(report(ok), expected)
    for bad in (
        report(), report(ok, ok), report(ok) | {"exitcode": 1},
        report(ok | {"name": "check_a(uint8)"}), report(ok | {"exitcode": 2}),
        report(ok | {"num_models": 1}), report(ok | {"num_bounded_loops": 1}),
        report(ok | {"num_paths": [1, 0, 0]}), report(ok | {"num_paths": [2, 1, 1]}),
    ):
        try:
            validate(bad, expected)
        except ValueError:
            continue
        raise RuntimeError(f"Checker accepted invalid control: {bad}")


def main():
    selftest()
    expected = inventory()
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "results.json"
        subprocess.run([
            "halmos", "--solver-threads", "1", "--contract", ".*SymbolicTest$",
            "--json-output", str(report), *sys.argv[1:],
        ], check=True)
        validate(json.loads(report.read_text()), expected)
    print(f"Verified {len(expected)} symbolic checks with no blocked paths or loop cutoffs")


if __name__ == "__main__":
    main()
