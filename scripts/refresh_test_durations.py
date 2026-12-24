#!/usr/bin/env python3
"""Write tests/test_durations.json, the per-test seconds that balance CI's test shards.

Run the offline suite, then feed the report to this script::

    poetry run pytest tests/ -o addopts= -o junit_family=xunit1 -n auto -p no:cacheprovider --junitxml=j.xml
    python scripts/refresh_test_durations.py j.xml

`junit_family=xunit1` is required: only it records each test's file, which the nodeid starts with.
Given several reports, each test gets its smallest time, since load on the machine only adds to one.
A failed test is left out of that report's times. Only tests that round to 0.1 s or more are written (`DEFAULT_SECONDS` in tests/_test_shards.py
stands for the rest). Skipped tests take no time, so a suite that needs a node or an opt-in is not
timed by an offline run. A node id can carry a parametrize value that the leak scan refuses in a tracked file (the scanner's
own tests use such values). Those are left out, by asking the scanner. A stale file costs balance and nothing else (tests/_test_shards.py).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import xml.etree.ElementTree as ET  # nosec B405 - reads a report this repo's own test run wrote
from collections import defaultdict
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_OUT = _ROOT / "tests" / "test_durations.json"


def publishable(nodeids: list[str]) -> set[str]:
    """The nodeids that scripts/check-no-private-links.py accepts as text in the durations file."""
    spec = importlib.util.spec_from_file_location("leak_scan", _ROOT / "scripts" / "check-no-private-links.py")
    assert spec and spec.loader
    scan = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = scan  # its dataclasses look their module up here
    spec.loader.exec_module(scan)
    names = scan.load_private_names(_ROOT)
    keep = set()
    for nodeid in nodeids:
        text = json.dumps(nodeid)
        found = scan.scan_text(_OUT, text, first_line=1, repo_root=_ROOT, private_names=names)
        if not found and not scan.find_private_names(text, names):
            keep.add(nodeid)
    return keep


def nodeid_of(file: str, classname: str, name: str) -> str | None:
    """The pytest nodeid of one `<testcase>`, or None when its classname is not under its file."""
    module = file.removesuffix(".py").replace("/", ".")
    if classname != module and not classname.startswith(f"{module}."):
        return None
    classes = classname[len(module) + 1 :]
    return "::".join([file, *(classes.split(".") if classes else []), name])


def read_report(path: Path) -> dict[str, float]:
    """nodeid -> seconds in one report. A test with two entries (a teardown error) is summed."""
    seconds: defaultdict[str, float] = defaultdict(float)
    for case in ET.parse(path).iter("testcase"):  # noqa: S314  # nosec B314 - as above
        nodeid = nodeid_of(case.get("file", ""), case.get("classname", ""), case.get("name", ""))
        failed = case.find("failure") is not None or case.find("error") is not None
        if case.get("file") and nodeid and not failed:
            seconds[nodeid] += float(case.get("time", "0"))
    return dict(seconds)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("reports", type=Path, nargs="+", help="junit XML written with junit_family=xunit1")
    ap.add_argument("--out", type=Path, default=_OUT)
    args = ap.parse_args(argv)
    best: dict[str, float] = {}
    for report in args.reports:
        found = read_report(report)
        if not found:
            print(f"{report}: no testcase with a file; was it written with junit_family=xunit1?", file=sys.stderr)
            return 1
        for nodeid, s in found.items():
            best[nodeid] = min(s, best.get(nodeid, s))
    rounded = {nodeid: round(s, 1) for nodeid, s in best.items() if round(s, 1) > 0}
    safe = publishable(list(rounded))
    left_out = len(rounded) - len(safe)
    rounded = {nodeid: s for nodeid, s in rounded.items() if nodeid in safe}
    args.out.write_text(json.dumps(rounded, indent=0, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"{args.out}: {len(rounded)} of {len(best)} tests listed, {sum(rounded.values()):.0f} s recorded, "
        f"{left_out} left out by the leak scan"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
