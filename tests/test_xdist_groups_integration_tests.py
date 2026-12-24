"""``--dist loadgroup`` really keeps the ``integration`` tests on one worker.

tests/conftest.py gives them one ``xdist_group``. Whether that groups anything depends on how the
installed pytest and pytest-xdist fit together: with pytest 9.2 and pytest-xdist 3.8 the group was
silently lost, and nothing failed. pytest has no upper bound and there is no lock file, so this runs
the pair that is installed and looks at which worker reported each test.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

from tests._node_optins import node_optin_names

_ROOT = Path(__file__).resolve().parent.parent
#: Two node-backed modules; with no opt-in set their tests are reported as skipped.
_INTEGRATION = ("tests/test_btc_htlc_regtest_e2e.py", "tests/test_wallet_send_regtest_e2e.py")
#: A fast unmarked test, given last so it cannot be what separates the integration tests.
_CONTROL = "tests/test_node_suites_refuse_xdist.py::test_the_opt_in_set_is_derived_and_not_empty"
#: ``[gw0] [ 50%] SKIPPED tests/x.py::test_y``, with ``@<group>`` allowed after the id.
_RESULT = re.compile(r"^\[(gw\d+)\] \[ *\d+%\] ([A-Z]+) (tests/[^\s@]+)", re.MULTILINE)


def test_loadgroup_keeps_the_integration_tests_on_one_worker() -> None:
    for module in _INTEGRATION:
        assert "\npytestmark = pytest.mark.integration\n" in (_ROOT / module).read_text(encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in node_optin_names() and k != "PYTEST_ADDOPTS"}
    pytest_bin = str(Path(sys.executable).with_name("pytest"))
    args = [pytest_bin, *_INTEGRATION, _CONTROL, "-o", "addopts=", "-p", "no:cacheprovider"]
    args += ["-n", "2", "--dist", "loadgroup", "-v", "--color=no"]
    r = subprocess.run(args, cwd=_ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr

    results = _RESULT.findall(r.stdout)
    integration = {nodeid: worker for worker, _, nodeid in results if nodeid.split("::")[0] in _INTEGRATION}
    control = [worker for worker, _, nodeid in results if nodeid == _CONTROL]
    assert len(integration) >= 2, r.stdout
    assert len(set(integration.values())) == 1, f"integration tests were spread over workers:\n{r.stdout}"
    # Two units (the group and the control) and two workers: xdist's scheduler gives each worker one
    # unit, so the control goes to the other worker. A run that put everything on one worker would
    # not show grouping.
    assert len(control) == 1, r.stdout
    assert control[0] not in integration.values(), r.stdout
