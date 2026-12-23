"""Docker names for the node-backed suites, one set per xdist worker.

The suites start, ``docker rm -f`` and ``docker exec`` into containers by name. A fixed name is
shared by every worker of a ``pytest -n`` run, so one worker would remove another's live node.
Each name goes through :func:`per_worker`, which appends the worker id; nothing keeps a module on
one worker (``--dist loadgroup`` groups nothing with pytest 9.2), so this is what isolates them.
tests/test_node_suites_name_containers_per_worker.py finds every docker name in tests/ and fails
on one that is the same on every worker."""

from __future__ import annotations

import os


def per_worker(name: str) -> str:
    """``name`` with this xdist worker's id appended (``-gw3``); ``name`` itself outside xdist.

    The suffix is fixed per worker, not random, so the next run's ``docker rm -f`` still clears a
    container a crashed run left behind."""
    worker = os.environ.get("PYTEST_XDIST_WORKER")
    return f"{name}-{worker}" if worker else name
