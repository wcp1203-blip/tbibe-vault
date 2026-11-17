"""The measurement script's statistics and tables, without a cluster."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_PATH = Path(__file__).resolve().parent.parent / "deploy" / "k8s" / "measure.py"
_spec = importlib.util.spec_from_file_location("measure", _PATH)
measure = importlib.util.module_from_spec(_spec)
sys.modules["measure"] = measure
_spec.loader.exec_module(measure)


def _result(n, t, ready, extract, latency):
    return {
        "n": n,
        "t": t,
        "timeout": 10.0,
        "file_size": measure.FILE_SIZE,
        "environment": {
            "where": "GitHub Actions Linux runner (ubuntu24)",
            "cpus": 4,
            "kind": "v0.29.0",
            "commit": "0123456789abcdef",
        },
        "rebuild": [
            {"authority": 1, "ready": r, "extract": e, "stopped_answering": 0.1}
            for r, e in zip(ready, extract, strict=True)
        ],
        "latency": latency,
    }


def test_stats():
    assert measure.stats([3.0, 1.0, 2.0]) == {"count": 3, "median": 2.0, "max": 3.0, "min": 1.0}
    assert measure.stats([]) == {"count": 0}


def test_rebuild_table_is_sorted_by_n_and_shows_median_and_max():
    results = [
        _result(5, 3, [4.0, 6.0], [5.0, 9.0], {}),
        _result(3, 2, [2.0, 3.0, 10.0], [3.0, 4.0, 11.0], {}),
    ]
    rows = measure.rebuild_table(results).splitlines()
    assert rows[2] == "| (3, 2) | 3 | 3.00 s | 10.00 s | 4.00 s | 11.00 s |"
    assert rows[3] == "| (5, 3) | 2 | 5.00 s | 6.00 s | 7.00 s | 9.00 s |"


def test_latency_table_lists_the_cases_measured_in_order():
    latency = {
        "one-silent": {"obtain_key": [10.1], "receive": [10.4]},
        "all-up": {"obtain_key": [0.2, 0.4], "receive": [0.5, 0.7]},
    }
    rows = measure.latency_table([_result(3, 2, [], [], latency)]).splitlines()
    assert rows[2] == "| (3, 2) | all-up | 2 | 0.30 s | 0.40 s | 0.60 s | 0.70 s |"
    assert rows[3] == "| (3, 2) | one-silent | 1 | 10.10 s | 10.10 s | 10.40 s | 10.40 s |"
    assert len(rows) == 4  # one-down was not measured: no row


def test_summary_says_where_it_was_measured():
    text = measure.summarize([_result(3, 2, [1.0], [2.0], {})])
    assert "GitHub Actions Linux runner (ubuntu24), 4 CPUs, kind v0.29.0" in text
    assert "client timeout 10 s, commit 0123456" in text
