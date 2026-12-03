"""Check Prometheus and Grafana in the kind cluster (ADR-006).

    python deploy/k8s/check_monitoring.py               # after the smoke test
    python deploy/k8s/check_monitoring.py --after-chaos SINCE
                                                        # after chaos.py

    every Prometheus target is up: each Pod in our namespace with a
    `metrics` port, the Gateway, kube-state-metrics and Prometheus itself
    the recording rules carry n and t from the key material, and every
    authority counts as available
    no series of our services has a label beyond route, method, status,
    outcome, operation and where it was scraped from, and no label value
    looks like an email or a file id
    the requests the smoke test made are there: /extract shares issued, and
    the Gateway's counts for the authorities' routes
    Grafana is healthy and has loaded the dashboard from the repository,
    every panel of it

With --after-chaos SINCE (Unix seconds, taken just before chaos.py
started): since then, Prometheus saw the available authorities fall below t
and saw every one of them come back. Only that window counts, so the
threshold check that runs earlier cannot stand in for the demo.

Prometheus and Grafana are reached through the API server's service proxy,
so nothing is port-forwarded or exposed. Run after `cluster.py up`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from cluster import DASHBOARDS, MONITORING_NAMESPACE, SECRETS  # noqa: E402
from kube import kubectl, wait_until  # noqa: E402

PROMETHEUS = f"/api/v1/namespaces/{MONITORING_NAMESPACE}/services/prometheus-server:80/proxy"
GRAFANA = f"/api/v1/namespaces/{MONITORING_NAMESPACE}/services/grafana:80/proxy"
DASHBOARD_UID = "tbibe-vault"
OUR_JOB = "tbibe-vault"
# Labels our own series may carry: their own, and the target's.
ALLOWED_LABELS = {
    "__name__", "le", "route", "method", "status", "outcome", "operation",
    "job", "instance", "component", "pod", "authority",
}  # fmt: skip
EMAIL = re.compile(r"[^@\s]+@[^@\s]+")
HEX_ID = re.compile(r"[0-9a-f]{32,}")


def _get(path: str, **query: str) -> dict:
    url = path + ("?" + urlencode(query) if query else "")
    return json.loads(kubectl("get", "--raw", url))


def _query(expr: str) -> list[dict]:
    body = _get(f"{PROMETHEUS}/api/v1/query", query=expr)
    assert body["status"] == "success", body
    return body["data"]["result"]


def _scalar(expr: str) -> float | None:
    result = _query(expr)
    return float(result[0]["value"][1]) if result else None


def _expected_targets() -> dict[str, int]:
    pods = json.loads(kubectl("get", "pod", "-o", "json"))["items"]
    ours = sum(
        1
        for p in pods
        if "deletionTimestamp" not in p["metadata"]
        and any(
            port.get("name") == "metrics"
            for c in p["spec"]["containers"]
            for port in c.get("ports", [])
        )
    )
    return {OUR_JOB: ours, "traefik": 1, "kube-state-metrics": 1, "prometheus": 1}


def check_targets() -> None:
    expected = _expected_targets()
    seen: dict[str, list[dict]] = {}

    def all_up() -> bool:
        seen.clear()
        for target in _get(f"{PROMETHEUS}/api/v1/targets", state="active")["data"][
            "activeTargets"
        ]:
            seen.setdefault(target["labels"]["job"], []).append(target)
        counts = {job: len(targets) for job, targets in seen.items()}
        healthy = all(t["health"] == "up" for targets in seen.values() for t in targets)
        return counts == expected and healthy

    try:
        wait_until(all_up, "every Prometheus target up", timeout=180)
    except AssertionError:
        for job, targets in sorted(seen.items()):
            for t in targets:
                print(f"  {job:20} {t['labels'].get('pod', ''):28} {t['health']} {t['lastError']}")
        print(f"  expected {expected}")
        raise
    summary = ", ".join(f"{job} {count}" for job, count in sorted(expected.items()))
    print(f"every Prometheus target is up ({summary})")


def check_rules(n: int, t: int) -> None:
    wait_until(
        lambda: _scalar("tbibe_vault:authorities_ready") == n,
        f"tbibe_vault:authorities_ready == {n}",
        timeout=60,
    )
    assert _scalar("tbibe_vault:authorities") == n, "tbibe_vault:authorities"
    assert _scalar("tbibe_vault:threshold") == t, "tbibe_vault:threshold"
    print(f"recording rules: n = {n}, t = {t}, {n} authorities available")


def check_labels() -> None:
    body = _get(f"{PROMETHEUS}/api/v1/series", **{"match[]": f'{{job="{OUR_JOB}"}}'})
    series = body["data"]
    assert series, "no series from our services"
    for labels in series:
        extra = set(labels) - ALLOWED_LABELS
        assert not extra, f"unexpected labels {extra} on {labels}"
        for name, value in labels.items():
            if name in ("__name__", "pod", "instance"):
                continue
            assert not EMAIL.search(value), f"{name}={value!r} looks like an email"
            assert not HEX_ID.search(value), f"{name}={value!r} looks like a file id"
    print(f"{len(series)} series from our services; no identity or file id in any label")


# The smoke test ran moments ago: give Prometheus a few scrapes to see it.
# Taken with max_over_time per series: an authority that restarted since (a
# slow runner can fail its liveness probe) counts from 0 again, and the
# shares it issued before must still count.
ISSUED = 'sum(max_over_time(authority_extract_total{outcome="issued"}[15m]))'


def check_traffic() -> None:
    wait_until(
        lambda: (_scalar(ISSUED) or 0) > 0, "an /extract share issued to be recorded", timeout=60
    )
    issued = _scalar(ISSUED)
    routes = _query('sum by (router) (traefik_router_requests_total{router=~".*authority.*"})')
    assert routes, "the Gateway's requests to the authorities are not recorded"
    print(f"{issued:.0f} shares issued; Gateway counts for {len(routes)} authority routes")


def check_grafana() -> None:
    health = json.loads(kubectl("get", "--raw", f"{GRAFANA}/api/health"))
    assert health.get("database") == "ok", health
    expected = json.loads((DASHBOARDS / "tbibe-vault.json").read_text("utf-8"))

    def loaded() -> bool:
        try:
            return bool(_get(f"{GRAFANA}/api/dashboards/uid/{DASHBOARD_UID}"))
        except RuntimeError:
            return False

    wait_until(loaded, "the dashboard loaded in Grafana", timeout=60)
    live = _get(f"{GRAFANA}/api/dashboards/uid/{DASHBOARD_UID}")
    titles = [p["title"] for p in live["dashboard"]["panels"]]
    assert titles == [p["title"] for p in expected["panels"]], titles
    assert live["meta"]["provisioned"], "the dashboard was not provisioned from the file"
    print(f"Grafana {health.get('version', '')} has the dashboard, {len(titles)} panels")


def check_saw_outage(n: int, t: int, since: float) -> None:
    window = f"{int(time.time() - since) + 1}s"
    low = _scalar(f"min_over_time(tbibe_vault:authorities_ready[{window}])")
    assert low is not None and low < t, f"lowest available in {window}: {low}, threshold {t}"
    offline = _query(
        f"min_over_time(kube_statefulset_status_replicas_ready"
        f'{{statefulset=~"authority-[0-9]+"}}[{window}]) == 0'
    )
    assert _scalar("tbibe_vault:authorities_ready") == n, "not every authority is back"
    print(f"Prometheus saw the available authorities drop to {low:.0f} (< t = {t}), "
          f"{len(offline)} of {n} offline at some point, and all {n} back")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--after-chaos",
        type=float,
        metavar="SINCE",
        help="check the outage since SINCE (Unix seconds) instead",
    )
    args = parser.parse_args()
    public = json.loads((SECRETS / "public.json").read_text("ascii"))
    n, t = public["n"], public["k"]
    if args.after_chaos is not None:
        check_rules(n, t)
        check_saw_outage(n, t, args.after_chaos)
        return
    check_targets()
    check_rules(n, t)
    check_labels()
    check_traffic()
    check_grafana()


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, RuntimeError) as exc:
        sys.exit(f"FAILED: {exc}")
