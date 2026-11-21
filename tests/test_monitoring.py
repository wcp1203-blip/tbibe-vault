"""The monitoring stack's files (ADR-006): the Prometheus and Grafana values,
the recording rules cluster.py writes, and the dashboard. The cluster itself
is checked by deploy/k8s/check_monitoring.py in CI."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from services.api import app as api
from services.api.storage import MemoryStorage
from services.authority import app as authority
from services.metrics import Metrics
from tbibe import scheme as tb

_K8S = Path(__file__).resolve().parent.parent / "deploy" / "k8s"
_spec = importlib.util.spec_from_file_location("cluster", _K8S / "cluster.py")
cluster = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cluster)

PROMETHEUS = yaml.safe_load((_K8S / "prometheus-values.yaml").read_text("utf-8"))
GRAFANA = yaml.safe_load((_K8S / "grafana-values.yaml").read_text("utf-8"))
DASHBOARD = json.loads((_K8S / "dashboards" / "tbibe-vault.json").read_text("utf-8"))
CONTROL_PLANE = "node-role.kubernetes.io/control-plane"
# From kube-state-metrics and Traefik: the only outside series the dashboard uses.
OUTSIDE_SERIES = {
    "kube_statefulset_status_replicas_ready",
    "kube_pod_container_status_restarts_total",
    "traefik_router_requests_total",
}
PROMQL_WORDS = {
    "sum", "by", "rate", "increase", "histogram_quantile", "min_over_time", "bool", "vector",
}  # fmt: skip


def _our_series() -> set[str]:
    """Every sample name the three services can export."""
    setup = tb.kgc_setup(3, 2)
    _, vk = tb.ica_setup()
    metrics = [Metrics(), Metrics(), Metrics()]
    authority.create_app(authority.Settings(1, setup.sk_shares[1], vk), metrics[0])
    api.create_app(
        api.Settings(MemoryStorage(), Ed25519PrivateKey.generate().public_key()), metrics[1]
    )
    names = set()
    for m in metrics:
        m.requests.labels("/x", "GET", "200").inc()
        m.latency.labels("/x", "GET", "200").observe(0.1)
        for family in m.registry.collect():
            names |= {sample.name for sample in family.samples}
    return names


def _exprs() -> list[str]:
    return [t["expr"] for p in DASHBOARD["panels"] for t in p["targets"]]


def _series_in(expr: str) -> set[str]:
    # Strip label matchers and quoted strings, then take the identifiers left.
    bare = re.sub(r'"[^"]*"', "", re.sub(r"\{[^}]*\}", "", expr))
    bare = re.sub(r"\[[^\]]*\]", "", bare)
    bare = re.sub(r"\bby \([^)]*\)", "", bare)
    tokens = set(re.findall(r"[A-Za-z_:][A-Za-z0-9_:]*", bare))
    return tokens - PROMQL_WORDS


def test_recording_rules_carry_n_and_t():
    rules = cluster.prometheus_rules(5, 3)["serverFiles"]["recording_rules.yml"]["groups"][0]
    by_name = {r["record"]: r["expr"] for r in rules["rules"]}
    assert by_name["tbibe_vault:authorities"] == "vector(5)"
    assert by_name["tbibe_vault:threshold"] == "vector(3)"
    ready = by_name["tbibe_vault:authorities_ready"]
    assert "kube_statefulset_status_replicas_ready" in ready
    assert f'namespace="{cluster.NAMESPACE}"' in ready


def test_every_series_on_the_dashboard_is_produced():
    recorded = {
        r["record"]
        for r in cluster.prometheus_rules(3, 2)["serverFiles"]["recording_rules.yml"]["groups"][
            0
        ]["rules"]
    }
    known = _our_series() | recorded | OUTSIDE_SERIES
    used = set().union(*(_series_in(e) for e in _exprs()))
    assert used, "no series found in the dashboard"
    assert used <= known, f"nothing produces {used - known}"
    # The ones the issue asks for are all on it.
    for name in (
        "tbibe_vault:authorities_ready",
        "tbibe_vault:threshold",
        "kube_statefulset_status_replicas_ready",
        "authority_extract_total",
        "http_request_duration_seconds_bucket",
        "kube_pod_container_status_restarts_total",
    ):
        assert name in used, name


def test_dashboard_uses_the_provisioned_data_source_and_fits_the_grid():
    (source,) = GRAFANA["datasources"]["datasources.yaml"]["datasources"]
    assert source["url"] == f"http://prometheus-server.{cluster.MONITORING_NAMESPACE}.svc"
    cells = set()
    for panel in DASHBOARD["panels"]:
        assert panel["datasource"]["uid"] == source["uid"], panel["title"]
        assert all(t["datasource"]["uid"] == source["uid"] for t in panel["targets"])
        g = panel["gridPos"]
        assert g["x"] + g["w"] <= 24, panel["title"]
        columns, rows = range(g["x"], g["x"] + g["w"]), range(g["y"], g["y"] + g["h"])
        mine = {(x, y) for x in columns for y in rows}
        assert not mine & cells, f"{panel['title']} overlaps another panel"
        cells |= mine
    assert len({p["id"] for p in DASHBOARD["panels"]}) == len(DASHBOARD["panels"])


def test_grafana_loads_the_dashboard_from_the_configmap_cluster_py_makes():
    assert GRAFANA["dashboardsConfigMaps"] == {"default": cluster.DASHBOARD_CONFIGMAP}
    (provider,) = GRAFANA["dashboardProviders"]["dashboardproviders.yaml"]["providers"]
    assert provider["name"] == "default" and not provider["allowUiUpdates"]
    home = GRAFANA["grafana.ini"]["dashboards"]["default_home_dashboard_path"]
    assert home == f"{provider['options']['path']}/tbibe-vault.json"
    assert [p.name for p in cluster.DASHBOARDS.iterdir()] == ["tbibe-vault.json"]
    assert DASHBOARD["uid"] == "tbibe-vault"


def test_anonymous_grafana_users_can_only_view():
    anonymous = GRAFANA["grafana.ini"]["auth.anonymous"]
    assert anonymous == {"enabled": True, "org_role": "Viewer"}


@pytest.mark.parametrize(
    "values",
    [PROMETHEUS["server"], PROMETHEUS["kube-state-metrics"], GRAFANA],
    ids=["prometheus", "kube-state-metrics", "grafana"],
)
def test_monitoring_runs_on_the_control_plane_with_bounded_resources(values):
    """Off the workers, so it takes nothing from them and the demo's drained
    worker cannot take Prometheus's data with it."""
    assert values["nodeSelector"] == {CONTROL_PLANE: ""}
    assert {"key": CONTROL_PLANE, "operator": "Exists", "effect": "NoSchedule"} in values[
        "tolerations"
    ]
    assert values["resources"]["limits"]["memory"]


def test_prometheus_scrapes_only_what_we_name():
    jobs = PROMETHEUS["scrapeConfigs"]
    enabled = {name for name, job in jobs.items() if job.get("enabled", True)}
    assert enabled == {"tbibe-vault", "traefik", "kube-state-metrics"}
    for sub in ("alertmanager", "prometheus-node-exporter", "prometheus-pushgateway"):
        assert PROMETHEUS[sub]["enabled"] is False
    ours = jobs["tbibe-vault"]
    assert ours["kubernetes_sd_configs"][0]["namespaces"]["names"] == [cluster.NAMESPACE]
    keep = ours["relabel_configs"][0]
    assert keep["action"] == "keep" and keep["regex"] == "metrics"
    assert PROMETHEUS["server"]["persistentVolume"]["enabled"] is False
    assert PROMETHEUS["server"]["global"]["scrape_interval"] == "5s"
