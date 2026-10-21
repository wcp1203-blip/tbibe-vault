"""The Kubernetes manifests, as kustomize renders them: what is deployed with
and without the simulated OAuth provider, and how every workload runs."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

_K8S = Path(__file__).resolve().parent.parent / "deploy" / "k8s"
_REGISTRY = "ghcr.io/wcp1203-blip/tbibe-vault"

pytestmark = pytest.mark.skipif(shutil.which("kubectl") is None, reason="needs kubectl")


def _render(path: Path) -> list[dict]:
    out = subprocess.run(
        ["kubectl", "kustomize", str(path)], capture_output=True, check=True, text=True
    ).stdout
    return [doc for doc in yaml.safe_load_all(out) if doc]


@pytest.fixture(scope="module")
def base():
    return _render(_K8S / "base")


@pytest.fixture(scope="module")
def fake_oauth():
    return _render(_K8S / "overlays" / "fake-oauth")


def _names(docs: list[dict]) -> set[tuple[str, str]]:
    return {(d["kind"], d["metadata"]["name"]) for d in docs}


def _workloads(docs: list[dict]) -> list[dict]:
    return [d for d in docs if d["kind"] in ("Deployment", "StatefulSet")]


def test_base_has_no_trace_of_the_simulated_provider(base):
    assert "fake-github" not in yaml.safe_dump_all(base)


def test_the_overlay_only_adds_the_simulated_provider(base, fake_oauth):
    assert _names(fake_oauth) - _names(base) == {
        ("Deployment", "fake-github"),
        ("Service", "fake-github"),
    }
    assert _names(base) <= _names(fake_oauth)


def test_services_and_replicas(base):
    replicas = {d["metadata"]["name"]: d["spec"]["replicas"] for d in _workloads(base)}
    assert replicas == {
        "api": 2,
        "auth": 2,
        "frontend": 2,
        "authority-1": 1,
        "authority-2": 1,
        "authority-3": 1,
    }
    services = {d["metadata"]["name"] for d in base if d["kind"] == "Service"}
    assert services == {"api", "auth", "frontend", "authority-1", "authority-2", "authority-3"}


def test_every_workload_is_hardened(fake_oauth):
    for workload in _workloads(fake_oauth):
        name, pod = workload["metadata"]["name"], workload["spec"]["template"]["spec"]
        assert pod["automountServiceAccountToken"] is False, name
        assert pod["securityContext"]["runAsNonRoot"] is True, name
        assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}, name
        for container in pod["containers"]:
            context = container["securityContext"]
            assert context["readOnlyRootFilesystem"] is True, name
            assert context["allowPrivilegeEscalation"] is False, name
            assert context["capabilities"] == {"drop": ["ALL"]}, name
            assert container["image"].startswith(f"{_REGISTRY}-"), name
            assert container["image"].endswith(":dev"), name
            assert "readinessProbe" in container, name


def test_each_authority_holds_only_its_own_share(base):
    for i in (1, 2, 3):
        (authority,) = [w for w in _workloads(base) if w["metadata"]["name"] == f"authority-{i}"]
        pod = authority["spec"]["template"]["spec"]
        secrets = [v["secret"]["secretName"] for v in pod["volumes"] if "secret" in v]
        assert secrets == [f"authority-{i}-share"]
        env = {e["name"]: e.get("value") for e in pod["containers"][0]["env"]}
        assert env["AUTHORITY_INDEX"] == str(i)


def test_only_the_identity_service_mounts_its_keys(fake_oauth):
    for workload in _workloads(fake_oauth):
        pod = workload["spec"]["template"]["spec"]
        mounted = {v["secret"]["secretName"] for v in pod.get("volumes", []) if "secret" in v}
        if "auth-keys" in mounted:
            assert workload["metadata"]["name"] == "auth"


def _filters(rule: dict) -> tuple[set[str], list[str]]:
    types = {f["type"] for f in rule["filters"]}
    refs = [f["extensionRef"] for f in rule["filters"] if f["type"] == "ExtensionRef"]
    middlewares = [r["name"] for r in refs]
    return types, middlewares


def test_routes_match_the_compose_stack(base):
    routes = {}
    for route in (d for d in base if d["kind"] == "HTTPRoute"):
        for rule in route["spec"]["rules"]:
            (match,) = rule["matches"]
            (backend,) = rule["backendRefs"]
            key = (match["path"]["value"], match.get("method"))
            routes[key] = (backend["name"], backend["port"])
    expected = {
        ("/auth", None): ("auth", 8000),
        ("/api", None): ("api", 8000),
        ("/", "GET"): ("frontend", 8080),
    }
    for i in (1, 2, 3):
        expected[(f"/authority/{i}/extract", "POST")] = (f"authority-{i}", 8000)
        expected[(f"/authority/{i}/public", "GET")] = (f"authority-{i}", 8000)
    assert routes == expected


def test_every_route_has_headers_and_a_body_limit(base):
    for route in (d for d in base if d["kind"] == "HTTPRoute"):
        for rule in route["spec"]["rules"]:
            types, middlewares = _filters(rule)
            path = rule["matches"][0]["path"]["value"]
            assert "ResponseHeaderModifier" in types, path
            headers = next(
                f["responseHeaderModifier"]["set"]
                for f in rule["filters"]
                if f["type"] == "ResponseHeaderModifier"
            )
            assert {"name": "Strict-Transport-Security", "value": "max-age=31536000"} in headers
            limits = [m for m in middlewares if m in ("small-body", "upload-body")]
            assert limits == (["upload-body"] if path == "/api" else ["small-body"]), path
            limited = "extract-rate-limit" in middlewares
            assert limited == path.endswith("/extract"), path


def test_middlewares_referenced_exist(base):
    defined = {d["metadata"]["name"] for d in base if d["kind"] == "Middleware"}
    for route in (d for d in base if d["kind"] == "HTTPRoute"):
        for rule in route["spec"]["rules"]:
            assert set(_filters(rule)[1]) <= defined


def test_the_only_way_in_is_https_on_the_gateway(base):
    (gateway,) = [d for d in base if d["kind"] == "Gateway"]
    (listener,) = gateway["spec"]["listeners"]
    assert listener["protocol"] == "HTTPS"
    assert listener["tls"]["certificateRefs"] == [{"kind": "Secret", "name": "gateway-tls"}]
    services = [d for d in base if d["kind"] == "Service"]
    assert all(s["spec"].get("type", "ClusterIP") == "ClusterIP" for s in services)

    traefik = yaml.safe_load((_K8S / "traefik-values.yaml").read_text("utf-8"))
    kind = yaml.safe_load((_K8S / "kind-config.yaml").read_text("utf-8"))
    assert traefik["ports"]["web"]["expose"] == {"default": False}
    assert traefik["ports"]["websecure"]["port"] == listener["port"]
    mapping = kind["nodes"][0]["extraPortMappings"]
    assert mapping == [
        {
            "containerPort": traefik["ports"]["websecure"]["nodePort"],
            "hostPort": 8443,
            "listenAddress": "127.0.0.1",
            "protocol": "TCP",
        }
    ]
