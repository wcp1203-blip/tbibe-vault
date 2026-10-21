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
