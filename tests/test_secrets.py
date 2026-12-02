"""ADR-007: Secrets encrypted in etcd, and Traefik reading Secrets only in
our namespace. What the cluster does with these is checked by
deploy/k8s/check_secrets.py in CI; here, the pieces it is built from."""

from __future__ import annotations

import base64
import importlib.util
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
_DEPLOY = ROOT / "deploy"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


keymaterial = _load("keymaterial", _DEPLOY / "keymaterial.py")
cluster = _load("cluster", _DEPLOY / "k8s" / "cluster.py")

# The shape kubeadm writes /etc/kubernetes/manifests/kube-apiserver.yaml in,
# cut down to the parts with_encryption touches.
KUBEADM_APISERVER = """\
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  containers:
  - command:
    - kube-apiserver
    - --advertise-address=172.18.0.3
    - --secure-port=6443
    image: registry.k8s.io/kube-apiserver:v1.33.1
    name: kube-apiserver
    volumeMounts:
    - mountPath: /etc/ssl/certs
      name: ca-certs
      readOnly: true
  hostNetwork: true
  volumes:
  - hostPath:
      path: /etc/ssl/certs
      type: DirectoryOrCreate
    name: ca-certs
"""


def test_etcd_key_is_32_random_bytes_and_kept(tmp_path):
    path = keymaterial.write_etcd_encryption_key(tmp_path)
    key = base64.b64decode(path.read_text("ascii").strip(), validate=True)
    assert len(key) == 32
    keymaterial.write_etcd_encryption_key(tmp_path)
    assert base64.b64decode(path.read_text("ascii").strip()) == key, "an existing key was replaced"
    assert path.name.endswith(".key"), "git-ignored as *.key"


def test_encryption_config_uses_secretbox_for_secrets_only():
    config = yaml.safe_load(cluster.encryption_config("a2V5"))
    assert config["kind"] == "EncryptionConfiguration"
    (entry,) = config["resources"]
    assert entry["resources"] == ["secrets"]
    first, last = entry["providers"]
    assert first == {"secretbox": {"keys": [{"name": "key1", "secret": "a2V5"}]}}
    assert last == {"identity": {}}, "Secrets written before encryption stay readable"


def test_apiserver_gets_the_flag_and_a_read_only_mount():
    patched = yaml.safe_load(cluster.with_encryption(KUBEADM_APISERVER))
    (container,) = patched["spec"]["containers"]
    assert container["command"][0] == "kube-apiserver"
    assert cluster.ENCRYPTION_FLAG in container["command"]
    mount = next(m for m in container["volumeMounts"] if m["name"] == "encryption-config")
    assert mount == {
        "mountPath": cluster.ENCRYPTION_DIR, "name": "encryption-config", "readOnly": True
    }
    volume = next(v for v in patched["spec"]["volumes"] if v["name"] == "encryption-config")
    assert volume["hostPath"]["path"] == cluster.ENCRYPTION_DIR
    assert cluster.ENCRYPTION_CONFIG.startswith(cluster.ENCRYPTION_DIR + "/")
    # Everything else is left as it was.
    assert yaml.safe_load(KUBEADM_APISERVER)["spec"]["containers"][0]["command"] == [
        c for c in container["command"] if c != cluster.ENCRYPTION_FLAG
    ]


def test_apiserver_patch_is_idempotent_and_refuses_an_unknown_layout():
    once = cluster.with_encryption(KUBEADM_APISERVER)
    assert cluster.with_encryption(once) == once
    with pytest.raises(ValueError):
        cluster.with_encryption(KUBEADM_APISERVER.replace("  volumes:", "  volumes: []"))


def _traefik_rbac() -> list[dict]:
    return list(yaml.safe_load_all((_DEPLOY / "k8s" / "traefik-rbac.yaml").read_text("utf-8")))


def test_traefik_reads_secrets_only_in_our_namespace():
    by_kind = {doc["kind"]: doc for doc in _traefik_rbac()}
    assert set(by_kind) == {"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"}
    cluster_wide = by_kind["ClusterRole"]["rules"]
    assert not any("secrets" in r["resources"] or "*" in r["resources"] for r in cluster_wide)
    assert not any("*" in r["verbs"] or "*" in r["apiGroups"] for r in cluster_wide)
    role = by_kind["Role"]
    assert role["metadata"]["namespace"] == cluster.NAMESPACE
    assert role["rules"] == [
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch"]}
    ]
    for binding in (by_kind["ClusterRoleBinding"], by_kind["RoleBinding"]):
        assert binding["subjects"] == [
            {"kind": "ServiceAccount", "name": "traefik", "namespace": cluster.TRAEFIK_NAMESPACE}
        ]
    assert by_kind["RoleBinding"]["metadata"]["namespace"] == cluster.NAMESPACE


def test_traefik_runs_on_our_rbac_and_watches_only_our_namespace():
    values = yaml.safe_load((_DEPLOY / "k8s" / "traefik-values.yaml").read_text("utf-8"))
    assert values["rbac"] == {"enabled": False}, "the chart's ClusterRole reads every Secret"
    assert values["providers"]["kubernetesGateway"]["namespaces"] == [cluster.NAMESPACE]
    assert values["providers"]["kubernetesCRD"]["namespaces"] == [cluster.NAMESPACE]
    assert "serviceAccount" not in values, "the bindings name the chart's default account"
    # Traefik cannot read its own Service outside the watched namespace.
    status = values["providers"]["kubernetesGateway"]["statusAddress"]
    assert status == {"hostname": "localhost", "service": {"enabled": False}}


def test_gateway_rules_cover_what_the_gateway_uses():
    rules = {
        (group, resource)
        for r in next(d for d in _traefik_rbac() if d["kind"] == "ClusterRole")["rules"]
        for group in r["apiGroups"]
        for resource in r["resources"]
    }
    for needed in ("gatewayclasses", "gateways", "httproutes", "referencegrants"):
        assert ("gateway.networking.k8s.io", needed) in rules
    assert ("gateway.networking.k8s.io", "gateways/status") in rules
    assert ("traefik.io", "middlewares") in rules
    assert ("discovery.k8s.io", "endpointslices") in rules


def test_ci_checks_the_secrets_in_both_kind_clusters():
    workflow = yaml.safe_load((ROOT / ".github/workflows/images.yml").read_text("utf-8"))
    runs = [step.get("run", "") for step in workflow["jobs"]["kind"]["steps"]]
    assert "python deploy/k8s/check_secrets.py" in runs
    assert runs.index("python deploy/k8s/check_secrets.py") > next(
        i for i, r in enumerate(runs) if r.startswith("python deploy/k8s/cluster.py up")
    )


def _workflow() -> dict:
    return yaml.safe_load((ROOT / ".github/workflows/images.yml").read_text("utf-8"))


def test_kind_runs_prebuilt_images_from_the_layer_cache():
    """#67: `up` no longer builds the images in CI; they come from the GHA
    layer cache publish fills, under the tags the manifests name."""
    steps = _workflow()["jobs"]["kind"]["steps"]
    builds = [s for s in steps if s.get("uses", "").startswith("docker/build-push-action@")]
    tags = {s["with"]["tags"] for s in builds}
    assert tags == {tag for tag, _, _ in cluster.IMAGES}
    for step in builds:
        assert step["with"]["load"] is True
        assert step["with"]["cache-from"].startswith("type=gha,scope=")
        assert step["with"]["build-args"] == "UPGRADE_DATE=${{ steps.date.outputs.today }}"
    ups = [s.get("run", "") for s in steps if "cluster.py up" in s.get("run", "")]
    assert ups and all("cluster.py up --prebuilt" in run for run in ups)


def test_kind_matrix_keeps_both_clusters_on_main_and_on_cluster_changes():
    jobs = _workflow()["jobs"]
    assert jobs["kind"]["needs"] == "kind-matrix"
    assert jobs["kind"]["strategy"]["matrix"]["include"] == (
        "${{ fromJSON(needs.kind-matrix.outputs.include) }}"
    )
    pick = jobs["kind-matrix"]["steps"][-1]["run"]
    assert '[{"n":3,"t":2},{"n":5,"t":3}]' in pick
    assert "!= pull_request" in pick, "main (push) always runs both"
    assert "deploy/k8s/" in pick and "deploy/keymaterial" in pick


@pytest.mark.parametrize("namespace", ["tbibe-vault", None])
def test_check_secrets_puts_the_scope_after_the_subcommand(namespace, monkeypatch):
    """CI on 6dd0fd4: `kubectl --context c --all-namespaces auth can-i`
    fails, since --all-namespaces is not a global flag."""
    check_secrets = _load("check_secrets", _DEPLOY / "k8s" / "check_secrets.py")
    calls = []

    class Done:
        stdout, stderr = b"no\n", b""

    def run(cmd, **kwargs):
        calls.append(cmd)
        return Done()

    monkeypatch.setattr(check_secrets.subprocess, "run", run)
    assert check_secrets._can("system:serviceaccount:a:b", "list", "secrets", namespace) is False
    (cmd,) = calls
    assert cmd[:5] == ["kubectl", "--context", cluster.CONTEXT, "auth", "can-i"]
    scope = ["-n", namespace] if namespace else ["--all-namespaces"]
    assert cmd[-len(scope):] == scope
