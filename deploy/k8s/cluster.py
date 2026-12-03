"""Create or delete the kind cluster for TB-IBE Vault.

    python deploy/k8s/setup.py          # once: generate key material
    python deploy/k8s/cluster.py up
    python deploy/k8s/cluster.py down

`up` creates the cluster if it does not exist, builds the four images and
loads them into its nodes, creates the Secrets and ConfigMaps holding key
material from `deploy/k8s/secrets/`, installs the Gateway API CRDs, Traefik
(the Gateway implementation) and the object storage with Helm, applies
`deploy/k8s/base/` with one key authority per share and waits for the
workloads to be ready. Unless given `--no-monitoring`, it also installs
Prometheus and Grafana into the `monitoring` namespace, with the dashboard
from `deploy/k8s/dashboards/` (ADR-006). The authorities come from `deploy/k8s/generated/`,
which `up` rewrites each time from the key material (see `write_manifests`).
Running it again rebuilds and reloads the images, restarts our workloads
onto them, and leaves existing Secrets alone; one whose content differs
from the local files stops it instead of being overwritten. Key material
for a different number of authorities differs in every share, so changing
the number means `down` first.

Secrets are encrypted in etcd with secretbox, the key coming from
`deploy/k8s/secrets/etcd-encryption.key`, and Traefik gets the permissions in
`deploy/k8s/traefik-rbac.yaml` rather than the chart's (ADR-007).

`down` deletes the cluster. The key material stays in `deploy/k8s/secrets/`,
so the next `up` recreates the same keys.

Needs Docker (running), kind, kubectl and helm. kubectl and helm always run
against the `kind-tbibe-vault` context, never whatever context is current,
and helm installs from the chart repository's URL without adding it to your
local repository list.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import string
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import keymaterial  # noqa: E402

ROOT = HERE.parent.parent
SECRETS = HERE / "secrets"
CLUSTER = "tbibe-vault"
CONTEXT = f"kind-{CLUSTER}"
NAMESPACE = "tbibe-vault"
LABELS = {"app.kubernetes.io/part-of": "tbibe-vault"}
PART_OF = "app.kubernetes.io/part-of=tbibe-vault"
KIND_CONFIG = "deploy/k8s/kind-config.yaml"

# Object storage: the official SeaweedFS chart, pinned (ADR-002).
SEAWEEDFS_CHART = "seaweedfs"
SEAWEEDFS_REPO = "https://seaweedfs.github.io/seaweedfs/helm"
SEAWEEDFS_VERSION = "4.48.0"
SEAWEEDFS_VALUES = "deploy/k8s/seaweedfs-values.yaml"

# Entry point: the Gateway API's standard CRDs, and Traefik as the
# implementation, in its own namespace (ADR-005). Both pinned.
GATEWAY_API_CRDS = (
    "https://github.com/kubernetes-sigs/gateway-api/releases/download/"
    "v1.6.3/standard-install.yaml"
)
TRAEFIK_CHART = "traefik"
TRAEFIK_REPO = "https://traefik.github.io/charts"
TRAEFIK_VERSION = "41.7.1"
TRAEFIK_VALUES = "deploy/k8s/traefik-values.yaml"
TRAEFIK_NAMESPACE = "traefik"
# Traefik's own permissions instead of the chart's (ADR-007): the chart's
# ClusterRole reads every Secret in the cluster; ours reads Secrets only in
# our namespace, where the Gateway's certificate is.
TRAEFIK_RBAC = "deploy/k8s/traefik-rbac.yaml"

# Secrets encrypted in etcd with secretbox (ADR-007): the key from setup.py,
# an EncryptionConfiguration on the control-plane node, and the API server's
# static Pod told to read it.
CONTROL_PLANE = f"{CLUSTER}-control-plane"
ENCRYPTION_DIR = "/etc/kubernetes/encryption"
ENCRYPTION_CONFIG = f"{ENCRYPTION_DIR}/config.yaml"
ENCRYPTION_FLAG = f"--encryption-provider-config={ENCRYPTION_CONFIG}"
APISERVER_MANIFEST = "/etc/kubernetes/manifests/kube-apiserver.yaml"
APISERVER_POD = f"kube-apiserver-{CONTROL_PLANE}"

# Monitoring: Prometheus (server and kube-state-metrics) and Grafana, pinned,
# in their own namespace (ADR-006). The dashboard is a file in the repository
# that Grafana loads from a ConfigMap.
MONITORING_NAMESPACE = "monitoring"
PROMETHEUS_CHART = "prometheus"
PROMETHEUS_REPO = "https://prometheus-community.github.io/helm-charts"
PROMETHEUS_VERSION = "29.47.2"
PROMETHEUS_VALUES = "deploy/k8s/prometheus-values.yaml"
GRAFANA_CHART = "grafana"
GRAFANA_REPO = "https://grafana-community.github.io/helm-charts"
GRAFANA_VERSION = "14.4.1"
GRAFANA_VALUES = "deploy/k8s/grafana-values.yaml"
DASHBOARDS = HERE / "dashboards"
DASHBOARD_CONFIGMAP = "tbibe-vault-dashboards"

# (tag, build context, Dockerfile), relative to the repository root. The
# manifests name the images CI publishes to GHCR; the local builds take those
# names with the tag `dev`, which CI never pushes, so the cluster runs what
# was just built and loaded.
REGISTRY = "ghcr.io/wcp1203-blip/tbibe-vault"
IMAGES = [
    (f"{REGISTRY}-authority:dev", ".", "services/authority/Dockerfile"),
    (f"{REGISTRY}-api:dev", ".", "services/api/Dockerfile"),
    (f"{REGISTRY}-auth:dev", ".", "services/auth/Dockerfile"),
    (f"{REGISTRY}-frontend:dev", "frontend", "frontend/Dockerfile"),
]

# Applied when the key material uses the simulated OAuth provider; the base
# alone when it uses a GitHub OAuth App.
BASE = "deploy/k8s/base"
FAKE_OAUTH_OVERLAY = "deploy/k8s/overlays/fake-oauth"
# The key authorities: one copy of the template per share, written with the
# kustomization that adds them to BASE or the overlay. Git-ignored.
GENERATED = HERE / "generated"
AUTHORITY_TEMPLATE = HERE / "authority-instance.yaml.in"
AUTHORITY_BASE = HERE / "base" / "authority"
GENERATED_HEADER = "# Written by deploy/k8s/cluster.py"
FAKE_OAUTH_SCRIPT = "deploy/compose/fake_github.py"


def _secret(name: str, files: dict[str, bytes], type_: str = "Opaque") -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": NAMESPACE, "labels": LABELS},
        "type": type_,
        "data": {key: base64.b64encode(value).decode("ascii") for key, value in files.items()},
    }


def _config_map(name: str, values: dict[str, str]) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": NAMESPACE, "labels": LABELS},
        "data": values,
    }


def key_material_objects(directory: Path) -> list[dict]:
    """The Secrets and ConfigMaps for the key material `setup.py` wrote.

    Each authority's share is in its own Secret, so a Pod can be given one
    share without being able to read the others."""
    settings = json.loads((directory / "settings.json").read_text("ascii"))
    public_json = (directory / "public.json").read_text("ascii")
    n = json.loads(public_json)["n"]

    def read(name: str) -> bytes:
        return (directory / name).read_bytes()

    shares = [
        _secret(f"authority-{i}-share", {"share": read(f"authority-{i}.share")})
        for i in range(1, n + 1)
    ]
    return [
        *shares,
        _secret(
            "auth-keys",
            {
                "ica.key": read("ica.key"),
                "session.key": read("session.key"),
                "github_client_secret": read("github_client_secret"),
            },
        ),
        _secret(
            "gateway-tls",
            {"tls.crt": read("tls.crt"), "tls.key": read("tls.key")},
            type_="kubernetes.io/tls",
        ),
        # The key name is the one the SeaweedFS chart reads its S3 identities from.
        _secret("storage-s3-config", {"seaweedfs_s3_config": read("s3.json")}),
        _secret(
            "api-s3-credentials",
            {
                "AWS_ACCESS_KEY_ID": settings["S3_ACCESS_KEY"].encode("ascii"),
                "AWS_SECRET_ACCESS_KEY": settings["S3_SECRET_KEY"].encode("ascii"),
            },
        ),
        _config_map(
            "public-params",
            {
                "public.json": public_json,
                "ICA_PUBLIC_KEY": settings["ICA_PUBLIC_KEY"],
                "SESSION_PUBLIC_KEY": settings["SESSION_PUBLIC_KEY"],
            },
        ),
        _config_map(
            "oauth",
            {
                "GITHUB_CLIENT_ID": settings["OAUTH_CLIENT_ID"],
                "GITHUB_WEB_URL": settings.get("OAUTH_WEB_URL", "https://github.com"),
                "GITHUB_API_URL": settings.get("OAUTH_API_URL", "https://api.github.com"),
            }
            # Only the simulated provider has a separate address for browsers.
            | (
                {"GITHUB_BROWSER_URL": settings["OAUTH_BROWSER_URL"]}
                if "OAUTH_BROWSER_URL" in settings
                else {}
            ),
        ),
    ]


_KUSTOMIZATION = """\
{header} from the key material and
# rewritten by every `up`: do not edit. {n} key authorities.
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: {namespace}
labels:
  - pairs:
      app.kubernetes.io/part-of: tbibe-vault
    includeTemplates: true
resources:
{resources}
# The identity service issues a tag for each authority.
patches:
  - patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: auth
      spec:
        template:
          spec:
            containers:
              - name: auth
                env:
                  - name: AUTHORITY_COUNT
                    value: "{n}"
"""


def _relative(target: Path, start: Path) -> str:
    return Path(os.path.relpath(target, start)).as_posix()


def write_manifests(out: Path, n: int, fake_oauth: bool) -> Path:
    """Write into `out` a kustomization that deploys BASE (or, with
    `fake_oauth`, the overlay that adds the simulated provider) and `n` key
    authorities, authority-1 to authority-<n>; return `out`.

    kustomize has no loops, so each authority is a copy of
    `authority-instance.yaml.in` with its number filled in. `out` is
    replaced, so it must be missing, empty or written by this function."""
    if out.exists():
        top = out / "kustomization.yaml"
        if any(out.iterdir()) and not (
            top.exists() and top.read_text("utf-8").startswith(GENERATED_HEADER)
        ):
            raise FileExistsError(f"{out} was not written by cluster.py; not replacing it")
        shutil.rmtree(out)
    out.mkdir(parents=True)

    template = string.Template(AUTHORITY_TEMPLATE.read_text("utf-8"))
    for i in range(1, n + 1):
        directory = out / f"authority-{i}"
        directory.mkdir()
        text = template.substitute(i=i, template=_relative(AUTHORITY_BASE, directory))
        (directory / "kustomization.yaml").write_bytes(text.encode("utf-8"))

    stack = ROOT / (FAKE_OAUTH_OVERLAY if fake_oauth else BASE)
    resources = [_relative(stack, out)] + [f"authority-{i}" for i in range(1, n + 1)]
    text = _KUSTOMIZATION.format(
        header=GENERATED_HEADER,
        n=n,
        namespace=NAMESPACE,
        resources="\n".join(f"  - {r}" for r in resources),
    )
    # Bytes, not text: Windows would write \r\n.
    (out / "kustomization.yaml").write_bytes(text.encode("utf-8"))
    return out


def prometheus_rules(n: int, t: int) -> dict:
    """Helm values adding the recording rules the dashboard is built on.

    n and t belong to the deployment, not to any one authority, so they come
    from the key material as constant series rather than from a service."""
    selector = f'namespace="{NAMESPACE}", statefulset=~"authority-[0-9]+"'
    ready = f"sum(kube_statefulset_status_replicas_ready{{{selector}}})"
    rules = [
        {"record": "tbibe_vault:authorities", "expr": f"vector({n})"},
        {"record": "tbibe_vault:threshold", "expr": f"vector({t})"},
        # Authorities whose StatefulSet has its one Pod ready: a deleted or
        # scaled-down authority counts 0 instead of disappearing.
        {"record": "tbibe_vault:authorities_ready", "expr": ready},
    ]
    return {
        "serverFiles": {
            "recording_rules.yml": {"groups": [{"name": "tbibe-vault", "rules": rules}]}
        }
    }


def _run(*command: str, input: bytes | None = None, check: bool = True, quiet: bool = False):
    if not quiet:
        print("+ " + " ".join(command), flush=True)
    return subprocess.run(command, cwd=ROOT, input=input, check=check, capture_output=quiet)


def _kubectl(*args: str, **kwargs):
    return _run("kubectl", "--context", CONTEXT, *args, **kwargs)


def _require_tools() -> None:
    missing = [tool for tool in ("docker", "kind", "kubectl", "helm") if shutil.which(tool) is None]
    if missing:
        sys.exit(f"not installed or not on PATH: {', '.join(missing)}")
    if _run("docker", "info", check=False, quiet=True).returncode != 0:
        sys.exit("Docker is not running")


def _cluster_exists() -> bool:
    listed = _run("kind", "get", "clusters", quiet=True).stdout.decode()
    return CLUSTER in listed.split()


def _create_or_check(obj: dict) -> None:
    """Create `obj`, or leave an identical one alone; never overwrite."""
    kind, name = obj["kind"].lower(), obj["metadata"]["name"]
    live = _kubectl("get", kind, name, "-n", NAMESPACE, "-o", "json", check=False, quiet=True)
    if live.returncode != 0:
        if b"NotFound" not in live.stderr:
            sys.exit(live.stderr.decode())
        created = _kubectl(
            "create", "-f", "-", input=json.dumps(obj).encode(), check=False, quiet=True
        )
        if created.returncode != 0:
            sys.exit(created.stderr.decode())
        print(f"{kind}/{name} created")
        return
    current = json.loads(live.stdout)
    if current.get("data", {}) != obj["data"] or current.get("type") != obj.get("type"):
        sys.exit(
            f"{kind}/{name} in the cluster differs from {SECRETS} and was not replaced. "
            f"To replace it: kubectl --context {CONTEXT} -n {NAMESPACE} delete {kind} {name}"
        )
    print(f"{kind}/{name} unchanged")


def _apply_fake_oauth_script() -> None:
    """The simulated provider's code, as a ConfigMap its Pod mounts. Code, not
    key material, so it is replaced whenever it changes."""
    manifest = _kubectl(
        "create", "configmap", "fake-github-script", "-n", NAMESPACE,
        f"--from-file={FAKE_OAUTH_SCRIPT}", "--dry-run=client", "-o", "json",
        quiet=True,
    ).stdout  # fmt: skip
    configmap = json.loads(manifest)
    configmap["metadata"]["labels"] = LABELS
    _kubectl("apply", "-f", "-", input=json.dumps(configmap).encode())


def encryption_config(key_b64: str) -> str:
    """The API server's EncryptionConfiguration: Secrets written with
    secretbox, and still readable if written before (identity)."""
    return (
        "apiVersion: apiserver.config.k8s.io/v1\n"
        "kind: EncryptionConfiguration\n"
        "resources:\n"
        "  - resources: [secrets]\n"
        "    providers:\n"
        "      - secretbox:\n"
        "          keys:\n"
        "            - name: key1\n"
        f"              secret: {key_b64}\n"
        "      - identity: {}\n"
    )


def with_encryption(manifest: str) -> str:
    """kubeadm's kube-apiserver static Pod with the encryption flag and the
    config's directory mounted read-only. Edited as text, at the three places
    kubeadm's layout fixes, so that no YAML library rewrites the rest; a
    layout it does not recognise is refused rather than guessed at."""
    if ENCRYPTION_FLAG in manifest:
        return manifest
    inserts = {
        "    - kube-apiserver": [f"    - {ENCRYPTION_FLAG}"],
        "    volumeMounts:": [
            f"    - mountPath: {ENCRYPTION_DIR}",
            "      name: encryption-config",
            "      readOnly: true",
        ],
        "  volumes:": [
            "  - hostPath:",
            f"      path: {ENCRYPTION_DIR}",
            "      type: Directory",
            "    name: encryption-config",
        ],
    }
    out, seen = [], []
    for line in manifest.splitlines():
        out.append(line)
        if line in inserts:
            out.extend(inserts[line])
            seen.append(line)
    if sorted(seen) != sorted(inserts):
        raise ValueError(f"unexpected kube-apiserver manifest layout; found {seen}")
    return "\n".join(out) + "\n"


def _node(*command: str, input: bytes | None = None, check: bool = True):
    return _run("docker", "exec", "-i", CONTROL_PLANE, *command, input=input, check=check,
                quiet=True)  # fmt: skip


def _apiserver_encrypting() -> bool:
    pod = _kubectl(
        "get", "pod", APISERVER_POD, "-n", "kube-system", "-o", "json", check=False, quiet=True
    )
    if pod.returncode != 0:
        return False
    spec = json.loads(pod.stdout)
    command = spec["spec"]["containers"][0].get("command", [])
    ready = _kubectl("get", "--raw", "/readyz", check=False, quiet=True).returncode == 0
    return ENCRYPTION_FLAG in command and ready


def _enable_etcd_encryption() -> bool:
    """Make the API server encrypt Secrets in etcd. Returns True when it was
    switched on now, so Secrets written before can be rewritten encrypted."""
    key_file = keymaterial.write_etcd_encryption_key(SECRETS)
    config = encryption_config(key_file.read_text("ascii").strip())
    manifest = _node("cat", APISERVER_MANIFEST).stdout.decode()
    if ENCRYPTION_FLAG in manifest:
        live = _node("cat", ENCRYPTION_CONFIG, check=False).stdout.decode()
        if live != config:
            sys.exit(
                f"the cluster encrypts Secrets with another key than {key_file}; "
                "python deploy/k8s/cluster.py down first"
            )
        print("Secrets in etcd: already encrypted (secretbox)")
        return False
    _node("sh", "-c", f"mkdir -p {ENCRYPTION_DIR} && umask 077 && cat > {ENCRYPTION_CONFIG}",
          input=config.encode("ascii"))  # fmt: skip
    # Written next to the manifests and moved into place, so the kubelet
    # never reads a half-written file.
    _node("sh", "-c", f"cat > /etc/kubernetes/kube-apiserver.yaml.new && "
          f"mv /etc/kubernetes/kube-apiserver.yaml.new {APISERVER_MANIFEST}",
          input=with_encryption(manifest).encode("ascii"))  # fmt: skip
    print("+ API server restarting with Secrets encrypted in etcd (secretbox)", flush=True)
    deadline = time.monotonic() + 180
    while not _apiserver_encrypting():
        if time.monotonic() > deadline:
            sys.exit("the API server did not come back with encryption enabled")
        time.sleep(3)
    return True


def _install_gateway_controller() -> None:
    _kubectl("apply", "--server-side", "-f", GATEWAY_API_CRDS)
    _kubectl("apply", "-f", TRAEFIK_RBAC)
    _run(
        "helm", "upgrade", "--install", "traefik", TRAEFIK_CHART,
        "--repo", TRAEFIK_REPO, "--version", TRAEFIK_VERSION,
        "--kube-context", CONTEXT, "--namespace", TRAEFIK_NAMESPACE, "--create-namespace",
        "-f", TRAEFIK_VALUES, "--wait", "--timeout", "5m",
    )  # fmt: skip


def _install_storage() -> None:
    _run(
        "helm", "upgrade", "--install", "seaweedfs", SEAWEEDFS_CHART,
        "--repo", SEAWEEDFS_REPO, "--version", SEAWEEDFS_VERSION,
        "--kube-context", CONTEXT, "--namespace", NAMESPACE,
        "-f", SEAWEEDFS_VALUES, "--wait", "--timeout", "5m",
    )  # fmt: skip


def _install_monitoring(n: int, t: int) -> None:
    rules = GENERATED / "prometheus-rules.yaml"
    # JSON is YAML; bytes, so Windows does not write CRLF.
    rules.write_bytes(json.dumps(prometheus_rules(n, t), indent=2).encode("utf-8"))
    _run(
        "helm", "upgrade", "--install", "prometheus", PROMETHEUS_CHART,
        "--repo", PROMETHEUS_REPO, "--version", PROMETHEUS_VERSION,
        "--kube-context", CONTEXT, "--namespace", MONITORING_NAMESPACE, "--create-namespace",
        "-f", PROMETHEUS_VALUES, "-f", str(rules), "--wait", "--timeout", "5m",
    )  # fmt: skip
    # Before Grafana, whose Pod mounts it. Replaced whenever the file changes;
    # Grafana picks up the new version on its own.
    manifest = _kubectl(
        "create", "configmap", DASHBOARD_CONFIGMAP, "-n", MONITORING_NAMESPACE,
        f"--from-file={DASHBOARDS}", "--dry-run=client", "-o", "json",
        quiet=True,
    ).stdout  # fmt: skip
    _kubectl("apply", "--server-side", "--force-conflicts", "-f", "-", input=manifest)
    _run(
        "helm", "upgrade", "--install", "grafana", GRAFANA_CHART,
        "--repo", GRAFANA_REPO, "--version", GRAFANA_VERSION,
        "--kube-context", CONTEXT, "--namespace", MONITORING_NAMESPACE,
        "-f", GRAFANA_VALUES, "--wait", "--timeout", "5m",
    )  # fmt: skip


def _wait_for_rollouts() -> None:
    names = _kubectl(
        "get", "statefulset,deployment", "-n", NAMESPACE, "-l", PART_OF, "-o", "name",
        quiet=True,
    )  # fmt: skip
    for name in names.stdout.decode().split():
        _kubectl("rollout", "status", name, "-n", NAMESPACE, "--timeout", "180s")


def up(monitoring: bool = True, prebuilt: bool = False) -> None:
    _require_tools()
    if not (SECRETS / "settings.json").exists():
        sys.exit(f"no key material in {SECRETS}; run python deploy/k8s/setup.py first")
    objects = key_material_objects(SECRETS)
    settings = json.loads((SECRETS / "settings.json").read_text("ascii"))
    fake_oauth = keymaterial.uses_fake_oauth(settings)
    public = json.loads((SECRETS / "public.json").read_text("ascii"))
    n, t = public["n"], public["k"]
    manifests = write_manifests(GENERATED, n, fake_oauth)

    existed = _cluster_exists()
    if existed:
        print(f"cluster {CLUSTER} already exists")
    else:
        _run("kind", "create", "cluster", "--config", KIND_CONFIG, "--wait", "120s")
    # Before any Secret is created, so a new cluster never has one in etcd
    # in plain text.
    newly_encrypted = _enable_etcd_encryption()

    if prebuilt:
        # CI builds them first with its layer cache (#67); here only check.
        missing = [tag for tag, _, _ in IMAGES
                   if _run("docker", "image", "inspect", tag, check=False, quiet=True).returncode]
        if missing:
            sys.exit(f"--prebuilt, but not built: {', '.join(missing)}")
    else:
        for tag, context, dockerfile in IMAGES:
            _run("docker", "build", "-f", dockerfile, "-t", tag, context)
    _run("kind", "load", "docker-image", "--name", CLUSTER, *(tag for tag, _, _ in IMAGES))

    # Key material before the workloads, so their Pods start with it mounted.
    _kubectl("apply", "-f", "deploy/k8s/base/namespace.yaml")
    for obj in objects:
        _create_or_check(obj)
    if existed and newly_encrypted:
        # A cluster from before ADR-007: rewrite every Secret so etcd holds
        # it encrypted, as the Kubernetes documentation describes.
        listed = _kubectl("get", "secrets", "-A", "-o", "json", quiet=True).stdout
        _kubectl("replace", "-f", "-", input=listed, quiet=True)
        print("existing Secrets rewritten encrypted")
    _install_gateway_controller()
    _install_storage()
    if monitoring:
        _install_monitoring(n, t)
    if fake_oauth:
        _apply_fake_oauth_script()
    _kubectl("apply", "-k", str(manifests))
    if existed:
        # The images were reloaded under the same tags; running Pods keep
        # the old ones until they are replaced. Only ours: the storage runs
        # a pulled image and keeps it.
        _kubectl("rollout", "restart", "statefulset,deployment", "-n", NAMESPACE, "-l", PART_OF)
    _wait_for_rollouts()
    _kubectl(
        "wait", "gateway/tbibe-vault", "-n", NAMESPACE,
        "--for=condition=Programmed", "--timeout", "120s",
    )  # fmt: skip
    print(f"cluster {CLUSTER} is up at https://localhost:8443; kubectl context {CONTEXT}, "
          f"namespace {NAMESPACE}")
    if fake_oauth:
        print("sign-in: SIMULATED provider that accepts anyone as anyone (development only)")


def down() -> None:
    _require_tools()
    if not _cluster_exists():
        print(f"cluster {CLUSTER} does not exist")
        return
    _run("kind", "delete", "cluster", "--name", CLUSTER)
    print(f"key material is kept in {SECRETS}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["up", "down"])
    parser.add_argument(
        "--no-monitoring",
        action="store_true",
        help="up without Prometheus and Grafana (measure.yml, so they cost nothing)",
    )
    parser.add_argument(
        "--prebuilt",
        action="store_true",
        help="up with the four :dev images already built, not building them (CI, #67)",
    )
    args = parser.parse_args()
    if args.command == "up":
        up(monitoring=not args.no_monitoring, prebuilt=args.prebuilt)
    else:
        down()


if __name__ == "__main__":
    main()
