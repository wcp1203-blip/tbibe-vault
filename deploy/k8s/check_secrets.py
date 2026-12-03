"""Check how the kind cluster keeps its Secrets (ADR-007).

    python deploy/k8s/check_secrets.py

    in etcd, read directly with etcdctl on the control-plane node, every
    Secret in our namespace starts with k8s:enc:secretbox:v1: and no share
    appears in plain text; through the API, each share still matches the
    local file
    no ServiceAccount outside kube-system may get or list the shares, except
    Traefik's, the one known exception: it watches every Secret in our
    namespace to find the Gateway's certificate
    Traefik's ServiceAccount reads no Secret in any other namespace, nor
    across the cluster

kube-system's ServiceAccounts are the control plane's own controllers,
which can read every Secret by design: the cluster administrator ADR-001
does not defend against.

Run after `cluster.py up`; reads the key material in `deploy/k8s/secrets/`.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from cluster import CONTEXT, CONTROL_PLANE, NAMESPACE, SECRETS, TRAEFIK_NAMESPACE  # noqa: E402
from kube import kubectl  # noqa: E402

ENCRYPTED_PREFIX = b"k8s:enc:secretbox:v1:"
TRAEFIK = f"system:serviceaccount:{TRAEFIK_NAMESPACE}:traefik"
ETCD_POD = f"etcd-{CONTROL_PLANE}"
ETCD_PKI = "/etc/kubernetes/pki/etcd"


def _etcd_value(key: str) -> bytes:
    """The raw value etcd holds under `key`, as the API server wrote it."""
    result = subprocess.run(
        [
            "kubectl", "--context", CONTEXT, "-n", "kube-system", "exec", ETCD_POD, "--",
            "etcdctl", "--endpoints=https://127.0.0.1:2379",
            f"--cacert={ETCD_PKI}/ca.crt", f"--cert={ETCD_PKI}/server.crt",
            f"--key={ETCD_PKI}/server.key", "get", key, "--print-value-only",
        ],
        capture_output=True,
        check=False,
    )  # fmt: skip
    if result.returncode != 0:
        raise RuntimeError(f"etcdctl get {key}: {result.stderr.decode().strip()}")
    return result.stdout


def _shares() -> dict[str, bytes]:
    n = json.loads((SECRETS / "public.json").read_text("ascii"))["n"]
    return {
        f"authority-{i}-share": (SECRETS / f"authority-{i}.share").read_bytes()
        for i in range(1, n + 1)
    }


def check_etcd(shares: dict[str, bytes]) -> None:
    names = kubectl("get", "secrets", "-o", "jsonpath={.items[*].metadata.name}").split()
    assert set(shares) <= set(names), f"missing shares: {set(shares) - set(names)}"
    plain = [s.strip() for s in shares.values()]
    for name in names:
        value = _etcd_value(f"/registry/secrets/{NAMESPACE}/{name}")
        assert value.startswith(ENCRYPTED_PREFIX), f"{name} is not encrypted in etcd"
        for share in plain:
            assert share not in value, f"a share appears in plain text in etcd under {name}"
    for name, local in shares.items():
        live = kubectl("get", "secret", name, "-o", "jsonpath={.data.share}")
        assert base64.b64decode(live) == local, f"{name} through the API differs from the file"
    print(f"{len(names)} Secrets encrypted in etcd (secretbox); "
          f"the API still serves all {len(shares)} shares as written")


def _can(user: str, verb: str, resource: str, namespace: str | None) -> bool:
    # The scope goes after the subcommand: --all-namespaces is not a global
    # flag, and kubectl takes a word before `auth` for a plugin's name.
    args = ["auth", "can-i", verb, resource, f"--as={user}",
            *(["-n", namespace] if namespace else ["--all-namespaces"])]
    result = subprocess.run(
        ["kubectl", "--context", CONTEXT, *args],
        capture_output=True,
        check=False,
    )  # fmt: skip
    answer = result.stdout.decode().strip()
    if answer not in ("yes", "no"):
        raise RuntimeError(f"kubectl {' '.join(args)}: {result.stderr.decode().strip()}")
    return answer == "yes"


def check_readers(shares: dict[str, bytes]) -> None:
    accounts = json.loads(
        subprocess.run(
            ["kubectl", "--context", CONTEXT, "get", "serviceaccounts", "-A", "-o", "json"],
            capture_output=True,
            check=True,
        ).stdout
    )["items"]
    checked, readers = 0, []
    for account in accounts:
        namespace = account["metadata"]["namespace"]
        if namespace == "kube-system":
            continue
        user = f"system:serviceaccount:{namespace}:{account['metadata']['name']}"
        reads = _can(user, "list", "secrets", NAMESPACE) or any(
            _can(user, "get", f"secret/{name}", NAMESPACE) for name in shares
        )
        checked += 1
        if reads:
            readers.append(user)
    assert readers == [TRAEFIK], f"ServiceAccounts that can read the shares: {readers}"
    print(f"{checked} ServiceAccounts outside kube-system checked: only Traefik's can read "
          "the shares (known exception, ADR-007)")


def check_traefik_scope() -> None:
    namespaces = kubectl("get", "namespaces", "-o", "jsonpath={.items[*].metadata.name}",
                         namespace="default").split()  # fmt: skip
    elsewhere = [ns for ns in namespaces if ns != NAMESPACE]
    for ns in elsewhere:
        for verb in ("get", "list"):
            assert not _can(TRAEFIK, verb, "secrets", ns), f"Traefik can {verb} Secrets in {ns}"
    assert not _can(TRAEFIK, "list", "secrets", None), "Traefik can list Secrets cluster-wide"
    print(f"Traefik reads no Secret in the other {len(elsewhere)} namespaces, "
          "nor across the cluster")


def main() -> None:
    shares = _shares()
    check_etcd(shares)
    check_readers(shares)
    check_traefik_scope()


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, RuntimeError) as exc:
        sys.exit(f"FAILED: {exc}")
