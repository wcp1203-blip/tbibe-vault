"""kubectl helpers shared by the cluster checks (`check_*.py`)."""

from __future__ import annotations

import json
import secrets
import subprocess
import time

from cluster import CONTEXT, NAMESPACE, REGISTRY

API_IMAGE = f"{REGISTRY}-api:dev"


def kubectl(*args: str, input: bytes | None = None, namespace: str = NAMESPACE) -> str:
    """Run kubectl in the cluster's namespace (or `namespace`); return stdout,
    raise on failure."""
    result = subprocess.run(
        ["kubectl", "--context", CONTEXT, "-n", namespace, *args],
        input=input,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {result.stderr.decode().strip()}")
    return result.stdout.decode()


def is_ready(pod: dict) -> bool:
    return any(
        c["type"] == "Ready" and c["status"] == "True"
        for c in pod["status"].get("conditions", [])
    )


def ready_pods(selector: str) -> list[dict]:
    pods = json.loads(kubectl("get", "pod", "-l", selector, "-o", "json"))["items"]
    return [p for p in pods if "deletionTimestamp" not in p["metadata"] and is_ready(p)]


def wait_until(condition, what: str, timeout: float = 180) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def run_in_pod(
    script: str,
    *args: str,
    image: str = API_IMAGE,
    env: dict[str, str] | None = None,
    secret_env: list[str] = (),
) -> str:
    """Run a Python `script` in a one-off Pod of `image`, non-root and with no
    API token, with `env` and the keys of the Secrets `secret_env` in its
    environment; return the last line it printed. Raises if it fails."""
    name = f"check-{secrets.token_hex(3)}"
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "labels": {"app.kubernetes.io/part-of": "tbibe-vault-check"}},
        "spec": {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10001,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "check",
                    "image": image,
                    "command": ["python", "-c", script, *args],
                    "env": [{"name": k, "value": v} for k, v in (env or {}).items()],
                    "envFrom": [{"secretRef": {"name": s}} for s in secret_env],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        },
    }
    kubectl("create", "-f", "-", input=json.dumps(pod).encode())
    try:

        def finished() -> bool:
            return kubectl("get", "pod", name, "-o", "jsonpath={.status.phase}") in (
                "Succeeded",
                "Failed",
            )

        wait_until(finished, f"{name} to finish", timeout=120)
        output = kubectl("logs", name).strip()
        if kubectl("get", "pod", name, "-o", "jsonpath={.status.phase}") == "Failed":
            raise AssertionError(f"{name} failed: {output}")
        return output.splitlines()[-1] if output else ""
    finally:
        kubectl("delete", "pod", name, "--wait=false")
